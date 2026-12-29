//! Session implementation for AnyTLS protocol

use crate::padding::{PaddingFactory, SharedPaddingFactory};
use crate::protocol::{Command, Frame, FrameCodec, HEADER_OVERHEAD_SIZE};
use crate::session::Stream;
use crate::session::stream::{
    FlushCommitToken, LocalFinCommitToken, OwnerEnd, OwnerEndCallback, PreparedClose,
};
use crate::session::stream_reader::{
    CLIENT_RECV_WINDOW_FRAMES, ClientDeliveryGuard, ClientDemuxCharge, ClientDemuxMeter,
    ClientRecvSlot, ClientRxMark, client_receive_channel,
};
use crate::session::writer::{
    ControlTicket, StreamWriter, WIRE_SLAB_MAX_CAP, WIRE_SLAB_MIN_CAP, WritePermit, WriteReceiver,
    WriteRequest,
};
use crate::util::net::{is_expected_session_close, is_tls_eof};
use crate::util::{AnyTlsError, Result, StringMap};
use bytes::{Bytes, BytesMut};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, RwLock, mpsc, oneshot};
use tokio::time::{self, Duration, Instant, MissedTickBehavior};
use tracing::{Instrument, Span, field, info_span};

static SESSION_COUNTER: meow_common::atomic::AtomicU = meow_common::atomic::AtomicU::new(1);
use tokio_util::codec::Decoder;

/// Grace period for a SynAck after `open_stream` on a v2+ peer before the
/// whole session is closed — mihomo arms the identical 3 s `synDone`
/// deadline (`sid >= 2 && peerVersion >= 2`, transport/anytls
/// session.go). A peer that still answers heartbeats but never SynAcks
/// would otherwise stay pooled and wedge every later dial for the 30 s
/// per-stream timeout (issue #625).
const SYN_WATCHDOG_TIMEOUT: Duration = Duration::from_secs(3);

/// Server-side admission caps on inbound PSH bytes still unconsumed by
/// the stream handler — the "stall a stream, starve the session" bound.
/// The first frame that cannot fit is parked, stopping decode and read
/// until it fits or its generation retires; the caps themselves never
/// evict a stream or close the session.
const MAX_STREAM_PENDING: usize = 256 * 1024;
const MAX_SESSION_PENDING: usize = 4 * 1024 * 1024;
/// Per-stream queued-item bound, independent of the byte budget: many
/// tiny PSH frames must not pile up channel entries without limit —
/// upstream bounds its pipe by buffers, this bounds ours by count.
const MAX_STREAM_PENDING_FRAMES: usize = 1024;
/// Maximum live streams per server session.
const MAX_STREAMS_PER_SESSION: usize = 128;

/// The shared control-write deadline — upstream's 5 s `writeAndRetry`
/// bound on every control frame. Applied twice by design: at admission
/// (`write_control_frame` — queue wait plus completion) and at the
/// writer's single commit point (the batch wire write in
/// `process_stream_data`), so no control frame can park either half
/// of the session on a wedged peer.
const CONTROL_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Writer encode scratch starts at exactly one maximum-size frame. Once its
/// capacity exceeds the four-frame retain limit, larger encodes renew a short
/// retention deadline; expiry replaces the empty scratch rather than pinning a
/// pooled session's largest historical batch.
const ENCODE_SCRATCH_BASELINE: usize =
    crate::session::writer::MAX_FRAME_PAYLOAD + HEADER_OVERHEAD_SIZE;
const ENCODE_SCRATCH_RETAIN_LIMIT: usize = 4 * ENCODE_SCRATCH_BASELINE;
const ENCODE_SCRATCH_COOLDOWN: Duration = Duration::from_millis(100);
const POOL_RETENTION_COOLDOWN: Duration = Duration::from_millis(250);

/// High bit of the server session-pending word. Byte totals never reach
/// it; the sole parked receiver uses it to publish that a wake may be
/// useful. Keeping the bit in the same word makes the credit release and
/// waiter observation one atomic RMW pair instead of a second hot-path
/// synchronization object.
const SERVER_PENDING_WAITER: usize = 1usize << (usize::BITS as usize - 1);
const SERVER_PENDING_BYTE_MASK: usize = !SERVER_PENDING_WAITER;

/// Session-wide server receive occupancy plus the wake endpoint for the
/// one parked receive loop. The byte counter lives in the low bits;
/// `SERVER_PENDING_WAITER` is masked out of every total.
#[derive(Debug)]
struct ServerPendingIn {
    bytes: std::sync::atomic::AtomicUsize,
    capacity: Notify,
}

impl ServerPendingIn {
    fn new() -> Self {
        Self {
            bytes: std::sync::atomic::AtomicUsize::new(0),
            capacity: Notify::new(),
        }
    }

    fn bytes(&self, ordering: std::sync::atomic::Ordering) -> usize {
        self.bytes.load(ordering) & SERVER_PENDING_BYTE_MASK
    }

    fn charge(&self, len: usize) {
        debug_assert!(len <= SERVER_PENDING_BYTE_MASK);
        self.bytes
            .fetch_add(len, std::sync::atomic::Ordering::Relaxed);
    }

    /// Release payload credit. The RMW is release-acquire even when no
    /// waiter exists because that single operation is also what orders
    /// the stream/frame credit returns ahead of a future arm+recheck;
    /// the waiter-bit test adds no second atomic on the uncontended path.
    fn release(&self, len: usize) {
        let previous = self
            .bytes
            .fetch_sub(len, std::sync::atomic::Ordering::AcqRel);
        if previous & SERVER_PENDING_WAITER != 0 {
            self.capacity.notify_one();
        }
    }

    /// Arm the sole parked receiver. The acquire half covers credit
    /// released before arming; credit released after it observes the bit
    /// in its own RMW and notifies.
    fn arm_waiter(&self) {
        self.bytes
            .fetch_or(SERVER_PENDING_WAITER, std::sync::atomic::Ordering::AcqRel);
    }

    fn clear_waiter(&self) {
        self.bytes.fetch_and(
            SERVER_PENDING_BYTE_MASK,
            std::sync::atomic::Ordering::AcqRel,
        );
    }

    /// Retirement is not itself a byte-credit release, so it cannot be
    /// observed through the counter. Notify only when a waiter is armed;
    /// otherwise a stored permit would merely cause one spurious recheck.
    fn notify_waiter(&self) {
        if self.bytes.load(std::sync::atomic::Ordering::Acquire) & SERVER_PENDING_WAITER != 0 {
            self.capacity.notify_one();
        }
    }

    #[cfg(test)]
    fn waiter_armed(&self) -> bool {
        self.bytes.load(std::sync::atomic::Ordering::Acquire) & SERVER_PENDING_WAITER != 0
    }
}

/// RAII owner of the one waiter bit. Cancellation drops the parked
/// receive future at whatever await it reached, so the bit cannot be
/// tied to a scopeless pair of calls.
struct ServerParkedWaiter {
    pending: Arc<ServerPendingIn>,
}

impl ServerParkedWaiter {
    fn arm(pending: Arc<ServerPendingIn>) -> Self {
        pending.arm_waiter();
        Self { pending }
    }
}

impl Drop for ServerParkedWaiter {
    fn drop(&mut self) {
        self.pending.clear_waiter();
    }
}

/// Inbound-budget counters shared between one stream's receive-slot and
/// every payload it admitted: `session` points at the session-wide byte
/// counter so a queued item releases both scopes in one Drop. `frames`
/// is this stream's own queued-item count, released the same way.
#[derive(Debug)]
pub struct PendingBudget {
    stream: std::sync::atomic::AtomicUsize,
    frames: std::sync::atomic::AtomicUsize,
    session: Arc<ServerPendingIn>,
}

/// One inbound PSH payload in a stream's receive channel. Carries its
/// byte share of the per-stream and per-session budgets; when the item
/// drops — consumed, evicted, or torn down with the session — the
/// budget comes back, so every cleanup path releases without extra
/// bookkeeping. `Deref`s to the payload for the reader's slice ops.
pub struct PendingBytes {
    bytes: Bytes,
    budget: Option<Arc<PendingBudget>>,
}

impl PendingBytes {
    /// Unmetered payload — client-side receive paths admit no inbound
    /// cap, so they carry no budget.
    fn unmetered(bytes: Bytes) -> Self {
        Self {
            bytes,
            budget: None,
        }
    }
}

impl From<Bytes> for PendingBytes {
    /// Bare payload → unmetered item (client paths, tests).
    fn from(bytes: Bytes) -> Self {
        Self::unmetered(bytes)
    }
}

impl std::ops::Deref for PendingBytes {
    type Target = Bytes;
    fn deref(&self) -> &Bytes {
        &self.bytes
    }
}

impl Drop for PendingBytes {
    fn drop(&mut self) {
        if let Some(budget) = &self.budget {
            // Stream/item credit first, then the session word with release
            // semantics: a receiver that observes the session release —
            // either through the arm's acquire or through a wake recheck —
            // necessarily observes every credit that preceded it.
            budget
                .stream
                .fetch_sub(self.bytes.len(), std::sync::atomic::Ordering::Relaxed);
            budget
                .frames
                .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            budget.session.release(self.bytes.len());
        }
    }
}

enum StreamRxKind {
    /// Server inbound keeps the metered payload channel: its byte/item
    /// budgets are reclaimed by `PendingBytes::Drop` on every path.
    Server {
        tx: mpsc::UnboundedSender<PendingBytes>,
        budget: Arc<PendingBudget>,
    },
    /// Client inbound carries marks only; the revocable payload slot is
    /// bound to this stream instance rather than to its recyclable SID.
    Client {
        tx: mpsc::UnboundedSender<ClientRxMark>,
        slot: Arc<ClientRecvSlot>,
    },
}

/// A live stream's receive entry. Dropping a client entry retires the
/// slot while its strong mark sender still exists, so the reader gets the
/// single terminal mark before channel close.
struct StreamRx {
    kind: StreamRxKind,
}

impl Drop for StreamRx {
    fn drop(&mut self) {
        match &self.kind {
            // Detach is a generation event, not credit return: a retained
            // reader still owns every queued payload. Wake the parked
            // receiver anyway so it rechecks the budget identity instead
            // of waiting for bytes that may never be consumed.
            StreamRxKind::Server { budget, .. } => budget.session.notify_waiter(),
            StreamRxKind::Client { slot, .. } => slot.terminate(),
        }
    }
}

enum ServerPushTry {
    Enqueued,
    Ignored,
    Retired,
    Blocked {
        frame: Frame,
        budget: Arc<PendingBudget>,
    },
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerParkEvent {
    Parked,
    Enqueued,
    Discarded,
    Closed,
}

struct EvictedStream {
    stream: Arc<Stream>,
    receiver: Option<StreamRx>,
    close: PreparedClose,
}

impl EvictedStream {
    fn prepare(
        stream: Arc<Stream>,
        receiver: Option<StreamRx>,
        error: AnyTlsError,
        clean_peer: bool,
    ) -> Self {
        let close = stream.prepare_close_locally(error, clean_peer);
        Self {
            stream,
            receiver,
            close,
        }
    }

    fn dispatch(mut self, synack_error: AnyTlsError, synack_first: bool) -> PreparedClose {
        self.close.dispatch_write(&self.stream);
        if !synack_first {
            drop(self.receiver.take());
        }
        if let Some(sender) = self.close.synack.take() {
            let _ = sender.send(Err(synack_error));
        }
        drop(self.receiver);
        self.close
    }
}

type InboundSpawner = Arc<dyn Fn(Arc<Stream>, tokio::sync::OwnedSemaphorePermit) + Send + Sync>;
type PendingInboundSpawn = (
    InboundSpawner,
    Arc<Stream>,
    tokio::sync::OwnedSemaphorePermit,
);

enum NewStreamSink {
    Channel(tokio::sync::mpsc::Sender<Arc<Stream>>),
    Spawner {
        slots: Arc<tokio::sync::Semaphore>,
        spawn: InboundSpawner,
    },
}

/// Bounded admission sink for server-accepted streams: either an `mpsc` queue
/// (`new_inbound`) or a direct semaphore-capped spawner (`new_inbound_with_spawner`).
type NewStreamCallback = std::sync::Mutex<Option<NewStreamSink>>;

#[derive(Clone)]
pub struct SessionHeartbeatConfig {
    pub interval: Duration,
    pub timeout: Duration,
}

struct HeartbeatState {
    interval: Duration,
    timeout: Duration,
    last_received: tokio::sync::Mutex<Instant>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClosePhase {
    NeedDetach,
    Detaching,
    Dispatching,
    NeedIo,
    DoingIo,
    Done,
}

thread_local! {
    static CLOSE_DISPATCH: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
}

struct CloseDispatch(std::marker::PhantomData<std::rc::Rc<()>>);

impl CloseDispatch {
    fn enter(session: &Session) -> Self {
        CLOSE_DISPATCH.with(|stack| stack.borrow_mut().push(session.id));
        Self(std::marker::PhantomData)
    }

    fn contains(session: &Session) -> bool {
        CLOSE_DISPATCH.with(|stack| stack.borrow().contains(&session.id))
    }
}

impl Drop for CloseDispatch {
    fn drop(&mut self) {
        CLOSE_DISPATCH.with(|stack| stack.borrow_mut().pop());
    }
}

struct CloseClaim<'a> {
    session: &'a Session,
    fallback: Option<ClosePhase>,
}

impl CloseClaim<'_> {
    fn finish(mut self, phase: ClosePhase) {
        self.fallback = None;
        self.session.publish_close_phase(phase);
    }
}

impl Drop for CloseClaim<'_> {
    fn drop(&mut self) {
        if let Some(phase) = self.fallback {
            self.session.publish_close_phase(phase);
        }
    }
}

struct SynWatchdogState {
    deadline: Option<Instant>,
    sleeping_until: Option<Instant>,
    task_started: bool,
}

/// Session-level SYN watchdog (`synDone` parity, issue #625).
/// Spawns at most one reusable background task per session on the first
/// `sid >= 2` open instead of spawning and aborting a task+timer per stream.
struct SynWatchdog {
    state: std::sync::Mutex<SynWatchdogState>,
    notify: Notify,
}

impl SynWatchdog {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: std::sync::Mutex::new(SynWatchdogState {
                deadline: None,
                sleeping_until: None,
                task_started: false,
            }),
            notify: Notify::new(),
        })
    }

    #[cfg(test)]
    fn is_armed(&self) -> bool {
        self.state.lock().unwrap().deadline.is_some()
    }

    fn arm(session: &Arc<Session>, deadline: Instant) {
        let mut spawn_initial = false;
        let mut wake_task = false;
        {
            let mut state = session.syn_watchdog.state.lock().unwrap();
            state.deadline = Some(deadline);
            if !state.task_started {
                state.task_started = true;
                state.sleeping_until = Some(deadline);
                spawn_initial = true;
            } else if state.sleeping_until.is_none_or(|until| deadline < until) {
                wake_task = true;
            }
        }
        if spawn_initial {
            let weak = Arc::downgrade(session);
            let watchdog = Arc::clone(&session.syn_watchdog);
            let close_notify = Arc::clone(&session.close_notify);
            tokio::spawn(Self::run(weak, watchdog, close_notify, deadline));
        } else if wake_task {
            session.syn_watchdog.notify.notify_one();
        }
    }

    fn disarm(&self) {
        self.state.lock().unwrap().deadline = None;
    }

    async fn run(
        weak: std::sync::Weak<Session>,
        watchdog: Arc<Self>,
        close_notify: Arc<Notify>,
        initial_deadline: Instant,
    ) {
        let sleep = time::sleep_until(initial_deadline);
        tokio::pin!(sleep);
        let mut current_sleep = Some(initial_deadline);

        loop {
            let closed = close_notify.notified();
            tokio::pin!(closed);
            closed.as_mut().enable();
            let wake = watchdog.notify.notified();
            tokio::pin!(wake);
            wake.as_mut().enable();

            {
                let Some(session) = weak.upgrade() else {
                    break;
                };
                if session.is_closed() {
                    break;
                }
            }

            enum WatchdogStep {
                Expired,
                Sleep(Instant),
                Park,
            }
            let step = {
                let mut state = watchdog.state.lock().unwrap();
                match state.deadline {
                    Some(deadline) if Instant::now() >= deadline => {
                        state.deadline = None;
                        state.sleeping_until = None;
                        WatchdogStep::Expired
                    }
                    Some(deadline) => {
                        state.sleeping_until = Some(deadline);
                        WatchdogStep::Sleep(deadline)
                    }
                    None => {
                        state.sleeping_until = None;
                        WatchdogStep::Park
                    }
                }
            };

            match step {
                WatchdogStep::Expired => {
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
                WatchdogStep::Sleep(deadline) => {
                    if current_sleep != Some(deadline) {
                        sleep.as_mut().reset(deadline);
                        current_sleep = Some(deadline);
                    }
                    tokio::select! {
                        biased;
                        _ = &mut closed => break,
                        _ = &mut sleep => {}
                        _ = &mut wake => {}
                    }
                }
                WatchdogStep::Park => {
                    tokio::select! {
                        biased;
                        _ = &mut closed => break,
                        _ = &mut wake => {}
                    }
                }
            }
        }
    }
}

/// Session manages multiple streams over a single TLS connection.
pub struct Session {
    id: u64,
    // Connection reader and writer (split TLS stream)
    reader: Arc<tokio::sync::Mutex<Box<dyn AsyncRead + Send + Unpin>>>,
    writer: Arc<tokio::sync::Mutex<Box<dyn AsyncWrite + Send + Unpin>>>,

    // Stream management - using Arc for sharing
    streams: Arc<RwLock<HashMap<u32, Arc<Stream>>>>,
    stream_id: Arc<std::sync::atomic::AtomicU32>,

    // Channel for receiving data from streams
    stream_data_tx: StreamWriter,
    stream_data_rx: Arc<tokio::sync::Mutex<Option<WriteReceiver>>>,

    // Channel for sending data to streams (stream_id -> receive slot)
    stream_receive_tx: Arc<RwLock<HashMap<u32, StreamRx>>>,

    // Session state
    is_closed: Arc<std::sync::atomic::AtomicBool>,
    /// Serializes cancellation publication with successful-SYNACK delivery:
    /// once the flag store wins this gate, no ACK success can be sent ahead
    /// of the close teardown's terminal error.
    close_publish_gate: std::sync::Mutex<()>,

    close_phase: std::sync::Mutex<ClosePhase>,
    close_progress: Notify,
    teardown_done: std::sync::atomic::AtomicBool,

    // Padding factory in force for this session. Client sessions share the
    // client's cell, so a server-pushed scheme reaches sessions opened later.
    padding: SharedPaddingFactory,

    is_client: bool,
    send_padding: bool,
    pkt_counter: Arc<std::sync::atomic::AtomicU32>,
    peer_version: Arc<std::sync::atomic::AtomicU8>,
    seq: Arc<meow_common::atomic::AtomicU>,
    buffering: Arc<std::sync::atomic::AtomicBool>,
    buffer_non_empty: std::sync::atomic::AtomicBool,
    buffer: Arc<tokio::sync::Mutex<Vec<u8>>>,
    on_new_stream: Option<NewStreamCallback>,
    server_settings: Option<StringMap>,
    heartbeat: Option<Arc<HeartbeatState>>,
    // Set after an existing control-path timer completes; data-only writes
    // must not create the first timer themselves.
    time_driver_proven: std::sync::atomic::AtomicBool,
    close_notify: Arc<Notify>,

    // Session-level SYN watchdog (upstream `synDone` parity): while a
    // client stream `sid >= 2` on a v2+ peer awaits its SynAck, a single lazy
    // session task holding `Weak<Session>` closes the session on expiry.
    syn_watchdog: Arc<SynWatchdog>,

    // Server side: total inbound PSH bytes still pending consumption
    // across every stream (the shared half of each `PendingBudget`), plus
    // the sole parked receiver's waiter bit and wake endpoint.
    pending_in: Arc<ServerPendingIn>,

    /// Client-side event-synchronous demux occupancy meter (one shared
    /// session scope; server paths use `pending_in` instead).
    client_demux: Option<Arc<ClientDemuxMeter>>,

    // Server side: the client's Settings frame arrived. A SYN ahead of
    // it is a protocol violation (upstream refuses the session), not a
    // stream to route.
    client_settings_received: std::sync::atomic::AtomicBool,
    padding_update_sent: std::sync::atomic::AtomicBool,

    /// One-shot pool unregister, fired after `is_closed` is published.
    /// Weak-referenced by the pool so this cannot keep the pool alive.
    pool_close_notify: std::sync::Mutex<Option<Box<dyn FnOnce() + Send + 'static>>>,

    /// Runtime the session's I/O tasks were spawned on. Off-runtime Drop
    /// spawns `close()` here instead of requiring the dropper's Handle.
    runtime: Option<tokio::runtime::Handle>,

    /// Test hook: the next [`open_stream`](Self::open_stream) returns Err
    /// while the session stays open, so pooled checkout discard is observed.
    #[cfg(test)]
    fail_open_stream: std::sync::atomic::AtomicBool,

    /// Test hook: park [`close`](Self::close) after `entered` rendezvous
    /// until `release` fires, so cleanup-abort tests can observe a sweep
    /// that has already evicted sessions.
    #[cfg(test)]
    close_hold: std::sync::Mutex<
        Option<(
            Arc<tokio::sync::Barrier>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,

    /// Test hook: park after close publication, before receive entries are
    /// detached, so close/admission ordering is a controlled interleaving.
    #[cfg(test)]
    close_post_publish_hold: std::sync::Mutex<
        Option<(
            Arc<tokio::sync::Barrier>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,

    /// Test hook: report each heartbeat tick wait with the number of
    /// heartbeat writes already completed.
    #[cfg(test)]
    heartbeat_wait_probe: std::sync::Mutex<Option<mpsc::UnboundedSender<u64>>>,

    /// Test hook: park after a successful heartbeat write, before the loop
    /// subscribes for its next close wait.
    #[cfg(test)]
    heartbeat_post_write_hold:
        std::sync::Mutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,

    /// Test hook: park remote-FIN handling after the write side is closed
    /// but before the receive sender is dropped (the EOF publication point).
    #[cfg(test)]
    remote_fin_hold: std::sync::Mutex<
        Option<(
            Arc<tokio::sync::Barrier>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,

    /// Test hook: park after remote-FIN owner-end handling has run.
    #[cfg(test)]
    remote_fin_done_hold: std::sync::Mutex<
        Option<(
            Arc<tokio::sync::Barrier>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,

    /// Test hook: park a proxy-open after its final open frame is queued,
    /// before the stream is handed back to the caller.
    #[cfg(test)]
    proxy_open_tail_hold: std::sync::Mutex<
        Option<(
            Arc<tokio::sync::Barrier>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,

    /// Test hook: report each frame exactly when recv_loop dispatches it.
    #[cfg(test)]
    frame_probe: std::sync::Mutex<Option<mpsc::UnboundedSender<(Command, u32, usize)>>>,

    /// Test hook: report server receive parking transitions.
    #[cfg(test)]
    server_park_probe: std::sync::Mutex<Option<mpsc::UnboundedSender<(u32, ServerParkEvent)>>>,

    /// Test hook: park after admission failure is known, before the waiter
    /// bit is armed, so credit-before-arming is a controlled interleaving.
    #[cfg(test)]
    server_park_pre_arm_hold: std::sync::Mutex<
        Option<(
            Arc<tokio::sync::Barrier>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,

    /// Test hook: park after a wake is armed but before the parked frame's
    /// receive-map/admission recheck, so replacement registration can be
    /// ordered before that recheck.
    #[cfg(test)]
    server_park_pre_recheck_hold: std::sync::Mutex<
        Option<(
            Arc<tokio::sync::Barrier>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,

    /// Test hook: park with the retry's receive-map read guard held, before
    /// the admission decision, so close publication can be ordered in between.
    #[cfg(test)]
    server_park_pre_admission_hold: std::sync::Mutex<
        Option<(
            Arc<tokio::sync::Barrier>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,

    /// Test hook: park after a FIN batch's wire write+flush succeeds, before
    /// the writer evicts that FIN's owner from the stream map.
    #[cfg(test)]
    post_fin_write_hold: std::sync::Mutex<
        Option<(
            Arc<tokio::sync::Barrier>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,

    /// Test hook: report the writer scratch as `(capacity, start pointer)`
    /// after each completed batch and after a retention trim.
    #[cfg(test)]
    scratch_probe: std::sync::Mutex<Option<mpsc::UnboundedSender<(usize, usize)>>>,
}

impl Session {
    /// Create a new client session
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
        let (stream_data_tx, stream_data_rx) = StreamWriter::channel();
        #[allow(
            clippy::useless_conversion,
            reason = "identity on 64-bit; widens u32 on targets without 64-bit atomics"
        )]
        let id: u64 = SESSION_COUNTER
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .into();
        let heartbeat_state = heartbeat.map(|cfg| {
            Arc::new(HeartbeatState {
                interval: cfg.interval,
                timeout: cfg.timeout,
                last_received: tokio::sync::Mutex::new(Instant::now()),
            })
        });

        Self {
            id,
            reader: Arc::new(tokio::sync::Mutex::new(Box::new(reader))),
            writer: Arc::new(tokio::sync::Mutex::new(Box::new(writer))),
            streams: Arc::new(RwLock::new(HashMap::new())),
            stream_id: Arc::new(std::sync::atomic::AtomicU32::new(1)),
            stream_data_tx,
            stream_data_rx: Arc::new(tokio::sync::Mutex::new(Some(stream_data_rx))),
            stream_receive_tx: Arc::new(RwLock::new(HashMap::new())),
            is_closed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            close_publish_gate: std::sync::Mutex::new(()),
            close_phase: std::sync::Mutex::new(ClosePhase::NeedDetach),
            close_progress: Notify::new(),
            teardown_done: std::sync::atomic::AtomicBool::new(false),
            padding,
            is_client: true,
            send_padding: true,
            pkt_counter: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            peer_version: Arc::new(std::sync::atomic::AtomicU8::new(0)),
            seq: Arc::new(meow_common::atomic::AtomicU::new(0)),
            buffering: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            buffer_non_empty: std::sync::atomic::AtomicBool::new(false),
            buffer: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            on_new_stream: None,
            server_settings: None,
            heartbeat: heartbeat_state,
            time_driver_proven: std::sync::atomic::AtomicBool::new(false),
            close_notify: Arc::new(Notify::new()),
            syn_watchdog: SynWatchdog::new(),
            pending_in: Arc::new(ServerPendingIn::new()),
            client_demux: Some(Arc::new(ClientDemuxMeter::default())),
            client_settings_received: std::sync::atomic::AtomicBool::new(false),
            padding_update_sent: std::sync::atomic::AtomicBool::new(false),
            pool_close_notify: std::sync::Mutex::new(None),
            runtime: tokio::runtime::Handle::try_current().ok(),
            #[cfg(test)]
            fail_open_stream: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            close_hold: std::sync::Mutex::new(None),
            #[cfg(test)]
            close_post_publish_hold: std::sync::Mutex::new(None),
            #[cfg(test)]
            heartbeat_wait_probe: std::sync::Mutex::new(None),
            #[cfg(test)]
            heartbeat_post_write_hold: std::sync::Mutex::new(None),
            #[cfg(test)]
            remote_fin_hold: std::sync::Mutex::new(None),
            #[cfg(test)]
            remote_fin_done_hold: std::sync::Mutex::new(None),
            #[cfg(test)]
            proxy_open_tail_hold: std::sync::Mutex::new(None),
            #[cfg(test)]
            frame_probe: std::sync::Mutex::new(None),
            #[cfg(test)]
            server_park_probe: std::sync::Mutex::new(None),
            #[cfg(test)]
            server_park_pre_arm_hold: std::sync::Mutex::new(None),
            #[cfg(test)]
            server_park_pre_recheck_hold: std::sync::Mutex::new(None),
            #[cfg(test)]
            server_park_pre_admission_hold: std::sync::Mutex::new(None),
            #[cfg(test)]
            post_fin_write_hold: std::sync::Mutex::new(None),
            #[cfg(test)]
            scratch_probe: std::sync::Mutex::new(None),
        }
    }

    /// Create a new server session
    pub fn new_server<R, W>(reader: R, writer: W, padding: Arc<PaddingFactory>) -> Self
    where
        R: AsyncRead + Send + Unpin + 'static,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        let (stream_data_tx, stream_data_rx) = StreamWriter::channel();
        #[allow(
            clippy::useless_conversion,
            reason = "identity on 64-bit; widens u32 on targets without 64-bit atomics"
        )]
        let id: u64 = SESSION_COUNTER
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .into();

        Self {
            id,
            reader: Arc::new(tokio::sync::Mutex::new(Box::new(reader))),
            writer: Arc::new(tokio::sync::Mutex::new(Box::new(writer))),
            streams: Arc::new(RwLock::new(HashMap::new())),
            stream_id: Arc::new(std::sync::atomic::AtomicU32::new(1)),
            stream_data_tx,
            stream_data_rx: Arc::new(tokio::sync::Mutex::new(Some(stream_data_rx))),
            stream_receive_tx: Arc::new(RwLock::new(HashMap::new())),
            is_closed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            close_publish_gate: std::sync::Mutex::new(()),
            close_phase: std::sync::Mutex::new(ClosePhase::NeedDetach),
            close_progress: Notify::new(),
            teardown_done: std::sync::atomic::AtomicBool::new(false),
            padding: padding.into_shared(),
            is_client: false,
            send_padding: false,
            pkt_counter: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            peer_version: Arc::new(std::sync::atomic::AtomicU8::new(0)),
            seq: Arc::new(meow_common::atomic::AtomicU::new(0)),
            buffering: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            buffer_non_empty: std::sync::atomic::AtomicBool::new(false),
            buffer: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            on_new_stream: None,
            server_settings: None,
            heartbeat: None,
            time_driver_proven: std::sync::atomic::AtomicBool::new(false),
            close_notify: Arc::new(Notify::new()),
            syn_watchdog: SynWatchdog::new(),
            pending_in: Arc::new(ServerPendingIn::new()),
            client_demux: None,
            client_settings_received: std::sync::atomic::AtomicBool::new(false),
            padding_update_sent: std::sync::atomic::AtomicBool::new(false),
            pool_close_notify: std::sync::Mutex::new(None),
            runtime: tokio::runtime::Handle::try_current().ok(),
            #[cfg(test)]
            fail_open_stream: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            close_hold: std::sync::Mutex::new(None),
            #[cfg(test)]
            close_post_publish_hold: std::sync::Mutex::new(None),
            #[cfg(test)]
            heartbeat_wait_probe: std::sync::Mutex::new(None),
            #[cfg(test)]
            heartbeat_post_write_hold: std::sync::Mutex::new(None),
            #[cfg(test)]
            remote_fin_hold: std::sync::Mutex::new(None),
            #[cfg(test)]
            remote_fin_done_hold: std::sync::Mutex::new(None),
            #[cfg(test)]
            proxy_open_tail_hold: std::sync::Mutex::new(None),
            #[cfg(test)]
            frame_probe: std::sync::Mutex::new(None),
            #[cfg(test)]
            server_park_probe: std::sync::Mutex::new(None),
            #[cfg(test)]
            server_park_pre_arm_hold: std::sync::Mutex::new(None),
            #[cfg(test)]
            server_park_pre_recheck_hold: std::sync::Mutex::new(None),
            #[cfg(test)]
            server_park_pre_admission_hold: std::sync::Mutex::new(None),
            #[cfg(test)]
            post_fin_write_hold: std::sync::Mutex::new(None),
            #[cfg(test)]
            scratch_probe: std::sync::Mutex::new(None),
        }
    }

    /// Session identifier (unique per runtime)
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Set callback for new streams (server side only)
    pub fn set_stream_callback(&mut self, callback: tokio::sync::mpsc::Sender<Arc<Stream>>) {
        if !self.is_client {
            self.on_new_stream = Some(std::sync::Mutex::new(Some(NewStreamSink::Channel(
                callback,
            ))));
        }
    }

    fn set_stream_spawner(&mut self, slots: Arc<tokio::sync::Semaphore>, spawn: InboundSpawner) {
        if !self.is_client {
            self.on_new_stream = Some(std::sync::Mutex::new(Some(NewStreamSink::Spawner {
                slots,
                spawn,
            })));
        }
    }

    /// Set server settings to send back to clients during handshake (server side)
    pub fn set_server_settings(&mut self, settings: Option<StringMap>) {
        self.server_settings = settings;
    }

    /// Check if session is closed
    pub fn is_closed(&self) -> bool {
        self.is_closed.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Make the next [`open_stream`](Self::open_stream) fail without closing
    /// the session (pooled checkout-guard tests).
    #[cfg(test)]
    pub fn fail_next_open_stream(&self) {
        self.fail_open_stream
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    fn initiate_close(&self) {
        let requests = {
            let _gate = self.close_publish_gate.lock().unwrap();
            if self.is_closed() {
                return;
            }
            *self.close_phase.lock().unwrap() = ClosePhase::Detaching;
            let requests = self.stream_data_tx.prepare_close();
            self.is_closed
                .store(true, std::sync::atomic::Ordering::Release);
            requests
        };
        let claim = CloseClaim {
            session: self,
            fallback: Some(ClosePhase::NeedDetach),
        };
        {
            let _dispatch = CloseDispatch::enter(self);
            if let Some(requests) = requests {
                self.stream_data_tx.dispatch_close(requests);
            }
            self.close_notify.notify_waiters();
            // Publish termination before notifying the pool so a concurrent
            // register observes `is_closed` under the pool lock.
            self.fire_pool_close_notify();
        }
        claim.finish(ClosePhase::NeedDetach);
    }

    fn publish_close_phase(&self, phase: ClosePhase) {
        *self.close_phase.lock().unwrap() = phase;
        self.close_progress.notify_waiters();
    }

    pub(crate) fn set_pool_close_notify(&self, callback: Box<dyn FnOnce() + Send + 'static>) {
        *self.pool_close_notify.lock().unwrap() = Some(callback);
    }

    fn fire_pool_close_notify(&self) {
        let callback = self.pool_close_notify.lock().unwrap().take();
        if let Some(callback) = callback {
            callback();
        }
    }

    /// Runtime this session's tasks were spawned on, if one was current
    /// at construction.
    pub(crate) fn runtime_handle(&self) -> Option<&tokio::runtime::Handle> {
        self.runtime.as_ref()
    }

    /// Spawn [`close`](Self::close) on the session's owning runtime, or
    /// the current runtime. Without either Handle, publish `is_closed` so
    /// the pool unregisters; I/O tasks still observe that flag.
    pub(crate) fn spawn_close(self: Arc<Self>) {
        let spawn = |handle: &tokio::runtime::Handle, session: Arc<Self>| {
            handle.spawn(async move {
                if let Err(e) = session.close().await {
                    tracing::debug!("[Session] Failed to close session: {e}");
                }
            });
        };
        if let Some(handle) = self.runtime.clone() {
            spawn(&handle, self);
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            spawn(&handle, self);
        } else {
            tracing::warn!(
                "[Session] close requested without a tokio runtime; publishing is_closed"
            );
            self.initiate_close();
        }
    }

    /// Park the next [`close`](Self::close) until `release` fires, after
    /// the `entered` barrier. Cleanup-abort tests use this to abort a
    /// sweep that has already evicted sessions.
    #[cfg(test)]
    pub(crate) fn hold_close(
        &self,
        entered: Arc<tokio::sync::Barrier>,
        release: tokio::sync::oneshot::Receiver<()>,
    ) {
        *self.close_hold.lock().unwrap() = Some((entered, release));
    }

    /// Park the next close after cancellation is published but before stream
    /// detachment, exposing the close/admission interleaving deterministically.
    #[cfg(test)]
    pub(crate) fn hold_close_post_publish(
        &self,
        entered: Arc<tokio::sync::Barrier>,
        release: tokio::sync::oneshot::Receiver<()>,
    ) {
        *self.close_post_publish_hold.lock().unwrap() = Some((entered, release));
    }

    #[cfg(test)]
    async fn wait_close_post_publish_if_armed(&self) {
        let hold = self.close_post_publish_hold.lock().unwrap().take();
        if let Some((entered, release)) = hold {
            entered.wait().await;
            let _ = release.await;
        }
    }

    /// Observe heartbeat tick waits in tests. Each report carries how many
    /// heartbeat writes have completed, so `1` is the first post-heartbeat sleep.
    #[cfg(test)]
    pub(crate) fn heartbeat_wait_probe(&self) -> mpsc::UnboundedReceiver<u64> {
        let (tx, rx) = mpsc::unbounded_channel();
        *self.heartbeat_wait_probe.lock().unwrap() = Some(tx);
        rx
    }

    #[cfg(test)]
    fn note_heartbeat_wait(&self, heartbeats_sent: u64) {
        if let Some(tx) = self.heartbeat_wait_probe.lock().unwrap().as_ref() {
            let _ = tx.send(heartbeats_sent);
        }
    }

    /// Park the heartbeat loop once after its write completion, before it
    /// subscribes for the next close wait.
    #[cfg(test)]
    pub(crate) fn hold_heartbeat_post_write(
        &self,
        arrived: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    ) {
        *self.heartbeat_post_write_hold.lock().unwrap() = Some((arrived, release));
    }

    #[cfg(test)]
    pub(crate) fn hold_remote_fin(
        &self,
        entered: Arc<tokio::sync::Barrier>,
        release: tokio::sync::oneshot::Receiver<()>,
    ) {
        *self.remote_fin_hold.lock().unwrap() = Some((entered, release));
    }

    #[cfg(test)]
    pub(crate) fn hold_remote_fin_done(
        &self,
        entered: Arc<tokio::sync::Barrier>,
        release: tokio::sync::oneshot::Receiver<()>,
    ) {
        *self.remote_fin_done_hold.lock().unwrap() = Some((entered, release));
    }

    #[cfg(test)]
    pub(crate) fn hold_proxy_open_tail(
        &self,
        entered: Arc<tokio::sync::Barrier>,
        release: tokio::sync::oneshot::Receiver<()>,
    ) {
        *self.proxy_open_tail_hold.lock().unwrap() = Some((entered, release));
    }

    #[cfg(test)]
    pub(crate) async fn wait_proxy_open_tail_if_armed(&self) {
        let hold = self.proxy_open_tail_hold.lock().unwrap().take();
        if let Some((entered, release)) = hold {
            entered.wait().await;
            let _ = release.await;
        }
    }

    #[cfg(test)]
    pub(crate) fn frame_probe(&self) -> mpsc::UnboundedReceiver<(Command, u32, usize)> {
        let (tx, rx) = mpsc::unbounded_channel();
        *self.frame_probe.lock().unwrap() = Some(tx);
        rx
    }

    #[cfg(test)]
    fn server_park_probe(&self) -> mpsc::UnboundedReceiver<(u32, ServerParkEvent)> {
        let (tx, rx) = mpsc::unbounded_channel();
        *self.server_park_probe.lock().unwrap() = Some(tx);
        rx
    }

    #[cfg(test)]
    fn note_server_park(&self, stream_id: u32, event: ServerParkEvent) {
        if let Some(tx) = self.server_park_probe.lock().unwrap().as_ref() {
            let _ = tx.send((stream_id, event));
        }
    }

    #[cfg(test)]
    fn hold_server_park_pre_arm(
        &self,
        entered: Arc<tokio::sync::Barrier>,
        release: tokio::sync::oneshot::Receiver<()>,
    ) {
        *self.server_park_pre_arm_hold.lock().unwrap() = Some((entered, release));
    }

    #[cfg(test)]
    async fn wait_server_park_pre_arm_if_armed(&self) {
        let hold = self.server_park_pre_arm_hold.lock().unwrap().take();
        if let Some((entered, release)) = hold {
            entered.wait().await;
            let _ = release.await;
        }
    }

    #[cfg(test)]
    fn hold_server_park_pre_recheck(
        &self,
        entered: Arc<tokio::sync::Barrier>,
        release: tokio::sync::oneshot::Receiver<()>,
    ) {
        *self.server_park_pre_recheck_hold.lock().unwrap() = Some((entered, release));
    }

    #[cfg(test)]
    async fn wait_server_park_pre_recheck_if_armed(&self) {
        let hold = self.server_park_pre_recheck_hold.lock().unwrap().take();
        if let Some((entered, release)) = hold {
            entered.wait().await;
            let _ = release.await;
        }
    }

    #[cfg(test)]
    fn hold_server_park_pre_admission(
        &self,
        entered: Arc<tokio::sync::Barrier>,
        release: tokio::sync::oneshot::Receiver<()>,
    ) {
        *self.server_park_pre_admission_hold.lock().unwrap() = Some((entered, release));
    }

    #[cfg(test)]
    async fn wait_server_park_pre_admission_if_armed(&self) {
        let hold = self.server_park_pre_admission_hold.lock().unwrap().take();
        if let Some((entered, release)) = hold {
            entered.wait().await;
            let _ = release.await;
        }
    }

    #[cfg(test)]
    fn server_park_waiter_armed(&self) -> bool {
        self.pending_in.waiter_armed()
    }

    #[cfg(test)]
    pub(crate) fn hold_post_fin_write(
        &self,
        entered: Arc<tokio::sync::Barrier>,
        release: tokio::sync::oneshot::Receiver<()>,
    ) {
        *self.post_fin_write_hold.lock().unwrap() = Some((entered, release));
    }

    /// Wait until [`is_closed`](Self::is_closed) is true. Used by pooled
    /// checkout waiters.
    pub async fn wait_closed(&self) {
        let notified = self.close_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.is_closed() {
            return;
        }
        notified.await;
    }

    /// Install a one-shot owner-end callback while holding the stream map
    /// lock. `confirm` runs under that lock (lock order: owner → pool).
    /// Returns `Err(callback)` if the owner is already gone or `confirm`
    /// fails — the caller must then treat open as failed.
    #[cfg(test)]
    pub(crate) async fn try_install_owner_end(
        &self,
        stream: &Arc<Stream>,
        callback: OwnerEndCallback,
        confirm: impl FnOnce() -> bool,
    ) -> std::result::Result<(), OwnerEndCallback> {
        let streams = self.streams.write().await;
        let live = streams
            .get(&stream.id())
            .is_some_and(|cur| Arc::ptr_eq(cur, stream));
        if !live || !confirm() {
            return Err(callback);
        }
        stream.set_owner_end(callback);
        Ok(())
    }

    /// Whether the session currently carries any open streams.
    pub async fn has_active_streams(&self) -> bool {
        !self.streams.read().await.is_empty()
    }

    /// `(current bytes, current items, high-water bytes, high-water items)`
    /// for client demux payloads, updated synchronously at slot transitions.
    #[doc(hidden)]
    pub fn client_demux_snapshot(&self) -> (usize, usize, usize, usize) {
        self.client_demux
            .as_ref()
            .map_or((0, 0, 0, 0), |meter| meter.snapshot())
    }

    /// Close the session.
    ///
    /// Publishing cancellation and completing teardown are separate. A
    /// cancelled stage owner leaves only the uncommitted stage to its successor.
    pub async fn close(&self) -> Result<()> {
        if CloseDispatch::contains(self) {
            return if *self.close_phase.lock().unwrap() == ClosePhase::Done {
                Ok(())
            } else {
                Err(AnyTlsError::SessionClosed)
            };
        }
        #[cfg(test)]
        {
            let hold = self.close_hold.lock().unwrap().take();
            if let Some((entered, release)) = hold {
                entered.wait().await;
                let _ = release.await;
            }
        }
        self.initiate_close();
        #[cfg(test)]
        self.wait_close_post_publish_if_armed().await;
        loop {
            let phase = {
                let progress = self.close_progress.notified();
                tokio::pin!(progress);
                progress.as_mut().enable();
                let current = {
                    let mut phase = self.close_phase.lock().unwrap();
                    let current = *phase;
                    match current {
                        ClosePhase::NeedDetach => *phase = ClosePhase::Detaching,
                        ClosePhase::NeedIo => *phase = ClosePhase::DoingIo,
                        _ => {}
                    }
                    current
                };
                match current {
                    ClosePhase::Detaching | ClosePhase::Dispatching | ClosePhase::DoingIo => {
                        progress.await;
                        continue;
                    }
                    _ => current,
                }
            };
            match phase {
                ClosePhase::NeedDetach => self.detach_for_close().await,
                ClosePhase::NeedIo => {
                    self.shutdown_for_close().await;
                    return Ok(());
                }
                ClosePhase::Done => return Ok(()),
                _ => unreachable!("close already waited on the in-flight stage"),
            }
        }
    }

    async fn detach_for_close(&self) {
        let mut claim = CloseClaim {
            session: self,
            fallback: Some(ClosePhase::NeedDetach),
        };
        let mut streams = self.streams.write().await;
        let mut receive_map = self.stream_receive_tx.write().await;
        let accept = self
            .on_new_stream
            .as_ref()
            .and_then(|sink| sink.lock().unwrap().take());
        let mut removed = Vec::with_capacity(streams.len());
        for (stream_id, stream) in streams.drain() {
            removed.push(EvictedStream::prepare(
                stream,
                receive_map.remove(&stream_id),
                AnyTlsError::SessionClosed,
                false,
            ));
        }
        let orphaned = std::mem::take(&mut *receive_map);
        *self.close_phase.lock().unwrap() = ClosePhase::Dispatching;
        claim.fallback = Some(ClosePhase::NeedIo);
        {
            let _dispatch = CloseDispatch::enter(self);
            drop(receive_map);
            drop(streams);
            drop(accept);
            let mut owner_ends = Vec::new();
            for stream in removed {
                let close = stream.dispatch(AnyTlsError::SessionClosed, true);
                if let Some(callback) = close.owner_end {
                    owner_ends.push((callback, OwnerEnd::Discard));
                }
            }
            drop(orphaned);
            fire_owner_ends(owner_ends);
        }
        claim.finish(ClosePhase::NeedIo);
    }

    async fn shutdown_for_close(&self) {
        let claim = CloseClaim {
            session: self,
            fallback: Some(ClosePhase::NeedIo),
        };
        {
            let mut writer = self.writer.lock().await;
            match time::timeout(Duration::from_secs(1), writer.shutdown()).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::debug!(
                        session_id = self.id,
                        "[Session] Writer shutdown failed during close: {}",
                        e
                    );
                }
                Err(_) => {
                    tracing::debug!(
                        session_id = self.id,
                        "[Session] Writer shutdown timed out during close"
                    );
                }
            }
        }

        self.teardown_done
            .store(true, std::sync::atomic::Ordering::Release);
        claim.finish(ClosePhase::Done);
    }

    /// Start the receive loop (should be run in a tokio task).
    ///
    /// Callers must wrap the future in `.instrument(span)` — holding an
    /// `Entered` guard across `.await` leaks this span onto whatever task the
    /// worker thread polls while this loop is parked.
    pub async fn recv_loop(&self) -> Result<()> {
        let session_id = self.id();
        tracing::debug!(
            session_id = session_id,
            is_client = self.is_client,
            "[Session] recv_loop started"
        );
        let mut codec = FrameCodec;
        let mut buffer = BytesMut::with_capacity(RECV_BUF_CHUNK);
        let mut spare_slabs: Vec<BytesMut> = Vec::new();
        let mut spare_sleep: Option<std::pin::Pin<Box<time::Sleep>>> = None;
        let mut recv_active = false;
        let mut client_deliveries = VecDeque::new();
        let mut pending_spawns: Vec<PendingInboundSpawn> = Vec::new();
        let mut iteration = 0u64;
        let mut total_bytes_in: usize = 0;

        // The reader mutex exists for the loop's exclusive `&mut` read
        // access, but nothing else ever locks it — one acquire for the
        // loop's lifetime instead of a lock/unlock pair per read.
        let mut reader = self.reader.lock().await;

        loop {
            iteration += 1;
            // Subscribe BEFORE checking the flag: `notify_waiters`
            // retains no state, so a notify landing between a bare flag
            // check and a fresh `notified()` would be lost forever.
            let closed = self.close_notify.notified();
            tokio::pin!(closed);
            closed.as_mut().enable();
            if self.is_closed() {
                tracing::debug!(
                    session_id = session_id,
                    "[Session] recv_loop: Session closed (iteration {})",
                    iteration
                );
                break;
            }

            self.wait_client_delivery_window(&mut client_deliveries)
                .await?;

            prepare_recv_buffer(&mut buffer, &mut spare_slabs);

            if !spare_slabs.is_empty()
                && spare_sleep.is_none()
                && self
                    .time_driver_proven
                    .load(std::sync::atomic::Ordering::Acquire)
            {
                spare_sleep = Some(Box::pin(time::sleep(POOL_RETENTION_COOLDOWN)));
                recv_active = false;
            }

            // Race the read against session closure: a writer-side fatal
            // (backpressure, control-write deadline) must not leave the
            // read half parked on a peer that never speaks again.
            // `read_buf` is biased ahead of `spare_sleep` so ready bulk reads
            // never poll the idle-trim timer.
            let n = match tokio::select! {
                biased;
                _ = &mut closed => None,
                n = reader.read_buf(&mut buffer) => Some(n),
                _ = async {
                    if let Some(sleep) = spare_sleep.as_mut() {
                        sleep.as_mut().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    if recv_active {
                        recv_active = false;
                        if let Some(sleep) = spare_sleep.as_mut() {
                            sleep
                                .as_mut()
                                .reset(Instant::now() + POOL_RETENTION_COOLDOWN);
                        }
                    } else {
                        spare_slabs.clear();
                        spare_slabs.shrink_to_fit();
                        spare_sleep = None;
                    }
                    continue;
                }
            } {
                Some(Ok(n)) => n,
                None => {
                    tracing::debug!(
                        session_id = session_id,
                        "[Session] recv_loop: Session closed while read pending (iteration {})",
                        iteration
                    );
                    if !client_deliveries.is_empty() {
                        return Err(AnyTlsError::SessionClosed);
                    }
                    break;
                }
                Some(Err(e)) => {
                    self.drain_client_deliveries(&mut client_deliveries).await?;
                    if is_tls_eof(&e) {
                        tracing::debug!(
                            session_id = session_id,
                            "[Session] recv_loop: Connection closed by peer (no close_notify) (iteration {})",
                            iteration
                        );
                        let _ = self.close().await;
                        break;
                    }
                    // Ordered behind every payload already decoded from the transport;
                    // the spawned recv_loop task logs the returned error once.
                    if let Err(close_err) = self.close().await {
                        tracing::warn!(
                            session_id = session_id,
                            "[Session] Failed to close session after IO error: {}",
                            close_err
                        );
                    }
                    return Err(AnyTlsError::Io(e));
                }
            };

            if n == 0 {
                self.drain_client_deliveries(&mut client_deliveries).await?;
                tracing::debug!(
                    session_id = session_id,
                    "[Session] recv_loop: Connection closed (read 0 bytes, iteration {})",
                    iteration
                );
                let _ = self.close().await;
                break;
            }
            recv_active = true;

            tracing::trace!(
                session_id = session_id,
                "[Session] recv_loop: Read {} bytes, buffer size={} (iteration {})",
                n,
                buffer.len(),
                iteration
            );

            total_bytes_in += n;

            // Decode frames — `handle_frame` traces each frame's
            // cmd/stream_id/len, so no per-frame trace here. Defer direct
            // handler spawns until this read batch finishes decoding so any
            // `[SYN, addr]` coalesced into one TLS record is already queued in
            // `StreamReader` before the handler starts.
            let mut frame_count = 0u32;
            let mut decode_err = None;
            loop {
                if let Err(e) = self
                    .wait_client_delivery_window(&mut client_deliveries)
                    .await
                {
                    decode_err = Some(e);
                    break;
                }
                let frame = match codec.decode(&mut buffer) {
                    Ok(Some(frame)) => frame,
                    Ok(None) => break,
                    Err(e) => {
                        decode_err = Some(e.into());
                        break;
                    }
                };
                frame_count += 1;
                if frame.cmd != Command::Push
                    && let Err(e) = self.drain_client_deliveries(&mut client_deliveries).await
                {
                    decode_err = Some(e);
                    break;
                }
                match self
                    .handle_frame_inner(frame, Some(&mut pending_spawns))
                    .await
                {
                    Ok(Some(delivery)) => client_deliveries.push_back(delivery),
                    Ok(None) => {}
                    Err(e) => {
                        decode_err = Some(e);
                        break;
                    }
                }
            }
            if let Some(e) = decode_err {
                pending_spawns.clear();
                return Err(e);
            }
            self.flush_pending_spawns(&mut pending_spawns);
            if frame_count == 0 && n > 0 {
                tracing::trace!(
                    session_id = session_id,
                    "[Session] recv_loop: No frames decoded from {} bytes read (iteration {}, buffer size={})",
                    n,
                    iteration,
                    buffer.len()
                );
            }
        }

        tracing::debug!(
            session_id = session_id,
            "[Session] recv_loop: Exiting after {} iterations",
            iteration
        );
        tracing::debug!(
            session_id = session_id,
            bytes_in = total_bytes_in as u64,
            iterations = iteration,
            "[Session] recv_loop completed"
        );
        Span::current().record("bytes_in", total_bytes_in as u64);
        Span::current().record("iterations", iteration);
        Ok(())
    }

    /// Try to charge and enqueue one server-side PSH while the caller
    /// holds the receive-map guard. The guard is what makes the identity
    /// check, limit check, charge, and enqueue one admission decision;
    /// capacity can only increase underneath it because consumers never
    /// take this lock.
    fn try_enqueue_server_push(
        &self,
        receive_map: &HashMap<u32, StreamRx>,
        frame: Frame,
        generation: Option<&Arc<PendingBudget>>,
        recheck: bool,
    ) -> ServerPushTry {
        let session_id = self.id();
        let stream_id = frame.stream_id;
        let len = frame.data.len();
        let absent = if generation.is_some() {
            ServerPushTry::Retired
        } else {
            ServerPushTry::Ignored
        };
        let Some(rx) = receive_map.get(&stream_id) else {
            if generation.is_none() {
                tracing::trace!(
                    session_id = session_id,
                    "[Session] handle_frame: No receiver found for stream {} (available streams: {:?})",
                    stream_id,
                    receive_map.keys().collect::<Vec<_>>()
                );
            }
            return absent;
        };
        let StreamRxKind::Server { tx, budget } = &rx.kind else {
            tracing::error!(
                session_id = session_id,
                "[Session] server receive-entry kind mismatch for stream {}",
                stream_id
            );
            return absent;
        };
        if generation.is_some_and(|expected| !Arc::ptr_eq(expected, budget)) {
            return ServerPushTry::Retired;
        }

        // Only recv_loop mutates the counters upward, so check-then-add
        // cannot over-admit; consumers can only return credit. A parked
        // recheck reads the session word with acquire ordering so the
        // release RMW that woke it also publishes the stream/frame credit
        // returned before it. The initial fast path keeps its historical
        // relaxed loads: it adds no synchronization to the normal regime.
        let session_ordering = if recheck {
            std::sync::atomic::Ordering::Acquire
        } else {
            std::sync::atomic::Ordering::Relaxed
        };
        let pending_stream = budget.stream.load(std::sync::atomic::Ordering::Relaxed) + len;
        let pending_frames = budget.frames.load(std::sync::atomic::Ordering::Relaxed) + 1;
        let pending_session = self.pending_in.bytes(session_ordering) + len;
        if pending_stream > MAX_STREAM_PENDING
            || pending_frames > MAX_STREAM_PENDING_FRAMES
            || pending_session > MAX_SESSION_PENDING
        {
            return ServerPushTry::Blocked {
                frame,
                budget: Arc::clone(budget),
            };
        }

        budget
            .stream
            .fetch_add(len, std::sync::atomic::Ordering::Relaxed);
        budget
            .frames
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.pending_in.charge(len);
        if let Err(e) = tx.send(PendingBytes {
            bytes: frame.data,
            budget: Some(Arc::clone(budget)),
        }) {
            tracing::error!(
                session_id = session_id,
                "[Session] handle_frame: Failed to send {} bytes to stream {} via channel: {}",
                e.0.len(),
                stream_id,
                e
            );
        }
        ServerPushTry::Enqueued
    }

    /// Hold one decoded PSH outside every queue until it fits exactly or
    /// its generation retires. `recv_loop` awaits this function, so no
    /// later frame — data or control — is decoded while it is parked.
    /// The wait carries only the frame and its budget token: the sender
    /// and receive entry are looked up again after every wake, which is
    /// what prevents delivery into a recycled SID.
    async fn park_server_push(&self, frame: Frame, budget: Arc<PendingBudget>) -> Result<()> {
        let stream_id = frame.stream_id;
        let len = frame.data.len();
        #[cfg(test)]
        self.wait_server_park_pre_arm_if_armed().await;
        let _waiter = ServerParkedWaiter::arm(Arc::clone(&self.pending_in));
        tracing::trace!(
            session_id = self.id(),
            "[Session] stream {} parked a {} B PSH at the receive limit",
            stream_id,
            len
        );

        let mut frame = frame;
        #[cfg(test)]
        let mut reported_parked = false;
        loop {
            // Arm the notification before the map/budget recheck. A
            // release after this point either notifies the enabled waiter
            // or leaves its one-shot permit; a release before arming was
            // already ordered into the arm's acquire and is visible to
            // this recheck. The notification itself is never a reservation.
            let notified = self.pending_in.capacity.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            #[cfg(test)]
            self.wait_server_park_pre_recheck_if_armed().await;
            let receive_map = self.stream_receive_tx.read().await;
            #[cfg(test)]
            self.wait_server_park_pre_admission_if_armed().await;
            // Close publication is deliberately outside the receive-map lock,
            // so a still-registered entry cannot by itself order this retry
            // against close. Make the retry's admission decision here, before
            // any charge/send: a true load means close won and the parked
            // payload must be discarded; a false load linearizes this admission
            // before any close publication racing it. This acquire pair costs
            // only the already-parked slow path — first-admission fast path is
            // unchanged.
            if self.is_closed() {
                drop(receive_map);
                #[cfg(test)]
                self.note_server_park(stream_id, ServerParkEvent::Closed);
                return Err(AnyTlsError::SessionClosed);
            }
            let attempt = self.try_enqueue_server_push(&receive_map, frame, Some(&budget), true);
            drop(receive_map);
            match attempt {
                ServerPushTry::Enqueued => {
                    #[cfg(test)]
                    self.note_server_park(stream_id, ServerParkEvent::Enqueued);
                    return Ok(());
                }
                ServerPushTry::Ignored | ServerPushTry::Retired => {
                    #[cfg(test)]
                    self.note_server_park(stream_id, ServerParkEvent::Discarded);
                    tracing::trace!(
                        session_id = self.id(),
                        "[Session] discarded parked PSH for retired stream {}",
                        stream_id
                    );
                    return Ok(());
                }
                ServerPushTry::Blocked {
                    frame: returned, ..
                } => {
                    frame = returned;
                }
            }

            #[cfg(test)]
            if !reported_parked {
                self.note_server_park(stream_id, ServerParkEvent::Parked);
                reported_parked = true;
            }
            let wait_closed = self.wait_closed();
            tokio::pin!(wait_closed);
            tokio::select! {
                biased;
                _ = &mut wait_closed => {
                    #[cfg(test)]
                    self.note_server_park(stream_id, ServerParkEvent::Closed);
                    return Err(AnyTlsError::SessionClosed);
                }
                _ = &mut notified => {}
            }
        }
    }

    fn flush_pending_spawns(&self, pending_spawns: &mut Vec<PendingInboundSpawn>) {
        if pending_spawns.is_empty() {
            return;
        }
        if self.is_closed() {
            pending_spawns.clear();
            return;
        }
        for (spawn, stream, permit) in pending_spawns.drain(..) {
            spawn(stream, permit);
        }
    }

    /// Server-side inbound PSH admission — admit immediately in the
    /// normal regime, otherwise park the first inadmissible frame rather
    /// than evicting its stream or closing the session.
    async fn handle_server_push(
        &self,
        frame: Frame,
        pending_spawns: Option<&mut Vec<PendingInboundSpawn>>,
    ) -> Result<()> {
        let receive_map = self.stream_receive_tx.read().await;
        let attempt = self.try_enqueue_server_push(&receive_map, frame, None, false);
        drop(receive_map);
        match attempt {
            ServerPushTry::Enqueued | ServerPushTry::Ignored | ServerPushTry::Retired => Ok(()),
            ServerPushTry::Blocked { frame, budget } => {
                // Flush deferred spawns before parking so newly accepted
                // streams in the current read batch can drain their buffers.
                if let Some(batch) = pending_spawns {
                    self.flush_pending_spawns(batch);
                }
                self.park_server_push(frame, budget).await
            }
        }
    }

    /// Client four-frame rendezvous: decoded PSH frames enter their stream
    /// queue immediately; `recv_loop` admits at most four unresolved frames
    /// per session and waits for the oldest before another decode/read.
    ///
    /// A pre-SYNACK payload is data, not proof that a real ACK arrived.
    /// Bare-open callers waiting for establishment must keep consuming any
    /// frames ahead of that ACK; v1 peers may never send one at all.
    async fn handle_client_push(&self, frame: Frame) -> Result<Option<ClientDeliveryGuard>> {
        let session_id = self.id();
        let stream_id = frame.stream_id;
        let len = frame.data.len();
        let delivery = if let Ok(receive_map) = self.stream_receive_tx.try_read() {
            let Some(rx) = receive_map.get(&stream_id) else {
                tracing::trace!(
                    session_id = session_id,
                    "[Session] handle_frame: No receiver found for stream {} (available streams: {:?})",
                    stream_id,
                    receive_map.keys().collect::<Vec<_>>()
                );
                return Ok(None);
            };
            let StreamRxKind::Client { tx, slot } = &rx.kind else {
                tracing::error!(
                    session_id = session_id,
                    "[Session] client receive-entry kind mismatch for stream {}",
                    stream_id
                );
                return Ok(None);
            };
            let (tx, slot) = (tx.clone(), Arc::clone(slot));
            drop(receive_map);
            slot.offer_and_mark(frame.data, &tx)
        } else {
            let meter = self
                .client_demux
                .as_ref()
                .expect("server sessions do not allocate a client demux meter");
            let mut charge = ClientDemuxCharge::new(meter, len);
            let receive_map = self.stream_receive_tx.read().await;
            let Some(rx) = receive_map.get(&stream_id) else {
                tracing::trace!(
                    session_id = session_id,
                    "[Session] handle_frame: No receiver found for stream {} (available streams: {:?})",
                    stream_id,
                    receive_map.keys().collect::<Vec<_>>()
                );
                return Ok(None);
            };
            let StreamRxKind::Client { tx, slot } = &rx.kind else {
                tracing::error!(
                    session_id = session_id,
                    "[Session] client receive-entry kind mismatch for stream {}",
                    stream_id
                );
                return Ok(None);
            };
            let (tx, slot) = (tx.clone(), Arc::clone(slot));
            drop(receive_map);
            slot.offer_and_mark_charged(frame.data, &tx, &mut charge)
        };

        if delivery.is_none() {
            tracing::trace!(
                session_id = session_id,
                stream_id,
                bytes = len,
                "[Session] client PSH discarded before delivery"
            );
        }
        Ok(delivery)
    }

    /// Wait for the oldest outstanding client delivery whenever the
    /// four-frame session window is full. Guards stay in wire order even
    /// across bare streams, preserving strict session frame ordering.
    async fn wait_client_delivery_window(
        &self,
        deliveries: &mut VecDeque<ClientDeliveryGuard>,
    ) -> Result<()> {
        while deliveries.len() >= CLIENT_RECV_WINDOW_FRAMES {
            self.wait_oldest_client_delivery(deliveries).await?;
        }
        Ok(())
    }

    /// Non-PSH frames and transport EOF are ordered behind every payload
    /// already admitted from the wire, even though one PSH lookahead is
    /// allowed. Drain the window completely before handling either.
    async fn drain_client_deliveries(
        &self,
        deliveries: &mut VecDeque<ClientDeliveryGuard>,
    ) -> Result<()> {
        while !deliveries.is_empty() {
            self.wait_oldest_client_delivery(deliveries).await?;
        }
        Ok(())
    }

    async fn wait_oldest_client_delivery(
        &self,
        deliveries: &mut VecDeque<ClientDeliveryGuard>,
    ) -> Result<()> {
        let Some(mut delivery) = deliveries.pop_front() else {
            return Ok(());
        };
        let wait_closed = self.wait_closed();
        tokio::pin!(wait_closed);
        let outcome = tokio::select! {
            _ = &mut wait_closed => None,
            outcome = delivery.wait() => Some(outcome),
        };
        let Some(outcome) = outcome else {
            drop(delivery);
            return Err(AnyTlsError::SessionClosed);
        };
        delivery.disarm();
        tracing::trace!(?outcome, "[Session] client delivery window advanced");
        if self.is_closed() {
            return Err(AnyTlsError::SessionClosed);
        }
        Ok(())
    }

    // (meow-rs issue #1226)
    fn log_unmatched_synack(&self, session_id: u64, stream_id: u32) {
        let next_id = self.stream_id.load(std::sync::atomic::Ordering::Acquire);
        if (1..next_id).contains(&stream_id) {
            tracing::debug!(
                session_id = session_id,
                "[Session] Received late SYNACK for closed stream {}",
                stream_id
            );
        } else {
            tracing::warn!(
                session_id = session_id,
                "[Session] Received SYNACK for unknown stream {}",
                stream_id
            );
        }
    }

    /// Handle an incoming frame from connection
    #[cfg(test)]
    async fn handle_frame(&self, frame: Frame) -> Result<Option<ClientDeliveryGuard>> {
        self.handle_frame_inner(frame, None).await
    }

    async fn handle_frame_inner(
        &self,
        frame: Frame,
        pending_spawns: Option<&mut Vec<PendingInboundSpawn>>,
    ) -> Result<Option<ClientDeliveryGuard>> {
        let session_id = self.id();
        #[cfg(test)]
        if let Some(tx) = self.frame_probe.lock().unwrap().as_ref() {
            let _ = tx.send((frame.cmd, frame.stream_id, frame.data.len()));
        }
        tracing::trace!(
            session_id = session_id,
            "[Session] handle_frame: Processing frame cmd={:?}, stream_id={}, data_len={}",
            frame.cmd,
            frame.stream_id,
            frame.data.len()
        );
        match frame.cmd {
            Command::Push => {
                // An empty PSH carries nothing — upstream skips it by
                // `hdr.Length() > 0` before the stream lookup. Enqueueing
                // it would both bypass the byte budget (0 bytes) and
                // surface a spurious 0-length read == EOF downstream.
                if frame.data.is_empty() {
                    return Ok(None);
                }
                if self.is_client {
                    return self.handle_client_push(frame).await;
                }
                self.handle_server_push(frame, pending_spawns).await?;
            }
            Command::Syn => {
                // Stream open (server side)
                if !self.is_client {
                    let stream_id = frame.stream_id;
                    // A SYN with payload is malformed — the command never
                    // carries data upstream.
                    if !frame.data.is_empty() {
                        return Err(AnyTlsError::Protocol("SYN with payload".into()));
                    }
                    tracing::debug!(
                        session_id = session_id,
                        "[Session] Received SYN for stream {} (server side)",
                        stream_id
                    );

                    // A SYN ahead of the client's Settings is a protocol
                    // violation, not a routeable stream: Alert like
                    // upstream `die` then close the session.
                    if !self
                        .client_settings_received
                        .load(std::sync::atomic::Ordering::Relaxed)
                    {
                        tracing::warn!(
                            session_id = session_id,
                            "[Session] SYN for stream {} before client Settings",
                            stream_id
                        );
                        // Upstream `die("client did not send its
                        // settings")` — the exact Alert text a peer
                        // surfaces to its operator.
                        let alert = Frame::with_data(
                            Command::Alert,
                            0,
                            Bytes::from_static(b"client did not send its settings"),
                        );
                        let _ = self.write_control_frame(alert).await;
                        let _ = self.close().await;
                        return Err(AnyTlsError::Protocol(
                            "client did not send its settings".into(),
                        ));
                    }

                    if stream_id == 0 {
                        tracing::warn!(
                            session_id = session_id,
                            "[Session] rejecting SYN with reserved stream_id 0"
                        );
                        return Ok(None);
                    }
                    let (receive_tx, receive_rx) = mpsc::unbounded_channel();
                    let budget = Arc::new(PendingBudget {
                        stream: std::sync::atomic::AtomicUsize::new(0),
                        frames: std::sync::atomic::AtomicUsize::new(0),
                        session: Arc::clone(&self.pending_in),
                    });

                    let reader = crate::session::StreamReader::new(stream_id, receive_rx);

                    let stream = Arc::new(Stream::new_without_synack(
                        stream_id,
                        reader,
                        self.stream_data_tx.clone(),
                    ));
                    // Bind BEFORE registration so the instance identity is
                    // live for every FIN it may later emit.
                    stream.bind_self();

                    // Acquire both locks before mutating either map, in
                    // close()'s order — and recheck `is_closed` inside so a
                    // concurrent close() can't leave a registered stream
                    // behind on a dead session (issue #621 review).
                    {
                        let mut streams = self.streams.write().await;
                        let mut receive_map = self.stream_receive_tx.write().await;
                        if self.is_closed() {
                            return Ok(None);
                        }
                        // A duplicate SID on a LIVE stream is ignored
                        // upstream (`streams.LoadOrStore` keeps the
                        // existing instance) — it must not recreate the
                        // stream, overwrite the map, or kill the session.
                        if streams.contains_key(&stream_id) {
                            tracing::warn!(
                                session_id = session_id,
                                "[Session] duplicate SYN for live stream {} — ignored",
                                stream_id
                            );
                            return Ok(None);
                        }
                        // Stream-count bound: a SYN flood must not grow
                        // the maps without limit. Refuse ONLY this stream
                        // — a FIN is the close primitive both versions
                        // share (upstream `stream.Close()` on refusal);
                        // no SynAck, which a v2 peer would misread as the
                        // stream being accepted.
                        if streams.len() >= MAX_STREAMS_PER_SESSION {
                            drop(receive_map);
                            drop(streams);
                            tracing::warn!(
                                session_id = session_id,
                                "[Session] refusing stream {} — {} stream limit",
                                stream_id,
                                MAX_STREAMS_PER_SESSION
                            );
                            self.write_control_frame(Frame::control(Command::Fin, stream_id))
                                .await?;
                            return Ok(None);
                        }
                        receive_map.insert(
                            stream_id,
                            StreamRx {
                                kind: StreamRxKind::Server {
                                    tx: receive_tx,
                                    budget,
                                },
                            },
                        );
                        streams.insert(stream_id, stream.clone());
                    }

                    tracing::trace!(
                        session_id = session_id,
                        "[Session] Stream {} stored and ready for callback",
                        stream_id
                    );

                    // Notify callback if set — bounded admission:
                    // a saturated listener must refuse the stream
                    // (FIN + drop), never let inbound SYNs pile up while
                    // handlers stall.
                    enum AdmitOutcome {
                        Accepted,
                        SpawnNow(InboundSpawner, tokio::sync::OwnedSemaphorePermit),
                        Refused,
                    }
                    let outcome = if let Some(sink_lock) = &self.on_new_stream {
                        let guard = sink_lock.lock().unwrap();
                        match guard.as_ref() {
                            Some(NewStreamSink::Channel(tx)) => {
                                if tx.try_send(stream.clone()).is_ok() {
                                    AdmitOutcome::Accepted
                                } else {
                                    AdmitOutcome::Refused
                                }
                            }
                            Some(NewStreamSink::Spawner { slots, spawn }) => {
                                match Arc::clone(slots).try_acquire_owned() {
                                    Ok(permit) => {
                                        if let Some(batch) = pending_spawns {
                                            batch.push((
                                                Arc::clone(spawn),
                                                Arc::clone(&stream),
                                                permit,
                                            ));
                                            AdmitOutcome::Accepted
                                        } else {
                                            AdmitOutcome::SpawnNow(Arc::clone(spawn), permit)
                                        }
                                    }
                                    Err(_) => AdmitOutcome::Refused,
                                }
                            }
                            None => AdmitOutcome::Refused,
                        }
                    } else {
                        AdmitOutcome::Refused
                    };
                    match outcome {
                        AdmitOutcome::Accepted => {}
                        AdmitOutcome::SpawnNow(spawn, permit) => {
                            spawn(Arc::clone(&stream), permit);
                        }
                        AdmitOutcome::Refused => {
                            tracing::warn!(
                                session_id = session_id,
                                "[Session] stream {} admission saturated — refusing",
                                stream_id
                            );
                            let owner = stream.owner();
                            let res = self
                                .write_control_frame_owned(
                                    Frame::control(Command::Fin, stream_id),
                                    owner,
                                )
                                .await;
                            self.evict_stream_if_same(
                                stream_id,
                                &stream,
                                AnyTlsError::StreamClosed,
                            )
                            .await;
                            res?;
                        }
                    }
                } else {
                    tracing::warn!(
                        session_id = session_id,
                        "[Session] Received SYN on client side (unexpected)"
                    );
                }
            }
            Command::SynAck => {
                // Server acknowledges stream open (client side)
                if self.is_client {
                    // Any SynAck proves the peer's control plane is alive —
                    // disarm the session watchdog `open_stream` armed
                    // (upstream disarms on frame receipt, before the stream
                    // lookup, so an unknown-sid SynAck still counts).
                    self.syn_watchdog.disarm();
                    tracing::debug!(
                        session_id = session_id,
                        "[Session] Received SYNACK for stream {}",
                        frame.stream_id
                    );

                    // If data is present it's an error message — the peer
                    // refused the stream. Evict + close + notify like the
                    // Fin arm: an `open_stream` caller that already dropped
                    // `synack_rx` would otherwise leak the map entries
                    // forever and the peer never sees a Fin (issue #543
                    // review; upstream's closeWithError deletes the stream
                    // inline too).
                    if !frame.data.is_empty() {
                        let error_msg = String::from_utf8_lossy(&frame.data).to_string();
                        tracing::error!(
                            session_id = session_id,
                            "[Session] Stream {} error from server: {}",
                            frame.stream_id,
                            error_msg
                        );
                        // Acquire both locks before mutating either map —
                        // the same order `open_stream`/`close` use — so no
                        // observer can see the stream evicted from one map
                        // but present in the other (issue #621 review).
                        let (evicted, orphan) = {
                            let mut streams = self.streams.write().await;
                            let mut receive_map = self.stream_receive_tx.write().await;
                            let receiver = receive_map.remove(&frame.stream_id);
                            match streams.remove(&frame.stream_id) {
                                Some(stream) => (
                                    Some(EvictedStream::prepare(
                                        stream,
                                        receiver,
                                        AnyTlsError::StreamClosed,
                                        false,
                                    )),
                                    None,
                                ),
                                None => (None, receiver),
                            }
                        };
                        if let Some(evicted) = evicted {
                            let error =
                                AnyTlsError::Protocol(format!("Server error: {}", error_msg));
                            let close = evicted.dispatch(error, false);
                            if let Some(callback) = close.owner_end {
                                callback(OwnerEnd::Discard);
                            }
                        } else {
                            drop(orphan);
                            self.log_unmatched_synack(session_id, frame.stream_id);
                        }
                    } else {
                        let stream = self.streams.read().await.get(&frame.stream_id).cloned();
                        if let Some(stream) = stream {
                            tracing::debug!(
                                session_id = session_id,
                                "[Session] Stream {} SYNACK received (success) - stream is ready",
                                frame.stream_id
                            );
                            // Cancellation publication and this one-shot send
                            // use the same gate, so a success observed after
                            // `is_closed` cannot have overtaken the close.
                            let completion = {
                                let _gate = self.close_publish_gate.lock().unwrap();
                                let result = if self.is_closed() {
                                    Err(AnyTlsError::SessionClosed)
                                } else {
                                    Ok(())
                                };
                                stream.take_synack_sender().map(|tx| (tx, result))
                            };
                            // `send` synchronously runs the receiver's waker;
                            // it must stay outside the non-reentrant gate.
                            if let Some((tx, result)) = completion {
                                let _ = tx.send(result);
                            }
                        } else {
                            self.log_unmatched_synack(session_id, frame.stream_id);
                        }
                    }
                } else {
                    tracing::warn!(
                        session_id = session_id,
                        "[Session] Received SYNACK on server side (unexpected)"
                    );
                }
            }
            Command::Fin => {
                // Stream close
                tracing::debug!(
                    session_id = session_id,
                    "[Session] FIN received for stream {}, closing",
                    frame.stream_id
                );
                // A FIN with payload is malformed — the command never
                // carries data upstream.
                if !frame.data.is_empty() {
                    return Err(AnyTlsError::Protocol("FIN with payload".into()));
                }
                // Both locks before either mutation — same order as
                // `open_stream`/`close` — so the two-map eviction is atomic
                // to observers (issue #621 review). Terminate the write side
                // before dropping the receive sender: dropping that sender is
                // what publishes EOF; neither EOF nor map absence should
                // expose an owner that can still enqueue writes or a FIN.
                let (evicted, orphan) = {
                    let mut streams = self.streams.write().await;
                    let mut receive_map = self.stream_receive_tx.write().await;
                    let receiver = receive_map.remove(&frame.stream_id);
                    match streams.remove(&frame.stream_id) {
                        Some(stream) => (
                            Some(EvictedStream::prepare(
                                stream,
                                receiver,
                                AnyTlsError::StreamClosed,
                                true,
                            )),
                            None,
                        ),
                        None => (None, receiver),
                    }
                };
                #[cfg(test)]
                {
                    let hold = self.remote_fin_hold.lock().unwrap().take();
                    if let Some((entered, release)) = hold {
                        entered.wait().await;
                        let _ = release.await;
                    }
                }
                drop(orphan);
                // A FIN can arrive before the SynAck — the peer refusing
                // the stream instead of SynAck-erroring it. Mark the
                // stream closed locally (no Fin reply — upstream
                // `closeLocally`) so a retained `Arc<Stream>` cannot
                // `send_data` for a dead stream, and wake the pending
                // synack-waiter: without it the client keeps `Arc<Stream>`
                // so `synack_tx` stays alive and `synack_rx` pends until
                // the internal bound instead of failing the dial
                // immediately (issue #543). `notify_synack` no-ops once
                // the SynAck landed.
                if let Some(evicted) = evicted {
                    let close = evicted.dispatch(AnyTlsError::StreamClosed, false);
                    if let Some(callback) = close.owner_end {
                        if let Some(commit) = close.local_fin {
                            // A crossing FIN does not prove the already queued
                            // local FIN failed or committed. Its frame token
                            // publishes that wire outcome exactly once; settle
                            // this lease from that outcome rather than from
                            // which eviction happened to run first.
                            if let Some(committed) = commit.result() {
                                callback(if committed {
                                    OwnerEnd::LocalFinCommitted
                                } else {
                                    OwnerEnd::Discard
                                });
                            } else {
                                tokio::spawn(async move {
                                    let committed = commit.wait().await;
                                    callback(if committed {
                                        OwnerEnd::LocalFinCommitted
                                    } else {
                                        OwnerEnd::Discard
                                    });
                                });
                            }
                        } else {
                            callback(OwnerEnd::RemoteFin);
                        }
                    }
                }
                #[cfg(test)]
                {
                    let hold = self.remote_fin_done_hold.lock().unwrap().take();
                    if let Some((entered, release)) = hold {
                        entered.wait().await;
                        let _ = release.await;
                    }
                }
            }
            Command::Settings => {
                // Client settings (server side). Only a non-empty parsed map
                // arms SYN admission.
                if self.is_client || frame.data.is_empty() {
                    return Ok(None);
                }
                {
                    let settings = StringMap::from_bytes(&frame.data);
                    if settings.is_empty() {
                        return Ok(None);
                    }
                    self.client_settings_received
                        .store(true, std::sync::atomic::Ordering::Relaxed);

                    // Send at most one UpdatePaddingScheme per session to prevent amplification.
                    {
                        let padding_guard = self.padding.load();
                        if settings.get("padding-md5").map(String::as_str)
                            != Some(padding_guard.md5())
                            && !self
                                .padding_update_sent
                                .swap(true, std::sync::atomic::Ordering::AcqRel)
                        {
                            tracing::debug!(
                                "[Session] Client padding-md5 missing/mismatch, sending update"
                            );
                            let update_frame = Frame::with_data(
                                Command::UpdatePaddingScheme,
                                0,
                                Bytes::copy_from_slice(padding_guard.raw_scheme()),
                            );
                            self.write_control_frame(update_frame).await?;
                        }
                    }

                    // Check client version — parse wide: `v=999` parses
                    // upstream (`strconv.Atoi`) and must negotiate v2;
                    // a u8 parse would reject it as overflow.
                    if let Some(v_str) = settings.get("v")
                        && let Ok(v) = v_str.parse::<u32>()
                        && v >= 2
                    {
                        self.peer_version.store(
                            v.min(u8::MAX as u32) as u8,
                            std::sync::atomic::Ordering::Relaxed,
                        );

                        // Send ServerSettings — extras merge FIRST so a
                        // custom entry can never shadow the protocol
                        // version: `v=2` is the server's own statement.
                        let mut server_settings = StringMap::new();
                        if let Some(extra) = &self.server_settings {
                            for (k, v) in extra.clone().into_vec() {
                                server_settings.insert(k, v);
                            }
                        }
                        server_settings.insert("v", "2");
                        let server_settings_frame = Frame::with_data(
                            Command::ServerSettings,
                            0,
                            Bytes::from(server_settings.to_bytes()),
                        );
                        self.write_control_frame(server_settings_frame).await?;
                    }
                }
            }
            Command::ServerSettings => {
                // Server settings (client side)
                if self.is_client && !frame.data.is_empty() {
                    let settings = StringMap::from_bytes(&frame.data);
                    if let Some(v_str) = settings.get("v")
                        && let Ok(v) = v_str.parse::<u32>()
                    {
                        self.peer_version.store(
                            v.min(u8::MAX as u32) as u8,
                            std::sync::atomic::Ordering::Relaxed,
                        );
                        tracing::debug!("[Session] Server version: {}", v);
                    }
                }
            }
            Command::UpdatePaddingScheme => {
                // Server updates padding scheme (client side). The new factory
                // goes into the shared cell, so this session switches scheme
                // mid-flight and later sessions of the same client advertise
                // the new md5 instead of provoking another update frame.
                if self.is_client && !frame.data.is_empty() {
                    match PaddingFactory::new(&frame.data) {
                        Ok(factory) => {
                            let factory = Arc::new(factory);
                            tracing::debug!(
                                session_id = self.id,
                                "[Session] Padding scheme updated: {}",
                                factory.md5()
                            );
                            self.padding.store(factory);
                        }
                        Err(e) => {
                            use md5::{Digest as _, Md5};
                            tracing::warn!(
                                session_id = self.id,
                                "[Session] Failed to update padding scheme {:x}: {}",
                                Md5::digest(&frame.data),
                                e
                            );
                        }
                    }
                }
            }
            Command::Alert => {
                // Alert message - fatal error, should close session. An
                // EMPTY alert is ignored upstream (the handler only acts
                // on a non-empty payload), so it cannot kill the session.
                if frame.data.is_empty() {
                    return Ok(None);
                }
                let alert_msg = String::from_utf8_lossy(&frame.data).to_string();
                tracing::error!("[Session] Received Alert frame (fatal): {}", alert_msg);
                // Close admission and wake the writer too, not just the flag:
                // a blocked physical write must stop with the entire session.
                self.close().await?;
                return Err(AnyTlsError::Protocol(format!("Alert: {}", alert_msg)));
            }
            Command::HeartRequest => {
                // Heartbeat request - respond with HeartResponse
                if !frame.data.is_empty() {
                    return Err(AnyTlsError::Protocol("HeartRequest with payload".into()));
                }
                tracing::debug!(
                    "[Session] Received HeartRequest (stream_id={})",
                    frame.stream_id
                );

                // Send HeartResponse immediately; errors propagate to recv_loop's
                // task logger so disconnects are not double-logged.
                let response = Frame::control(Command::HeartResponse, frame.stream_id);
                self.write_control_frame(response).await?;

                tracing::debug!(
                    "[Session] Sent HeartResponse (stream_id={})",
                    frame.stream_id
                );
            }
            Command::HeartResponse => {
                // Heartbeat response - log for now
                if !frame.data.is_empty() {
                    return Err(AnyTlsError::Protocol("HeartResponse with payload".into()));
                }
                tracing::debug!(
                    "[Session] Received HeartResponse (stream_id={})",
                    frame.stream_id
                );

                if let Some(heartbeat_state) = &self.heartbeat {
                    let mut last = heartbeat_state.last_received.lock().await;
                    *last = Instant::now();
                }
            }
            Command::Waste => {
                // Padding bytes — expected on every padded write; the
                // scheme already spent them, so discard without a log.
            }
        }
        Ok(None)
    }

    /// Evict a specific `Stream` generation from both maps (two-lock order
    /// like `close`), then mark it locally-closed and resolve its
    /// synack-waiter. Leaves a newer stream that recycled `stream_id`
    /// untouched (F05/F06).
    async fn evict_stream_if_same(&self, stream_id: u32, expected: &Arc<Stream>, err: AnyTlsError) {
        let evicted = {
            let mut streams = self.streams.write().await;
            let mut receive_map = self.stream_receive_tx.write().await;
            let matches = streams
                .get(&stream_id)
                .is_some_and(|cur| Arc::ptr_eq(cur, expected));
            if matches {
                let stream = streams.remove(&stream_id).expect("owner checked above");
                let receiver = receive_map.remove(&stream_id);
                Some(EvictedStream::prepare(
                    stream,
                    receiver,
                    AnyTlsError::StreamClosed,
                    false,
                ))
            } else {
                None
            }
        };
        if let Some(evicted) = evicted {
            let close = evicted.dispatch(err, false);
            if let Some(callback) = close.owner_end {
                callback(OwnerEnd::Discard);
            }
        }
    }

    /// Create a new stream (client side).
    ///
    /// Returns the stream and its SYNACK receiver. The receiver always
    /// resolves exactly once: `Ok(())` on a successful SynAck, or
    /// `Err(..)` on a SynAck error payload, an inbound/outbound `Fin`
    /// eviction, or session close — every eviction path resolves it, so
    /// a caller may hold it across a local `stream.close()` without
    /// needing its own timeout (issue #543). Strict frame order means a
    /// caller waiting for the ACK must keep draining every data frame ahead
    /// of it; v1 peers are not required to send an ACK, and a bare session
    /// can additionally head-of-line block one stream behind another.
    pub async fn open_stream(
        self: &Arc<Self>,
    ) -> Result<(Arc<Stream>, tokio::sync::oneshot::Receiver<Result<()>>)> {
        let (stream, synack_rx, mut guard) = self.register_open_stream(None, true).await?;
        let stream_id = stream.id();
        tracing::trace!("[Session] Sending SYN frame for stream {}", stream_id);
        let frame = Frame::control(Command::Syn, stream_id);
        self.stream_data_tx.enqueue_frame(frame).await?;
        tracing::trace!("[Session] SYN frame queued for stream {}", stream_id);
        guard.disarm();
        Ok((
            stream,
            synack_rx.expect("want_synack=true creates receiver"),
        ))
    }

    /// Open a client proxy stream, optionally installing its owner-end callback
    /// under the same `streams` write lock, and enqueue `[SYN, addr, (Flush),
    /// (payload)]` as one FIFO batch with one writer wakeup.
    pub(crate) async fn open_stream_with_initial_frames(
        self: &Arc<Self>,
        addr_bytes: Bytes,
        payload: Option<Bytes>,
        owner_end: Option<(OwnerEndCallback, Box<dyn FnOnce() -> bool + Send>)>,
    ) -> Result<Arc<Stream>> {
        let (stream, _synack_rx, mut guard) = self.register_open_stream(owner_end, false).await?;
        let stream_id = stream.id();
        let syn = Frame::control(Command::Syn, stream_id);
        let addr = Frame::data(stream_id, addr_bytes);
        let payload_frame = payload
            .filter(|p| !p.is_empty())
            .map(|p| Frame::data(stream_id, p));
        // Only emit the bootstrap Flush marker while `buffering` still holds
        // (stream 1); reused sessions already have buffering disabled.
        let flush_after_addr = self.buffering.load(std::sync::atomic::Ordering::Relaxed);
        self.stream_data_tx
            .enqueue_open_frames(syn, addr, payload_frame, flush_after_addr)
            .await?;
        guard.disarm();
        Ok(stream)
    }

    async fn register_open_stream(
        self: &Arc<Self>,
        owner_end: Option<(OwnerEndCallback, Box<dyn FnOnce() -> bool + Send>)>,
        want_synack: bool,
    ) -> Result<(
        Arc<Stream>,
        Option<tokio::sync::oneshot::Receiver<Result<()>>>,
        crate::session::stream::OpeningStreamGuard,
    )> {
        #[cfg(test)]
        if self
            .fail_open_stream
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(AnyTlsError::Protocol("injected open_stream failure".into()));
        }
        if self.is_closed() {
            tracing::warn!("[Session] Attempted to open stream on closed session");
            return Err(AnyTlsError::SessionClosed);
        }

        let stream_id = self
            .stream_id
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        tracing::debug!(
            "[Session] Opening new stream {} (client={})",
            stream_id,
            self.is_client
        );

        let (reader, rx_kind) = if self.is_client {
            let (receive_tx, receive_rx, slot) = client_receive_channel(Arc::clone(
                self.client_demux
                    .as_ref()
                    .expect("server sessions do not allocate a client demux meter"),
            ));
            let reader =
                crate::session::StreamReader::new_client(stream_id, receive_rx, Arc::clone(&slot));
            (
                reader,
                StreamRxKind::Client {
                    tx: receive_tx,
                    slot,
                },
            )
        } else {
            let (receive_tx, receive_rx) = mpsc::unbounded_channel();
            let reader = crate::session::StreamReader::new(stream_id, receive_rx);
            (
                reader,
                StreamRxKind::Server {
                    tx: receive_tx,
                    budget: Arc::new(PendingBudget {
                        stream: std::sync::atomic::AtomicUsize::new(0),
                        frames: std::sync::atomic::AtomicUsize::new(0),
                        session: Arc::clone(&self.pending_in),
                    }),
                },
            )
        };

        let (stream, synack_rx) = if want_synack {
            let (stream, rx) = Stream::new(stream_id, reader, self.stream_data_tx.clone());
            (stream, Some(rx))
        } else {
            (
                Stream::new_without_synack(stream_id, reader, self.stream_data_tx.clone()),
                None,
            )
        };
        let stream = Arc::new(stream);
        stream.bind_self();

        // Acquire both locks before mutating either map, in close()'s order.
        // Confirming and installing owner_end under this same lock prevents any
        // gap before SYN enters the wire (lock order: owner -> pool).
        let mut rejected_callback = None;
        let registered = {
            let mut streams = self.streams.write().await;
            let mut receive_map = self.stream_receive_tx.write().await;
            if self.is_closed() {
                if let Some((callback, _)) = owner_end {
                    rejected_callback = Some(callback);
                }
                false
            } else if let Some((callback, confirm)) = owner_end {
                if !confirm() {
                    rejected_callback = Some(callback);
                    false
                } else {
                    stream.set_owner_end(callback);
                    receive_map.insert(stream_id, StreamRx { kind: rx_kind });
                    streams.insert(stream_id, stream.clone());
                    true
                }
            } else {
                receive_map.insert(stream_id, StreamRx { kind: rx_kind });
                streams.insert(stream_id, stream.clone());
                true
            }
        };
        drop(rejected_callback);
        if !registered {
            return Err(AnyTlsError::SessionClosed);
        }
        let guard = crate::session::stream::OpeningStreamGuard::new(Arc::clone(&stream));

        tracing::trace!("[Session] Stream {} stored in session", stream_id);

        // Upstream `synDone` parity: on a v2+ peer, every open beyond the
        // first stream (sid >= 2 — sid 1 predates the ServerSettings
        // handshake) re-arms a session-level deadline that closes the
        // *session* when no SynAck arrives. A single lazy session task holds
        // `Weak<Session>` and rechecks the deadline rather than spawning and
        // aborting a task per stream; a SynAck clears the deadline without
        // aborting an in-flight close.
        //
        // The arm deliberately precedes the SYN enqueue — upstream arms
        // before `writeControlFrame` and keeps the watcher on write error.
        // One Rust-specific edge: if the caller drops this future while
        // `enqueue_frame` pends on the writer budget, the armed watchdog
        // outlives a SYN that was never enqueued and closes the session
        // ~3s later. Erring toward closing matches upstream intent (a
        // saturated writer budget is itself a wedged-session symptom), and
        // a cancel-path disarm cannot distinguish this arm from a later
        // open's re-armed one.
        if self.is_client
            && stream_id >= 2
            && self.peer_version.load(std::sync::atomic::Ordering::Relaxed) >= 2
            && !self.is_closed()
        {
            SynWatchdog::arm(self, Instant::now() + SYN_WATCHDOG_TIMEOUT);
        }

        Ok((stream, synack_rx, guard))
    }

    /// Disable buffering (this will flush buffer on next write)
    pub fn disable_buffering(&self) {
        self.buffering
            .store(false, std::sync::atomic::Ordering::Relaxed);
    }

    /// Queue a data frame without awaiting the wire write — the same
    /// FIFO as `write_data_frame`, minus the writer-queue round-trip
    /// (anytls-go parity: the stream-open address write never waited on
    /// a flush). A closed session still fails fast at enqueue time.
    pub async fn enqueue_data_frame(&self, stream_id: u32, data: Bytes) -> Result<()> {
        self.stream_data_tx
            .enqueue_frame(Frame::data(stream_id, data))
            .await
    }

    /// Enqueue a Flush marker at the tail of the writer FIFO — the
    /// queue-ordered replacement for a bare [`disable_buffering`]
    /// (Self::disable_buffering) call. While `buffering` holds, every
    /// classified frame folds into `self.buffer` untouched by the wire
    /// writer; when this marker drains, the batch's classification pass
    /// clears `buffering` and the accumulated image goes out as ONE
    /// atomic wire write. Enqueued immediately after the dial's address
    /// frame, that pins [Settings+SYN+addr] into packet 1 regardless of
    /// how the writer task happened to interleave its drains (upstream
    /// `writeConn` parity).
    ///
    #[cfg(test)]
    pub(crate) fn enqueue_flush_marker(&self) -> Result<()> {
        self.stream_data_tx.enqueue_flush_marker()
    }

    /// Write a data frame to connection
    pub async fn write_data_frame(&self, stream_id: u32, data: Bytes) -> Result<()> {
        tracing::trace!(
            session_id = self.id(),
            stream_id,
            bytes = data.len(),
            "[Session] write_data_frame: stream_id={}, data_len={}",
            stream_id,
            data.len()
        );
        let frame = Frame::data(stream_id, data);
        self.write_frame(frame).await
    }

    /// Write a control frame to connection. Upstream bounds every
    /// control write (`writeAndRetry` in 5s); the queue-wait plus the
    /// physical write share one deadline so a wedged peer can't park a
    /// SYN/FIN/Alert forever.
    pub async fn write_control_frame(&self, frame: Frame) -> Result<()> {
        self.write_control_frame_owned(frame, None).await
    }

    /// `write_control_frame` carrying an owner token — checked under the
    /// physical writer lock right before bytes enter the transport, and
    /// marked abandoned if the caller's deadline expires or is cancelled
    /// before commit (F05/F06).
    async fn write_control_frame_owned(
        &self,
        frame: Frame,
        owner: Option<std::sync::Weak<Stream>>,
    ) -> Result<()> {
        struct AbandonOnDrop(Option<Arc<std::sync::atomic::AtomicBool>>);
        impl Drop for AbandonOnDrop {
            fn drop(&mut self) {
                if let Some(flag) = self.0.take() {
                    flag.store(true, std::sync::atomic::Ordering::Release);
                }
            }
        }

        let abandoned = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut guard = AbandonOnDrop(Some(Arc::clone(&abandoned)));
        let result = tokio::time::timeout(
            CONTROL_WRITE_TIMEOUT,
            self.stream_data_tx
                .write_frame_cancellable(frame, owner, Some(abandoned)),
        )
        .await;
        self.time_driver_proven
            .store(true, std::sync::atomic::Ordering::Release);
        match result {
            Ok(result) => {
                guard.0 = None;
                result
            }
            Err(_) => Err(AnyTlsError::Protocol("control write deadline".into())),
        }
    }

    /// Write a frame to the connection
    pub async fn write_frame(&self, frame: Frame) -> Result<()> {
        self.stream_data_tx.write_frame(frame).await
    }

    // Only the session writer task performs wire I/O. start_client also calls
    // this before spawning tasks, solely to buffer the initial Settings.
    async fn write_frame_inner(&self, frame: Frame) -> Result<()> {
        use tokio_util::codec::Encoder;
        let frame_cmd = frame.cmd;
        let frame_stream_id = frame.stream_id;
        let mut codec = FrameCodec;
        let mut buffer = BytesMut::new();
        codec.encode(frame, &mut buffer)?;
        tracing::trace!(
            session_id = self.id(),
            "[Session] write_frame: encoded frame cmd={:?}, stream_id={}, buffer_len={}",
            frame_cmd,
            frame_stream_id,
            buffer.len()
        );

        // Check if buffering
        if self.buffering.load(std::sync::atomic::Ordering::Relaxed) {
            tracing::trace!(
                "[Session] write_frame: Buffering frame cmd={:?}, stream_id={}",
                frame_cmd,
                frame_stream_id
            );
            let mut buf = self.buffer.lock().await;
            let old_len = buf.len();
            buf.extend_from_slice(&buffer);
            self.buffer_non_empty
                .store(true, std::sync::atomic::Ordering::Release);
            tracing::debug!(
                "[Session] write_frame: Buffered frame (buffer size: {} -> {})",
                old_len,
                buf.len()
            );
            return Ok(());
        }

        // Flush buffer if any
        {
            let mut buf = self.buffer.lock().await;
            if !buf.is_empty() {
                let buffered_len = buf.len();
                tracing::debug!(
                    "[Session] write_frame: Flushing {} buffered bytes along with new frame ({} bytes)",
                    buffered_len,
                    buffer.len()
                );

                // Log first frame's header for debugging
                if buffered_len >= 7 {
                    tracing::debug!(
                        "[Session] First buffered frame header: cmd={}, stream_id={:?}, data_len={:?}",
                        buf[0],
                        u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]),
                        u16::from_be_bytes([buf[5], buf[6]])
                    );
                }

                let mut combined = BytesMut::from(&buf[..]);
                combined.extend_from_slice(&buffer);
                buffer = combined;
                buf.clear();
                self.buffer_non_empty
                    .store(false, std::sync::atomic::Ordering::Release);
            }
        }

        // Per-frame wire details are intentionally trace-only: AnyTLS emits a
        // frame for every relay chunk, so info-level logging is a hot-path
        // throughput bottleneck under the application's default filter.
        if buffer.len() >= 7 {
            tracing::trace!(
                "[Session] About to send frame header: cmd={}, stream_id={:?}, data_len={:?}, total_buffer_len={}",
                buffer[0],
                u32::from_be_bytes([buffer[1], buffer[2], buffer[3], buffer[4]]),
                u16::from_be_bytes([buffer[5], buffer[6]]),
                buffer.len()
            );
        }

        // Write with padding if enabled
        self.write_with_padding(buffer).await
    }

    /// Drive one transport write/flush step without ever dropping a
    /// partially-polled future mid-session (required by `SslStream` write
    /// retry semantics). Enforces `CONTROL_WRITE_TIMEOUT` only while a
    /// control frame is pending (`force_deadline` or queued `ControlTicket`),
    /// so data-only backpressure never kills a session and slow-but-progressing
    /// writes reset the timer on every forward step (NEW-02).
    async fn drive_io<F, T>(&self, fut: F, force_deadline: bool) -> Result<T>
    where
        F: std::future::Future<Output = std::io::Result<T>>,
    {
        tokio::pin!(fut);
        loop {
            let notified = self.stream_data_tx.control_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if force_deadline || self.stream_data_tx.has_pending_controls() {
                let result = time::timeout(CONTROL_WRITE_TIMEOUT, &mut fut).await;
                self.time_driver_proven
                    .store(true, std::sync::atomic::Ordering::Release);
                return match result {
                    Ok(Ok(v)) => Ok(v),
                    Ok(Err(e)) => Err(AnyTlsError::Io(e)),
                    Err(_) => Err(AnyTlsError::Protocol("control write deadline".into())),
                };
            }
            tokio::select! {
                res = &mut fut => return res.map_err(AnyTlsError::Io),
                _ = &mut notified => {}
            }
        }
    }

    async fn write_all_progress(
        &self,
        writer: &mut (dyn AsyncWrite + Send + Unpin),
        mut buf: &[u8],
        force_deadline: bool,
    ) -> Result<()> {
        while !buf.is_empty() {
            let n = self.drive_io(writer.write(buf), force_deadline).await?;
            if n == 0 {
                return Err(AnyTlsError::Io(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "anytls session writer accepted zero bytes",
                )));
            }
            buf = &buf[n..];
        }
        Ok(())
    }

    /// Write buffer to connection with padding applied
    async fn write_with_padding(&self, buffer: BytesMut) -> Result<()> {
        let padding_factory = if self.send_padding
            && self.pkt_counter.load(std::sync::atomic::Ordering::Relaxed) < self.padding.stop()
        {
            Some(self.padding.load())
        } else {
            None
        };
        let mut writer = self.writer.lock().await;
        self.write_with_padding_locked(&mut **writer, padding_factory.as_deref(), buffer, false)
            .await
    }

    async fn write_with_padding_locked(
        &self,
        writer: &mut (dyn AsyncWrite + Send + Unpin),
        padding_factory: Option<&PaddingFactory>,
        mut buffer: BytesMut,
        force_deadline: bool,
    ) -> Result<()> {
        use crate::padding::CHECK_MARK;
        use bytes::BufMut;

        let Some(padding_factory) = padding_factory.filter(|_| self.send_padding) else {
            self.write_all_progress(writer, &buffer, force_deadline)
                .await?;
            return self.drive_io(writer.flush(), force_deadline).await;
        };

        // Increment packet counter. The authentication packet already
        // consumed scheme index 0 (`send_authentication` calls
        // `generate_record_payload_sizes(0)` for padding0), so the first
        // padded session write must index the scheme at 1 — `fetch_add`
        // returns the OLD value, upstream `pktCounter.Add(1)` the new one.
        let pkt = self
            .pkt_counter
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        let stop = padding_factory.stop();

        if pkt >= stop {
            self.write_all_progress(writer, &buffer, force_deadline)
                .await?;
            return self.drive_io(writer.flush(), force_deadline).await;
        }

        let pkt_sizes = padding_factory.generate_record_payload_sizes(pkt);
        if pkt_sizes.is_empty() {
            self.write_all_progress(writer, &buffer, force_deadline)
                .await?;
            return self.drive_io(writer.flush(), force_deadline).await;
        }

        for size in pkt_sizes {
            let remain_payload_len = buffer.len();

            if size == CHECK_MARK {
                if remain_payload_len == 0 {
                    break;
                }
                continue;
            }

            let size = size as usize;

            if remain_payload_len > size {
                self.write_all_progress(writer, &buffer[..size], force_deadline)
                    .await?;
                buffer = buffer.split_off(size);
            } else if remain_payload_len > 0 {
                let padding_len = size.saturating_sub(remain_payload_len + HEADER_OVERHEAD_SIZE);

                if padding_len > 0 {
                    let mut padding_frame =
                        BytesMut::with_capacity(HEADER_OVERHEAD_SIZE + padding_len);
                    padding_frame.put_u8(Command::Waste as u8);
                    padding_frame.put_u32(0);
                    padding_frame.put_u16(padding_len as u16);
                    padding_frame.put_bytes(0, padding_len);
                    buffer.put_slice(&padding_frame);
                }

                self.write_all_progress(writer, &buffer, force_deadline)
                    .await?;
                buffer.clear();
            } else {
                let mut padding_frame = BytesMut::with_capacity(HEADER_OVERHEAD_SIZE + size);
                padding_frame.put_u8(Command::Waste as u8);
                padding_frame.put_u32(0);
                padding_frame.put_u16(size as u16);
                padding_frame.put_bytes(0, size);

                self.write_all_progress(writer, &padding_frame, force_deadline)
                    .await?;
            }
        }

        if !buffer.is_empty() {
            self.write_all_progress(writer, &buffer, force_deadline)
                .await?;
        }

        self.drive_io(writer.flush(), force_deadline).await
    }

    /// Start the client session (send settings and start recv loop)
    pub async fn start_client(self: Arc<Self>) -> Result<()> {
        use crate::util::StringMap;

        // Send settings frame
        let mut settings = StringMap::new();
        settings.insert("v", "2");
        settings.insert("client", "anytls-rs/0.1.0");
        let padding_md5 = self.padding.load().md5().to_string();
        settings.insert("padding-md5", padding_md5);

        let frame = Frame::with_data(Command::Settings, 0, Bytes::from(settings.to_bytes()));

        self.buffering
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.write_frame_inner(frame).await?;

        // Drive read and write cooperatively in one task (matching `run_server`)
        // so the underlying `tokio::io::split` TLS stream stays hot on one core
        // instead of bouncing across workers on every `BiLock` handoff.
        let session = Arc::clone(&self);
        let recv_span = info_span!(
            "anytls.session.recv",
            session_id = session.id(),
            role = "client",
            bytes_in = field::Empty,
            iterations = field::Empty
        );
        tokio::spawn(async move {
            let log_recv = |res: &Result<()>| match res {
                Ok(()) => tracing::debug!("[Session] recv_loop task completed normally"),
                Err(e) if is_expected_session_close(e) => {
                    tracing::debug!("[Session] recv_loop task ended: {}", e);
                }
                Err(e) => tracing::error!("[Session] recv_loop task error: {}", e),
            };
            let log_writer = |res: &Result<()>| match res {
                Ok(()) => tracing::debug!("[Session] process_stream_data task completed normally"),
                Err(e) if is_expected_session_close(e) => {
                    tracing::debug!("[Session] process_stream_data task ended: {}", e);
                }
                Err(e) => tracing::error!("[Session] process_stream_data task error: {}", e),
            };
            let recv = session.recv_loop().instrument(recv_span);
            let writer = session.process_stream_data();
            tokio::pin!(recv);
            tokio::pin!(writer);
            let recv_ended = tokio::select! {
                res = &mut recv => {
                    log_recv(&res);
                    true
                }
                res = &mut writer => {
                    log_writer(&res);
                    false
                }
            };
            // Mark closed before joining the survivor with `close()` so the
            // remaining half releases its reader/writer lock instead of
            // deadlocking teardown, and the pool stops handing out the session.
            session.initiate_close();
            if recv_ended {
                let (writer_res, _) = tokio::join!(writer, session.close());
                log_writer(&writer_res);
            } else {
                let (recv_res, _) = tokio::join!(recv, session.close());
                log_recv(&recv_res);
            }
        });

        if let Some(heartbeat_state) = self
            .heartbeat
            .as_ref()
            .filter(|h| !h.interval.is_zero())
            .map(Arc::clone)
        {
            let session = Arc::clone(&self);
            tokio::spawn(async move {
                let session_id = session.id();
                let mut ticker = time::interval(heartbeat_state.interval);
                ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
                #[cfg(test)]
                let mut heartbeats_sent = 0u64;

                loop {
                    let closing = session.close_notify.notified();
                    tokio::pin!(closing);
                    closing.as_mut().enable();
                    if session.is_closed() {
                        tracing::debug!(
                            session_id = session_id,
                            "[Session] Heartbeat loop exiting because session is closed"
                        );
                        break;
                    }
                    #[cfg(test)]
                    session.note_heartbeat_wait(heartbeats_sent);
                    tokio::select! {
                        biased;
                        _ = &mut closing => {
                            tracing::debug!(
                                session_id = session_id,
                                "[Session] Heartbeat loop exiting because session is closed"
                            );
                            break;
                        }
                        _ = ticker.tick() => {}
                    }

                    if session.is_closed() {
                        tracing::debug!(
                            session_id = session_id,
                            "[Session] Heartbeat loop exiting because session is closed"
                        );
                        break;
                    }

                    let last_seen = {
                        let guard = heartbeat_state.last_received.lock().await;
                        Instant::now().saturating_duration_since(*guard)
                    };

                    if last_seen > heartbeat_state.timeout {
                        tracing::warn!(
                            session_id = session_id,
                            elapsed_ms = last_seen.as_millis() as u64,
                            "[Session] Heartbeat timeout detected; closing session"
                        );
                        if let Err(e) = session.close().await {
                            tracing::error!(
                                session_id = session_id,
                                "[Session] Failed to close session after heartbeat timeout: {}",
                                e
                            );
                        }
                        break;
                    }

                    if let Err(e) = session
                        .write_control_frame(Frame::control(Command::HeartRequest, 0))
                        .await
                    {
                        if is_expected_session_close(&e) {
                            tracing::debug!(
                                session_id = session_id,
                                "[Session] HeartRequest stopped on closed connection: {}",
                                e
                            );
                        } else {
                            tracing::error!(
                                session_id = session_id,
                                "[Session] Failed to send HeartRequest: {}",
                                e
                            );
                        }
                        if let Err(close_err) = session.close().await {
                            tracing::warn!(
                                session_id = session_id,
                                "[Session] Failed to close session after heartbeat error: {}",
                                close_err
                            );
                        }
                        break;
                    }

                    #[cfg(test)]
                    {
                        heartbeats_sent += 1;
                        let hold = session.heartbeat_post_write_hold.lock().unwrap().take();
                        if let Some((arrived, release)) = hold {
                            let _ = arrived.send(());
                            let _ = release.await;
                        }
                    }
                    tracing::trace!(
                        session_id = session_id,
                        "[Session] Heartbeat request sent successfully"
                    );
                }
            });
        }

        Ok(())
    }

    #[cfg(test)]
    fn report_encode_scratch(&self, encode_scratch: &BytesMut) {
        if let Some(probe) = self.scratch_probe.lock().unwrap().as_ref() {
            let _ = probe.send((encode_scratch.capacity(), encode_scratch.as_ptr() as usize));
        }
    }

    /// Run the sole wire writer. Cancelling a producer never cancels a frame.
    ///
    /// Each turn drains one physical batch: `recv` for the first request,
    /// then `try_recv` up to and including a completion-bearing flush
    /// marker. That marker is a hard boundary; suffix requests stay in the
    /// FIFO for the next turn. `Flush(None)` remains an ordinary bootstrap
    /// marker and does not split the batch.
    pub async fn process_stream_data(&self) -> Result<()> {
        let Some(mut receiver) = self.stream_data_rx.lock().await.take() else {
            return Ok(());
        };
        // Reused across drains: the queue list itself, the classified
        // wire frames, and the contiguous encode scratch the
        // non-vectored and padding write paths fill.
        let mut requests: Vec<WriteRequest> = Vec::new();
        let mut frames: Vec<WireFrame> = Vec::new();
        let mut reclaimed_bufs: Vec<BytesMut> = Vec::new();
        let mut encode_scratch = BytesMut::with_capacity(ENCODE_SCRATCH_BASELINE);
        let mut scratch_retention_deadline: Option<Instant> = None;
        let mut scratch_fallback_deadline: Option<Instant> = None;
        let mut pool_has_bufs = false;
        let mut pool_sleep: Option<std::pin::Pin<Box<time::Sleep>>> = None;
        let mut write_active = false;
        let mut dirty_flush = false;
        loop {
            let closed = self.close_notify.notified();
            tokio::pin!(closed);
            closed.as_mut().enable();
            if self.is_closed() {
                break;
            }
            if encode_scratch.capacity() > ENCODE_SCRATCH_RETAIN_LIMIT
                && let Some(deadline) = scratch_fallback_deadline
                && (Instant::now() >= deadline || receiver.is_empty())
            {
                // Without a proven time driver the writer cannot be woken
                // after going idle. Busy batches still observe the wall-clock
                // grace here; an empty queue trims immediately instead of
                // pinning the allocation until unrelated writer activity.
                scratch_fallback_deadline = None;
                encode_scratch = BytesMut::with_capacity(ENCODE_SCRATCH_BASELINE);
                #[cfg(test)]
                self.report_encode_scratch(&encode_scratch);
                continue;
            }
            // Reuse one pinned cooldown timer (matching `recv_loop::spare_sleep`)
            // so active traffic pays zero timer-wheel churn while idle sessions
            // still reclaim pooled slabs after `POOL_RETENTION_COOLDOWN`.
            if pool_has_bufs
                && pool_sleep.is_none()
                && self
                    .time_driver_proven
                    .load(std::sync::atomic::Ordering::Acquire)
            {
                pool_sleep = Some(Box::pin(time::sleep(POOL_RETENTION_COOLDOWN)));
                write_active = false;
            }
            let first = tokio::select! {
                biased;
                _ = &mut closed => break,
                // A None deadline parks this arm without creating a timer.
                // Once armed it is biased ahead of recv, so continuously
                // ready small requests cannot starve the trim.
                _ = async move {
                    if let Some(deadline) = scratch_retention_deadline {
                        time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    scratch_retention_deadline = None;
                    encode_scratch = BytesMut::with_capacity(ENCODE_SCRATCH_BASELINE);
                    #[cfg(test)]
                    self.report_encode_scratch(&encode_scratch);
                    continue;
                },
                request = receiver.recv() => match request {
                    Some(request) => request,
                    None => break,
                },
                _ = async {
                    if let Some(sleep) = pool_sleep.as_mut() {
                        sleep.as_mut().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    if write_active {
                        write_active = false;
                        if let Some(sleep) = pool_sleep.as_mut() {
                            sleep
                                .as_mut()
                                .reset(Instant::now() + POOL_RETENTION_COOLDOWN);
                        }
                    } else {
                        pool_sleep = None;
                        pool_has_bufs = false;
                        self.stream_data_tx.clear_write_buf_pool();
                    }
                    continue;
                },
            };
            write_active = true;
            let batch_boundary =
                |request: &WriteRequest| matches!(request, WriteRequest::Flush(Some(_)));
            requests.push(first);
            if !batch_boundary(requests.last().expect("first request batched")) {
                while let Ok(request) = receiver.try_recv() {
                    requests.push(request);
                    if batch_boundary(requests.last().expect("drained request batched")) {
                        break;
                    }
                }
            }
            let mut recycled_any = false;
            let result = tokio::select! {
                biased;
                // Partial frames may only be abandoned when this entire
                // session is already closed and will never be pooled again.
                _ = &mut closed => break,
                result = self.write_batch(
                    &mut requests,
                    &mut frames,
                    &mut encode_scratch,
                    &mut reclaimed_bufs,
                    &mut recycled_any,
                    &receiver,
                    &mut dirty_flush,
                ) => result,
            };
            if recycled_any {
                pool_has_bufs = true;
            }
            requests.clear();
            frames.clear();
            if let Ok(scratch_encoded) = &result {
                #[cfg(test)]
                self.report_encode_scratch(&encode_scratch);
                // Only a completed scratch encode larger than one baseline
                // frame renews retention. Small, vectored, and flush-only
                // batches leave an already-armed deadline untouched.
                if encode_scratch.capacity() > ENCODE_SCRATCH_RETAIN_LIMIT {
                    if self
                        .time_driver_proven
                        .load(std::sync::atomic::Ordering::Acquire)
                    {
                        scratch_fallback_deadline = None;
                        if *scratch_encoded > ENCODE_SCRATCH_BASELINE
                            || scratch_retention_deadline.is_none()
                        {
                            scratch_retention_deadline =
                                Some(Instant::now() + ENCODE_SCRATCH_COOLDOWN);
                        }
                    } else {
                        // Tokio has no stable way to ask whether this runtime
                        // enabled time, and constructing Sleep without one
                        // panics. Control writes prove the driver through
                        // their pre-existing timeout. Until then keep the
                        // wall-clock grace across ready batches, but never
                        // create the timer arm below.
                        scratch_retention_deadline = None;
                        if *scratch_encoded > ENCODE_SCRATCH_BASELINE
                            || scratch_fallback_deadline.is_none()
                        {
                            scratch_fallback_deadline =
                                Some(Instant::now() + ENCODE_SCRATCH_COOLDOWN);
                        }
                    }
                } else {
                    scratch_retention_deadline = None;
                    scratch_fallback_deadline = None;
                }
            }
            if let Err(error) = &result {
                if is_expected_session_close(error) {
                    tracing::debug!(
                        session_id = self.id(),
                        %error,
                        "AnyTLS session writer closed by peer"
                    );
                } else {
                    tracing::error!(
                        session_id = self.id(),
                        %error,
                        "AnyTLS session writer failed"
                    );
                }
                // No writer lock is held here; close() can safely shut it down.
                self.close().await?;
                return Err(AnyTlsError::SessionClosed);
            }
        }
        Ok(())
    }

    /// Encode and write one drained queue batch, resolve every request's
    /// completion, then evict the batch's FIN streams.
    ///
    /// Ordering is the queue's FIFO order end to end: frames admitted
    /// while `buffering` still holds fold into `self.buffer` and resolve
    /// immediately (the old `write_frame_inner` contract); `self.buffer`
    /// always leads the wire image; FIN and Flush markers disable
    /// buffering exactly where they sit in the queue.
    ///
    /// On success, returns the accepted byte count encoded through scratch
    /// before padding (zero when scratch was unused) with scratch empty.
    #[allow(clippy::too_many_arguments)]
    async fn write_batch(
        &self,
        requests: &mut Vec<WriteRequest>,
        frames: &mut Vec<WireFrame>,
        encode_scratch: &mut BytesMut,
        reclaimed_bufs: &mut Vec<BytesMut>,
        recycled_any: &mut bool,
        receiver: &WriteReceiver,
        dirty_flush: &mut bool,
    ) -> Result<usize> {
        frames.reserve(requests.len());
        let mut flush_waiters: Vec<FlushCommitToken> = Vec::new();
        let mut needs_flush = false;
        for request in requests.drain(..) {
            match request {
                WriteRequest::Frame {
                    frame,
                    _permit,
                    _control,
                    completion,
                    owner,
                    abandoned,
                    fin_commit,
                } => {
                    if frame.cmd == Command::Fin {
                        // A cancelled initial dial must not leave its
                        // Settings/SYN/FIN buffered until another dial.
                        self.disable_buffering();
                    }
                    if frame.data.len() > u16::MAX as usize {
                        return Err(AnyTlsError::Io(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "AnyTLS frame payload exceeds u16 length",
                        )));
                    }
                    let mut header = [0u8; HEADER_OVERHEAD_SIZE];
                    header[0] = u8::from(frame.cmd);
                    header[1..5].copy_from_slice(&frame.stream_id.to_be_bytes());
                    header[5..7].copy_from_slice(&(frame.data.len() as u16).to_be_bytes());
                    if self.buffering.load(std::sync::atomic::Ordering::Relaxed) {
                        if abandoned
                            .as_ref()
                            .is_some_and(|f| f.load(std::sync::atomic::Ordering::Acquire))
                        {
                            if let Some(completion) = completion {
                                let _ = completion.send(Err(AnyTlsError::Protocol(
                                    "control write deadline".into(),
                                )));
                            }
                            continue;
                        }
                        let mut buffer = self.buffer.lock().await;
                        buffer.extend_from_slice(&header);
                        buffer.extend_from_slice(&frame.data);
                        self.buffer_non_empty
                            .store(true, std::sync::atomic::Ordering::Release);
                        drop(buffer);
                        if let Some(completion) = completion {
                            let _ = completion.send(Ok(()));
                        }
                    } else {
                        frames.push(WireFrame::Split {
                            cmd: frame.cmd,
                            stream_id: frame.stream_id,
                            header,
                            data: frame.data,
                            _permit,
                            _control,
                            completion,
                            owner,
                            abandoned,
                            fin_commit,
                        });
                    }
                }
                WriteRequest::Wire {
                    wire,
                    _permit,
                    completion,
                } => {
                    if self.buffering.load(std::sync::atomic::Ordering::Relaxed) {
                        let mut buffer = self.buffer.lock().await;
                        buffer.extend_from_slice(&wire);
                        self.buffer_non_empty
                            .store(true, std::sync::atomic::Ordering::Release);
                        drop(buffer);
                        if let Some(completion) = completion {
                            let _ = completion.send(Ok(()));
                        }
                    } else {
                        frames.push(WireFrame::Wire {
                            wire,
                            _permit,
                            completion,
                        });
                    }
                }
                WriteRequest::Flush(completion) => {
                    self.disable_buffering();
                    needs_flush = true;
                    flush_waiters.extend(completion);
                }
            }
        }

        let buffered = if self.buffering.load(std::sync::atomic::Ordering::Relaxed)
            || !self
                .buffer_non_empty
                .load(std::sync::atomic::Ordering::Acquire)
        {
            Vec::new()
        } else {
            let mut guard = self.buffer.lock().await;
            self.buffer_non_empty
                .store(false, std::sync::atomic::Ordering::Release);
            std::mem::take(&mut *guard)
        };
        if buffered.is_empty() && frames.is_empty() && !needs_flush && !*dirty_flush {
            return Ok(0);
        }
        let padding_factory = if self.send_padding
            && self.pkt_counter.load(std::sync::atomic::Ordering::Relaxed) < self.padding.stop()
        {
            Some(self.padding.load())
        } else {
            None
        };
        let force_deadline = !buffered.is_empty();

        // Rejections wake arbitrary callers. Revalidate the remaining batch
        // after dispatching them, under the same writer lock as its I/O.
        let mut fin_streams: Vec<(u32, Option<std::sync::Weak<Stream>>)> = Vec::new();
        let mut rejected = Vec::new();
        let result: Result<usize> = loop {
            let mut writer = self.writer.lock().await;
            let needs_commit_check = frames.iter().any(|f| {
                matches!(
                    f,
                    WireFrame::Split {
                        abandoned: Some(_),
                        ..
                    } | WireFrame::Split {
                        owner: Some(_),
                        cmd: Command::Fin | Command::SynAck,
                        ..
                    }
                )
            });
            if needs_commit_check {
                let streams = self.streams.read().await;
                let reason = Cell::new(None);
                for frame in frames.extract_if(.., |frame| {
                    reason.set(frame.rejection(&streams));
                    reason.get().is_some()
                }) {
                    rejected.push((frame, reason.take().expect("extracted a rejected frame")));
                }
            }
            if !rejected.is_empty() {
                drop(writer);
                for (mut frame, reason) in rejected.drain(..) {
                    if let Some(completion) = frame.completion().take() {
                        let _ = completion.send(Err(reason.into_error()));
                    }
                }
                continue;
            }
            for frame in frames.iter() {
                if let WireFrame::Split {
                    cmd: Command::Fin,
                    stream_id,
                    owner,
                    ..
                } = frame
                {
                    fin_streams.push((*stream_id, owner.clone()));
                }
            }

            break if buffered.is_empty() && frames.is_empty() {
                if needs_flush || *dirty_flush {
                    let res = self
                        .drive_io(writer.flush(), force_deadline)
                        .await
                        .map(|()| 0);
                    if res.is_ok() {
                        *dirty_flush = false;
                    }
                    res
                } else {
                    Ok(0)
                }
            } else if padding_factory.is_some() {
                encode_scratch.clear();
                let encoded_len =
                    buffered.len() + frames.iter().map(WireFrame::wire_len).sum::<usize>();
                encode_scratch.reserve(encoded_len);
                encode_scratch.extend_from_slice(&buffered);
                for frame in frames.iter() {
                    frame.encode_into(encode_scratch);
                }
                let pre_split_capacity = encode_scratch.capacity();
                let result = self
                    .write_with_padding_locked(
                        &mut **writer,
                        padding_factory.as_deref(),
                        encode_scratch.split(),
                        force_deadline,
                    )
                    .await;
                let _ = encode_scratch.try_reclaim(pre_split_capacity);
                if result.is_ok() {
                    *dirty_flush = false;
                }
                result.map(|()| encoded_len)
            } else {
                let must_flush = needs_flush
                    || !fin_streams.is_empty()
                    || frames.iter().any(WireFrame::has_completion);
                self.write_wire_locked(
                    &mut **writer,
                    &buffered,
                    frames,
                    encode_scratch,
                    force_deadline,
                    must_flush,
                    receiver,
                    dirty_flush,
                )
                .await
            };
        };

        // The physical result is final here. In this same no-await commit
        // segment, persist FIN outcomes first and flush outcomes second,
        // detaching both waiter sets before either one is allowed to run.
        // Eviction, terminal callbacks, and even a later session close are
        // therefore unable to rewrite or defer an already successful flush.
        let fin_committed = result.is_ok();
        let mut commit_wakes = Vec::new();
        for frame in frames.iter_mut() {
            if let WireFrame::Split {
                cmd: Command::Fin,
                fin_commit,
                ..
            } = frame
                && let Some(token) = fin_commit.take()
            {
                commit_wakes.extend(token.complete_extract(fin_committed));
            }
        }
        for waiter in flush_waiters.drain(..) {
            commit_wakes.extend(waiter.complete_extract(clone_result(&result)));
        }
        for waiter in commit_wakes {
            waiter.wake();
        }

        #[cfg(test)]
        if result.is_ok() && !fin_streams.is_empty() {
            let hold = self.post_fin_write_hold.lock().unwrap().take();
            if let Some((entered, release)) = hold {
                entered.wait().await;
                let _ = release.await;
            }
        }

        let mut owner_ends = Vec::new();
        let mut removed = Vec::new();
        if !fin_streams.is_empty() {
            {
                let mut streams = self.streams.write().await;
                let mut receive_map = self.stream_receive_tx.write().await;
                for (stream_id, owner) in fin_streams {
                    if let Some(owner) = &owner {
                        let live = streams
                            .get(&stream_id)
                            .is_some_and(|current| owner.as_ptr() == Arc::as_ptr(current));
                        if !live {
                            continue;
                        }
                    }
                    if let Some(stream) = streams.remove(&stream_id) {
                        let receiver = receive_map.remove(&stream_id);
                        removed.push(EvictedStream::prepare(
                            stream,
                            receiver,
                            AnyTlsError::StreamClosed,
                            false,
                        ));
                    }
                }
            }
            for evicted in removed {
                let close = evicted.dispatch(AnyTlsError::StreamClosed, false);
                if let Some(callback) = close.owner_end {
                    let kind = if result.is_ok() {
                        OwnerEnd::LocalFinCommitted
                    } else {
                        OwnerEnd::Discard
                    };
                    owner_ends.push((callback, kind));
                }
            }
        }
        fire_owner_ends(owner_ends);

        if result.is_ok() {
            // Reclaim and return owned wire slabs strictly BEFORE `frames.drain(..)`
            // drops `_permit`s and sends completions, so woken producers immediately
            // hit the warm pool. Dropping earlier shared slices first lets the final
            // sibling slice of a slab reach refcount 1 and reclaim the full 64 KiB.
            for frame in frames.iter_mut() {
                if let WireFrame::Wire { wire, .. } = frame {
                    let mut buf = std::mem::take(wire);
                    buf.clear();
                    if buf.try_reclaim(WIRE_SLAB_MIN_CAP) && buf.capacity() <= WIRE_SLAB_MAX_CAP {
                        reclaimed_bufs.push(buf);
                    }
                }
            }
            if !reclaimed_bufs.is_empty() && self.stream_data_tx.recycle_write_bufs(reclaimed_bufs)
            {
                *recycled_any = true;
            }
        }
        for mut frame in frames.drain(..) {
            if let Some(completion) = frame.completion().take() {
                let _ = completion.send(clone_result(&result));
            }
        }
        result
    }

    /// Unpadded batch write under an already-held writer lock, flushing when
    /// explicitly required or when the queue has drained to idle. Returns the
    /// byte count encoded through scratch; the vectored path reports zero.
    #[allow(clippy::too_many_arguments)]
    async fn write_wire_locked(
        &self,
        writer: &mut (dyn AsyncWrite + Send + Unpin),
        buffered: &[u8],
        frames: &[WireFrame],
        encode_scratch: &mut BytesMut,
        force_deadline: bool,
        must_flush: bool,
        receiver: &WriteReceiver,
        dirty_flush: &mut bool,
    ) -> Result<usize> {
        use std::io::IoSlice;
        let encoded_len = match (buffered.is_empty(), frames) {
            (true, [WireFrame::Wire { wire, .. }]) => {
                self.write_all_progress(writer, wire, force_deadline)
                    .await?;
                0
            }
            (true, [WireFrame::Split { header, data, .. }]) if data.is_empty() => {
                self.write_all_progress(writer, header, force_deadline)
                    .await?;
                0
            }
            _ if writer.is_write_vectored() => {
                let mut slices: Vec<IoSlice<'_>> = Vec::with_capacity(1 + frames.len() * 2);
                if !buffered.is_empty() {
                    slices.push(IoSlice::new(buffered));
                }
                for frame in frames {
                    match frame {
                        WireFrame::Wire { wire, .. } => slices.push(IoSlice::new(wire)),
                        WireFrame::Split { header, data, .. } => {
                            slices.push(IoSlice::new(header));
                            if !data.is_empty() {
                                slices.push(IoSlice::new(data));
                            }
                        }
                    }
                }
                let mut pending = slices.as_mut_slice();
                while !pending.is_empty() {
                    let n = self
                        .drive_io(writer.write_vectored(pending), force_deadline)
                        .await?;
                    if n == 0 {
                        return Err(AnyTlsError::Io(std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "anytls session writer accepted zero bytes",
                        )));
                    }
                    IoSlice::advance_slices(&mut pending, n);
                }
                0
            }
            _ => {
                // Coalesce small frames (e.g. SYN + addr) into `encode_scratch`
                // so they share one TLS record, but write pre-framed bulk
                // `Wire` frames (>= 1 TLS record) directly so multi-frame bulk
                // batches pay zero extra 64 KiB copies.
                const DIRECT_WIRE_THRESHOLD: usize = 16 * 1024;
                encode_scratch.clear();
                let mut total_scratch = 0usize;
                if !buffered.is_empty() {
                    encode_scratch.extend_from_slice(buffered);
                }
                for frame in frames {
                    if let WireFrame::Wire { wire, .. } = frame
                        && wire.len() >= DIRECT_WIRE_THRESHOLD
                    {
                        if !encode_scratch.is_empty() {
                            self.write_all_progress(writer, &encode_scratch[..], force_deadline)
                                .await?;
                            total_scratch += encode_scratch.len();
                            encode_scratch.clear();
                        }
                        self.write_all_progress(writer, wire, force_deadline)
                            .await?;
                    } else {
                        frame.encode_into(encode_scratch);
                    }
                }
                if !encode_scratch.is_empty() {
                    self.write_all_progress(writer, &encode_scratch[..], force_deadline)
                        .await?;
                    total_scratch += encode_scratch.len();
                    encode_scratch.clear();
                }
                total_scratch
            }
        };
        // Skip the intermediate flush while another batch is already queued;
        // explicit Flush markers, FIN commits, completion-awaited frames, and
        // queue idle still flush immediately. Track `dirty_flush` so a follow-up
        // batch whose frames are all rejected/abandoned still flushes prior bytes.
        *dirty_flush = true;
        if must_flush || receiver.is_empty() {
            self.drive_io(writer.flush(), force_deadline).await?;
            *dirty_flush = false;
        }
        Ok(encoded_len)
    }

    /// Get session sequence number
    pub fn seq(&self) -> u64 {
        #[allow(
            clippy::useless_conversion,
            reason = "identity on 64-bit; widens u32 on targets without 64-bit atomics"
        )]
        self.seq.load(std::sync::atomic::Ordering::Relaxed).into()
    }

    /// Set session sequence number
    pub fn set_seq(&self, seq: u64) {
        // Truncates on targets whose `AtomicU` is 32-bit (MIPS32); the sequence
        // is only used for pool ordering, so wrapping there is harmless.
        self.seq.store(
            seq as meow_common::atomic::Uint,
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// Get peer version
    pub fn peer_version(&self) -> u8 {
        self.peer_version.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Split an already-authenticated transport into a server `Session`
    /// plus the stream-accept channel the dispatcher drains. TLS-free:
    /// the caller owns the outer handshake, the user-table auth preface,
    /// and the combined deadline. `run_server` still has to be spawned —
    /// nothing moves frames until then.
    /// Streams a SYN may park in the accept queue before the dispatcher
    /// drains them. Beyond it, admission is refused (FIN) rather than
    /// growing memory or wedging recv_loop.
    pub const STREAM_ACCEPT_QUEUE: usize = MAX_STREAMS_PER_SESSION;

    pub fn new_inbound<S>(
        io: S,
        padding: Arc<PaddingFactory>,
    ) -> (Arc<Self>, mpsc::Receiver<Arc<Stream>>)
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let (reader, writer) = tokio::io::split(io);
        let mut session = Self::new_server(reader, writer, padding);
        let (tx, rx) = mpsc::channel(Self::STREAM_ACCEPT_QUEUE);
        session.set_stream_callback(tx);
        (Arc::new(session), rx)
    }

    /// Build a server `Session` that spawns accepted stream handlers directly
    /// from `recv_loop` (bounded by `slots`) instead of hopping through an
    /// intermediate `mpsc` dispatcher task. The spawner receives a `Weak<Self>`
    /// to avoid reference cycles if the session is dropped without `close()`.
    pub fn new_inbound_with_spawner<S, F>(
        io: S,
        padding: Arc<PaddingFactory>,
        slots: Arc<tokio::sync::Semaphore>,
        spawn: F,
    ) -> Arc<Self>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
        F: Fn(Arc<Stream>, std::sync::Weak<Self>, tokio::sync::OwnedSemaphorePermit)
            + Send
            + Sync
            + 'static,
    {
        let (reader, writer) = tokio::io::split(io);
        let mut session = Self::new_server(reader, writer, padding);
        Arc::new_cyclic(|weak| {
            let weak = weak.clone();
            let spawner: InboundSpawner = Arc::new(move |stream, permit| {
                spawn(stream, weak.clone(), permit);
            });
            session.set_stream_spawner(slots, spawner);
            session
        })
    }

    /// Drive the session's read loop and its single writer task until
    /// the session dies — peer EOF, io error, or a protocol violation
    /// that `handle_frame` already closed it for. The caller still owns
    /// stream dispatch; this is the keepalive.
    ///
    /// Both halves are polled IN THIS TASK rather than spawned:
    /// aborting `run_server` drops them with it, and once either half
    /// finishes the survivor is polled concurrently with `close()` so a
    /// half holding the physical writer can release it instead of
    /// deadlocking teardown (NEW-01 / F07).
    pub async fn run_server(self: &Arc<Self>) {
        let recv = self.recv_loop();
        let writer = self.process_stream_data();
        tokio::pin!(recv);
        tokio::pin!(writer);
        let recv_ended = tokio::select! {
            _ = &mut recv => true,
            _ = &mut writer => false,
        };
        self.initiate_close();
        if recv_ended {
            let _ = tokio::join!(writer, self.close());
        } else {
            let _ = tokio::join!(recv, self.close());
        }
    }

    /// The stream-accept ACK the spec schedules: exactly one empty
    /// SynAck for a v2+ peer, none for v1. The production listener calls
    /// this after a TCP destination parses and validates, and right
    /// after the UoT marker is recognized — before any dial — so a
    /// blocked rule lookup cannot reorder it behind stream data.
    ///
    /// Awaiting the queue completion is deliberate: the caller that
    /// then hands the stream to routing can test "ACK precedes first
    /// data" deterministically.
    ///
    /// Takes the stream INSTANCE, not a bare sid: if a FIN already
    /// retired it and the SID has since been recycled, the ACK must
    /// not bless a different stream living under the same id (F05).
    pub async fn handshake_success(&self, stream: &Arc<Stream>) -> Result<()> {
        {
            let streams = self.streams.read().await;
            match streams.get(&stream.id()) {
                Some(current) if Arc::ptr_eq(current, stream) => {}
                _ => {
                    return Err(AnyTlsError::Protocol(format!(
                        "stream {} already retired before SynAck",
                        stream.id()
                    )));
                }
            }
        }
        if self.peer_version() >= 2 {
            // Owner-gated admission: the pre-check above proves the
            // instance is registered NOW, but the write commits later —
            // the writer rechecks at commit so a retirement landing in
            // the gap strands this SynAck instead of blessing a
            // recycled sid (F05).
            self.write_control_frame_owned(
                Frame::control(Command::SynAck, stream.id()),
                Some(Arc::downgrade(stream)),
            )
            .await?;
        }
        Ok(())
    }

    pub async fn enqueue_handshake_success(&self, stream: &Arc<Stream>) -> Result<()> {
        {
            let streams = self.streams.read().await;
            match streams.get(&stream.id()) {
                Some(current) if Arc::ptr_eq(current, stream) => {}
                _ => {
                    return Err(AnyTlsError::Protocol(format!(
                        "stream {} already retired before SynAck",
                        stream.id()
                    )));
                }
            }
        }
        if self.peer_version() >= 2 {
            let synack = Frame::control(Command::SynAck, stream.id());
            let owner = Some(Arc::downgrade(stream));
            if let Some(synack) = self
                .stream_data_tx
                .try_enqueue_frame_owned(synack, owner.clone())?
            {
                let result = time::timeout(
                    CONTROL_WRITE_TIMEOUT,
                    self.stream_data_tx.enqueue_frame_owned(synack, owner),
                )
                .await;
                self.time_driver_proven
                    .store(true, std::sync::atomic::Ordering::Release);
                match result {
                    Ok(res) => res?,
                    Err(_) => return Err(AnyTlsError::Protocol("control write deadline".into())),
                }
            }
        }
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.close_notify.notify_waiters();
    }
}

fn fire_owner_ends(ends: Vec<(OwnerEndCallback, OwnerEnd)>) {
    for (callback, kind) in ends {
        callback(kind);
    }
}

/// Minimum spare window before rolling a shared `recv_loop` slab: fits one
/// 32 KiB Go `io.Copy` Push frame (two TLS records).
const RECV_MIN_HEADERLESS_WINDOW: usize = 32 * 1024 + HEADER_OVERHEAD_SIZE;

/// Target `recv_loop` slab capacity: fits two 32 KiB Go `io.Copy` Push frames
/// or one max-size (`u16::MAX`) frame without tail spillover.
const RECV_BUF_CHUNK: usize = 2 * RECV_MIN_HEADERLESS_WINDOW;
/// Bounded spare-slab cache per `recv_loop`: covers `CLIENT_RECV_WINDOW_FRAMES`
/// (4) and server `MAX_STREAM_PENDING` (256 KiB = 4 × 64 KiB) so full-duplex
/// backpressure recycles slabs in place instead of churning 128 KiB large pages.
const RECV_SPARE_SLABS: usize = 6;

fn park_recv_slab(spare_slabs: &mut Vec<BytesMut>, slab: BytesMut) {
    if spare_slabs.len() < RECV_SPARE_SLABS {
        spare_slabs.push(slab);
    } else {
        spare_slabs.rotate_left(1);
        *spare_slabs.last_mut().expect("non-empty spare_slabs") = slab;
    }
}

/// Reclaim or reserve `recv_loop`'s reassembly buffer ahead of `read_buf`.
///
/// Uniquely-owned slabs reclaim in place (including 64 KiB slabs capped by
/// `BytesMut`'s inline `original_capacity` representation). When downstream
/// queues hold multiple frames on prior slabs, `spare_slabs` recycles up to
/// `RECV_SPARE_SLABS` slabs across pipelined bulk reads without heap churn.
fn prepare_recv_buffer(buffer: &mut BytesMut, spare_slabs: &mut Vec<BytesMut>) {
    debug_assert!(spare_slabs.iter().all(BytesMut::is_empty));
    let len = buffer.len();
    if len < HEADER_OVERHEAD_SIZE {
        let need_full = RECV_BUF_CHUNK.saturating_sub(len);
        let need_min = RECV_MIN_HEADERLESS_WINDOW.saturating_sub(len);
        if !buffer.try_reclaim(need_full) && !buffer.try_reclaim(need_min) {
            let mut reclaimed_idx = None;
            for (idx, slot) in spare_slabs.iter_mut().enumerate() {
                if slot.try_reclaim(RECV_BUF_CHUNK) || slot.try_reclaim(RECV_MIN_HEADERLESS_WINDOW)
                {
                    reclaimed_idx = Some(idx);
                    break;
                }
            }
            if let Some(idx) = reclaimed_idx {
                let slot = &mut spare_slabs[idx];
                if len > 0 {
                    slot.extend_from_slice(buffer);
                    buffer.clear();
                }
                std::mem::swap(buffer, slot);
            } else {
                let mut fresh = BytesMut::with_capacity(RECV_BUF_CHUNK);
                if len > 0 {
                    fresh.extend_from_slice(buffer);
                    buffer.clear();
                }
                let old = std::mem::replace(buffer, fresh);
                park_recv_slab(spare_slabs, old);
                return;
            }
        }
    }
    let len = buffer.len();
    let spare = buffer.capacity() - len;
    let frame_data_len = if len >= HEADER_OVERHEAD_SIZE {
        Some(u16::from_be_bytes([buffer[5], buffer[6]]) as usize)
    } else {
        None
    };
    let additional = pre_read_reserve_additional(len, spare, frame_data_len);
    if additional > 0 {
        let total = len + additional;
        if total <= RECV_BUF_CHUNK {
            for slot in spare_slabs.iter_mut() {
                if slot.try_reclaim(RECV_BUF_CHUNK) {
                    slot.extend_from_slice(buffer);
                    buffer.clear();
                    std::mem::swap(buffer, slot);
                    return;
                }
            }
        }
        buffer.reserve(additional);
    }
}

/// Spare capacity `recv_loop` guarantees before `read_buf`.
///
/// Uniquely-owned buffers reclaim via `try_reclaim` in `prepare_recv_buffer`.
/// When queued payloads keep the current slab shared, headerless reads reuse it
/// down to `RECV_MIN_HEADERLESS_WINDOW` before rolling to a fresh
/// `RECV_BUF_CHUNK` slab so small and 32 KiB frames pack without stranding
/// half-empty slabs.
pub(crate) fn pre_read_reserve_additional(
    len: usize,
    spare: usize,
    frame_data_len: Option<usize>,
) -> usize {
    match frame_data_len {
        Some(data_len) => {
            let missing = (HEADER_OVERHEAD_SIZE + data_len).saturating_sub(len);
            if spare < missing { missing } else { 0 }
        }
        None => {
            if spare < RECV_MIN_HEADERLESS_WINDOW.saturating_sub(len) {
                RECV_BUF_CHUNK.saturating_sub(len)
            } else {
                0
            }
        }
    }
}

/// A queued frame mid-drain. The budget permit rides inside so it is
/// held through the physical write.
enum WireFrame {
    /// Pre-encoded wire header + the owned `Bytes` payload (which moves
    /// to the wire unmodified — no copy).
    Split {
        cmd: Command,
        stream_id: u32,
        header: [u8; HEADER_OVERHEAD_SIZE],
        data: Bytes,
        _permit: Option<WritePermit>,
        _control: Option<ControlTicket>,
        completion: Option<oneshot::Sender<Result<()>>>,
        owner: Option<std::sync::Weak<Stream>>,
        abandoned: Option<Arc<std::sync::atomic::AtomicBool>>,
        fin_commit: Option<LocalFinCommitToken>,
    },
    /// `[header | payload]` already contiguous in one `BytesMut` — the
    /// headroom path from `Stream::poll_write_bytes_data`. Kept mutable so
    /// the session writer can reclaim and pool the 64 KiB slab after writing.
    Wire {
        wire: BytesMut,
        _permit: Option<WritePermit>,
        completion: Option<oneshot::Sender<Result<()>>>,
    },
}

#[derive(Clone, Copy)]
enum RejectedWrite {
    Abandoned,
    RetiredOwner,
}

impl RejectedWrite {
    fn into_error(self) -> AnyTlsError {
        match self {
            Self::Abandoned => AnyTlsError::Protocol("control write deadline".into()),
            Self::RetiredOwner => AnyTlsError::StreamClosed,
        }
    }
}

impl WireFrame {
    fn rejection(&self, streams: &HashMap<u32, Arc<Stream>>) -> Option<RejectedWrite> {
        let Self::Split {
            cmd,
            stream_id,
            owner,
            abandoned,
            ..
        } = self
        else {
            return None;
        };
        if abandoned
            .as_ref()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire))
        {
            return Some(RejectedWrite::Abandoned);
        }
        if matches!(cmd, Command::Fin | Command::SynAck)
            && let Some(owner) = owner
            && !streams
                .get(stream_id)
                .is_some_and(|current| owner.as_ptr() == Arc::as_ptr(current))
        {
            return Some(RejectedWrite::RetiredOwner);
        }
        None
    }

    /// Encoded byte length of this frame on the wire.
    fn wire_len(&self) -> usize {
        match self {
            WireFrame::Split { data, .. } => HEADER_OVERHEAD_SIZE + data.len(),
            WireFrame::Wire { wire, .. } => wire.len(),
        }
    }

    /// Append this frame's wire image to `scratch` (non-vectored and
    /// padding paths — the contiguous arm copies nothing, it extends
    /// straight from the owned `Bytes`).
    fn encode_into(&self, scratch: &mut BytesMut) {
        match self {
            WireFrame::Split { header, data, .. } => {
                scratch.extend_from_slice(header);
                scratch.extend_from_slice(data);
            }
            WireFrame::Wire { wire, .. } => scratch.extend_from_slice(wire),
        }
    }

    fn completion(&mut self) -> &mut Option<oneshot::Sender<Result<()>>> {
        match self {
            WireFrame::Split { completion, .. } | WireFrame::Wire { completion, .. } => completion,
        }
    }

    fn has_completion(&self) -> bool {
        match self {
            WireFrame::Split { completion, .. } | WireFrame::Wire { completion, .. } => {
                completion.is_some()
            }
        }
    }
}

/// One batch outcome fans out to every waiter of the drain;
/// `AnyTlsError` is not `Clone`, so each waiter gets an equivalent error.
pub(super) fn clone_result<T>(result: &Result<T>) -> Result<()> {
    match result {
        Ok(_) => Ok(()),
        Err(e) => Err(match e {
            AnyTlsError::Io(e) => AnyTlsError::Io(std::io::Error::new(e.kind(), e.to_string())),
            AnyTlsError::Protocol(s) => AnyTlsError::Protocol(s.clone()),
            _ => AnyTlsError::SessionClosed,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::padding::PaddingFactory;
    use crate::session::writer::{MAX_FRAME_PAYLOAD, QUEUED_FRAMES};
    use tokio::io::{DuplexStream, duplex};

    /// 创建一对连接的双工流（用于测试）
    fn create_connected_streams() -> (DuplexStream, DuplexStream) {
        duplex(8192)
    }

    /// 创建测试用的 PaddingFactory
    fn create_test_padding() -> Arc<PaddingFactory> {
        use crate::padding::DEFAULT_PADDING_SCHEME;
        Arc::new(PaddingFactory::new(DEFAULT_PADDING_SCHEME.as_bytes()).unwrap())
    }

    async fn read_frame(peer: &mut DuplexStream) -> Frame {
        time::timeout(Duration::from_secs(2), async {
            let mut header = [0; 7];
            peer.read_exact(&mut header).await.unwrap();
            let mut data = vec![0; u16::from_be_bytes([header[5], header[6]]) as usize];
            peer.read_exact(&mut data).await.unwrap();
            Frame::with_data(
                Command::from(header[0]),
                u32::from_be_bytes(header[1..5].try_into().unwrap()),
                Bytes::from(data),
            )
        })
        .await
        .expect("frame writer stalled")
    }

    #[tokio::test]
    async fn enqueued_syn_survives_immediate_stream_close() {
        let (io, mut peer) = duplex(4);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_server(reader, writer, create_test_padding()));
        let worker = Arc::clone(&session);
        let task = tokio::spawn(async move { worker.process_stream_data().await });

        // The SYN enqueue is atomic: once `open_stream` returns, the
        // session writer owns the frame — closing the stream at once
        // cannot tear it, and the close's FIN lands behind it in the
        // same FIFO.
        let (stream, _synack_rx) = session.open_stream().await.unwrap();
        stream.close();

        // SYN is seven bytes but the wire only holds four — the writer
        // must still emit all of it, in order, before the FIN.
        assert_eq!(peer.read_u8().await.unwrap(), u8::from(Command::Syn));
        let mut tail = [0; 6];
        peer.read_exact(&mut tail).await.unwrap();
        assert_eq!(tail, [0, 0, 0, 1, 0, 0]);
        assert_eq!(read_frame(&mut peer).await, Frame::control(Command::Fin, 1));
        // Eviction runs on the writer task right after the wire write.
        for _ in 0..50 {
            if !session.has_active_streams().await {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(!session.has_active_streams().await);
        assert!(session.stream_receive_tx.read().await.is_empty());

        let next_session = Arc::clone(&session);
        let next = tokio::spawn(async move { next_session.open_stream().await.unwrap().0 });
        assert_eq!(read_frame(&mut peer).await, Frame::control(Command::Syn, 2));
        next.await.unwrap().close();
        assert_eq!(read_frame(&mut peer).await, Frame::control(Command::Fin, 2));
        session.close().await.unwrap();
        task.await.unwrap().unwrap();
    }

    /// An `AsyncWrite` that records every byte and counts write/flush
    /// calls — the seam for asserting a drained batch is ONE wire write.
    struct RecordingWriter {
        bytes: Arc<std::sync::Mutex<Vec<u8>>>,
        writes: Arc<std::sync::atomic::AtomicUsize>,
        flushes: Arc<std::sync::atomic::AtomicUsize>,
        vectored: bool,
    }

    impl tokio::io::AsyncWrite for RecordingWriter {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.bytes.lock().unwrap().extend_from_slice(buf);
            self.writes
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_write_vectored(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            bufs: &[std::io::IoSlice<'_>],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let mut total = 0;
            for buf in bufs {
                self.bytes.lock().unwrap().extend_from_slice(buf);
                total += buf.len();
            }
            self.writes
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            std::task::Poll::Ready(Ok(total))
        }
        fn is_write_vectored(&self) -> bool {
            self.vectored
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.flushes
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    struct FlushBoundaryState {
        bytes: Vec<u8>,
        release_suffix: bool,
        waker: Option<std::task::Waker>,
    }

    struct FlushBoundaryWriter {
        state: Arc<std::sync::Mutex<FlushBoundaryState>>,
        writes: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl tokio::io::AsyncWrite for FlushBoundaryWriter {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let write_index = self.writes.load(std::sync::atomic::Ordering::SeqCst);
            let mut state = self.state.lock().unwrap();
            if write_index == 0 {
                state.bytes.extend_from_slice(buf);
                self.writes
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return std::task::Poll::Ready(Ok(buf.len()));
            }
            if state.release_suffix {
                state.bytes.extend_from_slice(buf);
                self.writes
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return std::task::Poll::Ready(Err(std::io::Error::other("suffix failed")));
            }
            state.waker = Some(cx.waker().clone());
            std::task::Poll::Pending
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn final6_flush_completion_is_a_physical_batch_boundary() {
        let state = Arc::new(std::sync::Mutex::new(FlushBoundaryState {
            bytes: Vec::new(),
            release_suffix: false,
            waker: None,
        }));
        let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let writer = FlushBoundaryWriter {
            state: Arc::clone(&state),
            writes: Arc::clone(&writes),
        };
        let session = Arc::new(Session::new_server(
            tokio::io::empty(),
            writer,
            create_test_padding(),
        ));
        session
            .stream_data_tx
            .enqueue_frame(Frame::data(1, Bytes::from_static(b"prefix")))
            .await
            .unwrap();
        let (_tx, rx) = mpsc::unbounded_channel();
        let (stream, _) = Stream::new(
            1,
            crate::session::StreamReader::new(1, rx),
            session.stream_data_tx.clone(),
        );
        let flush = stream.flush_data();
        tokio::pin!(flush);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(flush.as_mut().poll(&mut cx).is_pending());
        session
            .stream_data_tx
            .enqueue_frame(Frame::data(1, Bytes::from_static(b"suffix")))
            .await
            .unwrap();

        let worker = Arc::clone(&session);
        let task = tokio::spawn(async move { worker.process_stream_data().await });
        time::timeout(Duration::from_secs(2), flush)
            .await
            .expect("prefix flush barrier must complete while suffix is blocked")
            .unwrap();
        let prefix_len = 7 + b"prefix".len();
        assert_eq!(state.lock().unwrap().bytes.len(), prefix_len);
        assert_eq!(writes.load(std::sync::atomic::Ordering::SeqCst), 1);

        let waker = state
            .lock()
            .unwrap()
            .waker
            .take()
            .expect("suffix write parked");
        state.lock().unwrap().release_suffix = true;
        waker.wake();
        let _ = time::timeout(Duration::from_secs(2), task).await;
    }

    struct SuffixGateState {
        bytes: Vec<u8>,
        release: bool,
        waker: Option<std::task::Waker>,
    }

    struct SuffixGateWriter {
        state: Arc<std::sync::Mutex<SuffixGateState>>,
    }

    impl tokio::io::AsyncWrite for SuffixGateWriter {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let mut state = self.state.lock().unwrap();
            if buf.windows(b"suffix".len()).any(|w| w == b"suffix") && !state.release {
                state.waker = Some(cx.waker().clone());
                return std::task::Poll::Pending;
            }
            state.bytes.extend_from_slice(buf);
            if buf.windows(b"suffix".len()).any(|w| w == b"suffix") {
                return std::task::Poll::Ready(Err(std::io::Error::other("suffix failed")));
            }
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn final7_first_flush_completion_is_also_a_batch_boundary() {
        let state = Arc::new(std::sync::Mutex::new(SuffixGateState {
            bytes: Vec::new(),
            release: false,
            waker: None,
        }));
        let session = Arc::new(Session::new_server(
            tokio::io::empty(),
            SuffixGateWriter {
                state: Arc::clone(&state),
            },
            create_test_padding(),
        ));
        let (_tx, rx) = mpsc::unbounded_channel();
        let (stream, _) = Stream::new(
            1,
            crate::session::StreamReader::new(1, rx),
            session.stream_data_tx.clone(),
        );
        let flush = stream.flush_data();
        tokio::pin!(flush);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(flush.as_mut().poll(&mut cx).is_pending());
        session
            .stream_data_tx
            .enqueue_frame(Frame::data(1, Bytes::from_static(b"suffix")))
            .await
            .unwrap();

        let worker = Arc::clone(&session);
        let task = tokio::spawn(async move { worker.process_stream_data().await });
        time::timeout(Duration::from_secs(2), flush)
            .await
            .expect("empty leading flush must not wait for the suffix")
            .unwrap();
        assert!(state.lock().unwrap().bytes.is_empty());
        let waker = state
            .lock()
            .unwrap()
            .waker
            .take()
            .expect("suffix write parked");
        state.lock().unwrap().release = true;
        waker.wake();
        let _ = time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn final7_bootstrap_flush_none_does_not_split_batch() {
        let bytes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let flushes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let writer = RecordingWriter {
            bytes: Arc::clone(&bytes),
            writes: Arc::clone(&writes),
            flushes: Arc::clone(&flushes),
            vectored: false,
        };
        let session = Arc::new(Session::new_server(
            tokio::io::empty(),
            writer,
            create_test_padding(),
        ));
        session.stream_data_tx.enqueue_flush_marker().unwrap();
        session
            .stream_data_tx
            .enqueue_frame(Frame::data(1, Bytes::from_static(b"after-none")))
            .await
            .unwrap();
        let worker = Arc::clone(&session);
        let task = tokio::spawn(async move { worker.process_stream_data().await });
        for _ in 0..20 {
            if writes.load(std::sync::atomic::Ordering::SeqCst) != 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(writes.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(!bytes.lock().unwrap().is_empty());
        session.initiate_close();
        let _ = time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn open_stream_with_initial_frames_coalesces_syn_and_addr_into_one_write() {
        let bytes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let flushes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let writer = RecordingWriter {
            bytes: Arc::clone(&bytes),
            writes: Arc::clone(&writes),
            flushes: Arc::clone(&flushes),
            vectored: false,
        };
        let mut session = Session::new_client(
            tokio::io::empty(),
            writer,
            create_test_padding().into_shared(),
            None,
        );
        session.send_padding = false;
        let session = Arc::new(session);
        session.disable_buffering();

        let worker = Arc::clone(&session);
        let task = tokio::spawn(async move { worker.process_stream_data().await });

        let addr = Bytes::from_static(&[0x01, 127, 0, 0, 1, 0x01, 0xbb]);
        let stream = session
            .open_stream_with_initial_frames(addr.clone(), None, None)
            .await
            .unwrap();
        time::timeout(Duration::from_secs(2), stream.flush_data())
            .await
            .expect("flush must resolve")
            .unwrap();

        assert_eq!(writes.load(std::sync::atomic::Ordering::SeqCst), 1);
        let mut expected = Vec::new();
        expected.push(u8::from(Command::Syn));
        expected.extend_from_slice(&stream.id().to_be_bytes());
        expected.extend_from_slice(&0u16.to_be_bytes());
        expected.push(u8::from(Command::Push));
        expected.extend_from_slice(&stream.id().to_be_bytes());
        expected.extend_from_slice(&(addr.len() as u16).to_be_bytes());
        expected.extend_from_slice(&addr);
        assert_eq!(*bytes.lock().unwrap(), expected);

        session.initiate_close();
        let _ = time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn multi_frame_large_wire_batch_bypasses_encode_scratch() {
        let bytes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let flushes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let writer = RecordingWriter {
            bytes: Arc::clone(&bytes),
            writes: Arc::clone(&writes),
            flushes: Arc::clone(&flushes),
            vectored: false,
        };
        let session = Arc::new(Session::new_server(
            tokio::io::empty(),
            writer,
            create_test_padding(),
        ));
        let (scratch_tx, mut scratch_rx) = mpsc::unbounded_channel();
        *session.scratch_probe.lock().unwrap() = Some(scratch_tx);

        let payload_len = 20 * 1024;
        let mut wire1 = BytesMut::with_capacity(HEADER_OVERHEAD_SIZE + payload_len);
        wire1.extend_from_slice(&[u8::from(Command::Push), 0, 0, 0, 1]);
        wire1.extend_from_slice(&(payload_len as u16).to_be_bytes());
        wire1.resize(HEADER_OVERHEAD_SIZE + payload_len, 0xaa);
        let mut wire2 = BytesMut::with_capacity(HEADER_OVERHEAD_SIZE + payload_len);
        wire2.extend_from_slice(&[u8::from(Command::Push), 0, 0, 0, 1]);
        wire2.extend_from_slice(&(payload_len as u16).to_be_bytes());
        wire2.resize(HEADER_OVERHEAD_SIZE + payload_len, 0xbb);

        let mut expected = Vec::with_capacity(wire1.len() + wire2.len());
        expected.extend_from_slice(&wire1);
        expected.extend_from_slice(&wire2);

        let p1 = session.stream_data_tx.budget.acquire_owned().await.unwrap();
        let p2 = session.stream_data_tx.budget.acquire_owned().await.unwrap();
        let wake = session
            .stream_data_tx
            .submit_data_batch(|q| {
                q.push_back(WriteRequest::Wire {
                    wire: wire1,
                    _permit: Some(p1),
                    completion: None,
                });
                q.push_back(WriteRequest::Wire {
                    wire: wire2,
                    _permit: Some(p2),
                    completion: None,
                });
            })
            .unwrap();
        session.stream_data_tx.dispatch(wake);

        let (_rx_sender, rx) = mpsc::unbounded_channel();
        let (stream, _) = Stream::new(
            1,
            crate::session::StreamReader::new(1, rx),
            session.stream_data_tx.clone(),
        );
        let flush = stream.flush_data();
        let worker = Arc::clone(&session);
        let task = tokio::spawn(async move { worker.process_stream_data().await });
        time::timeout(Duration::from_secs(2), flush)
            .await
            .expect("flush must resolve")
            .unwrap();

        assert_eq!(writes.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(flushes.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(*bytes.lock().unwrap(), expected);
        let mut observed = false;
        while let Ok((cap, _)) = scratch_rx.try_recv() {
            observed = true;
            assert!(
                cap <= ENCODE_SCRATCH_BASELINE,
                "large Wire frames must not grow encode_scratch (got {cap})"
            );
        }
        assert!(observed);

        session.initiate_close();
        let _ = time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn skipped_flush_followed_by_rejected_frame_still_flushes_writer() {
        struct GatedFlushWriter {
            on_first_write: Option<tokio::sync::oneshot::Sender<()>>,
            allow_finish: Option<tokio::sync::oneshot::Receiver<()>>,
            flushes: Arc<std::sync::atomic::AtomicUsize>,
            flushed_notify: Arc<tokio::sync::Notify>,
            buf: Vec<u8>,
        }

        impl AsyncWrite for GatedFlushWriter {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                if let Some(tx) = self.on_first_write.take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.allow_finish.as_mut() {
                    match std::pin::Pin::new(rx).poll(cx) {
                        std::task::Poll::Pending => return std::task::Poll::Pending,
                        std::task::Poll::Ready(_) => {
                            self.allow_finish = None;
                        }
                    }
                }
                self.buf.extend_from_slice(buf);
                std::task::Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                self.flushes
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                self.flushed_notify.notify_waiters();
                std::task::Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
        }

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let flushes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let flushed_notify = Arc::new(tokio::sync::Notify::new());
        let writer = GatedFlushWriter {
            on_first_write: Some(entered_tx),
            allow_finish: Some(release_rx),
            flushes: Arc::clone(&flushes),
            flushed_notify: Arc::clone(&flushed_notify),
            buf: Vec::new(),
        };
        let session = Arc::new(Session::new_server(
            tokio::io::empty(),
            writer,
            create_test_padding(),
        ));

        session
            .stream_data_tx
            .enqueue_frame(Frame::data(1, Bytes::from_static(b"batch-1")))
            .await
            .unwrap();

        let worker = Arc::clone(&session);
        let task = tokio::spawn(async move { worker.process_stream_data().await });
        entered_rx.await.unwrap();

        // Enqueue an already-abandoned control frame while Batch 1 is mid-write
        // so Batch 1 sees `!receiver.is_empty()` and skips its flush, then
        // Batch 2 rejects the abandoned frame and must still flush Batch 1.
        let abandoned = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let abandoned_write = session.stream_data_tx.write_frame_cancellable(
            Frame::control(Command::HeartRequest, 0),
            None,
            Some(abandoned),
        );
        tokio::pin!(abandoned_write);
        let mut noop_cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(abandoned_write.as_mut().poll(&mut noop_cx).is_pending());

        let notified = flushed_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let _ = release_tx.send(());

        time::timeout(Duration::from_secs(2), notified)
            .await
            .expect("dirty_flush must flush prior batch after follow-up frame is rejected");
        assert!(abandoned_write.await.is_err());
        assert_eq!(flushes.load(std::sync::atomic::Ordering::SeqCst), 1);

        session.initiate_close();
        let _ = time::timeout(Duration::from_secs(2), task).await;
    }

    /// N queued frames must reach the wire as ONE write under ONE writer
    /// lock + ONE flush — the drain-batch contract — on both the vectored
    /// and the contiguous write paths, in queue FIFO order.
    #[tokio::test]
    async fn queued_frames_write_as_one_batch() {
        for vectored in [true, false] {
            let bytes = Arc::new(std::sync::Mutex::new(Vec::new()));
            let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let flushes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let writer = RecordingWriter {
                bytes: Arc::clone(&bytes),
                writes: Arc::clone(&writes),
                flushes: Arc::clone(&flushes),
                vectored,
            };
            let session = Arc::new(Session::new_server(
                tokio::io::empty(),
                writer,
                create_test_padding(),
            ));

            // Queue everything BEFORE the writer task starts, so its very
            // first recv+try_recv pass sees the full batch.
            const N: u8 = 8;
            for i in 0..N {
                session
                    .stream_data_tx
                    .enqueue_frame(Frame::data(1, Bytes::from(vec![i; 4])))
                    .await
                    .unwrap();
            }
            // The Flush marker is the barrier: it resolves once the batch
            // that carries it has been written + flushed.
            let (_rx_sender, rx) = mpsc::unbounded_channel();
            let (stream, _) = Stream::new(
                1,
                crate::session::StreamReader::new(1, rx),
                session.stream_data_tx.clone(),
            );
            let flush = stream.flush_data();
            tokio::pin!(flush);
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(flush.as_mut().poll(&mut cx).is_pending());

            let worker = Arc::clone(&session);
            let task = tokio::spawn(async move { worker.process_stream_data().await });
            time::timeout(Duration::from_secs(2), flush)
                .await
                .expect("flush barrier must resolve")
                .unwrap();

            assert_eq!(
                writes.load(std::sync::atomic::Ordering::Relaxed),
                1,
                "a drained batch must be a single write call (vectored={vectored})"
            );
            assert_eq!(
                flushes.load(std::sync::atomic::Ordering::Relaxed),
                1,
                "a drained batch must flush once (vectored={vectored})"
            );

            let mut expect = Vec::new();
            for i in 0..N {
                expect.push(u8::from(Command::Push));
                expect.extend_from_slice(&1u32.to_be_bytes());
                expect.extend_from_slice(&4u16.to_be_bytes());
                expect.extend_from_slice(&[i; 4]);
            }
            assert_eq!(
                *bytes.lock().unwrap(),
                expect,
                "wire image must be the frames in FIFO order (vectored={vectored})"
            );

            session.close().await.unwrap();
            task.await.unwrap().unwrap();
        }
    }

    const BASELINE_SCRATCH: usize = MAX_FRAME_PAYLOAD + HEADER_OVERHEAD_SIZE;
    const FULL_BURST_WIRE: usize = QUEUED_FRAMES * BASELINE_SCRATCH;
    const SCRATCH_COOLDOWN: Duration = Duration::from_millis(100);

    fn nonvectored_recording_writer() -> RecordingWriter {
        RecordingWriter {
            bytes: Arc::new(std::sync::Mutex::new(Vec::new())),
            writes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            flushes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            vectored: false,
        }
    }

    fn scratch_test_session(writer: RecordingWriter, padded: bool) -> Arc<Session> {
        let padding = create_test_padding();
        let stop = padding.stop();
        let session = Session::new_client(tokio::io::empty(), writer, padding.into_shared(), None);
        if !padded {
            session
                .pkt_counter
                .store(stop, std::sync::atomic::Ordering::Relaxed);
        }
        Arc::new(session)
    }

    fn scratch_timer_test_session(writer: RecordingWriter, padded: bool) -> Arc<Session> {
        let session = scratch_test_session(writer, padded);
        session
            .time_driver_proven
            .store(true, std::sync::atomic::Ordering::Relaxed);
        session
    }

    fn install_scratch_probe(session: &Session) -> mpsc::UnboundedReceiver<(usize, usize)> {
        let (tx, rx) = mpsc::unbounded_channel();
        *session.scratch_probe.lock().unwrap() = Some(tx);
        rx
    }

    async fn scratch_report(
        rx: &mut mpsc::UnboundedReceiver<(usize, usize)>,
    ) -> Option<(usize, usize)> {
        for _ in 0..100 {
            if let Ok(report) = rx.try_recv() {
                return Some(report);
            }
            tokio::task::yield_now().await;
        }
        None
    }

    async fn require_scratch_report(
        rx: &mut mpsc::UnboundedReceiver<(usize, usize)>,
    ) -> (usize, usize) {
        scratch_report(rx)
            .await
            .expect("writer did not report scratch state")
    }

    fn bulk_stream(session: &Arc<Session>) -> crate::session::StreamIo {
        let (_tx, rx) = mpsc::unbounded_channel();
        let (stream, _) = Stream::new(
            1,
            crate::session::StreamReader::new(1, rx),
            session.stream_data_tx.clone(),
        );
        crate::session::StreamIo::new(Arc::new(stream))
    }

    async fn submit_max_frame_burst(stream: &mut crate::session::StreamIo, frames: usize) {
        let payload = vec![1u8; frames * MAX_FRAME_PAYLOAD];
        let mut slot = Some(BytesMut::from(&payload[..]));
        // Nonzero payload cannot be mistaken for caller-reserved headroom, so
        // the atomic multi-frame admission stays on the Split-frame path that
        // encodes through the session scratch.
        std::future::poll_fn(|cx| stream.poll_write_bytes_data(cx, &mut slot))
            .await
            .unwrap();
        assert!(slot.is_none());
    }

    async fn submit_full_burst(stream: &mut crate::session::StreamIo) {
        submit_max_frame_burst(stream, QUEUED_FRAMES).await;
    }

    async fn submit_small_write(session: &Session) {
        session
            .stream_data_tx
            .enqueue_frame(Frame::data(1, Bytes::from_static(b"x")))
            .await
            .unwrap();
    }

    fn spawn_scratch_writer(session: &Arc<Session>) -> tokio::task::JoinHandle<Result<()>> {
        let worker = Arc::clone(session);
        tokio::spawn(async move { worker.process_stream_data().await })
    }

    /// A maximum-size drain may keep its large allocation through back-to-back
    /// bursts, but small writes must not renew that retention forever: after
    /// the cooldown the scratch returns to baseline and subsequent small
    /// batches reuse the replacement without reallocating it.
    #[tokio::test(start_paused = true)]
    async fn burst_then_small_write() {
        let writer = nonvectored_recording_writer();
        let session = scratch_timer_test_session(writer, false);
        let mut scratch_rx = install_scratch_probe(&session);
        let mut bulk = bulk_stream(&session);

        submit_full_burst(&mut bulk).await;
        let task = spawn_scratch_writer(&session);
        let burst = require_scratch_report(&mut scratch_rx).await;
        assert!(
            burst.0 >= FULL_BURST_WIRE,
            "{QUEUED_FRAMES} maximum-size frames must grow scratch to the full batch: {burst:?}"
        );

        submit_small_write(&session).await;
        let small = require_scratch_report(&mut scratch_rx).await;
        assert_eq!(
            small, burst,
            "a small write inside the grace period must reuse the burst allocation"
        );

        time::advance(SCRATCH_COOLDOWN / 2).await;
        tokio::task::yield_now().await;
        submit_full_burst(&mut bulk).await;
        let second_burst = require_scratch_report(&mut scratch_rx).await;
        assert_eq!(
            second_burst, burst,
            "a second burst inside the grace period must reuse the same scratch"
        );

        time::advance(SCRATCH_COOLDOWN - Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        submit_small_write(&session).await;
        let within_grace = require_scratch_report(&mut scratch_rx).await;
        assert_eq!(
            within_grace, burst,
            "the renewed deadline must survive the first burst's original expiry"
        );

        time::advance(Duration::from_millis(2)).await;
        let trimmed = require_scratch_report(&mut scratch_rx).await;
        assert_eq!(trimmed.0, BASELINE_SCRATCH);

        submit_small_write(&session).await;
        let first_small = require_scratch_report(&mut scratch_rx).await;
        assert_eq!(
            first_small.0, BASELINE_SCRATCH,
            "small writes past the cooldown must not retain the burst allocation"
        );
        submit_small_write(&session).await;
        let second_small = require_scratch_report(&mut scratch_rx).await;
        assert_eq!(
            second_small, first_small,
            "baseline scratch must have a stable allocation across small writes"
        );

        session.close().await.unwrap();
        task.await.unwrap().unwrap();
    }

    /// The idle-pool case: no later write is needed to trigger expiry, the
    /// writer loop trims retained scratch while waiting for the next batch.
    #[tokio::test(start_paused = true)]
    async fn burst_then_silence_trims_writer_scratch() {
        let writer = nonvectored_recording_writer();
        let session = scratch_timer_test_session(writer, false);
        let mut scratch_rx = install_scratch_probe(&session);
        let mut bulk = bulk_stream(&session);

        submit_full_burst(&mut bulk).await;
        let task = spawn_scratch_writer(&session);
        let burst = require_scratch_report(&mut scratch_rx).await;
        assert!(burst.0 >= FULL_BURST_WIRE);

        time::advance(SCRATCH_COOLDOWN + Duration::from_millis(1)).await;
        let trimmed = require_scratch_report(&mut scratch_rx).await;
        assert_eq!(trimmed.0, BASELINE_SCRATCH);

        session.close().await.unwrap();
        task.await.unwrap().unwrap();
    }

    /// A data-only writer batch must not be the first timer use in the
    /// process: direct library callers may run Tokio without enable_time.
    /// The control paths already have their own timeout contract, but these
    /// five PUSH frames and their flush do not.
    #[test]
    fn data_only_burst_does_not_require_time_driver() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let writer = nonvectored_recording_writer();
            let writes = Arc::clone(&writer.writes);
            let session = scratch_test_session(writer, false);
            let mut bulk = bulk_stream(&session);

            submit_max_frame_burst(&mut bulk, 5).await;
            let task = spawn_scratch_writer(&session);
            bulk.flush().await.unwrap();
            assert_eq!(writes.load(std::sync::atomic::Ordering::Relaxed), 1);
            for _ in 0..10 {
                tokio::task::yield_now().await;
                assert!(
                    !task.is_finished(),
                    "data-only writer must not panic without a Tokio time driver"
                );
            }
        });
    }

    /// Padding consumes the split wire image, but once that handle is dropped
    /// the empty tail must reclaim the whole backing allocation; otherwise the
    /// probe would see a zero-capacity tail hiding the same 4 MiB allocation.
    #[tokio::test(start_paused = true)]
    async fn padded_burst_reclaims_split_tail() {
        let writer = nonvectored_recording_writer();
        let session = scratch_timer_test_session(writer, true);
        let mut scratch_rx = install_scratch_probe(&session);
        let mut bulk = bulk_stream(&session);

        submit_full_burst(&mut bulk).await;
        let task = spawn_scratch_writer(&session);
        let burst = require_scratch_report(&mut scratch_rx).await;
        assert!(
            burst.0 >= FULL_BURST_WIRE,
            "the empty post-split tail must reclaim the padded batch allocation: {burst:?}"
        );

        time::advance(SCRATCH_COOLDOWN + Duration::from_millis(1)).await;
        let trimmed = require_scratch_report(&mut scratch_rx).await;
        assert_eq!(trimmed.0, BASELINE_SCRATCH);

        session.close().await.unwrap();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn writer_error_closes_session_without_relocking_itself() {
        let (io, peer) = duplex(4);
        drop(peer);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_server(reader, writer, create_test_padding()));
        let worker = Arc::clone(&session);
        let task = tokio::spawn(async move { worker.process_stream_data().await });
        assert!(
            time::timeout(
                Duration::from_secs(2),
                session.write_data_frame(1, Bytes::from_static(b"failure"))
            )
            .await
            .unwrap()
            .is_err()
        );
        assert!(
            time::timeout(Duration::from_secs(2), task)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
        assert!(session.is_closed());
        assert!(
            session
                .write_data_frame(2, Bytes::from_static(b"closed"))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn peer_alert_stops_writer_and_notifies_opening_streams() {
        let (io, _peer) = duplex(64);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_server(reader, writer, create_test_padding()));
        let worker = Arc::clone(&session);
        let task = tokio::spawn(async move { worker.process_stream_data().await });
        let (stream, synack) = session.open_stream().await.unwrap();
        assert!(
            session
                .handle_frame(Frame::with_data(
                    Command::Alert,
                    0,
                    Bytes::from_static(b"stop")
                ))
                .await
                .is_err()
        );
        assert!(stream.is_closed());
        assert!(synack.await.unwrap().is_err());
        time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(session.stream_data_tx.budget.is_closed());
        assert!(session.stream_receive_tx.read().await.is_empty());
    }

    #[tokio::test]
    async fn close_interrupts_blocked_writer_and_releases_budget() {
        let (io, _peer) = duplex(4);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_server(reader, writer, create_test_padding()));
        let worker = Arc::clone(&session);
        let task = tokio::spawn(async move { worker.process_stream_data().await });
        let pending_session = Arc::clone(&session);
        let pending = tokio::spawn(async move {
            pending_session
                .write_data_frame(1, Bytes::from(vec![0; 512]))
                .await
        });
        tokio::task::yield_now().await;
        time::timeout(Duration::from_secs(2), session.close())
            .await
            .unwrap()
            .unwrap();
        assert!(pending.await.unwrap().is_err());
        task.await.unwrap().unwrap();
        assert!(session.stream_data_tx.budget.is_closed());
    }

    #[tokio::test]
    async fn frame_hot_path_emits_no_info_events() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tracing::instrument::WithSubscriber;
        use tracing_subscriber::{Layer, layer::SubscriberExt};
        struct CountInfo(Arc<AtomicUsize>);
        impl<S: tracing::Subscriber> Layer<S> for CountInfo {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _: tracing_subscriber::layer::Context<'_, S>,
            ) {
                if *event.metadata().level() == tracing::Level::INFO {
                    self.0.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        let count = Arc::new(AtomicUsize::new(0));
        let subscriber = tracing_subscriber::registry().with(CountInfo(Arc::clone(&count)));
        async {
            let session =
                Session::new_server(tokio::io::empty(), tokio::io::sink(), create_test_padding());
            for _ in 0..100 {
                session
                    .write_frame_inner(Frame::data(1, Bytes::from_static(b"data")))
                    .await
                    .unwrap();
            }
        }
        .with_subscriber(subscriber)
        .await;
        assert_eq!(count.load(Ordering::Relaxed), 0);
    }

    /// The default log filter is `info`, so anything at `info` or above on
    /// the per-stream success path is one log line per proxied connection
    /// (issue #495 item 13). Drive a full client-side stream lifecycle —
    /// SYNACK, data, FIN, and the peer's in-flight PSH that lands after the
    /// local eviction — and require it to stay below `info`.
    #[tokio::test]
    async fn stream_lifecycle_emits_no_info_or_above_events() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tracing::instrument::WithSubscriber;
        use tracing_subscriber::{Layer, layer::SubscriberExt};
        struct CountInfoOrAbove(Arc<AtomicUsize>);
        impl<S: tracing::Subscriber> Layer<S> for CountInfoOrAbove {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _: tracing_subscriber::layer::Context<'_, S>,
            ) {
                // `Level` orders by verbosity: ERROR < WARN < INFO < DEBUG.
                if *event.metadata().level() <= tracing::Level::INFO {
                    self.0.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        let count = Arc::new(AtomicUsize::new(0));
        let subscriber = tracing_subscriber::registry().with(CountInfoOrAbove(Arc::clone(&count)));
        async {
            let session = Arc::new(Session::new_client(
                tokio::io::empty(),
                tokio::io::sink(),
                create_test_padding().into_shared(),
                None,
            ));
            let worker = Arc::clone(&session);
            let writer = tokio::spawn(async move { worker.process_stream_data().await });

            let (stream, synack) = session.open_stream().await.unwrap();
            let stream_id = stream.id();

            session
                .handle_frame(Frame::control(Command::SynAck, stream_id))
                .await
                .unwrap();
            // The success arm really ran: the waiter resolved `Ok`.
            assert!(synack.await.unwrap().is_ok());

            {
                let reader_stream = Arc::clone(&stream);
                let reading = tokio::spawn(async move {
                    let mut reader = reader_stream.read_guard().await;
                    let mut buf = [0u8; 4];
                    reader.read_exact(&mut buf).await.unwrap();
                    buf
                });
                let mut delivery = session
                    .handle_frame(Frame::data(stream_id, Bytes::from_static(b"data")))
                    .await
                    .unwrap()
                    .expect("live client PSH must be admitted");
                assert_eq!(&reading.await.unwrap(), b"data");
                delivery.wait().await;
                delivery.disarm();
            }
            session
                .handle_frame(Frame::control(Command::Fin, stream_id))
                .await
                .unwrap();
            // Late PSH for the now-evicted stream (peer had it in flight).
            session
                .handle_frame(Frame::data(stream_id, Bytes::from_static(b"late")))
                .await
                .unwrap();

            writer.abort();
        }
        .with_subscriber(subscriber)
        .await;
        assert_eq!(count.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn test_heartbeat_request_response() {
        // 初始化日志
        let _ = tracing_subscriber::fmt::try_init();

        // 创建一对连接的流
        let (client_stream, server_stream) = create_connected_streams();
        let (client_read, client_write) = tokio::io::split(client_stream);
        let (server_read, server_write) = tokio::io::split(server_stream);

        let padding = create_test_padding();

        // 创建客户端和服务器 Session
        let client_session = Arc::new(Session::new_client(
            client_read,
            client_write,
            Arc::clone(&padding).into_shared(),
            None,
        ));

        let server_session = Arc::new(Session::new_server(server_read, server_write, padding));

        // 手动启动 recv_loop 任务
        let client_clone = client_session.clone();
        tokio::spawn(async move {
            let _ = client_clone.recv_loop().await;
        });

        let server_clone = server_session.clone();
        tokio::spawn(async move {
            let _ = server_clone.recv_loop().await;
        });

        // 启动 process_stream_data 任务
        let client_clone2 = client_session.clone();
        tokio::spawn(async move {
            let _ = client_clone2.process_stream_data().await;
        });

        let server_clone2 = server_session.clone();
        tokio::spawn(async move {
            let _ = server_clone2.process_stream_data().await;
        });

        // 等待一下让任务启动
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        // 客户端发送 HeartRequest
        let heart_request = Frame::control(Command::HeartRequest, 0);
        client_session
            .write_control_frame(heart_request)
            .await
            .unwrap();

        // 等待服务器处理和响应
        tokio::time::sleep(tokio::time::Duration::from_millis(300)).await;

        // 测试通过标准：Session 没有关闭
        assert!(
            !client_session.is_closed(),
            "Client session should not be closed"
        );
        assert!(
            !server_session.is_closed(),
            "Server session should not be closed"
        );

        tracing::debug!("Heartbeat request-response test passed");
    }

    #[tokio::test]
    async fn test_heartbeat_multiple_requests() {
        let _ = tracing_subscriber::fmt::try_init();

        let (client_stream, server_stream) = create_connected_streams();
        let (client_read, client_write) = tokio::io::split(client_stream);
        let (server_read, server_write) = tokio::io::split(server_stream);

        let padding = create_test_padding();

        let client_session = Arc::new(Session::new_client(
            client_read,
            client_write,
            Arc::clone(&padding).into_shared(),
            None,
        ));

        let server_session = Arc::new(Session::new_server(server_read, server_write, padding));

        // 启动任务
        let client_clone = client_session.clone();
        tokio::spawn(async move {
            let _ = client_clone.recv_loop().await;
        });
        let server_clone = server_session.clone();
        tokio::spawn(async move {
            let _ = server_clone.recv_loop().await;
        });
        let client_clone2 = client_session.clone();
        tokio::spawn(async move {
            let _ = client_clone2.process_stream_data().await;
        });
        let server_clone2 = server_session.clone();
        tokio::spawn(async move {
            let _ = server_clone2.process_stream_data().await;
        });

        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        // 发送多个心跳请求
        for i in 0..5 {
            let heart_request = Frame::control(Command::HeartRequest, i);
            client_session
                .write_control_frame(heart_request)
                .await
                .unwrap();

            // 等待响应
            tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
        }

        // 额外等待确保所有响应都被处理
        tokio::time::sleep(tokio::time::Duration::from_millis(200)).await;

        // Session 应该仍然正常
        assert!(
            !client_session.is_closed(),
            "Client session should not be closed after multiple heartbeats"
        );
        assert!(
            !server_session.is_closed(),
            "Server session should not be closed after multiple heartbeats"
        );

        tracing::debug!("Multiple heartbeat requests test passed");
    }

    #[tokio::test]
    async fn test_heartbeat_bidirectional() {
        let _ = tracing_subscriber::fmt::try_init();

        let (stream1, stream2) = create_connected_streams();
        let (read1, write1) = tokio::io::split(stream1);
        let (read2, write2) = tokio::io::split(stream2);

        let padding = create_test_padding();

        let session1 = Arc::new(Session::new_client(
            read1,
            write1,
            Arc::clone(&padding).into_shared(),
            None,
        ));

        let session2 = Arc::new(Session::new_server(read2, write2, padding));

        // 启动任务
        let s1_clone = session1.clone();
        tokio::spawn(async move {
            let _ = s1_clone.recv_loop().await;
        });
        let s2_clone = session2.clone();
        tokio::spawn(async move {
            let _ = s2_clone.recv_loop().await;
        });
        let s1_clone2 = session1.clone();
        tokio::spawn(async move {
            let _ = s1_clone2.process_stream_data().await;
        });
        let s2_clone2 = session2.clone();
        tokio::spawn(async move {
            let _ = s2_clone2.process_stream_data().await;
        });

        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        // Session 1 发送心跳给 Session 2
        session1
            .write_control_frame(Frame::control(Command::HeartRequest, 0))
            .await
            .unwrap();
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        // Session 2 发送心跳给 Session 1
        session2
            .write_control_frame(Frame::control(Command::HeartRequest, 1))
            .await
            .unwrap();
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        // 双方都应该正常
        assert!(!session1.is_closed());
        assert!(!session2.is_closed());

        tracing::debug!("Bidirectional heartbeat test passed");
    }

    /// A pushed scheme must reach the live session *and* the client's shared
    /// cell — the global `OnceLock` this used to write could only ever be set
    /// once, so every push after the first session was silently dropped.
    #[tokio::test]
    async fn server_pushed_padding_scheme_replaces_the_shared_factory() {
        const SCHEME: &str = "stop=2\n0=50-50\n1=100-200";

        let padding = create_test_padding().into_shared();
        let before = padding.load().md5().to_string();
        let session = Arc::new(Session::new_client(
            tokio::io::empty(),
            tokio::io::sink(),
            padding.clone(),
            None,
        ));

        session
            .handle_frame(Frame::with_data(
                Command::UpdatePaddingScheme,
                0,
                Bytes::from_static(SCHEME.as_bytes()),
            ))
            .await
            .unwrap();

        let pushed = PaddingFactory::new(SCHEME.as_bytes()).unwrap();
        assert_ne!(before, pushed.md5());
        // The live session pads with the pushed scheme…
        assert_eq!(session.padding.load().md5(), pushed.md5());
        assert_eq!(
            session.padding.load().generate_record_payload_sizes(0),
            vec![50]
        );
        // …and so does the cell, so the next session advertises the new md5
        // instead of provoking another update frame.
        assert_eq!(padding.load().md5(), pushed.md5());
    }

    /// An unparsable scheme leaves the previous one in force.
    #[tokio::test]
    async fn invalid_pushed_padding_scheme_keeps_the_previous_factory() {
        let padding = create_test_padding().into_shared();
        let before = padding.load().md5().to_string();
        let session = Arc::new(Session::new_client(
            tokio::io::empty(),
            tokio::io::sink(),
            padding.clone(),
            None,
        ));

        session
            .handle_frame(Frame::with_data(
                Command::UpdatePaddingScheme,
                0,
                Bytes::from_static(b"0=30-30"),
            ))
            .await
            .unwrap();

        assert_eq!(padding.load().md5(), before);
        assert_eq!(session.padding.load().md5(), before);
    }

    /// Server sessions never apply a pushed scheme.
    #[tokio::test]
    async fn server_session_ignores_padding_scheme_updates() {
        let session = Arc::new(Session::new_server(
            tokio::io::empty(),
            tokio::io::sink(),
            create_test_padding(),
        ));
        let before = session.padding.load().md5().to_string();

        session
            .handle_frame(Frame::with_data(
                Command::UpdatePaddingScheme,
                0,
                Bytes::from_static(b"stop=2\n0=50-50"),
            ))
            .await
            .unwrap();

        assert_eq!(session.padding.load().md5(), before);
    }

    /// Issue #543 — a bare `Fin` arriving before the `SynAck` must wake
    /// the pending synack-waiter. The client keeps `Arc<Stream>`, so
    /// without `notify_synack` the receiver pended until the internal
    /// bound and surfaced as a dial timeout instead of a clean error.
    #[tokio::test]
    async fn fin_before_synack_wakes_pending_waiter() {
        // Client session; the peer end plays the server.
        let (io, mut peer) = duplex(8192);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            create_test_padding().into_shared(),
            None,
        ));
        let s = Arc::clone(&session);
        tokio::spawn(async move {
            let _ = s.recv_loop().await;
        });
        let s = Arc::clone(&session);
        tokio::spawn(async move {
            let _ = s.process_stream_data().await;
        });

        let (stream, synack_rx) = session.open_stream().await.unwrap();
        // The server sees the Syn and refuses the stream by FINing it
        // instead of SynAck-erroring it.
        let syn = read_frame(&mut peer).await;
        assert_eq!(syn.cmd, Command::Syn);
        let mut fin = Vec::with_capacity(7);
        fin.push(Command::Fin as u8);
        fin.extend_from_slice(&syn.stream_id.to_be_bytes());
        fin.extend_from_slice(&0u16.to_be_bytes());
        peer.write_all(&fin).await.unwrap();

        let result = time::timeout(Duration::from_secs(2), synack_rx)
            .await
            .expect("synack-waiter must wake on Fin, not hit the timeout");
        assert!(
            matches!(result, Ok(Err(AnyTlsError::StreamClosed))),
            "expected StreamClosed for the pending waiter, got {result:?}"
        );
        assert!(
            stream.is_closed(),
            "an inbound Fin must mark the stream closed locally — a retained \
             Arc<Stream> must not send_data for a dead stream"
        );
        assert!(
            !session.has_active_streams().await,
            "the Fin must also evict the stream from the session maps"
        );
        assert!(
            session.stream_receive_tx.read().await.is_empty(),
            "the Fin must also drop the stream's receive sender"
        );

        // Upstream `closeLocally` semantics: an inbound Fin must NOT be
        // answered with a Fin. Drain whatever the client emits for a
        // beat — only padding Waste frames may appear, never a Fin for
        // the dead stream id.
        let mut saw_reply_fin = false;
        while let Ok(frame) = time::timeout(Duration::from_millis(300), read_frame(&mut peer)).await
        {
            if frame.cmd == Command::Fin && frame.stream_id == syn.stream_id {
                saw_reply_fin = true;
            }
        }
        assert!(
            !saw_reply_fin,
            "an inbound Fin must not be answered with a Fin (closeLocally)"
        );
    }

    /// Issue #543 review — a SynAck carrying an error payload must evict
    /// + close + notify like the Fin arm: an `open_stream` caller that
    /// dropped `synack_rx` must not leak the map entries.
    #[tokio::test]
    async fn synack_error_evicts_and_wakes_waiter() {
        let (io, mut peer) = duplex(8192);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            create_test_padding().into_shared(),
            None,
        ));
        let s = Arc::clone(&session);
        tokio::spawn(async move {
            let _ = s.recv_loop().await;
        });
        let s = Arc::clone(&session);
        tokio::spawn(async move {
            let _ = s.process_stream_data().await;
        });

        let (stream, synack_rx) = session.open_stream().await.unwrap();
        let syn = read_frame(&mut peer).await;
        assert_eq!(syn.cmd, Command::Syn);

        // Server refuses the stream with a SynAck error payload.
        let mut synack_err = Vec::with_capacity(16);
        synack_err.push(Command::SynAck as u8);
        synack_err.extend_from_slice(&syn.stream_id.to_be_bytes());
        let msg = b"refused";
        synack_err.extend_from_slice(&(msg.len() as u16).to_be_bytes());
        synack_err.extend_from_slice(msg);
        peer.write_all(&synack_err).await.unwrap();

        let result = time::timeout(Duration::from_secs(2), synack_rx)
            .await
            .expect("synack-waiter must wake on a SynAck error");
        assert!(
            matches!(result, Ok(Err(AnyTlsError::Protocol(_)))),
            "expected the server's Protocol error, got {result:?}"
        );

        // Prove eviction even when nobody holds the waiter: drop a
        // second stream's receiver before its SynAck error arrives.
        let (_stream2, synack2) = session.open_stream().await.unwrap();
        let syn2 = loop {
            let frame = read_frame(&mut peer).await;
            if frame.cmd == Command::Syn {
                break frame;
            }
        };
        drop(synack2);
        let mut synack_err2 = Vec::with_capacity(16);
        synack_err2.push(Command::SynAck as u8);
        synack_err2.extend_from_slice(&syn2.stream_id.to_be_bytes());
        synack_err2.extend_from_slice(&(msg.len() as u16).to_be_bytes());
        synack_err2.extend_from_slice(msg);
        peer.write_all(&synack_err2).await.unwrap();

        // Ordering: once a third stream's SynAck resolves, both error
        // frames have been processed in order.
        let (_stream3, synack3) = session.open_stream().await.unwrap();
        let syn3 = loop {
            let frame = read_frame(&mut peer).await;
            if frame.cmd == Command::Syn {
                break frame;
            }
        };
        let mut synack_ok = Vec::with_capacity(7);
        synack_ok.push(Command::SynAck as u8);
        synack_ok.extend_from_slice(&syn3.stream_id.to_be_bytes());
        synack_ok.extend_from_slice(&0u16.to_be_bytes());
        peer.write_all(&synack_ok).await.unwrap();
        time::timeout(Duration::from_secs(2), synack3)
            .await
            .expect("the third stream's synack-waiter must resolve")
            .unwrap()
            .unwrap();

        assert!(stream.is_closed());
        assert!(
            session.streams.read().await.get(&syn2.stream_id).is_none(),
            "a SynAck error must evict the stream even with no waiter held"
        );
        assert!(
            session
                .stream_receive_tx
                .read()
                .await
                .get(&syn2.stream_id)
                .is_none(),
            "a SynAck error must drop the receive sender too"
        );
    }

    /// Issue #543 — a Fin arriving AFTER the SynAck must still evict and
    /// close the established stream, while `notify_synack` no-ops on the
    /// already-landed acknowledgement (first notify wins).
    #[tokio::test]
    async fn fin_after_synack_evicts_without_renotifying() {
        // Client session; the peer end plays the server.
        let (io, mut peer) = duplex(8192);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            create_test_padding().into_shared(),
            None,
        ));
        let s = Arc::clone(&session);
        tokio::spawn(async move {
            let _ = s.recv_loop().await;
        });
        let s = Arc::clone(&session);
        tokio::spawn(async move {
            let _ = s.process_stream_data().await;
        });

        let (stream, synack_rx) = session.open_stream().await.unwrap();
        let syn = read_frame(&mut peer).await;
        assert_eq!(syn.cmd, Command::Syn);
        let write_frame = |cmd: Command, stream_id: u32| -> Vec<u8> {
            let mut f = Vec::with_capacity(7);
            f.push(cmd as u8);
            f.extend_from_slice(&stream_id.to_be_bytes());
            f.extend_from_slice(&0u16.to_be_bytes());
            f
        };

        // Acknowledge the stream, then FIN it — the first notify wins.
        peer.write_all(&write_frame(Command::SynAck, syn.stream_id))
            .await
            .unwrap();
        let result = time::timeout(Duration::from_secs(2), synack_rx)
            .await
            .expect("synack-waiter must wake on SynAck");
        assert!(
            matches!(result, Ok(Ok(()))),
            "the SynAck must land first, got {result:?}"
        );

        peer.write_all(&write_frame(Command::Fin, syn.stream_id))
            .await
            .unwrap();

        // recv_loop handles frames in order: once a second stream's SynAck
        // resolves, the earlier Fin has already been processed.
        let (_stream2, synack2) = session.open_stream().await.unwrap();
        // Padding may append Waste frames after the first Syn; skip them.
        let syn2 = loop {
            let frame = read_frame(&mut peer).await;
            if frame.cmd == Command::Syn {
                break frame;
            }
        };
        peer.write_all(&write_frame(Command::SynAck, syn2.stream_id))
            .await
            .unwrap();
        time::timeout(Duration::from_secs(2), synack2)
            .await
            .expect("the second stream's synack-waiter must resolve")
            .unwrap()
            .unwrap();

        assert!(
            stream.is_closed(),
            "the Fin must mark the established stream closed"
        );
        assert!(
            session.streams.read().await.get(&syn.stream_id).is_none(),
            "the Fin must evict the established stream from `streams`"
        );
    }

    /// Issue #543 — the symmetric outbound direction: a locally initiated
    /// close writes a Fin through `process_stream_data`, whose eviction
    /// must wake a pending synack-waiter too. `open_stream` is pub, so an
    /// out-of-tree caller can hold `synack_rx` across the local close.
    #[tokio::test]
    async fn local_fin_eviction_wakes_pending_waiter() {
        let (io, mut peer) = duplex(8192);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            create_test_padding().into_shared(),
            None,
        ));
        let s = Arc::clone(&session);
        tokio::spawn(async move {
            let _ = s.recv_loop().await;
        });
        let s = Arc::clone(&session);
        tokio::spawn(async move {
            let _ = s.process_stream_data().await;
        });

        let (stream, synack_rx) = session.open_stream().await.unwrap();
        let syn = read_frame(&mut peer).await;
        assert_eq!(syn.cmd, Command::Syn);

        // Close locally before any SynAck — the Fin the writer emits
        // must evict the stream and wake the waiter.
        stream.close();
        let result = time::timeout(Duration::from_secs(2), synack_rx)
            .await
            .expect("synack-waiter must wake on local Fin eviction");
        assert!(
            matches!(result, Ok(Err(AnyTlsError::StreamClosed))),
            "expected StreamClosed for the pending waiter, got {result:?}"
        );

        // The peer observes the Fin on the wire (padding may append
        // Waste frames after the Syn — skip them), and the stream is
        // gone from the session maps.
        let fin = loop {
            let frame = read_frame(&mut peer).await;
            if frame.cmd == Command::Fin {
                break frame;
            }
        };
        assert_eq!(fin.stream_id, syn.stream_id);
        assert!(
            !session.has_active_streams().await,
            "the local Fin must evict the stream from the session maps"
        );
        assert!(
            session.stream_receive_tx.read().await.is_empty(),
            "the local Fin must also drop the stream's receive sender"
        );
    }
}
#[cfg(test)]
mod padding_bounds_tests {
    use super::*;

    #[tokio::test]
    async fn maximum_padding_keeps_the_next_frame_aligned() {
        use tokio::io::AsyncReadExt;
        let (writer, mut reader) = tokio::io::duplex(2 * u16::MAX as usize);
        let padding =
            Arc::new(PaddingFactory::new(b"stop=2\n1=65535-65535").unwrap()).into_shared();
        let session = Session::new_client(tokio::io::empty(), writer, padding, None);
        // `write_with_padding` derives the scheme index as
        // `fetch_add(1) + 1` (auth consumed index 0 out-of-band), so a
        // fresh counter puts this write at scheme index 1 — the 65535
        // record the scheme declares.
        session.write_with_padding(BytesMut::new()).await.unwrap();
        // The next unpadded frame must start after the declared Waste payload,
        // even at the largest representable length.
        let next = [Command::Waste as u8, 0, 0, 0, 0, 0, 0];
        session
            .write_with_padding(BytesMut::from(next.as_slice()))
            .await
            .unwrap();
        let mut header = [0u8; 7];
        reader.read_exact(&mut header).await.unwrap();
        assert_eq!(header, [Command::Waste as u8, 0, 0, 0, 0, 255, 255]);
        let mut payload = vec![1u8; u16::MAX as usize];
        reader.read_exact(&mut payload).await.unwrap();
        assert!(payload.iter().all(|b| *b == 0));
        reader.read_exact(&mut header).await.unwrap();
        assert_eq!(header, next);
    }

    #[tokio::test]
    async fn oversized_pushed_scheme_is_rejected_before_the_next_write() {
        let padding = PaddingFactory::default().into_shared();
        let session = Arc::new(Session::new_client(
            tokio::io::empty(),
            tokio::io::sink(),
            padding.clone(),
            None,
        ));
        // A short, otherwise well-formed UpdatePaddingScheme received before
        // packet 1. No large allocation is performed by this probe. The
        // counter stays at 0: `write_with_padding` indexes the scheme at
        // `fetch_add(1) + 1`, so the write below lands on index 1 — where
        // an accepted scheme would try to declare a 2 GiB payload.
        session
            .handle_frame(Frame::with_data(
                Command::UpdatePaddingScheme,
                0,
                Bytes::from_static(b"stop=2\n1=2147483648-2147483648"),
            ))
            .await
            .unwrap();
        assert_eq!(padding.load().md5(), PaddingFactory::default().md5());
        let result = tokio::spawn(async move {
            session
                .write_with_padding(BytesMut::from(&b"payload"[..]))
                .await
        })
        .await;
        result
            .expect("server-pushed padding must not panic")
            .unwrap();
    }

    /// `write_frame` resolves its completion oneshot only when the session
    /// writer task drains the queue — every open_stream test needs it.
    fn spawn_writer(session: &Arc<Session>) -> tokio::task::JoinHandle<Result<()>> {
        let worker = Arc::clone(session);
        tokio::spawn(async move { worker.process_stream_data().await })
    }

    /// `AsyncWrite` that records `poll_shutdown` — the observable evidence
    /// that `close()` ran its writer-shutdown phase to completion.
    struct ShutdownTracker {
        flag: Arc<std::sync::atomic::AtomicBool>,
    }
    impl tokio::io::AsyncWrite for ShutdownTracker {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.flag.store(true, std::sync::atomic::Ordering::Relaxed);
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// Upstream `synDone` parity (#625): on a v2+ peer, opening any stream
    /// beyond the first arms a session-level deadline — no SynAck within
    /// `SYN_WATCHDOG_TIMEOUT` closes the *session*.
    #[tokio::test(start_paused = true)]
    async fn syn_watchdog_closes_v2_session_without_synack() {
        let session = Arc::new(Session::new_client(
            tokio::io::empty(),
            tokio::io::sink(),
            PaddingFactory::default().into_shared(),
            None,
        ));
        let _writer = spawn_writer(&session);
        session
            .peer_version
            .store(2, std::sync::atomic::Ordering::Relaxed);

        // sid 1 predates the ServerSettings handshake — never arms.
        let (_s1, _ack1) = session.open_stream().await.unwrap();
        assert!(!session.syn_watchdog.is_armed());

        let (_s2, _ack2) = session.open_stream().await.unwrap();
        assert!(session.syn_watchdog.is_armed());
        // Let the spawned watchdog register its sleep before advancing.
        tokio::task::yield_now().await;

        time::advance(SYN_WATCHDOG_TIMEOUT - Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert!(!session.is_closed());

        time::advance(Duration::from_millis(2)).await;
        for _ in 0..200 {
            if session.is_closed() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("syn watchdog must close the session past the deadline");
    }

    /// A SynAck disarms the deadline — the session must survive past it.
    #[tokio::test(start_paused = true)]
    async fn synack_disarms_session_watchdog() {
        let session = Arc::new(Session::new_client(
            tokio::io::empty(),
            tokio::io::sink(),
            PaddingFactory::default().into_shared(),
            None,
        ));
        let _writer = spawn_writer(&session);
        session
            .peer_version
            .store(2, std::sync::atomic::Ordering::Relaxed);

        let (_s1, _a1) = session.open_stream().await.unwrap();
        let (_s2, _a2) = session.open_stream().await.unwrap();
        assert!(session.syn_watchdog.is_armed());

        session
            .handle_frame(Frame::control(Command::SynAck, 2))
            .await
            .unwrap();
        assert!(!session.syn_watchdog.is_armed());

        time::advance(SYN_WATCHDOG_TIMEOUT * 2).await;
        tokio::task::yield_now().await;
        assert!(!session.is_closed());
    }

    /// Disarm happens before the stream lookup (upstream `cmdSYNACK`
    /// semantics): a SynAck for an unknown sid still proves the peer's
    /// control plane is alive and must cancel the deadline.
    #[tokio::test(start_paused = true)]
    async fn unknown_sid_synack_disarms_session_watchdog() {
        let session = Arc::new(Session::new_client(
            tokio::io::empty(),
            tokio::io::sink(),
            PaddingFactory::default().into_shared(),
            None,
        ));
        let _writer = spawn_writer(&session);
        session
            .peer_version
            .store(2, std::sync::atomic::Ordering::Relaxed);

        let (_s1, _a1) = session.open_stream().await.unwrap();
        let (_s2, _a2) = session.open_stream().await.unwrap();
        assert!(session.syn_watchdog.is_armed());

        session
            .handle_frame(Frame::control(Command::SynAck, 999))
            .await
            .unwrap();
        assert!(!session.syn_watchdog.is_armed());

        time::advance(SYN_WATCHDOG_TIMEOUT * 2).await;
        tokio::task::yield_now().await;
        assert!(!session.is_closed());
    }

    /// The #625 scenario: a peer that answers heartbeats but never SynAcks.
    /// Only SynAck may disarm — a HeartResponse mid-window must leave the
    /// deadline armed and the session must still close on expiry.
    #[tokio::test(start_paused = true)]
    async fn heart_response_does_not_disarm_session_watchdog() {
        let session = Arc::new(Session::new_client(
            tokio::io::empty(),
            tokio::io::sink(),
            PaddingFactory::default().into_shared(),
            None,
        ));
        let _writer = spawn_writer(&session);
        session
            .peer_version
            .store(2, std::sync::atomic::Ordering::Relaxed);

        let (_s1, _a1) = session.open_stream().await.unwrap();
        let (_s2, _a2) = session.open_stream().await.unwrap();
        assert!(session.syn_watchdog.is_armed());
        // Let the spawned watchdog register its sleep before advancing —
        // with fire-and-forget SYN enqueue `open_stream` no longer parks
        // on the writer queue, so the task needs an explicit yield slot.
        tokio::task::yield_now().await;

        session
            .handle_frame(Frame::control(Command::HeartResponse, 0))
            .await
            .unwrap();
        assert!(session.syn_watchdog.is_armed());

        time::advance(SYN_WATCHDOG_TIMEOUT + Duration::from_millis(1)).await;
        for _ in 0..200 {
            if session.is_closed() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("heartbeat-only peer must still hit the synDone deadline");
    }

    /// Each new open aborts the previous deadline and starts a fresh one —
    /// a stale watchdog must not kill the session at its original expiry.
    #[tokio::test(start_paused = true)]
    async fn later_open_rearms_session_watchdog() {
        let session = Arc::new(Session::new_client(
            tokio::io::empty(),
            tokio::io::sink(),
            PaddingFactory::default().into_shared(),
            None,
        ));
        let _writer = spawn_writer(&session);
        session
            .peer_version
            .store(2, std::sync::atomic::Ordering::Relaxed);

        let (_s1, _a1) = session.open_stream().await.unwrap();
        let (_s2, _a2) = session.open_stream().await.unwrap();
        tokio::task::yield_now().await;

        time::advance(Duration::from_secs(2)).await;
        // sid 3 re-arms at t=2s: the first deadline (t=3s) must not fire.
        let (_s3, _a3) = session.open_stream().await.unwrap();
        tokio::task::yield_now().await;

        time::advance(Duration::from_millis(1500)).await; // t = 3.5s
        tokio::task::yield_now().await;
        assert!(!session.is_closed());

        time::advance(Duration::from_secs(2)).await; // t = 5.5s, past the re-armed deadline
        for _ in 0..200 {
            if session.is_closed() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("re-armed watchdog must close the session at its own deadline");
    }

    /// A late SynAck must not kill a watchdog-initiated `close()` mid-flight:
    /// `is_closed` is set in close's synchronous prefix, so a cancelled close
    /// strands the stream drain + writer shutdown forever (close() is
    /// idempotent and never retries). The close is detached from the
    /// abortable watchdog task — abort lands before the detach point or
    /// misses it entirely (#625 review).
    #[tokio::test(start_paused = true)]
    async fn synack_cannot_abort_inflight_watchdog_close() {
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let session = Arc::new(Session::new_client(
            tokio::io::empty(),
            ShutdownTracker {
                flag: Arc::clone(&shutdown),
            },
            PaddingFactory::default().into_shared(),
            None,
        ));
        let _writer = spawn_writer(&session);
        session
            .peer_version
            .store(2, std::sync::atomic::Ordering::Relaxed);

        let (_s1, _a1) = session.open_stream().await.unwrap();
        let (_s2, _a2) = session.open_stream().await.unwrap();
        assert!(session.syn_watchdog.is_armed());
        tokio::task::yield_now().await;

        // Pend the watchdog's close() on the writer lock — close's last
        // suspension point — so the SynAck's abort lands while teardown is
        // mid-flight (the stream drain has already run).
        let writer_guard = session.writer.lock().await;
        time::advance(SYN_WATCHDOG_TIMEOUT).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }

        session
            .handle_frame(Frame::control(Command::SynAck, 2))
            .await
            .unwrap();
        drop(writer_guard);

        // The detached close must still finish — `writer.shutdown()` is
        // the tail of teardown. If the abort had killed the future the
        // flag would never be set.
        for _ in 0..200 {
            if shutdown.load(std::sync::atomic::Ordering::Relaxed) {
                assert!(session.is_closed());
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("watchdog close aborted mid-flight: writer never shut down");
    }

    /// Server sessions never arm the watchdog even with a v2+ peer — the
    /// `is_client` gate is load-bearing: server sessions learn the peer
    /// version from the client's Settings frame, and `open_stream` is pub.
    #[tokio::test(start_paused = true)]
    async fn server_session_never_arms_watchdog() {
        let session = Arc::new(Session::new_server(
            tokio::io::empty(),
            tokio::io::sink(),
            PaddingFactory::default(),
        ));
        let _writer = spawn_writer(&session);
        session
            .peer_version
            .store(2, std::sync::atomic::Ordering::Relaxed);

        let (_s1, _a1) = session.open_stream().await.unwrap();
        let (_s2, _a2) = session.open_stream().await.unwrap();
        assert!(!session.syn_watchdog.is_armed());

        time::advance(SYN_WATCHDOG_TIMEOUT * 2).await;
        tokio::task::yield_now().await;
        assert!(!session.is_closed());
    }

    /// Below v2 the peer has no SynAck contract — no watchdog ever arms.
    #[tokio::test(start_paused = true)]
    async fn pre_v2_peer_never_arms_session_watchdog() {
        let session = Arc::new(Session::new_client(
            tokio::io::empty(),
            tokio::io::sink(),
            PaddingFactory::default().into_shared(),
            None,
        ));
        let _writer = spawn_writer(&session);

        let (_s1, _a1) = session.open_stream().await.unwrap();
        let (_s2, _a2) = session.open_stream().await.unwrap();
        assert!(!session.syn_watchdog.is_armed());

        time::advance(SYN_WATCHDOG_TIMEOUT * 2).await;
        tokio::task::yield_now().await;
        assert!(!session.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn syn_watchdog_reuses_single_task_across_repeated_open_and_synack_cycles() {
        let session = Arc::new(Session::new_client(
            tokio::io::empty(),
            tokio::io::sink(),
            PaddingFactory::default().into_shared(),
            None,
        ));
        let _writer = spawn_writer(&session);
        session
            .peer_version
            .store(2, std::sync::atomic::Ordering::Relaxed);

        let (_s1, _a1) = session.open_stream().await.unwrap();
        assert!(!session.syn_watchdog.is_armed());

        for sid in 2..=21u32 {
            let (_s, _a) = session.open_stream().await.unwrap();
            assert!(session.syn_watchdog.is_armed());
            session
                .handle_frame(Frame::control(Command::SynAck, sid))
                .await
                .unwrap();
            assert!(!session.syn_watchdog.is_armed());
        }

        // Idle past multiple watchdog periods after disarm must stay open.
        time::advance(SYN_WATCHDOG_TIMEOUT * 2).await;
        tokio::task::yield_now().await;
        assert!(!session.is_closed());

        // A later unanswered open still wakes the parked watchdog task and closes.
        let (_s22, _a22) = session.open_stream().await.unwrap();
        assert!(session.syn_watchdog.is_armed());
        tokio::task::yield_now().await;

        time::advance(SYN_WATCHDOG_TIMEOUT + Duration::from_millis(1)).await;
        for _ in 0..200 {
            if session.is_closed() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("parked watchdog task must still wake and close on a later unanswered open");
    }
}

/// Server-side wire contract tests: the frames a real client sends over
/// `new_inbound`'s transport and the exact frames it must see back —
/// W1 (v1 silence) / W2 (v2 ordering) / W3 (violation + budget paths).
#[cfg(test)]
mod server_protocol_tests {
    use super::*;
    use crate::StreamIo;
    use crate::padding::PaddingFactory;
    use crate::session::writer::MAX_FRAME_PAYLOAD;
    use crate::util::StringMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    use tokio::time;

    fn test_padding() -> Arc<PaddingFactory> {
        Arc::new(PaddingFactory::new(crate::padding::DEFAULT_PADDING_SCHEME.as_bytes()).unwrap())
    }

    fn spawn_server(
        io: DuplexStream,
    ) -> (
        Arc<Session>,
        mpsc::Receiver<Arc<Stream>>,
        tokio::task::JoinHandle<()>,
    ) {
        let (session, rx) = Session::new_inbound(io, test_padding());
        let worker = Arc::clone(&session);
        let task = tokio::spawn(async move { worker.run_server().await });
        (session, rx, task)
    }

    fn settings_frame(pairs: &[(&str, &str)]) -> Frame {
        let mut map = StringMap::new();
        for (k, v) in pairs {
            map.insert(*k, *v);
        }
        Frame::with_data(Command::Settings, 0, Bytes::from(map.to_bytes()))
    }

    async fn write_frame(peer: &mut DuplexStream, frame: &Frame) {
        peer.write_u8(u8::from(frame.cmd)).await.unwrap();
        peer.write_u32(frame.stream_id).await.unwrap();
        peer.write_u16(frame.data.len() as u16).await.unwrap();
        peer.write_all(&frame.data).await.unwrap();
    }

    async fn read_frame(peer: &mut DuplexStream) -> Frame {
        time::timeout(Duration::from_secs(2), async {
            let mut header = [0; 7];
            peer.read_exact(&mut header).await.unwrap();
            let mut data = vec![0; u16::from_be_bytes([header[5], header[6]]) as usize];
            peer.read_exact(&mut data).await.unwrap();
            Frame::with_data(
                Command::from(header[0]),
                u32::from_be_bytes(header[1..5].try_into().unwrap()),
                Bytes::from(data),
            )
        })
        .await
        .expect("frame writer stalled")
    }

    fn append_frame_wire(wire: &mut Vec<u8>, cmd: Command, sid: u32, data: &[u8]) {
        wire.push(u8::from(cmd));
        wire.extend_from_slice(&sid.to_be_bytes());
        wire.extend_from_slice(&(data.len() as u16).to_be_bytes());
        wire.extend_from_slice(data);
    }

    fn patterned_bytes(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| seed.wrapping_add((i % 251) as u8))
            .collect()
    }

    fn append_push_frames(wire: &mut Vec<u8>, sid: u32, data: &[u8]) {
        for chunk in data.chunks(u16::MAX as usize) {
            append_frame_wire(wire, Command::Push, sid, chunk);
        }
    }

    async fn wait_frame_dispatch(
        probe: &mut mpsc::UnboundedReceiver<(Command, u32, usize)>,
        cmd: Command,
        sid: u32,
        len: usize,
    ) {
        time::timeout(Duration::from_secs(2), async {
            while let Some(frame) = probe.recv().await {
                if frame == (cmd, sid, len) {
                    return;
                }
            }
            panic!("frame probe closed before {cmd:?}/{sid}/{len}");
        })
        .await
        .expect("frame dispatch stalled");
    }

    async fn write_v1_settings(peer: &mut DuplexStream, padding: &PaddingFactory) {
        write_frame(
            peer,
            &settings_frame(&[("v", "1"), ("padding-md5", padding.md5())]),
        )
        .await;
    }

    async fn accept_syn(
        peer: &mut DuplexStream,
        accept: &mut mpsc::Receiver<Arc<Stream>>,
        sid: u32,
    ) -> Arc<Stream> {
        write_frame(peer, &Frame::control(Command::Syn, sid)).await;
        let stream = time::timeout(Duration::from_secs(2), accept.recv())
            .await
            .expect("stream accept stalled")
            .expect("accept channel closed");
        assert_eq!(stream.id(), sid);
        stream
    }

    async fn next_park_event(
        probe: &mut mpsc::UnboundedReceiver<(u32, ServerParkEvent)>,
    ) -> (u32, ServerParkEvent) {
        time::timeout(Duration::from_secs(2), probe.recv())
            .await
            .expect("park probe event stalled")
            .expect("park probe closed")
    }

    async fn next_frame_event(
        probe: &mut mpsc::UnboundedReceiver<(Command, u32, usize)>,
    ) -> (Command, u32, usize) {
        time::timeout(Duration::from_secs(2), probe.recv())
            .await
            .expect("frame probe event stalled")
            .expect("frame probe closed")
    }

    async fn read_stream_exact(stream: &Arc<Stream>, len: usize) -> Vec<u8> {
        let mut io = StreamIo::new(Arc::clone(stream));
        let mut got = vec![0u8; len];
        time::timeout(Duration::from_secs(2), io.read_exact(&mut got))
            .await
            .expect("stream read stalled")
            .expect("stream read failed");
        got
    }

    async fn server_budget(session: &Arc<Session>, sid: u32) -> Arc<PendingBudget> {
        let receive_map = session.stream_receive_tx.read().await;
        let StreamRxKind::Server { budget, .. } = &receive_map.get(&sid).unwrap().kind else {
            panic!("stream {sid} does not have a server receive entry");
        };
        Arc::clone(budget)
    }

    fn session_pending(session: &Session) -> usize {
        session
            .pending_in
            .bytes(std::sync::atomic::Ordering::Relaxed)
    }

    #[tokio::test]
    async fn v2_settings_then_synack_in_wire_order() {
        let (io, mut peer) = duplex(1 << 16);
        let (session, mut accept, task) = spawn_server(io);

        // v2 client that does not echo the server's padding md5: the
        // scheme push must precede the version handshake, exactly the
        // upstream ordering.
        write_frame(
            &mut peer,
            &settings_frame(&[("v", "2"), ("client", "meow-test")]),
        )
        .await;
        let update = read_frame(&mut peer).await;
        assert_eq!(update.cmd, Command::UpdatePaddingScheme);
        assert!(!update.data.is_empty());
        let server_settings = read_frame(&mut peer).await;
        assert_eq!(server_settings.cmd, Command::ServerSettings);
        let map = StringMap::from_bytes(&server_settings.data);
        assert_eq!(map.get("v").map(String::as_str), Some("2"));

        write_frame(&mut peer, &Frame::control(Command::Syn, 1)).await;
        let stream = time::timeout(Duration::from_secs(2), accept.recv())
            .await
            .expect("stream accept stalled")
            .expect("accept channel closed");
        assert_eq!(stream.id(), 1);
        session.handshake_success(&stream).await.unwrap();
        let synack = read_frame(&mut peer).await;
        assert_eq!(synack, Frame::control(Command::SynAck, 1));

        // `run_server` ends when the transport EOFs or the session dies —
        // close the client half to let the task drain deterministically.
        drop(peer);
        session.close().await.unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn v1_peer_gets_no_server_settings_or_synack() {
        let (io, mut peer) = duplex(1 << 16);
        let padding = test_padding();
        let (session, mut accept, task) = spawn_server(io);

        // v1 client echoing the scheme md5 — no UpdatePaddingScheme,
        // no ServerSettings, no SynAck ever reach the wire.
        write_frame(
            &mut peer,
            &settings_frame(&[("v", "1"), ("padding-md5", padding.md5())]),
        )
        .await;
        write_frame(&mut peer, &Frame::control(Command::Syn, 1)).await;
        let stream = time::timeout(Duration::from_secs(2), accept.recv())
            .await
            .expect("stream accept stalled")
            .expect("accept channel closed");
        assert_eq!(stream.id(), 1);
        session.handshake_success(&stream).await.unwrap();

        // The next server→client frame must be the heartbeat answer —
        // proving nothing (settings/SynAck) was emitted ahead of it.
        write_frame(&mut peer, &Frame::control(Command::HeartRequest, 0)).await;
        let response = read_frame(&mut peer).await;
        assert_eq!(response.cmd, Command::HeartResponse);

        drop(peer);
        session.close().await.unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn syn_before_settings_alerts_and_closes() {
        let (io, mut peer) = duplex(1 << 16);
        let (session, _accept, task) = spawn_server(io);

        write_frame(&mut peer, &Frame::control(Command::Syn, 1)).await;
        let alert = read_frame(&mut peer).await;
        assert_eq!(alert.cmd, Command::Alert);
        // Upstream `die` text verbatim — the peer surfaces it.
        assert_eq!(
            String::from_utf8_lossy(&alert.data),
            "client did not send its settings"
        );

        for _ in 0..50 {
            if session.is_closed() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(session.is_closed());
        task.await.unwrap();
    }

    #[tokio::test]
    async fn duplicate_stream_id_is_ignored() {
        let (io, mut peer) = duplex(1 << 16);
        let padding = test_padding();
        let (session, mut accept, task) = spawn_server(io);

        write_frame(
            &mut peer,
            &settings_frame(&[("v", "1"), ("padding-md5", padding.md5())]),
        )
        .await;
        write_frame(&mut peer, &Frame::control(Command::Syn, 9)).await;
        let stream = time::timeout(Duration::from_secs(2), accept.recv())
            .await
            .expect("stream accept stalled")
            .expect("accept channel closed");
        assert_eq!(stream.id(), 9);

        // Upstream `LoadOrStore` parity: the second SYN on the live SID
        // is ignored — NO Alert, no session death, no second stream.
        write_frame(&mut peer, &Frame::control(Command::Syn, 9)).await;
        write_frame(&mut peer, &Frame::control(Command::HeartRequest, 0)).await;
        let response = read_frame(&mut peer).await;
        assert_eq!(
            response.cmd,
            Command::HeartResponse,
            "the first post-dup frame must be the heartbeat answer — the dup SYN emitted nothing"
        );
        assert!(matches!(
            time::timeout(Duration::from_millis(500), accept.recv()).await,
            Err(_) | Ok(None)
        ));
        assert!(!session.is_closed());

        drop(peer);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn empty_psh_is_dropped_not_eof() {
        let (io, mut peer) = duplex(1 << 16);
        let padding = test_padding();
        let (_session, mut accept, task) = spawn_server(io);

        write_frame(
            &mut peer,
            &settings_frame(&[("v", "1"), ("padding-md5", padding.md5())]),
        )
        .await;
        write_frame(&mut peer, &Frame::control(Command::Syn, 3)).await;
        let stream = time::timeout(Duration::from_secs(2), accept.recv())
            .await
            .expect("stream accept stalled")
            .expect("accept channel closed");

        // Zero-length PSH: carries no data — must NOT queue (a 0-byte
        // channel entry reads as a spurious EOF downstream, F02).
        write_frame(&mut peer, &Frame::control(Command::Push, 3)).await;
        // Real data after it must arrive intact and ordered.
        write_frame(
            &mut peer,
            &Frame::with_data(Command::Push, 3, Bytes::from_static(b"hello")),
        )
        .await;

        use tokio::io::AsyncReadExt as _;
        let mut io_stream = StreamIo::new(stream);
        let mut buf = [0u8; 5];
        time::timeout(Duration::from_secs(2), io_stream.read_exact(&mut buf))
            .await
            .expect("read stalled")
            .expect("read failed");
        assert_eq!(&buf, b"hello");
        // And the stream must not be EOF'd by the empty frame: a further
        // read pends rather than returning Ok(0).
        let mut one = [0u8; 1];
        assert!(
            time::timeout(Duration::from_millis(200), io_stream.read(&mut one))
                .await
                .is_err(),
            "empty PSH must not surface a 0-byte (EOF) read"
        );

        drop(peer);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn server_session_does_not_allocate_client_demux_meter() {
        let (io, _peer) = duplex(64);
        let (reader, writer) = tokio::io::split(io);
        let session = Session::new_server(reader, writer, test_padding());
        assert!(session.client_demux.is_none());
        assert_eq!(session.client_demux_snapshot(), (0, 0, 0, 0));
    }

    #[tokio::test]
    async fn v2_stream_limit_refuses_with_fin() {
        let (io, mut peer) = duplex(1 << 16);
        let padding = test_padding();
        let (session, mut accept, _task) = spawn_server(io);

        write_frame(
            &mut peer,
            &settings_frame(&[("v", "2"), ("padding-md5", padding.md5())]),
        )
        .await;
        let server_settings = read_frame(&mut peer).await;
        assert_eq!(server_settings.cmd, Command::ServerSettings);

        for sid in 1..=MAX_STREAMS_PER_SESSION as u32 {
            write_frame(&mut peer, &Frame::control(Command::Syn, sid)).await;
            let stream = time::timeout(Duration::from_secs(2), accept.recv())
                .await
                .expect("stream accept stalled")
                .expect("accept channel closed");
            assert_eq!(stream.id(), sid);
        }

        let overflow = MAX_STREAMS_PER_SESSION as u32 + 1;
        write_frame(&mut peer, &Frame::control(Command::Syn, overflow)).await;
        let refusal = read_frame(&mut peer).await;
        // Upstream refusal closes ONLY the stream: a bare FIN, and no
        // SynAck — a v2 client must not read an accept for a refused SID.
        assert_eq!(refusal.cmd, Command::Fin);
        assert_eq!(refusal.stream_id, overflow);
        assert!(refusal.data.is_empty());
        assert!(
            time::timeout(Duration::from_millis(500), accept.recv())
                .await
                .is_err(),
            "refused stream must not reach the accept channel"
        );
        assert!(!session.is_closed());
    }

    #[tokio::test]
    async fn inbound_spawner_coalesced_syn_addr_and_fin_hits_sync_fast_path() {
        let (io, mut peer) = duplex(1 << 16);
        let padding = test_padding();
        let slots = Arc::new(tokio::sync::Semaphore::new(4));
        let (done_tx, done_rx) = oneshot::channel();
        let done_tx = Arc::new(std::sync::Mutex::new(Some(done_tx)));
        let session = Session::new_inbound_with_spawner(
            io,
            padding.clone(),
            Arc::clone(&slots),
            move |stream, _session_weak, permit| {
                let done_tx = Arc::clone(&done_tx);
                tokio::spawn(async move {
                    let _permit = permit;
                    let mut io = StreamIo::new(stream);
                    let fast_addr = io
                        .try_read_socks_addr()
                        .expect("try_read_socks_addr failed")
                        .expect("coalesced [SYN, addr] must hit sync fast path");
                    let mut tail = Vec::new();
                    io.read_to_end(&mut tail).await.unwrap();
                    if let Some(tx) = done_tx.lock().unwrap().take() {
                        let _ = tx.send((fast_addr, tail));
                    }
                });
            },
        );
        let server_task = {
            let s = Arc::clone(&session);
            tokio::spawn(async move { s.run_server().await })
        };

        let mut wire = Vec::new();
        let mut settings_payload = StringMap::new();
        settings_payload.insert("v", "2");
        settings_payload.insert("padding-md5", padding.md5());
        append_frame_wire(
            &mut wire,
            Command::Settings,
            0,
            &settings_payload.to_bytes(),
        );
        append_frame_wire(&mut wire, Command::Syn, 1, &[]);
        let mut addr_and_body = vec![1, 127, 0, 0, 1, 0x01, 0xbb];
        addr_and_body.extend_from_slice(b"hello-world");
        append_frame_wire(&mut wire, Command::Push, 1, &addr_and_body);
        append_frame_wire(&mut wire, Command::Fin, 1, &[]);
        peer.write_all(&wire).await.unwrap();

        let (addr, tail) = time::timeout(Duration::from_secs(2), done_rx)
            .await
            .expect("coalesced stream handler timed out")
            .expect("handler channel dropped");
        assert_eq!(addr.to_string(), "127.0.0.1:443");
        assert_eq!(tail, b"hello-world");

        let _ = session.close().await;
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn inbound_spawner_saturated_slots_refuses_with_fin_and_close_drops_sink() {
        let (io, mut peer) = duplex(1 << 16);
        let padding = test_padding();
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let sink_sentinel = Arc::new(());
        let sink_weak = Arc::downgrade(&sink_sentinel);
        let (accepted_tx, mut accepted_rx) = mpsc::unbounded_channel();
        let session = Session::new_inbound_with_spawner(
            io,
            padding.clone(),
            Arc::clone(&slots),
            move |stream, _session_weak, permit| {
                let _keep_sentinel = &sink_sentinel;
                let _ = accepted_tx.send((stream, permit));
            },
        );
        let server_task = {
            let s = Arc::clone(&session);
            tokio::spawn(async move { s.run_server().await })
        };

        write_frame(
            &mut peer,
            &settings_frame(&[("v", "2"), ("padding-md5", padding.md5())]),
        )
        .await;
        assert_eq!(read_frame(&mut peer).await.cmd, Command::ServerSettings);

        write_frame(&mut peer, &Frame::control(Command::Syn, 1)).await;
        let (stream1, permit1) = time::timeout(Duration::from_secs(2), accepted_rx.recv())
            .await
            .expect("stream 1 accept timed out")
            .expect("channel closed");
        assert_eq!(stream1.id(), 1);

        write_frame(&mut peer, &Frame::control(Command::Syn, 2)).await;
        let refusal = read_frame(&mut peer).await;
        assert_eq!(refusal.cmd, Command::Fin);
        assert_eq!(refusal.stream_id, 2);
        assert!(refusal.data.is_empty());
        assert!(accepted_rx.try_recv().is_err());
        assert!(!session.streams.read().await.contains_key(&2));
        assert!(!session.is_closed());

        drop(permit1);
        drop(stream1);
        let _ = session.close().await;
        let _ = server_task.await;
        assert_eq!(
            sink_weak.strong_count(),
            0,
            "session.close() must drop the spawner closure"
        );
    }

    #[tokio::test]
    async fn inbound_spawner_flushes_before_parking_on_large_coalesced_burst() {
        let (io, mut peer) = duplex(1 << 20);
        let padding = test_padding();
        let slots = Arc::new(tokio::sync::Semaphore::new(4));
        let total_payload = MAX_STREAM_PENDING + 4096;
        let (done_tx, done_rx) = oneshot::channel();
        let done_tx = Arc::new(std::sync::Mutex::new(Some(done_tx)));
        let session = Session::new_inbound_with_spawner(
            io,
            padding.clone(),
            Arc::clone(&slots),
            move |stream, _session_weak, permit| {
                let done_tx = Arc::clone(&done_tx);
                tokio::spawn(async move {
                    let _permit = permit;
                    let mut io = StreamIo::new(stream);
                    let mut got = vec![0u8; total_payload];
                    io.read_exact(&mut got).await.unwrap();
                    if let Some(tx) = done_tx.lock().unwrap().take() {
                        let _ = tx.send(got.len());
                    }
                });
            },
        );
        let server_task = {
            let s = Arc::clone(&session);
            tokio::spawn(async move { s.run_server().await })
        };

        let payload = patterned_bytes(total_payload, 7);
        let mut wire = Vec::new();
        let mut settings_payload = StringMap::new();
        settings_payload.insert("v", "1");
        settings_payload.insert("padding-md5", padding.md5());
        append_frame_wire(
            &mut wire,
            Command::Settings,
            0,
            &settings_payload.to_bytes(),
        );
        append_frame_wire(&mut wire, Command::Syn, 1, &[]);
        append_push_frames(&mut wire, 1, &payload);
        peer.write_all(&wire).await.unwrap();

        let got_len = time::timeout(Duration::from_secs(2), done_rx)
            .await
            .expect("coalesced burst deadlocked before flushing deferred spawn")
            .expect("handler channel dropped");
        assert_eq!(got_len, total_payload);

        let _ = session.close().await;
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn fast_producer_stream_bytes_never_evicts() {
        let (io, mut peer) = duplex(1 << 20);
        let padding = test_padding();
        let (session, mut accept, task) = spawn_server(io);

        write_frame(
            &mut peer,
            &settings_frame(&[("v", "1"), ("padding-md5", padding.md5())]),
        )
        .await;
        write_frame(&mut peer, &Frame::control(Command::Syn, 1)).await;
        let stream = time::timeout(Duration::from_secs(2), accept.recv())
            .await
            .expect("stream accept stalled")
            .expect("accept channel closed");

        let mut probe = session.frame_probe();
        let fill = patterned_bytes(MAX_STREAM_PENDING, 3);
        let overflow = patterned_bytes(101, 113);
        let mut wire = Vec::new();
        append_push_frames(&mut wire, 1, &fill);
        append_frame_wire(&mut wire, Command::Push, 1, &overflow);
        append_frame_wire(&mut wire, Command::HeartRequest, 0, &[]);
        peer.write_all(&wire).await.unwrap();

        // The probe is synchronous in dispatch order: when the unique
        // 101-byte overflow frame is reached, every fill byte ahead of it
        // has already been admitted. Only then return credit by consuming
        // the first whole frame.
        wait_frame_dispatch(&mut probe, Command::Push, 1, overflow.len()).await;
        let first_len = u16::MAX as usize;
        let mut io_stream = StreamIo::new(Arc::clone(&stream));
        let mut first = vec![0u8; first_len];
        time::timeout(Duration::from_secs(2), io_stream.read_exact(&mut first))
            .await
            .expect("first-frame read stalled")
            .expect("first-frame read failed");
        assert_eq!(first, fill[..first_len]);

        // An overflow eviction would put a FIN ahead of the heartbeat
        // answer. Lossless parking decodes the heartbeat only after the
        // parked PSH fits, so the first outbound frame is the response.
        let response = read_frame(&mut peer).await;
        assert_eq!(response, Frame::control(Command::HeartResponse, 0));

        let mut rest = vec![0u8; fill.len() - first_len + overflow.len()];
        time::timeout(Duration::from_secs(2), io_stream.read_exact(&mut rest))
            .await
            .expect("remaining payload read stalled")
            .expect("remaining payload read failed");
        let mut expected = fill[first_len..].to_vec();
        expected.extend_from_slice(&overflow);
        assert_eq!(rest, expected);
        assert!(!session.is_closed());
        assert!(session.has_active_streams().await);

        drop(peer);
        session.close().await.unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn server_stream_bytes_exact_fit_resumes_fifo_repeatedly() {
        let (io, mut peer) = duplex(1 << 20);
        let padding = test_padding();
        let (session, mut accept, task) = spawn_server(io);
        write_v1_settings(&mut peer, &padding).await;
        let stream = accept_syn(&mut peer, &mut accept, 1).await;

        let mut park_probe = session.server_park_probe();
        let first = patterned_bytes(100, 3);
        let second = patterned_bytes(100, 4);
        let middle = patterned_bytes(MAX_STREAM_PENDING - 200, 5);
        let parked_one = patterned_bytes(100, 110);
        let parked_two = patterned_bytes(100, 111);
        let mut wire = Vec::new();
        append_frame_wire(&mut wire, Command::Push, 1, &first);
        append_frame_wire(&mut wire, Command::Push, 1, &second);
        append_push_frames(&mut wire, 1, &middle);
        append_frame_wire(&mut wire, Command::Push, 1, &parked_one);
        append_frame_wire(&mut wire, Command::Push, 1, &parked_two);
        append_frame_wire(&mut wire, Command::HeartRequest, 0, &[]);
        peer.write_all(&wire).await.unwrap();

        let budget = server_budget(&session, 1).await;
        assert_eq!(
            next_park_event(&mut park_probe).await,
            (1, ServerParkEvent::Parked)
        );
        assert!(session.server_park_waiter_armed());
        assert_eq!(session_pending(&session), MAX_STREAM_PENDING);
        assert_eq!(
            budget.stream.load(std::sync::atomic::Ordering::Relaxed),
            MAX_STREAM_PENDING
        );

        // Returning exactly the parked frame's length must admit it: the
        // stream-byte ceiling is inclusive, with no low-water margin.
        assert_eq!(read_stream_exact(&stream, first.len()).await, first);
        assert_eq!(
            next_park_event(&mut park_probe).await,
            (1, ServerParkEvent::Enqueued)
        );
        assert_eq!(
            next_park_event(&mut park_probe).await,
            (1, ServerParkEvent::Parked)
        );
        assert_eq!(session_pending(&session), MAX_STREAM_PENDING);

        assert_eq!(read_stream_exact(&stream, second.len()).await, second);
        assert_eq!(
            next_park_event(&mut park_probe).await,
            (1, ServerParkEvent::Enqueued)
        );
        assert_eq!(
            read_frame(&mut peer).await,
            Frame::control(Command::HeartResponse, 0)
        );
        assert!(
            !session.server_park_waiter_armed(),
            "the heartbeat proves the park future returned and dropped its waiter guard"
        );

        let mut expected = middle.clone();
        expected.extend_from_slice(&parked_one);
        expected.extend_from_slice(&parked_two);
        assert_eq!(read_stream_exact(&stream, expected.len()).await, expected);
        assert_eq!(budget.stream.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(session_pending(&session), 0);
        assert!(!session.is_closed());

        drop(peer);
        session.close().await.unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn server_stream_frame_count_exact_fit_uses_one_byte_frames() {
        let (io, mut peer) = duplex(1 << 20);
        let padding = test_padding();
        let (session, mut accept, task) = spawn_server(io);
        write_v1_settings(&mut peer, &padding).await;
        let stream = accept_syn(&mut peer, &mut accept, 1).await;

        let mut park_probe = session.server_park_probe();
        let frames: Vec<Vec<u8>> = (0..MAX_STREAM_PENDING_FRAMES)
            .map(|i| vec![(i % 251) as u8])
            .collect();
        let parked = vec![0x77];
        let mut wire = Vec::new();
        for frame in &frames {
            append_frame_wire(&mut wire, Command::Push, 1, frame);
        }
        append_frame_wire(&mut wire, Command::Push, 1, &parked);
        append_frame_wire(&mut wire, Command::HeartRequest, 0, &[]);
        peer.write_all(&wire).await.unwrap();

        let budget = server_budget(&session, 1).await;
        assert_eq!(
            next_park_event(&mut park_probe).await,
            (1, ServerParkEvent::Parked)
        );
        assert_eq!(
            budget.frames.load(std::sync::atomic::Ordering::Relaxed),
            MAX_STREAM_PENDING_FRAMES
        );
        assert_eq!(
            budget.stream.load(std::sync::atomic::Ordering::Relaxed),
            MAX_STREAM_PENDING_FRAMES
        );

        // Consume the first complete one-byte item. That returns exactly one
        // frame slot and one byte, so the one-byte parked frame is an exact fit.
        assert_eq!(read_stream_exact(&stream, 1).await, frames[0]);
        assert_eq!(
            next_park_event(&mut park_probe).await,
            (1, ServerParkEvent::Enqueued)
        );
        assert_eq!(
            read_frame(&mut peer).await,
            Frame::control(Command::HeartResponse, 0)
        );

        let mut expected = Vec::with_capacity(MAX_STREAM_PENDING_FRAMES);
        for frame in &frames[1..] {
            expected.extend_from_slice(frame);
        }
        expected.extend_from_slice(&parked);
        assert_eq!(read_stream_exact(&stream, expected.len()).await, expected);
        assert_eq!(budget.frames.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert!(!session.is_closed());

        drop(peer);
        session.close().await.unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn server_session_bytes_exact_fit_across_streams_resumes_fifo() {
        let (io, mut peer) = duplex(5 << 20);
        let padding = test_padding();
        let (session, mut accept, task) = spawn_server(io);
        write_v1_settings(&mut peer, &padding).await;

        let mut streams = Vec::new();
        for sid in 1u32..=17 {
            streams.push(accept_syn(&mut peer, &mut accept, sid).await);
        }
        let mut totals = vec![246_000usize; 16];
        totals.push(MAX_SESSION_PENDING - 246_000 * 16);
        assert_eq!(totals.iter().sum::<usize>(), MAX_SESSION_PENDING);
        assert!(totals.iter().all(|total| *total < MAX_STREAM_PENDING));

        let mut park_probe = session.server_park_probe();
        let first = patterned_bytes(100, 81);
        let mut target_fill = Vec::new();
        let mut wire = Vec::new();
        for sid in 1u32..=17 {
            let total = totals[(sid - 1) as usize];
            if sid == 1 {
                append_frame_wire(&mut wire, Command::Push, sid, &first);
                let rest = patterned_bytes(total - first.len(), sid as u8);
                append_push_frames(&mut wire, sid, &rest);
            } else {
                let payload = patterned_bytes(total, sid as u8);
                if sid == 17 {
                    target_fill = payload.clone();
                }
                append_push_frames(&mut wire, sid, &payload);
            }
        }
        let parked = patterned_bytes(100, 200);
        append_frame_wire(&mut wire, Command::Push, 17, &parked);
        append_frame_wire(&mut wire, Command::HeartRequest, 0, &[]);
        peer.write_all(&wire).await.unwrap();

        assert_eq!(
            next_park_event(&mut park_probe).await,
            (17, ServerParkEvent::Parked)
        );
        assert_eq!(session_pending(&session), MAX_SESSION_PENDING);

        // Stream 1 contributed a whole 100-byte first frame. Consuming it is
        // exactly enough aggregate credit for the 100-byte frame parked on
        // stream 17, while stream 17 itself remains below its per-stream cap.
        assert_eq!(read_stream_exact(&streams[0], first.len()).await, first);
        assert_eq!(
            next_park_event(&mut park_probe).await,
            (17, ServerParkEvent::Enqueued)
        );
        assert_eq!(session_pending(&session), MAX_SESSION_PENDING);
        assert_eq!(
            read_frame(&mut peer).await,
            Frame::control(Command::HeartResponse, 0)
        );

        let mut expected = target_fill.clone();
        expected.extend_from_slice(&parked);
        assert_eq!(
            read_stream_exact(&streams[16], expected.len()).await,
            expected
        );
        assert!(!session.is_closed());

        drop(peer);
        session.close().await.unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn credit_returned_before_park_arming_is_visible_on_recheck() {
        let (io, mut peer) = duplex(1 << 20);
        let padding = test_padding();
        let (session, mut accept, task) = spawn_server(io);
        write_v1_settings(&mut peer, &padding).await;
        let stream = accept_syn(&mut peer, &mut accept, 1).await;

        let mut park_probe = session.server_park_probe();
        let entered = Arc::new(tokio::sync::Barrier::new(2));
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        session.hold_server_park_pre_arm(Arc::clone(&entered), release_rx);

        let first = patterned_bytes(100, 3);
        let middle = patterned_bytes(MAX_STREAM_PENDING - first.len(), 5);
        let parked = patterned_bytes(100, 110);
        let mut wire = Vec::new();
        append_frame_wire(&mut wire, Command::Push, 1, &first);
        append_push_frames(&mut wire, 1, &middle);
        append_frame_wire(&mut wire, Command::Push, 1, &parked);
        append_frame_wire(&mut wire, Command::HeartRequest, 0, &[]);
        peer.write_all(&wire).await.unwrap();

        // The receive loop is stopped immediately before the waiter bit is
        // armed. Return credit in that gap, then allow arming to continue.
        time::timeout(Duration::from_secs(2), entered.wait())
            .await
            .expect("pre-arm hold was not reached");
        assert!(!session.server_park_waiter_armed());
        assert_eq!(read_stream_exact(&stream, first.len()).await, first);
        release_tx.send(()).unwrap();

        // No Parked state is ever entered: the acquire arm synchronizes with
        // the release decrement and the first recheck sees exact-fit credit.
        assert_eq!(
            next_park_event(&mut park_probe).await,
            (1, ServerParkEvent::Enqueued)
        );
        assert_eq!(
            read_frame(&mut peer).await,
            Frame::control(Command::HeartResponse, 0)
        );

        drop(peer);
        session.close().await.unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn partial_read_returns_no_credit_until_whole_frame_is_consumed() {
        let (io, mut peer) = duplex(1 << 20);
        let padding = test_padding();
        let (session, mut accept, task) = spawn_server(io);
        write_v1_settings(&mut peer, &padding).await;
        let stream = accept_syn(&mut peer, &mut accept, 1).await;

        let mut park_probe = session.server_park_probe();
        let first = patterned_bytes(100, 3);
        let middle = patterned_bytes(MAX_STREAM_PENDING - first.len(), 5);
        let parked = patterned_bytes(100, 110);
        let mut wire = Vec::new();
        append_frame_wire(&mut wire, Command::Push, 1, &first);
        append_push_frames(&mut wire, 1, &middle);
        append_frame_wire(&mut wire, Command::Push, 1, &parked);
        append_frame_wire(&mut wire, Command::HeartRequest, 0, &[]);
        peer.write_all(&wire).await.unwrap();

        let budget = server_budget(&session, 1).await;
        assert_eq!(
            next_park_event(&mut park_probe).await,
            (1, ServerParkEvent::Parked)
        );

        // Half of the oldest frame leaves its PendingBytes alive. Neither the
        // byte credit nor the frame credit may become visible to the waiter.
        let mut stream_io = StreamIo::new(Arc::clone(&stream));
        let mut first_half = vec![0u8; 50];
        time::timeout(
            Duration::from_secs(2),
            stream_io.read_exact(&mut first_half),
        )
        .await
        .expect("partial read stalled")
        .expect("partial read failed");
        assert_eq!(first_half, first[..50]);
        assert_eq!(session_pending(&session), MAX_STREAM_PENDING);
        assert_eq!(
            budget.stream.load(std::sync::atomic::Ordering::Relaxed),
            MAX_STREAM_PENDING
        );
        assert!(
            park_probe.try_recv().is_err(),
            "a partial read must not wake or admit the parked frame"
        );

        let mut second_half = vec![0u8; 50];
        time::timeout(
            Duration::from_secs(2),
            stream_io.read_exact(&mut second_half),
        )
        .await
        .expect("completing read stalled")
        .expect("completing read failed");
        assert_eq!(second_half, first[50..]);
        assert_eq!(
            next_park_event(&mut park_probe).await,
            (1, ServerParkEvent::Enqueued)
        );
        assert_eq!(
            read_frame(&mut peer).await,
            Frame::control(Command::HeartResponse, 0)
        );

        drop(peer);
        session.close().await.unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn retired_generation_discards_parked_frame_before_sid_reuse() {
        let (io, mut peer) = duplex(1 << 20);
        let padding = test_padding();
        let (session, mut accept, task) = spawn_server(io);
        write_v1_settings(&mut peer, &padding).await;
        let old_stream = accept_syn(&mut peer, &mut accept, 7).await;

        let mut park_probe = session.server_park_probe();
        let first = patterned_bytes(100, 3);
        let middle = patterned_bytes(MAX_STREAM_PENDING - first.len(), 5);
        let parked = patterned_bytes(100, 110);
        let mut wire = Vec::new();
        append_frame_wire(&mut wire, Command::Push, 7, &first);
        append_push_frames(&mut wire, 7, &middle);
        append_frame_wire(&mut wire, Command::Push, 7, &parked);
        peer.write_all(&wire).await.unwrap();
        assert_eq!(
            next_park_event(&mut park_probe).await,
            (7, ServerParkEvent::Parked)
        );

        // Retire the generation locally while retaining its reader. The FIN
        // commit evicts the receive generation; the parked frame must be
        // discarded by the generation-token recheck, not delivered later.
        old_stream.close();
        let fin = read_frame(&mut peer).await;
        assert_eq!(fin, Frame::control(Command::Fin, 7));
        assert_eq!(
            next_park_event(&mut park_probe).await,
            (7, ServerParkEvent::Discarded)
        );

        // The retained reader still owns the old generation's already queued
        // bytes and can drain them after eviction, returning their credit.
        let mut old_expected = first.clone();
        old_expected.extend_from_slice(&middle);
        assert_eq!(
            read_stream_exact(&old_stream, old_expected.len()).await,
            old_expected
        );
        assert_eq!(session_pending(&session), 0);

        // Reuse the SID and send a distinct payload. If the discarded frame
        // were ever attached to the reused generation, it would be FIFO ahead
        // of this payload; the byte-exact read proves that never happens.
        let reused_stream = accept_syn(&mut peer, &mut accept, 7).await;
        assert!(!Arc::ptr_eq(&old_stream, &reused_stream));
        let new_payload = patterned_bytes(97, 211);
        write_frame(
            &mut peer,
            &Frame::data(7, Bytes::copy_from_slice(&new_payload)),
        )
        .await;
        assert_eq!(
            read_stream_exact(&reused_stream, new_payload.len()).await,
            new_payload
        );
        assert!(!session.server_park_waiter_armed());

        drop(peer);
        session.close().await.unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn replacement_generation_present_before_park_recheck_still_discards_stale_frame() {
        let (io, mut peer) = duplex(1 << 20);
        let padding = test_padding();
        let (session, mut accept, task) = spawn_server(io);
        write_v1_settings(&mut peer, &padding).await;
        let old_stream = accept_syn(&mut peer, &mut accept, 7).await;
        let old_budget = server_budget(&session, 7).await;

        let mut park_probe = session.server_park_probe();
        let first = patterned_bytes(100, 3);
        let middle = patterned_bytes(MAX_STREAM_PENDING - first.len(), 5);
        let parked = patterned_bytes(100, 110);
        let mut wire = Vec::new();
        append_frame_wire(&mut wire, Command::Push, 7, &first);
        append_push_frames(&mut wire, 7, &middle);
        append_frame_wire(&mut wire, Command::Push, 7, &parked);
        peer.write_all(&wire).await.unwrap();
        assert_eq!(
            next_park_event(&mut park_probe).await,
            (7, ServerParkEvent::Parked)
        );

        // Pause the sole retry after retirement wakes it. The receive loop is
        // head-of-line blocked here, so the replacement cannot arrive as another
        // decoded SYN; a server-opened stream is the production registration
        // path that can reuse the retired SID before the recheck.
        let pre_recheck = Arc::new(tokio::sync::Barrier::new(2));
        let (pre_release_tx, pre_release_rx) = oneshot::channel();
        session.hold_server_park_pre_recheck(Arc::clone(&pre_recheck), pre_release_rx);
        old_stream.close();
        assert_eq!(read_frame(&mut peer).await, Frame::control(Command::Fin, 7));
        time::timeout(Duration::from_secs(2), pre_recheck.wait())
            .await
            .expect("parked receiver did not reach the pre-recheck hold");

        session
            .stream_id
            .store(7, std::sync::atomic::Ordering::SeqCst);
        let (reused_stream, _synack) = session.open_stream().await.unwrap();
        assert_eq!(reused_stream.id(), 7);
        assert_eq!(read_frame(&mut peer).await, Frame::control(Command::Syn, 7));
        assert!(!Arc::ptr_eq(&old_budget, &server_budget(&session, 7).await));

        pre_release_tx.send(()).unwrap();
        assert_eq!(
            next_park_event(&mut park_probe).await,
            (7, ServerParkEvent::Discarded)
        );

        // The stale parked payload would be FIFO ahead of this payload if it
        // were incorrectly admitted to the replacement generation.
        let new_payload = patterned_bytes(97, 211);
        write_frame(
            &mut peer,
            &Frame::data(7, Bytes::copy_from_slice(&new_payload)),
        )
        .await;
        assert_eq!(
            read_stream_exact(&reused_stream, new_payload.len()).await,
            new_payload
        );
        assert!(!session.server_park_waiter_armed());

        drop(peer);
        session.close().await.unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn close_published_before_park_recheck_discards_without_enqueue() {
        let (io, mut peer) = duplex(1 << 20);
        let padding = test_padding();
        let (session, mut accept, task) = spawn_server(io);
        write_v1_settings(&mut peer, &padding).await;
        let _stream = accept_syn(&mut peer, &mut accept, 1).await;

        let mut park_probe = session.server_park_probe();
        let first = patterned_bytes(100, 3);
        let middle = patterned_bytes(MAX_STREAM_PENDING - first.len(), 5);
        let parked = patterned_bytes(100, 110);
        let mut wire = Vec::new();
        append_frame_wire(&mut wire, Command::Push, 1, &first);
        append_push_frames(&mut wire, 1, &middle);
        append_frame_wire(&mut wire, Command::Push, 1, &parked);
        peer.write_all(&wire).await.unwrap();
        assert_eq!(
            next_park_event(&mut park_probe).await,
            (1, ServerParkEvent::Parked)
        );

        // Return exactly the parked frame's credit, then stop the receiver
        // with its retry read guard held, immediately before admission. That
        // guard also blocks close detachment, so the original entry remains
        // registered throughout the controlled close publication below.
        let pre_admission = Arc::new(tokio::sync::Barrier::new(2));
        let (pre_release_tx, pre_release_rx) = oneshot::channel();
        session.hold_server_park_pre_admission(Arc::clone(&pre_admission), pre_release_rx);
        assert_eq!(read_stream_exact(&_stream, first.len()).await, first);
        time::timeout(Duration::from_secs(2), pre_admission.wait())
            .await
            .expect("parked receiver did not reach the pre-admission hold");

        // Publish close while the original receive entry is still registered.
        // Holding the post-publication/pre-detach point makes that ordering
        // deterministic instead of depending on scheduler timing.
        let close_published = Arc::new(tokio::sync::Barrier::new(2));
        let (close_release_tx, close_release_rx) = oneshot::channel();
        session.hold_close_post_publish(Arc::clone(&close_published), close_release_rx);
        let close_task = tokio::spawn({
            let session = Arc::clone(&session);
            async move { session.close().await }
        });
        time::timeout(Duration::from_secs(2), close_published.wait())
            .await
            .expect("close did not reach the post-publish hold");
        assert!(session.is_closed());

        pre_release_tx.send(()).unwrap();
        let park_event = next_park_event(&mut park_probe).await;
        // Close is still pinned before detachment, so the retained reader can
        // drain the bytes admitted before close. If the racing parked frame was
        // also charged/enqueued, it is the only remaining session occupancy.
        let drained_middle = read_stream_exact(&_stream, middle.len()).await;
        let pending_after_drain = session_pending(&session);
        close_release_tx.send(()).unwrap();
        close_task.await.unwrap().unwrap();

        assert_eq!(park_event, (1, ServerParkEvent::Closed));
        assert_eq!(drained_middle, middle);
        assert_eq!(pending_after_drain, 0);
        assert!(!session.server_park_waiter_armed());

        drop(peer);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn session_close_wakes_parked_receiver_and_clears_waiter() {
        let (io, mut peer) = duplex(1 << 20);
        let padding = test_padding();
        let (session, mut accept, task) = spawn_server(io);
        write_v1_settings(&mut peer, &padding).await;
        let _stream = accept_syn(&mut peer, &mut accept, 1).await;

        let mut park_probe = session.server_park_probe();
        let mut wire = Vec::new();
        append_push_frames(&mut wire, 1, &patterned_bytes(MAX_STREAM_PENDING, 3));
        append_frame_wire(&mut wire, Command::Push, 1, &patterned_bytes(100, 110));
        peer.write_all(&wire).await.unwrap();
        assert_eq!(
            next_park_event(&mut park_probe).await,
            (1, ServerParkEvent::Parked)
        );
        assert!(session.server_park_waiter_armed());

        session.close().await.unwrap();
        assert_eq!(
            next_park_event(&mut park_probe).await,
            (1, ServerParkEvent::Closed)
        );
        task.await.unwrap();
        assert!(!session.server_park_waiter_armed());
    }

    #[tokio::test]
    async fn cancelling_server_task_clears_parked_waiter() {
        let (io, mut peer) = duplex(1 << 20);
        let padding = test_padding();
        let (session, mut accept, task) = spawn_server(io);
        write_v1_settings(&mut peer, &padding).await;
        let _stream = accept_syn(&mut peer, &mut accept, 1).await;

        let mut park_probe = session.server_park_probe();
        let mut wire = Vec::new();
        append_push_frames(&mut wire, 1, &patterned_bytes(MAX_STREAM_PENDING, 3));
        append_frame_wire(&mut wire, Command::Push, 1, &patterned_bytes(100, 110));
        peer.write_all(&wire).await.unwrap();
        assert_eq!(
            next_park_event(&mut park_probe).await,
            (1, ServerParkEvent::Parked)
        );
        assert!(session.server_park_waiter_armed());

        task.abort();
        let err = task.await.unwrap_err();
        assert!(err.is_cancelled());
        assert!(
            !session.server_park_waiter_armed(),
            "dropping the receive future must drop the waiter guard"
        );
    }

    #[tokio::test]
    async fn control_and_other_stream_frames_wait_in_wire_order_behind_park() {
        let (io, mut peer) = duplex(1 << 20);
        let padding = test_padding();
        let (session, mut accept, task) = spawn_server(io);
        write_v1_settings(&mut peer, &padding).await;
        let blocked_stream = accept_syn(&mut peer, &mut accept, 1).await;
        let other_stream = accept_syn(&mut peer, &mut accept, 2).await;

        let mut park_probe = session.server_park_probe();
        let mut frame_probe = session.frame_probe();
        let first = patterned_bytes(100, 3);
        let middle = patterned_bytes(MAX_STREAM_PENDING - first.len(), 5);
        let parked = patterned_bytes(99, 110);
        let other_payload = patterned_bytes(37, 42);
        let mut wire = Vec::new();
        append_frame_wire(&mut wire, Command::Push, 1, &first);
        append_push_frames(&mut wire, 1, &middle);
        append_frame_wire(&mut wire, Command::Push, 1, &parked);
        append_frame_wire(&mut wire, Command::Push, 2, &other_payload);
        append_frame_wire(&mut wire, Command::HeartRequest, 0, &[]);
        append_frame_wire(&mut wire, Command::Fin, 2, &[]);
        peer.write_all(&wire).await.unwrap();

        assert_eq!(
            next_park_event(&mut park_probe).await,
            (1, ServerParkEvent::Parked)
        );
        wait_frame_dispatch(&mut frame_probe, Command::Push, 1, parked.len()).await;
        assert!(
            frame_probe.try_recv().is_err(),
            "frames behind the parked PSH in the same input batch must not dispatch"
        );

        assert_eq!(read_stream_exact(&blocked_stream, first.len()).await, first);
        assert_eq!(
            next_park_event(&mut park_probe).await,
            (1, ServerParkEvent::Enqueued)
        );
        assert_eq!(
            next_frame_event(&mut frame_probe).await,
            (Command::Push, 2, other_payload.len())
        );
        assert_eq!(
            next_frame_event(&mut frame_probe).await,
            (Command::HeartRequest, 0, 0)
        );
        assert_eq!(
            next_frame_event(&mut frame_probe).await,
            (Command::Fin, 2, 0)
        );
        assert_eq!(
            read_frame(&mut peer).await,
            Frame::control(Command::HeartResponse, 0)
        );
        assert_eq!(
            read_stream_exact(&other_stream, other_payload.len()).await,
            other_payload
        );

        drop(peer);
        session.close().await.unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn unrelated_stream_passes_when_full_stream_has_no_blocked_frame() {
        let (io, mut peer) = duplex(1 << 20);
        let padding = test_padding();
        let (session, mut accept, task) = spawn_server(io);
        write_v1_settings(&mut peer, &padding).await;
        let _full_stream = accept_syn(&mut peer, &mut accept, 1).await;
        let other_stream = accept_syn(&mut peer, &mut accept, 2).await;

        let mut park_probe = session.server_park_probe();
        let other_payload = patterned_bytes(37, 42);
        let mut wire = Vec::new();
        append_push_frames(&mut wire, 1, &patterned_bytes(MAX_STREAM_PENDING, 3));
        append_frame_wire(&mut wire, Command::Push, 2, &other_payload);
        append_frame_wire(&mut wire, Command::HeartRequest, 0, &[]);
        peer.write_all(&wire).await.unwrap();

        assert_eq!(
            read_stream_exact(&other_stream, other_payload.len()).await,
            other_payload
        );
        assert_eq!(
            read_frame(&mut peer).await,
            Frame::control(Command::HeartResponse, 0)
        );
        assert!(
            park_probe.try_recv().is_err(),
            "a full unrelated stream must not pause admission of a fitting frame"
        );

        drop(peer);
        session.close().await.unwrap();
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn dead_consumer_parked_occupancy_is_bounded_without_timer_eviction() {
        let (io, mut peer) = duplex(1 << 20);
        let padding = test_padding();
        let (session, mut accept, task) = spawn_server(io);
        write_v1_settings(&mut peer, &padding).await;
        let _stream = accept_syn(&mut peer, &mut accept, 1).await;

        let mut park_probe = session.server_park_probe();
        let mut wire = Vec::new();
        append_push_frames(&mut wire, 1, &patterned_bytes(MAX_STREAM_PENDING, 3));
        append_frame_wire(&mut wire, Command::Push, 1, &patterned_bytes(100, 110));
        peer.write_all(&wire).await.unwrap();
        assert_eq!(
            next_park_event(&mut park_probe).await,
            (1, ServerParkEvent::Parked)
        );
        assert_eq!(session_pending(&session), MAX_STREAM_PENDING);
        assert!(session.server_park_waiter_armed());

        // No drain and a large amount of paused time: there is no timer,
        // eviction, or unbounded growth in the admitted byte budget.
        time::advance(Duration::from_secs(6 * 60 * 60)).await;
        assert_eq!(session_pending(&session), MAX_STREAM_PENDING);
        assert!(session.server_park_waiter_armed());
        assert!(session.has_active_streams().await);
        assert!(!session.is_closed());

        // Session close is one recovery path even when the consumer never drains.
        session.close().await.unwrap();
        assert_eq!(
            next_park_event(&mut park_probe).await,
            (1, ServerParkEvent::Closed)
        );
        task.await.unwrap();
        assert!(!session.server_park_waiter_armed());
    }

    #[tokio::test]
    async fn teardown_completes_when_recv_fails_while_writer_holds_lock() {
        // Small duplex so one data frame stalls `writer` inside `write_batch`
        // while holding `self.writer`. A protocol error on `recv_loop` then
        // ends `recv` first; `run_server` must wake and join `writer` rather
        // than deadlocking on `self.writer` inside `close()` (NEW-01).
        let (io, mut peer) = duplex(64);
        let padding = test_padding();
        let (session, mut accept, task) = spawn_server(io);

        write_frame(
            &mut peer,
            &settings_frame(&[("v", "1"), ("padding-md5", padding.md5())]),
        )
        .await;
        write_frame(&mut peer, &Frame::control(Command::Syn, 1)).await;
        let stream = accept.recv().await.unwrap();
        stream
            .send_data(Bytes::from(vec![0xAB; 4096]))
            .await
            .unwrap();
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }

        // Malformed SYN with payload makes `recv_loop` return `Err` directly.
        write_frame(
            &mut peer,
            &Frame::with_data(Command::Syn, 2, Bytes::from_static(b"bad")),
        )
        .await;

        time::timeout(Duration::from_secs(2), task)
            .await
            .expect("run_server deadlocked on writer lock")
            .unwrap();
        assert!(
            session
                .teardown_done
                .load(std::sync::atomic::Ordering::Acquire)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn data_only_backpressure_survives_control_deadline() {
        let (io, mut peer) = duplex(64);
        let padding = test_padding();
        let (session, mut accept, task) = spawn_server(io);

        write_frame(
            &mut peer,
            &settings_frame(&[("v", "1"), ("padding-md5", padding.md5())]),
        )
        .await;
        write_frame(&mut peer, &Frame::control(Command::Syn, 1)).await;
        let stream = accept.recv().await.unwrap();
        stream
            .send_data(Bytes::from(vec![0xCD; 1024]))
            .await
            .unwrap();
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }

        // Peer pauses reading past CONTROL_WRITE_TIMEOUT; pure PSH backpressure
        // must not kill the session (NEW-02).
        time::advance(CONTROL_WRITE_TIMEOUT * 2).await;
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert!(!session.is_closed());

        let got = read_frame(&mut peer).await;
        assert_eq!(got.cmd, Command::Push);
        assert_eq!(got.data.len(), 1024);

        drop(peer);
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn commit_gate_strands_stale_frames_when_sid_recycles_under_backpressure() {
        // Fill the server->client pipe so `writer` holds `self.writer` on a
        // PSH batch. Queue a SynAck and an overflow FIN for generation 1 of
        // SID 7, let the overflow FIN time out (F06), retire generation 1 via
        // peer FIN and open generation 2 on the SAME SID 7 (F05), then drain
        // the pipe: neither the stale SynAck nor the abandoned FIN may reach
        // the peer or evict generation 2.
        let (io, mut peer) = duplex(128);
        let padding = test_padding();
        let (session, mut accept, task) = spawn_server(io);

        write_frame(
            &mut peer,
            &settings_frame(&[("v", "2"), ("padding-md5", padding.md5())]),
        )
        .await;
        let _ = read_frame(&mut peer).await; // ServerSettings

        // Stream 1 clogs the server->client pipe with pure PSH data.
        write_frame(&mut peer, &Frame::control(Command::Syn, 1)).await;
        let s1 = accept.recv().await.unwrap();
        s1.send_data(Bytes::from(vec![0x11; 4096])).await.unwrap();
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }

        // Open SID 7 (gen 1) and queue its SynAck behind the stalled PSH.
        write_frame(&mut peer, &Frame::control(Command::Syn, 7)).await;
        let s7_gen1 = accept.recv().await.unwrap();
        let ack_session = Arc::clone(&session);
        let s7_for_ack = Arc::clone(&s7_gen1);
        let ack_handle =
            tokio::spawn(async move { ack_session.handshake_success(&s7_for_ack).await });
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }

        // Peer retires SID 7 (gen 1) and immediately reopens SID 7 (gen 2)
        // BEFORE the server pipe drains.
        write_frame(&mut peer, &Frame::control(Command::Fin, 7)).await;
        write_frame(&mut peer, &Frame::control(Command::Syn, 7)).await;
        let s7_gen2 = accept.recv().await.unwrap();
        assert!(!Arc::ptr_eq(&s7_gen1, &s7_gen2));

        // Drain the stalled PSH on stream 1, then send a heartbeat to flush
        // any frame the writer committed behind it.
        let clogged = read_frame(&mut peer).await;
        assert_eq!((clogged.cmd, clogged.stream_id), (Command::Push, 1));
        assert!(ack_handle.await.unwrap().is_err());

        write_frame(&mut peer, &Frame::control(Command::HeartRequest, 0)).await;
        let next = read_frame(&mut peer).await;
        assert_eq!(
            next.cmd,
            Command::HeartResponse,
            "stale gen-1 SynAck must not reach the wire for gen-2 SID 7"
        );

        // Gen 2 is still registered and can now legitimately ACK and carry data.
        session.handshake_success(&s7_gen2).await.unwrap();
        let gen2_ack = read_frame(&mut peer).await;
        assert_eq!(gen2_ack, Frame::control(Command::SynAck, 7));

        drop(peer);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn enqueue_handshake_success_orders_synack_ahead_of_data() {
        let (io, mut peer) = tokio::io::duplex(64 * 1024);
        let (session, mut accept) = Session::new_inbound(io, PaddingFactory::default());
        let worker = Arc::clone(&session);
        let task = tokio::spawn(async move { worker.run_server().await });

        let md5 = PaddingFactory::default().md5().to_owned();
        write_frame(
            &mut peer,
            &Frame::with_data(
                Command::Settings,
                0,
                Bytes::from(format!("v=2\npadding-md5={md5}")),
            ),
        )
        .await;
        write_frame(&mut peer, &Frame::control(Command::Syn, 1)).await;

        let stream = accept.recv().await.unwrap();
        session.enqueue_handshake_success(&stream).await.unwrap();
        stream
            .send_data(Bytes::from_static(b"hello"))
            .await
            .unwrap();

        let mut f1 = read_frame(&mut peer).await;
        while f1.cmd == Command::ServerSettings || f1.cmd == Command::UpdatePaddingScheme {
            f1 = read_frame(&mut peer).await;
        }
        assert_eq!(f1, Frame::control(Command::SynAck, 1));
        let f2 = read_frame(&mut peer).await;
        assert_eq!(f2.cmd, Command::Push);
        assert_eq!(f2.stream_id, 1);
        assert_eq!(&f2.data[..], b"hello");

        drop(peer);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn single_wire_frame_bypasses_encode_scratch_on_non_vectored_writer() {
        struct NonVectoredWriter<W>(W);

        impl<W: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for NonVectoredWriter<W> {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
            }
            fn poll_flush(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.0).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
            }
        }

        let (io, mut peer) = tokio::io::duplex(256 * 1024);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_server(
            reader,
            NonVectoredWriter(writer),
            PaddingFactory::default(),
        ));
        let (probe_tx, mut probe_rx) = tokio::sync::mpsc::unbounded_channel();
        *session.scratch_probe.lock().unwrap() = Some(probe_tx);

        let worker = Arc::clone(&session);
        let task = tokio::spawn(async move { worker.process_stream_data().await });

        let payload_len = 32 * 1024;
        let mut wire = BytesMut::with_capacity(HEADER_OVERHEAD_SIZE + payload_len);
        wire.extend_from_slice(&[Command::Push as u8, 0, 0, 0, 7]);
        wire.extend_from_slice(&(payload_len as u16).to_be_bytes());
        wire.resize(HEADER_OVERHEAD_SIZE + payload_len, 0xAB);

        let (tx, rx) = tokio::sync::oneshot::channel();
        let wake = session
            .stream_data_tx
            .submit(WriteRequest::Wire {
                wire,
                _permit: None,
                completion: Some(tx),
            })
            .ok()
            .unwrap();
        session.stream_data_tx.dispatch(wake);
        rx.await.unwrap().unwrap();

        let received = read_frame(&mut peer).await;
        assert_eq!(received.cmd, Command::Push);
        assert_eq!(received.stream_id, 7);
        assert_eq!(received.data.len(), payload_len);
        assert!(received.data.iter().all(|&b| b == 0xAB));

        let (cap, _) = probe_rx.recv().await.unwrap();
        assert!(
            cap <= ENCODE_SCRATCH_BASELINE,
            "single WireFrame::Wire must bypass encode_scratch, cap={cap}"
        );

        let _ = session.close().await;
        let _ = task.await;
    }

    #[tokio::test(start_paused = true)]
    async fn enqueue_handshake_success_times_out_when_writer_budget_is_wedged() {
        let (io, mut peer) = tokio::io::duplex(64 * 1024);
        let (session, mut accept) = Session::new_inbound(io, PaddingFactory::default());
        let server_session = Arc::clone(&session);
        let server_task = tokio::spawn(async move { server_session.run_server().await });

        let md5 = PaddingFactory::default().md5().to_owned();
        write_frame(
            &mut peer,
            &Frame::with_data(
                Command::Settings,
                0,
                Bytes::from(format!("v=2\npadding-md5={md5}")),
            ),
        )
        .await;
        assert_eq!(read_frame(&mut peer).await.cmd, Command::ServerSettings);
        write_frame(&mut peer, &Frame::control(Command::Syn, 1)).await;
        let stream = accept.recv().await.unwrap();

        let _held = session
            .stream_data_tx
            .budget
            .try_acquire_many_owned(crate::session::writer::QUEUED_FRAMES as u32)
            .unwrap();

        let ack_session = Arc::clone(&session);
        let ack_stream = Arc::clone(&stream);
        let ack_fut =
            tokio::spawn(async move { ack_session.enqueue_handshake_success(&ack_stream).await });
        tokio::task::yield_now().await;
        assert!(!ack_fut.is_finished());

        time::advance(CONTROL_WRITE_TIMEOUT + Duration::from_millis(1)).await;
        let err = ack_fut.await.unwrap().unwrap_err();
        assert!(err.to_string().contains("control write deadline"), "{err}");

        drop(peer);
        let _ = session.close().await;
        let _ = server_task.await;
    }

    #[test]
    fn pre_read_reserve_defers_to_frame_tail() {
        assert_eq!(
            pre_read_reserve_additional(0, RECV_MIN_HEADERLESS_WINDOW, None),
            0
        );
        assert_eq!(
            pre_read_reserve_additional(0, RECV_MIN_HEADERLESS_WINDOW - 1, None),
            RECV_BUF_CHUNK
        );
        assert_eq!(
            pre_read_reserve_additional(6, RECV_MIN_HEADERLESS_WINDOW - 6, None),
            0
        );
        assert_eq!(
            pre_read_reserve_additional(6, RECV_MIN_HEADERLESS_WINDOW - 7, None),
            RECV_BUF_CHUNK - 6
        );

        assert_eq!(pre_read_reserve_additional(65536, 6, Some(65535)), 0);
        assert_eq!(pre_read_reserve_additional(65536, 7, Some(65535)), 0);
        assert_eq!(pre_read_reserve_additional(65536, 5, Some(65535)), 6);

        assert_eq!(
            pre_read_reserve_additional(100, 20_000, Some(65535)),
            HEADER_OVERHEAD_SIZE + 65535 - 100
        );
        assert_eq!(pre_read_reserve_additional(100, 65_500, Some(65535)), 0);

        assert_eq!(pre_read_reserve_additional(7, 100, Some(100)), 0);
        assert_eq!(pre_read_reserve_additional(7, 99, Some(100)), 100);

        assert_eq!(pre_read_reserve_additional(8, 0, Some(0)), 0);
        assert_eq!(pre_read_reserve_additional(20, 0, Some(10)), 0);
    }

    #[test]
    fn split_header_reclaims_unique_slab_without_capacity_doubling() {
        let mut buffer = BytesMut::with_capacity(RECV_BUF_CHUNK);
        let base_ptr = buffer.as_ptr();
        let base_cap = buffer.capacity();
        buffer.resize(RECV_BUF_CHUNK - 3, 0x5a);
        drop(buffer.split_to(RECV_BUF_CHUNK - 7).freeze());
        assert_eq!(buffer.len(), 4);

        let mut spare = Vec::new();
        prepare_recv_buffer(&mut buffer, &mut spare);
        assert_eq!(buffer.as_ptr(), base_ptr);
        assert_eq!(buffer.capacity(), base_cap);

        let mut small = BytesMut::from(&[1u8, 2, 3, 4][..]);
        let mut small_spare = Vec::new();
        prepare_recv_buffer(&mut small, &mut small_spare);
        assert_eq!(small.capacity(), RECV_BUF_CHUNK);
    }

    #[test]
    fn shared_partial_reserve_64k_slab_reclaims_without_doubling_to_128k() {
        let mut buffer = BytesMut::with_capacity(RECV_BUF_CHUNK);
        let mut spare = Vec::new();
        buffer.resize(40_000, 0x11);
        let held = buffer.split_to(35_000).freeze();
        // Partial 32 KiB frame header + body exceeds remaining spare on the shared slab,
        // forcing BytesMut::reserve onto a new slab capped at original_capacity (65536).
        buffer.clear();
        let mut hdr = [0u8; HEADER_OVERHEAD_SIZE];
        hdr[0] = u8::from(Command::Push);
        hdr[1..5].copy_from_slice(&1u32.to_be_bytes());
        hdr[5..7].copy_from_slice(&(32 * 1024u16).to_be_bytes());
        buffer.extend_from_slice(&hdr);
        buffer.resize(16 * 1024, 0x22);
        let spare_before = buffer.capacity() - buffer.len();
        assert!(spare_before < RECV_MIN_HEADERLESS_WINDOW - buffer.len());

        prepare_recv_buffer(&mut buffer, &mut spare);
        assert_eq!(buffer.capacity(), 64 * 1024);
        drop(held);

        // Complete and drop the frame so the 65536-byte slab becomes uniquely owned
        // with spare below RECV_MIN_HEADERLESS_WINDOW.
        buffer.resize(RECV_MIN_HEADERLESS_WINDOW, 0x33);
        let base_ptr = buffer.as_ptr();
        drop(buffer.split_to(RECV_MIN_HEADERLESS_WINDOW).freeze());
        assert_eq!(buffer.capacity(), 64 * 1024 - RECV_MIN_HEADERLESS_WINDOW);

        prepare_recv_buffer(&mut buffer, &mut spare);
        assert_eq!(buffer.as_ptr(), base_ptr);
        assert_eq!(buffer.capacity(), 64 * 1024);
    }

    #[test]
    fn shared_slab_packs_two_32k_frames_without_reallocating() {
        let mut buffer = BytesMut::with_capacity(RECV_BUF_CHUNK);
        let mut spare = Vec::new();
        let base_ptr = buffer.as_ptr();
        buffer.resize(RECV_MIN_HEADERLESS_WINDOW, 0x44);
        let held_first = buffer.split_to(RECV_MIN_HEADERLESS_WINDOW).freeze();
        assert_eq!(buffer.capacity(), RECV_MIN_HEADERLESS_WINDOW);

        prepare_recv_buffer(&mut buffer, &mut spare);
        assert_eq!(
            buffer.as_ptr() as usize,
            base_ptr as usize + RECV_MIN_HEADERLESS_WINDOW
        );
        assert_eq!(buffer.capacity(), RECV_MIN_HEADERLESS_WINDOW);
        drop(held_first);
    }

    #[test]
    fn pipelined_64k_frames_recycle_across_four_in_flight_slabs() {
        let mut buffer = BytesMut::with_capacity(RECV_BUF_CHUNK);
        let mut spare = Vec::new();
        let mut held = Vec::new();
        let mut ptrs = Vec::new();

        for i in 0..4u8 {
            if i > 0 {
                prepare_recv_buffer(&mut buffer, &mut spare);
            }
            ptrs.push(buffer.as_ptr());
            assert_eq!(buffer.capacity(), RECV_BUF_CHUNK);
            buffer.resize(64 * 1024, i);
            held.push(buffer.split_to(64 * 1024).freeze());
        }

        // Dropping frames 0 and 1 lets the next two frames reclaim slabs 0 and 1
        // even while frames 2 and 3 remain held in downstream queues.
        held.remove(0);
        prepare_recv_buffer(&mut buffer, &mut spare);
        assert_eq!(buffer.as_ptr(), ptrs[0]);
        assert_eq!(buffer.capacity(), RECV_BUF_CHUNK);
        buffer.resize(64 * 1024, 4);
        held.push(buffer.split_to(64 * 1024).freeze());

        held.remove(0);
        prepare_recv_buffer(&mut buffer, &mut spare);
        assert_eq!(buffer.as_ptr(), ptrs[1]);
        assert_eq!(buffer.capacity(), RECV_BUF_CHUNK);
        drop(held);
    }

    #[tokio::test]
    async fn write_buf_pool_recycles_wire_slabs_and_clears_on_close() {
        let (io, mut peer) = duplex(1 << 20);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_server(reader, writer, test_padding()));
        let worker = Arc::clone(&session);
        let task = tokio::spawn(async move { worker.process_stream_data().await });

        // Whole 64 KiB wire slab recycles back to the session pool with identical pointer.
        let mut slab_a = BytesMut::with_capacity(WIRE_SLAB_MIN_CAP);
        let ptr_a = slab_a.as_ptr();
        let payload_len = WIRE_SLAB_MIN_CAP - HEADER_OVERHEAD_SIZE;
        slab_a.extend_from_slice(&[Command::Push as u8, 0, 0, 0, 3]);
        slab_a.extend_from_slice(&(payload_len as u16).to_be_bytes());
        slab_a.resize(WIRE_SLAB_MIN_CAP, 0x5A);

        let (tx, rx) = oneshot::channel();
        let wake = session
            .stream_data_tx
            .submit(WriteRequest::Wire {
                wire: slab_a,
                _permit: None,
                completion: Some(tx),
            })
            .ok()
            .unwrap();
        session.stream_data_tx.dispatch(wake);
        let received = read_frame(&mut peer).await;
        assert_eq!(received.data.len(), payload_len);
        rx.await.unwrap().unwrap();

        // Wait until process_stream_data returns the slab to the pool.
        let mut recycled = None;
        for _ in 0..100 {
            if let Some(buf) = session.stream_data_tx.take_write_buf(WIRE_SLAB_MIN_CAP) {
                recycled = Some(buf);
                break;
            }
            tokio::task::yield_now().await;
        }
        let mut recycled = recycled.expect("written 64 KiB slab must recycle into pool");
        assert_eq!(recycled.as_ptr(), ptr_a);
        assert_eq!(recycled.capacity(), WIRE_SLAB_MIN_CAP);

        // Two sibling slices from one 64 KiB slab reclaim once both finish writing.
        let half = 20 * 1024;
        recycled.extend_from_slice(&[Command::Push as u8, 0, 0, 0, 3]);
        recycled.extend_from_slice(&(half as u16).to_be_bytes());
        recycled.resize(HEADER_OVERHEAD_SIZE + half, 0x11);
        let slice1 = recycled.split_to(HEADER_OVERHEAD_SIZE + half);
        recycled.extend_from_slice(&[Command::Push as u8, 0, 0, 0, 3]);
        recycled.extend_from_slice(&(half as u16).to_be_bytes());
        recycled.resize(HEADER_OVERHEAD_SIZE + half, 0x22);
        let slice2 = recycled;

        let (tx2, rx2) = oneshot::channel();
        let wake = session
            .stream_data_tx
            .submit_data_batch(|q| {
                q.push_back(WriteRequest::Wire {
                    wire: slice1,
                    _permit: None,
                    completion: None,
                });
                q.push_back(WriteRequest::Wire {
                    wire: slice2,
                    _permit: None,
                    completion: Some(tx2),
                });
            })
            .unwrap();
        session.stream_data_tx.dispatch(wake);
        let _ = read_frame(&mut peer).await;
        let _ = read_frame(&mut peer).await;
        rx2.await.unwrap().unwrap();

        let mut pooled_count = 0;
        for _ in 0..100 {
            pooled_count = session.stream_data_tx.pooled_write_buf_count();
            if pooled_count > 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(
            pooled_count, 1,
            "shared slab must reclaim once final slice writes"
        );

        // Requesting a larger capacity must not discard smaller warm slabs.
        assert!(
            session
                .stream_data_tx
                .take_write_buf(WIRE_SLAB_MIN_CAP + 1)
                .is_none()
        );
        assert_eq!(
            session.stream_data_tx.pooled_write_buf_count(),
            1,
            "oversized take_write_buf miss must leave warm 64 KiB slabs intact"
        );

        // Closing the session drops pooled slabs immediately.
        session.initiate_close();
        assert_eq!(session.stream_data_tx.pooled_write_buf_count(), 0);
        assert!(
            session
                .stream_data_tx
                .take_write_buf(WIRE_SLAB_MIN_CAP)
                .is_none()
        );
        let _ = task.await;
    }

    #[tokio::test(start_paused = true)]
    async fn write_buf_pool_drops_slabs_after_idle_cooldown() {
        let (io, mut peer) = duplex(1 << 20);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_server(reader, writer, test_padding()));
        session
            .time_driver_proven
            .store(true, std::sync::atomic::Ordering::Release);
        let worker = Arc::clone(&session);
        let task = tokio::spawn(async move { worker.process_stream_data().await });

        let mut slab = BytesMut::with_capacity(WIRE_SLAB_MIN_CAP);
        let payload_len = WIRE_SLAB_MIN_CAP - HEADER_OVERHEAD_SIZE;
        slab.extend_from_slice(&[Command::Push as u8, 0, 0, 0, 3]);
        slab.extend_from_slice(&(payload_len as u16).to_be_bytes());
        slab.resize(WIRE_SLAB_MIN_CAP, 0x5A);

        let (tx, rx) = oneshot::channel();
        let wake = session
            .stream_data_tx
            .submit(WriteRequest::Wire {
                wire: slab,
                _permit: None,
                completion: Some(tx),
            })
            .ok()
            .unwrap();
        session.stream_data_tx.dispatch(wake);
        let _ = read_frame(&mut peer).await;
        rx.await.unwrap().unwrap();

        for _ in 0..100 {
            if session.stream_data_tx.pooled_write_buf_count() == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(session.stream_data_tx.pooled_write_buf_count(), 1);

        time::advance(POOL_RETENTION_COOLDOWN + Duration::from_millis(1)).await;
        for _ in 0..100 {
            if session.stream_data_tx.pooled_write_buf_count() == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(
            session.stream_data_tx.pooled_write_buf_count(),
            0,
            "idle session must drop pooled write slabs after cooldown"
        );

        session.initiate_close();
        let _ = task.await;
    }

    #[tokio::test]
    async fn shared_slab_packs_small_push_frames_into_single_allocation() {
        let (io, mut peer) = duplex(1 << 20);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_server(reader, writer, test_padding()));
        let (tx, mut rx) = mpsc::unbounded_channel();
        let budget = Arc::new(PendingBudget {
            stream: std::sync::atomic::AtomicUsize::new(0),
            frames: std::sync::atomic::AtomicUsize::new(0),
            session: Arc::clone(&session.pending_in),
        });
        session.stream_receive_tx.write().await.insert(
            1,
            StreamRx {
                kind: StreamRxKind::Server { tx, budget },
            },
        );
        let recv_session = Arc::clone(&session);
        let recv_task = tokio::spawn(async move { recv_session.recv_loop().await });

        for i in 0..MAX_STREAM_PENDING_FRAMES {
            let mut wire = [0u8; 8];
            wire[0] = u8::from(Command::Push);
            wire[1..5].copy_from_slice(&1u32.to_be_bytes());
            wire[5..7].copy_from_slice(&1u16.to_be_bytes());
            wire[7] = (i % 251) as u8;
            peer.write_all(&wire).await.unwrap();
            tokio::task::yield_now().await;
        }

        let mut items = Vec::with_capacity(MAX_STREAM_PENDING_FRAMES);
        for i in 0..MAX_STREAM_PENDING_FRAMES {
            let item = time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .expect("small frame delivery stalled")
                .unwrap();
            assert_eq!(&item[..], &[(i % 251) as u8]);
            items.push(item);
        }
        let slab_start = (items[0].as_ptr() as usize) - HEADER_OVERHEAD_SIZE;
        for (i, item) in items.iter().enumerate() {
            assert_eq!(
                item.as_ptr() as usize,
                slab_start + i * 8 + HEADER_OVERHEAD_SIZE,
                "frame {i} abandoned the shared 64 KiB slab"
            );
        }
        assert!(items.last().unwrap().as_ptr() as usize - slab_start < RECV_BUF_CHUNK);

        drop(items);
        drop(peer);
        session.close().await.unwrap();
        let _ = recv_task.await;
    }

    /// Encode frames to their wire image so the feed can fragment the byte
    /// stream at positions that ignore frame boundaries entirely.
    fn wire_bytes(frames: &[Frame]) -> Vec<u8> {
        let mut out = Vec::new();
        for frame in frames {
            out.push(u8::from(frame.cmd));
            out.extend_from_slice(&frame.stream_id.to_be_bytes());
            out.extend_from_slice(&(frame.data.len() as u16).to_be_bytes());
            out.extend_from_slice(&frame.data);
        }
        out
    }

    #[tokio::test]
    async fn fragmented_feed_reassembles_frames_byte_exact() {
        let (io, mut peer) = duplex(1 << 16);
        let padding = test_padding();
        let (_session, mut accept, task) = spawn_server(io);

        write_frame(
            &mut peer,
            &settings_frame(&[("v", "1"), ("padding-md5", padding.md5())]),
        )
        .await;
        write_frame(&mut peer, &Frame::control(Command::Syn, 3)).await;
        let stream = time::timeout(Duration::from_secs(2), accept.recv())
            .await
            .expect("stream accept stalled")
            .expect("accept channel closed");

        // Two payloads with distinct content: a max-sized one and an odd
        // sized one, pushed back to back so one write can straddle the
        // frame boundary.
        let payload_a: Vec<u8> = (0..MAX_FRAME_PAYLOAD).map(|i| (i % 251) as u8).collect();
        let payload_b: Vec<u8> = (0..40_001).map(|i| (i % 239) as u8).collect();
        let wire = wire_bytes(&[
            Frame::data(3, Bytes::copy_from_slice(&payload_a)),
            Frame::data(3, Bytes::copy_from_slice(&payload_b)),
        ]);

        // Fragment the wire image with an irregular chunk-size cycle that
        // hits single-byte writes, header-splitting writes, record-scale
        // writes and boundary-straddling writes.
        let chunk_cycle = [1usize, 2, 3, 5, 7, 16384, 6, 997, 65536, 11, 4, 4096];
        let mut pos = 0usize;
        let mut step = 0usize;
        while pos < wire.len() {
            let n = chunk_cycle[step % chunk_cycle.len()].min(wire.len() - pos);
            time::timeout(Duration::from_secs(5), peer.write_all(&wire[pos..pos + n]))
                .await
                .expect("feed stalled")
                .unwrap();
            pos += n;
            step += 1;
        }

        let mut io_stream = StreamIo::new(stream);
        let mut got_a = vec![0u8; payload_a.len()];
        let mut got_b = vec![0u8; payload_b.len()];
        time::timeout(Duration::from_secs(10), io_stream.read_exact(&mut got_a))
            .await
            .expect("payload a read stalled")
            .expect("payload a read failed");
        time::timeout(Duration::from_secs(10), io_stream.read_exact(&mut got_b))
            .await
            .expect("payload b read stalled")
            .expect("payload b read failed");
        assert_eq!(
            got_a, payload_a,
            "first frame payload must survive reassembly byte-exact"
        );
        assert_eq!(
            got_b, payload_b,
            "second frame payload must survive reassembly byte-exact"
        );

        drop(peer);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn partial_frame_then_peer_eof_shuts_down_cleanly() {
        let (io, mut peer) = duplex(1 << 16);
        let padding = test_padding();
        let (_session, mut accept, task) = spawn_server(io);

        write_frame(
            &mut peer,
            &settings_frame(&[("v", "1"), ("padding-md5", padding.md5())]),
        )
        .await;
        write_frame(&mut peer, &Frame::control(Command::Syn, 5)).await;
        let _stream = time::timeout(Duration::from_secs(2), accept.recv())
            .await
            .expect("stream accept stalled")
            .expect("accept channel closed");

        // A header promising 1,000 payload bytes, then only 100 — the
        // partial frame sits in the reassembly buffer when the peer
        // vanishes. EOF mid-frame must end the loop, not hang it.
        peer.write_u8(u8::from(Command::Push)).await.unwrap();
        peer.write_u32(5).await.unwrap();
        peer.write_u16(1000).await.unwrap();
        peer.write_all(&[0xAB; 100]).await.unwrap();
        drop(peer);

        time::timeout(Duration::from_secs(5), task)
            .await
            .expect("recv loop must end on mid-frame EOF")
            .unwrap();
    }
}

/// Client strict-rendezvous tests. They intentionally use raw duplex
/// wire frames: the observable events are TLS-read invocations, frame
/// dispatch order, and read-commit boundaries rather than timing guesses.
#[cfg(test)]
mod client_backpressure_tests {
    use super::*;
    use crate::session::writer::MAX_FRAME_PAYLOAD;
    use bytes::BytesMut;
    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::{Context, Poll, Wake, Waker};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream, ReadBuf, duplex};
    use tokio::time::{Duration, timeout};

    fn test_padding() -> Arc<crate::padding::PaddingFactory> {
        Arc::new(
            crate::padding::PaddingFactory::new(crate::padding::DEFAULT_PADDING_SCHEME.as_bytes())
                .unwrap(),
        )
    }

    async fn write_wire(peer: &mut DuplexStream, frames: &[(Command, u32, Bytes)]) {
        let mut wire = BytesMut::new();
        for (cmd, sid, data) in frames {
            wire.extend_from_slice(&[u8::from(*cmd)]);
            wire.extend_from_slice(&sid.to_be_bytes());
            wire.extend_from_slice(&(data.len() as u16).to_be_bytes());
            wire.extend_from_slice(data);
        }
        peer.write_all(&wire).await.unwrap();
    }

    async fn read_wire_frame(peer: &mut DuplexStream) -> (Command, u32, Bytes) {
        let mut header = [0u8; HEADER_OVERHEAD_SIZE];
        peer.read_exact(&mut header).await.unwrap();
        let len = u16::from_be_bytes([header[5], header[6]]) as usize;
        let mut data = vec![0u8; len];
        peer.read_exact(&mut data).await.unwrap();
        (
            Command::from(header[0]),
            u32::from_be_bytes([header[1], header[2], header[3], header[4]]),
            Bytes::from(data),
        )
    }

    async fn read_wire_until(peer: &mut DuplexStream, wanted: Command) -> (Command, u32, Bytes) {
        loop {
            let frame = read_wire_frame(peer).await;
            if frame.0 == wanted {
                return frame;
            }
            assert_eq!(
                frame.0,
                Command::Waste,
                "unexpected outbound frame while waiting for {wanted:?}: {frame:?}"
            );
        }
    }

    async fn yield_turns(n: usize) {
        for _ in 0..n {
            tokio::task::yield_now().await;
        }
    }

    struct CountingReader<R> {
        inner: R,
        polls: Arc<AtomicUsize>,
        data_events: mpsc::UnboundedSender<usize>,
    }

    impl<R: AsyncRead + Unpin> AsyncRead for CountingReader<R> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.polls.fetch_add(1, Ordering::SeqCst);
            let before = buf.filled().len();
            let out = Pin::new(&mut self.inner).poll_read(cx, buf);
            if let Poll::Ready(Ok(())) = &out {
                let n = buf.filled().len() - before;
                if n > 0 {
                    let _ = self.data_events.send(n);
                }
            }
            out
        }
    }

    struct FailingReader<R> {
        inner: R,
        fail: Arc<AtomicBool>,
    }

    impl<R: AsyncRead + Unpin> AsyncRead for FailingReader<R> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.fail.load(Ordering::SeqCst) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "injected reset",
                )));
            }
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    async fn wait_probe<T>(rx: &mut mpsc::UnboundedReceiver<T>) -> T {
        timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("probe event stalled")
            .expect("probe channel closed")
    }

    async fn open_established_client_stream(
        session: &Arc<Session>,
        _peer: &mut DuplexStream,
    ) -> Arc<Stream> {
        let (stream, synack) = session.open_stream().await.unwrap();
        // These rendezvous tests exercise post-establishment ordering. Mark
        // establishment directly so the test-only control frame neither
        // perturbs the wire-byte probes nor triggers the bootstrap exception.
        stream.notify_synack(Ok(()));
        timeout(Duration::from_secs(2), synack)
            .await
            .expect("test SYNACK stalled")
            .expect("test SYNACK channel closed")
            .expect("test SYNACK must succeed");
        stream
    }

    #[tokio::test]
    async fn psh_before_synack_is_ordered_when_caller_reads() {
        let (io, mut peer) = duplex(1 << 16);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            test_padding().into_shared(),
            None,
        ));
        let recv = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.recv_loop().await })
        };
        let (stream, synack) = session.open_stream().await.unwrap();
        let sid = stream.id();
        let payload = Bytes::from_static(b"early-response-before-ack");
        write_wire(
            &mut peer,
            &[
                (Command::Push, sid, payload.clone()),
                (Command::SynAck, sid, Bytes::new()),
                (Command::Fin, sid, Bytes::new()),
            ],
        )
        .await;

        let mut reader = stream.read_guard().await;
        let mut got = vec![0u8; payload.len()];
        reader.read_exact(&mut got).await.unwrap();
        assert_eq!(got, payload);
        timeout(Duration::from_secs(2), synack)
            .await
            .expect("SYNACK behind one consumed early PSH stalled")
            .expect("synack channel closed")
            .expect("SYNACK must succeed");
        let mut eof = [0u8; 1];
        assert_eq!(
            timeout(Duration::from_secs(2), reader.read(&mut eof))
                .await
                .expect("ordered FIN must publish EOF after the early payload")
                .unwrap(),
            0
        );
        drop(reader);
        let _ = session.close().await;
        let _ = timeout(Duration::from_secs(2), recv).await;
    }

    #[tokio::test]
    async fn pre_synack_push_never_completes_ack_and_refusal_arrives_after_read() {
        let (io, mut peer) = duplex(1 << 16);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            test_padding().into_shared(),
            None,
        ));
        let recv = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.recv_loop().await })
        };
        let (stream, mut synack) = session.open_stream().await.unwrap();
        let sid = stream.id();
        write_wire(
            &mut peer,
            &[
                (Command::Push, sid, Bytes::from_static(b"banner")),
                (Command::SynAck, sid, Bytes::from_static(b"refused")),
            ],
        )
        .await;
        yield_turns(10).await;
        assert!(
            synack.try_recv().is_err(),
            "PSH must not synthesize ACK success"
        );
        {
            let mut reader = stream.read_guard().await;
            let mut got = [0u8; 6];
            reader.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"banner");
        }
        let err = timeout(Duration::from_secs(2), synack)
            .await
            .expect("refused ACK stalled")
            .unwrap()
            .expect_err("refusal must reach the real ACK waiter");
        assert!(err.to_string().contains("refused"));
        let _ = session.close().await;
        let _ = timeout(Duration::from_secs(2), recv).await;
    }

    #[tokio::test]
    async fn pre_synack_fin_without_ack_reports_error_after_data() {
        let (io, mut peer) = duplex(1 << 16);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            test_padding().into_shared(),
            None,
        ));
        let recv = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.recv_loop().await })
        };
        let (stream, synack) = session.open_stream().await.unwrap();
        let sid = stream.id();
        write_wire(
            &mut peer,
            &[
                (Command::Push, sid, Bytes::from_static(b"banner")),
                (Command::Fin, sid, Bytes::new()),
            ],
        )
        .await;
        {
            let mut reader = stream.read_guard().await;
            let mut got = [0u8; 6];
            reader.read_exact(&mut got).await.unwrap();
        }
        timeout(Duration::from_secs(2), synack)
            .await
            .expect("FIN termination stalled")
            .unwrap()
            .expect_err("FIN before ACK must be an error");
        let _ = session.close().await;
        let _ = timeout(Duration::from_secs(2), recv).await;
    }

    #[tokio::test]
    async fn local_error_close_terminates_pending_ack_without_fake_success() {
        let (io, mut peer) = duplex(1 << 16);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            test_padding().into_shared(),
            None,
        ));
        let recv = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.recv_loop().await })
        };
        let (stream, synack) = session.open_stream().await.unwrap();
        write_wire(
            &mut peer,
            &[(Command::Push, stream.id(), Bytes::from_static(b"banner"))],
        )
        .await;
        for _ in 0..100 {
            yield_turns(1).await;
            if session.client_demux_snapshot().0 == 6 {
                break;
            }
        }
        stream.close_with_error(AnyTlsError::StreamClosed);
        timeout(Duration::from_secs(2), synack)
            .await
            .expect("local-close ACK termination stalled")
            .unwrap()
            .expect_err("local close must not report success");
        let _ = session.close().await;
        let _ = timeout(Duration::from_secs(2), recv).await;
    }

    #[tokio::test]
    async fn racing_success_synack_cannot_override_published_local_error_close() {
        let (io, mut peer) = duplex(1 << 16);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            test_padding().into_shared(),
            None,
        ));
        let recv = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.recv_loop().await })
        };
        let (stream, synack) = session.open_stream().await.unwrap();
        let sid = stream.id();
        let entered = Arc::new(std::sync::Barrier::new(2));
        let release = Arc::new(std::sync::Barrier::new(2));
        stream.hold_close_with_error_after_revoke(Arc::clone(&entered), Arc::clone(&release));
        let close_task = {
            let stream = Arc::clone(&stream);
            tokio::task::spawn_blocking(move || {
                stream.close_with_error(AnyTlsError::StreamClosed);
            })
        };
        let entered_task = {
            let entered = Arc::clone(&entered);
            tokio::task::spawn_blocking(move || entered.wait())
        };
        timeout(Duration::from_secs(2), entered_task)
            .await
            .expect("close did not reach the post-revoke hold")
            .unwrap();

        let mut frames = session.frame_probe();
        let gate = session.streams.write().await;
        write_wire(&mut peer, &[(Command::SynAck, sid, Bytes::new())]).await;
        assert_eq!(wait_probe(&mut frames).await, (Command::SynAck, sid, 0));
        drop(gate);
        // Reacquiring the write lock is ordered behind the SYNACK handler's
        // read-lock lookup; the send to the one-shot waiter is synchronous
        // after that lookup, so the wire-side race has now been resolved.
        drop(session.streams.write().await);

        let release_task = {
            let release = Arc::clone(&release);
            tokio::task::spawn_blocking(move || release.wait())
        };
        timeout(Duration::from_secs(2), release_task)
            .await
            .expect("release barrier stalled")
            .unwrap();
        timeout(Duration::from_secs(2), close_task)
            .await
            .expect("close task stalled")
            .unwrap();
        timeout(Duration::from_secs(2), synack)
            .await
            .expect("local-close ACK termination stalled")
            .unwrap()
            .expect_err("a racing wire SYNACK must not override published local termination");
        let _ = session.close().await;
        let _ = timeout(Duration::from_secs(2), recv).await;
    }

    #[tokio::test]
    async fn success_synack_after_session_close_publish_is_not_reported_as_established() {
        let (io, mut peer) = duplex(1 << 16);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            test_padding().into_shared(),
            None,
        ));
        let recv = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.recv_loop().await })
        };
        let (_stream, synack) = session.open_stream().await.unwrap();
        let sid = _stream.id();
        let mut frames = session.frame_probe();

        let stream_gate = session.streams.write().await;
        write_wire(&mut peer, &[(Command::SynAck, sid, Bytes::new())]).await;
        assert_eq!(wait_probe(&mut frames).await, (Command::SynAck, sid, 0));
        yield_turns(2).await;

        let close_task = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.close().await })
        };
        for _ in 0..100 {
            yield_turns(1).await;
            if session.is_closed() {
                break;
            }
        }
        assert!(session.is_closed(), "close must publish cancellation first");

        drop(stream_gate);
        // The SYNACK handler's read-lock lookup is ordered before this write
        // lock; its waiter send is synchronous after that lookup.
        drop(session.streams.write().await);
        timeout(Duration::from_secs(2), synack)
            .await
            .expect("session-close ACK termination stalled")
            .unwrap()
            .expect_err("session cancellation must beat a late successful SYNACK");

        timeout(Duration::from_secs(2), close_task)
            .await
            .expect("close task stalled")
            .unwrap()
            .unwrap();
        let _ = timeout(Duration::from_secs(2), recv).await;
    }

    struct CloseGateProbe {
        session: Arc<Session>,
        state: AtomicUsize,
    }

    impl Wake for CloseGateProbe {
        fn wake(self: Arc<Self>) {
            let state = match self.session.close_publish_gate.try_lock() {
                Ok(gate) => {
                    drop(gate);
                    1
                }
                Err(_) => 2,
            };
            self.state.store(state, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn synack_waker_runs_after_close_publish_gate_is_released() {
        let (io, mut peer) = duplex(1 << 16);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            test_padding().into_shared(),
            None,
        ));
        let recv = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.recv_loop().await })
        };
        let (_stream, mut synack) = session.open_stream().await.unwrap();
        let probe = Arc::new(CloseGateProbe {
            session: Arc::clone(&session),
            state: AtomicUsize::new(0),
        });
        let waker = Waker::from(Arc::clone(&probe));
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut synack).poll(&mut cx).is_pending());

        write_wire(&mut peer, &[(Command::SynAck, _stream.id(), Bytes::new())]).await;
        for _ in 0..100 {
            yield_turns(1).await;
            if probe.state.load(Ordering::SeqCst) != 0 {
                break;
            }
        }
        assert_eq!(
            probe.state.load(Ordering::SeqCst),
            1,
            "SYNACK wake ran while the close-publish gate was still held"
        );
        synack.await.unwrap().unwrap();
        let _ = session.close().await;
        let _ = timeout(Duration::from_secs(2), recv).await;
    }

    struct SynackLockProbe {
        stream: Arc<Stream>,
        state: AtomicUsize,
    }

    impl Wake for SynackLockProbe {
        fn wake(self: Arc<Self>) {
            self.state.store(
                if self.stream.synack_tx_is_unlocked_for_test() {
                    1
                } else {
                    2
                },
                Ordering::SeqCst,
            );
        }
    }

    #[tokio::test]
    async fn synack_waker_runs_after_sender_mutex_is_released() {
        let (io, _peer) = duplex(1 << 16);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            test_padding().into_shared(),
            None,
        ));
        let (stream, mut synack) = session.open_stream().await.unwrap();
        let probe = Arc::new(SynackLockProbe {
            stream: Arc::clone(&stream),
            state: AtomicUsize::new(0),
        });
        let waker = Waker::from(Arc::clone(&probe));
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut synack).poll(&mut cx).is_pending());
        stream.notify_synack(Err(AnyTlsError::StreamClosed));
        assert_eq!(
            probe.state.load(Ordering::SeqCst),
            1,
            "SYNACK wake ran while synack_tx was still held"
        );
        synack.await.unwrap().unwrap_err();
    }

    struct ClientDataLockProbe {
        session: Arc<Session>,
        slot: Arc<ClientRecvSlot>,
        state: AtomicUsize,
    }

    impl Wake for ClientDataLockProbe {
        fn wake(self: Arc<Self>) {
            let mut state = 0;
            if self.slot.inner_is_unlocked_for_test() {
                state |= 1;
            }
            if let Ok(guard) = self.session.stream_receive_tx.try_write() {
                drop(guard);
                state |= 2;
            }
            self.state.store(state, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn psh_waker_runs_after_slot_and_receive_map_are_released() {
        let (io, _peer) = duplex(1 << 16);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            test_padding().into_shared(),
            None,
        ));
        let (stream, _synack) = session.open_stream().await.unwrap();
        let slot = {
            let receive_map = session.stream_receive_tx.read().await;
            let StreamRxKind::Client { slot, .. } = &receive_map
                .get(&stream.id())
                .expect("client receive entry")
                .kind
            else {
                panic!("client receive-entry kind mismatch");
            };
            Arc::clone(slot)
        };
        let probe = Arc::new(ClientDataLockProbe {
            session: Arc::clone(&session),
            slot: Arc::clone(&slot),
            state: AtomicUsize::new(0),
        });
        let waker = Waker::from(Arc::clone(&probe));
        let mut cx = Context::from_waker(&waker);
        let mut active_reader = stream.read_guard().await;
        let mut storage = [0u8; 1];
        let mut buf = tokio::io::ReadBuf::new(&mut storage);
        assert!(
            Pin::new(&mut active_reader)
                .poll_read(&mut cx, &mut buf)
                .is_pending()
        );

        let write_gate = session.stream_receive_tx.write().await;
        let push = {
            let session = Arc::clone(&session);
            tokio::spawn(async move {
                session
                    .handle_client_push(Frame::data(stream.id(), Bytes::from_static(b"x")))
                    .await
            })
        };
        yield_turns(2).await;
        drop(write_gate);
        let delivery = timeout(Duration::from_secs(2), push)
            .await
            .expect("PSH delivery task stalled")
            .unwrap()
            .unwrap();
        assert!(delivery.is_some());
        for _ in 0..100 {
            if probe.state.load(Ordering::SeqCst) != 0 {
                break;
            }
            yield_turns(1).await;
        }
        assert_eq!(
            probe.state.load(Ordering::SeqCst),
            3,
            "PSH wake ran while the slot lock or receive-map guard was still held"
        );
        let _ = session.close().await;
    }

    struct TerminalMapProbe {
        session: Arc<Session>,
        stream: Arc<Stream>,
        good: AtomicUsize,
        bad: AtomicUsize,
        closed_at_eof: AtomicUsize,
        reenter_close: AtomicBool,
        reentry: AtomicUsize,
    }

    impl TerminalMapProbe {
        fn woke(&self) -> bool {
            self.good.load(Ordering::SeqCst) != 0 || self.bad.load(Ordering::SeqCst) != 0
        }
    }

    impl Wake for TerminalMapProbe {
        fn wake(self: Arc<Self>) {
            let mut good = 0;
            let mut bad = 0;
            if let Ok(guard) = self.session.streams.try_write() {
                drop(guard);
                good |= 1;
            } else {
                bad |= 1;
            }
            if let Ok(guard) = self.session.stream_receive_tx.try_write() {
                drop(guard);
                good |= 2;
            } else {
                bad |= 2;
            }
            self.good.fetch_or(good, Ordering::SeqCst);
            self.bad.fetch_or(bad, Ordering::SeqCst);
            if self.stream.try_is_write_closed() == Some(true) {
                self.closed_at_eof.store(1, Ordering::SeqCst);
            }
            if self.reenter_close.load(Ordering::SeqCst) {
                let phase = self.session.close_phase.try_lock().ok().map(|phase| *phase);
                let result = if phase == Some(ClosePhase::Dispatching) && good == 3 {
                    poll_reentrant_close(&self.session)
                } else {
                    0
                };
                self.reentry.store(result, Ordering::SeqCst);
            }
        }
    }

    fn poll_reentrant_close(session: &Session) -> usize {
        let mut close = std::pin::pin!(session.close());
        match close.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(Err(AnyTlsError::SessionClosed)) => 1,
            Poll::Pending => 2,
            Poll::Ready(result) => {
                if result.is_ok() {
                    3
                } else {
                    4
                }
            }
        }
    }

    struct SyncWake<F>(F);

    impl<F: Fn() + Send + Sync> Wake for SyncWake<F> {
        fn wake(self: Arc<Self>) {
            (self.0)();
        }
    }

    fn terminal_probe(session: &Arc<Session>, stream: &Arc<Stream>) -> Arc<TerminalMapProbe> {
        Arc::new(TerminalMapProbe {
            session: Arc::clone(session),
            stream: Arc::clone(stream),
            good: AtomicUsize::new(0),
            bad: AtomicUsize::new(0),
            closed_at_eof: AtomicUsize::new(0),
            reenter_close: AtomicBool::new(false),
            reentry: AtomicUsize::new(0),
        })
    }

    async fn open_terminal_stream(
        session: &Arc<Session>,
    ) -> (Arc<Stream>, tokio::sync::oneshot::Receiver<Result<()>>) {
        session.open_stream().await.unwrap()
    }

    async fn arm_eof_probe(session: &Arc<Session>, stream: &Arc<Stream>) -> Arc<TerminalMapProbe> {
        let probe = terminal_probe(session, stream);
        let (armed_tx, armed_rx) = oneshot::channel();
        let task_stream = Arc::clone(stream);
        let task_probe = Arc::clone(&probe);
        tokio::spawn(async move {
            let mut reader = task_stream.read_guard().await;
            {
                let waker = Waker::from(task_probe);
                let mut cx = Context::from_waker(&waker);
                let mut storage = [0u8; 1];
                let mut buf = ReadBuf::new(&mut storage);
                assert!(
                    Pin::new(&mut reader)
                        .poll_read(&mut cx, &mut buf)
                        .is_pending()
                );
            }
            let _ = armed_tx.send(());
            // The active framed handle, not a shared stream waiter, owns the
            // pending interest. Keep it alive exactly like a real reader task.
            std::future::pending::<()>().await
        });
        armed_rx.await.expect("EOF probe task arms its read");
        probe
    }

    macro_rules! arm_close_and_synack_probes {
        ($stream:ident, $synack:ident, $close_probe:ident, $synack_probe:ident) => {
            let close_waiter = $stream.close_waiter();
            tokio::pin!(close_waiter);
            let close_waker = Waker::from(Arc::clone(&$close_probe));
            let mut close_cx = Context::from_waker(&close_waker);
            assert!(close_waiter.as_mut().poll(&mut close_cx).is_pending());
            let mut synack_waiter = std::pin::pin!($synack);
            let synack_waker = Waker::from(Arc::clone(&$synack_probe));
            let mut synack_cx = Context::from_waker(&synack_waker);
            assert!(synack_waiter.as_mut().poll(&mut synack_cx).is_pending());
        };
    }

    fn assert_terminal_probe(probe: &TerminalMapProbe, path: &str, kind: &str) {
        assert!(probe.woke(), "{path}: {kind} wake never ran");
        assert_eq!(
            probe.bad.load(Ordering::SeqCst),
            0,
            "{path}: {kind} wake ran while a session map write guard was held"
        );
        assert_eq!(
            probe.good.load(Ordering::SeqCst) & 3,
            3,
            "{path}: {kind} wake could not probe both session maps"
        );
        assert_eq!(
            probe.closed_at_eof.load(Ordering::SeqCst),
            1,
            "{path}: {kind} wake ran before the stream write side closed"
        );
    }

    fn assert_terminal_probes(
        path: &str,
        eof: &TerminalMapProbe,
        close: &TerminalMapProbe,
        synack: &TerminalMapProbe,
    ) {
        assert_terminal_probe(eof, path, "EOF");
        assert_terminal_probe(close, path, "close");
        assert_terminal_probe(synack, path, "SYNACK");
    }

    async fn terminal_fixture(
        session: &Arc<Session>,
    ) -> (
        Arc<Stream>,
        tokio::sync::oneshot::Receiver<Result<()>>,
        Arc<TerminalMapProbe>,
        Arc<TerminalMapProbe>,
        Arc<TerminalMapProbe>,
    ) {
        let (stream, synack) = open_terminal_stream(session).await;
        let eof_probe = arm_eof_probe(session, &stream).await;
        let close_probe = terminal_probe(session, &stream);
        let synack_probe = terminal_probe(session, &stream);
        (stream, synack, eof_probe, close_probe, synack_probe)
    }

    fn bare_client_session() -> Arc<Session> {
        Arc::new(Session::new_client(
            tokio::io::empty(),
            tokio::io::sink(),
            test_padding().into_shared(),
            None,
        ))
    }

    #[tokio::test]
    async fn final4_session_psh_advances_flush_coverage_and_barrier_is_fixed() {
        let session = bare_client_session();
        let (stream, _synack) = session.open_stream().await.unwrap();
        {
            let receiver = session.stream_data_rx.lock().await;
            assert!(matches!(
                receiver.as_ref().unwrap().try_recv(),
                Ok(WriteRequest::Frame { frame, .. }) if frame.cmd == Command::Syn
            ));
        }
        let mut io = crate::session::stream::StreamIo::new(Arc::clone(&stream));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(io.poll_flush_data(&mut cx).is_pending());
        let first = {
            let receiver = session.stream_data_rx.lock().await;
            let Ok(WriteRequest::Flush(Some(first))) = receiver.as_ref().unwrap().try_recv() else {
                panic!("first flush barrier")
            };
            first
        };
        first.complete(Ok(()));
        assert!(matches!(io.poll_flush_data(&mut cx), Poll::Ready(Ok(()))));

        session
            .enqueue_data_frame(stream.id(), Bytes::from_static(b"bypass"))
            .await
            .unwrap();
        let mut second_io = io.clone();
        assert!(
            second_io.poll_flush_data(&mut cx).is_pending(),
            "completed barrier must not cover a session-enqueued PSH"
        );
        session
            .enqueue_data_frame(stream.id(), Bytes::from_static(b"later"))
            .await
            .unwrap();
        let second = {
            let receiver = session.stream_data_rx.lock().await;
            assert!(matches!(
                receiver.as_ref().unwrap().try_recv(),
                Ok(WriteRequest::Frame { frame, .. }) if frame.cmd == Command::Push
            ));
            let Ok(WriteRequest::Flush(Some(second))) = receiver.as_ref().unwrap().try_recv()
            else {
                panic!("second flush barrier")
            };
            second
        };
        second.complete(Ok(()));
        assert!(
            matches!(second_io.poll_flush_data(&mut cx), Poll::Ready(Ok(()))),
            "writes enqueued after the barrier must not move its fixed position"
        );
    }

    #[tokio::test]
    async fn final3_session_close_terminal_wakes_allow_reentry_outside_all_guards() {
        let session = bare_client_session();
        let (stream, synack, eof_probe, close_probe, synack_probe) =
            terminal_fixture(&session).await;
        for probe in [&eof_probe, &close_probe, &synack_probe] {
            probe.reenter_close.store(true, Ordering::SeqCst);
        }
        arm_close_and_synack_probes!(stream, synack, close_probe, synack_probe);
        let (pool_tx, pool_rx) = oneshot::channel();
        let weak = Arc::downgrade(&session);
        session.set_pool_close_notify(Box::new(move || {
            let session = weak.upgrade().unwrap();
            let _ = pool_tx.send(poll_reentrant_close(&session));
        }));
        let (owner_tx, owner_rx) = oneshot::channel();
        let ordinary_during_dispatch = Arc::clone(&session);
        stream.set_owner_end(Box::new(move |end| {
            let status =
                std::thread::spawn(move || poll_reentrant_close(&ordinary_during_dispatch))
                    .join()
                    .unwrap();
            let _ = owner_tx.send((status, end));
        }));
        session.close().await.unwrap();
        assert_terminal_probes("session close", &eof_probe, &close_probe, &synack_probe);
        for probe in [&close_probe, &synack_probe, &eof_probe] {
            assert_eq!(
                probe.reentry.load(Ordering::SeqCst),
                1,
                "terminal reentry must immediately return SessionClosed"
            );
        }
        assert_eq!(
            pool_rx.await.unwrap(),
            1,
            "initiation callback cannot wait on itself"
        );
        assert!(
            matches!(owner_rx.await.unwrap(), (2, OwnerEnd::Discard)),
            "another thread may not observe Done during terminal dispatch"
        );
        assert_eq!(poll_reentrant_close(&session), 3);
    }

    #[tokio::test]
    async fn final3_cancelled_detach_releases_claim_for_waiting_closer() {
        let session = bare_client_session();
        let (stream, mut synack, eof_probe, close_probe, synack_probe) =
            terminal_fixture(&session).await;
        let (owner_tx, owner_rx) = oneshot::channel();
        stream.set_owner_end(Box::new(move |end| {
            let _ = owner_tx.send(end);
        }));
        let hold = session.stream_receive_tx.write().await;
        let first = tokio::spawn({
            let session = Arc::clone(&session);
            async move { session.close().await }
        });
        timeout(Duration::from_secs(2), async {
            while session.streams.try_read().is_ok() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("first close did not acquire the first map");
        assert_eq!(*session.close_phase.lock().unwrap(), ClosePhase::Detaching);
        assert!(stream.try_is_write_closed() == Some(false));
        let progress = Arc::new(AtomicUsize::new(0));
        let weak = Arc::downgrade(&session);
        let progress_waker = Waker::from(Arc::new(SyncWake({
            let progress = Arc::clone(&progress);
            move || {
                progress.store(
                    poll_reentrant_close(&weak.upgrade().unwrap()),
                    Ordering::SeqCst,
                )
            }
        })));
        let mut watching = std::pin::pin!(session.close());
        assert!(
            watching
                .as_mut()
                .poll(&mut Context::from_waker(&progress_waker))
                .is_pending()
        );
        let second = tokio::spawn({
            let session = Arc::clone(&session);
            async move { session.close().await }
        });
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        assert_eq!(
            progress.load(Ordering::SeqCst),
            2,
            "rollback wake must reach a first-polled close as a normal waiter"
        );
        assert!(!second.is_finished());
        assert!(!eof_probe.woke());
        assert!(matches!(
            synack.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        drop(hold);
        let close_waiter = stream.close_waiter();
        tokio::pin!(close_waiter);
        let close_waker = Waker::from(Arc::clone(&close_probe));
        assert!(
            close_waiter
                .as_mut()
                .poll(&mut Context::from_waker(&close_waker))
                .is_pending()
        );
        let synack_waker = Waker::from(Arc::clone(&synack_probe));
        assert!(
            Pin::new(&mut synack)
                .poll(&mut Context::from_waker(&synack_waker))
                .is_pending()
        );
        timeout(Duration::from_secs(2), second)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(matches!(
            synack.await.unwrap(),
            Err(AnyTlsError::SessionClosed)
        ));
        assert!(matches!(owner_rx.await.unwrap(), OwnerEnd::Discard));
        assert_eq!(*session.close_phase.lock().unwrap(), ClosePhase::Done);
        assert_terminal_probes("resumed detach", &eof_probe, &close_probe, &synack_probe);
    }

    struct ShutdownGateWriter {
        entered: mpsc::UnboundedSender<()>,
        gate: tokio_util::sync::PollSemaphore,
    }

    impl AsyncWrite for ShutdownGateWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let _ = self.entered.send(());
            let _permit = std::task::ready!(self.gate.poll_acquire(cx));
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn final3_cancelled_shutdown_resumes_only_transport() {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let (entered, mut shutdowns) = mpsc::unbounded_channel();
        let session = Arc::new(Session::new_client(
            tokio::io::empty(),
            ShutdownGateWriter {
                entered,
                gate: tokio_util::sync::PollSemaphore::new(Arc::clone(&gate)),
            },
            test_padding().into_shared(),
            None,
        ));
        let (stream, synack, eof_probe, close_probe, synack_probe) =
            terminal_fixture(&session).await;
        arm_close_and_synack_probes!(stream, synack, close_probe, synack_probe);
        let owner_calls = Arc::new(AtomicUsize::new(0));
        stream.set_owner_end(Box::new({
            let owner_calls = Arc::clone(&owner_calls);
            move |end| {
                assert!(matches!(end, OwnerEnd::Discard));
                owner_calls.fetch_add(1, Ordering::SeqCst);
            }
        }));
        let launch = || {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.close().await })
        };
        let first = launch();
        timeout(Duration::from_secs(2), shutdowns.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(*session.close_phase.lock().unwrap(), ClosePhase::DoingIo);
        assert_eq!(
            poll_reentrant_close(&session),
            2,
            "ordinary close cannot finish while physical shutdown is pending"
        );
        assert_terminal_probes("before transport", &eof_probe, &close_probe, &synack_probe);
        assert_eq!(owner_calls.load(Ordering::SeqCst), 1);
        let mut post_detach = std::pin::pin!(stream.close_waiter());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(post_detach.as_mut().poll(&mut cx).is_pending());
        let second = launch();
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        timeout(Duration::from_secs(2), shutdowns.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(!second.is_finished());
        gate.add_permits(1);
        timeout(Duration::from_secs(2), second)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(owner_calls.load(Ordering::SeqCst), 1);
        assert_eq!(*session.close_phase.lock().unwrap(), ClosePhase::Done);
        assert!(
            post_detach.as_mut().poll(&mut cx).is_pending(),
            "transport retry must not dispatch stream closure again"
        );
    }

    #[tokio::test]
    async fn synack_error_terminal_wake_runs_outside_map_guards_after_write_close() {
        let session = bare_client_session();
        let (stream, synack, eof_probe, close_probe, synack_probe) =
            terminal_fixture(&session).await;
        arm_close_and_synack_probes!(stream, synack, close_probe, synack_probe);
        session
            .handle_frame(Frame::with_data(
                Command::SynAck,
                stream.id(),
                Bytes::from_static(b"refused"),
            ))
            .await
            .unwrap();
        assert_terminal_probes(
            "SYNACK error refusal",
            &eof_probe,
            &close_probe,
            &synack_probe,
        );
        let _ = session.close().await;
    }

    #[tokio::test]
    async fn remote_fin_terminal_wake_runs_outside_map_guards_after_write_close() {
        let session = bare_client_session();
        let (stream, synack, eof_probe, close_probe, synack_probe) =
            terminal_fixture(&session).await;
        arm_close_and_synack_probes!(stream, synack, close_probe, synack_probe);
        session
            .handle_frame(Frame::control(Command::Fin, stream.id()))
            .await
            .unwrap();
        assert_terminal_probes(
            "remote FIN eviction",
            &eof_probe,
            &close_probe,
            &synack_probe,
        );
        let _ = session.close().await;
    }

    #[tokio::test]
    async fn final3_remote_fin_publishes_write_close_before_map_removal_is_visible() {
        let session = bare_client_session();
        let (stream, synack, eof_probe, close_probe, synack_probe) =
            terminal_fixture(&session).await;
        arm_close_and_synack_probes!(stream, synack, close_probe, synack_probe);
        let (owners, mut owner_ends) = mpsc::unbounded_channel();
        stream.set_owner_end(Box::new(move |end| {
            let _ = owners.send(end);
        }));
        let entered = Arc::new(tokio::sync::Barrier::new(2));
        let (release, wait) = oneshot::channel();
        session.hold_remote_fin(Arc::clone(&entered), wait);
        let remote = {
            let session = Arc::clone(&session);
            let sid = stream.id();
            tokio::spawn(async move {
                session
                    .handle_frame(Frame::control(Command::Fin, sid))
                    .await
            })
        };
        timeout(Duration::from_secs(2), entered.wait())
            .await
            .unwrap();
        let (active, closed, written) = {
            let session = Arc::clone(&session);
            let stream = Arc::clone(&stream);
            let runtime = tokio::runtime::Handle::current();
            tokio::task::spawn_blocking(move || {
                runtime.block_on(async move {
                    let status = (
                        session.has_active_streams().await,
                        stream.try_is_write_closed(),
                        stream.send_data(Bytes::from_static(b"too late")).await,
                    );
                    stream.close();
                    status
                })
            })
            .await
            .unwrap()
        };
        assert!(
            !eof_probe.woke(),
            "EOF is not dispatched while the barrier is held"
        );
        assert!(owner_ends.try_recv().is_err(), "owner is settled after EOF");
        release.send(()).unwrap();
        timeout(Duration::from_secs(2), remote)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!active);
        assert_eq!(closed, Some(true));
        assert!(matches!(written, Err(AnyTlsError::StreamClosed)));
        assert_terminal_probes("remote detach", &eof_probe, &close_probe, &synack_probe);
        assert!(matches!(owner_ends.try_recv(), Ok(OwnerEnd::RemoteFin)));
        assert!(owner_ends.try_recv().is_err());
        let queue = session.stream_data_rx.lock().await;
        let queue = queue.as_ref().unwrap();
        assert!(
            matches!(queue.try_recv(), Ok(WriteRequest::Frame { frame, .. }) if frame.cmd == Command::Syn)
        );
        assert!(
            queue.try_recv().is_err(),
            "retained handle must not enqueue PSH or FIN"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn final3_rejected_frames_wake_unlocked_before_retained_data_io() {
        use crate::session::writer::QUEUED_FRAMES;
        let (io, _peer) = duplex(64);
        let (_, writer) = tokio::io::split(io);
        let mut session = Session::new_client(
            tokio::io::empty(),
            writer,
            test_padding().into_shared(),
            None,
        );
        session.send_padding = false;
        let session = Arc::new(session);
        session.peer_version.store(2, Ordering::Release);
        let (stream, _synack) = session.open_stream().await.unwrap();
        {
            let receiver = session.stream_data_rx.lock().await;
            let syn = receiver.as_ref().unwrap().try_recv();
            assert!(
                matches!(syn, Ok(WriteRequest::Frame { frame, .. }) if frame.cmd == Command::Syn)
            );
        }
        let abandoned = Arc::new(AtomicBool::new(false));
        let observed = Arc::new(AtomicUsize::new(0));
        let probe = |good: usize, bad: usize, abandon: Option<Arc<AtomicBool>>| {
            let weak = Arc::downgrade(&session);
            let observed = Arc::clone(&observed);
            Waker::from(Arc::new(SyncWake(move || {
                let session = weak.upgrade().unwrap();
                let unlocked =
                    session.writer.try_lock().is_ok() && session.streams.try_write().is_ok();
                observed.fetch_or(if unlocked { good } else { bad }, Ordering::SeqCst);
                if let Some(abandon) = &abandon {
                    abandon.store(true, Ordering::Release);
                }
            })))
        };
        let handshake_waker = probe(1, 16, Some(Arc::clone(&abandoned)));
        let mut handshake = std::pin::pin!(session.handshake_success(&stream));
        assert!(
            handshake
                .as_mut()
                .poll(&mut Context::from_waker(&handshake_waker))
                .is_pending()
        );
        stream.close_write_only_for_test();
        let fin_waker = probe(2, 32, None);
        let mut shutdown_io = crate::session::stream::StreamIo::new(Arc::clone(&stream));
        assert!(
            shutdown_io
                .poll_shutdown_data(&mut Context::from_waker(&fin_waker))
                .is_pending()
        );
        let (completion, mut response) = oneshot::channel();
        let wake = session
            .stream_data_tx
            .submit(WriteRequest::Frame {
                frame: Frame::control(Command::HeartResponse, 0),
                _permit: None,
                _control: None,
                completion: Some(completion),
                owner: None,
                abandoned: Some(abandoned),
                fin_commit: None,
            })
            .ok()
            .unwrap();
        session.stream_data_tx.dispatch(wake);
        let abandoned_waker = probe(4, 64, None);
        assert!(
            Pin::new(&mut response)
                .poll(&mut Context::from_waker(&abandoned_waker))
                .is_pending()
        );
        session
            .stream_data_tx
            .enqueue_frame(Frame::data(5, Bytes::from(vec![1; 1024])))
            .await
            .unwrap();
        let budget = &session.stream_data_tx.budget;
        let _held = Arc::clone(budget)
            .acquire_many_owned((QUEUED_FRAMES - 2) as u32)
            .await
            .unwrap();
        let mut permit = std::pin::pin!(Arc::clone(budget).acquire_owned());
        let permit_waker = probe(8, 128, None);
        assert!(
            permit
                .as_mut()
                .poll(&mut Context::from_waker(&permit_waker))
                .is_pending()
        );
        session
            .handle_frame(Frame::control(Command::Fin, stream.id()))
            .await
            .unwrap();
        let writer = tokio::spawn({
            let session = Arc::clone(&session);
            async move { session.process_stream_data().await }
        });
        yield_turns(4).await;
        assert_eq!(
            observed.load(Ordering::SeqCst),
            15,
            "SYNACK, FIN token, newly abandoned completion and budget all wake outside both guards before blocked data"
        );
        assert!(matches!(handshake.await, Err(AnyTlsError::StreamClosed)));
        assert!(matches!(
            response.await.unwrap(),
            Err(AnyTlsError::Protocol(_))
        ));
        assert!(matches!(
            crate::session::stream::StreamIo::new(Arc::clone(&stream))
                .poll_shutdown_data(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(_))
        ));
        assert!(!session.stream_data_tx.has_pending_controls());
        assert!(
            session.writer.try_lock().is_err(),
            "the retained PSH must be blocked in physical I/O"
        );
        time::advance(CONTROL_WRITE_TIMEOUT * 2).await;
        yield_turns(4).await;
        assert!(
            !session.is_closed(),
            "rejected control must not arm the retained data deadline"
        );
        drop(permit.await.unwrap());
        session.close().await.unwrap();
        writer.await.unwrap().unwrap();
    }

    type FlushFuture = std::pin::Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;

    struct FinFlushProbe {
        flush: std::sync::Mutex<Option<FlushFuture>>,
        state: AtomicUsize,
    }

    impl FinFlushProbe {
        fn new(flush: FlushFuture) -> Self {
            Self {
                flush: std::sync::Mutex::new(Some(flush)),
                state: AtomicUsize::new(0),
            }
        }

        fn poll_flush(self: &Arc<Self>) {
            let waker = Waker::from(Arc::clone(self));
            let mut cx = Context::from_waker(&waker);
            let Ok(mut flush) = self.flush.try_lock() else {
                return;
            };
            let Some(future) = flush.as_mut() else {
                return;
            };
            match future.as_mut().poll(&mut cx) {
                Poll::Ready(Ok(())) => {
                    self.state.store(1, Ordering::SeqCst);
                    *flush = None;
                }
                Poll::Ready(Err(_)) => {
                    self.state.store(3, Ordering::SeqCst);
                    *flush = None;
                }
                Poll::Pending => {
                    self.state.store(2, Ordering::SeqCst);
                }
            }
        }
    }

    impl Wake for FinFlushProbe {
        fn wake(self: Arc<Self>) {
            self.poll_flush();
        }
    }

    #[tokio::test]
    async fn final7_successful_fin_flush_commits_before_eviction_and_close() {
        let mut session = Session::new_client(
            tokio::io::empty(),
            tokio::io::sink(),
            test_padding().into_shared(),
            None,
        );
        session.send_padding = false;
        let session = Arc::new(session);
        let (stream, _synack) = session.open_stream().await.unwrap();
        {
            let receiver = session.stream_data_rx.lock().await;
            assert!(
                matches!(receiver.as_ref().unwrap().try_recv(), Ok(WriteRequest::Frame { frame, .. }) if frame.cmd == Command::Syn)
            );
        }
        stream.close_write_only_for_test();
        let stream_static: &'static Arc<Stream> = Box::leak(Box::new(Arc::clone(&stream)));
        let probe = Arc::new(FinFlushProbe::new(Box::pin(stream_static.flush_data())));
        probe.poll_flush();
        assert_eq!(probe.state.load(Ordering::SeqCst), 2);
        let mut shutdown = Box::pin(stream_static.shutdown_data());
        let fin_waker = Waker::from(Arc::clone(&probe));
        assert!(
            shutdown
                .as_mut()
                .poll(&mut Context::from_waker(&fin_waker))
                .is_pending()
        );

        let entered = Arc::new(tokio::sync::Barrier::new(2));
        let (release_tx, release_rx) = oneshot::channel();
        session.hold_post_fin_write(Arc::clone(&entered), release_rx);
        let worker = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.process_stream_data().await })
        };
        time::timeout(Duration::from_secs(2), entered.wait())
            .await
            .expect("writer must reach the post-commit eviction hold");
        assert_eq!(
            probe.state.load(Ordering::SeqCst),
            1,
            "synchronous FIN wakeup must already observe this batch's flush as Ok"
        );

        let close = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.close().await })
        };
        tokio::task::yield_now().await;
        assert_eq!(probe.state.load(Ordering::SeqCst), 1);
        let _ = release_tx.send(());
        let _ = time::timeout(Duration::from_secs(2), worker).await;
        let _ = time::timeout(Duration::from_secs(2), close).await;
        drop(shutdown);
    }

    #[tokio::test]
    async fn final7_physical_fin_flush_errors_never_report_flush_success() {
        for fail_on_flush in [false, true] {
            let mut session = Session::new_client(
                tokio::io::empty(),
                FailingFinWriter { fail_on_flush },
                test_padding().into_shared(),
                None,
            );
            session.send_padding = false;
            let session = Arc::new(session);
            let (stream, _synack) = session.open_stream().await.unwrap();
            {
                let receiver = session.stream_data_rx.lock().await;
                assert!(
                    matches!(receiver.as_ref().unwrap().try_recv(), Ok(WriteRequest::Frame { frame, .. }) if frame.cmd == Command::Syn)
                );
            }
            stream.close_write_only_for_test();
            let flush = stream.flush_data();
            tokio::pin!(flush);
            let mut cx = Context::from_waker(Waker::noop());
            assert!(flush.as_mut().poll(&mut cx).is_pending());
            assert!(matches!(
                session.process_stream_data().await,
                Err(AnyTlsError::SessionClosed)
            ));
            assert!(
                time::timeout(Duration::from_secs(2), flush)
                    .await
                    .expect("failed physical flush must still settle")
                    .is_err()
            );
        }
    }

    struct ParkFlushWriter {
        entered: Arc<Notify>,
    }

    impl AsyncWrite for ParkFlushWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.entered.notify_one();
            Poll::Pending
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn final7_close_before_physical_flush_commit_uses_failure_fallback() {
        let entered = Arc::new(Notify::new());
        let mut session = Session::new_client(
            tokio::io::empty(),
            ParkFlushWriter {
                entered: Arc::clone(&entered),
            },
            test_padding().into_shared(),
            None,
        );
        session.send_padding = false;
        let session = Arc::new(session);
        let (stream, _synack) = session.open_stream().await.unwrap();
        {
            let receiver = session.stream_data_rx.lock().await;
            assert!(
                matches!(receiver.as_ref().unwrap().try_recv(), Ok(WriteRequest::Frame { frame, .. }) if frame.cmd == Command::Syn)
            );
        }
        stream.close_write_only_for_test();
        let flush = stream.flush_data();
        tokio::pin!(flush);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(flush.as_mut().poll(&mut cx).is_pending());
        let worker = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.process_stream_data().await })
        };
        time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .expect("physical flush must be parked");
        let close = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.close().await })
        };
        assert!(
            time::timeout(Duration::from_secs(2), flush)
                .await
                .expect("cancelled pre-commit flush must settle")
                .is_err()
        );
        let _ = time::timeout(Duration::from_secs(2), worker).await;
        let _ = time::timeout(Duration::from_secs(2), close).await;
    }

    struct FailingFinWriter {
        fail_on_flush: bool,
    }

    impl AsyncWrite for FailingFinWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            assert_eq!(buf, &[u8::from(Command::Fin), 0, 0, 0, 1, 0, 0]);
            if self.fail_on_flush {
                Poll::Ready(Ok(buf.len()))
            } else {
                Poll::Ready(Err(io::Error::other("FIN write failed")))
            }
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            assert!(
                self.fail_on_flush,
                "physical write failure must not reach flush"
            );
            Poll::Ready(Err(io::Error::other("FIN flush failed")))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn final3_physical_fin_failures_wake_both_shutdown_tasks() {
        for fail_on_flush in [false, true] {
            let mut session = Session::new_client(
                tokio::io::empty(),
                FailingFinWriter { fail_on_flush },
                test_padding().into_shared(),
                None,
            );
            session.send_padding = false;
            let session = Arc::new(session);
            let (stream, _synack) = session.open_stream().await.unwrap();
            {
                let receiver = session.stream_data_rx.lock().await;
                assert!(
                    matches!(receiver.as_ref().unwrap().try_recv(), Ok(WriteRequest::Frame { frame, .. }) if frame.cmd == Command::Syn)
                );
            }
            let mut waiters = Vec::new();
            for _ in 0..2 {
                let (entered, armed) = oneshot::channel();
                let mut io = crate::session::stream::StreamIo::new(Arc::clone(&stream));
                waiters.push(tokio::spawn(async move {
                    let mut entered = Some(entered);
                    std::future::poll_fn(|cx| {
                        let result = io.poll_shutdown_data(cx);
                        if let Some(entered) = entered.take() {
                            let _ = entered.send(result.is_pending());
                        }
                        result
                    })
                    .await
                }));
                assert!(armed.await.unwrap());
            }
            assert!(matches!(
                session.process_stream_data().await,
                Err(AnyTlsError::SessionClosed)
            ));
            for waiter in waiters {
                let error = timeout(Duration::from_secs(2), waiter)
                    .await
                    .expect("FIN failure stranded a task")
                    .unwrap()
                    .unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
            }
        }
    }

    #[tokio::test]
    async fn evict_stream_terminal_wake_runs_outside_map_guards_after_write_close() {
        let session = bare_client_session();
        let (stream, synack, eof_probe, close_probe, synack_probe) =
            terminal_fixture(&session).await;
        arm_close_and_synack_probes!(stream, synack, close_probe, synack_probe);
        session
            .evict_stream_if_same(stream.id(), &stream, AnyTlsError::StreamClosed)
            .await;
        assert_terminal_probes(
            "generation eviction",
            &eof_probe,
            &close_probe,
            &synack_probe,
        );
        let _ = session.close().await;
    }

    #[tokio::test]
    async fn writer_fin_terminal_wake_runs_outside_map_guards_after_write_close() {
        let (io, _peer) = duplex(1 << 16);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            test_padding().into_shared(),
            None,
        ));
        let (stream, synack) = open_terminal_stream(&session).await;
        stream.close_write_only_for_test();
        let eof_probe = arm_eof_probe(&session, &stream).await;
        let close_probe = terminal_probe(&session, &stream);
        let synack_probe = terminal_probe(&session, &stream);
        arm_close_and_synack_probes!(stream, synack, close_probe, synack_probe);
        let writer_task = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.process_stream_data().await })
        };
        for _ in 0..100 {
            if eof_probe.woke() {
                break;
            }
            yield_turns(1).await;
        }
        assert_terminal_probes(
            "writer FIN eviction",
            &eof_probe,
            &close_probe,
            &synack_probe,
        );
        let _ = session.close().await;
        let _ = timeout(Duration::from_secs(2), writer_task).await;
    }

    #[tokio::test]
    async fn decoded_push_counts_before_receive_map_lookup() {
        let (io, mut peer) = duplex(1 << 16);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            test_padding().into_shared(),
            None,
        ));
        let mut frames = session.frame_probe();
        let recv = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.recv_loop().await })
        };
        let stream = open_established_client_stream(&session, &mut peer).await;
        let sid = stream.id();
        let payload = Bytes::from_static(b"count-before-slot-lookup");

        let receive_gate = session.stream_receive_tx.write().await;
        write_wire(&mut peer, &[(Command::Push, sid, payload.clone())]).await;
        assert_eq!(
            wait_probe(&mut frames).await,
            (Command::Push, sid, payload.len())
        );
        assert_eq!(
            session.client_demux_snapshot(),
            (payload.len(), 1, payload.len(), 1),
            "a decoded valid PSH is demux-held even while stream lookup is blocked"
        );
        drop(receive_gate);
        for _ in 0..100 {
            yield_turns(1).await;
            if session.client_demux_snapshot().0 == payload.len() {
                break;
            }
        }
        assert_eq!(
            session.client_demux_snapshot(),
            (payload.len(), 1, payload.len(), 1),
            "successful handoff must transfer the charge exactly once"
        );

        let _ = session.close().await;
        let _ = timeout(Duration::from_secs(2), recv).await;
    }

    #[tokio::test]
    async fn max_frame_short_reads_hold_tls_until_final_byte_commit() {
        let (io, mut peer) = duplex(1 << 20);
        let (reader, writer) = tokio::io::split(io);
        let polls = Arc::new(AtomicUsize::new(0));
        let (data_tx, mut data_rx) = mpsc::unbounded_channel();
        let counting = CountingReader {
            inner: reader,
            polls: Arc::clone(&polls),
            data_events: data_tx,
        };
        let session = Arc::new(Session::new_client(
            counting,
            writer,
            test_padding().into_shared(),
            None,
        ));
        let mut frames = session.frame_probe();
        let recv = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.recv_loop().await })
        };
        let stream = open_established_client_stream(&session, &mut peer).await;
        let sid = stream.id();

        let mut payload = vec![0u8; MAX_FRAME_PAYLOAD];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let payload = Bytes::from(payload);
        write_wire(&mut peer, &[(Command::Push, sid, payload.clone())]).await;
        let first_read = timeout(Duration::from_secs(2), data_rx.recv())
            .await
            .expect("max frame TLS read stalled")
            .unwrap();
        assert_eq!(first_read, MAX_FRAME_PAYLOAD + HEADER_OVERHEAD_SIZE);
        assert_eq!(
            wait_probe(&mut frames).await,
            (Command::Push, sid, MAX_FRAME_PAYLOAD)
        );
        write_wire(
            &mut peer,
            &[
                (Command::Push, sid, payload.clone()),
                (Command::Push, sid, payload.clone()),
                (Command::Push, sid, payload.clone()),
                (Command::Push, sid, payload.clone()),
            ],
        )
        .await;
        for _ in 0..3 {
            assert_eq!(
                wait_probe(&mut frames).await,
                (Command::Push, sid, MAX_FRAME_PAYLOAD)
            );
        }
        yield_turns(10).await;
        assert!(
            matches!(frames.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "the fifth max frame overtook the four-frame window"
        );
        let stable_polls = polls.load(Ordering::SeqCst);
        assert_eq!(
            session.client_demux_snapshot(),
            (4 * MAX_FRAME_PAYLOAD, 4, 4 * MAX_FRAME_PAYLOAD, 4)
        );

        let mut reader = stream.read_guard().await;
        let mut gathered = Vec::with_capacity(MAX_FRAME_PAYLOAD);
        let mut zero = [];
        assert_eq!(reader.read(&mut zero).await.unwrap(), 0);
        let mut first = vec![0u8; 32 * 1024];
        reader.read_exact(&mut first).await.unwrap();
        gathered.extend_from_slice(&first);
        for _ in 0..8 {
            let mut one = [0u8; 1];
            reader.read_exact(&mut one).await.unwrap();
            gathered.extend_from_slice(&one);
        }
        let mut short = vec![0u8; 100];
        reader.read_exact(&mut short).await.unwrap();
        gathered.extend_from_slice(&short);
        yield_turns(20).await;
        assert_eq!(
            polls.load(Ordering::SeqCst),
            stable_polls,
            "partial reads must not reopen a full four-frame window"
        );
        assert!(
            matches!(frames.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "the fifth frame must stay undecoded before the oldest final byte"
        );
        assert_eq!(
            session.client_demux_snapshot(),
            (4 * MAX_FRAME_PAYLOAD, 4, 4 * MAX_FRAME_PAYLOAD, 4)
        );

        let remaining = MAX_FRAME_PAYLOAD - gathered.len();
        let mut tail = vec![0u8; remaining];
        reader.read_exact(&mut tail).await.unwrap();
        gathered.extend_from_slice(&tail);
        assert_eq!(gathered, payload.as_ref());
        assert_eq!(
            wait_probe(&mut frames).await,
            (Command::Push, sid, MAX_FRAME_PAYLOAD),
            "oldest final-byte commit must admit exactly one replacement frame"
        );
        assert_eq!(
            session.client_demux_snapshot(),
            (4 * MAX_FRAME_PAYLOAD, 4, 4 * MAX_FRAME_PAYLOAD, 4)
        );

        for _ in 0..4 {
            let mut got = vec![0u8; MAX_FRAME_PAYLOAD];
            reader.read_exact(&mut got).await.unwrap();
            assert_eq!(got, payload.as_ref());
        }
        drop(reader);
        assert_eq!(session.client_demux_snapshot().0, 0);
        let _ = session.close().await;
        let _ = timeout(Duration::from_secs(2), recv).await;
    }

    #[tokio::test]
    async fn coalesced_control_and_fin_cannot_overtake_blocked_payload() {
        let (io, mut peer) = duplex(1 << 16);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            test_padding().into_shared(),
            None,
        ));
        let mut frames = session.frame_probe();
        let recv = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.recv_loop().await })
        };
        let writer_task = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.process_stream_data().await })
        };
        let stream = open_established_client_stream(&session, &mut peer).await;
        let sid = stream.id();
        let payload = Bytes::from_static(b"ordered-payload");
        write_wire(
            &mut peer,
            &[
                (Command::Push, sid, payload.clone()),
                (Command::HeartRequest, 0, Bytes::new()),
                (Command::Fin, sid, Bytes::new()),
            ],
        )
        .await;

        assert_eq!(
            wait_probe(&mut frames).await,
            (Command::Push, sid, payload.len())
        );
        yield_turns(20).await;
        assert!(
            matches!(frames.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "coalesced HeartRequest/FIN overtook the blocked PSH"
        );

        {
            let mut reader = stream.read_guard().await;
            let mut buf = vec![0u8; payload.len()];
            reader.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, payload);
        }
        assert_eq!(wait_probe(&mut frames).await, (Command::HeartRequest, 0, 0));
        assert_eq!(wait_probe(&mut frames).await, (Command::Fin, sid, 0));
        let mut reader = stream.read_guard().await;
        let mut eof = [0u8; 1];
        assert_eq!(
            timeout(Duration::from_secs(2), reader.read(&mut eof))
                .await
                .expect("EOF after ordered FIN stalled")
                .unwrap(),
            0
        );
        drop(reader);
        let _ = session.close().await;
        let _ = timeout(Duration::from_secs(2), recv).await;
        writer_task.abort();
    }

    #[tokio::test]
    #[allow(
        clippy::await_holding_lock,
        reason = "test intentionally holds the reader mutex across await to exercise local_close revocation"
    )]
    async fn local_close_revokes_while_reader_mutex_is_held() {
        let (io, mut peer) = duplex(1 << 16);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            test_padding().into_shared(),
            None,
        ));
        let mut frames = session.frame_probe();
        let recv = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.recv_loop().await })
        };
        let stream = open_established_client_stream(&session, &mut peer).await;
        let sid = stream.id();
        write_wire(
            &mut peer,
            &[
                (
                    Command::Push,
                    sid,
                    Bytes::from(vec![0x5A; MAX_FRAME_PAYLOAD]),
                ),
                (Command::HeartRequest, 0, Bytes::new()),
            ],
        )
        .await;
        assert_eq!(wait_probe(&mut frames).await.0, Command::Push);
        yield_turns(10).await;
        assert!(matches!(
            frames.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));

        // The mutex is deliberately held across a partial max-frame read
        // and close: revocation is in the synchronous close path and must
        // not depend on the reader task.
        let mut guard = stream.reader().lock().unwrap();
        let mut first = vec![0u8; 32 * 1024];
        guard.read_exact(&mut first).await.unwrap();
        assert_eq!(
            session.client_demux_snapshot(),
            (MAX_FRAME_PAYLOAD, 1, MAX_FRAME_PAYLOAD, 1)
        );
        stream.close();
        assert_eq!(
            timeout(Duration::from_secs(2), frames.recv())
                .await
                .expect("successor frame did not resume after local close")
                .unwrap()
                .0,
            Command::HeartRequest
        );
        let mut reader = guard;
        let mut byte = [0u8; 1];
        assert_eq!(
            timeout(Duration::from_secs(2), reader.read(&mut byte))
                .await
                .expect("locally revoked read stalled")
                .unwrap(),
            0
        );
        drop(reader);
        let _ = session.close().await;
        let _ = timeout(Duration::from_secs(2), recv).await;
    }

    #[tokio::test]
    async fn close_and_recv_cancellation_both_release_delivery_waiters() {
        for cancel in [false, true] {
            let (io, mut peer) = duplex(1 << 16);
            let (reader, writer) = tokio::io::split(io);
            let session = Arc::new(Session::new_client(
                reader,
                writer,
                test_padding().into_shared(),
                None,
            ));
            let mut frames = session.frame_probe();
            let recv = {
                let session = Arc::clone(&session);
                tokio::spawn(async move { session.recv_loop().await })
            };
            let stream = open_established_client_stream(&session, &mut peer).await;
            let sid = stream.id();
            write_wire(
                &mut peer,
                &[
                    (Command::Push, sid, Bytes::from_static(b"terminal")),
                    (Command::Push, sid, Bytes::from_static(b"lookahead")),
                ],
            )
            .await;
            assert_eq!(wait_probe(&mut frames).await.0, Command::Push);
            assert_eq!(wait_probe(&mut frames).await.0, Command::Push);
            assert_eq!(session.client_demux_snapshot(), (17, 2, 17, 2));
            yield_turns(5).await;

            if cancel {
                recv.abort();
                let err = recv.await.expect_err("recv task must be cancelled");
                assert!(err.is_cancelled());
            } else {
                let _ = timeout(Duration::from_secs(2), session.close())
                    .await
                    .expect("session close blocked behind payload delivery");
                let _ = timeout(Duration::from_secs(2), recv)
                    .await
                    .expect("recv loop did not wake on close")
                    .expect("recv task panicked");
            }

            let mut reader = stream.read_guard().await;
            let mut byte = [0u8; 1];
            assert_eq!(
                timeout(Duration::from_secs(2), reader.read(&mut byte))
                    .await
                    .expect("revoked reader wake stalled")
                    .unwrap(),
                0,
                "close/cancel must synchronously retire both undelivered payloads"
            );
            drop(reader);
            if cancel {
                let _ = session.close().await;
            }
            assert_eq!(session.client_demux_snapshot().0, 0);
        }
    }

    #[tokio::test]
    async fn empty_unknown_and_retired_payloads_do_not_occupy_the_slot() {
        let (io, mut peer) = duplex(1 << 16);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            test_padding().into_shared(),
            None,
        ));
        let mut frames = session.frame_probe();
        let recv = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.recv_loop().await })
        };
        let stream = open_established_client_stream(&session, &mut peer).await;
        let sid = stream.id();
        // Unknown SID, empty live PSH, then a live payload and a second
        // payload coalesced behind it. Unknown and empty frames do not occupy
        // either window credit; both live nonempty frames do.
        write_wire(
            &mut peer,
            &[
                (Command::Push, 999, Bytes::from_static(b"unknown")),
                (Command::Push, sid, Bytes::new()),
                (Command::Push, sid, Bytes::from_static(b"live")),
                (Command::Push, sid, Bytes::from_static(b"behind")),
            ],
        )
        .await;
        assert_eq!(wait_probe(&mut frames).await, (Command::Push, 999, 7));
        assert_eq!(wait_probe(&mut frames).await, (Command::Push, sid, 0));
        assert_eq!(wait_probe(&mut frames).await, (Command::Push, sid, 4));
        assert_eq!(wait_probe(&mut frames).await, (Command::Push, sid, 6));
        assert_eq!(session.client_demux_snapshot(), (10, 2, 10, 2));

        {
            let mut reader = stream.read_guard().await;
            let mut first = [0u8; 4];
            reader.read_exact(&mut first).await.unwrap();
            assert_eq!(&first, b"live");
        }
        assert_eq!(session.client_demux_snapshot(), (6, 1, 10, 2));

        // Local close retires the stream before the second payload is read;
        // its late bytes are dropped without a stale-SID leak.
        stream.close();
        yield_turns(10).await;
        assert_eq!(session.client_demux_snapshot().0, 0);

        // The receive entry is still mapped (no writer task commits the local
        // FIN), but the instance-bound slot is retired. A newly arriving PSH
        // for that stale generation must be dropped without occupying it.
        write_wire(
            &mut peer,
            &[(Command::Push, sid, Bytes::from_static(b"too-late"))],
        )
        .await;
        assert_eq!(wait_probe(&mut frames).await, (Command::Push, sid, 8));
        yield_turns(10).await;
        assert_eq!(session.client_demux_snapshot().0, 0);
        let _ = session.close().await;
        let _ = timeout(Duration::from_secs(2), recv).await;
    }

    #[tokio::test]
    async fn fragmented_payload_reassembles_before_fin_and_transport_eof() {
        let (io, mut peer) = duplex(1 << 16);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            test_padding().into_shared(),
            None,
        ));
        let mut frames = session.frame_probe();
        let recv = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.recv_loop().await })
        };
        let stream = open_established_client_stream(&session, &mut peer).await;
        let sid = stream.id();
        let payload = Bytes::from_static(b"fragmented-client-payload");
        let mut wire = BytesMut::new();
        wire.extend_from_slice(&[u8::from(Command::Push)]);
        wire.extend_from_slice(&sid.to_be_bytes());
        wire.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        wire.extend_from_slice(&payload);
        wire.extend_from_slice(&[u8::from(Command::Fin)]);
        wire.extend_from_slice(&sid.to_be_bytes());
        wire.extend_from_slice(&0u16.to_be_bytes());

        // Half a header, then a payload split, then the rest of the payload
        // and FIN in one write. TCP EOF is behind all of it.
        peer.write_all(&wire[..3]).await.unwrap();
        yield_turns(3).await;
        peer.write_all(&wire[3..HEADER_OVERHEAD_SIZE + 5])
            .await
            .unwrap();
        yield_turns(3).await;
        peer.write_all(&wire[HEADER_OVERHEAD_SIZE + 5..])
            .await
            .unwrap();
        tokio::io::AsyncWriteExt::shutdown(&mut peer).await.unwrap();

        assert_eq!(
            wait_probe(&mut frames).await,
            (Command::Push, sid, payload.len())
        );
        yield_turns(10).await;
        assert!(!session.is_closed());
        assert!(matches!(
            frames.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        {
            let mut reader = stream.read_guard().await;
            let mut got = vec![0u8; payload.len()];
            reader.read_exact(&mut got).await.unwrap();
            assert_eq!(got, payload);
            assert_eq!(wait_probe(&mut frames).await, (Command::Fin, sid, 0));
            let mut eof = [0u8; 1];
            assert_eq!(
                timeout(Duration::from_secs(2), reader.read(&mut eof))
                    .await
                    .expect("ordered transport EOF stalled")
                    .unwrap(),
                0
            );
        }
        timeout(Duration::from_secs(2), session.wait_closed())
            .await
            .expect("transport EOF did not close the session after consumption");
        let _ = timeout(Duration::from_secs(2), recv).await;
    }

    #[tokio::test]
    async fn coalesced_pre_synack_pushes_stay_ordered_before_real_ack() {
        let (io, mut peer) = duplex(1 << 16);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            test_padding().into_shared(),
            None,
        ));
        let mut frames = session.frame_probe();
        let recv = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.recv_loop().await })
        };
        let (stream, mut synack) = session.open_stream().await.unwrap();
        let sid = stream.id();
        write_wire(
            &mut peer,
            &[
                (Command::Push, sid, Bytes::from_static(b"first")),
                (Command::Push, sid, Bytes::from_static(b"second")),
                (Command::SynAck, sid, Bytes::new()),
            ],
        )
        .await;
        assert_eq!(wait_probe(&mut frames).await, (Command::Push, sid, 5));
        assert_eq!(wait_probe(&mut frames).await, (Command::Push, sid, 6));
        assert!(
            synack.try_recv().is_err(),
            "pre-SYNACK data must not synthesize establishment"
        );
        assert_eq!(session.client_demux_snapshot(), (11, 2, 11, 2));
        let mut reader = stream.read_guard().await;
        let mut first = [0u8; 5];
        reader.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"first");
        assert!(
            synack.try_recv().is_err(),
            "the second payload still precedes the real ACK"
        );
        let mut second = [0u8; 6];
        reader.read_exact(&mut second).await.unwrap();
        assert_eq!(&second, b"second");
        assert_eq!(wait_probe(&mut frames).await, (Command::SynAck, sid, 0));
        timeout(Duration::from_secs(2), synack)
            .await
            .expect("real SYNACK stalled")
            .expect("SYNACK channel closed")
            .expect("real SYNACK must succeed");
        assert_eq!(session.client_demux_snapshot().0, 0);
        drop(reader);
        let _ = session.close().await;
        let _ = timeout(Duration::from_secs(2), recv).await;
    }

    #[tokio::test]
    async fn recv_cancel_revokes_pre_synack_bootstrap_payload() {
        let (io, mut peer) = duplex(1 << 16);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            test_padding().into_shared(),
            None,
        ));
        let mut frames = session.frame_probe();
        let recv = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.recv_loop().await })
        };
        let (stream, _synack) = session.open_stream().await.unwrap();
        let sid = stream.id();
        write_wire(
            &mut peer,
            &[(Command::Push, sid, Bytes::from_static(b"bootstrap"))],
        )
        .await;
        assert_eq!(wait_probe(&mut frames).await, (Command::Push, sid, 9));
        assert_eq!(session.client_demux_snapshot().0, 9);
        recv.abort();
        let err = recv.await.expect_err("recv task must be cancelled");
        assert!(err.is_cancelled());
        assert_eq!(session.client_demux_snapshot().0, 0);
        let mut reader = stream.read_guard().await;
        let mut byte = [0u8; 1];
        assert_eq!(
            timeout(Duration::from_secs(2), reader.read(&mut byte))
                .await
                .expect("bootstrap cancellation wake stalled")
                .unwrap(),
            0
        );
        drop(reader);
        let _ = session.close().await;
    }

    #[tokio::test]
    async fn transport_reset_stays_behind_decoded_payload() {
        let (io, mut peer) = duplex(1 << 16);
        let (reader, writer) = tokio::io::split(io);
        let fail = Arc::new(AtomicBool::new(false));
        let failing = FailingReader {
            inner: reader,
            fail: Arc::clone(&fail),
        };
        let session = Arc::new(Session::new_client(
            failing,
            writer,
            test_padding().into_shared(),
            None,
        ));
        let recv = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.recv_loop().await })
        };
        let stream = open_established_client_stream(&session, &mut peer).await;
        let sid = stream.id();
        let payload = Bytes::from_static(b"payload-before-reset");
        write_wire(&mut peer, &[(Command::Push, sid, payload.clone())]).await;
        for _ in 0..100 {
            yield_turns(1).await;
            if session.client_demux_snapshot().0 == payload.len() {
                break;
            }
        }
        assert_eq!(session.client_demux_snapshot().0, payload.len());
        fail.store(true, Ordering::SeqCst);
        drop(peer);
        yield_turns(10).await;
        assert!(
            !session.is_closed(),
            "reset must not truncate the already decoded payload"
        );

        let mut reader = stream.read_guard().await;
        let mut got = vec![0u8; payload.len()];
        timeout(Duration::from_secs(2), reader.read_exact(&mut got))
            .await
            .expect("payload read after reset stalled")
            .unwrap();
        assert_eq!(got, payload.as_ref());
        timeout(Duration::from_secs(2), session.wait_closed())
            .await
            .expect("injected reset did not close the session after delivery");
        let mut eof = [0u8; 1];
        assert_eq!(
            timeout(Duration::from_secs(2), reader.read(&mut eof))
                .await
                .expect("EOF after reset delivery stalled")
                .unwrap(),
            0
        );
        drop(reader);
        let err = timeout(Duration::from_secs(2), recv)
            .await
            .expect("recv task stalled after reset")
            .expect("recv task panicked")
            .expect_err("reset must remain the recv_loop error after ordered delivery");
        assert!(err.to_string().contains("injected reset"));
    }

    #[tokio::test]
    async fn four_frame_window_admits_lookahead_and_blocks_overflow() {
        let (io, mut peer) = duplex(1 << 16);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            test_padding().into_shared(),
            None,
        ));
        let mut frames = session.frame_probe();
        let recv = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.recv_loop().await })
        };
        let stream = open_established_client_stream(&session, &mut peer).await;
        let sid = stream.id();
        write_wire(
            &mut peer,
            &[
                (Command::Push, sid, Bytes::from_static(b"1")),
                (Command::Push, sid, Bytes::from_static(b"22")),
                (Command::Push, sid, Bytes::from_static(b"333")),
                (Command::Push, sid, Bytes::from_static(b"4444")),
                (Command::Push, sid, Bytes::from_static(b"55555")),
            ],
        )
        .await;
        for len in [1, 2, 3, 4] {
            assert_eq!(wait_probe(&mut frames).await, (Command::Push, sid, len));
        }
        yield_turns(10).await;
        assert!(
            matches!(frames.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "the fifth decoded frame exceeded the four-item session window"
        );
        assert_eq!(session.client_demux_snapshot(), (10, 4, 10, 4));

        let mut reader = stream.read_guard().await;
        let mut first = [0u8; 1];
        reader.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"1");
        assert_eq!(wait_probe(&mut frames).await, (Command::Push, sid, 5));
        let mut rest = [0u8; 14];
        reader.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"22333444455555");
        for _ in 0..100 {
            yield_turns(1).await;
            if session.client_demux_snapshot().0 == 0 {
                break;
            }
        }
        assert_eq!(session.client_demux_snapshot().0, 0);
        drop(reader);
        let _ = session.close().await;
        let _ = timeout(Duration::from_secs(2), recv).await;
    }

    #[tokio::test]
    async fn writer_fatal_revokes_a_partially_read_occupied_slot() {
        let (inbound_session, mut inbound_peer) = duplex(1 << 16);
        let (outbound_session, outbound_peer) = duplex(1 << 16);
        let (reader, _unused_inbound_write) = tokio::io::split(inbound_session);
        let (_unused_outbound_read, writer) = tokio::io::split(outbound_session);
        drop(outbound_peer);
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            test_padding().into_shared(),
            None,
        ));
        let recv = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.recv_loop().await })
        };
        let stream = open_established_client_stream(&session, &mut inbound_peer).await;
        let sid = stream.id();
        write_wire(
            &mut inbound_peer,
            &[(
                Command::Push,
                sid,
                Bytes::from(vec![0x5A; MAX_FRAME_PAYLOAD]),
            )],
        )
        .await;
        for _ in 0..100 {
            yield_turns(1).await;
            if session.client_demux_snapshot().0 == MAX_FRAME_PAYLOAD {
                break;
            }
        }
        let mut reader = stream.read_guard().await;
        let mut first = vec![0u8; 32 * 1024];
        reader.read_exact(&mut first).await.unwrap();

        // The queued SYN is still in the writer channel. Starting the writer
        // now makes its first write fail while the receive slot is occupied.
        let writer_task = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.process_stream_data().await })
        };
        timeout(Duration::from_secs(2), session.wait_closed())
            .await
            .expect("writer fatal did not close the session");
        assert_eq!(session.client_demux_snapshot().0, 0);
        let mut byte = [0u8; 1];
        assert_eq!(
            timeout(Duration::from_secs(2), reader.read(&mut byte))
                .await
                .expect("writer-fatal revocation wake stalled")
                .unwrap(),
            0
        );
        drop(reader);
        assert!(
            timeout(Duration::from_secs(2), writer_task)
                .await
                .expect("writer task stalled")
                .expect("writer task panicked")
                .is_err()
        );
        timeout(Duration::from_secs(2), recv)
            .await
            .expect("recv task must exit after writer fatal")
            .expect("recv task panicked")
            .expect_err("writer-fatal session close must end recv_loop with an error");
    }

    #[tokio::test]
    async fn recv_cancel_revokes_a_partially_read_max_frame() {
        let (io, mut peer) = duplex(1 << 20);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            test_padding().into_shared(),
            None,
        ));
        let mut frames = session.frame_probe();
        let recv = {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.recv_loop().await })
        };
        let stream = open_established_client_stream(&session, &mut peer).await;
        let sid = stream.id();
        write_wire(
            &mut peer,
            &[(
                Command::Push,
                sid,
                Bytes::from(vec![0xA5; MAX_FRAME_PAYLOAD]),
            )],
        )
        .await;
        assert_eq!(
            wait_probe(&mut frames).await,
            (Command::Push, sid, MAX_FRAME_PAYLOAD)
        );
        {
            let mut reader = stream.read_guard().await;
            let mut first = vec![0u8; 32 * 1024];
            reader.read_exact(&mut first).await.unwrap();
        }
        assert_eq!(
            session.client_demux_snapshot(),
            (MAX_FRAME_PAYLOAD, 1, MAX_FRAME_PAYLOAD, 1)
        );
        recv.abort();
        let err = recv.await.expect_err("recv task must be cancelled");
        assert!(err.is_cancelled());
        assert_eq!(session.client_demux_snapshot().0, 0);
        let mut reader = stream.read_guard().await;
        let mut byte = [0u8; 1];
        assert_eq!(
            timeout(Duration::from_secs(2), reader.read(&mut byte))
                .await
                .expect("partially read frame revocation wake stalled")
                .unwrap(),
            0
        );
        drop(reader);
        let _ = session.close().await;
    }

    #[tokio::test]
    async fn eight_sessions_event_hwm_is_one_frame_each_and_terminates_to_zero() {
        let mut sessions = Vec::new();
        let mut streams = Vec::new();
        let mut peers = Vec::new();
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let (io, mut peer) = duplex(1 << 20);
            let (reader, writer) = tokio::io::split(io);
            let session = Arc::new(Session::new_client(
                reader,
                writer,
                test_padding().into_shared(),
                None,
            ));
            let task = {
                let session = Arc::clone(&session);
                tokio::spawn(async move { session.recv_loop().await })
            };
            let stream = open_established_client_stream(&session, &mut peer).await;
            sessions.push(session);
            streams.push(stream);
            peers.push(peer);
            tasks.push(task);
        }
        for (i, peer) in peers.iter_mut().enumerate() {
            let sid = streams[i].id();
            write_wire(
                peer,
                &[(
                    Command::Push,
                    sid,
                    Bytes::from(vec![i as u8; MAX_FRAME_PAYLOAD]),
                )],
            )
            .await;
        }
        let mut total_current = 0;
        let mut total_hwm = 0;
        for (i, session) in sessions.iter().enumerate() {
            let mut saw = false;
            for _ in 0..100 {
                yield_turns(1).await;
                if session.client_demux_snapshot().0 == MAX_FRAME_PAYLOAD {
                    saw = true;
                    break;
                }
            }
            assert!(saw, "session {i} did not publish its frame occupancy");
            let snap = session.client_demux_snapshot();
            assert_eq!(
                snap,
                (MAX_FRAME_PAYLOAD, 1, MAX_FRAME_PAYLOAD, 1),
                "strict per-session event HWM"
            );
            total_current += snap.0;
            total_hwm += snap.2;
        }
        assert_eq!(total_current, 8 * MAX_FRAME_PAYLOAD);
        assert_eq!(total_hwm, 8 * MAX_FRAME_PAYLOAD);

        streams[0].close();
        for _ in 0..100 {
            yield_turns(1).await;
            if sessions[0].client_demux_snapshot().0 == 0 {
                break;
            }
        }
        assert_eq!(sessions[0].client_demux_snapshot().0, 0);
        for (session, task) in sessions.iter().zip(tasks) {
            let _ = session.close().await;
            let _ = timeout(Duration::from_secs(2), task).await;
        }
    }

    async fn heartbeat_response_blocked_scenario(pause: Duration) -> (bool, bool) {
        let (io, mut peer) = duplex(1 << 16);
        let (reader, writer) = tokio::io::split(io);
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            crate::padding::PaddingFactory::default().into_shared(),
            Some(SessionHeartbeatConfig {
                interval: Duration::from_millis(50),
                timeout: Duration::from_millis(150),
            }),
        ));
        let mut inbound_frames = session.frame_probe();
        Arc::clone(&session).start_client().await.unwrap();
        let stream = open_established_client_stream(&session, &mut peer).await;
        session.disable_buffering();
        session
            .write_frame(Frame::control(Command::Waste, 0))
            .await
            .unwrap();
        assert_eq!(
            read_wire_until(&mut peer, Command::Settings).await.0,
            Command::Settings
        );
        assert_eq!(
            read_wire_until(&mut peer, Command::Syn).await.0,
            Command::Syn
        );

        tokio::time::advance(Duration::from_millis(60)).await;
        yield_turns(10).await;
        assert_eq!(
            read_wire_until(&mut peer, Command::HeartRequest).await.0,
            Command::HeartRequest
        );
        write_wire(
            &mut peer,
            &[
                (
                    Command::Push,
                    stream.id(),
                    Bytes::from_static(b"hold-heart"),
                ),
                (Command::HeartResponse, 0, Bytes::new()),
            ],
        )
        .await;
        yield_turns(10).await;
        assert_eq!(wait_probe(&mut inbound_frames).await.0, Command::Push);
        assert!(
            matches!(
                inbound_frames.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ),
            "HeartResponse overtook the blocked payload"
        );

        tokio::time::advance(pause).await;
        yield_turns(20).await;
        if pause < Duration::from_millis(150) {
            assert!(
                !session.is_closed(),
                "short ordered heartbeat backlog must not close the session"
            );
            let mut reader = stream.read_guard().await;
            let mut got = [0u8; 10];
            reader.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"hold-heart");
            drop(reader);
            assert_eq!(
                wait_probe(&mut inbound_frames).await.0,
                Command::HeartResponse,
                "HeartResponse must dispatch only after the final payload byte"
            );
            // The response is stamped at virtual t=140. At t=200 the
            // pre-response session would have crossed its 150ms deadline;
            // with the ordered response it is only 60ms old.
            tokio::time::advance(Duration::from_millis(60)).await;
            yield_turns(20).await;
            let survived = !session.is_closed();
            let _ = session.close().await;
            (survived, session.client_demux_snapshot().0 == 0)
        } else {
            tokio::time::advance(Duration::from_millis(200)).await;
            yield_turns(30).await;
            let closed = session.is_closed();
            let mut reader = stream.read_guard().await;
            let mut byte = [0u8; 1];
            let eof = reader.read(&mut byte).await.unwrap() == 0;
            drop(reader);
            (closed && eof, session.client_demux_snapshot().0 == 0)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn heartbeat_backlog_short_pause_survives_and_long_pause_closes() {
        let (short_survived, short_zero) =
            heartbeat_response_blocked_scenario(Duration::from_millis(80)).await;
        assert!(short_survived);
        assert!(short_zero);
        let (long_closed, long_zero) =
            heartbeat_response_blocked_scenario(Duration::from_millis(160)).await;
        assert!(long_closed);
        assert!(long_zero);
    }

    #[derive(Clone, Default)]
    struct CapturedEvents(Arc<std::sync::Mutex<Vec<(tracing::Level, String)>>>);

    struct MessageVisitor(String);

    impl tracing::field::Visit for MessageVisitor {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.0 = format!("{:?}", value);
            }
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            if field.name() == "message" {
                self.0 = value.to_owned();
            }
        }
    }

    impl tracing::Subscriber for CapturedEvents {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            let mut visitor = MessageVisitor(String::new());
            event.record(&mut visitor);
            self.0
                .lock()
                .unwrap()
                .push((*event.metadata().level(), visitor.0));
        }

        fn enter(&self, _: &tracing::span::Id) {}

        fn exit(&self, _: &tracing::span::Id) {}
    }

    impl CapturedEvents {
        fn drain(&self) -> Vec<(tracing::Level, String)> {
            std::mem::take(&mut *self.0.lock().unwrap())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn late_synack_for_closed_stream_logs_at_debug_while_unallocated_sid_warns() {
        use tracing::instrument::WithSubscriber;

        let events = CapturedEvents::default();
        let dispatch = tracing::Dispatch::new(events.clone());

        async {
            let session = Arc::new(Session::new_client(
                tokio::io::empty(),
                tokio::io::sink(),
                PaddingFactory::default().into_shared(),
                None,
            ));
            let writer_session = Arc::clone(&session);
            let _writer = tokio::spawn(async move { writer_session.process_stream_data().await });
            session
                .peer_version
                .store(2, std::sync::atomic::Ordering::Relaxed);

            for bad_sid in [0, 1] {
                events.drain();
                session
                    .handle_frame(Frame::control(Command::SynAck, bad_sid))
                    .await
                    .unwrap();
                let batch = events.drain();
                assert!(
                    batch.iter().any(|(lvl, msg)| {
                        *lvl == tracing::Level::WARN
                            && msg
                                == &format!(
                                    "[Session] Received SYNACK for unknown stream {}",
                                    bad_sid
                                )
                    }),
                    "expected WARN for unallocated sid {bad_sid}, got {batch:?}"
                );
            }

            let (s1, _a1) = session.open_stream().await.unwrap();
            let (s2, _a2) = session.open_stream().await.unwrap();
            assert_eq!((s1.id(), s2.id()), (1, 2));
            assert!(session.syn_watchdog.is_armed());

            s1.close();
            s2.close();
            yield_turns(8).await;
            assert!(!session.streams.read().await.contains_key(&1));
            assert!(!session.streams.read().await.contains_key(&2));

            events.drain();
            session
                .handle_frame(Frame::control(Command::SynAck, 1))
                .await
                .unwrap();
            assert!(!session.syn_watchdog.is_armed());
            let late_ok = events.drain();
            assert!(
                !late_ok.iter().any(|(lvl, _)| *lvl <= tracing::Level::WARN),
                "expected no WARN/ERROR on late empty SYNACK, got {late_ok:?}"
            );
            assert!(late_ok.iter().any(|(lvl, msg)| {
                *lvl == tracing::Level::DEBUG
                    && msg == "[Session] Received late SYNACK for closed stream 1"
            }));

            session
                .handle_frame(Frame::with_data(
                    Command::SynAck,
                    2,
                    Bytes::from_static(b"refused"),
                ))
                .await
                .unwrap();
            let late_err = events.drain();
            assert!(
                !late_err.iter().any(|(lvl, _)| *lvl == tracing::Level::WARN),
                "expected no WARN on late error SYNACK, got {late_err:?}"
            );
            assert!(late_err.iter().any(|(lvl, msg)| {
                *lvl == tracing::Level::DEBUG
                    && msg == "[Session] Received late SYNACK for closed stream 2"
            }));

            for bad_sid in [0, 3, 999] {
                events.drain();
                session
                    .handle_frame(Frame::control(Command::SynAck, bad_sid))
                    .await
                    .unwrap();
                let batch = events.drain();
                assert!(
                    batch.iter().any(|(lvl, msg)| {
                        *lvl == tracing::Level::WARN
                            && msg
                                == &format!(
                                    "[Session] Received SYNACK for unknown stream {}",
                                    bad_sid
                                )
                    }),
                    "expected WARN for unallocated sid {bad_sid}, got {batch:?}"
                );
            }

            session
                .handle_frame(Frame::with_data(
                    Command::SynAck,
                    3,
                    Bytes::from_static(b"refused"),
                ))
                .await
                .unwrap();
            let unalloc_err = events.drain();
            assert!(unalloc_err.iter().any(|(lvl, msg)| {
                *lvl == tracing::Level::WARN
                    && msg == "[Session] Received SYNACK for unknown stream 3"
            }));
        }
        .with_subscriber(dispatch)
        .await;
    }
}
