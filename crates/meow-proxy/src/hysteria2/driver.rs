//! The quiche connection driver: a single task owning the UDP socket and the
//! `quiche::Connection`. It runs the QUIC event loop and bridges quiche's
//! synchronous state machine to the async `DuplexStream` (proxied TCP) and
//! `UdpSession` (proxied UDP) handles.
//!
//! The app never touches quiche. It sends [`Cmd`]s (open a TCP stream, write,
//! shut down, register/send UDP) and receives stream data / datagrams over
//! per-handle channels. Read-side backpressure is real: the driver pulls from a
//! quiche stream only while the handle's inbound channel has room, so a stalled
//! consumer throttles the peer through QUIC flow control. `read_notify` wakes
//! the driver when a handle drains its channel.

use super::auth::Auth;
use super::obfs::{HopState, Obfs};
use super::proto::{self, UdpMessage};
use super::tcp::{DuplexStream, WRITE_BUFFER_BYTES};
use super::udp::note_drop;
use super::udp::UdpCloseState;
use super::{Config, Error, Result};
use meow_transport::datagram::{try_poll_recv_once, SocketIo};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::error::{TryRecvError, TrySendError};
use tokio::sync::{mpsc, oneshot, Notify, OwnedSemaphorePermit, Semaphore};

/// App → driver commands.
pub(crate) enum Cmd {
    OpenTcp {
        first_frame: Vec<u8>,
        fast_open: bool,
        reply: oneshot::Sender<Result<DuplexStream>>,
    },
    Write {
        id: u64,
        data: Vec<u8>,
        permit: OwnedSemaphorePermit,
    },
    RegisterUdp {
        reply: oneshot::Sender<Result<UdpRegistration>>,
        close: UdpCloseState,
    },
    UnregisterUdp {
        session_id: u32,
    },
    SendUdp {
        session_id: u32,
        addr: String,
        data: Vec<u8>,
        close: UdpCloseState,
    },
}

/// The reply object owns admission until the receiver explicitly unpacks it;
/// cancellation before that point therefore closes the inserted session and
/// lets the driver's ordinary close scan reclaim both registries.
pub(crate) struct UdpRegistration {
    session_id: u32,
    packets: Option<mpsc::Receiver<UdpMessage>>,
    close: Option<UdpCloseState>,
}

impl UdpRegistration {
    fn new(session_id: u32, packets: mpsc::Receiver<UdpMessage>, close: UdpCloseState) -> Self {
        Self {
            session_id,
            packets: Some(packets),
            close: Some(close),
        }
    }

    pub(crate) fn into_parts(mut self) -> (u32, mpsc::Receiver<UdpMessage>, UdpCloseState) {
        let packets = self.packets.take().expect("registration packets once");
        let close = self.close.take().expect("registration close state once");
        (self.session_id, packets, close)
    }
}

impl Drop for UdpRegistration {
    fn drop(&mut self) {
        if let Some(close) = self.close.take() {
            close.close();
        }
    }
}

/// Driver → `DuplexStream` read items.
pub(crate) enum ReadItem {
    Data(Vec<u8>),
    Eof,
    Err(std::io::ErrorKind),
}

/// Handle the app keeps to talk to a live connection.
pub(crate) struct ConnHandle {
    pub(crate) cmd_tx: mpsc::Sender<Cmd>,
    pub(crate) udp_enabled: bool,
    closed: Arc<AtomicBool>,
    idle_closed: Arc<AtomicBool>,
    _task: DriverTask,
}

/// Connection-local registry of UDP close states. The driver task owns one
/// copy while it runs; the task owner keeps another outside the future so an
/// abort — which drops the future without executing its graceful tail — still
/// closes admission and publishes driver-side termination for every registered
/// association.
#[derive(Clone, Default)]
struct DriverUdpLifecycle {
    inner: Arc<std::sync::Mutex<DriverUdpLifecycleInner>>,
}

#[derive(Default)]
struct DriverUdpLifecycleInner {
    terminated: bool,
    sessions: HashMap<u32, UdpCloseState>,
}

impl DriverUdpLifecycle {
    fn terminate_close(close: &UdpCloseState) {
        close.close();
        close.mark_driver_done();
    }

    fn register(&self, session_id: u32, close: &UdpCloseState) -> bool {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if inner.terminated {
            drop(inner);
            Self::terminate_close(close);
            return false;
        }
        inner.sessions.insert(session_id, close.clone());
        true
    }

    fn unregister(&self, session_id: u32) {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .sessions
            .remove(&session_id);
    }

    fn terminate(&self) {
        let sessions: Vec<UdpCloseState> = {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if inner.terminated {
                return;
            }
            inner.terminated = true;
            inner.sessions.drain().map(|(_, close)| close).collect()
        };
        for close in sessions {
            Self::terminate_close(&close);
        }
    }
}

/// Own the task before the first await, including during authentication.
struct DriverTask {
    join: tokio::task::JoinHandle<()>,
    lifecycle: DriverUdpLifecycle,
}

impl DriverTask {
    #[cfg(test)]
    fn detached(join: tokio::task::JoinHandle<()>) -> Self {
        Self {
            join,
            lifecycle: DriverUdpLifecycle::default(),
        }
    }
}

impl Drop for DriverTask {
    fn drop(&mut self) {
        self.join.abort();
        self.lifecycle.terminate();
    }
}

impl ConnHandle {
    #[cfg(test)]
    pub(crate) fn test_handle() -> (Self, mpsc::Receiver<Cmd>) {
        let (cmd_tx, cmd_rx) = mpsc::channel(4);
        let closed = Arc::new(AtomicBool::new(false));
        let idle_closed = Arc::new(AtomicBool::new(false));
        let join = tokio::spawn(async { std::future::pending::<()>().await });
        (
            Self {
                cmd_tx,
                udp_enabled: true,
                closed,
                idle_closed,
                _task: DriverTask::detached(join),
            },
            cmd_rx,
        )
    }

    pub(crate) fn is_active(&self) -> bool {
        !self.closed.load(Ordering::Acquire) && !self.cmd_tx.is_closed()
    }

    /// `true` when the driver exited cleanly because no streams or UDP sessions
    /// were open for the idle grace window; callers racing that boundary may
    /// transparently dial a fresh connection once.
    pub(crate) fn is_idle_closed(&self) -> bool {
        self.idle_closed.load(Ordering::Acquire)
    }
}

const CMD_CHANNEL_CAP: usize = 256;
const STREAM_READ_CHANNEL_CAP: usize = 16;
const UDP_SESSION_QUEUE: usize = 64;
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);
/// Idle grace window before gracefully closing a QUIC connection that carries
/// zero active TCP streams and zero UDP sessions. Chosen below Hysteria2's
/// 30 s `MAX_IDLE_TIMEOUT` so the client sends an explicit `CONNECTION_CLOSE`
/// (letting the peer release its session immediately) while keeping a 25 s
/// warm reuse window for bursty traffic.
pub(crate) const DEFAULT_IDLE_CLOSE_TIMEOUT: Duration = Duration::from_secs(25);
const TEARDOWN_FLUSH_TIMEOUT: Duration = Duration::from_millis(100);
/// Park deadline for the idle close `Sleep` while active streams/UDP sessions
/// exist, mirroring [`ACK_TIMER_PARKED`].
const IDLE_TIMER_PARKED: Duration = Duration::from_secs(86400);
/// Datagrams fed to quiche per socket wakeup before the driver flushes. One
/// flush then acknowledges the whole batch, where a flush per datagram sent
/// an ACK (and a syscall) for every packet of a download. 128 keeps a
/// saturated download draining the socket inside one wakeup — at ~1400 B a
/// pass is ~180 KB, the same order as the queues feeding it.
const RECV_BATCH: usize = 128;
/// Commands handled per wakeup, for the same reason on the upload side.
const CMD_BATCH: usize = 64;
/// An ACK-only flush is held back until this many datagrams have been
/// accepted by quiche across payload-delivering wakeups since the last
/// flush: a pure ACK-only wakeup owes no ACK, so it neither starts a
/// hold nor keeps one alive — though a wakeup that also delivered
/// payload counts every datagram it accepted...
const ACK_COALESCE_PKTS: u32 = 8;
/// ...or the first of them is this old, whichever comes first. The real
/// bound adds the OS timer tick — ~1 ms on Linux, up to ~16 ms at
/// Windows' default 15.6 ms resolution — and still lands far below the
/// 25 ms default `max_ack_delay`, so loss recovery is unaffected. With
/// [`ACK_COALESCE_PKTS`] this is a deliberate RFC 9000 §13.2.2 deviation —
/// fewer ACKs than one-per-two during bursts, bounded by the delay.
const ACK_COALESCE_DELAY: Duration = Duration::from_micros(200);
/// An ACK may ride on upstream data, so nothing is held back while an
/// application command arrived within this window (request/response,
/// uploads).
const ACK_COALESCE_APP_QUIET: Duration = Duration::from_millis(1);
/// A `Sleep` cannot be disarmed, so a hold that ends early parks
/// `ack_timer` this far out instead of leaving the old deadline armed —
/// armed it would fire a wakeup the `ack_since.is_some()` arm guard just
/// discards, an empty loop iteration per hold. The next hold re-arms it.
const ACK_TIMER_PARKED: Duration = Duration::from_secs(86400);

/// The ACK-coalescing thresholds a [`State`] runs with — a parameter rather
/// than the raw constants so a test can pin them: `driver_tests`'s download
/// test holds `delay` open for a whole transfer, leaving [`ACK_COALESCE_PKTS`]
/// the only hold-ender and the measured ACK ratio independent of how fast
/// the runner's timer is. Production always takes `Self::default()`.
pub(crate) struct AckCoalesce {
    pkts: u32,
    delay: Duration,
}

impl Default for AckCoalesce {
    fn default() -> Self {
        Self {
            pkts: ACK_COALESCE_PKTS,
            delay: ACK_COALESCE_DELAY,
        }
    }
}

/// Largest payload chunk handed to a stream's reader in one channel item;
/// with [`STREAM_READ_CHANNEL_CAP`] it bounds what a slow reader holds.
const READ_CHUNK_BYTES: usize = 16 * 1024;
/// Id 0 is the HTTP/3 auth request; proxy bidi streams start at 4, step 4.
const FIRST_PROXY_STREAM_ID: u64 = 4;

struct StreamState {
    read_tx: mpsc::Sender<ReadItem>,
    out_buf: VecDeque<WriteChunk>,
    capacity: Arc<Semaphore>,
    connected: Option<oneshot::Sender<Result<()>>>,
    fast_open: bool,
    failure: Option<std::io::ErrorKind>,
    shutdown: Arc<AtomicBool>,
    out_fin_sent: bool,
    /// Every stream strips the TCP response before forwarding payload; a
    /// non-fast-open dial additionally waits for it before returning.
    expect_response: bool,
    resp_buf: Vec<u8>,
    /// Decoded payload chunks waiting for `read_tx` capacity.
    inbound_pending: VecDeque<Vec<u8>>,
    eof_pending: bool,
    eof_sent: bool,
    read_closed: bool,
}

struct WriteChunk {
    data: Vec<u8>,
    offset: usize,
    // Returning this permit makes the corresponding bytes writable again.
    _permit: Option<OwnedSemaphorePermit>,
}

impl StreamState {
    fn new(
        read_tx: mpsc::Sender<ReadItem>,
        first_frame: Vec<u8>,
        fast_open: bool,
        capacity: Arc<Semaphore>,
        connected: oneshot::Sender<Result<()>>,
        shutdown: Arc<AtomicBool>,
    ) -> Self {
        Self {
            read_tx,
            out_buf: VecDeque::from([WriteChunk {
                data: first_frame,
                offset: 0,
                _permit: None,
            }]),
            capacity,
            connected: Some(connected),
            fast_open,
            failure: None,
            shutdown,
            out_fin_sent: false,
            expect_response: true,
            resp_buf: Vec::new(),
            inbound_pending: VecDeque::new(),
            eof_pending: false,
            eof_sent: false,
            read_closed: false,
        }
    }

    fn finished(&self) -> bool {
        self.out_fin_sent && (self.eof_sent || self.read_closed)
    }

    fn connected(&mut self, result: Result<()>) {
        if let Some(reply) = self.connected.take() {
            let _ = reply.send(result);
        }
    }

    fn fail(&mut self, kind: std::io::ErrorKind, error: Error) {
        if self.failure.is_some() {
            return;
        }
        self.failure = Some(kind);
        self.capacity.close();
        self.out_buf.clear();
        self.out_fin_sent = true;
        self.eof_pending = true;
        self.connected(Err(error));
    }
}

impl Drop for StreamState {
    fn drop(&mut self) {
        self.capacity.close();
    }
}

/// The driver's datagram transport.
///
/// `Raw` is the direct path: an *unconnected* bound socket so port hopping
/// can retarget each send and received datagrams report their real source.
/// `Io` is an injected connected endpoint — a `dialer-proxy` front UDP
/// association bridged by `PacketConnSocket` — whose peer is implicit:
/// `send` ignores `dest`, `recv` reports the association's bound peer, and
/// there is nothing for `HopState` to hop (the parser clears `ports` /
/// `hop_interval` for an injected dialer; [`spawn`] also skips `HopState`
/// construction on this arm).
pub(crate) enum DriverSocket {
    Raw(UdpSocket),
    Io {
        io: Box<dyn SocketIo>,
        /// The address quiche sees as this path's peer — the association's
        /// `UdpTarget` (or a locally-resolved cosmetic stand-in for a
        /// `Name` target). Received datagrams report it as `from`.
        peer: SocketAddr,
    },
}

impl DriverSocket {
    /// Await one datagram. `Raw` reports the real source; `Io` reports the
    /// association's bound peer — its reads are connected-mode and carry
    /// no source address.
    async fn recv_from(&mut self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        match self {
            Self::Raw(socket) => socket.recv_from(buf).await,
            Self::Io { io, peer } => {
                let mut rb = ReadBuf::new(buf);
                std::future::poll_fn(|cx| io.poll_recv(cx, &mut rb)).await?;
                Ok((rb.filled().len(), *peer))
            }
        }
    }

    /// Non-blocking companion to [`Self::recv_from`], for the drain pass
    /// after the select arm's awaited read. `Ok(None)` ends the batch.
    fn try_recv_from(&mut self, buf: &mut [u8]) -> std::io::Result<Option<(usize, SocketAddr)>> {
        match self {
            Self::Raw(socket) => match socket.try_recv_from(buf) {
                Ok(v) => Ok(Some(v)),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
                Err(e) => Err(e),
            },
            Self::Io { io, peer } => {
                // The noop-waker contract this relies on — the enclosing
                // select re-polls `poll_recv` on its next wakeup — lives
                // on `try_poll_recv_once`.
                try_poll_recv_once(&mut **io, buf).map(|o| o.map(|n| (n, *peer)))
            }
        }
    }

    /// One datagram out. `Io` ignores `dest` — the endpoint is bound to the
    /// association's peer, so `debug_assert` it matches what quiche asked
    /// for rather than silently routing elsewhere.
    async fn send_to(&mut self, buf: &[u8], dest: SocketAddr) -> std::io::Result<usize> {
        match self {
            Self::Raw(socket) => socket.send_to(buf, dest).await,
            Self::Io { io, peer } => {
                debug_assert_eq!(
                    *peer, dest,
                    "injected endpoint must only send to its bound peer"
                );
                std::future::poll_fn(|cx| io.poll_send(cx, buf)).await
            }
        }
    }
}

struct UdpSessionEntry {
    tx: mpsc::Sender<UdpMessage>,
    close: UdpCloseState,
}

/// Driver state that is NOT the `quiche::Connection`, so helpers can borrow it
/// alongside `&mut conn`.
struct State {
    socket: DriverSocket,
    local: SocketAddr,
    peer: SocketAddr,
    obfs: Option<Obfs>,
    hop: Option<HopState>,
    cmd_tx: mpsc::WeakSender<Cmd>,
    cmd_rx: mpsc::Receiver<Cmd>,
    read_notify: Arc<Notify>,
    streams: HashMap<u64, StreamState>,
    next_stream_id: u64,
    udp_sessions: HashMap<u32, UdpSessionEntry>,
    udp_lifecycle: DriverUdpLifecycle,
    /// Monotonic for the connection lifetime: an id may still name queued
    /// or in-flight datagrams after its association unregisters.
    next_udp_session_id: Option<u32>,
    next_packet_id: u16,
    /// Datagrams dropped on this connection's UDP path — send-side
    /// backpressure, encode/queue failures and full per-session
    /// queues. Per connection, per [`note_drop`]'s scoping rule.
    dropped_udp: AtomicU64,
    /// ACK-coalescing thresholds — see [`AckCoalesce`].
    coalesce: AckCoalesce,
    closed: Arc<AtomicBool>,
    idle_closed: Arc<AtomicBool>,
}

impl State {
    fn is_idle(&self) -> bool {
        self.streams.is_empty() && self.udp_sessions.is_empty()
    }
}

struct AuthCtx {
    auth: String,
    rx_bps: u64,
}

/// Spawn a driver for a freshly created (pre-handshake) `quiche::Connection`.
/// Resolves once authentication succeeds, returning a live handle.
pub(crate) async fn spawn(
    cfg: &Config,
    socket: DriverSocket,
    local: SocketAddr,
    peer: SocketAddr,
    conn: quiche::Connection,
    coalesce: AckCoalesce,
    idle_timeout: Duration,
) -> Result<ConnHandle> {
    let (cmd_tx, cmd_rx) = mpsc::channel(CMD_CHANNEL_CAP);
    let read_notify = Arc::new(Notify::new());
    let closed = Arc::new(AtomicBool::new(false));
    let idle_closed = Arc::new(AtomicBool::new(false));
    let obfs = cfg.obfs.as_ref().map(Obfs::new);
    let hop = match &socket {
        // An injected connected endpoint is bound to one front association —
        // there is no second port to hop to. The parser already clears
        // `ports`/`hop_interval` when a proxy dialer is present; skipping
        // `HopState` here keeps an unthreaded config harmless anyway.
        DriverSocket::Io { .. } => None,
        DriverSocket::Raw(_) => HopState::new(
            peer,
            &cfg.hop_ports,
            cfg.hop_interval_min_secs,
            cfg.hop_interval_max_secs,
        )?,
    };

    let udp_lifecycle = DriverUdpLifecycle::default();
    let state = State {
        socket,
        local,
        peer,
        obfs,
        hop,
        cmd_tx: cmd_tx.downgrade(),
        cmd_rx,
        read_notify,
        streams: HashMap::new(),
        next_stream_id: FIRST_PROXY_STREAM_ID,
        udp_sessions: HashMap::new(),
        udp_lifecycle: udp_lifecycle.clone(),
        next_udp_session_id: Some(0),
        next_packet_id: 0,
        dropped_udp: AtomicU64::new(0),
        coalesce,
        closed: Arc::clone(&closed),
        idle_closed: Arc::clone(&idle_closed),
    };

    let (ready_tx, ready_rx) = oneshot::channel::<Result<bool>>();
    let auth = AuthCtx {
        auth: cfg.auth.clone(),
        rx_bps: cfg.rx_bps,
    };
    let closed_task = Arc::clone(&closed);
    let task = DriverTask {
        join: tokio::spawn(async move {
            run(state, conn, auth, idle_timeout, ready_tx).await;
            closed_task.store(true, Ordering::Release);
        }),
        lifecycle: udp_lifecycle,
    };

    let udp_enabled = ready_rx
        .await
        .map_err(|_| Error::Quic("connection driver exited before ready".into()))??;

    Ok(ConnHandle {
        cmd_tx,
        udp_enabled,
        closed,
        idle_closed,
        _task: task,
    })
}

async fn run(
    mut st: State,
    mut conn: quiche::Connection,
    auth: AuthCtx,
    idle_timeout: Duration,
    ready_tx: oneshot::Sender<Result<bool>>,
) {
    let mut ready_tx = Some(ready_tx);
    let mut handshake: Option<Auth> = None;
    let mut auth_done = false;
    // Scratch for received datagrams, stream reads and QUIC datagrams in
    // turn; it holds any UDP payload.
    let mut buf = vec![0u8; 65535];
    // Exactly the send cap: a larger cap with a smaller buffer would emit
    // unvalidated sizes and starve PMTUD probes — which are themselves
    // capped at the send cap (quiche's maximum_supported_mtu is the min
    // of it and the advertised max_udp_payload_size), so the cap suffices.
    let mut send_buf = vec![0u8; super::tls::MAX_SEND_UDP_PAYLOAD];
    let mut keep_alive = tokio::time::interval_at(
        tokio::time::Instant::now() + KEEP_ALIVE_INTERVAL,
        KEEP_ALIVE_INTERVAL,
    );
    keep_alive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // quiche's timer, re-armed only when its deadline moves rather than
    // rebuilt on every wakeup.
    let timer = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(timer);
    let mut armed = None;
    let idle_timer = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(idle_timer);
    let mut idle_deadline: Option<tokio::time::Instant> = None;
    // ACK coalescing: datagrams received (and when the first arrived) since
    // the last flush, and its own deadline timer. The timer is load-bearing:
    // quiche keeps no delayed-ACK timer of its own — an ACK rides on whatever
    // the next `send()` emits — so without it a lone datagram's ACK would
    // leave only when the peer's next PTO probe woke the driver.
    let mut ack_pending: u32 = 0;
    let mut ack_since: Option<tokio::time::Instant> = None;
    let ack_timer = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(ack_timer);
    // `None` means no application command yet — the app counts as quiet.
    let mut last_app_cmd: Option<tokio::time::Instant> = None;

    if let Err(e) = flush_send(&mut st, &mut conn, &mut send_buf).await {
        // `Io` carries the socket errno through `hy2_error` →
        // `MeowError::Io` so local exhaustion (ENOBUFS/ENOMEM on the
        // send) stays exempt from group dead-marking; a `Quic` string
        // would erase it (issue #668).
        fail(&mut ready_tx, &mut st, Error::Io(e));
        return;
    }

    let mut exit = Error::Closed;
    let mut commands_done = false;
    let mut graceful_idle_close = false;
    loop {
        let deadline = conn.timeout_instant();
        if deadline != armed {
            if let Some(after) = conn.timeout() {
                timer.as_mut().reset(tokio::time::Instant::now() + after);
            }
            armed = deadline;
        }
        let is_idle = auth_done && !commands_done && st.is_idle();
        match (is_idle, idle_deadline) {
            (true, None) => {
                let deadline = tokio::time::Instant::now() + idle_timeout;
                idle_timer.as_mut().reset(deadline);
                idle_deadline = Some(deadline);
            }
            (false, Some(_)) => {
                idle_deadline = None;
                idle_timer
                    .as_mut()
                    .reset(tokio::time::Instant::now() + IDLE_TIMER_PARKED);
            }
            _ => {}
        }
        let mut received = 0u32;
        let mut woke_on_cmd = false;
        let mut woke_on_notify = false;
        tokio::select! {
            r = st.socket.recv_from(&mut buf) => {
                match r {
                    Ok((n, from)) => {
                        received = accept(&mut st, &mut conn, &mut buf[..n], from);
                        match recv_batch(&mut st, &mut conn, &mut buf) {
                            Ok(more) => received += more,
                            Err(e) if crate::dialer::is_transient_udp_recv_error(&e) => {
                                tracing::debug!("hysteria2 transient UDP recv error ignored: {e}");
                            }
                            Err(e) => {
                                fail(&mut ready_tx, &mut st, Error::Io(e));
                                break;
                            }
                        }
                    }
                    Err(e) if crate::dialer::is_transient_udp_recv_error(&e) => {
                        tracing::debug!("hysteria2 transient UDP recv error ignored: {e}");
                    }
                    Err(e) => {
                        fail(&mut ready_tx, &mut st, Error::Io(e));
                        break;
                    }
                }
            }
            maybe = st.cmd_rx.recv(), if !commands_done => {
                woke_on_cmd = true;
                match maybe {
                    Some(cmd) => {
                        handle_cmd(&mut st, &mut conn, cmd);
                        for _ in 1..CMD_BATCH {
                            let Ok(cmd) = st.cmd_rx.try_recv() else { break };
                            handle_cmd(&mut st, &mut conn, cmd);
                        }
                        purge_closed_udp_sessions(&mut st, &mut conn);
                    }
                    None => {
                        commands_done = true;
                        let _ = conn.close(true, 0x0, b"done");
                    }
                }
            }
            () = &mut timer, if armed.is_some() => {
                armed = None;
                conn.on_timeout();
            }
            () = &mut idle_timer, if idle_deadline.is_some() => {
                // Drain any command that arrived concurrently with the idle
                // deadline so a warm connection is reused instead of forced
                // through a reconnect.
                if !commands_done {
                    loop {
                        match st.cmd_rx.try_recv() {
                            Ok(cmd) => {
                                woke_on_cmd = true;
                                handle_cmd(&mut st, &mut conn, cmd);
                            }
                            Err(TryRecvError::Empty) => break,
                            Err(TryRecvError::Disconnected) => {
                                commands_done = true;
                                let _ = conn.close(true, 0x0, b"done");
                                break;
                            }
                        }
                    }
                }
                purge_closed_udp_sessions(&mut st, &mut conn);
                cleanup_streams(&mut st, &mut conn);
                if !commands_done && st.is_idle() {
                    graceful_idle_close = true;
                    st.idle_closed.store(true, Ordering::Release);
                    st.closed.store(true, Ordering::Release);
                    st.cmd_rx.close();
                    while st.cmd_rx.try_recv().is_ok() {}
                    break;
                }
                idle_deadline = None;
                idle_timer
                    .as_mut()
                    .reset(tokio::time::Instant::now() + IDLE_TIMER_PARKED);
            }
            () = &mut ack_timer, if ack_since.is_some() => {}
            _ = st.read_notify.notified() => { woke_on_notify = true; }
            _ = keep_alive.tick(), if auth_done && !is_idle => {
                let _ = conn.send_ack_eliciting();
            }
        }

        if conn.is_established() && handshake.is_none() && !auth_done {
            match Auth::new(&auth.auth, auth.rx_bps) {
                Ok(state) => {
                    handshake = Some(state);
                }
                Err(e) => {
                    fail(&mut ready_tx, &mut st, e);
                    break;
                }
            }
        }

        if !auth_done {
            if let Some(handshake) = handshake.as_mut() {
                match handshake.poll(&mut conn) {
                    Ok(Some(enabled)) => {
                        auth_done = true;
                        if let Some(tx) = ready_tx.take() {
                            let _ = tx.send(Ok(enabled));
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        fail(&mut ready_tx, &mut st, e);
                        break;
                    }
                }
            }
        }

        // A wakeup that explicitly queued outbound frames — STREAM data/FIN,
        // RESET or STOP_SENDING — must not wait on the coalescing deadline.
        // (Frames quiche queues internally still can — they wait at most the
        // delay below, plus the OS timer tick.)
        purge_closed_udp_sessions(&mut st, &mut conn);
        let mut queued = cleanup_streams(&mut st, &mut conn);
        // Payload this wakeup pulled out of quiche for the app — stream
        // bytes/FIN or a QUIC datagram — is the only receive work that may
        // feed a hold: pure ACK-only packets owe no ACK, so a wakeup that
        // delivers none ends a hold instead of feeding it, and an
        // upload's inbound ACK stream never delays its own stream data
        // behind the deadline.
        let mut delivered = false;
        if auth_done {
            delivered |= pump_reads(&mut st, &mut conn, &mut buf);
            delivered |= pump_datagrams(&mut st, &mut conn, &mut buf);
        }
        queued |= pump_writes(&mut st, &mut conn);
        queued |= cleanup_streams(&mut st, &mut conn);

        // Only a payload-delivering or read-notify wakeup may skip the
        // flush, and only while it queued nothing explicitly; commands,
        // quiche's timer, keep-alive, a closed or draining connection and
        // the coalescing deadline always send. The hold is bounded
        // regardless: a skipped flush may still carry flow-control frames
        // quiche queued internally — they wait at most `coalesce.delay`
        // plus the OS timer tick (see [`ACK_COALESCE_DELAY`]).
        let now = tokio::time::Instant::now();
        if woke_on_cmd {
            last_app_cmd = Some(now);
        }
        if auth_done && last_app_cmd.is_none_or(|t| now.duration_since(t) >= ACK_COALESCE_APP_QUIET)
        {
            let delivered_payload = received > 0 && delivered;
            if delivered_payload {
                ack_pending += received;
                if ack_since.is_none() {
                    ack_since = Some(now);
                    ack_timer.as_mut().reset(now + st.coalesce.delay);
                }
            }
            if let Some(since) = ack_since {
                if (delivered_payload || woke_on_notify)
                    && !queued
                    && !conn.is_closed()
                    && !conn.is_draining()
                    && ack_pending < st.coalesce.pkts
                    && now.duration_since(since) < st.coalesce.delay
                {
                    continue;
                }
            }
        }
        ack_pending = 0;
        if ack_since.take().is_some() {
            // Park the timer with its flag — see [`ACK_TIMER_PARKED`].
            ack_timer
                .as_mut()
                .reset(tokio::time::Instant::now() + ACK_TIMER_PARKED);
        }

        if let Err(e) = flush_send(&mut st, &mut conn, &mut send_buf).await {
            tracing::debug!("hysteria2 quiche send failed: {e}");
            // Pre-auth this still reaches `ready_tx` below — carry the
            // socket errno (ENOBUFS/ENOMEM under local pressure) instead
            // of reporting a context-free `Closed` (issue #668).
            exit = Error::Io(e);
            break;
        }
        if conn.is_closed() {
            if conn.is_timed_out() && auth_done && st.is_idle() {
                st.idle_closed.store(true, Ordering::Release);
            }
            break;
        }
    }

    st.closed.store(true, Ordering::Release);
    st.cmd_rx.close();
    if graceful_idle_close {
        tracing::debug!("hysteria2: closing idle QUIC connection");
        let _ = conn.close(true, 0x0, b"idle");
        let _ = tokio::time::timeout(
            TEARDOWN_FLUSH_TIMEOUT,
            flush_send(&mut st, &mut conn, &mut send_buf),
        )
        .await;
    }
    fail(&mut ready_tx, &mut st, exit);
    // Only a received QUIC FIN is a clean EOF. Closing channels here makes
    // the stream report connection failure after any already queued data.
    st.streams.clear();
    for (_, entry) in st.udp_sessions.drain() {
        entry.close.close();
        entry.close.mark_driver_done();
    }
    st.udp_lifecycle.terminate();
}

fn handle_cmd(st: &mut State, conn: &mut quiche::Connection, cmd: Cmd) {
    match cmd {
        Cmd::OpenTcp {
            first_frame,
            fast_open,
            reply,
        } => {
            let id = st.next_stream_id;
            st.next_stream_id += 4;
            let (read_tx, read_rx) = mpsc::channel(STREAM_READ_CHANNEL_CAP);
            let (connected_tx, connected_rx) = oneshot::channel();
            let capacity = Arc::new(Semaphore::new(WRITE_BUFFER_BYTES as usize));
            let shutdown = Arc::new(AtomicBool::new(false));
            let Some(cmd_tx) = st.cmd_tx.upgrade() else {
                let _ = reply.send(Err(Error::Closed));
                return;
            };
            st.streams.insert(
                id,
                StreamState::new(
                    read_tx,
                    first_frame,
                    fast_open,
                    Arc::clone(&capacity),
                    connected_tx,
                    Arc::clone(&shutdown),
                ),
            );
            let stream = DuplexStream::new(
                id,
                read_rx,
                Arc::clone(&st.read_notify),
                cmd_tx,
                capacity,
                connected_rx,
                shutdown,
            );
            let _ = reply.send(Ok(stream));
        }
        Cmd::Write { id, data, permit } => {
            if let Some(s) = st.streams.get_mut(&id) {
                if s.failure.is_none() {
                    s.out_buf.push_back(WriteChunk {
                        data,
                        offset: 0,
                        _permit: Some(permit),
                    });
                }
            }
        }
        Cmd::RegisterUdp { reply, close } => {
            let Some(session_id) = st.next_udp_session_id else {
                let _ = reply.send(Err(Error::Quic("UDP session id space exhausted".into())));
                return;
            };
            st.next_udp_session_id = session_id.checked_add(1);
            if !st.udp_lifecycle.register(session_id, &close) {
                let _ = reply.send(Err(Error::Closed));
                return;
            }
            let (tx, rx) = mpsc::channel(UDP_SESSION_QUEUE);
            st.udp_sessions.insert(
                session_id,
                UdpSessionEntry {
                    tx,
                    close: close.clone(),
                },
            );
            if let Err(response) = reply.send(Ok(UdpRegistration::new(session_id, rx, close))) {
                debug_assert!(response.is_ok());
                drop(response);
                cleanup_udp_session(st, conn, session_id);
            }
        }
        Cmd::UnregisterUdp { session_id } => {
            cleanup_udp_session(st, conn, session_id);
        }
        Cmd::SendUdp {
            session_id,
            addr,
            data,
            close,
        } => {
            let current = st
                .udp_sessions
                .get(&session_id)
                .is_some_and(|entry| UdpCloseState::same(&entry.close, &close));
            if current && !close.is_closed() {
                send_udp(st, conn, session_id, &addr, &data);
            }
        }
    }
}

/// Returns `true` when a frame was queued into quiche's send buffer — the
/// wakeup's flush is then not ACK-only and must not be held back. A
/// `stream_shutdown` that reports `Ok` without queueing counts too; that
/// errs toward an early flush — the safe direction.
fn pump_writes(st: &mut State, conn: &mut quiche::Connection) -> bool {
    let mut queued = false;
    for (&id, s) in &mut st.streams {
        // Do NOT pre-check `stream_capacity`: a stream is not created until the
        // first `stream_send`, and capacity on an unopened stream is 0. Send
        // the buffered bytes directly; quiche opens the stream and accepts as
        // much as flow control allows, returning the count.
        while let Some(chunk) = s.out_buf.front_mut() {
            match conn.stream_send(id, &chunk.data[chunk.offset..], false) {
                Ok(0) | Err(quiche::Error::Done | quiche::Error::StreamLimit) => break,
                Ok(w) => {
                    queued = true;
                    chunk.offset += w;
                    if chunk.offset == chunk.data.len() {
                        s.out_buf.pop_front();
                    }
                }
                Err(e) => {
                    tracing::debug!("hysteria2 stream {id} send failed: {e}");
                    s.fail(
                        std::io::ErrorKind::BrokenPipe,
                        Error::Quic(format!("stream send: {e}")),
                    );
                    queued |= conn.stream_shutdown(id, quiche::Shutdown::Read, 0).is_ok();
                    queued |= conn.stream_shutdown(id, quiche::Shutdown::Write, 0).is_ok();
                    break;
                }
            }
        }
        if s.out_buf.is_empty() && s.fast_open && s.failure.is_none() {
            s.connected(Ok(()));
        }
        if s.out_buf.is_empty() && s.shutdown.load(Ordering::Acquire) && !s.out_fin_sent {
            match conn.stream_send(id, &[], true) {
                Err(quiche::Error::Done | quiche::Error::StreamLimit) => {}
                Ok(_) => {
                    s.out_fin_sent = true;
                    queued = true;
                }
                Err(e) => s.fail(
                    std::io::ErrorKind::BrokenPipe,
                    Error::Quic(format!("stream finish: {e}")),
                ),
            }
        }
        let _ = flush_pending(s);
    }
    queued
}

/// Returns `true` when the wakeup moved stream payload — bytes or a FIN —
/// out of quiche: the only inbound work that owes the peer an ACK worth
/// coalescing. Draining unclaimed streams does not count — no reader ever
/// sees those bytes.
fn pump_reads(st: &mut State, conn: &mut quiche::Connection, buf: &mut [u8]) -> bool {
    let mut delivered = false;
    for s in st.streams.values_mut() {
        let _ = flush_pending(s);
    }
    let ids: Vec<u64> = conn.readable().collect();
    let buf = &mut buf[..READ_CHUNK_BYTES];
    for id in ids {
        if let Some(s) = st.streams.get_mut(&id) {
            if !flush_pending(s) || s.failure.is_some() {
                continue;
            }
            loop {
                match conn.stream_recv(id, buf) {
                    Ok((n, fin)) => {
                        delivered |= n > 0 || fin;
                        if n > 0 {
                            ingest(s, &buf[..n]);
                        }
                        if fin {
                            if s.expect_response {
                                s.fail(
                                    std::io::ErrorKind::UnexpectedEof,
                                    Error::protocol("truncated TCP response"),
                                );
                            } else {
                                s.eof_pending = true;
                            }
                        }
                        if !flush_pending(s) {
                            break;
                        }
                        if fin || s.failure.is_some() {
                            break;
                        }
                    }
                    Err(quiche::Error::Done) => break,
                    Err(e) => {
                        s.fail(
                            std::io::ErrorKind::ConnectionReset,
                            Error::Quic(format!("stream receive: {e}")),
                        );
                        let _ = flush_pending(s);
                        break;
                    }
                }
            }
        } else {
            // Unknown / uni stream (e.g. an h3 control stream): drain and drop
            // so flow control keeps moving. We no longer drive h3 post-auth.
            loop {
                match conn.stream_recv(id, buf) {
                    Ok((_, fin)) if !fin => {}
                    _ => break,
                }
            }
        }
    }
    delivered
}

/// Feed received stream bytes into a proxy stream, parsing the hysteria2 TCP
/// response before forwarding payload on either kind of stream.
fn ingest(s: &mut StreamState, bytes: &[u8]) {
    if s.expect_response {
        s.resp_buf.extend_from_slice(bytes);
        match proto::parse_tcp_response(&s.resp_buf) {
            Ok(Some(consumed)) => {
                let leftover = s.resp_buf.split_off(consumed);
                s.resp_buf = Vec::new();
                s.expect_response = false;
                s.connected(Ok(()));
                if !leftover.is_empty() {
                    s.inbound_pending.push_back(leftover);
                }
            }
            Ok(None) => {}
            Err(e) => {
                s.inbound_pending.clear();
                s.fail(std::io::ErrorKind::InvalidData, e);
            }
        }
    } else {
        s.inbound_pending.push_back(bytes.to_vec());
    }
}

/// Try to move buffered inbound chunks to the consumer. Returns `false` when the
/// consumer's channel is full (stop reading this stream — QUIC flow control then
/// throttles the peer until `read_notify` fires).
fn flush_pending(s: &mut StreamState) -> bool {
    while let Some(item) = s.inbound_pending.pop_front() {
        match s.read_tx.try_send(ReadItem::Data(item)) {
            Ok(()) => {}
            Err(TrySendError::Full(ReadItem::Data(item))) => {
                s.inbound_pending.push_front(item);
                return false;
            }
            Err(TrySendError::Full(_)) => unreachable!("only Data is sent here"),
            Err(TrySendError::Closed(_)) => {
                s.inbound_pending.clear();
                s.read_closed = true;
                return true;
            }
        }
    }
    if s.eof_pending && !s.eof_sent && !s.read_closed {
        let terminal = s.failure.map_or(ReadItem::Eof, ReadItem::Err);
        match s.read_tx.try_send(terminal) {
            Ok(()) => s.eof_sent = true,
            Err(TrySendError::Full(_)) => return false,
            Err(TrySendError::Closed(_)) => s.read_closed = true,
        }
    }
    true
}

/// Returns `true` when the wakeup carried QUIC datagram payload —
/// [`pump_reads`]'s sibling for the ACK-coalescing rule.
fn pump_datagrams(st: &mut State, conn: &mut quiche::Connection, buf: &mut [u8]) -> bool {
    let mut delivered = false;
    while let Ok(n) = conn.dgram_recv(buf) {
        // Ahead of decode on purpose: even an undecodable datagram is
        // payload the peer sent and owes an ACK all the same.
        delivered = true;
        tracing::trace!(bytes = n, "hysteria2 received QUIC datagram");
        match proto::decode_udp_message(&buf[..n]) {
            Ok(msg) => {
                tracing::trace!(
                    session_id = msg.session_id,
                    packet_id = msg.packet_id,
                    frag_id = msg.frag_id,
                    frag_count = msg.frag_count,
                    "hysteria2 decoded UDP fragment"
                );
                match st.udp_sessions.get(&msg.session_id) {
                    Some(entry) => match entry.tx.try_send(msg) {
                        Ok(()) => {}
                        Err(TrySendError::Full(_)) => {
                            note_drop(&st.dropped_udp, "session queue full");
                        }
                        Err(TrySendError::Closed(_)) => note_drop(&st.dropped_udp, "session gone"),
                    },
                    // A datagram routed to a session already unregistered
                    // (or never known): per-datagram junk, counted.
                    None => note_drop(&st.dropped_udp, "unknown UDP session"),
                }
            }
            Err(e) => note_drop(&st.dropped_udp, format_args!("decode UDP message: {e}")),
        }
    }
    delivered
}

fn purge_udp_session(conn: &mut quiche::Connection, session_id: u32) {
    let prefix = session_id.to_be_bytes();
    conn.dgram_purge_outgoing(|frame| frame.starts_with(&prefix));
}

/// Release one UDP association through the single teardown path shared by
/// explicit unregister commands and close scanning. Either event may arrive
/// first (or, for a full mailbox, never arrive as a command), so each removes
/// both lookup tables before finishing the close barrier.
fn cleanup_udp_session(st: &mut State, conn: &mut quiche::Connection, session_id: u32) {
    let entry = st.udp_sessions.remove(&session_id);
    st.udp_lifecycle.unregister(session_id);
    purge_udp_session(conn, session_id);
    if let Some(entry) = entry {
        entry.close.mark_driver_done();
    }
}

fn purge_closed_udp_sessions(st: &mut State, conn: &mut quiche::Connection) {
    let closed = st
        .udp_sessions
        .iter()
        .filter_map(|(&id, entry)| entry.close.is_closed().then_some(id))
        .collect::<Vec<_>>();
    for session_id in closed {
        cleanup_udp_session(st, conn, session_id);
    }
}

fn send_udp(
    st: &mut State,
    conn: &mut quiche::Connection,
    session_id: u32,
    addr: &str,
    data: &[u8],
) {
    let max = conn.dgram_max_writable_len().unwrap_or(0);
    tracing::trace!(
        session_id,
        bytes = data.len(),
        max,
        "hysteria2 sending UDP packet"
    );
    let Ok(header) = proto::udp_header_len(addr) else {
        note_drop(&st.dropped_udp, "unencodable UDP address");
        return;
    };
    let payload_limit = max.saturating_sub(header);
    if payload_limit == 0 {
        // `dgram_max_writable_len` is the frame bound — packet cap minus
        // header/crypto overhead, clamped to the peer's DATAGRAM frame
        // size; `None` means the peer never advertised DATAGRAM at all.
        // Zero left means the hysteria2 address header alone meets the
        // bound. Queue depth is NOT read here: a full send queue fails
        // at `dgram_send` below, counted as `dgram_send: Done`.
        note_drop(
            &st.dropped_udp,
            "datagrams unnegotiated or header over limit",
        );
        return;
    }
    let packet_id = st.next_packet_id;
    st.next_packet_id = st.next_packet_id.wrapping_add(1);

    if data.len() <= payload_limit {
        send_one_udp(
            st,
            conn,
            &UdpMessage {
                session_id,
                packet_id,
                frag_id: 0,
                frag_count: 1,
                addr: addr.to_string(),
                data: data.to_vec(),
            },
        );
        return;
    }
    let frag_count = data.len().div_ceil(payload_limit);
    if frag_count > u8::MAX as usize {
        note_drop(&st.dropped_udp, "fragment count overflow");
        return;
    }
    for (i, chunk) in data.chunks(payload_limit).enumerate() {
        if !send_one_udp(
            st,
            conn,
            &UdpMessage {
                session_id,
                packet_id,
                frag_id: i as u8,
                frag_count: frag_count as u8,
                addr: addr.to_string(),
                data: chunk.to_vec(),
            },
        ) {
            // Later fragments meet the same queue state — the datagram
            // is already incomplete, so stop spending encode and count
            // passes on it.
            break;
        }
    }
}

/// Queue one encoded datagram; `false` means it was dropped and the
/// caller's fragment loop should give up on the datagram.
fn send_one_udp(st: &mut State, conn: &mut quiche::Connection, msg: &UdpMessage) -> bool {
    match proto::encode_udp_message(msg) {
        Ok(encoded) => {
            if let Err(e) = conn.dgram_send(&encoded) {
                note_drop(&st.dropped_udp, format_args!("dgram_send: {e}"));
                return false;
            }
        }
        Err(e) => {
            note_drop(&st.dropped_udp, format_args!("dgram encode: {e}"));
            return false;
        }
    }
    true
}

/// Returns `true` when a RESET_STREAM/STOP_SENDING was queued into quiche —
/// same flush rule as [`pump_writes`]. Read-direction `stream_shutdown` may
/// report `Ok` without queueing; that errs toward an early flush — the safe
/// direction.
fn cleanup_streams(st: &mut State, conn: &mut quiche::Connection) -> bool {
    let done: Vec<u64> = st
        .streams
        .iter()
        .filter(|(_, s)| {
            s.finished()
                || (s.read_tx.is_closed()
                    && (!s.shutdown.load(Ordering::Acquire) || s.out_fin_sent))
        })
        .map(|(&id, _)| id)
        .collect();
    let mut queued = false;
    for id in done {
        if let Some(s) = st.streams.remove(&id) {
            if !s.shutdown.load(Ordering::Acquire) || s.failure.is_some() {
                queued |= conn.stream_shutdown(id, quiche::Shutdown::Write, 0).is_ok();
            }
        }
        queued |= conn.stream_shutdown(id, quiche::Shutdown::Read, 0).is_ok();
    }
    queued
}

/// Drain quiche's send queue to the socket, applying obfs and port-hopping.
async fn flush_send(
    st: &mut State,
    conn: &mut quiche::Connection,
    out: &mut [u8],
) -> std::io::Result<()> {
    loop {
        purge_closed_udp_sessions(st, conn);
        let (write, info) = match conn.send(out) {
            Ok(v) => v,
            Err(quiche::Error::Done) => return Ok(()),
            Err(e) => return Err(std::io::Error::other(format!("quiche send: {e}"))),
        };
        let dest = match st.hop.as_mut() {
            Some(hop) => hop.outgoing(),
            None => info.to,
        };
        tracing::trace!(
            bytes = write,
            queued = conn.dgram_send_queue_len(),
            "hysteria2 transmitting QUIC packet"
        );
        let packet = &out[..write];
        let mut send_res = Ok(());
        match st.obfs.as_mut() {
            Some(obfs) => {
                let wire = obfs.encode(packet);
                for datagram in wire.datagrams() {
                    if let Err(e) = st.socket.send_to(datagram, dest).await {
                        send_res = Err(e);
                        break;
                    }
                }
            }
            None => {
                send_res = st.socket.send_to(packet, dest).await.map(|_| ());
            }
        }
        if let Err(e) = send_res {
            if crate::dialer::is_transient_udp_send_error(&e) {
                note_drop(&st.dropped_udp, format_args!("udp send: {e}"));
                continue;
            }
            return Err(e);
        }
    }
}

/// Drain the datagrams still queued on the socket after the select arm's
/// awaited read — at most [`RECV_BATCH`] per wakeup, undoing obfs and
/// port-hopping. Returns how many datagrams quiche accepted — obfs rejects
/// and packets `conn.recv` refuses owe no ACK, so they don't count toward
/// coalescing.
fn recv_batch(
    st: &mut State,
    conn: &mut quiche::Connection,
    buf: &mut [u8],
) -> std::io::Result<u32> {
    let mut received = 0;
    for _ in 0..RECV_BATCH {
        let Some((n, from)) = st.socket.try_recv_from(buf)? else {
            return Ok(received);
        };
        received += accept(st, conn, &mut buf[..n], from);
    }
    Ok(received)
}

/// Feed one received datagram to quiche, undoing obfs and port-hopping.
/// Returns 1 when quiche accepted it (counts toward ACK coalescing), 0 when
/// the datagram was rejected.
fn accept(st: &mut State, conn: &mut quiche::Connection, pkt: &mut [u8], from: SocketAddr) -> u32 {
    let from = st.hop.as_ref().map_or(from, |h| h.normalize_source(from));
    if from != st.peer {
        return 0;
    }
    let info = quiche::RecvInfo { from, to: st.local };
    let accepted = match st.obfs.as_mut() {
        Some(obfs) => match obfs.decode(pkt, from) {
            Some(mut dgram) => conn.recv(&mut dgram, info),
            None => return 0,
        },
        None => conn.recv(pkt, info),
    };
    match accepted {
        Ok(_) => 1,
        Err(e) => {
            tracing::debug!("hysteria2 could not receive QUIC packet: {e}");
            0
        }
    }
}

fn fail(ready_tx: &mut Option<oneshot::Sender<Result<bool>>>, _st: &mut State, err: Error) {
    if let Some(tx) = ready_tx.take() {
        let _ = tx.send(Err(err));
    }
}

#[cfg(test)]
#[path = "driver_tests.rs"]
mod tests;
