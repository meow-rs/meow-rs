//! Quiche connection driver for TUIC v5.
//!
//! One task owns the UDP socket and the `quiche::Connection`. It performs the
//! TUIC authentication handshake over a unidirectional QUIC stream, bridges
//! proxied TCP streams to `DuplexStream` handles, carries native UDP relay
//! packets in QUIC DATAGRAMs with fragment reassembly, and sends periodic
//! heartbeat datagrams.

use super::client::SessionTicket;
use super::proto::{self, Target};
use super::tcp::{
    DuplexStream, WRITER_ABORTED_DROP, WRITER_GRACEFUL_DROP, WRITER_OPEN, WRITE_BUFFER_BYTES,
};
use super::{tls, Config, Error, Result};
use bytes::Bytes;
use meow_common::atomic::{AtomicU, Uint};
use meow_transport::datagram::{try_poll_recv_once, SocketIo};
use parking_lot::Mutex as ParkingMutex;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::error::{TryRecvError, TrySendError};
use tokio::sync::{mpsc, oneshot, Notify, OwnedSemaphorePermit, Semaphore};

const CMD_CHANNEL_CAP: usize = 256;
const STREAM_READ_CHANNEL_CAP: usize = 16;
const UDP_SESSION_QUEUE: usize = 64;
const READ_CHUNK_BYTES: usize = 16 * 1024;
/// Largest valid TUIC `Packet` frame: fixed header (10) + max address
/// (domain 1 + len 1 + 255 + port 2 = 259) + max u16 payload.
const MAX_TUIC_PACKET_FRAME: usize = 10 + 259 + 65535;
const MAX_REASSEMBLY_PAYLOAD: usize = 65535;
const MAX_REASSEMBLY_ENTRIES: usize = 1024;
const MAX_REASSEMBLY_BYTES: usize = 4 * 1024 * 1024;
const MAX_UNI_QUEUE: usize = 512;
const MAX_NATIVE_PRE_AUTH_QUEUE: usize = 64;
const MAX_UNI_INCOMING_STREAMS: usize = 64;
const AUTH_STREAM_ID: u64 = 2;
const RECV_BATCH: usize = 128;
const CMD_BATCH: usize = 64;
const QUIESCE_GRACE: Duration = Duration::from_millis(500);
const TEARDOWN_FLUSH_TIMEOUT: Duration = Duration::from_millis(200);
/// Idle grace window before gracefully closing a TUIC QUIC connection carrying
/// zero active streams, UDP sessions, or pending commands. Below TUIC's 60 s
/// `MAX_IDLE_TIMEOUT_MS` so the peer immediately receives `CONNECTION_CLOSE`
/// while preserving a 30 s warm reuse window (and cached 0-RTT ticket).
pub(crate) const DEFAULT_IDLE_CLOSE_TIMEOUT: Duration = Duration::from_secs(30);
/// Bounded grace period for flushing queued bytes/FIN on a stream whose local
/// read and write handles have both been dropped after `poll_shutdown`.
pub(crate) const DEFAULT_ORPHAN_FIN_GRACE: Duration = Duration::from_secs(2);
const IDLE_TIMER_PARKED: Duration = Duration::from_secs(86400);
const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(10);
const REASSEMBLY_WRAP_DISTANCE: u64 = 1 << 15;
const INCOMING_UNI_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QuiesceTarget {
    Stream(u64),
    Session(u16),
}

impl QuiesceTarget {
    fn frame_matches(self, frame: &[u8]) -> bool {
        let Self::Session(session_id) = self else {
            return false;
        };
        matches!(
            frame_session(frame),
            Some((proto::CMD_PACKET | proto::CMD_DISSOCIATE, id)) if id == session_id
        )
    }
}

pub(crate) enum Cmd {
    OpenTcp {
        target: Target,
        reply: oneshot::Sender<Result<DuplexStream>>,
    },
    Write {
        id: u64,
        data: Bytes,
        permit: OwnedSemaphorePermit,
    },
    Shutdown {
        id: u64,
    },
    RegisterUdp {
        reply: oneshot::Sender<Result<UdpRegistration>>,
        close: UdpCloseState,
    },
    SendUdp {
        session_id: u16,
        target: Target,
        data: Vec<u8>,
        done: oneshot::Sender<Result<()>>,
    },
    UnregisterUdp {
        session_id: u16,
    },
    /// Barrier: reply once the receiver's queued frames have been handed to
    /// the transport (or reset after a short grace period).
    Quiesce {
        done: oneshot::Sender<()>,
        target: QuiesceTarget,
    },
}

pub(crate) enum ReadItem {
    Data(Vec<u8>),
    Eof,
    Err(std::io::ErrorKind),
}

pub(crate) struct InboundUdp {
    pub(crate) data: Vec<u8>,
    pub(crate) addr: SocketAddr,
}

#[derive(Clone, Default)]
pub(crate) struct UdpCloseState {
    closed: Arc<AtomicBool>,
}

impl UdpCloseState {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

pub(crate) struct UdpRegistration {
    session_id: u16,
    packets: Option<mpsc::Receiver<InboundUdp>>,
    close: Option<UdpCloseState>,
}

impl UdpRegistration {
    fn new(session_id: u16, packets: mpsc::Receiver<InboundUdp>, close: UdpCloseState) -> Self {
        Self {
            session_id,
            packets: Some(packets),
            close: Some(close),
        }
    }

    pub(crate) fn into_parts(mut self) -> (u16, mpsc::Receiver<InboundUdp>, UdpCloseState) {
        let packets = self.packets.take().expect("into_parts called once");
        let close = self.close.take().expect("into_parts called once");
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

pub(crate) struct ConnHandle {
    pub(crate) cmd_tx: mpsc::Sender<Cmd>,
    closed: Arc<AtomicBool>,
    idle_closed: Arc<AtomicBool>,
    pub(crate) early_data: Arc<AtomicBool>,
    _task: DriverTask,
}

#[cfg(test)]
pub(crate) fn test_handle() -> (ConnHandle, mpsc::Receiver<Cmd>) {
    let (cmd_tx, cmd_rx) = mpsc::channel(4);
    let closed = Arc::new(AtomicBool::new(false));
    let idle_closed = Arc::new(AtomicBool::new(false));
    let join = tokio::spawn(async { std::future::pending::<()>().await });
    (
        ConnHandle {
            cmd_tx,
            closed,
            idle_closed,
            early_data: Arc::new(AtomicBool::new(false)),
            _task: DriverTask { join },
        },
        cmd_rx,
    )
}

impl ConnHandle {
    pub(crate) fn is_active(&self) -> bool {
        !self.closed.load(Ordering::Acquire) && !self.cmd_tx.is_closed()
    }

    /// `true` when the driver exited cleanly because no streams, UDP sessions,
    /// or pending commands remained for the idle grace window.
    pub(crate) fn is_idle_closed(&self) -> bool {
        self.idle_closed.load(Ordering::Acquire)
    }
}

struct DriverTask {
    join: tokio::task::JoinHandle<()>,
}

impl Drop for DriverTask {
    fn drop(&mut self) {
        self.join.abort();
    }
}

struct WriteChunk {
    data: Bytes,
    offset: usize,
    _permit: Option<OwnedSemaphorePermit>,
}

struct StreamState {
    read_tx: mpsc::Sender<ReadItem>,
    out_buf: VecDeque<WriteChunk>,
    capacity: Arc<Semaphore>,
    connected: Option<oneshot::Sender<Result<()>>>,
    failure: Option<std::io::ErrorKind>,
    shutdown: Arc<AtomicBool>,
    writer_state: Arc<AtomicU8>,
    out_fin_sent: bool,
    read_stopped: bool,
    write_reset: bool,
    orphan_deadline: Option<tokio::time::Instant>,
    inbound_pending: VecDeque<Vec<u8>>,
    eof_pending: bool,
    eof_sent: bool,
    read_closed: bool,
}

impl StreamState {
    fn new(
        read_tx: mpsc::Sender<ReadItem>,
        first_frame: Vec<u8>,
        capacity: Arc<Semaphore>,
        connected: oneshot::Sender<Result<()>>,
        shutdown: Arc<AtomicBool>,
        writer_state: Arc<AtomicU8>,
    ) -> Self {
        Self {
            read_tx,
            out_buf: VecDeque::from([WriteChunk {
                data: Bytes::from(first_frame),
                offset: 0,
                _permit: None,
            }]),
            capacity,
            connected: Some(connected),
            failure: None,
            shutdown,
            writer_state,
            out_fin_sent: false,
            read_stopped: false,
            write_reset: false,
            orphan_deadline: None,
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

struct UdpSessionEntry {
    tx: mpsc::Sender<InboundUdp>,
    close: UdpCloseState,
}

struct FragmentState {
    total: u8,
    parts: Vec<Option<Vec<u8>>>,
    target: Option<Target>,
    received: usize,
    bytes: usize,
    seq: u64,
    created: Instant,
}

struct AuthState {
    stream_id: u64,
    frame: Vec<u8>,
    offset: usize,
}

struct WaitingQuiesce {
    target: QuiesceTarget,
    done: oneshot::Sender<()>,
    deadline: tokio::time::Instant,
}

/// One pending uni-stream command (`Packet` in `udp-relay-mode: quic`, or a
/// `Dissociate`). The stream id is allocated lazily on first actual send so
/// a blocked/failed command never skips an id (RFC 9000 §2.1).
struct PendingUni {
    stream_id: Option<u64>,
    data: Vec<u8>,
    offset: usize,
    done: Option<oneshot::Sender<Result<()>>>,
}

/// Native UDP datagram queued while 0-RTT is active before `Authenticate`
/// finishes, so pre-auth datagrams are neither dropped nor sent unauthenticated.
struct PendingNativeUdp {
    session_id: u16,
    packet_id: u16,
    target: Target,
    data: Vec<u8>,
    done: oneshot::Sender<Result<()>>,
}

/// One server-initiated unidirectional stream being reassembled
/// (`udp-relay-mode: quic`).
struct IncomingUni {
    data: Vec<u8>,
    created: Instant,
}

/// The driver's datagram transport: a raw bound UDP socket or an injected
/// connected front-association endpoint (`dialer-proxy`).
pub(crate) enum DriverSocket {
    Raw(UdpSocket),
    Io {
        io: Box<dyn SocketIo>,
        peer: SocketAddr,
    },
}

impl DriverSocket {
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

    fn try_recv_from(&mut self, buf: &mut [u8]) -> std::io::Result<Option<(usize, SocketAddr)>> {
        match self {
            Self::Raw(socket) => match socket.try_recv_from(buf) {
                Ok(v) => Ok(Some(v)),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
                Err(e) => Err(e),
            },
            Self::Io { io, peer } => {
                try_poll_recv_once(&mut **io, buf).map(|v| v.map(|n| (n, *peer)))
            }
        }
    }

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

struct State {
    socket: DriverSocket,
    local: SocketAddr,
    cmd_tx: mpsc::WeakSender<Cmd>,
    cmd_rx: mpsc::Receiver<Cmd>,
    read_notify: Arc<Notify>,
    streams: HashMap<u64, StreamState>,
    next_stream_id: u64,
    udp_sessions: HashMap<u16, UdpSessionEntry>,
    next_udp_session_id: u16,
    next_packet_id: u16,
    next_uni_stream_id: u64,
    reassembly: HashMap<(u16, u16), FragmentState>,
    reassembly_bytes: usize,
    reassembly_seq: u64,
    incoming_uni: HashMap<u64, IncomingUni>,
    pending_uni: VecDeque<PendingUni>,
    pending_native_udp: VecDeque<PendingNativeUdp>,
    pending_quiesce: VecDeque<WaitingQuiesce>,
    dropped_udp: u64,
    udp_relay_mode: super::config::UdpRelayMode,
    orphan_fin_grace: Duration,
    peer: SocketAddr,
    auth_done: bool,
    session_slot: Arc<ParkingMutex<Option<SessionTicket>>>,
    session_generation: Arc<AtomicU>,
    generation: Uint,
    zero_rtt: bool,
    published_session: Option<Vec<u8>>,
    saw_early_data: bool,
}

impl State {
    fn is_idle(&self) -> bool {
        self.streams.is_empty()
            && self.udp_sessions.is_empty()
            && self.pending_uni.is_empty()
            && self.pending_native_udp.is_empty()
            && self.pending_quiesce.is_empty()
    }
}

/// Spawn a driver for a freshly created (pre-handshake) connection.
/// `early_capable` means a cached session was installed; the driver returns
/// the handle as soon as 0-RTT is actually active (checked after the first
/// flight) or, for tickets that do not permit early data, once auth is sent.
#[allow(clippy::too_many_arguments, reason = "internal driver wiring")]
pub(crate) async fn spawn(
    cfg: &Config,
    socket: DriverSocket,
    local: SocketAddr,
    peer: SocketAddr,
    conn: quiche::Connection,
    session_slot: Arc<ParkingMutex<Option<SessionTicket>>>,
    session_generation: Arc<AtomicU>,
    generation: Uint,
    early_capable: bool,
    idle_timeout: Duration,
    orphan_fin_grace: Duration,
) -> Result<ConnHandle> {
    let (cmd_tx, cmd_rx) = mpsc::channel(CMD_CHANNEL_CAP);
    let read_notify = Arc::new(Notify::new());
    let closed = Arc::new(AtomicBool::new(false));
    let idle_closed = Arc::new(AtomicBool::new(false));
    let early_flag = Arc::new(AtomicBool::new(false));
    let state = State {
        socket,
        local,
        cmd_tx: cmd_tx.downgrade(),
        cmd_rx,
        read_notify,
        streams: HashMap::new(),
        next_stream_id: 0,
        udp_sessions: HashMap::new(),
        next_udp_session_id: 0,
        next_packet_id: 0,
        // Authenticate always owns client uni stream 2; Packet/Dissociate
        // streams start at 6 and are only emitted after auth is queued.
        next_uni_stream_id: AUTH_STREAM_ID + 4,
        reassembly: HashMap::new(),
        reassembly_bytes: 0,
        reassembly_seq: 0,
        incoming_uni: HashMap::new(),
        pending_uni: VecDeque::new(),
        pending_native_udp: VecDeque::new(),
        pending_quiesce: VecDeque::new(),
        dropped_udp: 0,
        udp_relay_mode: cfg.udp_relay_mode,
        orphan_fin_grace,
        peer: meow_common::canonical_socket_addr(peer),
        auth_done: false,
        session_slot,
        session_generation,
        generation,
        zero_rtt: cfg.zero_rtt,
        published_session: None,
        saw_early_data: false,
    };

    let (ready_tx, ready_rx) = oneshot::channel::<Result<()>>();
    let uuid = cfg.uuid;
    let password = cfg.password.clone();
    let heartbeat_interval = cfg.heartbeat_interval;
    let handshake_timeout = cfg.request_timeout.max(Duration::from_secs(10));
    let closed_task = Arc::clone(&closed);
    let idle_closed_task = Arc::clone(&idle_closed);
    let flag_task = Arc::clone(&early_flag);
    let task = DriverTask {
        join: tokio::spawn(async move {
            run(
                state,
                conn,
                uuid,
                password,
                heartbeat_interval,
                handshake_timeout,
                idle_timeout,
                early_capable,
                ready_tx,
                flag_task,
                Arc::clone(&closed_task),
                idle_closed_task,
            )
            .await;
            closed_task.store(true, Ordering::Release);
        }),
    };

    ready_rx
        .await
        .map_err(|_| Error::quic("TUIC connection driver exited before ready"))??;

    Ok(ConnHandle {
        cmd_tx,
        closed,
        idle_closed,
        early_data: early_flag,
        _task: task,
    })
}

#[allow(clippy::too_many_arguments, reason = "driver loop wiring")]
async fn run(
    mut st: State,
    mut conn: quiche::Connection,
    uuid: [u8; 16],
    password: String,
    heartbeat_interval: Duration,
    handshake_timeout: Duration,
    idle_timeout: Duration,
    early_capable: bool,
    ready_tx: oneshot::Sender<Result<()>>,
    early_flag: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    idle_closed: Arc<AtomicBool>,
) {
    let mut ready_tx = Some(ready_tx);
    let mut auth_done = false;
    let mut auth_started = false;
    let mut cmd_closed = false;
    let mut graceful_idle_close = false;
    let mut auth: Option<AuthState> = None;
    let mut buf = vec![0u8; 65535];
    let mut send_buf = vec![0u8; tls::MAX_SEND_UDP_PAYLOAD];
    let mut heartbeat = tokio::time::interval_at(
        tokio::time::Instant::now() + heartbeat_interval,
        heartbeat_interval,
    );
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tokio::pin!(heartbeat);
    let timer = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(timer);
    let handshake_timer = tokio::time::sleep(handshake_timeout);
    tokio::pin!(handshake_timer);
    let quiesce_timer = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(quiesce_timer);
    let mut quiesce_armed = None;
    let orphan_timer = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(orphan_timer);
    let mut orphan_armed = None;
    let mut armed = None;
    let idle_timer = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(idle_timer);
    let mut idle_deadline: Option<tokio::time::Instant> = None;

    if let Err(e) = flush_send(&mut st, &mut conn, &mut send_buf).await {
        fail(&mut ready_tx, &mut st, Error::Io(e));
        return;
    }
    // A cached ticket alone does not mean the server will accept 0-RTT: a
    // ticket issued with early data disabled only becomes usable after the
    // handshake completes, so return early only when quiche is genuinely in
    // early data (otherwise UDP sends before auth would be dropped).
    if early_capable && conn.is_in_early_data() {
        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(Ok(()));
        }
    }

    let mut exit = Error::Closed;
    loop {
        let deadline = conn.timeout_instant();
        if deadline != armed {
            if let Some(after) = conn.timeout() {
                timer.as_mut().reset(tokio::time::Instant::now() + after);
            }
            armed = deadline;
        }
        let quiesce_deadline = st.pending_quiesce.iter().map(|q| q.deadline).min();
        if quiesce_deadline != quiesce_armed {
            if let Some(deadline) = quiesce_deadline {
                quiesce_timer.as_mut().reset(deadline);
            }
            quiesce_armed = quiesce_deadline;
        }
        let orphan_deadline = st.streams.values().filter_map(|s| s.orphan_deadline).min();
        if orphan_deadline != orphan_armed {
            if let Some(deadline) = orphan_deadline {
                orphan_timer.as_mut().reset(deadline);
            }
            orphan_armed = orphan_deadline;
        }
        let is_idle = auth_done && !cmd_closed && st.is_idle();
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

        tokio::select! {
            r = st.socket.recv_from(&mut buf) => {
                match r {
                    Ok((n, from)) => {
                        accept_packet(&mut conn, &mut buf[..n], from, st.local, st.peer);
                        if auth_done {
                            let mut recv_error = None;
                            for _ in 1..RECV_BATCH {
                                match st.socket.try_recv_from(&mut buf) {
                                    Ok(Some((n, from))) => {
                                        accept_packet(
                                            &mut conn,
                                            &mut buf[..n],
                                            from,
                                            st.local,
                                            st.peer,
                                        );
                                    }
                                    Ok(None) => break,
                                    Err(e) if crate::dialer::is_transient_udp_recv_error(&e) => {
                                        tracing::debug!("tuic: ignoring transient UDP recv error: {e}");
                                        break;
                                    }
                                    Err(e) => {
                                        recv_error = Some(e);
                                        break;
                                    }
                                }
                            }
                            if let Some(e) = recv_error {
                                exit = Error::Io(e);
                                break;
                            }
                        }
                    }
                    Err(e) if crate::dialer::is_transient_udp_recv_error(&e) => {
                        tracing::debug!("tuic: ignoring transient UDP recv error: {e}");
                        continue;
                    }
                    Err(e) => {
                        exit = Error::Io(e);
                        break;
                    }
                }
            }
            cmd = st.cmd_rx.recv(), if !cmd_closed => {
                match cmd {
                    Some(cmd) => handle_cmd(&mut st, &mut conn, cmd),
                    None => {
                        cmd_closed = true;
                        let _ = conn.close(true, 0, b"done");
                    }
                }
            }
            () = &mut timer, if armed.is_some() => {
                armed = None;
                conn.on_timeout();
            }
            () = &mut handshake_timer, if !auth_done => {
                exit = Error::quic("TUIC handshake timeout");
                break;
            }
            () = &mut quiesce_timer, if quiesce_armed.is_some() => {
                quiesce_armed = None;
            }
            () = &mut orphan_timer, if orphan_armed.is_some() => {
                orphan_armed = None;
            }
            () = &mut idle_timer, if idle_deadline.is_some() => {
                // Drain any command that arrived concurrently with the idle
                // deadline so a warm connection is reused instead of forced
                // through a reconnect.
                if !cmd_closed {
                    loop {
                        match st.cmd_rx.try_recv() {
                            Ok(cmd) => handle_cmd(&mut st, &mut conn, cmd),
                            Err(TryRecvError::Empty) => break,
                            Err(TryRecvError::Disconnected) => {
                                cmd_closed = true;
                                let _ = conn.close(true, 0, b"done");
                                break;
                            }
                        }
                    }
                }
                cleanup_streams(&mut st, &mut conn);
                cleanup_udp_sessions(&mut st, &mut conn);
                if !cmd_closed && st.is_idle() {
                    graceful_idle_close = true;
                    idle_closed.store(true, Ordering::Release);
                    closed.store(true, Ordering::Release);
                    st.cmd_rx.close();
                    while st.cmd_rx.try_recv().is_ok() {}
                    break;
                }
                idle_deadline = None;
                idle_timer
                    .as_mut()
                    .reset(tokio::time::Instant::now() + IDLE_TIMER_PARKED);
            }
            _ = st.read_notify.notified() => {}
            _ = heartbeat.tick(), if auth_done && !is_idle => {
                if let Err(e) = conn.dgram_send(&proto::heartbeat_frame()) {
                    tracing::debug!("tuic: heartbeat datagram dropped: {e}");
                }
            }
        }

        // Opportunistically drain queued commands regardless of which `select!`
        // arm won so an incoming QUIC ACK wakeup immediately feeds waiting
        // `Cmd::Write` slabs into the newly opened congestion/flow window.
        if !cmd_closed {
            for _ in 0..CMD_BATCH {
                match st.cmd_rx.try_recv() {
                    Ok(cmd) => handle_cmd(&mut st, &mut conn, cmd),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        cmd_closed = true;
                        let _ = conn.close(true, 0, b"done");
                        break;
                    }
                }
            }
        }

        // Publish a resumed TLS session ticket only when 0-RTT is requested
        // and this connection's ticket actually changed. `conn.session()`
        // returns Some on every iteration once a ticket arrives; comparing
        // against the per-driver copy keeps the hot loop lock-free otherwise.
        // A driver from a pre-reset generation must not repopulate the cache.
        if st.zero_rtt && st.session_generation.load(Ordering::SeqCst) == st.generation {
            if let Some(session) = conn.session() {
                if st.published_session.as_deref() != Some(session) {
                    let changed = session.to_vec();
                    let mut slot = st.session_slot.lock();
                    if st.session_generation.load(Ordering::SeqCst) == st.generation {
                        *slot = Some(SessionTicket {
                            peer: st.peer,
                            bytes: changed.clone(),
                        });
                        st.published_session = Some(changed);
                    }
                }
            }
        }

        if conn.is_in_early_data() && !auth_done {
            st.saw_early_data = true;
        }
        // BoringSSL's TLS exporter is unavailable during 0-RTT (the
        // exporter secret is derived only at handshake completion), so the
        // Authenticate frame is sent once the connection is established;
        // streams queued during early data are buffered by the server until
        // it authenticates.
        if conn.is_established() && !auth_started {
            match super::tls::export_auth_token(&mut conn, &uuid, password.as_bytes()) {
                Ok(token) => {
                    let frame = proto::authenticate_frame(&uuid, &token);
                    auth = Some(AuthState {
                        stream_id: AUTH_STREAM_ID,
                        frame,
                        offset: 0,
                    });
                    auth_started = true;
                }
                Err(e) => {
                    exit = e;
                    break;
                }
            }
        }
        if let Some(auth_state) = auth.as_mut() {
            let mut auth_error = None;
            while auth_state.offset < auth_state.frame.len() {
                match conn.stream_send(
                    auth_state.stream_id,
                    &auth_state.frame[auth_state.offset..],
                    false,
                ) {
                    Ok(0) | Err(quiche::Error::Done | quiche::Error::StreamLimit) => break,
                    Ok(n) => auth_state.offset += n,
                    Err(e) => {
                        auth_error = Some(Error::quic(format!("auth stream send: {e}")));
                        break;
                    }
                }
            }
            if auth_error.is_none() && auth_state.offset == auth_state.frame.len() {
                match conn.stream_send(auth_state.stream_id, &[], true) {
                    Ok(_) => {
                        auth_done = true;
                        st.auth_done = true;
                        auth = None;
                        let reason = conn.early_data_reason();
                        let accepted = reason == 2; // ssl_early_data_accepted
                        early_flag.store(accepted, Ordering::Release);
                        tracing::debug!(
                            reason,
                            saw_early_data = st.saw_early_data,
                            accepted,
                            "tuic: TLS handshake established for authentication"
                        );
                        if !st.pending_native_udp.is_empty() {
                            // Flush the packet carrying `Authenticate` before
                            // handing queued DATAGRAMs to quiche, because quiche
                            // prioritizes DATAGRAM frames ahead of STREAM frames.
                            if let Err(e) = flush_send(&mut st, &mut conn, &mut send_buf).await {
                                exit = Error::Io(e);
                                break;
                            }
                        }
                        while let Some(pending) = st.pending_native_udp.pop_front() {
                            send_native_udp(
                                &mut st,
                                &mut conn,
                                pending.session_id,
                                pending.packet_id,
                                &pending.target,
                                &pending.data,
                                pending.done,
                            );
                        }
                        if let Some(tx) = ready_tx.take() {
                            let _ = tx.send(Ok(()));
                        }
                    }
                    Err(quiche::Error::Done | quiche::Error::StreamLimit) => {}
                    Err(e) => {
                        auth_error = Some(Error::quic(format!("auth stream finish: {e}")));
                    }
                }
            }
            if let Some(e) = auth_error {
                exit = e;
                break;
            }
        }

        // Expire stale partial state before admitting new frames, so a
        // table at its cap does not reject the first packet after its TTL.
        purge_reassembly(&mut st);
        purge_incoming_uni(&mut st, &mut conn);
        if auth_done {
            pump_reads(&mut st, &mut conn, &mut buf);
            pump_datagrams(&mut st, &mut conn, &mut buf);
        }
        // Cleanup runs before the write pumps so a dissociate enqueued here
        // (from a close flag set outside the command channel) is flushed in
        // this same iteration, ahead of any `Quiesce` reply. Run stream
        // cleanup again after `pump_writes` so a stream that just sent its
        // final FIN is evicted immediately before `is_idle` is checked next.
        cleanup_streams(&mut st, &mut conn);
        cleanup_udp_sessions(&mut st, &mut conn);
        let _ = pump_writes(&mut st, &mut conn);
        cleanup_streams(&mut st, &mut conn);
        if auth_done {
            pump_uni_writes(&mut st, &mut conn);
        }

        if let Err(e) = flush_send(&mut st, &mut conn, &mut send_buf).await {
            exit = Error::Io(e);
            break;
        }
        drain_quiesce(&mut st, &mut conn, &mut send_buf).await;
        if conn.is_closed() || conn.is_draining() {
            if let Some(err) = conn.peer_error() {
                exit = Error::quic(format!("peer closed connection: {}", close_error(err)));
            } else if conn.is_timed_out() {
                if auth_done && st.is_idle() {
                    idle_closed.store(true, Ordering::Release);
                }
                exit = Error::quic("TUIC connection idle timeout");
            } else if let Some(err) = conn.local_error() {
                exit = Error::quic(format!("local close: {}", close_error(err)));
            }
            break;
        }
    }

    closed.store(true, Ordering::Release);
    st.cmd_rx.close();
    if !auth_done && st.zero_rtt {
        let mut slot = st.session_slot.lock();
        if st.session_generation.load(Ordering::SeqCst) == st.generation {
            *slot = None;
        }
    }
    let io_exit = matches!(exit, Error::Io(_));
    fail(&mut ready_tx, &mut st, exit);
    st.streams.clear();
    for (_, entry) in st.udp_sessions.drain() {
        entry.close.close();
    }
    for pending in st.pending_native_udp.drain(..) {
        let _ = pending.done.send(Err(Error::Closed));
    }
    st.pending_uni.clear();
    st.reassembly.clear();
    st.reassembly_bytes = 0;
    st.incoming_uni.clear();
    for waiting in st.pending_quiesce.drain(..) {
        let _ = waiting.done.send(());
    }
    if !io_exit {
        let reason: &[u8] = if graceful_idle_close {
            tracing::debug!("tuic: closing idle QUIC connection");
            b"idle"
        } else {
            b"tuic closed"
        };
        let _ = conn.close(true, 0, reason);
        let _ = tokio::time::timeout(
            TEARDOWN_FLUSH_TIMEOUT,
            flush_send(&mut st, &mut conn, &mut send_buf),
        )
        .await;
    }
}

fn close_error(err: &quiche::ConnectionError) -> String {
    let kind = if err.is_app { "app" } else { "transport" };
    let reason = String::from_utf8_lossy(&err.reason);
    format!("{kind} code={} reason={reason:?}", err.error_code)
}

fn fail(ready_tx: &mut Option<oneshot::Sender<Result<()>>>, st: &mut State, error: Error) {
    if let Some(tx) = ready_tx.take() {
        let _ = tx.send(Err(error));
    }
    for s in st.streams.values_mut() {
        s.fail(std::io::ErrorKind::ConnectionReset, Error::Closed);
        let _ = flush_pending(s);
    }
}

fn accept_packet(
    conn: &mut quiche::Connection,
    data: &mut [u8],
    from: SocketAddr,
    local: SocketAddr,
    expected_peer: SocketAddr,
) {
    if meow_common::canonical_socket_addr(from) != expected_peer {
        tracing::debug!(%from, %expected_peer, "tuic: ignoring UDP datagram from unexpected peer");
        return;
    }
    let info = quiche::RecvInfo { from, to: local };
    match conn.recv(data, info) {
        Ok(_) | Err(quiche::Error::Done) => {}
        Err(e) => tracing::debug!("tuic: quiche recv failed: {e}"),
    }
}

fn send_native_udp(
    st: &mut State,
    conn: &mut quiche::Connection,
    session_id: u16,
    packet_id: u16,
    target: &Target,
    data: &[u8],
    done: oneshot::Sender<Result<()>>,
) {
    let Some(mtu) = conn.dgram_max_writable_len().filter(|n| *n > 0) else {
        if conn.is_established() {
            let _ = done.send(Err(Error::NotSupported(
                "TUIC peer did not negotiate QUIC DATAGRAM".into(),
            )));
        } else {
            note_udp_drop(st, "DATAGRAM not writable before handshake");
            let _ = done.send(Ok(()));
        }
        return;
    };
    let packets = match proto::encode_packets(session_id, packet_id, target, data, mtu) {
        Ok(packets) => packets,
        Err(e) => {
            note_udp_drop(st, format_args!("encode: {e}"));
            let _ = done.send(Err(e));
            return;
        }
    };
    for packet in &packets {
        if let Err(e) = conn.dgram_send(packet) {
            note_udp_drop(st, format_args!("dgram_send: {e}"));
            break;
        }
    }
    // A native UDP datagram is unreliable by protocol design:
    // transient queue exhaustion drops this datagram, never the
    // whole NAT association.
    let _ = done.send(Ok(()));
}

fn handle_cmd(st: &mut State, conn: &mut quiche::Connection, cmd: Cmd) {
    match cmd {
        Cmd::OpenTcp { target, reply } => {
            let frame = match proto::connect_frame(&target) {
                Ok(frame) => frame,
                Err(e) => {
                    let _ = reply.send(Err(e));
                    return;
                }
            };
            let Some(cmd_tx) = st.cmd_tx.upgrade() else {
                let _ = reply.send(Err(Error::Closed));
                return;
            };
            let id = st.next_stream_id;
            st.next_stream_id += 4;
            let (read_tx, read_rx) = mpsc::channel(STREAM_READ_CHANNEL_CAP);
            let (connected_tx, connected_rx) = oneshot::channel();
            let capacity = Arc::new(Semaphore::new(WRITE_BUFFER_BYTES as usize));
            let shutdown = Arc::new(AtomicBool::new(false));
            let writer_state = Arc::new(AtomicU8::new(WRITER_OPEN));
            st.streams.insert(
                id,
                StreamState::new(
                    read_tx,
                    frame,
                    Arc::clone(&capacity),
                    connected_tx,
                    Arc::clone(&shutdown),
                    Arc::clone(&writer_state),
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
                writer_state,
            );
            let _ = reply.send(Ok(stream));
        }
        Cmd::Write { id, data, permit } => {
            if let Some(s) = st.streams.get_mut(&id) {
                if s.failure.is_none() && !s.out_fin_sent {
                    s.out_buf.push_back(WriteChunk {
                        data,
                        offset: 0,
                        _permit: Some(permit),
                    });
                }
            }
        }
        Cmd::Shutdown { id } => {
            if let Some(s) = st.streams.get_mut(&id) {
                s.shutdown.store(true, Ordering::Release);
            }
        }
        Cmd::RegisterUdp { reply, close } => {
            let mut id = st.next_udp_session_id;
            for _ in 0..=u16::MAX {
                if !st.udp_sessions.contains_key(&id) {
                    st.next_udp_session_id = id.wrapping_add(1);
                    let (tx, rx) = mpsc::channel(UDP_SESSION_QUEUE);
                    st.udp_sessions.insert(
                        id,
                        UdpSessionEntry {
                            tx,
                            close: close.clone(),
                        },
                    );
                    if let Err(response) = reply.send(Ok(UdpRegistration::new(id, rx, close))) {
                        drop(response);
                        st.udp_sessions.remove(&id);
                    }
                    return;
                }
                id = id.wrapping_add(1);
            }
            let _ = reply.send(Err(Error::quic("TUIC UDP session id space exhausted")));
        }
        Cmd::SendUdp {
            session_id,
            target,
            data,
            done,
        } => {
            let closed = match st.udp_sessions.get(&session_id) {
                Some(entry) => entry.close.is_closed(),
                None => {
                    let _ = done.send(Err(Error::Closed));
                    return;
                }
            };
            if closed {
                let _ = done.send(Err(Error::Closed));
                return;
            }
            let packet_id = st.next_packet_id;
            st.next_packet_id = st.next_packet_id.wrapping_add(1);
            match st.udp_relay_mode {
                super::config::UdpRelayMode::Native => {
                    if let Target::Domain(host, _) = &target {
                        if host.len() > usize::from(u8::MAX) {
                            let _ = done
                                .send(Err(Error::Protocol("TUIC domain exceeds 255 bytes".into())));
                            return;
                        }
                    }
                    if data.len() > MAX_REASSEMBLY_PAYLOAD {
                        let _ = done.send(Err(Error::Io(
                            meow_common::per_packet_payload_budget_error(
                                "tuic udp: payload too large",
                            ),
                        )));
                        return;
                    }
                    if !st.auth_done {
                        if st.pending_native_udp.len() >= MAX_NATIVE_PRE_AUTH_QUEUE {
                            note_udp_drop(st, "pre-auth native UDP queue full");
                            let _ = done.send(Ok(()));
                            return;
                        }
                        st.pending_native_udp.push_back(PendingNativeUdp {
                            session_id,
                            packet_id,
                            target,
                            data,
                            done,
                        });
                        return;
                    }
                    send_native_udp(st, conn, session_id, packet_id, &target, &data, done);
                }
                super::config::UdpRelayMode::Quic => {
                    if st.pending_uni.len() >= MAX_UNI_QUEUE {
                        note_udp_drop(st, "uni stream queue full");
                        let _ = done.send(Ok(()));
                        return;
                    }
                    let packet =
                        match proto::encode_packet_single(session_id, packet_id, &target, &data) {
                            Ok(packet) => packet,
                            Err(e) => {
                                let _ = done.send(Err(e));
                                return;
                            }
                        };
                    st.pending_uni.push_back(PendingUni {
                        stream_id: None,
                        data: packet,
                        offset: 0,
                        done: Some(done),
                    });
                }
                super::config::UdpRelayMode::UdpOverStream => {
                    let _ = done.send(Err(Error::NotSupported(
                        "udp-over-stream is carried by a TUIC Connect stream, not Packet".into(),
                    )));
                }
            }
        }
        Cmd::UnregisterUdp { session_id } => {
            teardown_udp_session(st, conn, session_id);
        }
        Cmd::Quiesce { done, target } => {
            st.pending_quiesce.push_back(WaitingQuiesce {
                target,
                done,
                deadline: tokio::time::Instant::now() + QUIESCE_GRACE,
            });
        }
    }
}

/// One teardown path for a UDP association: drop its fragments, purge any
/// queued native Packet datagrams for it, and enqueue its `Dissociate` (the
/// stream id is allocated lazily at send time).
fn teardown_udp_session(st: &mut State, conn: &mut quiche::Connection, session_id: u16) -> bool {
    let removed = st.udp_sessions.remove(&session_id);
    if let Some(entry) = &removed {
        entry.close.close();
    }
    let existed = removed.is_some();
    let mut removed_bytes = 0usize;
    st.reassembly.retain(|(session, _), state| {
        let drop = *session == session_id;
        if drop {
            removed_bytes += state.bytes;
        }
        !drop
    });
    st.reassembly_bytes = st.reassembly_bytes.saturating_sub(removed_bytes);
    conn.dgram_purge_outgoing(|datagram| is_packet_for_session(datagram, session_id));
    let mut kept_native = VecDeque::with_capacity(st.pending_native_udp.len());
    for pending in st.pending_native_udp.drain(..) {
        if pending.session_id == session_id {
            let _ = pending.done.send(Err(Error::Closed));
        } else {
            kept_native.push_back(pending);
        }
    }
    st.pending_native_udp = kept_native;
    // Drop queued uni-stream packets for the closing session (their `done`
    // senders resolve as Closed) so the dissociate below is not sent ahead
    // of stale data; reset any stream that already had bytes sent.
    for id in drop_pending_for_session(&mut st.pending_uni, session_id) {
        let _ = conn.stream_shutdown(id, quiche::Shutdown::Write, 0);
    }
    if existed {
        enqueue_dissociate(st, session_id);
    }
    existed
}

/// Command and session id of a framed Packet/Dissociate-style command.
fn frame_session(frame: &[u8]) -> Option<(u8, u16)> {
    (frame.len() >= 4 && frame[0] == proto::VERSION)
        .then(|| (frame[1], u16::from_be_bytes([frame[2], frame[3]])))
}

/// Whether a framed command is a `Packet` carrying `session_id`.
fn is_packet_for_session(frame: &[u8], session_id: u16) -> bool {
    matches!(frame_session(frame), Some((proto::CMD_PACKET, id)) if id == session_id)
}

/// Remove queued `Packet` frames for `session_id`, returning the ids of any
/// uni streams that already had bytes handed to quiche so the caller can
/// reset them instead of leaking a truncated stream.
fn drop_pending_for_session(pending: &mut VecDeque<PendingUni>, session_id: u16) -> Vec<u64> {
    let mut opened = Vec::new();
    pending.retain(|entry| {
        let drop = is_packet_for_session(&entry.data, session_id);
        if drop {
            if let Some(id) = entry.stream_id {
                opened.push(id);
            }
        }
        !drop
    });
    opened
}

fn queue_dissociate(pending: &mut VecDeque<PendingUni>, session_id: u16) -> bool {
    pending.retain(|entry| {
        !(entry.stream_id.is_none()
            && frame_session(&entry.data) == Some((proto::CMD_DISSOCIATE, session_id)))
    });
    if pending.len() >= MAX_UNI_QUEUE {
        return false;
    }
    let insert_at = pending
        .iter()
        .take_while(|entry| entry.stream_id.is_some())
        .count();
    pending.insert(
        insert_at,
        PendingUni {
            stream_id: None,
            data: proto::dissociate_frame(session_id).to_vec(),
            offset: 0,
            done: None,
        },
    );
    true
}

fn enqueue_dissociate(st: &mut State, session_id: u16) {
    if !queue_dissociate(&mut st.pending_uni, session_id) {
        note_udp_drop(st, "uni stream queue full; dissociate dropped");
    }
}

fn cleanup_udp_sessions(st: &mut State, conn: &mut quiche::Connection) {
    let dead: Vec<u16> = st
        .udp_sessions
        .iter()
        .filter(|(_, entry)| entry.close.is_closed() || entry.tx.is_closed())
        .map(|(id, _)| *id)
        .collect();
    for id in dead {
        teardown_udp_session(st, conn, id);
    }
}

fn note_udp_drop(st: &mut State, reason: impl std::fmt::Display) {
    st.dropped_udp = st.dropped_udp.wrapping_add(1);
    if st.dropped_udp.is_power_of_two() {
        tracing::debug!(
            dropped = st.dropped_udp,
            "tuic udp: datagram dropped ({reason})"
        );
    }
}

fn pump_writes(st: &mut State, conn: &mut quiche::Connection) -> bool {
    let mut queued = false;
    for (&id, s) in &mut st.streams {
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
                    tracing::debug!("tuic: stream {id} send failed: {e}");
                    s.fail(
                        std::io::ErrorKind::BrokenPipe,
                        Error::quic(format!("stream send: {e}")),
                    );
                    s.read_stopped = true;
                    s.write_reset = true;
                    queued |= conn.stream_shutdown(id, quiche::Shutdown::Read, 0).is_ok();
                    queued |= conn.stream_shutdown(id, quiche::Shutdown::Write, 0).is_ok();
                    break;
                }
            }
        }
        if s.out_buf.is_empty() && s.failure.is_none() {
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
                    Error::quic(format!("stream finish: {e}")),
                ),
            }
        }
        let _ = flush_pending(s);
    }
    queued
}

fn pump_uni_writes(st: &mut State, conn: &mut quiche::Connection) -> bool {
    let mut queued = false;
    while let Some(mut pending) = st.pending_uni.pop_front() {
        let mut failed: Option<Error> = None;
        let mut fin_sent = false;
        while pending.offset < pending.data.len() {
            let Some(stream_id) = pending.stream_id else {
                let id = st.next_uni_stream_id;
                match conn.stream_send(id, &pending.data[pending.offset..], false) {
                    Ok(0) | Err(quiche::Error::Done | quiche::Error::StreamLimit) => break,
                    Ok(n) => {
                        pending.stream_id = Some(id);
                        st.next_uni_stream_id = id.wrapping_add(4);
                        pending.offset += n;
                        queued = true;
                    }
                    Err(e) => {
                        failed = Some(Error::quic(format!("TUIC stream send: {e}")));
                        break;
                    }
                }
                continue;
            };
            match conn.stream_send(stream_id, &pending.data[pending.offset..], false) {
                Ok(0) | Err(quiche::Error::Done | quiche::Error::StreamLimit) => break,
                Ok(n) => {
                    pending.offset += n;
                    queued = true;
                }
                Err(e) => {
                    failed = Some(Error::quic(format!("TUIC stream send: {e}")));
                    break;
                }
            }
        }
        if failed.is_none() && pending.offset == pending.data.len() {
            let stream_id = match pending.stream_id {
                Some(id) => id,
                None => {
                    // Empty command frame: allocate on the first FIN attempt.
                    let id = st.next_uni_stream_id;
                    pending.stream_id = Some(id);
                    st.next_uni_stream_id = id.wrapping_add(4);
                    id
                }
            };
            match conn.stream_send(stream_id, &[], true) {
                Ok(_) => {
                    queued = true;
                    fin_sent = true;
                }
                Err(quiche::Error::Done | quiche::Error::StreamLimit) => {}
                Err(e) => failed = Some(Error::quic(format!("TUIC stream finish: {e}"))),
            }
        }
        if let Some(error) = failed {
            if let Some(id) = pending.stream_id {
                let _ = conn.stream_shutdown(id, quiche::Shutdown::Write, 0);
            }
            if let Some(done) = pending.done.take() {
                let _ = done.send(Err(error));
            }
            continue;
        }
        if !fin_sent {
            // Flow-control / stream-limit blocked: retain the head and retry
            // after the next socket wakeup.
            st.pending_uni.push_front(pending);
            break;
        }
        if let Some(done) = pending.done.take() {
            let _ = done.send(Ok(()));
        }
    }
    queued
}

/// Complete queued `Quiesce` barriers once their queues drained; entries
/// blocked past the grace period are reset and dropped so a flow-control
/// stall cannot leave a closing caller parked forever.
async fn drain_quiesce(st: &mut State, conn: &mut quiche::Connection, send_buf: &mut [u8]) {
    let mut remaining = VecDeque::new();
    let mut ready = Vec::new();
    let mut forced = Vec::new();
    let mut reset_any = false;
    for waiting in st.pending_quiesce.drain(..) {
        let drained = match waiting.target {
            QuiesceTarget::Stream(id) => match st.streams.get(&id) {
                None => true,
                Some(stream) => {
                    stream.out_buf.is_empty() && (stream.out_fin_sent || stream.failure.is_some())
                }
            },
            QuiesceTarget::Session(_) => !st
                .pending_uni
                .iter()
                .any(|entry| waiting.target.frame_matches(&entry.data)),
        };
        if drained {
            ready.push(waiting.done);
            continue;
        }
        if tokio::time::Instant::now() < waiting.deadline {
            remaining.push_back(waiting);
            continue;
        }
        match waiting.target {
            QuiesceTarget::Stream(id) => {
                if st.streams.remove(&id).is_some() {
                    reset_any |= conn.stream_shutdown(id, quiche::Shutdown::Write, 0).is_ok();
                    reset_any |= conn.stream_shutdown(id, quiche::Shutdown::Read, 0).is_ok();
                }
            }
            QuiesceTarget::Session(_) => {
                let mut kept = VecDeque::with_capacity(st.pending_uni.len());
                while let Some(entry) = st.pending_uni.pop_front() {
                    if waiting.target.frame_matches(&entry.data) {
                        if let Some(id) = entry.stream_id {
                            reset_any |=
                                conn.stream_shutdown(id, quiche::Shutdown::Write, 0).is_ok();
                        }
                    } else {
                        kept.push_back(entry);
                    }
                }
                st.pending_uni = kept;
            }
        }
        forced.push(waiting.done);
    }
    st.pending_quiesce = remaining;
    for done in ready {
        let _ = done.send(());
    }
    if reset_any {
        let _ = flush_send(st, conn, send_buf).await;
    }
    for done in forced {
        let _ = done.send(());
    }
}

/// TUIC `Heartbeat` command frames (`[VERSION, CMD_HEARTBEAT]`) are keepalive
/// pings, not `Packet` frames; a server sends them periodically, so ignore
/// them instead of logging a decode error.
fn is_heartbeat(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == proto::VERSION && bytes[1] == proto::CMD_HEARTBEAT
}

fn handle_stream_packet(st: &mut State, bytes: &[u8]) {
    if is_heartbeat(bytes) {
        return;
    }
    match proto::decode_packet(bytes) {
        Ok(fragment) => deliver_fragment(st, &fragment),
        Err(e) => tracing::debug!("tuic: invalid UDP stream packet: {e}"),
    }
}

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
                            s.inbound_pending.push_back(buf[..n].to_vec());
                        }
                        if fin {
                            s.eof_pending = true;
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
                            Error::quic(format!("stream receive: {e}")),
                        );
                        let _ = flush_pending(s);
                        break;
                    }
                }
            }
        } else if st.udp_relay_mode != super::config::UdpRelayMode::UdpOverStream
            && (id & 0x3) == 0x3
        {
            if !st.incoming_uni.contains_key(&id)
                && st.incoming_uni.len() >= MAX_UNI_INCOMING_STREAMS
            {
                let _ = conn.stream_shutdown(id, quiche::Shutdown::Read, 0);
                continue;
            }
            let entry = st.incoming_uni.entry(id).or_insert_with(|| IncomingUni {
                data: Vec::new(),
                created: Instant::now(),
            });
            let mut fin = false;
            let mut failed = false;
            loop {
                match conn.stream_recv(id, buf) {
                    Ok((n, stream_fin)) => {
                        delivered |= n > 0 || stream_fin;
                        if n > 0 {
                            if entry.data.len().saturating_add(n) > MAX_TUIC_PACKET_FRAME {
                                failed = true;
                                break;
                            }
                            entry.data.extend_from_slice(&buf[..n]);
                        }
                        if stream_fin {
                            fin = true;
                            break;
                        }
                        if n == 0 {
                            break;
                        }
                    }
                    Err(quiche::Error::Done) => break,
                    Err(e) => {
                        tracing::debug!("tuic: UDP uni stream {id} read failed: {e}");
                        failed = true;
                        break;
                    }
                }
            }
            if failed {
                st.incoming_uni.remove(&id);
                let _ = conn.stream_shutdown(id, quiche::Shutdown::Read, 0);
            } else if fin {
                if let Some(entry) = st.incoming_uni.remove(&id) {
                    handle_stream_packet(st, &entry.data);
                }
            }
        } else {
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

fn flush_pending(s: &mut StreamState) -> bool {
    while let Some(item) = s.inbound_pending.pop_front() {
        match s.read_tx.try_send(ReadItem::Data(item)) {
            Ok(()) => {}
            Err(TrySendError::Full(ReadItem::Data(item))) => {
                s.inbound_pending.push_front(item);
                return false;
            }
            Err(TrySendError::Full(_)) => unreachable!("only Data is queued here"),
            Err(TrySendError::Closed(_)) => {
                s.inbound_pending.clear();
                s.read_closed = true;
                return true;
            }
        }
    }
    if s.eof_pending && !s.eof_sent && !s.read_closed {
        let terminal = match s.failure {
            Some(kind) => ReadItem::Err(kind),
            None => ReadItem::Eof,
        };
        match s.read_tx.try_send(terminal) {
            Ok(()) => s.eof_sent = true,
            Err(TrySendError::Full(_)) => return false,
            Err(TrySendError::Closed(_)) => s.read_closed = true,
        }
    }
    true
}

fn cleanup_streams(st: &mut State, conn: &mut quiche::Connection) -> bool {
    let now = tokio::time::Instant::now();
    let grace = st.orphan_fin_grace;
    let mut queued = false;
    st.streams.retain(|&id, s| {
        if s.read_tx.is_closed() && !s.read_stopped {
            s.inbound_pending.clear();
            s.read_closed = true;
            s.read_stopped = true;
            if !s.eof_pending && !s.eof_sent {
                queued |= conn.stream_shutdown(id, quiche::Shutdown::Read, 0).is_ok();
            }
        }
        match s.writer_state.load(Ordering::Acquire) {
            WRITER_ABORTED_DROP => {
                if !s.out_fin_sent && !s.write_reset {
                    s.capacity.close();
                    s.out_buf.clear();
                    s.out_fin_sent = true;
                    s.write_reset = true;
                    queued |= conn.stream_shutdown(id, quiche::Shutdown::Write, 0).is_ok();
                }
            }
            WRITER_GRACEFUL_DROP if s.read_closed && !s.out_fin_sent => {
                let deadline = *s.orphan_deadline.get_or_insert_with(|| now + grace);
                if now >= deadline {
                    s.capacity.close();
                    s.out_buf.clear();
                    s.out_fin_sent = true;
                    if !s.write_reset {
                        s.write_reset = true;
                        queued |= conn.stream_shutdown(id, quiche::Shutdown::Write, 0).is_ok();
                    }
                }
            }
            _ => {}
        }
        if s.finished() {
            if s.failure.is_some() && !s.write_reset {
                s.write_reset = true;
                queued |= conn.stream_shutdown(id, quiche::Shutdown::Write, 0).is_ok();
            }
            if !s.eof_pending && !s.eof_sent && !s.read_stopped {
                s.read_stopped = true;
                queued |= conn.stream_shutdown(id, quiche::Shutdown::Read, 0).is_ok();
            }
            false
        } else {
            true
        }
    });
    queued
}

fn pump_datagrams(st: &mut State, conn: &mut quiche::Connection, buf: &mut [u8]) {
    while let Ok(n) = conn.dgram_recv(buf) {
        if is_heartbeat(&buf[..n]) {
            continue;
        }
        match proto::decode_packet(&buf[..n]) {
            Ok(fragment) => deliver_fragment(st, &fragment),
            Err(e) => tracing::debug!("tuic: invalid UDP datagram: {e}"),
        }
    }
}

/// Map an inbound `Packet` address to a `SocketAddr`. Domain-form sources
/// (sing-box connected UDP replies echo the destination domain) degrade to
/// `0.0.0.0:<port>` exactly like `uot::read_uot_addr`, instead of dropping
/// the datagram.
fn reply_source(target: Target) -> SocketAddr {
    match target {
        Target::Ip(addr) => addr,
        Target::Domain(host, port) => match host.parse::<IpAddr>() {
            Ok(ip) => SocketAddr::new(ip, port),
            Err(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
        },
    }
}

/// Apply one decoded `Packet` fragment to the reassembly table. Any fragment
/// may arrive first (QUIC DATAGRAMs are unordered); fragment 0 supplies the
/// address. Returns the complete `(target, payload)` once all fragments are
/// present and the first fragment's target has been seen.
///
/// `used_bytes` is the connection-wide accounted payload; a hard byte budget
/// bounds a peer's ability to pin memory with incomplete fragments. Any
/// conflicting fragment (`frag_total` mismatch, conflicting stored bytes or
/// target) or an incomplete entry from a prior 16-bit `packet_id` wrap cycle
/// (`seq.wrapping_sub(existing.seq) >= REASSEMBLY_WRAP_DISTANCE`) restarts the
/// slot, while identical duplicate fragments remain idempotent.
fn feed_fragment(
    reassembly: &mut HashMap<(u16, u16), FragmentState>,
    used_bytes: &mut usize,
    seq: &mut u64,
    fragment: &proto::PacketFragment<'_>,
    max_entries: usize,
    max_bytes: usize,
) -> Option<(Target, Vec<u8>)> {
    let total = fragment.frag_total;
    let index = fragment.frag_id as usize;
    if total == 0 || index >= total as usize || fragment.payload.len() > MAX_REASSEMBLY_PAYLOAD {
        return None;
    }
    let key = (fragment.session_id, fragment.packet_id);
    if let Some(existing) = reassembly.get(&key) {
        let wrapped = seq.wrapping_sub(existing.seq) >= REASSEMBLY_WRAP_DISTANCE;
        let conflict = existing.total != total
            || existing.parts[index]
                .as_deref()
                .is_some_and(|stored| stored != fragment.payload)
            || (index == 0 && existing.target.is_some() && existing.target != fragment.target);
        if wrapped || conflict {
            if let Some(old) = reassembly.remove(&key) {
                *used_bytes = used_bytes.saturating_sub(old.bytes);
            }
        }
    }
    if !reassembly.contains_key(&key) {
        if reassembly.len() >= max_entries
            || used_bytes.saturating_add(fragment.payload.len()) > max_bytes
        {
            return None;
        }
        *seq = seq.wrapping_add(1);
        reassembly.insert(
            key,
            FragmentState {
                total,
                parts: vec![None; total as usize],
                target: None,
                received: 0,
                bytes: 0,
                seq: *seq,
                created: Instant::now(),
            },
        );
    }
    let state = reassembly.get_mut(&key)?;
    if index == 0 {
        state.target = fragment.target.clone();
    }
    if state.parts[index].is_none() {
        let len = fragment.payload.len();
        if state.bytes.saturating_add(len) > MAX_REASSEMBLY_PAYLOAD
            || used_bytes.saturating_add(len) > max_bytes
        {
            if let Some(old) = reassembly.remove(&key) {
                *used_bytes = used_bytes.saturating_sub(old.bytes);
            }
            return None;
        }
        state.bytes += len;
        *used_bytes += len;
        state.parts[index] = Some(fragment.payload.to_vec());
        state.received += 1;
    }
    if state.received != state.parts.len() || state.target.is_none() {
        return None;
    }
    let state = reassembly.remove(&key)?;
    *used_bytes = used_bytes.saturating_sub(state.bytes);
    let target = state.target?;
    let mut data = Vec::new();
    for part in state.parts {
        data.extend_from_slice(&part?);
    }
    Some((target, data))
}

fn deliver_to_session(st: &mut State, session_id: u16, item: InboundUdp) {
    let Some(entry) = st.udp_sessions.get(&session_id) else {
        return;
    };
    if entry.close.is_closed() {
        return;
    }
    if let Err(e) = entry.tx.try_send(item) {
        match e {
            TrySendError::Full(_) => tracing::debug!("tuic: UDP session queue full"),
            TrySendError::Closed(_) => {}
        }
    }
}

fn deliver_fragment(st: &mut State, fragment: &proto::PacketFragment<'_>) {
    let session_id = fragment.session_id;
    let Some(entry) = st.udp_sessions.get(&session_id) else {
        return;
    };
    if entry.close.is_closed() {
        return;
    }
    if fragment.frag_total == 1 {
        let Some(target) = fragment.target.clone() else {
            return;
        };
        st.reassembly_seq = st.reassembly_seq.wrapping_add(1);
        deliver_to_session(
            st,
            session_id,
            InboundUdp {
                data: fragment.payload.to_vec(),
                addr: reply_source(target),
            },
        );
        return;
    }
    let Some((target, data)) = feed_fragment(
        &mut st.reassembly,
        &mut st.reassembly_bytes,
        &mut st.reassembly_seq,
        fragment,
        MAX_REASSEMBLY_ENTRIES,
        MAX_REASSEMBLY_BYTES,
    ) else {
        return;
    };
    deliver_to_session(
        st,
        session_id,
        InboundUdp {
            data,
            addr: reply_source(target),
        },
    );
}

fn purge_reassembly(st: &mut State) {
    let now = Instant::now();
    let mut removed_bytes = 0usize;
    st.reassembly.retain(|_, state| {
        let keep = now.duration_since(state.created) < REASSEMBLY_TIMEOUT;
        if !keep {
            removed_bytes += state.bytes;
        }
        keep
    });
    st.reassembly_bytes = st.reassembly_bytes.saturating_sub(removed_bytes);
}

fn purge_incoming_uni(st: &mut State, conn: &mut quiche::Connection) {
    let now = Instant::now();
    let stale: Vec<u64> = st
        .incoming_uni
        .iter()
        .filter(|(_, entry)| now.duration_since(entry.created) >= INCOMING_UNI_TIMEOUT)
        .map(|(&id, _)| id)
        .collect();
    for id in stale {
        st.incoming_uni.remove(&id);
        let _ = conn.stream_shutdown(id, quiche::Shutdown::Read, 0);
    }
}

async fn flush_send(
    st: &mut State,
    conn: &mut quiche::Connection,
    out: &mut [u8],
) -> std::io::Result<()> {
    loop {
        let (write, info) = match conn.send(out) {
            Ok(v) => v,
            Err(quiche::Error::Done) => return Ok(()),
            Err(e) => {
                return Err(std::io::Error::other(format!("quiche send: {e}")));
            }
        };
        match st.socket.send_to(&out[..write], info.to).await {
            Ok(_) => {}
            Err(e) if crate::dialer::is_transient_udp_send_error(&e) => {
                tracing::debug!("tuic: ignoring transient UDP send error: {e}");
                continue;
            }
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fragment<'a>(
        session: u16,
        packet: u16,
        total: u8,
        id: u8,
        target: Option<&'a Target>,
        payload: &'a [u8],
    ) -> proto::PacketFragment<'a> {
        proto::PacketFragment {
            session_id: session,
            packet_id: packet,
            frag_total: total,
            frag_id: id,
            target: target.cloned(),
            payload,
        }
    }

    fn feed(
        map: &mut HashMap<(u16, u16), FragmentState>,
        used: &mut usize,
        fragment: &proto::PacketFragment<'_>,
        max_entries: usize,
    ) -> Option<(Target, Vec<u8>)> {
        let mut seq = map.values().map(|s| s.seq).max().unwrap_or(0);
        feed_fragment(
            map,
            used,
            &mut seq,
            fragment,
            max_entries,
            MAX_REASSEMBLY_BYTES,
        )
    }

    #[test]
    fn out_of_order_fragments_reassemble() {
        let mut map = HashMap::new();
        let mut used = 0;
        let target = Target::Domain("example.com".into(), 53);
        assert!(feed(&mut map, &mut used, &fragment(7, 9, 3, 2, None, b"ccc"), 16).is_none());
        assert!(feed(&mut map, &mut used, &fragment(7, 9, 3, 1, None, b"bbb"), 16).is_none());
        let (t, data) = feed(
            &mut map,
            &mut used,
            &fragment(7, 9, 3, 0, Some(&target), b"aaa"),
            16,
        )
        .expect("complete after fragment 0");
        assert_eq!(t, target);
        assert_eq!(data, b"aaabbbccc");
        assert!(map.is_empty());
        assert_eq!(used, 0);
    }

    #[test]
    fn duplicate_and_mismatched_fragments_are_ignored() {
        let mut map = HashMap::new();
        let mut used = 0;
        let target = Target::Ip("127.0.0.1:53".parse().unwrap());
        assert!(feed(
            &mut map,
            &mut used,
            &fragment(1, 1, 2, 0, Some(&target), b"aa"),
            4
        )
        .is_none());
        assert!(feed(
            &mut map,
            &mut used,
            &fragment(1, 1, 2, 0, Some(&target), b"aa"),
            4
        )
        .is_none());
        assert_eq!(used, 2);
        assert!(feed(&mut map, &mut used, &fragment(1, 1, 2, 1, None, b"bb"), 4).is_some());
        assert_eq!(used, 0);
    }

    #[test]
    fn fragment_table_respects_entry_cap() {
        let mut map = HashMap::new();
        let mut used = 0;
        let target = Target::Ip("127.0.0.1:53".parse().unwrap());
        assert!(feed(
            &mut map,
            &mut used,
            &fragment(1, 1, 2, 0, Some(&target), b"a"),
            1
        )
        .is_none());
        assert!(
            feed(
                &mut map,
                &mut used,
                &fragment(1, 2, 2, 0, Some(&target), b"a"),
                1
            )
            .is_none(),
            "a new packet beyond the cap is dropped"
        );
        assert_eq!(used, 1);
    }

    #[test]
    fn fragment_table_enforces_byte_budget_and_payload_limit() {
        let mut map = HashMap::new();
        let mut used = 0;
        let target = Target::Ip("127.0.0.1:53".parse().unwrap());
        let mut seq = 0;
        let big = vec![1u8; 100];
        assert!(feed_fragment(
            &mut map,
            &mut used,
            &mut seq,
            &fragment(1, 1, 2, 0, Some(&target), &big),
            8,
            150,
        )
        .is_none());
        assert!(feed_fragment(
            &mut map,
            &mut used,
            &mut seq,
            &fragment(1, 2, 2, 0, Some(&target), &big),
            8,
            150,
        )
        .is_none());
        assert_eq!(used, 100, "second entry exceeds the byte budget");
        // A single reassembled payload cannot exceed the u16 TUIC limit.
        let huge = vec![0u8; 40000];
        assert!(feed_fragment(
            &mut map,
            &mut used,
            &mut seq,
            &fragment(2, 1, 2, 0, Some(&target), &huge),
            8,
            1024 * 1024,
        )
        .is_none());
        assert!(feed_fragment(
            &mut map,
            &mut used,
            &mut seq,
            &fragment(2, 1, 2, 1, None, &huge),
            8,
            1024 * 1024,
        )
        .is_none());
        assert_eq!(used, 100, "oversize entry is dropped and accounted");
    }

    #[test]
    fn fragment_entry_restarts_on_conflicting_first_fragment() {
        let mut map = HashMap::new();
        let mut used = 0;
        let a = Target::Ip("127.0.0.1:53".parse().unwrap());
        let b = Target::Ip("127.0.0.2:53".parse().unwrap());
        assert!(feed(
            &mut map,
            &mut used,
            &fragment(1, 9, 3, 0, Some(&a), b"aa"),
            4
        )
        .is_none());
        // A wrapped packet_id reuses the key with a different target/frame 0.
        assert!(feed(
            &mut map,
            &mut used,
            &fragment(1, 9, 3, 0, Some(&b), b"cc"),
            4
        )
        .is_none());
        assert_eq!(used, 2, "old entry bytes were replaced");
        assert!(feed(&mut map, &mut used, &fragment(1, 9, 3, 1, None, b"bb"), 4).is_none());
        let (t, data) = feed(&mut map, &mut used, &fragment(1, 9, 3, 2, None, b"dd"), 4)
            .expect("restarted entry completes with the new packet");
        assert_eq!(t, b);
        assert_eq!(data, b"ccbbdd");
        assert_eq!(used, 0);
    }

    #[test]
    fn fragment_entry_restarts_on_wraparound_without_frag_zero_and_on_total_mismatch() {
        let mut map = HashMap::new();
        let mut used = 0;
        let mut seq = 0u64;
        let a = Target::Ip("127.0.0.1:53".parse().unwrap());
        let b = Target::Ip("127.0.0.9:53".parse().unwrap());

        // Cycle 1: fragment 0 of packet 42 is lost in flight; only fragment 1 arrives.
        assert!(feed_fragment(
            &mut map,
            &mut used,
            &mut seq,
            &fragment(1, 42, 2, 1, None, b"stale"),
            4,
            MAX_REASSEMBLY_BYTES,
        )
        .is_none());
        assert_eq!(used, 5);

        // Simulate 65,535 intermediate packets advancing the sequence counter.
        seq = seq.wrapping_add(65_535);

        // Cycle 2: wrapped packet 42 arrives out of order (fragment 1 first,
        // identical payload length/content as the stale entry, then fragment 0).
        assert!(feed_fragment(
            &mut map,
            &mut used,
            &mut seq,
            &fragment(1, 42, 2, 1, None, b"stale"),
            4,
            MAX_REASSEMBLY_BYTES,
        )
        .is_none());
        assert_eq!(used, 5, "stale entry bytes must be evicted on wrap");
        let (target, payload) = feed_fragment(
            &mut map,
            &mut used,
            &mut seq,
            &fragment(1, 42, 2, 0, Some(&b), b"head-"),
            4,
            MAX_REASSEMBLY_BYTES,
        )
        .expect("wrapped packet must complete once fragment 0 arrives");
        assert_eq!(target, b);
        assert_eq!(payload, b"head-stale");
        assert_eq!(used, 0);

        // Mismatched frag_total on the same key must also restart cleanly.
        assert!(feed_fragment(
            &mut map,
            &mut used,
            &mut seq,
            &fragment(1, 77, 3, 1, None, b"old"),
            4,
            MAX_REASSEMBLY_BYTES,
        )
        .is_none());
        assert!(feed_fragment(
            &mut map,
            &mut used,
            &mut seq,
            &fragment(1, 77, 2, 1, None, b"new-tail"),
            4,
            MAX_REASSEMBLY_BYTES,
        )
        .is_none());
        let (target, payload) = feed_fragment(
            &mut map,
            &mut used,
            &mut seq,
            &fragment(1, 77, 2, 0, Some(&a), b"new-head-"),
            4,
            MAX_REASSEMBLY_BYTES,
        )
        .expect("mismatched frag_total restarts and completes new packet");
        assert_eq!(target, a);
        assert_eq!(payload, b"new-head-new-tail");
        assert_eq!(used, 0);
    }

    #[test]
    fn reply_source_maps_domain_fallback() {
        assert_eq!(
            reply_source(Target::Ip("1.2.3.4:53".parse().unwrap())).to_string(),
            "1.2.3.4:53"
        );
        assert_eq!(
            reply_source(Target::Domain("example.com".into(), 53)).to_string(),
            "0.0.0.0:53"
        );
        assert_eq!(
            reply_source(Target::Domain("1.2.3.4".into(), 53)).to_string(),
            "1.2.3.4:53"
        );
    }

    #[test]
    fn heartbeat_frames_are_recognized() {
        assert!(is_heartbeat(&[proto::VERSION, proto::CMD_HEARTBEAT]));
        assert!(!is_heartbeat(&[proto::VERSION, proto::CMD_PACKET]));
        assert!(!is_heartbeat(&[proto::VERSION]));
    }

    #[test]
    fn dissociate_coalesces_and_respects_queue_cap() {
        let packet = |session: u16| PendingUni {
            stream_id: None,
            data: vec![proto::VERSION, proto::CMD_PACKET, 0, session as u8, 0, 0],
            offset: 0,
            done: None,
        };
        let mut queue = VecDeque::new();
        assert!(queue_dissociate(&mut queue, 7));
        assert_eq!(queue.len(), 1);
        // A blocked, already-opened head stays ahead of the new dissociate
        // so its FIN can free MAX_STREAMS_UNI credit.
        let mut blocked = VecDeque::from([
            PendingUni {
                stream_id: Some(6),
                data: vec![proto::VERSION, proto::CMD_PACKET, 0, 8],
                offset: 0,
                done: None,
            },
            PendingUni {
                stream_id: None,
                data: vec![proto::VERSION, proto::CMD_PACKET, 0, 9],
                offset: 0,
                done: None,
            },
        ]);
        assert!(queue_dissociate(&mut blocked, 7));
        assert_eq!(blocked[0].stream_id, Some(6));
        assert_eq!(
            frame_session(&blocked[1].data),
            Some((proto::CMD_DISSOCIATE, 7))
        );
        // A second teardown for the same session replaces, not duplicates.
        assert!(queue_dissociate(&mut queue, 7));
        assert_eq!(queue.len(), 1);
        assert_eq!(
            frame_session(&queue[0].data),
            Some((proto::CMD_DISSOCIATE, 7))
        );
        let mut full: VecDeque<PendingUni> = (0..MAX_UNI_QUEUE).map(|_| packet(8)).collect();
        assert!(
            !queue_dissociate(&mut full, 9),
            "cap is enforced for dissociates"
        );
        assert_eq!(full.len(), MAX_UNI_QUEUE);
        full.pop_back();
        assert!(queue_dissociate(&mut full, 9));
        assert_eq!(
            frame_session(&full.front().unwrap().data),
            Some((proto::CMD_DISSOCIATE, 9))
        );
    }

    #[test]
    fn teardown_purge_drops_only_queued_packets_for_session() {
        let (done_tx, done_rx) = oneshot::channel();
        let mut pending = VecDeque::from([
            PendingUni {
                stream_id: Some(2),
                data: vec![proto::VERSION, proto::CMD_PACKET, 0, 7, 0, 0],
                offset: 0,
                done: Some(done_tx),
            },
            PendingUni {
                stream_id: Some(6),
                data: vec![proto::VERSION, proto::CMD_PACKET, 0, 8, 0, 0],
                offset: 0,
                done: None,
            },
            PendingUni {
                stream_id: None,
                data: proto::dissociate_frame(7).to_vec(),
                offset: 0,
                done: None,
            },
        ]);
        let opened = drop_pending_for_session(&mut pending, 7);
        assert_eq!(opened, vec![2], "partially opened uni stream is reset");
        let kept: Vec<&[u8]> = pending.iter().map(|p| p.data.as_slice()).collect();
        assert_eq!(
            kept,
            [
                &[proto::VERSION, proto::CMD_PACKET, 0, 8, 0, 0][..],
                &proto::dissociate_frame(7)[..],
            ]
        );
        assert!(done_rx.blocking_recv().is_err(), "dropped sender closes");
    }
}
