//! Quiche connection driver for TUIC v5.
//!
//! One task owns the UDP socket and the `quiche::Connection`. It performs the
//! TUIC authentication handshake over a unidirectional QUIC stream, bridges
//! proxied TCP streams to `DuplexStream` handles, carries native UDP relay
//! packets in QUIC DATAGRAMs with fragment reassembly, and sends periodic
//! heartbeat datagrams.

use super::proto::{self, Target};
use super::tcp::{DuplexStream, WRITE_BUFFER_BYTES};
use super::{Config, Error, Result};
use meow_transport::datagram::{try_poll_recv_once, SocketIo};
use parking_lot::Mutex as ParkingMutex;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, oneshot, Notify, OwnedSemaphorePermit, Semaphore};

const CMD_CHANNEL_CAP: usize = 256;
const STREAM_READ_CHANNEL_CAP: usize = 16;
const UDP_SESSION_QUEUE: usize = 64;
const READ_CHUNK_BYTES: usize = 16 * 1024;
const MAX_UDP_PACKET_MTU: usize = 1200;
const MAX_REASSEMBLY_ENTRIES: usize = 1024;
const MAX_UNI_QUEUE: usize = 512;
const MAX_UNI_STREAM_BUFFER: usize = 512 * 1024;
const MAX_UNI_INCOMING_STREAMS: usize = 64;
const RECV_BATCH: usize = 128;
const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(10);

/// App -> driver commands.
pub(crate) enum Cmd {
    OpenTcp {
        target: Target,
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
    SendUdp {
        session_id: u16,
        target: Target,
        data: Vec<u8>,
        done: oneshot::Sender<Result<()>>,
    },
    UnregisterUdp {
        session_id: u16,
    },
}

/// Driver -> `DuplexStream` read items.
pub(crate) enum ReadItem {
    Data(Vec<u8>),
    Eof,
    Err(std::io::ErrorKind),
}

/// One received UDP datagram for a TUIC association.
pub(crate) struct InboundUdp {
    pub(crate) data: Vec<u8>,
    pub(crate) addr: SocketAddr,
}

/// Driver-side UDP close state shared with the session handle.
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

/// Registration reply transferred to the client when opening a UDP session.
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
        match (self.packets.take(), self.close.take()) {
            (Some(packets), Some(close)) => (self.session_id, packets, close),
            _ => {
                let (_tx, rx) = mpsc::channel(1);
                (self.session_id, rx, UdpCloseState::new())
            }
        }
    }
}

impl Drop for UdpRegistration {
    fn drop(&mut self) {
        if let Some(close) = self.close.take() {
            close.close();
        }
    }
}

/// Handle held by the client to talk to a live connection.
pub(crate) struct ConnHandle {
    pub(crate) cmd_tx: mpsc::Sender<Cmd>,
    closed: Arc<AtomicBool>,
    pub(crate) early_data: bool,
    _task: DriverTask,
}

impl ConnHandle {
    pub(crate) fn is_active(&self) -> bool {
        !self.closed.load(Ordering::Relaxed) && !self.cmd_tx.is_closed()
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
    data: Vec<u8>,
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
    out_fin_sent: bool,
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
            failure: None,
            shutdown,
            out_fin_sent: false,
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
    target: Option<SocketAddr>,
    received: usize,
    created: Instant,
}

struct AuthState {
    stream_id: u64,
    frame: Vec<u8>,
    offset: usize,
}

/// One pending Packet command carried on a client-initiated unidirectional
/// stream (`udp-relay-mode: quic`).
struct PendingUni {
    stream_id: u64,
    data: Vec<u8>,
    offset: usize,
    done: Option<oneshot::Sender<Result<()>>>,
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
    incoming_uni: HashMap<u64, Vec<u8>>,
    pending_uni: VecDeque<PendingUni>,
    udp_relay_mode: super::config::UdpRelayMode,
    session_slot: Arc<ParkingMutex<Option<Vec<u8>>>>,
    early_data_auth: bool,
}

/// Spawn a driver for a freshly created (pre-handshake) connection.
pub(crate) async fn spawn(
    cfg: &Config,
    socket: DriverSocket,
    local: SocketAddr,
    conn: quiche::Connection,
    session_slot: Arc<ParkingMutex<Option<Vec<u8>>>>,
) -> Result<ConnHandle> {
    let (cmd_tx, cmd_rx) = mpsc::channel(CMD_CHANNEL_CAP);
    let read_notify = Arc::new(Notify::new());
    let closed = Arc::new(AtomicBool::new(false));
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
        next_uni_stream_id: 2,
        reassembly: HashMap::new(),
        incoming_uni: HashMap::new(),
        pending_uni: VecDeque::new(),
        udp_relay_mode: cfg.udp_relay_mode,
        session_slot,
        early_data_auth: false,
    };

    let (ready_tx, ready_rx) = oneshot::channel::<Result<bool>>();
    let uuid = cfg.uuid;
    let password = cfg.password.clone();
    let heartbeat_interval = cfg.heartbeat_interval;
    let closed_task = Arc::clone(&closed);
    let task = DriverTask {
        join: tokio::spawn(async move {
            run(state, conn, uuid, password, heartbeat_interval, ready_tx).await;
            closed_task.store(true, Ordering::Relaxed);
        }),
    };

    let early_data = ready_rx
        .await
        .map_err(|_| Error::quic("TUIC connection driver exited before ready"))??;

    Ok(ConnHandle {
        cmd_tx,
        closed,
        early_data,
        _task: task,
    })
}

async fn run(
    mut st: State,
    mut conn: quiche::Connection,
    uuid: [u8; 16],
    password: String,
    heartbeat_interval: Duration,
    ready_tx: oneshot::Sender<Result<bool>>,
) {
    let mut ready_tx = Some(ready_tx);
    let mut auth_done = false;
    let mut auth_started = false;
    let mut auth: Option<AuthState> = None;
    let mut buf = vec![0u8; 65535];
    let mut send_buf = vec![0u8; 65535];
    let heartbeat = tokio::time::interval_at(
        tokio::time::Instant::now() + heartbeat_interval,
        heartbeat_interval,
    );
    tokio::pin!(heartbeat);
    let timer = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(timer);
    let mut armed = None;

    if let Err(e) = flush_send(&mut st, &mut conn, &mut send_buf).await {
        fail(&mut ready_tx, &mut st, Error::Io(e));
        return;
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

        tokio::select! {
            r = st.socket.recv_from(&mut buf) => {
                match r {
                    Ok((n, from)) => {
                        accept_packet(&mut conn, &mut buf[..n], from, st.local);
                        if auth_done {
                            let mut recv_error = None;
                            for _ in 1..RECV_BATCH {
                                match st.socket.try_recv_from(&mut buf) {
                                    Ok(Some((n, from))) => {
                                        accept_packet(&mut conn, &mut buf[..n], from, st.local);
                                    }
                                    Ok(None) => break,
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
                    Err(e) => {
                        exit = Error::Io(e);
                        break;
                    }
                }
            }
            cmd = st.cmd_rx.recv() => {
                match cmd {
                    Some(cmd) => handle_cmd(&mut st, &mut conn, cmd),
                    None => {
                        let _ = conn.close(true, 0, b"done");
                    }
                }
            }
            () = &mut timer, if armed.is_some() => {
                armed = None;
                conn.on_timeout();
            }
            _ = st.read_notify.notified() => {}
            _ = heartbeat.tick(), if auth_done => {
                if let Err(e) = conn.dgram_send(&proto::heartbeat_frame()) {
                    tracing::debug!("tuic: heartbeat datagram dropped: {e}");
                }
            }
        }

        if let Some(session) = conn.session() {
            let mut slot = st.session_slot.lock();
            if slot.as_deref() != Some(session) {
                *slot = Some(session.to_vec());
            }
        }

        if (conn.is_established() || conn.is_in_early_data()) && !auth_started {
            if conn.is_in_early_data() {
                st.early_data_auth = true;
            }
            match super::tls::export_auth_token(&mut conn, &uuid, password.as_bytes()) {
                Ok(token) => {
                    let frame = proto::authenticate_frame(&uuid, &token);
                    auth = Some(AuthState {
                        stream_id: st.next_uni_stream_id,
                        frame,
                        offset: 0,
                    });
                    st.next_uni_stream_id += 4;
                    auth_started = true;
                }
                Err(e) => {
                    if conn.is_established() {
                        fail(&mut ready_tx, &mut st, e);
                        return;
                    }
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
                        auth = None;
                        if let Some(tx) = ready_tx.take() {
                            let _ = tx.send(Ok(st.early_data_auth));
                        }
                    }
                    Err(quiche::Error::Done | quiche::Error::StreamLimit) => {}
                    Err(e) => {
                        auth_error = Some(Error::quic(format!("auth stream finish: {e}")));
                    }
                }
            }
            if let Some(e) = auth_error {
                fail(&mut ready_tx, &mut st, e);
                return;
            }
        }

        let _ = pump_writes(&mut st, &mut conn);
        pump_uni_writes(&mut st, &mut conn);
        if auth_done {
            pump_reads(&mut st, &mut conn, &mut buf);
            pump_datagrams(&mut st, &mut conn, &mut buf);
        }
        cleanup_streams(&mut st, &mut conn);
        cleanup_udp_sessions(&mut st, &mut conn);
        purge_reassembly(&mut st);

        if let Err(e) = flush_send(&mut st, &mut conn, &mut send_buf).await {
            exit = Error::Io(e);
            break;
        }
        if conn.is_closed() {
            break;
        }
    }

    fail(&mut ready_tx, &mut st, exit);
    for s in st.streams.values_mut() {
        s.fail(std::io::ErrorKind::ConnectionReset, Error::Closed);
        let _ = flush_pending(s);
    }
    st.streams.clear();
    for (_, entry) in st.udp_sessions.drain() {
        entry.close.close();
    }
    st.reassembly.clear();
    let _ = conn.close(true, 0, b"tuic closed");
}

fn fail(ready_tx: &mut Option<oneshot::Sender<Result<bool>>>, st: &mut State, error: Error) {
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
) {
    let info = quiche::RecvInfo { from, to: local };
    match conn.recv(data, info) {
        Ok(_) | Err(quiche::Error::Done) => {}
        Err(e) => tracing::debug!("tuic: quiche recv failed: {e}"),
    }
}

fn handle_cmd(st: &mut State, conn: &mut quiche::Connection, cmd: Cmd) {
    match cmd {
        Cmd::OpenTcp { target, reply } => {
            let id = st.next_stream_id;
            st.next_stream_id += 4;
            let frame = match proto::connect_frame(&target) {
                Ok(frame) => frame,
                Err(e) => {
                    let _ = reply.send(Err(e));
                    return;
                }
            };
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
                    frame,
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
            let Some(entry) = st.udp_sessions.get(&session_id) else {
                let _ = done.send(Err(Error::Closed));
                return;
            };
            if entry.close.is_closed() {
                let _ = done.send(Err(Error::Closed));
                return;
            }
            let packet_id = st.next_packet_id;
            st.next_packet_id = st.next_packet_id.wrapping_add(1);
            match st.udp_relay_mode {
                super::config::UdpRelayMode::Native => {
                    let packets = match proto::encode_packets(
                        session_id,
                        packet_id,
                        &target,
                        &data,
                        MAX_UDP_PACKET_MTU,
                    ) {
                        Ok(packets) => packets,
                        Err(e) => {
                            let _ = done.send(Err(e));
                            return;
                        }
                    };
                    let mut result = Ok(());
                    for packet in &packets {
                        if let Err(e) = conn.dgram_send(packet) {
                            result = Err(Error::quic(format!("TUIC datagram send: {e}")));
                            break;
                        }
                    }
                    let _ = done.send(result);
                }
                super::config::UdpRelayMode::Quic => {
                    if st.pending_uni.len() >= MAX_UNI_QUEUE {
                        let _ = done.send(Err(Error::quic("TUIC UDP stream queue full")));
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
                    let stream_id = st.next_uni_stream_id;
                    st.next_uni_stream_id += 4;
                    st.pending_uni.push_back(PendingUni {
                        stream_id,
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
            if st.udp_sessions.remove(&session_id).is_some() {
                send_dissociate(st, conn, session_id);
            }
        }
    }
}

fn send_dissociate(st: &mut State, conn: &mut quiche::Connection, session_id: u16) {
    let id = st.next_uni_stream_id;
    st.next_uni_stream_id += 4;
    let frame = proto::dissociate_frame(session_id);
    if let Err(e) = conn.stream_send(id, &frame, true) {
        tracing::debug!("tuic: dissociate stream send dropped: {e}");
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
        st.udp_sessions.remove(&id);
        st.reassembly.retain(|(session, _), _| *session != id);
        send_dissociate(st, conn, id);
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
            match conn.stream_send(pending.stream_id, &pending.data[pending.offset..], false) {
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
            match conn.stream_send(pending.stream_id, &[], true) {
                Ok(_) => {
                    queued = true;
                    fin_sent = true;
                }
                Err(quiche::Error::Done | quiche::Error::StreamLimit) => {}
                Err(e) => failed = Some(Error::quic(format!("TUIC stream finish: {e}"))),
            }
        }
        if let Some(error) = failed {
            if let Some(done) = pending.done.take() {
                let _ = done.send(Err(error));
            }
            continue;
        }
        if failed.is_none() && !fin_sent {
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

fn handle_stream_packet(st: &mut State, bytes: &[u8]) {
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
        } else if st.udp_relay_mode == super::config::UdpRelayMode::Quic && (id & 0x3) == 0x3 {
            if !st.incoming_uni.contains_key(&id)
                && st.incoming_uni.len() >= MAX_UNI_INCOMING_STREAMS
            {
                let _ = conn.stream_shutdown(id, quiche::Shutdown::Read, 0);
                continue;
            }
            let entry = st.incoming_uni.entry(id).or_default();
            let mut fin = false;
            let mut failed = false;
            loop {
                match conn.stream_recv(id, buf) {
                    Ok((n, stream_fin)) => {
                        delivered |= n > 0 || stream_fin;
                        if n > 0 {
                            if entry.len().saturating_add(n) > MAX_UNI_STREAM_BUFFER {
                                failed = true;
                                break;
                            }
                            entry.extend_from_slice(&buf[..n]);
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
                if let Some(bytes) = st.incoming_uni.remove(&id) {
                    handle_stream_packet(st, &bytes);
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

fn pump_datagrams(st: &mut State, conn: &mut quiche::Connection, buf: &mut [u8]) {
    while let Ok(n) = conn.dgram_recv(buf) {
        match proto::decode_packet(&buf[..n]) {
            Ok(fragment) => deliver_fragment(st, &fragment),
            Err(e) => tracing::debug!("tuic: invalid UDP datagram: {e}"),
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
        let Some(Target::Ip(addr)) = fragment.target else {
            return;
        };
        let item = InboundUdp {
            data: fragment.payload.to_vec(),
            addr,
        };
        if let Err(e) = entry.tx.try_send(item) {
            match e {
                TrySendError::Full(_) => tracing::debug!("tuic: UDP session queue full"),
                TrySendError::Closed(_) => {}
            }
        }
        return;
    }

    let key = (session_id, fragment.packet_id);
    let fragment_index = fragment.frag_id as usize;
    let total = fragment.frag_total;
    if fragment_index >= total as usize {
        return;
    }
    if fragment_index == 0 {
        let Some(Target::Ip(addr)) = fragment.target else {
            return;
        };
        if st.reassembly.len() >= MAX_REASSEMBLY_ENTRIES && !st.reassembly.contains_key(&key) {
            return;
        }
        let state = st.reassembly.entry(key).or_insert_with(|| FragmentState {
            total,
            parts: Vec::new(),
            target: Some(addr),
            received: 0,
            created: Instant::now(),
        });
        if state.total != total {
            return;
        }
        if state.parts.len() != total as usize {
            state.parts.resize_with(total as usize, || None);
        }
        state.target = Some(addr);
        if state.parts[fragment_index].is_none() {
            state.parts[fragment_index] = Some(fragment.payload.to_vec());
            state.received += 1;
        }
    } else {
        let Some(state) = st.reassembly.get_mut(&key) else {
            return;
        };
        if state.total != total || state.parts.len() != total as usize {
            return;
        }
        if state.parts[fragment_index].is_none() {
            state.parts[fragment_index] = Some(fragment.payload.to_vec());
            state.received += 1;
        }
    }
    let complete = st
        .reassembly
        .get(&key)
        .is_some_and(|state| state.received == state.parts.len() && state.target.is_some());
    if !complete {
        return;
    }
    let Some(state) = st.reassembly.remove(&key) else {
        return;
    };
    let Some(addr) = state.target else {
        return;
    };
    let mut data = Vec::new();
    for part in state.parts.into_iter() {
        let Some(part) = part else {
            return;
        };
        data.extend_from_slice(&part);
    }
    let Some(entry) = st.udp_sessions.get(&session_id) else {
        return;
    };
    let item = InboundUdp { data, addr };
    if let Err(TrySendError::Full(_)) = entry.tx.try_send(item) {
        tracing::debug!("tuic: UDP session queue full");
    }
}

fn purge_reassembly(st: &mut State) {
    let now = Instant::now();
    st.reassembly
        .retain(|_, state| now.duration_since(state.created) < REASSEMBLY_TIMEOUT);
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
        st.socket.send_to(&out[..write], info.to).await?;
    }
}
