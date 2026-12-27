//! TUIC v5 client: connection pool, TCP stream requests and UDP sessions.

use super::config::Config;
use super::driver::{
    self, Cmd, ConnHandle, DriverSocket, InboundUdp, QuiesceTarget, UdpCloseState,
};
use super::proto::Target;
use super::tcp::DuplexStream;
use super::{tls, Error, Result};
use crate::dialer::{PacketConnSocket, TcpDialer, UdpTarget};
use meow_common::atomic::{AtomicU, Uint};
use meow_common::ProxyPacketConn;
use meow_transport::datagram::SocketIo;
use parking_lot::Mutex as ParkingMutex;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio::time::{timeout, timeout_at, Duration, Instant};
use tracing::{debug, warn};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub const DEFAULT_QUIC_CONNECTIONS: usize = 2;
pub const MAX_QUIC_CONNECTIONS: usize = 8;

struct ServerTarget {
    host: String,
    port: u16,
}

impl ServerTarget {
    fn parse(server_addr: &str) -> Result<Self> {
        let trimmed = server_addr.trim();
        if let Ok(addr) = trimmed.parse::<SocketAddr>() {
            if addr.port() == 0 {
                return Err(Error::config("TUIC port must be non-zero"));
            }
            return Ok(Self {
                host: addr.ip().to_string(),
                port: addr.port(),
            });
        }
        let Some((host, port)) = trimmed.rsplit_once(':') else {
            return Err(Error::config(format!(
                "invalid TUIC server address: {server_addr}"
            )));
        };
        let port = port
            .parse::<u16>()
            .map_err(|_| Error::config(format!("invalid TUIC port: {server_addr}")))?;
        if port == 0 {
            return Err(Error::config("TUIC port must be non-zero"));
        }
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        if host.is_empty() {
            return Err(Error::config("missing TUIC server host"));
        }
        if host.contains(':') {
            return Err(Error::config(format!(
                "TUIC IPv6 server address must be bracketed: {server_addr}"
            )));
        }
        Ok(Self {
            host: host.to_string(),
            port,
        })
    }
}

enum Connect {
    Raw,
    Dialer(Arc<dyn TcpDialer>),
}

/// One pool slot: the cached connection and the generation it was
/// established under. A `tokio::sync::Mutex` serializes this slot's dials
/// without blocking a runtime worker; DNS / dialer preparation happens
/// outside the lock so nested resolver-use cannot deadlock.
type Slot = Mutex<Option<(Arc<ConnHandle>, Uint)>>;

enum Prepared {
    Direct(Result<(ServerTarget, Vec<SocketAddr>)>),
    Dialer(Result<(ServerTarget, Arc<dyn ProxyPacketConn>, SocketAddr)>),
}

/// A cached 0-RTT ticket together with the peer address that issued it.
/// Tickets are only offered back to the same endpoint so dual-stack
/// multi-address dials do not send early data to a dead candidate.
#[derive(Clone)]
pub(crate) struct SessionTicket {
    pub(crate) peer: SocketAddr,
    pub(crate) bytes: Vec<u8>,
}

pub struct TuicClient {
    cfg: Arc<Config>,
    connect: Connect,
    slots: Box<[Slot]>,
    generation: Arc<AtomicU>,
    next_slot: AtomicUsize,
    idle_timeout: Duration,
    orphan_fin_grace: Duration,
    session: Arc<ParkingMutex<Option<SessionTicket>>>,
    last_early_data: ParkingMutex<Option<Arc<AtomicBool>>>,
}

impl TuicClient {
    pub fn new(cfg: Config, connections: usize) -> Self {
        Self::with_connect(cfg, Connect::Raw, connections)
    }

    pub fn with_dialer(cfg: Config, dialer: Arc<dyn TcpDialer>, connections: usize) -> Self {
        Self::with_connect(cfg, Connect::Dialer(dialer), connections)
    }

    /// Override the idle QUIC close grace window (for integration tests).
    #[doc(hidden)]
    pub fn with_idle_timeout(mut self, idle_timeout: Duration) -> Self {
        self.idle_timeout = idle_timeout;
        self
    }

    /// Override the orphaned shutdown-pending stream eviction grace window (for integration tests).
    #[doc(hidden)]
    pub fn with_orphan_fin_grace(mut self, orphan_fin_grace: Duration) -> Self {
        self.orphan_fin_grace = orphan_fin_grace;
        self
    }

    fn with_connect(cfg: Config, connect: Connect, connections: usize) -> Self {
        let connections = connections.clamp(1, MAX_QUIC_CONNECTIONS);
        Self {
            cfg: Arc::new(cfg),
            connect,
            slots: (0..connections).map(|_| Mutex::new(None)).collect(),
            generation: Arc::new(AtomicU::new(0)),
            next_slot: AtomicUsize::new(0),
            idle_timeout: driver::DEFAULT_IDLE_CLOSE_TIMEOUT,
            orphan_fin_grace: driver::DEFAULT_ORPHAN_FIN_GRACE,
            session: Arc::new(ParkingMutex::new(None)),
            last_early_data: ParkingMutex::new(None),
        }
    }

    /// Drop every cached QUIC connection and the cached 0-RTT ticket so the
    /// next dial reconnects on a fresh UDP socket. Non-blocking: contended
    /// slots are drained by a background task, mirroring hysteria2's pool.
    pub fn reset(self: &Arc<Self>) -> bool {
        self.generation.fetch_add(1, Ordering::SeqCst);
        *self.session.lock() = None;
        *self.last_early_data.lock() = None;
        let mut dropped = false;
        let mut contended = false;
        for slot in &self.slots {
            match slot.try_lock() {
                Ok(mut guard) => dropped |= guard.take().is_some(),
                Err(_) => contended = true,
            }
        }
        if !contended {
            return dropped;
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let client = Arc::clone(self);
            runtime.spawn(async move {
                for slot in &client.slots {
                    let mut guard = slot.lock().await;
                    if guard.as_ref().is_some_and(|(_, generation)| {
                        *generation != client.generation.load(Ordering::SeqCst)
                    }) {
                        guard.take();
                    }
                }
            });
        }
        dropped
    }

    fn generation(&self) -> Uint {
        self.generation.load(Ordering::SeqCst)
    }

    async fn handle(&self) -> Result<Arc<ConnHandle>> {
        let count = self.slots.len();
        let start = self.next_slot.fetch_add(1, Ordering::Relaxed) % count;
        let mut last_error = None;
        for offset in 0..count {
            let idx = (start + offset) % count;
            match self
                .slot_handle_inner(
                    idx,
                    || self.prepare(),
                    |prepared, generation| self.connect_prepared(prepared, generation),
                )
                .await
            {
                Ok(handle) => {
                    if self.cfg.zero_rtt {
                        *self.last_early_data.lock() = Some(Arc::clone(&handle.early_data));
                    }
                    return Ok(handle);
                }
                Err(e) => {
                    warn!("tuic: connection slot {idx}/{count} failed: {e}");
                    last_error = remember(last_error, e);
                }
            }
        }
        Err(last_error.unwrap_or(Error::Closed))
    }

    async fn slot_handle_inner<P, FutP, C, FutC>(
        &self,
        idx: usize,
        prepare: P,
        mut connect: C,
    ) -> Result<Arc<ConnHandle>>
    where
        P: Fn() -> FutP,
        FutP: std::future::Future<Output = Prepared>,
        C: FnMut(Prepared, Uint) -> FutC,
        FutC: std::future::Future<Output = Result<ConnHandle>>,
    {
        for _ in 0..2 {
            let generation;
            {
                let mut guard = self.slots[idx].lock().await;
                generation = self.generation();
                if let Some((handle, cached_generation)) = guard.as_ref() {
                    if *cached_generation == generation && handle.is_active() {
                        return Ok(Arc::clone(handle));
                    }
                }
                guard.take();
            }
            // Endpoint DNS / `dialer-proxy` preparation runs outside the slot
            // lock: a nested lookup may re-enter this pool or the resolver.
            let prepared = prepare().await;
            let mut guard = self.slots[idx].lock().await;
            if self.generation() != generation {
                continue;
            }
            // A concurrent caller may have populated this slot while we
            // prepared; never replace a live driver.
            if let Some((handle, cached_generation)) = guard.as_ref() {
                if *cached_generation == generation && handle.is_active() {
                    return Ok(Arc::clone(handle));
                }
            }
            guard.take();
            let handle = Arc::new(connect(prepared, generation).await?);
            if self.generation() != generation {
                continue;
            }
            *guard = Some((Arc::clone(&handle), generation));
            return Ok(handle);
        }
        Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionAborted,
            "tuic: connection reset during setup",
        )))
    }

    async fn prepare(&self) -> Prepared {
        match &self.connect {
            Connect::Raw => Prepared::Direct(resolve_server(&self.cfg).await),
            Connect::Dialer(dialer) => {
                let result = async {
                    let server = ServerTarget::parse(&self.cfg.server_addr)?;
                    let (conn, peer) = dial_server_association(&self.cfg, &server, dialer).await?;
                    Ok((server, conn, peer))
                };
                Prepared::Dialer(result.await)
            }
        }
    }

    async fn connect_prepared(&self, prepared: Prepared, generation: Uint) -> Result<ConnHandle> {
        match prepared {
            Prepared::Direct(resolved) => {
                let (server, addrs) = resolved?;
                connect_new(
                    Arc::clone(&self.cfg),
                    Arc::clone(&self.session),
                    Arc::clone(&self.generation),
                    generation,
                    server,
                    addrs,
                    self.idle_timeout,
                    self.orphan_fin_grace,
                )
                .await
            }
            Prepared::Dialer(bound) => {
                let (server, conn, peer) = bound?;
                let socket: Box<dyn SocketIo> = Box::new(PacketConnSocket::new(conn, peer));
                timeout(
                    self.cfg.request_timeout.max(CONNECT_TIMEOUT),
                    connect_addr(
                        &self.cfg,
                        &self.session,
                        &self.generation,
                        generation,
                        &server,
                        peer,
                        Some(socket),
                        self.idle_timeout,
                        self.orphan_fin_grace,
                    ),
                )
                .await
                .map_err(|_| Error::quic("TUIC connect timeout over dialer-proxy"))?
            }
        }
    }

    pub async fn tcp_connect(&self, target: &Target) -> Result<DuplexStream> {
        let max_attempts = self.slots.len() + 1;
        for attempt in 0..max_attempts {
            let handle = self.handle().await?;
            let (reply_tx, reply_rx) = oneshot::channel();
            let deadline = Instant::now() + self.cfg.request_timeout;
            let admitted = timeout_at(deadline, async {
                handle
                    .cmd_tx
                    .send(Cmd::OpenTcp {
                        target: target.clone(),
                        reply: reply_tx,
                    })
                    .await
                    .map_err(|_| Error::Closed)?;
                reply_rx.await.map_err(|_| Error::Closed)?
            })
            .await
            .map_err(|_| Error::quic("TUIC TCP connect timeout"))?;
            let mut stream = match admitted {
                Ok(stream) => stream,
                // If a reused cached connection retired on idle right before
                // accepting our command, reconnect transparently instead of
                // surfacing a spurious dial failure.
                Err(Error::Closed) if attempt + 1 < max_attempts && handle.is_idle_closed() => {
                    continue;
                }
                Err(e) => return Err(e),
            };
            timeout_at(deadline, stream.wait_connected())
                .await
                .map_err(|_| Error::quic("TUIC TCP connect timeout"))??;
            return Ok(stream);
        }
        Err(Error::Closed)
    }

    pub async fn udp_session(&self) -> Result<UdpSession> {
        let max_attempts = self.slots.len() + 1;
        for attempt in 0..max_attempts {
            let handle = self.handle().await?;
            let close = UdpCloseState::new();
            let (reply_tx, reply_rx) = oneshot::channel();
            let registered = timeout(self.cfg.request_timeout, async {
                handle
                    .cmd_tx
                    .send(Cmd::RegisterUdp {
                        reply: reply_tx,
                        close: close.clone(),
                    })
                    .await
                    .map_err(|_| Error::Closed)?;
                reply_rx.await.map_err(|_| Error::Closed)?
            })
            .await
            .map_err(|_| Error::quic("TUIC UDP associate timeout"))?;
            match registered {
                Ok(registration) => {
                    let (session_id, packets, close) = registration.into_parts();
                    return Ok(UdpSession {
                        session_id,
                        cmd_tx: handle.cmd_tx.clone(),
                        packets: tokio::sync::Mutex::new(packets),
                        close,
                        request_timeout: self.cfg.request_timeout,
                    });
                }
                Err(Error::Closed) if attempt + 1 < max_attempts && handle.is_idle_closed() => {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        Err(Error::Closed)
    }

    /// Whether the most recently established connection authenticated inside
    /// QUIC 0-RTT early data.
    pub fn last_connection_early_data(&self) -> bool {
        self.last_early_data
            .lock()
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    /// Whether a resumable TLS session ticket has been cached.
    pub fn has_cached_session(&self) -> bool {
        self.session.lock().is_some()
    }
}

async fn resolve_server(cfg: &Config) -> Result<(ServerTarget, Vec<SocketAddr>)> {
    let server = ServerTarget::parse(&cfg.server_addr)?;
    let addrs = resolve_server_host(cfg, &server).await?;
    Ok((server, addrs))
}

/// Resolve the server endpoint, honouring an explicit `ip:` override while
/// keeping `server` for SNI.
async fn resolve_server_host(cfg: &Config, server: &ServerTarget) -> Result<Vec<SocketAddr>> {
    if let Some(ip) = cfg.server_ip {
        return Ok(vec![SocketAddr::new(ip, server.port)]);
    }
    let addrs = meow_common::resolve_host_all(&server.host, server.port)
        .await
        .map_err(|e| {
            if meow_common::MeowError::io_errno_backed(&e) {
                Error::Io(e)
            } else {
                Error::Resolve(format!("{}:{}: {e}", server.host, server.port))
            }
        })?;
    Ok(addrs)
}

/// `last_error` accumulation for the multi-address dial loop: an errno-bearing
/// io failure (e.g. EMFILE on the UDP bind — local exhaustion, not member
/// health, issue #668) outranks context-only errors like a later candidate's
/// timeout, which would otherwise mask the classification dead-marking reads.
fn remember(prev: Option<Error>, next: Error) -> Option<Error> {
    let next_errno = matches!(next, Error::Io(ref e) if meow_common::MeowError::io_errno_backed(e));
    let prev_errno =
        matches!(prev, Some(Error::Io(ref e)) if meow_common::MeowError::io_errno_backed(e));
    if next_errno || !prev_errno {
        Some(next)
    } else {
        prev
    }
}

#[allow(clippy::too_many_arguments, reason = "internal TUIC dial wiring")]
async fn connect_new(
    cfg: Arc<Config>,
    session: Arc<ParkingMutex<Option<SessionTicket>>>,
    session_generation: Arc<AtomicU>,
    generation: Uint,
    server: ServerTarget,
    mut addrs: Vec<SocketAddr>,
    idle_timeout: Duration,
    orphan_fin_grace: Duration,
) -> Result<ConnHandle> {
    if addrs.is_empty() {
        return Err(Error::Resolve(format!(
            "TUIC server {} resolved to no address",
            cfg.server_addr
        )));
    }
    prioritize_ticket_peer(
        &mut addrs,
        session.lock().as_ref().map(|ticket| ticket.peer),
    );
    let mut last_error = None;
    for addr in addrs {
        match timeout(
            cfg.request_timeout.max(CONNECT_TIMEOUT),
            connect_addr(
                &cfg,
                &session,
                &session_generation,
                generation,
                &server,
                addr,
                None,
                idle_timeout,
                orphan_fin_grace,
            ),
        )
        .await
        {
            Ok(Ok(handle)) => return Ok(handle),
            Ok(Err(e)) => last_error = remember(last_error, e),
            Err(_) => {
                last_error = remember(
                    last_error,
                    Error::quic(format!("TUIC connect timeout to {addr}")),
                );
            }
        }
    }
    Err(last_error.unwrap_or_else(|| Error::Resolve("no TUIC address".into())))
}

/// Prefer the peer that issued the cached ticket so a dual-stack host with
/// one blackholed family does not keep installing 0-RTT against it.
fn prioritize_ticket_peer(addrs: &mut Vec<SocketAddr>, ticket_peer: Option<SocketAddr>) {
    let Some(ticket_peer) = ticket_peer else {
        return;
    };
    if let Some(pos) = addrs
        .iter()
        .position(|addr| meow_common::canonical_socket_addr(*addr) == ticket_peer)
    {
        let peer = addrs.remove(pos);
        addrs.insert(0, peer);
    }
}

fn parse_ip_literal(name: &str) -> Option<IpAddr> {
    let bare = name
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(name);
    bare.parse::<IpAddr>().ok()
}

#[allow(clippy::too_many_arguments, reason = "internal TUIC dial wiring")]
async fn connect_addr(
    cfg: &Config,
    session: &Arc<ParkingMutex<Option<SessionTicket>>>,
    session_generation: &Arc<AtomicU>,
    generation: Uint,
    server: &ServerTarget,
    peer: SocketAddr,
    socket_io: Option<Box<dyn SocketIo>>,
    idle_timeout: Duration,
    orphan_fin_grace: Duration,
) -> Result<ConnHandle> {
    let peer = meow_common::canonical_socket_addr(peer);
    let (socket, local, mtu_hint) = match socket_io {
        Some(io) => {
            let local = io.local_addr_hint().unwrap_or_else(|| {
                SocketAddr::new(
                    if peer.is_ipv6() {
                        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                    } else {
                        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                    },
                    0,
                )
            });
            let mtu_hint = io.mtu_hint();
            (DriverSocket::Io { io, peer }, local, mtu_hint)
        }
        None => {
            let socket = meow_common::bind_udp_for_peer(peer.ip())
                .await
                .map_err(Error::Io)?;
            meow_common::enlarge_udp_recv_buffer(&socket);
            let local = socket.local_addr().map_err(Error::Io)?;
            (DriverSocket::Raw(socket), local, None)
        }
    };

    let explicit_name = cfg.server_name.trim();
    let name = if cfg.disable_sni {
        None
    } else if explicit_name.is_empty() {
        Some(server.host.clone())
    } else {
        Some(explicit_name.to_string())
    };
    let verify_ip = name.as_deref().and_then(parse_ip_literal);
    let connect_name = name.as_deref().filter(|_| verify_ip.is_none());
    let mut quic_config = tls::build_quiche_config(cfg, verify_ip)?;
    if let Some(mtu) = mtu_hint {
        quic_config.set_max_send_udp_payload_size(mtu);
    }
    let mut scid = rand::random::<[u8; quiche::MAX_CONN_ID_LEN]>();
    if scid.iter().all(|byte| *byte == 0) {
        scid[0] = 1;
    }
    let scid = quiche::ConnectionId::from_ref(&scid);
    let mut conn = quiche::connect(connect_name, &scid, local, peer, &mut quic_config)
        .map_err(|e| Error::quic(format!("quiche connect: {e}")))?;
    let mut early_capable = false;
    if cfg.zero_rtt {
        let cached = { session.lock().clone() };
        if let Some(cached) = cached.filter(|ticket| ticket.peer == peer) {
            match conn.set_session(&cached.bytes) {
                Ok(()) => early_capable = true,
                Err(e) => {
                    warn!("tuic: cached TLS session unusable, clearing it: {e}");
                    let mut slot = session.lock();
                    if slot
                        .as_ref()
                        .is_some_and(|ticket| ticket.peer == peer && ticket.bytes == cached.bytes)
                    {
                        *slot = None;
                    }
                }
            }
        }
    }
    debug!("TUIC connecting to {} via {}", server.host, peer);
    driver::spawn(
        cfg,
        socket,
        local,
        peer,
        conn,
        Arc::clone(session),
        Arc::clone(session_generation),
        generation,
        early_capable,
        idle_timeout,
        orphan_fin_grace,
    )
    .await
}

async fn dial_server_association(
    cfg: &Config,
    server: &ServerTarget,
    dialer: &Arc<dyn TcpDialer>,
) -> Result<(Arc<dyn ProxyPacketConn>, SocketAddr)> {
    let dial_host = cfg
        .server_ip
        .map_or_else(|| server.host.clone(), |ip| ip.to_string());
    let target = UdpTarget::named(&dial_host, server.port);
    match crate::dialer::dial_udp_with_name_fallback(
        dialer.as_ref(),
        target,
        false,
        true,
        "tuic",
        || resolve_server_host(cfg, server),
    )
    .await
    {
        Ok((conn, _, peer)) => Ok((conn, peer)),
        Err(crate::dialer::UdpNameFallbackError::Resolve(e)) => Err(e),
        Err(crate::dialer::UdpNameFallbackError::Dial { error, .. }) => Err(Error::Io(error)),
        Err(crate::dialer::UdpNameFallbackError::NoCandidates) => Err(Error::Resolve(format!(
            "tuic: {}:{} resolved to no address",
            server.host, server.port
        ))),
    }
}

pub struct UdpSession {
    session_id: u16,
    cmd_tx: mpsc::Sender<Cmd>,
    packets: tokio::sync::Mutex<mpsc::Receiver<InboundUdp>>,
    close: UdpCloseState,
    request_timeout: Duration,
}

impl UdpSession {
    pub async fn send(&self, data: &[u8], target: &Target) -> Result<usize> {
        if self.close.is_closed() {
            return Err(Error::Closed);
        }
        let (done_tx, done_rx) = oneshot::channel();
        timeout(self.request_timeout, async {
            self.cmd_tx
                .send(Cmd::SendUdp {
                    session_id: self.session_id,
                    target: target.clone(),
                    data: data.to_vec(),
                    done: done_tx,
                })
                .await
                .map_err(|_| Error::Closed)?;
            done_rx.await.map_err(|_| Error::Closed)?
        })
        .await
        .map_err(|_| Error::quic("TUIC UDP send timeout"))??;
        Ok(data.len())
    }

    pub(crate) async fn recv(&self) -> Option<InboundUdp> {
        self.packets.lock().await.recv().await
    }

    pub fn close(&self) {
        if self.close.is_closed() {
            return;
        }
        self.close.close();
        let _ = self.cmd_tx.try_send(Cmd::UnregisterUdp {
            session_id: self.session_id,
        });
    }

    /// Wait until the driver has flushed every datagram accepted before the
    /// close/unregister command (used when this conn fronts a dialer-proxy).
    pub(crate) async fn quiesce(&self) {
        let (done_tx, done_rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(Cmd::Quiesce {
                done: done_tx,
                target: QuiesceTarget::Session(self.session_id),
            })
            .await
            .is_ok()
        {
            let _ = done_rx.await;
        }
    }
}

impl Drop for UdpSession {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remember_prefers_errno_over_context_only_errors() {
        let emfile = Error::Io(std::io::Error::from_raw_os_error(1));
        let timeout_err = Error::Quic("connect timeout".into());
        assert!(matches!(
            remember(Some(emfile), timeout_err),
            Some(Error::Io(_))
        ));
        assert!(matches!(
            remember(
                Some(Error::Quic("connect timeout".into())),
                Error::Io(std::io::Error::from_raw_os_error(1)),
            ),
            Some(Error::Io(_))
        ));
    }

    #[test]
    fn parse_ip_literal_strips_ipv6_brackets() {
        assert_eq!(
            parse_ip_literal("[2001:db8::1]"),
            Some("2001:db8::1".parse::<IpAddr>().unwrap())
        );
        assert_eq!(parse_ip_literal("example.com"), None);
    }

    #[tokio::test]
    async fn reset_clears_cached_session_and_bumps_generation() {
        let client = Arc::new(TuicClient::new(test_cfg(), 1));
        *client.session.lock() = Some(SessionTicket {
            peer: "127.0.0.1:443".parse().unwrap(),
            bytes: vec![1, 2, 3],
        });
        let before = client.generation();
        assert!(!client.reset(), "no cached handles to drop");
        assert_eq!(client.generation(), before.wrapping_add(1));
        assert!(!client.has_cached_session());
        assert!(!client.last_connection_early_data());
    }

    #[tokio::test]
    async fn ip_override_skips_server_dns() {
        let mut cfg = test_cfg();
        cfg.server_addr = "unresolvable.invalid:443".into();
        cfg.server_ip = Some("127.0.0.1".parse().unwrap());
        let server = ServerTarget::parse(&cfg.server_addr).unwrap();
        let addrs = resolve_server_host(&cfg, &server).await.unwrap();
        assert_eq!(addrs, vec!["127.0.0.1:443".parse().unwrap()]);
    }

    #[test]
    fn server_target_rejects_unbracketed_ipv6() {
        assert!(ServerTarget::parse("2001:db8::1:443").is_err());
        assert_eq!(
            ServerTarget::parse("[2001:db8::1]:443").unwrap().host,
            "2001:db8::1"
        );
    }

    #[test]
    fn cached_ticket_peer_is_prioritized() {
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let v4: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let mut addrs = vec![v6, v4];
        prioritize_ticket_peer(&mut addrs, Some(v4));
        assert_eq!(addrs[0], v4);
        let mut unchanged = vec![v6, v4];
        prioritize_ticket_peer(&mut unchanged, None);
        assert_eq!(unchanged[0], v6);
    }

    fn test_cfg() -> Config {
        Config {
            server_addr: "192.0.2.1:443".into(),
            server_ip: None,
            server_name: String::new(),
            disable_sni: false,
            uuid: [0; 16],
            password: "pw".into(),
            insecure: true,
            alpn: Vec::new(),
            congestion_control: "cubic".into(),
            udp_relay_mode: super::super::config::UdpRelayMode::Native,
            zero_rtt: false,
            heartbeat_interval: Duration::from_secs(10),
            request_timeout: Duration::from_secs(1),
        }
    }

    #[tokio::test]
    async fn concurrent_slot_dials_return_the_same_live_handle() {
        let client = Arc::new(TuicClient::new(test_cfg(), 1));
        let connects = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(tokio::sync::Notify::new());
        let (handle, _cmd_rx) = driver::test_handle();
        let handle_holder = Arc::new(ParkingMutex::new(Some(handle)));

        let c1 = Arc::clone(&client);
        let conn1 = Arc::clone(&connects);
        let enter1 = Arc::clone(&entered);
        let holder1 = Arc::clone(&handle_holder);
        let t1 = tokio::spawn(async move {
            c1.slot_handle_inner(
                0,
                || async {
                    Prepared::Direct(Ok((
                        ServerTarget {
                            host: "x".into(),
                            port: 1,
                        },
                        vec![],
                    )))
                },
                |_prepared, _generation| {
                    let conn1 = Arc::clone(&conn1);
                    let enter1 = Arc::clone(&enter1);
                    let holder1 = Arc::clone(&holder1);
                    async move {
                        conn1.fetch_add(1, Ordering::SeqCst);
                        enter1.notify_one();
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        Ok(holder1.lock().take().expect("one handle"))
                    }
                },
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(1), entered.notified())
            .await
            .expect("first dial entered");
        let c2 = Arc::clone(&client);
        let conn2 = Arc::clone(&connects);
        let t2 = tokio::spawn(async move {
            c2.slot_handle_inner(
                0,
                || async {
                    Prepared::Direct(Ok((
                        ServerTarget {
                            host: "x".into(),
                            port: 1,
                        },
                        vec![],
                    )))
                },
                |_prepared, _generation| {
                    let conn2 = Arc::clone(&conn2);
                    async move {
                        conn2.fetch_add(1, Ordering::SeqCst);
                        panic!("second concurrent dial must reuse the live slot");
                    }
                },
            )
            .await
        });
        let (h1, h2) = tokio::join!(t1, t2);
        let h1 = h1.unwrap().unwrap();
        let h2 = h2.unwrap().unwrap();
        assert!(Arc::ptr_eq(&h1, &h2), "both callers share one live handle");
        assert_eq!(connects.load(Ordering::SeqCst), 1, "no duplicate dial");
    }

    #[tokio::test(start_paused = true)]
    async fn tcp_connect_shares_single_timeout_budget_across_admit_and_wait_connected() {
        let mut cfg = test_cfg();
        cfg.request_timeout = Duration::from_millis(200);
        let client = TuicClient::new(cfg, 1);
        let (handle, mut cmd_rx) = driver::test_handle();
        let cmd_tx = handle.cmd_tx.clone();
        *client.slots[0].lock().await = Some((Arc::new(handle), client.generation()));

        let fake_driver = tokio::spawn(async move {
            let Some(Cmd::OpenTcp { reply, .. }) = cmd_rx.recv().await else {
                panic!("expected OpenTcp command");
            };
            // Each stage is 120ms (< 200ms), but combined 240ms exceeds the
            // single 200ms request_timeout budget.
            tokio::time::sleep(Duration::from_millis(120)).await;
            let (_read_tx, read_rx) = mpsc::channel(1);
            let (connected_tx, connected_rx) = oneshot::channel();
            let stream = DuplexStream::new(
                0,
                read_rx,
                Arc::new(tokio::sync::Notify::new()),
                cmd_tx,
                Arc::new(tokio::sync::Semaphore::new(1024)),
                connected_rx,
                Arc::new(AtomicBool::new(false)),
                Arc::new(std::sync::atomic::AtomicU8::new(
                    crate::tuic::tcp::WRITER_OPEN,
                )),
            );
            let _ = reply.send(Ok(stream));
            tokio::time::sleep(Duration::from_millis(120)).await;
            let _ = connected_tx.send(Ok(()));
        });

        let started = Instant::now();
        let target = Target::Ip("127.0.0.1:443".parse().unwrap());
        let err = client
            .tcp_connect(&target)
            .await
            .err()
            .expect("combined admit + wait_connected exceeding request_timeout must time out");
        assert!(
            matches!(err, Error::Quic(ref msg) if msg.contains("timeout")),
            "unexpected error: {err:?}"
        );
        assert_eq!(
            started.elapsed(),
            Duration::from_millis(200),
            "tcp_connect must expire at a single request_timeout deadline"
        );
        fake_driver.abort();
    }
}
