//! TUIC v5 client: connection pool, TCP stream requests and UDP sessions.

use super::config::Config;
use super::driver::{self, Cmd, ConnHandle, DriverSocket, InboundUdp, UdpCloseState};
use super::proto::Target;
use super::tcp::DuplexStream;
use super::{tls, Error, Result};
use crate::dialer::{PacketConnSocket, TcpDialer, UdpTarget};
use meow_common::ProxyPacketConn;
use meow_transport::datagram::SocketIo;
use parking_lot::Mutex;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{timeout, Duration};
use tracing::debug;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default TUIC QUIC connection pool width (`quic-connections`).
pub const DEFAULT_QUIC_CONNECTIONS: usize = 2;
/// Maximum TUIC QUIC connection pool width.
pub const MAX_QUIC_CONNECTIONS: usize = 8;

struct ServerTarget {
    host: String,
    port: u16,
}

impl ServerTarget {
    fn parse(server_addr: &str) -> Result<Self> {
        let trimmed = server_addr.trim();
        if let Ok(addr) = trimmed.parse::<SocketAddr>() {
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
        Ok(Self {
            host: host.to_string(),
            port,
        })
    }
}

/// How the QUIC connection reaches the server.
enum Connect {
    Raw,
    Dialer(Arc<dyn TcpDialer>),
}

/// A pooled TUIC v5 client multiplexing TCP streams and UDP sessions over
/// lazily (re)connected QUIC connections.
pub struct TuicClient {
    cfg: Arc<Config>,
    connect: Connect,
    slots: Box<[Mutex<Option<Arc<ConnHandle>>>]>,
    generation: AtomicU64,
    next_slot: AtomicUsize,
    session: Arc<Mutex<Option<Vec<u8>>>>,
    last_early_data: AtomicBool,
}

impl TuicClient {
    /// Create a client for a resolved TUIC configuration.
    pub fn new(cfg: Config, connections: usize) -> Self {
        Self::with_connect(cfg, Connect::Raw, connections)
    }

    /// Create a client whose QUIC connections ride a `dialer-proxy` front
    /// UDP association.
    pub fn with_dialer(cfg: Config, dialer: Arc<dyn TcpDialer>, connections: usize) -> Self {
        Self::with_connect(cfg, Connect::Dialer(dialer), connections)
    }

    fn with_connect(cfg: Config, connect: Connect, connections: usize) -> Self {
        let connections = connections.clamp(1, MAX_QUIC_CONNECTIONS);
        Self {
            cfg: Arc::new(cfg),
            connect,
            slots: (0..connections).map(|_| Mutex::new(None)).collect(),
            generation: AtomicU64::new(0),
            next_slot: AtomicUsize::new(0),
            session: Arc::new(Mutex::new(None)),
            last_early_data: AtomicBool::new(false),
        }
    }

    /// Drop every cached QUIC connection; the next dial reconnects.
    pub fn reset(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        for slot in &self.slots {
            *slot.lock() = None;
        }
    }

    async fn handle(&self) -> Result<Arc<ConnHandle>> {
        let count = self.slots.len();
        let start = self.next_slot.fetch_add(1, Ordering::Relaxed) % count;
        let mut last_error = None;
        for offset in 0..count {
            let idx = (start + offset) % count;
            let cached = { self.slots[idx].lock().clone() };
            if let Some(handle) = cached {
                if handle.is_active() {
                    return Ok(handle);
                }
                *self.slots[idx].lock() = None;
            }
            let generation = self.generation.load(Ordering::Acquire);
            match self.connect().await {
                Ok(handle) => {
                    self.last_early_data
                        .store(handle.early_data, Ordering::Release);
                    let handle = Arc::new(handle);
                    let mut slot = self.slots[idx].lock();
                    if self.generation.load(Ordering::Acquire) != generation {
                        drop(slot);
                        continue;
                    }
                    *slot = Some(Arc::clone(&handle));
                    return Ok(handle);
                }
                Err(e) => last_error = Some(e),
            }
        }
        Err(last_error.unwrap_or(Error::Closed))
    }

    async fn connect(&self) -> Result<ConnHandle> {
        match &self.connect {
            Connect::Raw => {
                let server = ServerTarget::parse(&self.cfg.server_addr)?;
                let addrs = resolve_server_host(&server).await?;
                if addrs.is_empty() {
                    return Err(Error::Resolve(format!(
                        "TUIC server {} resolved to no address",
                        self.cfg.server_addr
                    )));
                }
                let mut last_error = None;
                for addr in addrs {
                    match timeout(
                        self.cfg.request_timeout.max(CONNECT_TIMEOUT),
                        self.connect_addr(&server, addr, None),
                    )
                    .await
                    {
                        Ok(Ok(handle)) => return Ok(handle),
                        Ok(Err(e)) => last_error = Some(e),
                        Err(_) => {
                            last_error =
                                Some(Error::quic(format!("TUIC connect timeout to {addr}")));
                        }
                    }
                }
                Err(last_error.unwrap_or_else(|| Error::Resolve("no TUIC address".into())))
            }
            Connect::Dialer(dialer) => {
                let server = ServerTarget::parse(&self.cfg.server_addr)?;
                let bound = async {
                    let (conn, peer) = dial_server_association(&server, dialer).await?;
                    Ok::<_, Error>((conn, peer))
                };
                let (conn, peer) = timeout(self.cfg.request_timeout.max(CONNECT_TIMEOUT), bound)
                    .await
                    .map_err(|_| Error::quic("TUIC dialer-proxy association timeout"))??;
                let socket: Box<dyn SocketIo> = Box::new(PacketConnSocket::new(conn, peer));
                timeout(
                    self.cfg.request_timeout.max(CONNECT_TIMEOUT),
                    self.connect_addr(&server, peer, Some(socket)),
                )
                .await
                .map_err(|_| Error::quic("TUIC connect timeout over dialer-proxy"))?
            }
        }
    }

    async fn connect_addr(
        &self,
        server: &ServerTarget,
        peer: SocketAddr,
        socket_io: Option<Box<dyn SocketIo>>,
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

        let explicit_name = self.cfg.server_name.trim();
        let name = if self.cfg.disable_sni {
            None
        } else if explicit_name.is_empty() {
            Some(server.host.clone())
        } else {
            Some(explicit_name.to_string())
        };
        let verify_ip = name.as_deref().and_then(|host| host.parse::<IpAddr>().ok());
        let connect_name = name.as_deref().filter(|_| verify_ip.is_none());
        let mut quic_config = tls::build_quiche_config(&self.cfg, verify_ip)?;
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
        if self.cfg.zero_rtt {
            let session = self.session.lock().clone();
            if let Some(session) = session {
                conn.set_session(&session)
                    .map_err(|e| Error::quic(format!("TUIC session resume: {e}")))?;
            }
        }
        debug!("TUIC connecting to {} via {}", server.host, peer);
        driver::spawn(&self.cfg, socket, local, conn, Arc::clone(&self.session)).await
    }

    /// Open a proxied TCP command stream to `target`.
    pub async fn tcp_connect(&self, target: &Target) -> Result<DuplexStream> {
        let handle = self.handle().await?;
        let (reply_tx, reply_rx) = oneshot::channel();
        timeout(self.cfg.request_timeout, async {
            handle
                .cmd_tx
                .send(Cmd::OpenTcp {
                    target: target.clone(),
                    reply: reply_tx,
                })
                .await
                .map_err(|_| Error::Closed)?;
            let mut stream = reply_rx.await.map_err(|_| Error::Closed)??;
            stream.wait_connected().await?;
            Ok(stream)
        })
        .await
        .map_err(|_| Error::quic("TUIC TCP connect timeout"))?
    }

    /// Register a new UDP association on the connection.
    pub async fn udp_session(&self) -> Result<UdpSession> {
        let handle = self.handle().await?;
        let close = UdpCloseState::new();
        let (reply_tx, reply_rx) = oneshot::channel();
        timeout(self.cfg.request_timeout, async {
            handle
                .cmd_tx
                .send(Cmd::RegisterUdp {
                    reply: reply_tx,
                    close,
                })
                .await
                .map_err(|_| Error::Closed)?;
            reply_rx.await.map_err(|_| Error::Closed)?
        })
        .await
        .map_err(|_| Error::quic("TUIC UDP associate timeout"))?
        .map(|registration| {
            let (session_id, packets, close) = registration.into_parts();
            UdpSession {
                session_id,
                cmd_tx: handle.cmd_tx.clone(),
                packets: tokio::sync::Mutex::new(packets),
                close,
            }
        })
    }

    /// Whether the most recently established connection authenticated inside
    /// QUIC 0-RTT early data.
    pub fn last_connection_early_data(&self) -> bool {
        self.last_early_data.load(Ordering::Acquire)
    }

    /// Whether a resumable TLS session ticket has been cached.
    pub fn has_cached_session(&self) -> bool {
        self.session.lock().is_some()
    }
}

async fn resolve_server_host(server: &ServerTarget) -> Result<Vec<SocketAddr>> {
    meow_common::resolve_host_all(&server.host, server.port)
        .await
        .map_err(|e| {
            if meow_common::MeowError::io_errno_backed(&e) {
                Error::Io(e)
            } else {
                Error::Resolve(format!("{}:{}: {e}", server.host, server.port))
            }
        })
}

async fn dial_server_association(
    server: &ServerTarget,
    dialer: &Arc<dyn TcpDialer>,
) -> Result<(Arc<dyn ProxyPacketConn>, SocketAddr)> {
    let target = UdpTarget::named(&server.host, server.port);
    match crate::dialer::dial_udp_with_name_fallback(
        dialer.as_ref(),
        target,
        false,
        true,
        "tuic",
        || resolve_server_host(server),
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

/// One TUIC UDP association.
pub struct UdpSession {
    session_id: u16,
    cmd_tx: mpsc::Sender<Cmd>,
    packets: tokio::sync::Mutex<mpsc::Receiver<InboundUdp>>,
    close: UdpCloseState,
}

impl UdpSession {
    /// Send one UDP payload to `target` (fragmented by the driver as needed).
    pub async fn send(&self, data: &[u8], target: &Target) -> Result<usize> {
        if self.close.is_closed() {
            return Err(Error::Closed);
        }
        let (done_tx, done_rx) = oneshot::channel();
        self.cmd_tx
            .send(Cmd::SendUdp {
                session_id: self.session_id,
                target: target.clone(),
                data: data.to_vec(),
                done: done_tx,
            })
            .await
            .map_err(|_| Error::Closed)?;
        done_rx.await.map_err(|_| Error::Closed)??;
        Ok(data.len())
    }

    /// Receive the next complete UDP datagram and its source address.
    pub(crate) async fn recv(&self) -> Option<InboundUdp> {
        self.packets.lock().await.recv().await
    }

    /// Close this UDP association and send Dissociate.
    pub fn close(&self) {
        if self.close.is_closed() {
            return;
        }
        self.close.close();
        let _ = self.cmd_tx.try_send(Cmd::UnregisterUdp {
            session_id: self.session_id,
        });
    }
}
