use meow_common::{metadata_ip_literal, ConnType, Metadata, Network, TcpKeepaliveConfig};
use meow_proxy::shadowsocks_fast::{is_aead_v1, SsFastServerStream};
use meow_transport::simple_obfs::server::{HttpObfsServer, TlsObfsServer};
use meow_tunnel::{route_inbound_tcp, route_inbound_tcp_conn, ResolvedTarget, Tunnel};
use shadowsocks::config::{ReplayAttackPolicy, ServerConfig, ServerType};
use shadowsocks::context::Context;
use shadowsocks::crypto::CipherKind;
use shadowsocks::net::TcpListener as SsTcpListener;
use shadowsocks::relay::tcprelay::ProxyServerStream;
use shadowsocks::relay::udprelay::proxy_socket::UdpSocketType;
use shadowsocks::relay::udprelay::DatagramSocket;
use shadowsocks::relay::Address;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tracing::{debug, error, info, warn};

use crate::DEFAULT_HANDSHAKE_TIMEOUT;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsObfsMode {
    Http,
    Tls,
}

type ObfsKind = Option<SsObfsMode>;

pub const DEFAULT_MAX_CONNECTIONS: usize = 256;

/// Caps concurrent active-probing drains independently so unauthenticated 1-byte probes cannot starve `max_connections`.
const MAX_FAILED_HANDSHAKE_DRAINS: usize = 64;

pub struct ShadowsocksListener {
    tunnel: Tunnel,
    listen_addr: SocketAddr,
    name: String,
    svr_cfg: Arc<ServerConfig>,
    /// Kept separately from `svr_cfg` so `bind_udp` can rebuild `ServerConfig` on the resolved ephemeral TCP port.
    password: String,
    method: CipherKind,
    ctx: shadowsocks::context::SharedContext,
    udp: bool,
    obfs: ObfsKind,
    max_connections: usize,
    tcp_keepalive: TcpKeepaliveConfig,
    route_override: Option<meow_common::InboundRouteOverride>,
    client_acl: Option<Arc<meow_common::LanAcl>>,
    /// `SO_MARK` for the separately bound UDP relay socket (Linux only).
    routing_mark: Option<u32>,
}

const MAX_DROPPED_PER_POLL: usize = 64;

pub struct AclUdpSocket {
    inner: shadowsocks::net::UdpSocket,
    client_acl: Option<Arc<meow_common::LanAcl>>,
}

impl AclUdpSocket {
    fn new(
        inner: shadowsocks::net::UdpSocket,
        client_acl: Option<Arc<meow_common::LanAcl>>,
    ) -> Self {
        Self { inner, client_acl }
    }
}

impl DatagramSocket for AclUdpSocket {
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        DatagramSocket::local_addr(&self.inner)
    }
}

impl DatagramReceive for AclUdpSocket {
    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        DatagramReceive::poll_recv(&self.inner, cx, buf)
    }

    fn poll_recv_from(
        &self,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<SocketAddr>> {
        let Some(acl) = &self.client_acl else {
            return DatagramReceive::poll_recv_from(&self.inner, cx, buf);
        };
        let filled_before = buf.filled().len();
        for _ in 0..MAX_DROPPED_PER_POLL {
            match DatagramReceive::poll_recv_from(&self.inner, cx, buf) {
                Poll::Ready(Ok(src)) => {
                    if acl.allows(src.ip()) {
                        return Poll::Ready(Ok(src));
                    }
                    buf.set_filled(filled_before);
                }
                other => return other,
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn poll_recv_ready(&self, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        DatagramReceive::poll_recv_ready(&self.inner, cx)
    }
}

impl DatagramSend for AclUdpSocket {
    fn poll_send(&self, cx: &mut TaskContext<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        DatagramSend::poll_send(&self.inner, cx, buf)
    }

    fn poll_send_to(
        &self,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
        target: SocketAddr,
    ) -> Poll<std::io::Result<usize>> {
        DatagramSend::poll_send_to(&self.inner, cx, buf, target)
    }

    fn poll_send_ready(&self, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        DatagramSend::poll_send_ready(&self.inner, cx)
    }
}

#[cfg(unix)]
impl std::os::fd::AsRawFd for AclUdpSocket {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.inner.as_raw_fd()
    }
}

type ListenerBuildResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn parse_listener_cipher(cipher: &str) -> ListenerBuildResult<CipherKind> {
    let normalized = meow_proxy::shadowsocks_adapter::normalize_ss_cipher(cipher);
    normalized.parse::<CipherKind>().map_err(|_| {
        Box::new(meow_common::MeowError::Config(
            "ss listener: unknown cipher".to_string(),
        )) as Box<dyn std::error::Error + Send + Sync>
    })
}

fn build_server_config(
    listen_addr: SocketAddr,
    password: &str,
    cipher: &str,
) -> ListenerBuildResult<(CipherKind, ServerConfig)> {
    let method = parse_listener_cipher(cipher)?;
    let svr_cfg = ServerConfig::new(listen_addr, password, method).map_err(|e| {
        // Sanitize error so base64 key material is never exposed.
        Box::new(meow_common::MeowError::Config(format!(
            "ss listener: invalid config: {}",
            meow_proxy::shadowsocks_adapter::sanitize_server_config_error(&e)
        ))) as Box<dyn std::error::Error + Send + Sync>
    })?;
    Ok((method, svr_cfg))
}

pub fn validate_listener_material(cipher: &str, password: &str) -> ListenerBuildResult<()> {
    let probe_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    build_server_config(probe_addr, password, cipher).map(|_| ())
}

impl ShadowsocksListener {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tunnel: Tunnel,
        listen_addr: SocketAddr,
        name: String,
        cipher: &str,
        password: &str,
        udp: bool,
        obfs: ObfsKind,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let (method, svr_cfg) = build_server_config(listen_addr, password, cipher)?;
        let mut raw_ctx = Context::new(ServerType::Server);
        // Reject replayed salts in production (SIP022 §2.1/§4 and AEAD-v1 probing defense).
        raw_ctx.set_replay_attack_policy(ReplayAttackPolicy::Reject);
        let ctx = shadowsocks::context::SharedContext::new(raw_ctx);
        Ok(Self {
            tunnel,
            listen_addr,
            name,
            svr_cfg: Arc::new(svr_cfg),
            password: password.to_string(),
            method,
            ctx,
            udp,
            obfs,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            tcp_keepalive: TcpKeepaliveConfig::default(),
            route_override: None,
            client_acl: None,
            routing_mark: None,
        })
    }

    /// `0` disables the cap (shared by TCP connections and UDP flows).
    pub fn with_max_connections(mut self, max: usize) -> Self {
        self.max_connections = max;
        self
    }

    pub fn with_tcp_keepalive(mut self, cfg: TcpKeepaliveConfig) -> Self {
        self.tcp_keepalive = cfg;
        self
    }

    pub fn with_route_override(mut self, ov: Option<meow_common::InboundRouteOverride>) -> Self {
        self.route_override = ov;
        self
    }

    pub fn with_client_acl(mut self, acl: Option<Arc<meow_common::LanAcl>>) -> Self {
        self.client_acl = acl;
        self
    }

    pub fn with_routing_mark(mut self, mark: Option<u32>) -> Self {
        self.routing_mark = mark;
        self
    }

    /// Split from [`Self::run_on`] so UDP bind failures surface before spawning; returns `None` when UDP is off or obfs is set.
    pub async fn bind_udp(
        &self,
        bound: SocketAddr,
    ) -> Result<
        Option<shadowsocks::ProxySocket<AclUdpSocket>>,
        Box<dyn std::error::Error + Send + Sync>,
    > {
        if !self.udp {
            return Ok(None);
        }
        if self.obfs.is_some() {
            warn!(
                "ss listener '{}': simple-obfs is TCP-only; UDP relay disabled",
                self.name
            );
            return Ok(None);
        }
        let udp_cfg =
            ServerConfig::new(bound, self.password.clone(), self.method).map_err(|e| {
                meow_common::MeowError::Config(format!(
                    "udp server config: {}",
                    meow_proxy::shadowsocks_adapter::sanitize_server_config_error(&e)
                ))
            })?;
        let raw_udp = shadowsocks::net::UdpSocket::listen_with_opts(
            &bound,
            shadowsocks::net::AcceptOpts::default(),
        )
        .await
        .map_err(|e| format!("udp bind failed: {e}"))?;
        let udp_sock = shadowsocks::ProxySocket::from_socket(
            UdpSocketType::Server,
            Arc::clone(&self.ctx),
            &udp_cfg,
            AclUdpSocket::new(raw_udp, self.client_acl.clone()),
        );
        #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
        if let Some(mark) = self.routing_mark {
            use std::os::fd::AsRawFd;
            meow_common::set_listener_socket_mark(udp_sock.as_raw_fd(), mark)
                .map_err(|e| format!("routing-mark {mark}: {e} (SO_MARK needs CAP_NET_ADMIN)"))?;
        }
        #[cfg(not(all(target_os = "linux", not(target_env = "ohos"))))]
        let _ = self.routing_mark;
        info!(
            "Shadowsocks listener '{}' UDP on {} (cipher={})",
            self.name, bound, self.method
        );
        Ok(Some(udp_sock))
    }

    pub async fn run_on(
        &self,
        listener: TcpListener,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let bound = listener.local_addr().unwrap_or(self.listen_addr);
        let udp_sock = self.bind_udp(bound).await?;
        self.run_on_udp(listener, udp_sock).await
    }

    /// `udp_sock` must come from [`Self::bind_udp`] on `listener.local_addr()`.
    pub async fn run_on_udp(
        &self,
        listener: TcpListener,
        udp_sock: Option<shadowsocks::ProxySocket<AclUdpSocket>>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let bound = listener.local_addr().unwrap_or(self.listen_addr);
        let _local_tcp_guard = crate::register_tcp_listener(&self.tunnel, &listener, bound);
        info!(
            "Shadowsocks listener '{}' on {} (cipher={}, udp={}, obfs={:?})",
            self.name,
            bound,
            self.svr_cfg.method(),
            self.udp,
            self.obfs,
        );

        let ss_listener =
            SsTcpListener::from_listener(listener, shadowsocks::net::AcceptOpts::default())?;

        let _udp_relay_guard = udp_sock.map(|udp_sock| {
            let tunnel = self.tunnel.clone();
            let name = self.name.clone();
            let in_port = bound.port();
            let max_flows = self.max_connections;
            // SIP022 §3.2.2: server must mint a random CSPRNG session ID per relay session.
            let session_ids = ServerSessionIds::new(Arc::clone(&self.ctx), self.method);
            let route_override = self.route_override.clone();
            crate::udp_guard::AbortOnDrop(
                tokio::spawn(async move {
                    run_udp_relay(
                        tunnel,
                        udp_sock,
                        session_ids,
                        name,
                        in_port,
                        max_flows,
                        route_override,
                    )
                    .await;
                })
                .abort_handle(),
            )
        });

        let sem: Option<Arc<Semaphore>> =
            (self.max_connections > 0).then(|| Arc::new(Semaphore::new(self.max_connections)));

        // simple-obfs wraps the raw TcpStream outside SS; accept_loop is monomorphised per stream type.
        let in_port = bound.port();
        match self.obfs {
            None => {
                self.accept_loop::<TcpStream, _>(ss_listener, |t| t, sem, in_port)
                    .await
            }
            Some(SsObfsMode::Http) => {
                self.accept_loop::<HttpObfsServer<TcpStream>, _>(
                    ss_listener,
                    HttpObfsServer::new,
                    sem,
                    in_port,
                )
                .await
            }
            Some(SsObfsMode::Tls) => {
                self.accept_loop::<TlsObfsServer<TcpStream>, _>(
                    ss_listener,
                    TlsObfsServer::new,
                    sem,
                    in_port,
                )
                .await
            }
        }
    }

    async fn accept_loop<S, F>(
        &self,
        ss_listener: SsTcpListener,
        map: F,
        sem: Option<Arc<Semaphore>>,
        in_port: u16,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + Sync + RawDrainStream + 'static,
        F: Fn(TcpStream) -> S + Clone + Send + Sync + 'static,
    {
        let fast_v1 = is_aead_v1(self.method);
        let map = {
            let ka = self.tcp_keepalive;
            let name: Arc<str> = self.name.as_str().into();
            let inner = map;
            move |t: TcpStream| {
                crate::tcp_posture::apply(&t, ka, &name);
                inner(t)
            }
        };
        let drain_sem = Arc::new(Semaphore::new(MAX_FAILED_HANDSHAKE_DRAINS));
        let mut warned_saturated = false;
        let mut accept_backoff = meow_common::ErrorBackoff::new();
        loop {
            let (raw_stream, peer) = match ss_listener.accept().await {
                Ok(v) => {
                    accept_backoff.succeeded();
                    v
                }
                Err(e) => {
                    if accept_backoff.failed(&e).await {
                        error!("ss listener '{}' accept error: {}", self.name, e);
                    } else {
                        debug!("ss listener '{}' accept error: {}", self.name, e);
                    }
                    continue;
                }
            };

            if let Some(acl) = &self.client_acl {
                if !acl.allows(peer.ip()) {
                    debug!(
                        "ss listener '{}' dropped {peer}: rejected by client ACL",
                        self.name
                    );
                    continue;
                }
            }

            let mut permit = if let Some(sem) = &sem {
                let sem = Arc::clone(sem);
                if sem.available_permits() == 0 && !warned_saturated {
                    warn!(
                        "ss listener '{}' saturated at {} concurrent connections; new clients will queue",
                        self.name, self.max_connections
                    );
                    warned_saturated = true;
                }
                match sem.acquire_owned().await {
                    Ok(p) => {
                        if warned_saturated {
                            debug!("ss listener '{}' has free capacity again", self.name);
                            warned_saturated = false;
                        }
                        Some(p)
                    }
                    Err(_) => return Ok(()),
                }
            } else {
                None
            };

            let mapped = map(raw_stream);
            let ss = if fast_v1 {
                AcceptedStream::FastV1(SsFastServerStream::new(
                    mapped,
                    self.method,
                    self.svr_cfg.key(),
                    Arc::clone(&self.ctx),
                ))
            } else {
                AcceptedStream::Upstream(ProxyServerStream::from_stream_with_user_manager(
                    Arc::clone(&self.ctx),
                    mapped,
                    self.method,
                    self.svr_cfg.key(),
                    self.svr_cfg.clone_user_manager(),
                ))
            };

            let tunnel = self.tunnel.clone();
            let name = self.name.clone();
            let route_override = self.route_override.clone();
            let drain_sem = Arc::clone(&drain_sem);
            tokio::spawn(async move {
                match ss {
                    AcceptedStream::Upstream(mut ss) => {
                        if let Some(metadata) = handshake_and_build_metadata(
                            &mut ss,
                            peer,
                            &name,
                            in_port,
                            route_override.as_ref(),
                            &mut permit,
                            &drain_sem,
                        )
                        .await
                        {
                            route_inbound_tcp(tunnel.inner(), &mut ss, metadata, &[]).await;
                        }
                    }
                    AcceptedStream::FastV1(mut ss) => {
                        if let Some(metadata) = handshake_and_build_metadata(
                            &mut ss,
                            peer,
                            &name,
                            in_port,
                            route_override.as_ref(),
                            &mut permit,
                            &drain_sem,
                        )
                        .await
                        {
                            let conn: Box<dyn meow_common::ProxyConn> = Box::new(ss);
                            route_inbound_tcp_conn(tunnel.inner(), conn, metadata, &[]).await;
                        }
                    }
                }
                drop(permit);
            });
        }
    }
}

enum AcceptedStream<S> {
    Upstream(ProxyServerStream<S>),
    FastV1(SsFastServerStream<S>),
}

/// Exposes raw `TcpStream` to drain failed handshakes and prevent active-probing byte-boundary oracles.
trait RawDrainStream {
    fn raw_tcp_mut(&mut self) -> &mut TcpStream;
}

impl RawDrainStream for TcpStream {
    fn raw_tcp_mut(&mut self) -> &mut TcpStream {
        self
    }
}

impl RawDrainStream for HttpObfsServer<TcpStream> {
    fn raw_tcp_mut(&mut self) -> &mut TcpStream {
        self.get_mut()
    }
}

impl RawDrainStream for TlsObfsServer<TcpStream> {
    fn raw_tcp_mut(&mut self) -> &mut TcpStream {
        self.get_mut()
    }
}

trait SsHandshake {
    fn handshake(
        &mut self,
    ) -> impl std::future::Future<Output = std::io::Result<Address>> + Send + '_;

    fn raw_tcp_mut(&mut self) -> &mut TcpStream;
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + RawDrainStream> SsHandshake
    for ProxyServerStream<S>
{
    fn handshake(
        &mut self,
    ) -> impl std::future::Future<Output = std::io::Result<Address>> + Send + '_ {
        ProxyServerStream::handshake(self)
    }

    fn raw_tcp_mut(&mut self) -> &mut TcpStream {
        self.get_mut().raw_tcp_mut()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + RawDrainStream> SsHandshake
    for SsFastServerStream<S>
{
    fn handshake(
        &mut self,
    ) -> impl std::future::Future<Output = std::io::Result<Address>> + Send + '_ {
        SsFastServerStream::handshake(self)
    }

    fn raw_tcp_mut(&mut self) -> &mut TcpStream {
        self.get_mut().raw_tcp_mut()
    }
}

/// Drain peer bytes until EOF or deadline to match silent-peer lifetime against active probers.
async fn drain_failed_handshake(raw: &mut TcpStream, deadline: tokio::time::Instant) {
    let mut discard = [0u8; 1024];
    let _ = tokio::time::timeout_at(deadline, async {
        loop {
            match raw.read(&mut discard).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    })
    .await;
}

async fn handshake_and_build_metadata<S>(
    ss: &mut S,
    peer: SocketAddr,
    in_name: &str,
    in_port: u16,
    route_override: Option<&meow_common::InboundRouteOverride>,
    permit: &mut Option<tokio::sync::OwnedSemaphorePermit>,
    drain_sem: &Arc<Semaphore>,
) -> Option<Metadata>
where
    S: SsHandshake + AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let deadline = tokio::time::Instant::now() + DEFAULT_HANDSHAKE_TIMEOUT;
    let target = match tokio::time::timeout_at(deadline, ss.handshake()).await {
        Ok(Ok(addr)) => addr,
        Ok(Err(e)) => {
            debug!("ss listener handshake from {peer} failed: {e}");
            // Release main connection permit before draining so unauthenticated probes cannot exhaust `max_connections`.
            drop(permit.take());
            if e.kind() != std::io::ErrorKind::UnexpectedEof {
                if let Ok(_drain_permit) = Arc::clone(drain_sem).try_acquire_owned() {
                    drain_failed_handshake(ss.raw_tcp_mut(), deadline).await;
                }
            }
            return None;
        }
        Err(_) => {
            debug!("ss listener handshake from {peer} timed out");
            return None;
        }
    };

    // Reject non-hostname targets undialed to prevent authority-confusion routing.
    if let Address::DomainNameAddress(d, _) = &target {
        if !meow_common::is_valid_host(d) {
            debug!("ss listener from {peer}: target {d:?} is not a hostname");
            return None;
        }
    }

    let metadata = build_metadata(peer, &target, in_name, in_port, route_override);
    debug!("ss listener {} -> {}", peer, metadata.remote_address());
    Some(metadata)
}

fn build_metadata(
    peer: SocketAddr,
    target: &Address,
    in_name: &str,
    in_port: u16,
    route_override: Option<&meow_common::InboundRouteOverride>,
) -> Metadata {
    let (host, dst_ip, dst_port) = match target {
        Address::DomainNameAddress(d, port) => (
            if d.bytes().any(|b| b.is_ascii_uppercase()) {
                SmolStr::from(d.to_lowercase())
            } else {
                SmolStr::from(d.as_str())
            },
            None,
            *port,
        ),
        Address::SocketAddress(sa) => (SmolStr::default(), Some(sa.ip()), sa.port()),
    };
    let mut metadata = Metadata {
        network: Network::Tcp,
        conn_type: ConnType::Shadowsocks,
        src_ip: Some(peer.ip()),
        src_port: peer.port(),
        dst_ip,
        dst_port,
        host,
        in_name: in_name.into(),
        in_port,
        ..Default::default()
    };
    if let Some(ov) = route_override {
        ov.apply(&mut metadata);
    }
    metadata
}

use bytes::Bytes;
use meow_common::atomic::{checked_increment, AtomicU, Uint};
use meow_common::{ProxyPacketConn, ReplayWindow};
use meow_tunnel::udp::DEFAULT_UDP_IDLE;
use meow_tunnel::{MatchedRule, TunnelInner, UsingProxy};
use shadowsocks::context::SharedContext;
use shadowsocks::relay::udprelay::options::UdpSocketControlData;
use shadowsocks::relay::udprelay::proxy_socket::ProxySocketError;
use shadowsocks::relay::udprelay::{DatagramReceive, DatagramSend};
use smol_str::SmolStr;
use std::collections::HashMap;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::task::AbortHandle;

use crate::monotonic_ms;
use crate::udp_guard::{
    elapsed_since, is_transient_reply_send_error, touch_activity, AbortOnDrop, ConnGuard,
    MeterCharge, QueuedPacket, CONN_QUEUE_BYTES,
};

const UDP_NAT_SWEEP: Duration = Duration::from_secs(30);

/// Per-flow byte cap so one stalled flow cannot starve the shared listener queue budget.
const FLOW_QUEUE_BYTES: usize = 512 * 1024;

fn listener_queue_budget(max_flows: usize) -> usize {
    let scaled = if max_flows == 0 {
        16 * 1024 * 1024
    } else {
        max_flows
            .saturating_mul(64 * 1024)
            .clamp(CONN_QUEUE_BYTES, 16 * 1024 * 1024)
    };
    scaled.max(CONN_QUEUE_BYTES)
}

/// SIP022 §3.2.4: retain session replay window >=60s from last packet, independent of flow liveness.
const SESSION_MIN_RETAIN: Duration = Duration::from_secs(60);

/// Mints non-zero random SIP022 server session IDs (0 triggers nil-cipher panics in strict clients).
struct ServerSessionIds {
    ctx: SharedContext,
    method: CipherKind,
}

impl ServerSessionIds {
    fn new(ctx: SharedContext, method: CipherKind) -> Self {
        Self { ctx, method }
    }

    fn next(&self) -> u64 {
        let mut buf = [0u8; 8];
        // `unique: false`: session IDs need CSPRNG non-zero bytes without nonce replay tracking.
        self.ctx.generate_nonce(self.method, &mut buf, false);
        u64::from_be_bytes(buf)
    }
}

/// Shared SIP022 server session state scoped to a client session ID across flows.
struct ServerSession {
    server_session_id: u64,
    /// Session-wide reply packet-ID counter (strict clients enforce replay windows per server session).
    next_packet_id: AtomicU,
    /// Latest replay-validated peer address for SIP022 §3.2.4 roaming.
    latest_peer: parking_lot::RwLock<SocketAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum FlowOwner {
    Peer(SocketAddr),
    Session(u64),
}

struct ClientSession {
    server: Arc<ServerSession>,
    window: ReplayWindow,
    last_seen_ms: Uint,
}

#[derive(Default)]
struct UdpRelayState {
    flows: HashMap<(FlowOwner, FlowKey), UdpFlow>,
    /// SIP022 sessions keyed by client session ID (single-PSK listener; capped by `max_flows`).
    sessions: HashMap<u64, ClientSession>,
    queued_bytes: Arc<AtomicUsize>,
}

fn build_reply_control(
    client: Option<&UdpSocketControlData>,
    server: Option<&ServerSession>,
) -> UdpSocketControlData {
    // Caller guarantees `server` is Some for AEAD-2022; server_session_id == 0 panics strict clients.
    debug_assert!(client.is_none() || server.is_some());
    let mut control = client.cloned().unwrap_or_default();
    control.server_session_id = server.map_or(0, |s| s.server_session_id);
    control.packet_id = 0;
    control
}

#[derive(Debug, PartialEq, Eq, Hash)]
enum FlowKey {
    Addr(SocketAddr),
    Host(SmolStr, u16),
    /// Fake-IP pool hit: restores `IpAddr` as the reply source address.
    FakeIpHost(SmolStr, u16, IpAddr),
    /// Reverse-cache hit in fake-IP range without pool ownership: preserves `claimed` without fake-IP rewrite.
    CacheHitHost(SmolStr, u16, IpAddr),
}

const UDP_FLOW_QUEUE: usize = 64;

struct FlowQueuedPacket {
    packet: QueuedPacket,
    _flow_charge: MeterCharge,
}

struct UdpFlow {
    tx: mpsc::Sender<FlowQueuedPacket>,
    queued_bytes: Arc<AtomicUsize>,
    last_activity_ms: Arc<AtomicU>,
    /// Set on task exit so the next datagram evicts and re-dials.
    dead: Arc<std::sync::atomic::AtomicBool>,
    #[cfg(test)]
    established: Arc<tokio::sync::OnceCell<Arc<dyn ProxyPacketConn>>>,
    /// Echoed in replies (`0` outside AEAD-2022); rotation forces a new flow.
    client_session_id: u64,
    task: AbortHandle,
}

impl Drop for UdpFlow {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn session_is_live(session: &ClientSession, now: Uint) -> bool {
    if Arc::strong_count(&session.server) > 1 {
        return true;
    }
    #[allow(
        clippy::useless_conversion,
        reason = "identity on 64-bit; u32→u64 widening on mips32"
    )]
    let elapsed = u64::from(now.wrapping_sub(session.last_seen_ms));
    elapsed < SESSION_MIN_RETAIN.as_millis() as u64
}

async fn run_udp_relay<S>(
    tunnel: Tunnel,
    sock: shadowsocks::ProxySocket<S>,
    session_ids: ServerSessionIds,
    in_name: String,
    in_port: u16,
    max_flows: usize,
    route_override: Option<meow_common::InboundRouteOverride>,
) where
    S: DatagramSend + DatagramReceive + Send + Sync + 'static,
{
    let inner = tunnel.inner();
    let sock = Arc::new(sock);
    let mut state = UdpRelayState::default();
    // Crate requires >=65536 B buffer for decrypted datagram + AEAD-2022 header.
    let mut buf = vec![0u8; 65536];
    let mut sweeper = tokio::time::interval(UDP_NAT_SWEEP);
    sweeper.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let idle_ms = DEFAULT_UDP_IDLE.as_millis() as u64;
    let mut warned_saturated = false;
    // Sleep only on persistent socket I/O errors; per-packet decode/ICMP errors already consumed a datagram.
    let mut recv_backoff = meow_common::ErrorBackoff::new();

    loop {
        // No `biased`: sustained inbound UDP must not starve the idle sweeper.
        tokio::select! {
            r = sock.recv_from_with_ctrl(&mut buf) => {
                let (n, peer, target, _recv_total, control) = match r {
                    Ok(v) => {
                        recv_backoff.succeeded();
                        v
                    }
                    Err(e) => {
                        let socket_failed = match &e {
                            ProxySocketError::IoError(io_err) => {
                                recv_backoff.failed(io_err).await
                            }
                            _ => false,
                        };
                        if socket_failed {
                            warn!("ss udp '{}' recv error: {e}", in_name);
                        } else {
                            debug!("ss udp '{}' recv error: {e}", in_name);
                        }
                        continue;
                    }
                };
                let payload = &buf[..n];
                match handle_ss_udp_datagram(
                    inner,
                    &sock,
                    &mut state,
                    payload,
                    peer,
                    &target,
                    control.as_ref(),
                    &session_ids,
                    &in_name,
                    in_port,
                    max_flows,
                    route_override.as_ref(),
                ) {
                    Ok(true) => {}
                    Ok(false) => {
                        if !warned_saturated {
                            warn!(
                                "ss udp '{}' capacity reached ({} max flows/sessions); new flows and unseen client session IDs are dropped until eviction",
                                in_name, max_flows
                            );
                            warned_saturated = true;
                        }
                    }
                    Err(e) => debug!("ss udp '{}' datagram from {peer}: {e}", in_name),
                }
            }
            _ = sweeper.tick() => {
                state.flows.retain(|_, f| {
                    if f.dead.load(std::sync::atomic::Ordering::Relaxed) {
                        return false;
                    }
                    #[allow(
                        clippy::useless_conversion,
                        reason = "identity on 64-bit; u32→u64 widening on mips32"
                    )]
                    let elapsed = u64::from(elapsed_since(&f.last_activity_ms));
                    elapsed < idle_ms
                });
                let now = monotonic_ms() as Uint;
                state.sessions.retain(|_, s| session_is_live(s, now));
                if warned_saturated
                    && state.flows.len() < max_flows
                    && state.sessions.len() < max_flows
                {
                    debug!("ss udp '{}' tables have free capacity again", in_name);
                    warned_saturated = false;
                }
            }
        }
    }
}

enum Deliver {
    Done,
    Miss,
}

fn deliver_to_flow(
    flows: &mut HashMap<(FlowOwner, FlowKey), UdpFlow>,
    queued_bytes: &Arc<AtomicUsize>,
    global_budget: usize,
    key: &(FlowOwner, FlowKey),
    client_session_id: u64,
    payload: &[u8],
) -> Deliver {
    let Some(flow) = flows.get(key) else {
        return Deliver::Miss;
    };
    if flow.dead.load(std::sync::atomic::Ordering::Relaxed)
        || flow.client_session_id != client_session_id
    {
        flows.remove(key);
        return Deliver::Miss;
    }
    let Some(flow_charge) =
        MeterCharge::acquire_with_cap(&flow.queued_bytes, payload.len(), FLOW_QUEUE_BYTES)
    else {
        debug!("ss udp per-flow queued byte budget exhausted: dropping datagram");
        return Deliver::Done;
    };
    let Some(charge) = MeterCharge::acquire_with_cap(queued_bytes, payload.len(), global_budget)
    else {
        debug!("ss udp queued byte budget exhausted: dropping datagram");
        return Deliver::Done;
    };
    // Use try_send directly: a pre-check for capacity would misclassify a full+closed channel and skip eviction.
    match flow.tx.try_send(FlowQueuedPacket {
        packet: QueuedPacket {
            bytes: Bytes::copy_from_slice(payload),
            _charge: charge,
        },
        _flow_charge: flow_charge,
    }) {
        Ok(()) => {
            touch_activity(&flow.last_activity_ms);
            Deliver::Done
        }
        Err(mpsc::error::TrySendError::Full(_)) => {
            debug!("ss udp flow queue full: dropping datagram");
            Deliver::Done
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            flows.remove(key);
            Deliver::Miss
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "mirrors socks5_udp::handle_client_datagram's parameter set plus the shared socket, the flow/session caps, and the AEAD-2022 reply-control inputs"
)]
fn handle_ss_udp_datagram<S>(
    inner: &Arc<TunnelInner>,
    sock: &Arc<shadowsocks::ProxySocket<S>>,
    state: &mut UdpRelayState,
    payload: &[u8],
    peer: SocketAddr,
    target: &Address,
    control: Option<&UdpSocketControlData>,
    session_ids: &ServerSessionIds,
    in_name: &str,
    in_port: u16,
    max_flows: usize,
    route_override: Option<&meow_common::InboundRouteOverride>,
) -> Result<bool, String>
where
    S: DatagramSend + DatagramReceive + Send + Sync + 'static,
{
    // SIP022 §3.2.4: route by client session ID and consume replay window before any drop/forward.
    let client_session_id = control.map_or(0, |c| c.client_session_id);
    let owner = match control {
        Some(c) => FlowOwner::Session(c.client_session_id),
        None => FlowOwner::Peer(peer),
    };
    if let Some(c) = control {
        // Reject sentinel u64::MAX before allocating or retaining a session slot.
        if c.packet_id == u64::MAX {
            return Err(format!(
                "replayed/out-of-window packet_id {} for session {:#x}",
                c.packet_id, c.client_session_id
            ));
        }
        let now = monotonic_ms() as Uint;
        if max_flows > 0
            && state.sessions.len() >= max_flows
            && !state.sessions.contains_key(&c.client_session_id)
        {
            state.sessions.retain(|_, s| session_is_live(s, now));
            if state.sessions.len() >= max_flows {
                return Ok(false);
            }
        }
        // Refresh TTL on every packet carrying this session ID (ssserver parity), even if replay check fails.
        let session = state
            .sessions
            .entry(c.client_session_id)
            .and_modify(|s| s.last_seen_ms = now)
            .or_insert_with(|| ClientSession {
                server: Arc::new(ServerSession {
                    server_session_id: session_ids.next(),
                    next_packet_id: AtomicU::new(0),
                    latest_peer: parking_lot::RwLock::new(peer),
                }),
                window: ReplayWindow::new(),
                last_seen_ms: now,
            });
        if !session.window.check_and_set(c.packet_id) {
            return Err(format!(
                "replayed/out-of-window packet_id {} for session {:#x}",
                c.packet_id, c.client_session_id
            ));
        }
        // SIP022 §3.2.4: update roaming peer only after replay validation so replays cannot hijack replies.
        let mut latest = session.server.latest_peer.write();
        if *latest != peer {
            *latest = peer;
        }
    }

    // Drop non-hostname targets before spawning a flow to prevent authority-confusion routing.
    if let Address::DomainNameAddress(d, _) = target {
        if !meow_common::is_valid_host(d) {
            return Err(format!("target {d:?} is not a hostname"));
        }
    }

    let (host, dst_ip, dst_port) = match target {
        Address::DomainNameAddress(d, port) => (
            if d.bytes().any(|b| b.is_ascii_uppercase()) {
                SmolStr::from(d.to_lowercase())
            } else {
                SmolStr::from(d.as_str())
            },
            None,
            *port,
        ),
        Address::SocketAddress(sa) => (SmolStr::default(), Some(sa.ip()), sa.port()),
    };

    // Capture claimed destination before fake-IP rewrite so `type: dns` leaves echo it as reply source.
    let claimed = dst_ip
        .or_else(|| metadata_ip_literal(&host))
        .map(|ip| SocketAddr::new(ip.to_canonical(), dst_port));

    // Provisional key matches non-fake-IP targets; fake-IP targets miss and retry after rewrite.
    let global_budget = listener_queue_budget(max_flows);
    let provisional = (
        owner,
        match dst_ip
            .or_else(|| metadata_ip_literal(&host))
            .map(|ip| ip.to_canonical())
        {
            Some(ip) => FlowKey::Addr(SocketAddr::new(ip, dst_port)),
            None => FlowKey::Host(host.clone(), dst_port),
        },
    );
    match deliver_to_flow(
        &mut state.flows,
        &state.queued_bytes,
        global_budget,
        &provisional,
        client_session_id,
        payload,
    ) {
        Deliver::Done => return Ok(true),
        Deliver::Miss => {}
    }

    let mut metadata = Metadata {
        network: Network::Udp,
        conn_type: ConnType::Shadowsocks,
        src_ip: Some(peer.ip()),
        src_port: peer.port(),
        dst_ip,
        dst_port,
        host,
        in_name: in_name.into(),
        in_port,
        ..Default::default()
    };
    // Apply listener route override before fake-IP guard and route scan.
    if let Some(ov) = route_override {
        ov.apply(&mut metadata);
    }

    let outcome = inner.pre_handle_metadata_with_provenance(&mut metadata);
    if matches!(outcome, meow_tunnel::PreHandleOutcome::Drop) {
        return Err("unmapped fake-ip destination".into());
    }

    let fake_ip = match outcome {
        meow_tunnel::PreHandleOutcome::FakeIpPool(ip) => Some(ip),
        _ => None,
    };
    let reply_host = if fake_ip.is_none() && !metadata.host.is_empty() {
        Some(metadata.host.clone())
    } else {
        None
    };

    let key = (
        owner,
        match (metadata.dst_ip, outcome) {
            (Some(ip), _) => FlowKey::Addr(SocketAddr::new(ip, metadata.dst_port)),
            (None, meow_tunnel::PreHandleOutcome::FakeIpPool(fake)) => {
                FlowKey::FakeIpHost(metadata.host.clone(), metadata.dst_port, fake)
            }
            (None, meow_tunnel::PreHandleOutcome::FakeRangeCacheHit(ip)) => {
                FlowKey::CacheHitHost(metadata.host.clone(), metadata.dst_port, ip)
            }
            (None, _) if !metadata.host.is_empty() => {
                FlowKey::Host(metadata.host.clone(), metadata.dst_port)
            }
            (None, _) => return Err("UDP datagram with neither IP nor domain".into()),
        },
    );

    if key != provisional {
        match deliver_to_flow(
            &mut state.flows,
            &state.queued_bytes,
            global_budget,
            &key,
            client_session_id,
            payload,
        ) {
            Deliver::Done => return Ok(true),
            Deliver::Miss => {}
        }
    }

    if max_flows > 0 && state.flows.len() >= max_flows {
        // Reclaim dead flows on admission so fast-failing floods cannot pin the table until sweep.
        state
            .flows
            .retain(|_, f| !f.dead.load(std::sync::atomic::Ordering::Relaxed));
        if state.flows.len() >= max_flows {
            return Ok(false);
        }
    }

    let server_session = control.and_then(|c| {
        state
            .sessions
            .get(&c.client_session_id)
            .map(|s| Arc::clone(&s.server))
    });
    let reply_control = build_reply_control(control, server_session.as_deref());

    let flow_queued_bytes = Arc::new(AtomicUsize::new(0));
    let Some(flow_charge) =
        MeterCharge::acquire_with_cap(&flow_queued_bytes, payload.len(), FLOW_QUEUE_BYTES)
    else {
        debug!("ss udp per-flow queued byte budget exhausted: dropping new flow datagram");
        return Ok(true);
    };
    let Some(charge) =
        MeterCharge::acquire_with_cap(&state.queued_bytes, payload.len(), global_budget)
    else {
        debug!("ss udp queued byte budget exhausted: dropping new flow datagram");
        return Ok(true);
    };
    let (tx, rx) = mpsc::channel(UDP_FLOW_QUEUE);
    tx.try_send(FlowQueuedPacket {
        packet: QueuedPacket {
            bytes: Bytes::copy_from_slice(payload),
            _charge: charge,
        },
        _flow_charge: flow_charge,
    })
    .map_err(|_| "fresh flow queue rejected payload".to_string())?;

    let last_activity_ms = Arc::new(AtomicU::new(monotonic_ms() as Uint));
    let dead = Arc::new(std::sync::atomic::AtomicBool::new(false));
    #[cfg(test)]
    let established = Arc::new(tokio::sync::OnceCell::new());
    let task = tokio::spawn(run_ss_udp_flow(
        Arc::clone(inner),
        Arc::clone(sock),
        rx,
        metadata,
        claimed,
        fake_ip,
        reply_host,
        peer,
        reply_control,
        server_session,
        #[cfg(test)]
        Arc::clone(&established),
        Arc::clone(&last_activity_ms),
        Arc::clone(&dead),
    ))
    .abort_handle();

    state.flows.insert(
        key,
        UdpFlow {
            tx,
            queued_bytes: flow_queued_bytes,
            last_activity_ms,
            dead,
            #[cfg(test)]
            established,
            client_session_id,
            task,
        },
    );
    Ok(true)
}

#[allow(
    clippy::too_many_arguments,
    reason = "moved state: the reply-control template, server session, and observability handles are all computed on the loop where the session table lives"
)]
async fn run_ss_udp_flow<S>(
    inner: Arc<TunnelInner>,
    sock: Arc<shadowsocks::ProxySocket<S>>,
    mut rx: mpsc::Receiver<FlowQueuedPacket>,
    mut metadata: Metadata,
    claimed: Option<SocketAddr>,
    fake_ip: Option<IpAddr>,
    reply_host: Option<SmolStr>,
    peer: SocketAddr,
    reply_control: UdpSocketControlData,
    server_session: Option<Arc<ServerSession>>,
    #[cfg(test)] established: Arc<tokio::sync::OnceCell<Arc<dyn ProxyPacketConn>>>,
    last_activity_ms: Arc<AtomicU>,
    dead: Arc<std::sync::atomic::AtomicBool>,
) where
    S: DatagramSend + DatagramReceive + Send + Sync + 'static,
{
    struct DeadOnExit(Arc<std::sync::atomic::AtomicBool>);
    impl Drop for DeadOnExit {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
    let _dead_guard = DeadOnExit(Arc::clone(&dead));

    // Re-check fake-IP gate to catch pool state changes between enqueue and task start.
    if matches!(
        inner.pre_handle_metadata(&mut metadata),
        meow_tunnel::PreHandleVerdict::Drop
    ) {
        return;
    }
    // Eager pre_resolve for UDP since transports dial dst_ip directly.
    inner.pre_resolve(&mut metadata).await;
    let probed = inner.resolve_udp_dst(&mut metadata).await;

    // Subscribe to flush before dialing so a mid-dial flush still tears down this socket.
    let mut flush = inner.udp_flush_watch();
    // Block-scoped so `_route` does not pin stale route/adapter Arcs across the flow's idle lifetime.
    let (conn, dst_addr): (Arc<dyn ProxyPacketConn>, SocketAddr) = {
        // Reuse `probed` so direct-nameserver verdicts and routing agree.
        let resolved = match probed {
            Some(target) => Some(target),
            None => inner.resolve_proxy_flow(&mut metadata).await,
        };
        let Some(ResolvedTarget {
            adapter: proxy,
            rule_name,
            rule_payload,
            route: _route,
        }) = resolved
        else {
            debug!(
                "ss udp flow: no matching rule for {}",
                metadata.remote_address()
            );
            return;
        };
        // `type: dns` leaves only echo the claimed address and do not require resolved `dst_ip`.
        let dst_addr = if proxy.adapter_type() == meow_common::AdapterType::Dns {
            metadata.dns_udp_dst(claimed)
        } else {
            let Some(dst_ip) = metadata.dst_ip else {
                debug!(
                    "ss udp flow: dst_ip not resolved for {}",
                    metadata.remote_address()
                );
                return;
            };
            SocketAddr::new(dst_ip, metadata.dst_port)
        };
        info!(
            "UDP {peer} --> {} match {} using {}",
            metadata.remote_address(),
            MatchedRule::new(&rule_name, &rule_payload, proxy.name()),
            UsingProxy::new(proxy.as_ref(), &metadata)
        );
        match inner
            .dial_udp_routed(proxy.as_ref(), &metadata, &rule_name, &rule_payload)
            .await
        {
            Ok(conn) => (Arc::from(conn), dst_addr),
            Err(e) => {
                debug!(
                    "ss udp flow to {dst_addr}: dial_udp via {}: {e}",
                    proxy.name()
                );
                return;
            }
        }
    };

    let _conn_guard = ConnGuard(Arc::clone(&conn));
    let mut reply_task = tokio::spawn({
        let sock = Arc::clone(&sock);
        let conn = Arc::clone(&conn);
        let last_activity_ms = Arc::clone(&last_activity_ms);
        let mut control = reply_control;
        async move {
            let mut rbuf = vec![0u8; 65536];
            let mut exhaustion_warned = false;
            while let Ok((m, src)) = conn.read_packet(&mut rbuf).await {
                if let Some(s) = &server_session {
                    // Pre-increment session-wide reply packet_id (starts at 1, ssserver parity); skip reply on exhaustion.
                    match checked_increment(&s.next_packet_id) {
                        Some(id) => control.packet_id = id,
                        None => {
                            if !exhaustion_warned {
                                warn!(
                                    "ss udp reply packet-ID space exhausted for session {:#x}; dropping replies",
                                    s.server_session_id
                                );
                                exhaustion_warned = true;
                            }
                            continue;
                        }
                    }
                }
                // Restore Fake-IP or domain host when responder matches target or is unspecified.
                let src_ip = src.ip().to_canonical();
                let dst_ip_canon = dst_addr.ip().to_canonical();
                let reply_addr = match (fake_ip, &reply_host) {
                    (Some(fake), _) if src_ip == dst_ip_canon || src_ip.is_unspecified() => {
                        Address::SocketAddress(SocketAddr::new(fake, src.port()))
                    }
                    (_, Some(host)) if src_ip.is_unspecified() => {
                        Address::DomainNameAddress(host.to_string(), src.port())
                    }
                    _ => Address::SocketAddress(src),
                };
                let reply_peer = match &server_session {
                    Some(s) => *s.latest_peer.read(),
                    None => peer,
                };
                if let Err(e) = sock
                    .send_to_with_ctrl(reply_peer, &reply_addr, &control, &rbuf[..m])
                    .await
                {
                    let transient = match &e {
                        ProxySocketError::IoError(io_err) => is_transient_reply_send_error(io_err),
                        ProxySocketError::ProtocolError(_)
                        | ProxySocketError::ProtocolErrorWithPeer(..) => true,
                        _ => false,
                    };
                    if transient {
                        debug!("ss udp reply datagram dropped ({m} B): {e}");
                        continue;
                    }
                    break;
                }
                touch_activity(&last_activity_ms);
            }
        }
    });
    let _reply_guard = AbortOnDrop(reply_task.abort_handle());

    #[cfg(test)]
    let _ = established.set(Arc::clone(&conn));

    let writer = async {
        loop {
            match rx.recv().await {
                None => {
                    debug!("ss udp flow to {dst_addr}: sender queue closed; flow evicted");
                    break;
                }
                Some(queued) => match conn.write_packet(&queued.packet.bytes, &dst_addr).await {
                    Ok(n) if n == queued.packet.bytes.len() => {
                        touch_activity(&last_activity_ms);
                    }
                    Ok(n) => {
                        // Retire flow on short datagram write so the next packet re-dials.
                        debug!(
                            "ss udp flow to {dst_addr}: short upstream write {n}/{}; next datagram re-dials",
                            queued.packet.bytes.len()
                        );
                        break;
                    }
                    Err(e) => {
                        debug!("ss udp flow to {dst_addr}: upstream write: {e}; next datagram re-dials");
                        break;
                    }
                },
            }
        }
    };
    // No `biased;`: flush and reply_task exit must not starve each other.
    tokio::select! {
        () = conn.controller_closed() => {}
        () = flush.flushed() => {
            debug!("ss udp flow to {dst_addr}: outbound sessions flushed; next datagram re-dials");
        }
        done = &mut reply_task => {
            let reason = match done {
                Ok(()) => "reply pump exited".to_string(),
                Err(e) => format!("reply pump task: {e}"),
            };
            debug!("ss udp flow to {dst_addr}: {reason}; next datagram re-dials");
        }
        () = writer => {}
    }
    drop(_reply_guard);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Routes everything to DIRECT so `read_packet` blocks and `dead` stays false during session tests.
    fn direct_rule_tunnel() -> Tunnel {
        let resolver = std::sync::Arc::new(meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
        ));
        let tunnel = Tunnel::new(resolver);
        let res = meow_config::rebuild_from_raw(&Default::default()).unwrap();
        tunnel.update_proxies(res.proxies, res.dialer_registry);
        tunnel.update_rules(vec![Box::new(meow_rules::final_rule::FinalRule::new(
            "DIRECT",
        ))]);
        tunnel
    }

    async fn server_sock_and_ids(
        method: &str,
    ) -> (
        Arc<shadowsocks::ProxySocket<shadowsocks::net::UdpSocket>>,
        ServerSessionIds,
    ) {
        let key = if method.starts_with("2022-") {
            "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
        } else {
            "synthetic-test-password"
        };
        let config = shadowsocks::config::ServerConfig::new(
            "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            key,
            method.parse().unwrap(),
        )
        .unwrap();
        let context =
            shadowsocks::context::Context::new_shared(shadowsocks::config::ServerType::Server);
        let session_ids = ServerSessionIds::new(Arc::clone(&context), config.method());
        let sock = Arc::new(
            shadowsocks::ProxySocket::bind(context, &config)
                .await
                .unwrap(),
        );
        (sock, session_ids)
    }

    fn client_control(client_session_id: u64, packet_id: u64) -> UdpSocketControlData {
        let mut c = UdpSocketControlData::default();
        c.client_session_id = client_session_id;
        c.packet_id = packet_id;
        c
    }

    async fn flow_conn(
        state: &UdpRelayState,
        key: &(FlowOwner, FlowKey),
    ) -> Arc<dyn ProxyPacketConn> {
        for _ in 0..500 {
            if let Some(conn) = state.flows[key].established.get() {
                return Arc::clone(conn);
            }
            tokio::task::yield_now().await;
        }
        panic!("flow task never established a conn for {key:?}");
    }

    #[tokio::test]
    async fn udp_port_53_obeys_reject_rule() {
        let tunnel = crate::test_rule_tunnel();
        let (sock, session_ids) = server_sock_and_ids("aes-256-gcm").await;
        let mut state = UdpRelayState::default();
        let peer = "127.0.0.1:12345".parse().unwrap();
        for port in [53, 5353] {
            let dst = SocketAddr::from(([127, 0, 0, 1], port));
            let key = (FlowOwner::Peer(peer), FlowKey::Addr(dst));
            assert!(handle_ss_udp_datagram(
                tunnel.inner(),
                &sock,
                &mut state,
                b"not a DNS query",
                peer,
                &Address::SocketAddress(dst),
                None,
                &session_ids,
                "ss",
                8388,
                8,
                None,
            )
            .unwrap());
            assert!(
                flow_conn(&state, &key).await.local_addr().is_err(),
                "must use REJECT, not DIRECT"
            );
        }
    }

    #[tokio::test]
    async fn udp_non_hostname_target_is_dropped_before_any_flow() {
        let tunnel = direct_rule_tunnel();
        let (sock, session_ids) = server_sock_and_ids("aes-256-gcm").await;
        let mut state = UdpRelayState::default();
        let peer = "127.0.0.1:12345".parse().unwrap();
        for host in ["a@evil.com", "evil.com/x", "evil.com:1", "ev il.com"] {
            let err = handle_ss_udp_datagram(
                tunnel.inner(),
                &sock,
                &mut state,
                b"payload",
                peer,
                &Address::DomainNameAddress(host.to_owned(), 443),
                None,
                &session_ids,
                "ss",
                8388,
                8,
                None,
            )
            .expect_err(host);
            assert!(err.contains("not a hostname"), "{host:?}: {err}");
        }
        assert!(state.flows.is_empty(), "no flow may be spawned");
        assert!(handle_ss_udp_datagram(
            tunnel.inner(),
            &sock,
            &mut state,
            b"payload",
            peer,
            &Address::DomainNameAddress("localhost".to_owned(), 443),
            None,
            &session_ids,
            "ss",
            8388,
            8,
            None,
        )
        .unwrap());
        assert_eq!(state.flows.len(), 1);
    }

    #[test]
    fn ss_udp_reply_control_echoes_client_and_mints_server_session_id() {
        let client_session_id = 0x0123_4567_89ab_cdef_u64;
        let inbound = client_control(client_session_id, 7);

        let server = ServerSession {
            server_session_id: 0xdead_beef,
            next_packet_id: AtomicU::new(0),
            latest_peer: parking_lot::RwLock::new("127.0.0.1:12345".parse().unwrap()),
        };
        let reply = build_reply_control(Some(&inbound), Some(&server));
        assert_eq!(
            reply.client_session_id, client_session_id,
            "the reply header must echo the client session ID"
        );
        assert_eq!(
            reply.server_session_id, 0xdead_beef,
            "the reply carries the session's server session ID"
        );
        assert_ne!(
            reply.server_session_id, client_session_id,
            "the server session ID must not reuse the client's"
        );
        assert_eq!(
            reply.packet_id, 0,
            "reply packet IDs are allocated per send, not at flow creation"
        );

        let no_control = build_reply_control(None, None);
        assert_eq!(no_control.client_session_id, 0);
        assert_eq!(no_control.server_session_id, 0);
    }

    #[test]
    fn server_session_ids_are_random_and_non_zero() {
        let context =
            shadowsocks::context::Context::new_shared(shadowsocks::config::ServerType::Server);
        let session_ids =
            ServerSessionIds::new(context, "2022-blake3-aes-256-gcm".parse().unwrap());
        let first = session_ids.next();
        let second = session_ids.next();
        assert_ne!(first, 0);
        assert_ne!(second, 0);
        assert_ne!(first, second, "each client session needs its own ID");
    }

    #[tokio::test]
    async fn flows_of_one_client_session_share_the_server_session() {
        let tunnel = direct_rule_tunnel();
        let (sock, session_ids) = server_sock_and_ids("2022-blake3-aes-256-gcm").await;
        let mut state = UdpRelayState::default();
        let peer = "127.0.0.1:12345".parse().unwrap();
        let csid = 0x0bad_f00d_u64;

        for (i, port) in [443u16, 853].into_iter().enumerate() {
            let dst = SocketAddr::from(([127, 0, 0, 1], port));
            let control = client_control(csid, i as u64);
            assert!(handle_ss_udp_datagram(
                tunnel.inner(),
                &sock,
                &mut state,
                b"payload",
                peer,
                &Address::SocketAddress(dst),
                Some(&control),
                &session_ids,
                "ss",
                8388,
                8,
                None,
            )
            .unwrap());
            flow_conn(&state, &(FlowOwner::Session(csid), FlowKey::Addr(dst))).await;
        }

        assert_eq!(state.flows.len(), 2, "each target keeps its own flow");
        assert_eq!(
            state.sessions.len(),
            1,
            "one client session ID = one server session"
        );
        let session = &state.sessions[&csid];
        assert_eq!(
            Arc::strong_count(&session.server),
            3,
            "sessions map + one reply task per flow hold the session"
        );
    }

    #[tokio::test]
    async fn session_table_cap_drops_unseen_ids_only() {
        let tunnel = direct_rule_tunnel();
        let (sock, session_ids) = server_sock_and_ids("2022-blake3-aes-256-gcm").await;
        let mut state = UdpRelayState::default();
        let peer = "127.0.0.1:12345".parse().unwrap();
        let target = Address::SocketAddress(SocketAddr::from(([127, 0, 0, 1], 443)));

        // Pre-populate session without a flow to isolate the session cap from the flow cap.
        state.sessions.insert(
            0xaaaa_1111,
            ClientSession {
                server: Arc::new(ServerSession {
                    server_session_id: session_ids.next(),
                    next_packet_id: AtomicU::new(0),
                    latest_peer: parking_lot::RwLock::new(peer),
                }),
                window: ReplayWindow::new(),
                last_seen_ms: monotonic_ms() as Uint,
            },
        );

        let control = client_control(0xbbbb_2222, 0);
        let verdict = handle_ss_udp_datagram(
            tunnel.inner(),
            &sock,
            &mut state,
            b"forged session",
            peer,
            &target,
            Some(&control),
            &session_ids,
            "ss",
            8388,
            1,
            None,
        );
        assert!(
            matches!(verdict, Ok(false)),
            "unseen session ID must be dropped at the sessions cap: {verdict:?}"
        );
        assert_eq!(state.sessions.len(), 1, "no new entry was created");
        assert!(state.flows.is_empty(), "the drop preceded flow creation");

        let control = client_control(0xaaaa_1111, 0);
        assert!(handle_ss_udp_datagram(
            tunnel.inner(),
            &sock,
            &mut state,
            b"known session",
            peer,
            &target,
            Some(&control),
            &session_ids,
            "ss",
            8388,
            1,
            None,
        )
        .unwrap());
        assert_eq!(state.flows.len(), 1);
    }

    #[test]
    fn session_retention_floor_outlives_flow_references() {
        let retain_ms = SESSION_MIN_RETAIN.as_millis() as Uint;
        let mk = |last_seen_ms: Uint| ClientSession {
            server: Arc::new(ServerSession {
                server_session_id: 1,
                next_packet_id: AtomicU::new(0),
                latest_peer: parking_lot::RwLock::new("127.0.0.1:1".parse().unwrap()),
            }),
            window: ReplayWindow::new(),
            last_seen_ms,
        };
        let now: Uint = retain_ms * 10;

        let fresh = mk(now - retain_ms + 1);
        assert!(session_is_live(&fresh, now));

        let stale = mk(now - retain_ms);
        assert!(!session_is_live(&stale, now));

        let ancient = mk(0);
        let _reply_task_handle = Arc::clone(&ancient.server);
        assert!(session_is_live(&ancient, now));

        let across_wrap = mk(Uint::MAX - 10);
        let now_after_wrap: Uint = 10;
        assert!(session_is_live(&across_wrap, now_after_wrap));
    }

    #[tokio::test]
    async fn rotated_client_session_id_forces_a_new_flow() {
        let tunnel = direct_rule_tunnel();
        let (sock, session_ids) = server_sock_and_ids("2022-blake3-aes-256-gcm").await;
        let mut state = UdpRelayState::default();
        let peer = "127.0.0.1:12345".parse().unwrap();
        let dst = SocketAddr::from(([127, 0, 0, 1], 443));
        let target = Address::SocketAddress(dst);
        let old_csid = 0xaaaa_0001_u64;
        let old_key = (FlowOwner::Session(old_csid), FlowKey::Addr(dst));
        let control = client_control(old_csid, 0);
        assert!(handle_ss_udp_datagram(
            tunnel.inner(),
            &sock,
            &mut state,
            b"first",
            peer,
            &target,
            Some(&control),
            &session_ids,
            "ss",
            8388,
            8,
            None,
        )
        .unwrap());
        let old_conn = flow_conn(&state, &old_key).await;
        let old_server = Arc::clone(&state.sessions[&old_csid].server);

        let new_csid = 0xbbbb_0002_u64;
        let new_key = (FlowOwner::Session(new_csid), FlowKey::Addr(dst));
        let control = client_control(new_csid, 0);
        assert!(handle_ss_udp_datagram(
            tunnel.inner(),
            &sock,
            &mut state,
            b"second",
            peer,
            &target,
            Some(&control),
            &session_ids,
            "ss",
            8388,
            8,
            None,
        )
        .unwrap());

        let flow = &state.flows[&new_key];
        assert_eq!(
            flow.client_session_id, new_csid,
            "the live flow must echo the new session ID"
        );
        let new_conn = flow_conn(&state, &new_key).await;
        assert!(
            !Arc::ptr_eq(&new_conn, &old_conn),
            "rotation must re-dial, not reuse the stale flow's conn"
        );
        assert_eq!(
            state.sessions.len(),
            2,
            "both client sessions keep their own server session"
        );
        assert_ne!(
            state.sessions[&old_csid].server.server_session_id,
            state.sessions[&new_csid].server.server_session_id,
            "each client session owns a distinct server session ID"
        );

        let control = client_control(old_csid, 0);
        let err = handle_ss_udp_datagram(
            tunnel.inner(),
            &sock,
            &mut state,
            b"replay of A",
            peer,
            &target,
            Some(&control),
            &session_ids,
            "ss",
            8388,
            8,
            None,
        )
        .unwrap_err();
        assert!(err.contains("replay"), "A's window must persist: {err}");

        let control = client_control(old_csid, 1);
        assert!(handle_ss_udp_datagram(
            tunnel.inner(),
            &sock,
            &mut state,
            b"back to A",
            peer,
            &target,
            Some(&control),
            &session_ids,
            "ss",
            8388,
            8,
            None,
        )
        .unwrap());
        assert_eq!(state.flows[&old_key].client_session_id, old_csid);
        assert!(
            Arc::ptr_eq(&state.sessions[&old_csid].server, &old_server),
            "returning to a live session must reuse its server session"
        );
    }

    #[tokio::test]
    async fn replayed_client_packet_id_is_dropped() {
        let tunnel = direct_rule_tunnel();
        let (sock, session_ids) = server_sock_and_ids("2022-blake3-aes-256-gcm").await;
        let mut state = UdpRelayState::default();
        let peer = "127.0.0.1:12345".parse().unwrap();
        let target = Address::SocketAddress(SocketAddr::from(([127, 0, 0, 1], 443)));
        let control = client_control(0xcccc_0003, 42);

        assert!(handle_ss_udp_datagram(
            tunnel.inner(),
            &sock,
            &mut state,
            b"first",
            peer,
            &target,
            Some(&control),
            &session_ids,
            "ss",
            8388,
            8,
            None,
        )
        .unwrap());

        let err = handle_ss_udp_datagram(
            tunnel.inner(),
            &sock,
            &mut state,
            b"retransmitted",
            peer,
            &target,
            Some(&control),
            &session_ids,
            "ss",
            8388,
            8,
            None,
        )
        .unwrap_err();
        assert!(err.contains("replay"), "unexpected drop reason: {err}");

        let control = client_control(0xcccc_0003, 41);
        assert!(handle_ss_udp_datagram(
            tunnel.inner(),
            &sock,
            &mut state,
            b"reordered",
            peer,
            &target,
            Some(&control),
            &session_ids,
            "ss",
            8388,
            8,
            None,
        )
        .unwrap());

        let control = client_control(0xcccc_0003, 43);
        assert!(handle_ss_udp_datagram(
            tunnel.inner(),
            &sock,
            &mut state,
            b"next",
            peer,
            &target,
            Some(&control),
            &session_ids,
            "ss",
            8388,
            8,
            None,
        )
        .unwrap());
        assert_eq!(state.flows.len(), 1, "the replay never touched the table");
    }

    #[tokio::test]
    async fn dead_reply_task_evicts_flow_for_redial() {
        let tunnel = crate::test_rule_tunnel();
        let (sock, session_ids) = server_sock_and_ids("aes-256-gcm").await;
        let mut state = UdpRelayState::default();
        let peer = "127.0.0.1:12345".parse().unwrap();
        let target = Address::SocketAddress(SocketAddr::from(([127, 0, 0, 1], 443)));
        let key = (
            FlowOwner::Peer(peer),
            FlowKey::Addr(SocketAddr::from(([127, 0, 0, 1], 443))),
        );

        assert!(handle_ss_udp_datagram(
            tunnel.inner(),
            &sock,
            &mut state,
            b"first",
            peer,
            &target,
            None,
            &session_ids,
            "ss",
            8388,
            8,
            None,
        )
        .unwrap());
        let dead_flow_conn = flow_conn(&state, &key).await;

        for _ in 0..10 {
            tokio::task::yield_now().await;
            if state.flows[&key]
                .dead
                .load(std::sync::atomic::Ordering::Relaxed)
            {
                break;
            }
        }
        assert!(
            state.flows[&key]
                .dead
                .load(std::sync::atomic::Ordering::Relaxed),
            "the reply task must mark the flow dead on upstream read error"
        );

        assert!(handle_ss_udp_datagram(
            tunnel.inner(),
            &sock,
            &mut state,
            b"second",
            peer,
            &target,
            None,
            &session_ids,
            "ss",
            8388,
            8,
            None,
        )
        .unwrap());
        let redialed = flow_conn(&state, &key).await;
        assert!(
            !Arc::ptr_eq(&redialed, &dead_flow_conn),
            "a dead flow must be evicted and re-dialed, not reused"
        );
    }

    #[tokio::test]
    async fn datagrams_queue_off_loop_while_flow_establishes() {
        let tunnel = direct_rule_tunnel();
        let (sock, session_ids) = server_sock_and_ids("aes-256-gcm").await;
        let mut state = UdpRelayState::default();
        let peer = "127.0.0.1:12345".parse().unwrap();
        let dst = SocketAddr::from(([127, 0, 0, 1], 443));
        let target = Address::SocketAddress(dst);
        let key = (FlowOwner::Peer(peer), FlowKey::Addr(dst));

        for _ in 0..UDP_FLOW_QUEUE + 10 {
            assert!(handle_ss_udp_datagram(
                tunnel.inner(),
                &sock,
                &mut state,
                b"payload",
                peer,
                &target,
                None,
                &session_ids,
                "ss",
                8388,
                8,
                None,
            )
            .unwrap());
        }
        assert_eq!(state.flows.len(), 1, "all datagrams share one flow");
        assert!(
            state.flows[&key].established.get().is_none(),
            "dispatch must not have waited on the flow's establish"
        );

        let dst2 = SocketAddr::from(([127, 0, 0, 1], 853));
        assert!(handle_ss_udp_datagram(
            tunnel.inner(),
            &sock,
            &mut state,
            b"other",
            peer,
            &Address::SocketAddress(dst2),
            None,
            &session_ids,
            "ss",
            8388,
            8,
            None,
        )
        .unwrap());
        assert_eq!(state.flows.len(), 2);
        assert!(state.flows[&(FlowOwner::Peer(peer), FlowKey::Addr(dst2))]
            .established
            .get()
            .is_none());

        flow_conn(&state, &key).await;
        flow_conn(&state, &(FlowOwner::Peer(peer), FlowKey::Addr(dst2))).await;
    }

    #[tokio::test]
    async fn aead_2022_udp_roaming_reuses_flow_and_updates_peer() {
        let tunnel = direct_rule_tunnel();
        let (sock, session_ids) = server_sock_and_ids("2022-blake3-aes-256-gcm").await;
        let mut state = UdpRelayState::default();
        let peer1: SocketAddr = "127.0.0.1:20001".parse().unwrap();
        let peer2: SocketAddr = "127.0.0.1:20002".parse().unwrap();
        let dst = SocketAddr::from(([127, 0, 0, 1], 443));
        let target = Address::SocketAddress(dst);
        let csid = 0x1122_3344_5566_7788_u64;

        let c0 = client_control(csid, 0);
        assert!(handle_ss_udp_datagram(
            tunnel.inner(),
            &sock,
            &mut state,
            b"from-wifi",
            peer1,
            &target,
            Some(&c0),
            &session_ids,
            "ss",
            8388,
            8,
            None,
        )
        .unwrap());
        let key = (FlowOwner::Session(csid), FlowKey::Addr(dst));
        let conn1 = flow_conn(&state, &key).await;
        assert_eq!(*state.sessions[&csid].server.latest_peer.read(), peer1);

        assert!(handle_ss_udp_datagram(
            tunnel.inner(),
            &sock,
            &mut state,
            b"replayed-hijack",
            peer2,
            &target,
            Some(&c0),
            &session_ids,
            "ss",
            8388,
            8,
            None,
        )
        .is_err());
        assert_eq!(*state.sessions[&csid].server.latest_peer.read(), peer1);

        let c1 = client_control(csid, 1);
        assert!(handle_ss_udp_datagram(
            tunnel.inner(),
            &sock,
            &mut state,
            b"from-5g",
            peer2,
            &target,
            Some(&c1),
            &session_ids,
            "ss",
            8388,
            8,
            None,
        )
        .unwrap());
        assert_eq!(state.flows.len(), 1, "roaming must reuse the session flow");
        let conn2 = flow_conn(&state, &key).await;
        assert!(Arc::ptr_eq(&conn1, &conn2));
        assert_eq!(*state.sessions[&csid].server.latest_peer.read(), peer2);
    }

    #[tokio::test]
    async fn session_table_rejects_u64_max_without_pinning_and_reclaims_expired() {
        let tunnel = direct_rule_tunnel();
        let (sock, session_ids) = server_sock_and_ids("2022-blake3-aes-256-gcm").await;
        let mut state = UdpRelayState::default();
        let peer: SocketAddr = "127.0.0.1:21000".parse().unwrap();
        let target = Address::SocketAddress(SocketAddr::from(([127, 0, 0, 1], 443)));

        let bad = client_control(0xdead_0001, u64::MAX);
        assert!(handle_ss_udp_datagram(
            tunnel.inner(),
            &sock,
            &mut state,
            b"bad",
            peer,
            &target,
            Some(&bad),
            &session_ids,
            "ss",
            8388,
            1,
            None,
        )
        .is_err());
        assert!(
            state.sessions.is_empty(),
            "u64::MAX packet_id must not pin a session slot"
        );

        let expired_ms =
            (monotonic_ms() as Uint).wrapping_sub(SESSION_MIN_RETAIN.as_millis() as Uint + 1000);
        state.sessions.insert(
            0x01d0_0001,
            ClientSession {
                server: Arc::new(ServerSession {
                    server_session_id: 99,
                    next_packet_id: AtomicU::new(0),
                    latest_peer: parking_lot::RwLock::new(peer),
                }),
                window: ReplayWindow::new(),
                last_seen_ms: expired_ms,
            },
        );
        let fresh = client_control(0xf5e5_0002, 1);
        assert!(handle_ss_udp_datagram(
            tunnel.inner(),
            &sock,
            &mut state,
            b"fresh",
            peer,
            &target,
            Some(&fresh),
            &session_ids,
            "ss",
            8388,
            1,
            None,
        )
        .unwrap());
        assert!(state.sessions.contains_key(&0xf5e5_0002));
        assert!(!state.sessions.contains_key(&0x01d0_0001));
    }

    #[test]
    fn listener_enables_replay_attack_reject_policy() {
        let tunnel = direct_rule_tunnel();
        let listener = ShadowsocksListener::new(
            tunnel,
            "127.0.0.1:0".parse().unwrap(),
            "ss-replay".to_string(),
            "aes-256-gcm",
            "secret",
            false,
            None,
        )
        .unwrap();
        let method: CipherKind = "aes-256-gcm".parse().unwrap();
        let salt = [0x5au8; 32];
        assert!(listener.ctx.check_nonce_replay(method, &salt).is_ok());
        assert!(
            listener.ctx.check_nonce_replay(method, &salt).is_err(),
            "production ShadowsocksListener must reject replayed salts"
        );
    }
}
