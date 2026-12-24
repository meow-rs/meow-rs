//! Shadowsocks encrypted-server inbound listener.
//!
//! Terminates SS encryption on an inbound TCP (and, with `udp: true`, UDP)
//! flow, reads the SOCKS target address from the decrypted header, and hands
//! the decrypted stream to the tunnel via [`route_inbound_tcp`] / [`route_inbound_tcp_conn`]. Mirrors
//! upstream mihomo's `type: shadowsocks` listener.
//!
//! The cipher codec is chosen per listener by the configured cipher:
//! AEAD v1 ciphers (`aes-*-gcm`, `chacha20-ietf-poly1305`) take the
//! in-tree fast codec `meow_proxy::shadowsocks_fast::SsFastServerStream`,
//! while every other cipher (AEAD-2022, `none`, stream ciphers) is
//! delegated to the `shadowsocks` crate's server-side
//! [`ProxyServerStream`] (the same crate the outbound `ss` adapter uses
//! on the client side). This module owns no crypto of its own — only
//! accept-loop orchestration, target-address → `Metadata` mapping, and
//! the optional simple-obfs wrapper injection.
//!
//! # obfs injection
//!
//! `simple-obfs` wraps the *raw* TCP stream before SS decryption (it is the
//! outer layer). [`SsTcpListener::accept`] yields the raw `TcpStream` so
//! outer client-ACL admission and socket keepalive/obfs wrapping run
//! before [`ProxyServerStream`] or [`SsFastServerStream`] sees the
//! stream. The obfs mode is fixed per listener, so the accept loop is
//! monomorphised per concrete stream type (`TcpStream` /
//! `HttpObfsServer` / `TlsObfsServer`) rather than type-erased, keeping
//! the relay hot path dispatch-free.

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

/// `simple-obfs` mode for the SS listener (mirrors `meow_config::ObfsMode`
/// without pulling meow-config into this crate).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsObfsMode {
    Http,
    Tls,
}

/// Convenience alias for the listener-wide obfs setting.
type ObfsKind = Option<SsObfsMode>;

/// Default cap on in-flight inbound connections (and, with `udp: true`,
/// concurrent UDP flows) per listener when the listener config doesn't set
/// `max-connections` (mirrors `mixed::DEFAULT_MAX_CONNECTIONS` — kept as a
/// separate constant rather than an import so `listener-shadowsocks` stays
/// usable without `listener-mixed` enabled, same rationale as tproxy's
/// copy). `0` explicitly disables the cap.
pub const DEFAULT_MAX_CONNECTIONS: usize = 256;

pub struct ShadowsocksListener {
    tunnel: Tunnel,
    listen_addr: SocketAddr,
    name: String,
    svr_cfg: Arc<ServerConfig>,
    /// Raw password + cipher kept separately so the UDP relay can rebuild a
    /// `ServerConfig` bound to the *resolved* TCP port (the TCP listener may
    /// bind `port: 0` and receive an ephemeral port; UDP must share that port).
    password: String,
    method: CipherKind,
    ctx: shadowsocks::context::SharedContext,
    udp: bool,
    obfs: ObfsKind,
    max_connections: usize,
    /// Keepalive knobs applied to every accepted socket (see
    /// [`crate::tcp_posture`]); `enabled: false` writes no keepalive
    /// sockopts. `TCP_NODELAY` is unconditional.
    tcp_keepalive: TcpKeepaliveConfig,
    /// `listeners[].proxy`/`rule` — the named-listener route override
    /// stamped onto every flow's `Metadata` (TCP and UDP).
    route_override: Option<meow_common::InboundRouteOverride>,
    client_acl: Option<Arc<meow_common::LanAcl>>,
    /// `listeners[].routing-mark` — `SO_MARK` for the separately bound
    /// UDP relay socket (the TCP listen socket is marked by the caller;
    /// its mark cannot reach this one). Linux only.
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
        // The upstream error's base64 byte/offset detail is key material —
        // the sanitized rendering keeps the field and the publishable
        // reason only (the same hygiene the outbound adapter applies).
        Box::new(meow_common::MeowError::Config(format!(
            "ss listener: invalid config: {}",
            meow_proxy::shadowsocks_adapter::sanitize_server_config_error(&e)
        ))) as Box<dyn std::error::Error + Send + Sync>
    })?;
    Ok((method, svr_cfg))
}

/// Validate the offline-checkable Shadowsocks listener construction
/// preconditions with the exact cipher/key path [`ShadowsocksListener::new`]
/// uses. No socket is bound and no network access occurs.
pub fn validate_listener_material(cipher: &str, password: &str) -> ListenerBuildResult<()> {
    let probe_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    build_server_config(probe_addr, password, cipher).map(|_| ())
}

impl ShadowsocksListener {
    /// Build a listener. `cipher` must be a string the `shadowsocks` crate
    /// recognises (e.g. `aes-256-gcm`, `2022-blake3-aes-256-gcm`, `chacha20-ietf-poly1305`).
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
        // Reject replayed AEAD/AEAD-2022 salts in production (SIP022 §2.1/§4
        // and AEAD-v1 active-probing defense).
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

    /// Override the concurrent-inbound cap (default
    /// [`DEFAULT_MAX_CONNECTIONS`]). `0` disables the cap. The same value
    /// caps the UDP relay's concurrent `(peer, target)` flows.
    pub fn with_max_connections(mut self, max: usize) -> Self {
        self.max_connections = max;
        self
    }

    /// Override the TCP keepalive posture applied to every accepted socket
    /// (default [`TcpKeepaliveConfig::default`]). `enabled: false` performs
    /// no keepalive `setsockopt` at all.
    pub fn with_tcp_keepalive(mut self, cfg: TcpKeepaliveConfig) -> Self {
        self.tcp_keepalive = cfg;
        self
    }

    /// Install the named listener's `proxy:`/`rule:` route override —
    /// stamped onto every flow's `Metadata` before routing.
    pub fn with_route_override(mut self, ov: Option<meow_common::InboundRouteOverride>) -> Self {
        self.route_override = ov;
        self
    }

    pub fn with_client_acl(mut self, acl: Option<Arc<meow_common::LanAcl>>) -> Self {
        self.client_acl = acl;
        self
    }

    /// `listeners[].routing-mark` for the UDP relay socket — the only
    /// socket this listener binds itself (the caller marks the TCP
    /// listen socket). Linux only; `None` writes no sockopt.
    pub fn with_routing_mark(mut self, mark: Option<u32>) -> Self {
        self.routing_mark = mark;
        self
    }

    /// Bind the UDP relay socket on the resolved `bound` port — the fallible
    /// half of startup split from [`Self::run_on`] (issue #641): a spawning
    /// caller can bind eagerly so a UDP failure (`EADDRINUSE`, sandbox deny)
    /// surfaces before the task is detached, instead of dropping the
    /// already-bound TCP socket when the task exits. Returns `None` when
    /// `udp: false` or obfs is set (simple-obfs is TCP-only, with a warn).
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

    /// Serve on an already-bound TCP socket — binds the UDP relay socket
    /// internally via [`Self::bind_udp`]. Callers that spawn this in a
    /// detached task should instead bind eagerly and use
    /// [`Self::run_on_udp`] so a UDP failure surfaces at spawn time.
    pub async fn run_on(
        &self,
        listener: TcpListener,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let bound = listener.local_addr().unwrap_or(self.listen_addr);
        let udp_sock = self.bind_udp(bound).await?;
        self.run_on_udp(listener, udp_sock).await
    }

    /// Serve on an already-bound TCP socket with the UDP relay socket from
    /// [`Self::bind_udp`]. `bind_udp` must have been given this socket's
    /// `local_addr()` — binding UDP on a different port than the TCP
    /// listener accepts on would split the listener across ports.
    pub async fn run_on_udp(
        &self,
        listener: TcpListener,
        udp_sock: Option<shadowsocks::ProxySocket<AclUdpSocket>>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let bound = listener.local_addr().unwrap_or(self.listen_addr);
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

        // Guard the background UDP relay task with `AbortOnDrop` so stopping
        // or dropping the listener future tears down the UDP relay too.
        let _udp_relay_guard = udp_sock.map(|udp_sock| {
            let tunnel = self.tunnel.clone();
            let name = self.name.clone();
            let in_port = bound.port();
            let max_flows = self.max_connections;
            // SIP022 §3.2.2 requires the *server* to mint its own random
            // session ID per relay session, so the relay draws from the
            // cipher context's CSPRNG instead of a plain counter.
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

        // simple-obfs wraps the *raw* TCP stream before SS decryption (it is
        // the outer layer). `ProxyListener::accept_map` lets us hand the
        // accepted TcpStream to a closure that applies the obfs codec first.
        // The obfs mode is fixed per listener, so the accept loop is
        // monomorphised per concrete stream type (no dyn dispatch on the relay
        // hot path). UDP is TCP-only for obfs and was warned about above.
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

            let permit = if let Some(sem) = &sem {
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
            tokio::spawn(async move {
                match ss {
                    AcceptedStream::Upstream(mut ss) => {
                        if let Some(metadata) = handshake_and_build_metadata(
                            &mut ss,
                            peer,
                            &name,
                            in_port,
                            route_override.as_ref(),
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

/// An accepted SS connection, still pre-handshake.
enum AcceptedStream<S> {
    Upstream(ProxyServerStream<S>),
    FastV1(SsFastServerStream<S>),
}

/// Access the underlying raw `TcpStream` so a failed SS or simple-obfs
/// handshake can drain peer bytes until EOF or the remaining handshake
/// deadline, closing the classic byte-boundary active-probing oracle.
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

/// `handshake()` shared by the upstream and fast server streams — both
/// return the decrypted target `Address` once, before data I/O is legal.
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

/// Discard unread bytes from a failed handshake connection until peer EOF or
/// `deadline`, matching the lifetime of a silent peer so an active prober
/// cannot distinguish `< salt+18` bytes from an AEAD tag mismatch.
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

/// Run the SS handshake (decrypt + read target address) and build the
/// tunnel `Metadata`, returning `None` on handshake failure/timeout or
/// invalid target host.
async fn handshake_and_build_metadata<S>(
    ss: &mut S,
    peer: SocketAddr,
    in_name: &str,
    in_port: u16,
    route_override: Option<&meow_common::InboundRouteOverride>,
) -> Option<Metadata>
where
    S: SsHandshake + AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let deadline = tokio::time::Instant::now() + DEFAULT_HANDSHAKE_TIMEOUT;
    // Bound the wait so a silent peer can't hold a concurrency slot forever.
    let target = match tokio::time::timeout_at(deadline, ss.handshake()).await {
        Ok(Ok(addr)) => addr,
        Ok(Err(e)) => {
            debug!("ss listener handshake from {peer} failed: {e}");
            if e.kind() != std::io::ErrorKind::UnexpectedEof {
                drain_failed_handshake(ss.raw_tcp_mut(), deadline).await;
            }
            return None;
        }
        Err(_) => {
            debug!("ss listener handshake from {peer} timed out");
            return None;
        }
    };

    // No reply channel exists before the relay, so a target name that is
    // not a hostname just closes the connection, undialed (issue #734).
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

/// Map an SS target `Address` + peer into a `Metadata` for the tunnel.
fn build_metadata(
    peer: SocketAddr,
    target: &Address,
    in_name: &str,
    in_port: u16,
    route_override: Option<&meow_common::InboundRouteOverride>,
) -> Metadata {
    let (host, dst_ip, dst_port) = match target {
        // Lowercase only when needed — `SmolStr::from` on an
        // already-lowercase name is inline (≤22 B) with no String
        // round-trip.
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
    // The named listener's `proxy:`/`rule:` override stamps before the
    // route scan (upstream Additions order).
    if let Some(ov) = route_override {
        ov.apply(&mut metadata);
    }
    metadata
}

// ──────────────────────────────── UDP relay ────────────────────────────────
//
// The SS UDP relay shares one `ProxySocket` (the decrypted inbound socket)
// across all SS clients. Each decrypted datagram carries a `(peer, target)`
// pair: `peer` is the SS client's source address, `target` is the SOCKS
// destination encoded in the SS header. We maintain a flat
// `HashMap<(peer, FlowKey), UdpFlow>` so datagrams from different clients (or to
// different destinations from the same client) get distinct outbound conns —
// mirroring the SOCKS5-UDP per-destination NAT, but keyed by both endpoints
// since the socket is shared.
//
// Each flow is a bounded FIFO queue plus a task that performs resolve →
// route → `dial_udp` → ordered writes and owns the reply pump — the recv
// loop never awaits any of that (issue #625; the same restructure #619
// gave the SOCKS5-UDP listener for issue #515).
//
// Idle eviction reuses `meow_tunnel::udp::DEFAULT_UDP_IDLE`; a flow on which
// neither direction has touched `last_activity_ms` within the idle window is
// dropped, aborting its task and freeing the outbound conn.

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

/// Per-flow queued byte cap so one slow-resolving or black-holed client
/// cannot monopolize the shared listener-wide queue budget and starve all
/// other clients on the same UDP socket.
const FLOW_QUEUE_BYTES: usize = 512 * 1024;

/// Listener-wide queued byte budget scaled above a single flow's cap.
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

/// SIP022 §3.2.4: "Each relay session MUST be remembered for at least 60
/// seconds." The floor is measured from the last datagram that carried the
/// session's client ID — not from flow liveness — so a flow dying early
/// (dead upstream conn) cannot take the replay window down inside the
/// crate's 30-second header-timestamp tolerance: a captured-but-still-valid
/// replay must keep hitting the old window instead of minting a fresh
/// session that would re-forward it upstream.
const SESSION_MIN_RETAIN: Duration = Duration::from_secs(60);

/// Mints server-side UDP session IDs for the AEAD-2022 relay.
///
/// SIP022 §3.2.2: the server session ID "MUST be randomly generated" and must
/// differ from the client's. The ID travels in cleartext in every reply, so it
/// is a session discriminator rather than a secret — but strict clients key
/// their reply-decryption state off it, and `0` is exactly the sentinel
/// sing-box uses for "no reply session seen yet" (it then dereferences a nil
/// cipher and panics). So: draw from the cipher context's CSPRNG (already a
/// dependency), whose fill is already guaranteed non-zero.
struct ServerSessionIds {
    ctx: SharedContext,
    method: CipherKind,
}

impl ServerSessionIds {
    fn new(ctx: SharedContext, method: CipherKind) -> Self {
        Self { ctx, method }
    }

    /// Random, non-zero server session ID for one relay session.
    fn next(&self) -> u64 {
        let mut buf = [0u8; 8];
        // `unique: false` — this is not a cipher nonce, so it needs no replay
        // bookkeeping, only unpredictability and non-zero-ness. The fill is
        // `random_iv_or_salt`, which loops until the buffer is non-zero.
        self.ctx.generate_nonce(self.method, &mut buf, false);
        u64::from_be_bytes(buf)
    }
}

/// The server side of one AEAD-2022 relay session (SIP022 §3.2.2/§3.2.4).
///
/// Sessions are scoped to a client session ID — *not* to a `(peer, target)`
/// flow — so a client multiplexing several targets over one session sees a
/// single server session ID and a single, session-wide reply packet-ID
/// counter. `Arc`-shared between the relay loop (which owns it in
/// [`UdpRelayState::sessions`]) and every reply task sending under it.
struct ServerSession {
    /// Our randomly generated session ID, echoed in every reply header.
    server_session_id: u64,
    /// Reply packet-ID allocator for the whole session. Strict clients keep
    /// a replay window per server session, so IDs must stay unique across
    /// all of the session's flows — hence shared state rather than a
    /// per-task counter.
    next_packet_id: AtomicU,
    /// Latest validated peer source address for this client session
    /// (SIP022 §3.2.4 roaming: replies follow NAT rebinds / IP changes).
    latest_peer: parking_lot::RwLock<SocketAddr>,
}

/// Flow owner key: SIP022 §3.2.4 routes AEAD-2022 UDP by client session ID
/// (surviving peer NAT rebinds / roaming), while legacy ciphers without
/// session IDs key by peer `SocketAddr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum FlowOwner {
    Peer(SocketAddr),
    Session(u64),
}

/// The relay loop's view of a client session: the shared [`ServerSession`]
/// plus the sliding-window filter over this session's client→server packet
/// IDs (§3.2.4 mandates replay rejection per session).
struct ClientSession {
    server: Arc<ServerSession>,
    window: ReplayWindow,
    /// Stamp of the last datagram that carried this client session ID, in
    /// the same `Uint`-domain `monotonic_ms` units the flow activity stamps
    /// use. Drives the [`SESSION_MIN_RETAIN`] floor independently of flow
    /// references.
    last_seen_ms: Uint,
}

/// Mutable state owned by [`run_udp_relay`]'s loop: the `(FlowOwner, FlowKey)`
/// flow table plus the AEAD-2022 client-session table.
#[derive(Default)]
struct UdpRelayState {
    flows: HashMap<(FlowOwner, FlowKey), UdpFlow>,
    /// Relay sessions keyed by client session ID — the spec's session
    /// discriminator (§3.2.4: "Servers MUST route packets based on client
    /// session ID, not packet source address"). Non-2022 ciphers carry no
    /// session ID and never touch this map.
    ///
    /// The bare-ID key matches ssserver's `NatKey::SessionId`: this listener
    /// terminates a single PSK (no EIH multi-user), so two datagrams sharing
    /// a client session ID are indistinguishable from one client re-using
    /// the ID — there is no second identity a malicious "other user" could
    /// collide against.
    ///
    /// Bounded by the same `max_flows` value as the flow table: an uncapped
    /// session map is the only unbounded state this relay adds — any key
    /// holder could otherwise pin ~400 B per forged client session ID
    /// between sweeps.
    sessions: HashMap<u64, ClientSession>,
    /// Shared byte meter bounding total queued ingress payload across all
    /// flows on this relay socket.
    queued_bytes: Arc<AtomicUsize>,
}

/// Build the server→client control template for a new flow (SIP022 §3.2.3):
/// echo the client's session ID — `cloned()` also carries the EIH `user`
/// key through, which `send_to_with_ctrl` uses to select the reply
/// encryption key — and stamp our server session ID. The reply task
/// allocates packet IDs per send from the session's shared counter.
///
/// Ciphers outside the AEAD-2022 category carry no client control (`server`
/// is then `None`) and ignore the control when encrypting, so the all-zero
/// default is harmless for them.
fn build_reply_control(
    client: Option<&UdpSocketControlData>,
    server: Option<&ServerSession>,
) -> UdpSocketControlData {
    // A client control without a session would stamp server_session_id = 0
    // — exactly the value that panics sing-box's clientPacketConn. The
    // caller guarantees the session entry exists for any AEAD-2022 datagram.
    debug_assert!(client.is_none() || server.is_some());
    let mut control = client.cloned().unwrap_or_default();
    control.server_session_id = server.map_or(0, |s| s.server_session_id);
    control.packet_id = 0;
    control
}

/// Per-destination flow key — the *unresolved* destination, because
/// resolution itself moved off the recv loop (issue #625). Literal-IP
/// targets key by socket address (no allocation on the per-datagram path);
/// domain-form targets key by the already-lowercased `SmolStr` host. Two
/// names resolving to one address now get separate flows — same routing
/// semantics, slightly finer dedup granularity (the same trade-off
/// socks5_udp took in #619).
#[derive(Debug, PartialEq, Eq, Hash)]
enum FlowKey {
    Addr(SocketAddr),
    Host(SmolStr, u16),
    /// Fake-IP pool hit: restores `IpAddr` as the reply source address.
    FakeIpHost(SmolStr, u16, IpAddr),
    /// Reverse-cache hit inside fake-IP range without pool ownership: isolates
    /// `claimed` for `type: dns` leaves without rewriting replies to a fake IP.
    CacheHitHost(SmolStr, u16, IpAddr),
}

/// Per-flow client→upstream queue bound. Datagrams arriving while the flow
/// task is still establishing (resolve + route + `dial_udp`) queue here;
/// overflow is dropped (UDP semantics — the client retries), mirroring
/// socks5_udp's `SESSION_QUEUE`.
const UDP_FLOW_QUEUE: usize = 64;

/// Holds both the per-flow and listener-wide byte charges for one queued
/// datagram; releasing either drops both atomically.
struct FlowQueuedPacket {
    packet: QueuedPacket,
    _flow_charge: MeterCharge,
}

/// One `(owner, target)` outbound flow: a bounded FIFO queue feeding a task
/// that performs resolve → route → `dial_udp` → ordered upstream writes and
/// owns the reply pump. The recv loop only queues onto `tx` — it never
/// awaits a dial or a write, so one slow destination can no longer
/// head-of-line block every SS client on the shared socket (issue #625).
struct UdpFlow {
    tx: mpsc::Sender<FlowQueuedPacket>,
    queued_bytes: Arc<AtomicUsize>,
    last_activity_ms: Arc<AtomicU>,
    /// Set when the flow task exits for any reason (dial failure, upstream
    /// write/read error, eviction) — the next datagram re-dials instead of
    /// queueing into a dead channel (issue #514, same class as the
    /// SOCKS5-UDP fix).
    dead: Arc<std::sync::atomic::AtomicBool>,
    /// Filled by the flow task once `dial_udp` returns — lets tests observe
    /// the established conn (previously reachable as `flow.conn`).
    #[cfg(test)]
    established: Arc<tokio::sync::OnceCell<Arc<dyn ProxyPacketConn>>>,
    /// The client session ID this flow echoes in replies (`0` for ciphers
    /// outside AEAD-2022). A datagram carrying a *different* ID on the same
    /// `(peer, target)` key is a new relay session per SIP022 §3.2.4 — the
    /// flow must be torn down and re-dialed, not reused with a stale echo.
    client_session_id: u64,
    /// Flow task (establish → writer loop + reply pump); aborted on evict.
    task: AbortHandle,
}

impl Drop for UdpFlow {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The sweeper's session predicate: retain while a flow can still answer
/// under the session (`strong_count` > 1 — the map holds one `Arc`, each
/// live reply task another) OR while the session is inside the
/// [`SESSION_MIN_RETAIN`] floor measured from `last_seen_ms`. Extracted for
/// unit testing — the arithmetic is the same wrap-safe `Uint` subtraction
/// the flow idle check uses.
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

/// Run the SS UDP relay: decrypt inbound datagrams, route each through the
/// tunnel (rule match → `dial_udp`), and relay replies back encrypted to the
/// originating peer. Runs until the task is aborted (process lifetime) —
/// socket-level recv errors retry with `ErrorBackoff` rather than terminate.
///
/// `max_flows` caps the concurrent `(peer, target)` flow table (`0` =
/// uncapped), mirroring the TCP accept loop's `max_connections` — each flow
/// holds a bounded 64-datagram queue, a 64 KiB reply buffer, two tasks
/// (flow loop + reply pump), and an outbound socket, so an unbounded table
/// is a memory/FD exhaustion vector on an internet-exposed listener. The same value bounds the AEAD-2022 session table: each entry
/// is only ~400 B, but the map is otherwise the relay's only unbounded
/// state — a key holder could grow it by one entry per forged client
/// session ID between sweeps. Saturated new flows *and* unseen session IDs
/// are dropped with a warn-once log (recovery logs at debug), exactly like
/// the TCP saturation path; existing flows and sessions are never capped.
///
/// Generic over the inner socket type `S` so the concrete type returned by
/// `ProxySocket::bind` (`ShadowUdpSocket`) flows in by inference — the relay
/// logic is identical for any `DatagramSend + DatagramReceive` socket.
///
/// Replies go out through `send_to_with_ctrl` with a control built from the
/// per-client-session [`ServerSession`]: `recv_from_with_ctrl` hands us the
/// client's session ID, which selects (or creates) the session supplying the
/// server session ID and reply packet-ID counter. The crate's 4-tuple
/// `recv_from` / 3-arg `send_to` convenience forms silently substitute an
/// all-zero control, which violates SIP022 §3.2.3 in two ways (the server
/// session ID must be random, and the reply header must echo the client
/// session ID) and makes strict clients — sing-box's `clientPacketConn` —
/// drop or panic on every reply. Ciphers outside the 2022 category ignore
/// the control field entirely, so they are unaffected either way.
///
/// `handle_ss_udp_datagram` runs synchronously on the loop — the AEAD-2022
/// session bookkeeping, replay check, and flow-table check-then-insert all
/// happen inline, so a retransmitted first datagram can never create a
/// duplicate flow — then the payload is queued onto the flow's bounded
/// channel. Resolution, routing, `dial_udp`, and the ordered upstream
/// writes run inside the per-flow task, so one client's slow dial can no
/// longer stall decrypt→dispatch for every SS client on the shared socket
/// (issue #625; mirrors the SOCKS5-UDP restructure in #619).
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
    // The crate asks for ≥65536 bytes of intermediate storage — the full
    // decrypted datagram plus the AEAD-2022 header it is parsed from.
    let mut buf = vec![0u8; 65536];
    let mut sweeper = tokio::time::interval(UDP_NAT_SWEEP);
    sweeper.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let idle_ms = DEFAULT_UDP_IDLE.as_millis() as u64;
    let mut warned_saturated = false;
    // A persistent recv failure must not spin the select; the in-arm sleep
    // stalls the sweeper arm at most ~1s while a persistently-erroring
    // socket can do no useful work anyway. Per-packet errors (protocol
    // decode failures, ICMP async delivery) skip the delay — each consumed
    // a datagram, so the loop is still making progress.
    let mut recv_backoff = meow_common::ErrorBackoff::new();

    loop {
        // No `biased`: the recv arm is permanently ready under sustained
        // inbound traffic, and a biased poll would starve the sweeper — the
        // flow table would pin at `max_flows` with no idle eviction.
        tokio::select! {
            r = sock.recv_from_with_ctrl(&mut buf) => {
                let (n, peer, target, _recv_total, control) = match r {
                    Ok(v) => {
                        recv_backoff.succeeded();
                        v
                    }
                    Err(e) => {
                        // `IoError` is the socket-level variant — warn! only
                        // when the backoff actually slept (per-packet
                        // async-ICMP errors ride the same variant, and each
                        // protocol/decode failure already consumed a
                        // datagram = progress): both stay at debug!.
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
                    // Dead reply task → the conn can never answer; evict so
                    // the next datagram redials (issue #514).
                    if f.dead.load(std::sync::atomic::Ordering::Relaxed) {
                        return false;
                    }
                    // Sample `last_activity_ms` BEFORE reading `monotonic_ms`
                    // so a concurrent writer/reply update cannot underflow.
                    #[allow(
                        clippy::useless_conversion,
                        reason = "identity on 64-bit; u32→u64 widening on mips32"
                    )]
                    let elapsed = u64::from(elapsed_since(&f.last_activity_ms));
                    elapsed < idle_ms
                });
                let now = monotonic_ms() as Uint;
                // A session survives while a flow can still answer under it
                // (`strong_count` > 1 — the last reply task's Arc) OR while
                // it is inside the §3.2.4 60-second retention floor measured
                // from `last_seen_ms`. A client resuming on a GC'd session
                // ID simply gets a fresh server session — §3.2.4 requires
                // clients to tolerate that.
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

/// Outcome of offering one datagram to the flow under a key.
enum Deliver {
    /// Queued, or deliberately dropped on a full queue (UDP semantics —
    /// the client retries).
    Done,
    /// No live flow under the key — plain absent, or evicted here
    /// (dead / session-rotated / closed): the caller recreates one and
    /// re-copies the datagram, a one-off cost only a recreate pays.
    Miss,
}

/// Offer `payload` to the live flow under `key`, evicting a dead or
/// session-rotated one. Two reasons to evict and let the caller fall
/// through to a fresh dial instead of reusing the entry:
///   * a dead task means the conn can never answer (issue #514);
///   * a changed client session ID on the same `(peer, target)` is a new
///     relay session per SIP022 §3.2.4 — replies must echo the new ID,
///     which only a freshly built flow can do.
///
/// Centralizes the hit-path so `handle_ss_udp_datagram` can run it for
/// both the provisional and the post-pipeline key (issue #648).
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
    // `try_send` alone discriminates all three outcomes — no
    // capacity pre-check: a closed channel with a *full* queue
    // would read capacity 0 and drop without evicting, widening
    // the dead-flow race window (#625 review).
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
        // The task exited between the dead check and the send:
        // evict so the caller recreates the flow with this datagram.
        Err(mpsc::error::TrySendError::Closed(_)) => {
            flows.remove(key);
            Deliver::Miss
        }
    }
}

/// Decrypt is already done by `ProxySocket`; here we run the AEAD-2022
/// session bookkeeping + replay check, resolve the *flow* (not the target —
/// that happens inside the flow task), and queue the payload onto the
/// flow's bounded channel — creating the flow's task on first use. Runs
/// synchronously on the shared recv loop and never awaits resolution,
/// routing, `dial_udp`, or an upstream write (issue #625: a slow
/// destination must not head-of-line block every SS client on the socket).
/// Per-flow ordering is preserved because every payload for a destination
/// travels the same FIFO queue.
///
/// `control` is the client's per-datagram control as decrypted by
/// `recv_from_with_ctrl` (`None` for ciphers outside the AEAD-2022 category,
/// which carry no session IDs). For AEAD-2022 the client session ID owns an
/// entry in `state.sessions` — created on first sight — that supplies the
/// server session ID + reply packet counter for every flow of the session
/// and the replay window the datagram's packet ID is checked against.
///
/// Returns `Ok(true)` when the datagram was consumed — queued onto an
/// existing or new flow, or dropped on a full queue (UDP semantics) —
/// `Ok(false)` when it was dropped because the flow or session table is at
/// `max_flows` (cap on *new* entries only — datagrams for existing flows
/// and known session IDs always pass), and `Err` with a reason for
/// per-datagram failures.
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
    // SIP022 §3.2.4: the client session ID — not the source address — is the
    // session discriminator, and every received packet's ID must pass the
    // session's replay window *before* anything is forwarded upstream. The
    // window consumes the ID even when the datagram is dropped later (rules,
    // saturation, dial failure): a received-and-validated ID is spent.
    let client_session_id = control.map_or(0, |c| c.client_session_id);
    let owner = match control {
        Some(c) => FlowOwner::Session(c.client_session_id),
        None => FlowOwner::Peer(peer),
    };
    if let Some(c) = control {
        // Reject invalid sentinel packet_id == u64::MAX before allocating or
        // retaining a session entry (ReplayWindow always rejects u64::MAX).
        if c.packet_id == u64::MAX {
            return Err(format!(
                "replayed/out-of-window packet_id {} for session {:#x}",
                c.packet_id, c.client_session_id
            ));
        }
        let now = monotonic_ms() as Uint;
        // The session table shares the listener's `max_flows` budget. At
        // capacity, reclaim expired sessions first (matching flow admission),
        // then drop unseen session IDs; known sessions always pass.
        if max_flows > 0
            && state.sessions.len() >= max_flows
            && !state.sessions.contains_key(&c.client_session_id)
        {
            state.sessions.retain(|_, s| session_is_live(s, now));
            if state.sessions.len() >= max_flows {
                return Ok(false);
            }
        }
        // ssserver refreshes the session's TTL on every datagram carrying
        // the ID — including ones the window will reject — so retention
        // tracks traffic, not flow references.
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
        // SIP022 §3.2.4 roaming: only update the session's reply address after
        // replay validation succeeds, so a replayed packet cannot hijack replies.
        let mut latest = session.server.latest_peer.write();
        if *latest != peer {
            *latest = peer;
        }
    }

    // A target name the rules would match differently from how an outbound
    // peer parses it is dropped before it can spawn a flow (issue #734).
    if let Address::DomainNameAddress(d, _) = target {
        if !meow_common::is_valid_host(d) {
            return Err(format!("target {d:?} is not a hostname"));
        }
    }

    let (host, dst_ip, dst_port) = match target {
        // Lowercase only when needed — `SmolStr::from` on an
        // already-lowercase name is inline (≤22 B) with no String
        // round-trip; longer names still heap-allocate once (the flow key
        // then clones by refcount).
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

    // The destination the client claimed, captured before
    // `pre_handle_metadata` can clear `dst_ip` on a fake-IP rewrite: a
    // flow committed to a `type: dns` leaf echoes this address as the
    // reply source, never a resolved replacement (issue #974).
    let claimed = dst_ip
        .or_else(|| metadata_ip_literal(&host))
        .map(|ip| SocketAddr::new(ip.to_canonical(), dst_port));

    // Provisional flow key — identical to the post-pipeline key for
    // every input that survives `pre_handle_metadata` unchanged: a
    // socket-address target canonicalizes, a domain-typed IP literal
    // folds in (`metadata_ip_literal`, the same fold the pipeline runs),
    // else the already-lowercased host keys directly. A fake-IP input
    // necessarily misses: stored keys are built post-rewrite, where
    // `dst_ip` is cleared to `None` — `Addr(fake-ip)` can never exist in
    // the table. Only a miss pays the probe (issue #648).
    //
    // The equivalence holds within one resolver generation: a live
    // `Addr(ip)` flow whose `ip` only enters the fake-IP range after a
    // config reload that swaps the pool keeps delivering (it was
    // legitimately established) — the shape tproxy's dispatch has
    // always had.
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
    // The named listener's `proxy:`/`rule:` override stamps before the
    // fake-IP guard and the route scan (upstream Additions order).
    if let Some(ov) = route_override {
        ov.apply(&mut metadata);
    }

    // Drop an unmapped fake-IP destination before it spawns a flow — a
    // stale-datagram flood would otherwise churn a spawn+evict per packet
    // (issue #618, same guard as socks5_udp). Provenance distinguishes real
    // FakeIP pool allocations from reverse-cache hits (issue #1074).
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

    // The post-pipeline key differs from the provisional one only when
    // the probe rewrote a fake-IP destination — try the rewritten key
    // once more before paying for a flow (a stale datagram to a still-
    // allocated mapping rejoins the existing FakeIpHost flow).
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

    // Flow-table cap: a new flow costs a queue, a task, a 64 KiB reply
    // buffer, and an outbound socket; without a cap any password holder
    // could exhaust memory/FDs between idle sweeps. `0` disables the cap.
    if max_flows > 0 && state.flows.len() >= max_flows {
        // Admission-time reclaim (socks5_udp's evict_for_admission): a
        // flood of distinct fast-failing destinations could otherwise pin
        // the table at cap for up to a sweep interval.
        state
            .flows
            .retain(|_, f| !f.dead.load(std::sync::atomic::Ordering::Relaxed));
        if state.flows.len() >= max_flows {
            return Ok(false);
        }
    }

    // The session created (or found) above supplies the server session ID
    // and the reply packet-ID allocator; `build_reply_control` echoes this
    // datagram's client session ID and carries its EIH user key through.
    // Both are computed here — the session table lives on the loop — and
    // moved into the task.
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

/// One flow's outbound task: resolve → route → `dial_udp`, then write
/// queued client datagrams in order while a reply pump ships
/// server→client datagrams back. Exiting for any reason marks `dead` so
/// the next datagram on the key re-establishes (issue #514); the reply
/// pump's death also ends the session — a conn that cannot deliver replies
/// must be re-dialed — and an abort drops the `AbortOnDrop` guard that
/// kills the pump.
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
    // Whatever happens below, mark the flow dead on exit so the recv loop
    // evicts it instead of queueing into a closed channel.
    struct DeadOnExit(Arc<std::sync::atomic::AtomicBool>);
    impl Drop for DeadOnExit {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
    let _dead_guard = DeadOnExit(Arc::clone(&dead));

    // Re-run the fake-IP gate — idempotent, and it catches a fake-IP pool
    // state change in the loop→task gap (socks5_udp parity, #625 review).
    if matches!(
        inner.pre_handle_metadata(&mut metadata),
        meow_tunnel::PreHandleVerdict::Drop
    ) {
        return;
    }
    // UDP keeps the eager pre_resolve (no lazy enrichment): transports
    // dial `dst_ip` regardless of what the rules demand.
    inner.pre_resolve(&mut metadata).await;
    let probed = inner.resolve_udp_dst(&mut metadata).await;

    // Taken before the dial so a flush landing mid-dial still ends the flow
    // (issue #695): its socket may predate the new outbound binding.
    let mut flush = inner.udp_flush_watch();
    // Client UDP follows the configured routing policy, including port 53.
    // `route` pins this generation's dialer registry across `dial_udp`
    // (issue #533 review) — block-scoped so a long-lived flow doesn't
    // retain a stale route table (or adapter/rule Arcs) for its whole
    // idle window.
    let (conn, dst_addr): (Arc<dyn ProxyPacketConn>, SocketAddr) = {
        // A `resolve_udp_dst` probe already produced the committed
        // decision — use it so the direct-nameserver verdict and the
        // route agree (issue #974).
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
        // A `type: dns` leaf never contacts the destination — its conn
        // only echoes this addr back as the reply source, so mandatory
        // pre-resolution must not gate it and the CLAIMED destination is
        // what gets stamped (issue #974 review). Transports keep
        // requiring `dst_ip` — they actually dial it.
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

    // Close the conn on any exit path (normal return or task abort).
    let _conn_guard = ConnGuard(Arc::clone(&conn));
    // Reply pump: server→client. Same logic as the pre-#625 per-flow reply
    // task — wraps each datagram in the SS UDP reply header (echoing the
    // client session ID + allocating a session-wide reply packet ID) and
    // sends it back to the originating peer. The `select!` below treats its
    // exit as flow death (a conn that cannot deliver replies must be
    // re-dialed, issue #514); `AbortOnDrop` kills it if the flow task is
    // aborted first.
    let mut reply_task = tokio::spawn({
        let sock = Arc::clone(&sock);
        let conn = Arc::clone(&conn);
        let last_activity_ms = Arc::clone(&last_activity_ms);
        let mut control = reply_control;
        async move {
            let mut rbuf = vec![0u8; 65536];
            // Warn-once: an exhausted counter (32-bit targets, after 2^32
            // replies) makes every later reply hit this branch.
            let mut exhaustion_warned = false;
            while let Ok((m, src)) = conn.read_packet(&mut rbuf).await {
                if let Some(s) = &server_session {
                    // The reply packet-ID space belongs to the *session*, not
                    // this flow — a client multiplexing targets still sees a
                    // strictly increasing stream (SIP022 §3.2.3). The counter
                    // is pre-incremented, matching ssserver: IDs start at 1.
                    // On exhaustion the reply is skipped — reusing IDs would
                    // only get them dropped by the client's replay window —
                    // and the stalled session lets the client re-key, the
                    // recovery ssserver relies on.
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
                // Restore the client's Fake-IP when the responder matches our
                // resolved target (or is unspecified from a domain-delegating
                // outbound), matching `socks5_udp.rs`. For ordinary domain
                // flows with an unspecified responder, echo the domain name
                // rather than `0.0.0.0`.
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
                // SIP022 §3.2.4 roaming: send to the session's latest peer.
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

    // Expose the established conn for tests (previously `flow.conn`) —
    // set once the reply pump is up so an observer also implies "replies
    // are being pumped".
    #[cfg(test)]
    let _ = established.set(Arc::clone(&conn));

    // Select on the whole writer future so a pending write_packet is
    // cancelled when flush or reply-pump failure fires. Any payloads still
    // queued in `rx` are discarded with the flow; SS UDP callers retry on
    // the next datagram. Pattern mirrors the socks5_udp writer (PR #893).
    let writer = async {
        loop {
            match rx.recv().await {
                None => {
                    // All senders dropped — flow evicted from the NAT table.
                    debug!("ss udp flow to {dst_addr}: sender queue closed; flow evicted");
                    break;
                }
                Some(queued) => match conn.write_packet(&queued.packet.bytes, &dst_addr).await {
                    Ok(n) if n == queued.packet.bytes.len() => {
                        touch_activity(&last_activity_ms);
                    }
                    Ok(n) => {
                        // Short writes are not expected from any current
                        // ProxyPacketConn implementation (datagram
                        // semantics: the frame is either accepted whole or
                        // rejected), but the trait contract allows it.
                        // Retire the flow; the next datagram re-dials.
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
    // No `biased;`: flush and reply_task failures are equally urgent and
    // neither should starve the other. The writer arm completes naturally
    // once the queue drains or a write error/short-write retires it.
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
    // `_reply_guard` aborts the reply pump and `_conn_guard` closes `conn`
    // on both normal exit and task cancellation.
    drop(_reply_guard);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Like [`crate::test_rule_tunnel`] but routing everything to DIRECT:
    /// the outbound conn is a real UDP socket whose `read_packet` simply
    /// blocks (nothing replies to the synthetic targets), so the flow's
    /// `dead` flag stays false and session-rotation tests exercise the
    /// session-ID branch rather than the dead-conn one.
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

    /// Shared harness: a bound server-side `ProxySocket` + its session-ID
    /// minter for the given cipher.
    async fn server_sock_and_ids(
        method: &str,
    ) -> (
        Arc<shadowsocks::ProxySocket<shadowsocks::net::UdpSocket>>,
        ServerSessionIds,
    ) {
        // AEAD-2022 keys must be base64 iPSKs; older ciphers take any
        // password string.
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

    /// Wait for the flow task to dial and publish its conn (previously the
    /// synchronous `flow.conn` — the dial moved off the recv loop, #625).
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

    /// Issue #734: a UDP target name that is not a hostname is dropped
    /// before any flow is created; a real name still opens one.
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

    /// Regression (SIP022 §3.2.2/§3.2.3): the control attached to a new flow's
    /// replies must echo the client's session ID and carry the server session
    /// ID minted for that client session. The crate's 3-arg `send_to`
    /// substitutes an all-zero control, which makes sing-box's
    /// `clientPacketConn` treat the reply as belonging to the "no session
    /// seen yet" state it initialised with, select a nil cipher, and panic
    /// on every reply.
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

        // Ciphers outside the 2022 category carry no client control: the
        // template stays all-zero (those ciphers ignore it when encrypting).
        let no_control = build_reply_control(None, None);
        assert_eq!(no_control.client_session_id, 0);
        assert_eq!(no_control.server_session_id, 0);
    }

    /// The server session ID is per client session, must be random, and must
    /// never be `0`.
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

    /// SIP022 §3.2.4: one client session spanning several `(peer, target)`
    /// flows shares a single server session (one ID, one reply packet
    /// counter) — the spec's session discriminator is the client session ID,
    /// not the NAT tuple.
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
            // Wait for the flow's reply pump to come up — it is what holds
            // the extra `Arc<ServerSession>` reference below.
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

    /// The session table shares the `max_flows` bound: at capacity a
    /// datagram carrying an *unseen* client session ID is dropped, while a
    /// known session ID still passes.
    #[tokio::test]
    async fn session_table_cap_drops_unseen_ids_only() {
        let tunnel = direct_rule_tunnel();
        let (sock, session_ids) = server_sock_and_ids("2022-blake3-aes-256-gcm").await;
        let mut state = UdpRelayState::default();
        let peer = "127.0.0.1:12345".parse().unwrap();
        let target = Address::SocketAddress(SocketAddr::from(([127, 0, 0, 1], 443)));

        // Fill the session table to the cap of 1 *without* a flow — sessions
        // outlive flows by design, so the cap must hold with an empty flow
        // table (isolating the session bound from the flow bound).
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

        // An unseen session ID is rejected at the cap — `Ok(false)`, the
        // same saturation signal the flow cap returns.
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

        // The known session ID is not subject to the cap: it passes the
        // (fresh) window and gets its flow.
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

    /// §3.2.4's 60-second retention floor, decoupled from flow references:
    /// a session stays while a reply task can still answer under it OR
    /// while inside the floor measured from `last_seen_ms` — a flow dying
    /// early can no longer take the replay window down inside the header
    /// timestamp tolerance.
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

        // Unreferenced (the map holds the only Arc) but inside the floor:
        // retained — this is the case an early-dead flow used to lose.
        let fresh = mk(now - retain_ms + 1);
        assert!(session_is_live(&fresh, now));

        // Unreferenced and exactly at the floor boundary: evicted.
        let stale = mk(now - retain_ms);
        assert!(!session_is_live(&stale, now));

        // Far past the floor but still referenced by a live reply task:
        // retained — replies may legitimately still go out under it.
        let ancient = mk(0);
        let _reply_task_handle = Arc::clone(&ancient.server);
        assert!(session_is_live(&ancient, now));

        // The Uint-domain subtraction is wrap-safe across the 32-bit
        // ~49.7-day monotonic boundary.
        let across_wrap = mk(Uint::MAX - 10);
        let now_after_wrap: Uint = 10;
        assert!(session_is_live(&across_wrap, now_after_wrap));
    }

    /// SIP022 §3.2.4: a changed client session ID on an existing `(peer,
    /// target)` key is a new relay session — the old flow must be replaced,
    /// not reused to echo the stale ID.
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

        // Same (peer, target), new client session ID: gets its own flow
        // echoing the new ID.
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

        // Rotating back to A while A's session is still mapped: A's retained
        // replay window is reused — its already-seen packet ID 0 stays
        // dropped — and valid packet ID 1 reuses A's session.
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

    /// SIP022 §3.2.4: a re-sent datagram with an already-seen packet ID is
    /// replay — dropped before any forwarding work.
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

        // Same session + same packet ID → replay.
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

        // Same session + an *older* but still in-window packet ID →
        // accepted (real UDP reorders; the window is not strict-FIFO).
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

        // Same session + a fresh packet ID on the same flow → accepted.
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

    /// Issue #514 regression: when a flow's reply task dies (upstream conn
    /// gone), the flow is dead weight — the next datagram on the same
    /// `(peer, target)` must evict and re-dial, not write into a conn that
    /// can never answer.
    #[tokio::test]
    async fn dead_reply_task_evicts_flow_for_redial() {
        // REJECT conns' `read_packet` errors immediately, so the spawned
        // reply task sets `dead` as soon as it is polled.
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

        // Let the reply task run to its read error and mark the flow dead.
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

    /// Issue #625 regression: the recv loop must never await a flow's
    /// resolve/route/dial — payloads queue onto a bounded per-flow channel
    /// and dispatch moves on. Under the old inline-await shape, a slow
    /// `dial_udp` stalled decrypt→dispatch for every client on the shared
    /// socket; here the proof is that with zero yields (the flow task has
    /// never been polled — no conn exists yet) datagrams still queue for
    /// the pending flow, a *different* destination gets its own flow
    /// immediately, and queue overflow drops without erroring.
    #[tokio::test]
    async fn datagrams_queue_off_loop_while_flow_establishes() {
        let tunnel = direct_rule_tunnel();
        let (sock, session_ids) = server_sock_and_ids("aes-256-gcm").await;
        let mut state = UdpRelayState::default();
        let peer = "127.0.0.1:12345".parse().unwrap();
        let dst = SocketAddr::from(([127, 0, 0, 1], 443));
        let target = Address::SocketAddress(dst);
        let key = (FlowOwner::Peer(peer), FlowKey::Addr(dst));

        // Fill the queue past its bound while the task has never run —
        // every datagram is still "handled" (surplus drops silently).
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

        // A different destination on the same peer gets its own queued
        // flow without waiting for the first task either.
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

        // Once scheduled, each task dials and drains its queue in order.
        flow_conn(&state, &key).await;
        flow_conn(&state, &(FlowOwner::Peer(peer), FlowKey::Addr(dst2))).await;
    }

    /// SIP022 §3.2.4 roaming: an AEAD-2022 client changing its source address
    /// while keeping the same `client_session_id` must keep reusing the same
    /// outbound flow and redirect replies to the new peer address.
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

        // Replayed packet from peer2 must NOT hijack latest_peer.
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

        // Fresh packet from peer2 reuses the exact same flow and updates latest_peer.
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

    /// Rejecting `packet_id == u64::MAX` before inserting prevents pinning
    /// 60-second session slots with forged invalid packets, and expired
    /// sessions are reclaimed immediately at admission capacity.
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

        // Insert an already-expired session and verify admission reclaims it.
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
