//! AnyTLS server inbound listener (`listeners: - type: anytls`),
//! mihomo/Clash Meta compatible.
//!
//! Pipeline per accepted connection: accepted-socket TCP posture →
//! BoringSSL TLS accept (or the explicitly opted-in plaintext mode) →
//! AnyTLS auth preface (`SHA256(password)` + padding) against the multi-user
//! table → v1/v2 session. Every SYN'd logical stream carries a SOCKS-serialized
//! destination: ordinary destinations route through
//! [`route_inbound_tcp_conn`] like every other inbound; exactly
//! `sp.v2.udp-over-tcp.arpa:0` opens a UoT v2 association whose packets
//! route through the tunnel's UDP machinery (`pre_handle_metadata` →
//! `resolve_udp_dst` → `dial_udp`) — never a direct dial.

use bytes::BytesMut;
use meow_common::{
    ConnType, ConnWriteHalf, Metadata, Network, ProxyConn, SplitConn, TcpKeepaliveConfig,
    WriteBytes,
};
use meow_transport::anytls::padding::PaddingFactory;
use meow_transport::anytls::session::{
    Session, Stream as AnytlsStream, StreamIo, StreamReadHalf, StreamWriteHalf,
};
use meow_transport::anytls::uot;
use meow_transport::anytls::util::{authenticate_user, AnyTlsError, UserMap};
use meow_tunnel::{route_inbound_tcp_conn, Tunnel};
use smol_str::SmolStr;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tracing::{debug, error, info, warn};

use crate::DEFAULT_HANDSHAKE_TIMEOUT;

/// Default cap on in-flight inbound connections per listener when the
/// listener config doesn't set `max-connections` (mirrors
/// `mixed::DEFAULT_MAX_CONNECTIONS`, kept as a separate constant like
/// the other listeners' copies). `0` explicitly disables the cap.
pub const DEFAULT_MAX_CONNECTIONS: usize = 256;

/// Bound on the whole per-connection preamble — TLS handshake plus the
/// AnyTLS auth preface. mihomo leaves an unauthenticated connection
/// open-ended; meow bounds it like every other listener handshake so a
/// silent peer cannot hold a concurrency slot.
const AUTH_PREFACE_TIMEOUT: Duration = DEFAULT_HANDSHAKE_TIMEOUT;

/// Listener-facing `type: anytls` spec — the config crate validates
/// users/certificate pairing/security modes and hands plain values here
/// (mirroring `WgListenerSpec`'s relationship to `WgListenerConfig`).
/// `certificate`/`private_key` stay AS WRITTEN (PEM literal or path);
/// resolution happens in [`AnytlsListener::new`].
pub struct AnytlsListenerSpec {
    /// `(username, SHA256(password))` pairs in declaration order. An
    /// empty table is the upstream reject-all state — the listener
    /// still serves and every auth fails.
    pub users: Vec<(String, [u8; 32])>,
    /// `certificate` — inline PEM or filesystem path.
    pub certificate: Option<String>,
    /// `private-key` — same dual form.
    pub private_key: Option<String>,
    /// Explicit plaintext opt-in (`allow-insecure: true`).
    pub allow_insecure: bool,
    /// `padding-scheme` raw bytes — already validated by the shared
    /// `meow_common::anytls_padding` contract; re-validated here because
    /// `PaddingFactory::new` runs the same check.
    pub padding_scheme: Option<String>,
}

/// One logical stream's destination — the SOCKS-parsed target before it
/// becomes `Metadata`.
enum StreamTarget {
    /// Ordinary TCP destination → `route_inbound_tcp`.
    Tcp,
    /// The UoT v2 marker `sp.v2.udp-over-tcp.arpa:0` → [`uot`] handling.
    Uot,
    /// A reserved UoT form that must not route (legacy domain, or the v2
    /// domain on a non-zero port) → drop the stream.
    Reject,
}

pub struct AnytlsListener {
    tunnel: Tunnel,
    name: String,
    /// `None` only in the `allow-insecure` plaintext mode — the
    /// connection pipeline picks TLS-or-raw on this.
    acceptor: Option<Arc<boring::ssl::SslAcceptor>>,
    /// `SHA256(password)` → username (upstream `userMap` semantics).
    users: Arc<UserMap>,
    padding: Arc<PaddingFactory>,
    /// The concurrent-inbound cap shared across EVERY address this
    /// listener entry serves — `max_connections` bounds the entry, not
    /// each `run_on` invocation (one semaphore per socket would
    /// multiply the real cap by address count).
    conn_slots: Option<Arc<Semaphore>>,
    handshake_slots: Arc<Semaphore>,
    /// The configured cap behind `conn_slots` — the semaphore only
    /// knows REMAINING permits, so saturation diagnostics must read
    /// this, not the semaphore (N07).
    conn_max: usize,
    /// Keepalive knobs applied to every accepted socket (see
    /// [`crate::tcp_posture`]); `enabled: false` writes no keepalive
    /// sockopts. `TCP_NODELAY` is unconditional.
    tcp_keepalive: TcpKeepaliveConfig,
    client_acl: Option<Arc<meow_common::LanAcl>>,
    /// `listeners[].proxy`/`rule` — the named-listener route override
    /// stamped onto every flow's `Metadata` (TCP and UoT).
    route_override: Option<meow_common::InboundRouteOverride>,
}

type AnytlsBuildResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn padding_factory_from_spec(spec: &AnytlsListenerSpec) -> AnytlsBuildResult<Arc<PaddingFactory>> {
    // `padding-scheme: ""` is the absent form — mihomo treats an explicit
    // empty string as "no scheme", i.e. the default factory. Non-empty
    // values keep their bytes VERBATIM (padding-md5 is computed over them).
    Ok(match spec.padding_scheme.as_deref() {
        Some(scheme) if !scheme.is_empty() => {
            Arc::new(PaddingFactory::new(scheme.as_bytes()).map_err(|e| {
                meow_common::MeowError::Config(format!("anytls listener: padding-scheme: {e}"))
            })?)
        }
        _ => PaddingFactory::default(),
    })
}

fn acceptor_from_spec(
    spec: &AnytlsListenerSpec,
) -> AnytlsBuildResult<Option<boring::ssl::SslAcceptor>> {
    match (&spec.certificate, &spec.private_key) {
        (Some(cert), Some(key)) => {
            let (cert_pem, key_pem) = meow_config::load_tls_identity_pair(cert, key, "anytls")
                .map_err(|e| meow_common::MeowError::Config(e.to_string()))?;
            Ok(Some(build_tls_acceptor(&cert_pem, &key_pem)?))
        }
        (None, None) if spec.allow_insecure => Ok(None),
        _ => Err(Box::new(meow_common::MeowError::Config(
            concat!(
                "anytls listener: certificate + private-key must be provided together, ",
                "or allow-insecure: true set"
            )
            .into(),
        ))),
    }
}

/// Validate the offline-checkable AnyTLS listener construction inputs with
/// the exact loading/parsing path [`AnytlsListener::new`] uses: padding
/// scheme construction plus PEM identity resolution, certificate/key parsing
/// and key-pair matching. This performs bounded local file I/O for path-form
/// PEM but binds no socket and performs no network access.
pub fn validate_listener_spec(spec: &AnytlsListenerSpec) -> AnytlsBuildResult<()> {
    let _ = padding_factory_from_spec(spec)?;
    let _ = acceptor_from_spec(spec)?;
    Ok(())
}

impl AnytlsListener {
    /// Build the listener, eagerly resolving TLS material and padding scheme
    /// so a missing/invalid PEM surfaces at construction time rather than
    /// inside a detached accept task.
    pub fn new(
        tunnel: Tunnel,
        name: String,
        spec: AnytlsListenerSpec,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let padding = padding_factory_from_spec(&spec)?;
        let acceptor = acceptor_from_spec(&spec)?.map(Arc::new);
        let users: UserMap = spec
            .users
            .into_iter()
            .map(|(name, digest)| (digest, name))
            .collect();
        Ok(Self {
            tunnel,
            name,
            acceptor,
            users: Arc::new(users),
            padding,
            conn_slots: (DEFAULT_MAX_CONNECTIONS > 0)
                .then(|| Arc::new(Semaphore::new(DEFAULT_MAX_CONNECTIONS))),
            handshake_slots: Arc::new(Semaphore::new(64)),
            conn_max: DEFAULT_MAX_CONNECTIONS,
            tcp_keepalive: TcpKeepaliveConfig::default(),
            client_acl: None,
            route_override: None,
        })
    }

    /// Override the concurrent-inbound cap (default
    /// [`DEFAULT_MAX_CONNECTIONS`]). `0` disables the cap.
    pub fn with_max_connections(mut self, max: usize) -> Self {
        self.conn_slots = (max > 0).then(|| Arc::new(Semaphore::new(max)));
        self.conn_max = max;
        self
    }

    /// Override the TCP keepalive posture applied to every accepted
    /// socket (default [`TcpKeepaliveConfig::default`]).
    pub fn with_tcp_keepalive(mut self, cfg: TcpKeepaliveConfig) -> Self {
        self.tcp_keepalive = cfg;
        self
    }

    /// Install the named listener's `proxy:`/`rule:` route override —
    /// stamped onto every flow's `Metadata` before routing.
    pub fn with_client_acl(mut self, acl: Option<Arc<meow_common::LanAcl>>) -> Self {
        self.client_acl = acl;
        self
    }

    pub fn with_route_override(mut self, ov: Option<meow_common::InboundRouteOverride>) -> Self {
        self.route_override = ov;
        self
    }

    /// Serve on an already-bound socket. The accept loop runs for the
    /// process lifetime; multi-address listeners spawn one `run_on` per
    /// bound socket on a shared `Arc`.
    pub async fn run_on(
        self: &Arc<Self>,
        listener: TcpListener,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let bound = listener.local_addr()?;
        let _local_tcp_guard = crate::register_tcp_listener(&self.tunnel, &listener, bound);
        let in_port = bound.port();
        let max_connections = self.conn_max;
        info!(
            "AnyTLS listener '{}' on {} (tls={}, users={})",
            self.name,
            bound,
            self.acceptor.is_some(),
            self.users.len(),
        );

        let mut accept_backoff = meow_common::ErrorBackoff::new();
        loop {
            // Acquire AFTER accept(): the cap must bound connections the
            // kernel actually delivered — pre-accept permits park the
            // loop while no peer has even connected.
            let (stream, peer) = match listener.accept().await {
                Ok(v) => {
                    accept_backoff.succeeded();
                    v
                }
                Err(e) => {
                    if accept_backoff.failed(&e).await {
                        error!("anytls listener '{}' accept error: {}", self.name, e);
                    } else {
                        debug!("anytls listener '{}' accept error: {}", self.name, e);
                    }
                    continue;
                }
            };
            if let Some(acl) = &self.client_acl {
                if !acl.allows(peer.ip()) {
                    debug!(
                        "anytls listener '{}' dropped {peer}: rejected by client ACL",
                        self.name
                    );
                    continue;
                }
            }
            let Ok(hs_permit) = Arc::clone(&self.handshake_slots).try_acquire_owned() else {
                debug!(
                    "anytls listener '{}' dropped {peer}: pre-auth handshake limit reached",
                    self.name
                );
                continue;
            };

            crate::tcp_posture::apply(&stream, self.tcp_keepalive, &self.name);

            let listener = Arc::clone(self);
            tokio::spawn(async move {
                listener
                    .handle_conn(stream, peer, in_port, hs_permit, max_connections)
                    .await;
            });
        }
    }

    /// Per-connection pipeline: TLS/plaintext → auth preface → session.
    async fn handle_conn(
        &self,
        stream: tokio::net::TcpStream,
        peer: SocketAddr,
        in_port: u16,
        hs_permit: tokio::sync::OwnedSemaphorePermit,
        max_connections: usize,
    ) {
        // ONE absolute deadline for TLS accept + auth preface combined:
        // two independent per-phase timeouts would double the window a
        // parked peer can hold a concurrency slot.
        let deadline = tokio::time::Instant::now() + AUTH_PREFACE_TIMEOUT;
        let io: Box<dyn InboundIo> = match &self.acceptor {
            Some(acceptor) => {
                let acceptor = Arc::clone(acceptor);
                let tls = match tokio::time::timeout_at(
                    deadline,
                    tokio_boring::accept(&acceptor, BufferedTcpIo::new(stream)),
                )
                .await
                {
                    Ok(Ok(tls)) => tls,
                    Ok(Err(e)) => {
                        debug!(
                            "anytls listener '{}' TLS accept from {peer}: {e}",
                            self.name
                        );
                        return;
                    }
                    Err(_) => {
                        debug!(
                            "anytls listener '{}' TLS accept from {peer} timed out",
                            self.name
                        );
                        return;
                    }
                };
                Box::new(BufferedServerTls::new(tls))
            }
            None => Box::new(stream),
        };

        // `authenticate_user` reads the exact prefix the client writes —
        // SHA256(password) + u16be padding length + padding — in
        // bounded chunks.
        let mut io = io;
        let user = match tokio::time::timeout_at(deadline, authenticate_user(&mut io, &self.users))
            .await
        {
            Ok(Ok(user)) => user,
            Ok(Err(AnyTlsError::AuthenticationFailed)) => {
                // Wrong password — close silently (no response bytes),
                // the upstream behaviour.
                debug!(
                    "anytls listener '{}' auth from {peer}: unknown credential",
                    self.name
                );
                return;
            }
            Ok(Err(e)) => {
                debug!("anytls listener '{}' auth from {peer}: {e}", self.name);
                return;
            }
            Err(_) => {
                debug!(
                    "anytls listener '{}' auth from {peer}: preface timed out",
                    self.name
                );
                return;
            }
        };

        drop(hs_permit);
        let _conn_permit = if let Some(sem) = &self.conn_slots {
            match Arc::clone(sem).try_acquire_owned() {
                Ok(p) => Some(p),
                Err(_) => {
                    warn!(
                        "anytls listener '{}' saturated at {} concurrent connections; dropping authenticated client {peer}",
                        self.name, max_connections
                    );
                    return;
                }
            }
        } else {
            None
        };

        let inner = Arc::clone(self.tunnel.inner());
        let flow_ctx = Arc::new(FlowCtx {
            peer,
            in_name: self.name.clone(),
            in_port,
            user: user.into(),
            route_override: self.route_override.clone(),
            uot_flow_slots: Arc::new(Semaphore::new(crate::udp_assoc::MAX_ASSOC_FLOWS)),
            uot_pending_bytes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        });
        // Bounded per-session stream concurrency (N02): `recv_loop` acquires a
        // permit synchronously and spawns `handle_stream` directly after the
        // current TLS read batch finishes decoding, eliminating the extra
        // `mpsc` + dispatcher task hop while preserving exact teardown draining.
        let stream_slots = Arc::new(Semaphore::new(Session::STREAM_ACCEPT_QUEUE));
        let session = Session::new_inbound_with_spawner(
            io,
            Arc::clone(&self.padding),
            Arc::clone(&stream_slots),
            move |stream, weak_session, permit| {
                let Some(session) = weak_session.upgrade() else {
                    return;
                };
                let inner = Arc::clone(&inner);
                let ctx = Arc::clone(&flow_ctx);
                tokio::spawn(async move {
                    let _permit = permit;
                    handle_stream(stream, session, inner, ctx).await;
                });
            },
        );
        // Drive the session until teardown, then close (which evicts all live
        // streams and triggers every handler's `died` arm) and wait for all
        // in-flight handlers to release their concurrency permits.
        session.run_server().await;
        let _ = session.close().await;
        let _ = stream_slots
            .acquire_many(Session::STREAM_ACCEPT_QUEUE as u32)
            .await;
    }
}

/// Per-connection context every accepted stream inherits — the peer,
/// the listener identity it arrived on and the authenticated user.
/// Grouped so the dispatch chain isn't a positional-argument list.
pub(crate) struct FlowCtx {
    pub peer: SocketAddr,
    pub in_name: String,
    pub in_port: u16,
    pub user: SmolStr,
    pub route_override: Option<meow_common::InboundRouteOverride>,
    pub uot_flow_slots: Arc<Semaphore>,
    pub uot_pending_bytes: Arc<std::sync::atomic::AtomicUsize>,
}

/// The stream's single close owner (F04): scope exit — normal return,
/// the death arm winning, or an outer abort dropping this future — runs
/// `Stream::close` exactly once via the guard; it never depends on
/// reaching a trailing statement (F04).
struct StreamOwner(Arc<AnytlsStream>);

impl Drop for StreamOwner {
    fn drop(&mut self) {
        self.0.close();
    }
}

struct InboundAnytlsConn(StreamIo);

impl tokio::io::AsyncRead for InboundAnytlsConn {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for InboundAnytlsConn {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.get_mut().0.poll_write_data(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.get_mut().0.poll_flush_data(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.get_mut().0.poll_shutdown_data(cx)
    }
}

impl WriteBytes for InboundAnytlsConn {
    fn poll_write_bytes(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.get_mut().0.poll_write_bytes_data(cx, bytes)
    }

    fn want_write_headroom(&self) -> usize {
        self.0.want_write_headroom()
    }

    fn take_write_buf(&mut self, min_cap: usize) -> Option<BytesMut> {
        self.0.take_write_buf(min_cap)
    }

    fn recycles_write_bufs(&self) -> bool {
        true
    }
}

struct InboundAnytlsReadHalf(StreamReadHalf);

impl tokio::io::AsyncRead for InboundAnytlsReadHalf {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

struct InboundAnytlsWriteHalf(StreamWriteHalf);

impl tokio::io::AsyncWrite for InboundAnytlsWriteHalf {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

impl WriteBytes for InboundAnytlsWriteHalf {
    fn poll_write_bytes(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().0).poll_write_bytes(cx, bytes)
    }

    fn want_write_headroom(&self) -> usize {
        self.0.want_write_headroom()
    }

    fn take_write_buf(&mut self, min_cap: usize) -> Option<BytesMut> {
        self.0.take_write_buf(min_cap)
    }

    fn recycles_write_bufs(&self) -> bool {
        true
    }
}

impl ConnWriteHalf for InboundAnytlsWriteHalf {
    fn write_bytes(&mut self) -> Option<&mut dyn WriteBytes> {
        Some(self)
    }
}

impl ProxyConn for InboundAnytlsConn {
    fn write_bytes(&mut self) -> Option<&mut dyn WriteBytes> {
        Some(self)
    }

    fn can_split(&self) -> bool {
        true
    }

    fn into_split(self: Box<Self>) -> Option<SplitConn> {
        let (r, w) = self.0.into_split();
        Some((
            Box::new(InboundAnytlsReadHalf(r)),
            Box::new(InboundAnytlsWriteHalf(w)),
        ))
    }
}

/// Per-stream dispatch umbrella: race the stream's work against its
/// death (peer FIN, admission eviction, session teardown), then close
/// through ONE owner. `Stream::close` is dieOnce-guarded and the
/// FIN it queues carries this instance's owner token, so a retired
/// generation can neither wire a stale FIN nor evict a recycled SID
/// (F04/F05).
async fn handle_stream(
    stream: Arc<AnytlsStream>,
    session: Arc<Session>,
    inner: Arc<meow_tunnel::TunnelInner>,
    ctx: Arc<FlowCtx>,
) {
    let _owner = StreamOwner(Arc::clone(&stream));
    let stream_id = stream.id();
    // Subscribe BEFORE checking `is_closed` — `notify_waiters` retains
    // no state, so a notify landing between a bare check and a fresh
    // waiter would strand this handler forever (F04).
    let died = stream.close_waiter();
    tokio::pin!(died);
    let _ = died.as_mut().enable();
    // A stream the session already retired (FIN raced ahead of dispatch)
    // needs no work arm at all — the guard still issues its close.
    if !stream.is_closed() {
        tokio::select! {
            // `biased`: when death and work are BOTH ready, death wins —
            // dispatch admission must not outrank retirement (F05).
            biased;
            _ = &mut died => {
                if session.is_closed() {
                    debug!("anytls stream {stream_id}: session teardown");
                } else {
                    debug!("anytls stream {stream_id}: died mid-dispatch");
                }
            }
            _ = handle_stream_inner(Arc::clone(&stream), Arc::clone(&session), inner, ctx) => {}
        }
    }
}

/// The stream's work proper — parse destination, ACK, route. NEVER
/// closes the stream itself; the umbrella owns that so a mid-flight
/// cancellation cannot skip or double the FIN.
async fn handle_stream_inner(
    stream: Arc<AnytlsStream>,
    session: Arc<Session>,
    inner: Arc<meow_tunnel::TunnelInner>,
    ctx: Arc<FlowCtx>,
) {
    let FlowCtx {
        peer,
        in_name,
        in_port,
        user,
        route_override,
        ..
    } = &*ctx;
    let stream_id = stream.id();
    let mut io = StreamIo::new(Arc::clone(&stream));
    let dest = match io.try_read_socks_addr() {
        Ok(Some(d)) => d,
        Ok(None) => {
            match tokio::time::timeout(DEFAULT_HANDSHAKE_TIMEOUT, uot::read_socks_addr(&mut io))
                .await
            {
                Ok(Ok(d)) => d,
                Ok(Err(e)) => {
                    if !uot::is_eof(&e) {
                        debug!("anytls stream {stream_id}: bad destination: {e}");
                    }
                    return;
                }
                Err(_) => {
                    debug!("anytls stream {stream_id}: destination read timed out");
                    return;
                }
            }
        }
        Err(e) => {
            if !uot::is_eof(&e) {
                debug!("anytls stream {stream_id}: bad destination: {e}");
            }
            return;
        }
    };

    let kind = if dest.is_uot_rejected() {
        StreamTarget::Reject
    } else if dest.is_uot_v2() {
        StreamTarget::Uot
    } else {
        // Domain destinations must be real hostnames before they route;
        // upstream rejects malformed targets at the same point.
        if let uot::UotAddr::Domain(host, _) = &dest {
            if !meow_common::is_valid_host(host) {
                debug!("anytls stream {stream_id}: target {host:?} is not a hostname");
                return;
            }
        }
        if dest.port() == 0 {
            debug!("anytls stream {stream_id}: rejecting TCP target with port 0");
            return;
        }
        StreamTarget::Tcp
    };

    if matches!(kind, StreamTarget::Reject) {
        debug!("anytls stream {stream_id}: reserved UoT destination {dest} refused");
        return;
    }

    // SynAck ordering (spec §4): exactly one empty SynAck to a v2+ peer,
    // admitted to the session's single FIFO after destination validation and
    // BEFORE any rule lookup or dial — a blocked route must never reorder it
    // behind stream data. `enqueue_handshake_success` checks the stream
    // instance is still live and hands the writer an owner token so a recycled
    // SID can't be ACK'd under a stale handler (F05), without blocking dial
    // startup on a wire flush. No frame to v1.
    if let Err(e) = session.enqueue_handshake_success(&stream).await {
        debug!("anytls stream {stream_id}: synack: {e}");
        return;
    }

    match kind {
        StreamTarget::Tcp => {
            let metadata = build_tcp_metadata(
                &dest,
                *peer,
                in_name,
                *in_port,
                user,
                route_override.as_ref(),
            );
            debug!(
                "anytls stream {stream_id}: {peer} -> {}",
                metadata.remote_address()
            );
            // `Box<dyn ProxyConn>`: exposes both `WriteBytes` zero-copy framing
            // and lock-free split for Phase-2 dual-task relay.
            let conn: Box<dyn meow_common::ProxyConn> = Box::new(InboundAnytlsConn(io));
            route_inbound_tcp_conn(&inner, conn, metadata, &[]).await;
        }
        StreamTarget::Uot => {
            crate::anytls_uot::run_uot_stream(io, inner, &ctx).await;
        }
        StreamTarget::Reject => unreachable!("rejected destinations returned above"),
    }
}

fn build_tcp_metadata(
    dest: &uot::UotAddr,
    peer: SocketAddr,
    in_name: &str,
    in_port: u16,
    user: &SmolStr,
    route_override: Option<&meow_common::InboundRouteOverride>,
) -> Metadata {
    let (host, dst_ip, dst_port) = match dest {
        uot::UotAddr::Ip(sa) => (SmolStr::default(), Some(sa.ip()), sa.port()),
        uot::UotAddr::Domain(d, port) => (Metadata::lower_host(d), None, *port),
    };
    let mut metadata = Metadata {
        network: Network::Tcp,
        conn_type: ConnType::Anytls,
        src_ip: Some(peer.ip()),
        src_port: peer.port(),
        dst_ip,
        dst_port,
        host,
        in_name: in_name.into(),
        in_port,
        in_user: Some(user.clone()),
        ..Default::default()
    };
    if let Some(ov) = route_override {
        ov.apply(&mut metadata);
    }
    metadata
}

/// The conn half a `type: anytls` preamble authenticates — [`BufferedServerTls`]
/// in TLS mode, the bare `TcpStream` in the plaintext opt-in.
/// `Session::new_inbound` consumes it directly.
pub(crate) trait InboundIo:
    tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync + 'static
{
}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync + 'static> InboundIo
    for T
{
}

const TLS_INITIAL_READ_AHEAD: usize = 18 * 1024 + 512;
const TLS_BULK_READ_AHEAD: usize = 68 * 1024;
const TLS_RECORD_PLAINTEXT_CAP: usize = 16 * 1024;
const TLS_RECORD_OVERHEAD_CAP: usize = 256;
const TLS_MAX_WRITE_BATCH: usize = 4 * TLS_RECORD_PLAINTEXT_CAP;

#[derive(Debug)]
struct BufferedTcpIo<S> {
    inner: S,
    read_buf: Vec<u8>,
    read_pos: usize,
    read_end: usize,
    grow_read_buf: bool,
    write_buf: Vec<u8>,
    write_pos: usize,
    write_batching: bool,
}

impl<S> BufferedTcpIo<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            read_buf: Vec::new(),
            read_pos: 0,
            read_end: 0,
            grow_read_buf: false,
            write_buf: Vec::new(),
            write_pos: 0,
            write_batching: false,
        }
    }

    fn has_pending_write(&self) -> bool {
        self.write_pos < self.write_buf.len()
    }

    fn begin_write_batch(&mut self, expected_wire_bytes: usize) {
        debug_assert!(!self.has_pending_write());
        self.write_pos = 0;
        self.write_buf.clear();
        self.write_buf.reserve(expected_wire_bytes);
        self.write_batching = true;
    }

    fn has_complete_tls_record(&self) -> bool {
        let avail = self.read_end - self.read_pos;
        if avail < 5 {
            return false;
        }
        let body_len = u16::from_be_bytes([
            self.read_buf[self.read_pos + 3],
            self.read_buf[self.read_pos + 4],
        ]) as usize;
        avail >= 5 + body_len
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> BufferedTcpIo<S> {
    fn poll_drain_write(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::pin::Pin;
        use std::task::Poll;
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "anytls server tls: zero write while draining batch",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_pos += n,
            }
        }
        self.write_pos = 0;
        self.write_buf.clear();
        Poll::Ready(Ok(()))
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for BufferedTcpIo<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::pin::Pin;
        use std::task::{ready, Poll};
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let avail = this.read_end - this.read_pos;
        if avail > 0 {
            let take = avail.min(buf.remaining());
            buf.put_slice(&this.read_buf[this.read_pos..this.read_pos + take]);
            this.read_pos += take;
            if this.read_pos == this.read_end {
                this.read_pos = 0;
                this.read_end = 0;
            }
            return Poll::Ready(Ok(()));
        }

        if this.read_buf.is_empty() {
            this.read_buf.resize(TLS_INITIAL_READ_AHEAD, 0);
        } else if this.grow_read_buf && this.read_buf.len() < TLS_BULK_READ_AHEAD {
            this.read_buf.resize(TLS_BULK_READ_AHEAD, 0);
            this.grow_read_buf = false;
        }
        let mut rb = tokio::io::ReadBuf::new(&mut this.read_buf);
        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
        let n = rb.filled().len();
        if n == 0 {
            return Poll::Ready(Ok(()));
        }
        if n == this.read_buf.len() && this.read_buf.len() < TLS_BULK_READ_AHEAD {
            this.grow_read_buf = true;
        }
        let take = n.min(buf.remaining());
        buf.put_slice(&this.read_buf[..take]);
        if take < n {
            this.read_pos = take;
            this.read_end = n;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for BufferedTcpIo<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::pin::Pin;
        use std::task::{ready, Poll};
        let this = self.get_mut();
        if this.write_batching {
            this.write_buf.extend_from_slice(buf);
            return Poll::Ready(Ok(buf.len()));
        }
        ready!(this.poll_drain_write(cx))?;
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::pin::Pin;
        use std::task::ready;
        let this = self.get_mut();
        ready!(this.poll_drain_write(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::pin::Pin;
        use std::task::ready;
        let this = self.get_mut();
        ready!(this.poll_drain_write(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

struct BufferedServerTls<S> {
    tls: tokio_boring::SslStream<BufferedTcpIo<S>>,
    tls_write_pending: bool,
    pending_read_err: Option<std::io::Error>,
    pending_write_err: Option<std::io::Error>,
}

impl<S> BufferedServerTls<S> {
    fn new(tls: tokio_boring::SslStream<BufferedTcpIo<S>>) -> Self {
        Self {
            tls,
            tls_write_pending: false,
            pending_read_err: None,
            pending_write_err: None,
        }
    }
}

impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> tokio::io::AsyncRead
    for BufferedServerTls<S>
{
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::pin::Pin;
        use std::task::{ready, Poll};
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(err) = this.pending_read_err.take() {
            return Poll::Ready(Err(err));
        }
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.tls).poll_read(cx, buf))?;
        if buf.filled().len() == before {
            return Poll::Ready(Ok(()));
        }
        while buf.remaining() > 0
            && (this.tls.ssl().pending() > 0 || this.tls.get_ref().has_complete_tls_record())
        {
            let prev = buf.filled().len();
            match Pin::new(&mut this.tls).poll_read(cx, buf) {
                Poll::Ready(Ok(())) => {
                    if buf.filled().len() == prev {
                        break;
                    }
                }
                Poll::Pending => break,
                Poll::Ready(Err(e)) => {
                    this.pending_read_err = Some(e);
                    break;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite
    for BufferedServerTls<S>
{
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::pin::Pin;
        use std::task::{ready, Poll};
        let this = self.get_mut();
        if this.tls.get_ref().has_pending_write() {
            ready!(this.tls.get_mut().poll_drain_write(cx))?;
        }
        if let Some(err) = this.pending_write_err.take() {
            return Poll::Ready(Err(err));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.tls_write_pending || buf.len() <= TLS_RECORD_PLAINTEXT_CAP {
            let poll = Pin::new(&mut this.tls).poll_write(cx, buf);
            this.tls_write_pending = poll.is_pending();
            return poll;
        }

        let chunk_len = buf.len().min(TLS_MAX_WRITE_BATCH);
        let records = chunk_len.div_ceil(TLS_RECORD_PLAINTEXT_CAP);
        this.tls
            .get_mut()
            .begin_write_batch(chunk_len + records * TLS_RECORD_OVERHEAD_CAP);
        let mut written = 0usize;
        while written < chunk_len {
            match Pin::new(&mut this.tls).poll_write(cx, &buf[written..chunk_len]) {
                Poll::Ready(Ok(0)) => break,
                Poll::Pending => {
                    this.tls_write_pending = true;
                    break;
                }
                Poll::Ready(Ok(n)) => written += n,
                Poll::Ready(Err(e)) => {
                    this.tls.get_mut().write_batching = false;
                    if written == 0 {
                        return Poll::Ready(Err(e));
                    }
                    this.pending_write_err = Some(e);
                    break;
                }
            }
        }
        this.tls.get_mut().write_batching = false;
        if written == 0 {
            return if this.tls_write_pending {
                Poll::Pending
            } else {
                Poll::Ready(Ok(0))
            };
        }
        match this.tls.get_mut().poll_drain_write(cx) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            _ => Poll::Ready(Ok(written)),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::pin::Pin;
        use std::task::ready;
        let this = self.get_mut();
        if this.tls.get_ref().has_pending_write() {
            ready!(this.tls.get_mut().poll_drain_write(cx))?;
        }
        if let Some(err) = this.pending_write_err.take() {
            return std::task::Poll::Ready(Err(err));
        }
        Pin::new(&mut this.tls).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::pin::Pin;
        use std::task::ready;
        let this = self.get_mut();
        if this.tls.get_ref().has_pending_write() {
            ready!(this.tls.get_mut().poll_drain_write(cx))?;
        }
        if let Some(err) = this.pending_write_err.take() {
            return std::task::Poll::Ready(Err(err));
        }
        Pin::new(&mut this.tls).poll_shutdown(cx)
    }
}

/// BoringSSL acceptor for the AnyTLS inbound: `mozilla_intermediate_v5`
/// (TLS 1.2+), certificate chain + key from PEM — and deliberately NO
/// ALPN. AnyTLS carries no ALPN contract (upstream sets none on the
/// inbound); the API endpoint's h2/http1.1 callback is HTTP-specific
/// and does not belong here.
fn build_tls_acceptor(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> meow_common::Result<boring::ssl::SslAcceptor> {
    let certs = boring::x509::X509::stack_from_pem(cert_pem).map_err(|e| {
        meow_common::MeowError::Config(format!(
            "anytls certificate: not a valid PEM certificate: {e}"
        ))
    })?;
    if certs.is_empty() {
        return Err(meow_common::MeowError::Config(
            "anytls certificate: PEM carries no certificate".into(),
        ));
    }
    let key = boring::pkey::PKey::private_key_from_pem(key_pem).map_err(|e| {
        meow_common::MeowError::Config(format!(
            "anytls private-key: not a valid PEM private key: {e}"
        ))
    })?;
    let mut builder =
        boring::ssl::SslAcceptor::mozilla_intermediate_v5(boring::ssl::SslMethod::tls())
            .map_err(|e| meow_common::MeowError::Config(format!("anytls tls: {e}")))?;
    let leaf = certs.first().ok_or_else(|| {
        meow_common::MeowError::Config("anytls certificate: no certificate".into())
    })?;
    builder
        .set_certificate(leaf)
        .map_err(|e| meow_common::MeowError::Config(format!("anytls certificate: {e}")))?;
    for extra in &certs[1..] {
        builder.add_extra_chain_cert(extra.clone()).map_err(|e| {
            meow_common::MeowError::Config(format!("anytls certificate chain: {e}"))
        })?;
    }
    builder
        .set_private_key(&key)
        .map_err(|e| meow_common::MeowError::Config(format!("anytls private-key: {e}")))?;
    builder.check_private_key().map_err(|e| {
        meow_common::MeowError::Config(format!(
            "anytls certificate and private-key do not form a pair: {e}"
        ))
    })?;
    builder.set_mode(boring::ssl::SslMode::ACCEPT_MOVING_WRITE_BUFFER);
    Ok(builder.build())
}

#[cfg(test)]
mod tests {
    //! Production-entry coverage (F21): a REAL `run_on` accept loop —
    //! TCP socket → `allow-insecure` plaintext → auth preface → session
    //! frames → JoinSet dispatch → `route_inbound_tcp` onto a recording
    //! proxy. The wire peer is a raw `TcpStream` speaking frames.
    use super::*;
    use meow_transport::anytls::hash_password;
    use meow_transport::anytls::padding::{PaddingFactory, DEFAULT_PADDING_SCHEME};
    use sha2::{Digest, Sha256};
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex as StdMutex;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

    /// Recording TCP proxy: every `dial_tcp` notes the metadata and
    /// answers with an echo conn — bytes the stream writes come back.
    struct EchoTcpProxy {
        dials: AtomicUsize,
        seen: StdMutex<Vec<(String, Option<String>)>>,
        health: meow_common::ProxyHealth,
    }

    struct EchoConn(tokio::io::DuplexStream);
    impl meow_common::ProxyConn for EchoConn {}
    impl AsyncRead for EchoConn {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for EchoConn {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    #[async_trait::async_trait]
    impl meow_common::ProxyAdapter for EchoTcpProxy {
        fn name(&self) -> &str {
            "echo-tcp"
        }
        fn adapter_type(&self) -> meow_common::AdapterType {
            meow_common::AdapterType::Direct
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(
            &self,
            metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
            self.dials.fetch_add(1, Ordering::SeqCst);
            self.seen.lock().unwrap().push((
                metadata.remote_address().to_string(),
                metadata.in_user.as_deref().map(str::to_string),
            ));
            let (io, mut peer) = tokio::io::duplex(1 << 16);
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                loop {
                    match peer.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if peer.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
            Ok(Box::new(EchoConn(io)))
        }
        async fn dial_udp(
            &self,
            _metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
            Err(meow_common::MeowError::NotSupported("no udp".into()))
        }
        fn health(&self) -> &meow_common::ProxyHealth {
            &self.health
        }
    }

    impl meow_common::Proxy for EchoTcpProxy {
        fn alive(&self) -> bool {
            true
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            true
        }
        fn last_delay(&self) -> u16 {
            0
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            0
        }
        fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
            Vec::new()
        }
    }

    type SinkValidation = Result<(usize, [u8; 32]), String>;
    type SharedSinkValidation = Arc<StdMutex<Option<SinkValidation>>>;

    /// Routed upload sink: consume exactly the test payload while the stream
    /// stays open, validate byte count and hash, then write one reply.
    struct SinkTcpProxy {
        dials: AtomicUsize,
        expected_len: usize,
        expected_hash: [u8; 32],
        validation: SharedSinkValidation,
        health: meow_common::ProxyHealth,
    }

    impl SinkTcpProxy {
        fn new(expected_len: usize, expected_hash: [u8; 32]) -> Self {
            Self {
                dials: AtomicUsize::new(0),
                expected_len,
                expected_hash,
                validation: Arc::new(StdMutex::new(None)),
                health: meow_common::ProxyHealth::new(),
            }
        }
    }

    #[async_trait::async_trait]
    impl meow_common::ProxyAdapter for SinkTcpProxy {
        fn name(&self) -> &str {
            "sink-tcp"
        }
        fn adapter_type(&self) -> meow_common::AdapterType {
            meow_common::AdapterType::Direct
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(
            &self,
            _metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
            self.dials.fetch_add(1, Ordering::SeqCst);
            let (io, mut peer) = tokio::io::duplex(1 << 16);
            let expected_len = self.expected_len;
            let expected_hash = self.expected_hash;
            let validation = Arc::clone(&self.validation);
            tokio::spawn(async move {
                let mut received = 0usize;
                let mut hasher = Sha256::new();
                let mut buf = [0u8; 8192];
                while received < expected_len {
                    match peer.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            received += n;
                            hasher.update(&buf[..n]);
                        }
                    }
                }
                let digest: [u8; 32] = hasher.finalize().into();
                let result = if received != expected_len {
                    Err(format!(
                        "received {received} bytes, expected {expected_len}"
                    ))
                } else if digest != expected_hash {
                    Err("upload hash mismatch".to_string())
                } else {
                    Ok((received, digest))
                };
                *validation.lock().unwrap() = Some(result);
                // The client deliberately keeps the stream open; reaching the
                // fixed upload size is the application-level reply trigger.
                let _ = peer.write_all(b"upload-ok").await;
            });
            Ok(Box::new(EchoConn(io)))
        }
        async fn dial_udp(
            &self,
            _metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
            Err(meow_common::MeowError::NotSupported("no udp".into()))
        }
        fn health(&self) -> &meow_common::ProxyHealth {
            &self.health
        }
    }

    impl meow_common::Proxy for SinkTcpProxy {
        fn alive(&self) -> bool {
            true
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            true
        }
        fn last_delay(&self) -> u16 {
            0
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            0
        }
        fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
            Vec::new()
        }
    }

    fn tunnel_with_proxy(name: &str, proxy: Arc<dyn meow_common::Proxy>) -> Tunnel {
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
        let mut proxies = res.proxies;
        proxies.insert(name.into(), proxy);
        tunnel.update_proxies(proxies, res.dialer_registry);
        tunnel.update_rules(vec![Box::new(meow_rules::final_rule::FinalRule::new(name))]);
        tunnel
    }

    fn echo_tunnel(proxy: &Arc<EchoTcpProxy>) -> Tunnel {
        tunnel_with_proxy("echo-tcp", Arc::clone(proxy) as Arc<dyn meow_common::Proxy>)
    }

    fn digest(password: &str) -> [u8; 32] {
        hash_password(password)
    }

    async fn write_frame(peer: &mut tokio::net::TcpStream, cmd: u8, sid: u32, data: &[u8]) {
        peer.write_u8(cmd).await.unwrap();
        peer.write_u32(sid).await.unwrap();
        peer.write_u16(data.len() as u16).await.unwrap();
        peer.write_all(data).await.unwrap();
    }

    async fn read_frame(peer: &mut tokio::net::TcpStream) -> (u8, u32, Vec<u8>) {
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut header = [0u8; 7];
            peer.read_exact(&mut header).await.unwrap();
            let len = u16::from_be_bytes([header[5], header[6]]) as usize;
            let mut data = vec![0u8; len];
            peer.read_exact(&mut data).await.unwrap();
            (
                header[0],
                u32::from_be_bytes(header[1..5].try_into().unwrap()),
                data,
            )
        })
        .await
        .expect("frame read stalled")
    }

    fn socks_ipv4(ip: [u8; 4], port: u16) -> Vec<u8> {
        let mut v = vec![0x01];
        v.extend_from_slice(&ip);
        v.extend_from_slice(&port.to_be_bytes());
        v
    }

    fn socks_domain(host: &str, port: u16) -> Vec<u8> {
        let mut v = vec![0x03, host.len() as u8];
        v.extend_from_slice(host.as_bytes());
        v.extend_from_slice(&port.to_be_bytes());
        v
    }

    /// `validate_listener_spec` (`-t`) and `AnytlsListener::new` (runtime)
    /// share `acceptor_from_spec`; both diagnostic surfaces are scanned so a
    /// PEM marker accidentally omitted from private-key material can never
    /// be echoed as a pseudo-path.
    #[test]
    fn tls_identity_errors_never_echo_private_key_on_either_constructor_path() {
        const PRIVATE_KEY: &str = "ak7A9f2Qm8Zx4Lw1Vc6N3y";
        let dir = tempfile::tempdir().unwrap();
        meow_common::set_home_dir(dir.path().to_path_buf());
        // Keep the one-shot process home alive even if another test won the
        // OnceLock first; either way the cert lives under the effective home.
        let home = meow_common::resolved_home_dir();
        let unique = home.join(format!("anytls-pem-test-{}", std::process::id()));
        std::fs::create_dir_all(&unique).unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        std::fs::write(unique.join("cert.pem"), cert.cert.pem()).unwrap();
        let cert_rel = unique
            .strip_prefix(&home)
            .unwrap()
            .join("cert.pem")
            .to_string_lossy()
            .into_owned();
        let spec = || AnytlsListenerSpec {
            users: vec![("alice".into(), digest("pw"))],
            certificate: Some(cert_rel.clone()),
            private_key: Some(PRIVATE_KEY.into()),
            allow_insecure: false,
            padding_scheme: None,
        };

        let validate_err = validate_listener_spec(&spec()).unwrap_err().to_string();
        let proxy = Arc::new(EchoTcpProxy {
            dials: AtomicUsize::new(0),
            seen: StdMutex::new(Vec::new()),
            health: meow_common::ProxyHealth::new(),
        });
        let runtime_err = match AnytlsListener::new(echo_tunnel(&proxy), "in-a".into(), spec()) {
            Ok(_) => panic!("path-shaped private-key material must fail listener construction"),
            Err(err) => err.to_string(),
        };
        for err in [validate_err, runtime_err] {
            assert!(err.contains("private-key"), "{err}");
            assert!(!err.contains(PRIVATE_KEY), "{err}");
            for window in PRIVATE_KEY.as_bytes().windows(4) {
                let fragment = std::str::from_utf8(window).unwrap();
                assert!(
                    !err.contains(fragment),
                    "constructor diagnostic leaks fragment {fragment:?}: {err}"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&unique);
        std::mem::forget(dir);
    }

    /// F21: auth → settings → healthy stream (SynAck + echo data) →
    /// refused stream (bare FIN, no ACK, no dial) → peer FIN echo.
    #[tokio::test]
    async fn production_entry_auth_stream_ack_fin_and_refusal() {
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_test_writer()
            .try_init();
        tokio::time::timeout(Duration::from_secs(15), async {
            let proxy = Arc::new(EchoTcpProxy {
                dials: AtomicUsize::new(0),
                seen: StdMutex::new(Vec::new()),
                health: meow_common::ProxyHealth::new(),
            });
            let tunnel = echo_tunnel(&proxy);
            let listener = AnytlsListener::new(
                tunnel,
                "in-a".into(),
                AnytlsListenerSpec {
                    users: vec![("alice".into(), digest("pw"))],
                    certificate: None,
                    private_key: None,
                    allow_insecure: true,
                    padding_scheme: None,
                },
            )
            .unwrap();
            let bound = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = bound.local_addr().unwrap().port();
            let server = tokio::spawn(async move { Arc::new(listener).run_on(bound).await });

            let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            // Auth preface: SHA256(password) + u16be padLen + padding.
            client.write_all(&digest("pw")).await.unwrap();
            client.write_u16(0).await.unwrap();
            // v2 settings echoing the default scheme's md5 — no
            // UpdatePaddingScheme, first server frame is ServerSettings.
            let md5 = PaddingFactory::new(DEFAULT_PADDING_SCHEME.as_bytes())
                .unwrap()
                .md5()
                .to_string();
            write_frame(
                &mut client,
                4, // Settings
                0,
                format!("v=2\npadding-md5={md5}").as_bytes(),
            )
            .await;
            let (cmd, _sid, data) = read_frame(&mut client).await;
            assert_eq!(cmd, 10, "expected ServerSettings, got cmd {cmd}");
            assert!(data.windows(3).any(|w| w == b"v=2"));

            // Healthy stream: SYN → destination PSH → data PSH.
            write_frame(&mut client, 1, 7, &[]).await; // SYN
            write_frame(&mut client, 2, 7, &socks_ipv4([1, 2, 3, 4], 80)).await;
            write_frame(&mut client, 2, 7, b"ping").await;
            let (cmd, sid, _) = read_frame(&mut client).await;
            assert_eq!((cmd, sid), (7, 7), "expected SynAck sid=7");
            let (cmd, sid, data) = read_frame(&mut client).await;
            assert_eq!((cmd, sid), (2, 7), "expected PSH echo sid=7");
            assert_eq!(data, b"ping");
            // The echo proves route → dial → relay ran through the real
            // tunnel path — and stamped the authenticated user.
            assert_eq!(proxy.dials.load(Ordering::SeqCst), 1);
            {
                let seen = proxy.seen.lock().unwrap();
                assert_eq!(seen[0].0, "1.2.3.4:80");
                assert_eq!(seen[0].1.as_deref(), Some("alice"));
            }

            // Refused stream: legacy UoT marker → bare FIN, never ACKed,
            // never dialed.
            write_frame(&mut client, 1, 8, &[]).await;
            write_frame(&mut client, 2, 8, &socks_domain(uot::UOT_LEGACY_DOMAIN, 0)).await;
            let (cmd, sid, _) = read_frame(&mut client).await;
            assert_eq!(
                (cmd, sid),
                (3, 8),
                "reserved destination must retire with a bare FIN"
            );
            assert_eq!(proxy.dials.load(Ordering::SeqCst), 1);

            // Peer FIN on the healthy stream: upstream retires it with
            // `closeLocally` — NO echo. Reopening the SAME SID 7 (NEW-03)
            // must still ACK + relay, and the retired gen-1 handler's
            // teardown must not emit a late FIN/SynAck that kills gen-2.
            write_frame(&mut client, 3, 7, &[]).await;
            write_frame(&mut client, 1, 7, &[]).await;
            write_frame(&mut client, 2, 7, &socks_ipv4([5, 6, 7, 8], 443)).await;
            write_frame(&mut client, 2, 7, b"ping2").await;
            let (cmd, sid, _) = read_frame(&mut client).await;
            assert_eq!((cmd, sid), (7, 7), "recycled SID 7 must still ACK");
            let (cmd, sid, data) = read_frame(&mut client).await;
            assert_eq!((cmd, sid), (2, 7));
            assert_eq!(data, b"ping2");
            assert_eq!(proxy.dials.load(Ordering::SeqCst), 2);
            // Send another PSH on the recycled SID 7 after a settle window
            // to prove no late gen-1 FIN evicted or closed gen-2.
            assert!(
                tokio::time::timeout(Duration::from_millis(150), client.read(&mut [0u8; 8]))
                    .await
                    .is_err(),
                "retired gen-1 of SID 7 emitted a late frame"
            );
            write_frame(&mut client, 2, 7, b"ping3").await;
            let (cmd, sid, data) = read_frame(&mut client).await;
            assert_eq!((cmd, sid), (2, 7));
            assert_eq!(data, b"ping3");

            client.shutdown().await.unwrap();
            drop(client);
            server.abort();
            let _ = server.await;
        })
        .await
        .expect("production entry test timed out");
    }

    /// Loopback regression for receive-queue backpressure: an unthrottled
    /// 32 MiB upload crosses the production listener, tunnel, and routed sink
    /// byte-exactly while the stream remains open until the sink's reply.
    #[tokio::test]
    async fn production_entry_unthrottled_32mib_upload_reaches_routed_sink() {
        const UPLOAD_LEN: usize = 32 * 1024 * 1024;
        const FRAME_CHUNK: usize = 32 * 1024;

        tokio::time::timeout(Duration::from_secs(30), async {
            let payload: Vec<u8> = (0..UPLOAD_LEN).map(|i| (i % 251) as u8).collect();
            let expected_hash: [u8; 32] = Sha256::digest(&payload).into();
            let proxy = Arc::new(SinkTcpProxy::new(UPLOAD_LEN, expected_hash));
            let tunnel = tunnel_with_proxy(
                "sink-tcp",
                Arc::clone(&proxy) as Arc<dyn meow_common::Proxy>,
            );
            let listener = AnytlsListener::new(
                tunnel,
                "in-upload".into(),
                AnytlsListenerSpec {
                    users: vec![("alice".into(), digest("pw"))],
                    certificate: None,
                    private_key: None,
                    allow_insecure: true,
                    padding_scheme: None,
                },
            )
            .unwrap();
            let bound = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = bound.local_addr().unwrap().port();
            let server = tokio::spawn(async move { Arc::new(listener).run_on(bound).await });

            let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            client.write_all(&digest("pw")).await.unwrap();
            client.write_u16(0).await.unwrap();
            let md5 = PaddingFactory::new(DEFAULT_PADDING_SCHEME.as_bytes())
                .unwrap()
                .md5()
                .to_string();
            write_frame(
                &mut client,
                4,
                0,
                format!("v=2\npadding-md5={md5}").as_bytes(),
            )
            .await;
            let (cmd, _sid, _) = read_frame(&mut client).await;
            assert_eq!(cmd, 10, "expected ServerSettings, got cmd {cmd}");

            write_frame(&mut client, 1, 9, &[]).await;
            write_frame(&mut client, 2, 9, &socks_ipv4([10, 0, 0, 8], 443)).await;
            let (cmd, sid, _) = read_frame(&mut client).await;
            assert_eq!((cmd, sid), (7, 9), "expected SynAck sid=9");

            // No pacing or application-level chunks beyond the wire frame
            // size: socket/TCP backpressure is the only throttle. No FIN or
            // shutdown is sent before the reply, so this exercises upload
            // backpressure rather than half-close recovery.
            for chunk in payload.chunks(FRAME_CHUNK) {
                write_frame(&mut client, 2, 9, chunk).await;
            }

            let (cmd, sid, data) = read_frame(&mut client).await;
            assert_eq!(
                (cmd, sid),
                (2, 9),
                "the first post-upload frame must be the sink reply, not an overflow FIN"
            );
            assert_eq!(data, b"upload-ok");
            let validation = proxy
                .validation
                .lock()
                .unwrap()
                .clone()
                .expect("sink finished without recording validation");
            assert_eq!(validation, Ok((UPLOAD_LEN, expected_hash)));
            assert_eq!(proxy.dials.load(Ordering::SeqCst), 1);

            client.shutdown().await.unwrap();
            drop(client);
            server.abort();
            let _ = server.await;
        })
        .await
        .expect("32 MiB upload regression timed out");
    }

    /// F21 auth edge: a wrong digest gets NO response bytes — the
    /// connection just closes (upstream behavior), and the listener
    /// keeps accepting afterwards.
    #[tokio::test]
    async fn production_entry_bad_auth_closes_silently() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let proxy = Arc::new(EchoTcpProxy {
                dials: AtomicUsize::new(0),
                seen: StdMutex::new(Vec::new()),
                health: meow_common::ProxyHealth::new(),
            });
            let tunnel = echo_tunnel(&proxy);
            let listener = AnytlsListener::new(
                tunnel,
                "in-a".into(),
                AnytlsListenerSpec {
                    users: vec![("alice".into(), digest("pw"))],
                    certificate: None,
                    private_key: None,
                    allow_insecure: true,
                    padding_scheme: None,
                },
            )
            .unwrap();
            let bound = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = bound.local_addr().unwrap().port();
            let server = tokio::spawn(async move { Arc::new(listener).run_on(bound).await });

            let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            client.write_all(&digest("wrong")).await.unwrap();
            client.write_u16(0).await.unwrap();
            // No Alert, no bytes — the socket must simply EOF.
            let got = tokio::time::timeout(Duration::from_secs(5), async {
                let mut buf = [0u8; 16];
                client.read(&mut buf).await
            })
            .await
            .expect("bad-auth close never arrived");
            // Zero bytes precede the close — EOF or a bare RST both
            // satisfy "no response bytes" (platform variance in how the
            // dropped socket reports).
            match got {
                Ok(0) => {}
                Ok(n) => panic!("a rejected auth emitted {n} bytes"),
                Err(e) => assert_eq!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset,
                    "unexpected close error: {e}"
                ),
            }
            assert_eq!(proxy.dials.load(Ordering::SeqCst), 0);
            server.abort();
            let _ = server.await;
        })
        .await
        .expect("bad-auth test timed out");
    }

    #[tokio::test]
    async fn buffered_server_tls_bulk_roundtrip_batches_reads_and_writes() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let acceptor = build_tls_acceptor(
            cert.cert.pem().as_bytes(),
            cert.key_pair.serialize_pem().as_bytes(),
        )
        .unwrap();
        let mut conn_builder =
            boring::ssl::SslConnector::builder(boring::ssl::SslMethod::tls()).unwrap();
        conn_builder.set_verify(boring::ssl::SslVerifyMode::NONE);
        let connector = conn_builder.build();

        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let srv = tokio::spawn(async move {
            let tls = tokio_boring::accept(&acceptor, BufferedTcpIo::new(server_io))
                .await
                .unwrap();
            let mut srv_tls = BufferedServerTls::new(tls);
            let mut buf = vec![0u8; 256 * 1024];
            srv_tls.read_exact(&mut buf).await.unwrap();
            for chunk in buf.chunks(64 * 1024) {
                srv_tls.write_all(chunk).await.unwrap();
            }
            srv_tls.flush().await.unwrap();
        });

        let cfg = connector.configure().unwrap();
        let mut cli = tokio_boring::connect(cfg, "localhost", client_io)
            .await
            .unwrap();
        let payload: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
        cli.write_all(&payload).await.unwrap();
        cli.flush().await.unwrap();
        let mut got = vec![0u8; payload.len()];
        cli.read_exact(&mut got).await.unwrap();
        srv.await.unwrap();
        assert_eq!(got, payload);
    }

    #[tokio::test]
    async fn buffered_server_tls_survives_backpressure_and_moving_write_buffers() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let acceptor = build_tls_acceptor(
            cert.cert.pem().as_bytes(),
            cert.key_pair.serialize_pem().as_bytes(),
        )
        .unwrap();
        let mut conn_builder =
            boring::ssl::SslConnector::builder(boring::ssl::SslMethod::tls()).unwrap();
        conn_builder.set_verify(boring::ssl::SslVerifyMode::NONE);
        let connector = conn_builder.build();

        let (client_io, server_io) = tokio::io::duplex(4 * 1024);
        let payload: Vec<u8> = (0..(96 * 1024)).map(|i| (i % 239) as u8).collect();
        let expected = payload.clone();

        let srv = tokio::spawn(async move {
            let tls = tokio_boring::accept(&acceptor, BufferedTcpIo::new(server_io))
                .await
                .unwrap();
            let mut srv_tls = BufferedServerTls::new(tls);
            let first = &payload[..8 * 1024];
            let mut pos = 0usize;
            while pos < first.len() {
                let moved = first[pos..].to_vec();
                let poll = std::future::poll_fn(|cx| {
                    let mut r = Some(Pin::new(&mut srv_tls).poll_write(cx, &moved));
                    Poll::Ready(r.take().unwrap())
                })
                .await;
                match poll {
                    Poll::Ready(Ok(n)) => pos += n,
                    Poll::Pending => tokio::task::yield_now().await,
                    Poll::Ready(Err(e)) => panic!("moving write failed: {e}"),
                }
            }
            srv_tls.write_all(&payload[8 * 1024..]).await.unwrap();
            srv_tls.flush().await.unwrap();
        });

        let cfg = connector.configure().unwrap();
        let mut cli = tokio_boring::connect(cfg, "localhost", client_io)
            .await
            .unwrap();
        let mut got = Vec::with_capacity(expected.len());
        let mut chunk = [0u8; 2048];
        while got.len() < expected.len() {
            let n = cli.read(&mut chunk).await.unwrap();
            assert!(n > 0);
            got.extend_from_slice(&chunk[..n]);
            tokio::task::yield_now().await;
        }
        srv.await.unwrap();
        assert_eq!(got, expected);
    }

    #[tokio::test]
    async fn buffered_server_tls_preserves_decrypted_prefix_before_corrupt_record_error() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let acceptor = build_tls_acceptor(
            cert.cert.pem().as_bytes(),
            cert.key_pair.serialize_pem().as_bytes(),
        )
        .unwrap();
        let mut conn_builder =
            boring::ssl::SslConnector::builder(boring::ssl::SslMethod::tls()).unwrap();
        conn_builder.set_verify(boring::ssl::SslVerifyMode::NONE);
        let connector = conn_builder.build();

        let (client_io, server_io) = tokio::io::duplex(128 * 1024);
        let srv = tokio::spawn(async move {
            tokio_boring::accept(&acceptor, BufferedTcpIo::new(server_io))
                .await
                .map(BufferedServerTls::new)
                .unwrap()
        });
        let cfg = connector.configure().unwrap();
        let mut cli = tokio_boring::connect(cfg, "localhost", client_io)
            .await
            .unwrap();
        let mut srv_tls = srv.await.unwrap();

        cli.write_all(b"first-record").await.unwrap();
        cli.flush().await.unwrap();
        let raw_client = cli.get_mut();
        raw_client
            .write_all(&[0x17, 0x03, 0x03, 0x00, 0x20])
            .await
            .unwrap();
        raw_client.write_all(&[0xFF; 0x20]).await.unwrap();
        raw_client.flush().await.unwrap();

        let mut out = [0u8; 64];
        let n = srv_tls.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], b"first-record");
        assert!(srv_tls.read(&mut out).await.is_err());
    }

    #[tokio::test]
    async fn anytls_client_acl_drops_before_tls_handshake() {
        let proxy = Arc::new(EchoTcpProxy {
            dials: AtomicUsize::new(0),
            seen: StdMutex::new(Vec::new()),
            health: meow_common::ProxyHealth::new(),
        });
        let tunnel = echo_tunnel(&proxy);
        let acl = Arc::new(meow_common::LanAcl::new(
            vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
            vec!["127.0.0.0/8".parse().unwrap()],
        ));
        let listener = AnytlsListener::new(
            tunnel,
            "anytls-cacl".into(),
            AnytlsListenerSpec {
                users: vec![("alice".into(), digest("pw"))],
                certificate: None,
                private_key: None,
                allow_insecure: true,
                padding_scheme: None,
            },
        )
        .unwrap()
        .with_client_acl(Some(acl));

        let bound = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = bound.local_addr().unwrap();
        let server = tokio::spawn(async move { Arc::new(listener).run_on(bound).await });

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _ = client
            .write_all(&[0x16, 0x03, 0x01, 0x00, 0x04, 1, 2, 3, 4])
            .await;
        let mut buf = [0u8; 16];
        match tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {}
            Ok(Ok(n)) => panic!("denied AnyTLS client received {n} bytes"),
            Err(_) => panic!("denied AnyTLS client connection did not close promptly"),
        }
        assert_eq!(proxy.dials.load(Ordering::Relaxed), 0);
        server.abort();
    }
}
