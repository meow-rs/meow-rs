//! XHTTP over HTTP/3 (`xhttp-h3` feature): the Xray-core / mihomo `splithttp`
//! modes (`stream-one`, `stream-up`, `packet-up`) over QUIC streams, using
//! the shared quiche HTTP/3 driver (`crate::http3_client`).
//!
//! The config parser selects this layer for VLESS `network: xhttp` with
//! `alpn: ["h3"]`. QUIC owns the UDP association, so the VLESS
//! adapter calls this layer directly without a TCP or relay stream.

mod stream;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use meow_common::ProxyPacketConn;
use meow_transport::datagram::SocketIo;
use meow_transport::xhttp::{
    packet_stream_external, split_stream, validate_config, FailureState, RequestFactory,
    XhttpConfig, XhttpMode, XhttpPacketSender,
};
use meow_transport::{Result as TransportResult, Stream, TransportError};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::dialer::{PacketConnSocket, TcpDialer, UdpTarget};
use crate::http3_client::driver::{self, Cmd, Socket};
use crate::http3_client::stream::H3Stream;
use crate::http3_client::tls;

use stream::{H3CheckedStream, H3Connection, H3GateRead, H3PacketSender, H3PostUpload};

const H3_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const H3_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Keep idle tunnels alive inside the 30 s QUIC idle timeout (server and
/// client both negotiate it; without PINGs an idle VLESS flow dies).
const H3_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
/// Bound for waiting on an HTTP/3 stream slot (mirrors h2 OPEN_TIMEOUT).
const H3_OPEN_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration for the XHTTP HTTP/3 layer, constructed by the config parser.
pub struct XhttpH3Config {
    pub xhttp: XhttpConfig,
    /// Dial host (`server` from the proxy config).
    pub host: String,
    pub port: u16,
    /// TLS server name (SNI and certificate verify name); an IP literal is
    /// verified against its `iPAddress` SAN without sending SNI.
    pub server_name: String,
    pub skip_cert_verify: bool,
    pub additional_roots: Vec<Vec<u8>>,
    /// `dialer-proxy` front for the QUIC UDP association, when configured.
    pub dialer: Option<Arc<dyn TcpDialer>>,
}

struct H3SlotState {
    connection: Option<(Arc<H3Connection>, u64)>,
    // Keep one authenticated replacement per layer, scoped to the same
    // peer and network generation. Never persist it across session resets.
    ech: Option<(SocketAddr, Arc<[u8]>)>,
    generation: u64,
}

struct H3Slot {
    state: std::sync::Mutex<H3SlotState>,
    dial: tokio::sync::Mutex<()>,
}

impl Default for H3Slot {
    fn default() -> Self {
        Self {
            state: std::sync::Mutex::new(H3SlotState {
                connection: None,
                ech: None,
                generation: 0,
            }),
            dial: tokio::sync::Mutex::new(()),
        }
    }
}

impl H3Slot {
    /// Return the shared connection when it is healthy and has at least
    /// `needed` stream slots left. Running out of credit is temporary (the
    /// peer replenishes MAX_STREAMS as responses finish), so a credit-short
    /// connection stays in the slot rather than being forgotten.
    fn live(&self, needed: usize) -> Option<Arc<H3Connection>> {
        let connection = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let live = match &state.connection {
                Some((connection, generation)) if *generation == state.generation => {
                    Some(Arc::clone(connection))
                }
                _ => {
                    state.connection = None;
                    None
                }
            };
            live?
        };
        if connection
            .shared
            .accepting
            .load(std::sync::atomic::Ordering::Acquire)
            && !connection
                .shared
                .closed
                .load(std::sync::atomic::Ordering::Relaxed)
            && !connection.cmd_tx.is_closed()
        {
            if connection
                .shared
                .credit
                .load(std::sync::atomic::Ordering::Relaxed)
                >= needed
            {
                Some(connection)
            } else {
                None
            }
        } else {
            self.forget(&connection);
            None
        }
    }

    fn generation(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .generation
    }

    fn set(&self, connection: Arc<H3Connection>, generation: u64) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.generation == generation {
            state.connection = Some((connection, generation));
        }
    }

    fn clear(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.generation = state.generation.wrapping_add(1);
        state.connection = None;
        state.ech = None;
    }

    fn forget(&self, stale: &Arc<H3Connection>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state
            .connection
            .as_ref()
            .is_some_and(|(connection, _)| Arc::ptr_eq(connection, stale))
        {
            state.connection = None;
        }
    }

    fn ech_list(&self, peer: Option<SocketAddr>, initial: &Arc<[u8]>) -> (u64, Arc<[u8]>) {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let list = match &state.ech {
            Some((addr, list)) if Some(*addr) == peer => list,
            _ => initial,
        };
        (state.generation, Arc::clone(list))
    }

    fn update_ech(&self, generation: u64, peer: SocketAddr, old: &Arc<[u8]>, new: &Arc<[u8]>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.generation != generation
            || state
                .ech
                .as_ref()
                .is_some_and(|(addr, list)| *addr == peer && !Arc::ptr_eq(list, old))
        {
            return;
        }
        state.ech = Some((peer, Arc::clone(new)));
    }
}

enum QuicTls {
    Plain(Box<std::sync::Mutex<quiche::Config>>),
    // None means that the DNS lookup did not yield a usable list. Allow
    // offline validation but keep every connection fail-closed.
    RequiredEch(Option<Arc<[u8]>>),
}

/// XHTTP transport layer over HTTP/3 (QUIC).
pub struct XhttpH3Layer {
    config: XhttpH3Config,
    quic_tls: QuicTls,
    /// `None` when the SNI is an IP literal (no SNI; SAN verified by address).
    quic_server_name: Option<String>,
    slot: H3Slot,
}

impl XhttpH3Layer {
    pub fn new(config: XhttpH3Config) -> io::Result<Self> {
        let quic_config = tls::build(
            config.skip_cert_verify,
            meow_common::metadata_ip_literal(&config.server_name),
            &config.additional_roots,
            H3_IDLE_TIMEOUT,
        )?;
        Ok(Self::build(
            config,
            QuicTls::Plain(Box::new(std::sync::Mutex::new(quic_config))),
        ))
    }

    /// Require an accepted Encrypted ClientHello on every fresh connection.
    /// A DNS miss must never turn this into a non-ECH connection.
    pub fn new_with_ech(
        config: XhttpH3Config,
        ech: Option<meow_transport::tls::EchOpts>,
    ) -> io::Result<Self> {
        if config.server_name.is_empty()
            || meow_common::metadata_ip_literal(&config.server_name).is_some()
        {
            return Err(io::Error::other("xhttp h3: ECH requires a DNS server name"));
        }
        let list = match ech {
            Some(meow_transport::tls::EchOpts::Config(bytes)) => {
                meow_transport::tls::ensure_ech_config_list_usable(&bytes)
                    .map_err(io::Error::other)?;
                Some(Arc::from(bytes))
            }
            None => None,
        };
        Ok(Self::build(config, QuicTls::RequiredEch(list)))
    }

    fn build(config: XhttpH3Config, quic_tls: QuicTls) -> Self {
        if config.skip_cert_verify {
            tracing::warn!(
                server_name = %config.server_name,
                "xhttp h3: skip-cert-verify=true: TLS certificate verification is disabled; \
                 the connection is NOT authenticated against a trusted CA"
            );
        }
        let ip = meow_common::metadata_ip_literal(&config.server_name);
        Self {
            quic_server_name: ip.is_none().then(|| config.server_name.clone()),
            config,
            quic_tls,
            slot: H3Slot::default(),
        }
    }

    async fn resolve_peers(&self) -> io::Result<Vec<SocketAddr>> {
        if let Some(ip) = meow_common::metadata_ip_literal(&self.config.host) {
            return Ok(vec![SocketAddr::new(ip, self.config.port)]);
        }
        meow_common::resolve_host_all(&self.config.host, self.config.port).await
    }

    async fn bind_association(
        &self,
        internal: bool,
    ) -> io::Result<(Arc<dyn ProxyPacketConn>, UdpTarget, SocketAddr)> {
        let dialer = self
            .config
            .dialer
            .as_ref()
            .expect("bind_association is only called with a dialer");
        let target = UdpTarget::named(&self.config.host, self.config.port);
        match crate::dialer::dial_udp_with_name_fallback(
            dialer.as_ref(),
            target,
            internal,
            true,
            "xhttp-h3",
            || self.resolve_peers(),
        )
        .await
        {
            Ok(association) => Ok(association),
            Err(
                crate::dialer::UdpNameFallbackError::Resolve(error)
                | crate::dialer::UdpNameFallbackError::Dial { error, .. },
            ) => Err(error),
            Err(crate::dialer::UdpNameFallbackError::NoCandidates) => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "xhttp h3 endpoint resolved to no address",
            )),
        }
    }

    async fn dial_peer(
        &self,
        peer: SocketAddr,
        socket_io: Option<Box<dyn SocketIo>>,
        offer: Option<&Arc<tls::EchOffer>>,
    ) -> io::Result<Arc<H3Connection>> {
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
                (Socket::Io { io, peer }, local, mtu_hint)
            }
            None => {
                let socket = meow_common::bind_udp_for_peer(peer.ip()).await?;
                meow_common::enlarge_udp_recv_buffer(&socket);
                let local = socket.local_addr()?;
                (Socket::Raw(socket), local, None)
            }
        };
        let mut scid = [0u8; quiche::MAX_CONN_ID_LEN];
        for byte in &mut scid {
            *byte = rand::random();
        }
        let connect = |config: &mut quiche::Config| {
            config.set_max_send_udp_payload_size(mtu_hint.unwrap_or(tls::MAX_SEND_UDP_PAYLOAD));
            quiche::connect(
                self.quic_server_name.as_deref(),
                &quiche::ConnectionId::from_ref(&scid),
                local,
                peer,
                config,
            )
            .map_err(|error| io::Error::other(format!("xhttp h3 QUIC setup: {error}")))
        };
        let (connection, ech) = match &self.quic_tls {
            QuicTls::Plain(shared) => {
                let mut config = shared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (connect(&mut config)?, None)
            }
            QuicTls::RequiredEch(Some(_)) => {
                let offer = offer.ok_or_else(|| io::Error::other("xhttp h3: missing ECH offer"))?;
                let (mut config, check) = tls::EchCheck::build(
                    self.config.skip_cert_verify,
                    &self.config.additional_roots,
                    H3_IDLE_TIMEOUT,
                    Arc::clone(offer),
                )?;
                (connect(&mut config)?, Some(check))
            }
            QuicTls::RequiredEch(None) => {
                return Err(io::Error::other("xhttp h3: missing required ECHConfigList"))
            }
        };
        let cancel = CancellationToken::new();
        let guard = cancel.clone().drop_guard();
        let spawn = driver::spawn(
            socket,
            local,
            connection,
            ech,
            driver::AckCoalesce {
                keepalive: Some(H3_KEEPALIVE_INTERVAL),
                ..driver::AckCoalesce::default()
            },
            cancel,
        );
        match tokio::time::timeout(H3_CONNECT_TIMEOUT, spawn).await {
            Ok(Ok((cmd_tx, shared))) => {
                guard.disarm();
                Ok(Arc::new(H3Connection { cmd_tx, shared }))
            }
            Ok(Err(error)) => Err(error),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("xhttp h3 QUIC handshake timed out for {peer}"),
            )),
        }
    }

    async fn dial_endpoint(
        &self,
        peer: SocketAddr,
        bound: Option<(Arc<dyn ProxyPacketConn>, UdpTarget)>,
        internal: bool,
        retried: &mut bool,
    ) -> io::Result<Arc<H3Connection>> {
        let socket = |conn| Box::new(PacketConnSocket::new(conn, peer)) as Box<dyn SocketIo>;
        let pinned = !matches!(&bound, Some((_, UdpTarget::Name { .. })));
        let io = bound.map(|(conn, _)| socket(conn));
        let initial = match &self.quic_tls {
            QuicTls::Plain(_) => return self.dial_peer(peer, io, None).await,
            QuicTls::RequiredEch(None) => {
                return Err(io::Error::other("xhttp h3: missing required ECHConfigList"))
            }
            QuicTls::RequiredEch(Some(list)) => list,
        };
        // A front that resolves the hostname remotely supplies only a
        // cosmetic peer address. It cannot pin a retry to the same endpoint.
        let (generation, list) = self.slot.ech_list(pinned.then_some(peer), initial);
        let first = tls::EchOffer::new(list);
        let error = match self.dial_peer(peer, io, Some(&first)).await {
            Ok(conn) => return Ok(conn),
            Err(error) => error,
        };
        let Some(next) = first.retry.get() else {
            return Err(error);
        };
        if !pinned
            || next == &first.list
            || meow_transport::tls::ensure_ech_config_list_usable(next).is_err()
        {
            return Err(error);
        }
        // RFC 9849 section 6.1.6: one new connection to the same address
        // under the existing dial deadline, before any HTTP data was sent.
        *retried = true;
        tracing::debug!("xhttp h3: retrying with authenticated ECH replacement");
        let io = match &self.config.dialer {
            Some(dialer) => Some(socket(
                dialer
                    .dial_udp_conn(UdpTarget::Addr(peer), internal)
                    .await?,
            )),
            None => None,
        };
        let retry = tls::EchOffer::new(Arc::clone(next));
        let conn = self.dial_peer(peer, io, Some(&retry)).await?;
        // Publish only after ECH and the inner certificate both succeeded.
        self.slot.update_ech(generation, peer, &first.list, next);
        Ok(conn)
    }

    async fn dial_fresh(&self, internal: bool) -> io::Result<Arc<H3Connection>> {
        if matches!(self.quic_tls, QuicTls::RequiredEch(None)) {
            return Err(io::Error::other("xhttp h3: missing required ECHConfigList"));
        }
        let mut retried = false;
        if self.config.dialer.is_some() {
            let attempt = async {
                let (conn, target, peer) = self.bind_association(internal).await?;
                self.dial_endpoint(peer, Some((conn, target)), internal, &mut retried)
                    .await
            };
            return match tokio::time::timeout(H3_CONNECT_TIMEOUT, attempt).await {
                Ok(result) => result,
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "xhttp h3 QUIC handshake timed out",
                )),
            };
        }
        let peers = self.resolve_peers().await?;
        let deadline = tokio::time::Instant::now() + H3_CONNECT_TIMEOUT;
        let total = peers.len();
        let mut last = None;
        for (index, peer) in peers.into_iter().enumerate() {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                last = Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("xhttp h3 QUIC handshake timed out for {peer}"),
                ));
                break;
            }
            let left = u32::try_from(total - index).unwrap_or(u32::MAX).max(1);
            let per_peer = remaining / left;
            match tokio::time::timeout(
                per_peer,
                self.dial_endpoint(peer, None, internal, &mut retried),
            )
            .await
            {
                Ok(Ok(connection)) => return Ok(connection),
                Ok(Err(error)) => {
                    if retried {
                        return Err(error);
                    }
                    last = meow_common::MeowError::prefer_errno_io(last, error);
                }
                Err(_) => {
                    last = Some(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("xhttp h3 QUIC handshake timed out for {peer}"),
                    ));
                    if retried {
                        break;
                    }
                }
            }
        }
        Err(last.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "xhttp h3 endpoint resolved to no address",
            )
        }))
    }

    async fn open_on(
        &self,
        connection: Arc<H3Connection>,
        factory: &RequestFactory,
    ) -> TransportResult<Box<dyn Stream>> {
        let mode = XhttpMode::parse(&self.config.xhttp.mode)?;
        if mode != XhttpMode::StreamOne
            && connection
                .shared
                .credit
                .load(std::sync::atomic::Ordering::Acquire)
                < 2
        {
            return Err(TransportError::Xhttp(
                "xhttp h3: split modes require at least two bidirectional streams".into(),
            ));
        }
        match mode {
            XhttpMode::StreamOne => {
                let request = factory.build(http::Method::POST, None, None, true)?;
                let headers = encode_h3_request(&request)?;
                let (stream, status_rx) =
                    open_streaming(&connection.cmd_tx, headers, false).await?;
                Ok(Box::new(H3CheckedStream::new(stream, status_rx)))
            }
            XhttpMode::StreamUp => {
                let session_id = meow_transport::xhttp::generate_session_id();
                let failure = FailureState::new();
                let get_request =
                    factory.build(http::Method::GET, Some(&session_id), None, false)?;
                let get_headers = encode_h3_request(&get_request)?;
                let (get_stream, get_status) =
                    open_streaming(&connection.cmd_tx, get_headers, true).await?;
                let down = H3GateRead::new(get_stream, get_status);

                let post_request =
                    factory.build(http::Method::POST, Some(&session_id), None, true)?;
                let post_headers = encode_h3_request(&post_request)?;
                let (post_stream, post_status) =
                    open_streaming(&connection.cmd_tx, post_headers, false).await?;
                let upload = H3PostUpload::new(post_stream, post_status, Arc::clone(&failure));
                Ok(split_stream(down, Box::new(upload), failure))
            }
            XhttpMode::PacketUp => {
                let session_id = meow_transport::xhttp::generate_session_id();
                let failure = FailureState::new();
                let get_request =
                    factory.build(http::Method::GET, Some(&session_id), None, false)?;
                let get_headers = encode_h3_request(&get_request)?;
                let (get_stream, get_status) =
                    open_streaming(&connection.cmd_tx, get_headers, true).await?;
                let down = H3GateRead::new(get_stream, get_status);
                let sender: Arc<dyn XhttpPacketSender> = Arc::new(H3PacketSender::new(
                    Arc::clone(&connection),
                    Arc::clone(&failure),
                ));
                packet_stream_external(
                    down,
                    &self.config.xhttp,
                    factory.clone(),
                    sender,
                    session_id,
                    failure,
                )
            }
        }
    }
}

/// Encode an `http::Request` as an HTTP/3 field section.
pub(super) fn encode_h3_request(
    request: &http::Request<()>,
) -> io::Result<Vec<quiche::h3::Header>> {
    let uri = request.uri();
    let scheme = uri.scheme_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "xhttp h3: request URI has no scheme",
        )
    })?;
    let authority = uri.authority().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "xhttp h3: request URI has no authority",
        )
    })?;
    let path = uri.path_and_query().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "xhttp h3: request URI has no path",
        )
    })?;
    let mut headers = Vec::with_capacity(4 + request.headers().len());
    headers.push(quiche::h3::Header::new(
        b":method",
        request.method().as_str().as_bytes(),
    ));
    headers.push(quiche::h3::Header::new(b":scheme", scheme.as_bytes()));
    headers.push(quiche::h3::Header::new(
        b":authority",
        authority.as_str().as_bytes(),
    ));
    headers.push(quiche::h3::Header::new(b":path", path.as_str().as_bytes()));
    for (name, value) in request.headers() {
        let name = name.as_str();
        if name.eq_ignore_ascii_case("host") {
            continue;
        }
        headers.push(quiche::h3::Header::new(name.as_bytes(), value.as_bytes()));
    }
    Ok(headers)
}

pub(super) async fn open_streaming(
    cmd_tx: &mpsc::Sender<Cmd>,
    headers: Vec<quiche::h3::Header>,
    fin: bool,
) -> TransportResult<(H3Stream, oneshot::Receiver<io::Result<http::StatusCode>>)> {
    let (stream_tx, stream_rx) = oneshot::channel();
    let (status_tx, status_rx) = oneshot::channel();
    let open = async {
        cmd_tx
            .send(Cmd::OpenStreaming {
                headers,
                fin,
                stream_reply: stream_tx,
                status_reply: status_tx,
            })
            .await
            .map_err(|_| TransportError::Xhttp("xhttp h3: HTTP/3 connection closed".into()))?;
        stream_rx
            .await
            .map_err(|_| TransportError::Xhttp("xhttp h3: HTTP/3 stream reply dropped".into()))?
            .map_err(|error| TransportError::Xhttp(format!("xhttp h3: {error}")))
    };
    let stream = tokio::time::timeout(H3_OPEN_TIMEOUT, open)
        .await
        .map_err(|_| TransportError::Timeout("xhttp h3: waiting for a stream slot".into()))??;
    Ok((stream, status_rx))
}

impl XhttpH3Layer {
    /// Try the current QUIC connection without creating a new one.
    async fn reuse(&self) -> Option<Box<dyn Stream>> {
        let needed = match XhttpMode::parse(&self.config.xhttp.mode) {
            Ok(XhttpMode::StreamUp | XhttpMode::PacketUp) => 2,
            _ => 1,
        };
        let connection = self.slot.live(needed)?;
        let factory = RequestFactory::with_random_host(self.config.xhttp.clone());
        match self.open_on(Arc::clone(&connection), &factory).await {
            Ok(stream) => Some(stream),
            Err(_) => {
                self.slot.forget(&connection);
                None
            }
        }
    }

    /// Open a dedicated connection for a probe or a chained dial.
    pub async fn connect(&self, internal: bool) -> TransportResult<Box<dyn Stream>> {
        validate_config(&self.config.xhttp)?;
        let factory = RequestFactory::with_random_host(self.config.xhttp.clone());
        let connection = self.dial_fresh(internal).await?;
        self.open_on(connection, &factory).await
    }

    /// Reuse a healthy connection and serialize concurrent cold dials.
    pub async fn connect_shared(&self) -> TransportResult<Box<dyn Stream>> {
        self.shared_stream().await.map(|(stream, _)| stream)
    }

    pub(crate) async fn shared_stream(&self) -> TransportResult<(Box<dyn Stream>, bool)> {
        validate_config(&self.config.xhttp)?;
        let _gate = self.slot.dial.lock().await;
        if let Some(stream) = self.reuse().await {
            return Ok((stream, true));
        }
        let generation = self.slot.generation();
        let factory = RequestFactory::with_random_host(self.config.xhttp.clone());
        let connection = self.dial_fresh(false).await?;
        let stream = self.open_on(Arc::clone(&connection), &factory).await?;
        self.slot.set(connection, generation);
        Ok((stream, false))
    }

    pub fn reset(&self) {
        self.slot.clear();
    }
}
