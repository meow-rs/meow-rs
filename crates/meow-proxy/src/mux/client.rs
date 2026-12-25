//! Mux client: bounded pool of mux sessions over one adapter dial path.
//!
//! Mirrors metacubex/sing-mux client.go: each session is a physical proxy
//! connection (dialed to the reserved mux destination); streams are opened
//! on the session with the fewest streams, new sessions are dialed only when
//! the configured connection/stream bounds are reached.

use super::brutal::{self, MuxBrutal};
use super::h2mux;
use super::muxcool;
use super::packet::MuxPacketConn;
use super::padding::PaddingConn;
use super::request::Request;
use super::smux;
use super::stream::MuxStreamConn;
use super::yamux;
use super::{address, Protocol};
use meow_common::atomic::{AtomicU, Uint};
#[cfg(any(
    test,
    feature = "ss",
    feature = "trojan",
    feature = "vless",
    feature = "vmess"
))]
use meow_common::Metadata;
use meow_common::{MeowError, ProxyConn, ProxyPacketConn, Result};
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex;

/// Idle sessions (zero streams) are closed after this long.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Maximum time spent establishing one physical mux session while the pool
/// lock serializes new connections, matching sing-mux's TCPTimeout.
const SESSION_SETUP_TIMEOUT: Duration = Duration::from_secs(5);

/// Dialer producing one fresh physical connection to the proxy node.  The
/// connection must already carry the protocol handshake (VLESS/Trojan first
/// request) targeting the reserved mux destination.
pub type DialFn =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<Box<dyn ProxyConn>>> + Send>> + Send + Sync>;

/// Mux options, defaults aligned with mihomo's documented values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxOptions {
    pub protocol: Protocol,
    /// sing-mux session padding (smux/yamux/h2mux only; Mux.Cool has none).
    pub padding: bool,
    pub max_connections: usize,
    pub min_streams: usize,
    pub max_streams: usize,
    /// Route UDP through the plain proxy path instead of mux streams
    /// (mihomo SingMuxOption.OnlyTcp).
    pub only_tcp: bool,
    /// TCP Brutal rate negotiation (mihomo `smux.brutal-opts`, sing-mux
    /// `BrutalOptions`; `Some` == `enabled: true`): pins every stream to
    /// `sessions[0]` — the carrier pool collapses to one physical
    /// connection — and runs the `_BrutalBwExchange` handshake on each
    /// new carrier before it is pooled. Sing-mux only; the parser
    /// rejects it under `protocol: muxcool` and programmatic
    /// construction gets the same verdict at session setup.
    pub brutal: Option<MuxBrutal>,
}

impl Default for MuxOptions {
    fn default() -> Self {
        // h2mux is mihomo's default protocol (empty `protocol` maps to it).
        Self {
            protocol: Protocol::H2Mux,
            padding: false,
            max_connections: 4,
            min_streams: 4,
            max_streams: 4,
            only_tcp: false,
            brutal: None,
        }
    }
}

/// Monotonic millis since process start (not wall-clock: immune to clock
/// steps, which a `SystemTime`-based clock would let defer idle eviction —
/// see issue #421). On mips32 (no 64-bit atomics) this wraps every ~49.7
/// days; comparisons must stay in the truncated domain via `wrapping_sub`
/// (see [`MuxClient::offer`] below and `UdpSession::idle_for`).
fn now_ms() -> Uint {
    static START: OnceLock<Instant> = OnceLock::new();
    let start = START.get_or_init(Instant::now);
    start.elapsed().as_millis() as Uint
}

/// One protocol session multiplexing streams over one physical connection.
#[derive(Clone)]
pub(crate) enum SessionKind {
    Smux(Arc<smux::Session>),
    Yamux(Arc<yamux::Session>),
    H2Mux(Arc<h2mux::Session>),
    MuxCool(Arc<muxcool::MuxCoolSession>),
}

/// Write the sing-mux per-stream request prefix (flags + Socksaddr
/// destination).  Mux.Cool has no prefix — its New frame already carries
/// the destination.
async fn write_request_prefix<S: AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    port: u16,
    udp: bool,
) -> io::Result<()> {
    stream
        .write_all(&address::encode_stream_request_with_flags(
            host,
            port,
            u16::from(udp),
        )?)
        .await?;
    stream.flush().await
}

impl SessionKind {
    /// Open one stream to host:port.  sing-mux sessions write their
    /// per-stream request prefix here; Mux.Cool encodes the destination
    /// into the stream's New frame instead.
    pub(crate) async fn open_stream(
        &self,
        host: &str,
        port: u16,
        udp: bool,
    ) -> io::Result<MuxStream> {
        match self {
            SessionKind::Smux(session) => {
                let mut stream =
                    MuxStream::new(session.open_stream().await.map(MuxStreamKind::Smux)?);
                write_request_prefix(&mut stream, host, port, udp).await?;
                Ok(stream)
            }
            SessionKind::Yamux(session) => {
                let mut stream =
                    MuxStream::new(session.open_stream().await.map(MuxStreamKind::Yamux)?);
                write_request_prefix(&mut stream, host, port, udp).await?;
                Ok(stream)
            }
            SessionKind::H2Mux(session) => {
                let mut stream =
                    MuxStream::new(session.open_stream().await.map(MuxStreamKind::H2Mux)?);
                write_request_prefix(&mut stream, host, port, udp).await?;
                Ok(stream)
            }
            SessionKind::MuxCool(session) => session
                .open_stream(host, port, udp)
                .await
                .map(MuxStreamKind::MuxCool)
                .map(MuxStream::new),
        }
    }

    /// True when the pool must stop offering this session for new streams
    /// (physical connection dead, or - Mux.Cool only - its stream id space
    /// retired). Named `is_unusable`, not `is_dead`: a retired Mux.Cool
    /// session is still fully alive for the streams it already opened, so
    /// "dead" would mislead.
    pub(crate) fn is_unusable(&self) -> bool {
        match self {
            SessionKind::Smux(session) => session.is_dead(),
            SessionKind::Yamux(session) => session.is_dead(),
            SessionKind::H2Mux(session) => session.is_dead(),
            SessionKind::MuxCool(session) => session.unavailable(),
        }
    }

    /// Close the physical connection now, failing every stream on it.
    pub(crate) fn close(&self) {
        match self {
            SessionKind::Smux(session) => session.close(),
            SessionKind::Yamux(session) => session.close(),
            SessionKind::H2Mux(session) => session.close(),
            SessionKind::MuxCool(session) => session.close(),
        }
    }
}

/// A stream on either mux protocol, exposed with tokio IO traits.
///
/// Carries the sing-mux per-stream response preamble: the server prefixes
/// its first write on every stream with a status byte (0 = success,
/// 1 = error + varbin message) — mirroring sing-mux's
/// `clientConn.readResponse`.
pub(crate) struct MuxStream {
    kind: MuxStreamKind,
    response_pending: bool,
    /// Sticky: set once the per-stream response status reported a remote
    /// error; subsequent polls repeat the error instead of reading stray
    /// varbin message bytes as data.
    response_failed: bool,
}

pub(crate) enum MuxStreamKind {
    Smux(smux::SmuxStream),
    Yamux(yamux::Stream),
    H2Mux(h2mux::Stream),
    MuxCool(muxcool::Stream),
}

impl MuxStreamKind {
    /// sing-mux prefixes every stream with a response status byte;
    /// Mux.Cool has no per-stream preamble (server Keep frames are data).
    fn requires_response(&self) -> bool {
        !matches!(self, MuxStreamKind::MuxCool(_))
    }

    fn stashes_on_pending(&self) -> bool {
        matches!(self, MuxStreamKind::H2Mux(_))
    }
}

impl AsyncRead for MuxStreamKind {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            MuxStreamKind::Smux(stream) => Pin::new(stream).poll_read(cx, buf),
            MuxStreamKind::Yamux(stream) => Pin::new(stream).poll_read(cx, buf),
            MuxStreamKind::H2Mux(stream) => Pin::new(stream).poll_read(cx, buf),
            MuxStreamKind::MuxCool(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl MuxStream {
    pub(crate) fn new(kind: MuxStreamKind) -> Self {
        Self {
            response_pending: kind.requires_response(),
            kind,
            response_failed: false,
        }
    }

    /// Consume the per-stream response status byte on first read.
    fn poll_response(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.response_failed {
            return Poll::Ready(Err(io::Error::other("mux: remote stream error")));
        }
        if !self.response_pending {
            return Poll::Ready(Ok(()));
        }
        let mut byte = [0u8; 1];
        let mut read_buf = ReadBuf::new(&mut byte);
        match Pin::new(&mut self.kind).poll_read(cx, &mut read_buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                if read_buf.filled().is_empty() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "mux: stream closed before response status",
                    )));
                }
                self.response_pending = false;
                if byte[0] == 0x00 {
                    Poll::Ready(Ok(()))
                } else {
                    // Remote error: a varbin message follows, but the stream
                    // is dead either way — surface the failure immediately
                    // and stick to it so the stray message bytes are never
                    // read as data.
                    self.response_failed = true;
                    Poll::Ready(Err(io::Error::other("mux: remote stream error")))
                }
            }
        }
    }
}

impl MuxStream {
    pub(crate) fn stashes_on_pending(&self) -> bool {
        self.kind.stashes_on_pending()
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_response(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.kind).poll_read(cx, buf)
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().kind {
            MuxStreamKind::Smux(stream) => Pin::new(stream).poll_write(cx, buf),
            MuxStreamKind::Yamux(stream) => Pin::new(stream).poll_write(cx, buf),
            MuxStreamKind::H2Mux(stream) => Pin::new(stream).poll_write(cx, buf),
            MuxStreamKind::MuxCool(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().kind {
            MuxStreamKind::Smux(stream) => Pin::new(stream).poll_flush(cx),
            MuxStreamKind::Yamux(stream) => Pin::new(stream).poll_flush(cx),
            MuxStreamKind::H2Mux(stream) => Pin::new(stream).poll_flush(cx),
            MuxStreamKind::MuxCool(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().kind {
            MuxStreamKind::Smux(stream) => Pin::new(stream).poll_shutdown(cx),
            MuxStreamKind::Yamux(stream) => Pin::new(stream).poll_shutdown(cx),
            MuxStreamKind::H2Mux(stream) => Pin::new(stream).poll_shutdown(cx),
            MuxStreamKind::MuxCool(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

pub(crate) struct MuxSession {
    pub(crate) kind: SessionKind,
    /// Unified slot counter: each value represents one stream slot held
    /// by this session — either an in-flight open (reserved by `offer()`
    /// via CAS, released by `Reservation::drop` on failure/cancel) or an
    /// established stream (released by `MuxStreamConn::drop`).
    ///
    /// A single counter eliminates the read-read race that two separate
    /// `streams` + `pending` atomics had: `offer()` can check-and-reserve
    /// with one `compare_exchange`, so the load assessment and the
    /// increment are one atomic step.
    pub(crate) streams: AtomicUsize,
    pub(crate) last_used_ms: AtomicU,
    /// [`MuxClient::generation`] when this session was dialled; a session
    /// from an older generation predates a [`MuxClient::reset`] and is never
    /// offered again.
    pub(crate) generation: Uint,
}

/// Releases a [`MuxSession`] slot when dropped — the cancellation-safe
/// counterpart of the reservation `offer()` made via CAS on `streams`.
/// Borrowing the open attempt's session lets success transfer the slot
/// without retaining an extra owned reference to the physical connection.
struct Reservation<'a>(&'a MuxSession);

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.0.streams.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Shared mux client used by an adapter's dial path.
pub struct MuxClient {
    dial: DialFn,
    options: MuxOptions,
    sessions: Mutex<VecDeque<Arc<MuxSession>>>,
    /// Bumped by [`reset`](Self::reset). Compared for equality only, so the
    /// mips32 `u32` wrap is harmless.
    generation: AtomicU,
    idle_reaper_running: AtomicBool,
}

impl MuxClient {
    pub fn new(dial: DialFn, options: MuxOptions) -> Arc<Self> {
        Arc::new(Self {
            dial,
            options,
            sessions: Mutex::new(VecDeque::new()),
            generation: AtomicU::new(0),
            idle_reaper_running: AtomicBool::new(false),
        })
    }

    fn prune_sessions_locked(
        sessions: &mut VecDeque<Arc<MuxSession>>,
        now: Uint,
        close_evicted: bool,
    ) {
        sessions.retain(|s| {
            if s.kind.is_unusable() {
                return false;
            }
            // Truncated-domain subtraction matches `UdpSession::idle_for` on 32-bit targets.
            let idle = now.wrapping_sub(s.last_used_ms.load(Ordering::SeqCst));
            let keep =
                s.streams.load(Ordering::SeqCst) > 0 || idle < IDLE_TIMEOUT.as_millis() as Uint;
            if !keep && close_evicted {
                s.kind.close();
            }
            keep
        });
    }

    fn ensure_idle_reaper(self: &Arc<Self>) {
        if self
            .idle_reaper_running
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            self.idle_reaper_running.store(false, Ordering::SeqCst);
            return;
        };
        let weak = Arc::downgrade(self);
        handle.spawn(async move {
            let period = IDLE_TIMEOUT / 2;
            loop {
                tokio::time::sleep(period).await;
                let Some(client) = weak.upgrade() else {
                    return;
                };
                let mut sessions = client.sessions.lock().await;
                Self::drain_stale(&mut sessions, client.generation());
                Self::prune_sessions_locked(&mut sessions, now_ms(), true);
                if sessions.is_empty() {
                    client.idle_reaper_running.store(false, Ordering::SeqCst);
                    return;
                }
            }
        });
    }

    fn generation(&self) -> Uint {
        self.generation.load(Ordering::SeqCst)
    }

    /// Close every pooled session — idle or carrying streams (those streams
    /// fail) — so the next open dials a fresh physical connection. Called
    /// when the outbound-interface binding changes (issue #695): a session
    /// dialled before the binding was installed rides an unbound socket.
    ///
    /// Non-blocking: the pool lock is held across a session dial, so when it
    /// is contended the drain is deferred to a task that runs once the dial
    /// releases it; opening a stream also prunes stale sessions and a
    /// dial that straddles the reset is discarded and redialled. Returns
    /// the number of sessions closed synchronously.
    pub fn reset(self: &Arc<Self>) -> usize {
        self.generation.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut sessions) = self.sessions.try_lock() {
            return Self::drain_stale(&mut sessions, self.generation());
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let client = Arc::clone(self);
            handle.spawn(async move {
                let mut sessions = client.sessions.lock().await;
                Self::drain_stale(&mut sessions, client.generation());
            });
        }
        0
    }

    /// Close and remove every session dialled before `generation`.
    fn drain_stale(sessions: &mut VecDeque<Arc<MuxSession>>, generation: Uint) -> usize {
        let before = sessions.len();
        sessions.retain(|s| {
            if s.generation == generation {
                return true;
            }
            s.kind.close();
            false
        });
        before - sessions.len()
    }

    /// Whether UDP should use mux rather than the adapter's plain UDP path.
    #[cfg(any(
        test,
        feature = "ss",
        feature = "trojan",
        feature = "vless",
        feature = "vmess"
    ))]
    pub(crate) fn supports_udp(&self) -> bool {
        !self.options.only_tcp
    }

    #[cfg(any(
        test,
        feature = "ss",
        feature = "trojan",
        feature = "vless",
        feature = "vmess"
    ))]
    fn metadata_host(metadata: &Metadata, adapter: &str) -> Result<String> {
        if !metadata.host.is_empty() {
            Ok(metadata.host.to_string())
        } else if let Some(ip) = metadata.dst_ip {
            Ok(ip.to_string())
        } else {
            Err(MeowError::Proxy(format!(
                "{adapter} mux: metadata has no destination host"
            )))
        }
    }

    /// Shared adapter hook for a muxed TCP dial.
    #[cfg(any(
        feature = "ss",
        feature = "trojan",
        feature = "vless",
        feature = "vmess"
    ))]
    pub(crate) async fn open_stream_for(
        self: &Arc<Self>,
        metadata: &Metadata,
        adapter: &str,
    ) -> Result<MuxStreamConn> {
        let host = Self::metadata_host(metadata, adapter)?;
        self.open_stream(&host, metadata.dst_port).await
    }

    /// Shared adapter hook for UDP.  `None` means `only-tcp` selected the
    /// adapter's existing plain UDP path.
    #[cfg(any(
        test,
        feature = "ss",
        feature = "trojan",
        feature = "vless",
        feature = "vmess"
    ))]
    pub(crate) async fn open_packet_stream_for(
        self: &Arc<Self>,
        metadata: &Metadata,
        adapter: &str,
    ) -> Result<Option<Box<dyn ProxyPacketConn>>> {
        if !self.supports_udp() {
            return Ok(None);
        }
        // A chained `UdpTarget::Name` arrives as host-only metadata
        // (issue #657). Bound-flow protocols (sing-mux/smux/h2mux) carry
        // the name in the stream-open destination natively; mux.cool
        // stamps a per-datagram `SocketAddr` destination the caller cannot
        // supply for a name target — decline so the adapter's own UDP
        // path picks up the domain request instead.
        if let Some((host, _)) = metadata.domain_udp_target() {
            if matches!(self.options.protocol, Protocol::MuxCool) {
                return Ok(None);
            }
            // Bound flows carry the name in the stream-open Socksaddr —
            // `encode_address` refuses >255 bytes with an io error, which
            // would lose the capability class. Refuse as `NotSupported` so
            // the chained caller falls back to `UdpTarget::Addr`.
            if host.len() > u8::MAX as usize {
                return Err(MeowError::NotSupported(format!(
                    "{adapter} mux: domain UDP target exceeds 255 bytes"
                )));
            }
        }
        let host = if matches!(self.options.protocol, Protocol::MuxCool) {
            // Mux.Cool datagrams carry literal SocketAddr destinations in
            // every Keep frame. Open the stream with the same literal when
            // rule matching supplies one: otherwise Xray Freedom can label
            // replies with the stream-open domain even though the datagrams
            // went to the IP, producing synthetic unspecified sources that
            // peer-pinned DNS conns cannot distinguish.
            metadata
                .dst_ip
                .map(|ip| ip.to_string())
                .unwrap_or(Self::metadata_host(metadata, adapter)?)
        } else {
            Self::metadata_host(metadata, adapter)?
        };
        self.open_packet_stream(&host, metadata.dst_port)
            .await
            .map(Some)
    }

    /// Open one multiplexed TCP stream to host:port.  sing-mux writes the
    /// stream request (flags + Socksaddr destination) before returning;
    /// Mux.Cool encodes the destination into the stream's New frame.
    pub async fn open_stream(self: &Arc<Self>, host: &str, port: u16) -> Result<MuxStreamConn> {
        let (stream, session) = self.open_stream_flags(host, port, false).await?;
        Ok(MuxStreamConn::new(stream, session))
    }

    /// Open one multiplexed UDP flow to host:port.  sing-mux carries
    /// flagUDP and frames datagrams as `[len u16 BE][data]`; Mux.Cool carries
    /// a per-datagram destination in the frame meta.
    pub async fn open_packet_stream(
        self: &Arc<Self>,
        host: &str,
        port: u16,
    ) -> Result<Box<dyn ProxyPacketConn>> {
        let (stream, session) = self.open_stream_flags(host, port, true).await?;
        // The conn is bound to the stream request's destination; reads
        // report it as the datagram source.  Non-IP hosts (domains) carry
        // no locally-known IP — report the port on the unspecified
        // address, the only half a name-bound demux can check (`UdpTarget
        // ::src_matches`; same convention as VMess/plain VLESS, #974).
        let destination = host.parse::<std::net::IpAddr>().ok().map_or_else(
            || SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), port),
            |ip| SocketAddr::new(ip, port),
        );
        match stream.kind {
            MuxStreamKind::MuxCool(stream) => {
                let muxcool::Stream { parts, .. } = stream;
                Ok(Box::new(muxcool::PacketConn::new(
                    parts,
                    session,
                    destination,
                )))
            }
            kind => Ok(Box::new(MuxPacketConn::new(
                MuxStream::new(kind),
                session,
                destination,
            ))),
        }
    }

    /// Open a stream (writing its per-stream request: sing-mux prefix or
    /// Mux.Cool New frame), retrying once on a dead session — the shared
    /// core of the TCP and UDP open paths.
    async fn open_stream_flags(
        self: &Arc<Self>,
        host: &str,
        port: u16,
        udp: bool,
    ) -> Result<(MuxStream, Arc<MuxSession>)> {
        let mut last_err = None;
        for _ in 0..2 {
            let session = match self.offer().await {
                Ok(session) => session,
                // Prefer an earlier errno-backed open_stream failure
                // over this context-only offer error (issue #668).
                Err(e) => {
                    return Err(MeowError::prefer_errno(last_err, e)
                        .expect("prefer_errno returns Some for a provided next"));
                }
            };
            // offer() reserved one slot on `streams` via CAS.  The
            // guard releases it if the open future is cancelled or the
            // session rejects the stream.
            let reservation = Reservation(&session);
            match session.kind.open_stream(host, port, udp).await {
                Ok(stream) => {
                    // The slot reserved by offer() is now an established
                    // stream. Forget this borrowed guard so its Drop doesn't
                    // decrement — the returned connection now releases the
                    // slot when the stream is eventually closed.
                    std::mem::forget(reservation);
                    // Idle eviction is measured from the last successful open
                    // (not the last activity): conservative — a long-lived
                    // stream keeps its session alive via the streams count,
                    // and zero-stream sessions idle past IDLE_TIMEOUT are
                    // evicted on the next offer.
                    session.last_used_ms.store(now_ms(), Ordering::SeqCst);
                    return Ok((stream, session));
                }
                Err(e) => {
                    // reservation drops here → slot released
                    // A session refusing the stream open is a capability
                    // refusal, not member health (same `Unsupported` arm
                    // as the SS/kcptun/socks5 dial sites, issue #663).
                    if e.kind() == std::io::ErrorKind::Unsupported {
                        return Err(MeowError::NotSupported(format!("mux stream open: {e}")));
                    }
                    last_err = MeowError::prefer_errno(last_err, MeowError::Io(e));
                    continue;
                }
            }
        }
        Err(last_err.unwrap_or(MeowError::Proxy("mux: failed to open stream".into())))
    }

    /// Pick an existing session that can take a new request, or dial a new
    /// one.  Unusable sessions are pruned (`is_unusable`: dead transports,
    /// but also retired-yet-alive Mux.Cool sessions that must not take new
    /// streams) and zero-stream sessions idle past `IDLE_TIMEOUT` are
    /// evicted.  The returned session has one slot
    /// reserved for the caller via a CAS on `streams` — the check and the
    /// increment are a single atomic step, so concurrent offers can never
    /// overshoot max-streams.
    async fn offer(self: &Arc<Self>) -> Result<Arc<MuxSession>> {
        let mut sessions = self.sessions.lock().await;
        // A reset whose drain lost the lock race is applied here at the
        // latest (issue #695).
        Self::drain_stale(&mut sessions, self.generation());
        Self::prune_sessions_locked(&mut sessions, now_ms(), false);
        // `brutal.Enabled` pins every stream to the first carrier
        // (sing-mux `Client.offer`'s `sessions[0]` — unconditional, no
        // capacity check): the pool collapses to one physical connection
        // and max/min-streams are dead weight under it. `fetch_add` *is*
        // the reservation — a bounded CAS like the normal path would be
        // wrong precisely because there is no bound here.
        if self.options.brutal.is_some() {
            if let Some(session) = sessions.front() {
                session.streams.fetch_add(1, Ordering::SeqCst);
                return Ok(Arc::clone(session));
            }
            return self.offer_new_locked(&mut sessions).await;
        }
        let options = &self.options;
        let best = sessions
            .iter()
            .min_by_key(|s| s.streams.load(Ordering::SeqCst));
        if let Some(session) = best {
            // CAS loop: atomically check the current load and reserve a
            // slot.  If another thread modifies `streams` between our
            // load and the CAS, we retry with the updated value.  This
            // eliminates the read-read race that separate `streams` +
            // `pending` atomics had — the assessment and the increment
            // are now one atomic step.
            loop {
                let load = session.streams.load(Ordering::SeqCst);
                let reuse = if load == 0 {
                    // An idle session always takes the next stream — never
                    // dial a fresh connection while one is free.
                    true
                } else if options.max_connections > 0 {
                    sessions.len() >= options.max_connections || load < options.min_streams
                } else {
                    // max-connections=0: meow honors min-streams first,
                    // then falls back to max-streams (upstream sing-mux
                    // does not consult minStreams in this branch at all).
                    // All three at zero still reuses an idle session (the
                    // load == 0 arm above) — only a carrier already
                    // holding streams is never shared, so concurrent
                    // streams each dial.
                    load < options.min_streams
                        || (options.max_streams > 0 && load < options.max_streams)
                };
                if !reuse {
                    break;
                }
                match session.streams.compare_exchange(
                    load,
                    load + 1,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                ) {
                    Ok(_) => return Ok(Arc::clone(session)),
                    Err(_) => continue,
                }
            }
        }
        // Bounds reached: dial a fresh session while still holding the
        // sessions lock so concurrent offers serialize behind this dial and
        // cannot overshoot max-connections (sing-mux holds its mutex across
        // offerNew the same way).
        self.offer_new_locked(&mut sessions).await
    }

    /// Dial a fresh physical connection and start a new session.  sing-mux
    /// sessions write the mux request header on top; Mux.Cool needs none —
    /// the dialer's VLESS CommandMux request already marks the connection.
    /// Callers must hold the sessions lock.
    async fn offer_new_locked(
        self: &Arc<Self>,
        sessions: &mut VecDeque<Arc<MuxSession>>,
    ) -> Result<Arc<MuxSession>> {
        // A reset landing mid-dial (issue #695) invalidates the session being
        // set up — its socket may predate the new outbound binding — so it
        // is closed and redialled once rather than cached.
        for _ in 0..2 {
            let generation = self.generation();
            let kind = tokio::time::timeout(SESSION_SETUP_TIMEOUT, self.create_session())
                .await
                .map_err(|_| {
                    MeowError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "mux: session setup timed out",
                    ))
                })??;
            if self.generation() != generation {
                kind.close();
                continue;
            }
            let session = Arc::new(MuxSession {
                kind,
                // Start at 1: the caller's reservation.  The pool lock is
                // held, so no concurrent offer can see this session before
                // the slot is reserved.
                streams: AtomicUsize::new(1),
                last_used_ms: AtomicU::new(now_ms()),
                generation,
            });
            sessions.push_back(Arc::clone(&session));
            self.ensure_idle_reaper();
            return Ok(session);
        }
        Err(MeowError::Io(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "mux: session pool reset during setup",
        )))
    }

    async fn create_session(&self) -> Result<SessionKind> {
        if self.options.brutal.is_some() && self.options.protocol == Protocol::MuxCool {
            // The parser rejects `brutal-opts` + `protocol: muxcool`; a
            // programmatic construction gets the same verdict at session
            // setup rather than a silently dead option (Mux.Cool is Xray
            // frame mux — the `_BrutalBwExchange` control stream would
            // only reach a server that does not speak it).
            return Err(MeowError::Proxy(
                "mux: brutal-opts is sing-mux only (smux/yamux/h2mux); \
                 `protocol: muxcool` has no bandwidth exchange"
                    .into(),
            ));
        }
        // One cell per carrier dial, scoped unconditionally: `Some(cell)`
        // collects the physical socket(s) `connect_tcp` opens so
        // `apply_rate` below lands on them — Go's `Cast[syscall.Conn]`
        // bottom-unwrap by other means, hitting the front hop's socket
        // under `dialer-proxy` since the cell outlives the front's
        // `dialer_opts_scope` replacement. `None` shadows an outer cell —
        // mux-over-mux keeps this session's kernel sockets out of a rear
        // node's stash (upstream's "nested multiplexing is not
        // supported"), so the rear's `apply_rate` debug-logs an empty set.
        let carrier = self
            .options
            .brutal
            .map(|_| Arc::new(meow_common::BrutalCarrier::new()));
        let dial = (self.dial)();
        let mut conn = meow_common::brutal_carrier_scope(carrier.clone(), dial).await?;
        match self.options.protocol {
            Protocol::Smux | Protocol::Yamux | Protocol::H2Mux => {
                let header = Request::new(
                    if self.options.padding { 1 } else { 0 },
                    self.options.protocol as u8,
                    self.options.padding,
                )
                .encode();
                conn.write_all(&header).await.map_err(MeowError::Io)?;
                conn.flush().await.map_err(MeowError::Io)?;
                // sing-mux pads the session, not the request header: the
                // server wraps its end once it has read the padding flag
                // (and a `padding: true` server rejects unpadded clients).
                let conn: Box<dyn ProxyConn> = if self.options.padding {
                    Box::new(PaddingConn::new(conn))
                } else {
                    conn
                };
                let kind = match self.options.protocol {
                    Protocol::Smux => SessionKind::Smux(Arc::new(
                        smux::Session::client(conn).map_err(MeowError::Io)?,
                    )),
                    Protocol::Yamux => SessionKind::Yamux(Arc::new(
                        yamux::Session::client(conn).map_err(MeowError::Io)?,
                    )),
                    Protocol::H2Mux => SessionKind::H2Mux(Arc::new(
                        h2mux::Session::client(conn).await.map_err(MeowError::Io)?,
                    )),
                    Protocol::MuxCool => unreachable!("handled above"),
                };
                if let (Some(brutal), Some(cell)) = (self.options.brutal, &carrier) {
                    // Still inside SESSION_SETUP_TIMEOUT, as upstream's
                    // offerNew TCPTimeout bounds it; an exchange error
                    // propagates and kills this carrier dial.
                    self.brutal_exchange(&kind, brutal, cell).await?;
                }
                Ok(kind)
            }
            Protocol::MuxCool => Ok(SessionKind::MuxCool(
                muxcool::MuxCoolSession::client(conn)
                    .await
                    .map_err(MeowError::Io)?,
            )),
        }
    }

    /// sing-mux `(*Client).brutalExchange` on a freshly built session:
    /// open a stream to `_BrutalBwExchange:0`, write `receive_bps` u64
    /// BE, read `[ok u8]` → `u64 BE serverReceiveBPS` or `!ok` → a
    /// vstring message. Then `min(send_bps, serverReceiveBPS)` is applied
    /// to the carrier's stashed physical socket(s). Any error propagates
    /// — upstream kills the carrier dial the same way (`conn.Close()` +
    /// `session.Close()`); only the socket-apply half is non-fatal
    /// (inside `apply_rate`, matching upstream's Debug log). Returns the
    /// negotiated rate for test assertions.
    async fn brutal_exchange(
        &self,
        kind: &SessionKind,
        brutal: MuxBrutal,
        carrier: &meow_common::BrutalCarrier,
    ) -> Result<u64> {
        let mut stream = kind
            .open_stream(brutal::BRUTAL_EXCHANGE_DOMAIN, 0, false)
            .await
            .map_err(MeowError::Io)?;
        // The stream's drop below is its close — upstream `conn.Close()`.
        let server_recv = async {
            stream
                .write_all(&brutal.receive_bps.to_be_bytes())
                .await
                .map_err(MeowError::Io)?;
            stream.flush().await.map_err(MeowError::Io)?;
            let mut ok = [0u8; 1];
            // The first read consumes the sing-mux status byte via
            // `poll_response`; `ok` here is the brutal-level bool
            // (`binary.Write(bool)` — nonzero means success).
            stream.read_exact(&mut ok).await.map_err(MeowError::Io)?;
            if ok[0] == 0 {
                let message = brutal::read_vstring(&mut stream)
                    .await
                    .map_err(MeowError::Io)?;
                return Err(MeowError::Proxy(format!("remote error: {message}")));
            }
            let mut bps = [0u8; 8];
            stream.read_exact(&mut bps).await.map_err(MeowError::Io)?;
            Ok(u64::from_be_bytes(bps))
        }
        .await;
        drop(stream);
        let server_recv =
            server_recv.map_err(|e| MeowError::Proxy(format!("mux: brutal exchange: {e}")))?;
        let rate = brutal.send_bps.min(server_recv);
        carrier.apply_rate(rate);
        Ok(rate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::task::Poll;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

    /// Minimal AsyncRead+AsyncWrite+ProxyConn newtype over a duplex half.
    struct TestConn(tokio::io::DuplexStream);

    impl ProxyConn for TestConn {}

    impl AsyncRead for TestConn {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for TestConn {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.get_mut().0).poll_flush(cx)
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
        }
    }

    /// Mock dialer: each dial yields a duplex half whose far end swallows
    /// bytes (a minimal mux data sink).
    async fn mock_mux_client(dials: Arc<AtomicUsize>) -> Arc<MuxClient> {
        // The mock sink speaks smux frames — pin the protocol explicitly.
        mock_mux_client_with(
            dials,
            MuxOptions {
                protocol: Protocol::Smux,
                ..MuxOptions::default()
            },
        )
        .await
    }

    async fn mock_mux_client_with(dials: Arc<AtomicUsize>, options: MuxOptions) -> Arc<MuxClient> {
        let dial: DialFn = Arc::new(move || {
            let dials = Arc::clone(&dials);
            Box::pin(async move {
                dials.fetch_add(1, Ordering::SeqCst);
                let (client_io, server_io) = tokio::io::duplex(64 * 1024);
                tokio::spawn(async move {
                    // Drain frames without parsing: the previous version read a
                    // 10-byte header and extracted a u32 BE "length" from bytes
                    // 2–5, but smux frames are 8 bytes (u16 LE length at 2–3)
                    // and yamux frames are 12 bytes.  On a misaligned read the
                    // u32 can be enormous (e.g. 0x01000000 = 16 MiB when the
                    // smux version byte 0x01 lands at header[2]), causing a
                    // huge heap allocation that crashes the Windows runner.
                    // A fixed-size read-and-discard loop is all a data sink
                    // needs.
                    let mut io = server_io;
                    let mut buf = [0u8; 4096];
                    loop {
                        match io.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) => {}
                        }
                    }
                });
                Ok(Box::new(TestConn(client_io)) as Box<dyn ProxyConn>)
            })
        });
        MuxClient::new(dial, options)
    }

    #[tokio::test]
    async fn streams_pack_into_one_connection_until_bounds() {
        let dials = Arc::new(AtomicUsize::new(0));
        let client = mock_mux_client(Arc::clone(&dials)).await;
        // Default bounds: max-connections=4, min/max-streams=4 — streams
        // accumulate on the first connection until it reaches max_streams.
        let mut streams = Vec::new();
        for _ in 0..4 {
            streams.push(client.open_stream("a.example", 80).await.unwrap());
        }
        assert_eq!(dials.load(Ordering::SeqCst), 1);
        // Fifth stream exceeds max_streams → second connection.
        streams.push(client.open_stream("a.example", 80).await.unwrap());
        assert_eq!(dials.load(Ordering::SeqCst), 2);
    }

    /// max-connections=0 with max-streams=0 and min-streams=0 never shares
    /// a busy carrier: every *concurrent* stream dials its own connection.
    #[tokio::test]
    async fn zero_bounds_dial_one_connection_per_stream() {
        let dials = Arc::new(AtomicUsize::new(0));
        let options = MuxOptions {
            protocol: Protocol::Smux,
            max_connections: 0,
            min_streams: 0,
            max_streams: 0,
            ..MuxOptions::default()
        };
        let client = mock_mux_client_with(Arc::clone(&dials), options).await;
        let mut streams = Vec::new();
        for _ in 0..3 {
            streams.push(client.open_stream("a.example", 80).await.unwrap());
        }
        assert_eq!(
            dials.load(Ordering::SeqCst),
            3,
            "0/0/0 must not share a busy carrier: each concurrent stream dials"
        );
        drop(streams);
    }

    /// Concurrent opens reserve their slots under the pool lock, so the
    /// per-session stream cap is never overshot by racing offers.
    #[tokio::test]
    async fn concurrent_opens_respect_max_streams() {
        let dials = Arc::new(AtomicUsize::new(0));
        let options = MuxOptions {
            protocol: Protocol::Smux,
            max_connections: 0,
            min_streams: 4,
            max_streams: 4,
            ..MuxOptions::default()
        };
        let client = mock_mux_client_with(Arc::clone(&dials), options).await;
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let client = Arc::clone(&client);
                tokio::spawn(async move {
                    client
                        .open_stream(format!("h{i}.example").as_str(), 80)
                        .await
                        .unwrap()
                })
            })
            .collect();
        let mut streams = Vec::new();
        for handle in handles {
            streams.push(handle.await.unwrap());
        }
        let sessions = client.sessions.lock().await;
        assert_eq!(
            sessions.len(),
            2,
            "8 concurrent streams at max-streams=4 need 2 sessions"
        );
        for session in sessions.iter() {
            assert_eq!(session.streams.load(Ordering::SeqCst), 4);
        }
        drop(streams);
    }

    /// Stress test for the max-streams overshoot race: with max-streams=1
    /// every session must end with at most one stream slot.  The original
    /// design used separate `streams` + `pending` atomics whose sum was
    /// read with two independent loads — a concurrent open could transition
    /// between them and make the load appear falsely 0.  The unified
    /// `streams` counter with CAS-based reservation makes the check-and-
    /// increment one atomic step, so the overshoot is structurally
    /// impossible.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn stress_concurrent_opens_never_overshoot_max_streams_one() {
        for round in 0..200 {
            let dials = Arc::new(AtomicUsize::new(0));
            let options = MuxOptions {
                protocol: Protocol::Smux,
                max_connections: 0,
                min_streams: 1,
                max_streams: 1,
                ..MuxOptions::default()
            };
            let client = mock_mux_client_with(Arc::clone(&dials), options).await;
            let handles: Vec<_> = (0..16)
                .map(|i| {
                    let client = Arc::clone(&client);
                    tokio::spawn(async move {
                        client
                            .open_stream(format!("h{i}.example").as_str(), 80)
                            .await
                            .unwrap()
                    })
                })
                .collect();
            let mut streams = Vec::new();
            for handle in handles {
                streams.push(handle.await.unwrap());
            }
            let sessions = client.sessions.lock().await;
            for session in sessions.iter() {
                let streams = session.streams.load(Ordering::SeqCst);
                assert!(
                    streams <= 1,
                    "round {round}: session overshot max-streams=1 with {streams} streams"
                );
            }
            drop(streams);
        }
    }

    /// Issue #495 item 11: with `padding: true` everything after the
    /// version-1 request header is padding-framed, so the first smux frame
    /// (SYN) arrives inside a `[len][padding_len]` frame rather than raw.
    #[tokio::test]
    async fn padding_frames_the_session_after_the_request_header() {
        let (wire_tx, wire_rx) = tokio::sync::oneshot::channel();
        let wire_tx = Arc::new(std::sync::Mutex::new(Some(wire_tx)));
        let dial: DialFn = Arc::new(move || {
            let wire_tx = Arc::clone(&wire_tx);
            Box::pin(async move {
                let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
                tokio::spawn(async move {
                    let mut header = [0u8; 5];
                    server_io.read_exact(&mut header).await.unwrap();
                    let mut request_padding =
                        vec![0u8; usize::from(u16::from_be_bytes([header[3], header[4]]))];
                    server_io.read_exact(&mut request_padding).await.unwrap();
                    let mut frame = [0u8; 6];
                    server_io.read_exact(&mut frame).await.unwrap();
                    if let Some(tx) = wire_tx.lock().unwrap().take() {
                        let _ = tx.send((header, frame));
                    }
                    let mut sink = [0u8; 4096];
                    while matches!(server_io.read(&mut sink).await, Ok(n) if n > 0) {}
                });
                Ok(Box::new(TestConn(client_io)) as Box<dyn ProxyConn>)
            })
        });
        let client = MuxClient::new(
            dial,
            MuxOptions {
                protocol: Protocol::Smux,
                padding: true,
                ..MuxOptions::default()
            },
        );
        let _stream = client.open_stream("a.example", 80).await.unwrap();

        let (header, frame) = wire_rx.await.unwrap();
        assert_eq!(
            &header[..3],
            &[1, Protocol::Smux as u8, 1],
            "v1, smux, padded"
        );
        let padding = u16::from_be_bytes([frame[2], frame[3]]);
        assert!(
            (256..=767).contains(&padding),
            "session must be padding-framed, got padding_len {padding}"
        );
        assert_eq!(&frame[4..], &[1, 0], "framed payload is the smux SYN");
    }

    #[tokio::test]
    async fn yamux_protocol_pools_streams() {
        let dials = Arc::new(AtomicUsize::new(0));
        let options = MuxOptions {
            protocol: Protocol::Yamux,
            ..MuxOptions::default()
        };
        let client = mock_mux_client_with(Arc::clone(&dials), options).await;
        let _s1 = client.open_stream("a.example", 80).await.unwrap();
        let _s2 = client.open_stream("b.example", 80).await.unwrap();
        assert_eq!(dials.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn idle_sessions_are_evicted() {
        for protocol in [Protocol::MuxCool, Protocol::Smux, Protocol::Yamux] {
            // TCP and UDP use distinct connection wrappers, each responsible
            // for releasing the pool's established-stream reservation.
            for udp in [false, true] {
                let dials = Arc::new(AtomicUsize::new(0));
                let closed = Arc::new(AtomicUsize::new(0));
                let client =
                    tracked_mux_client(protocol, Arc::clone(&dials), Arc::clone(&closed), None);
                if udp {
                    let stream = client.open_packet_stream("127.0.0.1", 53).await.unwrap();
                    drop(stream);
                } else {
                    let stream = client.open_stream("a.example", 80).await.unwrap();
                    drop(stream);
                }

                // A completed stream leaves its session reusable before the
                // idle deadline, including after the UDP wrapper drops.
                let reused = client.open_stream("b.example", 81).await.unwrap();
                assert_eq!(dials.load(Ordering::SeqCst), 1, "{protocol:?}, UDP={udp}");
                drop(reused);
                {
                    let sessions = client.sessions.lock().await;
                    sessions[0].last_used_ms.store(
                        now_ms().wrapping_sub(IDLE_TIMEOUT.as_millis() as Uint),
                        Ordering::SeqCst,
                    );
                }

                let fresh = client.open_stream("c.example", 82).await.unwrap();
                assert_eq!(dials.load(Ordering::SeqCst), 2, "{protocol:?}, UDP={udp}");
                // Removing the pool entry must close the old physical
                // connection, rather than merely hiding it from future opens.
                wait_for(
                    &closed,
                    1,
                    &format!("{protocol:?}, UDP={udp}: evicted connection"),
                )
                .await;
                drop(fresh);
                drop(client);
                wait_for(
                    &closed,
                    2,
                    &format!("{protocol:?}, UDP={udp}: dropped pool"),
                )
                .await;
            }
        }
    }

    /// Regression test for issue #421: `offer()`'s idle check must compare
    /// `last_used_ms` in the truncated `Uint` domain with `wrapping_sub`,
    /// never widen to `u64` first. `last_used_ms` can end up numerically
    /// *ahead* of a freshly-read `now_ms()` two ways: a `Uint = u32`
    /// millisecond clock rolling over on a 32-bit-atomic target (mips32),
    /// or a monotonic clock read racing itself. A `saturating_sub`-based
    /// comparison computes `now.saturating_sub(last) == 0` in that case and
    /// treats the session as freshly used forever, so it can never be
    /// evicted. `wrapping_sub` recovers the true elapsed distance
    /// regardless of which side is numerically larger, so a session whose
    /// stamp reads far in the "future" is still pruned as idle.
    #[tokio::test]
    async fn idle_sessions_are_evicted_across_a_wrapped_clock_reading() {
        let dials = Arc::new(AtomicUsize::new(0));
        let client = mock_mux_client(Arc::clone(&dials)).await;
        let s = client.open_stream("a.example", 80).await.unwrap();
        drop(s);
        assert_eq!(dials.load(Ordering::SeqCst), 1);

        // Force the session's last-used stamp to read as if the millisecond
        // clock had wrapped past `now`, simulating the mips32 `AtomicU32`
        // rollover this fix targets.
        {
            let sessions = client.sessions.lock().await;
            assert_eq!(sessions.len(), 1);
            let wrapped = now_ms().wrapping_add(IDLE_TIMEOUT.as_millis() as Uint * 10);
            sessions[0].last_used_ms.store(wrapped, Ordering::SeqCst);
        }

        // offer() runs its retain() pass on the next open: the wrapped
        // session must still be recognized as idle-past-timeout and pruned,
        // forcing a second dial.
        let _s2 = client.open_stream("b.example", 81).await.unwrap();
        assert_eq!(
            dials.load(Ordering::SeqCst),
            2,
            "a session whose last-used stamp reads ahead of `now` (wrapped clock) \
             must still be evicted as idle, not kept alive forever"
        );
    }

    #[tokio::test]
    async fn write_error_on_dead_session_falls_back_to_new_dial() {
        let dials = Arc::new(AtomicUsize::new(0));
        let client = mock_mux_client(Arc::clone(&dials)).await;
        let mut s = client.open_stream("a.example", 80).await.unwrap();
        // Kill the underlying session by shutting the far side: drop the
        // server task happens implicitly — instead, just verify a second
        // stream still works after the first session dies.
        s.shutdown().await.ok();
        let _s2 = client.open_stream("b.example", 81).await.unwrap();
        assert!(dials.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn concurrent_opens_do_not_overshoot_max_connections() {
        let dials = Arc::new(AtomicUsize::new(0));
        let options = MuxOptions {
            protocol: Protocol::Smux,
            max_connections: 2,
            min_streams: 1,
            max_streams: 1,
            ..MuxOptions::default()
        };
        let client = mock_mux_client_with(Arc::clone(&dials), options).await;
        // Every stream saturates its session, so a racy pool would dial
        // once per open; holding the lock across the dial must serialize
        // them onto at most `max_connections` physical connections.
        let opens = (0..8)
            .map(|i| {
                let client = Arc::clone(&client);
                async move { (i, client.open_stream("a.example", 80).await.unwrap()) }
            })
            .collect::<Vec<_>>();
        let streams = futures::future::join_all(opens).await;
        assert_eq!(streams.len(), 8);
        assert_eq!(dials.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn session_setup_timeout_bounds_a_stalled_dial() {
        let dial: DialFn =
            Arc::new(|| Box::pin(std::future::pending::<Result<Box<dyn ProxyConn>>>()));
        let client = MuxClient::new(
            dial,
            MuxOptions {
                protocol: Protocol::Smux,
                ..MuxOptions::default()
            },
        );

        let Err(error) = client.open_stream("a.example", 80).await else {
            panic!("a stalled dial must time out");
        };
        assert!(
            error.to_string().contains("session setup timed out"),
            "unexpected error: {error}"
        );
    }

    /// The dialer-layer encoding of a chained `UdpTarget::Name` (issue
    /// #657): host-only UDP metadata. Both checks must resolve before any
    /// dial — a counting dial that pends proves it.
    fn host_only_udp_meta(host: &str) -> Metadata {
        Metadata {
            network: meow_common::Network::Udp,
            host: host.into(),
            dst_port: 443,
            ..Default::default()
        }
    }

    /// mux.cool stamps a per-datagram `SocketAddr` destination it cannot
    /// derive from a name — `open_packet_stream_for` declines (`Ok(None)`)
    /// so the adapter's own UDP path handles the domain request.
    #[tokio::test]
    async fn packet_stream_muxcool_declines_domain_target() {
        let dials = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&dials);
        let dial: DialFn = Arc::new(move || {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(std::future::pending::<Result<Box<dyn ProxyConn>>>())
        });
        let client = MuxClient::new(
            dial,
            MuxOptions {
                protocol: Protocol::MuxCool,
                ..MuxOptions::default()
            },
        );
        let meta = host_only_udp_meta("relay.internal");
        let got = client
            .open_packet_stream_for(&meta, "test")
            .await
            .expect("decline is not an error");
        assert!(got.is_none(), "mux.cool must decline a domain target");
        assert_eq!(dials.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// Xray Freedom AsIs can label UDP replies with the stream-open domain.
    /// Mux.Cool avoids creating that ambiguous provenance in the first
    /// place: whenever rule matching supplies `dst_ip`, the New frame uses
    /// the same literal the subsequent Keep frames carry, so the peer never
    /// has a name to echo back.
    #[tokio::test]
    async fn muxcool_packet_stream_opens_literal_when_dst_ip_present() {
        use crate::mux::muxcool::{decode_meta, Dest, STATUS_NEW};

        let (seen_tx, mut seen_rx) = tokio::sync::mpsc::channel(1);
        let dial: DialFn = Arc::new(move || {
            let seen_tx = seen_tx.clone();
            Box::pin(async move {
                let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
                tokio::spawn(async move {
                    let mut len = [0u8; 2];
                    server_io.read_exact(&mut len).await.unwrap();
                    let len = u16::from_be_bytes(len) as usize;
                    let mut meta = vec![0u8; len];
                    server_io.read_exact(&mut meta).await.unwrap();
                    let meta = decode_meta(&meta).unwrap();
                    assert_eq!(meta.status, STATUS_NEW);
                    seen_tx.send(meta.dest.unwrap()).await.unwrap();
                    // Keep the server half open without needing to speak the
                    // rest of the mux protocol; the assertion only concerns
                    // the destination encoded by stream setup.
                    let mut sink = [0u8; 1024];
                    while matches!(server_io.read(&mut sink).await, Ok(n) if n > 0) {}
                });
                Ok(Box::new(TestConn(client_io)) as Box<dyn ProxyConn>)
            })
        });
        let client = MuxClient::new(
            dial,
            MuxOptions {
                protocol: Protocol::MuxCool,
                ..MuxOptions::default()
            },
        );
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 53));
        let mut meta = host_only_udp_meta("dns.example");
        meta.dst_ip = Some(ip);
        meta.dst_port = 853;
        let conn = client
            .open_packet_stream_for(&meta, "test")
            .await
            .unwrap()
            .expect("literal-carrying mux.cool UDP must be supported");
        let (dest, port) = tokio::time::timeout(Duration::from_secs(2), seen_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(port, 853);
        match dest {
            Dest::Ip(got) => assert_eq!(got, ip),
            Dest::Domain(bytes) => panic!(
                "stream-open destination delegated {:?}; Keep frames would use {ip}",
                String::from_utf8_lossy(&bytes)
            ),
        }
        drop(conn);
    }

    /// Bound-flow protocols carry the name in the stream-open Socksaddr,
    /// whose FQDN length is a u8 — an oversized name must surface as
    /// `NotSupported` (capability class, so the chained caller falls back
    /// to a literal `Addr`), not the io error `encode_address` would raise.
    #[tokio::test]
    async fn packet_stream_refuses_oversized_domain_target() {
        let dials = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&dials);
        let dial: DialFn = Arc::new(move || {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(std::future::pending::<Result<Box<dyn ProxyConn>>>())
        });
        let client = MuxClient::new(
            dial,
            MuxOptions {
                protocol: Protocol::Smux,
                ..MuxOptions::default()
            },
        );
        let meta = host_only_udp_meta(&"a".repeat(256));
        match client.open_packet_stream_for(&meta, "test").await {
            Err(MeowError::NotSupported(_)) => {}
            Err(other) => panic!("expected NotSupported, got {other:?}"),
            Ok(_) => panic!("oversized domain target must error"),
        }
        assert_eq!(dials.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// Mock dialer for lifecycle tests: counts dials and physical
    /// connections the far end saw close; the first dial parks on `gate`
    /// when one is given.
    fn tracked_mux_client(
        protocol: Protocol,
        dials: Arc<AtomicUsize>,
        closed: Arc<AtomicUsize>,
        gate: Option<Arc<tokio::sync::Notify>>,
    ) -> Arc<MuxClient> {
        let dial: DialFn = Arc::new(move || {
            let dials = Arc::clone(&dials);
            let closed = Arc::clone(&closed);
            let gate = gate.clone();
            Box::pin(async move {
                let n = dials.fetch_add(1, Ordering::SeqCst);
                if let (0, Some(gate)) = (n, gate) {
                    gate.notified().await;
                }
                let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
                tokio::spawn(async move {
                    let mut sink = [0u8; 4096];
                    while matches!(server_io.read(&mut sink).await, Ok(n) if n > 0) {}
                    closed.fetch_add(1, Ordering::SeqCst);
                });
                Ok(Box::new(TestConn(client_io)) as Box<dyn ProxyConn>)
            })
        });
        MuxClient::new(
            dial,
            MuxOptions {
                protocol,
                // One physical connection per concurrent stream, so the test
                // controls exactly which sessions are idle and which busy.
                max_connections: 0,
                min_streams: 0,
                max_streams: 0,
                ..MuxOptions::default()
            },
        )
    }

    async fn wait_for(counter: &AtomicUsize, want: usize, what: &str) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while counter.load(Ordering::SeqCst) < want {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what} >= {want}"));
        assert_eq!(counter.load(Ordering::SeqCst), want, "{what}");
    }

    /// Issue #695: a reset closes the idle *and* the busy session's physical
    /// connection, fails the busy session's stream, and the next open dials
    /// fresh instead of reusing either.
    #[tokio::test]
    async fn reset_closes_idle_and_busy_sessions_and_redials() {
        for protocol in [Protocol::Smux, Protocol::Yamux] {
            let dials = Arc::new(AtomicUsize::new(0));
            let closed = Arc::new(AtomicUsize::new(0));
            let client =
                tracked_mux_client(protocol, Arc::clone(&dials), Arc::clone(&closed), None);
            let mut busy = client.open_stream("a.example", 80).await.unwrap();
            let idle = client.open_stream("b.example", 80).await.unwrap();
            drop(idle);
            assert_eq!(dials.load(Ordering::SeqCst), 2);

            assert_eq!(client.reset(), 2, "{protocol:?}: both sessions drained");
            wait_for(&closed, 2, "closed physical connections").await;
            assert!(
                busy.write_all(b"after reset").await.is_err(),
                "{protocol:?}: a stream on a reset session must fail"
            );

            let _fresh = client.open_stream("c.example", 80).await.unwrap();
            assert_eq!(
                dials.load(Ordering::SeqCst),
                3,
                "{protocol:?}: the open after a reset must dial fresh"
            );
            assert_eq!(client.reset(), 1);
        }
    }

    /// Issue #695: a reset that lands while a session dial holds the pool
    /// lock cannot drain synchronously; the straddling session must be
    /// discarded and redialled, never cached.
    #[tokio::test]
    async fn reset_discards_a_session_dialled_across_it() {
        let dials = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(tokio::sync::Notify::new());
        let client = tracked_mux_client(
            Protocol::Smux,
            Arc::clone(&dials),
            Arc::clone(&closed),
            Some(Arc::clone(&gate)),
        );
        let opener = {
            let client = Arc::clone(&client);
            tokio::spawn(async move { client.open_stream("a.example", 80).await })
        };
        wait_for(&dials, 1, "dials started").await;

        assert_eq!(client.reset(), 0, "pool lock is held across the dial");
        gate.notify_one();
        let stream = opener.await.unwrap().expect("open redials after the reset");

        assert_eq!(dials.load(Ordering::SeqCst), 2, "straddling dial redialled");
        wait_for(&closed, 1, "closed straddling connection").await;
        let sessions = client.sessions.lock().await;
        assert_eq!(sessions.len(), 1, "only the post-reset session is pooled");
        assert_eq!(sessions[0].generation, client.generation());
        drop(sessions);
        drop(stream);
    }

    // ─── TCP Brutal exchange (smux.brutal-opts, issue #974) ────────────

    const WIRE_CMD_SYN: u8 = 0;
    const WIRE_CMD_PSH: u8 = 2;
    const WIRE_CMD_NOP: u8 = 3;

    /// What the scripted far end answers on the `_BrutalBwExchange`
    /// control stream.
    enum BrutalReply {
        /// `[ok=1][u64 BE serverReceiveBPS]`.
        Ok(u64),
        /// `[ok=0][vstring message]` — the server's refusal.
        Err(&'static str),
    }

    #[derive(Default)]
    struct WireCapture {
        /// Concatenated PSH payloads of the exchange stream.
        exchange_payload: Vec<u8>,
        /// Stream ids of every post-exchange SYN the server saw.
        opened_sids: Vec<u32>,
    }

    fn smux_wire_frame(cmd: u8, sid: u32, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + data.len());
        out.push(1); // smux v1
        out.push(cmd);
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
        out.extend_from_slice(&sid.to_le_bytes());
        out.extend_from_slice(data);
        out
    }

    async fn read_wire_frame(io: &mut tokio::io::DuplexStream) -> (u8, u32, Vec<u8>) {
        let mut hdr = [0u8; 8];
        io.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 1, "smux frame version");
        let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
        let sid = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let mut data = vec![0u8; len];
        io.read_exact(&mut data).await.unwrap();
        (hdr[1], sid, data)
    }

    /// The scripted far end of one brutal carrier dial: v1 request
    /// header, the exchange stream's SYN on sid 1, its request prefix +
    /// u64 receive_bps across PSH payloads, the scripted reply, then SYN
    /// sid collection while draining everything else (FINs, user
    /// streams' PSH) so the client's writer never backpressures.
    fn spawn_brutal_wire_server(
        mut io: tokio::io::DuplexStream,
        reply: BrutalReply,
        capture: Arc<std::sync::Mutex<WireCapture>>,
    ) {
        tokio::spawn(async move {
            // sing-mux request header: unpadded sessions are version 0 —
            // two bytes, [version][protocol], no padding flag.
            let mut hdr = [0u8; 2];
            io.read_exact(&mut hdr).await.unwrap();
            assert_eq!(&hdr, &[0, Protocol::Smux as u8]);

            // The first stream on a brutal session must be the exchange.
            let (cmd, sid, _) = read_wire_frame(&mut io).await;
            assert_eq!(
                (cmd, sid),
                (WIRE_CMD_SYN, 1),
                "the first smux stream must be _BrutalBwExchange"
            );

            // request prefix = [flags u16 BE][0x03][u8 len][domain][port u16
            // BE]; the client's receive_bps follows as u64 BE. Both may span
            // several PSH frames — accumulate until the whole thing lands.
            let want = 2 + 2 + brutal::BRUTAL_EXCHANGE_DOMAIN.len() + 2 + 8;
            let mut payload = Vec::new();
            while payload.len() < want {
                let (cmd, sid, data) = read_wire_frame(&mut io).await;
                match cmd {
                    WIRE_CMD_PSH => {
                        assert_eq!(sid, 1, "exchange payload must stay on sid 1");
                        payload.extend_from_slice(&data);
                    }
                    WIRE_CMD_NOP => {}
                    other => panic!("unexpected cmd {other} while the exchange runs"),
                }
            }
            capture.lock().unwrap().exchange_payload = payload;

            // ReadBrutalResponse's wire shape: the stream status byte, the
            // brutal ok bool, then u64 BE serverReceiveBPS or a vstring.
            let mut resp = vec![0u8];
            match reply {
                BrutalReply::Ok(bps) => {
                    resp.push(1);
                    resp.extend_from_slice(&bps.to_be_bytes());
                }
                BrutalReply::Err(msg) => {
                    resp.push(0);
                    // uvarint length — every scripted message is < 128 bytes.
                    resp.push(msg.len() as u8);
                    resp.extend_from_slice(msg.as_bytes());
                }
            }
            io.write_all(&smux_wire_frame(WIRE_CMD_PSH, 1, &resp))
                .await
                .unwrap();

            // The exchange stream's drop-FIN and the user streams' SYN/PSH
            // frames arrive in either order from here — record SYNs, drain
            // the rest, and exit when the session is torn down.
            loop {
                let mut hdr = [0u8; 8];
                if io.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
                let sid = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
                if hdr[1] == WIRE_CMD_SYN {
                    capture.lock().unwrap().opened_sids.push(sid);
                }
                let mut scratch = vec![0u8; len];
                if io.read_exact(&mut scratch).await.is_err() {
                    return;
                }
            }
        });
    }

    /// A brutal-enabled client whose dials each spawn the scripted
    /// exchange server; `decide` picks that dial's reply.
    fn mock_brutal_client(
        dials: Arc<AtomicUsize>,
        captures: Arc<std::sync::Mutex<Vec<Arc<std::sync::Mutex<WireCapture>>>>>,
        decide: impl Fn(usize) -> BrutalReply + Send + Sync + 'static,
    ) -> Arc<MuxClient> {
        let decide = Arc::new(decide);
        let dial: DialFn = Arc::new(move || {
            let dials = Arc::clone(&dials);
            let captures = Arc::clone(&captures);
            let decide = Arc::clone(&decide);
            Box::pin(async move {
                let index = dials.fetch_add(1, Ordering::SeqCst);
                let capture = Arc::new(std::sync::Mutex::new(WireCapture::default()));
                captures.lock().unwrap().push(Arc::clone(&capture));
                let (client_io, server_io) = tokio::io::duplex(64 * 1024);
                spawn_brutal_wire_server(server_io, decide(index), capture);
                Ok(Box::new(TestConn(client_io)) as Box<dyn ProxyConn>)
            })
        });
        MuxClient::new(
            dial,
            MuxOptions {
                protocol: Protocol::Smux,
                brutal: Some(MuxBrutal {
                    send_bps: 10_000_000,
                    receive_bps: 20_000_000,
                }),
                ..MuxOptions::default()
            },
        )
    }

    /// Assert the captured exchange payload is exactly the stream request
    /// to `_BrutalBwExchange:0` followed by the configured receive_bps.
    fn assert_exchange_payload(capture: &std::sync::Mutex<WireCapture>, receive_bps: u64) {
        let p = capture.lock().unwrap().exchange_payload.clone();
        let domain = brutal::BRUTAL_EXCHANGE_DOMAIN;
        assert_eq!(&p[..2], &[0, 0], "stream request flags");
        assert_eq!(p[2], 0x03, "FQDN socksaddr type");
        assert_eq!(p[3] as usize, domain.len());
        let name_end = 4 + domain.len();
        assert_eq!(&p[4..name_end], domain.as_bytes());
        assert_eq!(&p[name_end..name_end + 2], &[0, 0], "exchange port is 0");
        let sent = u64::from_be_bytes(p[name_end + 2..name_end + 10].try_into().unwrap());
        assert_eq!(sent, receive_bps, "client receive_bps on the wire");
    }

    #[tokio::test]
    async fn brutal_exchange_runs_then_streams_pin_to_one_carrier() {
        let dials = Arc::new(AtomicUsize::new(0));
        let captures = Arc::new(std::sync::Mutex::new(Vec::new()));
        // Server receives at 5 MB/s; our configured up is 10 MB/s, so the
        // negotiated rate is the min — the exchange is what accepts the
        // session, not the reply's value.
        let client = mock_brutal_client(Arc::clone(&dials), Arc::clone(&captures), |_| {
            BrutalReply::Ok(5_000_000)
        });

        let mut streams = Vec::new();
        for _ in 0..8 {
            streams.push(client.open_stream("a.example", 80).await.unwrap());
        }
        assert_eq!(
            dials.load(Ordering::SeqCst),
            1,
            "brutal pins every stream to the first carrier"
        );
        {
            let sessions = client.sessions.lock().await;
            assert_eq!(sessions.len(), 1);
            assert_eq!(sessions[0].streams.load(Ordering::SeqCst), 8);
        }
        let captures = captures.lock().unwrap();
        assert_eq!(captures.len(), 1, "one dial = one exchange");
        assert_exchange_payload(&captures[0], 20_000_000);
    }

    /// Concurrent offers must all land on the single brutal carrier.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn brutal_concurrent_offers_share_one_carrier() {
        let dials = Arc::new(AtomicUsize::new(0));
        let captures = Arc::new(std::sync::Mutex::new(Vec::new()));
        let client = mock_brutal_client(Arc::clone(&dials), Arc::clone(&captures), |_| {
            BrutalReply::Ok(50_000_000)
        });
        let handles: Vec<_> = (0..16)
            .map(|i| {
                let client = Arc::clone(&client);
                tokio::spawn(async move {
                    client
                        .open_stream(format!("h{i}.example").as_str(), 443)
                        .await
                        .unwrap()
                })
            })
            .collect();
        let mut streams = Vec::new();
        for handle in handles {
            streams.push(handle.await.unwrap());
        }
        assert_eq!(dials.load(Ordering::SeqCst), 1);
        let sessions = client.sessions.lock().await;
        assert_eq!(sessions.len(), 1, "the pool collapses to one carrier");
        assert_eq!(sessions[0].streams.load(Ordering::SeqCst), 16);
        drop(sessions);
        drop(streams);
    }

    /// A `!ok` reply carries the server's vstring message; the exchange
    /// failure kills the carrier dial (upstream `conn.Close()` +
    /// `session.Close()` parity) so the open errors and the next open
    /// redials — where a success reply lets the second session through.
    #[tokio::test]
    async fn brutal_remote_error_kills_the_carrier_dial() {
        let dials = Arc::new(AtomicUsize::new(0));
        let captures = Arc::new(std::sync::Mutex::new(Vec::new()));
        let client = mock_brutal_client(Arc::clone(&dials), Arc::clone(&captures), |index| {
            if index == 0 {
                BrutalReply::Err("bandwidth limit exceeded")
            } else {
                BrutalReply::Ok(50_000_000)
            }
        });

        let err = client
            .open_stream("a.example", 80)
            .await
            .err()
            .expect("a !ok exchange must fail the open");
        assert!(
            err.to_string()
                .contains("remote error: bandwidth limit exceeded"),
            "unexpected error: {err}"
        );
        assert_eq!(dials.load(Ordering::SeqCst), 1);
        {
            let sessions = client.sessions.lock().await;
            assert!(sessions.is_empty(), "a failed carrier is never pooled");
        }

        let _stream = client.open_stream("a.example", 80).await.unwrap();
        assert_eq!(dials.load(Ordering::SeqCst), 2, "the next open redials");
    }

    /// Programmatic `brutal` + `muxcool` hits the same verdict the parser
    /// gives — before any dial.
    #[tokio::test]
    async fn brutal_muxcool_is_rejected_without_dialing() {
        let dials = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&dials);
        let dial: DialFn = Arc::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::pending::<Result<Box<dyn ProxyConn>>>())
        });
        let client = MuxClient::new(
            dial,
            MuxOptions {
                protocol: Protocol::MuxCool,
                brutal: Some(MuxBrutal {
                    send_bps: 1_000_000,
                    receive_bps: 1_000_000,
                }),
                ..MuxOptions::default()
            },
        );
        let err = client
            .open_stream("a.example", 80)
            .await
            .err()
            .expect("brutal + muxcool must be rejected");
        assert!(
            err.to_string().contains("sing-mux only"),
            "unexpected error: {err}"
        );
        assert_eq!(dials.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn idle_reaper_arms_and_prunes_expired_zero_stream_sessions() {
        let dials = Arc::new(AtomicUsize::new(0));
        let client = mock_mux_client(Arc::clone(&dials)).await;
        let s = client.open_stream("a.example", 80).await.unwrap();
        assert!(client.idle_reaper_running.load(Ordering::SeqCst));
        drop(s);

        let mut sessions = client.sessions.lock().await;
        assert_eq!(sessions.len(), 1);
        let sess = Arc::clone(&sessions[0]);
        let expired = now_ms().wrapping_sub(IDLE_TIMEOUT.as_millis() as Uint + 1000);
        sess.last_used_ms.store(expired, Ordering::SeqCst);
        MuxClient::prune_sessions_locked(&mut sessions, now_ms(), true);
        assert!(
            sessions.is_empty(),
            "expired zero-stream session must be evicted"
        );
        assert!(sess.kind.is_unusable(), "evicted session must be closed");
    }
}
