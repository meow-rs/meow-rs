//! TUIC v5 outbound proxy adapter.
//!
//! Adapts the in-tree `tuic` QUIC client to meow-rs' `ProxyAdapter` contracts.

use crate::tuic::{Config, Target, TuicClient, UdpRelayMode, UdpSession};
use crate::uot::{
    encode_uot_addr, encode_uot_addr_domain, encode_uot_bind_request, read_uot_addr,
    read_uot_payload,
};
use async_trait::async_trait;
use bytes::BytesMut;
use meow_common::{
    AdapterType, ConnReadHalf, ConnWriteHalf, MeowError, Metadata, Network, ProxyAdapter,
    ProxyConn, ProxyHealth, ProxyPacketConn, WriteBytes,
};
use smol_str::SmolStr;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tracing::debug;

type Result<T> = meow_common::Result<T>;

/// Upper bound for `heartbeat-interval` so an absurd config value cannot
/// overflow `tokio::time::Instant + Duration` when the driver arms its timer.
const MAX_HEARTBEAT_MILLIS: u64 = 24 * 60 * 60 * 1000;
/// Lower bound for `heartbeat-interval` so a subscription cannot make every
/// connection emit a packet per millisecond.
const MIN_HEARTBEAT_MILLIS: u64 = 100;

/// TUIC congestion controller (mihomo `congestion-controller`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TuicCongestionController {
    #[default]
    Cubic,
    NewReno,
    Bbr,
    BbrMetaV1,
    BbrMetaV2,
}

/// TUIC UDP relay mode. Only `Native`/`Quic` are selectable through
/// `udp-relay-mode`; `UdpOverStream` is chosen exclusively by the
/// `udp-over-stream` (+ `udp-over-stream-version: 2`) config contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TuicUdpRelayMode {
    #[default]
    Native,
    Quic,
    UdpOverStream,
}

#[derive(Clone)]
pub struct TuicOptions {
    pub name: String,
    pub server: String,
    pub port: u16,
    /// Optional `ip` dial override; `server` still supplies the default TLS SNI.
    pub ip: Option<std::net::IpAddr>,
    pub uuid: String,
    pub password: String,
    pub sni: Option<String>,
    /// Mihomo parity: disabling SNI also skips certificate verification.
    pub disable_sni: bool,
    pub skip_cert_verify: bool,
    pub alpn: Option<Vec<String>>,
    pub congestion_controller: TuicCongestionController,
    pub udp_relay_mode: TuicUdpRelayMode,
    pub zero_rtt: bool,
    /// Milliseconds (mihomo default 10000).
    pub heartbeat_interval: Option<u64>,
}

impl std::fmt::Debug for TuicOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TuicOptions")
            .field("name", &self.name)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("ip", &self.ip)
            .field("uuid", &"<redacted>")
            .field("password", &"<redacted>")
            .field("sni", &self.sni)
            .field("disable_sni", &self.disable_sni)
            .field("skip_cert_verify", &self.skip_cert_verify)
            .field("alpn", &self.alpn)
            .field("congestion_controller", &self.congestion_controller)
            .field("udp_relay_mode", &self.udp_relay_mode)
            .field("zero_rtt", &self.zero_rtt)
            .field("heartbeat_interval", &self.heartbeat_interval)
            .finish()
    }
}

impl TuicOptions {
    fn into_tuic_config(self) -> std::result::Result<(String, Config), String> {
        if self.port == 0 {
            return Err(format!("tuic[{}]: port must be non-zero", self.name));
        }
        if self.password.is_empty() {
            return Err(format!("tuic[{}]: password must not be empty", self.name));
        }
        let uuid = parse_uuid(&self.uuid)
            .map_err(|e| format!("tuic[{}]: invalid uuid: {e}", self.name))?;
        let mut alpn = Vec::new();
        if let Some(values) = self.alpn {
            for value in values {
                let trimmed = value.trim();
                if trimmed.is_empty() || trimmed.len() > 255 {
                    return Err(format!("tuic[{}]: invalid alpn entry", self.name));
                }
                alpn.push(trimmed.as_bytes().to_vec());
            }
            if alpn.is_empty() {
                return Err(format!("tuic[{}]: alpn must not be empty", self.name));
            }
        }
        let congestion_control = match self.congestion_controller {
            // mihomo's empty default leaves the QUIC default (cubic).
            TuicCongestionController::Cubic => "cubic".to_string(),
            TuicCongestionController::NewReno => "new_reno".to_string(),
            TuicCongestionController::Bbr | TuicCongestionController::BbrMetaV2 => {
                "bbr".to_string()
            }
            TuicCongestionController::BbrMetaV1 => {
                tracing::warn!(
                    "tuic[{}]: 'bbr_meta_v1' is approximated by BBRv2 (quiche)",
                    self.name
                );
                "bbr".to_string()
            }
        };
        let udp_relay_mode = match self.udp_relay_mode {
            TuicUdpRelayMode::Native => UdpRelayMode::Native,
            TuicUdpRelayMode::Quic => UdpRelayMode::Quic,
            TuicUdpRelayMode::UdpOverStream => UdpRelayMode::UdpOverStream,
        };
        let heartbeat_ms = self.heartbeat_interval.unwrap_or(10_000);
        if heartbeat_ms < MIN_HEARTBEAT_MILLIS {
            tracing::warn!(
                "tuic[{}]: 'heartbeat-interval' {heartbeat_ms}ms below \
                 {MIN_HEARTBEAT_MILLIS}ms, clamped",
                self.name
            );
        }
        if heartbeat_ms > MAX_HEARTBEAT_MILLIS {
            tracing::warn!(
                "tuic[{}]: 'heartbeat-interval' {heartbeat_ms}ms exceeds \
                 {MAX_HEARTBEAT_MILLIS}ms, clamped",
                self.name
            );
        }
        let heartbeat = heartbeat_ms.clamp(MIN_HEARTBEAT_MILLIS, MAX_HEARTBEAT_MILLIS);
        if self.disable_sni && !self.skip_cert_verify {
            tracing::warn!(
                "tuic[{}]: 'disable-sni' also skips certificate verification (mihomo parity)",
                self.name
            );
        }
        let addr = format_server_addr(&self.server, self.port);
        let cfg = Config {
            server_addr: addr.clone(),
            server_ip: self.ip,
            server_name: self.sni.unwrap_or_default(),
            disable_sni: self.disable_sni,
            uuid,
            password: self.password,
            // mihomo parity: `disable-sni` also sets InsecureSkipVerify.
            insecure: self.skip_cert_verify || self.disable_sni,
            alpn,
            congestion_control,
            udp_relay_mode,
            zero_rtt: self.zero_rtt,
            heartbeat_interval: Duration::from_millis(heartbeat),
            request_timeout: Duration::from_secs(10),
        };
        Ok((addr, cfg))
    }
}

fn format_server_addr(server: &str, port: u16) -> String {
    let host = server.trim();
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = host.parse::<IpAddr>() {
        return SocketAddr::new(ip, port).to_string();
    }
    format!("{host}:{port}")
}

fn parse_uuid(text: &str) -> std::result::Result<[u8; 16], String> {
    let compact: String = text
        .trim()
        .chars()
        .filter(|c| *c != '-')
        .flat_map(char::to_lowercase)
        .collect();
    if compact.len() != 32 || !compact.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected 32 hex characters (UUID)".to_string());
    }
    let mut bytes = [0u8; 16];
    for (index, byte) in bytes.iter_mut().enumerate() {
        let high = hex_value(compact.as_bytes()[index * 2])?;
        let low = hex_value(compact.as_bytes()[index * 2 + 1])?;
        *byte = (high << 4) | low;
    }
    Ok(bytes)
}

fn hex_value(byte: u8) -> std::result::Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err("invalid hex digit".to_string()),
    }
}

pub struct TuicAdapter {
    name: SmolStr,
    addr: String,
    udp_relay_mode: UdpRelayMode,
    health: ProxyHealth,
    client: Arc<TuicClient>,
}

impl TuicAdapter {
    pub fn new(
        options: TuicOptions,
        dialer: Option<Arc<dyn crate::dialer::TcpDialer>>,
    ) -> std::result::Result<Self, String> {
        let name = options.name.clone();
        let connections = crate::tuic::DEFAULT_QUIC_CONNECTIONS;
        let (addr, cfg) = options.into_tuic_config()?;
        let udp_relay_mode = cfg.udp_relay_mode;
        let client = match dialer.filter(|d| d.is_proxy()) {
            Some(dialer) => TuicClient::with_dialer(cfg, dialer, connections),
            None => TuicClient::new(cfg, connections),
        };
        Ok(Self {
            name: SmolStr::from(name),
            addr,
            udp_relay_mode,
            health: ProxyHealth::new(),
            client: Arc::new(client),
        })
    }

    #[doc(hidden)]
    pub fn with_test_timeouts(
        options: TuicOptions,
        idle_timeout: Duration,
        orphan_fin_grace: Duration,
    ) -> std::result::Result<Self, String> {
        let name = options.name.clone();
        let (addr, cfg) = options.into_tuic_config()?;
        let udp_relay_mode = cfg.udp_relay_mode;
        let client = TuicClient::new(cfg, 1)
            .with_idle_timeout(idle_timeout)
            .with_orphan_fin_grace(orphan_fin_grace);
        Ok(Self {
            name: SmolStr::from(name),
            addr,
            udp_relay_mode,
            health: ProxyHealth::new(),
            client: Arc::new(client),
        })
    }
}

fn target_from_metadata(metadata: &Metadata) -> Result<Target> {
    if metadata.dst_port == 0 {
        return Err(MeowError::Proxy(
            "tuic: metadata has no destination port".into(),
        ));
    }
    if !metadata.host.is_empty() {
        return Target::from_host_port(&metadata.host, metadata.dst_port)
            .map_err(|e| MeowError::Proxy(format!("tuic: {e}")));
    }
    if let Some(ip) = metadata.dst_ip {
        return Ok(Target::Ip(SocketAddr::new(ip, metadata.dst_port)));
    }
    Err(MeowError::Proxy("tuic: metadata has no destination".into()))
}

fn tuic_error(context: &str, err: crate::tuic::Error) -> MeowError {
    match err {
        crate::tuic::Error::Io(e) => MeowError::Io(e),
        other => MeowError::Proxy(format!("tuic {context}: {other}")),
    }
}

struct TuicConn {
    inner: crate::tuic::DuplexStream,
    remote: String,
}

impl TuicConn {
    fn new(stream: crate::tuic::DuplexStream, remote: String) -> Self {
        Self {
            inner: stream,
            remote,
        }
    }
}

fn poisoned() -> std::io::Error {
    std::io::Error::other("tuic stream mutex poisoned")
}

impl AsyncRead for TuicConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TuicConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl WriteBytes for TuicConn {
    fn poll_write_bytes(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_write_bytes(cx, bytes)
    }
}

impl Unpin for TuicConn {}

impl ProxyConn for TuicConn {
    fn remote_destination(&self) -> String {
        self.remote.clone()
    }

    fn write_bytes(&mut self) -> Option<&mut dyn WriteBytes> {
        Some(self)
    }

    fn can_split(&self) -> bool {
        true
    }

    fn into_split(self: Box<Self>) -> Option<(Box<dyn ConnReadHalf>, Box<dyn ConnWriteHalf>)> {
        let (read, write) = self.inner.into_split();
        Some((Box::new(read), Box::new(write)))
    }
}

const UOT_V2_DOMAIN: &str = "sp.v2.udp-over-tcp.arpa";

fn uot_error(context: &str, err: MeowError) -> MeowError {
    match err {
        MeowError::Io(e) => MeowError::Io(e),
        other => MeowError::Proxy(format!("tuic uot {context}: {other}")),
    }
}

/// Read one UoT v2 frame from a stream-framed TUIC Connect stream.
/// Cancellation/error mid-frame poisons the conn via `PoisonOnIncomplete`
/// because consumed bytes cannot be un-read.
async fn read_uot_packet<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    poisoned: &AtomicBool,
) -> Result<(usize, SocketAddr)> {
    crate::check_not_desynced(poisoned)?;
    let mut guard = crate::PoisonOnIncomplete::new(poisoned);
    let addr = read_uot_addr(reader)
        .await
        .map_err(|e| uot_error("read address", e))?;
    let n = read_uot_payload(reader, buf)
        .await
        .map_err(|e| uot_error("read payload", e))?;
    guard.complete = true;
    Ok((n, addr))
}

/// Write one UoT v2 frame; `DuplexStream::poll_write` chunks writes at
/// 64 KiB, so cancellation mid-frame must poison the stream as well.
async fn write_uot_packet<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    buf: &[u8],
    addr: &SocketAddr,
    write_target: Option<&(String, u16)>,
    poisoned: &AtomicBool,
) -> Result<usize> {
    crate::check_not_desynced(poisoned)?;
    let Ok(length) = u16::try_from(buf.len()) else {
        return Err(MeowError::Io(meow_common::per_packet_payload_budget_error(
            "tuic uot: packet too large",
        )));
    };
    let mut frame = Vec::with_capacity(21 + buf.len());
    match write_target {
        Some((host, port)) => encode_uot_addr_domain(&mut frame, host, *port),
        None => encode_uot_addr(&mut frame, addr),
    }
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(buf);
    let mut guard = crate::PoisonOnIncomplete::new(poisoned);
    writer.write_all(&frame).await.map_err(MeowError::Io)?;
    guard.complete = true;
    Ok(buf.len())
}

/// Close/wake controls shared between the UoT packet conn and the stream
/// wrapper so `close()` can unblock parked `read_packet` and `write_packet` calls.
struct UotControls {
    closed: AtomicBool,
    fin: crate::tuic::DuplexFin,
    waker: std::sync::Mutex<Option<std::task::Waker>>,
    write_waker: std::sync::Mutex<Option<std::task::Waker>>,
}

impl UotControls {
    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.fin.request_shutdown();
        let waker = self.waker.lock().ok().and_then(|mut slot| slot.take());
        if let Some(waker) = waker {
            waker.wake();
        }
        let write_waker = self
            .write_waker
            .lock()
            .ok()
            .and_then(|mut slot| slot.take());
        if let Some(waker) = write_waker {
            waker.wake();
        }
    }

    async fn quiesce(&self) {
        self.fin.quiesce().await;
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

struct TuicUotStream {
    inner: Pin<Box<crate::tuic::DuplexStream>>,
    controls: Arc<UotControls>,
}

impl TuicUotStream {
    fn new(stream: crate::tuic::DuplexStream, controls: Arc<UotControls>) -> Self {
        Self {
            inner: Box::pin(stream),
            controls,
        }
    }
}

impl AsyncRead for TuicUotStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.controls.is_closed() {
            return Poll::Ready(Err(std::io::ErrorKind::ConnectionAborted.into()));
        }
        let poll = this.inner.as_mut().poll_read(cx, buf);
        if poll.is_pending() {
            let Ok(mut slot) = this.controls.waker.lock() else {
                return Poll::Ready(Err(poisoned()));
            };
            *slot = Some(cx.waker().clone());
            if this.controls.is_closed() {
                // `close()` ran before our waker was registered; wake
                // ourselves by failing the read instead of parking forever.
                slot.take();
                drop(slot);
                return Poll::Ready(Err(std::io::ErrorKind::ConnectionAborted.into()));
            }
        }
        poll
    }
}

impl AsyncWrite for TuicUotStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.controls.is_closed() {
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        let poll = this.inner.as_mut().poll_write(cx, buf);
        if poll.is_pending() {
            let Ok(mut slot) = this.controls.write_waker.lock() else {
                return Poll::Ready(Err(poisoned()));
            };
            *slot = Some(cx.waker().clone());
            if this.controls.is_closed() {
                slot.take();
                drop(slot);
                return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
            }
        }
        poll
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.controls.is_closed() {
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        let poll = this.inner.as_mut().poll_flush(cx);
        if poll.is_pending() {
            let Ok(mut slot) = this.controls.write_waker.lock() else {
                return Poll::Ready(Err(poisoned()));
            };
            *slot = Some(cx.waker().clone());
            if this.controls.is_closed() {
                slot.take();
                drop(slot);
                return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
            }
        }
        poll
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.get_mut().inner.as_mut().poll_shutdown(cx)
    }
}

impl Unpin for TuicUotStream {}

struct TuicUotPacketConn {
    reader: tokio::sync::Mutex<tokio::io::ReadHalf<TuicUotStream>>,
    writer: tokio::sync::Mutex<tokio::io::WriteHalf<TuicUotStream>>,
    controls: Arc<UotControls>,
    poisoned: AtomicBool,
    write_target: Option<(String, u16)>,
}

impl TuicUotPacketConn {
    fn check_open(&self) -> Result<()> {
        if self.controls.is_closed() {
            return Err(MeowError::Proxy("tuic uot: session closed".into()));
        }
        crate::check_not_desynced(&self.poisoned)
    }
}

#[async_trait]
impl ProxyPacketConn for TuicUotPacketConn {
    fn udp_target_is_delegated(&self) -> bool {
        self.write_target.is_some()
    }

    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        self.check_open()?;
        let mut reader = self.reader.lock().await;
        self.check_open()?;
        read_uot_packet(&mut *reader, buf, &self.poisoned).await
    }

    async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> Result<usize> {
        self.check_open()?;
        let mut writer = self.writer.lock().await;
        self.check_open()?;
        write_uot_packet(
            &mut *writer,
            buf,
            addr,
            self.write_target.as_ref(),
            &self.poisoned,
        )
        .await
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
    }

    fn close(&self) -> Result<()> {
        self.controls.close();
        self.poisoned.store(true, Ordering::Release);
        Ok(())
    }

    async fn writes_quiesced(&self) {
        let _ = self.close();
        self.controls.quiesce().await;
    }
}

impl Drop for TuicUotPacketConn {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

pub struct TuicPacketConn {
    session: Arc<UdpSession>,
    write_target: Option<Target>,
}

#[async_trait]
impl ProxyPacketConn for TuicPacketConn {
    fn udp_target_is_delegated(&self) -> bool {
        self.write_target.is_some()
    }

    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let Some(item) = self.session.recv().await else {
            return Err(MeowError::Proxy("tuic udp: session closed".into()));
        };
        let n = item.data.len().min(buf.len());
        buf[..n].copy_from_slice(&item.data[..n]);
        Ok((n, item.addr))
    }

    async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> Result<usize> {
        let target = match &self.write_target {
            Some(target) => target.clone(),
            None => Target::Ip(*addr),
        };
        self.session
            .send(buf, &target)
            .await
            .map_err(|e| tuic_error("udp send", e))
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
    }

    fn close(&self) -> Result<()> {
        self.session.close();
        Ok(())
    }

    async fn writes_quiesced(&self) {
        let _ = self.close();
        self.session.quiesce().await;
    }
}

#[async_trait]
impl ProxyAdapter for TuicAdapter {
    fn name(&self) -> &str {
        &self.name
    }

    fn adapter_type(&self) -> AdapterType {
        AdapterType::Tuic
    }

    fn addr(&self) -> &str {
        &self.addr
    }

    fn support_udp(&self) -> bool {
        // mihomo hardcodes TUIC UDP capability (`udp: false` is ignored).
        true
    }

    fn dialer_hop_network(&self, _flow: Network) -> Network {
        Network::Udp
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let target = target_from_metadata(metadata)?;
        debug!(
            "tuic: connecting to {} via {}",
            target.authority(),
            self.addr
        );
        let stream = self
            .client
            .tcp_connect(&target)
            .await
            .map_err(|e| tuic_error("tcp connect", e))?;
        Ok(Box::new(TuicConn::new(stream, target.authority())))
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        let delegated = metadata
            .domain_udp_target()
            .map(|(host, port)| (host.to_string(), port));
        if let Some((host, _)) = &delegated {
            if host.len() > u8::MAX as usize {
                return Err(MeowError::NotSupported(
                    "tuic: domain UDP target exceeds 255-byte address field".into(),
                ));
            }
        }
        if self.udp_relay_mode == UdpRelayMode::UdpOverStream {
            let stream = self
                .client
                .tcp_connect(&Target::Domain(UOT_V2_DOMAIN.to_string(), 0))
                .await
                .map_err(|e| tuic_error("udp-over-stream dial", e))?;
            let controls = Arc::new(UotControls {
                closed: AtomicBool::new(false),
                fin: stream.fin_handle(),
                waker: std::sync::Mutex::new(None),
                write_waker: std::sync::Mutex::new(None),
            });
            let wrapped = TuicUotStream::new(stream, Arc::clone(&controls));
            let (reader, mut writer) = tokio::io::split(wrapped);
            let request = encode_uot_bind_request(metadata);
            writer.write_all(&request).await.map_err(MeowError::Io)?;
            return Ok(Box::new(TuicUotPacketConn {
                reader: tokio::sync::Mutex::new(reader),
                writer: tokio::sync::Mutex::new(writer),
                controls,
                poisoned: AtomicBool::new(false),
                write_target: delegated,
            }));
        }
        let write_target = delegated.map(|(host, port)| Target::Domain(host, port));
        let session = self
            .client
            .udp_session()
            .await
            .map_err(|e| tuic_error("udp associate", e))?;
        Ok(Box::new(TuicPacketConn {
            session: Arc::new(session),
            write_target,
        }))
    }

    fn reset_sessions(&self) {
        self.client.reset();
    }

    fn health(&self) -> &ProxyHealth {
        &self.health
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_options() -> TuicOptions {
        TuicOptions {
            name: "n".into(),
            server: "127.0.0.1".into(),
            port: 443,
            ip: None,
            uuid: "3c7b0f6e-2f19-4e7a-9f3b-5a1c8d2e6b40".into(),
            password: "secret".into(),
            sni: None,
            disable_sni: false,
            skip_cert_verify: false,
            alpn: None,
            congestion_controller: TuicCongestionController::Cubic,
            udp_relay_mode: TuicUdpRelayMode::Native,
            zero_rtt: false,
            heartbeat_interval: None,
        }
    }

    #[test]
    fn parses_uuid_variants() {
        let dashed = parse_uuid("3c7b0f6e-2f19-4e7a-9f3b-5a1c8d2e6b40").unwrap();
        let compact = parse_uuid("3c7b0f6e2f194e7a9f3b5a1c8d2e6b40").unwrap();
        assert_eq!(dashed, compact);
        assert!(parse_uuid("not-a-uuid").is_err());
    }

    #[test]
    fn defaults_follow_mihomo() {
        let (_, cfg) = base_options().into_tuic_config().unwrap();
        assert_eq!(cfg.congestion_control, "cubic");
        assert_eq!(cfg.heartbeat_interval, Duration::from_millis(10_000));
        assert_eq!(cfg.udp_relay_mode, UdpRelayMode::Native);
        assert!(!cfg.insecure);
        assert_eq!(cfg.server_ip, None);
    }

    #[test]
    fn disable_sni_also_skips_verification() {
        let mut options = base_options();
        options.disable_sni = true;
        let (_, cfg) = options.into_tuic_config().unwrap();
        assert!(cfg.disable_sni);
        assert!(cfg.insecure);
    }

    #[test]
    fn clamps_absurd_heartbeat_interval() {
        let mut options = base_options();
        options.heartbeat_interval = Some(u64::MAX);
        let (_, cfg) = options.into_tuic_config().unwrap();
        assert_eq!(
            cfg.heartbeat_interval,
            Duration::from_millis(MAX_HEARTBEAT_MILLIS)
        );
        let mut options = base_options();
        options.heartbeat_interval = Some(1);
        let (_, cfg) = options.into_tuic_config().unwrap();
        assert_eq!(
            cfg.heartbeat_interval,
            Duration::from_millis(MIN_HEARTBEAT_MILLIS)
        );
    }

    #[test]
    fn maps_mihomo_congestion_controllers() {
        for (input, expected) in [
            (TuicCongestionController::Cubic, "cubic"),
            (TuicCongestionController::NewReno, "new_reno"),
            (TuicCongestionController::Bbr, "bbr"),
            (TuicCongestionController::BbrMetaV1, "bbr"),
            (TuicCongestionController::BbrMetaV2, "bbr"),
        ] {
            let mut options = base_options();
            options.congestion_controller = input;
            let (_, cfg) = options.into_tuic_config().unwrap();
            assert_eq!(cfg.congestion_control, expected, "{input:?}");
        }
    }

    #[test]
    fn ip_override_is_passed_to_config() {
        let mut options = base_options();
        options.ip = Some("203.0.113.5".parse().unwrap());
        let (_, cfg) = options.into_tuic_config().unwrap();
        assert_eq!(cfg.server_ip, Some("203.0.113.5".parse().unwrap()));
        assert_eq!(cfg.server_addr, "127.0.0.1:443");
    }

    #[tokio::test]
    async fn uot_read_cancel_poisons_the_conn() {
        use tokio::io::AsyncWriteExt;
        let (mut writer, mut reader) = tokio::io::duplex(64);
        let poisoned = AtomicBool::new(false);
        writer.write_all(&[0x00]).await.unwrap(); // partial UoT address header
        let mut buf = [0u8; 32];
        let mut fut = Box::pin(read_uot_packet(&mut reader, &mut buf, &poisoned));
        assert!(tokio::time::timeout(Duration::from_millis(20), &mut fut)
            .await
            .is_err());
        drop(fut);
        assert!(poisoned.load(Ordering::Acquire), "mid-frame read poisons");
        let err = read_uot_packet(&mut reader, &mut buf, &poisoned)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("desynced"), "{err}");
    }

    #[tokio::test]
    async fn uot_close_wakes_a_parked_read_and_poisons() {
        let (stream, input) = crate::tuic::DuplexStream::test_stream();
        let controls = Arc::new(UotControls {
            closed: AtomicBool::new(false),
            fin: stream.fin_handle(),
            waker: std::sync::Mutex::new(None),
            write_waker: std::sync::Mutex::new(None),
        });
        let wrapped = TuicUotStream::new(stream, Arc::clone(&controls));
        let (mut reader, _writer) = tokio::io::split(wrapped);
        let poisoned = AtomicBool::new(false);
        input.send_data(vec![0x00]).await;
        let mut buf = [0u8; 32];
        let mut fut = Box::pin(read_uot_packet(&mut reader, &mut buf, &poisoned));
        assert!(tokio::time::timeout(Duration::from_millis(20), &mut fut)
            .await
            .is_err());
        controls.close();
        let result = tokio::time::timeout(Duration::from_millis(500), fut)
            .await
            .expect("close must wake the parked read");
        assert!(result.is_err(), "closed UoT stream must fail the read");
        assert!(poisoned.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn long_domain_udp_target_is_refused_before_dial() {
        let adapter = TuicAdapter::new(base_options(), None).unwrap();
        let metadata = Metadata {
            network: Network::Udp,
            host: "a".repeat(256).into(),
            dst_port: 53,
            ..Default::default()
        };
        let Err(err) = adapter.dial_udp(&metadata).await else {
            panic!("long domain UDP target must be refused");
        };
        assert!(
            matches!(err, MeowError::NotSupported(_)),
            "must refuse for chained fallback: {err}"
        );
    }

    #[tokio::test]
    async fn uot_write_cancel_poisons_the_conn() {
        let (mut writer, _reader) = tokio::io::duplex(4);
        let poisoned = AtomicBool::new(false);
        let addr: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let mut fut = Box::pin(write_uot_packet(
            &mut writer,
            &[0xab; 64],
            &addr,
            None,
            &poisoned,
        ));
        assert!(tokio::time::timeout(Duration::from_millis(20), &mut fut)
            .await
            .is_err());
        drop(fut);
        assert!(poisoned.load(Ordering::Acquire), "mid-frame write poisons");
        let err = write_uot_packet(&mut writer, b"x", &addr, None, &poisoned)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("desynced"), "{err}");
    }

    #[test]
    fn debug_redacts_uuid_and_password() {
        let mut opts = base_options();
        opts.password = "super-secret-tuic-password".into();
        let opts_dbg = format!("{opts:?}");
        assert!(
            !opts_dbg.contains("super-secret-tuic-password"),
            "{opts_dbg}"
        );
        assert!(!opts_dbg.contains(&opts.uuid), "{opts_dbg}");

        let (_, cfg) = opts.into_tuic_config().unwrap();
        let cfg_dbg = format!("{cfg:?}");
        assert!(!cfg_dbg.contains("super-secret-tuic-password"), "{cfg_dbg}");
    }

    #[tokio::test]
    async fn oversize_udp_writes_classify_as_payload_budget_error() {
        let (mut writer, _reader) = tokio::io::duplex(64);
        let poisoned = AtomicBool::new(false);
        let addr: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let big = vec![0u8; usize::from(u16::MAX) + 1];
        let uot_err = write_uot_packet(&mut writer, &big, &addr, None, &poisoned)
            .await
            .unwrap_err();
        assert!(
            uot_err.is_per_packet_payload_budget(),
            "UoT oversize must classify as payload budget error, got {uot_err:?}"
        );

        let quic_err =
            crate::tuic::proto::encode_packet_single(1, 1, &Target::Ip(addr), &big).unwrap_err();
        let mapped = tuic_error("udp send", quic_err);
        assert!(
            mapped.is_per_packet_payload_budget(),
            "QUIC mode oversize must classify as payload budget error, got {mapped:?}"
        );

        let native_err =
            crate::tuic::proto::encode_packets(1, 1, &Target::Ip(addr), &big, 1200).unwrap_err();
        let native_mapped = tuic_error("udp send", native_err);
        assert!(
            native_mapped.is_per_packet_payload_budget(),
            "native mode >65535 B must classify as payload budget error, got {native_mapped:?}"
        );

        let many_frags_err =
            crate::tuic::proto::encode_packets(1, 1, &Target::Ip(addr), &[0u8; 20_000], 60)
                .unwrap_err();
        let many_frags_mapped = tuic_error("udp send", many_frags_err);
        assert!(
            many_frags_mapped.is_per_packet_payload_budget(),
            "native mode >255 fragments must classify as payload budget error, got {many_frags_mapped:?}"
        );
    }

    #[tokio::test]
    async fn tuic_conn_supports_zero_copy_write_bytes_and_lock_free_split() {
        use tokio::io::AsyncReadExt;

        let (stream, mut input) = crate::tuic::DuplexStream::test_stream();
        let mut boxed: Box<dyn ProxyConn> =
            Box::new(TuicConn::new(stream, "example.com:443".into()));
        assert!(boxed.can_split());
        assert!(boxed.write_bytes().is_some());

        let (mut rd, mut wr) = boxed.into_split().expect("TuicConn must split");
        input.send_data(b"pong".to_vec()).await;
        let mut read_buf = [0u8; 4];
        rd.read_exact(&mut read_buf).await.unwrap();
        assert_eq!(&read_buf, b"pong");

        let slab = BytesMut::from(&b"hello-zero-copy"[..]);
        let ptr = slab.as_ptr();
        let mut slot = Some(slab);
        let wb = wr
            .write_bytes()
            .expect("split write half supports WriteBytes");
        std::future::poll_fn(|cx| Pin::new(&mut *wb).poll_write_bytes(cx, &mut slot))
            .await
            .unwrap();
        assert!(slot.is_none());
        match input.cmd_rx.recv().await {
            Some(crate::tuic::Cmd::Write { data, .. }) => {
                assert_eq!(&data[..], b"hello-zero-copy");
                assert_eq!(data.as_ptr(), ptr);
            }
            _ => panic!("expected Cmd::Write"),
        }
    }

    #[tokio::test]
    async fn uot_close_wakes_a_parked_write() {
        let (stream, _input) = crate::tuic::DuplexStream::test_stream();
        let controls = Arc::new(UotControls {
            closed: AtomicBool::new(false),
            fin: stream.fin_handle(),
            waker: std::sync::Mutex::new(None),
            write_waker: std::sync::Mutex::new(None),
        });
        let wrapped = TuicUotStream::new(stream, Arc::clone(&controls));
        let (_reader, mut writer) = tokio::io::split(wrapped);
        let poisoned = AtomicBool::new(false);
        let addr: SocketAddr = "127.0.0.1:53".parse().unwrap();
        // `test_stream()` has a 1024-byte write semaphore; writing 2048 B parks in poll_write.
        let mut fut = Box::pin(write_uot_packet(
            &mut writer,
            &[0xcd; 2048],
            &addr,
            None,
            &poisoned,
        ));
        assert!(tokio::time::timeout(Duration::from_millis(20), &mut fut)
            .await
            .is_err());
        controls.close();
        let result = tokio::time::timeout(Duration::from_millis(500), fut)
            .await
            .expect("close must wake a parked write_packet");
        assert!(result.is_err(), "closed UoT stream must fail the write");
    }
}
