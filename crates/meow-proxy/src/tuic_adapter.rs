//! TUIC v5 outbound proxy adapter.
//!
//! Adapts the in-tree `tuic` QUIC client to meow-rs' `ProxyAdapter` contracts.

use crate::tuic::{Config, Target, TuicClient, UdpRelayMode, UdpSession};
use crate::uot::{encode_uot_addr, encode_uot_addr_domain, read_uot_addr, read_uot_payload};
use async_trait::async_trait;
use meow_common::{
    AdapterType, MeowError, Metadata, Network, ProxyAdapter, ProxyConn, ProxyHealth,
    ProxyPacketConn,
};
use smol_str::SmolStr;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tracing::debug;

type Result<T> = meow_common::Result<T>;

/// Parsed `type: tuic` adapter options.
#[derive(Debug, Clone)]
pub struct TuicOptions {
    /// Proxy name.
    pub name: String,
    /// Server hostname or IP literal.
    pub server: String,
    /// Server UDP port.
    pub port: u16,
    /// TUIC UUID (canonical hyphenated or 32 hex chars).
    pub uuid: String,
    /// TUIC password.
    pub password: String,
    /// TLS SNI override.
    pub sni: Option<String>,
    /// Disable SNI on the TLS handshake (mihomo parity: also skips
    /// certificate verification).
    pub disable_sni: bool,
    /// Skip certificate verification.
    pub skip_cert_verify: bool,
    /// ALPN list; `None` uses `h3`.
    pub alpn: Option<Vec<String>>,
    /// Congestion controller (`bbr`, `cubic`, `new_reno`, `bbr_meta_v1`,
    /// `bbr_meta_v2`).
    pub congestion_controller: Option<String>,
    /// UDP relay mode (`native`, `quic`, or `udp-over-stream`).
    pub udp_relay_mode: Option<String>,
    /// Offer 0-RTT early data on reconnect.
    pub zero_rtt: bool,
    /// Heartbeat interval in milliseconds (mihomo default 10000).
    pub heartbeat_interval: Option<u64>,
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
        let congestion_control = self
            .congestion_controller
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let congestion_control = match congestion_control.as_str() {
            // mihomo's empty default leaves the QUIC default (cubic).
            "" | "cubic" => "cubic".to_string(),
            "new_reno" | "reno" => "new_reno".to_string(),
            "bbr" | "bbr2" | "bbr2_gcongestion" | "bbr_meta_v2" => "bbr".to_string(),
            "bbr_meta_v1" => {
                tracing::warn!(
                    "tuic[{}]: 'bbr_meta_v1' is approximated by BBRv2 (quiche)",
                    self.name
                );
                "bbr".to_string()
            }
            other => {
                return Err(format!(
                    "tuic[{}]: unsupported congestion-controller: {other}",
                    self.name
                ));
            }
        };
        let udp_relay_mode = match self
            .udp_relay_mode
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "" | "native" => UdpRelayMode::Native,
            "quic" => UdpRelayMode::Quic,
            "udp-over-stream" | "udp_over_stream" => UdpRelayMode::UdpOverStream,
            other => {
                return Err(format!(
                    "tuic[{}]: invalid udp-relay-mode: {other}",
                    self.name
                ));
            }
        };
        let heartbeat = self.heartbeat_interval.unwrap_or(10_000).max(1);
        let addr = format_server_addr(&self.server, self.port);
        let cfg = Config {
            server_addr: addr.clone(),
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

/// TUIC outbound adapter.
pub struct TuicAdapter {
    name: SmolStr,
    addr: String,
    udp_relay_mode: UdpRelayMode,
    health: ProxyHealth,
    client: Arc<TuicClient>,
}

impl TuicAdapter {
    /// Build a TUIC adapter from parsed options.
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
    inner: std::sync::Mutex<Pin<Box<crate::tuic::DuplexStream>>>,
    remote: String,
}

impl TuicConn {
    fn new(stream: crate::tuic::DuplexStream, remote: String) -> Self {
        Self {
            inner: std::sync::Mutex::new(Box::pin(stream)),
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
        let Ok(mut inner) = self.inner.lock() else {
            return Poll::Ready(Err(poisoned()));
        };
        inner.as_mut().poll_read(cx, buf)
    }
}

impl AsyncWrite for TuicConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let Ok(mut inner) = self.inner.lock() else {
            return Poll::Ready(Err(poisoned()));
        };
        inner.as_mut().poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let Ok(mut inner) = self.inner.lock() else {
            return Poll::Ready(Err(poisoned()));
        };
        inner.as_mut().poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let Ok(mut inner) = self.inner.lock() else {
            return Poll::Ready(Err(poisoned()));
        };
        inner.as_mut().poll_shutdown(cx)
    }
}

impl Unpin for TuicConn {}

impl ProxyConn for TuicConn {
    fn remote_destination(&self) -> String {
        self.remote.clone()
    }
}

const UOT_V2_DOMAIN: &str = "sp.v2.udp-over-tcp.arpa";

fn encode_uot_bind_request(metadata: &Metadata) -> Vec<u8> {
    let mut buf = Vec::with_capacity(20);
    buf.push(0);
    match metadata.dst_ip {
        Some(IpAddr::V4(v4)) => {
            buf.push(0x01);
            buf.extend_from_slice(&v4.octets());
        }
        Some(IpAddr::V6(v6)) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                buf.push(0x01);
                buf.extend_from_slice(&v4.octets());
            } else {
                buf.push(0x04);
                buf.extend_from_slice(&v6.octets());
            }
        }
        None => {
            let host = metadata.host.as_bytes();
            if host.is_empty() || host.len() > 255 {
                buf.push(0x01);
                buf.extend_from_slice(&Ipv4Addr::UNSPECIFIED.octets());
            } else {
                buf.push(0x03);
                buf.push(host.len() as u8);
                buf.extend_from_slice(host);
            }
        }
    }
    buf.extend_from_slice(&metadata.dst_port.to_be_bytes());
    buf
}

fn uot_error(context: &str, err: MeowError) -> MeowError {
    match err {
        MeowError::Io(e) => MeowError::Io(e),
        other => MeowError::Proxy(format!("tuic uot {context}: {other}")),
    }
}

struct TuicUotPacketConn {
    reader: tokio::sync::Mutex<tokio::io::ReadHalf<crate::tuic::DuplexStream>>,
    writer: tokio::sync::Mutex<tokio::io::WriteHalf<crate::tuic::DuplexStream>>,
    write_target: Option<(String, u16)>,
}

#[async_trait]
impl ProxyPacketConn for TuicUotPacketConn {
    fn udp_target_is_delegated(&self) -> bool {
        self.write_target.is_some()
    }

    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let mut reader = self.reader.lock().await;
        let addr = read_uot_addr(&mut *reader)
            .await
            .map_err(|e| uot_error("read address", e))?;
        let n = read_uot_payload(&mut *reader, buf)
            .await
            .map_err(|e| uot_error("read payload", e))?;
        Ok((n, addr))
    }

    async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> Result<usize> {
        let Ok(length) = u16::try_from(buf.len()) else {
            return Err(MeowError::Proxy(format!(
                "tuic uot: packet too large ({} > {})",
                buf.len(),
                u16::MAX
            )));
        };
        let mut frame = Vec::with_capacity(21 + buf.len());
        match &self.write_target {
            Some((host, port)) => encode_uot_addr_domain(&mut frame, host, *port),
            None => encode_uot_addr(&mut frame, addr),
        }
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(buf);
        let mut writer = self.writer.lock().await;
        writer.write_all(&frame).await.map_err(MeowError::Io)?;
        writer.flush().await.map_err(MeowError::Io)?;
        Ok(buf.len())
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
    }

    fn close(&self) -> Result<()> {
        Ok(())
    }
}

/// Packet connection backed by one TUIC UDP association.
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
        let delegated = match metadata.domain_udp_target() {
            Some((host, _port)) if host.len() > u8::MAX as usize => {
                return Err(MeowError::NotSupported(
                    "tuic: domain UDP target exceeds uot length prefix".into(),
                ));
            }
            Some((host, port)) => Some((host.to_string(), port)),
            None => None,
        };
        if self.udp_relay_mode == UdpRelayMode::UdpOverStream {
            let stream = self
                .client
                .tcp_connect(&Target::Domain(UOT_V2_DOMAIN.to_string(), 0))
                .await
                .map_err(|e| tuic_error("udp-over-stream dial", e))?;
            let (reader, mut writer) = tokio::io::split(stream);
            let request = encode_uot_bind_request(metadata);
            writer.write_all(&request).await.map_err(MeowError::Io)?;
            writer.flush().await.map_err(MeowError::Io)?;
            return Ok(Box::new(TuicUotPacketConn {
                reader: tokio::sync::Mutex::new(reader),
                writer: tokio::sync::Mutex::new(writer),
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

    #[test]
    fn parses_uuid_variants() {
        let dashed = parse_uuid("3c7b0f6e-2f19-4e7a-9f3b-5a1c8d2e6b40").unwrap();
        let compact = parse_uuid("3c7b0f6e2f194e7a9f3b5a1c8d2e6b40").unwrap();
        assert_eq!(dashed, compact);
        assert!(parse_uuid("not-a-uuid").is_err());
    }

    fn base_options() -> TuicOptions {
        TuicOptions {
            name: "n".into(),
            server: "127.0.0.1".into(),
            port: 443,
            uuid: "3c7b0f6e-2f19-4e7a-9f3b-5a1c8d2e6b40".into(),
            password: "secret".into(),
            sni: None,
            disable_sni: false,
            skip_cert_verify: false,
            alpn: None,
            congestion_controller: None,
            udp_relay_mode: None,
            zero_rtt: false,
            heartbeat_interval: None,
        }
    }

    #[test]
    fn rejects_unsupported_udp_relay_mode() {
        let mut options = base_options();
        options.udp_relay_mode = Some("bogus".into());
        assert!(options.into_tuic_config().is_err());
    }

    #[test]
    fn defaults_follow_mihomo() {
        let (_, cfg) = base_options().into_tuic_config().unwrap();
        assert_eq!(cfg.congestion_control, "cubic");
        assert_eq!(cfg.heartbeat_interval, Duration::from_millis(10_000));
        assert_eq!(cfg.udp_relay_mode, UdpRelayMode::Native);
        assert!(!cfg.insecure);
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
    fn maps_mihomo_congestion_controllers() {
        for (input, expected) in [
            ("cubic", "cubic"),
            ("new_reno", "new_reno"),
            ("bbr", "bbr"),
            ("bbr_meta_v1", "bbr"),
            ("bbr_meta_v2", "bbr"),
        ] {
            let mut options = base_options();
            options.congestion_controller = Some(input.into());
            let (_, cfg) = options.into_tuic_config().unwrap();
            assert_eq!(cfg.congestion_control, expected, "{input}");
        }
    }
}
