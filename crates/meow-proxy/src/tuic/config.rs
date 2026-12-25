//! TUIC v5 client configuration.

use std::fmt;
use std::time::Duration;

/// TUIC UDP relay mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpRelayMode {
    /// QUIC DATAGRAM carrying `Packet` commands (TUIC `native`).
    Native,
    /// `Packet` commands sent on QUIC unidirectional streams (`quic`).
    Quic,
    /// sing-box `udp-over-stream`: UoT v2 framing over a TUIC Connect stream
    /// to `sp.v2.udp-over-tcp.arpa:0`.
    UdpOverStream,
}

/// Resolved TUIC v5 client configuration.
#[derive(Clone)]
pub struct Config {
    /// `host:port` of the TUIC server (SNI default host).
    pub server_addr: String,
    /// Optional `ip:` override for the dialed server address, keeping
    /// `server` for TLS SNI (mihomo parity).
    pub server_ip: Option<std::net::IpAddr>,
    /// TLS SNI / certificate hostname; empty uses the host part of `server_addr`.
    pub server_name: String,
    /// Disable SNI while still connecting to the configured host (mihomo
    /// parity: also skips certificate verification).
    pub disable_sni: bool,
    /// 16-byte UUID used as the TLS exporter label and Authenticate UUID.
    pub uuid: [u8; 16],
    /// Raw password used as the TLS exporter context.
    pub password: String,
    /// Skip certificate chain/hostname validation.
    pub insecure: bool,
    /// ALPN protocols advertised on the QUIC connection (default `h3`).
    pub alpn: Vec<Vec<u8>>,
    /// Congestion controller: `bbr`, `cubic`, or `new_reno`.
    pub congestion_control: String,
    /// UDP relay framing mode.
    pub udp_relay_mode: UdpRelayMode,
    /// Offer 0-RTT session resumption on reconnect.
    pub zero_rtt: bool,
    /// Interval between QUIC datagram heartbeats (`[5, 4]`).
    pub heartbeat_interval: Duration,
    /// Timeout for TCP open / UDP registration commands.
    pub request_timeout: Duration,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("server_addr", &self.server_addr)
            .field("server_ip", &self.server_ip)
            .field("server_name", &self.server_name)
            .field("disable_sni", &self.disable_sni)
            .field("uuid", &"<redacted>")
            .field("password", &"<redacted>")
            .field("insecure", &self.insecure)
            .field("alpn", &self.alpn)
            .field("congestion_control", &self.congestion_control)
            .field("udp_relay_mode", &self.udp_relay_mode)
            .field("zero_rtt", &self.zero_rtt)
            .field("heartbeat_interval", &self.heartbeat_interval)
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}
