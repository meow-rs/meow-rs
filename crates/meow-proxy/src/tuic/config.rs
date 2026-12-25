use std::fmt;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpRelayMode {
    Native,
    Quic,
    /// sing-box UoT v2 over a Connect stream to `sp.v2.udp-over-tcp.arpa:0`.
    UdpOverStream,
}

#[derive(Clone)]
pub struct Config {
    pub server_addr: String,
    /// Optional `ip:` dial override; `server_addr` still supplies the default TLS SNI.
    pub server_ip: Option<std::net::IpAddr>,
    pub server_name: String,
    /// Mihomo parity: disabling SNI also skips certificate verification.
    pub disable_sni: bool,
    pub uuid: [u8; 16],
    pub password: String,
    pub insecure: bool,
    pub alpn: Vec<Vec<u8>>,
    pub congestion_control: String,
    pub udp_relay_mode: UdpRelayMode,
    pub zero_rtt: bool,
    pub heartbeat_interval: Duration,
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
