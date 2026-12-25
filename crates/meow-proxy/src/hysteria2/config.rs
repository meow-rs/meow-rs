#[derive(Clone, Default)]
pub struct Config {
    pub server_addr: String,
    pub server_name: String,
    pub auth: String,
    pub insecure: bool,
    pub rx_bps: u64,
    pub obfs: Option<ObfsConfig>,
    pub hop_ports: String,
    pub hop_interval_min_secs: u64,
    pub hop_interval_max_secs: u64,
    pub pin_sha256: String,
    /// Return after sending the request instead of waiting for the remote dial response.
    pub fast_open: bool,
    /// QUIC flow-control windows (mihomo's `*-receive-window`); `None` picks
    /// the default.
    pub windows: ReceiveWindows,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("server_addr", &self.server_addr)
            .field("server_name", &self.server_name)
            .field("auth", &"<redacted>")
            .field("insecure", &self.insecure)
            .field("rx_bps", &self.rx_bps)
            .field("obfs", &self.obfs)
            .field("hop_ports", &self.hop_ports)
            .field("hop_interval_min_secs", &self.hop_interval_min_secs)
            .field("hop_interval_max_secs", &self.hop_interval_max_secs)
            .field("pin_sha256", &self.pin_sha256)
            .field("fast_open", &self.fast_open)
            .field("windows", &self.windows)
            .finish()
    }
}

/// mihomo's `initial-/max-stream-receive-window` and
/// `initial-/max-connection-receive-window`, in bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReceiveWindows {
    pub initial_stream: Option<u64>,
    pub max_stream: Option<u64>,
    pub initial_conn: Option<u64>,
    pub max_conn: Option<u64>,
}

/// UDP datagram obfuscation below QUIC (`obfs:`).
#[derive(Clone)]
pub enum ObfsConfig {
    Salamander {
        password: String,
    },
    /// Salamander plus handshake fragmentation. The sizes are the resolved
    /// wire-datagram range (see [`super::gecko_packet_sizes`]).
    Gecko {
        password: String,
        min_packet_size: u16,
        max_packet_size: u16,
    },
}

impl std::fmt::Debug for ObfsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Salamander { .. } => f
                .debug_struct("Salamander")
                .field("password", &"<redacted>")
                .finish(),
            Self::Gecko {
                min_packet_size,
                max_packet_size,
                ..
            } => f
                .debug_struct("Gecko")
                .field("password", &"<redacted>")
                .field("min_packet_size", min_packet_size)
                .field("max_packet_size", max_packet_size)
                .finish(),
        }
    }
}
