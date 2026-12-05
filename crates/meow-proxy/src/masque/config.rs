//! The typed runtime shape of a `type: masque` node. The YAML parser
//! (spec §2) produces this in the config milestone; the adapter only
//! ever sees the validated form.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use super::{ClientIdentity, ServerPin};

/// Spec §2 defaults, applied by the parser; documented here so the
/// runtime contract is one lookup away.
pub const DEFAULT_SNI: &str = "consumer-masque.cloudflareclient.com";
pub const DEFAULT_MTU: usize = 1280;
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The WG pump's chained-path buffer size: a MASQUE session is always
/// a chained transport (the endpoint itself is UDP), so the smaller
/// per-direction TCP buffer applies — 64 KiB.
pub(crate) const TCP_SOCKET_BUF: usize = 256 * 1024;

pub struct MasqueConfig {
    pub name: String,
    pub server: String,
    pub port: u16,
    /// TLS ClientHello SNI only — never the endpoint, the HTTP
    /// authority or the pin (spec §2 `sni`).
    pub sni: String,
    pub identity: ClientIdentity,
    pub pin: ServerPin,
    /// Inner tunnel addresses per family; at least one is set (parser
    /// enforced). The host bits of the configured CIDR become the `/32`
    /// or `/128` interface address.
    pub src_v4: Option<Ipv4Addr>,
    pub src_v6: Option<Ipv6Addr>,
    /// Inner full-packet MTU, `576..=9000` per spec; the session's
    /// effective ceiling is the path budget computation of spec §6.
    pub mtu: usize,
    pub udp: bool,
    /// Total session-establishment budget: endpoint resolution,
    /// association, QUIC/TLS, H3, the initial capsule and the path
    /// budget confirmation all share it.
    pub handshake_timeout: Duration,
    /// The quiche congestion-control name (`bbr`/`cubic`/`reno`),
    /// already validated and mapped by the parser — `None` leaves the
    /// quiche default in place.
    pub congestion_control: Option<&'static str>,
}
