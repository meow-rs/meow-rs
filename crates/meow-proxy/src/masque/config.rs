//! The typed runtime shape of a `type: masque` node. The YAML parser
//! (spec §2) produces this in the config milestone; the adapter only
//! ever sees the validated form.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use super::{ClientIdentity, ServerPin};

/// Spec §2 defaults, applied by the parser; documented here so the
/// runtime contract is one lookup away.
pub(crate) const DEFAULT_SNI: &str = "consumer-masque.cloudflareclient.com";
pub(crate) const DEFAULT_MTU: usize = 1280;
pub(crate) const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The WG pump's chained-path buffer size: a MASQUE session is always
/// a chained transport (the endpoint itself is UDP), so the smaller
/// per-direction TCP buffer applies — 64 KiB.
pub(crate) const TCP_SOCKET_BUF: usize = 64 * 1024;

pub(crate) struct MasqueConfig {
    pub(crate) name: String,
    pub(crate) server: String,
    pub(crate) port: u16,
    /// TLS ClientHello SNI only — never the endpoint, the HTTP
    /// authority or the pin (spec §2 `sni`).
    pub(crate) sni: String,
    pub(crate) identity: ClientIdentity,
    pub(crate) pin: ServerPin,
    /// Inner tunnel addresses per family; at least one is set (parser
    /// enforced). The host bits of the configured CIDR become the `/32`
    /// or `/128` interface address.
    pub(crate) src_v4: Option<Ipv4Addr>,
    pub(crate) src_v6: Option<Ipv6Addr>,
    /// Inner full-packet MTU, `576..=9000` per spec; the session's
    /// effective ceiling is the path budget computation of spec §6.
    pub(crate) mtu: usize,
    pub(crate) udp: bool,
    /// Total session-establishment budget: endpoint resolution,
    /// association, QUIC/TLS, H3, the initial capsule and the path
    /// budget confirmation all share it.
    pub(crate) handshake_timeout: Duration,
}
