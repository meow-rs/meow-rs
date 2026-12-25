//! SOCKS5 outbound proxy adapter (M1.B-4).
//!
//! Implements `ProxyAdapter` for `type: socks5` config entries.  Supports:
//! - Auth method negotiation: no-auth (0x00) and username/password (0x02).
//! - `CMD CONNECT` (0x01) — TCP tunnel.
//! - `atyp` 0x03 (domain) preferred when `metadata.host` is set;
//!   0x01 (IPv4) or 0x04 (IPv6) otherwise.
//! - Optional TLS-wrapping of the TCP control connection to the proxy server.
//! - `CMD UDP ASSOCIATE` (0x03) when `udp: true` — relays UDP (incl. QUIC /
//!   HTTP/3) via a side UDP transport, wrapping each datagram in the RFC 1928
//!   §7 header. The TCP control connection is held open for the association's
//!   lifetime. The UDP relay path is plain (not TLS-wrapped), per the SOCKS5
//!   spec. Under `dialer-proxy` the relay datagrams ride the front proxy's
//!   own `dial_udp` association to the advertised relay endpoint (mihomo
//!   `proxyDialer.ListenPacket`); a UDP-less front fails closed.
//!
//! upstream: `adapter/outbound/socks5.go`

use std::net::{IpAddr, SocketAddr};

use async_trait::async_trait;
use meow_common::{
    AdapterType, MeowError, Metadata, Network, ProxyAdapter, ProxyConn, ProxyHealth,
    ProxyPacketConn, Result,
};
use smallvec::SmallVec;
use smol_str::SmolStr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tracing::debug;

use crate::dialer::UdpTarget;
use crate::stream_conn::StreamConn;

// ─── SOCKS5 constants ─────────────────────────────────────────────────────────

const VERSION: u8 = 0x05;
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
const RESERVED: u8 = 0x00;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;
const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_USER_PASS: u8 = 0x02;
const METHOD_NO_ACCEPTABLE: u8 = 0xFF;
const AUTH_VERSION: u8 = 0x01;
const AUTH_SUCCESS: u8 = 0x00;
const REPLY_SUCCESS: u8 = 0x00;
/// ATYP_DOMAIN carries a one-byte length — a longer name cannot ride the
/// wire and the requester falls back to a literal resolution.
const MAX_DOMAIN_LEN: usize = u8::MAX as usize;

// ─── Adapter ─────────────────────────────────────────────────────────────────

/// SOCKS5 outbound proxy adapter.
///
/// upstream: `adapter/outbound/socks5.go` — `Socks5`
pub struct Socks5Adapter {
    name: SmolStr,
    server: SmolStr,
    port: u16,
    /// `"server:port"` — returned by `addr()` for relay metadata building.
    addr_str: SmolStr,
    /// `Some((username, password))` — both present or neither (ADR-0002 Class A).
    auth: Option<(String, String)>,
    /// Built once at construction (BoringSSL `SSL_CTX` + root store are
    /// expensive); `TlsLayer::connect` is safe to call concurrently.
    tls_layer: Option<meow_transport::tls::TlsLayer>,
    /// Whether `udp: true` was configured — gates UDP ASSOCIATE.
    udp: bool,
    health: ProxyHealth,
    dialer: Arc<dyn crate::dialer::TcpDialer>,
}

impl Socks5Adapter {
    /// Create a `Socks5Adapter`. UDP ASSOCIATE is disabled by default; call
    /// [`Self::with_udp`] to enable it (set from `udp: true` in config).
    pub fn new(
        name: &str,
        server: &str,
        port: u16,
        auth: Option<(String, String)>,
        tls: bool,
        skip_cert_verify: bool,
        dialer: Arc<dyn crate::dialer::TcpDialer>,
    ) -> Self {
        // Hoisted out of the dial path: TlsLayer::new builds the BoringSSL
        // SSL_CTX and root store once per adapter, not per connection
        // (same pattern as TrojanAdapter::new).
        let tls_layer = tls.then(|| {
            use meow_transport::tls::{TlsConfig, TlsLayer};
            let tls_cfg = TlsConfig {
                skip_cert_verify,
                ..TlsConfig::new(server)
            };
            TlsLayer::new(&tls_cfg)
                .expect("Socks5Adapter: failed to build TlsLayer — check TLS config")
        });

        Self {
            name: SmolStr::from(name),
            addr_str: SmolStr::from(format!("{server}:{port}")),
            server: SmolStr::from(server),
            port,
            auth,
            tls_layer,
            udp: false,
            health: ProxyHealth::new(),
            dialer,
        }
    }

    /// Replace the TLS layer. Used when `ech-opts` must be part of the
    /// context built at construction; an unusable list fails the node
    /// instead of panicking on the first dial.
    pub fn with_tls_config(
        mut self,
        config: &meow_transport::tls::TlsConfig,
    ) -> std::result::Result<Self, meow_transport::TransportError> {
        self.tls_layer = Some(meow_transport::tls::TlsLayer::new(config)?);
        Ok(self)
    }

    /// Enable SOCKS5 UDP ASSOCIATE (HTTP/3 / QUIC relay). Off by default.
    #[must_use]
    pub fn with_udp(mut self, udp: bool) -> Self {
        self.udp = udp;
        self
    }

    /// Dial TCP to the proxy server, optionally wrapping in TLS.
    async fn dial_stream(&self, internal: bool) -> Result<Box<dyn meow_transport::Stream>> {
        let tcp = self
            .dialer
            .dial(&self.server, self.port, internal)
            .await
            .map_err(MeowError::Io)?;
        self.wrap_tls(tcp).await
    }

    /// Apply the configured TLS layer to `stream` if `tls: true`.
    /// `stream` must already terminate at this SOCKS5 server — `dial_tcp`
    /// obtains it from `dialer.dial`, `connect_over` receives it from the
    /// relay chain.
    async fn wrap_tls(
        &self,
        stream: Box<dyn meow_transport::Stream>,
    ) -> Result<Box<dyn meow_transport::Stream>> {
        if let Some(tls_layer) = &self.tls_layer {
            use meow_transport::Transport;
            tls_layer.connect(stream).await.map_err(|e| match e {
                meow_transport::TransportError::Io(e) => MeowError::Io(e),
                other => MeowError::Proxy(other.to_string()),
            })
        } else {
            Ok(stream)
        }
    }

    /// Run the full SOCKS5 handshake (auth negotiation + CONNECT) over `stream`.
    ///
    /// `target_host` — destination hostname (used as `atyp 0x03` when non-empty).
    /// `target_ip`   — destination IP (used as `atyp 0x01`/`0x04` when host is empty).
    /// `target_port` — destination port.
    async fn run_handshake<S>(
        &self,
        stream: &mut S,
        target_host: &str,
        target_ip: Option<IpAddr>,
        target_port: u16,
    ) -> Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        // SOCKS5 ATYP 0x03 encodes the hostname length as a single byte (0–255).
        // Casting `len() as u8` when len > 255 silently truncates and produces a
        // malformed frame; we reject early instead.
        // ADR-0002 Class A divergence: upstream socks5.go does not guard these.
        if !target_host.is_empty() && target_host.len() > 255 {
            return Err(MeowError::Proxy(format!(
                "socks5: hostname too long ({} bytes, max 255 per protocol)",
                target_host.len()
            )));
        }

        self.negotiate_and_auth(stream).await?;

        // ── Step 3: CONNECT request ───────────────────────────────────────────
        //
        // Prefer domain name (atyp 0x03) when metadata.host is set;
        // fall back to IPv4/IPv6 literal otherwise.
        // upstream: socks5.go — uses hostname when available, NOT IP-only dial.
        let mut req_buf = [0u8; 262];
        req_buf[0] = VERSION;
        req_buf[1] = CMD_CONNECT;
        req_buf[2] = RESERVED;
        let mut pos = 3;

        if target_host.is_empty() {
            match target_ip {
                Some(IpAddr::V4(v4)) => {
                    req_buf[pos] = ATYP_IPV4;
                    pos += 1;
                    req_buf[pos..pos + 4].copy_from_slice(&v4.octets());
                    pos += 4;
                }
                Some(IpAddr::V6(v6)) => {
                    req_buf[pos] = ATYP_IPV6;
                    pos += 1;
                    req_buf[pos..pos + 16].copy_from_slice(&v6.octets());
                    pos += 16;
                }
                None => {
                    return Err(MeowError::Proxy(
                        "socks5: no destination address in metadata".into(),
                    ));
                }
            }
        } else {
            let host_bytes = target_host.as_bytes();
            req_buf[pos] = ATYP_DOMAIN;
            pos += 1;
            req_buf[pos] = host_bytes.len() as u8;
            pos += 1;
            req_buf[pos..pos + host_bytes.len()].copy_from_slice(host_bytes);
            pos += host_bytes.len();
        }

        req_buf[pos] = (target_port >> 8) as u8;
        req_buf[pos + 1] = (target_port & 0xFF) as u8;
        pos += 2;
        stream
            .write_all(&req_buf[..pos])
            .await
            .map_err(MeowError::Io)?;
        stream.flush().await.map_err(MeowError::Io)?;

        // ── Step 4: CONNECT response ──────────────────────────────────────────
        // [0x05, rep, 0x00, atyp, bnd_addr..., bnd_port_hi, bnd_port_lo]
        let mut resp_hdr = [0u8; 4];
        stream
            .read_exact(&mut resp_hdr)
            .await
            .map_err(MeowError::Io)?;

        if resp_hdr[0] != VERSION {
            return Err(MeowError::Proxy(format!(
                "socks5: unexpected version byte {:#04x} in connect reply",
                resp_hdr[0]
            )));
        }
        if resp_hdr[1] != REPLY_SUCCESS {
            return Err(MeowError::Socks5ConnectFailed(resp_hdr[1]));
        }

        // Drain the bound address (we don't use it for TCP relay).
        drain_socks5_addr(stream, resp_hdr[3]).await?;

        Ok(())
    }

    /// Method negotiation + optional RFC 1929 username/password sub-negotiation.
    /// Shared by CONNECT ([`Self::run_handshake`]) and UDP ASSOCIATE
    /// ([`Self::run_udp_associate`]).
    async fn negotiate_and_auth<S>(&self, stream: &mut S) -> Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        // RFC 1929 §2 encodes username/password lengths as single bytes.
        if let Some((user, pass)) = &self.auth {
            if user.len() > 255 {
                return Err(MeowError::Proxy(format!(
                    "socks5: username too long ({} bytes, max 255 per RFC 1929)",
                    user.len()
                )));
            }
            if pass.len() > 255 {
                return Err(MeowError::Proxy(format!(
                    "socks5: password too long ({} bytes, max 255 per RFC 1929)",
                    pass.len()
                )));
            }
        }

        // ── Step 1: Method negotiation ────────────────────────────────────────
        let methods: &[u8] = if self.auth.is_some() {
            &[METHOD_NO_AUTH, METHOD_USER_PASS]
        } else {
            &[METHOD_NO_AUTH]
        };

        let greeting_len = 2 + methods.len();
        let mut greeting = [0u8; 4];
        greeting[0] = VERSION;
        greeting[1] = methods.len() as u8;
        greeting[2..greeting_len].copy_from_slice(methods);
        stream
            .write_all(&greeting[..greeting_len])
            .await
            .map_err(MeowError::Io)?;
        stream.flush().await.map_err(MeowError::Io)?;

        let mut server_choice = [0u8; 2];
        stream
            .read_exact(&mut server_choice)
            .await
            .map_err(MeowError::Io)?;

        if server_choice[0] != VERSION {
            return Err(MeowError::Proxy(format!(
                "socks5: unexpected version byte {:#04x} in method selection",
                server_choice[0]
            )));
        }

        // ── Step 2: Username/password sub-negotiation (if server chose 0x02) ──
        //
        // upstream: socks5.go::handshake — if the server picks no-auth even when
        // credentials were offered, proceed WITHOUT sub-negotiation. Reject
        // unoffered `METHOD_USER_PASS` (when `self.auth` is `None`) and any
        // unknown method byte rather than panicking or continuing unauthenticated.
        match server_choice[1] {
            METHOD_NO_AUTH => {}
            METHOD_NO_ACCEPTABLE => return Err(MeowError::NoAcceptableMethod),
            METHOD_USER_PASS => {
                let Some((user, pass)) = self.auth.as_ref() else {
                    return Err(MeowError::Proxy(
                        "socks5: server chose username/password auth when none was offered".into(),
                    ));
                };

                let auth_len = 3 + user.len() + pass.len();
                let mut auth_buf = [0u8; 515];
                auth_buf[0] = AUTH_VERSION;
                auth_buf[1] = user.len() as u8;
                auth_buf[2..2 + user.len()].copy_from_slice(user.as_bytes());
                auth_buf[2 + user.len()] = pass.len() as u8;
                auth_buf[3 + user.len()..auth_len].copy_from_slice(pass.as_bytes());
                stream
                    .write_all(&auth_buf[..auth_len])
                    .await
                    .map_err(MeowError::Io)?;
                stream.flush().await.map_err(MeowError::Io)?;

                let mut auth_resp = [0u8; 2];
                stream
                    .read_exact(&mut auth_resp)
                    .await
                    .map_err(MeowError::Io)?;

                if auth_resp[0] != AUTH_VERSION {
                    return Err(MeowError::Proxy(format!(
                        "socks5: unexpected auth version byte {:#04x}",
                        auth_resp[0]
                    )));
                }
                if auth_resp[1] != AUTH_SUCCESS {
                    return Err(MeowError::ProxyAuthFailed);
                }
            }
            other => {
                return Err(MeowError::Proxy(format!(
                    "socks5: server selected unsupported auth method {other:#04x}"
                )));
            }
        }

        Ok(())
    }

    /// Run a UDP ASSOCIATE handshake over the (already TLS-wrapped, if
    /// configured) control stream and return the relay endpoint the proxy
    /// expects UDP datagrams on.
    ///
    /// The DST.ADDR/DST.PORT in the request is the wildcard `0.0.0.0:0`: per
    /// RFC 1928 it advertises the address the client will send from, which we
    /// don't know ahead of the first packet — `0.0.0.0:0` tells the server not
    /// to restrict the association to a specific source.
    ///
    /// A `BND.ADDR` of `0.0.0.0` / `::` (some servers return the wildcard
    /// meaning "same host as this control connection") comes back as
    /// [`RelayAddr::Server`]; a domain BND stays a name. The caller picks
    /// the resolution side — local for the raw path, the front's resolver
    /// view via [`UdpTarget::Name`] under `dialer-proxy`.
    async fn run_udp_associate<S>(&self, stream: &mut S) -> Result<RelayAddr>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        self.negotiate_and_auth(stream).await?;

        // Request: VER CMD RSV ATYP(v4) 0.0.0.0 0
        let req = [
            VERSION,
            CMD_UDP_ASSOCIATE,
            RESERVED,
            ATYP_IPV4,
            0,
            0,
            0,
            0, // DST.ADDR 0.0.0.0
            0,
            0, // DST.PORT 0
        ];
        stream.write_all(&req).await.map_err(MeowError::Io)?;
        stream.flush().await.map_err(MeowError::Io)?;

        // Response header: VER REP RSV ATYP
        let mut resp_hdr = [0u8; 4];
        stream
            .read_exact(&mut resp_hdr)
            .await
            .map_err(MeowError::Io)?;
        if resp_hdr[0] != VERSION {
            return Err(MeowError::Proxy(format!(
                "socks5: unexpected version byte {:#04x} in udp associate reply",
                resp_hdr[0]
            )));
        }
        if resp_hdr[1] != REPLY_SUCCESS {
            return Err(MeowError::Socks5ConnectFailed(resp_hdr[1]));
        }

        let relay = read_relay_addr(stream, resp_hdr[3]).await?;
        // A zero BND port is not a usable relay endpoint (mihomo rejects it
        // as a malformed server address) — refuse rather than blackhole.
        let port = match &relay {
            RelayAddr::Addr(a) => a.port(),
            RelayAddr::Server { port, .. } | RelayAddr::Domain { port, .. } => *port,
        };
        if port == 0 {
            return Err(MeowError::Proxy(format!(
                "socks5: server advertised unusable relay {relay:?}"
            )));
        }
        Ok(relay)
    }

    /// Resolve a [`RelayAddr`] to a concrete `SocketAddr` locally — the raw
    /// (unchained) path, and the chained fallback when the front cannot
    /// carry a domain target.
    ///
    /// A wildcard BND prefers a candidate in the wildcard's own family:
    /// `0.0.0.0` means "same host, on this v4 socket" — a dual-stack
    /// hostname must not substitute a v6 address the relay never bound
    /// (mihomo resolves with the node's IPv4-prefer for the same reason).
    async fn resolve_relay(&self, relay: &RelayAddr) -> Result<SocketAddr> {
        match relay {
            RelayAddr::Addr(addr) => Ok(*addr),
            RelayAddr::Server { port, v6 } => {
                let candidates = meow_common::resolve_host_all(&self.server, *port)
                    .await
                    .map_err(MeowError::Io)?;
                candidates
                    .iter()
                    .find(|c| c.is_ipv6() == *v6)
                    .or_else(|| candidates.first())
                    .copied()
                    .ok_or_else(|| {
                        MeowError::Proxy(format!(
                            "socks5: cannot resolve relay host {}",
                            self.server
                        ))
                    })
            }
            RelayAddr::Domain { host, port } => meow_common::resolve_host_all(host, *port)
                .await
                .map_err(MeowError::Io)?
                .into_iter()
                .next()
                .ok_or_else(|| MeowError::Proxy(format!("socks5: cannot resolve bound {host}"))),
        }
    }

    /// Resolve a direct (unchained) UDP ASSOCIATE relay while blocking SSRF
    /// and host DNS leaks from remote SOCKS5 servers.
    async fn resolve_direct_udp_relay(&self, relay: &RelayAddr) -> Result<SocketAddr> {
        match relay {
            RelayAddr::Server { .. } => self.resolve_relay(relay).await,
            RelayAddr::Addr(addr) => {
                if !is_local_or_private_ip(addr.ip()) {
                    return Ok(*addr);
                }
                let server_ips = self.direct_server_locality().await;
                validate_direct_relay_ip(addr.ip(), server_ips)?;
                Ok(*addr)
            }
            RelayAddr::Domain { .. } => {
                let server_ips = self.direct_server_locality().await;
                if !server_ips.is_local_or_private {
                    return Err(MeowError::Proxy(
                        "socks5: refusing server-supplied domain UDP relay from remote server"
                            .into(),
                    ));
                }
                let addr = self.resolve_relay(relay).await?;
                validate_direct_relay_ip(addr.ip(), server_ips)?;
                Ok(addr)
            }
        }
    }

    async fn direct_server_locality(&self) -> ServerLocality {
        if self.server.eq_ignore_ascii_case("localhost") {
            return ServerLocality {
                is_loopback: true,
                is_local_or_private: true,
            };
        }
        if let Ok(ip) = self.server.parse::<IpAddr>() {
            let ip = ip.to_canonical();
            return ServerLocality {
                is_loopback: ip.is_loopback(),
                is_local_or_private: is_local_or_private_ip(ip),
            };
        }
        match meow_common::resolve_host_all(&self.server, self.port).await {
            Ok(addrs) if !addrs.is_empty() => ServerLocality {
                is_loopback: addrs.iter().all(|a| a.ip().to_canonical().is_loopback()),
                is_local_or_private: addrs.iter().all(|a| is_local_or_private_ip(a.ip())),
            },
            _ => ServerLocality {
                is_loopback: false,
                is_local_or_private: false,
            },
        }
    }
}

#[derive(Clone, Copy)]
struct ServerLocality {
    is_loopback: bool,
    is_local_or_private: bool,
}

fn is_local_or_private_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                // RFC 6598 CGNAT 100.64.0.0/10
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

fn validate_direct_relay_ip(relay_ip: IpAddr, server: ServerLocality) -> Result<()> {
    let ip = relay_ip.to_canonical();
    if ip.is_loopback() && !server.is_loopback {
        return Err(MeowError::Proxy(format!(
            "socks5: refusing loopback UDP relay {ip} advertised by non-loopback server"
        )));
    }
    if is_local_or_private_ip(ip) && !server.is_local_or_private {
        return Err(MeowError::Proxy(format!(
            "socks5: refusing non-public UDP relay {ip} advertised by remote server"
        )));
    }
    Ok(())
}

/// Read and discard the bound address + port from a SOCKS5 response.
///
/// `atyp` is the address-type byte already read from the response header.
async fn drain_socks5_addr<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    atyp: u8,
) -> Result<()> {
    let addr_len: usize = match atyp {
        ATYP_IPV4 => 4,
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.map_err(MeowError::Io)?;
            len[0] as usize
        }
        ATYP_IPV6 => 16,
        other => {
            return Err(MeowError::Proxy(format!(
                "socks5: unknown atyp {other:#04x} in response"
            )));
        }
    };
    let mut discard = [0u8; 257];
    stream
        .read_exact(&mut discard[..addr_len + 2])
        .await
        .map_err(MeowError::Io)?;
    Ok(())
}

/// Where the SOCKS5 server said its UDP relay lives — the `BND` of a
/// UDP-ASSOCIATE reply, kept in its wire form so a `dialer-proxy` front can
/// resolve a name with its own view instead of ours (issue #657).
#[derive(Debug)]
enum RelayAddr {
    /// Literal IP endpoint.
    Addr(SocketAddr),
    /// Domain endpoint — the server named its relay by domain.
    Domain { host: smol_str::SmolStr, port: u16 },
    /// Wildcard BND (`0.0.0.0`/`::`): "same host as this control
    /// connection". `v6` remembers the wildcard's address family so a
    /// local resolution can prefer it; when the endpoint is delegated to a
    /// front as `UdpTarget::Name` the hint is lost and the front's resolver
    /// picks the family. Closing it would mean threading the preference
    /// through `Metadata` — a hot, ADR-0011-tracked type — for the only
    /// consumer that could honor it (a front resolving the name locally),
    /// while wire-carrying fronts have no protocol field for it at all;
    /// the local-resolution fallback already re-applies `v6` via
    /// `resolve_relay`.
    /// Documented as a known semantic gap (issue #666).
    Server { port: u16, v6: bool },
}

impl RelayAddr {
    /// The [`UdpTarget`] this endpoint dials under `dialer-proxy`:
    /// literals pass through, while wildcard/domain forms hand the name to
    /// the front so *its* resolver picks the backend the control leg used.
    /// A "name" that is actually an IP literal collapses to [`UdpTarget::Addr`]
    /// — the stricter source filter stays available and no resolution is
    /// needed anywhere.
    fn to_udp_target(&self, server: &str) -> UdpTarget {
        match self {
            RelayAddr::Addr(addr) => UdpTarget::Addr(*addr),
            RelayAddr::Server { port, .. } => UdpTarget::named(server, *port),
            RelayAddr::Domain { host, port } => UdpTarget::named(host, *port),
        }
    }
}

/// Read a SOCKS5 address (`atyp` already consumed) into its wire form —
/// domain `atyp` is *kept as a name*; resolution is the caller's choice
/// (local for the raw path, delegated to the front under `dialer-proxy`).
async fn read_relay_addr<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    atyp: u8,
) -> Result<RelayAddr> {
    match atyp {
        ATYP_IPV4 => {
            let mut b = [0u8; 6];
            stream.read_exact(&mut b).await.map_err(MeowError::Io)?;
            let ip = IpAddr::from([b[0], b[1], b[2], b[3]]);
            let port = u16::from_be_bytes([b[4], b[5]]);
            if ip.is_unspecified() {
                return Ok(RelayAddr::Server { port, v6: false });
            }
            Ok(RelayAddr::Addr(SocketAddr::new(ip, port)))
        }
        ATYP_IPV6 => {
            let mut b = [0u8; 18];
            stream.read_exact(&mut b).await.map_err(MeowError::Io)?;
            let mut o = [0u8; 16];
            o.copy_from_slice(&b[..16]);
            let ip = IpAddr::from(o);
            let port = u16::from_be_bytes([b[16], b[17]]);
            if ip.is_unspecified() {
                return Ok(RelayAddr::Server { port, v6: true });
            }
            Ok(RelayAddr::Addr(SocketAddr::new(ip, port)))
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.map_err(MeowError::Io)?;
            // A zero-length name cannot name a relay — treat it as a
            // malformed reply rather than binding a degenerate association.
            if len[0] == 0 {
                return Err(MeowError::Proxy(
                    "socks5: empty domain in UDP associate reply".into(),
                ));
            }
            let dlen = len[0] as usize;
            let mut dbuf = [0u8; 257];
            stream
                .read_exact(&mut dbuf[..dlen + 2])
                .await
                .map_err(MeowError::Io)?;
            let host = std::str::from_utf8(&dbuf[..dlen])
                .map_err(|_| MeowError::Proxy("socks5: non-utf8 bound domain".into()))?;
            let port = u16::from_be_bytes([dbuf[dlen], dbuf[dlen + 1]]);
            Ok(RelayAddr::Domain {
                host: smol_str::SmolStr::new(host),
                port,
            })
        }
        other => Err(MeowError::Proxy(format!(
            "socks5: unknown atyp {other:#04x} in response"
        ))),
    }
}

/// Inline frame capacity: the datagram shape that stayed inline for an
/// IPv4/Literal target (1500 B including its 10-byte header) plus the largest
/// ATYP_DOMAIN header RFC 1928 can carry (262 B). Keeping name-bound QUIC
/// datagrams inline avoids a heap spill per packet.
const UDP_FRAME_INLINE_CAP: usize = 1762;
type UdpFrame = SmallVec<[u8; UDP_FRAME_INLINE_CAP]>;

/// Encode a SOCKS5 UDP request header for `addr` into `out` (RFC 1928 §7):
/// `RSV(2)=0 FRAG(1)=0 ATYP DST.ADDR DST.PORT`. The DATA is appended by the
/// caller.
fn encode_udp_header(out: &mut UdpFrame, addr: &SocketAddr) {
    out.extend_from_slice(&[0, 0, 0]); // RSV(2) + FRAG(1)
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
}

/// Same header for a domain destination — the association's bound name
/// when this adapter fronts a chained UDP request (issue #657). The
/// server resolves `host` with its own view; `host.len()` was validated
/// against `MAX_DOMAIN_LEN` at dial time.
fn encode_udp_header_domain(out: &mut UdpFrame, host: &str, port: u16) {
    out.extend_from_slice(&[0, 0, 0]); // RSV(2) + FRAG(1)
    out.push(ATYP_DOMAIN);
    out.push(u8::try_from(host.len()).expect("domain length validated at dial"));
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(&port.to_be_bytes());
}

#[cfg(unix)]
fn encode_udp_header_buf(
    buf: &mut [u8; 262],
    write_target: Option<&(SmolStr, u16)>,
    addr: &SocketAddr,
) -> usize {
    buf[0] = 0;
    buf[1] = 0;
    buf[2] = 0;
    if let Some((host, port)) = write_target {
        let hb = host.as_bytes();
        buf[3] = ATYP_DOMAIN;
        buf[4] = u8::try_from(hb.len()).expect("domain length validated at dial");
        buf[5..5 + hb.len()].copy_from_slice(hb);
        buf[5 + hb.len()..7 + hb.len()].copy_from_slice(&port.to_be_bytes());
        7 + hb.len()
    } else {
        match addr.ip() {
            IpAddr::V4(v4) => {
                buf[3] = ATYP_IPV4;
                buf[4..8].copy_from_slice(&v4.octets());
                buf[8..10].copy_from_slice(&addr.port().to_be_bytes());
                10
            }
            IpAddr::V6(v6) => {
                buf[3] = ATYP_IPV6;
                buf[4..20].copy_from_slice(&v6.octets());
                buf[20..22].copy_from_slice(&addr.port().to_be_bytes());
                22
            }
        }
    }
}

#[cfg(unix)]
fn send_vectored_connected_udp(
    socket: &UdpSocket,
    hdr: &[u8],
    data: &[u8],
) -> std::io::Result<usize> {
    use std::os::fd::AsRawFd;
    let mut iov = [
        libc::iovec {
            iov_base: hdr.as_ptr().cast_mut().cast(),
            iov_len: hdr.len(),
        },
        libc::iovec {
            iov_base: data.as_ptr().cast_mut().cast(),
            iov_len: data.len(),
        },
    ];
    // SAFETY: zeroed msghdr is valid on all Unix targets (including musl's padded struct);
    // iov slices remain borrowed for the synchronous sendmsg syscall on the connected UDP fd.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = iov.as_mut_ptr();
        msg.msg_iovlen = 2 as _;
        loop {
            let rc = libc::sendmsg(socket.as_raw_fd(), &msg, 0);
            if rc >= 0 {
                return Ok(rc as usize);
            }
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }
}

/// Whether two wire domain names are the same DNS name. DNS comparisons are
/// ASCII case-insensitive and ignore a terminal root dot; no IDNA or Unicode
/// normalization is applied (SOCKS5 carries the wire bytes unchanged).
fn same_wire_domain(a: &str, b: &str) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}

/// Parse a received SOCKS5 UDP datagram in place: validate the header, return
/// the source `SocketAddr`, and shift the DATA portion to the front of `buf`.
/// Returns `(data_len, src)`. `bound_domain` is the association's bound UDP
/// target name, when it has one: an ATYP_DOMAIN reply must name exactly that
/// target, and a literal association must not receive domain-form replies.
fn decode_udp_datagram(
    buf: &mut [u8],
    n: usize,
    bound_domain: Option<&str>,
) -> Result<(usize, SocketAddr)> {
    if n < 4 {
        return Err(MeowError::Proxy("socks5: short UDP datagram".into()));
    }
    // RSV(2) ignored. FRAG must be 0 — we don't reassemble fragments.
    if buf[2] != 0 {
        return Err(MeowError::Proxy(
            "socks5: fragmented UDP datagram not supported".into(),
        ));
    }
    let (src, header_len) = match buf[3] {
        ATYP_IPV4 => {
            if n < 10 {
                return Err(MeowError::Proxy("socks5: truncated v4 UDP header".into()));
            }
            let ip = IpAddr::from([buf[4], buf[5], buf[6], buf[7]]);
            (
                SocketAddr::new(ip, u16::from_be_bytes([buf[8], buf[9]])),
                10,
            )
        }
        ATYP_IPV6 => {
            if n < 22 {
                return Err(MeowError::Proxy("socks5: truncated v6 UDP header".into()));
            }
            let mut o = [0u8; 16];
            o.copy_from_slice(&buf[4..20]);
            (
                SocketAddr::new(IpAddr::from(o), u16::from_be_bytes([buf[20], buf[21]])),
                22,
            )
        }
        ATYP_DOMAIN => {
            let len = usize::from(*buf.get(4).ok_or_else(|| {
                MeowError::Proxy("socks5: missing UDP reply domain length".into())
            })?);
            let header_len = 5usize + len + 2;
            if len == 0 {
                return Err(MeowError::Proxy("socks5: empty domain in UDP reply".into()));
            }
            if n < header_len {
                return Err(MeowError::Proxy(
                    "socks5: truncated domain UDP header".into(),
                ));
            }
            let wire = std::str::from_utf8(&buf[5..5 + len])
                .map_err(|_| MeowError::Proxy("socks5: non-UTF-8 domain in UDP reply".into()))?;
            let Some(bound) = bound_domain else {
                return Err(MeowError::Proxy(
                    "socks5: domain UDP reply on a literal association".into(),
                ));
            };
            if !same_wire_domain(wire, bound) {
                return Err(MeowError::Proxy(format!(
                    "socks5: domain UDP reply from {wire} while bound to {bound}"
                )));
            }
            // `ProxyPacketConn` cannot carry a hostname source. Report the
            // established no-source-information shape instead of resolving
            // the authenticated name per datagram: consumers know to treat
            // an unspecified IP as bookkeeping rather than wire truth.
            (
                SocketAddr::new(
                    IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                    u16::from_be_bytes([buf[5 + len], buf[5 + len + 1]]),
                ),
                header_len,
            )
        }
        other => {
            return Err(MeowError::Proxy(format!(
                "socks5: unsupported UDP reply atyp {other:#04x}"
            )));
        }
    };
    let data_len = n - header_len;
    buf.copy_within(header_len..n, 0);
    Ok((data_len, src))
}

// ─── ProxyAdapter ─────────────────────────────────────────────────────────────

#[async_trait]
impl ProxyAdapter for Socks5Adapter {
    fn name(&self) -> &str {
        &self.name
    }

    fn adapter_type(&self) -> AdapterType {
        AdapterType::Socks5
    }

    fn addr(&self) -> &str {
        &self.addr_str
    }

    fn support_udp(&self) -> bool {
        // The UDP-ASSOCIATE datagrams ride the front proxy's own `dial_udp`
        // under `dialer-proxy` (mihomo `proxyDialer.ListenPacket`), so a
        // proxy dialer is fine *when the front advertises UDP* — a
        // point-in-time snapshot for group fronts; `dial_udp` re-checks at
        // dial time and fails closed on a front that cannot carry UDP.
        //
        // Two consumers read this advertisement: the rule probe treats a
        // UDP flow matched to a `!support_udp` target as ineligible and
        // skips to the next rule (tunnel.rs `RouteTargetProbe`), and
        // LoadBalance filters members by it.  It is NOT the enforcement
        // point — `dial_udp` refuses on its own, so a stale optimistic
        // snapshot cannot open a raw socket.
        self.udp && (!self.dialer.is_proxy() || self.dialer.supports_udp())
    }

    /// A UDP flow's datagrams go to the server's relay as datagrams (the
    /// TCP control connection beside them carries none of its bytes).
    fn dialer_hop_network(&self, flow: Network) -> Network {
        flow
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        debug!(
            "socks5: CONNECT {}:{} via {}:{}",
            metadata.host, metadata.dst_port, self.server, self.port
        );

        let mut stream = self.dial_stream(metadata.is_internal()).await?;
        self.run_handshake(
            &mut stream,
            &metadata.host,
            metadata.dst_ip,
            metadata.dst_port,
        )
        .await?;
        Ok(StreamConn::boxed(stream))
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        if !self.udp {
            return Err(MeowError::NotSupported(
                "socks5: UDP ASSOCIATE not enabled (set `udp: true`)".into(),
            ));
        }

        // Fail-closed (Class A, ADR-0002): a front that cannot carry UDP
        // refuses here — *before* the control connection is spent — with
        // `NotSupported`, the capability-refusal class exempt from group
        // dead-marking.  The raw-socket path below stays unreachable under
        // `dialer-proxy`: no silent real-source egress.  Enforced here
        // because the tunnel's UDP dispatch calls `dial_udp` without
        // consulting `support_udp`.
        if self.dialer.is_proxy() && !self.dialer.supports_udp() {
            return Err(MeowError::NotSupported(format!(
                "socks5: `dialer-proxy` front cannot carry UDP (unsupported \
                 or unresolvable); refusing to leak the real source path ({})",
                self.addr_str
            )));
        }

        // This adapter as a *front*: a host-only UDP destination (set by
        // the dialer layer for a chained `UdpTarget::Name`, issue #657)
        // binds the association to the name — every datagram's SOCKS5 DST
        // field carries the domain, and the server resolves it with its
        // own view. The write arg becomes advisory.
        let write_target = match metadata.domain_udp_target() {
            Some((host, port)) if host.len() <= MAX_DOMAIN_LEN => Some((host.clone(), port)),
            Some(_) => {
                return Err(MeowError::NotSupported(
                    "socks5: domain UDP target exceeds ATYP_DOMAIN length".into(),
                ))
            }
            None => None,
        };

        // The UDP association is bound to the lifetime of this TCP control
        // connection (RFC 1928 §7): the server tears the association down when
        // the control conn closes. We keep it open via `ControlGuard`.
        let mut control = self.dial_stream(metadata.is_internal()).await?;
        let relay = self.run_udp_associate(&mut control).await?;
        debug!(
            "socks5: UDP ASSOCIATE via {}:{} → relay {:?}",
            self.server, self.port, relay
        );

        // mihomo `proxyDialer.ListenPacket`: under `dialer-proxy` the relay
        // datagrams ride the front proxy's own `dial_udp` association bound
        // to the advertised relay endpoint — the SOCKS5 UDP header still
        // wraps the per-packet destinations, the front only sees `relay`.
        // Wildcard/domain BND forms dial as `UdpTarget::Name` so the front
        // resolves them itself; a front that cannot carry a domain refuses
        // with `Unsupported` and we fall back to a local resolution —
        // the pre-#657 behavior, still fail-closed.
        if self.dialer.is_proxy() {
            let target = relay.to_udp_target(&self.server);
            let internal = metadata.is_internal();
            // The dialer maps front `NotSupported`/`UdpNotSupported` to
            // `ErrorKind::Unsupported` — a capability refusal, not a
            // transport failure: keep the class so the node is not
            // dead-marked over a UDP-less front.
            let map_err = |target: &UdpTarget, e: std::io::Error| {
                if e.kind() == std::io::ErrorKind::Unsupported {
                    MeowError::NotSupported(format!("socks5 udp via dialer-proxy {target}: {e}"))
                } else {
                    MeowError::Io(e)
                }
            };
            let mut selection_lease = crate::group::UdpSelectionLease::default();
            let dispatch_mark = selection_lease.dispatch_mark();
            let (conn, bound) = match selection_lease
                .dial(self.dialer.dial_udp_conn(target.clone(), internal))
                .await
            {
                Ok(conn) => {
                    // A name relay is safe only when the successful front can
                    // attest the concrete peer it resolved and wrote. Proxied
                    // name-bound conns cannot: their payload sources are peer
                    // addresses, not transport evidence, so keeping the name
                    // would make every concrete reply unverifiable. Retry the
                    // literal while local resolution is possible; if it is
                    // not, fail association setup instead of blackholing the
                    // flow at runtime.
                    if matches!(target, UdpTarget::Name { .. })
                        && conn.local_udp_destination(target.write_dst()).is_none()
                    {
                        let _ = conn.close();
                        drop(conn);
                        selection_lease.discard_dispatch_since(dispatch_mark);
                        let addr = self.resolve_relay(&relay).await?;
                        match selection_lease
                            .dial(self.dialer.dial_udp_conn(UdpTarget::Addr(addr), internal))
                            .await
                        {
                            Ok(conn) => (conn, UdpTarget::Addr(addr)),
                            Err(e) => return Err(map_err(&UdpTarget::Addr(addr), e)),
                        }
                    } else {
                        (conn, target)
                    }
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::Unsupported
                        && matches!(target, UdpTarget::Name { .. }) =>
                {
                    // The front cannot carry a domain target — resolve
                    // locally and redial the literal (pre-#657 behavior,
                    // still fail-closed through the same chain).
                    let addr = self.resolve_relay(&relay).await?;
                    match selection_lease
                        .dial(self.dialer.dial_udp_conn(UdpTarget::Addr(addr), internal))
                        .await
                    {
                        Ok(conn) => (conn, UdpTarget::Addr(addr)),
                        Err(e) => return Err(map_err(&UdpTarget::Addr(addr), e)),
                    }
                }
                Err(e) => return Err(map_err(&target, e)),
            };
            debug!("socks5: UDP chained to relay {bound} via {}", self.addr_str);
            let fast = Arc::clone(&conn).poll_packet_conn();
            return Ok(Box::new(Socks5UdpConn {
                transport: Socks5UdpTransport::Chained { conn, fast },
                relay: bound,
                write_target,
                _control: ControlGuard::spawn(control),
            }));
        }

        let relay_addr = self.resolve_direct_udp_relay(&relay).await?;
        let relay_addr = meow_common::canonical_socket_addr(relay_addr);
        let socket = meow_common::bind_udp_for_peer(relay_addr.ip())
            .await
            .map_err(MeowError::Io)?;
        socket.connect(relay_addr).await.map_err(MeowError::Io)?;
        // A chained QUIC transport can ride this association — same
        // receive-buffer headroom as the QUIC raw path (see
        // `enlarge_udp_recv_buffer`).
        meow_common::enlarge_udp_recv_buffer(&socket);

        Ok(Box::new(Socks5UdpConn {
            transport: Socks5UdpTransport::Raw(socket),
            relay: UdpTarget::Addr(relay_addr),
            write_target,
            _control: ControlGuard::spawn(control),
        }))
    }

    /// Run the SOCKS5 handshake over an already-established stream.
    ///
    /// The stream already terminates at this SOCKS5 server — it carries
    /// whichever outer transport the relay's preceding hop established, so
    /// the adapter's own TLS layer (when `tls: true`) still applies before
    /// the SOCKS5 negotiation.
    ///
    /// upstream: `adapter/outbound/socks5.go` — `DialContextWithDialer`
    async fn connect_over(
        &self,
        mut stream: Box<dyn ProxyConn>,
        metadata: &Metadata,
    ) -> Result<Box<dyn ProxyConn>> {
        debug!(
            "socks5: CONNECT (relay) {}:{} over existing stream",
            metadata.host, metadata.dst_port
        );
        if self.tls_layer.is_some() {
            let mut stream = self.wrap_tls(Box::new(stream)).await?;
            self.run_handshake(
                &mut stream,
                &metadata.host,
                metadata.dst_ip,
                metadata.dst_port,
            )
            .await?;
            return Ok(StreamConn::boxed(stream));
        }
        self.run_handshake(
            &mut stream,
            &metadata.host,
            metadata.dst_ip,
            metadata.dst_port,
        )
        .await?;
        Ok(stream)
    }

    fn health(&self) -> &ProxyHealth {
        &self.health
    }
}

// ─── UDP ASSOCIATE relay conn ──────────────────────────────────────────────────

/// Keeps the SOCKS5 UDP-ASSOCIATE control connection open for the lifetime of
/// the relay. RFC 1928 §7 ties the association to the control conn, so the
/// task holds it and drains anything the server sends; dropping the guard
/// aborts the task, closing the conn and ending the association.
struct ControlGuard(tokio::task::AbortHandle);

impl ControlGuard {
    fn spawn(control: Box<dyn meow_transport::Stream>) -> Self {
        let handle = tokio::spawn(async move {
            let mut control = control;
            let mut sink = [0u8; 16];
            // Block until the proxy closes the control conn (or we're aborted).
            loop {
                match control.read(&mut sink).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {} // ignore unexpected control-channel bytes
                }
            }
        });
        ControlGuard(handle.abort_handle())
    }
}

impl Drop for ControlGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A SOCKS5 UDP-ASSOCIATE relay socket. Each datagram is wrapped/unwrapped in
/// the RFC 1928 §7 UDP request header; the transport is `connect()`ed to the
/// proxy's relay endpoint — a raw socket directly, or the front proxy's own
/// `dial_udp` association under `dialer-proxy`.
enum Socks5UdpTransport {
    Raw(UdpSocket),
    Chained {
        conn: Arc<dyn ProxyPacketConn>,
        fast: Option<Arc<dyn meow_common::PollPacketConn>>,
    },
}

struct Socks5UdpConn {
    transport: Socks5UdpTransport,
    relay: UdpTarget,
    write_target: Option<(SmolStr, u16)>,
    _control: ControlGuard,
}

impl Socks5UdpConn {
    fn chained_source_mismatch(&self, conn: &dyn ProxyPacketConn, outer_src: SocketAddr) -> bool {
        let evidence = conn
            .local_udp_destination(self.relay.write_dst())
            .or(match self.relay {
                UdpTarget::Addr(addr) => Some(addr),
                UdpTarget::Name { .. } => None,
            });
        let unspecified = outer_src.ip().to_canonical().is_unspecified();
        if let Some(peer) = evidence {
            outer_src.ip().to_canonical() != peer.ip().to_canonical()
                || outer_src.port() != peer.port()
        } else if unspecified {
            outer_src.port() != 0 && outer_src.port() != self.relay.port()
        } else {
            true
        }
    }

    fn encode_chained_frame(&self, data: &[u8], addr: &SocketAddr) -> Result<UdpFrame> {
        let mut pkt: UdpFrame = SmallVec::new();
        if let Some((host, port)) = &self.write_target {
            encode_udp_header_domain(&mut pkt, host, *port);
        } else {
            encode_udp_header(&mut pkt, addr);
        }
        pkt.extend_from_slice(data);
        if pkt.len() > u16::MAX as usize {
            return Err(MeowError::Proxy(format!(
                "socks5 udp: {}B datagram exceeds the u16 frame limit",
                pkt.len()
            )));
        }
        Ok(pkt)
    }
}

#[async_trait]
impl ProxyPacketConn for Socks5UdpConn {
    fn udp_target_is_delegated(&self) -> bool {
        self.write_target.is_some()
    }

    fn poll_packet_conn(self: Arc<Self>) -> Option<Arc<dyn meow_common::PollPacketConn>> {
        match &self.transport {
            Socks5UdpTransport::Raw(_) | Socks5UdpTransport::Chained { fast: Some(_), .. } => {
                Some(self as Arc<dyn meow_common::PollPacketConn>)
            }
            Socks5UdpTransport::Chained { fast: None, .. } => None,
        }
    }

    async fn writes_quiesced(&self) {
        if let Socks5UdpTransport::Chained { conn, .. } = &self.transport {
            conn.writes_quiesced().await;
        }
    }

    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        loop {
            let n = match &self.transport {
                Socks5UdpTransport::Raw(socket) => socket.recv(buf).await.map_err(MeowError::Io)?,
                Socks5UdpTransport::Chained { conn, .. } => {
                    let (rn, outer_src) = conn.read_packet(buf).await?;
                    if self.chained_source_mismatch(conn.as_ref(), outer_src) {
                        debug!(
                            "socks5 udp: dropped chained datagram from {outer_src} (expected {})",
                            self.relay
                        );
                        continue;
                    }
                    rn
                }
            };
            match decode_udp_datagram(
                buf,
                n,
                self.write_target.as_ref().map(|(host, _)| host.as_str()),
            ) {
                Ok(ok) => return Ok(ok),
                Err(e) => debug!("socks5 udp: dropping malformed relay datagram: {e}"),
            }
        }
    }

    async fn write_packet(&self, data: &[u8], addr: &SocketAddr) -> Result<usize> {
        match &self.transport {
            Socks5UdpTransport::Raw(socket) => {
                #[cfg(unix)]
                {
                    let mut hdr = [0u8; 262];
                    let hlen = encode_udp_header_buf(&mut hdr, self.write_target.as_ref(), addr);
                    socket
                        .async_io(tokio::io::Interest::WRITABLE, || {
                            send_vectored_connected_udp(socket, &hdr[..hlen], data)
                        })
                        .await
                        .map_err(MeowError::Io)?;
                }
                #[cfg(not(unix))]
                {
                    let mut pkt: UdpFrame = SmallVec::new();
                    if let Some((host, port)) = &self.write_target {
                        encode_udp_header_domain(&mut pkt, host, *port);
                    } else {
                        encode_udp_header(&mut pkt, addr);
                    }
                    pkt.extend_from_slice(data);
                    socket.send(&pkt).await.map_err(MeowError::Io)?;
                }
            }
            Socks5UdpTransport::Chained { conn, .. } => {
                let pkt = self.encode_chained_frame(data, addr)?;
                let n = conn.write_packet(&pkt, &self.relay.write_dst()).await?;
                if n != pkt.len() {
                    return Err(MeowError::Proxy(format!(
                        "socks5 udp: short write on chained conn ({n} < {})",
                        pkt.len()
                    )));
                }
            }
        }
        Ok(data.len())
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        match &self.transport {
            Socks5UdpTransport::Raw(socket) => socket.local_addr().map_err(MeowError::Io),
            Socks5UdpTransport::Chained { conn, .. } => conn.local_addr(),
        }
    }

    fn close(&self) -> Result<()> {
        self._control.0.abort();
        match &self.transport {
            Socks5UdpTransport::Chained { conn, .. } => conn.close(),
            Socks5UdpTransport::Raw(_) => Ok(()),
        }
    }
}

impl meow_common::PollPacketConn for Socks5UdpConn {
    fn poll_read_packet(
        &self,
        cx: &mut std::task::Context<'_>,
        buf: &mut [u8],
    ) -> std::task::Poll<Result<(usize, SocketAddr)>> {
        loop {
            let n = match &self.transport {
                Socks5UdpTransport::Raw(socket) => {
                    let mut rbuf = tokio::io::ReadBuf::new(buf);
                    std::task::ready!(socket.poll_recv(cx, &mut rbuf)).map_err(MeowError::Io)?;
                    rbuf.filled().len()
                }
                Socks5UdpTransport::Chained { conn, fast } => {
                    let fast = fast.as_ref().expect("poll_packet_conn checked fast");
                    let (rn, outer_src) = std::task::ready!(fast.poll_read_packet(cx, buf))?;
                    if self.chained_source_mismatch(conn.as_ref(), outer_src) {
                        debug!(
                            "socks5 udp: dropped chained datagram from {outer_src} (expected {})",
                            self.relay
                        );
                        continue;
                    }
                    rn
                }
            };
            match decode_udp_datagram(
                buf,
                n,
                self.write_target.as_ref().map(|(host, _)| host.as_str()),
            ) {
                Ok(ok) => return std::task::Poll::Ready(Ok(ok)),
                Err(e) => debug!("socks5 udp: dropping malformed relay datagram: {e}"),
            }
        }
    }

    fn poll_write_packet(
        &self,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
        addr: &SocketAddr,
    ) -> std::task::Poll<Result<usize>> {
        match &self.transport {
            Socks5UdpTransport::Raw(socket) => {
                #[cfg(unix)]
                {
                    let mut hdr = [0u8; 262];
                    let hlen = encode_udp_header_buf(&mut hdr, self.write_target.as_ref(), addr);
                    loop {
                        std::task::ready!(socket.poll_send_ready(cx)).map_err(MeowError::Io)?;
                        match socket.try_io(tokio::io::Interest::WRITABLE, || {
                            send_vectored_connected_udp(socket, &hdr[..hlen], data)
                        }) {
                            Ok(_) => return std::task::Poll::Ready(Ok(data.len())),
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                            Err(e) => return std::task::Poll::Ready(Err(MeowError::Io(e))),
                        }
                    }
                }
                #[cfg(not(unix))]
                {
                    let mut pkt: UdpFrame = SmallVec::new();
                    if let Some((host, port)) = &self.write_target {
                        encode_udp_header_domain(&mut pkt, host, *port);
                    } else {
                        encode_udp_header(&mut pkt, addr);
                    }
                    pkt.extend_from_slice(data);
                    std::task::ready!(socket.poll_send(cx, &pkt)).map_err(MeowError::Io)?;
                    std::task::Poll::Ready(Ok(data.len()))
                }
            }
            Socks5UdpTransport::Chained { fast, .. } => {
                let fast = fast.as_ref().expect("poll_packet_conn checked fast");
                let pkt = self.encode_chained_frame(data, addr)?;
                let n =
                    std::task::ready!(fast.poll_write_packet(cx, &pkt, &self.relay.write_dst()))?;
                if n != pkt.len() {
                    return std::task::Poll::Ready(Err(MeowError::Proxy(format!(
                        "socks5 udp: short write on chained conn ({n} < {})",
                        pkt.len()
                    ))));
                }
                std::task::Poll::Ready(Ok(data.len()))
            }
        }
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;
    use meow_common::MeowError;

    /// "command not supported" — only the refusal test needs it.
    const REPLY_COMMAND_NOT_SUPPORTED: u8 = 0x07;

    // ─── Mock SOCKS5 server ───────────────────────────────────────────────────

    enum AuthMode {
        NoAuth,
        UserPass {
            user: &'static str,
            pass: &'static str,
        },
        ForceNoAuth, // advertise only 0x00 even when client offers 0x02
        NoAcceptable,
    }

    enum ConnectResult {
        Success,
        Fail(u8),
    }

    struct MockServer {
        auth_mode: AuthMode,
        connect_result: ConnectResult,
    }

    impl MockServer {
        fn new_no_auth() -> Self {
            Self {
                auth_mode: AuthMode::NoAuth,
                connect_result: ConnectResult::Success,
            }
        }
        fn new_user_pass(user: &'static str, pass: &'static str) -> Self {
            Self {
                auth_mode: AuthMode::UserPass { user, pass },
                connect_result: ConnectResult::Success,
            }
        }
        fn new_no_acceptable() -> Self {
            Self {
                auth_mode: AuthMode::NoAcceptable,
                connect_result: ConnectResult::Success,
            }
        }
        fn new_force_no_auth() -> Self {
            Self {
                auth_mode: AuthMode::ForceNoAuth,
                connect_result: ConnectResult::Success,
            }
        }
        fn with_connect_fail(mut self, rep: u8) -> Self {
            self.connect_result = ConnectResult::Fail(rep);
            self
        }

        async fn spawn(self) -> (std::net::SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            let handle = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut captured_req = Vec::new();

                // Method negotiation
                let mut hdr = [0u8; 2];
                s.read_exact(&mut hdr).await.unwrap();
                let n_methods = hdr[1] as usize;
                let mut methods = vec![0u8; n_methods];
                s.read_exact(&mut methods).await.unwrap();
                captured_req.extend_from_slice(&hdr);
                captured_req.extend_from_slice(&methods);

                let chosen = match &self.auth_mode {
                    AuthMode::NoAuth | AuthMode::ForceNoAuth => METHOD_NO_AUTH,
                    AuthMode::UserPass { .. } => METHOD_USER_PASS,
                    AuthMode::NoAcceptable => METHOD_NO_ACCEPTABLE,
                };
                s.write_all(&[VERSION, chosen]).await.unwrap();

                if chosen == METHOD_NO_ACCEPTABLE {
                    return captured_req;
                }

                // Sub-negotiation (if chosen = 0x02)
                if chosen == METHOD_USER_PASS {
                    let mut auth_hdr = [0u8; 2];
                    s.read_exact(&mut auth_hdr).await.unwrap();
                    let ulen = auth_hdr[1] as usize;
                    let mut user_bytes = vec![0u8; ulen];
                    s.read_exact(&mut user_bytes).await.unwrap();
                    let mut plen_buf = [0u8; 1];
                    s.read_exact(&mut plen_buf).await.unwrap();
                    let plen = plen_buf[0] as usize;
                    let mut pass_bytes = vec![0u8; plen];
                    s.read_exact(&mut pass_bytes).await.unwrap();

                    let ok = match &self.auth_mode {
                        AuthMode::UserPass { user, pass } => {
                            user_bytes == user.as_bytes() && pass_bytes == pass.as_bytes()
                        }
                        _ => false,
                    };
                    let status = if ok { AUTH_SUCCESS } else { 0x01u8 };
                    s.write_all(&[AUTH_VERSION, status]).await.unwrap();
                    if !ok {
                        return captured_req;
                    }
                }

                // CONNECT request
                let mut req_hdr = [0u8; 4];
                s.read_exact(&mut req_hdr).await.unwrap();
                captured_req.extend_from_slice(&req_hdr);
                let atyp = req_hdr[3];
                let addr_len = match atyp {
                    ATYP_IPV4 => 4,
                    ATYP_DOMAIN => {
                        let mut l = [0u8; 1];
                        s.read_exact(&mut l).await.unwrap();
                        captured_req.push(l[0]);
                        l[0] as usize
                    }
                    ATYP_IPV6 => 16,
                    _ => 0,
                };
                let mut addr_port = vec![0u8; addr_len + 2];
                s.read_exact(&mut addr_port).await.unwrap();
                captured_req.extend_from_slice(&addr_port);

                // Reply
                let rep = match &self.connect_result {
                    ConnectResult::Success => REPLY_SUCCESS,
                    ConnectResult::Fail(r) => *r,
                };
                // Bound addr: IPv4 0.0.0.0:0
                s.write_all(&[VERSION, rep, RESERVED, ATYP_IPV4, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();

                if rep == REPLY_SUCCESS {
                    // Echo payload
                    let mut buf = [0u8; 256];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let _ = s.write_all(&buf[..n]).await;
                            }
                        }
                    }
                }

                captured_req
            });

            (addr, handle)
        }
    }

    fn make_adapter(server: &str, port: u16, auth: Option<(String, String)>) -> Socks5Adapter {
        Socks5Adapter::new(
            server,
            server,
            port,
            auth,
            false,
            false,
            Arc::new(crate::dialer::DirectDialer),
        )
    }

    /// Reports itself as proxied without needing a real front proxy.
    struct FakeProxyDialer;

    #[async_trait]
    impl crate::dialer::TcpDialer for FakeProxyDialer {
        async fn dial(
            &self,
            _host: &str,
            _port: u16,
            _internal: bool,
        ) -> std::io::Result<Box<dyn meow_transport::Stream>> {
            Err(std::io::Error::other("test dialer never connects"))
        }

        fn is_proxy(&self) -> bool {
            true
        }
    }

    /// Fail-closed under `dialer-proxy`: a front that cannot carry UDP must
    /// refuse the association — `NotSupported`, the capability-refusal class
    /// exempt from group dead-marking — rather than egressing the relay
    /// datagrams from a raw socket on the real source path.
    ///
    /// Enforced in `dial_udp` because the tunnel's UDP dispatch calls it
    /// directly without consulting `support_udp()`.
    #[tokio::test]
    async fn udp_associate_is_refused_under_proxy_dialer() {
        let adapter = Socks5Adapter::new(
            "front",
            "127.0.0.1",
            1080,
            None,
            false,
            false,
            Arc::new(FakeProxyDialer),
        )
        .with_udp(true);

        // `ProxyPacketConn` is not `Debug`, so match rather than `expect_err`.
        match adapter.dial_udp(&meta_with_host("example.com", 443)).await {
            Err(MeowError::NotSupported(m)) => assert!(
                m.contains("dialer-proxy"),
                "refusal should name dialer-proxy, got: {m}"
            ),
            Err(other) => panic!("expected NotSupported, got: {other:?}"),
            Ok(_) => panic!("UDP ASSOCIATE must be refused under a proxy dialer"),
        }

        assert!(
            !adapter.support_udp(),
            "advertised capability must agree with the refusal"
        );
    }

    #[test]
    fn udp_still_advertised_under_direct_dialer() {
        assert!(make_adapter("127.0.0.1", 1080, None)
            .with_udp(true)
            .support_udp());
    }

    /// Captures the `internal` flag the adapter hands to its dialer —
    /// proves `dial_tcp` maps `Metadata::is_internal()` through, which is
    /// what keeps probes/housekeeping chained via `dialer-proxy` from
    /// counting as use of a lazy front-hop group (#555).
    struct CaptureFlagDialer {
        seen: std::sync::Mutex<Option<bool>>,
    }

    #[async_trait]
    impl crate::dialer::TcpDialer for CaptureFlagDialer {
        async fn dial(
            &self,
            _host: &str,
            _port: u16,
            internal: bool,
        ) -> std::io::Result<Box<dyn meow_transport::Stream>> {
            *self.seen.lock().unwrap() = Some(internal);
            Err(std::io::Error::other("test dialer never connects"))
        }
    }

    #[tokio::test]
    async fn dial_tcp_forwards_internal_marker_to_dialer() {
        let dialer = Arc::new(CaptureFlagDialer {
            seen: std::sync::Mutex::new(None),
        });
        let adapter = Socks5Adapter::new(
            "front",
            "127.0.0.1",
            1080,
            None,
            false,
            false,
            Arc::clone(&dialer) as Arc<dyn crate::dialer::TcpDialer>,
        );

        // Probe-shaped metadata (the `ConnType::Tunnel` marker) must reach
        // the dialer as `internal: true`.
        let probe = Metadata {
            conn_type: meow_common::ConnType::Tunnel,
            host: "example.com".into(),
            dst_port: 443,
            ..Default::default()
        };
        let _ = adapter.dial_tcp(&probe).await;
        assert_eq!(
            *dialer.seen.lock().unwrap(),
            Some(true),
            "probe dial must propagate internal=true"
        );

        // User-shaped metadata keeps `internal: false`.
        let _ = adapter.dial_tcp(&meta_with_host("example.com", 443)).await;
        assert_eq!(
            *dialer.seen.lock().unwrap(),
            Some(false),
            "user dial must propagate internal=false"
        );
    }

    // ─── Chained UDP (`dialer-proxy`) ────────────────────────────────────────

    /// Mock SOCKS5 server that answers `UDP ASSOCIATE` with a fixed
    /// `BND.ADDR`, then holds the control connection open until the client
    /// drops it (association lifetime, RFC 1928 §7).
    async fn spawn_associate_server(
        bnd: SocketAddr,
        rep: u8,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            // Method negotiation → no-auth.
            let mut hdr = [0u8; 2];
            s.read_exact(&mut hdr).await.unwrap();
            let mut methods = vec![0u8; hdr[1] as usize];
            s.read_exact(&mut methods).await.unwrap();
            s.write_all(&[VERSION, METHOD_NO_AUTH]).await.unwrap();
            // Request header; assert it is UDP ASSOCIATE.
            let mut req = [0u8; 4];
            s.read_exact(&mut req).await.unwrap();
            assert_eq!(req[0], VERSION);
            assert_eq!(req[1], CMD_UDP_ASSOCIATE);
            drain_socks5_addr(&mut s, req[3]).await.unwrap();
            // Reply VER REP RSV ATYP BND.ADDR BND.PORT.
            let mut resp = vec![VERSION, rep, RESERVED];
            match bnd.ip() {
                IpAddr::V4(v4) => {
                    resp.push(ATYP_IPV4);
                    resp.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    resp.push(ATYP_IPV6);
                    resp.extend_from_slice(&v6.octets());
                }
            }
            resp.extend_from_slice(&bnd.port().to_be_bytes());
            s.write_all(&resp).await.unwrap();
            // Hold the control conn open until the client hangs up.
            let mut sink = [0u8; 64];
            while s.read(&mut sink).await.unwrap_or(0) > 0 {}
        });
        (addr, handle)
    }

    /// Variant answering `BND.ADDR` as a domain — servers that relay on a
    /// named interface. Exercises the `RelayAddr::Domain` → `UdpTarget::Name`
    /// path (issue #657).
    async fn spawn_associate_server_domain(
        bnd_host: &str,
        bnd_port: u16,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let host = bnd_host.to_string();
        let handle = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut hdr = [0u8; 2];
            s.read_exact(&mut hdr).await.unwrap();
            let mut methods = vec![0u8; hdr[1] as usize];
            s.read_exact(&mut methods).await.unwrap();
            s.write_all(&[VERSION, METHOD_NO_AUTH]).await.unwrap();
            let mut req = [0u8; 4];
            s.read_exact(&mut req).await.unwrap();
            assert_eq!(req[1], CMD_UDP_ASSOCIATE);
            drain_socks5_addr(&mut s, req[3]).await.unwrap();
            let mut resp = vec![VERSION, REPLY_SUCCESS, RESERVED, ATYP_DOMAIN];
            resp.push(u8::try_from(host.len()).unwrap());
            resp.extend_from_slice(host.as_bytes());
            resp.extend_from_slice(&bnd_port.to_be_bytes());
            s.write_all(&resp).await.unwrap();
            let mut sink = [0u8; 64];
            while s.read(&mut sink).await.unwrap_or(0) > 0 {}
        });
        (addr, handle)
    }

    /// Scripted front `ProxyPacketConn`: reads yield injected
    /// `(datagram, wire-src)` pairs, writes record `(frame, wire-dst)`.
    struct ScriptedFront {
        inbound: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
        written: std::sync::Mutex<Vec<(Vec<u8>, SocketAddr)>>,
        bound: SocketAddr,
        /// Locally-known destination evidence, as a DIRECT front's resolved
        /// write pin would report. `None` models a remote/streamed front.
        local_dest: Option<SocketAddr>,
        /// Truncate every `write_packet` to half the frame — exercises the
        /// datagram-atomicity check on the chained arm.
        short_write: std::sync::atomic::AtomicBool,
        /// Set by `close()` — proves the Chained arm delegates teardown.
        closed: std::sync::atomic::AtomicBool,
        lifecycle: Arc<std::sync::Mutex<Vec<&'static str>>>,
    }

    #[async_trait]
    impl ProxyPacketConn for ScriptedFront {
        async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
            let (data, src) = self
                .inbound
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| MeowError::Proxy("scripted front closed".into()))?;
            let n = data.len().min(buf.len());
            buf[..n].copy_from_slice(&data[..n]);
            Ok((n, src))
        }

        async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> Result<usize> {
            self.written.lock().unwrap().push((buf.to_vec(), *addr));
            if self.short_write.load(std::sync::atomic::Ordering::Relaxed) {
                return Ok(buf.len() / 2);
            }
            Ok(buf.len())
        }

        fn local_addr(&self) -> Result<SocketAddr> {
            Ok(self.bound)
        }

        fn close(&self) -> Result<()> {
            self.closed
                .store(true, std::sync::atomic::Ordering::Relaxed);
            self.lifecycle.lock().unwrap().push("close");
            Ok(())
        }

        fn local_udp_destination(&self, requested: SocketAddr) -> Option<SocketAddr> {
            let _ = requested;
            self.local_dest
        }
    }

    impl Drop for ScriptedFront {
        fn drop(&mut self) {
            self.lifecycle.lock().unwrap().push("drop");
        }
    }

    /// `dialer-proxy` fake: the TCP control conn is a real connection to the
    /// mock SOCKS5 server; `dial_udp_conn` returns the scripted front conn —
    /// or a scripted error, for the stale-capability-snapshot arm.
    struct ChainedDialer {
        server_addr: std::net::SocketAddr,
        front: std::sync::Mutex<Option<Arc<ScriptedFront>>>,
        replacement_front: std::sync::Mutex<Option<Arc<ScriptedFront>>>,
        udp_dialed: std::sync::Mutex<Vec<crate::dialer::UdpTarget>>,
        udp_ok: bool,
        /// When set, `dial_udp_conn` fails with this `ErrorKind` — models a
        /// group front that rotated to a UDP-less member between the
        /// `supports_udp()` snapshot and the dial.
        dial_udp_err: Option<std::io::ErrorKind>,
        /// When set, `UdpTarget::Name` dials fail `Unsupported` (a front
        /// that cannot carry a domain) while literal `Addr` dials succeed —
        /// exercises the caller's local-resolution fallback (issue #657).
        refuse_name_targets: bool,
        /// `internal` flags seen on `dial_udp_conn` — proves metadata
        /// propagation through the chained leg.
        seen_internal: std::sync::Mutex<Vec<bool>>,
        /// `(first conn closed, first conn strong count)` observed by each
        /// UDP dial. The retry assertions use the second entry to prove the
        /// abandoned association was closed and the adapter's strong ref was
        /// released before redialing, not merely by the end of setup.
        front_state_at_dial: std::sync::Mutex<Vec<(bool, usize)>>,
    }

    #[async_trait]
    impl crate::dialer::TcpDialer for ChainedDialer {
        async fn dial(
            &self,
            _host: &str,
            _port: u16,
            _internal: bool,
        ) -> std::io::Result<Box<dyn meow_transport::Stream>> {
            Ok(Box::new(TcpStream::connect(self.server_addr).await?))
        }

        fn is_proxy(&self) -> bool {
            true
        }

        fn supports_udp(&self) -> bool {
            self.udp_ok
        }

        async fn dial_udp_conn(
            &self,
            remote: crate::dialer::UdpTarget,
            internal: bool,
        ) -> std::io::Result<Arc<dyn ProxyPacketConn>> {
            self.seen_internal.lock().unwrap().push(internal);
            if let Some(kind) = self.dial_udp_err {
                return Err(std::io::Error::new(kind, "scripted dial_udp_conn failure"));
            }
            if self.refuse_name_targets && matches!(remote, crate::dialer::UdpTarget::Name { .. }) {
                self.udp_dialed.lock().unwrap().push(remote);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "front cannot carry domain targets",
                ));
            }
            self.udp_dialed.lock().unwrap().push(remote);
            let use_replacement = self.udp_dialed.lock().unwrap().len() > 1;
            if let Some(front) = self.front.lock().unwrap().as_ref() {
                self.front_state_at_dial.lock().unwrap().push((
                    front.closed.load(std::sync::atomic::Ordering::Relaxed),
                    Arc::strong_count(front),
                ));
            }
            let conn = if use_replacement {
                self.replacement_front
                    .lock()
                    .unwrap()
                    .clone()
                    .or_else(|| self.front.lock().unwrap().clone())
            } else {
                self.front.lock().unwrap().clone()
            };
            conn.map(|f| f as Arc<dyn ProxyPacketConn>)
                .ok_or_else(|| std::io::Error::other("no scripted front"))
        }
    }

    fn encode_socks5_datagram(src: SocketAddr, payload: &[u8]) -> Vec<u8> {
        let mut pkt: UdpFrame = SmallVec::new();
        encode_udp_header(&mut pkt, &src);
        pkt.extend_from_slice(payload);
        pkt.to_vec()
    }

    /// The chained dial must reach the *advertised* relay endpoint — the
    /// inner datagram target stays inside the SOCKS5 UDP header.
    #[tokio::test]
    async fn chained_udp_dials_front_to_advertised_relay() {
        let relay: SocketAddr = "10.200.1.1:5300".parse().unwrap();
        let (srv, server) = spawn_associate_server(relay, REPLY_SUCCESS).await;
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let front = Arc::new(ScriptedFront {
            inbound: tokio::sync::Mutex::new(rx),
            written: std::sync::Mutex::new(Vec::new()),
            bound: relay,
            short_write: std::sync::atomic::AtomicBool::new(false),
            local_dest: None,
            closed: std::sync::atomic::AtomicBool::new(false),
            lifecycle: Arc::new(std::sync::Mutex::new(Vec::new())),
        });
        let dialer = Arc::new(ChainedDialer {
            server_addr: srv,
            front: std::sync::Mutex::new(Some(Arc::clone(&front))),
            replacement_front: std::sync::Mutex::new(None),
            udp_dialed: std::sync::Mutex::new(Vec::new()),
            udp_ok: true,
            dial_udp_err: None,
            refuse_name_targets: false,
            seen_internal: std::sync::Mutex::new(Vec::new()),
            front_state_at_dial: std::sync::Mutex::new(Vec::new()),
        });
        let adapter = Socks5Adapter::new(
            "s",
            "127.0.0.1",
            srv.port(),
            None,
            false,
            false,
            Arc::clone(&dialer) as Arc<dyn crate::dialer::TcpDialer>,
        )
        .with_udp(true);
        assert!(adapter.support_udp(), "capable front must advertise UDP");

        let conn = adapter
            .dial_udp(&meta_with_host("example.com", 443))
            .await
            .expect("dial_udp");
        assert_eq!(
            dialer.udp_dialed.lock().unwrap().as_slice(),
            &[crate::dialer::UdpTarget::Addr(relay)],
            "the front association must be bound to the advertised relay"
        );
        assert_eq!(
            dialer.seen_internal.lock().unwrap().as_slice(),
            &[false],
            "user metadata must propagate internal=false to the front dial"
        );

        // Write: wire dst is `relay`; the caller's target lives in the header.
        let target: SocketAddr = "1.2.3.4:443".parse().unwrap();
        conn.write_packet(b"payload", &target).await.unwrap();
        let (frame, wire_dst) = front.written.lock().unwrap().remove(0);
        assert_eq!(wire_dst, relay);
        let mut dec = frame.clone();
        let (data_len, inner_src) = decode_udp_datagram(&mut dec, frame.len(), None).unwrap();
        assert_eq!(inner_src, target);
        assert_eq!(&dec[..data_len], b"payload");

        // Read: a well-formed reply from the relay decodes back to the target.
        tx.send((encode_socks5_datagram(target, b"pong"), relay))
            .await
            .unwrap();
        let mut buf = [0u8; 256];
        let (n, src) = conn.read_packet(&mut buf).await.unwrap();
        assert_eq!(src, target);
        assert_eq!(&buf[..n], b"pong");

        // close() delegates to the front conn and aborts the control-conn
        // guard; the drop path then finishes the teardown chain — the mock
        // server observes EOF and exits (RFC 1928 §7 association teardown).
        conn.close().unwrap();
        assert!(
            front.closed.load(std::sync::atomic::Ordering::Relaxed),
            "close() must delegate to the front conn"
        );
        drop(conn);
        tokio::time::timeout(std::time::Duration::from_secs(2), server)
            .await
            .expect("server must observe control-conn EOF")
            .expect("server task");
    }

    /// A server-side ASSOCIATE refusal (`rep != 0`) surfaces as
    /// `Socks5ConnectFailed` — same on the chained arm — and the control
    /// conn is dropped so the server sees the teardown.
    #[tokio::test]
    async fn chained_udp_associate_refusal_is_connect_failed() {
        let relay: SocketAddr = "10.200.1.9:5300".parse().unwrap();
        let (srv, server) = spawn_associate_server(relay, REPLY_COMMAND_NOT_SUPPORTED).await;
        let (_tx, rx) = tokio::sync::mpsc::channel(8);
        let front = Arc::new(ScriptedFront {
            inbound: tokio::sync::Mutex::new(rx),
            written: std::sync::Mutex::new(Vec::new()),
            bound: relay,
            short_write: std::sync::atomic::AtomicBool::new(false),
            local_dest: None,
            closed: std::sync::atomic::AtomicBool::new(false),
            lifecycle: Arc::new(std::sync::Mutex::new(Vec::new())),
        });
        let dialer = Arc::new(ChainedDialer {
            server_addr: srv,
            front: std::sync::Mutex::new(Some(Arc::clone(&front))),
            replacement_front: std::sync::Mutex::new(None),
            udp_dialed: std::sync::Mutex::new(Vec::new()),
            udp_ok: true,
            dial_udp_err: None,
            refuse_name_targets: false,
            seen_internal: std::sync::Mutex::new(Vec::new()),
            front_state_at_dial: std::sync::Mutex::new(Vec::new()),
        });
        let adapter = Socks5Adapter::new(
            "s",
            "127.0.0.1",
            srv.port(),
            None,
            false,
            false,
            Arc::clone(&dialer) as Arc<dyn crate::dialer::TcpDialer>,
        )
        .with_udp(true);

        match adapter.dial_udp(&meta_with_host("example.com", 443)).await {
            Err(MeowError::Socks5ConnectFailed(REPLY_COMMAND_NOT_SUPPORTED)) => {}
            Err(e) => panic!("expected Socks5ConnectFailed, got: {e:?}"),
            Ok(_) => panic!("a refused ASSOCIATE must not produce a conn"),
        }
        assert!(
            dialer.udp_dialed.lock().unwrap().is_empty(),
            "no front association may be spent on a refused ASSOCIATE"
        );
        tokio::time::timeout(std::time::Duration::from_secs(2), server)
            .await
            .expect("server must observe control-conn EOF")
            .expect("server task");
    }

    /// Chained reads restore the connected-socket filter: datagrams whose
    /// wire source is a specified address other than the relay — and
    /// malformed relay datagrams — are per-datagram drops, never fatal.
    #[tokio::test]
    async fn chained_udp_drops_foreign_source_and_junk() {
        let relay: SocketAddr = "10.200.1.2:5300".parse().unwrap();
        let (srv, _server) = spawn_associate_server(relay, REPLY_SUCCESS).await;
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let front = Arc::new(ScriptedFront {
            inbound: tokio::sync::Mutex::new(rx),
            written: std::sync::Mutex::new(Vec::new()),
            bound: relay,
            short_write: std::sync::atomic::AtomicBool::new(false),
            local_dest: None,
            closed: std::sync::atomic::AtomicBool::new(false),
            lifecycle: Arc::new(std::sync::Mutex::new(Vec::new())),
        });
        let dialer = Arc::new(ChainedDialer {
            server_addr: srv,
            front: std::sync::Mutex::new(Some(Arc::clone(&front))),
            replacement_front: std::sync::Mutex::new(None),
            udp_dialed: std::sync::Mutex::new(Vec::new()),
            udp_ok: true,
            dial_udp_err: None,
            refuse_name_targets: false,
            seen_internal: std::sync::Mutex::new(Vec::new()),
            front_state_at_dial: std::sync::Mutex::new(Vec::new()),
        });
        let adapter = Socks5Adapter::new(
            "s",
            "127.0.0.1",
            srv.port(),
            None,
            false,
            false,
            dialer as Arc<dyn crate::dialer::TcpDialer>,
        )
        .with_udp(true);
        let conn = adapter
            .dial_udp(&meta_with_host("example.com", 443))
            .await
            .expect("dial_udp");

        let target: SocketAddr = "5.6.7.8:53".parse().unwrap();
        // Foreign wire source → dropped.
        let foreign: SocketAddr = "9.9.9.9:9999".parse().unwrap();
        tx.send((encode_socks5_datagram(target, b"spoof"), foreign))
            .await
            .unwrap();
        // Malformed relay datagram → dropped.
        tx.send((b"\xde\xad".to_vec(), relay)).await.unwrap();
        // FRAG ≠ 0 (we do not reassemble) → dropped.
        let mut frag = encode_socks5_datagram(target, b"frag");
        frag[2] = 1;
        tx.send((frag, relay)).await.unwrap();
        // Even a synthetic `0.0.0.0:0` source is not relay evidence when
        // the endpoint is known: it must not bypass validation. The valid
        // frame arrives from the relay endpoint itself.
        let unspecified: SocketAddr = "0.0.0.0:0".parse().unwrap();
        tx.send((encode_socks5_datagram(target, b"bad"), unspecified))
            .await
            .unwrap();
        tx.send((encode_socks5_datagram(target, b"ok"), relay))
            .await
            .unwrap();

        let mut buf = [0u8; 256];
        let (n, src) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            conn.read_packet(&mut buf),
        )
        .await
        .expect("read must skip junk, not hang")
        .unwrap();
        assert_eq!(src, target);
        assert_eq!(&buf[..n], b"ok");
    }

    /// A `0.0.0.0` BND address ("same host as the control connection") is
    /// rewritten to the server endpoint before the front is dialed — as
    /// `UdpTarget::Name` of the server name (which collapses to `Addr`
    /// here because this test's server is an IP literal). Matches mihomo's
    /// unspecified-BND substitution, extended by issue #657 to keep the
    /// domain form for domain-named servers.
    #[tokio::test]
    async fn chained_udp_wildcard_bnd_rewritten_to_server_ip() {
        let relay: SocketAddr = "0.0.0.0:5301".parse().unwrap();
        let (srv, _server) = spawn_associate_server(relay, REPLY_SUCCESS).await;
        let (_tx, rx) = tokio::sync::mpsc::channel(8);
        let front = Arc::new(ScriptedFront {
            inbound: tokio::sync::Mutex::new(rx),
            written: std::sync::Mutex::new(Vec::new()),
            bound: "127.0.0.1:5301".parse().unwrap(),
            short_write: std::sync::atomic::AtomicBool::new(false),
            local_dest: None,
            closed: std::sync::atomic::AtomicBool::new(false),
            lifecycle: Arc::new(std::sync::Mutex::new(Vec::new())),
        });
        let dialer = Arc::new(ChainedDialer {
            server_addr: srv,
            front: std::sync::Mutex::new(Some(Arc::clone(&front))),
            replacement_front: std::sync::Mutex::new(None),
            udp_dialed: std::sync::Mutex::new(Vec::new()),
            udp_ok: true,
            dial_udp_err: None,
            refuse_name_targets: false,
            seen_internal: std::sync::Mutex::new(Vec::new()),
            front_state_at_dial: std::sync::Mutex::new(Vec::new()),
        });
        let adapter = Socks5Adapter::new(
            "s",
            "127.0.0.1",
            srv.port(),
            None,
            false,
            false,
            Arc::clone(&dialer) as Arc<dyn crate::dialer::TcpDialer>,
        )
        .with_udp(true);
        let _conn = adapter
            .dial_udp(&meta_with_host("example.com", 443))
            .await
            .expect("dial_udp");
        let dialed = dialer.udp_dialed.lock().unwrap().clone();
        assert_eq!(dialed.len(), 1);
        assert_eq!(
            dialed[0],
            crate::dialer::UdpTarget::Addr("127.0.0.1:5301".parse().unwrap()),
        );
    }

    /// Stale capability snapshot: `supports_udp()` passed, but the front
    /// refuses at dial time (e.g. a group rotated to a UDP-less member).
    /// The dialer's `ErrorKind::Unsupported` must reconstitute
    /// `MeowError::NotSupported` — the exact variant that stays exempt from
    /// group dead-marking.
    #[tokio::test]
    async fn chained_udp_maps_unsupported_to_notsupported() {
        let relay: SocketAddr = "10.200.1.3:5300".parse().unwrap();
        let (srv, _server) = spawn_associate_server(relay, REPLY_SUCCESS).await;
        let (_tx, rx) = tokio::sync::mpsc::channel(8);
        let front = Arc::new(ScriptedFront {
            inbound: tokio::sync::Mutex::new(rx),
            written: std::sync::Mutex::new(Vec::new()),
            bound: relay,
            short_write: std::sync::atomic::AtomicBool::new(false),
            local_dest: None,
            closed: std::sync::atomic::AtomicBool::new(false),
            lifecycle: Arc::new(std::sync::Mutex::new(Vec::new())),
        });
        let dialer = Arc::new(ChainedDialer {
            server_addr: srv,
            front: std::sync::Mutex::new(Some(Arc::clone(&front))),
            replacement_front: std::sync::Mutex::new(None),
            udp_dialed: std::sync::Mutex::new(Vec::new()),
            udp_ok: true,
            dial_udp_err: Some(std::io::ErrorKind::Unsupported),
            refuse_name_targets: false,
            seen_internal: std::sync::Mutex::new(Vec::new()),
            front_state_at_dial: std::sync::Mutex::new(Vec::new()),
        });
        let adapter = Socks5Adapter::new(
            "s",
            "127.0.0.1",
            srv.port(),
            None,
            false,
            false,
            dialer as Arc<dyn crate::dialer::TcpDialer>,
        )
        .with_udp(true);

        match adapter.dial_udp(&meta_with_host("example.com", 443)).await {
            Err(MeowError::NotSupported(_)) => {}
            Err(e) => panic!("expected NotSupported, got: {e:?}"),
            Ok(_) => panic!("a front refusal must not produce a live conn"),
        }
    }

    /// Chained writes must reject a frame that exceeds the u16 limit a
    /// stream-framed front could carry, and any short write on the front
    /// conn (datagram atomicity — a torn SOCKS5 datagram would desync).
    #[tokio::test]
    async fn chained_udp_rejects_oversized_and_short_writes() {
        let relay: SocketAddr = "10.200.1.4:5300".parse().unwrap();
        let (srv, _server) = spawn_associate_server(relay, REPLY_SUCCESS).await;
        let (_tx, rx) = tokio::sync::mpsc::channel(8);
        let front = Arc::new(ScriptedFront {
            inbound: tokio::sync::Mutex::new(rx),
            written: std::sync::Mutex::new(Vec::new()),
            bound: relay,
            short_write: std::sync::atomic::AtomicBool::new(false),
            local_dest: None,
            closed: std::sync::atomic::AtomicBool::new(false),
            lifecycle: Arc::new(std::sync::Mutex::new(Vec::new())),
        });
        let dialer = Arc::new(ChainedDialer {
            server_addr: srv,
            front: std::sync::Mutex::new(Some(Arc::clone(&front))),
            replacement_front: std::sync::Mutex::new(None),
            udp_dialed: std::sync::Mutex::new(Vec::new()),
            udp_ok: true,
            dial_udp_err: None,
            refuse_name_targets: false,
            seen_internal: std::sync::Mutex::new(Vec::new()),
            front_state_at_dial: std::sync::Mutex::new(Vec::new()),
        });
        let adapter = Socks5Adapter::new(
            "s",
            "127.0.0.1",
            srv.port(),
            None,
            false,
            false,
            dialer as Arc<dyn crate::dialer::TcpDialer>,
        )
        .with_udp(true);
        let conn = adapter
            .dial_udp(&meta_with_host("example.com", 443))
            .await
            .expect("dial_udp");
        let target: SocketAddr = "1.2.3.4:443".parse().unwrap();

        // header(10) + u16::MAX payload already overflows the frame limit.
        let huge = vec![0u8; u16::MAX as usize];
        assert!(
            conn.write_packet(&huge, &target).await.is_err(),
            "oversized frame must be rejected, not wrapped into the stream"
        );

        front
            .short_write
            .store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(
            conn.write_packet(b"payload", &target).await.is_err(),
            "short write on the front conn must error"
        );
    }

    /// A domain-form BND first offers `UdpTarget::Name` to the front. When
    /// that front cannot attest the concrete peer it resolved, setup retries
    /// the locally resolved literal rather than accepting unverifiable
    /// concrete replies later (issue #657, chained-evidence review).
    #[tokio::test]
    async fn chained_udp_unattesting_domain_bnd_retries_literal() {
        let (srv, _server) = spawn_associate_server_domain("localhost", 5300).await;
        let (_tx, rx) = tokio::sync::mpsc::channel(8);
        let front = Arc::new(ScriptedFront {
            inbound: tokio::sync::Mutex::new(rx),
            written: std::sync::Mutex::new(Vec::new()),
            bound: "127.0.0.1:5300".parse().unwrap(),
            short_write: std::sync::atomic::AtomicBool::new(false),
            local_dest: None,
            closed: std::sync::atomic::AtomicBool::new(false),
            lifecycle: Arc::new(std::sync::Mutex::new(Vec::new())),
        });
        let dialer = Arc::new(ChainedDialer {
            server_addr: srv,
            front: std::sync::Mutex::new(Some(Arc::clone(&front))),
            replacement_front: std::sync::Mutex::new(None),
            udp_dialed: std::sync::Mutex::new(Vec::new()),
            udp_ok: true,
            dial_udp_err: None,
            refuse_name_targets: false,
            seen_internal: std::sync::Mutex::new(Vec::new()),
            front_state_at_dial: std::sync::Mutex::new(Vec::new()),
        });
        let adapter = Socks5Adapter::new(
            "s",
            "127.0.0.1",
            srv.port(),
            None,
            false,
            false,
            Arc::clone(&dialer) as Arc<dyn crate::dialer::TcpDialer>,
        )
        .with_udp(true);
        let conn = adapter
            .dial_udp(&meta_with_ipv4(Ipv4Addr::new(8, 8, 8, 8), 53))
            .await
            .expect("dial_udp");
        assert_eq!(
            conn.local_udp_destination("8.8.8.8:53".parse().unwrap()),
            None,
            "encoding a SOCKS5 request target is not local peer evidence"
        );
        let dialed = dialer.udp_dialed.lock().unwrap().clone();
        assert_eq!(
            dialed.len(),
            2,
            "an unattesting name front must be retried with the local literal"
        );
        assert_eq!(
            dialed[0],
            crate::dialer::UdpTarget::Name {
                host: "localhost".into(),
                port: 5300
            }
        );
        let crate::dialer::UdpTarget::Addr(addr) = dialed[1] else {
            panic!("fallback must dial a literal, got {:?}", dialed[1]);
        };
        assert!(addr.ip().is_loopback() && addr.port() == 5300);
    }

    /// When an unattesting name front cannot use a local literal either,
    /// association setup fails. Keeping the name association would only
    /// blackhole every concrete reply later.
    #[tokio::test]
    async fn chained_udp_unattesting_name_fails_setup_without_local_resolution() {
        let unresolvable = format!("{}.invalid", "a".repeat(64));
        let (srv, _server) = spawn_associate_server_domain(&unresolvable, 5300).await;
        let (_tx, rx) = tokio::sync::mpsc::channel(8);
        let front = Arc::new(ScriptedFront {
            inbound: tokio::sync::Mutex::new(rx),
            written: std::sync::Mutex::new(Vec::new()),
            bound: "127.0.0.1:5300".parse().unwrap(),
            short_write: std::sync::atomic::AtomicBool::new(false),
            local_dest: None,
            closed: std::sync::atomic::AtomicBool::new(false),
            lifecycle: Arc::new(std::sync::Mutex::new(Vec::new())),
        });
        let dialer = Arc::new(ChainedDialer {
            server_addr: srv,
            front: std::sync::Mutex::new(Some(Arc::clone(&front))),
            replacement_front: std::sync::Mutex::new(None),
            udp_dialed: std::sync::Mutex::new(Vec::new()),
            udp_ok: true,
            dial_udp_err: None,
            refuse_name_targets: false,
            seen_internal: std::sync::Mutex::new(Vec::new()),
            front_state_at_dial: std::sync::Mutex::new(Vec::new()),
        });
        let adapter = Socks5Adapter::new(
            "s",
            "127.0.0.1",
            srv.port(),
            None,
            false,
            false,
            Arc::clone(&dialer) as Arc<dyn crate::dialer::TcpDialer>,
        )
        .with_udp(true);
        let Err(err) = adapter
            .dial_udp(&meta_with_ipv4(Ipv4Addr::new(8, 8, 8, 8), 53))
            .await
        else {
            panic!("unresolvable unattesting name relay must fail setup")
        };
        assert!(
            matches!(err, MeowError::Io(_)),
            "setup failure must stay an ordinary dial error, got {err:?}"
        );
    }

    /// A wildcard BND on a *domain-named* server dials `UdpTarget::Name` of
    /// the server name — "same host as the control connection" must mean
    /// the front's resolution of that name, not ours (issue #657).
    #[tokio::test]
    async fn chained_udp_wildcard_bnd_domain_server_dials_name() {
        let relay: SocketAddr = "0.0.0.0:5301".parse().unwrap();
        let (srv, _server) = spawn_associate_server(relay, REPLY_SUCCESS).await;
        let (_tx, rx) = tokio::sync::mpsc::channel(8);
        let front = Arc::new(ScriptedFront {
            inbound: tokio::sync::Mutex::new(rx),
            written: std::sync::Mutex::new(Vec::new()),
            bound: "127.0.0.1:5301".parse().unwrap(),
            short_write: std::sync::atomic::AtomicBool::new(false),
            local_dest: Some("127.0.0.1:5301".parse().unwrap()),
            closed: std::sync::atomic::AtomicBool::new(false),
            lifecycle: Arc::new(std::sync::Mutex::new(Vec::new())),
        });
        let dialer = Arc::new(ChainedDialer {
            server_addr: srv,
            front: std::sync::Mutex::new(Some(Arc::clone(&front))),
            replacement_front: std::sync::Mutex::new(None),
            udp_dialed: std::sync::Mutex::new(Vec::new()),
            udp_ok: true,
            dial_udp_err: None,
            refuse_name_targets: false,
            seen_internal: std::sync::Mutex::new(Vec::new()),
            front_state_at_dial: std::sync::Mutex::new(Vec::new()),
        });
        let adapter = Socks5Adapter::new(
            "s",
            "localhost",
            srv.port(),
            None,
            false,
            false,
            Arc::clone(&dialer) as Arc<dyn crate::dialer::TcpDialer>,
        )
        .with_udp(true);
        let _conn = adapter
            .dial_udp(&meta_with_ipv4(Ipv4Addr::new(8, 8, 8, 8), 53))
            .await
            .expect("dial_udp");
        assert_eq!(
            dialer.udp_dialed.lock().unwrap().as_slice(),
            &[crate::dialer::UdpTarget::Name {
                host: "localhost".into(),
                port: 5301
            }],
        );
    }

    /// A front that cannot carry a domain target answers `Unsupported`;
    /// the adapter resolves the name locally and redials the literal —
    /// the pre-#657 behavior, still fail-closed through the chain.
    #[tokio::test]
    async fn chained_udp_name_unsupported_falls_back_to_local_literal() {
        let relay: SocketAddr = "0.0.0.0:5301".parse().unwrap();
        let (srv, _server) = spawn_associate_server(relay, REPLY_SUCCESS).await;
        let (_tx, rx) = tokio::sync::mpsc::channel(8);
        let front = Arc::new(ScriptedFront {
            inbound: tokio::sync::Mutex::new(rx),
            written: std::sync::Mutex::new(Vec::new()),
            bound: "127.0.0.1:5301".parse().unwrap(),
            short_write: std::sync::atomic::AtomicBool::new(false),
            local_dest: None,
            closed: std::sync::atomic::AtomicBool::new(false),
            lifecycle: Arc::new(std::sync::Mutex::new(Vec::new())),
        });
        let dialer = Arc::new(ChainedDialer {
            server_addr: srv,
            front: std::sync::Mutex::new(Some(Arc::clone(&front))),
            replacement_front: std::sync::Mutex::new(None),
            udp_dialed: std::sync::Mutex::new(Vec::new()),
            udp_ok: true,
            dial_udp_err: None,
            refuse_name_targets: true,
            seen_internal: std::sync::Mutex::new(Vec::new()),
            front_state_at_dial: std::sync::Mutex::new(Vec::new()),
        });
        let adapter = Socks5Adapter::new(
            "s",
            "localhost",
            srv.port(),
            None,
            false,
            false,
            Arc::clone(&dialer) as Arc<dyn crate::dialer::TcpDialer>,
        )
        .with_udp(true);
        let _conn = adapter
            .dial_udp(&meta_with_ipv4(Ipv4Addr::new(8, 8, 8, 8), 53))
            .await
            .expect("name refusal falls back to a local literal dial");
        let dialed = dialer.udp_dialed.lock().unwrap().clone();
        assert_eq!(dialed.len(), 2, "name attempt, then literal retry");
        assert_eq!(
            dialed[0],
            crate::dialer::UdpTarget::Name {
                host: "localhost".into(),
                port: 5301
            }
        );
        let crate::dialer::UdpTarget::Addr(addr) = dialed[1] else {
            panic!("fallback must dial a literal, got {:?}", dialed[1]);
        };
        assert!(addr.ip().is_loopback(), "localhost resolves loopback");
        assert_eq!(addr.port(), 5301);
    }

    /// A name relay offered to a front without peer evidence is retried as
    /// the locally resolved literal. After that retry the relay endpoint is
    /// exact wire evidence: foreign concrete sources still drop while the
    /// real relay's concrete replies are accepted.
    #[tokio::test]
    async fn chained_udp_unattesting_name_relay_retries_literal_and_filters() {
        let (srv, _server) = spawn_associate_server_domain("localhost", 5300).await;
        let (_tx, rx) = tokio::sync::mpsc::channel(8);
        let lifecycle = Arc::new(std::sync::Mutex::new(Vec::new()));
        let front = Arc::new(ScriptedFront {
            inbound: tokio::sync::Mutex::new(rx),
            written: std::sync::Mutex::new(Vec::new()),
            bound: "127.0.0.1:5300".parse().unwrap(),
            short_write: std::sync::atomic::AtomicBool::new(false),
            local_dest: None,
            closed: std::sync::atomic::AtomicBool::new(false),
            lifecycle: Arc::clone(&lifecycle),
        });
        let (replacement_tx, replacement_rx) = tokio::sync::mpsc::channel(8);
        let replacement = Arc::new(ScriptedFront {
            inbound: tokio::sync::Mutex::new(replacement_rx),
            written: std::sync::Mutex::new(Vec::new()),
            bound: "127.0.0.1:5300".parse().unwrap(),
            short_write: std::sync::atomic::AtomicBool::new(false),
            local_dest: None,
            closed: std::sync::atomic::AtomicBool::new(false),
            lifecycle: Arc::new(std::sync::Mutex::new(Vec::new())),
        });
        let dialer = Arc::new(ChainedDialer {
            server_addr: srv,
            front: std::sync::Mutex::new(Some(Arc::clone(&front))),
            replacement_front: std::sync::Mutex::new(None),
            udp_dialed: std::sync::Mutex::new(Vec::new()),
            udp_ok: true,
            dial_udp_err: None,
            refuse_name_targets: false,
            seen_internal: std::sync::Mutex::new(Vec::new()),
            front_state_at_dial: std::sync::Mutex::new(Vec::new()),
        });
        *dialer.replacement_front.lock().unwrap() = Some(Arc::clone(&replacement));
        let adapter = Socks5Adapter::new(
            "s",
            "127.0.0.1",
            srv.port(),
            None,
            false,
            false,
            Arc::clone(&dialer) as Arc<dyn crate::dialer::TcpDialer>,
        )
        .with_udp(true);
        let conn = adapter
            .dial_udp(&meta_with_ipv4(Ipv4Addr::new(8, 8, 8, 8), 53))
            .await
            .expect("dial_udp");
        assert!(
            front.closed.load(std::sync::atomic::Ordering::Relaxed),
            "the discarded name association must close before the retry"
        );
        conn.write_packet(b"payload", &"0.0.0.0:0".parse().unwrap())
            .await
            .unwrap();
        assert!(
            replacement
                .written
                .lock()
                .unwrap()
                .iter()
                .any(|(frame, _)| frame.windows(7).any(|w| w == b"payload")),
            "the distinct replacement association must carry traffic"
        );
        let front_states = dialer.front_state_at_dial.lock().unwrap().clone();
        assert_eq!(front_states.len(), 2, "name attempt then literal retry");
        assert_eq!(
            front_states[1],
            (true, 2),
            "literal retry must happen only after close and after the adapter              released its strong ref (test + dialer fixture refs remain)"
        );
        let literal_relay = match dialer.udp_dialed.lock().unwrap().last() {
            Some(crate::dialer::UdpTarget::Addr(addr)) => *addr,
            other => panic!("unattesting name front must retry a literal: {other:?}"),
        };

        let inner: SocketAddr = "8.8.8.8:53".parse().unwrap();
        // A domain-form relay source decoded by the front is represented as
        // an unspecified IP with the reported source port. The port is still
        // association-level relay evidence: the wrong one must be dropped.
        let mut junk: UdpFrame = SmallVec::new();
        encode_udp_header(&mut junk, &inner);
        junk.extend_from_slice(b"junk");
        replacement_tx
            .send((junk.to_vec(), "0.0.0.0:9999".parse().unwrap()))
            .await
            .unwrap();
        // A concrete same-port source that is not the literal relay endpoint
        // is foreign relay traffic, not a valid response to this association.
        let mut frame: UdpFrame = SmallVec::new();
        encode_udp_header(&mut frame, &inner);
        frame.extend_from_slice(b"rejected");
        replacement_tx
            .send((frame.to_vec(), "198.51.100.99:5300".parse().unwrap()))
            .await
            .unwrap();
        replacement_tx
            .send((junk.to_vec(), "198.51.100.99:9999".parse().unwrap()))
            .await
            .unwrap();

        let mut accepted: UdpFrame = SmallVec::new();
        encode_udp_header(&mut accepted, &inner);
        accepted.extend_from_slice(b"reply");
        let mut buf = [0u8; 128];
        replacement_tx
            .send((accepted.to_vec(), literal_relay))
            .await
            .unwrap();
        // The foreign concrete frame is skipped; the literal retry makes the
        // real relay endpoint locally verifiable, so its concrete reply is
        // accepted instead of blackholed.
        let (n, src) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            conn.read_packet(&mut buf),
        )
        .await
        .expect("verified literal relay reply must remain usable")
        .unwrap();
        assert_eq!(&buf[..n], b"reply");
        assert_eq!(src, inner);

        // The first object remains reachable through the test and dialer
        // fixtures. Releasing those references must reveal exactly one close
        // followed by the final drop; if the adapter had kept its association
        // Arc alive across resolve/redial, the drop would not happen here.
        assert_eq!(lifecycle.lock().unwrap().as_slice(), ["close"]);
        drop(adapter);
        drop(dialer);
        drop(front);
        assert_eq!(lifecycle.lock().unwrap().as_slice(), ["close", "drop"]);
    }

    /// A name-form relay is not a license to accept every same-port frame
    /// when the successful front exposes where it actually sent them. With a
    /// DIRECT front the outer relay hop is locally known IP+port evidence:
    /// a same-port foreign IP is spoofing and must drop. This is only the
    /// relay-hop discipline — the decoded target may still answer from a
    /// second port, as TFTP-style UDP servers do.
    #[tokio::test]
    async fn chained_udp_name_relay_enforces_front_peer_evidence() {
        let relay: SocketAddr = "10.200.1.2:5300".parse().unwrap();
        let (srv, _server) = spawn_associate_server_domain("relay.internal", 5300).await;
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let front = Arc::new(ScriptedFront {
            inbound: tokio::sync::Mutex::new(rx),
            written: std::sync::Mutex::new(Vec::new()),
            bound: relay,
            local_dest: Some(relay),
            short_write: std::sync::atomic::AtomicBool::new(false),
            closed: std::sync::atomic::AtomicBool::new(false),
            lifecycle: Arc::new(std::sync::Mutex::new(Vec::new())),
        });
        let dialer = Arc::new(ChainedDialer {
            server_addr: srv,
            front: std::sync::Mutex::new(Some(Arc::clone(&front))),
            replacement_front: std::sync::Mutex::new(None),
            udp_dialed: std::sync::Mutex::new(Vec::new()),
            udp_ok: true,
            dial_udp_err: None,
            refuse_name_targets: false,
            seen_internal: std::sync::Mutex::new(Vec::new()),
            front_state_at_dial: std::sync::Mutex::new(Vec::new()),
        });
        let adapter = Socks5Adapter::new(
            "s",
            "127.0.0.1",
            srv.port(),
            None,
            false,
            false,
            Arc::clone(&dialer) as Arc<dyn crate::dialer::TcpDialer>,
        )
        .with_udp(true);
        let conn = adapter
            .dial_udp(&meta_with_ipv4(Ipv4Addr::new(8, 8, 8, 8), 53))
            .await
            .expect("dial_udp");

        let spoofed: SocketAddr = "10.200.1.99:5300".parse().unwrap();
        let target: SocketAddr = "8.8.8.8:53".parse().unwrap();
        tx.send((encode_socks5_datagram(target, b"spoof"), spoofed))
            .await
            .unwrap();
        // Same outer relay endpoint, but the UDP target itself answers from
        // a second port. That inner port is payload addressing, not relay
        // evidence, and must remain unenforced.
        let cross_port_target: SocketAddr = "8.8.8.8:1053".parse().unwrap();
        tx.send((
            encode_socks5_datagram(cross_port_target, b"cross-port"),
            relay,
        ))
        .await
        .unwrap();

        let mut buf = [0u8; 128];
        let (n, src) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            conn.read_packet(&mut buf),
        )
        .await
        .expect("foreign spoof must be skipped, not consume the read")
        .unwrap();
        assert_eq!(&buf[..n], b"cross-port");
        assert_eq!(src, cross_port_target);
    }

    /// A direct DNS-via-proxy dial has no tunnel-owned outer lease. The
    /// adapter's own name→literal fallback must still be one selection
    /// lease: consistent hashing keys the empty single-label name and its
    /// resolved loopback literal to different members in a seven-member
    /// group, so a per-dispatch lease observably splits the retry.
    #[tokio::test]
    async fn dns_chained_udp_literal_fallback_replays_consistent_hash_member() {
        use crate::dialer::{DialerTarget, NamedProxyDialer};
        use crate::group::load_balance::{LbStrategy, LoadBalanceGroup};
        use meow_common::{DelayHistory, Proxy};

        struct IdlePacketConn;
        #[async_trait]
        impl ProxyPacketConn for IdlePacketConn {
            async fn read_packet(&self, _buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
                std::future::pending().await
            }
            async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> Result<usize> {
                Ok(buf.len())
            }
            fn local_addr(&self) -> Result<SocketAddr> {
                Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345))
            }
            fn close(&self) -> Result<()> {
                Ok(())
            }
        }

        struct LeaseLeaf {
            name: String,
            server_addr: SocketAddr,
            health: ProxyHealth,
            seen: std::sync::Mutex<Vec<String>>,
        }

        #[async_trait]
        impl ProxyAdapter for LeaseLeaf {
            fn name(&self) -> &str {
                &self.name
            }
            fn adapter_type(&self) -> AdapterType {
                AdapterType::Trojan
            }
            fn addr(&self) -> &str {
                "front.invalid:443"
            }
            fn support_udp(&self) -> bool {
                true
            }
            async fn dial_tcp(&self, _metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
                let stream = TcpStream::connect(self.server_addr)
                    .await
                    .map_err(MeowError::Io)?;
                Ok(Box::new(stream))
            }
            async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
                if !metadata.host.is_empty() {
                    self.seen
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(format!("name:{}", metadata.host));
                    return Err(MeowError::NotSupported(
                        "front cannot carry domain UDP targets".into(),
                    ));
                }
                self.seen
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(format!(
                        "addr:{}",
                        metadata.dst_ip.expect("literal fallback carries dst_ip")
                    ));
                Ok(Box::new(IdlePacketConn))
            }
            fn health(&self) -> &ProxyHealth {
                &self.health
            }
        }

        impl Proxy for LeaseLeaf {
            fn alive(&self) -> bool {
                self.health.alive()
            }
            fn alive_for_url(&self, _url: &str) -> bool {
                self.health.alive()
            }
            fn last_delay(&self) -> u16 {
                1
            }
            fn last_delay_for_url(&self, _url: &str) -> u16 {
                1
            }
            fn delay_history(&self) -> Vec<DelayHistory> {
                Vec::new()
            }
        }

        // Wildcard BND makes the association target the adapter's server
        // name (`localhost`). With seven members the consistent hashes of
        // that single-label target's empty key and either loopback literal
        // (`127.0.0.1` or `::1`) are distinct, independent of resolver
        // family ordering.
        let wildcard: SocketAddr = "0.0.0.0:5300".parse().unwrap();
        let (srv, _server) = spawn_associate_server(wildcard, REPLY_SUCCESS).await;
        let leaves: Vec<Arc<LeaseLeaf>> = (0..7)
            .map(|index| {
                Arc::new(LeaseLeaf {
                    name: format!("M{index}"),
                    server_addr: srv,
                    health: ProxyHealth::new(),
                    seen: std::sync::Mutex::new(Vec::new()),
                })
            })
            .collect();
        let members: Vec<Arc<dyn Proxy>> = leaves
            .iter()
            .map(|leaf| Arc::clone(leaf) as Arc<dyn Proxy>)
            .collect();
        let group: Arc<dyn Proxy> = Arc::new(LoadBalanceGroup::new(
            "front",
            members,
            LbStrategy::ConsistentHashing,
        ));
        let registry = crate::dialer::ProxyRegistry::default();
        registry.publish(Arc::new(std::collections::HashMap::from([(
            SmolStr::from("front"),
            group,
        )])));
        let dialer: Arc<dyn crate::dialer::TcpDialer> =
            Arc::new(NamedProxyDialer::new(DialerTarget::new("front", &registry)));
        let adapter = Socks5Adapter::new("s", "localhost", srv.port(), None, false, false, dialer)
            .with_udp(true);
        let meta = meta_with_ipv4(Ipv4Addr::new(8, 8, 8, 8), 53);
        let conn = meow_common::socket_protect::dns_via_proxy_dial_scope(adapter.dial_udp(&meta))
            .await
            .expect("the literal fallback through the pinned member succeeds");
        drop(conn);

        let observations: Vec<Vec<String>> = leaves
            .iter()
            .map(|leaf| {
                leaf.seen
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone()
            })
            .collect();
        let both = observations
            .iter()
            .filter(|events| {
                events.iter().any(|event| event.starts_with("name:"))
                    && events.iter().any(|event| event.starts_with("addr:"))
            })
            .count();
        assert_eq!(
            both, 1,
            "the literal retry must replay the member that refused Name: {observations:?}"
        );
        assert_eq!(
            observations
                .iter()
                .filter(|events| !events.is_empty())
                .count(),
            1,
            "no other consistent-hash member may participate in the retry: {observations:?}"
        );
    }

    /// This adapter as a *front*: host-only metadata (the dialer layer's
    /// encoding of `UdpTarget::Name`) stamps every datagram's SOCKS5 DST
    /// field with ATYP_DOMAIN — the server resolves the name (issue #657).
    #[tokio::test]
    async fn front_udp_domain_target_stamps_domain_header() {
        let relay: SocketAddr = "127.0.0.1:5300".parse().unwrap();
        let (srv, _server) = spawn_associate_server(relay, REPLY_SUCCESS).await;
        let (_tx, rx) = tokio::sync::mpsc::channel(8);
        let front = Arc::new(ScriptedFront {
            inbound: tokio::sync::Mutex::new(rx),
            written: std::sync::Mutex::new(Vec::new()),
            bound: relay,
            short_write: std::sync::atomic::AtomicBool::new(false),
            local_dest: None,
            closed: std::sync::atomic::AtomicBool::new(false),
            lifecycle: Arc::new(std::sync::Mutex::new(Vec::new())),
        });
        let dialer = Arc::new(ChainedDialer {
            server_addr: srv,
            front: std::sync::Mutex::new(Some(Arc::clone(&front))),
            replacement_front: std::sync::Mutex::new(None),
            udp_dialed: std::sync::Mutex::new(Vec::new()),
            udp_ok: true,
            dial_udp_err: None,
            refuse_name_targets: false,
            seen_internal: std::sync::Mutex::new(Vec::new()),
            front_state_at_dial: std::sync::Mutex::new(Vec::new()),
        });
        let adapter = Socks5Adapter::new(
            "s",
            "127.0.0.1",
            srv.port(),
            None,
            false,
            false,
            Arc::clone(&dialer) as Arc<dyn crate::dialer::TcpDialer>,
        )
        .with_udp(true);
        // The dialer-layer encoding of `UdpTarget::Name`: host set, no dst_ip.
        let meta = Metadata {
            network: meow_common::Network::Udp,
            host: "back.internal".into(),
            dst_port: 8388,
            ..Default::default()
        };
        let conn = adapter.dial_udp(&meta).await.expect("dial_udp");
        conn.write_packet(b"payload", &"0.0.0.0:8388".parse().unwrap())
            .await
            .unwrap();

        let written = front.written.lock().unwrap().clone();
        assert_eq!(written.len(), 1);
        let (frame, dst) = &written[0];
        // RSV(2) FRAG(1) ATYP_DOMAIN LEN host PORT — then payload.
        assert_eq!(&frame[..4], &[0, 0, 0, ATYP_DOMAIN]);
        assert_eq!(frame[4] as usize, "back.internal".len());
        assert_eq!(&frame[5..5 + 13], b"back.internal");
        assert_eq!(
            u16::from_be_bytes([frame[18], frame[19]]),
            8388,
            "domain header port"
        );
        assert_eq!(&frame[20..], b"payload");
        // The wire destination is the relay, not the domain placeholder.
        assert_eq!(*dst, relay);
    }

    /// A host-only destination longer than 255 bytes cannot be encoded as
    /// ATYP_DOMAIN — refuse with `NotSupported` so the dialer layer falls
    /// back to a locally-resolved literal (issue #657).
    #[tokio::test]
    async fn front_udp_overlong_domain_refused() {
        let relay: SocketAddr = "127.0.0.1:5300".parse().unwrap();
        let (srv, _server) = spawn_associate_server(relay, REPLY_SUCCESS).await;
        let (_tx, rx) = tokio::sync::mpsc::channel(8);
        let front = Arc::new(ScriptedFront {
            inbound: tokio::sync::Mutex::new(rx),
            written: std::sync::Mutex::new(Vec::new()),
            bound: relay,
            short_write: std::sync::atomic::AtomicBool::new(false),
            local_dest: None,
            closed: std::sync::atomic::AtomicBool::new(false),
            lifecycle: Arc::new(std::sync::Mutex::new(Vec::new())),
        });
        let dialer = Arc::new(ChainedDialer {
            server_addr: srv,
            front: std::sync::Mutex::new(Some(front)),
            replacement_front: std::sync::Mutex::new(None),
            udp_dialed: std::sync::Mutex::new(Vec::new()),
            udp_ok: true,
            dial_udp_err: None,
            refuse_name_targets: false,
            seen_internal: std::sync::Mutex::new(Vec::new()),
            front_state_at_dial: std::sync::Mutex::new(Vec::new()),
        });
        let adapter = Socks5Adapter::new(
            "s",
            "127.0.0.1",
            srv.port(),
            None,
            false,
            false,
            Arc::clone(&dialer) as Arc<dyn crate::dialer::TcpDialer>,
        )
        .with_udp(true);
        let meta = Metadata {
            network: meow_common::Network::Udp,
            host: "x".repeat(256).into(),
            dst_port: 8388,
            ..Default::default()
        };
        match adapter.dial_udp(&meta).await {
            Err(MeowError::NotSupported(_)) => {}
            Err(e) => panic!("overlong domain must refuse NotSupported, got {e}"),
            Ok(_) => panic!("overlong domain must refuse NotSupported"),
        }
    }

    fn meta_with_host(host: &str, port: u16) -> Metadata {
        Metadata {
            host: host.into(),
            dst_port: port,
            ..Default::default()
        }
    }

    fn meta_with_udp_host(host: &str, port: u16) -> Metadata {
        Metadata {
            network: Network::Udp,
            host: host.into(),
            dst_port: port,
            ..Default::default()
        }
    }

    fn meta_with_ipv4(ip: Ipv4Addr, port: u16) -> Metadata {
        Metadata {
            dst_ip: Some(IpAddr::V4(ip)),
            dst_port: port,
            ..Default::default()
        }
    }

    // ─── socks5_no_auth_connects ──────────────────────────────────────────────
    // upstream: adapter/outbound/socks5.go::DialContext

    #[tokio::test]
    async fn socks5_no_auth_connects() {
        let (addr, _) = MockServer::new_no_auth().spawn().await;
        let adapter = make_adapter("127.0.0.1", addr.port(), None);
        let meta = meta_with_host("example.com", 443);
        adapter
            .dial_tcp(&meta)
            .await
            .expect("socks5 no-auth connect");
    }

    // ─── socks5_user_pass_auth_succeeds ───────────────────────────────────────

    #[tokio::test]
    async fn socks5_user_pass_auth_succeeds() {
        let (addr, _) = MockServer::new_user_pass("bob", "hunter2").spawn().await;
        let adapter = make_adapter(
            "127.0.0.1",
            addr.port(),
            Some(("bob".into(), "hunter2".into())),
        );
        let meta = meta_with_host("example.com", 443);
        adapter
            .dial_tcp(&meta)
            .await
            .expect("socks5 user-pass auth");
    }

    // ─── socks5_no_acceptable_method_returns_error ────────────────────────────
    // NOT retry. NOT fallback to no-auth.

    #[tokio::test]
    async fn socks5_no_acceptable_method_returns_error() {
        let (addr, _) = MockServer::new_no_acceptable().spawn().await;
        let adapter = make_adapter("127.0.0.1", addr.port(), None);
        let meta = meta_with_host("example.com", 443);
        let err = adapter.dial_tcp(&meta).await.err().expect("expected Err");
        assert!(
            matches!(err, MeowError::NoAcceptableMethod),
            "0xFF must map to NoAcceptableMethod; got {err:?}"
        );
    }

    // ─── socks5_server_chooses_no_auth_despite_creds_configured ──────────────
    // Server may prefer no-auth even when client offers user/pass.
    // NOT Err(NoAcceptableMethod). NOT sending auth sub-negotiation.
    // upstream: socks5.go::handshake

    #[tokio::test]
    async fn socks5_server_chooses_no_auth_despite_creds_configured() {
        let (addr, _) = MockServer::new_force_no_auth().spawn().await;
        let adapter = make_adapter(
            "127.0.0.1",
            addr.port(),
            Some(("bob".into(), "hunter2".into())),
        );
        let meta = meta_with_host("example.com", 443);
        // Must succeed — server chose no-auth, skip sub-negotiation.
        adapter
            .dial_tcp(&meta)
            .await
            .expect("server chose no-auth despite creds configured");
    }

    // ─── socks5_auth_failure_returns_proxy_auth_failed ────────────────────────

    #[tokio::test]
    async fn socks5_auth_failure_returns_proxy_auth_failed() {
        // Server expects different credentials → auth status != 0x00.
        let (addr, _) = MockServer::new_user_pass("correct", "correct")
            .spawn()
            .await;
        let adapter = make_adapter(
            "127.0.0.1",
            addr.port(),
            Some(("wrong".into(), "wrong".into())),
        );
        let meta = meta_with_host("example.com", 443);
        let err = adapter.dial_tcp(&meta).await.err().expect("expected Err");
        assert!(
            matches!(err, MeowError::ProxyAuthFailed),
            "auth failure must map to ProxyAuthFailed; got {err:?}"
        );
    }

    // ─── socks5_connect_failure_returns_socks5_connect_failed ────────────────
    // rep=0x02 = CONN_NOT_ALLOWED

    #[tokio::test]
    async fn socks5_connect_failure_returns_socks5_connect_failed() {
        let (addr, _) = MockServer::new_no_auth()
            .with_connect_fail(0x02)
            .spawn()
            .await;
        let adapter = make_adapter("127.0.0.1", addr.port(), None);
        let meta = meta_with_host("example.com", 443);
        let err = adapter.dial_tcp(&meta).await.err().expect("expected Err");
        assert!(
            matches!(err, MeowError::Socks5ConnectFailed(0x02)),
            "rep=0x02 must map to Socks5ConnectFailed(0x02); got {err:?}"
        );
    }

    // ─── socks5_domain_name_preferred_over_ip ────────────────────────────────
    // metadata has both host and dst_ip; assert wire frame uses atyp 0x03 (domain).
    // NOT atyp 0x01 (IPv4) when domain is available.

    #[tokio::test]
    async fn socks5_domain_name_preferred_over_ip() {
        let (addr, handle) = MockServer::new_no_auth().spawn().await;
        let adapter = make_adapter("127.0.0.1", addr.port(), None);

        // Metadata has BOTH host and dst_ip.
        let meta = Metadata {
            host: "example.com".into(),
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))),
            dst_port: 80,
            ..Default::default()
        };
        adapter.dial_tcp(&meta).await.expect("dial_tcp");

        let captured = handle.await.unwrap();
        // captured_req layout:
        //   [0] = 0x05 (VERSION from greeting)  [1] = n_methods  [2..] = methods
        //   then CONNECT: [0]=VER [1]=CMD [2]=RSV [3]=ATYP ...
        // The CONNECT header starts at offset 2 + n_methods.
        let n_methods = captured[1] as usize;
        let connect_start = 2 + n_methods;
        let atyp = captured[connect_start + 3];
        assert_eq!(
            atyp, ATYP_DOMAIN,
            "atyp must be 0x03 (domain) when metadata.host is set; got {atyp:#04x}"
        );
    }

    // ─── socks5_ipv4_used_when_no_hostname ────────────────────────────────────
    // metadata has dst_ip only; assert atyp 0x01 frame.

    #[tokio::test]
    async fn socks5_ipv4_used_when_no_hostname() {
        let (addr, handle) = MockServer::new_no_auth().spawn().await;
        let adapter = make_adapter("127.0.0.1", addr.port(), None);
        let meta = meta_with_ipv4(Ipv4Addr::new(10, 0, 0, 1), 8080);
        adapter.dial_tcp(&meta).await.expect("dial_tcp");

        let captured = handle.await.unwrap();
        let n_methods = captured[1] as usize;
        let connect_start = 2 + n_methods;
        let atyp = captured[connect_start + 3];
        assert_eq!(
            atyp, ATYP_IPV4,
            "atyp must be 0x01 (IPv4) when only dst_ip is set; got {atyp:#04x}"
        );
    }

    // ─── socks5_hostname_too_long_returns_error ───────────────────────────────
    // Pre-VLESS hardening (M1.B-4): hostname > 255 bytes → Proxy error.
    // NOT silently truncated. NOT protocol frame sent.
    // ADR-0002 Class A divergence from upstream socks5.go.

    #[tokio::test]
    async fn socks5_hostname_too_long_returns_error() {
        let (addr, _) = MockServer::new_no_auth().spawn().await;
        let adapter = make_adapter("127.0.0.1", addr.port(), None);
        let long_host = "a".repeat(256); // 256 bytes > 255 limit
        let meta = meta_with_host(&long_host, 80);
        let err = adapter.dial_tcp(&meta).await.err().expect("expected Err");
        assert!(
            matches!(err, MeowError::Proxy(ref msg) if msg.contains("hostname too long")),
            "hostname > 255 bytes must return Proxy error; got {err:?}"
        );
    }

    // ─── socks5_auth_username_too_long_returns_error ──────────────────────────
    // RFC 1929 §2: username length field is 1 byte (max 255).
    // NOT silently truncated.

    #[tokio::test]
    async fn socks5_auth_username_too_long_returns_error() {
        let (addr, _) = MockServer::new_user_pass("ignored", "ignored")
            .spawn()
            .await;
        let long_user = "u".repeat(256);
        let adapter = make_adapter("127.0.0.1", addr.port(), Some((long_user, "pass".into())));
        let meta = meta_with_host("example.com", 443);
        let err = adapter.dial_tcp(&meta).await.err().expect("expected Err");
        assert!(
            matches!(err, MeowError::Proxy(ref msg) if msg.contains("username too long")),
            "username > 255 bytes must return Proxy error; got {err:?}"
        );
    }

    // ─── socks5_auth_password_too_long_returns_error ──────────────────────────
    // RFC 1929 §2: password length field is 1 byte (max 255).
    // NOT silently truncated.

    #[tokio::test]
    async fn socks5_auth_password_too_long_returns_error() {
        let (addr, _) = MockServer::new_user_pass("ignored", "ignored")
            .spawn()
            .await;
        let long_pass = "p".repeat(256);
        let adapter = make_adapter("127.0.0.1", addr.port(), Some(("user".into(), long_pass)));
        let meta = meta_with_host("example.com", 443);
        let err = adapter.dial_tcp(&meta).await.err().expect("expected Err");
        assert!(
            matches!(err, MeowError::Proxy(ref msg) if msg.contains("password too long")),
            "password > 255 bytes must return Proxy error; got {err:?}"
        );
    }

    // ─── UDP ASSOCIATE: disabled by default ────────────────────────────────────

    #[tokio::test]
    async fn socks5_udp_disabled_by_default() {
        let adapter = make_adapter("127.0.0.1", 1080, None);
        assert!(
            !adapter.support_udp(),
            "udp must be off unless with_udp(true)"
        );
        let meta = meta_with_host("example.com", 53);
        let err = adapter
            .dial_udp(&meta)
            .await
            .err()
            .expect("dial_udp should return Err when udp disabled");
        assert!(
            matches!(err, MeowError::NotSupported(_)),
            "dial_udp must return NotSupported when disabled; got {err:?}"
        );
    }

    #[test]
    fn with_udp_toggles_support() {
        let off = make_adapter("127.0.0.1", 1080, None);
        assert!(!off.support_udp());
        let on = make_adapter("127.0.0.1", 1080, None).with_udp(true);
        assert!(on.support_udp());
    }

    // ─── UDP datagram header codec (RFC 1928 §7) ───────────────────────────────

    #[test]
    fn udp_header_roundtrip_v4_and_v6() {
        for target in [
            "1.2.3.4:443".parse::<SocketAddr>().unwrap(),
            "[2001:db8::1]:443".parse::<SocketAddr>().unwrap(),
        ] {
            let mut pkt: UdpFrame = SmallVec::new();
            encode_udp_header(&mut pkt, &target);
            pkt.extend_from_slice(b"payload");
            // Datagram is RSV(2)=0 FRAG(1)=0 then atyp/addr/port/data.
            assert_eq!(&pkt[0..3], &[0, 0, 0]);

            let mut buf = pkt.to_vec();
            let n = buf.len();
            let (data_len, src) = decode_udp_datagram(&mut buf, n, None).unwrap();
            assert_eq!(src, target);
            assert_eq!(&buf[..data_len], b"payload");
        }
    }

    #[test]
    fn udp_decode_rejects_fragments_and_short() {
        // FRAG != 0 → unsupported.
        let mut frag = vec![0, 0, 1, ATYP_IPV4, 1, 2, 3, 4, 0, 80];
        let n = frag.len();
        assert!(decode_udp_datagram(&mut frag, n, None).is_err());
        // Too short for even the fixed header.
        let mut short = vec![0, 0];
        assert!(decode_udp_datagram(&mut short, 2, None).is_err());
    }

    #[test]
    fn udp_domain_decode_authenticates_the_bound_name() {
        let host = "backend.invalid";
        let port = 853;
        let mut pkt: UdpFrame = SmallVec::new();
        encode_udp_header_domain(&mut pkt, host, port);
        pkt.extend_from_slice(b"payload");
        let mut buf = pkt.to_vec();
        let n = buf.len();
        let (data_len, src) = decode_udp_datagram(&mut buf, n, Some(host)).unwrap();
        assert_eq!(&buf[..data_len], b"payload");
        assert!(src.ip().is_unspecified());
        assert_eq!(src.port(), port);

        // DNS names compare ASCII case-insensitively, with a trailing root
        // dot normalized away.
        let mut pkt: UdpFrame = SmallVec::new();
        encode_udp_header_domain(&mut pkt, "BACKEND.invalid.", port);
        pkt.extend_from_slice(b"x");
        let mut buf = pkt.to_vec();
        let n = buf.len();
        assert!(decode_udp_datagram(&mut buf, n, Some(host)).is_ok());

        for (wire, bound, label) in [
            ("other.invalid", Some(host), "mismatched names"),
            (host, None, "domain on a literal association"),
        ] {
            let mut pkt: UdpFrame = SmallVec::new();
            encode_udp_header_domain(&mut pkt, wire, port);
            pkt.extend_from_slice(b"x");
            let mut buf = pkt.to_vec();
            let n = buf.len();
            assert!(
                decode_udp_datagram(&mut buf, n, bound).is_err(),
                "{label} must be rejected"
            );
        }
    }

    #[test]
    fn udp_domain_decode_rejects_malformed_headers() {
        let port = 853u16;
        // len byte missing entirely.
        let mut missing = vec![0, 0, 0, ATYP_DOMAIN];
        let n = missing.len();
        assert!(decode_udp_datagram(&mut missing, n, Some("example.com")).is_err());
        // len == 0 is not a name.
        let mut empty = vec![0, 0, 0, ATYP_DOMAIN, 0];
        empty.extend_from_slice(&port.to_be_bytes());
        let n = empty.len();
        assert!(decode_udp_datagram(&mut empty, n, Some("example.com")).is_err());
        // Declared name/port bytes truncated.
        let mut truncated = vec![0, 0, 0, ATYP_DOMAIN, 11];
        truncated.extend_from_slice(b"example");
        let n = truncated.len();
        assert!(decode_udp_datagram(&mut truncated, n, Some("example.com")).is_err());
    }

    // ─── UDP ASSOCIATE end-to-end against a mock relay ─────────────────────────

    #[tokio::test]
    async fn socks5_udp_associate_round_trip() {
        use tokio::net::UdpSocket;
        use tokio::time::{timeout, Duration};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctrl_addr = listener.local_addr().unwrap();

        // Mock SOCKS5 server: no-auth negotiation, UDP ASSOCIATE, then a UDP
        // relay that echoes each datagram verbatim (header + data) back to the
        // client — standing in for a remote that echoes.
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            // Method negotiation.
            let mut hdr = [0u8; 2];
            s.read_exact(&mut hdr).await.unwrap();
            let mut methods = vec![0u8; hdr[1] as usize];
            s.read_exact(&mut methods).await.unwrap();
            s.write_all(&[VERSION, METHOD_NO_AUTH]).await.unwrap();
            // UDP ASSOCIATE request: VER CMD RSV ATYP(v4) addr(4) port(2).
            let mut req = [0u8; 10];
            s.read_exact(&mut req).await.unwrap();
            assert_eq!(req[1], CMD_UDP_ASSOCIATE);

            let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let rport = relay.local_addr().unwrap().port();
            s.write_all(&[
                VERSION,
                REPLY_SUCCESS,
                RESERVED,
                ATYP_IPV4,
                127,
                0,
                0,
                1,
                (rport >> 8) as u8,
                (rport & 0xFF) as u8,
            ])
            .await
            .unwrap();

            // Echo loop. Hold `s` (control conn) alive by keeping it in scope.
            let mut buf = [0u8; 2048];
            loop {
                let (n, peer) = relay.recv_from(&mut buf).await.unwrap();
                relay.send_to(&buf[..n], peer).await.unwrap();
            }
        });

        let adapter = make_adapter("127.0.0.1", ctrl_addr.port(), None).with_udp(true);
        assert!(adapter.support_udp());
        let conn = adapter
            .dial_udp(&Metadata::default())
            .await
            .expect("dial_udp");

        let target: SocketAddr = "1.2.3.4:443".parse().unwrap();
        conn.write_packet(b"quic-hello", &target)
            .await
            .expect("write_packet");

        let mut buf = [0u8; 256];
        let (n, src) = timeout(Duration::from_secs(2), conn.read_packet(&mut buf))
            .await
            .expect("read timed out")
            .expect("read_packet");
        assert_eq!(&buf[..n], b"quic-hello");
        assert_eq!(src, target, "decoded source must be the datagram target");
    }

    /// Adapter-level two-hop equivalent of the listener chain: a name-bound
    /// request goes to the relay, the relay echoes the same RFC 1928
    /// domain-form datagram back, and the outbound must deliver it without
    /// resolving the wire name per packet.
    #[tokio::test]
    async fn socks5_udp_domain_reply_round_trip() {
        use tokio::net::UdpSocket;
        use tokio::time::{timeout, Duration};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctrl_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut hdr = [0u8; 2];
            s.read_exact(&mut hdr).await.unwrap();
            let mut methods = vec![0u8; hdr[1] as usize];
            s.read_exact(&mut methods).await.unwrap();
            s.write_all(&[VERSION, METHOD_NO_AUTH]).await.unwrap();
            let mut req = [0u8; 10];
            s.read_exact(&mut req).await.unwrap();
            assert_eq!(req[1], CMD_UDP_ASSOCIATE);
            let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let rport = relay.local_addr().unwrap().port();
            s.write_all(&[
                VERSION,
                REPLY_SUCCESS,
                RESERVED,
                ATYP_IPV4,
                127,
                0,
                0,
                1,
                (rport >> 8) as u8,
                (rport & 0xFF) as u8,
            ])
            .await
            .unwrap();
            let mut buf = [0u8; 2048];
            loop {
                let (n, peer) = relay.recv_from(&mut buf).await.unwrap();
                relay.send_to(&buf[..n], peer).await.unwrap();
            }
        });

        let adapter = make_adapter("127.0.0.1", ctrl_addr.port(), None).with_udp(true);
        let host = "backend.invalid";
        let port = 853;
        let conn = adapter
            .dial_udp(&meta_with_udp_host(host, port))
            .await
            .expect("dial_udp");
        let write_addr = SocketAddr::from(([0, 0, 0, 0], port));
        conn.write_packet(b"quic-hello", &write_addr)
            .await
            .expect("write_packet");
        let mut buf = [0u8; 256];
        let (n, src) = timeout(Duration::from_secs(2), conn.read_packet(&mut buf))
            .await
            .expect("domain-form reply was dropped")
            .expect("read_packet");
        assert_eq!(&buf[..n], b"quic-hello");
        assert!(
            src.ip().is_unspecified(),
            "domain source must not be resolved: {src}"
        );
        assert_eq!(src.port(), port);
    }

    #[test]
    fn domain_udp_frames_stay_inline() {
        // Worst-case ATYP_DOMAIN: a 255-byte name makes the header 262
        // bytes, leaving exactly 1500 payload bytes inline.
        let host = "a".repeat(255);
        let payload = vec![0xab; 1500];
        let mut pkt: UdpFrame = SmallVec::new();
        encode_udp_header_domain(&mut pkt, &host, 443);
        pkt.extend_from_slice(&payload);
        assert_eq!(pkt.len(), payload.len() + host.len() + 7);
        assert!(!pkt.spilled(), "maximum QUIC-shaped domain frame spilled");
        pkt.push(0);
        assert!(pkt.spilled(), "one byte past the boundary must spill");
    }

    // ─── socks5_connect_over_relay ────────────────────────────────────────────
    // Pass mock ProxyConn stream; assert handshake runs over it.
    // NOT fresh TCP connect.

    #[tokio::test]
    async fn socks5_connect_over_relay() {
        let (addr, _) = MockServer::new_no_auth().spawn().await;
        let adapter = make_adapter("127.0.0.1", addr.port(), None);

        // Establish the "outer" connection.
        let tcp = TcpStream::connect(addr).await.unwrap();
        let outer: Box<dyn ProxyConn> = Box::new(tcp);

        let meta = meta_with_host("example.com", 443);
        let mut conn = adapter
            .connect_over(outer, &meta)
            .await
            .expect("connect_over");

        // Tunnel is live — echo works.
        conn.write_all(b"hi").await.unwrap();
        let mut buf = [0u8; 2];
        conn.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hi");
    }

    /// A zero-length `ATYP_DOMAIN` BND cannot name a relay — it is a
    /// malformed reply, not a degenerate name-bound association (issue
    /// #657 review).
    #[tokio::test]
    async fn relay_addr_rejects_empty_domain() {
        // atyp=DOMAIN, len=0, port=0x1F90 — the port bytes are present but
        // must never be read into a valid RelayAddr.
        let mut wire: &[u8] = &[0x00, 0x1f, 0x90];
        let Err(e) = read_relay_addr(&mut wire, ATYP_DOMAIN).await else {
            panic!("empty domain BND must error");
        };
        assert!(e.to_string().contains("empty domain"), "{e}");
    }

    #[tokio::test]
    async fn negotiate_rejects_unoffered_auth_and_unknown_methods_without_panicking() {
        let adapter = make_adapter("127.0.0.1", 1080, None);

        // Server selects username/password auth (0x02) even though client has no credentials.
        let (mut client, mut server) = tokio::io::duplex(128);
        let srv = tokio::spawn(async move {
            let mut hdr = [0u8; 3];
            server.read_exact(&mut hdr).await.unwrap();
            server
                .write_all(&[VERSION, METHOD_USER_PASS])
                .await
                .unwrap();
        });
        let err = adapter
            .negotiate_and_auth(&mut client)
            .await
            .expect_err("unoffered 0x02 must error, not panic");
        assert!(matches!(err, MeowError::Proxy(_)), "{err:?}");
        srv.await.unwrap();

        // Server selects an unknown method (0x99).
        let (mut client, mut server) = tokio::io::duplex(128);
        let srv = tokio::spawn(async move {
            let mut hdr = [0u8; 3];
            server.read_exact(&mut hdr).await.unwrap();
            server.write_all(&[VERSION, 0x99]).await.unwrap();
        });
        let err = adapter
            .negotiate_and_auth(&mut client)
            .await
            .expect_err("unknown method must error");
        assert!(matches!(err, MeowError::Proxy(_)), "{err:?}");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn plain_tcp_dial_unboxes_bare_tcp_stream_and_udp_exposes_poll_conn() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let udp_relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = udp_relay.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut g = [0u8; 3];
                s.read_exact(&mut g).await.unwrap();
                s.write_all(&[VERSION, METHOD_NO_AUTH]).await.unwrap();
                let mut req = [0u8; 10];
                s.read_exact(&mut req).await.unwrap();
                let mut rep = [VERSION, REPLY_SUCCESS, 0x00, ATYP_IPV4, 127, 0, 0, 1, 0, 0];
                if req[1] == CMD_UDP_ASSOCIATE {
                    rep[8..10].copy_from_slice(&relay_addr.port().to_be_bytes());
                    s.write_all(&rep).await.unwrap();
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                } else {
                    s.write_all(&rep).await.unwrap();
                }
            }
        });

        let adapter = make_adapter("127.0.0.1", srv_addr.port(), None).with_udp(true);

        let mut meta = Metadata {
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
            dst_port: 8080,
            ..Default::default()
        };
        let conn = adapter.dial_tcp(&meta).await.unwrap();
        assert!(conn.tcp_stream().is_some());
        assert!(conn.has_owned_tcp_stream());
        assert!(conn.into_tcp_stream().is_some());

        meta.network = meow_common::Network::Udp;
        let pkt_conn: Arc<dyn ProxyPacketConn> = Arc::from(adapter.dial_udp(&meta).await.unwrap());
        let fast = Arc::clone(&pkt_conn)
            .poll_packet_conn()
            .expect("raw SOCKS5 UDP must expose PollPacketConn");

        let dst: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        let sent = std::future::poll_fn(|cx| fast.poll_write_packet(cx, b"vectored", &dst))
            .await
            .unwrap();
        assert_eq!(sent, 8);

        let mut wire = [0u8; 64];
        let (wn, peer) = udp_relay.recv_from(&mut wire).await.unwrap();
        assert_eq!(&wire[10..wn], b"vectored");
        udp_relay.send_to(&wire[..wn], peer).await.unwrap();

        let mut rbuf = [0u8; 64];
        let (rn, rsrc) = std::future::poll_fn(|cx| fast.poll_read_packet(cx, &mut rbuf))
            .await
            .unwrap();
        assert_eq!(&rbuf[..rn], b"vectored");
        assert_eq!(rsrc, dst);
        let _ = srv.await;
    }

    #[tokio::test]
    async fn rejects_bad_version_bytes_and_remote_ssrf_udp_relays() {
        let adapter = make_adapter("127.0.0.1", 1080, Some(("u".into(), "p".into())));
        let (mut client, mut server) = tokio::io::duplex(128);
        tokio::spawn(async move {
            let mut g = [0u8; 4];
            server.read_exact(&mut g).await.unwrap();
            server
                .write_all(&[VERSION, METHOD_USER_PASS])
                .await
                .unwrap();
            let mut a = [0u8; 5];
            server.read_exact(&mut a).await.unwrap();
            server.write_all(&[0x02, AUTH_SUCCESS]).await.unwrap();
        });
        let err = adapter
            .negotiate_and_auth(&mut client)
            .await
            .expect_err("wrong auth sub-negotiation version must fail");
        assert!(err.to_string().contains("auth version"));

        let remote_adapter = make_adapter("203.0.113.10", 1080, None).with_udp(true);
        assert!(
            remote_adapter
                .resolve_direct_udp_relay(&RelayAddr::Addr("127.0.0.1:53".parse().unwrap()))
                .await
                .is_err(),
            "remote SOCKS5 server must not redirect direct UDP to loopback"
        );
        assert!(
            remote_adapter
                .resolve_direct_udp_relay(&RelayAddr::Addr("192.168.1.1:53".parse().unwrap()))
                .await
                .is_err(),
            "remote SOCKS5 server must not redirect direct UDP to RFC1918"
        );
        assert!(
            remote_adapter
                .resolve_direct_udp_relay(&RelayAddr::Domain {
                    host: "internal.corp".into(),
                    port: 53,
                })
                .await
                .is_err(),
            "remote SOCKS5 server must not trigger host DNS via ATYP_DOMAIN BND"
        );
        let lan_adapter = make_adapter("192.168.1.2", 1080, None).with_udp(true);
        assert!(
            lan_adapter
                .resolve_direct_udp_relay(&RelayAddr::Addr("127.0.0.1:53".parse().unwrap()))
                .await
                .is_err(),
            "LAN SOCKS5 server must not redirect direct UDP to loopback"
        );
        assert!(
            lan_adapter
                .resolve_direct_udp_relay(&RelayAddr::Addr("192.168.1.2:40000".parse().unwrap()))
                .await
                .is_ok(),
            "LAN SOCKS5 server may advertise its own LAN relay"
        );
    }
}
