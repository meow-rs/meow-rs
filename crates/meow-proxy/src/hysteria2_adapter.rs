//! Hysteria2 outbound proxy adapter.
//!
//! The wire protocol, HTTP/3 authentication, TCP stream framing, UDP datagrams,
//! Salamander / Gecko obfuscation and port hopping live in the in-tree `hysteria2`
//! module. This module adapts that client to meow-rs' `ProxyAdapter` contracts.

use crate::hysteria2::{gecko_packet_sizes, ObfsConfig};
use async_trait::async_trait;
use bytes::Bytes;
use meow_common::{
    AdapterType, MeowError, Metadata, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn,
    Result, WritePermitBatch,
};
use smol_str::SmolStr;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, Mutex};
use tracing::debug;

const UDP_COMMAND_QUEUE: usize = 128;
const UDP_PACKET_QUEUE: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hy2Obfs {
    Salamander,
    /// `obfs: gecko`, with `obfs-min-packet-size` / `obfs-max-packet-size`;
    /// `0` keeps the default (512 / 1200 bytes).
    Gecko {
        min_packet_size: u16,
        max_packet_size: u16,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hy2HopInterval {
    pub min_secs: u64,
    pub max_secs: u64,
}

#[derive(Debug, Clone)]
pub struct Hy2Options {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub password: String,
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
    pub udp: bool,
    pub up_bps: u64,
    pub down_bps: u64,
    pub obfs: Option<Hy2Obfs>,
    pub obfs_password: Option<String>,
    pub ports: Option<String>,
    pub hop_interval: Option<Hy2HopInterval>,
    pub fingerprint: Option<String>,
    pub fast_open: bool,
    pub windows: crate::hysteria2::ReceiveWindows,
    /// `quic-connections`: the K-way QUIC connection-pool width. `None`
    /// resolves to [`crate::hysteria2::DEFAULT_QUIC_CONNECTIONS`]; any
    /// value clamps to `1..=`[`crate::hysteria2::MAX_QUIC_CONNECTIONS`]
    /// (the parser already warns past 4). Widens aggregate throughput
    /// across flows — a single stream still rides one connection.
    pub quic_connections: Option<usize>,
}

impl Hy2Options {
    fn into_hysteria_config(
        self,
    ) -> std::result::Result<(String, bool, crate::hysteria2::Config), String> {
        if self.password.is_empty() {
            return Err(format!(
                "hysteria2[{}]: password must not be empty",
                self.name
            ));
        }
        if self.port == 0 {
            return Err(format!("hysteria2[{}]: port must be non-zero", self.name));
        }

        // Both set: the pin wins (see `hysteria2::tls::server_cert_verifier`).
        // Say so once at load rather than let a user believe verification is
        // off when it is not.
        if self.skip_cert_verify && self.fingerprint.is_some() {
            tracing::warn!(
                "hysteria2[{}]: skip-cert-verify is ignored because fingerprint is set; \
                 the certificate is still pinned",
                self.name
            );
        }

        let obfs = match self.obfs {
            None => None,
            Some(kind) => {
                let password = self
                    .obfs_password
                    .filter(|password| !password.is_empty())
                    .ok_or_else(|| format!("hysteria2[{}]: missing obfs-password", self.name))?;
                Some(match kind {
                    Hy2Obfs::Salamander => ObfsConfig::Salamander { password },
                    Hy2Obfs::Gecko {
                        min_packet_size,
                        max_packet_size,
                    } => {
                        let (min_packet_size, max_packet_size) =
                            gecko_packet_sizes(min_packet_size, max_packet_size)
                                .map_err(|e| format!("hysteria2[{}]: {e}", self.name))?;
                        ObfsConfig::Gecko {
                            password,
                            min_packet_size,
                            max_packet_size,
                        }
                    }
                })
            }
        };
        let hop_interval = self.hop_interval.unwrap_or(Hy2HopInterval {
            min_secs: 0,
            max_secs: 0,
        });
        let addr = hy2_server_addr(&self.server, self.port);
        let cfg = crate::hysteria2::Config {
            server_addr: addr.clone(),
            server_name: self.sni.unwrap_or_default(),
            auth: self.password,
            insecure: self.skip_cert_verify,
            rx_bps: self.down_bps,
            obfs,
            hop_ports: self.ports.unwrap_or_default(),
            hop_interval_min_secs: hop_interval.min_secs,
            hop_interval_max_secs: hop_interval.max_secs,
            pin_sha256: self.fingerprint.unwrap_or_default(),
            fast_open: self.fast_open,
            windows: self.windows,
        };
        Ok((addr, self.udp, cfg))
    }
}

pub struct Hy2Adapter {
    name: SmolStr,
    addr: String,
    support_udp: bool,
    health: ProxyHealth,
    client: Arc<crate::hysteria2::ReconnectableClient>,
}

impl Hy2Adapter {
    /// `dialer` is the injected `dialer-proxy` dialer, when one is
    /// configured: `Some` only for a real chain (`is_proxy()`), and the
    /// QUIC connection then rides the front's UDP association — a
    /// `DirectDialer` keeps the raw bind path either way. Like the
    /// WireGuard contract there is deliberately no `supports_udp` gate
    /// here: that flag answers `false` for an unresolved group target,
    /// and a UDP-less front simply fails `dial_udp_conn` at dial, closed.
    pub fn new(
        options: Hy2Options,
        dialer: Option<Arc<dyn crate::dialer::TcpDialer>>,
    ) -> std::result::Result<Self, String> {
        if options.up_bps > 0 {
            tracing::warn!(
                "hysteria2 {}: `up` is ignored — meow runs BBRv2 (no Brutal in quiche)",
                options.name
            );
        }
        let name = options.name.clone();
        let quic_connections = options
            .quic_connections
            .unwrap_or(crate::hysteria2::DEFAULT_QUIC_CONNECTIONS)
            .clamp(1, crate::hysteria2::MAX_QUIC_CONNECTIONS);
        let (addr, support_udp, cfg) = options.into_hysteria_config()?;
        let client = match dialer.filter(|d| d.is_proxy()) {
            Some(dialer) => {
                crate::hysteria2::ReconnectableClient::with_dialer(cfg, dialer, quic_connections)
            }
            None => crate::hysteria2::ReconnectableClient::new(cfg, quic_connections),
        };
        Ok(Self {
            name: SmolStr::from(name),
            addr,
            support_udp,
            health: ProxyHealth::new(),
            client: Arc::new(client),
        })
    }
}

fn hy2_server_addr(server: &str, port: u16) -> String {
    if let Ok(ip) = server.parse::<IpAddr>() {
        return SocketAddr::new(ip, port).to_string();
    }
    format!("{server}:{port}")
}

fn target_from_metadata(metadata: &Metadata) -> Result<String> {
    if metadata.dst_port == 0 {
        return Err(MeowError::Proxy(
            "hysteria2: metadata has no destination port".into(),
        ));
    }
    if !metadata.host.is_empty() {
        if let Ok(ip) = metadata.host.parse::<IpAddr>() {
            return Ok(SocketAddr::new(ip, metadata.dst_port).to_string());
        }
        return Ok(format!("{}:{}", metadata.host, metadata.dst_port));
    }
    if let Some(ip) = metadata.dst_ip {
        return Ok(SocketAddr::new(ip, metadata.dst_port).to_string());
    }
    Err(MeowError::Proxy(
        "hysteria2: metadata has no destination".into(),
    ))
}

fn hy2_error(context: &str, err: crate::hysteria2::Error) -> MeowError {
    match err {
        crate::hysteria2::Error::Io(e) => MeowError::Io(e),
        other => MeowError::Proxy(format!("hysteria2 {context}: {other}")),
    }
}

struct Hy2Conn {
    inner: std::sync::Mutex<Pin<Box<crate::hysteria2::DuplexStream>>>,
    remote: String,
}

impl Hy2Conn {
    fn new(stream: crate::hysteria2::DuplexStream, remote: String) -> Self {
        Self {
            inner: std::sync::Mutex::new(Box::pin(stream)),
            remote,
        }
    }
}

impl AsyncRead for Hy2Conn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let Ok(mut inner) = self.inner.lock() else {
            return Poll::Ready(Err(std::io::Error::other(
                "hysteria2 stream mutex poisoned",
            )));
        };
        inner.as_mut().poll_read(cx, buf)
    }
}

impl AsyncWrite for Hy2Conn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let Ok(mut inner) = self.inner.lock() else {
            return Poll::Ready(Err(std::io::Error::other(
                "hysteria2 stream mutex poisoned",
            )));
        };
        inner.as_mut().poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let Ok(mut inner) = self.inner.lock() else {
            return Poll::Ready(Err(std::io::Error::other(
                "hysteria2 stream mutex poisoned",
            )));
        };
        inner.as_mut().poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let Ok(mut inner) = self.inner.lock() else {
            return Poll::Ready(Err(std::io::Error::other(
                "hysteria2 stream mutex poisoned",
            )));
        };
        inner.as_mut().poll_shutdown(cx)
    }
}

impl Unpin for Hy2Conn {}

impl ProxyConn for Hy2Conn {
    fn remote_destination(&self) -> String {
        self.remote.clone()
    }
}

enum UdpCommand {
    Send {
        data: Bytes,
        addr: String,
        writes: WritePermitBatch,
        done: oneshot::Sender<Result<usize>>,
    },
    Close,
}

pub struct Hy2PacketConn {
    commands: mpsc::Sender<UdpCommand>,
    closer: crate::hysteria2::UdpSessionCloser,
    close_state: crate::hysteria2::UdpCloseState,
    packets: Mutex<mpsc::Receiver<Result<(Bytes, SocketAddr)>>>,
    /// A chained `UdpTarget::Name` binds the session to the domain: every
    /// datagram's address field carries `host:port` verbatim and the
    /// server resolves it (issue #657). `None` keeps per-packet stamping.
    write_target: Option<String>,
    tracked_writes: bool,
}

impl Hy2PacketConn {
    fn new(session: crate::hysteria2::UdpSession, write_target: Option<String>) -> Self {
        let (command_tx, command_rx) = mpsc::channel(UDP_COMMAND_QUEUE);
        let (packet_tx, packet_rx) = mpsc::channel(UDP_PACKET_QUEUE);
        let closer = session.closer();
        let close_state = closer.state().clone();
        let tracked_writes = session.tracked_write_capability();
        let session_done = close_state.clone();
        tokio::spawn(async move {
            // Own the completion marker before the first poll: cancellation
            // or an immediate command-channel close still publishes the
            // adapter half of the close barrier.
            struct SessionDone(crate::hysteria2::UdpCloseState);
            impl Drop for SessionDone {
                fn drop(&mut self) {
                    self.0.mark_session_done();
                }
            }
            let _done = SessionDone(session_done);
            run_udp_session(session, command_rx, packet_tx).await;
        });
        Self {
            commands: command_tx,
            closer,
            close_state,
            packets: Mutex::new(packet_rx),
            write_target,
            tracked_writes,
        }
    }
}

async fn run_udp_session(
    mut session: crate::hysteria2::UdpSession,
    mut commands: mpsc::Receiver<UdpCommand>,
    packets: mpsc::Sender<Result<(Bytes, SocketAddr)>>,
) {
    let close = session.close_state();
    loop {
        if close.is_closed() {
            return;
        }
        tokio::select! {
            command = commands.recv() => {
                match command {
                    Some(UdpCommand::Send { data, addr, writes, done }) if !close.is_closed() => {
                        let len = data.len();
                        let result = session
                            .send_tracked(&data, &addr, writes)
                            .map(|()| len)
                            .map_err(|e| hy2_error("udp send", e));
                        let _ = done.send(result);
                    }
                    Some(UdpCommand::Send { .. }) | Some(UdpCommand::Close) | None => return,
                }
            }
            received = session.recv() => {
                match received {
                    Ok((data, addr)) => {
                        // A bad source address is per-datagram junk: the
                        // datagram is already consumed from the session,
                        // so drop it rather than poison the association
                        // with a fatal read error.
                        match addr.parse::<SocketAddr>() {
                            Ok(src) => {
                                let item = Ok((Bytes::from(data), src));
                                tokio::select! {
                                    sent = packets.send(item) => {
                                        if sent.is_err() {
                                            return;
                                        }
                                    }
                                    _ = close.wait_closed() => return,
                                }
                            }
                            Err(e) => debug!(
                                "hysteria2 udp: dropping datagram with invalid source '{addr}': {e}"
                            ),
                        }
                    }
                    Err(e) => {
                        // Terminal receive state must not queue behind a full
                        // adapter queue: the bridge keeps that receiver alive
                        // while waiting for close, so unconditional delivery
                        // deadlocks the session's own completion edge.
                        tokio::select! {
                            sent = packets.send(Err(hy2_error("udp recv", e))) => {
                                if sent.is_err() {
                                    return;
                                }
                            }
                            _ = close.wait_closed() => return,
                        }
                        return;
                    }
                }
            }
        }
    }
}

#[async_trait]
impl ProxyPacketConn for Hy2PacketConn {
    fn udp_target_is_delegated(&self) -> bool {
        self.write_target.is_some()
    }

    fn udp_reply_source_attests_peer(&self) -> bool {
        // QUIC authenticates and orders the session carrying this address.
        // Once the association is name-bound, its concrete reply source is
        // therefore the responder identity for that one remote association,
        // not an off-path UDP source label.
        self.write_target.is_some()
    }

    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let mut packets = self.packets.lock().await;
        match packets.recv().await {
            Some(Ok((data, addr))) => {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok((n, addr))
            }
            Some(Err(e)) => Err(e),
            None => Err(MeowError::Proxy("hysteria2 udp: session closed".into())),
        }
    }

    async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> Result<usize> {
        if self.close_state.is_closed() {
            return Err(MeowError::Proxy("hysteria2 udp: session closed".into()));
        }
        let (done_tx, done_rx) = oneshot::channel();
        let addr = match &self.write_target {
            Some(t) => t.clone(),
            None => addr.to_string(),
        };
        self.commands
            .send(UdpCommand::Send {
                data: Bytes::copy_from_slice(buf),
                addr,
                writes: WritePermitBatch::new(),
                done: done_tx,
            })
            .await
            .map_err(|_| MeowError::Proxy("hysteria2 udp: session closed".into()))?;
        done_rx
            .await
            .map_err(|_| MeowError::Proxy("hysteria2 udp: send task stopped".into()))?
    }

    fn tracked_write_capability(&self) -> bool {
        self.tracked_writes
    }

    async fn write_packet_tracked(
        &self,
        buf: &[u8],
        addr: &SocketAddr,
        writes: &mut Option<WritePermitBatch>,
    ) -> Result<usize> {
        if !self.tracked_writes {
            return Err(MeowError::NotSupported(
                "hysteria2 udp front cannot track asynchronous writes".into(),
            ));
        }
        if self.close_state.is_closed() {
            return Err(MeowError::Proxy("hysteria2 udp: session closed".into()));
        }
        let (done_tx, done_rx) = oneshot::channel();
        let addr = match &self.write_target {
            Some(t) => t.clone(),
            None => addr.to_string(),
        };
        let batch = writes.take().unwrap_or_default();
        self.commands
            .send(UdpCommand::Send {
                data: Bytes::copy_from_slice(buf),
                addr,
                writes: batch,
                done: done_tx,
            })
            .await
            .map_err(|_| MeowError::Proxy("hysteria2 udp: session closed".into()))?;
        done_rx
            .await
            .map_err(|_| MeowError::Proxy("hysteria2 udp: send task stopped".into()))?
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
    }

    fn close(&self) -> Result<()> {
        self.closer.close();
        let _ = self.commands.try_send(UdpCommand::Close);
        Ok(())
    }

    async fn writes_quiesced(&self) {
        let _ = self.close();
        self.close_state.quiesced().await;
    }
}

#[async_trait]
impl ProxyAdapter for Hy2Adapter {
    fn name(&self) -> &str {
        &self.name
    }

    fn adapter_type(&self) -> AdapterType {
        AdapterType::Hysteria2
    }

    fn addr(&self) -> &str {
        &self.addr
    }

    fn support_udp(&self) -> bool {
        self.support_udp
    }

    /// Every flow's hop to the server travels as a QUIC datagram — TCP
    /// streams included — so an injected `dialer-proxy` front always takes
    /// the UDP association path (same whole-transport shape as WireGuard).
    fn dialer_hop_network(&self, _flow: meow_common::Network) -> meow_common::Network {
        meow_common::Network::Udp
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let target = target_from_metadata(metadata)?;
        debug!("Hysteria2 connecting to {} via {}", target, self.addr);
        let stream = self
            .client
            .tcp_connect(&target)
            .await
            .map_err(|e| hy2_error("tcp connect", e))?;
        Ok(Box::new(Hy2Conn::new(stream, target)))
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        if !self.support_udp {
            return Err(MeowError::NotSupported(
                "Hysteria2 UDP is disabled for this proxy".into(),
            ));
        }
        debug!(
            "Hysteria2 UDP-associating for {} via {}",
            metadata.remote_address(),
            self.addr
        );
        // A chained `UdpTarget::Name` arrives as host-only metadata — the
        // QUIC datagram address field carries `host:port` verbatim and the
        // server resolves it with its own view (issue #657). The driver
        // silently drops datagrams whose address exceeds `MAX_ADDRESS_LENGTH`
        // while reporting success — refuse first so the chained caller can
        // fall back to a locally-resolved `UdpTarget::Addr`. Checked before
        // `udp()` so the refusal costs no session.
        let write_target = match metadata.domain_udp_target() {
            Some((host, port)) => {
                let target = format!("{host}:{port}");
                if target.len() > crate::hysteria2::MAX_ADDRESS_LENGTH {
                    return Err(MeowError::NotSupported(format!(
                        "hy2: domain UDP target exceeds MAX_ADDRESS_LENGTH ({}B)",
                        target.len()
                    )));
                }
                Some(target)
            }
            None => None,
        };
        let session = self
            .client
            .udp()
            .await
            .map_err(|e| hy2_error("udp associate", e))?;
        Ok(Box::new(Hy2PacketConn::new(session, write_target)))
    }

    /// Issue #695: drop the cached QUIC connection (see
    /// `ReconnectableClient::reset`) so the next dial reconnects on a fresh,
    /// interface-bound UDP socket.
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
    use std::time::Duration;

    fn base_options() -> Hy2Options {
        Hy2Options {
            name: "hy2".into(),
            server: "example.com".into(),
            port: 443,
            password: "secret".into(),
            sni: None,
            skip_cert_verify: false,
            udp: true,
            up_bps: 0,
            down_bps: 0,
            obfs: None,
            obfs_password: None,
            ports: None,
            hop_interval: None,
            fingerprint: None,
            fast_open: true,
            windows: Default::default(),
            quic_connections: None,
        }
    }

    #[test]
    fn adapter_constructor_rejects_empty_password() {
        let options = Hy2Options {
            password: String::new(),
            ..base_options()
        };
        let Err(err) = Hy2Adapter::new(options, None) else {
            panic!("must fail");
        };
        assert!(err.contains("password must not be empty"));
    }

    #[test]
    fn adapter_constructor_builds_hysteria_config() {
        let adapter = Hy2Adapter::new(
            Hy2Options {
                server: "127.0.0.1".into(),
                sni: Some("example.com".into()),
                up_bps: 10,
                down_bps: 20,
                obfs: Some(Hy2Obfs::Salamander),
                obfs_password: Some("obfs-secret".into()),
                ports: Some("443,8443".into()),
                hop_interval: Some(Hy2HopInterval {
                    min_secs: 15,
                    max_secs: 30,
                }),
                fingerprint: Some("00".repeat(32)),
                ..base_options()
            },
            None,
        )
        .unwrap();
        assert_eq!(adapter.name(), "hy2");
        assert_eq!(adapter.addr(), "127.0.0.1:443");
        assert!(adapter.support_udp());
    }

    #[test]
    fn adapter_constructor_resolves_gecko_packet_sizes() {
        let gecko = |min_packet_size, max_packet_size| Hy2Options {
            obfs: Some(Hy2Obfs::Gecko {
                min_packet_size,
                max_packet_size,
            }),
            obfs_password: Some("obfs-secret".into()),
            ..base_options()
        };
        let (_, _, cfg) = gecko(0, 900).into_hysteria_config().unwrap();
        let Some(ObfsConfig::Gecko {
            password,
            min_packet_size,
            max_packet_size,
        }) = cfg.obfs
        else {
            panic!("gecko obfs expected, got {:?}", cfg.obfs);
        };
        assert_eq!(password, "obfs-secret");
        assert_eq!((min_packet_size, max_packet_size), (512, 900));

        let Err(err) = gecko(1000, 900).into_hysteria_config() else {
            panic!("an inverted size range must fail");
        };
        assert!(err.contains("min <= max"), "{err}");
    }

    #[test]
    fn adapter_constructor_rejects_obfs_without_password() {
        for obfs in [
            Hy2Obfs::Salamander,
            Hy2Obfs::Gecko {
                min_packet_size: 0,
                max_packet_size: 0,
            },
        ] {
            let Err(err) = Hy2Adapter::new(
                Hy2Options {
                    obfs: Some(obfs),
                    obfs_password: Some(String::new()),
                    ..base_options()
                },
                None,
            ) else {
                panic!("{obfs:?} without a password must fail");
            };
            assert!(err.contains("missing obfs-password"), "{err}");
        }
    }

    #[test]
    fn target_prefers_host() {
        let md = Metadata {
            host: "example.com".into(),
            dst_ip: Some("127.0.0.1".parse().unwrap()),
            dst_port: 443,
            ..Default::default()
        };
        assert_eq!(target_from_metadata(&md).unwrap(), "example.com:443");
    }

    #[test]
    fn target_formats_ipv6_socket_addr() {
        let md = Metadata {
            dst_ip: Some("::1".parse().unwrap()),
            dst_port: 443,
            ..Default::default()
        };
        assert_eq!(target_from_metadata(&md).unwrap(), "[::1]:443");
    }

    #[test]
    fn target_brackets_ipv6_host_literal() {
        let md = Metadata {
            host: "::1".into(),
            dst_port: 443,
            ..Default::default()
        };
        assert_eq!(target_from_metadata(&md).unwrap(), "[::1]:443");
    }

    /// QUIC/UDP cannot ride a TCP stream, so hysteria2 is first-hop-only:
    /// the trait-default `connect_over` must keep returning NotSupported.
    #[tokio::test]
    async fn connect_over_is_not_supported() {
        let adapter = Hy2Adapter::new(base_options(), None).unwrap();
        // The error surfaces before any stream IO — a dead listener suffices.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let metadata = Metadata::default();
        match adapter.connect_over(Box::new(upstream), &metadata).await {
            Err(MeowError::NotSupported(_)) => {}
            Err(other) => panic!("expected NotSupported, got {other:?}"),
            Ok(_) => panic!("hysteria2 must not support connect_over"),
        }
    }

    /// A chained `UdpTarget::Name` whose `host:port` exceeds
    /// `MAX_ADDRESS_LENGTH` would be silently dropped by the datagram
    /// driver while reporting success — the adapter refuses `NotSupported`
    /// instead so the caller falls back to a literal target (issue #657
    /// review). The guard runs before `udp()`, so no session is needed.
    #[tokio::test]
    async fn dial_udp_refuses_oversized_domain_target() {
        let adapter = Hy2Adapter::new(base_options(), None).unwrap();
        let meta = Metadata {
            network: meow_common::Network::Udp,
            // 2048-byte bound on "host:port": this host alone exceeds it.
            host: "a".repeat(2048).into(),
            dst_port: 443,
            ..Default::default()
        };
        match adapter.dial_udp(&meta).await {
            Err(MeowError::NotSupported(_)) => {}
            Err(other) => panic!("expected NotSupported, got {other:?}"),
            Ok(_) => panic!("oversized domain target must not associate"),
        }
    }
    /// Closing the adapter conn must not publish its write barrier when
    /// the driver side is still holding the association. This controlled
    /// mailbox stands in for the driver: the barrier completes only after
    /// the unregister command is consumed and the driver half is settled.
    #[tokio::test]
    async fn packet_conn_write_barrier_waits_for_session_and_driver() {
        use crate::hysteria2::Cmd;
        use crate::hysteria2::{UdpCloseState, UdpSession};

        let (cmd_tx, mut cmd_rx) = mpsc::channel(8);
        let (_packet_tx, packet_rx) = mpsc::channel(1);
        let close = UdpCloseState::new();
        let driver_close = close.clone();
        let session = UdpSession::new(3, cmd_tx, packet_rx, close, true);
        let conn = Hy2PacketConn::new(session, None);

        conn.close().unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(30), conn.writes_quiesced())
                .await
                .is_err(),
            "barrier must wait while the driver mailbox still owns the close"
        );
        let consumer = tokio::spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                if matches!(cmd, Cmd::UnregisterUdp { session_id: 3 }) {
                    driver_close.mark_driver_done();
                    return;
                }
            }
            driver_close.mark_driver_done();
        });
        tokio::time::timeout(Duration::from_secs(1), consumer)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), conn.writes_quiesced())
            .await
            .unwrap();
    }

    /// A terminal receive error is association terminal state, not another
    /// datagram that may wait behind a full inbound queue. With the queue
    /// still full and the receiver alive, close must release the session
    /// task rather than deadlocking the write-quiescence barrier.
    #[tokio::test(flavor = "current_thread")]
    async fn udp_recv_error_close_does_not_wait_for_full_packet_queue() {
        use crate::hysteria2::{UdpCloseState, UdpSession};

        let (driver_cmd_tx, _driver_cmd_rx) = mpsc::channel(1);
        let (_adapter_cmd_tx, adapter_cmd_rx) = mpsc::channel(1);
        let (driver_packet_tx, driver_packet_rx) = mpsc::channel(1);
        let close = UdpCloseState::new();
        let session_close = close.clone();
        let session = UdpSession::new(9, driver_cmd_tx, driver_packet_rx, close.clone(), true);
        let (packet_tx, packet_rx) = mpsc::channel(1);
        packet_tx
            .try_send(Ok((
                Bytes::from_static(b"full"),
                "127.0.0.1:53".parse().unwrap(),
            )))
            .expect("fill the adapter receive queue");
        let task = tokio::spawn(run_udp_session(session, adapter_cmd_rx, packet_tx));

        tokio::task::yield_now().await;
        drop(driver_packet_tx);
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        session_close.close();
        // The bridge keeps the receiver alive while it waits for write
        // quiescence. That ownership must not keep the session task stuck
        // behind terminal-error delivery.
        let _receiver_kept_alive_by_bridge = packet_rx;
        tokio::time::timeout(Duration::from_millis(250), task)
            .await
            .expect("close must release the terminal receive-error path")
            .expect("session task joins");
    }
}
