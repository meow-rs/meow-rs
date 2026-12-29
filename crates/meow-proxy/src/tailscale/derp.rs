//! DERP v2 relay client (`Upgrade: DERP`, `Derp-Fast-Start: 1`) and
//! multi-region home + secondary connection pool.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use meow_transport::tls::{TlsConfig, TlsLayer};
use meow_transport::{Stream, Transport as _};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::mpsc;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::dialer::TcpDialer;

use super::crypto::nacl_box::{PrecomputedBox, NONCE_LEN};
use super::types::{DerpMapWire, DerpNodeWire, DerpRegionWire};

/// 8-byte `"DERP🔑"` greeting prefix inside `FrameServerKey (0x01)`.
pub const DERP_MAGIC: &[u8; 8] = b"DERP\xf0\x9f\x94\x91";

pub const MAX_PACKET_SIZE: usize = 64 * 1024;
const MAX_FRAME_LEN: usize = 256 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

pub const FRAME_SERVER_KEY: u8 = 0x01;
pub const FRAME_CLIENT_INFO: u8 = 0x02;
pub const FRAME_SERVER_INFO: u8 = 0x03;
pub const FRAME_SEND_PACKET: u8 = 0x04;
pub const FRAME_RECV_PACKET: u8 = 0x05;
pub const FRAME_KEEP_ALIVE: u8 = 0x06;
pub const FRAME_NOTE_PREFERRED: u8 = 0x07;
pub const FRAME_PEER_GONE: u8 = 0x08;
pub const FRAME_PING: u8 = 0x12;
pub const FRAME_PONG: u8 = 0x13;
pub const FRAME_HEALTH: u8 = 0x14;
pub const FRAME_RESTARTING: u8 = 0x15;

pub const HOME_SWITCH_HYSTERESIS: Duration = Duration::from_millis(15);
pub const SECONDARY_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
pub const DERP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Exact JSON casing expected by upstream Go `derp.clientInfo`.
const CLIENT_INFO_JSON: &[u8] = br#"{"version":2,"CanAckPings":true,"IsProber":false}"#;

#[derive(Debug, Clone)]
pub enum DerpEvent {
    RecvPacket {
        region_id: u16,
        src_key: [u8; 32],
        data: Bytes,
    },
    PeerGone {
        region_id: u16,
        peer_key: [u8; 32],
        reason: u8,
    },
    Restarting {
        region_id: u16,
        reconnect_in_ms: u32,
        try_for_ms: u32,
    },
    Health {
        region_id: u16,
        problem: Option<String>,
    },
}

enum DerpWriteCmd {
    SendPacket { dst_key: [u8; 32], data: Bytes },
    NotePreferred(bool),
}

/// One live DERP v2 client connection over an upgraded stream.
pub struct DerpClient {
    region_id: u16,
    server_pub: [u8; 32],
    stream: Box<dyn Stream>,
    rx_buf: Vec<u8>,
}

impl DerpClient {
    #[must_use]
    pub const fn region_id(&self) -> u16 {
        self.region_id
    }

    #[must_use]
    pub const fn server_public_key(&self) -> &[u8; 32] {
        &self.server_pub
    }

    /// Dial a DERP region's first eligible node (falling back across secondary
    /// nodes in priority order) and complete the DERP v2 handshake.
    pub async fn connect_region(
        region: &DerpRegionWire,
        dialer: &dyn TcpDialer,
        node_secret: &StaticSecret,
        is_preferred: bool,
        skip_cert_verify: bool,
        use_plain_http_for_tests: bool,
    ) -> io::Result<(Self, Duration)> {
        let mut last_err: Option<io::Error> = None;
        for node in region.nodes.iter().filter(|n| !n.stun_only) {
            let start = Instant::now();
            match Self::connect_node(
                region.region_id,
                node,
                dialer,
                node_secret,
                is_preferred,
                skip_cert_verify,
                use_plain_http_for_tests,
            )
            .await
            {
                Ok(client) => return Ok((client, start.elapsed())),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "DERP region {} has no relay-capable nodes",
                    region.region_id
                ),
            )
        }))
    }

    pub async fn connect_node(
        region_id: u16,
        node: &DerpNodeWire,
        dialer: &dyn TcpDialer,
        node_secret: &StaticSecret,
        is_preferred: bool,
        skip_cert_verify: bool,
        use_plain_http_for_tests: bool,
    ) -> io::Result<Self> {
        tokio::time::timeout(DERP_CONNECT_TIMEOUT, async {
            let port = node.effective_derp_port();
            let dial_target = if !node.ipv4.trim().is_empty() && node.ipv4.trim() != "none" {
                node.ipv4.trim()
            } else {
                node.host_name.trim()
            };
            if dial_target.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "DERP node has empty HostName",
                ));
            }

            let tcp = dialer.dial(dial_target, port, true).await?;
            let plain = (use_plain_http_for_tests && node.insecure_for_tests)
                || (node.insecure_for_tests && node.cert_name == "plain");
            let stream: Box<dyn Stream> = if plain {
                tcp
            } else {
                let sni = if node.cert_name.trim().is_empty() {
                    node.host_name.trim().to_owned()
                } else {
                    node.cert_name.trim().to_owned()
                };
                let mut tls_cfg = TlsConfig::new(sni);
                tls_cfg.skip_cert_verify = skip_cert_verify || node.insecure_for_tests;
                let layer = TlsLayer::with_system_roots(&tls_cfg)
                    .map_err(|e| io::Error::other(format!("DERP TLS init: {e}")))?;
                layer.connect(tcp).await.map_err(|e| match e {
                    meow_transport::TransportError::Io(ioe) => ioe,
                    other => io::Error::other(format!("DERP TLS handshake: {other}")),
                })?
            };

            let host_hdr = if port == 443 || port == 80 {
                node.host_name.clone()
            } else {
                format!("{}:{port}", node.host_name)
            };
            Self::connect_over_stream(region_id, &host_hdr, stream, node_secret, is_preferred).await
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "DERP region {region_id} node '{}' handshake timed out",
                    node.host_name
                ),
            )
        })?
    }

    /// Perform the DERP HTTP/1.1 `Upgrade: DERP` (`Derp-Fast-Start: 1`),
    /// `FrameServerKey`, `FrameClientInfo` (`crypto_box`), and
    /// `FrameNotePreferred` handshake over an already-established byte stream.
    pub async fn connect_over_stream(
        region_id: u16,
        host_hdr: &str,
        mut stream: Box<dyn Stream>,
        node_secret: &StaticSecret,
        is_preferred: bool,
    ) -> io::Result<Self> {
        let req = format!(
            "GET /derp HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: Upgrade\r\nUpgrade: DERP\r\nDerp-Fast-Start: 1\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        // Support both `Derp-Fast-Start: 1` (stream begins immediately with
        // `FrameServerKey = 0x01`) and standard `HTTP/1.1 101 Switching Protocols`.
        let mut rx_buf = Vec::with_capacity(2048);
        while rx_buf.is_empty() {
            let mut chunk = [0u8; 1024];
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF before DERP greeting",
                ));
            }
            rx_buf.extend_from_slice(&chunk[..n]);
        }

        if rx_buf[0] == b'H' {
            let header_end = loop {
                if let Some(pos) = rx_buf
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map(|idx| idx + 4)
                {
                    break pos;
                }
                if rx_buf.len() >= MAX_HTTP_HEADER_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "DERP HTTP response headers exceeded 16 KiB cap",
                    ));
                }
                let mut chunk = [0u8; 1024];
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EOF reading DERP HTTP upgrade response",
                    ));
                }
                rx_buf.extend_from_slice(&chunk[..n]);
            };
            let code = {
                let mut headers = [httparse::EMPTY_HEADER; 32];
                let mut resp = httparse::Response::new(&mut headers);
                if !matches!(
                    resp.parse(&rx_buf[..header_end]),
                    Ok(httparse::Status::Complete(_))
                ) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed DERP HTTP upgrade response",
                    ));
                }
                resp.code.unwrap_or(0)
            };
            if code != 101 {
                return Err(io::Error::other(format!(
                    "DERP upgrade rejected with HTTP {code}"
                )));
            }
            rx_buf.drain(..header_end);
        }

        let mut client = Self {
            region_id,
            server_pub: [0u8; 32],
            stream,
            rx_buf,
        };

        let (frame_type, payload) = client.read_raw_frame().await?;
        if frame_type != FRAME_SERVER_KEY || payload.len() < 40 || &payload[0..8] != DERP_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid DERP FrameServerKey greeting",
            ));
        }
        client.server_pub.copy_from_slice(&payload[8..40]);
        if client.server_pub == [0u8; 32] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DERP server presented all-zero public key",
            ));
        }

        let precomputed = PrecomputedBox::new(&client.server_pub, node_secret);
        let nonce: [u8; NONCE_LEN] = rand::random();
        let boxed = precomputed.seal(&nonce, CLIENT_INFO_JSON);
        let my_pub = PublicKey::from(node_secret).to_bytes();

        let mut info_payload = Vec::with_capacity(32 + NONCE_LEN + boxed.len());
        info_payload.extend_from_slice(&my_pub);
        info_payload.extend_from_slice(&nonce);
        info_payload.extend_from_slice(&boxed);
        client
            .write_raw_frame(FRAME_CLIENT_INFO, &info_payload)
            .await?;
        client.note_preferred(is_preferred).await?;

        Ok(client)
    }

    pub async fn send_packet(&mut self, dst_key: &[u8; 32], packet: &[u8]) -> io::Result<()> {
        if packet.len() > MAX_PACKET_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "DERP packet size {} exceeds {MAX_PACKET_SIZE}",
                    packet.len()
                ),
            ));
        }
        let total = 32 + packet.len();
        let mut frame = Vec::with_capacity(5 + total);
        frame.push(FRAME_SEND_PACKET);
        frame.extend_from_slice(&(total as u32).to_be_bytes());
        frame.extend_from_slice(dst_key);
        frame.extend_from_slice(packet);
        self.stream.write_all(&frame).await?;
        self.stream.flush().await
    }

    pub async fn note_preferred(&mut self, preferred: bool) -> io::Result<()> {
        self.write_raw_frame(FRAME_NOTE_PREFERRED, &[u8::from(preferred)])
            .await
    }

    pub async fn send_pong(&mut self, data: &[u8; 8]) -> io::Result<()> {
        self.write_raw_frame(FRAME_PONG, data).await
    }

    async fn write_raw_frame(&mut self, frame_type: u8, payload: &[u8]) -> io::Result<()> {
        let mut header = [0u8; 5];
        header[0] = frame_type;
        header[1..5].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        self.stream.write_all(&header).await?;
        if !payload.is_empty() {
            self.stream.write_all(payload).await?;
        }
        self.stream.flush().await
    }

    pub async fn read_raw_frame(&mut self) -> io::Result<(u8, Vec<u8>)> {
        while self.rx_buf.len() < 5 {
            let mut chunk = [0u8; 4096];
            let n = self.stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "DERP stream closed",
                ));
            }
            self.rx_buf.extend_from_slice(&chunk[..n]);
        }
        let frame_type = self.rx_buf[0];
        let frame_len = u32::from_be_bytes([
            self.rx_buf[1],
            self.rx_buf[2],
            self.rx_buf[3],
            self.rx_buf[4],
        ]) as usize;
        if frame_len > MAX_FRAME_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("DERP frame length {frame_len} exceeds {MAX_FRAME_LEN}"),
            ));
        }
        let total = 5 + frame_len;
        while self.rx_buf.len() < total {
            let mut chunk = [0u8; 8192];
            let n = self.stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "DERP stream truncated mid-frame",
                ));
            }
            self.rx_buf.extend_from_slice(&chunk[..n]);
        }
        let payload = self.rx_buf[5..total].to_vec();
        self.rx_buf.drain(..total);
        Ok((frame_type, payload))
    }
}

struct RegionHandle {
    tx: mpsc::Sender<DerpWriteCmd>,
    last_tx: Instant,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for RegionHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Manages the node's persistent Home DERP connection alongside on-demand
/// secondary peer-region DERP connections (evicted after 60 s of inactivity).
pub struct DerpPool {
    dialer: Arc<dyn TcpDialer>,
    node_secret: StaticSecret,
    skip_cert_verify: bool,
    use_plain_http_for_tests: bool,
    event_tx: mpsc::Sender<DerpEvent>,

    derp_map: DerpMapWire,
    home_region: Option<u16>,
    region_rtt: HashMap<u16, Duration>,
    conns: HashMap<u16, RegionHandle>,
}

impl DerpPool {
    pub fn new(
        dialer: Arc<dyn TcpDialer>,
        node_secret: StaticSecret,
        skip_cert_verify: bool,
        use_plain_http_for_tests: bool,
        event_tx: mpsc::Sender<DerpEvent>,
    ) -> Self {
        Self {
            dialer,
            node_secret,
            skip_cert_verify,
            use_plain_http_for_tests,
            event_tx,
            derp_map: DerpMapWire::default(),
            home_region: None,
            region_rtt: HashMap::new(),
            conns: HashMap::new(),
        }
    }

    #[must_use]
    pub const fn home_region(&self) -> Option<u16> {
        self.home_region
    }

    #[must_use]
    pub fn rtt_map_ms(&self) -> std::collections::BTreeMap<u16, f64> {
        self.region_rtt
            .iter()
            .map(|(&rid, d)| (rid, d.as_secs_f64() * 1000.0))
            .collect()
    }

    /// Update `DERPMap`, probe candidate home regions when needed, and ensure
    /// the persistent home DERP connection is active. Returns `Some(region_id)`
    /// if the elected home DERP region changed.
    pub async fn update_map(&mut self, map: DerpMapWire, cached_home: Option<u16>) -> Option<u16> {
        self.derp_map = map;
        self.conns.retain(|rid, handle| {
            self.derp_map.regions.contains_key(rid) && !handle.task.is_finished()
        });

        let prev_home = self.home_region;
        let next_home = self.select_home_region(cached_home).await;
        if next_home != prev_home {
            if let Some(old_id) = prev_home {
                if let Some(h) = self.conns.get(&old_id) {
                    let _ = h.tx.try_send(DerpWriteCmd::NotePreferred(false));
                }
            }
            self.home_region = next_home;
            if let Some(new_id) = next_home {
                self.ensure_region_conn(new_id, true).await;
                if let Some(h) = self.conns.get(&new_id) {
                    let _ = h.tx.try_send(DerpWriteCmd::NotePreferred(true));
                }
            }
            return self.home_region;
        }

        if let Some(home_id) = self.home_region {
            self.ensure_region_conn(home_id, true).await;
        }
        None
    }

    /// Send an encrypted WireGuard or DISCO packet to `dst_key` via `region_id`
    /// (falling back to our home region if `region_id` is 0 or absent).
    pub async fn send_packet(
        &mut self,
        region_id: u16,
        dst_key: [u8; 32],
        data: Bytes,
    ) -> io::Result<()> {
        let target_region = if self.derp_map.regions.contains_key(&region_id) {
            region_id
        } else if let Some(home) = self.home_region {
            home
        } else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "no active DERP region available",
            ));
        };

        let is_home = Some(target_region) == self.home_region;
        self.ensure_region_conn(target_region, is_home).await;

        if let Some(handle) = self.conns.get_mut(&target_region) {
            handle.last_tx = Instant::now();
            if handle
                .tx
                .send(DerpWriteCmd::SendPacket { dst_key, data })
                .await
                .is_ok()
            {
                return Ok(());
            }
        }
        self.conns.remove(&target_region);
        Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            format!("DERP region {target_region} connection closed"),
        ))
    }

    /// Re-verify home DERP health and evict secondary regions idle past 60 s.
    pub async fn tick_maintenance(&mut self) {
        let now = Instant::now();
        let home = self.home_region;
        self.conns.retain(|&rid, handle| {
            if handle.task.is_finished() {
                return false;
            }
            if Some(rid) == home {
                return true;
            }
            now.duration_since(handle.last_tx) < SECONDARY_IDLE_TIMEOUT
        });
        if let Some(home_id) = home {
            self.ensure_region_conn(home_id, true).await;
        }
    }

    pub fn shutdown_all(&mut self) {
        self.conns.clear();
    }

    async fn select_home_region(&mut self, cached_home: Option<u16>) -> Option<u16> {
        let candidates: Vec<DerpRegionWire> = self
            .derp_map
            .regions
            .values()
            .filter(|r| r.can_serve_home())
            .cloned()
            .collect();
        if candidates.is_empty() {
            return self.derp_map.regions.keys().next().copied();
        }
        if candidates.len() == 1 {
            return Some(candidates[0].region_id);
        }

        // Fast-reuse current or cached home region if still valid while probing
        // candidates up to 4 regions to measure connect + handshake RTT.
        let mut best_region: Option<(u16, Duration)> = None;
        for region in candidates.iter().take(6) {
            let is_cur = self.home_region == Some(region.region_id)
                || (self.home_region.is_none() && cached_home == Some(region.region_id));
            if let Ok((client, rtt)) = DerpClient::connect_region(
                region,
                self.dialer.as_ref(),
                &self.node_secret,
                is_cur,
                self.skip_cert_verify,
                self.use_plain_http_for_tests,
            )
            .await
            {
                let score = self
                    .derp_map
                    .home_params
                    .as_ref()
                    .and_then(|hp| hp.region_score.get(&region.region_id))
                    .copied()
                    .filter(|&s| s > 0.0)
                    .unwrap_or(1.0);
                let scaled = Duration::from_secs_f64(rtt.as_secs_f64() * score);
                self.region_rtt.insert(region.region_id, rtt);
                self.install_spawned_client(region.region_id, client);

                match best_region {
                    None => best_region = Some((region.region_id, scaled)),
                    Some((_, best_rtt)) if scaled < best_rtt => {
                        best_region = Some((region.region_id, scaled));
                    }
                    _ => {}
                }
            }
        }

        if let (Some(cur_id), Some((cand_id, cand_rtt))) = (self.home_region, best_region) {
            if cur_id != cand_id {
                if let Some(&cur_rtt) = self.region_rtt.get(&cur_id) {
                    if cur_rtt <= cand_rtt + HOME_SWITCH_HYSTERESIS {
                        return Some(cur_id);
                    }
                }
            }
        }

        best_region
            .map(|(rid, _)| rid)
            .or(cached_home.filter(|id| self.derp_map.regions.contains_key(id)))
            .or_else(|| Some(candidates[0].region_id))
    }

    async fn ensure_region_conn(&mut self, region_id: u16, is_preferred: bool) {
        if let Some(existing) = self.conns.get(&region_id) {
            if !existing.task.is_finished() {
                return;
            }
        }
        self.conns.remove(&region_id);

        let Some(region) = self.derp_map.regions.get(&region_id).cloned() else {
            return;
        };
        match DerpClient::connect_region(
            &region,
            self.dialer.as_ref(),
            &self.node_secret,
            is_preferred,
            self.skip_cert_verify,
            self.use_plain_http_for_tests,
        )
        .await
        {
            Ok((client, rtt)) => {
                self.region_rtt.insert(region_id, rtt);
                self.install_spawned_client(region_id, client);
            }
            Err(e) => {
                tracing::debug!("tailscale DERP region {region_id} connect failed: {e}");
            }
        }
    }

    fn install_spawned_client(&mut self, region_id: u16, mut client: DerpClient) {
        let (tx, mut rx) = mpsc::channel::<DerpWriteCmd>(256);
        let event_tx = self.event_tx.clone();
        let task = tokio::spawn(async move {
            let mut keepalive = tokio::time::interval(Duration::from_secs(55));
            keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut watchdog = Instant::now();

            loop {
                tokio::select! {
                    cmd = rx.recv() => {
                        let Some(cmd) = cmd else { break; };
                        let res = match cmd {
                            DerpWriteCmd::SendPacket { dst_key, data } => {
                                client.send_packet(&dst_key, &data).await
                            }
                            DerpWriteCmd::NotePreferred(pref) => {
                                client.note_preferred(pref).await
                            }
                        };
                        if res.is_err() {
                            break;
                        }
                    }
                    frame = client.read_raw_frame() => {
                        let Ok((ft, payload)) = frame else { break; };
                        watchdog = Instant::now();
                        match ft {
                            FRAME_RECV_PACKET if payload.len() >= 32 => {
                                let mut src_key = [0u8; 32];
                                src_key.copy_from_slice(&payload[0..32]);
                                let data = Bytes::copy_from_slice(&payload[32..]);
                                let _ = event_tx.send(DerpEvent::RecvPacket {
                                    region_id,
                                    src_key,
                                    data,
                                }).await;
                            }
                            FRAME_PEER_GONE if payload.len() >= 32 => {
                                let mut peer_key = [0u8; 32];
                                peer_key.copy_from_slice(&payload[0..32]);
                                let reason = payload.get(32).copied().unwrap_or(0);
                                let _ = event_tx.send(DerpEvent::PeerGone {
                                    region_id,
                                    peer_key,
                                    reason,
                                }).await;
                            }
                            FRAME_PING if payload.len() == 8 => {
                                let mut ping_data = [0u8; 8];
                                ping_data.copy_from_slice(&payload);
                                if client.send_pong(&ping_data).await.is_err() {
                                    break;
                                }
                            }
                            FRAME_RESTARTING if payload.len() >= 8 => {
                                let reconnect_in_ms = u32::from_be_bytes([
                                    payload[0], payload[1], payload[2], payload[3],
                                ]);
                                let try_for_ms = u32::from_be_bytes([
                                    payload[4], payload[5], payload[6], payload[7],
                                ]);
                                let _ = event_tx.send(DerpEvent::Restarting {
                                    region_id,
                                    reconnect_in_ms,
                                    try_for_ms,
                                }).await;
                            }
                            FRAME_HEALTH => {
                                let problem = (!payload.is_empty())
                                    .then(|| String::from_utf8_lossy(&payload).into_owned());
                                let _ = event_tx.send(DerpEvent::Health { region_id, problem }).await;
                            }
                            _ => {}
                        }
                    }
                    _ = keepalive.tick() => {
                        if watchdog.elapsed() > Duration::from_secs(130) {
                            break;
                        }
                    }
                }
            }
        });

        self.conns.insert(
            region_id,
            RegionHandle {
                tx,
                last_tx: Instant::now(),
                task,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn derp_v2_client_completes_fast_start_handshake_and_relays_packets() {
        let (client_io, mut sock) = tokio::io::duplex(16 * 1024);

        let server_sk = StaticSecret::random();
        let server_pk = PublicKey::from(&server_sk).to_bytes();
        let peer_b_pk = [0x99u8; 32];

        let server_task = tokio::spawn(async move {
            let mut req_buf = Vec::new();
            loop {
                let mut tmp = [0u8; 512];
                let n = sock.read(&mut tmp).await.unwrap();
                req_buf.extend_from_slice(&tmp[..n]);
                if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let req_text = String::from_utf8_lossy(&req_buf);
            assert!(req_text.contains("Upgrade: DERP"));
            assert!(req_text.contains("Derp-Fast-Start: 1"));

            // Fast-start: emit FrameServerKey directly without HTTP 101 headers.
            let mut greeting = Vec::with_capacity(45);
            greeting.push(FRAME_SERVER_KEY);
            greeting.extend_from_slice(&40u32.to_be_bytes());
            greeting.extend_from_slice(DERP_MAGIC);
            greeting.extend_from_slice(&server_pk);
            sock.write_all(&greeting).await.unwrap();

            // Read FrameClientInfo (0x02) and decrypt ClientInfo JSON.
            let mut hdr = [0u8; 5];
            sock.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], FRAME_CLIENT_INFO);
            let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            let mut body = vec![0u8; len];
            sock.read_exact(&mut body).await.unwrap();

            let mut client_pk = [0u8; 32];
            client_pk.copy_from_slice(&body[0..32]);
            let mut nonce = [0u8; 24];
            nonce.copy_from_slice(&body[32..56]);
            let shared = PrecomputedBox::new(&client_pk, &server_sk);
            let info_json = shared.open(&nonce, &body[56..]).unwrap();
            assert_eq!(info_json, CLIENT_INFO_JSON);

            // Read FrameNotePreferred (0x07).
            sock.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], FRAME_NOTE_PREFERRED);
            let mut pref = [0u8; 1];
            sock.read_exact(&mut pref).await.unwrap();
            assert_eq!(pref, [1]);

            // Read FrameSendPacket (0x04) from client and echo back FrameRecvPacket (0x05).
            sock.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], FRAME_SEND_PACKET);
            let slen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            let mut sbody = vec![0u8; slen];
            sock.read_exact(&mut sbody).await.unwrap();
            assert_eq!(&sbody[0..32], &peer_b_pk);
            assert_eq!(&sbody[32..], b"wg-ciphertext");

            let mut recv_frame = Vec::new();
            recv_frame.push(FRAME_RECV_PACKET);
            recv_frame.extend_from_slice(&((32 + 5) as u32).to_be_bytes());
            recv_frame.extend_from_slice(&peer_b_pk);
            recv_frame.extend_from_slice(b"reply");
            sock.write_all(&recv_frame).await.unwrap();
        });

        let client_sk = StaticSecret::random();
        let mut client = DerpClient::connect_over_stream(
            1,
            "derp1.tailnet.example",
            Box::new(client_io),
            &client_sk,
            true,
        )
        .await
        .unwrap();
        assert_eq!(client.server_public_key(), &server_pk);
        client
            .send_packet(&peer_b_pk, b"wg-ciphertext")
            .await
            .unwrap();
        let (ft, payload) = client.read_raw_frame().await.unwrap();
        assert_eq!(ft, FRAME_RECV_PACKET);
        assert_eq!(&payload[0..32], &peer_b_pk);
        assert_eq!(&payload[32..], b"reply");

        server_task.await.unwrap();
    }
}
