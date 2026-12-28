//! End-to-end multi-peer integration tests for the native pure-Rust Tailscale
//! & Headscale engine (`type: tailscale`).
//!
//! Spins up an in-process TS2021 (`Noise_IK_25519_ChaChaPoly_BLAKE2s` + inner
//! HTTP/2 + zstd-framed `/machine/map`) control plane and an in-process DERP v2
//! (`Derp-Fast-Start: 1` + NaCl `crypto_box` `ClientInfo`) + RFC 5389 STUN
//! relay server over loopback sockets, connecting two live `TailscaleNode`
//! instances end-to-end.

#![cfg(feature = "tailscale")]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use bytes::Bytes;
use hickory_proto::op::{Message as DnsMessage, MessageType, OpCode, Query as DnsQuery};
use hickory_proto::rr::{Name as DnsName, RData, RecordType};
use hickory_proto::serialize::binary::{BinDecodable as _, BinEncodable as _};
use ipnet::IpNet;
use meow_common::{
    DnsMode, Metadata, Network, NodeDialerOpts, ProxyAdapter as _, TailscaleControlHandle as _,
};
use meow_proxy::tailscale::control::{HANDSHAKE_HEADER_NAME, UPGRADE_HEADER_VALUE};
use meow_proxy::tailscale::crypto::controlbase::{self, ControlBaseStream, INITIATION_LEN};
use meow_proxy::tailscale::crypto::nacl_box::PrecomputedBox;
use meow_proxy::tailscale::derp::{
    DERP_MAGIC, FRAME_CLIENT_INFO, FRAME_PING, FRAME_PONG, FRAME_RECV_PACKET, FRAME_SEND_PACKET,
    FRAME_SERVER_KEY,
};
use meow_proxy::tailscale::types::{
    format_prefixed_key, parse_prefixed_key, DerpMapWire, DerpNodeWire, DerpRegionWire,
    DnsConfigWire, DnsRecordWire, FilterRuleWire, MapRequestWire, MapResponseWire,
    NetPortRangeWire, NodeHostinfoView, NodeWire, PortRangeWire, PublicKeyResponse,
    RegisterRequestWire, RegisterResponseWire, KEY_PREFIX_MACHINE, KEY_PREFIX_NODE,
};
use meow_proxy::{
    TailscaleAdapter, TailscaleConfig, TailscaleDialers, TailscaleMutablePrefs, TailscaleNode,
};
use parking_lot::{Mutex, RwLock};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch, Notify};
use x25519_dalek::{PublicKey, StaticSecret};

const STUN_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

fn plain_http_origin(addr: SocketAddr) -> String {
    format!("{}://{addr}", "http")
}

/// Embedded DERP v2 (`Derp-Fast-Start: 1`) + RFC 5389 STUN relay server.
struct MockDerpServer {
    derp_port: u16,
    stun_port: u16,
    drop_relays: Arc<std::sync::atomic::AtomicBool>,
    tcp_task: tokio::task::JoinHandle<()>,
    stun_task: tokio::task::JoinHandle<()>,
}

impl Drop for MockDerpServer {
    fn drop(&mut self) {
        self.tcp_task.abort();
        self.stun_task.abort();
    }
}

impl MockDerpServer {
    async fn start() -> Self {
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let derp_port = tcp_listener.local_addr().unwrap().port();

        let stun_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let stun_port = stun_sock.local_addr().unwrap().port();

        let stun_runner = Arc::clone(&stun_sock);
        let stun_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = stun_runner.recv_from(&mut buf).await {
                if n >= 20 && buf[0..2] == [0x00, 0x01] && buf[4..8] == STUN_COOKIE {
                    let SocketAddr::V4(v4) = peer else {
                        continue;
                    };
                    let mut resp = Vec::with_capacity(32);
                    // STUN Binding Success Response (0x0101), body len = 12.
                    resp.extend_from_slice(&0x0101u16.to_be_bytes());
                    resp.extend_from_slice(&12u16.to_be_bytes());
                    resp.extend_from_slice(&STUN_COOKIE);
                    resp.extend_from_slice(&buf[8..20]);
                    // Attribute XOR-MAPPED-ADDRESS (0x0020), len = 8, IPv4 (0x01).
                    resp.extend_from_slice(&0x0020u16.to_be_bytes());
                    resp.extend_from_slice(&8u16.to_be_bytes());
                    resp.push(0x00);
                    resp.push(0x01);
                    let xport = v4.port() ^ 0x2112;
                    resp.extend_from_slice(&xport.to_be_bytes());
                    let ip_bytes = v4.ip().octets();
                    for i in 0..4 {
                        resp.push(ip_bytes[i] ^ STUN_COOKIE[i]);
                    }
                    let _ = stun_runner.send_to(&resp, peer).await;
                }
            }
        });

        let server_sk = Arc::new(StaticSecret::random());
        let peers: DerpPeerMap = Arc::new(RwLock::new(HashMap::new()));
        let drop_relays = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let drop_relays_loop = Arc::clone(&drop_relays);

        let tcp_task = tokio::spawn(async move {
            while let Ok((stream, _)) = tcp_listener.accept().await {
                let sk = Arc::clone(&server_sk);
                let peers_map = Arc::clone(&peers);
                let drop_flag = Arc::clone(&drop_relays_loop);
                tokio::spawn(async move {
                    let _ = serve_derp_conn(stream, sk, peers_map, drop_flag).await;
                });
            }
        });

        Self {
            derp_port,
            stun_port,
            drop_relays,
            tcp_task,
            stun_task,
        }
    }
}

type DerpPeerMap = Arc<RwLock<HashMap<[u8; 32], mpsc::Sender<Vec<u8>>>>>;

async fn serve_derp_conn(
    mut stream: TcpStream,
    server_sk: Arc<StaticSecret>,
    peers: DerpPeerMap,
    drop_relays: Arc<std::sync::atomic::AtomicBool>,
) -> io::Result<()> {
    let mut req_buf = Vec::with_capacity(1024);
    loop {
        let mut chunk = [0u8; 512];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        req_buf.extend_from_slice(&chunk[..n]);
        if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }

    let server_pk = PublicKey::from(server_sk.as_ref()).to_bytes();
    let mut greeting = Vec::with_capacity(45);
    greeting.push(FRAME_SERVER_KEY);
    greeting.extend_from_slice(&40u32.to_be_bytes());
    greeting.extend_from_slice(DERP_MAGIC);
    greeting.extend_from_slice(&server_pk);
    stream.write_all(&greeting).await?;
    stream.flush().await?;

    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != FRAME_CLIENT_INFO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected FrameClientInfo",
        ));
    }
    let info_len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    let mut info_body = vec![0u8; info_len];
    stream.read_exact(&mut info_body).await?;
    if info_body.len() < 56 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short FrameClientInfo",
        ));
    }
    let mut client_pk = [0u8; 32];
    client_pk.copy_from_slice(&info_body[0..32]);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&info_body[32..56]);
    let box_ctx = PrecomputedBox::new(&client_pk, server_sk.as_ref());
    let _plain = box_ctx
        .open(&nonce, &info_body[56..])
        .map_err(io::Error::other)?;

    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
    peers.write().insert(client_pk, tx);

    loop {
        tokio::select! {
            outbound = rx.recv() => {
                let Some(frame) = outbound else { break; };
                if stream.write_all(&frame).await.is_err() || stream.flush().await.is_err() {
                    break;
                }
            }
            read_res = stream.read_exact(&mut hdr) => {
                if read_res.is_err() {
                    break;
                }
                let flen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                let mut payload = vec![0u8; flen];
                if flen > 0 && stream.read_exact(&mut payload).await.is_err() {
                    break;
                }
                match hdr[0] {
                    FRAME_PING if payload.len() == 8 => {
                        let mut pong = Vec::with_capacity(13);
                        pong.push(FRAME_PONG);
                        pong.extend_from_slice(&8u32.to_be_bytes());
                        pong.extend_from_slice(&payload);
                        let _ = stream.write_all(&pong).await;
                        let _ = stream.flush().await;
                    }
                    FRAME_SEND_PACKET if payload.len() >= 32 => {
                        if drop_relays.load(Ordering::Relaxed) {
                            continue;
                        }
                        let mut dst_pk = [0u8; 32];
                        dst_pk.copy_from_slice(&payload[0..32]);
                        let data = &payload[32..];
                        let target_tx = peers.read().get(&dst_pk).cloned();
                        if let Some(peer_tx) = target_tx {
                            let mut recv_frame = Vec::with_capacity(5 + 32 + data.len());
                            recv_frame.push(FRAME_RECV_PACKET);
                            recv_frame.extend_from_slice(&((32 + data.len()) as u32).to_be_bytes());
                            recv_frame.extend_from_slice(&client_pk);
                            recv_frame.extend_from_slice(data);
                            let _ = peer_tx.try_send(recv_frame);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    peers.write().remove(&client_pk);
    Ok(())
}

#[derive(Clone)]
struct RegisteredPeerRecord {
    id: i64,
    node_key: String,
    disco_key: String,
    hostname: String,
    v4: Ipv4Addr,
    endpoints: Vec<SocketAddr>,
    routable_ips: Vec<IpNet>,
    preferred_derp: Option<u16>,
    key_expiry: Option<String>,
}

struct ControlState {
    control_sk: StaticSecret,
    derp_port: u16,
    stun_port: u16,
    next_id: AtomicI64,
    authorized_keys: Mutex<HashSet<String>>,
    interactive_approve: Notify,
    interactive_approved: Mutex<bool>,
    nodes_by_key: RwLock<HashMap<String, RegisteredPeerRecord>>,
    endpoint_overrides: RwLock<HashMap<String, Vec<SocketAddr>>>,
    seen_versions: Mutex<Vec<u16>>,
    seen_omit_peers_derp: Mutex<Vec<u16>>,
    map_gen_tx: watch::Sender<u64>,
}

/// Embedded TS2021 (`Noise_IK` + inner `h2c` + zstd `MapResponse`) control server.
struct MockControlServer {
    addr: SocketAddr,
    state: Arc<ControlState>,
    accept_task: tokio::task::JoinHandle<()>,
}

impl Drop for MockControlServer {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

impl MockControlServer {
    async fn start(derp_port: u16, stun_port: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (map_gen_tx, _) = watch::channel(0u64);
        let state = Arc::new(ControlState {
            control_sk: StaticSecret::random(),
            derp_port,
            stun_port,
            next_id: AtomicI64::new(1),
            authorized_keys: Mutex::new(HashSet::new()),
            interactive_approve: Notify::new(),
            interactive_approved: Mutex::new(false),
            nodes_by_key: RwLock::new(HashMap::new()),
            endpoint_overrides: RwLock::new(HashMap::new()),
            seen_versions: Mutex::new(Vec::new()),
            seen_omit_peers_derp: Mutex::new(Vec::new()),
            map_gen_tx,
        });

        let accept_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st = Arc::clone(&accept_state);
                tokio::spawn(async move {
                    let _ = handle_control_tcp(stream, addr, st).await;
                });
            }
        });

        Self {
            addr,
            state,
            accept_task,
        }
    }

    fn url(&self) -> String {
        plain_http_origin(self.addr)
    }

    fn approve_interactive_login(&self) {
        *self.state.interactive_approved.lock() = true;
        self.state.interactive_approve.notify_waiters();
    }

    fn expire_node_by_hostname(&self, hostname: &str) {
        {
            let mut table = self.state.nodes_by_key.write();
            for rec in table.values_mut() {
                if rec.hostname == hostname {
                    rec.key_expiry = Some(String::from("2020-01-01T00:00:00Z"));
                }
            }
        }
        let next_gen = self.state.map_gen_tx.borrow().wrapping_add(1);
        let _ = self.state.map_gen_tx.send(next_gen);
    }

    fn real_endpoints_by_hostname(&self, hostname: &str) -> Vec<SocketAddr> {
        let table = self.state.nodes_by_key.read();
        table
            .values()
            .find(|rec| rec.hostname == hostname)
            .map(|rec| rec.endpoints.clone())
            .unwrap_or_default()
    }

    fn override_endpoints_by_hostname(&self, hostname: &str, endpoints: Vec<SocketAddr>) {
        self.state
            .endpoint_overrides
            .write()
            .insert(hostname.to_owned(), endpoints);
        let next_gen = self.state.map_gen_tx.borrow().wrapping_add(1);
        let _ = self.state.map_gen_tx.send(next_gen);
    }
}

async fn handle_control_tcp(
    mut stream: TcpStream,
    listen_addr: SocketAddr,
    state: Arc<ControlState>,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(2048);
    let header_end = loop {
        if let Some(idx) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break idx + 4;
        }
        let mut tmp = [0u8; 1024];
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let (path, handshake_hdr) = {
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut req = httparse::Request::new(&mut headers);
        if !matches!(
            req.parse(&buf[..header_end]),
            Ok(httparse::Status::Complete(_))
        ) {
            return Ok(());
        }
        let p = req.path.unwrap_or("").to_owned();
        let mut hs = None;
        for h in req.headers.iter() {
            if h.name.eq_ignore_ascii_case(HANDSHAKE_HEADER_NAME) {
                hs = std::str::from_utf8(h.value).ok().map(str::to_owned);
            }
        }
        (p, hs)
    };

    if path.starts_with("/key") {
        let pub_bytes = PublicKey::from(&state.control_sk).to_bytes();
        let body = serde_json::to_vec(&PublicKeyResponse {
            public_key: format_prefixed_key(KEY_PREFIX_MACHINE, &pub_bytes),
            legacy_public_key: String::new(),
        })
        .unwrap();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(resp.as_bytes()).await?;
        stream.write_all(&body).await?;
        stream.flush().await?;
        return Ok(());
    }

    if path.starts_with("/ts2021") {
        let Some(hs_b64) = handshake_hdr else {
            return Ok(());
        };
        let init_vec = BASE64_STD.decode(hs_b64.trim()).unwrap();
        let init_arr: [u8; INITIATION_LEN] = init_vec.try_into().unwrap();
        let (resp_frame, _client_machine_pk, _ver, ciphers) =
            controlbase::server_accept(&state.control_sk, &init_arr)?;

        let upgrade_resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: {UPGRADE_HEADER_VALUE}\r\n\r\n"
        );
        stream.write_all(upgrade_resp.as_bytes()).await?;
        stream.write_all(&resp_frame).await?;
        stream.flush().await?;

        let remainder = buf[header_end..].to_vec();
        let noise_stream = ControlBaseStream::new(stream, ciphers, remainder);
        let mut h2_conn = h2::server::handshake(noise_stream)
            .await
            .map_err(io::Error::other)?;

        while let Some(result) = h2_conn.accept().await {
            let (req, respond) = result.map_err(io::Error::other)?;
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let _ = handle_ts2021_h2_request(req, respond, listen_addr, st).await;
            });
        }
    }
    Ok(())
}

async fn read_h2_body(mut recv: h2::RecvStream) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(chunk) = recv.data().await {
        let chunk = chunk.map_err(io::Error::other)?;
        let _ = recv.flow_control().release_capacity(chunk.len());
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

async fn handle_ts2021_h2_request(
    req: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    listen_addr: SocketAddr,
    state: Arc<ControlState>,
) -> io::Result<()> {
    let path = req.uri().path().to_owned();
    let body = read_h2_body(req.into_body()).await?;

    if path == "/machine/register" {
        let reg_req: RegisterRequestWire = serde_json::from_slice(&body).unwrap();
        state.seen_versions.lock().push(reg_req.version);
        let valid_ak = reg_req
            .auth
            .as_ref()
            .and_then(|a| a.auth_key.as_deref())
            .is_some_and(|k| k == "tskey-auth-valid");

        if valid_ak {
            state
                .authorized_keys
                .lock()
                .insert(reg_req.node_key.clone());
        } else if reg_req.followup.is_some() {
            loop {
                let notified = state.interactive_approve.notified();
                if *state.interactive_approved.lock() {
                    break;
                }
                notified.await;
            }
            state
                .authorized_keys
                .lock()
                .insert(reg_req.node_key.clone());
        }

        let is_auth = state.authorized_keys.lock().contains(&reg_req.node_key);
        let auth_url = if is_auth {
            String::new()
        } else {
            format!("{}/a/approve-node", plain_http_origin(listen_addr))
        };

        let resp_json = serde_json::to_vec(&RegisterResponseWire {
            machine_authorized: is_auth,
            node_key_expired: false,
            auth_url,
            error: String::new(),
        })
        .unwrap();

        let h2_resp = http::Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(())
            .unwrap();
        let mut send = respond
            .send_response(h2_resp, false)
            .map_err(io::Error::other)?;
        send.send_data(Bytes::from(resp_json), true)
            .map_err(io::Error::other)?;
        return Ok(());
    }

    if path == "/machine/map" {
        let map_req: MapRequestWire = serde_json::from_slice(&body).unwrap();
        state.seen_versions.lock().push(map_req.version);
        if map_req.omit_peers == Some(true) {
            if let Some(pref) = map_req
                .hostinfo
                .as_ref()
                .and_then(|h| h.net_info.as_ref())
                .and_then(|ni| ni.preferred_derp)
            {
                state.seen_omit_peers_derp.lock().push(pref);
            }
        }
        let use_zstd = map_req.compress == "zstd";
        let my_key = map_req.node_key.clone();
        let _ = parse_prefixed_key(&my_key, KEY_PREFIX_NODE)
            .map_err(io::Error::other)?
            .ok_or_else(|| io::Error::other("empty node key"))?;

        {
            let mut table = state.nodes_by_key.write();
            let entry = table.entry(my_key.clone()).or_insert_with(|| {
                let id = state.next_id.fetch_add(1, Ordering::Relaxed);
                let v4 = Ipv4Addr::new(100, 64, 0, id as u8);
                RegisteredPeerRecord {
                    id,
                    node_key: my_key.clone(),
                    disco_key: String::new(),
                    hostname: format!("peer-{id}"),
                    v4,
                    endpoints: Vec::new(),
                    routable_ips: Vec::new(),
                    preferred_derp: None,
                    key_expiry: None,
                }
            });
            if !map_req.disco_key.is_empty() {
                entry.disco_key.clone_from(&map_req.disco_key);
            }
            if !map_req.endpoints.is_empty() {
                entry.endpoints.clone_from(&map_req.endpoints);
            }
            if let Some(hi) = &map_req.hostinfo {
                if let Some(hn) = &hi.hostname {
                    if !hn.trim().is_empty() {
                        entry.hostname = hn.trim().to_owned();
                    }
                }
                entry.routable_ips.clone_from(&hi.routable_ips);
                if let Some(pref) = hi.net_info.as_ref().and_then(|ni| ni.preferred_derp) {
                    if pref > 0 {
                        entry.preferred_derp = Some(pref);
                    }
                }
            }
        }

        let next_gen = state.map_gen_tx.borrow().wrapping_add(1);
        let _ = state.map_gen_tx.send(next_gen);

        let h2_resp = http::Response::builder()
            .status(200)
            .header("content-type", "application/octet-stream")
            .body(())
            .unwrap();

        if !map_req.stream {
            let _ = respond
                .send_response(h2_resp, true)
                .map_err(io::Error::other)?;
            return Ok(());
        }

        let mut send = respond
            .send_response(h2_resp, false)
            .map_err(io::Error::other)?;
        let mut watch_rx = state.map_gen_tx.subscribe();

        loop {
            let map_resp = build_map_response_for(&state, &my_key);
            let raw_json = serde_json::to_vec(&map_resp).unwrap();
            let payload = if use_zstd {
                zstd::stream::encode_all(raw_json.as_slice(), 1).unwrap()
            } else {
                raw_json
            };
            let mut framed = Vec::with_capacity(4 + payload.len());
            framed.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            framed.extend_from_slice(&payload);
            if send.send_data(Bytes::from(framed), false).is_err() {
                break;
            }
            if watch_rx.changed().await.is_err() {
                break;
            }
        }
    }

    Ok(())
}

fn build_map_response_for(state: &ControlState, self_key: &str) -> MapResponseWire {
    let table = state.nodes_by_key.read();
    let overrides = state.endpoint_overrides.read();
    let self_rec = table.get(self_key).expect("registered self node").clone();

    let to_node_wire = |rec: &RegisteredPeerRecord| -> NodeWire {
        let v4_net: IpNet = format!("{}/32", rec.v4).parse().unwrap();
        let v6_net: IpNet = format!("fd7a:115c:a1e0::{:x}/128", rec.id).parse().unwrap();
        let mut allowed = vec![v4_net, v6_net];
        for r in &rec.routable_ips {
            if !allowed.contains(r) {
                allowed.push(*r);
            }
        }
        let endpoints = overrides
            .get(&rec.hostname)
            .cloned()
            .unwrap_or_else(|| rec.endpoints.clone());
        NodeWire {
            id: rec.id,
            name: format!("{}.tailnet.example.", rec.hostname),
            key: rec.node_key.clone(),
            key_expiry: rec.key_expiry.clone(),
            disco_key: (!rec.disco_key.is_empty()).then(|| rec.disco_key.clone()),
            addresses: vec![v4_net, v6_net],
            allowed_ips: Some(allowed),
            endpoints,
            legacy_derp: rec.preferred_derp.map(|r| format!("127.3.3.40:{r}")),
            home_derp: rec.preferred_derp.or(Some(1)),
            hostinfo: Some(NodeHostinfoView {
                hostname: rec.hostname.clone(),
                os: String::from("linux"),
            }),
            tags: Vec::new(),
            primary_routes: rec
                .routable_ips
                .iter()
                .copied()
                .filter(|n| n.prefix_len() > 0)
                .collect(),
            online: Some(true),
            last_seen: None,
            expired: Some(false),
        }
    };

    let self_wire = to_node_wire(&self_rec);
    let mut peers = Vec::new();
    for (k, rec) in table.iter() {
        if k != self_key {
            peers.push(to_node_wire(rec));
        }
    }
    peers.sort_by_key(|p| p.id);

    let mut regions = BTreeMap::new();
    regions.insert(
        1,
        DerpRegionWire {
            region_id: 1,
            region_code: String::from("loc"),
            region_name: String::from("Local Test DERP"),
            avoid: false,
            no_measure_no_home: false,
            nodes: vec![DerpNodeWire {
                name: String::from("1a"),
                region_id: 1,
                host_name: String::from("127.0.0.1"),
                cert_name: String::from("plain"),
                ipv4: String::from("127.0.0.1"),
                ipv6: String::from("none"),
                stun_port: state.stun_port,
                stun_only: false,
                derp_port: state.derp_port,
                insecure_for_tests: true,
                can_port_80: true,
            }],
        },
    );

    // Mirror Headscale v0.29+: send rules in `PacketFilters` ("*" reset +
    // "headscale" chunk using `IPProto: [0]` wildcard) and an IP-literal
    // `MapResponse.Domain` while placing the real MagicDNS suffix in
    // `DNSConfig.Domains[0]`.
    let mut packet_filters = BTreeMap::new();
    packet_filters.insert(String::from("*"), None);
    packet_filters.insert(
        String::from("headscale"),
        Some(vec![FilterRuleWire {
            src_ips: vec![String::from("*")],
            src_bits: Vec::new(),
            dst_ports: vec![NetPortRangeWire {
                ip: String::from("*"),
                bits: None,
                ports: PortRangeWire {
                    first: 0,
                    last: 65535,
                },
            }],
            ip_proto: vec![0],
        }]),
    );

    MapResponseWire {
        keep_alive: false,
        ping_request: None,
        node: Some(Box::new(self_wire)),
        derp_map: Some(DerpMapWire {
            regions,
            home_params: None,
            omit_default_regions: true,
        }),
        peers: Some(peers),
        peers_changed: None,
        peers_removed: None,
        peers_changed_patch: None,
        online_change: None,
        dns_config: Some(Box::new(DnsConfigWire {
            resolvers: Vec::new(),
            routes: BTreeMap::new(),
            fallback_resolvers: Vec::new(),
            domains: vec![String::from("tailnet.example")],
            proxied: true,
            nameservers: vec![IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100))],
            extra_records: vec![DnsRecordWire {
                name: String::from("svc.corp.example"),
                record_type: String::from("A"),
                value: String::from("100.64.0.2"),
            }],
        })),
        domain: Some(String::from("127.0.0.1")),
        packet_filter: None,
        packet_filters: Some(packet_filters),
    }
}

fn make_node_config(
    name: &str,
    hostname: &str,
    state_file: PathBuf,
    control_url: String,
    auth_key: Option<&str>,
    inbound: bool,
    advertise_exit: bool,
) -> TailscaleConfig {
    TailscaleConfig {
        name: name.to_owned(),
        state_file,
        control_url,
        auth_key: auth_key.map(str::to_owned),
        oauth_client_secret: None,
        hostname: hostname.to_owned(),
        ephemeral: false,
        advertise_tags: Vec::new(),
        listen_port: 0,
        mtu: 1280,
        udp: true,
        ipv6: true,
        accept_routes: true,
        magic_dns: true,
        accept_search_domain: true,
        inbound,
        on_demand: false,
        skip_cert_verify: true,
        allow_loopback_endpoints: true,
        node_dialer_opts: NodeDialerOpts::default(),
        detour_chain_names: [String::new(), String::new(), String::new()],
        prefs: TailscaleMutablePrefs {
            exit_node: String::new(),
            exit_node_allow_lan_access: false,
            advertise_routes: vec!["192.168.88.0/24".parse().unwrap()],
            advertise_exit_node: advertise_exit,
            allow_inbound_lan: false,
            allow_inbound_loopback: false,
        },
    }
}

fn build_ipv4_udp_reply(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len as usize];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());

    // IPv4 header checksum
    let mut sum = 0u32;
    for &chunk in pkt[0..20].as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes(chunk));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let ip_csum = !(sum as u16);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    // IPv4 UDP checksum 0 = optional/disabled per RFC 768.
    pkt[26..28].copy_from_slice(&0u16.to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    pkt
}

#[tokio::test]
async fn two_peers_sync_over_ts2021_derp_upgrade_to_disco_udp_and_pass_magic_dns_and_wg_traffic() {
    let derp = MockDerpServer::start().await;
    let control = MockControlServer::start(derp.derp_port, derp.stun_port).await;
    let tmp = tempfile::tempdir().unwrap();

    let node_a = TailscaleNode::new(
        make_node_config(
            "ts-alpha",
            "alpha",
            tmp.path().join("alpha.json"),
            control.url(),
            Some("tskey-auth-valid"),
            false,
            false,
        ),
        TailscaleDialers::direct(),
    )
    .unwrap();

    let node_b = TailscaleNode::new(
        make_node_config(
            "ts-beta",
            "beta",
            tmp.path().join("beta.json"),
            control.url(),
            Some("tskey-auth-valid"),
            true,
            true,
        ),
        TailscaleDialers::direct(),
    )
    .unwrap();

    // Attach inbound packet bridge on Peer B to echo UDP datagrams destined to :9999
    // and assert authenticated `peer_identity` ("alpha.tailnet.example").
    let mut b_bridge = node_b.attach_inbound().expect("attach inbound on beta");
    let (seen_peer_tx, mut seen_peer_rx) = mpsc::channel::<String>(4);
    let b_echo_task = tokio::spawn(async move {
        while let Some(in_pkt) = b_bridge.rx.recv().await {
            let raw = &in_pkt.packet;
            if raw.len() >= 28 && (raw[0] >> 4) == 4 && raw[9] == 17 {
                let ihl = ((raw[0] & 0x0F) as usize) * 4;
                if raw.len() < ihl + 8 {
                    continue;
                }
                let src_ip = Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]);
                let dst_ip = Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19]);
                let src_port = u16::from_be_bytes([raw[ihl], raw[ihl + 1]]);
                let dst_port = u16::from_be_bytes([raw[ihl + 2], raw[ihl + 3]]);
                if dst_port == 9999 {
                    let _ = seen_peer_tx.try_send(in_pkt.peer_identity.to_string());
                    let payload = &raw[ihl + 8..];
                    let mut echoed = b"echo:".to_vec();
                    echoed.extend_from_slice(payload);
                    let reply = build_ipv4_udp_reply(dst_ip, src_ip, dst_port, src_port, &echoed);
                    let _ = b_bridge.tx.send(Bytes::from(reply)).await;
                }
            }
        }
    });

    node_a.ensure_started().await.unwrap();
    node_b.ensure_started().await.unwrap();

    // Wait briefly for both peers to receive the 2-node MapResponse snapshot.
    let beta_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2));
    for _ in 0..50 {
        if node_a.route_handle().snapshot().matches_ip(beta_ip)
            && node_b
                .route_handle()
                .snapshot()
                .matches_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 1. Dynamic `TailnetRouteSnapshot` matches live peer IPs, advertised subnet, and MagicDNS,
    //    without capturing unrelated carrier CGNAT (`100.64.99.99`).
    let snap_a = node_a.route_handle().snapshot();
    assert!(snap_a.ready);
    assert!(snap_a.matches_ip(beta_ip));
    assert!(snap_a.matches_ip("192.168.88.42".parse().unwrap()));
    assert!(!snap_a.matches_ip("100.64.99.99".parse().unwrap()));
    assert!(snap_a.matches_domain("beta.tailnet.example"));
    assert!(snap_a.matches_domain("beta"));

    // 2. MagicDNS local wire query (FQDN, single-label search domain, ExtraRecords, and PTR).
    let mut dns_q = DnsMessage::new(0x4242, MessageType::Query, OpCode::Query);
    dns_q.add_query(DnsQuery::query(
        DnsName::from_ascii("beta.tailnet.example.").unwrap(),
        RecordType::A,
    ));
    let wire_resp = node_a.query_dns(&dns_q.to_bytes().unwrap()).await.unwrap();
    let parsed_dns = DnsMessage::from_bytes(&wire_resp).unwrap();
    assert_eq!(
        parsed_dns.answers[0].data,
        RData::A(Ipv4Addr::new(100, 64, 0, 2).into())
    );

    let extra_ips = node_a
        .resolve_host("svc.corp.example", false)
        .await
        .unwrap();
    assert_eq!(extra_ips, vec![beta_ip]);

    // 3. DISCO diagnostic ping succeeds and upgrades/verifies peer connectivity.
    let ping_res = node_a.ping("beta").await.unwrap();
    assert_eq!(ping_res.ip, Some(beta_ip));
    assert!(
        ping_res.path == "direct" || ping_res.path == "derp",
        "unexpected ping path: {}",
        ping_res.path
    );

    // 4. Runtime exit-node selection & clearing against Peer B (`advertise_exit_node: true`).
    let sum_with_exit = node_a.set_exit_node("beta").await.unwrap();
    assert!(
        sum_with_exit
            .exit_node
            .as_deref()
            .is_some_and(|s| s.contains("beta")),
        "expected active exit node beta, got {:?}",
        sum_with_exit.exit_node
    );
    let sum_cleared = node_a.set_exit_node("").await.unwrap();
    assert!(sum_cleared.exit_node.is_none());

    // 5. Real end-to-end encrypted WireGuard UDP flow through `TailscaleAdapter`
    //    including FakeIP destination override (`198.18.0.42` + `host: beta.tailnet.example`).
    let adapter_a = TailscaleAdapter::new(Arc::clone(&node_a));
    let meta = Metadata {
        network: Network::Udp,
        host: "beta.tailnet.example".into(),
        dst_ip: Some("198.18.0.42".parse().unwrap()),
        dst_port: 9999,
        dns_mode: DnsMode::FakeIp,
        ..Metadata::default()
    };
    let udp_conn = adapter_a.dial_udp(&meta).await.unwrap();
    let target_sa = SocketAddr::new(beta_ip, 9999);
    udp_conn
        .write_packet(b"hello-tailnet", &target_sa)
        .await
        .unwrap();

    let mut rx_buf = [0u8; 256];
    let (n, from_addr) =
        tokio::time::timeout(Duration::from_secs(10), udp_conn.read_packet(&mut rx_buf))
            .await
            .expect("timed out waiting for WG UDP echo")
            .unwrap();
    assert_eq!(&rx_buf[..n], b"echo:hello-tailnet");
    assert_eq!(from_addr, target_sa);

    let peer_id = tokio::time::timeout(Duration::from_secs(2), seen_peer_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(
        peer_id.contains("alpha"),
        "expected authenticated peer identity 'alpha...', got {peer_id}"
    );

    // 6. Unknown MagicDNS hostname inside the tailnet zone fails closed without
    //    leaking a lookup to an external HostResolver.
    struct CountingExternalResolver(std::sync::atomic::AtomicUsize);
    #[async_trait::async_trait]
    impl meow_common::HostResolver for CountingExternalResolver {
        async fn resolve(&self, _host: &str) -> io::Result<IpAddr> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)))
        }
    }
    let ext_calls = Arc::new(CountingExternalResolver(
        std::sync::atomic::AtomicUsize::new(0),
    ));
    let guarded_adapter = TailscaleAdapter::new(Arc::clone(&node_a))
        .with_resolver(Arc::clone(&ext_calls) as Arc<dyn meow_common::HostResolver>);
    let nx_meta = Metadata {
        network: Network::Udp,
        host: "missing-node.tailnet.example".into(),
        dst_port: 9999,
        dns_mode: DnsMode::FakeIp,
        ..Metadata::default()
    };
    assert!(
        guarded_adapter.dial_udp(&nx_meta).await.is_err(),
        "unknown tailnet MagicDNS host must fail closed"
    );
    assert_eq!(
        ext_calls.0.load(Ordering::Relaxed),
        0,
        "unknown tailnet MagicDNS host must never leak to external DNS"
    );

    // 7. Verify CAPABILITY_VERSION == 151, magic_dns_suffix ignores IP-literal
    //    `MapResponse.Domain`, and `PreferredDERP == 1` is reported via lite
    //    `OmitPeers: true` MapRequest.
    assert_eq!(
        node_a.summary().magic_dns_suffix.as_deref(),
        Some("tailnet.example")
    );
    {
        let vers = control.state.seen_versions.lock().clone();
        assert!(!vers.is_empty());
        assert!(
            vers.iter().all(|&v| v == 151),
            "expected all TS2021 requests to advertise CAPABILITY_VERSION=151, got {vers:?}"
        );
    }
    for _ in 0..40 {
        if control.state.seen_omit_peers_derp.lock().contains(&1) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        control.state.seen_omit_peers_derp.lock().contains(&1),
        "node must publish Hostinfo.NetInfo.PreferredDERP=1 via OmitPeers lite MapRequest"
    );

    // 8. Direct Quad100 (100.100.100.100:53) TCP & UDP DNS queries dialed through
    //    `TailscaleAdapter` answer locally in memory (including AAAA records).
    let mut aaaa_q = DnsMessage::new(0x7777, MessageType::Query, OpCode::Query);
    aaaa_q.add_query(DnsQuery::query(
        DnsName::from_ascii("beta.tailnet.example.").unwrap(),
        RecordType::AAAA,
    ));
    let aaaa_wire = aaaa_q.to_bytes().unwrap();

    let quad100_tcp_meta = Metadata {
        network: Network::Tcp,
        dst_ip: Some(IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100))),
        dst_port: 53,
        ..Metadata::default()
    };
    let mut tcp_dns_conn = adapter_a.dial_tcp(&quad100_tcp_meta).await.unwrap();
    let qlen = u16::try_from(aaaa_wire.len()).unwrap();
    tcp_dns_conn.write_all(&qlen.to_be_bytes()).await.unwrap();
    tcp_dns_conn.write_all(&aaaa_wire).await.unwrap();
    tcp_dns_conn.flush().await.unwrap();
    let mut rlen_hdr = [0u8; 2];
    tcp_dns_conn.read_exact(&mut rlen_hdr).await.unwrap();
    let mut rbody = vec![0u8; usize::from(u16::from_be_bytes(rlen_hdr))];
    tcp_dns_conn.read_exact(&mut rbody).await.unwrap();
    let parsed_tcp_aaaa = DnsMessage::from_bytes(&rbody).unwrap();
    assert_eq!(
        parsed_tcp_aaaa.answers[0].data,
        RData::AAAA(
            "fd7a:115c:a1e0::2"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .into()
        )
    );

    let quad100_sa: SocketAddr = "100.100.100.100:53".parse().unwrap();
    let quad100_udp_meta = Metadata {
        network: Network::Udp,
        dst_ip: Some(quad100_sa.ip()),
        dst_port: 53,
        ..Metadata::default()
    };
    let quad100_udp = adapter_a.dial_udp(&quad100_udp_meta).await.unwrap();
    quad100_udp
        .write_packet(&aaaa_wire, &quad100_sa)
        .await
        .unwrap();
    let mut q100_rx = [0u8; 512];
    let (qn, qfrom) = tokio::time::timeout(
        Duration::from_secs(2),
        quad100_udp.read_packet(&mut q100_rx),
    )
    .await
    .expect("Quad100 UDP DNS must answer without timeout")
    .unwrap();
    assert_eq!(qfrom, quad100_sa);
    let parsed_udp_aaaa = DnsMessage::from_bytes(&q100_rx[..qn]).unwrap();
    assert_eq!(parsed_udp_aaaa.answers.len(), 1);

    // 9. Server-side `nodes expire` (`KeyExpiry` in the past) immediately
    //    transitions the running node to `NeedsLogin`.
    control.expire_node_by_hostname("alpha");
    for _ in 0..60 {
        if node_a.summary().backend_state == "NeedsLogin" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        node_a.summary().backend_state,
        "NeedsLogin",
        "server-pushed past KeyExpiry must exit Running into NeedsLogin"
    );

    b_echo_task.abort();
    node_a.shutdown().await;
    node_b.shutdown().await;
}

#[tokio::test]
async fn interactive_auth_url_login_approval_and_logout_key_rotation_e2e() {
    let derp = MockDerpServer::start().await;
    let control = MockControlServer::start(derp.derp_port, derp.stun_port).await;
    let tmp = tempfile::tempdir().unwrap();
    let state_path = tmp.path().join("interactive-node.json");

    let node = TailscaleNode::new(
        make_node_config(
            "ts-interactive",
            "laptop",
            state_path.clone(),
            control.url(),
            None, // Interactive login (no auth-key)
            false,
            false,
        ),
        TailscaleDialers::direct(),
    )
    .unwrap();

    // 1. Trigger interactive login -> must enter `NeedsLogin` and surface `auth_url`.
    let login_resp = node.login().await.unwrap();
    assert_eq!(login_resp.state, "NeedsLogin");
    let auth_url = login_resp.auth_url.expect("auth_url must be returned");
    assert!(auth_url.contains("/a/approve-node"), "{auth_url}");

    // 2. Approve interactive login on the control server -> followup completes and
    //    the node transitions to `Running` with `100.64.0.1` assigned!
    control.approve_interactive_login();
    for _ in 0..60 {
        if node.summary().backend_state == "Running" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let summary = node.summary();
    assert_eq!(summary.backend_state, "Running");
    assert!(summary.tailnet_ips.contains(&"100.64.0.1".parse().unwrap()));
    assert!(state_path.exists(), "state-file must be persisted");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&state_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "state-file must enforce 0600 permissions");
    }

    let state_before = std::fs::read_to_string(&state_path).unwrap();

    // 3. Logout must rotate node private key on disk and leave `Running`.
    let logout_resp = node.logout().await.unwrap();
    assert_ne!(logout_resp.state, "Running");
    let state_after = std::fs::read_to_string(&state_path).unwrap();
    assert_ne!(
        state_before, state_after,
        "logout must rotate persisted node_private_key"
    );

    node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn burst_32_mib_single_stream_tcp_upload_over_direct_udp_completes_without_stall() {
    use meow_wgstack::ChannelDevice;
    use sha2::{Digest as _, Sha256};
    use smoltcp::iface::{Config as IfaceConfig, Interface, SocketSet};
    use smoltcp::socket::tcp::{self, Socket as SmolTcpSocket};
    use smoltcp::time::Instant as SmolInstant;
    use smoltcp::wire::{HardwareAddress, IpCidr, IpListenEndpoint};

    const TOTAL_UPLOAD_BYTES: usize = 32 * 1024 * 1024;
    const CHUNK_SIZE: usize = 64 * 1024;

    let derp = MockDerpServer::start().await;
    let control = MockControlServer::start(derp.derp_port, derp.stun_port).await;
    let tmp = tempfile::tempdir().unwrap();

    let node_a = TailscaleNode::new(
        make_node_config(
            "ts-up-sender",
            "sender",
            tmp.path().join("sender.json"),
            control.url(),
            Some("tskey-auth-valid"),
            false,
            false,
        ),
        TailscaleDialers::direct(),
    )
    .unwrap();

    let node_b = TailscaleNode::new(
        make_node_config(
            "ts-up-receiver",
            "receiver",
            tmp.path().join("receiver.json"),
            control.url(),
            Some("tskey-auth-valid"),
            true,
            false,
        ),
        TailscaleDialers::direct(),
    )
    .unwrap();

    let mut b_bridge = node_b.attach_inbound().expect("attach inbound on receiver");

    node_a.ensure_started().await.unwrap();
    node_b.ensure_started().await.unwrap();

    let receiver_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2));
    for _ in 0..60 {
        if node_a.route_handle().snapshot().matches_ip(receiver_ip)
            && node_b
                .route_handle()
                .snapshot()
                .matches_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Upgrade Peer A <-> Peer B to direct DISCO UDP so the 32 MiB burst hits
    // the exact `BridgedEndpoint` underlay UDP path.
    for _ in 0..5 {
        if let Ok(p) = node_a.ping("receiver").await {
            if p.path == "direct" {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Spawn an in-stack smoltcp TCP sink on Peer B (`100.64.0.2:9100`) that
    // absorbs all 32 MiB, hashes every byte with SHA-256, and replies with
    // `[len_be_u64 (8B) || sha256 (32B)]`.
    let b_sink_task = tokio::spawn(async move {
        let mut dev = ChannelDevice::new(1280);
        let mut cfg = IfaceConfig::new(HardwareAddress::Ip);
        cfg.random_seed = 0x9100_beef;
        let mut iface = Interface::new(cfg, &mut dev, SmolInstant::now());
        let b_v4 = smoltcp::wire::Ipv4Address::new(100, 64, 0, 2);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(b_v4.into(), 32));
        });
        iface.routes_mut().add_default_ipv4_route(b_v4).unwrap();

        let mut sockets = SocketSet::new(vec![]);
        let mut srv_sock = SmolTcpSocket::new(
            tcp::SocketBuffer::new(vec![0u8; 512 * 1024]),
            tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
        );
        srv_sock.set_nagle_enabled(false);
        srv_sock.set_ack_delay(None);
        srv_sock
            .listen(IpListenEndpoint {
                addr: None,
                port: 9100,
            })
            .unwrap();
        let srv_h = sockets.add(srv_sock);

        let mut hasher = Sha256::new();
        let mut received_total = 0usize;
        let mut reply_buf = Vec::new();
        let mut reply_off = 0usize;
        let mut close_queued = false;

        loop {
            while let Ok(in_pkt) = b_bridge.rx.try_recv() {
                dev.push_rx(in_pkt.packet);
            }
            for _ in 0..64 {
                dev.fill_rx_queue();
                if matches!(
                    iface.poll(SmolInstant::now(), &mut dev, &mut sockets),
                    smoltcp::iface::PollResult::None
                ) && dev.rx_hold.is_empty()
                {
                    break;
                }
            }

            {
                let sock = sockets.get_mut::<SmolTcpSocket>(srv_h);
                while sock.can_recv() {
                    let _ = sock.recv(|data| {
                        let n = data.len();
                        hasher.update(&*data);
                        received_total += n;
                        (n, ())
                    });
                }
                if reply_buf.is_empty()
                    && received_total > 0
                    && !sock.may_recv()
                    && !sock.can_recv()
                {
                    let digest: [u8; 32] = hasher.finalize_reset().into();
                    reply_buf.extend_from_slice(&(received_total as u64).to_be_bytes());
                    reply_buf.extend_from_slice(&digest);
                }
                if !reply_buf.is_empty() && reply_off < reply_buf.len() && sock.can_send() {
                    if let Ok(n) = sock.send_slice(&reply_buf[reply_off..]) {
                        reply_off += n;
                    }
                }
                if !reply_buf.is_empty() && reply_off == reply_buf.len() && !close_queued {
                    sock.close();
                    close_queued = true;
                }
            }

            for _ in 0..16 {
                if matches!(
                    iface.poll(SmolInstant::now(), &mut dev, &mut sockets),
                    smoltcp::iface::PollResult::None
                ) {
                    break;
                }
            }

            while let Some(tx_pkt) = dev.tx_queue.pop_front() {
                if b_bridge.tx.send(Bytes::from(tx_pkt)).await.is_err() {
                    return;
                }
            }

            if close_queued
                && matches!(
                    sockets.get::<SmolTcpSocket>(srv_h).state(),
                    tcp::State::Closed | tcp::State::TimeWait
                )
            {
                return;
            }

            let poll_delay = iface
                .poll_delay(SmolInstant::now(), &sockets)
                .map_or(Duration::from_millis(10), Duration::from)
                .min(Duration::from_millis(10));

            tokio::select! {
                biased;
                maybe_pkt = b_bridge.rx.recv() => {
                    let Some(in_pkt) = maybe_pkt else { return; };
                    dev.push_rx(in_pkt.packet);
                }
                () = tokio::time::sleep(poll_delay) => {}
            }
        }
    });

    // Deterministic patterned 64 KiB chunk so any dropped/reordered byte fails SHA-256.
    let mut chunk = vec![0u8; CHUNK_SIZE];
    for (i, b) in chunk.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(131)).wrapping_add(17) & 0xFF) as u8;
    }

    let adapter_a = TailscaleAdapter::new(Arc::clone(&node_a));
    let meta = Metadata {
        network: Network::Tcp,
        host: "receiver.tailnet.example".into(),
        dst_ip: Some(receiver_ip),
        dst_port: 9100,
        ..Metadata::default()
    };

    let (got_len, got_sha, want_sha) = tokio::time::timeout(Duration::from_secs(20), async {
        let mut conn = adapter_a.dial_tcp(&meta).await.unwrap();
        let mut want_hasher = Sha256::new();
        let mut remaining = TOTAL_UPLOAD_BYTES;
        while remaining > 0 {
            let n = remaining.min(chunk.len());
            conn.write_all(&chunk[..n]).await.unwrap();
            want_hasher.update(&chunk[..n]);
            remaining -= n;
        }
        conn.shutdown().await.unwrap();

        let mut ack = [0u8; 40];
        conn.read_exact(&mut ack).await.unwrap();
        let len = u64::from_be_bytes(ack[0..8].try_into().unwrap()) as usize;
        let mut sha = [0u8; 32];
        sha.copy_from_slice(&ack[8..40]);
        let want: [u8; 32] = want_hasher.finalize().into();
        (len, sha, want)
    })
    .await
    .expect("32 MiB burst TCP upload must not stall or hit RTO deadlock");

    assert_eq!(got_len, TOTAL_UPLOAD_BYTES);
    assert_eq!(
        got_sha, want_sha,
        "32 MiB burst TCP upload SHA-256 mismatch"
    );

    let _ = tokio::time::timeout(Duration::from_secs(2), b_sink_task).await;
    node_a.shutdown().await;
    node_b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn single_stream_64_mib_phase2_split_upload_and_download_over_direct_udp() {
    use bytes::BytesMut;
    use meow_wgstack::{ChannelDevice, TcpTxPacer, TcpTxPacerConfig};
    use sha2::{Digest as _, Sha256};
    use smoltcp::iface::{Config as IfaceConfig, Interface, SocketSet};
    use smoltcp::socket::tcp::{self, Socket as SmolTcpSocket};
    use smoltcp::time::Instant as SmolInstant;
    use smoltcp::wire::{HardwareAddress, IpCidr, IpListenEndpoint};
    use std::pin::Pin;
    use std::time::Instant;

    const STREAM_BYTES: usize = if cfg!(debug_assertions) {
        4 * 1024 * 1024
    } else {
        64 * 1024 * 1024
    };
    const SLAB_SIZE: usize = 64 * 1024;

    let derp = MockDerpServer::start().await;
    let control = MockControlServer::start(derp.derp_port, derp.stun_port).await;
    let tmp = tempfile::tempdir().unwrap();

    let node_a = TailscaleNode::new(
        make_node_config(
            "ts-bench-a",
            "bench-a",
            tmp.path().join("bench-a.json"),
            control.url(),
            Some("tskey-auth-valid"),
            false,
            false,
        ),
        TailscaleDialers::direct(),
    )
    .unwrap();

    let node_b = TailscaleNode::new(
        make_node_config(
            "ts-bench-b",
            "bench-b",
            tmp.path().join("bench-b.json"),
            control.url(),
            Some("tskey-auth-valid"),
            true,
            false,
        ),
        TailscaleDialers::direct(),
    )
    .unwrap();

    let mut b_bridge = node_b.attach_inbound().expect("attach inbound on bench-b");
    node_a.ensure_started().await.unwrap();
    node_b.ensure_started().await.unwrap();

    let peer_b_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2));
    for _ in 0..60 {
        if node_a.route_handle().snapshot().matches_ip(peer_b_ip)
            && node_b
                .route_handle()
                .snapshot()
                .matches_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    for _ in 0..10 {
        if let Ok(p) = node_a.ping("bench-b").await {
            if p.path == "direct" {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    let mut template = vec![0u8; SLAB_SIZE];
    for (i, b) in template.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(197)).wrapping_add(43) & 0xff) as u8;
    }
    let dl_template = Arc::new(template.clone());
    let dl_for_peer = Arc::clone(&dl_template);

    let b_peer_task = tokio::spawn(async move {
        let mut dev = ChannelDevice::new(1280);
        let mut cfg = IfaceConfig::new(HardwareAddress::Ip);
        cfg.random_seed = 0x9200_cafe;
        let mut iface = Interface::new(cfg, &mut dev, SmolInstant::now());
        let b_v4 = smoltcp::wire::Ipv4Address::new(100, 64, 0, 2);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(b_v4.into(), 32));
        });
        iface.routes_mut().add_default_ipv4_route(b_v4).unwrap();

        let mut sockets = SocketSet::new(vec![]);
        let mut srv_sock = SmolTcpSocket::new(
            tcp::SocketBuffer::new(vec![0u8; 2 * 1024 * 1024]),
            tcp::SocketBuffer::new(vec![0u8; 1024 * 1024]),
        );
        srv_sock.set_nagle_enabled(false);
        srv_sock.set_ack_delay(Some(smoltcp::time::Duration::from_millis(1)));
        srv_sock
            .listen(IpListenEndpoint {
                addr: None,
                port: 9200,
            })
            .unwrap();
        let srv_h = sockets.add(srv_sock);
        let mut pacer = TcpTxPacer::new(
            TcpTxPacerConfig::tailscale_direct(1024 * 1024),
            Instant::now(),
        );

        let mut up_hasher = Sha256::new();
        let mut up_received = 0usize;
        let mut header = Vec::new();
        let mut header_off = 0usize;
        let mut dl_sent = 0usize;
        let mut close_queued = false;

        loop {
            for _ in 0..1024 {
                match b_bridge.rx.try_recv() {
                    Ok(in_pkt) => dev.push_rx(in_pkt.packet),
                    Err(_) => break,
                }
            }
            for _ in 0..64 {
                dev.fill_rx_queue();
                if matches!(
                    iface.poll(SmolInstant::now(), &mut dev, &mut sockets),
                    smoltcp::iface::PollResult::None
                ) && dev.rx_hold.is_empty()
                {
                    break;
                }
            }

            let mut drained_rx = false;
            let mut injected = 0usize;
            {
                let sock = sockets.get_mut::<SmolTcpSocket>(srv_h);
                while sock.can_recv() {
                    let _ = sock.recv(|data| {
                        let n = data.len();
                        if n > 0 {
                            drained_rx = true;
                        }
                        up_hasher.update(&*data);
                        up_received += n;
                        (n, ())
                    });
                }
                if header.is_empty() && up_received > 0 && !sock.may_recv() && !sock.can_recv() {
                    let digest: [u8; 32] = up_hasher.finalize_reset().into();
                    header.extend_from_slice(&digest);
                }
                let now = Instant::now();
                let mut budget = pacer.begin_pass(sock.send_queue(), now);
                if !header.is_empty() && header_off < header.len() && sock.can_send() && budget > 0
                {
                    let cap = (header.len() - header_off).min(budget);
                    if let Ok(n) = sock.send_slice(&header[header_off..header_off + cap]) {
                        header_off += n;
                        budget -= n;
                        injected += n;
                    }
                }
                while !header.is_empty()
                    && header_off == header.len()
                    && dl_sent < STREAM_BYTES
                    && sock.can_send()
                    && budget > 0
                {
                    let off = dl_sent % SLAB_SIZE;
                    let avail = (SLAB_SIZE - off).min(STREAM_BYTES - dl_sent).min(budget);
                    match sock.send_slice(&dl_for_peer[off..off + avail]) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            dl_sent += n;
                            budget -= n;
                            injected += n;
                        }
                    }
                }
                pacer.finish_pass(sock.send_queue(), injected, now);
                if !header.is_empty()
                    && header_off == header.len()
                    && dl_sent == STREAM_BYTES
                    && !close_queued
                {
                    sock.close();
                    close_queued = true;
                }
            }

            if drained_rx || injected > 0 || close_queued {
                for _ in 0..32 {
                    if matches!(
                        iface.poll(SmolInstant::now(), &mut dev, &mut sockets),
                        smoltcp::iface::PollResult::None
                    ) {
                        break;
                    }
                }
            }

            while let Some(tx_pkt) = dev.tx_queue.pop_front() {
                if b_bridge.tx.send(Bytes::from(tx_pkt)).await.is_err() {
                    return;
                }
            }

            let pace_delay = {
                let sock = sockets.get::<SmolTcpSocket>(srv_h);
                if !header.is_empty() && dl_sent < STREAM_BYTES && sock.can_send() {
                    pacer.next_inject_delay(sock.send_queue(), Instant::now())
                } else {
                    None
                }
            };
            if close_queued
                && matches!(
                    sockets.get::<SmolTcpSocket>(srv_h).state(),
                    tcp::State::Closed | tcp::State::TimeWait
                )
            {
                return;
            }
            if pace_delay == Some(Duration::ZERO) || !b_bridge.rx.is_empty() {
                tokio::task::yield_now().await;
                continue;
            }

            let mut poll_delay = iface
                .poll_delay(SmolInstant::now(), &sockets)
                .map_or(Duration::from_millis(5), Duration::from)
                .min(Duration::from_millis(5));
            if let Some(pd) = pace_delay {
                poll_delay = poll_delay.min(pd);
            }
            tokio::select! {
                biased;
                maybe_pkt = b_bridge.rx.recv() => {
                    let Some(in_pkt) = maybe_pkt else { return; };
                    dev.push_rx(in_pkt.packet);
                }
                () = tokio::time::sleep(poll_delay) => {}
            }
        }
    });

    let adapter_a = TailscaleAdapter::new(Arc::clone(&node_a));
    let meta = Metadata {
        network: Network::Tcp,
        host: "bench-b.tailnet.example".into(),
        dst_ip: Some(peer_b_ip),
        dst_port: 9200,
        ..Metadata::default()
    };

    let conn = adapter_a.dial_tcp(&meta).await.unwrap();
    assert!(
        conn.can_split(),
        "Tailscale WgStream must support Phase-2 split"
    );
    let (mut rd, mut wr) = conn.into_split().expect("WgStream into_split");

    // Pre-compute expected SHA-256 digest ahead of timing so the upload loop
    // drives `WgWriteHalf` at unthrottled Phase-2 relay speed with zero
    // artificial per-chunk hashing pause.
    let want_up_digest: [u8; 32] = {
        let mut h = Sha256::new();
        let mut rem = STREAM_BYTES;
        while rem > 0 {
            let n = rem.min(SLAB_SIZE);
            h.update(&template[..n]);
            rem -= n;
        }
        h.finalize().into()
    };
    let want_dl_digest = want_up_digest;

    let t_up = Instant::now();
    let mut rem_up = STREAM_BYTES;
    while rem_up > 0 {
        let n = rem_up.min(SLAB_SIZE);
        let mut slot = Some(BytesMut::from(&template[..n]));
        let wb = wr.write_bytes().expect("WgWriteHalf exposes WriteBytes");
        std::future::poll_fn(|cx| Pin::new(&mut *wb).poll_write_bytes(cx, &mut slot))
            .await
            .unwrap();
        rem_up -= n;
    }
    wr.shutdown().await.unwrap();
    drop(wr);

    let mut peer_up_digest = [0u8; 32];
    rd.read_exact(&mut peer_up_digest).await.unwrap();
    let up_elapsed = t_up.elapsed();
    assert_eq!(peer_up_digest, want_up_digest, "upload SHA-256 mismatch");

    let t_dl = Instant::now();
    let mut got_dl_sha = Sha256::new();
    let mut dl_total = 0usize;
    let mut rbuf = vec![0u8; SLAB_SIZE];
    loop {
        let n = rd.read(&mut rbuf).await.unwrap();
        if n == 0 {
            break;
        }
        got_dl_sha.update(&rbuf[..n]);
        dl_total += n;
    }
    let dl_elapsed = t_dl.elapsed();
    assert_eq!(dl_total, STREAM_BYTES);

    let got_dl_digest: [u8; 32] = got_dl_sha.finalize().into();
    assert_eq!(got_dl_digest, want_dl_digest, "download SHA-256 mismatch");

    let up_mbps = (STREAM_BYTES as f64 * 8.0) / (up_elapsed.as_secs_f64() * 1_000_000.0);
    let dl_mbps = (STREAM_BYTES as f64 * 8.0) / (dl_elapsed.as_secs_f64() * 1_000_000.0);
    #[cfg(unix)]
    let rss_mib = {
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
        #[cfg(target_os = "macos")]
        {
            usage.ru_maxrss as f64 / (1024.0 * 1024.0)
        }
        #[cfg(not(target_os = "macos"))]
        {
            usage.ru_maxrss as f64 / 1024.0
        }
    };
    #[cfg(not(unix))]
    let rss_mib = 0.0f64;

    eprintln!(
        "[tailscale-bench] stream_mib={} upload_mbps={up_mbps:.1} download_mbps={dl_mbps:.1} two_node_rss_mib={rss_mib:.2}",
        STREAM_BYTES / (1024 * 1024)
    );

    let _ = tokio::time::timeout(Duration::from_secs(2), b_peer_task).await;
    node_a.shutdown().await;
    node_b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stock_208_kib_rmem_max_bottleneck_upload_to_2_mib_smoltcp_peer_has_zero_rto_stalls() {
    use bytes::BytesMut;
    use meow_wgstack::ChannelDevice;
    use sha2::{Digest as _, Sha256};
    use smoltcp::iface::{Config as IfaceConfig, Interface, SocketSet};
    use smoltcp::socket::tcp::{self, Socket as SmolTcpSocket};
    use smoltcp::time::Instant as SmolInstant;
    use smoltcp::wire::{HardwareAddress, IpCidr, IpListenEndpoint};
    use std::collections::VecDeque;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};
    use std::time::Instant;

    const STOCK_LINUX_RMEM_MAX: usize = 212_992;
    const UPLOAD_BYTES: usize = if cfg!(debug_assertions) {
        4 * 1024 * 1024
    } else {
        16 * 1024 * 1024
    };
    const SLAB_SIZE: usize = 64 * 1024;

    let derp = MockDerpServer::start().await;
    // Drop DERP packet relays (`CallMeMaybe` / fallback frames) so 100% of
    // DISCO handshakes and WireGuard packets MUST traverse the 208 KiB UDP
    // bottleneck relay below with zero out-of-band endpoint leakage.
    derp.drop_relays.store(true, Ordering::Relaxed);
    let control = MockControlServer::start(derp.derp_port, derp.stun_port).await;
    let tmp = tempfile::tempdir().unwrap();

    // Pre-bind the 212,992 B (208 KiB stock Linux rmem_max) byte-policed UDP
    // bottleneck relay and install endpoint overrides BEFORE starting the nodes
    // so neither node ever sees the other's raw loopback UDP port.
    let sock_facing_a = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let sock_facing_b = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd as _;
        let rcv: libc::c_int = STOCK_LINUX_RMEM_MAX as libc::c_int;
        unsafe {
            let _ = libc::setsockopt(
                sock_facing_a.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&raw const rcv).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    let proxy_a_addr = sock_facing_a.local_addr().unwrap();
    let proxy_b_addr = sock_facing_b.local_addr().unwrap();
    control.override_endpoints_by_hostname("rmem-a", vec![proxy_b_addr]);
    control.override_endpoints_by_hostname("rmem-b", vec![proxy_a_addr]);

    let node_a = TailscaleNode::new(
        make_node_config(
            "ts-rmem-a",
            "rmem-a",
            tmp.path().join("rmem-a.json"),
            control.url(),
            Some("tskey-auth-valid"),
            false,
            false,
        ),
        TailscaleDialers::direct(),
    )
    .unwrap();

    let node_b = TailscaleNode::new(
        make_node_config(
            "ts-rmem-b",
            "rmem-b",
            tmp.path().join("rmem-b.json"),
            control.url(),
            Some("tskey-auth-valid"),
            true,
            false,
        ),
        TailscaleDialers::direct(),
    )
    .unwrap();

    let mut b_bridge = node_b.attach_inbound().expect("attach inbound on rmem-b");
    node_a.ensure_started().await.unwrap();
    node_b.ensure_started().await.unwrap();

    let peer_b_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2));
    let mut real_a_v4: Option<SocketAddr> = None;
    let mut real_b_v4: Option<SocketAddr> = None;
    for _ in 0..80 {
        real_a_v4 = control
            .real_endpoints_by_hostname("rmem-a")
            .into_iter()
            .find(SocketAddr::is_ipv4);
        real_b_v4 = control
            .real_endpoints_by_hostname("rmem-b")
            .into_iter()
            .find(SocketAddr::is_ipv4);
        if real_a_v4.is_some()
            && real_b_v4.is_some()
            && node_a.route_handle().snapshot().matches_ip(peer_b_ip)
            && node_b
                .route_handle()
                .snapshot()
                .matches_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let real_a_addr = real_a_v4.expect("rmem-a real IPv4 endpoint");
    let real_b_addr = real_b_v4.expect("rmem-b real IPv4 endpoint");

    let stop_proxy = Arc::new(AtomicBool::new(false));
    let last_a_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(Some(real_a_addr)));
    let forwarded_a_to_b = Arc::new(AtomicU64::new(0));
    let dropped_at_208k = Arc::new(AtomicU64::new(0));
    let peak_queued_bytes = Arc::new(AtomicUsize::new(0));
    struct BottleneckQueue {
        pkts: VecDeque<Vec<u8>>,
        bytes: usize,
        closed: bool,
    }
    let queue_pair = Arc::new((
        std::sync::Mutex::new(BottleneckQueue {
            pkts: VecDeque::with_capacity(256),
            bytes: 0,
            closed: false,
        }),
        std::sync::Condvar::new(),
    ));

    let sock_a_rx = sock_facing_a.try_clone().unwrap();
    let sock_b_tx = sock_facing_b.try_clone().unwrap();
    let t_a_rx = {
        let stop = Arc::clone(&stop_proxy);
        let last_a = Arc::clone(&last_a_addr);
        let fwd = Arc::clone(&forwarded_a_to_b);
        let drops = Arc::clone(&dropped_at_208k);
        let peak = Arc::clone(&peak_queued_bytes);
        let qp = Arc::clone(&queue_pair);
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !stop.load(Ordering::Relaxed) {
                let Ok((n, src)) = sock_a_rx.recv_from(&mut buf) else {
                    break;
                };
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                *last_a.lock() = Some(src);
                fwd.fetch_add(1, Ordering::Relaxed);
                let (lock, cvar) = &*qp;
                let mut g = lock.lock().unwrap();
                if g.bytes + n > STOCK_LINUX_RMEM_MAX {
                    drops.fetch_add(1, Ordering::Relaxed);
                } else {
                    g.bytes += n;
                    peak.fetch_max(g.bytes, Ordering::Relaxed);
                    g.pkts.push_back(buf[..n].to_vec());
                    cvar.notify_one();
                }
            }
            let (lock, cvar) = &*qp;
            lock.lock().unwrap().closed = true;
            cvar.notify_all();
        })
    };
    let t_b_tx = {
        let qp = Arc::clone(&queue_pair);
        std::thread::spawn(move || {
            let (lock, cvar) = &*qp;
            let mut drain_batch = VecDeque::with_capacity(256);
            loop {
                {
                    let mut g = lock.lock().unwrap();
                    while g.pkts.is_empty() && !g.closed {
                        g = cvar.wait(g).unwrap();
                    }
                    if g.pkts.is_empty() {
                        break;
                    }
                    std::mem::swap(&mut drain_batch, &mut g.pkts);
                    g.bytes = 0;
                }
                while let Some(pkt) = drain_batch.pop_front() {
                    let _ = sock_b_tx.send_to(&pkt, real_b_addr);
                }
            }
        })
    };
    let t_b_rx = {
        let stop = Arc::clone(&stop_proxy);
        let last_a = Arc::clone(&last_a_addr);
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !stop.load(Ordering::Relaxed) {
                let Ok((n, _)) = sock_facing_b.recv_from(&mut buf) else {
                    break;
                };
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                if let Some(dst_a) = *last_a.lock() {
                    let _ = sock_facing_a.send_to(&buf[..n], dst_a);
                }
            }
        })
    };

    control.override_endpoints_by_hostname("rmem-a", vec![proxy_b_addr]);
    control.override_endpoints_by_hostname("rmem-b", vec![proxy_a_addr]);
    for _ in 0..20 {
        if let Ok(p) = node_a.ping("rmem-b").await {
            if p.path == "direct" && forwarded_a_to_b.load(Ordering::Relaxed) > 0 {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        forwarded_a_to_b.load(Ordering::Relaxed) > 0,
        "DISCO direct upgrade must route through the 208 KiB bottleneck relay"
    );

    let b_sink_task = tokio::spawn(async move {
        let mut dev = ChannelDevice::new(1280);
        let mut cfg = IfaceConfig::new(HardwareAddress::Ip);
        cfg.random_seed = 0x9300_feed;
        let mut iface = Interface::new(cfg, &mut dev, SmolInstant::now());
        let b_v4 = smoltcp::wire::Ipv4Address::new(100, 64, 0, 2);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(b_v4.into(), 32));
        });
        iface.routes_mut().add_default_ipv4_route(b_v4).unwrap();

        // Full 2 MiB advertised RX window + 1 ms delayed ACK matching TailscaleListener!
        let mut sockets = SocketSet::new(vec![]);
        let mut srv_sock = SmolTcpSocket::new(
            tcp::SocketBuffer::new(vec![0u8; 2 * 1024 * 1024]),
            tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
        );
        srv_sock.set_nagle_enabled(false);
        srv_sock.set_ack_delay(Some(smoltcp::time::Duration::from_millis(1)));
        srv_sock
            .listen(IpListenEndpoint {
                addr: None,
                port: 9300,
            })
            .unwrap();
        let srv_h = sockets.add(srv_sock);

        let mut hasher = Sha256::new();
        let mut received_total = 0usize;
        let mut reply_digest = Vec::new();
        let mut reply_off = 0usize;
        let mut close_queued = false;

        loop {
            for round in 0..4 {
                let mut drained = 0usize;
                for _ in 0..256 {
                    match b_bridge.rx.try_recv() {
                        Ok(in_pkt) => {
                            drained += 1;
                            dev.push_rx(in_pkt.packet);
                        }
                        Err(_) => break,
                    }
                }
                if drained < 256 {
                    break;
                }
                if round < 3 {
                    for _ in 0..16 {
                        dev.fill_rx_queue();
                        if matches!(
                            iface.poll(SmolInstant::now(), &mut dev, &mut sockets),
                            smoltcp::iface::PollResult::None
                        ) && dev.rx_hold.is_empty()
                        {
                            break;
                        }
                    }
                    while let Some(tx_pkt) = dev.tx_queue.pop_front() {
                        if b_bridge.tx.send(Bytes::from(tx_pkt)).await.is_err() {
                            return;
                        }
                    }
                }
            }

            for _ in 0..64 {
                dev.fill_rx_queue();
                if matches!(
                    iface.poll(SmolInstant::now(), &mut dev, &mut sockets),
                    smoltcp::iface::PollResult::None
                ) && dev.rx_hold.is_empty()
                {
                    break;
                }
            }

            let mut dirty = false;
            {
                let sock = sockets.get_mut::<SmolTcpSocket>(srv_h);
                while sock.can_recv() {
                    let _ = sock.recv(|data| {
                        let n = data.len();
                        if n > 0 {
                            dirty = true;
                        }
                        hasher.update(&*data);
                        received_total += n;
                        (n, ())
                    });
                }
                if reply_digest.is_empty()
                    && received_total > 0
                    && !sock.may_recv()
                    && !sock.can_recv()
                {
                    let digest: [u8; 32] = hasher.finalize_reset().into();
                    reply_digest.extend_from_slice(&digest);
                }
                if !reply_digest.is_empty() && reply_off < reply_digest.len() && sock.can_send() {
                    if let Ok(n) = sock.send_slice(&reply_digest[reply_off..]) {
                        reply_off += n;
                        dirty = true;
                    }
                }
                if !reply_digest.is_empty() && reply_off == reply_digest.len() && !close_queued {
                    sock.close();
                    close_queued = true;
                    dirty = true;
                }
            }

            if dirty {
                for _ in 0..16 {
                    if matches!(
                        iface.poll(SmolInstant::now(), &mut dev, &mut sockets),
                        smoltcp::iface::PollResult::None
                    ) {
                        break;
                    }
                }
            }

            while let Some(tx_pkt) = dev.tx_queue.pop_front() {
                if b_bridge.tx.send(Bytes::from(tx_pkt)).await.is_err() {
                    return;
                }
            }

            if close_queued
                && matches!(
                    sockets.get::<SmolTcpSocket>(srv_h).state(),
                    tcp::State::Closed | tcp::State::TimeWait
                )
            {
                return;
            }

            if !b_bridge.rx.is_empty() {
                tokio::task::yield_now().await;
                continue;
            }
            let poll_delay = iface
                .poll_delay(SmolInstant::now(), &sockets)
                .map_or(Duration::from_millis(5), Duration::from)
                .min(Duration::from_millis(5));
            tokio::select! {
                biased;
                maybe_pkt = b_bridge.rx.recv() => {
                    let Some(in_pkt) = maybe_pkt else { return; };
                    dev.push_rx(in_pkt.packet);
                }
                () = tokio::time::sleep(poll_delay) => {}
            }
        }
    });

    let mut template = vec![0u8; SLAB_SIZE];
    for (i, b) in template.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(173)).wrapping_add(29) & 0xff) as u8;
    }
    let want_digest: [u8; 32] = {
        let mut h = Sha256::new();
        let mut rem = UPLOAD_BYTES;
        while rem > 0 {
            let n = rem.min(SLAB_SIZE);
            h.update(&template[..n]);
            rem -= n;
        }
        h.finalize().into()
    };

    let adapter_a = TailscaleAdapter::new(Arc::clone(&node_a));
    let meta = Metadata {
        network: Network::Tcp,
        host: "rmem-b.tailnet.example".into(),
        dst_ip: Some(peer_b_ip),
        dst_port: 9300,
        ..Metadata::default()
    };

    let t_start = Instant::now();
    let got_digest = tokio::time::timeout(Duration::from_secs(6), async {
        let conn = adapter_a.dial_tcp(&meta).await.unwrap();
        let (mut rd, mut wr) = conn.into_split().expect("WgStream into_split");
        let mut rem = UPLOAD_BYTES;
        while rem > 0 {
            let n = rem.min(SLAB_SIZE);
            let mut slot = Some(BytesMut::from(&template[..n]));
            let wb = wr.write_bytes().expect("WgWriteHalf WriteBytes");
            std::future::poll_fn(|cx| Pin::new(&mut *wb).poll_write_bytes(cx, &mut slot))
                .await
                .unwrap();
            rem -= n;
        }
        wr.shutdown().await.unwrap();
        drop(wr);
        let mut d = [0u8; 32];
        rd.read_exact(&mut d).await.unwrap();
        d
    })
    .await
    .expect("208 KiB rmem_max upload to 2 MiB-window smoltcp peer must not hit RTO collapse");
    let elapsed = t_start.elapsed();

    assert_eq!(
        got_digest, want_digest,
        "208 KiB bottleneck upload SHA-256 mismatch"
    );
    let total_pkts = forwarded_a_to_b.load(Ordering::Relaxed);
    let drops = dropped_at_208k.load(Ordering::Relaxed);
    let peak_q = peak_queued_bytes.load(Ordering::Relaxed);
    eprintln!(
        "[tailscale-208k-gate] mib={} elapsed_ms={} pkts={total_pkts} peak_queue_bytes={peak_q} drops={drops}",
        UPLOAD_BYTES / (1024 * 1024),
        elapsed.as_millis()
    );
    assert!(
        total_pkts > 2000,
        "expected >2000 packets over direct UDP, got {total_pkts}"
    );
    assert_eq!(
        drops, 0,
        "TcpTxPacer overflowed 208 KiB bottleneck ({drops} drops, peak {peak_q} B)"
    );

    stop_proxy.store(true, Ordering::Relaxed);
    if let Ok(waker) = std::net::UdpSocket::bind("127.0.0.1:0") {
        let _ = waker.send_to(&[0], proxy_a_addr);
        let _ = waker.send_to(&[0], proxy_b_addr);
    }
    let _ = t_a_rx.join();
    let _ = t_b_tx.join();
    let _ = t_b_rx.join();
    let _ = tokio::time::timeout(Duration::from_secs(2), b_sink_task).await;
    node_a.shutdown().await;
    node_b.shutdown().await;
}
