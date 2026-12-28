//! Full-stack two-node (`meow1 <-> meow2`) Tailscale outbound-to-inbound
//! (`TailscaleAdapter` + `TailscaleNode` <-> `TailscaleNode` +
//! `TailscaleListener` + `Tunnel` + `DirectAdapter` -> real `TcpListener`)
//! end-to-end throughput and stock-208 KiB UDP bottleneck regression tests.

#![cfg(feature = "listener-tailscale")]

mod common;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use bytes::Bytes;
use ipnet::IpNet;
use meow_common::{
    ConnType, Metadata, Network, NodeDialerOpts, Proxy, ProxyAdapter as _, TailscaleControlHandle,
};
use meow_listener::{TailscaleListener, TailscaleListenerGuard, TailscaleListenerSpec};
use meow_proxy::tailscale::control::{HANDSHAKE_HEADER_NAME, UPGRADE_HEADER_VALUE};
use meow_proxy::tailscale::crypto::controlbase::{self, ControlBaseStream, INITIATION_LEN};
use meow_proxy::tailscale::crypto::nacl_box::PrecomputedBox;
use meow_proxy::tailscale::derp::{
    DERP_MAGIC, FRAME_CLIENT_INFO, FRAME_PING, FRAME_PONG, FRAME_RECV_PACKET, FRAME_SEND_PACKET,
    FRAME_SERVER_KEY,
};
use meow_proxy::tailscale::types::{
    format_prefixed_key, parse_prefixed_key, DerpMapWire, DerpNodeWire, DerpRegionWire,
    DnsConfigWire, FilterRuleWire, MapRequestWire, MapResponseWire, NetPortRangeWire,
    NodeHostinfoView, NodeWire, PortRangeWire, PublicKeyResponse, RegisterRequestWire,
    RegisterResponseWire, KEY_PREFIX_MACHINE, KEY_PREFIX_NODE,
};
use meow_proxy::{
    TailscaleAdapter, TailscaleConfig, TailscaleDialers, TailscaleMutablePrefs, TailscaleNode,
};
use parking_lot::{Mutex, RwLock};
use sha2::{Digest as _, Sha256};
use smol_str::SmolStr;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use x25519_dalek::{PublicKey, StaticSecret};

const STUN_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

fn plain_http_origin(addr: SocketAddr) -> String {
    format!("{}://{addr}", "http")
}

struct MockDerpServer {
    derp_port: u16,
    stun_port: u16,
    drop_relays: Arc<AtomicBool>,
    tcp_task: tokio::task::JoinHandle<()>,
    stun_task: tokio::task::JoinHandle<()>,
}

impl Drop for MockDerpServer {
    fn drop(&mut self) {
        self.tcp_task.abort();
        self.stun_task.abort();
    }
}

type DerpPeerMap = Arc<RwLock<HashMap<[u8; 32], mpsc::Sender<Vec<u8>>>>>;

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
                    resp.extend_from_slice(&0x0101u16.to_be_bytes());
                    resp.extend_from_slice(&12u16.to_be_bytes());
                    resp.extend_from_slice(&STUN_COOKIE);
                    resp.extend_from_slice(&buf[8..20]);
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
        let drop_relays = Arc::new(AtomicBool::new(false));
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

async fn serve_derp_conn(
    mut stream: TcpStream,
    server_sk: Arc<StaticSecret>,
    peers: DerpPeerMap,
    drop_relays: Arc<AtomicBool>,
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
}

struct ControlState {
    control_sk: StaticSecret,
    derp_port: u16,
    stun_port: u16,
    next_id: AtomicI64,
    authorized_keys: Mutex<HashSet<String>>,
    nodes_by_key: RwLock<HashMap<String, RegisteredPeerRecord>>,
    endpoint_overrides: RwLock<HashMap<String, Vec<SocketAddr>>>,
    map_gen_tx: watch::Sender<u64>,
}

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
            nodes_by_key: RwLock::new(HashMap::new()),
            endpoint_overrides: RwLock::new(HashMap::new()),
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
            key_expiry: None,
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
            extra_records: Vec::new(),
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
) -> TailscaleConfig {
    TailscaleConfig {
        name: name.to_owned(),
        state_file,
        control_url,
        auth_key: Some(String::from("tskey-auth-valid")),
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
        inbound: true,
        on_demand: false,
        skip_cert_verify: true,
        allow_loopback_endpoints: true,
        node_dialer_opts: NodeDialerOpts::default(),
        detour_chain_names: [String::new(), String::new(), String::new()],
        prefs: TailscaleMutablePrefs {
            exit_node: String::new(),
            exit_node_allow_lan_access: false,
            advertise_routes: Vec::new(),
            advertise_exit_node: false,
            allow_inbound_lan: false,
            allow_inbound_loopback: true,
        },
    }
}

/// Adapter wrapper that rewrites any incoming Tailscale peer destination IP to
/// `127.0.0.1:<dst_port>` before handing off to `DirectAdapter` — matching a
/// service bound on the receiving `meow` host (`100.64.0.X:<port>` -> local
/// `TcpListener` on `127.0.0.1:<port>`).
struct LocalTargetDirectAdapter {
    inner: meow_proxy::DirectAdapter,
}

impl LocalTargetDirectAdapter {
    fn new() -> Self {
        Self {
            inner: meow_proxy::DirectAdapter::new(),
        }
    }
}

#[async_trait::async_trait]
impl meow_common::ProxyAdapter for LocalTargetDirectAdapter {
    fn name(&self) -> &str {
        "LOCAL-DIRECT"
    }
    fn adapter_type(&self) -> meow_common::AdapterType {
        meow_common::AdapterType::Direct
    }
    fn addr(&self) -> &str {
        ""
    }
    fn support_udp(&self) -> bool {
        true
    }
    async fn dial_tcp(
        &self,
        metadata: &Metadata,
    ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
        let mut rewritten = metadata.clone();
        rewritten.conn_type = ConnType::Inner;
        rewritten.host = SmolStr::default();
        rewritten.dst_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        self.inner.dial_tcp(&rewritten).await
    }
    async fn dial_udp(
        &self,
        metadata: &Metadata,
    ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
        let mut rewritten = metadata.clone();
        rewritten.conn_type = ConnType::Inner;
        rewritten.host = SmolStr::default();
        rewritten.dst_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        self.inner.dial_udp(&rewritten).await
    }
    fn health(&self) -> &meow_common::ProxyHealth {
        self.inner.health()
    }
}

impl Proxy for LocalTargetDirectAdapter {
    fn alive(&self) -> bool {
        self.inner.health().alive()
    }
    fn alive_for_url(&self, _url: &str) -> bool {
        self.inner.health().alive()
    }
    fn last_delay(&self) -> u16 {
        self.inner.health().last_delay()
    }
    fn last_delay_for_url(&self, _url: &str) -> u16 {
        self.inner.health().last_delay()
    }
    fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
        self.inner.health().delay_history()
    }
}

fn spawn_peer_listener(node: &Arc<TailscaleNode>, name: &str) -> TailscaleListenerGuard {
    let tunnel = common::direct_tunnel();
    tunnel.set_mode(meow_common::TunnelMode::Rule);
    tunnel.set_allow_inbound_loopback(true);
    let mut built = meow_config::rebuild_from_raw(&Default::default()).unwrap();
    built.proxies.insert(
        SmolStr::new("LOCAL-DIRECT"),
        Arc::new(LocalTargetDirectAdapter::new()) as Arc<dyn Proxy>,
    );
    tunnel.update_proxies(built.proxies, built.dialer_registry);
    let rule = meow_rules::parse_rule(
        "IN-TYPE,TAILSCALE,LOCAL-DIRECT",
        &meow_rules::ParserContext::empty(),
    )
    .unwrap();
    tunnel.update_rules(vec![rule]);

    let handle_dyn: Arc<dyn TailscaleControlHandle> = Arc::clone(node) as _;
    TailscaleListener::new(tunnel, handle_dyn, TailscaleListenerSpec::default())
        .with_name(name)
        .spawn()
        .expect("spawn TailscaleListener")
}

/// Real TCP sink/source server running behind `TailscaleListener` + `Tunnel` +
/// `DirectAdapter`:
/// - Mode `0x01` (Upload sink): reads `want_len` bytes while tracking the
///   maximum inter-read progress gap, computes SHA-256, and replies
///   `[len_be_u64 || sha256_32B || max_recv_gap_us_be_u64]`.
/// - Mode `0x02` (Download source): streams `want_len` patterned bytes from
///   `template` and closes cleanly.
async fn spawn_upload_download_tcp_server(
    template: Arc<Vec<u8>>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let _ = stream.set_nodelay(true);
            let tpl = Arc::clone(&template);
            tokio::spawn(async move {
                let mut cmd = [0u8; 9];
                if stream.read_exact(&mut cmd).await.is_err() {
                    return;
                }
                let mode = cmd[0];
                let want_len = u64::from_be_bytes(cmd[1..9].try_into().unwrap()) as usize;
                match mode {
                    1 => {
                        let mut hasher = Sha256::new();
                        let mut received = 0usize;
                        let mut buf = vec![0u8; 64 * 1024];
                        let mut last_progress = Instant::now();
                        let mut max_recv_gap = Duration::ZERO;
                        while received < want_len {
                            let cap = (want_len - received).min(buf.len());
                            match stream.read(&mut buf[..cap]).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    let now = Instant::now();
                                    max_recv_gap = max_recv_gap
                                        .max(now.saturating_duration_since(last_progress));
                                    last_progress = now;
                                    hasher.update(&buf[..n]);
                                    received += n;
                                }
                            }
                        }
                        let digest: [u8; 32] = hasher.finalize().into();
                        let gap_us = u64::try_from(max_recv_gap.as_micros()).unwrap_or(u64::MAX);
                        let mut ack = [0u8; 48];
                        ack[0..8].copy_from_slice(&(received as u64).to_be_bytes());
                        ack[8..40].copy_from_slice(&digest);
                        ack[40..48].copy_from_slice(&gap_us.to_be_bytes());
                        let _ = stream.write_all(&ack).await;
                        let _ = stream.shutdown().await;
                    }
                    2 => {
                        let mut sent = 0usize;
                        while sent < want_len {
                            let off = sent % tpl.len();
                            let n = (tpl.len() - off).min(want_len - sent);
                            if stream.write_all(&tpl[off..off + n]).await.is_err() {
                                return;
                            }
                            sent += n;
                        }
                        let _ = stream.shutdown().await;
                    }
                    _ => {}
                }
            });
        }
    });
    (addr, task)
}

async fn run_upload_leg(
    adapter: &TailscaleAdapter,
    dst_ip: IpAddr,
    dst_port: u16,
    total_bytes: usize,
    template: &[u8],
    want_sha: [u8; 32],
) -> (Duration, Duration) {
    let meta = Metadata {
        network: Network::Tcp,
        conn_type: ConnType::Socks5,
        dst_ip: Some(dst_ip),
        dst_port,
        ..Metadata::default()
    };
    let t0 = Instant::now();
    let mut conn = adapter.dial_tcp(&meta).await.unwrap();
    let mut hdr = [0u8; 9];
    hdr[0] = 1;
    hdr[1..9].copy_from_slice(&(total_bytes as u64).to_be_bytes());
    conn.write_all(&hdr).await.unwrap();

    let mut rem = total_bytes;
    while rem > 0 {
        let n = rem.min(template.len());
        conn.write_all(&template[..n]).await.unwrap();
        rem -= n;
    }
    conn.flush().await.unwrap();

    let mut ack = [0u8; 48];
    conn.read_exact(&mut ack).await.unwrap();
    let elapsed = t0.elapsed();
    let got_len = u64::from_be_bytes(ack[0..8].try_into().unwrap()) as usize;
    let mut got_sha = [0u8; 32];
    got_sha.copy_from_slice(&ack[8..40]);
    let max_recv_gap = Duration::from_micros(u64::from_be_bytes(ack[40..48].try_into().unwrap()));
    assert_eq!(got_len, total_bytes, "upload byte length mismatch");
    assert_eq!(got_sha, want_sha, "upload SHA-256 mismatch");
    (elapsed, max_recv_gap)
}

async fn run_download_leg(
    adapter: &TailscaleAdapter,
    dst_ip: IpAddr,
    dst_port: u16,
    total_bytes: usize,
    want_sha: [u8; 32],
) -> (Duration, Duration) {
    let meta = Metadata {
        network: Network::Tcp,
        conn_type: ConnType::Socks5,
        dst_ip: Some(dst_ip),
        dst_port,
        ..Metadata::default()
    };
    let t0 = Instant::now();
    let mut conn = adapter.dial_tcp(&meta).await.unwrap();
    let mut hdr = [0u8; 9];
    hdr[0] = 2;
    hdr[1..9].copy_from_slice(&(total_bytes as u64).to_be_bytes());
    conn.write_all(&hdr).await.unwrap();
    conn.flush().await.unwrap();

    let mut hasher = Sha256::new();
    let mut got = 0usize;
    let mut buf = vec![0u8; 64 * 1024];
    let mut last_progress = Instant::now();
    let mut max_recv_gap = Duration::ZERO;
    loop {
        match conn.read(&mut buf).await {
            Ok(0) => {
                max_recv_gap =
                    max_recv_gap.max(Instant::now().saturating_duration_since(last_progress));
                break;
            }
            Ok(n) => {
                let now = Instant::now();
                max_recv_gap = max_recv_gap.max(now.saturating_duration_since(last_progress));
                last_progress = now;
                hasher.update(&buf[..n]);
                got += n;
            }
            Err(e) => panic!("download read error: {e}"),
        }
    }
    let elapsed = t0.elapsed();
    let got_sha: [u8; 32] = hasher.finalize().into();
    assert_eq!(got, total_bytes, "download byte length mismatch");
    assert_eq!(got_sha, want_sha, "download SHA-256 mismatch");
    (elapsed, max_recv_gap)
}

fn compute_template_sha(template: &[u8], total_bytes: usize) -> [u8; 32] {
    let mut h = Sha256::new();
    let mut rem = total_bytes;
    while rem > 0 {
        let n = rem.min(template.len());
        h.update(&template[..n]);
        rem -= n;
    }
    h.finalize().into()
}

/// Serialize multi-node bulk UDP flood benchmarks within this test binary so
/// concurrent 4-node runs do not overflow macOS XNU's shared `lo0` interface
/// input ring (`net.local` / `ifq_maxlen`) and inject synthetic loopback drops.
static BULK_LOOPBACK_BENCH_LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_full_meow_nodes_upload_and_download_32_and_64_mib_without_stalls() {
    let _serial = BULK_LOOPBACK_BENCH_LOCK.lock().await;
    const UPLOAD_32_BYTES: usize = if cfg!(debug_assertions) {
        4 * 1024 * 1024
    } else {
        32 * 1024 * 1024
    };
    const STREAM_64_BYTES: usize = if cfg!(debug_assertions) {
        8 * 1024 * 1024
    } else {
        64 * 1024 * 1024
    };
    const SLAB_SIZE: usize = 64 * 1024;

    let derp = MockDerpServer::start().await;
    let control = MockControlServer::start(derp.derp_port, derp.stun_port).await;
    let tmp = tempfile::tempdir().unwrap();

    let node1 = TailscaleNode::new(
        make_node_config(
            "ts-meow1",
            "meow1",
            tmp.path().join("meow1.json"),
            control.url(),
        ),
        TailscaleDialers::direct(),
    )
    .unwrap();
    let node2 = TailscaleNode::new(
        make_node_config(
            "ts-meow2",
            "meow2",
            tmp.path().join("meow2.json"),
            control.url(),
        ),
        TailscaleDialers::direct(),
    )
    .unwrap();

    let guard1 = spawn_peer_listener(&node1, "ts-in-meow1");
    let guard2 = spawn_peer_listener(&node2, "ts-in-meow2");

    node1.ensure_started().await.unwrap();
    node2.ensure_started().await.unwrap();

    let ip1 = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1));
    let ip2 = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2));
    for _ in 0..80 {
        let has_ep1 = !control.real_endpoints_by_hostname("meow1").is_empty();
        let has_ep2 = !control.real_endpoints_by_hostname("meow2").is_empty();
        if has_ep1
            && has_ep2
            && node1.route_handle().snapshot().matches_ip(ip2)
            && node2.route_handle().snapshot().matches_ip(ip1)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let mut both_direct = false;
    for _ in 0..40 {
        let p12 = node1.ping("meow2").await;
        let p21 = node2.ping("meow1").await;
        if p12.is_ok_and(|p| p.path == "direct") && p21.is_ok_and(|p| p.path == "direct") {
            both_direct = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        both_direct,
        "both meow1 and meow2 must upgrade to direct UDP"
    );

    let mut tpl_vec = vec![0u8; SLAB_SIZE];
    for (i, b) in tpl_vec.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(197)).wrapping_add(43) & 0xff) as u8;
    }
    let template = Arc::new(tpl_vec);
    let sha_32 = compute_template_sha(&template, UPLOAD_32_BYTES);
    let sha_64 = compute_template_sha(&template, STREAM_64_BYTES);

    let (srv_addr, srv_task) = spawn_upload_download_tcp_server(Arc::clone(&template)).await;
    let adapter1 = TailscaleAdapter::new(Arc::clone(&node1));
    let adapter2 = TailscaleAdapter::new(Arc::clone(&node2));

    let (up_12_32, up_12_32_gap) = tokio::time::timeout(
        Duration::from_secs(15),
        run_upload_leg(
            &adapter1,
            ip2,
            srv_addr.port(),
            UPLOAD_32_BYTES,
            &template,
            sha_32,
        ),
    )
    .await
    .expect("meow1 -> meow2 32 MiB upload timed out");

    let (up_21_32, up_21_32_gap) = tokio::time::timeout(
        Duration::from_secs(15),
        run_upload_leg(
            &adapter2,
            ip1,
            srv_addr.port(),
            UPLOAD_32_BYTES,
            &template,
            sha_32,
        ),
    )
    .await
    .expect("meow2 -> meow1 32 MiB reverse upload timed out");

    let (up_12_64, up_12_64_gap) = tokio::time::timeout(
        Duration::from_secs(20),
        run_upload_leg(
            &adapter1,
            ip2,
            srv_addr.port(),
            STREAM_64_BYTES,
            &template,
            sha_64,
        ),
    )
    .await
    .expect("meow1 -> meow2 64 MiB upload timed out");

    let (dl_21_64, dl_21_64_gap) = tokio::time::timeout(
        Duration::from_secs(20),
        run_download_leg(&adapter1, ip2, srv_addr.port(), STREAM_64_BYTES, sha_64),
    )
    .await
    .expect("meow2 -> meow1 64 MiB download timed out");

    let mbps = |bytes: usize, d: Duration| (bytes as f64 * 8.0) / (d.as_secs_f64() * 1_000_000.0);
    eprintln!(
        "[meow1<->meow2] up32_1to2={:.1}Mbps ({:.3}s, gap={:.2}ms) up32_2to1={:.1}Mbps ({:.3}s, gap={:.2}ms) up64_1to2={:.1}Mbps ({:.3}s, gap={:.2}ms) dl64_2to1={:.1}Mbps ({:.3}s, gap={:.2}ms)",
        mbps(UPLOAD_32_BYTES, up_12_32),
        up_12_32.as_secs_f64(),
        up_12_32_gap.as_secs_f64() * 1_000.0,
        mbps(UPLOAD_32_BYTES, up_21_32),
        up_21_32.as_secs_f64(),
        up_21_32_gap.as_secs_f64() * 1_000.0,
        mbps(STREAM_64_BYTES, up_12_64),
        up_12_64.as_secs_f64(),
        up_12_64_gap.as_secs_f64() * 1_000.0,
        mbps(STREAM_64_BYTES, dl_21_64),
        dl_21_64.as_secs_f64(),
        dl_21_64_gap.as_secs_f64() * 1_000.0,
    );

    const MAX_PROGRESS_GAP: Duration = Duration::from_millis(750);
    assert!(
        up_12_32_gap < MAX_PROGRESS_GAP,
        "up_12_32 stall gap {up_12_32_gap:?}"
    );
    assert!(
        up_21_32_gap < MAX_PROGRESS_GAP,
        "up_21_32 stall gap {up_21_32_gap:?}"
    );
    assert!(
        up_12_64_gap < MAX_PROGRESS_GAP,
        "up_12_64 stall gap {up_12_64_gap:?}"
    );
    assert!(
        dl_21_64_gap < MAX_PROGRESS_GAP,
        "dl_21_64 stall gap {dl_21_64_gap:?}"
    );

    if !cfg!(debug_assertions) {
        assert!(
            mbps(UPLOAD_32_BYTES, up_12_32) > 250.0,
            "meow1 -> meow2 32 MiB upload regressed to {:.1} Mbps",
            mbps(UPLOAD_32_BYTES, up_12_32)
        );
        assert!(
            mbps(UPLOAD_32_BYTES, up_21_32) > 250.0,
            "meow2 -> meow1 32 MiB upload regressed to {:.1} Mbps",
            mbps(UPLOAD_32_BYTES, up_21_32)
        );
        assert!(
            mbps(STREAM_64_BYTES, dl_21_64) > 250.0,
            "meow2 -> meow1 64 MiB download regressed to {:.1} Mbps",
            mbps(STREAM_64_BYTES, dl_21_64)
        );
    }

    srv_task.abort();
    guard1.wait().await;
    guard2.wait().await;
    node1.shutdown().await;
    node2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_full_meow_nodes_over_208_kib_udp_bottleneck_upload_and_download_without_stalls() {
    let _serial = BULK_LOOPBACK_BENCH_LOCK.lock().await;
    const STOCK_LINUX_RMEM_MAX: usize = 212_992;
    const STREAM_BYTES: usize = if cfg!(debug_assertions) {
        4 * 1024 * 1024
    } else {
        32 * 1024 * 1024
    };
    const SLAB_SIZE: usize = 64 * 1024;

    let derp = MockDerpServer::start().await;
    derp.drop_relays.store(true, Ordering::Relaxed);
    let control = MockControlServer::start(derp.derp_port, derp.stun_port).await;
    let tmp = tempfile::tempdir().unwrap();

    let sock_facing_1 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let sock_facing_2 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd as _;
        let cap: libc::c_int = STOCK_LINUX_RMEM_MAX as libc::c_int;
        for fd in [sock_facing_1.as_raw_fd(), sock_facing_2.as_raw_fd()] {
            unsafe {
                let _ = libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&raw const cap).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
                let _ = libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&raw const cap).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
    }
    let proxy_1_addr = sock_facing_1.local_addr().unwrap();
    let proxy_2_addr = sock_facing_2.local_addr().unwrap();
    control.override_endpoints_by_hostname("bneck-1", vec![proxy_2_addr]);
    control.override_endpoints_by_hostname("bneck-2", vec![proxy_1_addr]);

    let node1 = TailscaleNode::new(
        make_node_config(
            "ts-bneck-1",
            "bneck-1",
            tmp.path().join("bneck1.json"),
            control.url(),
        ),
        TailscaleDialers::direct(),
    )
    .unwrap();
    let node2 = TailscaleNode::new(
        make_node_config(
            "ts-bneck-2",
            "bneck-2",
            tmp.path().join("bneck2.json"),
            control.url(),
        ),
        TailscaleDialers::direct(),
    )
    .unwrap();

    let guard1 = spawn_peer_listener(&node1, "ts-in-bneck1");
    let guard2 = spawn_peer_listener(&node2, "ts-in-bneck2");

    node1.ensure_started().await.unwrap();
    node2.ensure_started().await.unwrap();

    let ip1 = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1));
    let ip2 = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2));
    let mut real_1: Option<SocketAddr> = None;
    let mut real_2: Option<SocketAddr> = None;
    for _ in 0..80 {
        real_1 = control
            .real_endpoints_by_hostname("bneck-1")
            .into_iter()
            .find(SocketAddr::is_ipv4);
        real_2 = control
            .real_endpoints_by_hostname("bneck-2")
            .into_iter()
            .find(SocketAddr::is_ipv4);
        if real_1.is_some()
            && real_2.is_some()
            && node1.route_handle().snapshot().matches_ip(ip2)
            && node2.route_handle().snapshot().matches_ip(ip1)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let real_1_addr = real_1.expect("bneck-1 real IPv4 endpoint");
    let real_2_addr = real_2.expect("bneck-2 real IPv4 endpoint");

    // Also clamp the actual nodes' underlying kernel buffers? We can't touch private fds,
    // so we clamp BOTH directions through two strict 212,992 B byte-policed queues!
    struct BottleneckQueue {
        pkts: VecDeque<Vec<u8>>,
        bytes: usize,
        closed: bool,
    }
    struct PipeStats {
        forwarded: Arc<AtomicU64>,
        dropped: Arc<AtomicU64>,
        peak_bytes: Arc<AtomicUsize>,
    }
    fn spawn_policed_pipe(
        rx_sock: std::net::UdpSocket,
        tx_sock: std::net::UdpSocket,
        peer_slot: Arc<Mutex<SocketAddr>>,
        dst_slot: Arc<Mutex<SocketAddr>>,
        stop: Arc<AtomicBool>,
        stats: PipeStats,
    ) -> (std::thread::JoinHandle<()>, std::thread::JoinHandle<()>) {
        let PipeStats {
            forwarded,
            dropped,
            peak_bytes,
        } = stats;
        let qp = Arc::new((
            std::sync::Mutex::new(BottleneckQueue {
                pkts: VecDeque::with_capacity(256),
                bytes: 0,
                closed: false,
            }),
            std::sync::Condvar::new(),
        ));
        let t_rx = {
            let qp = Arc::clone(&qp);
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while !stop.load(Ordering::Relaxed) {
                    let Ok((n, src)) = rx_sock.recv_from(&mut buf) else {
                        break;
                    };
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    *peer_slot.lock() = src;
                    forwarded.fetch_add(1, Ordering::Relaxed);
                    let (lock, cvar) = &*qp;
                    let mut g = lock.lock().unwrap();
                    if g.bytes + n > STOCK_LINUX_RMEM_MAX {
                        dropped.fetch_add(1, Ordering::Relaxed);
                    } else {
                        g.bytes += n;
                        peak_bytes.fetch_max(g.bytes, Ordering::Relaxed);
                        g.pkts.push_back(buf[..n].to_vec());
                        cvar.notify_one();
                    }
                }
                let (lock, cvar) = &*qp;
                lock.lock().unwrap().closed = true;
                cvar.notify_all();
            })
        };
        let t_tx = {
            std::thread::spawn(move || {
                let (lock, cvar) = &*qp;
                let mut batch = VecDeque::with_capacity(256);
                loop {
                    {
                        let mut g = lock.lock().unwrap();
                        while g.pkts.is_empty() && !g.closed {
                            g = cvar.wait(g).unwrap();
                        }
                        if g.pkts.is_empty() {
                            break;
                        }
                        std::mem::swap(&mut batch, &mut g.pkts);
                        g.bytes = 0;
                    }
                    let dst = *dst_slot.lock();
                    while let Some(pkt) = batch.pop_front() {
                        let _ = tx_sock.send_to(&pkt, dst);
                    }
                }
            })
        };
        (t_rx, t_tx)
    }

    let stop_proxy = Arc::new(AtomicBool::new(false));
    let addr_1_slot = Arc::new(Mutex::new(real_1_addr));
    let addr_2_slot = Arc::new(Mutex::new(real_2_addr));
    let fwd_12 = Arc::new(AtomicU64::new(0));
    let drop_12 = Arc::new(AtomicU64::new(0));
    let peak_12 = Arc::new(AtomicUsize::new(0));
    let fwd_21 = Arc::new(AtomicU64::new(0));
    let drop_21 = Arc::new(AtomicU64::new(0));
    let peak_21 = Arc::new(AtomicUsize::new(0));

    let (t1_rx, t1_tx) = spawn_policed_pipe(
        sock_facing_1.try_clone().unwrap(),
        sock_facing_2.try_clone().unwrap(),
        Arc::clone(&addr_1_slot),
        Arc::clone(&addr_2_slot),
        Arc::clone(&stop_proxy),
        PipeStats {
            forwarded: Arc::clone(&fwd_12),
            dropped: Arc::clone(&drop_12),
            peak_bytes: Arc::clone(&peak_12),
        },
    );
    let (t2_rx, t2_tx) = spawn_policed_pipe(
        sock_facing_2.try_clone().unwrap(),
        sock_facing_1.try_clone().unwrap(),
        Arc::clone(&addr_2_slot),
        Arc::clone(&addr_1_slot),
        Arc::clone(&stop_proxy),
        PipeStats {
            forwarded: Arc::clone(&fwd_21),
            dropped: Arc::clone(&drop_21),
            peak_bytes: Arc::clone(&peak_21),
        },
    );

    for _ in 0..20 {
        if let Ok(p) = node1.ping("bneck-2").await {
            if p.path == "direct" && fwd_12.load(Ordering::Relaxed) > 0 {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(fwd_12.load(Ordering::Relaxed) > 0);

    let mut tpl_vec = vec![0u8; SLAB_SIZE];
    for (i, b) in tpl_vec.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(173)).wrapping_add(29) & 0xff) as u8;
    }
    let template = Arc::new(tpl_vec);
    let want_sha = compute_template_sha(&template, STREAM_BYTES);

    let (srv_addr, srv_task) = spawn_upload_download_tcp_server(Arc::clone(&template)).await;
    let adapter1 = TailscaleAdapter::new(Arc::clone(&node1));

    let (up_elapsed, up_max_gap) = tokio::time::timeout(
        Duration::from_secs(15),
        run_upload_leg(
            &adapter1,
            ip2,
            srv_addr.port(),
            STREAM_BYTES,
            &template,
            want_sha,
        ),
    )
    .await
    .expect("208 KiB bottleneck meow1 -> meow2 upload timed out");

    let (dl_elapsed, dl_max_gap) = tokio::time::timeout(
        Duration::from_secs(15),
        run_download_leg(&adapter1, ip2, srv_addr.port(), STREAM_BYTES, want_sha),
    )
    .await
    .expect("208 KiB bottleneck meow2 -> meow1 download timed out");

    let got_drop_12 = drop_12.load(Ordering::Relaxed);
    let got_drop_21 = drop_21.load(Ordering::Relaxed);
    let got_peak_12 = peak_12.load(Ordering::Relaxed);
    let got_peak_21 = peak_21.load(Ordering::Relaxed);

    let mbps = |d: Duration| (STREAM_BYTES as f64 * 8.0) / (d.as_secs_f64() * 1_000_000.0);
    eprintln!(
        "[meow1<->meow2-208k] mib={} up={:.1}Mbps ({:.3}s, max_gap={:.2}ms, pkts12={}, peak12={}B, drop12={}) dl={:.1}Mbps ({:.3}s, max_gap={:.2}ms, pkts21={}, peak21={}B, drop21={})",
        STREAM_BYTES / (1024 * 1024),
        mbps(up_elapsed),
        up_elapsed.as_secs_f64(),
        up_max_gap.as_secs_f64() * 1_000.0,
        fwd_12.load(Ordering::Relaxed),
        got_peak_12,
        got_drop_12,
        mbps(dl_elapsed),
        dl_elapsed.as_secs_f64(),
        dl_max_gap.as_secs_f64() * 1_000.0,
        fwd_21.load(Ordering::Relaxed),
        got_peak_21,
        got_drop_21,
    );

    const MAX_PROGRESS_GAP: Duration = Duration::from_millis(750);
    assert_eq!(
        got_drop_12, 0,
        "meow1 -> meow2 overflowed 208 KiB UDP bottleneck ({got_drop_12} drops, peak={got_peak_12} B)"
    );
    assert_eq!(
        got_drop_21, 0,
        "meow2 -> meow1 overflowed 208 KiB UDP bottleneck ({got_drop_21} drops, peak={got_peak_21} B)"
    );
    assert!(
        up_max_gap < MAX_PROGRESS_GAP,
        "meow1 -> meow2 upload hit stall gap {up_max_gap:?} >= {MAX_PROGRESS_GAP:?}"
    );
    assert!(
        dl_max_gap < MAX_PROGRESS_GAP,
        "meow2 -> meow1 download hit stall gap {dl_max_gap:?} >= {MAX_PROGRESS_GAP:?}"
    );

    stop_proxy.store(true, Ordering::Relaxed);
    if let Ok(waker) = std::net::UdpSocket::bind("127.0.0.1:0") {
        let _ = waker.send_to(&[0], proxy_1_addr);
        let _ = waker.send_to(&[0], proxy_2_addr);
    }
    let _ = t1_rx.join();
    let _ = t1_tx.join();
    let _ = t2_rx.join();
    let _ = t2_tx.join();
    srv_task.abort();
    guard1.wait().await;
    guard2.wait().await;
    node1.shutdown().await;
    node2.shutdown().await;
}
