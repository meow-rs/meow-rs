#![cfg(feature = "tuic")]

//! Real 0-RTT rejection fallback: a minimal in-test quiche TUIC server keeps
//! the same ticket key across two phases but disables early data in phase 2,
//! so the client must send early data, have it rejected, and still complete
//! the request in 1-RTT without falsely reporting early data as used.

use meow_proxy::tuic::{Config, Target, TuicClient, UdpRelayMode};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};

const TICKET_KEY: [u8; 48] = [0x42; 48];

fn write_cert_files() -> (TempCertDir, PathBuf, PathBuf) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let seq = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("meow-tuic-0rtt-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    let generated =
        rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])
            .expect("generate self-signed test cert");
    std::fs::write(&cert, generated.cert.pem()).unwrap();
    std::fs::write(&key, generated.key_pair.serialize_pem()).unwrap();
    (TempCertDir(dir), cert, key)
}

/// Removes the embedded-certificate scratch directory on success or panic.
struct TempCertDir(PathBuf);

impl Drop for TempCertDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn client_config(port: u16) -> Config {
    Config {
        server_addr: format!("127.0.0.1:{port}"),
        server_ip: None,
        server_name: "localhost".into(),
        disable_sni: false,
        uuid: [0x11; 16],
        password: "zero-rtt-test".into(),
        insecure: true,
        alpn: vec![b"h3".to_vec()],
        congestion_control: "cubic".into(),
        udp_relay_mode: UdpRelayMode::Native,
        zero_rtt: true,
        heartbeat_interval: Duration::from_secs(10),
        request_timeout: Duration::from_secs(5),
    }
}

fn server_config(cert: &Path, key: &Path, early_data: bool) -> quiche::Config {
    let mut cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
    cfg.load_cert_chain_from_pem_file(cert.to_str().unwrap())
        .unwrap();
    cfg.load_priv_key_from_pem_file(key.to_str().unwrap())
        .unwrap();
    cfg.set_application_protos(&[b"h3"]).unwrap();
    cfg.set_ticket_key(&TICKET_KEY).unwrap();
    cfg.set_initial_max_data(1024 * 1024);
    cfg.set_initial_max_stream_data_bidi_local(256 * 1024);
    cfg.set_initial_max_stream_data_bidi_remote(256 * 1024);
    cfg.set_initial_max_stream_data_uni(256 * 1024);
    cfg.set_initial_max_streams_bidi(16);
    cfg.set_initial_max_streams_uni(16);
    cfg.set_max_idle_timeout(10_000);
    cfg.enable_dgram(true, 64, 64);
    cfg.verify_peer(false);
    if early_data {
        cfg.enable_early_data();
    }
    cfg
}

/// Length of the TUIC Connect frame header (`version`, `cmd`, address, port).
fn connect_header_len(buf: &[u8]) -> Option<usize> {
    if buf.len() < 3 {
        return None;
    }
    if buf[0] != 5 || buf[1] != 1 {
        return Some(2);
    }
    match buf[2] {
        0x00 => {
            if buf.len() < 4 {
                None
            } else {
                Some(2 + 1 + 1 + usize::from(buf[3]) + 2)
            }
        }
        0x01 => Some(2 + 1 + 4 + 2),
        0x02 => Some(2 + 1 + 16 + 2),
        _ => Some(2),
    }
}

/// One-connection-at-a-time minimal TUIC server that echoes bytes on every
/// client bidi stream after its Connect header. Returns the bound socket on
/// stop so the next phase can reuse the exact same port.
///
/// `hold_for_zero_rtt` makes the server withhold its handshake response until
/// the client's 0-RTT packet arrives (or a grace period proves it is not
/// coming), so the rejection is genuinely exercised rather than raced.
async fn serve_until_stop(
    socket: UdpSocket,
    mut cfg: quiche::Config,
    hold_for_zero_rtt: bool,
    mut stop: oneshot::Receiver<()>,
) -> (
    UdpSocket,
    usize,
    HashMap<u64, Vec<u8>>,
    Vec<(bool, Vec<u8>)>,
) {
    let local = socket.local_addr().unwrap();
    let mut conn: Option<quiche::Connection> = None;
    let mut zero_rtt_packets = 0usize;
    let mut client_uni: HashMap<u64, Vec<u8>> = HashMap::new();
    let mut dgrams: Vec<(bool, Vec<u8>)> = Vec::new();
    // bidi stream id -> (received bytes, bytes echoed so far after header)
    let mut streams: HashMap<u64, (Vec<u8>, usize)> = HashMap::new();
    let mut buf = vec![0u8; 65535];
    let mut out = vec![0u8; 65535];
    loop {
        tokio::select! {
            _ = &mut stop => break,
            recv = socket.recv_from(&mut buf) => {
                let Ok((len, from)) = recv else { break };
                let pkt = &mut buf[..len];
                let Ok(hdr) = quiche::Header::from_slice(pkt, quiche::MAX_CONN_ID_LEN) else {
                    continue;
                };
                if hdr.ty == quiche::Type::ZeroRTT {
                    zero_rtt_packets += 1;
                }
                let mut newly_accepted = false;
                if conn.is_none() {
                    if hdr.ty != quiche::Type::Initial {
                        continue;
                    }
                    let scid = hdr.dcid.clone();
                    let Ok(c) = quiche::accept(&scid, None, local, from, &mut cfg) else {
                        continue;
                    };
                    conn = Some(c);
                    newly_accepted = true;
                }
                let Some(conn) = conn.as_mut() else { break };
                let info = quiche::RecvInfo { from, to: local };
                if conn.recv(pkt, info).is_err() {
                    continue;
                }
                if newly_accepted && hold_for_zero_rtt {
                    let grace = tokio::time::Instant::now() + Duration::from_millis(2_000);
                    while zero_rtt_packets == 0 {
                        let remaining =
                            grace.saturating_duration_since(tokio::time::Instant::now());
                        if remaining.is_zero() {
                            break;
                        }
                        let Ok(Ok((len, from))) =
                            tokio::time::timeout(remaining, socket.recv_from(&mut buf)).await
                        else {
                            break;
                        };
                        let pkt = &mut buf[..len];
                        let Ok(hdr) =
                            quiche::Header::from_slice(pkt, quiche::MAX_CONN_ID_LEN)
                        else {
                            continue;
                        };
                        let is_zero_rtt = hdr.ty == quiche::Type::ZeroRTT;
                        if is_zero_rtt {
                            zero_rtt_packets += 1;
                        }
                        let info = quiche::RecvInfo { from, to: local };
                        let _ = conn.recv(pkt, info);
                        if is_zero_rtt {
                            break;
                        }
                    }
                }
                let readable: Vec<u64> = conn.readable().collect();
                for id in readable {
                    if (id & 0x3) == 0x2 || (id & 0x3) == 0x3 {
                        let mut data = Vec::new();
                        while let Ok((n, fin)) = conn.stream_recv(id, &mut buf) {
                            if n > 0 {
                                data.extend_from_slice(&buf[..n]);
                            }
                            if n == 0 || fin {
                                break;
                            }
                        }
                        if (id & 0x3) == 0x2 && !data.is_empty() {
                            client_uni.entry(id).or_default().extend_from_slice(&data);
                        }
                        continue;
                    }
                    let entry = streams.entry(id).or_default();
                    while let Ok((n, fin)) = conn.stream_recv(id, &mut buf) {
                        entry.0.extend_from_slice(&buf[..n]);
                        if n == 0 || fin {
                            break;
                        }
                    }
                    if let Some(hlen) = connect_header_len(&entry.0) {
                        let start = hlen + entry.1;
                        if entry.0.len() > start {
                            let data = entry.0[start..].to_vec();
                            if conn.stream_send(id, &data, false).is_ok() {
                                entry.1 += data.len();
                            }
                        }
                    }
                }
                while let Ok(n) = conn.dgram_recv(&mut buf) {
                    if n >= 2 && buf[..2] != [5, 4] {
                        dgrams.push((client_uni.contains_key(&2), buf[..n].to_vec()));
                    }
                }
                while let Ok((write, _send_info)) = conn.send(&mut out) {
                    let _ = socket.send_to(&out[..write], from).await;
                }
            }
        }
    }
    (socket, zero_rtt_packets, client_uni, dgrams)
}

async fn echo_once(client: &TuicClient, payload: &[u8]) {
    let target = Target::Ip("127.0.0.1:80".parse().unwrap());
    let mut stream = client.tcp_connect(&target).await.expect("connect");
    stream.write_all(payload).await.expect("write");
    let mut got = vec![0u8; payload.len()];
    stream.read_exact(&mut got).await.expect("read echo");
    assert_eq!(got, payload);
    drop(stream);
}

#[tokio::test]
async fn zero_rtt_rejection_falls_back_to_one_rtt() {
    let (dir, cert, key) = write_cert_files();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();

    // Phase 1: early data enabled, same ticket key; warm a session ticket.
    let (stop_tx, stop_rx) = oneshot::channel();
    let phase1 = tokio::spawn(serve_until_stop(
        socket,
        server_config(&cert, &key, true),
        false,
        stop_rx,
    ));
    // Pool width 2: the first dial fills slot 0 and learns a ticket; the
    // second `tcp_connect` rotates to slot 1 and dials a fresh connection
    // using that cached ticket, which is the path that offers 0-RTT.
    let client = std::sync::Arc::new(TuicClient::new(client_config(port), 2));
    echo_once(&client, b"warm session ticket").await;
    for _ in 0..200 {
        if client.has_cached_session() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        client.has_cached_session(),
        "first connection must cache a TLS session ticket"
    );
    let _ = stop_tx.send(());
    let (socket, _, _, _) = phase1.await.expect("phase1 server task");

    // Phase 2: same ticket key, early data disabled -> client offers 0-RTT,
    // server rejects it, and the stream must still complete in 1-RTT.
    let (stop_tx, stop_rx) = oneshot::channel();
    let phase2 = tokio::spawn(serve_until_stop(
        socket,
        server_config(&cert, &key, false),
        true,
        stop_rx,
    ));
    echo_once(&client, b"echo after rejected 0-RTT").await;
    assert!(
        !client.last_connection_early_data(),
        "a rejected 0-RTT handshake must not report early data as accepted"
    );
    let _ = stop_tx.send(());
    let (_socket, rejected_zero_rtt_packets, client_uni, _) =
        phase2.await.expect("phase2 server task");
    assert!(
        rejected_zero_rtt_packets > 0,
        "the client must actually send 0-RTT packets before the server rejects them"
    );
    let auth = client_uni
        .get(&2)
        .expect("Authenticate must own client uni stream 2");
    assert_eq!(&auth[..2], &[5, 0], "stream 2 must be Authenticate");
    assert_eq!(auth.len(), 50);
    drop(_socket);
    drop(dir);
}

#[tokio::test]
async fn quic_udp_queued_in_early_data_waits_after_authenticate() {
    let (_dir, cert, key) = write_cert_files();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();

    // Phase 1: warm a ticket that permits 0-RTT.
    let (stop_tx, stop_rx) = oneshot::channel();
    let phase1 = tokio::spawn(serve_until_stop(
        socket,
        server_config(&cert, &key, true),
        false,
        stop_rx,
    ));
    let mut cfg = client_config(port);
    cfg.udp_relay_mode = UdpRelayMode::Quic;
    let client = std::sync::Arc::new(TuicClient::new(cfg, 2));
    echo_once(&client, b"warm ticket for quic udp").await;
    for _ in 0..200 {
        if client.has_cached_session() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(client.has_cached_session());
    let _ = stop_tx.send(());
    let (socket, _, _, _) = phase1.await.expect("phase1 server task");

    // Phase 2: the next pooled connection rides 0-RTT; a quic-mode UDP send
    // queued immediately must not allocate/emit a uni stream before auth.
    let (stop_tx, stop_rx) = oneshot::channel();
    let phase2 = tokio::spawn(serve_until_stop(
        socket,
        server_config(&cert, &key, true),
        false,
        stop_rx,
    ));
    let session = client.udp_session().await.expect("udp session");
    let sent = tokio::time::timeout(
        Duration::from_secs(5),
        session.send(
            b"early quic udp",
            &Target::Ip("127.0.0.1:9".parse().unwrap()),
        ),
    )
    .await
    .expect("send must not hang")
    .expect("send accepted");
    assert_eq!(sent, "early quic udp".len());
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = stop_tx.send(());
    let (_socket, _, client_uni, _) = phase2.await.expect("phase2 server task");
    let auth = client_uni
        .get(&2)
        .expect("Authenticate must own client uni stream 2");
    assert_eq!(&auth[..2], &[5, 0], "stream 2 must be Authenticate");
    assert_eq!(auth.len(), 50);
    let packet = client_uni
        .get(&6)
        .expect("UDP Packet uni stream must arrive on stream 6 after Authenticate");
    assert_eq!(&packet[..2], &[5, 2], "stream 6 must be Packet");
    drop(_socket);
}

#[tokio::test]
async fn native_udp_queued_in_early_data_waits_for_authenticate() {
    let (_dir, cert, key) = write_cert_files();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();

    let (stop_tx, stop_rx) = oneshot::channel();
    let phase1 = tokio::spawn(serve_until_stop(
        socket,
        server_config(&cert, &key, true),
        false,
        stop_rx,
    ));
    let mut cfg = client_config(port);
    cfg.udp_relay_mode = UdpRelayMode::Native;
    let client = std::sync::Arc::new(TuicClient::new(cfg, 2));
    echo_once(&client, b"warm ticket for native udp").await;
    for _ in 0..200 {
        if client.has_cached_session() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(client.has_cached_session());
    let _ = stop_tx.send(());
    let (socket, _, _, _) = phase1.await.expect("phase1 server task");

    let (stop_tx, stop_rx) = oneshot::channel();
    let phase2 = tokio::spawn(serve_until_stop(
        socket,
        server_config(&cert, &key, true),
        false,
        stop_rx,
    ));
    let session = client.udp_session().await.expect("udp session");
    let sent = tokio::time::timeout(
        Duration::from_secs(5),
        session.send(
            b"early native udp",
            &Target::Ip("127.0.0.1:9".parse().unwrap()),
        ),
    )
    .await
    .expect("native send must complete after auth")
    .expect("native send must not fail");
    assert_eq!(sent, "early native udp".len());
    // Allow the driver loop to reach flush_send and deliver Authenticate + the queued datagram.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = stop_tx.send(());
    let (_socket, _, client_uni, dgrams) = phase2.await.expect("phase2 server task");
    let auth = client_uni
        .get(&2)
        .expect("Authenticate must be sent before native UDP resolves");
    assert_eq!(&auth[..2], &[5, 0]);
    assert_eq!(auth.len(), 50);
    assert!(
        dgrams
            .iter()
            .any(|(auth_seen, pkt)| *auth_seen && pkt.starts_with(&[5, 2])),
        "native UDP Packet must arrive after Authenticate, got {dgrams:?}"
    );
    drop(_socket);
}

#[tokio::test]
async fn self_signed_certificate_is_rejected_unless_insecure() {
    let (_dir, cert, key) = write_cert_files();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let (stop_tx, stop_rx) = oneshot::channel();
    let server = tokio::spawn(serve_until_stop(
        socket,
        server_config(&cert, &key, false),
        false,
        stop_rx,
    ));
    let mut cfg = client_config(port);
    cfg.insecure = false;
    let client = std::sync::Arc::new(TuicClient::new(cfg, 1));
    let target = Target::Ip("127.0.0.1:80".parse().unwrap());
    let result = tokio::time::timeout(Duration::from_secs(5), client.tcp_connect(&target)).await;
    assert!(
        matches!(result, Ok(Err(_))),
        "self-signed server must fail verification"
    );
    let _ = stop_tx.send(());
    let _ = server.await;
}

#[tokio::test]
async fn disable_sni_with_insecure_false_still_skips_verification() {
    let (_dir, cert, key) = write_cert_files();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let (stop_tx, stop_rx) = oneshot::channel();
    let server = tokio::spawn(serve_until_stop(
        socket,
        server_config(&cert, &key, false),
        false,
        stop_rx,
    ));
    let mut cfg = client_config(port);
    cfg.insecure = false;
    cfg.disable_sni = true;
    let client = std::sync::Arc::new(TuicClient::new(cfg, 1));
    echo_once(&client, b"disable-sni parity").await;
    let _ = stop_tx.send(());
    let _ = server.await;
}

#[derive(Default)]
struct MultiServerStats {
    accepts: AtomicUsize,
    heartbeats: AtomicUsize,
    dissociates: AtomicUsize,
    udp_packets: AtomicUsize,
    zero_rtt_packets: AtomicUsize,
    /// When set, echo responses include stream FIN and the server stops
    /// transmitting packets back after flushing that FIN (so the client never
    /// receives an ACK for its own FIN).
    fin_and_silence_after_echo: AtomicBool,
    /// When set, echo incoming TUIC `Packet` datagrams back over a
    /// server-initiated unidirectional QUIC stream (`3, 7, 11, ...`).
    echo_dgram_via_uni_stream: AtomicBool,
    /// When set, stop reading bidi streams so the peer's stream flow-control
    /// window remains frozen at its initial budget.
    stall_bidi_reads: AtomicBool,
}

struct MultiServerConn {
    conn: quiche::Connection,
    client_uni: HashMap<u64, Vec<u8>>,
    counted_dissociate: HashSet<u64>,
    streams: HashMap<u64, (Vec<u8>, usize)>,
    next_server_uni: u64,
    close_reported: bool,
    silenced: bool,
}

type CloseEvent = (SocketAddr, Option<(bool, u64, Vec<u8>)>);

/// Multi-connection minimal TUIC server demuxed by client source address.
/// Tracks accepted connections, heartbeat datagrams, Dissociate commands,
/// 0-RTT packets, and explicit peer `CONNECTION_CLOSE` frames.
async fn serve_multi_until_stop(
    socket: UdpSocket,
    mut cfg: quiche::Config,
    stats: Arc<MultiServerStats>,
    close_tx: mpsc::UnboundedSender<CloseEvent>,
    mut stop: oneshot::Receiver<()>,
) {
    let local = socket.local_addr().unwrap();
    let mut conns: HashMap<SocketAddr, MultiServerConn> = HashMap::new();
    let mut buf = vec![0u8; 65535];
    let mut out = vec![0u8; 65535];
    let mut tick = tokio::time::interval(Duration::from_millis(10));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = &mut stop => break,
            _ = tick.tick() => {
                let mut closed_addrs = Vec::new();
                for (&from, entry) in &mut conns {
                    entry.conn.on_timeout();
                    while let Ok((write, _)) = entry.conn.send(&mut out) {
                        if !entry.silenced {
                            let _ = socket.send_to(&out[..write], from).await;
                        }
                    }
                    if !entry.close_reported
                        && (entry.conn.peer_error().is_some() || entry.conn.is_closed())
                    {
                        let err = entry
                            .conn
                            .peer_error()
                            .map(|e| (e.is_app, e.error_code, e.reason.clone()));
                        let _ = close_tx.send((from, err));
                        entry.close_reported = true;
                    }
                    if entry.conn.is_closed() {
                        closed_addrs.push(from);
                    }
                }
                for addr in closed_addrs {
                    conns.remove(&addr);
                }
            }
            recv = socket.recv_from(&mut buf) => {
                let Ok((len, from)) = recv else { break };
                let pkt = &mut buf[..len];
                let Ok(hdr) = quiche::Header::from_slice(pkt, quiche::MAX_CONN_ID_LEN) else {
                    continue;
                };
                if hdr.ty == quiche::Type::ZeroRTT {
                    stats.zero_rtt_packets.fetch_add(1, Ordering::Relaxed);
                }
                let entry = match conns.entry(from) {
                    std::collections::hash_map::Entry::Occupied(o) => o.into_mut(),
                    std::collections::hash_map::Entry::Vacant(v) => {
                        if hdr.ty != quiche::Type::Initial {
                            continue;
                        }
                        let scid = hdr.dcid.clone();
                        let Ok(c) = quiche::accept(&scid, None, local, from, &mut cfg) else {
                            continue;
                        };
                        stats.accepts.fetch_add(1, Ordering::Relaxed);
                        v.insert(MultiServerConn {
                            conn: c,
                            client_uni: HashMap::new(),
                            counted_dissociate: HashSet::new(),
                            streams: HashMap::new(),
                            next_server_uni: 3,
                            close_reported: false,
                            silenced: false,
                        })
                    }
                };
                let info = quiche::RecvInfo { from, to: local };
                if entry.conn.recv(pkt, info).is_err() {
                    continue;
                }
                let readable: Vec<u64> = entry.conn.readable().collect();
                for id in readable {
                    if (id & 0x3) == 0x2 || (id & 0x3) == 0x3 {
                        let mut data = Vec::new();
                        while let Ok((n, fin)) = entry.conn.stream_recv(id, &mut buf) {
                            if n > 0 {
                                data.extend_from_slice(&buf[..n]);
                            }
                            if n == 0 || fin {
                                break;
                            }
                        }
                        if (id & 0x3) == 0x2 && !data.is_empty() {
                            let uni = entry.client_uni.entry(id).or_default();
                            uni.extend_from_slice(&data);
                            if uni.len() >= 2
                                && uni[..2] == [5, 3]
                                && entry.counted_dissociate.insert(id)
                            {
                                stats.dissociates.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        continue;
                    }
                    if stats.stall_bidi_reads.load(Ordering::Relaxed) {
                        continue;
                    }
                    let stream = entry.streams.entry(id).or_default();
                    while let Ok((n, fin)) = entry.conn.stream_recv(id, &mut buf) {
                        stream.0.extend_from_slice(&buf[..n]);
                        if n == 0 || fin {
                            break;
                        }
                    }
                }
                if !stats.stall_bidi_reads.load(Ordering::Relaxed) {
                    let mut silence_after_flush = false;
                    let send_fin = stats.fin_and_silence_after_echo.load(Ordering::Relaxed);
                    for (&id, stream) in &mut entry.streams {
                        let Some(hlen) = connect_header_len(&stream.0) else {
                            continue;
                        };
                        while stream.0.len() > hlen + stream.1 {
                            let start = hlen + stream.1;
                            match entry.conn.stream_send(id, &stream.0[start..], send_fin) {
                                Ok(0) | Err(_) => break,
                                Ok(written) => {
                                    stream.1 += written;
                                    if send_fin && stream.0.len() == hlen + stream.1 {
                                        silence_after_flush = true;
                                    }
                                }
                            }
                        }
                    }
                    if silence_after_flush {
                        while let Ok((write, _)) = entry.conn.send(&mut out) {
                            let _ = socket.send_to(&out[..write], from).await;
                        }
                        entry.silenced = true;
                    }
                }
                while let Ok(n) = entry.conn.dgram_recv(&mut buf) {
                    if n == 2 && buf[..2] == [5, 4] {
                        stats.heartbeats.fetch_add(1, Ordering::Relaxed);
                    } else if n >= 2 && buf[..2] == [5, 2] {
                        stats.udp_packets.fetch_add(1, Ordering::Relaxed);
                        if stats.echo_dgram_via_uni_stream.load(Ordering::Relaxed) {
                            let uni_id = entry.next_server_uni;
                            entry.next_server_uni += 4;
                            let _ = entry.conn.stream_send(uni_id, &buf[..n], true);
                        }
                    }
                }
                while let Ok((write, _)) = entry.conn.send(&mut out) {
                    if !entry.silenced {
                        let _ = socket.send_to(&out[..write], from).await;
                    }
                }
                if !entry.close_reported
                    && (entry.conn.peer_error().is_some() || entry.conn.is_closed())
                {
                    let err = entry
                        .conn
                        .peer_error()
                        .map(|e| (e.is_app, e.error_code, e.reason.clone()));
                    let _ = close_tx.send((from, err));
                    entry.close_reported = true;
                }
                if entry.conn.is_closed() {
                    conns.remove(&from);
                }
            }
        }
    }
}

#[tokio::test]
async fn idle_tuic_connection_suppresses_heartbeat_closes_gracefully_and_reconnects_with_zero_rtt()
{
    let (_dir, cert, key) = write_cert_files();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let stats = Arc::new(MultiServerStats::default());
    let (close_tx, mut close_rx) = mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = oneshot::channel();
    let server = tokio::spawn(serve_multi_until_stop(
        socket,
        server_config(&cert, &key, true),
        Arc::clone(&stats),
        close_tx,
        stop_rx,
    ));

    let mut cfg = client_config(port);
    cfg.heartbeat_interval = Duration::from_millis(80);
    cfg.zero_rtt = true;
    let client = Arc::new(TuicClient::new(cfg, 1).with_idle_timeout(Duration::from_millis(350)));

    echo_once(&client, b"first").await;
    for _ in 0..200 {
        if client.has_cached_session() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        client.has_cached_session(),
        "initial connection must cache a TLS session ticket"
    );
    let hb_after_first = stats.heartbeats.load(Ordering::Relaxed);

    // Wait for the idle QUIC connection to close gracefully.
    let (_addr, close_err) = tokio::time::timeout(Duration::from_secs(5), close_rx.recv())
        .await
        .expect("idle connection must close")
        .expect("server must report close");
    assert_eq!(
        close_err,
        Some((true, 0, b"idle".to_vec())),
        "idle TUIC connection must send explicit CONNECTION_CLOSE(0, \"idle\")"
    );
    assert_eq!(
        stats.heartbeats.load(Ordering::Relaxed),
        hb_after_first,
        "heartbeat datagrams must not be sent while the connection is idle"
    );
    assert!(
        client.has_cached_session(),
        "idle close must preserve cached 0-RTT session ticket"
    );

    // Reconnect transparently on the next dial and reuse the cached 0-RTT ticket.
    echo_once(&client, b"after idle").await;
    assert_eq!(stats.accepts.load(Ordering::Relaxed), 2);
    assert!(
        stats.zero_rtt_packets.load(Ordering::Relaxed) > 0,
        "reconnect after idle close should send 0-RTT packets using the preserved ticket"
    );

    let _ = stop_tx.send(());
    let _ = server.await;
}

#[tokio::test]
async fn active_tuic_stream_and_udp_session_receive_heartbeats_and_stay_open_past_idle_timeout() {
    let (_dir, cert, key) = write_cert_files();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let stats = Arc::new(MultiServerStats::default());
    let (close_tx, mut close_rx) = mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = oneshot::channel();
    let server = tokio::spawn(serve_multi_until_stop(
        socket,
        server_config(&cert, &key, false),
        Arc::clone(&stats),
        close_tx,
        stop_rx,
    ));

    let mut cfg = client_config(port);
    cfg.heartbeat_interval = Duration::from_millis(80);
    cfg.zero_rtt = false;
    let client = Arc::new(TuicClient::new(cfg, 1).with_idle_timeout(Duration::from_millis(250)));

    let target = Target::Ip("127.0.0.1:80".parse().unwrap());
    let mut stream = client.tcp_connect(&target).await.expect("connect");
    stream.write_all(b"before").await.unwrap();
    let mut buf = [0u8; 6];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"before");

    // Hold the TCP stream open silently past > 2x idle_timeout and > 6x heartbeat_interval.
    tokio::time::sleep(Duration::from_millis(550)).await;
    stream.write_all(b"after!").await.unwrap();
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"after!");
    assert_eq!(stats.accepts.load(Ordering::Relaxed), 1);
    assert!(
        close_rx.try_recv().is_err(),
        "open TCP stream must suppress idle close"
    );
    assert!(
        stats.heartbeats.load(Ordering::Relaxed) >= 2,
        "heartbeats must continue firing while a TCP stream is active"
    );

    // Hand off liveness to an active UDP session on the same connection.
    let udp = client.udp_session().await.expect("udp session");
    drop(stream);
    tokio::time::sleep(Duration::from_millis(500)).await;
    udp.send(b"still-live", &Target::Ip("127.0.0.1:53".parse().unwrap()))
        .await
        .expect("udp send must succeed while active");
    assert_eq!(stats.accepts.load(Ordering::Relaxed), 1);
    assert!(
        close_rx.try_recv().is_err(),
        "open UDP session must suppress idle close"
    );

    // Dropping the UDP session sends Dissociate and then closes the idle connection.
    drop(udp);
    let (_addr, close_err) = tokio::time::timeout(Duration::from_secs(5), close_rx.recv())
        .await
        .expect("connection must close after UDP session drops")
        .expect("server must report close");
    assert_eq!(close_err, Some((true, 0, b"idle".to_vec())));
    assert!(
        stats.dissociates.load(Ordering::Relaxed) >= 1,
        "Dissociate must be flushed before idle close tears down the connection"
    );
    assert!(stats.udp_packets.load(Ordering::Relaxed) >= 1);

    let _ = stop_tx.send(());
    let _ = server.await;
}

#[tokio::test]
async fn tuic_idle_close_boundary_dials_retry_transparently() {
    let (_dir, cert, key) = write_cert_files();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let stats = Arc::new(MultiServerStats::default());
    let (close_tx, _close_rx) = mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = oneshot::channel();
    let server = tokio::spawn(serve_multi_until_stop(
        socket,
        server_config(&cert, &key, true),
        Arc::clone(&stats),
        close_tx,
        stop_rx,
    ));

    let cfg = client_config(port);
    let client = Arc::new(TuicClient::new(cfg, 2).with_idle_timeout(Duration::from_millis(40)));

    for i in 0..16usize {
        let delay = Duration::from_millis(((i * 13) % 65) as u64);
        tokio::time::sleep(delay).await;
        let c1 = Arc::clone(&client);
        let c2 = Arc::clone(&client);
        let tcp_task = tokio::spawn(async move {
            echo_once(&c1, b"boundary").await;
        });
        let udp_task = tokio::spawn(async move {
            let udp = c2
                .udp_session()
                .await
                .expect("UDP bind across idle boundary must succeed");
            udp.send(b"udp", &Target::Ip("127.0.0.1:53".parse().unwrap()))
                .await
                .expect("UDP send must succeed");
        });
        tcp_task.await.unwrap();
        udp_task.await.unwrap();
    }

    assert!(
        stats.accepts.load(Ordering::Relaxed) > 2,
        "test must exercise multiple idle-close and reconnect cycles"
    );

    let _ = stop_tx.send(());
    let _ = server.await;
}

#[tokio::test]
async fn tuic_finished_stream_enters_idle_immediately_without_waiting_for_fin_ack() {
    let (_dir, cert, key) = write_cert_files();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let stats = Arc::new(MultiServerStats::default());
    stats
        .fin_and_silence_after_echo
        .store(true, Ordering::Relaxed);
    let (close_tx, mut close_rx) = mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = oneshot::channel();
    let server = tokio::spawn(serve_multi_until_stop(
        socket,
        server_config(&cert, &key, true),
        Arc::clone(&stats),
        close_tx,
        stop_rx,
    ));

    let mut cfg = client_config(port);
    cfg.heartbeat_interval = Duration::from_millis(60);
    cfg.zero_rtt = false;
    let client = Arc::new(TuicClient::new(cfg, 1).with_idle_timeout(Duration::from_millis(220)));

    let target = Target::Ip("127.0.0.1:80".parse().unwrap());
    let mut stream = client.tcp_connect(&target).await.expect("connect");
    stream.write_all(b"bye").await.unwrap();
    let mut echoed = Vec::new();
    stream.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, b"bye");
    let hb_before_shutdown = stats.heartbeats.load(Ordering::Relaxed);

    // Gracefully FIN and drop while the peer sends no further ACKs: the driver
    // must evict the finished stream immediately after pumping the FIN so no
    // extra heartbeat fires before the idle-close timer expires.
    stream.shutdown().await.unwrap();
    drop(stream);

    let (_addr, close_err) = tokio::time::timeout(Duration::from_secs(5), close_rx.recv())
        .await
        .expect("idle connection must close without waiting for FIN ACK")
        .expect("server must report close");
    assert_eq!(close_err, Some((true, 0, b"idle".to_vec())));
    assert_eq!(
        stats.heartbeats.load(Ordering::Relaxed),
        hb_before_shutdown,
        "finished stream must not trigger an extra heartbeat while awaiting FIN ACK"
    );

    let _ = stop_tx.send(());
    let _ = server.await;
}

#[tokio::test]
async fn native_udp_mode_accepts_server_uni_stream_packets_and_rejects_oversize_payload() {
    use meow_common::{Metadata, Network, ProxyAdapter};
    use meow_proxy::tuic_adapter::{
        TuicAdapter, TuicCongestionController, TuicOptions, TuicUdpRelayMode,
    };

    let (_dir, cert, key) = write_cert_files();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let stats = Arc::new(MultiServerStats::default());
    stats
        .echo_dgram_via_uni_stream
        .store(true, Ordering::Relaxed);
    let (close_tx, _close_rx) = mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = oneshot::channel();
    let server = tokio::spawn(serve_multi_until_stop(
        socket,
        server_config(&cert, &key, true),
        Arc::clone(&stats),
        close_tx,
        stop_rx,
    ));

    let adapter = TuicAdapter::new(
        TuicOptions {
            name: "native-uni".into(),
            server: "127.0.0.1".into(),
            port,
            ip: None,
            uuid: "00112233-4455-6677-8899-aabbccddeeff".into(),
            password: "secret".into(),
            sni: Some("localhost".into()),
            disable_sni: false,
            skip_cert_verify: true,
            alpn: Some(vec!["h3".into()]),
            congestion_controller: TuicCongestionController::Bbr,
            udp_relay_mode: TuicUdpRelayMode::Native,
            zero_rtt: false,
            heartbeat_interval: Some(500),
        },
        None,
    )
    .expect("adapter");

    let target_addr: SocketAddr = "127.0.0.1:5353".parse().unwrap();
    let meta = Metadata {
        network: Network::Udp,
        dst_ip: Some(target_addr.ip()),
        dst_port: target_addr.port(),
        ..Default::default()
    };
    let pkt = adapter.dial_udp(&meta).await.expect("dial_udp native");

    // Oversize native UDP payloads (>65535 B) must return a per-packet payload
    // budget error instead of silently succeeding.
    let oversize = vec![0x7au8; usize::from(u16::MAX) + 1];
    let err = pkt
        .write_packet(&oversize, &target_addr)
        .await
        .expect_err("oversize native UDP send must return error");
    assert!(
        err.is_per_packet_payload_budget(),
        "native oversize error must classify as payload budget, got {err:?}"
    );

    // Server echoes the client's native QUIC DATAGRAM back on a server-initiated
    // unidirectional QUIC stream (id = 3); native mode must decode and deliver it.
    pkt.write_packet(b"uni-reply-in-native-mode", &target_addr)
        .await
        .expect("native send");
    let mut recv_buf = [0u8; 64];
    let (n, from) = tokio::time::timeout(Duration::from_secs(5), pkt.read_packet(&mut recv_buf))
        .await
        .expect("native mode must receive server uni-stream Packet")
        .expect("udp recv");
    assert_eq!(&recv_buf[..n], b"uni-reply-in-native-mode");
    assert_eq!(from, target_addr);

    let _ = stop_tx.send(());
    let _ = server.await;
}

#[tokio::test]
async fn split_stream_full_duplex_bulk_upload_echoes_cleanly() {
    use bytes::BytesMut;
    use meow_common::WriteBytes;
    use std::pin::Pin;

    let (_dir, cert, key) = write_cert_files();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let stats = Arc::new(MultiServerStats::default());
    let (close_tx, _close_rx) = mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = oneshot::channel();
    let server = tokio::spawn(serve_multi_until_stop(
        socket,
        server_config(&cert, &key, true),
        Arc::clone(&stats),
        close_tx,
        stop_rx,
    ));

    let cfg = client_config(port);
    let client = Arc::new(TuicClient::new(cfg, 1));
    let stream = client
        .tcp_connect(&Target::Ip("127.0.0.1:8080".parse().unwrap()))
        .await
        .expect("tcp_connect");
    let (mut rd, mut wr) = stream.into_split();

    const TOTAL: usize = 1024 * 1024;
    const SLAB: usize = 64 * 1024;
    let expected: Vec<u8> = (0..TOTAL)
        .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
        .collect();
    let to_send = expected.clone();

    let writer = tokio::spawn(async move {
        for chunk in to_send.chunks(SLAB) {
            let mut slot = Some(BytesMut::from(chunk));
            while slot.is_some() {
                std::future::poll_fn(|cx| Pin::new(&mut wr).poll_write_bytes(cx, &mut slot))
                    .await
                    .expect("poll_write_bytes");
            }
        }
        wr.shutdown().await.expect("shutdown");
    });

    let mut received = vec![0u8; TOTAL];
    tokio::time::timeout(Duration::from_secs(10), rd.read_exact(&mut received))
        .await
        .expect("bulk split echo timed out")
        .expect("read_exact");
    writer.await.unwrap();
    assert_eq!(received, expected);

    let _ = stop_tx.send(());
    let _ = server.await;
}

#[tokio::test]
async fn stalled_zero_window_orphaned_stream_is_evicted_and_allows_idle_close() {
    use meow_common::{Metadata, Network, ProxyAdapter};
    use meow_proxy::tuic_adapter::{
        TuicAdapter, TuicCongestionController, TuicOptions, TuicUdpRelayMode,
    };

    let (_dir, cert, key) = write_cert_files();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let stats = Arc::new(MultiServerStats::default());
    stats.stall_bidi_reads.store(true, Ordering::Relaxed);
    let (close_tx, mut close_rx) = mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = oneshot::channel();

    // Freeze client-initiated bidi stream window at 64 B: enough for the 26 B
    // Connect frame + 8 B UoT bind header (34 B total), so the subsequent
    // 256 B packet stalls in `s.out_buf` with `out_fin_sent == false`.
    let mut scfg = server_config(&cert, &key, false);
    scfg.set_initial_max_stream_data_bidi_remote(64);
    scfg.set_max_stream_window(64);

    let server = tokio::spawn(serve_multi_until_stop(
        socket,
        scfg,
        Arc::clone(&stats),
        close_tx,
        stop_rx,
    ));

    let adapter = TuicAdapter::with_test_timeouts(
        TuicOptions {
            name: "stalled".into(),
            server: "127.0.0.1".into(),
            port,
            ip: None,
            uuid: "00112233-4455-6677-8899-aabbccddeeff".into(),
            password: "secret".into(),
            sni: Some("localhost".into()),
            disable_sni: false,
            skip_cert_verify: true,
            alpn: Some(vec!["h3".into()]),
            congestion_controller: TuicCongestionController::Bbr,
            udp_relay_mode: TuicUdpRelayMode::UdpOverStream,
            zero_rtt: false,
            heartbeat_interval: Some(500),
        },
        Duration::from_millis(120),
        Duration::from_millis(80),
    )
    .expect("adapter");

    let meta = Metadata {
        network: Network::Udp,
        dst_ip: Some("127.0.0.1".parse().unwrap()),
        dst_port: 5353,
        ..Default::default()
    };
    let pkt = adapter.dial_udp(&meta).await.expect("dial_udp uot");
    pkt.write_packet(&[0xcd; 256], &"127.0.0.1:5353".parse().unwrap())
        .await
        .expect("buffered UoT write");
    // Request graceful stream FIN (`DuplexFin::request_shutdown`) and drop all
    // local stream handles while `s.out_buf` is permanently blocked by 0 window.
    pkt.close().expect("close uot");
    drop(pkt);

    let (_addr, close_err) = tokio::time::timeout(Duration::from_secs(5), close_rx.recv())
        .await
        .expect("orphaned stalled stream must be evicted after grace so idle close fires")
        .expect("server must report close");
    assert_eq!(close_err, Some((true, 0, b"idle".to_vec())));

    let _ = stop_tx.send(());
    let _ = server.await;
}
