#![cfg(feature = "listener-shadowsocks")]

mod common;

use common::{direct_tunnel, spawn_echo_server};
use meow_listener::{ShadowsocksListener, SsObfsMode};
use meow_transport::simple_obfs::client::{HttpObfs, TlsObfs};
use shadowsocks::config::{ServerConfig, ServerType};
use shadowsocks::context::Context;
use shadowsocks::crypto::CipherKind;
use shadowsocks::relay::udprelay::options::UdpSocketControlData;
use shadowsocks::relay::udprelay::{DatagramReceive, DatagramSend};
use shadowsocks::relay::Address;
use shadowsocks::ProxyClientStream;
use shadowsocks::ProxySocket;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const CIPHER: &str = "aes-256-gcm";
const PASSWORD: &str = "test-ss-listener-password";
const TIMEOUT: Duration = Duration::from_secs(5);

/// Retries the first UDP exchange so tests do not race the spawned relay's UDP bind.
async fn udp_echo_with_retry<S>(
    client: &ProxySocket<S>,
    ss_addr: std::net::SocketAddr,
    target: &Address,
    payload: &[u8],
    buf: &mut [u8],
) -> usize
where
    S: DatagramSend + DatagramReceive + Send + Sync + 'static,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        client.send_to(ss_addr, target, payload).await.unwrap();
        match tokio::time::timeout(Duration::from_millis(250), client.recv_from(buf)).await {
            Ok(Ok((n, ..))) => return n,
            Ok(Err(e)) => panic!("udp recv failed: {e}"),
            Err(_) => {
                if tokio::time::Instant::now() >= deadline {
                    panic!("udp echo did not arrive within 3s of retransmission");
                }
            }
        }
    }
}

fn client_cfg(ss_addr: std::net::SocketAddr) -> ServerConfig {
    let method = CIPHER.parse::<CipherKind>().unwrap();
    ServerConfig::new(ss_addr, PASSWORD, method).unwrap()
}

async fn bind_ss_listener() -> std::net::SocketAddr {
    bind_ss_listener_with(false).await
}

async fn bind_ss_listener_udp() -> std::net::SocketAddr {
    bind_ss_listener_with(true).await
}

async fn bind_ss_listener_with(udp: bool) -> std::net::SocketAddr {
    bind_ss_listener_cfg(udp, None).await
}

async fn bind_ss_listener_obfs(obfs: SsObfsMode) -> std::net::SocketAddr {
    bind_ss_listener_cfg(false, Some(obfs)).await
}

async fn bind_ss_listener_cfg(udp: bool, obfs: Option<SsObfsMode>) -> std::net::SocketAddr {
    let tunnel = direct_tunnel();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ss = ShadowsocksListener::new(tunnel, addr, "ss-test".into(), CIPHER, PASSWORD, udp, obfs)
        .unwrap();
    tokio::spawn(async move {
        let _ = ss.run_on(listener).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    addr
}

async fn bind_ss_listener_udp_capped(max_connections: usize) -> std::net::SocketAddr {
    let tunnel = direct_tunnel();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ss = ShadowsocksListener::new(tunnel, addr, "ss-test".into(), CIPHER, PASSWORD, true, None)
        .unwrap()
        .with_max_connections(max_connections);
    tokio::spawn(async move {
        let _ = ss.run_on(listener).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    addr
}

async fn bind_ss_listener_udp_with(cipher: &str, password: &str) -> std::net::SocketAddr {
    bind_ss_listener_with_cipher(cipher, password, true).await
}

async fn bind_ss_listener_tcp_with(cipher: &str, password: &str) -> std::net::SocketAddr {
    bind_ss_listener_with_cipher(cipher, password, false).await
}

async fn bind_ss_listener_with_cipher(
    cipher: &str,
    password: &str,
    udp: bool,
) -> std::net::SocketAddr {
    let tunnel = direct_tunnel();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ss = ShadowsocksListener::new(
        tunnel,
        addr,
        "ss-test-2022".into(),
        cipher,
        password,
        udp,
        None,
    )
    .unwrap();
    tokio::spawn(async move {
        let _ = ss.run_on(listener).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    addr
}

async fn spawn_udp_echo_server() -> std::net::SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let Ok((n, src)) = sock.recv_from(&mut buf).await else {
                break;
            };
            if sock.send_to(&buf[..n], src).await.is_err() {
                break;
            }
        }
    });
    addr
}

#[tokio::test]
async fn ss_tcp_listener_relays_to_direct_echo() {
    let echo = spawn_echo_server().await;
    let ss_addr = bind_ss_listener().await;

    let ctx = Context::new_shared(ServerType::Local);
    let cfg = client_cfg(ss_addr);
    let mut stream = tokio::time::timeout(TIMEOUT, ProxyClientStream::connect(ctx, &cfg, echo))
        .await
        .expect("client connect timed out")
        .expect("client connect failed");

    let payload = b"hello through ss listener";
    stream.write_all(payload).await.unwrap();

    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(TIMEOUT, stream.read(&mut buf))
        .await
        .expect("echo read timed out")
        .expect("echo read failed");
    assert_eq!(&buf[..n], payload, "echoed payload must match");
}

#[tokio::test]
async fn ss_tcp_listener_2022_relays_to_direct_echo() {
    let echo = spawn_echo_server().await;
    let ss_addr = bind_ss_listener_tcp_with(CIPHER_2022, PSK_2022).await;

    let ctx = Context::new_shared(ServerType::Local);
    let cfg = ServerConfig::new(
        ss_addr,
        PSK_2022,
        CIPHER_2022.parse::<CipherKind>().unwrap(),
    )
    .unwrap();
    let mut stream = tokio::time::timeout(TIMEOUT, ProxyClientStream::connect(ctx, &cfg, echo))
        .await
        .expect("client connect timed out")
        .expect("client connect failed");

    let payload = b"hello through ss 2022 listener";
    stream.write_all(payload).await.unwrap();

    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(TIMEOUT, stream.read(&mut buf))
        .await
        .expect("echo read timed out")
        .expect("echo read failed");
    assert_eq!(&buf[..n], payload, "echoed payload must match");
}

#[tokio::test]
async fn ss_tcp_non_hostname_target_is_closed_undialed() {
    use std::sync::atomic::Ordering;

    async fn exchange(ss_addr: std::net::SocketAddr, host: &str) -> Vec<u8> {
        let ctx = Context::new_shared(ServerType::Local);
        let cfg = client_cfg(ss_addr);
        let target = Address::DomainNameAddress(host.to_owned(), 443);
        let mut stream =
            tokio::time::timeout(TIMEOUT, ProxyClientStream::connect(ctx, &cfg, target))
                .await
                .expect("client connect timed out")
                .expect("client connect failed");
        let _ = stream.write_all(b"ping").await;
        let mut buf = [0u8; 64];
        match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
            Ok(Ok(n)) => buf[..n].to_vec(),
            Ok(Err(_)) => Vec::new(),
            Err(_) => panic!("read timed out for {host:?}"),
        }
    }

    let (tunnel, accepts) = common::issue_734_tunnel().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ss_addr = listener.local_addr().unwrap();
    let ss = ShadowsocksListener::new(
        tunnel,
        ss_addr,
        "ss-test".into(),
        CIPHER,
        PASSWORD,
        false,
        None,
    )
    .unwrap();
    tokio::spawn(async move {
        let _ = ss.run_on(listener).await;
    });

    assert_eq!(exchange(ss_addr, "good.example").await, b"ping");
    assert_eq!(accepts.load(Ordering::SeqCst), 1);

    for host in [
        "a@evil.com",
        "user:pass@evil.com",
        "evil.com/x",
        "evil.com?q",
    ] {
        assert!(exchange(ss_addr, host).await.is_empty(), "{host:?} relayed");
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "no non-hostname SS target may reach the upstream"
    );
}

#[tokio::test]
async fn ss_tcp_listener_rejects_wrong_password() {
    let echo = spawn_echo_server().await;
    let ss_addr = bind_ss_listener().await;

    let method = CIPHER.parse::<CipherKind>().unwrap();
    let bad_cfg = ServerConfig::new(ss_addr, "wrong-password", method).unwrap();
    let ctx = Context::new_shared(ServerType::Local);

    let mut stream = tokio::time::timeout(
        Duration::from_secs(2),
        ProxyClientStream::connect(ctx, &bad_cfg, echo),
    )
    .await
    .expect("connect timed out")
    .expect("connect failed");

    let _ = stream.write_all(b"should-not-relay").await;
    // Wait before FIN to verify active-probing drain does not close immediately on tag failure.
    let mut buf = [0u8; 64];
    if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(150), stream.read(&mut buf)).await
    {
        assert_eq!(
            n, 0,
            "wrong-password connection relayed {n} bytes (should be rejected)"
        );
    }
    let _ = stream.shutdown().await;
    let res = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await;
    match res {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        Ok(Ok(n)) => panic!("wrong-password connection relayed {n} bytes (should be rejected)"),
        Err(_) => panic!("read timed out after client FIN"),
    }
}

#[tokio::test]
async fn ss_udp_listener_relays_to_direct_echo() {
    let echo = spawn_udp_echo_server().await;
    let ss_addr = bind_ss_listener_udp().await;

    let ctx = Context::new_shared(ServerType::Local);
    let cfg = client_cfg(ss_addr);
    let raw =
        shadowsocks::net::UdpSocket::bind(&"127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
            .await
            .unwrap();
    let client = ProxySocket::from_socket(
        shadowsocks::relay::udprelay::proxy_socket::UdpSocketType::Client,
        ctx,
        &cfg,
        raw,
    );

    let payload = b"hello ss udp";
    let mut buf = [0u8; 128];
    let n = udp_echo_with_retry(
        &client,
        ss_addr,
        &Address::SocketAddress(echo),
        payload,
        &mut buf,
    )
    .await;
    assert_eq!(&buf[..n], payload, "echoed UDP payload must match");
}

#[tokio::test]
async fn ss_udp_flow_table_cap_drops_new_flows_but_keeps_existing() {
    let echo1 = spawn_udp_echo_server().await;
    let echo2 = spawn_udp_echo_server().await;
    let ss_addr = bind_ss_listener_udp_capped(1).await;

    let ctx = Context::new_shared(ServerType::Local);
    let cfg = client_cfg(ss_addr);
    let raw =
        shadowsocks::net::UdpSocket::bind(&"127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
            .await
            .unwrap();
    let client = ProxySocket::from_socket(
        shadowsocks::relay::udprelay::proxy_socket::UdpSocketType::Client,
        ctx,
        &cfg,
        raw,
    );

    let mut buf = [0u8; 128];
    let n = udp_echo_with_retry(
        &client,
        ss_addr,
        &Address::SocketAddress(echo1),
        b"flow-1",
        &mut buf,
    )
    .await;
    assert_eq!(&buf[..n], b"flow-1", "first flow must relay below the cap");

    // Drain duplicate echoes from retry (no replay dedup on AEAD v1); stop on recv error.
    while let Ok(Ok(..)) =
        tokio::time::timeout(Duration::from_millis(50), client.recv_from(&mut buf)).await
    {}

    client
        .send_to(ss_addr, &Address::SocketAddress(echo2), b"flow-2")
        .await
        .unwrap();
    let res = tokio::time::timeout(Duration::from_millis(300), client.recv_from(&mut buf)).await;
    assert!(
        res.is_err(),
        "new flow must be dropped while the table is saturated"
    );

    client
        .send_to(ss_addr, &Address::SocketAddress(echo1), b"flow-1-again")
        .await
        .unwrap();
    let (n, _, _, _) = tokio::time::timeout(TIMEOUT, client.recv_from(&mut buf))
        .await
        .expect("existing flow echo timed out")
        .expect("existing flow recv failed");
    assert_eq!(
        &buf[..n],
        b"flow-1-again",
        "existing flow must keep relaying at the cap"
    );
}

async fn ss_obfs_tcp_round_trip(obfs: SsObfsMode) {
    let echo = spawn_echo_server().await;
    let ss_addr = bind_ss_listener_obfs(obfs).await;

    let ctx = Context::new_shared(ServerType::Local);
    let cfg = client_cfg(ss_addr);
    let raw = TcpStream::connect(ss_addr).await.unwrap();
    match obfs {
        SsObfsMode::Http => {
            let obfs = HttpObfs::new(raw, "example.com".to_string(), ss_addr.port()).unwrap();
            relay_echo(ProxyClientStream::from_stream(ctx, obfs, &cfg, echo)).await;
        }
        SsObfsMode::Tls => {
            let obfs = TlsObfs::new(raw, "example.com".to_string()).unwrap();
            relay_echo(ProxyClientStream::from_stream(ctx, obfs, &cfg, echo)).await;
        }
    }
}

async fn relay_echo<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut stream: ProxyClientStream<S>,
) {
    let payload = b"hello through ss obfs";
    stream.write_all(payload).await.unwrap();
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(TIMEOUT, stream.read(&mut buf))
        .await
        .expect("obfs echo timed out")
        .expect("obfs echo read failed");
    assert_eq!(&buf[..n], payload, "echoed obfs payload must match");
}

#[tokio::test]
async fn ss_tcp_listener_with_http_obfs_relays() {
    ss_obfs_tcp_round_trip(SsObfsMode::Http).await;
}

#[tokio::test]
async fn ss_tcp_listener_with_tls_obfs_relays() {
    ss_obfs_tcp_round_trip(SsObfsMode::Tls).await;
}

const PSK_2022: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";
const CIPHER_2022: &str = "2022-blake3-aes-256-gcm";

async fn ss_2022_client(ss_addr: std::net::SocketAddr) -> ProxySocket<shadowsocks::net::UdpSocket> {
    let ctx = Context::new_shared(ServerType::Local);
    let cfg = ServerConfig::new(
        ss_addr,
        PSK_2022,
        CIPHER_2022.parse::<CipherKind>().unwrap(),
    )
    .unwrap();
    let raw =
        shadowsocks::net::UdpSocket::bind(&"127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
            .await
            .unwrap();
    ProxySocket::from_socket(
        shadowsocks::relay::udprelay::proxy_socket::UdpSocketType::Client,
        ctx,
        &cfg,
        raw,
    )
}

fn client_ctrl(client_session_id: u64, packet_id: u64) -> UdpSocketControlData {
    let mut c = UdpSocketControlData::default();
    c.client_session_id = client_session_id;
    c.packet_id = packet_id;
    c
}

async fn exchange_ctrl<S>(
    client: &ProxySocket<S>,
    ss_addr: std::net::SocketAddr,
    target: &Address,
    control: &UdpSocketControlData,
    payload: &[u8],
    buf: &mut [u8],
) -> (usize, std::net::SocketAddr, Address, UdpSocketControlData)
where
    S: DatagramSend + DatagramReceive + Send + Sync + 'static,
{
    client
        .send_to_with_ctrl(ss_addr, target, control, payload)
        .await
        .unwrap();
    match tokio::time::timeout(TIMEOUT, client.recv_from_with_ctrl(buf)).await {
        Ok(Ok((n, peer, addr, _total, Some(reply)))) => (n, peer, addr, reply),
        Ok(Ok((_, _, _, _, None))) => panic!("AEAD-2022 replies must carry a control"),
        Ok(Err(e)) => panic!("udp recv failed: {e}"),
        Err(_) => panic!("2022 udp echo timed out"),
    }
}

async fn exchange_ctrl_retry<S>(
    client: &ProxySocket<S>,
    ss_addr: std::net::SocketAddr,
    target: &Address,
    control: &UdpSocketControlData,
    payload: &[u8],
    buf: &mut [u8],
) -> (usize, std::net::SocketAddr, Address, UdpSocketControlData)
where
    S: DatagramSend + DatagramReceive + Send + Sync + 'static,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        client
            .send_to_with_ctrl(ss_addr, target, control, payload)
            .await
            .unwrap();
        match tokio::time::timeout(Duration::from_millis(250), client.recv_from_with_ctrl(buf))
            .await
        {
            Ok(Ok((n, peer, addr, _total, Some(reply)))) => return (n, peer, addr, reply),
            Ok(Ok((_, _, _, _, None))) => panic!("AEAD-2022 replies must carry a control"),
            Ok(Err(e)) => panic!("udp recv failed: {e}"),
            Err(_) => {
                if tokio::time::Instant::now() >= deadline {
                    panic!("2022 udp echo did not arrive within 3s of retransmission");
                }
            }
        }
    }
}

#[tokio::test]
async fn ss_udp_2022_reply_echoes_client_session_id() {
    const CLIENT_SESSION_ID: u64 = 0x00ff_00ff_1234_5678;

    let echo = spawn_udp_echo_server().await;
    let ss_addr = bind_ss_listener_udp_with(CIPHER_2022, PSK_2022).await;
    let client = ss_2022_client(ss_addr).await;
    let target = Address::SocketAddress(echo);
    let mut buf = [0u8; 256];

    let (n, peer, addr, reply) = exchange_ctrl_retry(
        &client,
        ss_addr,
        &target,
        &client_ctrl(CLIENT_SESSION_ID, 0),
        b"hello 2022 udp",
        &mut buf,
    )
    .await;

    assert_eq!(&buf[..n], b"hello 2022 udp", "echoed payload must match");
    assert_eq!(
        peer, ss_addr,
        "the reply must come from the listener socket"
    );
    assert_eq!(addr, target, "the reply names the responder's address");
    assert_eq!(
        reply.client_session_id, CLIENT_SESSION_ID,
        "the reply header must echo the client session ID"
    );
    assert_ne!(
        reply.server_session_id, 0,
        "the server must mint its own random session ID"
    );
    assert_ne!(
        reply.server_session_id, CLIENT_SESSION_ID,
        "the server session ID must not reuse the client's"
    );
    assert_eq!(
        reply.packet_id, 1,
        "the session's reply counter pre-increments, starting at 1 (ssserver parity)"
    );
    let server_session_id = reply.server_session_id;

    let (n, _peer, addr, reply) = exchange_ctrl(
        &client,
        ss_addr,
        &target,
        &client_ctrl(CLIENT_SESSION_ID, 1),
        b"second packet",
        &mut buf,
    )
    .await;
    assert_eq!(&buf[..n], b"second packet");
    assert_eq!(addr, target, "the reply names the responder's address");
    assert_eq!(reply.client_session_id, CLIENT_SESSION_ID);
    assert_eq!(
        reply.server_session_id, server_session_id,
        "the server session ID is stable for the session's lifetime"
    );
    assert_eq!(
        reply.packet_id, 2,
        "reply packet IDs count up within the session"
    );
}

#[tokio::test]
async fn ss_udp_2022_one_client_session_spans_targets() {
    const CSID: u64 = 0x5eed_5eed_0001;

    let echo1 = spawn_udp_echo_server().await;
    let echo2 = spawn_udp_echo_server().await;
    let ss_addr = bind_ss_listener_udp_with(CIPHER_2022, PSK_2022).await;
    let client = ss_2022_client(ss_addr).await;
    let mut buf = [0u8; 256];

    let (n1, peer1, addr1, reply1) = exchange_ctrl_retry(
        &client,
        ss_addr,
        &Address::SocketAddress(echo1),
        &client_ctrl(CSID, 0),
        b"to echo1",
        &mut buf,
    )
    .await;
    let (n2, peer2, addr2, reply2) = exchange_ctrl(
        &client,
        ss_addr,
        &Address::SocketAddress(echo2),
        &client_ctrl(CSID, 1),
        b"to echo2",
        &mut buf,
    )
    .await;

    assert_eq!(&buf[..n2], b"to echo2");
    assert_eq!(n1, b"to echo1".len());
    assert_eq!(peer1, ss_addr);
    assert_eq!(peer2, ss_addr);
    assert_eq!(addr1, Address::SocketAddress(echo1));
    assert_eq!(addr2, Address::SocketAddress(echo2));

    assert_eq!(
        reply1.server_session_id, reply2.server_session_id,
        "one client session must see ONE server session across targets"
    );
    assert_eq!(
        (reply1.packet_id, reply2.packet_id),
        (1, 2),
        "the reply packet counter is session-wide across flows"
    );
}

#[tokio::test]
async fn ss_udp_2022_rotated_client_session_rekeys_replies() {
    const CSID_A: u64 = 0xaaaa_0001;
    const CSID_B: u64 = 0xbbbb_0002;

    let echo = spawn_udp_echo_server().await;
    let ss_addr = bind_ss_listener_udp_with(CIPHER_2022, PSK_2022).await;
    let client = ss_2022_client(ss_addr).await;
    let target = Address::SocketAddress(echo);
    let mut buf = [0u8; 256];

    let (_n_a, _peer_a, _addr_a, reply_a) = exchange_ctrl_retry(
        &client,
        ss_addr,
        &target,
        &client_ctrl(CSID_A, 0),
        b"session a",
        &mut buf,
    )
    .await;

    let (n, _peer_b, _addr_b, reply_b) = exchange_ctrl(
        &client,
        ss_addr,
        &target,
        &client_ctrl(CSID_B, 0),
        b"session b",
        &mut buf,
    )
    .await;

    assert_eq!(&buf[..n], b"session b");
    assert_eq!(
        reply_b.client_session_id, CSID_B,
        "the reply must echo the rotated client session ID"
    );
    assert_ne!(
        reply_b.server_session_id, reply_a.server_session_id,
        "a new client session mints a new server session ID"
    );
    assert_eq!(
        reply_b.packet_id, 1,
        "the new session restarts the reply packet counter"
    );
}

#[tokio::test]
async fn ss_udp_2022_replayed_packet_id_is_dropped() {
    const CSID: u64 = 0xcccc_0003;

    let echo = spawn_udp_echo_server().await;
    let ss_addr = bind_ss_listener_udp_with(CIPHER_2022, PSK_2022).await;
    let client = ss_2022_client(ss_addr).await;
    let target = Address::SocketAddress(echo);
    let mut buf = [0u8; 256];

    let (n, _peer, _addr, _ctrl) = exchange_ctrl_retry(
        &client,
        ss_addr,
        &target,
        &client_ctrl(CSID, 0),
        b"first and only",
        &mut buf,
    )
    .await;
    assert_eq!(&buf[..n], b"first and only");

    client
        .send_to_with_ctrl(ss_addr, &target, &client_ctrl(CSID, 0), b"first and only")
        .await
        .unwrap();
    let res = tokio::time::timeout(
        Duration::from_millis(400),
        client.recv_from_with_ctrl(&mut buf),
    )
    .await;
    assert!(
        res.is_err(),
        "a replayed packet ID must not produce a reply"
    );
}

#[tokio::test]
async fn ss_listener_client_acl_blocks_tcp_and_yields_under_udp_flood() {
    let echo_tcp = spawn_echo_server().await;
    let echo_udp = spawn_udp_echo_server().await;

    let denied_tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let denied_addr = denied_tcp_listener.local_addr().unwrap();
    let deny_v4_acl = std::sync::Arc::new(meow_common::LanAcl::new(
        vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
        vec!["127.0.0.0/8".parse().unwrap()],
    ));
    let ss_denied = ShadowsocksListener::new(
        direct_tunnel(),
        denied_addr,
        "ss-cacl-deny".into(),
        CIPHER,
        PASSWORD,
        false,
        None,
    )
    .unwrap()
    .with_client_acl(Some(deny_v4_acl));
    let tcp_task = tokio::spawn(async move {
        let _ = ss_denied.run_on(denied_tcp_listener).await;
    });

    let ctx = Context::new_shared(ServerType::Local);
    let cfg = client_cfg(denied_addr);
    let mut denied_stream =
        tokio::time::timeout(TIMEOUT, ProxyClientStream::connect(ctx, &cfg, echo_tcp))
            .await
            .unwrap()
            .unwrap();
    let _ = denied_stream.write_all(b"denied").await;
    let mut tbuf = [0u8; 32];
    match tokio::time::timeout(Duration::from_secs(2), denied_stream.read(&mut tbuf)).await {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        Ok(Ok(n)) => panic!("denied SS TCP client received {n} bytes"),
        Err(_) => panic!("denied SS TCP client timed out instead of closing"),
    }
    tcp_task.abort();

    let dual_tcp = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .unwrap();
    dual_tcp.set_only_v6(false).unwrap();
    dual_tcp.set_nonblocking(true).unwrap();
    dual_tcp
        .bind(&"[::]:0".parse::<std::net::SocketAddr>().unwrap().into())
        .unwrap();
    dual_tcp.listen(128).unwrap();
    let dual_tcp = TcpListener::from_std(dual_tcp.into()).unwrap();
    let dual_port = dual_tcp.local_addr().unwrap().port();
    let dual_bound: std::net::SocketAddr = format!("[::]:{dual_port}").parse().unwrap();

    let allow_v4_deny_v6 = std::sync::Arc::new(meow_common::LanAcl::new(
        vec!["127.0.0.1/32".parse().unwrap()],
        vec!["::1/128".parse().unwrap()],
    ));
    let tunnel = direct_tunnel();
    tunnel.set_allow_inbound_loopback(true);
    let ss_dual = ShadowsocksListener::new(
        tunnel,
        dual_bound,
        "ss-cacl-dual".into(),
        CIPHER,
        PASSWORD,
        true,
        None,
    )
    .unwrap()
    .with_client_acl(Some(allow_v4_deny_v6));
    let udp_sock = ss_dual.bind_udp(dual_bound).await.unwrap();
    let dual_task = tokio::spawn(async move {
        let _ = ss_dual.run_on_udp(dual_tcp, udp_sock).await;
    });

    let ss_v6_target: std::net::SocketAddr = format!("[::1]:{dual_port}").parse().unwrap();
    let ss_v4_target: std::net::SocketAddr = format!("127.0.0.1:{dual_port}").parse().unwrap();

    let denied_udp = UdpSocket::bind("[::1]:0").await.unwrap();
    for _ in 0..200 {
        let _ = denied_udp.send_to(&[0xaa; 48], ss_v6_target).await;
    }

    let denied_ss_raw =
        shadowsocks::net::UdpSocket::bind(&"[::1]:0".parse::<std::net::SocketAddr>().unwrap())
            .await
            .unwrap();
    let denied_ss_client = ProxySocket::from_socket(
        shadowsocks::relay::udprelay::proxy_socket::UdpSocketType::Client,
        Context::new_shared(ServerType::Local),
        &client_cfg(ss_v6_target),
        denied_ss_raw,
    );
    denied_ss_client
        .send_to(
            ss_v6_target,
            &Address::SocketAddress(echo_udp),
            b"blocked-v6",
        )
        .await
        .unwrap();
    let mut dbuf = [0u8; 256];
    assert!(
        tokio::time::timeout(
            Duration::from_millis(250),
            denied_ss_client.recv_from(&mut dbuf),
        )
        .await
        .is_err(),
        "denied [::1] SS UDP client must be dropped before decryption"
    );

    let allowed_ss_raw =
        shadowsocks::net::UdpSocket::bind(&"127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
            .await
            .unwrap();
    let allowed_ss_client = ProxySocket::from_socket(
        shadowsocks::relay::udprelay::proxy_socket::UdpSocketType::Client,
        Context::new_shared(ServerType::Local),
        &client_cfg(ss_v4_target),
        allowed_ss_raw,
    );
    let mut abuf = [0u8; 256];
    let n = udp_echo_with_retry(
        &allowed_ss_client,
        ss_v4_target,
        &Address::SocketAddress(echo_udp),
        b"allowed-after-flood",
        &mut abuf,
    )
    .await;
    assert_eq!(&abuf[..n], b"allowed-after-flood");
    dual_task.abort();
}
