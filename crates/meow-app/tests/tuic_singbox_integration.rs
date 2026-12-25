// Real-server TUIC v5 E2E: every byte travels config parsing → mixed
// listener → tunnel routing → TUIC adapter → a real sing-box TUIC inbound →
// direct outbound → a local echo server, and back.
//
// It covers:
//   * a TCP echo round trip through a TUIC Connect stream;
//   * UDP relay in each supported mode: `native` (QUIC DATAGRAM),
//     `quic` (Packet frames on QUIC uni streams), and `udp-over-stream`
//     (UoT v2);
//   * wrong-password rejection (auth failure must never produce echoed
//     data or fall through to a direct connection);
//   * domain targets, concurrent pool dials, and real accepted 0-RTT early
//     data against a sing-box inbound with `zero_rtt_handshake`.
//
// Server availability policy — the inverse of the SKIP-by-default suites:
// this test FAILS when sing-box is missing, because a green CI run must
// mean a real TUIC server was exercised. CI installs a pinned sing-box
// (see .github/workflows/test.yml). To skip locally — never in CI — set
// MEOW_TUIC_E2E_ALLOW_SKIP=1; the skip line is loud and explicit.
//
// Binary discovery: `$SINGBOX_BIN` overrides, otherwise `sing-box` must be
// on PATH.
#![cfg(all(feature = "tuic", feature = "listener-mixed"))]

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

/// Pinned sing-box release this suite is validated against. Bump together
/// with the CI install step in .github/workflows/test.yml.
const SINGBOX_VERSION: &str = "1.14.0";
/// TUIC user UUID shared by the client config and the sing-box inbound.
const TEST_UUID: &str = "3c7b0f6e-2f19-4e7a-9f3b-5a1c8d2e6b40";
const TEST_PASSWORD: &str = "tuic-e2e-password";

// ─── sing-box server ──────────────────────────────────────────────────────

/// Locate the sing-box binary: `$SINGBOX_BIN`, then PATH.
fn singbox_binary() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("SINGBOX_BIN") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Some(path);
        }
        panic!("SINGBOX_BIN is set but does not point at a file: {path:?}");
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let exe = if cfg!(windows) {
            dir.join("sing-box.exe")
        } else {
            dir.join("sing-box")
        };
        if exe.is_file() {
            return Some(exe);
        }
    }
    None
}

fn require_singbox() -> Option<PathBuf> {
    match singbox_binary() {
        Some(bin) => Some(bin),
        None => {
            if std::env::var_os("MEOW_TUIC_E2E_ALLOW_SKIP").is_some() {
                eprintln!(
                    "SKIP: sing-box (v{SINGBOX_VERSION}) not found and \
                     MEOW_TUIC_E2E_ALLOW_SKIP is set — real-server TUIC E2E \
                     NOT exercised"
                );
                None
            } else {
                panic!(
                    "sing-box (v{SINGBOX_VERSION}) is required for the real-server \
                     TUIC E2E and was not found (SINGBOX_BIN unset, not on PATH). \
                     Install it from https://github.com/SagerNet/sing-box/releases — \
                     a green CI run must exercise real-server TUIC, so this test \
                     refuses to silently skip. Set MEOW_TUIC_E2E_ALLOW_SKIP=1 \
                     only for a loud local skip."
                )
            }
        }
    }
}

struct SingBoxServer {
    child: Child,
    log_path: PathBuf,
}

impl Drop for SingBoxServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Start `sing-box run` with a TUIC inbound and a direct outbound.
fn start_singbox(
    bin: &Path,
    dir: &Path,
    port: u16,
    front_port: Option<u16>,
    zero_rtt: bool,
) -> SingBoxServer {
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .expect("generate self-signed cert");
    std::fs::write(dir.join("cert.pem"), cert.cert.pem()).expect("write cert");
    std::fs::write(dir.join("key.pem"), cert.key_pair.serialize_pem()).expect("write key");

    let front_inbound = match front_port {
        Some(front_port) => format!(
            r#", {{
    "type": "socks",
    "tag": "socks-front",
    "listen": "127.0.0.1",
    "listen_port": {front_port}
  }}"#
        ),
        None => String::new(),
    };
    let config = format!(
        r#"{{
  "log": {{"level": "info", "output": "singbox.log"}},
  "inbounds": [{{
    "type": "tuic",
    "tag": "tuic-in",
    "listen": "127.0.0.1",
    "listen_port": {port},
    "users": [{{"uuid": "{TEST_UUID}", "password": "{TEST_PASSWORD}"}}],
    "congestion_control": "cubic",
    "zero_rtt_handshake": {zero_rtt},
    "tls": {{"enabled": true, "certificate_path": "cert.pem", "key_path": "key.pem", "alpn": ["h3"]}}
  }}{front_inbound}],
  "outbounds": [{{"type": "direct", "tag": "out"}}]
}}"#
    );
    let config_path = dir.join("singbox.json");
    std::fs::write(&config_path, config).expect("write sing-box config");
    let log_path = dir.join("singbox.log");

    let child = Command::new(bin)
        .arg("run")
        .arg("-c")
        .arg(&config_path)
        .current_dir(dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn sing-box at {bin:?}: {e}"));
    SingBoxServer { child, log_path }
}

fn singbox_log(server: &SingBoxServer) -> String {
    std::fs::read_to_string(&server.log_path).unwrap_or_default()
}

/// Poll until sing-box's TUIC inbound (UDP) logs its bind.
async fn wait_listening(server: &SingBoxServer, port: u16) {
    let needle = format!("udp server started at 127.0.0.1:{port}");
    for _ in 0..100 {
        if singbox_log(server).contains(&needle) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    panic!(
        "sing-box did not listen on 127.0.0.1:{port} within 15s; log:\n{}",
        singbox_log(server)
    );
}

/// Poll until a TCP listener accepts connections (the dialer-proxy front).
async fn wait_tcp_listening(port: u16) {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    for _ in 0..100 {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    panic!("no TCP listener on {addr} within 15s");
}

// ─── meow under test ─────────────────────────────────────────────────────

/// Build meow like `main.rs` does: parse the config, wire the tunnel, and
/// serve a mixed listener on an ephemeral port. `extra` appends extra TUIC
/// node keys (UDP relay mode, wrong password, ...).
async fn start_meow(
    singbox_port: u16,
    password: &str,
    extra: &str,
    front_port: Option<u16>,
) -> SocketAddr {
    let front_proxy = match front_port {
        Some(front_port) => format!(
            "  - name: front\n    type: socks5\n    server: 127.0.0.1\n    port: {front_port}\n    udp: true\n"
        ),
        None => String::new(),
    };
    let yaml = format!(
        r#"
mixed-port: 7890          # inert: the test binds its own ephemeral listener
mode: rule
log-level: warning
ipv6: false
allow-lan: false

proxies:
{front_proxy}  - name: singbox-tuic
    type: tuic
    server: 127.0.0.1
    port: {singbox_port}
    uuid: {TEST_UUID}
    password: {password}
    skip-cert-verify: true
    alpn: [h3]
    {extra}

rules:
  - MATCH,singbox-tuic
"#
    );
    let config = meow_config::load_config_from_str(&yaml)
        .await
        .expect("parse tuic e2e config");
    let tunnel = meow_tunnel::Tunnel::new(std::sync::Arc::clone(&config.dns.resolver));
    tunnel.set_mode(config.general.mode);
    tunnel.update_routing(
        config.proxies,
        config.rules,
        config.sub_rules,
        config.dialer_registry,
    );
    tunnel.spawn_background_tasks();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mixed = meow_listener::MixedListener::new(tunnel, addr, "tuic-e2e".to_string());
    tokio::spawn(async move {
        let _ = mixed.run_on(listener).await;
    });
    addr
}

/// SOCKS5 CONNECT through the mixed listener. Returns the reply code so
/// callers can assert either success (0) or rejection.
async fn socks5_connect_reply(proxy: SocketAddr, target: SocketAddr) -> (u8, TcpStream) {
    let mut stream = TcpStream::connect(proxy).await.expect("connect mixed port");
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await.unwrap();
    assert_eq!(&method, &[0x05, 0x00], "unexpected SOCKS5 greeting reply");
    let mut request = vec![0x05, 0x01, 0x00, 0x01];
    let IpAddr::V4(ip) = target.ip() else {
        panic!("echo target must be IPv4");
    };
    request.extend_from_slice(&ip.octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await.unwrap();
    (reply[1], stream)
}

async fn socks5_connect(proxy: SocketAddr, target: SocketAddr) -> TcpStream {
    let (code, stream) = socks5_connect_reply(proxy, target).await;
    assert_eq!(code, 0x00, "SOCKS5 CONNECT rejected: {code}");
    stream
}

/// SOCKS5 CONNECT with a domain target (ATYP=0x03, no client-side DNS).
async fn socks5_connect_domain(proxy: SocketAddr, host: &str, port: u16) -> TcpStream {
    let mut stream = TcpStream::connect(proxy).await.expect("connect mixed port");
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await.unwrap();
    assert_eq!(&method, &[0x05, 0x00], "unexpected SOCKS5 greeting reply");
    let host = host.as_bytes();
    let mut request = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    request.extend_from_slice(host);
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(
        reply[1], 0x00,
        "SOCKS5 CONNECT (domain) rejected: {}",
        reply[1]
    );
    stream
}

/// A local TCP echo server accepting any number of connections.
async fn start_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    let n = match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

/// A local UDP echo server bound on both loopback families when possible,
/// so a domain target (`localhost`) resolves to whichever family the server
/// dials.
async fn start_udp_echo_server() -> SocketAddr {
    fn spawn_echo(sock: UdpSocket) {
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let _ = sock.send_to(&buf[..n], peer).await;
            }
        });
    }
    for _ in 0..10 {
        let Ok(sock6) = UdpSocket::bind("[::1]:0").await else {
            break;
        };
        let port = sock6.local_addr().unwrap().port();
        if let Ok(sock4) = UdpSocket::bind(("127.0.0.1", port)).await {
            spawn_echo(sock6);
            spawn_echo(sock4);
            return SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        }
    }
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    spawn_echo(sock);
    addr
}

/// SOCKS5 UDP ASSOCIATE through the mixed listener. Returns the control
/// connection (must be kept alive), the local UDP socket, and the relay
/// endpoint the listener handed back.
async fn socks5_udp_associate(proxy: SocketAddr) -> (TcpStream, UdpSocket, SocketAddr) {
    let mut ctrl = TcpStream::connect(proxy).await.expect("connect mixed port");
    ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut method = [0u8; 2];
    ctrl.read_exact(&mut method).await.unwrap();
    assert_eq!(&method, &[0x05, 0x00], "unexpected SOCKS5 greeting reply");
    ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut head = [0u8; 4];
    ctrl.read_exact(&mut head).await.unwrap();
    assert_eq!(head[0], 0x05);
    assert_eq!(head[1], 0x00, "UDP ASSOCIATE rejected: {}", head[1]);
    let bnd = match head[3] {
        0x01 => {
            let mut b = [0u8; 6];
            ctrl.read_exact(&mut b).await.unwrap();
            SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from([b[0], b[1], b[2], b[3]]),
                u16::from_be_bytes([b[4], b[5]]),
            ))
        }
        0x04 => {
            let mut b = [0u8; 18];
            ctrl.read_exact(&mut b).await.unwrap();
            let ip: [u8; 16] = b[..16].try_into().unwrap();
            SocketAddr::new(IpAddr::V6(ip.into()), u16::from_be_bytes([b[16], b[17]]))
        }
        other => panic!("unexpected UDP ASSOCIATE ATYP: {other:#x}"),
    };
    let relay = SocketAddr::new(
        if bnd.ip().is_unspecified() {
            proxy.ip()
        } else {
            bnd.ip()
        },
        bnd.port(),
    );
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    (ctrl, udp, relay)
}

fn udp_request(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let SocketAddr::V4(v4) = target else {
        panic!("echo target must be IPv4");
    };
    let mut out = vec![0, 0, 0, 1];
    out.extend_from_slice(&v4.ip().octets());
    out.extend_from_slice(&v4.port().to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn udp_request_domain(host: &str, port: u16, payload: &[u8]) -> Vec<u8> {
    let host = host.as_bytes();
    let mut out = vec![0, 0, 0, 0x03, host.len() as u8];
    out.extend_from_slice(host);
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn parse_udp_response(buf: &[u8]) -> Vec<u8> {
    assert!(buf.len() >= 4, "short UDP response");
    let header = match buf[3] {
        0x01 => 4 + 4 + 2,
        0x04 => 4 + 16 + 2,
        0x03 => {
            let len = buf[4] as usize;
            4 + 1 + len + 2
        }
        other => panic!("unexpected UDP response ATYP: {other:#x}"),
    };
    assert!(buf.len() >= header, "short UDP response header");
    buf[header..].to_vec()
}

/// One UDP echo round trip through a SOCKS5 UDP association.
async fn udp_roundtrip(mixed: SocketAddr, echo: SocketAddr, payload: &[u8]) {
    let (_ctrl, udp, relay) = socks5_udp_associate(mixed).await;
    let req = udp_request(echo, payload);
    udp.send_to(&req, relay).await.expect("send UDP request");
    let mut buf = vec![0u8; 65535];
    let (n, from) = tokio::time::timeout(Duration::from_secs(10), udp.recv_from(&mut buf))
        .await
        .expect("UDP response timed out")
        .expect("receive UDP response");
    assert_eq!(from, relay, "unexpected UDP response source");
    assert_eq!(parse_udp_response(&buf[..n]), payload);
}

async fn udp_domain_roundtrip(
    mixed: SocketAddr,
    server: &SingBoxServer,
    host: &str,
    port: u16,
    payload: &[u8],
) {
    let (_ctrl, udp, relay) = socks5_udp_associate(mixed).await;
    let req = udp_request_domain(host, port, payload);
    udp.send_to(&req, relay)
        .await
        .expect("send UDP domain request");
    let mut buf = vec![0u8; 65535];
    let (n, from) = tokio::time::timeout(Duration::from_secs(10), udp.recv_from(&mut buf))
        .await
        .unwrap_or_else(|_| {
            panic!(
                "UDP domain response timed out; sing-box log:\n{}",
                singbox_log(server)
            )
        })
        .expect("receive UDP domain response");
    assert_eq!(from, relay, "unexpected UDP response source");
    assert_eq!(parse_udp_response(&buf[..n]), payload);
}

fn free_udp_port() -> u16 {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};
    static USED: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
    let used = USED.get_or_init(|| Mutex::new(HashSet::new()));
    loop {
        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .expect("bind ephemeral UDP port")
            .local_addr()
            .expect("local addr")
            .port();
        if used.lock().unwrap().insert(port) {
            return port;
        }
    }
}

fn free_tcp_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral TCP port")
        .local_addr()
        .expect("local addr")
        .port()
}

fn pattern(total: usize) -> Vec<u8> {
    let block: Vec<u8> = (0..64 * 1024).map(|i| (i * 31 % 251) as u8).collect();
    let mut out = Vec::with_capacity(total);
    while out.len() < total {
        let take = block.len().min(total - out.len());
        out.extend_from_slice(&block[..take]);
    }
    out
}

// ─── tests ───────────────────────────────────────────────────────────────

#[tokio::test]
async fn tcp_round_trip_through_real_tuic_server() {
    let Some(bin) = require_singbox() else {
        return;
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let singbox_port = free_udp_port();
    let server = start_singbox(&bin, dir.path(), singbox_port, None, false);
    wait_listening(&server, singbox_port).await;

    let echo = start_echo_server().await;
    let mixed = start_meow(singbox_port, TEST_PASSWORD, "", None).await;

    let total = 256 * 1024;
    let payload = pattern(total);
    let conn = socks5_connect(mixed, echo).await;
    let (mut reader_half, mut writer_half) = conn.into_split();
    let reader = tokio::spawn(async move {
        let mut received = vec![0u8; total];
        reader_half
            .read_exact(&mut received)
            .await
            .expect("bulk echo must come back through the real TUIC server");
        received
    });
    writer_half
        .write_all(&payload)
        .await
        .expect("bulk write accepted by TUIC server");
    let received = tokio::time::timeout(Duration::from_secs(30), reader)
        .await
        .expect("echo roundtrip timed out")
        .expect("reader task panicked");
    assert_eq!(received, payload, "echo payload corrupted over TUIC");
}

#[tokio::test]
async fn udp_native_round_trip_through_real_tuic_server() {
    let Some(bin) = require_singbox() else {
        return;
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let singbox_port = free_udp_port();
    let server = start_singbox(&bin, dir.path(), singbox_port, None, false);
    wait_listening(&server, singbox_port).await;

    let echo = start_udp_echo_server().await;
    let mixed = start_meow(singbox_port, TEST_PASSWORD, "udp-relay-mode: native", None).await;

    udp_roundtrip(mixed, echo, b"hello tuic native udp").await;
    udp_roundtrip(mixed, echo, &pattern(4000)).await;
}

#[tokio::test]
async fn udp_quic_relay_mode_round_trip_through_real_tuic_server() {
    let Some(bin) = require_singbox() else {
        return;
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let singbox_port = free_udp_port();
    let server = start_singbox(&bin, dir.path(), singbox_port, None, false);
    wait_listening(&server, singbox_port).await;

    let echo = start_udp_echo_server().await;
    let mixed = start_meow(singbox_port, TEST_PASSWORD, "udp-relay-mode: quic", None).await;

    udp_roundtrip(mixed, echo, b"hello tuic stream udp").await;
}

#[tokio::test]
async fn udp_over_stream_v2_round_trip_through_real_tuic_server() {
    let Some(bin) = require_singbox() else {
        return;
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let singbox_port = free_udp_port();
    let server = start_singbox(&bin, dir.path(), singbox_port, None, false);
    wait_listening(&server, singbox_port).await;

    let echo = start_udp_echo_server().await;
    let mixed = start_meow(
        singbox_port,
        TEST_PASSWORD,
        "udp-over-stream: true\n    udp-over-stream-version: 2",
        None,
    )
    .await;

    udp_roundtrip(mixed, echo, b"hello tuic uot v2").await;
    udp_roundtrip(mixed, echo, &pattern(3000)).await;
}

/// Sequential dials rotate across the two pooled QUIC slots; with
/// `reduce-rtt` the second connection can resume the cached TLS session.
#[tokio::test]
async fn reduce_rtt_connection_pool_round_trips() {
    let Some(bin) = require_singbox() else {
        return;
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let singbox_port = free_udp_port();
    let server = start_singbox(&bin, dir.path(), singbox_port, None, false);
    wait_listening(&server, singbox_port).await;

    let echo = start_echo_server().await;
    let udp_echo = start_udp_echo_server().await;
    let mixed = start_meow(singbox_port, TEST_PASSWORD, "reduce-rtt: true", None).await;

    for round in 0..4u8 {
        let payload = pattern(8 * 1024);
        let mut conn = socks5_connect(mixed, echo).await;
        tokio::time::timeout(Duration::from_secs(20), async move {
            conn.write_all(&payload).await.expect("write");
            let mut received = vec![0u8; payload.len()];
            conn.read_exact(&mut received).await.expect("read");
            assert_eq!(received, payload, "reduce-rtt round {round}");
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "reduce-rtt round {round} timed out; sing-box log:\n{}",
                singbox_log(&server)
            )
        });
    }
    // The server does not enable 0-RTT here; a cached ticket must still
    // complete UDP sessions over the next pooled connection without
    // dropping the first datagrams.
    udp_roundtrip(mixed, udp_echo, b"reduce-rtt udp after cached ticket").await;
}

/// A `dialer-proxy` front carries the TUIC QUIC endpoint over its UDP
/// association: both TCP and UDP flows must reach the real TUIC server
/// through the front.
#[tokio::test]
async fn dialer_proxy_udp_association_round_trip() {
    let Some(bin) = require_singbox() else {
        return;
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let singbox_port = free_udp_port();
    let front_port = free_tcp_port();
    let server = start_singbox(&bin, dir.path(), singbox_port, Some(front_port), false);
    wait_listening(&server, singbox_port).await;
    wait_tcp_listening(front_port).await;

    let echo = start_echo_server().await;
    let udp_echo = start_udp_echo_server().await;
    let mixed = start_meow(
        singbox_port,
        TEST_PASSWORD,
        "dialer-proxy: front",
        Some(front_port),
    )
    .await;

    let mut conn = socks5_connect(mixed, echo).await;
    let payload = pattern(16 * 1024);
    tokio::time::timeout(Duration::from_secs(20), async {
        conn.write_all(&payload).await.expect("write");
        let mut received = vec![0u8; payload.len()];
        conn.read_exact(&mut received).await.expect("read");
        assert_eq!(received, payload);
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "TCP via dialer-proxy timed out; sing-box log:\n{}",
            singbox_log(&server)
        )
    });
    udp_roundtrip(mixed, udp_echo, b"tuic through dialer-proxy").await;
}

/// Subscriptions address targets by domain: the server must resolve the
/// CONNECT/Packet address, not the client.
#[tokio::test]
async fn domain_targets_round_trip_through_real_tuic_server() {
    let Some(bin) = require_singbox() else {
        return;
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let singbox_port = free_udp_port();
    let server = start_singbox(&bin, dir.path(), singbox_port, None, false);
    wait_listening(&server, singbox_port).await;

    let echo = start_echo_server().await;
    let udp_echo = start_udp_echo_server().await;
    let mixed = start_meow(singbox_port, TEST_PASSWORD, "", None).await;

    let mut conn = socks5_connect_domain(mixed, "localhost", echo.port()).await;
    let payload = pattern(16 * 1024);
    tokio::time::timeout(Duration::from_secs(20), async {
        conn.write_all(&payload).await.expect("write domain TCP");
        let mut received = vec![0u8; payload.len()];
        conn.read_exact(&mut received)
            .await
            .expect("read domain TCP");
        assert_eq!(received, payload);
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "domain TCP timed out; sing-box log:\n{}",
            singbox_log(&server)
        )
    });
    udp_domain_roundtrip(mixed, &server, "localhost", udp_echo.port(), b"domain udp").await;

    let mixed_uot = start_meow(
        singbox_port,
        TEST_PASSWORD,
        "udp-over-stream: true\n    udp-over-stream-version: 2",
        None,
    )
    .await;
    udp_domain_roundtrip(
        mixed_uot,
        &server,
        "localhost",
        udp_echo.port(),
        b"domain uot",
    )
    .await;
}

fn uuid_bytes() -> [u8; 16] {
    let compact: String = TEST_UUID.chars().filter(|c| *c != '-').collect();
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&compact[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

fn direct_client_cfg(port: u16, zero_rtt: bool) -> meow_proxy::tuic::Config {
    meow_proxy::tuic::Config {
        server_addr: format!("127.0.0.1:{port}"),
        server_ip: None,
        server_name: "localhost".into(),
        disable_sni: false,
        uuid: uuid_bytes(),
        password: TEST_PASSWORD.into(),
        insecure: true,
        alpn: vec![b"h3".to_vec()],
        congestion_control: "cubic".into(),
        udp_relay_mode: meow_proxy::tuic::UdpRelayMode::Native,
        zero_rtt,
        heartbeat_interval: Duration::from_secs(10),
        request_timeout: Duration::from_secs(5),
    }
}

async fn echo_tcp(stream: &mut meow_proxy::tuic::DuplexStream, payload: &[u8]) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::time::timeout(Duration::from_secs(15), async {
        stream.write_all(payload).await.expect("write");
        let mut got = vec![0u8; payload.len()];
        stream.read_exact(&mut got).await.expect("read");
        assert_eq!(got, payload);
    })
    .await
    .expect("echo timed out");
}

/// A cached TLS ticket must drive real QUIC 0-RTT early data on the second
/// pooled connection against a sing-box inbound with `zero_rtt_handshake`.
/// Concurrent dials against an empty pool must serialize per slot rather
/// than overwriting a live driver and aborting active streams.
#[tokio::test]
async fn concurrent_tcp_dials_survive_pool_races() {
    let Some(bin) = require_singbox() else {
        return;
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let singbox_port = free_udp_port();
    let server = start_singbox(&bin, dir.path(), singbox_port, None, false);
    wait_listening(&server, singbox_port).await;
    let echo = start_echo_server().await;
    let mixed = start_meow(singbox_port, TEST_PASSWORD, "", None).await;

    let mut tasks = Vec::new();
    for i in 0..16u8 {
        tasks.push(tokio::spawn(async move {
            let mut conn = socks5_connect(mixed, echo).await;
            let payload = pattern(8 * 1024 + i as usize);
            tokio::time::timeout(Duration::from_secs(20), async {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                conn.write_all(&payload).await.expect("write");
                let mut got = vec![0u8; payload.len()];
                conn.read_exact(&mut got).await.expect("read");
                assert_eq!(got, payload, "task {i}");
            })
            .await
            .unwrap_or_else(|_| panic!("concurrent echo {i} timed out"));
        }));
    }
    for task in tasks {
        task.await.expect("concurrent echo task panicked");
    }
}

#[tokio::test]
async fn reduce_rtt_uses_real_early_data() {
    let Some(bin) = require_singbox() else {
        return;
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let singbox_port = free_udp_port();
    let server = start_singbox(&bin, dir.path(), singbox_port, None, true);
    wait_listening(&server, singbox_port).await;
    let echo = start_echo_server().await;
    let client = meow_proxy::tuic::TuicClient::new(direct_client_cfg(singbox_port, true), 2);
    let target = meow_proxy::tuic::Target::Ip(echo);

    let mut first = client.tcp_connect(&target).await.expect("first connect");
    echo_tcp(&mut first, b"warm session ticket").await;
    drop(first);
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

    let mut second = client.tcp_connect(&target).await.expect("second connect");
    echo_tcp(&mut second, &pattern(8 * 1024)).await;
    let mut early = false;
    for _ in 0..200 {
        if client.last_connection_early_data() {
            early = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        early,
        "second connection must use accepted 0-RTT early data"
    );
}

#[tokio::test]
async fn wrong_password_is_rejected() {
    let Some(bin) = require_singbox() else {
        return;
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let singbox_port = free_udp_port();
    let server = start_singbox(&bin, dir.path(), singbox_port, None, false);
    wait_listening(&server, singbox_port).await;

    let echo = start_echo_server().await;
    let mixed = start_meow(singbox_port, "wrong-password", "", None).await;

    let (code, mut stream) = socks5_connect_reply(mixed, echo).await;
    if code == 0x00 {
        // Some SOCKS5 paths reply before the upstream dial completes; the
        // auth failure must then surface as a closed/erroring stream, never
        // as a successful echo.
        let _ = stream.write_all(b"ping").await;
        let mut buf = [0u8; 4];
        let res = tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut buf)).await;
        assert!(
            matches!(res, Ok(Err(_))),
            "wrong TUIC password must close/fail the stream within timeout, got {res:?}"
        );
    } else {
        assert_ne!(code, 0x00, "wrong TUIC password must be rejected");
    }
}
