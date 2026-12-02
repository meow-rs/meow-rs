#![cfg(feature = "trojan")]
//! Integration tests for the Trojan adapter.
//!
//! Uses an embedded mock Trojan server with a self-signed certificate.
//! No external binaries required.

use meow_common::{MeowError, Metadata, Network, ProxyAdapter};
use meow_proxy::TrojanAdapter;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{timeout, Duration};

const TROJAN_PASSWORD: &str = "test-trojan-password";
const TIMEOUT: Duration = Duration::from_secs(10);

fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Generate a self-signed cert for "localhost" using rcgen.
fn generate_self_signed_cert() -> (
    rustls::pki_types::CertificateDer<'static>,
    rustls::pki_types::PrivateKeyDer<'static>,
) {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = rustls::pki_types::CertificateDer::from(ck.cert.der().to_vec());
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()),
    );
    (cert_der, key_der)
}

/// Start a TCP echo server.
async fn start_tcp_echo_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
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
    (addr, handle)
}

/// Compute Trojan hex password (SHA-224).
fn trojan_hex_password(password: &str) -> String {
    use sha2::{Digest, Sha224};
    let mut hasher = Sha224::new();
    hasher.update(password.as_bytes());
    hex::encode(hasher.finalize())
}

/// Read a SOCKS5-style address from a reader.
async fn read_socks5_addr<R: AsyncReadExt + Unpin>(reader: &mut R) -> SocketAddr {
    let mut atyp = [0u8; 1];
    reader.read_exact(&mut atyp).await.unwrap();
    match atyp[0] {
        0x01 => {
            let mut ip = [0u8; 4];
            reader.read_exact(&mut ip).await.unwrap();
            let mut port = [0u8; 2];
            reader.read_exact(&mut port).await.unwrap();
            SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), u16::from_be_bytes(port))
        }
        0x04 => {
            let mut ip = [0u8; 16];
            reader.read_exact(&mut ip).await.unwrap();
            let mut port = [0u8; 2];
            reader.read_exact(&mut port).await.unwrap();
            SocketAddr::new(
                IpAddr::V6(std::net::Ipv6Addr::from(ip)),
                u16::from_be_bytes(port),
            )
        }
        0x03 => {
            let mut len = [0u8; 1];
            reader.read_exact(&mut len).await.unwrap();
            let mut domain = vec![0u8; len[0] as usize];
            reader.read_exact(&mut domain).await.unwrap();
            let mut port = [0u8; 2];
            reader.read_exact(&mut port).await.unwrap();
            let domain_str = String::from_utf8_lossy(&domain);
            let ip = if domain_str == "localhost" {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                panic!("mock server cannot resolve domain: {domain_str}");
            };
            SocketAddr::new(ip, u16::from_be_bytes(port))
        }
        _ => panic!("unknown ATYP: {}", atyp[0]),
    }
}

/// Start a mock Trojan server with self-signed TLS.
///
/// Handles CMD=0x01 (TCP CONNECT) by relaying to the target address.
async fn start_mock_trojan_server(
    cert_der: rustls::pki_types::CertificateDer<'static>,
    key_der: rustls::pki_types::PrivateKeyDer<'static>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let tls_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let expected_hex = trojan_hex_password(TROJAN_PASSWORD);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let expected_hex = expected_hex.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    eprintln!("mock trojan: TLS accept error");
                    return;
                };

                // Read Trojan header: 56-byte hex password
                let mut password_buf = [0u8; 56];
                tls.read_exact(&mut password_buf).await.unwrap();
                let received_hex = String::from_utf8_lossy(&password_buf);
                assert_eq!(received_hex.as_ref(), expected_hex.as_str());

                // CRLF
                let mut crlf = [0u8; 2];
                tls.read_exact(&mut crlf).await.unwrap();
                assert_eq!(&crlf, b"\r\n");

                // CMD
                let mut cmd = [0u8; 1];
                tls.read_exact(&mut cmd).await.unwrap();

                // Target address
                let target_addr = read_socks5_addr(&mut tls).await;

                // Trailing CRLF
                let mut crlf2 = [0u8; 2];
                tls.read_exact(&mut crlf2).await.unwrap();
                assert_eq!(&crlf2, b"\r\n");

                match cmd[0] {
                    0x01 => {
                        // TCP relay
                        let mut target = TcpStream::connect(target_addr).await.unwrap();
                        let _ = tokio::io::copy_bidirectional(&mut tls, &mut target).await;
                    }
                    0x03 => {
                        // UDP_ASSOCIATE: pump per-packet frames in both
                        // directions over the TLS stream.  `target_addr` from
                        // the request header is informational; each datagram
                        // names its own destination.
                        run_mock_udp_associate(tls).await;
                    }
                    other => {
                        eprintln!("mock trojan: unsupported cmd: {other}");
                    }
                }
            });
        }
    });

    (addr, handle)
}

/// Read one SOCKS5 address surfacing IO errors cleanly (the TCP-test
/// `read_socks5_addr` helper above panics, which is fine inside a steady
/// stream but noisy when the UDP-relay test tears down the TLS pipe).
async fn try_read_socks5_addr<R: AsyncReadExt + Unpin>(
    reader: &mut R,
) -> std::io::Result<SocketAddr> {
    let mut atyp = [0u8; 1];
    reader.read_exact(&mut atyp).await?;
    match atyp[0] {
        0x01 => {
            let mut ip = [0u8; 4];
            reader.read_exact(&mut ip).await?;
            let mut port = [0u8; 2];
            reader.read_exact(&mut port).await?;
            Ok(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(ip)),
                u16::from_be_bytes(port),
            ))
        }
        0x04 => {
            let mut ip = [0u8; 16];
            reader.read_exact(&mut ip).await?;
            let mut port = [0u8; 2];
            reader.read_exact(&mut port).await?;
            Ok(SocketAddr::new(
                IpAddr::V6(std::net::Ipv6Addr::from(ip)),
                u16::from_be_bytes(port),
            ))
        }
        0x03 => {
            let mut len = [0u8; 1];
            reader.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            reader.read_exact(&mut domain).await?;
            let mut port = [0u8; 2];
            reader.read_exact(&mut port).await?;
            // Best-effort: parse domain as IP literal; otherwise use UNSPEC.
            let s = String::from_utf8_lossy(&domain);
            let ip: IpAddr = s.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            Ok(SocketAddr::new(ip, u16::from_be_bytes(port)))
        }
        other => Err(std::io::Error::other(format!("unknown ATYP {other:#x}"))),
    }
}

/// Read one Trojan UDP frame
/// (`ATYP | ADDR | PORT | LEN(u16 BE) | CRLF | PAYLOAD`) from the TLS stream
/// and return the decoded destination plus the payload bytes.
async fn read_trojan_udp_frame<R: AsyncReadExt + Unpin>(
    reader: &mut R,
) -> std::io::Result<(SocketAddr, Vec<u8>)> {
    let addr = try_read_socks5_addr(reader).await?;
    let mut len_bytes = [0u8; 2];
    reader.read_exact(&mut len_bytes).await?;
    let length = u16::from_be_bytes(len_bytes) as usize;
    let mut crlf = [0u8; 2];
    reader.read_exact(&mut crlf).await?;
    if &crlf != b"\r\n" {
        return Err(std::io::Error::other("trojan udp: missing CRLF"));
    }
    let mut payload = vec![0u8; length];
    reader.read_exact(&mut payload).await?;
    Ok((addr, payload))
}

/// Write one Trojan UDP frame to the TLS stream.
async fn write_trojan_udp_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    addr: SocketAddr,
    payload: &[u8],
) -> std::io::Result<()> {
    let mut frame = Vec::with_capacity(payload.len() + 23);
    match addr.ip() {
        IpAddr::V4(v4) => {
            frame.push(0x01);
            frame.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            frame.push(0x04);
            frame.extend_from_slice(&v6.octets());
        }
    }
    frame.extend_from_slice(&addr.port().to_be_bytes());
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(b"\r\n");
    frame.extend_from_slice(payload);
    writer.write_all(&frame).await?;
    writer.flush().await
}

/// Mock UDP_ASSOCIATE handler:
///   * Reads framed UDP packets from the TLS stream.
///   * Forwards each payload to the destination over a real UDP socket
///     (single shared socket, like a Trojan server's "back end").
///   * Echoes any inbound UDP datagrams back over the TLS stream framed with
///     the source address.
async fn run_mock_udp_associate<S>(tls: S)
where
    S: AsyncReadExt + AsyncWriteExt + Unpin + Send + 'static,
{
    let (mut tls_r, mut tls_w) = tokio::io::split(tls);
    let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());

    // tls -> udp: forward each frame to its named destination.
    let udp_send = Arc::clone(&udp);
    let send_task = tokio::spawn(async move {
        while let Ok((addr, payload)) = read_trojan_udp_frame(&mut tls_r).await {
            if udp_send.send_to(&payload, addr).await.is_err() {
                break;
            }
        }
    });

    // udp -> tls: every reply is wrapped back into a frame.
    let recv_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let Ok((n, peer)) = udp.recv_from(&mut buf).await else {
                break;
            };
            if write_trojan_udp_frame(&mut tls_w, peer, &buf[..n])
                .await
                .is_err()
            {
                break;
            }
        }
    });

    let _ = send_task.await;
    recv_task.abort();
}

#[tokio::test]
async fn test_trojan_tcp_relay() {
    install_crypto_provider();

    // Generate self-signed cert
    let (cert_der, key_der) = generate_self_signed_cert();

    // Start echo server and mock trojan server
    let (echo_addr, _echo_handle) = start_tcp_echo_server().await;
    let (trojan_addr, _trojan_handle) = start_mock_trojan_server(cert_der, key_der).await;

    // Create adapter with skip_verify=true
    let adapter = TrojanAdapter::new(
        "test-trojan",
        "127.0.0.1",
        trojan_addr.port(),
        TROJAN_PASSWORD,
        "localhost", // SNI
        true,        // skip_verify
        false,       // udp
        std::sync::Arc::new(meow_proxy::dialer::DirectDialer),
    );

    // Build metadata pointing to the echo server
    let metadata = Metadata {
        network: Network::Tcp,
        dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        dst_port: echo_addr.port(),
        ..Default::default()
    };

    // Dial TCP through the Trojan proxy
    let result = timeout(TIMEOUT, adapter.dial_tcp(&metadata)).await;
    let mut conn = result
        .expect("TCP dial timed out")
        .expect("TCP dial failed");

    // Write and read back
    let payload = b"hello trojan tcp";
    conn.write_all(payload).await.expect("TCP write failed");
    conn.flush().await.expect("TCP flush failed");

    let mut buf = vec![0u8; payload.len()];
    conn.read_exact(&mut buf)
        .await
        .expect("TCP read_exact failed");
    assert_eq!(&buf, payload, "TCP echo mismatch");

    // Second round
    let payload2 = b"second trojan message";
    conn.write_all(payload2).await.expect("TCP write2 failed");
    conn.flush().await.expect("TCP flush2 failed");

    let mut buf2 = vec![0u8; payload2.len()];
    conn.read_exact(&mut buf2)
        .await
        .expect("TCP read_exact2 failed");
    assert_eq!(&buf2, payload2, "TCP echo mismatch round 2");
}

#[tokio::test]
async fn test_trojan_tcp_large_payload() {
    install_crypto_provider();

    let (cert_der, key_der) = generate_self_signed_cert();
    let (echo_addr, _echo_handle) = start_tcp_echo_server().await;
    let (trojan_addr, _trojan_handle) = start_mock_trojan_server(cert_der, key_der).await;

    let adapter = TrojanAdapter::new(
        "test-trojan",
        "127.0.0.1",
        trojan_addr.port(),
        TROJAN_PASSWORD,
        "localhost",
        true,
        false,
        std::sync::Arc::new(meow_proxy::dialer::DirectDialer),
    );

    let metadata = Metadata {
        network: Network::Tcp,
        dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        dst_port: echo_addr.port(),
        ..Default::default()
    };

    let result = timeout(TIMEOUT, adapter.dial_tcp(&metadata)).await;
    let mut conn = result
        .expect("TCP dial timed out")
        .expect("TCP dial failed");

    // Send a larger payload (64KB)
    let payload: Vec<u8> = (0..65536).map(|i| (i % 256) as u8).collect();
    conn.write_all(&payload).await.expect("TCP write failed");
    conn.flush().await.expect("TCP flush failed");

    let mut buf = vec![0u8; payload.len()];
    conn.read_exact(&mut buf)
        .await
        .expect("TCP read_exact failed");
    assert_eq!(buf, payload, "large payload echo mismatch");
}

// ─── UDP relay tests ─────────────────────────────────────────────────────────

/// UDP echo server: every datagram bounces back to its sender.
async fn start_udp_echo_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            if socket.send_to(&buf[..n], peer).await.is_err() {
                break;
            }
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn test_trojan_udp_echo() {
    install_crypto_provider();

    let (cert_der, key_der) = generate_self_signed_cert();
    let (echo_addr, _echo_handle) = start_udp_echo_server().await;
    let (trojan_addr, _trojan_handle) = start_mock_trojan_server(cert_der, key_der).await;

    // udp=true so dial_udp succeeds.
    let adapter = TrojanAdapter::new(
        "test-trojan-udp",
        "127.0.0.1",
        trojan_addr.port(),
        TROJAN_PASSWORD,
        "localhost",
        true,
        true,
        std::sync::Arc::new(meow_proxy::dialer::DirectDialer),
    );

    // The CMD=0x03 header carries a placeholder destination (the echo server),
    // but every actual datagram below targets `echo_addr` independently.
    let metadata = Metadata {
        network: Network::Udp,
        dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        dst_port: echo_addr.port(),
        ..Default::default()
    };

    let pc = timeout(TIMEOUT, adapter.dial_udp(&metadata))
        .await
        .expect("UDP dial timed out")
        .expect("UDP dial failed");

    // Round-trip a few packets.
    let payloads: [&[u8]; 3] = [
        b"hello trojan udp",
        b"second packet",
        b"third packet with a slightly longer payload to test framing",
    ];

    for p in &payloads {
        let n = timeout(TIMEOUT, pc.write_packet(p, &echo_addr))
            .await
            .expect("write_packet timed out")
            .expect("write_packet failed");
        assert_eq!(n, p.len());

        let mut buf = vec![0u8; 4096];
        let (n, from) = timeout(TIMEOUT, pc.read_packet(&mut buf))
            .await
            .expect("read_packet timed out")
            .expect("read_packet failed");
        assert_eq!(&buf[..n], *p, "UDP echo payload mismatch");
        // The mock server echoes the *peer* address (the UDP echo server's
        // local address), so the port must match.  IP may be 127.0.0.1 or
        // the literal 0.0.0.0 placeholder on some platforms, so check port.
        assert_eq!(from.port(), echo_addr.port(), "UDP echo source port");
    }
}

#[tokio::test]
async fn test_trojan_udp_multi_destination() {
    install_crypto_provider();

    let (cert_der, key_der) = generate_self_signed_cert();
    let (echo_a, _ha) = start_udp_echo_server().await;
    let (echo_b, _hb) = start_udp_echo_server().await;
    let (trojan_addr, _trojan_handle) = start_mock_trojan_server(cert_der, key_der).await;

    let adapter = TrojanAdapter::new(
        "test-trojan-udp-multi",
        "127.0.0.1",
        trojan_addr.port(),
        TROJAN_PASSWORD,
        "localhost",
        true,
        true,
        std::sync::Arc::new(meow_proxy::dialer::DirectDialer),
    );

    let metadata = Metadata {
        network: Network::Udp,
        dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        dst_port: echo_a.port(),
        ..Default::default()
    };

    let pc = timeout(TIMEOUT, adapter.dial_udp(&metadata))
        .await
        .expect("UDP dial timed out")
        .expect("UDP dial failed");

    // Send to A and B over the same packet conn; the server must route each
    // datagram to its individual destination.
    pc.write_packet(b"to-a", &echo_a).await.unwrap();
    pc.write_packet(b"to-b", &echo_b).await.unwrap();

    // Both echoes should come back; order is not guaranteed.
    let mut got = Vec::new();
    for _ in 0..2 {
        let mut buf = vec![0u8; 1024];
        let (n, from) = timeout(TIMEOUT, pc.read_packet(&mut buf))
            .await
            .expect("read_packet timed out")
            .expect("read_packet failed");
        got.push((from.port(), buf[..n].to_vec()));
    }
    let expect_a = (echo_a.port(), b"to-a".to_vec());
    let expect_b = (echo_b.port(), b"to-b".to_vec());
    assert!(
        got.contains(&expect_a) && got.contains(&expect_b),
        "expected echoes from both servers, got {got:?}"
    );
}

#[tokio::test]
async fn test_trojan_udp_disabled_returns_not_supported() {
    install_crypto_provider();

    // udp=false → dial_udp must reject without opening a TLS connection.
    let adapter = TrojanAdapter::new(
        "test-trojan-noudp",
        "127.0.0.1",
        1, // unreachable port — proves we never tried to dial
        TROJAN_PASSWORD,
        "localhost",
        true,
        false,
        std::sync::Arc::new(meow_proxy::dialer::DirectDialer),
    );

    let metadata = Metadata {
        network: Network::Udp,
        dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        dst_port: 53,
        ..Default::default()
    };

    match adapter.dial_udp(&metadata).await {
        Ok(_) => panic!("dial_udp should fail when udp is disabled"),
        Err(MeowError::NotSupported(_)) => {}
        Err(other) => panic!("expected NotSupported, got {other:?}"),
    }
}

/// Issue #570 — `connect_over` must run the adapter's own TLS layer plus the
/// Trojan password/CONNECT header on the caller-supplied stream. The mock
/// terminates TLS (`acceptor.accept`), so a plaintext Trojan header would
/// fail the handshake outright.
#[tokio::test]
async fn test_trojan_connect_over_runs_tls_and_handshake() {
    install_crypto_provider();

    let (cert_der, key_der) = generate_self_signed_cert();
    let (echo_addr, _echo_handle) = start_tcp_echo_server().await;
    let (trojan_addr, _trojan_handle) = start_mock_trojan_server(cert_der, key_der).await;

    let adapter = TrojanAdapter::new(
        "test-trojan-relay",
        "127.0.0.1",
        trojan_addr.port(),
        TROJAN_PASSWORD,
        "localhost",
        true,
        false,
        std::sync::Arc::new(meow_proxy::dialer::DirectDialer),
    );

    // Relay hop-0 leg: plain TCP already connected to the Trojan server.
    let upstream = TcpStream::connect(trojan_addr).await.unwrap();
    let metadata = Metadata {
        network: Network::Tcp,
        dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        dst_port: echo_addr.port(),
        ..Default::default()
    };

    let mut conn = timeout(TIMEOUT, adapter.connect_over(Box::new(upstream), &metadata))
        .await
        .expect("connect_over timed out")
        .expect("connect_over failed");

    let payload = b"trojan over relay-supplied stream";
    conn.write_all(payload).await.expect("write failed");
    conn.flush().await.expect("flush failed");
    let mut buf = vec![0u8; payload.len()];
    conn.read_exact(&mut buf).await.expect("read_exact failed");
    assert_eq!(&buf, payload, "echo mismatch through connect_over");
}

// ─── WebSocket transport (issue #1034) ──────────────────────────────────────
//
// These fixtures terminate TLS first and then run a real RFC 6455 acceptor
// inside the encrypted stream.  The byte-stream adapter below deliberately
// reassembles arbitrary binary-message boundaries: passing these tests proves
// the Trojan codec sees one continuous stream, not merely that a WS echo can
// move bytes.
mod ws {
    use super::{
        generate_self_signed_cert, install_crypto_provider, read_socks5_addr,
        run_mock_udp_associate, start_tcp_echo_server, start_udp_echo_server, trojan_hex_password,
        TIMEOUT, TROJAN_PASSWORD,
    };
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use bytes::Bytes;
    use futures::{Sink, Stream};
    use meow_common::{MeowError, Metadata, Network, ProxyAdapter};
    use meow_proxy::dialer::{DirectDialer, TcpDialer};
    use meow_proxy::{TrojanAdapter, TrojanTransportMode};
    use meow_transport::tls::{TlsConfig, TlsLayer};
    use meow_transport::ws::{WsConfig, WsLayer};
    use std::collections::HashMap;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{ready, Context, Poll};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::{sleep, timeout, Duration};
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::WebSocketStream;

    /// Minimal test-side message→byte-stream adapter.  Writes are optionally
    /// chunk-split so UDP records cross WS message boundaries; reads accept
    /// either split or coalesced messages as one byte stream.
    struct WsByteStream<S> {
        ws: WebSocketStream<S>,
        read_buf: Bytes,
        read_pos: usize,
        write_chunk: usize,
        close_seen: Option<Arc<AtomicBool>>,
    }

    impl<S> WsByteStream<S> {
        fn new(
            ws: WebSocketStream<S>,
            initial_read: Vec<u8>,
            write_chunk: usize,
            close_seen: Arc<AtomicBool>,
        ) -> Self {
            Self {
                ws,
                read_buf: Bytes::from(initial_read),
                read_pos: 0,
                write_chunk: write_chunk.max(1),
                close_seen: Some(close_seen),
            }
        }
    }

    fn tungstenite_io(error: tokio_tungstenite::tungstenite::Error) -> io::Error {
        match error {
            tokio_tungstenite::tungstenite::Error::Io(error) => error,
            error => io::Error::other(error),
        }
    }

    impl<S> AsyncRead for WsByteStream<S>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            loop {
                if self.read_pos < self.read_buf.len() {
                    let available = &self.read_buf[self.read_pos..];
                    let n = available.len().min(buf.remaining());
                    buf.put_slice(&available[..n]);
                    self.read_pos += n;
                    if self.read_pos == self.read_buf.len() {
                        self.read_buf = Bytes::new();
                        self.read_pos = 0;
                    }
                    return Poll::Ready(Ok(()));
                }

                let message = ready!(Pin::new(&mut self.ws).poll_next(cx));
                match message {
                    Some(Ok(Message::Binary(data))) => {
                        self.read_buf = data;
                        self.read_pos = 0;
                    }
                    Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {}
                    Some(Ok(Message::Text(_))) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "trojan ws test server received text",
                        )));
                    }
                    Some(Ok(Message::Close(_))) => {
                        if let Some(seen) = &self.close_seen {
                            seen.store(true, Ordering::Relaxed);
                        }
                        return Poll::Ready(Ok(()));
                    }
                    Some(Err(error)) => return Poll::Ready(Err(tungstenite_io(error))),
                    None => return Poll::Ready(Ok(())),
                }
            }
        }
    }

    impl<S> AsyncWrite for WsByteStream<S>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            ready!(Pin::new(&mut self.ws).poll_ready(cx)).map_err(tungstenite_io)?;
            let accepted = buf.len().min(self.write_chunk);
            Pin::new(&mut self.ws)
                .start_send(Message::Binary(Bytes::copy_from_slice(&buf[..accepted])))
                .map_err(tungstenite_io)?;
            Poll::Ready(Ok(accepted))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.ws)
                .poll_flush(cx)
                .map_err(tungstenite_io)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.ws)
                .poll_close(cx)
                .map_err(tungstenite_io)
        }
    }

    /// Read the Trojan request header off any byte stream and serve the
    /// command exactly like the raw-TLS fixture above.
    async fn serve_trojan_byte_stream<S>(mut stream: S, expected_hex: &str)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut password_buf = [0u8; 56];
        stream.read_exact(&mut password_buf).await.unwrap();
        assert_eq!(String::from_utf8_lossy(&password_buf), expected_hex);

        let mut crlf = [0u8; 2];
        stream.read_exact(&mut crlf).await.unwrap();
        assert_eq!(&crlf, b"\r\n");

        let mut cmd = [0u8; 1];
        stream.read_exact(&mut cmd).await.unwrap();
        let target_addr = read_socks5_addr(&mut stream).await;
        let mut crlf2 = [0u8; 2];
        stream.read_exact(&mut crlf2).await.unwrap();
        assert_eq!(&crlf2, b"\r\n");

        match cmd[0] {
            0x01 => {
                let mut target = TcpStream::connect(target_addr).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut target).await;
            }
            0x03 => run_mock_udp_associate(stream).await,
            other => panic!("unsupported cmd in ws fixture: {other}"),
        }
    }

    #[derive(Debug, Default)]
    struct WsUpgradeCapture {
        path: String,
        host: Option<String>,
        headers: HashMap<String, String>,
        sni: Option<String>,
        alpn: Option<Vec<u8>>,
        early_data: Vec<u8>,
    }

    struct WsServerOptions {
        early_data_header: Option<&'static str>,
        echo_early_subprotocol: bool,
        write_chunk: usize,
    }

    impl Default for WsServerOptions {
        fn default() -> Self {
            Self {
                early_data_header: None,
                echo_early_subprotocol: true,
                write_chunk: 16 * 1024,
            }
        }
    }

    struct WsServer {
        addr: SocketAddr,
        upgrade_rx: tokio::sync::oneshot::Receiver<WsUpgradeCapture>,
        close_seen: Arc<AtomicBool>,
        task: tokio::task::JoinHandle<()>,
    }

    async fn start_mock_trojan_ws_server(
        cert_der: rustls::pki_types::CertificateDer<'static>,
        key_der: rustls::pki_types::PrivateKeyDer<'static>,
        options: WsServerOptions,
    ) -> WsServer {
        let mut tls_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_hex = trojan_hex_password(TROJAN_PASSWORD);
        let (capture_tx, upgrade_rx) = tokio::sync::oneshot::channel();
        let close_seen = Arc::new(AtomicBool::new(false));
        let close_seen_task = Arc::clone(&close_seen);

        let task = tokio::spawn(async move {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let Ok(tls) = acceptor.accept(tcp).await else {
                return;
            };
            let (_, server_conn) = tls.get_ref();
            let sni = server_conn.server_name().map(str::to_owned);
            let alpn = server_conn.alpn_protocol().map(<[u8]>::to_vec);
            let early_bytes = Arc::new(Mutex::new(Vec::new()));
            let early_bytes_callback = Arc::clone(&early_bytes);
            let early_header = options.early_data_header.map(str::to_owned);
            let echo_early_subprotocol = options.echo_early_subprotocol;
            let mut capture_tx = Some(capture_tx);

            #[allow(
                clippy::result_large_err,
                reason = "tungstenite callback signature is fixed"
            )]
            let callback = move |request: &http::Request<()>,
                                 mut response: http::Response<()>|
                  -> Result<http::Response<()>, http::Response<Option<String>>> {
                let mut headers = HashMap::new();
                let mut host = None;
                for (name, value) in request.headers() {
                    let key = name.as_str().to_ascii_lowercase();
                    let value = value.to_str().unwrap_or("").to_owned();
                    if key == "host" {
                        host = Some(value.clone());
                    }
                    headers.insert(key, value);
                }

                let mut decoded = Vec::new();
                if let Some(header_name) = &early_header {
                    if let Some(value) = request.headers().get(header_name.as_str()) {
                        decoded = URL_SAFE_NO_PAD
                            .decode(value.as_bytes())
                            .expect("test client must send base64url early data");
                        if echo_early_subprotocol
                            && header_name.eq_ignore_ascii_case("sec-websocket-protocol")
                        {
                            response.headers_mut().insert(
                                http::header::SEC_WEBSOCKET_PROTOCOL,
                                value.clone(),
                            );
                        }
                    }
                }
                *early_bytes_callback.lock().unwrap() = decoded.clone();

                let capture = WsUpgradeCapture {
                    path: request
                        .uri()
                        .path_and_query()
                        .map_or_else(|| request.uri().path().to_owned(), |pq| pq.as_str().to_owned()),
                    host,
                    headers,
                    sni,
                    alpn,
                    early_data: decoded,
                };
                if let Some(tx) = capture_tx.take() {
                    let _ = tx.send(capture);
                }
                Ok(response)
            };

            let Ok(ws) = tokio_tungstenite::accept_hdr_async(tls, callback).await else {
                return;
            };
            let initial_read = std::mem::take(&mut *early_bytes.lock().unwrap());
            let stream = WsByteStream::new(ws, initial_read, options.write_chunk, close_seen_task);
            serve_trojan_byte_stream(stream, &expected_hex).await;
        });

        WsServer {
            addr,
            upgrade_rx,
            close_seen,
            task,
        }
    }

    fn ws_config(path: &str, host: &str) -> WsConfig {
        WsConfig {
            path: path.into(),
            host_header: Some(host.into()),
            ..WsConfig::default()
        }
    }

    fn ws_adapter(
        server: &str,
        port: u16,
        sni: &str,
        udp: bool,
        ws_config: WsConfig,
        dialer: Arc<dyn TcpDialer>,
    ) -> TrojanAdapter {
        let mut tls_config = TlsConfig::new(sni);
        tls_config.skip_cert_verify = true;
        tls_config.alpn = vec!["http/1.1".to_owned()];
        let tls_layer = TlsLayer::new(&tls_config).expect("test TLS layer");
        let ws_layer = WsLayer::new(ws_config).expect("test WS layer");
        let mut chain = meow_proxy::TransportChain::empty();
        chain.push(Box::new(tls_layer));
        chain.push(Box::new(ws_layer));
        TrojanAdapter::with_transport_chain(
            "trojan-ws-test",
            server,
            port,
            TROJAN_PASSWORD,
            udp,
            chain,
            TrojanTransportMode::WebSocket,
            dialer,
        )
    }

    fn direct_ws_adapter(
        server: &str,
        port: u16,
        sni: &str,
        udp: bool,
        ws_config: WsConfig,
    ) -> TrojanAdapter {
        ws_adapter(server, port, sni, udp, ws_config, Arc::new(DirectDialer))
    }

    fn tcp_metadata(port: u16) -> Metadata {
        Metadata {
            network: Network::Tcp,
            dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            dst_port: port,
            ..Default::default()
        }
    }

    async fn round_trip(conn: &mut Box<dyn meow_common::ProxyConn>, payload: &[u8]) {
        conn.write_all(payload).await.expect("WS payload write");
        conn.flush().await.expect("WS payload flush");
        let mut buf = vec![0u8; payload.len()];
        timeout(TIMEOUT, conn.read_exact(&mut buf))
            .await
            .expect("WS echo read timed out")
            .expect("WS echo read failed");
        assert_eq!(buf, payload);
    }

    #[tokio::test]
    async fn ws_upgrade_uses_distinct_dial_sni_host_path_and_custom_header() {
        install_crypto_provider();
        let (cert_der, key_der) = generate_self_signed_cert();
        let (echo_addr, echo_task) = start_tcp_echo_server().await;
        let server =
            start_mock_trojan_ws_server(cert_der, key_der, WsServerOptions::default()).await;

        let mut config = ws_config("/trojan/ws?x=1&y=%32", "host.example.org:8443");
        config.extra_headers = vec![("X-Custom-Test".into(), "present".into())];
        // `localhost` reaches the listener, while the TLS SNI and HTTP Host
        // are two unrelated names.  If either routing value is confused with
        // the dial target or with each other, one of the assertions below fails.
        let adapter = direct_ws_adapter(
            "localhost",
            server.addr.port(),
            "sni.example.org",
            false,
            config,
        );
        let metadata = tcp_metadata(echo_addr.port());
        let mut conn = timeout(TIMEOUT, adapter.dial_tcp(&metadata))
            .await
            .expect("WS dial timed out")
            .expect("WS dial failed");
        let payload: Vec<u8> = (0..48 * 1024).map(|i| (i % 251) as u8).collect();
        round_trip(&mut conn, &payload).await;

        let capture = timeout(TIMEOUT, server.upgrade_rx)
            .await
            .expect("upgrade capture timed out")
            .expect("upgrade capture channel");
        assert_eq!(capture.path, "/trojan/ws?x=1&y=%32");
        assert_eq!(capture.host.as_deref(), Some("host.example.org:8443"));
        assert_eq!(
            capture.headers.get("x-custom-test").map(String::as_str),
            Some("present")
        );
        assert_eq!(capture.sni.as_deref(), Some("sni.example.org"));
        assert_eq!(capture.alpn.as_deref(), Some(b"http/1.1".as_slice()));
        server.task.abort();
        echo_task.abort();
    }

    #[tokio::test]
    async fn ws_server_first_payload_arrives_after_header_flush() {
        install_crypto_provider();
        let (cert_der, key_der) = generate_self_signed_cert();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = listener.local_addr().unwrap();
        let target_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream
                .write_all(b"server-first-greeting")
                .await
                .expect("server-first write");
            let mut buf = [0u8; 1024];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let server =
            start_mock_trojan_ws_server(cert_der, key_der, WsServerOptions::default()).await;
        let adapter = direct_ws_adapter(
            "localhost",
            server.addr.port(),
            "localhost",
            false,
            ws_config("/server-first", "localhost"),
        );
        let metadata = tcp_metadata(target_addr.port());
        let mut conn = timeout(TIMEOUT, adapter.dial_tcp(&metadata))
            .await
            .expect("WS dial timed out")
            .expect("WS dial failed");

        let mut greeting = [0u8; b"server-first-greeting".len()];
        timeout(TIMEOUT, conn.read_exact(&mut greeting))
            .await
            .expect("server-first read timed out")
            .expect("server-first read failed");
        assert_eq!(&greeting, b"server-first-greeting");
        server.task.abort();
        target_task.abort();
    }

    #[tokio::test]
    async fn ws_close_delivers_received_data_before_eof() {
        install_crypto_provider();
        let (cert_der, key_der) = generate_self_signed_cert();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = listener.local_addr().unwrap();
        let target_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream
                .write_all(b"data-before-close")
                .await
                .expect("close fixture write");
            // Dropping the TCP target makes copy_bidirectional close the WS
            // write side after the received bytes have been forwarded.
        });
        let server =
            start_mock_trojan_ws_server(cert_der, key_der, WsServerOptions::default()).await;
        let adapter = direct_ws_adapter(
            "localhost",
            server.addr.port(),
            "localhost",
            false,
            ws_config("/close", "localhost"),
        );
        let metadata = tcp_metadata(target_addr.port());
        let mut conn = timeout(TIMEOUT, adapter.dial_tcp(&metadata))
            .await
            .expect("WS dial timed out")
            .expect("WS dial failed");

        let mut data = [0u8; b"data-before-close".len()];
        timeout(TIMEOUT, conn.read_exact(&mut data))
            .await
            .expect("data-before-close read timed out")
            .expect("data-before-close read failed");
        assert_eq!(&data, b"data-before-close");
        let mut one = [0u8; 1];
        let n = timeout(TIMEOUT, conn.read(&mut one))
            .await
            .expect("EOF after close timed out")
            .expect("EOF after close failed");
        assert_eq!(n, 0, "WS Close must surface as EOF after prior data");
        server.task.abort();
        target_task.abort();
    }

    #[tokio::test]
    async fn ws_udp_echo_survives_cross_message_records() {
        install_crypto_provider();
        let (cert_der, key_der) = generate_self_signed_cert();
        let (echo_addr, echo_task) = start_udp_echo_server().await;
        let server = start_mock_trojan_ws_server(
            cert_der,
            key_der,
            WsServerOptions {
                write_chunk: 5,
                ..WsServerOptions::default()
            },
        )
        .await;
        let adapter = direct_ws_adapter(
            "localhost",
            server.addr.port(),
            "localhost",
            true,
            ws_config("/udp", "localhost"),
        );
        let metadata = Metadata {
            network: Network::Udp,
            dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            dst_port: echo_addr.port(),
            ..Default::default()
        };
        let packet_conn = timeout(TIMEOUT, adapter.dial_udp(&metadata))
            .await
            .expect("WS UDP dial timed out")
            .expect("WS UDP dial failed");

        for payload in [
            b"udp-one".as_slice(),
            b"udp-two-and-a-longer-record".as_slice(),
        ] {
            packet_conn
                .write_packet(payload, &echo_addr)
                .await
                .expect("WS UDP write");
            let mut buf = [0u8; 2048];
            let (n, from) = timeout(TIMEOUT, packet_conn.read_packet(&mut buf))
                .await
                .expect("WS UDP read timed out")
                .expect("WS UDP read failed");
            assert_eq!(&buf[..n], payload);
            assert_eq!(from.port(), echo_addr.port());
        }
        server.task.abort();
        echo_task.abort();
    }

    #[tokio::test]
    async fn ws_udp_disabled_fails_before_dialing() {
        install_crypto_provider();
        let adapter = direct_ws_adapter(
            "localhost",
            1,
            "localhost",
            false,
            ws_config("/udp", "localhost"),
        );
        let metadata = Metadata {
            network: Network::Udp,
            dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            dst_port: 53,
            ..Default::default()
        };
        match adapter.dial_udp(&metadata).await {
            Err(MeowError::NotSupported(_)) => {}
            Err(error) => panic!("expected NotSupported without a dial, got error {error}"),
            Ok(_) => panic!("expected NotSupported without a dial, got a packet connection"),
        }
    }

    #[tokio::test]
    async fn ws_connect_over_runs_tls_upgrade_and_trojan_header_on_relay_stream() {
        install_crypto_provider();
        let (cert_der, key_der) = generate_self_signed_cert();
        let (echo_addr, echo_task) = start_tcp_echo_server().await;
        let server =
            start_mock_trojan_ws_server(cert_der, key_der, WsServerOptions::default()).await;
        let adapter = direct_ws_adapter(
            "localhost",
            server.addr.port(),
            "localhost",
            false,
            ws_config("/connect-over", "connect-over.example"),
        );
        let upstream = TcpStream::connect(server.addr).await.unwrap();
        let metadata = tcp_metadata(echo_addr.port());
        let mut conn = timeout(TIMEOUT, adapter.connect_over(Box::new(upstream), &metadata))
            .await
            .expect("WS connect_over timed out")
            .expect("WS connect_over failed");
        round_trip(&mut conn, b"relay-stream-ws").await;
        let capture = timeout(TIMEOUT, server.upgrade_rx)
            .await
            .expect("upgrade capture timed out")
            .expect("upgrade capture channel");
        assert_eq!(capture.path, "/connect-over");
        assert_eq!(capture.host.as_deref(), Some("connect-over.example"));
        server.task.abort();
        echo_task.abort();
    }

    struct CountingDialer {
        count: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl TcpDialer for CountingDialer {
        async fn dial(
            &self,
            host: &str,
            port: u16,
            internal: bool,
        ) -> io::Result<Box<dyn meow_transport::Stream>> {
            self.count.fetch_add(1, Ordering::Relaxed);
            DirectDialer.dial(host, port, internal).await
        }
    }

    #[tokio::test]
    async fn ws_dial_uses_injected_tcp_dialer() {
        install_crypto_provider();
        let (cert_der, key_der) = generate_self_signed_cert();
        let (echo_addr, echo_task) = start_tcp_echo_server().await;
        let server =
            start_mock_trojan_ws_server(cert_der, key_der, WsServerOptions::default()).await;
        let counter = Arc::new(CountingDialer {
            count: AtomicUsize::new(0),
        });
        let dialer: Arc<dyn TcpDialer> = Arc::<CountingDialer>::clone(&counter);
        let adapter = ws_adapter(
            "localhost",
            server.addr.port(),
            "localhost",
            false,
            ws_config("/injected", "localhost"),
            dialer,
        );
        let metadata = tcp_metadata(echo_addr.port());
        let mut conn = timeout(TIMEOUT, adapter.dial_tcp(&metadata))
            .await
            .expect("WS dial timed out")
            .expect("WS dial failed");
        round_trip(&mut conn, b"injected-dialer").await;
        assert_eq!(counter.count.load(Ordering::Relaxed), 1);
        server.task.abort();
        echo_task.abort();
    }

    async fn start_upgrade_reject_server(
        response: &'static [u8],
    ) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let (cert_der, key_der) = generate_self_signed_cert();
        let tls_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_task = Arc::clone(&accepted);
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let accepted_conn = Arc::clone(&accepted_task);
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    accepted_conn.fetch_add(1, Ordering::Relaxed);
                    let mut head = Vec::with_capacity(1024);
                    let mut byte = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") && head.len() < 16 * 1024 {
                        if tls.read_exact(&mut byte).await.is_err() {
                            return;
                        }
                        head.push(byte[0]);
                    }
                    let _ = tls.write_all(response).await;
                    let _ = tls.flush().await;
                });
            }
        });
        (addr, accepted, task)
    }

    #[tokio::test]
    async fn failed_ws_upgrade_is_terminal_and_never_falls_back_to_raw_tls() {
        install_crypto_provider();
        for response in [
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n".as_slice(),
        ] {
            let (addr, accepted, task) = start_upgrade_reject_server(response).await;
            let adapter = direct_ws_adapter(
                "localhost",
                addr.port(),
                "localhost",
                false,
                ws_config("/rejected", "localhost"),
            );
            let metadata = tcp_metadata(9);
            let result = timeout(TIMEOUT, adapter.dial_tcp(&metadata)).await;
            assert!(
                matches!(result, Ok(Err(_))),
                "upgrade rejection or invalid 101 must fail the WS dial"
            );
            sleep(Duration::from_millis(200)).await;
            assert_eq!(
                accepted.load(Ordering::Relaxed),
                1,
                "a raw-TLS retry would open a second TLS connection"
            );
            task.abort();
        }
    }

    fn expected_tcp_header(dst_port: u16) -> Vec<u8> {
        let mut header = trojan_hex_password(TROJAN_PASSWORD).into_bytes();
        header.extend_from_slice(b"\r\n");
        header.push(0x01);
        header.push(0x01);
        header.extend_from_slice(&127u8.to_be_bytes());
        header.extend_from_slice(&[0, 0, 1]);
        header.extend_from_slice(&dst_port.to_be_bytes());
        header.extend_from_slice(b"\r\n");
        header
    }

    async fn early_data_round_trip(
        max_early_data: usize,
        header_name: &'static str,
    ) -> (Vec<u8>, Vec<u8>) {
        install_crypto_provider();
        let (cert_der, key_der) = generate_self_signed_cert();
        let (echo_addr, echo_task) = start_tcp_echo_server().await;
        let server = start_mock_trojan_ws_server(
            cert_der,
            key_der,
            WsServerOptions {
                early_data_header: Some(header_name),
                echo_early_subprotocol: true,
                ..WsServerOptions::default()
            },
        )
        .await;
        let mut config = ws_config("/early", "localhost");
        config.max_early_data = max_early_data;
        config.early_data_header_name = Some(header_name.into());
        let adapter =
            direct_ws_adapter("localhost", server.addr.port(), "localhost", false, config);
        let metadata = tcp_metadata(echo_addr.port());
        let mut conn = timeout(TIMEOUT, adapter.dial_tcp(&metadata))
            .await
            .expect("early-data WS dial timed out")
            .expect("early-data WS dial failed");
        round_trip(&mut conn, b"payload-after-upgrade").await;
        let capture = timeout(TIMEOUT, server.upgrade_rx)
            .await
            .expect("upgrade capture timed out")
            .expect("upgrade capture channel");
        server.task.abort();
        echo_task.abort();
        (capture.early_data, expected_tcp_header(echo_addr.port()))
    }

    #[tokio::test]
    async fn ws_early_data_prefix_and_remainder_concatenate_to_trojan_header() {
        let (early, expected_header) = early_data_round_trip(16, "Sec-WebSocket-Protocol").await;
        assert_eq!(early, expected_header[..16]);
        assert!(expected_header.len() > 16);
    }

    #[tokio::test]
    async fn ws_early_data_can_carry_the_complete_trojan_header() {
        let (early, expected_header) = early_data_round_trip(2048, "Sec-WebSocket-Protocol").await;
        assert_eq!(early, expected_header);
    }

    #[tokio::test]
    async fn ws_early_data_supports_a_custom_header_name() {
        let (early, expected_header) = early_data_round_trip(16, "X-Early-Data").await;
        assert_eq!(early, expected_header[..16]);
    }

    #[tokio::test]
    async fn ws_default_early_data_requires_subprotocol_echo() {
        install_crypto_provider();
        let (cert_der, key_der) = generate_self_signed_cert();
        let server = start_mock_trojan_ws_server(
            cert_der,
            key_der,
            WsServerOptions {
                early_data_header: Some("Sec-WebSocket-Protocol"),
                echo_early_subprotocol: false,
                ..WsServerOptions::default()
            },
        )
        .await;
        let mut config = ws_config("/early-no-echo", "localhost");
        config.max_early_data = 16;
        config.early_data_header_name = Some("Sec-WebSocket-Protocol".into());
        let adapter =
            direct_ws_adapter("localhost", server.addr.port(), "localhost", false, config);
        let metadata = tcp_metadata(9);
        let result = timeout(TIMEOUT, adapter.dial_tcp(&metadata)).await;
        assert!(
            matches!(result, Ok(Err(_))),
            "a missing subprotocol echo must reject the upgrade"
        );
        server.task.abort();
    }

    #[cfg(feature = "mux")]
    #[tokio::test]
    async fn ws_mux_carrier_also_completes_the_upgrade_inside_tls() {
        install_crypto_provider();
        let (cert_der, key_der) = generate_self_signed_cert();
        let server =
            start_mock_trojan_ws_server(cert_der, key_der, WsServerOptions::default()).await;
        let adapter = direct_ws_adapter(
            "localhost",
            server.addr.port(),
            "localhost",
            false,
            ws_config("/mux-carrier", "mux-host.example"),
        )
        .with_mux(meow_proxy::mux::MuxOptions::default());
        let metadata = tcp_metadata(9);
        let dial = tokio::spawn(async move { adapter.dial_tcp(&metadata).await });

        // The mock does not terminate a sing-mux session; the assertion that
        // matters here is earlier in the carrier setup: TLS, then the HTTP/1.1
        // WS upgrade, then the Trojan mux-reservation header on that stream.
        let capture = timeout(TIMEOUT, server.upgrade_rx)
            .await
            .expect("mux carrier upgrade capture timed out")
            .expect("mux carrier upgrade capture channel");
        assert_eq!(capture.path, "/mux-carrier");
        assert_eq!(capture.host.as_deref(), Some("mux-host.example"));
        assert_eq!(capture.alpn.as_deref(), Some(b"http/1.1".as_slice()));
        dial.abort();
        server.task.abort();
    }

    #[tokio::test]
    async fn ws_shutdown_sends_close_and_server_exits_bounded() {
        install_crypto_provider();
        let (cert_der, key_der) = generate_self_signed_cert();
        let (echo_addr, echo_task) = start_tcp_echo_server().await;
        let server =
            start_mock_trojan_ws_server(cert_der, key_der, WsServerOptions::default()).await;
        let adapter = direct_ws_adapter(
            "localhost",
            server.addr.port(),
            "localhost",
            false,
            ws_config("/shutdown", "localhost"),
        );
        let metadata = tcp_metadata(echo_addr.port());
        let mut conn = timeout(TIMEOUT, adapter.dial_tcp(&metadata))
            .await
            .expect("WS dial timed out")
            .expect("WS dial failed");
        round_trip(&mut conn, b"before-shutdown").await;
        timeout(TIMEOUT, conn.shutdown())
            .await
            .expect("WS shutdown timed out")
            .expect("WS shutdown failed");
        timeout(TIMEOUT, async {
            while !server.close_seen.load(Ordering::Relaxed) {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("server must observe a WS Close frame");
        drop(conn);
        server.task.abort();
        echo_task.abort();
    }
}
