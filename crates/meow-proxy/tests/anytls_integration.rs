#![cfg(feature = "anytls")]
//! Integration tests for the AnyTLS adapter against the upstream
//! `anytls-rs` server.
//!
//! No external binaries: the test spawns a real `anytls_rs::server::Server`
//! (its default `TcpProxyHandler` proxies streams to whatever destination
//! the client supplies in the first SOCKS5-style frame) and our adapter
//! dials through it to a local TCP echo server.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use anytls_rs::client::UDP_OVER_TCP_MAGIC_ADDR;
use anytls_rs::padding::PaddingFactory;
use anytls_rs::protocol::Command;
use anytls_rs::server::Server as AnytlsServer;
use bytes::BufMut;
use meow_common::{Metadata, Network, ProxyAdapter, ProxyConn};
use meow_proxy::dialer::TcpDialer;
use meow_proxy::{AnytlsAdapter, AnytlsPoolOptions, AnytlsTlsOptions};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{timeout, Duration};

const PASSWORD: &str = "test-anytls-password";
const T: Duration = Duration::from_secs(15);

fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn self_signed_cert() -> (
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

/// Local TCP echo server. Returns its bound `127.0.0.1:port`.
async fn start_echo_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let h = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, h)
}

/// Start an upstream `anytls_rs::server::Server` on a free `127.0.0.1` port
/// using the supplied self-signed cert and the same password the adapter
/// will authenticate with. Returns the bound socket addr.
async fn start_anytls_server(
    cert_der: rustls::pki_types::CertificateDer<'static>,
    key_der: rustls::pki_types::PrivateKeyDer<'static>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    start_anytls_server_chain(vec![cert_der], key_der).await
}

async fn start_anytls_server_chain(
    chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key_der: rustls::pki_types::PrivateKeyDer<'static>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let tls_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key_der)
        .unwrap();
    let acceptor = Arc::new(tokio_rustls::TlsAcceptor::from(Arc::new(tls_config)));

    // Bind first so we can hand the bound port back before spawning the
    // server's accept loop.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener); // re-bound by Server::listen below

    let padding = PaddingFactory::default();
    let server = AnytlsServer::new(PASSWORD, acceptor, padding, None);
    let listen_addr = format!("127.0.0.1:{}", addr.port());
    let h = tokio::spawn(async move {
        let _ = server.listen(&listen_addr).await;
    });
    // Poll until the accept loop has actually re-bound — a fixed sleep
    // races the bind on a loaded runner and flakes the first dial.
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return (addr, h);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("anytls test server did not rebind within 5s");
}

#[tokio::test]
async fn anytls_round_trip_through_upstream_server() {
    install_crypto_provider();

    let (echo_addr, _echo_h) = start_echo_server().await;
    let (cert, key) = self_signed_cert();
    let (server_addr, _server_h) = start_anytls_server(cert, key).await;

    // Adapter points at our anytls server, with skip-cert-verify so it
    // accepts the self-signed cert.
    let adapter = AnytlsAdapter::new(
        "test-anytls",
        &server_addr.ip().to_string(),
        server_addr.port(),
        PASSWORD,
        Some("localhost"),
        true,
        true,
    )
    .expect("adapter must build");

    let metadata = Metadata {
        network: Network::Tcp,
        host: smol_str::SmolStr::from(echo_addr.ip().to_string()),
        dst_port: echo_addr.port(),
        ..Default::default()
    };

    let mut conn = timeout(T, adapter.dial_tcp(&metadata))
        .await
        .expect("dial_tcp must not stall")
        .expect("dial_tcp must succeed end-to-end");

    let payload = b"meow<>anytls round-trip";
    timeout(T, conn.write_all(payload))
        .await
        .expect("write must not stall")
        .expect("write must succeed");
    timeout(T, conn.flush())
        .await
        .expect("flush must not stall")
        .expect("flush must succeed");

    let mut buf = vec![0u8; payload.len()];
    timeout(T, conn.read_exact(&mut buf))
        .await
        .expect("echo must not stall")
        .expect("echo must succeed");
    assert_eq!(&buf[..], payload, "echo payload must match what we wrote");
}

#[tokio::test]
async fn anytls_certificate_pin_authenticates_direct_and_relay() {
    install_crypto_provider();
    let (echo_addr, _echo_h) = start_echo_server().await;
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "AnyTLS test CA");
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .signed_by(&leaf_key, &ca, &ca_key)
        .unwrap();
    let pin = Sha256::digest(leaf.der().as_ref());
    let ca_fingerprint = hex::encode(Sha256::digest(ca.der().as_ref()));
    let fingerprint = format!(
        " {} ",
        pin.iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    );
    let mut wrong_pin = pin;
    wrong_pin[0] ^= 1;
    let wrong_fingerprint = hex::encode(wrong_pin);
    let (server_addr, _server_h) = start_anytls_server_chain(
        vec![leaf.der().clone(), ca.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
    )
    .await;
    let metadata = Metadata {
        network: Network::Tcp,
        host: echo_addr.ip().to_string().into(),
        dst_port: echo_addr.port(),
        ..Default::default()
    };

    for via_relay in [false, true] {
        for (configured_pin, verify_name, skip, accepted) in [
            (None, None, false, false),
            (None, None, true, true),
            (None, Some("localhost"), true, false),
            (Some(&fingerprint), None, false, true),
            (Some(&fingerprint), None, true, true),
            (Some(&fingerprint), Some("wrong-name.invalid"), true, true),
            (Some(&ca_fingerprint), Some("localhost"), false, true),
            (Some(&ca_fingerprint), Some("localhost"), true, true),
            (
                Some(&ca_fingerprint),
                Some("wrong-name.invalid"),
                true,
                false,
            ),
            (Some(&ca_fingerprint), None, true, false),
            (Some(&wrong_fingerprint), None, false, false),
            (Some(&wrong_fingerprint), None, true, false),
        ] {
            let options = AnytlsTlsOptions {
                sni: Some("different-name.invalid".into()),
                fingerprint: configured_pin.cloned(),
                name_cert_verify: verify_name.map(str::to_string),
                skip_cert_verify: skip,
                ..Default::default()
            };
            let adapter = AnytlsAdapter::new_with_tls(
                "verification",
                "127.0.0.1",
                server_addr.port(),
                PASSWORD,
                &options,
                false,
            )
            .unwrap();
            let result = timeout(T, async {
                if via_relay {
                    let stream = tokio::net::TcpStream::connect(server_addr).await.unwrap();
                    adapter.connect_over(Box::new(stream), &metadata).await
                } else {
                    adapter.dial_tcp(&metadata).await
                }
            })
            .await
            .expect("certificate verification must not stall");

            if !accepted {
                let Err(error) = result else {
                    panic!("untrusted or mismatched certificate must be rejected");
                };
                assert!(error.to_string().to_lowercase().contains("tls"), "{error}");
                continue;
            }
            let mut conn = result.unwrap_or_else(|error| {
                panic!("relay={via_relay} pin={configured_pin:?} name={verify_name:?} skip={skip}: {error}")
            });
            let payload = b"authenticated AnyTLS stream";
            timeout(T, async {
                conn.write_all(payload).await.unwrap();
                conn.flush().await.unwrap();
                let mut received = vec![0u8; payload.len()];
                conn.read_exact(&mut received).await.unwrap();
                assert_eq!(&received, payload);
            })
            .await
            .expect("pinned AnyTLS echo must not stall");
        }
    }
}

#[tokio::test]
async fn anytls_client_hello_preserves_sni_alpn_and_profiles() {
    install_crypto_provider();
    for via_relay in [false, true] {
        let mut baseline = None;
        for profile in [
            None,
            Some("none"),
            Some("qq"),
            Some("firefox"),
            Some("chrome"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let capture = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let handshake = tokio_rustls::LazyConfigAcceptor::new(
                    rustls::server::Acceptor::default(),
                    stream,
                )
                .await
                .unwrap();
                let hello = handshake.client_hello();
                assert_eq!(hello.server_name(), Some("cover.example.com"));
                assert_eq!(
                    hello.alpn().unwrap().collect::<Vec<_>>(),
                    vec![b"h2".as_slice(), b"http/1.1".as_slice()]
                );
                hello
                    .cipher_suites()
                    .iter()
                    .map(|suite| u16::from(*suite))
                    .filter(|suite| suite & 0x0f0f != 0x0a0a)
                    .collect::<Vec<_>>()
            });
            let options = AnytlsTlsOptions {
                sni: Some("cover.example.com".into()),
                skip_cert_verify: true,
                client_fingerprint: profile.map(str::to_string),
                alpn: vec!["h2".into(), "http/1.1".into()],
                ..Default::default()
            };
            let adapter = AnytlsAdapter::new_with_tls(
                "hello",
                "127.0.0.1",
                addr.port(),
                PASSWORD,
                &options,
                false,
            )
            .unwrap();
            let metadata = Metadata {
                network: Network::Tcp,
                host: "example.com".into(),
                dst_port: 443,
                ..Default::default()
            };
            let result = timeout(T, async {
                if via_relay {
                    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
                    adapter.connect_over(Box::new(stream), &metadata).await
                } else {
                    adapter.dial_tcp(&metadata).await
                }
            })
            .await
            .expect("ClientHello must not stall");
            assert!(
                result.is_err(),
                "capture server terminates after ClientHello"
            );
            let suites = capture.await.unwrap();
            match profile {
                None => baseline = Some(suites),
                Some("none" | "qq") => assert_eq!(Some(suites), baseline),
                Some(_) => assert_ne!(Some(suites), baseline, "profile must shape ClientHello"),
            }
        }
    }
}

#[tokio::test]
async fn anytls_ip_only_destination_round_trips() {
    install_crypto_provider();

    let (echo_addr, _echo_h) = start_echo_server().await;
    let (cert, key) = self_signed_cert();
    let (server_addr, _server_h) = start_anytls_server(cert, key).await;
    let adapter = AnytlsAdapter::new(
        "test-anytls-ip-only",
        &server_addr.ip().to_string(),
        server_addr.port(),
        PASSWORD,
        Some("localhost"),
        true,
        true,
    )
    .expect("adapter must build");

    // SOCKS5 IP literals and transparent inbounds without a reverse-table hit
    // carry no hostname. The adapter must encode dst_ip rather than an empty
    // domain or a sniffed rule-only hostname.
    let metadata = Metadata {
        network: Network::Tcp,
        host: smol_str::SmolStr::default(),
        dst_ip: Some(echo_addr.ip()),
        dst_port: echo_addr.port(),
        sniff_host: smol_str::SmolStr::from("must-not-be-dialed.invalid"),
        ..Default::default()
    };

    let mut conn = timeout(T, adapter.dial_tcp(&metadata))
        .await
        .expect("dial_tcp must not stall")
        .expect("IP-only dial must succeed");
    let payload = b"ip-only-anytls";
    conn.write_all(payload).await.unwrap();
    let mut echoed = vec![0; payload.len()];
    timeout(T, conn.read_exact(&mut echoed))
        .await
        .expect("echo must not stall")
        .expect("echo must succeed");
    assert_eq!(echoed, payload);
}

#[tokio::test]
async fn anytls_concurrent_dials_each_get_independent_streams() {
    install_crypto_provider();
    let (echo_addr, _echo_h) = start_echo_server().await;
    let (cert, key) = self_signed_cert();
    let (server_addr, _server_h) = start_anytls_server(cert, key).await;

    // Build the adapter once, share it across tasks — confirms the adapter
    // itself doesn't serialise dials behind some internal mutex and that the
    // upstream server tolerates multiple concurrent sessions.
    let adapter = Arc::new(
        AnytlsAdapter::new(
            "test-anytls-concurrent",
            &server_addr.ip().to_string(),
            server_addr.port(),
            PASSWORD,
            Some("localhost"),
            true,
            true,
        )
        .expect("adapter must build"),
    );

    let mut handles = Vec::new();
    for i in 0..4u8 {
        let adapter = Arc::clone(&adapter);
        handles.push(tokio::spawn(async move {
            let metadata = Metadata {
                network: Network::Tcp,
                host: smol_str::SmolStr::from(echo_addr.ip().to_string()),
                dst_port: echo_addr.port(),
                ..Default::default()
            };
            let mut conn = adapter.dial_tcp(&metadata).await.expect("dial");
            // Per-task payload so a crossed-wires bug would surface as the
            // wrong stamp coming back.
            let payload = [b'#', b'a' + i, b'\n'];
            conn.write_all(&payload).await.unwrap();
            conn.flush().await.unwrap();
            let mut got = [0u8; 3];
            conn.read_exact(&mut got).await.unwrap();
            assert_eq!(got, payload, "task {i} got crossed bytes");
        }));
    }
    for h in handles {
        timeout(T, h).await.expect("task timed out").expect("task");
    }
}

#[tokio::test]
async fn anytls_sequential_writes_same_connection() {
    // The adapter must support multiple write/read cycles over one stream
    // without re-handshaking or resetting state.
    install_crypto_provider();
    let (echo_addr, _echo_h) = start_echo_server().await;
    let (cert, key) = self_signed_cert();
    let (server_addr, _server_h) = start_anytls_server(cert, key).await;

    let adapter = AnytlsAdapter::new(
        "test-anytls-seq",
        &server_addr.ip().to_string(),
        server_addr.port(),
        PASSWORD,
        Some("localhost"),
        true,
        true,
    )
    .expect("adapter must build");

    let metadata = Metadata {
        network: Network::Tcp,
        host: smol_str::SmolStr::from(echo_addr.ip().to_string()),
        dst_port: echo_addr.port(),
        ..Default::default()
    };
    let mut conn = timeout(T, adapter.dial_tcp(&metadata))
        .await
        .expect("dial timeout")
        .expect("dial");

    for round in 0..5u8 {
        let payload = [b'r', b'0' + round, b'\n'];
        conn.write_all(&payload).await.unwrap();
        conn.flush().await.unwrap();
        let mut got = [0u8; 3];
        timeout(T, conn.read_exact(&mut got))
            .await
            .expect("read timeout")
            .expect("read");
        assert_eq!(got, payload, "round {round}");
    }
}

#[tokio::test]
async fn anytls_rejects_wrong_password() {
    install_crypto_provider();

    let (echo_addr, _echo_h) = start_echo_server().await;
    let (cert, key) = self_signed_cert();
    let (server_addr, _server_h) = start_anytls_server(cert, key).await;

    let adapter = AnytlsAdapter::new(
        "test-anytls-bad",
        &server_addr.ip().to_string(),
        server_addr.port(),
        "WRONG-PASSWORD",
        Some("localhost"),
        true,
        true,
    )
    .expect("adapter must build");

    let metadata = Metadata {
        network: Network::Tcp,
        host: smol_str::SmolStr::from(echo_addr.ip().to_string()),
        dst_port: echo_addr.port(),
        ..Default::default()
    };

    // The server hard-closes on bad password. The adapter should not
    // return a working stream — either dial fails outright or the first
    // write/read fails. Tolerate both shapes; what we're guarding is that
    // wrong passwords don't silently succeed.
    let dial = timeout(T, adapter.dial_tcp(&metadata)).await;
    match dial {
        // Timed out (server stalled the auth) or dial errored — both
        // acceptable shapes of "wrong password is rejected."
        Err(_) | Ok(Err(_)) => {}
        Ok(Ok(mut conn)) => {
            // Dial returned a conn — exercise it and require failure on
            // either side of the round trip.
            let payload = b"should-not-reach";
            let w = timeout(T, conn.write_all(payload)).await;
            let mut buf = vec![0u8; payload.len()];
            let r = timeout(T, conn.read_exact(&mut buf)).await;
            assert!(
                w.is_err()
                    || w.unwrap().is_err()
                    || r.is_err()
                    || r.unwrap().is_err()
                    || &buf[..] != payload,
                "wrong password must not deliver an end-to-end round trip"
            );
        }
    }
}

// ─── UDP over AnyTLS (sing-box udp-over-tcp v2, Bind format) ─────────────────

/// Local UDP echo server. Returns its bound `127.0.0.1:port`.
async fn start_udp_echo_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let h = tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            if sock.send_to(&buf[..n], peer).await.is_err() {
                break;
            }
        }
    });
    (addr, h)
}

fn udp_metadata(dst: SocketAddr) -> Metadata {
    Metadata {
        network: Network::Udp,
        host: smol_str::SmolStr::from(dst.ip().to_string()),
        dst_ip: Some(dst.ip()),
        dst_port: dst.port(),
        ..Default::default()
    }
}

#[tokio::test]
async fn anytls_udp_round_trip_through_upstream_server() {
    install_crypto_provider();

    let (echo_addr, _echo_h) = start_udp_echo_server().await;
    let (cert, key) = self_signed_cert();
    let (server_addr, _server_h) = start_anytls_server(cert, key).await;

    let adapter = AnytlsAdapter::new(
        "test-anytls-udp",
        &server_addr.ip().to_string(),
        server_addr.port(),
        PASSWORD,
        Some("localhost"),
        true,
        true,
    )
    .expect("adapter must build");

    let conn = timeout(T, adapter.dial_udp(&udp_metadata(echo_addr)))
        .await
        .expect("dial_udp must not stall")
        .expect("dial_udp must succeed end-to-end");

    let payload = b"meow<>anytls udp round-trip";
    let sent = timeout(T, conn.write_packet(payload, &echo_addr))
        .await
        .expect("write_packet must not stall")
        .expect("write_packet must succeed");
    assert_eq!(sent, payload.len());

    let mut buf = vec![0u8; 2048];
    let (n, from) = timeout(T, conn.read_packet(&mut buf))
        .await
        .expect("read_packet must not stall")
        .expect("read_packet must succeed");
    assert_eq!(&buf[..n], payload, "echoed payload must match");
    // Bind format carries the real source per packet — if the reply header
    // were mis-encoded this would come back as 0.0.0.0:0 or garbage.
    assert_eq!(from, echo_addr, "reply must carry the peer address");
}

/// UDP-over-TCP rides the same `TlsConnect` hook as TCP, so a certificate
/// pin must gate it too: a mismatched pin fails `dial_udp` even with
/// `skip-cert-verify: true`, a matching one relays datagrams.
#[tokio::test]
async fn anytls_udp_enforces_certificate_pin() {
    install_crypto_provider();

    let (echo_addr, _echo_h) = start_udp_echo_server().await;
    let (cert, key) = self_signed_cert();
    let pin = Sha256::digest(cert.as_ref());
    let mut wrong = pin;
    wrong[31] ^= 0x80;
    let (server_addr, _server_h) = start_anytls_server(cert, key).await;

    for (fingerprint, accepted) in [(hex::encode(wrong), false), (hex::encode(pin), true)] {
        let options = AnytlsTlsOptions {
            sni: Some("localhost".into()),
            skip_cert_verify: true,
            fingerprint: Some(fingerprint),
            ..Default::default()
        };
        let adapter = AnytlsAdapter::new_with_tls(
            "udp-pin",
            &server_addr.ip().to_string(),
            server_addr.port(),
            PASSWORD,
            &options,
            true,
        )
        .expect("adapter must build");
        let result = timeout(T, adapter.dial_udp(&udp_metadata(echo_addr)))
            .await
            .expect("dial_udp must not stall");
        if !accepted {
            assert!(result.is_err(), "mismatched pin must fail the UoT dial");
            continue;
        }
        let conn = result.expect("matching pin must dial");
        let payload = b"pinned anytls udp";
        timeout(T, conn.write_packet(payload, &echo_addr))
            .await
            .expect("write_packet must not stall")
            .expect("write_packet must succeed");
        let mut buf = vec![0u8; 2048];
        let (n, _) = timeout(T, conn.read_packet(&mut buf))
            .await
            .expect("read_packet must not stall")
            .expect("read_packet must succeed");
        assert_eq!(&buf[..n], payload);
    }
}

#[tokio::test]
async fn anytls_udp_routes_each_packet_to_its_own_destination() {
    // Bind format (isConnect=0) means the destination travels with every
    // datagram rather than being pinned at handshake. Two echo servers on one
    // packet conn prove that path, and that replies are attributed correctly.
    install_crypto_provider();

    let (echo_a, _a_h) = start_udp_echo_server().await;
    let (echo_b, _b_h) = start_udp_echo_server().await;
    let (cert, key) = self_signed_cert();
    let (server_addr, _server_h) = start_anytls_server(cert, key).await;

    let adapter = AnytlsAdapter::new(
        "test-anytls-udp-multi",
        &server_addr.ip().to_string(),
        server_addr.port(),
        PASSWORD,
        Some("localhost"),
        true,
        true,
    )
    .expect("adapter must build");

    let conn = timeout(T, adapter.dial_udp(&udp_metadata(echo_a)))
        .await
        .expect("dial_udp must not stall")
        .expect("dial_udp must succeed");

    timeout(T, conn.write_packet(b"to-a", &echo_a))
        .await
        .expect("write a must not stall")
        .expect("write a");
    timeout(T, conn.write_packet(b"to-b", &echo_b))
        .await
        .expect("write b must not stall")
        .expect("write b");

    // Replies may arrive in either order; key them by source address.
    let mut seen = std::collections::HashMap::new();
    let mut buf = vec![0u8; 2048];
    for _ in 0..2 {
        let (n, from) = timeout(T, conn.read_packet(&mut buf))
            .await
            .expect("read_packet must not stall")
            .expect("read_packet must succeed");
        seen.insert(from, buf[..n].to_vec());
    }

    assert_eq!(seen.get(&echo_a).map(Vec::as_slice), Some(&b"to-a"[..]));
    assert_eq!(seen.get(&echo_b).map(Vec::as_slice), Some(&b"to-b"[..]));
}

#[tokio::test]
async fn anytls_udp_is_refused_when_not_enabled() {
    install_crypto_provider();

    let (echo_addr, _echo_h) = start_udp_echo_server().await;
    let (cert, key) = self_signed_cert();
    let (server_addr, _server_h) = start_anytls_server(cert, key).await;

    let adapter = AnytlsAdapter::new(
        "test-anytls-udp-off",
        &server_addr.ip().to_string(),
        server_addr.port(),
        PASSWORD,
        Some("localhost"),
        true,
        false,
    )
    .expect("adapter must build");

    assert!(!adapter.support_udp(), "udp: false must not advertise UDP");
    let Err(err) = adapter.dial_udp(&udp_metadata(echo_addr)).await else {
        panic!("dial_udp must be refused when `udp` is off");
    };
    assert!(
        matches!(err, meow_common::MeowError::UdpNotSupported),
        "expected UdpNotSupported, got: {err}"
    );
}

// ─── Regression: auth record must fit in one TLS record (#469 / #470) ───────
//
// The owner (madeye) asked for a regression test for the single-TLS-record
// auth fix. The unit test added in `meow-anytls/src/util/auth.rs`
// (`send_authentication_writes_whole_record_in_one_call`) pins the property
// on `send_authentication` directly, but it lives inside the *vendored*
// crate — a future re-vendor of `meow-anytls` would wipe it out and
// silently reintroduce the 3-write bug. This integration test lives in
// `meow-proxy` (a consumer of the vendored crate), so it survives
// re-vendoring, and it exercises the real `AnytlsAdapter` end to end
// through a real TLS stack.

/// Drive a raw `rustls` server over a tokio `TcpStream`, feeding it
/// ciphertext **one TLS record at a time**, and return the plaintext of the
/// first application-data record the client sends.
///
/// The reference anytls server (anytls-go / sing-anytls / sing-box)
/// authenticates with a *single* read off the TLS connection
/// (`ReadOnceFrom`), then parses `SHA256(password) (32) + padding0 length
/// (2) + padding0` from that one buffer. On a rustls TLS stream each
/// `write_all` is its own TLS record, so splitting the auth across multiple
/// `write_all`s produces multiple TLS records: the server's single read
/// returns only the first one and EOFs on the 2-byte padding length (`EOF:
/// read padding length: fallback disabled`), tearing the session down
/// before SYNACK (#469).
///
/// A naive "single `poll_read`" test is *not* a reliable guard here: rustls
/// coalesces already-arrived records into one `poll_read`, so it would
/// false-pass under the old multi-write code. Driving the server
/// record-by-record — parse the 5-byte TLS record header, feed exactly one
/// record to `read_tls`, decrypt, read its plaintext — pins the true
/// invariant ("the auth is one TLS record") with no timing or coalescing
/// dependency. It works for both TLS 1.2 and 1.3: in 1.3 the client's
/// Finished travels in a type-23 record on the wire but yields *no*
/// application plaintext, so `reader().read()` returns 0 for it and the
/// loop skips it; the first non-empty plaintext is the auth.
fn invalid_data<E: std::fmt::Display>(e: E) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
}

async fn capture_first_appdata_plaintext(
    mut tcp: tokio::net::TcpStream,
    config: Arc<rustls::ServerConfig>,
) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;

    let mut raw: Vec<u8> = Vec::with_capacity(8192);
    let mut acceptor = rustls::server::Acceptor::default();
    let mut conn: Option<rustls::server::ServerConnection> = None;

    loop {
        // Ensure `raw` holds at least one complete TLS record: a 5-byte
        // header (type, version[2], length[2]) followed by `length` bytes.
        while raw.len() < 5 || raw.len() < 5 + usize::from(u16::from_be_bytes([raw[3], raw[4]])) {
            let mut chunk = [0u8; 4096];
            let n = tcp.read(&mut chunk).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "anytls regression server: EOF before first app-data record",
                ));
            }
            raw.extend_from_slice(&chunk[..n]);
        }
        let rec_len = usize::from(u16::from_be_bytes([raw[3], raw[4]]));
        let record: Vec<u8> = raw.drain(..5 + rec_len).collect();

        // Feed exactly this one record to rustls.
        {
            let mut cur = std::io::Cursor::new(&record[..]);
            if let Some(c) = conn.as_mut() {
                c.read_tls(&mut cur)?;
            } else {
                acceptor.read_tls(&mut cur)?;
            }
        }

        // Promote the Acceptor to a ServerConnection once the ClientHello
        // has been received.
        if conn.is_none() {
            if let Some(accepted) = acceptor.accept().map_err(|(e, _)| invalid_data(e))? {
                conn = Some(
                    accepted
                        .into_connection(Arc::clone(&config))
                        .map_err(|(e, _)| invalid_data(e))?,
                );
            }
        }

        // Decrypt / advance state, flush any queued TLS bytes, and — once
        // the handshake is done — look for the first application plaintext.
        if let Some(c) = conn.as_mut() {
            c.process_new_packets().map_err(invalid_data)?;

            while c.wants_write() {
                let mut out = Vec::new();
                let written = c.write_tls(&mut out)?;
                if written == 0 {
                    break;
                }
                tcp.write_all(&out).await?;
            }

            if !c.is_handshaking() {
                let mut plain = vec![0u8; 65535];
                // rustls' `Reader::read` returns `WouldBlock` when a record
                // carries no application plaintext (e.g. the TLS 1.3 client
                // Finished, which rides in a type-23 record on the wire).
                // Treat that as "zero bytes for this record" and keep
                // scanning; the first non-empty plaintext is the auth.
                let n = {
                    let mut r = c.reader();
                    match r.read(&mut plain) {
                        Ok(n) => n,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => 0,
                        Err(e) => return Err(e),
                    }
                };
                if n > 0 {
                    plain.truncate(n);
                    return Ok(plain);
                }
            }
        }
    }
}

/// Regression for #469: the AnyTLS auth record must arrive in a *single* TLS
/// record, because the reference anytls server authenticates with one read
/// off the TLS connection. The `anytls_rs::server::Server`-based tests above
/// use `read_exact` (incremental) auth and so never caught the multi-write
/// bug; this test drives a record-granular TLS server (see
/// [`capture_first_appdata_plaintext`]) and asserts the first application
/// record carries the *entire* auth header. It lives in `meow-proxy`, not
/// the vendored `meow-anytls` crate, so a future re-vendor cannot silently
/// drop it.
#[tokio::test]
async fn anytls_auth_record_arrives_in_single_tls_record() {
    install_crypto_provider();
    let (cert, key) = self_signed_cert();
    let server_config = Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let (tx, rx) = tokio::sync::oneshot::channel();
    let server_h = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept regression client");
        let result = capture_first_appdata_plaintext(tcp, server_config).await;
        let _ = tx.send(result);
    });

    // Real adapter: it dials, completes the TLS handshake, and emits the
    // auth record. We don't care whether `dial_tcp` ultimately succeeds —
    // the regression server closes right after capturing auth, so the
    // client's post-auth session setup may error. The assertion is purely
    // server-side: did the whole auth come over in one TLS record? Run the
    // dial on a detached task so the test isn't held hostage to the
    // client's post-auth error handling.
    //
    // Invariant this test depends on: a *freshly constructed* adapter has
    // an empty session pool, so the first `dial_tcp` opens a brand-new
    // session — i.e. performs the TLS handshake and calls
    // `send_authentication` (the very thing we're guarding). Reusing an
    // adapter across tests, or any future pool change that served a cached
    // session instead of dialing, would skip auth and silently
    // false-pass. Keep the adapter test-local and one-shot.
    let adapter = AnytlsAdapter::new(
        "regress-single-tls-record",
        &server_addr.ip().to_string(),
        server_addr.port(),
        PASSWORD,
        Some("localhost"),
        true,
        true,
    )
    .expect("adapter must build");

    let dial_h = tokio::spawn(async move {
        let metadata = Metadata {
            network: Network::Tcp,
            host: smol_str::SmolStr::from("127.0.0.1"),
            // Unused: the regression server closes before any relay happens.
            dst_port: 1,
            ..Default::default()
        };
        // Drive the dial; ignore the outcome.
        let _ = timeout(T, adapter.dial_tcp(&metadata)).await;
    });

    let record = timeout(T, rx)
        .await
        .expect("regression server must report in time")
        .expect("regression server channel must not close prematurely")
        .expect("regression server handshake/capture must not error");

    // Under the old 3-write code the first TLS record carried only the
    // 32-byte password hash; the reference server's single read then EOF'd
    // on the 2-byte padding length. Require the full header at minimum.
    assert!(
        record.len() >= 34,
        "first TLS record must carry the entire auth header (>= 34 bytes: \
         32-byte password hash + 2-byte padding0 length); got only {} bytes — \
         the auth was split across multiple TLS records (regression of #469)",
        record.len(),
    );

    let expected_hash = anytls_rs::hash_password(PASSWORD);
    assert_eq!(
        &record[..32],
        expected_hash.as_slice(),
        "password-hash prefix must match the adapter's password",
    );
    let padding_len = usize::from(u16::from_be_bytes([record[32], record[33]]));
    assert_eq!(
        record.len(),
        32 + 2 + padding_len,
        "record length must equal 32 (hash) + 2 (length) + padding0 length",
    );
    assert!(
        record[34..].iter().all(|&b| b == 0),
        "padding0 bytes must be zero-filled",
    );

    // Best-effort cleanup; the tasks are likely already settled.
    server_h.abort();
    dial_h.abort();
}

// ─── Regression: UoT request rides the open's first flush (#535) ──────────
//
// sing-box's anytls inbound sequences a UoT stream as: read destination →
// see the magic address → `uot.ReadRequest(conn)` blocks on the wire →
// `RoutePacketConnectionEx` → `N.HandshakeSuccess` → SYNACK. The open no
// longer waits for SYNACK, so that ordering can no longer deadlock — but
// the request still goes out with the first flush, a latency measure where
// upstream sends it lazily with the first datagram (`uot.NewLazyConn`).
// The vendored `anytls_rs::server::Server` SYNACKs unconditionally right
// after the destination (handler.rs), so the tests above cannot pin this
// ordering. The fake below speaks just enough AnyTLS — TLS, auth, the
// frame layer — to reproduce sing-box's ordering: it withholds SYNACK
// until the UoT request has been consumed, then echoes datagrams back.

/// Bytes consumed by a SOCKS5-family `ATYP+ADDR+PORT` at the front of
/// `buf`; `None` while more bytes are needed.
fn socks5_addr_len(buf: &[u8]) -> Option<usize> {
    let need = match *buf.first()? {
        0x01 => 1 + 4 + 2,
        0x03 => 2 + usize::from(*buf.get(1)?) + 2,
        0x04 => 1 + 16 + 2,
        other => panic!("fake anytls server: bad socks5 atyp {other:#x}"),
    };
    (buf.len() >= need).then_some(need)
}

/// Same shape for a uot-family `ATYP+ADDR+PORT` (0x00/0x01/0x02).
fn uot_addr_len(buf: &[u8]) -> Option<usize> {
    let need = match *buf.first()? {
        0x00 => 1 + 4 + 2,
        0x02 => 2 + usize::from(*buf.get(1)?) + 2,
        0x01 => 1 + 16 + 2,
        other => panic!("fake anytls server: bad uot atyp {other:#x}"),
    };
    (buf.len() >= need).then_some(need)
}

/// Bytes consumed by a complete uot datagram (`addr + u16 len + payload`).
fn uot_datagram_len(buf: &[u8]) -> Option<usize> {
    let addr_len = uot_addr_len(buf)?;
    let payload = u16::from_be_bytes([*buf.get(addr_len)?, *buf.get(addr_len + 1)?]) as usize;
    (buf.len() >= addr_len + 2 + payload).then_some(addr_len + 2 + payload)
}

/// Whether a parsed SOCKS5-family `addr+port` slice names the UoT magic
/// destination (`sp.v2.udp-over-tcp.arpa`, domain form).
fn is_uot_magic(socks5_addr: &[u8]) -> bool {
    let magic = UDP_OVER_TCP_MAGIC_ADDR.as_bytes();
    socks5_addr.len() == magic.len() + 4
        && socks5_addr[0] == 0x03
        && usize::from(socks5_addr[1]) == magic.len()
        && socks5_addr[2..2 + magic.len()] == *magic
}

async fn write_anytls_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    cmd: Command,
    stream_id: u32,
    data: &[u8],
) -> std::io::Result<()> {
    let mut frame = Vec::with_capacity(7 + data.len());
    frame.push(u8::from(cmd));
    frame.extend_from_slice(&stream_id.to_be_bytes());
    frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
    frame.extend_from_slice(data);
    writer.write_all(&frame).await?;
    writer.flush().await
}

/// Per-stream reassembly state for the fake server. PSH payloads are
/// appended to `buf` and consumed element by element — AnyTLS padding may
/// split a frame across TLS records, and the client may coalesce writes,
/// so framing must be rebuilt from the byte stream.
#[derive(Default)]
struct FakeUotStream {
    buf: Vec<u8>,
    stage: FakeUotStage,
}

#[derive(Default)]
enum FakeUotStage {
    /// Waiting for the SOCKS5 destination that follows SYN.
    #[default]
    Dst,
    /// UoT stream: holding SYNACK until the request arrives (sing-box order).
    Request,
    /// UoT relay: parse and echo whole datagrams.
    Relay,
    /// Non-UoT stream: SYNACK already sent; payload is drained and dropped.
    Dead,
}

/// One accepted connection of the fake server: authenticate, then serve
/// frames until EOF.
async fn run_singbox_uot_session(
    tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
) -> std::io::Result<()> {
    let (mut reader, mut writer) = tokio::io::split(tls);

    // Auth record: SHA256(password) + u16be padding0_len + padding0. Read
    // and discard — ordering, not auth, is what this fake pins.
    let mut auth = [0u8; 34];
    reader.read_exact(&mut auth).await?;
    let mut padding = vec![0u8; u16::from_be_bytes([auth[32], auth[33]]) as usize];
    reader.read_exact(&mut padding).await?;

    let mut streams = std::collections::HashMap::<u32, FakeUotStream>::new();
    loop {
        let mut header = [0u8; 7];
        reader.read_exact(&mut header).await?;
        let cmd = Command::from(header[0]);
        let stream_id = u32::from_be_bytes(header[1..5].try_into().unwrap());
        let mut data = vec![0u8; u16::from_be_bytes([header[5], header[6]]) as usize];
        reader.read_exact(&mut data).await?;

        match cmd {
            Command::Syn => {
                streams.insert(stream_id, FakeUotStream::default());
            }
            Command::Fin => {
                streams.remove(&stream_id);
            }
            Command::HeartRequest => {
                write_anytls_frame(&mut writer, Command::HeartResponse, stream_id, &[]).await?;
            }
            Command::Push => {
                let Some(stream) = streams.get_mut(&stream_id) else {
                    continue;
                };
                stream.buf.extend_from_slice(&data);
                loop {
                    match stream.stage {
                        FakeUotStage::Dst => {
                            let Some(n) = socks5_addr_len(&stream.buf) else {
                                break;
                            };
                            let uot = is_uot_magic(&stream.buf[..n]);
                            let port = u16::from_be_bytes([stream.buf[n - 2], stream.buf[n - 1]]);
                            stream.buf.drain(..n);
                            if uot {
                                stream.stage = FakeUotStage::Request;
                            } else if port == FAKE_REFUSED_PORT {
                                // Outbound dial failed: SYNACK carries the
                                // error message (protocol v2).
                                write_anytls_frame(
                                    &mut writer,
                                    Command::SynAck,
                                    stream_id,
                                    b"connection refused",
                                )
                                .await?;
                                stream.stage = FakeUotStage::Dead;
                            } else if port == FAKE_SILENT_PORT {
                                // A server that never SYNACKs (protocol v1).
                                stream.stage = FakeUotStage::Dead;
                            } else {
                                // Non-UoT destination: SYNACK immediately,
                                // the vendored server's unconditional shape.
                                write_anytls_frame(&mut writer, Command::SynAck, stream_id, &[])
                                    .await?;
                                stream.stage = FakeUotStage::Dead;
                            }
                        }
                        FakeUotStage::Request => {
                            // UoT request: isConnect (1) + SOCKS5 addr+port.
                            // `dial_udp` only ever sends Bind (isConnect=0),
                            // so the byte is skipped without validation.
                            if stream.buf.is_empty() {
                                break;
                            }
                            let Some(n) = socks5_addr_len(&stream.buf[1..]) else {
                                break;
                            };
                            stream.buf.drain(..1 + n);
                            // sing-box order: the request must be on the wire
                            // before handshake success is reported.
                            write_anytls_frame(&mut writer, Command::SynAck, stream_id, &[])
                                .await?;
                            stream.stage = FakeUotStage::Relay;
                        }
                        FakeUotStage::Relay => {
                            let Some(n) = uot_datagram_len(&stream.buf) else {
                                break;
                            };
                            // Echo: the datagram's own uot addr becomes the
                            // reply's source address.
                            let datagram = stream.buf[..n].to_vec();
                            stream.buf.drain(..n);
                            write_anytls_frame(&mut writer, Command::Push, stream_id, &datagram)
                                .await?;
                        }
                        FakeUotStage::Dead => {
                            stream.buf.clear();
                            break;
                        }
                    }
                }
            }
            // Settings, ServerSettings-side commands, Waste padding, alerts:
            // none need a response for this fake.
            _ => {}
        }
    }
}

/// Destination port the fake refuses with an error SYNACK.
const FAKE_REFUSED_PORT: u16 = 9;
/// Destination port the fake never SYNACKs, like a protocol v1 server.
const FAKE_SILENT_PORT: u16 = 7;

/// Start the sing-box-ordered fake AnyTLS server; returns its bound addr.
async fn start_singbox_uot_server(
    cert_der: rustls::pki_types::CertificateDer<'static>,
    key_der: rustls::pki_types::PrivateKeyDer<'static>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let tls_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = Arc::new(tokio_rustls::TlsAcceptor::from(Arc::new(tls_config)));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let h = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = Arc::clone(&acceptor);
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    let _ = run_singbox_uot_session(tls).await;
                }
            });
        }
    });
    (addr, h)
}

/// Issue #535 ordering, kept: `dial_udp` puts the UoT request on the wire
/// in the open's first flush. The open no longer waits for SYNACK, so the
/// request-gated fake below can no longer deadlock the dial — what this
/// pins now is the wire-order interop: the request lands ahead of the
/// first datagram, the fake SYNACKs on consuming it, then echoes.
#[tokio::test]
async fn anytls_udp_survives_singbox_synack_after_uot_request_ordering() {
    install_crypto_provider();

    let (cert, key) = self_signed_cert();
    let (server_addr, _server_h) = start_singbox_uot_server(cert, key).await;
    let adapter = AnytlsAdapter::new(
        "test-anytls-udp-singbox",
        &server_addr.ip().to_string(),
        server_addr.port(),
        PASSWORD,
        Some("localhost"),
        true,
        true,
    )
    .expect("adapter must build");

    // Arbitrary UDP destination; the fake echoes datagrams itself.
    let target: SocketAddr = "192.0.2.1:5353".parse().unwrap();
    let conn = timeout(
        Duration::from_secs(5),
        adapter.dial_udp(&udp_metadata(target)),
    )
    .await
    .expect("dial_udp must not stall on a request-gated SYNACK")
    .expect("dial_udp must succeed against sing-box-ordered SYNACK");

    timeout(T, conn.write_packet(b"ping", &target))
        .await
        .expect("write_packet must not stall")
        .expect("write_packet must succeed");
    let mut buf = [0u8; 64];
    let (n, from) = timeout(T, conn.read_packet(&mut buf))
        .await
        .expect("read_packet must not stall")
        .expect("read_packet must succeed");
    assert_eq!(&buf[..n], b"ping", "echoed payload must match");
    assert_eq!(from, target, "reply must carry the datagram's uot source");
}

/// Companion to the UoT-ordering regression: the same sing-box-ordered
/// fake must still SYNACK a *non*-UoT destination right after the address,
/// which is the unconditional shape the vendored server (and sing-box for
/// regular streams) produces. Covers the fake's `Dead` stage — payload is
/// drained, not echoed — and pins that `dial_tcp` was untouched by the
/// eager-payload open path.
#[tokio::test]
async fn anytls_tcp_gets_immediate_synack_from_singbox_ordered_fake() {
    install_crypto_provider();

    let (cert, key) = self_signed_cert();
    let (server_addr, _server_h) = start_singbox_uot_server(cert, key).await;
    let adapter = AnytlsAdapter::new(
        "test-anytls-tcp-singbox",
        &server_addr.ip().to_string(),
        server_addr.port(),
        PASSWORD,
        Some("localhost"),
        true,
        true,
    )
    .expect("adapter must build");

    let metadata = Metadata {
        network: Network::Tcp,
        host: smol_str::SmolStr::from("192.0.2.2"),
        dst_ip: Some("192.0.2.2".parse().unwrap()),
        dst_port: 443,
        ..Default::default()
    };
    let mut conn = timeout(T, adapter.dial_tcp(&metadata))
        .await
        .expect("dial_tcp must not stall on a non-uot destination")
        .expect("dial_tcp must succeed — synack follows the dst immediately");

    // The fake drains non-uot payload (Dead stage); write reaches the wire
    // but nothing is echoed, so only the write side is asserted.
    timeout(T, conn.write_all(b"GET / HTTP/1.0\r\n\r\n"))
        .await
        .expect("tcp write must not stall")
        .expect("tcp write must succeed");
    conn.flush().await.unwrap();
}

fn tcp_metadata(port: u16) -> Metadata {
    Metadata {
        network: Network::Tcp,
        host: smol_str::SmolStr::from("192.0.2.2"),
        dst_ip: Some("192.0.2.2".parse().unwrap()),
        dst_port: port,
        ..Default::default()
    }
}

/// `dial_tcp` hands the stream back without waiting for SYNACK, like the
/// reference clients (mihomo / sing-anytls `CreateProxy`), so a server that
/// never SYNACKs (protocol v1) neither stalls the dial nor blocks the first
/// write. Waiting cost every stream one extra round trip.
#[tokio::test]
async fn anytls_tcp_dial_does_not_wait_for_synack() {
    install_crypto_provider();

    let (cert, key) = self_signed_cert();
    let (server_addr, _server_h) = start_singbox_uot_server(cert, key).await;
    let adapter = AnytlsAdapter::new(
        "test-anytls-tcp-no-synack",
        &server_addr.ip().to_string(),
        server_addr.port(),
        PASSWORD,
        Some("localhost"),
        true,
        true,
    )
    .expect("adapter must build");

    let mut conn = timeout(T, adapter.dial_tcp(&tcp_metadata(FAKE_SILENT_PORT)))
        .await
        .expect("dial_tcp must not wait for a SYNACK that never comes")
        .expect("dial_tcp must succeed");
    timeout(T, conn.write_all(b"GET / HTTP/1.0\r\n\r\n"))
        .await
        .expect("tcp write must not stall")
        .expect("tcp write must succeed");
    conn.flush().await.unwrap();
}

/// A SYNACK carrying an error (the server's outbound dial failed) arrives
/// after `dial_tcp` returned; it must close the stream so the caller's
/// read ends promptly instead of hanging — mihomo surfaces it the same way,
/// on the next read.
#[tokio::test]
async fn anytls_tcp_error_synack_ends_the_stream() {
    install_crypto_provider();

    let (cert, key) = self_signed_cert();
    let (server_addr, _server_h) = start_singbox_uot_server(cert, key).await;
    let adapter = AnytlsAdapter::new(
        "test-anytls-tcp-refused",
        &server_addr.ip().to_string(),
        server_addr.port(),
        PASSWORD,
        Some("localhost"),
        true,
        true,
    )
    .expect("adapter must build");

    let mut conn = timeout(T, adapter.dial_tcp(&tcp_metadata(FAKE_REFUSED_PORT)))
        .await
        .expect("dial_tcp must not stall")
        .expect("dial_tcp returns before the error SYNACK arrives");
    let mut buf = [0u8; 16];
    let read = timeout(T, conn.read(&mut buf))
        .await
        .expect("an error SYNACK must end the stream, not leave the read hanging");
    assert!(
        matches!(read, Ok(0) | Err(_)),
        "a refused stream must not yield data: {read:?}"
    );
}

/// Issue #570 — `connect_over` must apply the adapter's TLS layer to the
/// relay-supplied stream, then run AnyTLS auth + session + proxy-stream on
/// top. The upstream is plain TCP to the anytls server; the adapter's own
/// TlsLayer terminates on it, so the server sees a normal TLS client.
#[tokio::test]
async fn anytls_connect_over_runs_tls_auth_and_stream() {
    install_crypto_provider();

    let (echo_addr, _echo_h) = start_echo_server().await;
    let (cert, key) = self_signed_cert();
    let (server_addr, _server_h) = start_anytls_server(cert, key).await;

    let adapter = AnytlsAdapter::new(
        "test-anytls-connect-over",
        &server_addr.ip().to_string(),
        server_addr.port(),
        PASSWORD,
        Some("localhost"),
        true,
        false,
    )
    .expect("adapter must build");

    // Relay hop-0 leg: plain TCP already connected to the anytls server.
    let upstream = tokio::net::TcpStream::connect(server_addr)
        .await
        .expect("upstream connect");
    let metadata = Metadata {
        network: Network::Tcp,
        host: smol_str::SmolStr::from(echo_addr.ip().to_string()),
        dst_port: echo_addr.port(),
        ..Default::default()
    };

    let mut conn = timeout(T, adapter.connect_over(Box::new(upstream), &metadata))
        .await
        .expect("connect_over must not stall")
        .expect("connect_over must succeed end-to-end");

    let payload = b"anytls over relay-supplied stream";
    timeout(T, conn.write_all(payload))
        .await
        .expect("write must not stall")
        .expect("write must succeed");
    timeout(T, conn.flush())
        .await
        .expect("flush must not stall")
        .expect("flush must succeed");

    let mut buf = vec![0u8; payload.len()];
    timeout(T, conn.read_exact(&mut buf))
        .await
        .expect("echo must not stall")
        .expect("echo must succeed");
    assert_eq!(&buf[..], payload, "echo payload must match what we wrote");
}

async fn wait_pool(adapter: &AnytlsAdapter, live: usize, idle: usize) {
    timeout(T, async {
        loop {
            if adapter.pool_counts() == (live, idle) {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        let (got_live, got_idle) = adapter.pool_counts();
        panic!("pool did not reach live={live} idle={idle} (live={got_live} idle={got_idle})")
    });
}

// ── `dialer-proxy` injection (PR #972, Batch-2 parity) ──────────────────

/// A `dialer-proxy` front stand-in: reports `is_proxy()` and counts every
/// transport it hands out. Its `dial` is a plain TCP connect to the AnyTLS
/// server — what a real front's resolved chain terminates in — which is
/// enough to prove the vendored client layered TLS + auth + its session
/// pool on the chained stream (the in-process server is real).
struct CountingFrontDialer {
    dials: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl TcpDialer for CountingFrontDialer {
    async fn dial(
        &self,
        host: &str,
        port: u16,
        _internal: bool,
    ) -> io::Result<Box<dyn meow_transport::Stream>> {
        self.dials.fetch_add(1, Ordering::SeqCst);
        let stream = tokio::net::TcpStream::connect((host, port)).await?;
        Ok(Box::new(stream))
    }

    fn is_proxy(&self) -> bool {
        true
    }
}

/// Injected chain: every session's transport comes from the front, the
/// adapter's TLS layer handshakes on it (`TlsConnect::connect_stream`), and
/// sessions pool exactly like direct ones — a second `dial_tcp` must not
/// re-dial the front. `connect_over` stays the unpooled relay path and
/// never touches the injected dialer; `reset_sessions` forces a fresh
/// transport dial.
#[tokio::test]
async fn anytls_injected_dialer_chains_tcp_and_pools_sessions() {
    install_crypto_provider();

    let (echo_addr, _echo_h) = start_echo_server().await;
    let (cert, key) = self_signed_cert();
    let (server_addr, _server_h) = start_anytls_server(cert, key).await;

    let dials = Arc::new(AtomicUsize::new(0));
    let adapter = AnytlsAdapter::new(
        "test-anytls-chained",
        &server_addr.ip().to_string(),
        server_addr.port(),
        PASSWORD,
        Some("localhost"),
        true,
        false,
    )
    .expect("adapter must build")
    .with_dialer(Arc::new(CountingFrontDialer {
        dials: Arc::clone(&dials),
    }));

    let metadata = Metadata {
        network: Network::Tcp,
        host: smol_str::SmolStr::from(echo_addr.ip().to_string()),
        dst_port: echo_addr.port(),
        ..Default::default()
    };

    // First dial: one chained transport carrying TLS + auth + the stream.
    let mut conn = timeout(T, adapter.dial_tcp(&metadata))
        .await
        .expect("chained dial_tcp must not stall")
        .expect("chained dial_tcp must succeed");
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    let payload = b"anytls over injected chain";
    timeout(T, conn.write_all(payload))
        .await
        .expect("chained write must not stall")
        .expect("chained write must succeed");
    conn.flush().await.unwrap();
    let mut buf = vec![0u8; payload.len()];
    timeout(T, conn.read_exact(&mut buf))
        .await
        .expect("chained echo must not stall")
        .expect("chained echo must succeed");
    assert_eq!(&buf[..], payload);
    drop(conn);
    wait_pool(&adapter, 1, 1).await;

    // Second dial reuses the pooled session — the front is not re-dialed.
    let conn2 = timeout(T, adapter.dial_tcp(&metadata))
        .await
        .expect("second chained dial must not stall")
        .expect("second chained dial must succeed");
    assert_eq!(
        dials.load(Ordering::SeqCst),
        1,
        "a pooled session must not re-dial the front"
    );
    drop(conn2);
    wait_pool(&adapter, 1, 1).await;

    // `connect_over` is the unpooled relay path: it bypasses the injected
    // dialer entirely, so the count stays put and its session can never
    // leak into the pool.
    let upstream = tokio::net::TcpStream::connect(server_addr)
        .await
        .expect("upstream connect");
    let conn3 = timeout(T, adapter.connect_over(Box::new(upstream), &metadata))
        .await
        .expect("connect_over must not stall")
        .expect("connect_over must succeed");
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    drop(conn3);

    // Reset flushes the generation: the next dial builds a new session on
    // a freshly chained transport — a pre-reset session can never be
    // handed out.
    adapter.reset_sessions();
    let conn4 = timeout(T, adapter.dial_tcp(&metadata))
        .await
        .expect("post-reset dial must not stall")
        .expect("post-reset dial must succeed");
    assert_eq!(
        dials.load(Ordering::SeqCst),
        2,
        "reset_sessions must force a fresh transport dial"
    );
    drop(conn4);
}

/// `udp: true` UoT rides the same injected session — the front only has
/// to carry TCP for chained UDP to work.
#[tokio::test]
async fn anytls_injected_dialer_carries_udp_over_tcp() {
    install_crypto_provider();

    let (echo_addr, _echo_h) = start_udp_echo_server().await;
    let (cert, key) = self_signed_cert();
    let (server_addr, _server_h) = start_anytls_server(cert, key).await;

    let dials = Arc::new(AtomicUsize::new(0));
    let adapter = AnytlsAdapter::new(
        "test-anytls-chained-udp",
        &server_addr.ip().to_string(),
        server_addr.port(),
        PASSWORD,
        Some("localhost"),
        true,
        true,
    )
    .expect("adapter must build")
    .with_dialer(Arc::new(CountingFrontDialer {
        dials: Arc::clone(&dials),
    }));

    let conn = timeout(T, adapter.dial_udp(&udp_metadata(echo_addr)))
        .await
        .expect("chained dial_udp must not stall")
        .expect("chained dial_udp must succeed");
    assert_eq!(
        dials.load(Ordering::SeqCst),
        1,
        "UoT must be built on a chained transport"
    );

    let payload = b"anytls udp over injected chain";
    let sent = timeout(T, conn.write_packet(payload, &echo_addr))
        .await
        .expect("write_packet must not stall")
        .expect("write_packet must succeed");
    assert_eq!(sent, payload.len());
    let mut buf = vec![0u8; 2048];
    let (n, from) = timeout(T, conn.read_packet(&mut buf))
        .await
        .expect("read_packet must not stall")
        .expect("read_packet must succeed");
    assert_eq!(&buf[..n], payload);
    assert_eq!(from, echo_addr);
}

/// A dead front must fail the dial, not silently bypass the chain to a
/// direct connection (fail-closed; ADR-0002 Class-A divergence guard).
struct FailingFrontDialer;

#[async_trait::async_trait]
impl TcpDialer for FailingFrontDialer {
    async fn dial(
        &self,
        _host: &str,
        _port: u16,
        _internal: bool,
    ) -> io::Result<Box<dyn meow_transport::Stream>> {
        Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "front hop is down",
        ))
    }

    fn is_proxy(&self) -> bool {
        true
    }
}

#[tokio::test]
async fn anytls_injected_dialer_fails_closed_when_front_dial_fails() {
    install_crypto_provider();

    // The server is reachable direct — if the adapter silently bypassed
    // the injected dialer this dial would succeed.
    let (cert, key) = self_signed_cert();
    let (server_addr, _server_h) = start_anytls_server(cert, key).await;
    let adapter = AnytlsAdapter::new(
        "test-anytls-chained-dead-front",
        &server_addr.ip().to_string(),
        server_addr.port(),
        PASSWORD,
        Some("localhost"),
        true,
        false,
    )
    .expect("adapter must build")
    .with_dialer(Arc::new(FailingFrontDialer));

    let Err(err) = timeout(T, adapter.dial_tcp(&tcp_metadata(443)))
        .await
        .expect("dial must not stall")
    else {
        panic!("a dead front must fail the dial");
    };
    assert!(
        err.to_string().contains("front hop is down"),
        "the front's error must surface, not a direct-connect result: {err}"
    );
}

/// End-to-end WriteBytes headroom contract: feed the dialed conn slots
/// built the way `RelayOptions` builds them (7-byte
/// zero headroom + payload in one BytesMut), read the echo back — every
/// byte must be the payload byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anytls_write_bytes_headroom_round_trip_exact() {
    install_crypto_provider();
    let (echo_addr, _echo_h) = start_echo_server().await;
    let (cert, key) = self_signed_cert();
    let (server_addr, _server_h) = start_anytls_server(cert, key).await;
    let adapter = AnytlsAdapter::new(
        "test-anytls-wb",
        &server_addr.ip().to_string(),
        server_addr.port(),
        PASSWORD,
        Some("localhost"),
        true,
        true,
    )
    .expect("adapter must build");
    let metadata = Metadata {
        network: Network::Tcp,
        host: smol_str::SmolStr::from(echo_addr.ip().to_string()),
        dst_port: echo_addr.port(),
        ..Default::default()
    };
    let mut conn = timeout(T, adapter.dial_tcp(&metadata))
        .await
        .unwrap()
        .unwrap();

    const SLOT: usize = 64 * 1024;
    const TOTAL: usize = 4 * 1024 * 1024;

    // One task drives both legs on the same `&mut conn` — exactly what
    // `RelayOptions` does (a single poller that
    // alternates reader/writer borrows): `write_bytes()` hands out a
    // `&mut dyn WriteBytes` view borrowed from the conn, so splitting
    // the conn up-front would make the view unreachable. Write one
    // relay-shaped slot, drain its echo, repeat — a pure write-then-read
    // burst would deadlock once the server's write-side kernel buffer
    // fills and it stops draining our writes.
    let mut bm = bytes::BytesMut::with_capacity(SLOT);
    let mut pending: Option<bytes::BytesMut> = None;
    let mut sent = 0usize;
    let mut got = 0usize;
    let mut alien = Vec::new();
    let mut buf = vec![0u8; SLOT];
    while got < TOTAL {
        if sent < TOTAL {
            if pending.is_none() {
                if bm.capacity() - bm.len() < SLOT && !bm.try_reclaim(SLOT) {
                    bm.reserve(SLOT);
                }
                bm.put_bytes(0u8, 7);
                let n = (TOTAL - sent).min(SLOT - 7);
                bm.extend_from_slice(&vec![0x41u8; n]);
                sent += n;
                pending = Some(bm.split_to(bm.len()));
            }
            let wb = conn
                .write_bytes()
                .expect("anytls conn must expose WriteBytes");
            std::future::poll_fn(|cx| {
                std::pin::Pin::new(&mut *wb).poll_write_bytes(cx, &mut pending)
            })
            .await
            .unwrap();
        }
        // Drain the echo for what has been offered so far — the server
        // returns exactly `sent` bytes, so this always terminates.
        while got < sent {
            let n = timeout(T, conn.read(&mut buf)).await.unwrap().unwrap();
            assert!(n > 0, "echo closed early at {got}/{TOTAL}");
            for (i, &b) in buf[..n].iter().enumerate() {
                if b != 0x41 {
                    alien.push(got + i);
                }
            }
            got += n;
        }
    }
    conn.flush().await.unwrap();

    assert_eq!(got, TOTAL, "echoed byte count");
    assert!(alien.is_empty(), "alien bytes at offsets {alien:?}");
}

#[tokio::test]
async fn anytls_disable_reuse_dials_dedicated_session_per_tcp_and_udp_stream() {
    install_crypto_provider();

    let (tcp_echo, _tcp_h) = start_echo_server().await;
    let (udp_echo, _udp_h) = start_udp_echo_server().await;
    let (cert, key) = self_signed_cert();
    let (server_addr, _server_h) = start_anytls_server(cert, key).await;

    let dials = Arc::new(AtomicUsize::new(0));
    let tls_opts = AnytlsTlsOptions {
        sni: Some("localhost".into()),
        skip_cert_verify: true,
        ..Default::default()
    };
    let pool_opts = AnytlsPoolOptions {
        disable_reuse: true,
        ..Default::default()
    };
    let adapter = AnytlsAdapter::new_with_options(
        "test-anytls-disable-reuse",
        &server_addr.ip().to_string(),
        server_addr.port(),
        PASSWORD,
        &tls_opts,
        pool_opts,
        true,
    )
    .expect("adapter must build")
    .with_dialer(Arc::new(CountingFrontDialer {
        dials: Arc::clone(&dials),
    }));

    let tcp_meta = Metadata {
        network: Network::Tcp,
        host: smol_str::SmolStr::from(tcp_echo.ip().to_string()),
        dst_port: tcp_echo.port(),
        ..Default::default()
    };
    for expected_dials in 1..=2 {
        let mut conn = timeout(T, adapter.dial_tcp(&tcp_meta))
            .await
            .expect("dial_tcp timeout")
            .expect("dial_tcp");
        assert_eq!(dials.load(Ordering::SeqCst), expected_dials);
        conn.write_all(b"no-reuse-tcp").await.unwrap();
        conn.flush().await.unwrap();
        let mut got = [0u8; 12];
        timeout(T, conn.read_exact(&mut got))
            .await
            .expect("read timeout")
            .expect("read");
        assert_eq!(&got, b"no-reuse-tcp");
        conn.shutdown().await.unwrap();
        drop(conn);
        wait_pool(&adapter, 0, 0).await;
    }

    for expected_dials in 3..=4 {
        let conn = timeout(T, adapter.dial_udp(&udp_metadata(udp_echo)))
            .await
            .expect("dial_udp timeout")
            .expect("dial_udp");
        assert_eq!(dials.load(Ordering::SeqCst), expected_dials);
        timeout(T, conn.write_packet(b"no-reuse-udp", &udp_echo))
            .await
            .expect("write_packet timeout")
            .expect("write_packet");
        let mut buf = [0u8; 64];
        let (n, from) = timeout(T, conn.read_packet(&mut buf))
            .await
            .expect("read_packet timeout")
            .expect("read_packet");
        assert_eq!(&buf[..n], b"no-reuse-udp");
        assert_eq!(from, udp_echo);
        drop(conn);
        wait_pool(&adapter, 0, 0).await;
    }
}
