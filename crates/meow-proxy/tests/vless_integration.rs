#![cfg(feature = "vless")]
//! Integration tests for the VLESS outbound proxy adapter (§H, M1.B-2).
//!
//! Uses an embedded mock VLESS server over plain TCP — no external binaries
//! required.  The mock parses the VLESS request header, validates the UUID,
//! writes the response header, then relays TCP traffic to the echo target.
//!
//! Tests that require a real `xray` binary (H3 UDP, H4 Vision, H6 delay-probe)
//! check for the binary at runtime and emit a `SKIP:` line when absent.
//! Set `MIHOMO_REQUIRE_INTEGRATION_BINS=1` to fail instead of skip.

#[cfg(feature = "vless")]
mod vless_tests {
    use meow_common::{Metadata, Network, ProxyAdapter};
    use meow_proxy::dialer::DirectDialer;
    use meow_proxy::{TransportChain, VlessAdapter};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::{timeout, Duration};

    /// UUID for all VLESS integration tests: b831381d-6324-4d53-ad4f-8cda48b30811
    pub(super) const TEST_UUID: [u8; 16] = [
        0xb8, 0x31, 0x38, 0x1d, 0x63, 0x24, 0x4d, 0x53, 0xad, 0x4f, 0x8c, 0xda, 0x48, 0xb3, 0x08,
        0x11,
    ];

    /// A different UUID — used to simulate a server that rejects the connection.
    const WRONG_UUID: [u8; 16] = [0xff; 16];

    pub(super) const TIMEOUT: Duration = Duration::from_secs(10);

    // ─── TCP echo server ──────────────────────────────────────────────────────

    pub(super) async fn start_tcp_echo_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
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

    // ─── Mock VLESS server ────────────────────────────────────────────────────

    /// Parse the VLESS request header from `stream`.
    ///
    /// Wire format (upstream: `transport/vless/encoding.go::EncodeRequestHeader`):
    /// ```text
    /// version(1=0x00)  uuid(16)  addon_length(1)  addon(N)
    /// cmd(1)  port(2,BE)  addr_type(1)  addr
    /// ```
    /// NOTE: `port` comes BEFORE `addr_type` — the VLESS/VMess convention.
    pub(super) async fn read_vless_header<S: AsyncReadExt + Unpin>(
        stream: &mut S,
    ) -> std::io::Result<([u8; 16], u8, SocketAddr)> {
        // version
        let mut version = [0u8; 1];
        stream.read_exact(&mut version).await?;
        if version[0] != 0x00 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("mock vless: unexpected version byte {:#04x}", version[0]),
            ));
        }

        // uuid (16 bytes)
        let mut uuid = [0u8; 16];
        stream.read_exact(&mut uuid).await?;

        // addon
        let mut addon_len = [0u8; 1];
        stream.read_exact(&mut addon_len).await?;
        if addon_len[0] > 0 {
            let mut addon = vec![0u8; addon_len[0] as usize];
            stream.read_exact(&mut addon).await?;
        }

        // cmd
        let mut cmd = [0u8; 1];
        stream.read_exact(&mut cmd).await?;

        // port (big-endian) — comes BEFORE addr_type per VLESS wire format
        let mut port_bytes = [0u8; 2];
        stream.read_exact(&mut port_bytes).await?;
        let port = u16::from_be_bytes(port_bytes);

        // addr_type + address
        let mut addr_type = [0u8; 1];
        stream.read_exact(&mut addr_type).await?;
        let addr = match addr_type[0] {
            0x01 => {
                // IPv4
                let mut ip = [0u8; 4];
                stream.read_exact(&mut ip).await?;
                SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port)
            }
            0x02 => {
                // Domain
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                let mut domain = vec![0u8; len[0] as usize];
                stream.read_exact(&mut domain).await?;
                let domain_str = String::from_utf8_lossy(&domain);
                // The mock can only relay to loopback — it cannot resolve arbitrary domains.
                let ip = match domain_str.as_ref() {
                    "localhost" | "127.0.0.1" => IpAddr::V4(Ipv4Addr::LOCALHOST),
                    other => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::Unsupported,
                            format!("mock vless: cannot resolve '{other}'"),
                        ));
                    }
                };
                SocketAddr::new(ip, port)
            }
            0x03 => {
                // IPv6
                let mut ip = [0u8; 16];
                stream.read_exact(&mut ip).await?;
                SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::from(ip)), port)
            }
            other => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("mock vless: unknown addr_type {other:#04x}"),
                ));
            }
        };

        Ok((uuid, cmd[0], addr))
    }

    /// Start an in-process mock VLESS server bound to a random loopback port.
    ///
    /// For each connection the server:
    /// 1. Reads the VLESS request header.
    /// 2. Closes without response if the UUID does not match `expected_uuid`.
    /// 3. Writes the VLESS response header `[0x00, 0x00]`.
    /// 4. Relays TCP traffic to `target_addr` (cmd = 0x01).
    pub(super) async fn start_mock_vless_server(
        expected_uuid: [u8; 16],
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_uuid = Arc::new(expected_uuid);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut tcp, _)) = listener.accept().await else {
                    break;
                };
                let expected_uuid = Arc::clone(&expected_uuid);
                tokio::spawn(async move {
                    let Ok((uuid, cmd, target_addr)) = read_vless_header(&mut tcp).await else {
                        eprintln!("mock vless: header parse error");
                        return;
                    };

                    // UUID mismatch — close without response (simulates xray behaviour).
                    if uuid != *expected_uuid {
                        eprintln!("mock vless: UUID mismatch — closing");
                        return;
                    }

                    // VLESS response header: version=0x00, addon_length=0x00.
                    if tcp.write_all(&[0x00, 0x00]).await.is_err() {
                        return;
                    }

                    match cmd {
                        0x01 => {
                            // TCP CONNECT relay
                            match TcpStream::connect(target_addr).await {
                                Ok(mut target) => {
                                    let _ =
                                        tokio::io::copy_bidirectional(&mut tcp, &mut target).await;
                                }
                                Err(e) => {
                                    eprintln!("mock vless: relay connect to {target_addr}: {e}");
                                }
                            }
                        }
                        other => {
                            eprintln!("mock vless: unsupported cmd {other:#04x}");
                        }
                    }
                });
            }
        });

        (addr, handle)
    }

    // ─── H1: TCP plain VLESS round-trip ──────────────────────────────────────

    /// H1: Send 1 KiB through a plain VLESS connection; assert echoed bytes match.
    ///
    /// No outer transport layer — tests the core VLESS header exchange and
    /// bidirectional relay.  Acceptance criterion #3.
    #[tokio::test]
    async fn vless_tcp_plain_roundtrip() {
        let (echo_addr, _echo) = start_tcp_echo_server().await;
        let (vless_addr, _vless) = start_mock_vless_server(TEST_UUID).await;

        let adapter = VlessAdapter::new(
            "test-vless",
            "127.0.0.1",
            vless_addr.port(),
            TEST_UUID,
            None,
            false,
            TransportChain::empty(),
            Arc::new(DirectDialer),
        );

        let metadata = Metadata {
            network: Network::Tcp,
            dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            dst_port: echo_addr.port(),
            ..Default::default()
        };

        let result = timeout(TIMEOUT, adapter.dial_tcp(&metadata)).await;
        let mut conn = result
            .expect("vless_tcp_plain_roundtrip: dial_tcp timed out")
            .expect("vless_tcp_plain_roundtrip: dial_tcp failed");

        let payload: Vec<u8> = (0..1024).map(|i| (i % 256) as u8).collect();
        conn.write_all(&payload).await.expect("write failed");
        conn.flush().await.expect("flush failed");

        let mut buf = vec![0u8; payload.len()];
        conn.read_exact(&mut buf).await.expect("read_exact failed");
        assert_eq!(buf, payload, "TCP echo mismatch");
    }

    // ─── H2: Large-payload round-trip ────────────────────────────────────────

    /// H2: Send 64 KiB; assert echoed bytes match.
    ///
    /// Stresses the VLESS framing path and the relay buffer in the mock.
    #[tokio::test]
    async fn vless_tcp_large_payload_roundtrip() {
        let (echo_addr, _echo) = start_tcp_echo_server().await;
        let (vless_addr, _vless) = start_mock_vless_server(TEST_UUID).await;

        let adapter = VlessAdapter::new(
            "test-vless-large",
            "127.0.0.1",
            vless_addr.port(),
            TEST_UUID,
            None,
            false,
            TransportChain::empty(),
            Arc::new(DirectDialer),
        );

        let metadata = Metadata {
            network: Network::Tcp,
            dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            dst_port: echo_addr.port(),
            ..Default::default()
        };

        let result = timeout(TIMEOUT, adapter.dial_tcp(&metadata)).await;
        let mut conn = result
            .expect("large_payload: dial_tcp timed out")
            .expect("large_payload: dial_tcp failed");

        let payload: Vec<u8> = (0..65536).map(|i| (i % 256) as u8).collect();
        conn.write_all(&payload).await.expect("write failed");
        conn.flush().await.expect("flush failed");

        let mut buf = vec![0u8; payload.len()];
        conn.read_exact(&mut buf).await.expect("read_exact failed");
        assert_eq!(buf, payload, "64 KiB echo mismatch");
    }

    // ─── H3: Concurrent connections ───────────────────────────────────────────

    /// H3: Five simultaneous VLESS connections all complete their echo round-trip.
    ///
    /// Guards against state leakage between concurrent connections (shared UUID
    /// reference, header parse races).
    #[tokio::test]
    async fn vless_tcp_concurrent_connections() {
        let (echo_addr, _echo) = start_tcp_echo_server().await;
        let (vless_addr, _vless) = start_mock_vless_server(TEST_UUID).await;

        let adapter = Arc::new(VlessAdapter::new(
            "test-vless-concurrent",
            "127.0.0.1",
            vless_addr.port(),
            TEST_UUID,
            None,
            false,
            TransportChain::empty(),
            Arc::new(DirectDialer),
        ));

        let mut handles = Vec::new();
        for i in 0u8..5 {
            let adapter = Arc::clone(&adapter);
            let handle = tokio::spawn(async move {
                let metadata = Metadata {
                    network: Network::Tcp,
                    dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                    dst_port: echo_addr.port(),
                    ..Default::default()
                };
                let result = timeout(TIMEOUT, adapter.dial_tcp(&metadata)).await;
                let mut conn = result
                    .expect("concurrent: dial_tcp timed out")
                    .expect("concurrent: dial_tcp failed");

                let payload = vec![i; 128];
                conn.write_all(&payload)
                    .await
                    .expect("concurrent: write failed");
                conn.flush().await.expect("concurrent: flush failed");

                let mut buf = vec![0u8; 128];
                conn.read_exact(&mut buf)
                    .await
                    .expect("concurrent: read_exact failed");
                assert_eq!(buf, payload, "concurrent echo mismatch for i={i}");
            });
            handles.push(handle);
        }

        for handle in handles {
            handle.await.expect("concurrent task panicked");
        }
    }

    // ─── H4: Second small payload (back-to-back writes on same connection) ───

    /// H4: Two sequential payloads on the same connection — guards against
    ///     state corruption between writes (e.g. response header re-read).
    #[tokio::test]
    async fn vless_tcp_sequential_writes_same_connection() {
        let (echo_addr, _echo) = start_tcp_echo_server().await;
        let (vless_addr, _vless) = start_mock_vless_server(TEST_UUID).await;

        let adapter = VlessAdapter::new(
            "test-vless-seq",
            "127.0.0.1",
            vless_addr.port(),
            TEST_UUID,
            None,
            false,
            TransportChain::empty(),
            Arc::new(DirectDialer),
        );

        let metadata = Metadata {
            network: Network::Tcp,
            dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            dst_port: echo_addr.port(),
            ..Default::default()
        };

        let result = timeout(TIMEOUT, adapter.dial_tcp(&metadata)).await;
        let mut conn = result
            .expect("seq: dial_tcp timed out")
            .expect("seq: dial_tcp failed");

        // First payload
        let payload1 = b"hello vless round one";
        conn.write_all(payload1).await.expect("write1 failed");
        conn.flush().await.expect("flush1 failed");
        let mut buf1 = vec![0u8; payload1.len()];
        conn.read_exact(&mut buf1).await.expect("read1 failed");
        assert_eq!(&buf1, payload1, "echo mismatch round 1");

        // Second payload on the same connection
        let payload2 = b"hello vless round two";
        conn.write_all(payload2).await.expect("write2 failed");
        conn.flush().await.expect("flush2 failed");
        let mut buf2 = vec![0u8; payload2.len()];
        conn.read_exact(&mut buf2).await.expect("read2 failed");
        assert_eq!(&buf2, payload2, "echo mismatch round 2");
    }

    // ─── H5: Wrong UUID → clean error ────────────────────────────────────────

    /// H5: UUID mismatch causes the server to close the connection without
    ///     sending a VLESS response header.  The client must surface a clean
    ///     `Err` — not a panic or a raw `UnexpectedEof` propagated to the
    ///     caller without context.
    ///
    /// Upstream: xray-core closes silently on UUID mismatch.
    /// NOT silent — we surface "server closed after header" with context.
    /// Class B per ADR-0002 (same destination, wrong credential).
    #[tokio::test]
    async fn vless_wrong_uuid_fails_cleanly() {
        let (echo_addr, _echo) = start_tcp_echo_server().await;
        // Mock expects TEST_UUID; client sends WRONG_UUID.
        let (vless_addr, _vless) = start_mock_vless_server(TEST_UUID).await;

        let adapter = VlessAdapter::new(
            "test-vless-wrong-uuid",
            "127.0.0.1",
            vless_addr.port(),
            WRONG_UUID,
            None,
            false,
            TransportChain::empty(),
            Arc::new(DirectDialer),
        );

        let metadata = Metadata {
            network: Network::Tcp,
            dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            dst_port: echo_addr.port(),
            ..Default::default()
        };

        let result = timeout(TIMEOUT, adapter.dial_tcp(&metadata)).await;
        let inner = result.expect("wrong-uuid: dial_tcp timed out (expected prompt rejection)");
        // With lazy response reading, dial_tcp succeeds but the first read
        // triggers the error when the server closes after seeing wrong UUID.
        match inner {
            Ok(mut conn) => {
                use tokio::io::AsyncReadExt;
                let mut buf = [0u8; 1];
                let read_result = timeout(TIMEOUT, conn.read(&mut buf)).await;
                let read_inner =
                    read_result.expect("wrong-uuid: read timed out (expected prompt error)");
                let err = read_inner
                    .expect_err("wrong-uuid: read must return Err after server rejection");
                let err_str = err.to_string();
                assert!(
                    err_str.contains("closed")
                        || err_str.contains("eof")
                        || err_str.contains("EOF")
                        || err_str.contains("Eof")
                        || err_str.contains("server")
                        || err_str.contains("UUID"),
                    "error must describe the cause, got: {err_str}"
                );
            }
            Err(e) => {
                // Also acceptable if dial_tcp itself fails.
                let err_str = e.to_string();
                assert!(
                    err_str.contains("server closed")
                        || err_str.contains("UUID")
                        || err_str.contains("server config"),
                    "error must describe the cause, got: {err_str}"
                );
            }
        }
    }

    // ─── H6: health() is accessible after dial (ProxyHealth API guard) ────────

    /// H6 (lite): Assert that `adapter.health()` is accessible without panic after
    ///           a successful `dial_tcp`.  Full history-array validation requires
    ///           the api-delay-endpoints integration harness (cross-spec, M2 scope).
    #[tokio::test]
    async fn vless_health_accessible_after_dial() {
        let (echo_addr, _echo) = start_tcp_echo_server().await;
        let (vless_addr, _vless) = start_mock_vless_server(TEST_UUID).await;

        let adapter = VlessAdapter::new(
            "test-vless-health",
            "127.0.0.1",
            vless_addr.port(),
            TEST_UUID,
            None,
            false,
            TransportChain::empty(),
            Arc::new(DirectDialer),
        );

        let metadata = Metadata {
            network: Network::Tcp,
            dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            dst_port: echo_addr.port(),
            ..Default::default()
        };

        let result = timeout(TIMEOUT, adapter.dial_tcp(&metadata)).await;
        let mut conn = result
            .expect("health: dial_tcp timed out")
            .expect("health: dial_tcp failed");

        // Write and drain to confirm the connection is live.
        conn.write_all(b"ping").await.expect("ping write failed");
        conn.flush().await.expect("ping flush failed");
        let mut buf = [0u8; 4];
        conn.read_exact(&mut buf).await.expect("ping read failed");
        assert_eq!(&buf, b"ping");

        // ProxyHealth must be accessible — no panic.
        let _health = adapter.health();
    }

    // ─── H7: VLESS over XHTTP end-to-end round-trip ───────────────────────────

    // XHTTP is an H2 transport — h2/xhttp exist only under `mux`; `vless`
    // alone must still compile this suite (no-default-features resolution).
    #[cfg(feature = "mux")]
    #[tokio::test]
    async fn vless_over_xhttp_roundtrip() {
        use bytes::Bytes;
        use meow_transport::xhttp::{XhttpConfig, XhttpLayer};

        let (echo_addr, _echo) = start_tcp_echo_server().await;

        // Start an H2 server that terminates the XHTTP tunnel and unwraps the inner VLESS stream.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let vless_h2_addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let Ok(mut connection) =
                        h2::server::Builder::new().handshake::<_, Bytes>(tcp).await
                    else {
                        return;
                    };

                    while let Some(Ok((request, mut respond))) = connection.accept().await {
                        // Send 200 OK response header lazily to start the bidirectional stream
                        let response = http::Response::builder().status(200).body(()).unwrap();
                        let mut send_body = respond.send_response(response, false).unwrap();
                        let mut recv_body = request.into_body();

                        // Bridge the h2 stream into AsyncRead + AsyncWrite
                        let (client_r, mut client_w) = tokio::io::duplex(64 * 1024);
                        let (mut server_r, server_w) = tokio::io::duplex(64 * 1024);

                        // Forward recv_body -> server_w
                        tokio::spawn(async move {
                            let mut server_w = server_w;
                            while let Some(Ok(chunk)) = recv_body.data().await {
                                let _ = recv_body.flow_control().release_capacity(chunk.len());
                                if server_w.write_all(&chunk).await.is_err() {
                                    break;
                                }
                            }
                        });

                        // Forward client_r -> send_body
                        tokio::spawn(async move {
                            let mut client_r = client_r;
                            let mut buf = vec![0u8; 8192];
                            loop {
                                match client_r.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        send_body.reserve_capacity(n);
                                        if send_body
                                            .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                }
                            }
                        });

                        // Run mock VLESS server over server_r + client_w
                        tokio::spawn(async move {
                            let Ok((uuid, cmd, target_addr)) =
                                read_vless_header(&mut server_r).await
                            else {
                                return;
                            };
                            if uuid != TEST_UUID {
                                return;
                            }
                            if client_w.write_all(&[0x00, 0x00]).await.is_err() {
                                return;
                            }
                            if cmd == 0x01 {
                                if let Ok(mut target) = TcpStream::connect(target_addr).await {
                                    let (mut tr, mut tw) = target.split();
                                    let _ = tokio::join!(
                                        tokio::io::copy(&mut server_r, &mut tw),
                                        tokio::io::copy(&mut tr, &mut client_w)
                                    );
                                }
                            }
                        });
                    }
                });
            }
        });

        // Build VlessAdapter with XhttpLayer in TransportChain
        let mut chain = TransportChain::empty();
        let xhttp_cfg = XhttpConfig {
            path: "/xhttp-vless".into(),
            hosts: vec!["xhttp.test.com".into()],
            ..Default::default()
        };
        chain.push(Box::new(XhttpLayer::new(xhttp_cfg)));

        let adapter = VlessAdapter::new(
            "test-vless-xhttp",
            "127.0.0.1",
            vless_h2_addr.port(),
            TEST_UUID,
            None,
            false,
            chain,
            Arc::new(DirectDialer),
        );

        let metadata = Metadata {
            network: Network::Tcp,
            dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            dst_port: echo_addr.port(),
            ..Default::default()
        };

        let mut conn = timeout(TIMEOUT, adapter.dial_tcp(&metadata))
            .await
            .expect("dial_tcp timed out")
            .expect("dial_tcp failed");

        let payload = b"hello vless over xhttp";
        conn.write_all(payload).await.expect("write payload failed");
        conn.flush().await.expect("flush failed");

        let mut buf = vec![0u8; payload.len()];
        conn.read_exact(&mut buf).await.expect("read echo failed");
        assert_eq!(&buf, payload, "round-trip data must match");
    }

    #[cfg(feature = "mux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn vless_over_xhttp_concurrent_32_1mib_single_task_uploads() {
        use bytes::Bytes;
        use meow_common::ProxyConn;
        use meow_transport::xhttp::{XhttpConfig, XhttpLayer};
        use std::pin::Pin;
        use std::task::Poll;
        use tokio::io::ReadBuf;

        const CONCURRENCY: usize = 32;
        const UPLOAD_BYTES: usize = 1024 * 1024;

        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = target_listener.accept().await {
                tokio::spawn(async move {
                    let mut total = 0usize;
                    let mut buf = [0u8; 8192];
                    while total < UPLOAD_BYTES {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => total += n,
                        }
                    }
                    let _ = stream.write_all(&(total as u64).to_be_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let vless_h2_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let Ok(mut connection) =
                        h2::server::Builder::new().handshake::<_, Bytes>(tcp).await
                    else {
                        return;
                    };

                    while let Some(Ok((request, mut respond))) = connection.accept().await {
                        let response = http::Response::builder().status(200).body(()).unwrap();
                        let mut send_body = respond.send_response(response, false).unwrap();
                        let mut recv_body = request.into_body();

                        let (client_r, mut client_w) = tokio::io::duplex(8 * 1024);
                        let (mut server_r, server_w) = tokio::io::duplex(8 * 1024);

                        tokio::spawn(async move {
                            let mut server_w = server_w;
                            while let Some(Ok(chunk)) = recv_body.data().await {
                                if server_w.write_all(&chunk).await.is_err() {
                                    break;
                                }
                                let mut rem = chunk.len();
                                while rem > 0 {
                                    let step = rem.min(1024);
                                    let _ = recv_body.flow_control().release_capacity(step);
                                    rem -= step;
                                    tokio::task::yield_now().await;
                                }
                            }
                        });

                        tokio::spawn(async move {
                            let mut client_r = client_r;
                            let mut buf = vec![0u8; 8192];
                            loop {
                                match client_r.read(&mut buf).await {
                                    Ok(0) | Err(_) => {
                                        let _ = send_body.send_data(Bytes::new(), true);
                                        break;
                                    }
                                    Ok(n) => {
                                        send_body.reserve_capacity(n);
                                        if send_body
                                            .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                }
                            }
                        });

                        tokio::spawn(async move {
                            let Ok((uuid, cmd, dst)) = read_vless_header(&mut server_r).await
                            else {
                                return;
                            };
                            if uuid != TEST_UUID || cmd != 0x01 {
                                return;
                            }
                            let Ok(mut target) = TcpStream::connect(dst).await else {
                                return;
                            };
                            let (mut tr, mut tw) = target.split();
                            let up = tokio::io::copy(&mut server_r, &mut tw);
                            let down = async {
                                let mut first = [0u8; 64];
                                let n = tr.read(&mut first).await?;
                                // Match Xray lazy VLESS response header: emitted with first target reply.
                                client_w.write_all(&[0x00, 0x00]).await?;
                                if n > 0 {
                                    client_w.write_all(&first[..n]).await?;
                                    tokio::io::copy(&mut tr, &mut client_w).await?;
                                }
                                client_w.shutdown().await
                            };
                            let _ = tokio::join!(up, down);
                        });
                    }
                });
            }
        });

        let mut chain = TransportChain::empty();
        chain.push(Box::new(XhttpLayer::new(XhttpConfig {
            path: "/xhttp-vless".into(),
            hosts: vec!["xhttp.example.com".into()],
            ..Default::default()
        })));

        let adapter = Arc::new(VlessAdapter::new(
            "test-vless-xhttp-32",
            "127.0.0.1",
            vless_h2_addr.port(),
            TEST_UUID,
            None,
            false,
            chain,
            Arc::new(DirectDialer),
        ));

        async fn relay_single_task_upload(
            mut conn: Box<dyn ProxyConn>,
            payload: &[u8],
        ) -> std::io::Result<[u8; 8]> {
            let mut sent = 0usize;
            let mut up_buf = [0u8; 4096];
            let mut up_pos = 0usize;
            let mut up_cap = 0usize;
            let mut up_done = false;
            let mut reply = [0u8; 8];
            let mut reply_pos = 0usize;

            std::future::poll_fn(|cx| {
                let mut a_parked = false;
                let mut b_parked = false;
                loop {
                    let mut progressed = false;
                    if !up_done && !a_parked {
                        if up_pos == up_cap && sent < payload.len() {
                            let take = (payload.len() - sent).min(up_buf.len());
                            up_buf[..take].copy_from_slice(&payload[sent..sent + take]);
                            sent += take;
                            up_pos = 0;
                            up_cap = take;
                        }
                        while up_pos < up_cap {
                            match Pin::new(&mut *conn).poll_write(cx, &up_buf[up_pos..up_cap]) {
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(std::io::Error::from(
                                        std::io::ErrorKind::WriteZero,
                                    )));
                                }
                                Poll::Ready(Ok(n)) => {
                                    up_pos += n;
                                    progressed = true;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Pending => {
                                    a_parked = true;
                                    break;
                                }
                            }
                        }
                        if !a_parked && sent == payload.len() && up_pos == up_cap {
                            match Pin::new(&mut *conn).poll_shutdown(cx) {
                                Poll::Ready(Ok(())) => up_done = true,
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Pending => a_parked = true,
                            }
                        }
                    }

                    if reply_pos < reply.len() && !b_parked {
                        let mut rb = ReadBuf::new(&mut reply[reply_pos..]);
                        match Pin::new(&mut *conn).poll_read(cx, &mut rb) {
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(std::io::Error::from(
                                        std::io::ErrorKind::UnexpectedEof,
                                    )));
                                }
                                reply_pos += n;
                                progressed = true;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => b_parked = true,
                        }
                    }

                    if up_done && reply_pos == reply.len() {
                        return Poll::Ready(Ok(reply));
                    }
                    if !progressed {
                        return Poll::Pending;
                    }
                }
            })
            .await
        }

        let payload = Arc::new(vec![0x42u8; UPLOAD_BYTES]);
        // Warm the shared H2 client session first so all 32 uploads multiplex
        // onto a single H2 connection with its 65,535-byte initial send window.
        let metadata = Metadata {
            network: Network::Tcp,
            dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            dst_port: target_addr.port(),
            ..Default::default()
        };
        let warm_conn = timeout(TIMEOUT, adapter.dial_tcp(&metadata))
            .await
            .expect("warm dial timed out")
            .expect("warm dial failed");
        let warm_ack = timeout(TIMEOUT, relay_single_task_upload(warm_conn, &payload))
            .await
            .expect("warm upload timed out")
            .expect("warm upload failed");
        assert_eq!(u64::from_be_bytes(warm_ack), UPLOAD_BYTES as u64);

        let barrier = Arc::new(tokio::sync::Barrier::new(CONCURRENCY));
        let mut tasks = Vec::with_capacity(CONCURRENCY);
        for idx in 0..CONCURRENCY {
            let adapter = Arc::clone(&adapter);
            let payload = Arc::clone(&payload);
            let barrier = Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                let metadata = Metadata {
                    network: Network::Tcp,
                    dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                    dst_port: target_addr.port(),
                    ..Default::default()
                };
                barrier.wait().await;
                let conn = timeout(Duration::from_secs(15), adapter.dial_tcp(&metadata))
                    .await
                    .unwrap_or_else(|_| panic!("stream {idx}: dial_tcp timed out"))
                    .unwrap_or_else(|e| panic!("stream {idx}: dial_tcp failed: {e}"));
                let ack = timeout(
                    Duration::from_secs(15),
                    relay_single_task_upload(conn, &payload),
                )
                .await
                .unwrap_or_else(|_| panic!("stream {idx}: 1 MiB upload deadlocked"))
                .unwrap_or_else(|e| panic!("stream {idx}: upload failed: {e}"));
                assert_eq!(u64::from_be_bytes(ack), UPLOAD_BYTES as u64);
            }));
        }

        for task in tasks {
            task.await.expect("concurrent upload task panicked");
        }
    }

    /// Embedded in-memory XHTTP HTTP/2 VLESS harness supporting `stream-one`,
    /// `stream-up`, and `packet-up` over h2c, BoringSSL TLS, and REALITY via
    /// [`TcpDialer`] + `tokio::io::duplex` (zero ephemeral OS TCP port usage).
    #[cfg(feature = "mux")]
    mod xhttp_vless_harness {
        use super::{read_vless_header, TEST_UUID};
        use bytes::Bytes;
        use meow_common::ProxyConn;
        use meow_proxy::dialer::TcpDialer;
        use meow_transport::Stream;
        use std::collections::{BTreeMap, HashMap};
        use std::io;
        use std::pin::Pin;
        use std::sync::{Arc, Mutex};
        use std::task::Poll;
        use tokio::io::{
            AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf,
        };
        use tokio::sync::mpsc;

        #[derive(Clone)]
        pub(super) enum TargetKind {
            UploadAck(usize),
            DownloadBody(Arc<Vec<u8>>),
            EchoUntilEof,
        }

        pub(super) type TargetRegistry = Arc<HashMap<u16, TargetKind>>;

        pub(super) struct DuplexDialer {
            accept_fn: Arc<dyn Fn(DuplexStream) + Send + Sync>,
        }

        impl DuplexDialer {
            pub(super) fn shared<F>(f: F) -> Arc<dyn TcpDialer>
            where
                F: Fn(DuplexStream) + Send + Sync + 'static,
            {
                Arc::new(Self {
                    accept_fn: Arc::new(f),
                })
            }
        }

        #[async_trait::async_trait]
        impl TcpDialer for DuplexDialer {
            async fn dial(
                &self,
                _host: &str,
                _port: u16,
                _internal: bool,
            ) -> io::Result<Box<dyn Stream>> {
                let (client_io, server_io) = tokio::io::duplex(256 * 1024);
                (self.accept_fn)(server_io);
                Ok(Box::new(client_io))
            }
        }

        fn spawn_target_endpoint(kind: TargetKind) -> DuplexStream {
            let (proxy_side, mut target_side) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                match kind {
                    TargetKind::UploadAck(expected) => {
                        let mut total = 0usize;
                        let mut buf = vec![0u8; 16 * 1024];
                        while total < expected {
                            match target_side.read(&mut buf).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => total += n,
                            }
                        }
                        let _ = target_side.write_all(&(total as u64).to_be_bytes()).await;
                        let _ = target_side.shutdown().await;
                    }
                    TargetKind::DownloadBody(body) => {
                        let mut req = [0u8; 8];
                        if target_side.read_exact(&mut req).await.is_err() {
                            return;
                        }
                        let _ = target_side.write_all(&body).await;
                        let _ = target_side.shutdown().await;
                    }
                    TargetKind::EchoUntilEof => {
                        let mut buf = [0u8; 8192];
                        loop {
                            match target_side.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if target_side.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        let _ = target_side.shutdown().await;
                    }
                }
            });
            proxy_side
        }

        struct SplitSession {
            up_tx: Option<mpsc::UnboundedSender<Bytes>>,
            up_rx: Option<mpsc::UnboundedReceiver<Bytes>>,
            down_rx: Option<mpsc::UnboundedReceiver<io::Result<Bytes>>>,
            down_tx: mpsc::UnboundedSender<io::Result<Bytes>>,
            expected_seq: u64,
            pending_packets: BTreeMap<u64, Bytes>,
        }

        impl SplitSession {
            fn new() -> Self {
                let (up_tx, up_rx) = mpsc::unbounded_channel();
                let (down_tx, down_rx) = mpsc::unbounded_channel();
                Self {
                    up_tx: Some(up_tx),
                    up_rx: Some(up_rx),
                    down_rx: Some(down_rx),
                    down_tx,
                    expected_seq: 0,
                    pending_packets: BTreeMap::new(),
                }
            }

            fn push_packet(&mut self, seq: u64, data: Bytes) {
                if seq == self.expected_seq {
                    if let Some(tx) = &self.up_tx {
                        let _ = tx.send(data);
                    }
                    self.expected_seq += 1;
                    while let Some(next) = self.pending_packets.remove(&self.expected_seq) {
                        if let Some(tx) = &self.up_tx {
                            let _ = tx.send(next);
                        }
                        self.expected_seq += 1;
                    }
                } else if seq > self.expected_seq {
                    self.pending_packets.insert(seq, data);
                }
            }
        }

        type SessionMap = Arc<Mutex<HashMap<String, SplitSession>>>;

        fn spawn_vless_target_bridge(
            mut up_rx: mpsc::UnboundedReceiver<Bytes>,
            down_tx: mpsc::UnboundedSender<io::Result<Bytes>>,
            targets: TargetRegistry,
        ) {
            tokio::spawn(async move {
                let (client_to_vless_r, mut client_to_vless_w) = tokio::io::duplex(32 * 1024);
                tokio::spawn(async move {
                    while let Some(chunk) = up_rx.recv().await {
                        if client_to_vless_w.write_all(&chunk).await.is_err() {
                            return;
                        }
                    }
                    let _ = client_to_vless_w.shutdown().await;
                });

                let mut vless_r = client_to_vless_r;
                let Ok((uuid, cmd, dst)) = read_vless_header(&mut vless_r).await else {
                    return;
                };
                if uuid != TEST_UUID || cmd != 0x01 {
                    return;
                }
                let Some(kind) = targets.get(&dst.port()).cloned() else {
                    return;
                };
                let target = spawn_target_endpoint(kind);
                let (mut tr, mut tw) = tokio::io::split(target);

                let up = tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut vless_r, &mut tw).await;
                    let _ = tw.shutdown().await;
                });
                let down = tokio::spawn(async move {
                    let mut buf = vec![0u8; 16 * 1024];
                    let mut header_sent = false;
                    loop {
                        match tr.read(&mut buf).await {
                            Ok(0) => break,
                            Ok(n) => {
                                if !header_sent {
                                    header_sent = true;
                                    let mut first = Vec::with_capacity(2 + n);
                                    first.extend_from_slice(&[0x00, 0x00]);
                                    first.extend_from_slice(&buf[..n]);
                                    if down_tx.send(Ok(Bytes::from(first))).is_err() {
                                        break;
                                    }
                                } else if down_tx
                                    .send(Ok(Bytes::copy_from_slice(&buf[..n])))
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Err(e) => {
                                let _ = down_tx.send(Err(e));
                                break;
                            }
                        }
                    }
                    if !header_sent {
                        let _ = down_tx.send(Ok(Bytes::from_static(&[0x00, 0x00])));
                    }
                });
                let _ = tokio::join!(up, down);
            });
        }

        fn ensure_session_started(sessions: &SessionMap, sid: &str, targets: &TargetRegistry) {
            let maybe_bridge = {
                let mut map = sessions.lock().unwrap();
                let entry = map.entry(sid.to_string()).or_insert_with(SplitSession::new);
                entry.up_rx.take().map(|rx| (rx, entry.down_tx.clone()))
            };
            if let Some((up_rx, down_tx)) = maybe_bridge {
                spawn_vless_target_bridge(up_rx, down_tx, Arc::clone(targets));
            }
        }

        pub(super) async fn serve_xhttp_h2_conn<S>(
            io: S,
            base_path: &'static str,
            targets: TargetRegistry,
        ) where
            S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        {
            let Ok(mut connection) = h2::server::Builder::new()
                .max_concurrent_streams(256)
                .handshake::<_, Bytes>(io)
                .await
            else {
                return;
            };
            let sessions: SessionMap = Arc::new(Mutex::new(HashMap::new()));
            let prefix = format!("{}/", base_path.trim_end_matches('/'));

            while let Some(Ok((request, mut respond))) = connection.accept().await {
                let sessions = Arc::clone(&sessions);
                let targets = Arc::clone(&targets);
                let prefix = prefix.clone();
                tokio::spawn(async move {
                    let method = request.method().clone();
                    let path = request.uri().path().to_string();
                    let is_grpc = request
                        .headers()
                        .get(http::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|ct| ct == "application/grpc");
                    let rel = path.strip_prefix(&prefix).unwrap_or("");
                    let mut segs = rel.split('/').filter(|s| !s.is_empty());
                    let sid = segs.next().map(str::to_string);
                    let seq = segs.next().and_then(|s| s.parse::<u64>().ok());
                    let mut recv_body = request.into_body();

                    match (method, sid, seq) {
                        (http::Method::POST, None, None) => {
                            let (up_tx, up_rx) = mpsc::unbounded_channel();
                            let (down_tx, mut down_rx) = mpsc::unbounded_channel();
                            spawn_vless_target_bridge(up_rx, down_tx, targets);

                            let resp = http::Response::builder().status(200).body(()).unwrap();
                            let Ok(mut send_body) = respond.send_response(resp, false) else {
                                return;
                            };
                            let reader = tokio::spawn(async move {
                                while let Some(Ok(chunk)) = recv_body.data().await {
                                    let len = chunk.len();
                                    if up_tx.send(chunk).is_err() {
                                        break;
                                    }
                                    let mut rem = len;
                                    while rem > 0 {
                                        let step = rem.min(1024);
                                        let _ = recv_body.flow_control().release_capacity(step);
                                        rem -= step;
                                        tokio::task::yield_now().await;
                                    }
                                }
                            });
                            let writer = tokio::spawn(async move {
                                while let Some(item) = down_rx.recv().await {
                                    match item {
                                        Ok(bytes) => {
                                            if send_data_flow_controlled(&mut send_body, bytes)
                                                .await
                                                .is_err()
                                            {
                                                return;
                                            }
                                        }
                                        Err(_) => {
                                            send_body.send_reset(h2::Reason::INTERNAL_ERROR);
                                            return;
                                        }
                                    }
                                }
                                let _ = send_body.send_data(Bytes::new(), true);
                            });
                            let _ = tokio::join!(reader, writer);
                        }
                        (http::Method::GET, Some(sid), None) => {
                            ensure_session_started(&sessions, &sid, &targets);
                            let down_rx = sessions
                                .lock()
                                .unwrap()
                                .get_mut(&sid)
                                .and_then(|s| s.down_rx.take());
                            let Some(mut down_rx) = down_rx else {
                                return;
                            };
                            let resp = http::Response::builder().status(200).body(()).unwrap();
                            let Ok(mut send_body) = respond.send_response(resp, false) else {
                                return;
                            };
                            loop {
                                tokio::select! {
                                    _ = std::future::poll_fn(|cx| send_body.poll_reset(cx)) => {
                                        sessions.lock().unwrap().remove(&sid);
                                        return;
                                    }
                                    item = down_rx.recv() => match item {
                                        Some(Ok(bytes)) => {
                                            if send_data_flow_controlled(&mut send_body, bytes)
                                                .await
                                                .is_err()
                                            {
                                                sessions.lock().unwrap().remove(&sid);
                                                return;
                                            }
                                        }
                                        Some(Err(_)) => {
                                            send_body.send_reset(h2::Reason::INTERNAL_ERROR);
                                            sessions.lock().unwrap().remove(&sid);
                                            return;
                                        }
                                        None => {
                                            let _ = send_body.send_data(Bytes::new(), true);
                                            sessions.lock().unwrap().remove(&sid);
                                            return;
                                        }
                                    }
                                }
                            }
                        }
                        (http::Method::POST, Some(sid), None) if is_grpc => {
                            ensure_session_started(&sessions, &sid, &targets);
                            let up_tx = sessions
                                .lock()
                                .unwrap()
                                .get_mut(&sid)
                                .and_then(|s| s.up_tx.take());
                            let resp = http::Response::builder().status(200).body(()).unwrap();
                            let Ok(mut send_body) = respond.send_response(resp, false) else {
                                return;
                            };
                            while let Some(Ok(chunk)) = recv_body.data().await {
                                let len = chunk.len();
                                if let Some(tx) = &up_tx {
                                    if tx.send(chunk).is_err() {
                                        break;
                                    }
                                }
                                let mut rem = len;
                                while rem > 0 {
                                    let step = rem.min(1024);
                                    let _ = recv_body.flow_control().release_capacity(step);
                                    rem -= step;
                                    tokio::task::yield_now().await;
                                }
                            }
                            drop(up_tx);
                            let _ = send_body.send_data(Bytes::new(), true);
                        }
                        (http::Method::POST, Some(sid), Some(seq)) => {
                            ensure_session_started(&sessions, &sid, &targets);
                            let mut payload = Vec::new();
                            while let Some(Ok(chunk)) = recv_body.data().await {
                                let _ = recv_body.flow_control().release_capacity(chunk.len());
                                payload.extend_from_slice(&chunk);
                            }
                            {
                                let mut map = sessions.lock().unwrap();
                                if let Some(session) = map.get_mut(&sid) {
                                    session.push_packet(seq, Bytes::from(payload));
                                }
                            }
                            let resp = http::Response::builder().status(200).body(()).unwrap();
                            let _ = respond.send_response(resp, true);
                        }
                        _ => {}
                    }
                });
            }
        }

        async fn send_data_flow_controlled(
            send: &mut h2::SendStream<Bytes>,
            mut data: Bytes,
        ) -> Result<(), h2::Error> {
            while !data.is_empty() {
                send.reserve_capacity(data.len());
                let cap = std::future::poll_fn(|cx| send.poll_capacity(cx))
                    .await
                    .unwrap_or(Ok(0))?;
                if cap == 0 {
                    return Err(h2::Reason::CANCEL.into());
                }
                let take = cap.min(data.len());
                let chunk = data.split_to(take);
                send.send_data(chunk, false)?;
            }
            Ok(())
        }

        /// Single-task bidirectional relay matching `meow_tunnel::relay` for an
        /// HTTP/1.1-style request/response exchange where the client does NOT
        /// `SHUT_WR` before reading the response.
        pub(super) async fn relay_single_task_http_exchange(
            mut conn: Box<dyn ProxyConn>,
            request_body: &[u8],
            expected_reply_len: usize,
        ) -> io::Result<Vec<u8>> {
            let mut sent = 0usize;
            let mut up_buf = [0u8; 4096];
            let mut up_pos = 0usize;
            let mut up_cap = 0usize;
            let mut flushed = false;
            let mut reply = vec![0u8; expected_reply_len];
            let mut reply_pos = 0usize;

            std::future::poll_fn(|cx| {
                let mut a_parked = false;
                let mut b_parked = false;
                loop {
                    let mut progressed = false;
                    if (!flushed || sent < request_body.len() || up_pos < up_cap) && !a_parked {
                        if up_pos == up_cap && sent < request_body.len() {
                            let take = (request_body.len() - sent).min(up_buf.len());
                            up_buf[..take].copy_from_slice(&request_body[sent..sent + take]);
                            sent += take;
                            up_pos = 0;
                            up_cap = take;
                        }
                        while up_pos < up_cap {
                            match Pin::new(&mut *conn).poll_write(cx, &up_buf[up_pos..up_cap]) {
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::Error::from(
                                        io::ErrorKind::WriteZero,
                                    )));
                                }
                                Poll::Ready(Ok(n)) => {
                                    up_pos += n;
                                    progressed = true;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Pending => {
                                    a_parked = true;
                                    break;
                                }
                            }
                        }
                        if !a_parked && sent == request_body.len() && up_pos == up_cap && !flushed {
                            match Pin::new(&mut *conn).poll_flush(cx) {
                                Poll::Ready(Ok(())) => {
                                    flushed = true;
                                    progressed = true;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Pending => a_parked = true,
                            }
                        }
                    }

                    if reply_pos < reply.len() && !b_parked {
                        let mut rb = ReadBuf::new(&mut reply[reply_pos..]);
                        match Pin::new(&mut *conn).poll_read(cx, &mut rb) {
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::from(
                                        io::ErrorKind::UnexpectedEof,
                                    )));
                                }
                                reply_pos += n;
                                progressed = true;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => b_parked = true,
                        }
                    }

                    if flushed && reply_pos == reply.len() {
                        return Poll::Ready(Ok(std::mem::take(&mut reply)));
                    }
                    if !progressed {
                        return Poll::Pending;
                    }
                }
            })
            .await
        }
    }

    /// QA high-severity regression: 32 concurrent 1 MiB HTTP-style uploads
    /// (client keeps write side open — no `SHUT_WR` before response) across 3
    /// consecutive rounds in both `stream-up` and `stream-one`.
    #[cfg(feature = "mux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn vless_over_xhttp_stream_up_and_stream_one_32_concurrent_1mib_3_rounds() {
        use meow_transport::xhttp::{XhttpConfig, XhttpLayer};
        use std::collections::HashMap;
        use xhttp_vless_harness::{
            relay_single_task_http_exchange, serve_xhttp_h2_conn, DuplexDialer, TargetKind,
        };

        const CONCURRENCY: usize = 32;
        const ROUNDS: usize = 3;
        const UPLOAD_BYTES: usize = 1024 * 1024;
        const UPLOAD_PORT: u16 = 1001;

        let targets = Arc::new(HashMap::from([(
            UPLOAD_PORT,
            TargetKind::UploadAck(UPLOAD_BYTES),
        )]));
        let dialer = {
            let targets = Arc::clone(&targets);
            DuplexDialer::shared(move |server_io| {
                let targets = Arc::clone(&targets);
                tokio::spawn(serve_xhttp_h2_conn(server_io, "/xhttp-vless", targets));
            })
        };

        let payload = Arc::new(vec![0x5au8; UPLOAD_BYTES]);
        for mode in ["stream-up", "stream-one"] {
            let mut chain = TransportChain::empty();
            chain.push(Box::new(XhttpLayer::new(XhttpConfig {
                path: "/xhttp-vless".into(),
                hosts: vec!["example.com".into()],
                mode: mode.into(),
                ..Default::default()
            })));
            let adapter = Arc::new(VlessAdapter::new(
                &format!("test-vless-xhttp-32x3-{mode}"),
                "127.0.0.1",
                443,
                TEST_UUID,
                None,
                false,
                chain,
                Arc::clone(&dialer),
            ));

            for round in 0..ROUNDS {
                let barrier = Arc::new(tokio::sync::Barrier::new(CONCURRENCY));
                let mut tasks = Vec::with_capacity(CONCURRENCY);
                for idx in 0..CONCURRENCY {
                    let adapter = Arc::clone(&adapter);
                    let payload = Arc::clone(&payload);
                    let barrier = Arc::clone(&barrier);
                    tasks.push(tokio::spawn(async move {
                        let metadata = Metadata {
                            network: Network::Tcp,
                            dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                            dst_port: UPLOAD_PORT,
                            ..Default::default()
                        };
                        barrier.wait().await;
                        let conn = timeout(Duration::from_secs(20), adapter.dial_tcp(&metadata))
                            .await
                            .unwrap_or_else(|_| {
                                panic!("{mode} round {round} stream {idx}: dial_tcp timed out")
                            })
                            .unwrap_or_else(|e| {
                                panic!("{mode} round {round} stream {idx}: dial_tcp failed: {e}")
                            });
                        let ack = timeout(
                            Duration::from_secs(20),
                            relay_single_task_http_exchange(conn, &payload, 8),
                        )
                        .await
                        .unwrap_or_else(|_| {
                            panic!("{mode} round {round} stream {idx}: 1 MiB upload stalled")
                        })
                        .unwrap_or_else(|e| {
                            panic!("{mode} round {round} stream {idx}: upload failed: {e}")
                        });
                        let got = u64::from_be_bytes(ack.try_into().expect("8-byte ack"));
                        assert_eq!(got, UPLOAD_BYTES as u64);
                    }));
                }
                for task in tasks {
                    task.await.expect("upload task panicked");
                }
            }
        }
    }

    /// QA high-severity regression: 64 concurrent mixed uploads + downloads
    /// (without client `SHUT_WR`) over both BoringSSL TLS and REALITY in
    /// `stream-up` and `stream-one`.
    #[cfg(feature = "mux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn vless_over_xhttp_64_concurrent_mixed_tls_and_reality() {
        use meow_transport::reality_server::{
            RealityServer, RealityServerAccept, RealityServerConfig,
        };
        use meow_transport::tls::{RealityConfig, TlsConfig, TlsLayer};
        use meow_transport::xhttp::{XhttpConfig, XhttpLayer};
        use std::collections::{HashMap, HashSet};
        use xhttp_vless_harness::{
            relay_single_task_http_exchange, serve_xhttp_h2_conn, DuplexDialer, TargetKind,
        };

        const CONCURRENCY: usize = 64;
        const TRANSFER_BYTES: usize = 256 * 1024;
        const UP_PORT: u16 = 2001;
        const DOWN_PORT: u16 = 2002;
        // RFC 7748 §6.1 X25519 test vector.
        const REALITY_PRIVATE: [u8; 32] = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
            0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
            0x1d, 0xb9, 0x2c, 0x2a,
        ];
        const REALITY_PUBLIC: [u8; 32] = [
            0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e,
            0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e,
            0xaa, 0x9b, 0x4e, 0x6a,
        ];
        const REALITY_SHORT_ID: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0, 0, 0, 0];

        let down_body = Arc::new(vec![0xa5u8; TRANSFER_BYTES]);
        let targets = Arc::new(HashMap::from([
            (UP_PORT, TargetKind::UploadAck(TRANSFER_BYTES)),
            (DOWN_PORT, TargetKind::DownloadBody(Arc::clone(&down_body))),
        ]));

        // 1. TLS + H2 XHTTP in-memory dialer.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let ck = rcgen::generate_simple_self_signed(vec!["example.com".into()]).unwrap();
        let mut tls_srv_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(
                    ck.cert.der().to_vec(),
                )],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()),
                ),
            )
            .unwrap();
        tls_srv_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let tls_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_srv_cfg));
        let tls_dialer = {
            let targets = Arc::clone(&targets);
            DuplexDialer::shared(move |server_io| {
                let acceptor = tls_acceptor.clone();
                let targets = Arc::clone(&targets);
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(server_io).await {
                        serve_xhttp_h2_conn(tls, "/xhttp-sec", targets).await;
                    }
                });
            })
        };

        // 2. REALITY + H2 XHTTP in-memory dialer.
        let reality_server = RealityServer::new(&RealityServerConfig {
            private_key: REALITY_PRIVATE,
            short_ids: vec![REALITY_SHORT_ID],
            server_names: HashSet::from(["example.com".to_string()]),
            max_time_difference: None,
            now: None,
            require_x25519_mlkem768: false,
        })
        .expect("reality server");
        let reality_dialer = {
            let targets = Arc::clone(&targets);
            DuplexDialer::shared(move |server_io| {
                let server = reality_server.clone();
                let targets = Arc::clone(&targets);
                tokio::spawn(async move {
                    if let Ok(RealityServerAccept::Authenticated(stream)) =
                        server.accept(Box::new(server_io)).await
                    {
                        serve_xhttp_h2_conn(stream, "/xhttp-sec", targets).await;
                    }
                });
            })
        };

        let up_payload = Arc::new(vec![0x3cu8; TRANSFER_BYTES]);
        for (sec_label, dialer, is_reality) in [
            ("tls", tls_dialer, false),
            ("reality", reality_dialer, true),
        ] {
            for mode in ["stream-up", "stream-one"] {
                let mut tls_cfg = TlsConfig::new("example.com");
                tls_cfg.alpn = vec!["h2".into()];
                if is_reality {
                    tls_cfg.fingerprint = Some("chrome".into());
                    tls_cfg.reality = Some(RealityConfig {
                        public_key: REALITY_PUBLIC,
                        short_id: REALITY_SHORT_ID,
                        support_x25519_mlkem768: true,
                        protocol_clock: None,
                        mldsa65_verify: None,
                    });
                } else {
                    tls_cfg.skip_cert_verify = true;
                }

                let mut chain = TransportChain::empty();
                chain.push(Box::new(
                    TlsLayer::new(&tls_cfg).expect("tls/reality layer"),
                ));
                chain.push(Box::new(XhttpLayer::new(XhttpConfig {
                    path: "/xhttp-sec".into(),
                    hosts: vec!["example.com".into()],
                    mode: mode.into(),
                    ..Default::default()
                })));

                let adapter = Arc::new(VlessAdapter::new(
                    &format!("test-vless-xhttp-64-{sec_label}-{mode}"),
                    "127.0.0.1",
                    443,
                    TEST_UUID,
                    None,
                    false,
                    chain,
                    Arc::clone(&dialer),
                ));

                let barrier = Arc::new(tokio::sync::Barrier::new(CONCURRENCY));
                let mut tasks = Vec::with_capacity(CONCURRENCY);
                for idx in 0..CONCURRENCY {
                    let adapter = Arc::clone(&adapter);
                    let up_payload = Arc::clone(&up_payload);
                    let down_expected = Arc::clone(&down_body);
                    let barrier = Arc::clone(&barrier);
                    let is_upload = idx % 2 == 0;
                    tasks.push(tokio::spawn(async move {
                        let dst_port = if is_upload { UP_PORT } else { DOWN_PORT };
                        let metadata = Metadata {
                            network: Network::Tcp,
                            dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                            dst_port,
                            ..Default::default()
                        };
                        barrier.wait().await;
                        let conn = timeout(Duration::from_secs(20), adapter.dial_tcp(&metadata))
                            .await
                            .unwrap_or_else(|_| {
                                panic!("{sec_label}/{mode} #{idx}: dial_tcp timed out")
                            })
                            .unwrap_or_else(|e| {
                                panic!("{sec_label}/{mode} #{idx}: dial_tcp failed: {e}")
                            });
                        if is_upload {
                            let ack = timeout(
                                Duration::from_secs(20),
                                relay_single_task_http_exchange(conn, &up_payload, 8),
                            )
                            .await
                            .unwrap_or_else(|_| {
                                panic!("{sec_label}/{mode} #{idx}: mixed upload stalled")
                            })
                            .unwrap_or_else(|e| {
                                panic!("{sec_label}/{mode} #{idx}: mixed upload failed: {e}")
                            });
                            let got = u64::from_be_bytes(ack.try_into().expect("8-byte ack"));
                            assert_eq!(got, TRANSFER_BYTES as u64);
                        } else {
                            let body = timeout(
                                Duration::from_secs(20),
                                relay_single_task_http_exchange(conn, b"GET_256K", TRANSFER_BYTES),
                            )
                            .await
                            .unwrap_or_else(|_| {
                                panic!("{sec_label}/{mode} #{idx}: mixed download stalled")
                            })
                            .unwrap_or_else(|e| {
                                panic!("{sec_label}/{mode} #{idx}: mixed download failed: {e}")
                            });
                            assert_eq!(body.as_slice(), down_expected.as_slice());
                        }
                    }));
                }

                for task in tasks {
                    task.await.expect("64-way mixed task panicked");
                }
            }
        }
    }

    /// QA low-severity regression: VLESS over XHTTP `packet-up` sending 300,000
    /// bytes to an echo target followed by local `SHUT_WR` (`poll_shutdown`)
    /// must receive the full echo and clean `<EOF>` after ~1.0 s instead of
    /// hanging open past 20 s.
    #[cfg(feature = "mux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn vless_over_xhttp_packet_up_300kb_half_close_reaps_client_in_1s() {
        use meow_transport::xhttp::{XhttpConfig, XhttpLayer};
        use std::collections::HashMap;
        use std::pin::Pin;
        use std::task::Poll;
        use tokio::io::ReadBuf;
        use xhttp_vless_harness::{serve_xhttp_h2_conn, DuplexDialer, TargetKind};

        const PAYLOAD_BYTES: usize = 300_000;
        const ECHO_PORT: u16 = 3001;

        let targets = Arc::new(HashMap::from([(ECHO_PORT, TargetKind::EchoUntilEof)]));
        let dialer = DuplexDialer::shared(move |server_io| {
            let targets = Arc::clone(&targets);
            tokio::spawn(serve_xhttp_h2_conn(server_io, "/xhttp-pkt", targets));
        });

        let mut chain = TransportChain::empty();
        chain.push(Box::new(XhttpLayer::new(XhttpConfig {
            path: "/xhttp-pkt".into(),
            hosts: vec!["example.com".into()],
            mode: "packet-up".into(),
            sc_max_each_post_bytes: (64 * 1024, 64 * 1024),
            sc_min_posts_interval_ms: (1, 1),
            ..Default::default()
        })));
        let adapter = VlessAdapter::new(
            "test-vless-xhttp-packet-up-half-close",
            "127.0.0.1",
            443,
            TEST_UUID,
            None,
            false,
            chain,
            dialer,
        );

        let metadata = Metadata {
            network: Network::Tcp,
            dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            dst_port: ECHO_PORT,
            ..Default::default()
        };
        let mut conn = timeout(TIMEOUT, adapter.dial_tcp(&metadata))
            .await
            .expect("dial timed out")
            .expect("dial failed");

        let payload: Vec<u8> = (0u8..=250).cycle().take(PAYLOAD_BYTES).collect();
        let started = std::time::Instant::now();
        let echoed = timeout(Duration::from_secs(6), async {
            let mut sent = 0usize;
            let mut shut_done = false;
            let mut read_done = false;
            let mut out = Vec::with_capacity(PAYLOAD_BYTES);
            let mut rb_mem = [0u8; 16 * 1024];

            std::future::poll_fn(|cx| {
                let mut a_parked = false;
                let mut b_parked = false;
                loop {
                    let mut progressed = false;
                    if !shut_done && !a_parked {
                        while sent < payload.len() {
                            let end = (sent + 16 * 1024).min(payload.len());
                            match Pin::new(&mut *conn).poll_write(cx, &payload[sent..end]) {
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(std::io::Error::from(
                                        std::io::ErrorKind::WriteZero,
                                    )));
                                }
                                Poll::Ready(Ok(n)) => {
                                    sent += n;
                                    progressed = true;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Pending => {
                                    a_parked = true;
                                    break;
                                }
                            }
                        }
                        if !a_parked && sent == payload.len() {
                            match Pin::new(&mut *conn).poll_shutdown(cx) {
                                Poll::Ready(Ok(())) => {
                                    shut_done = true;
                                    progressed = true;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Pending => a_parked = true,
                            }
                        }
                    }

                    if !read_done && !b_parked {
                        let mut rb = ReadBuf::new(&mut rb_mem);
                        match Pin::new(&mut *conn).poll_read(cx, &mut rb) {
                            Poll::Ready(Ok(())) => {
                                let filled = rb.filled();
                                if filled.is_empty() {
                                    read_done = true;
                                } else {
                                    out.extend_from_slice(filled);
                                }
                                progressed = true;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => b_parked = true,
                        }
                    }

                    if shut_done && read_done {
                        return Poll::Ready(Ok(std::mem::take(&mut out)));
                    }
                    if !progressed {
                        return Poll::Pending;
                    }
                }
            })
            .await
        })
        .await
        .expect("packet-up half-close must not stay open past 6s")
        .expect("packet-up half-close relay failed");

        let elapsed = started.elapsed();
        assert_eq!(echoed, payload);
        assert!(
            elapsed >= Duration::from_millis(900) && elapsed < Duration::from_secs(4),
            "expected ~1.0s post-SHUT_WR downlink idle close, got {elapsed:?}"
        );
    }
}

// ─── Issue #570: relay-chain final hop (connect_over) ───────────────────────

#[cfg(feature = "vless")]
mod connect_over_tests {
    use super::vless_tests::{start_mock_vless_server, start_tcp_echo_server, TEST_UUID, TIMEOUT};
    use meow_common::{
        AdapterType, DelayHistory, Metadata, Network, Proxy, ProxyAdapter, ProxyConn, ProxyHealth,
        ProxyPacketConn, Result,
    };
    use meow_proxy::dialer::DirectDialer;
    use meow_proxy::{DirectAdapter, RelayGroup, TransportChain, VlessAdapter};
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::time::timeout;

    /// Minimal `Proxy` wrapper so leaf adapters can sit in a `RelayGroup` —
    /// production wiring wraps adapters via meow-config's `WrappedProxy`,
    /// which meow-proxy tests cannot reach (crate direction).
    struct LeafProxy<A: ProxyAdapter>(A);

    #[async_trait::async_trait]
    impl<A: ProxyAdapter> ProxyAdapter for LeafProxy<A> {
        fn name(&self) -> &str {
            self.0.name()
        }
        fn adapter_type(&self) -> AdapterType {
            self.0.adapter_type()
        }
        fn addr(&self) -> &str {
            self.0.addr()
        }
        fn support_udp(&self) -> bool {
            self.0.support_udp()
        }
        async fn dial_tcp(&self, m: &Metadata) -> Result<Box<dyn ProxyConn>> {
            self.0.dial_tcp(m).await
        }
        async fn dial_udp(&self, m: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
            self.0.dial_udp(m).await
        }
        async fn connect_over(
            &self,
            s: Box<dyn ProxyConn>,
            m: &Metadata,
        ) -> Result<Box<dyn ProxyConn>> {
            self.0.connect_over(s, m).await
        }
        fn health(&self) -> &ProxyHealth {
            self.0.health()
        }
    }

    impl<A: ProxyAdapter> Proxy for LeafProxy<A> {
        fn alive(&self) -> bool {
            true
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            true
        }
        fn last_delay(&self) -> u16 {
            0
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            0
        }
        fn delay_history(&self) -> Vec<DelayHistory> {
            Vec::new()
        }
    }

    fn vless_adapter(server_port: u16, uuid: [u8; 16]) -> VlessAdapter {
        VlessAdapter::new(
            "test-vless-connect-over",
            "127.0.0.1",
            server_port,
            uuid,
            None,
            false,
            TransportChain::empty(),
            Arc::new(DirectDialer),
        )
    }

    fn echo_metadata(echo_port: u16) -> Metadata {
        Metadata {
            network: Network::Tcp,
            dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            dst_port: echo_port,
            ..Default::default()
        }
    }

    /// `connect_over` must run the adapter's full post-connect pipeline —
    /// transport chain + VLESS header — over the caller-supplied stream.
    /// The mock asserts the UUID and relays to the echo target, so a skipped
    /// or garbled handshake fails immediately.
    #[tokio::test]
    async fn vless_connect_over_runs_vless_handshake() {
        let (echo_addr, _echo) = start_tcp_echo_server().await;
        let (vless_addr, _vless) = start_mock_vless_server(TEST_UUID).await;
        // Port 1 is dead: a `connect_over` that ignored the supplied stream
        // and re-dialed its own server would fail — the ONLY path to the
        // mock is through `upstream`.
        let adapter = vless_adapter(1, TEST_UUID);

        // The relay chain's hop-0 leg: a plain TCP stream already connected
        // to the VLESS server.
        let upstream: Box<dyn ProxyConn> = Box::new(
            TcpStream::connect(vless_addr)
                .await
                .expect("upstream connect"),
        );

        let mut conn = timeout(
            TIMEOUT,
            adapter.connect_over(upstream, &echo_metadata(echo_addr.port())),
        )
        .await
        .expect("connect_over timed out")
        .expect("connect_over failed");

        timeout(TIMEOUT, async {
            let payload = b"vless over relay-supplied stream";
            conn.write_all(payload).await.expect("write failed");
            conn.flush().await.expect("flush failed");
            let mut buf = vec![0u8; payload.len()];
            conn.read_exact(&mut buf).await.expect("read_exact failed");
            assert_eq!(&buf, payload, "echo mismatch through connect_over");
        })
        .await
        .expect("connect_over echo timed out");
    }

    /// `connect_over` must apply the adapter's configured transport chain —
    /// not just the VLESS header — over the supplied stream. The mock
    /// terminates TLS (self-signed, skipped verify client-side) and only
    /// then parses VLESS, so a plaintext header fails the TLS handshake
    /// outright.
    #[tokio::test]
    async fn vless_connect_over_applies_tls_transport() {
        use meow_transport::tls::{TlsConfig, TlsLayer};

        let (echo_addr, _echo) = start_tcp_echo_server().await;

        // Mock VLESS server behind TLS: accept → rustls handshake →
        // VLESS header → relay to echo.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let tls_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(
                    ck.cert.der().to_vec(),
                )],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()),
                ),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let vless_tls_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        eprintln!("mock vless+tls: TLS accept error — handshake missing?");
                        return;
                    };
                    let Ok((uuid, cmd, target_addr)) =
                        super::vless_tests::read_vless_header(&mut tls).await
                    else {
                        eprintln!("mock vless+tls: header parse error");
                        return;
                    };
                    if uuid != TEST_UUID {
                        return;
                    }
                    if tls.write_all(&[0x00, 0x00]).await.is_err() {
                        return;
                    }
                    if cmd == 0x01 {
                        if let Ok(mut target) = TcpStream::connect(target_addr).await {
                            let _ = tokio::io::copy_bidirectional(&mut tls, &mut target).await;
                        }
                    }
                });
            }
        });

        let mut tls_cfg = TlsConfig::new("localhost");
        tls_cfg.skip_cert_verify = true;
        let mut chain = TransportChain::empty();
        chain.push(Box::new(TlsLayer::new(&tls_cfg).expect("tls layer")));
        // Dead port 1: only the supplied stream can reach the mock.
        let adapter = VlessAdapter::new(
            "test-vless-tls-connect-over",
            "127.0.0.1",
            1,
            TEST_UUID,
            None,
            false,
            chain,
            Arc::new(DirectDialer),
        );

        let upstream: Box<dyn ProxyConn> = Box::new(
            TcpStream::connect(vless_tls_addr)
                .await
                .expect("upstream connect"),
        );
        let mut conn = timeout(
            TIMEOUT,
            adapter.connect_over(upstream, &echo_metadata(echo_addr.port())),
        )
        .await
        .expect("connect_over timed out")
        .expect("connect_over must run TLS over the supplied stream");

        timeout(TIMEOUT, async {
            let payload = b"vless+tls over relay-supplied stream";
            conn.write_all(payload).await.expect("write failed");
            conn.flush().await.expect("flush failed");
            let mut buf = vec![0u8; payload.len()];
            conn.read_exact(&mut buf).await.expect("read_exact failed");
            assert_eq!(&buf, payload, "echo mismatch through TLS connect_over");
        })
        .await
        .expect("TLS connect_over echo timed out");
    }

    /// Real three-hop chain `[vless₁ → direct → vless₂]`: hop 0 is itself a
    /// full adapter (not direct), the middle hop is a passthrough, and the
    /// final hop `connect_over`s onto the compounded stream. Exercises
    /// metadata_for_next_hop skipping the addressless middle hop — hop 0's
    /// VLESS request must target vless₂'s server, not `direct`'s "".
    #[tokio::test]
    async fn relay_group_vless_direct_vless_roundtrip() {
        // vless₂ uses a distinct UUID: if hop 0 misroutes its VLESS request
        // to a wrong-but-VLESS-speaking server (e.g. vless₁'s own listener),
        // the UUID mismatch closes the connection instead of silently
        // passing through an unintended path.
        const UUID2: [u8; 16] = [0xa5; 16];
        let (echo_addr, _echo) = start_tcp_echo_server().await;
        let (vless1_addr, _v1) = start_mock_vless_server(TEST_UUID).await;
        let (vless2_addr, _v2) = start_mock_vless_server(UUID2).await;

        let relay = RelayGroup::new(
            "test-relay-3hop",
            vec![
                Arc::new(LeafProxy(vless_adapter(vless1_addr.port(), TEST_UUID))) as Arc<dyn Proxy>,
                Arc::new(LeafProxy(DirectAdapter::new())) as Arc<dyn Proxy>,
                Arc::new(LeafProxy(vless_adapter(vless2_addr.port(), UUID2))) as Arc<dyn Proxy>,
            ],
        );

        let mut conn = timeout(TIMEOUT, relay.dial_tcp(&echo_metadata(echo_addr.port())))
            .await
            .expect("relay dial_tcp timed out")
            .expect("relay dial_tcp failed");

        timeout(TIMEOUT, async {
            let payload = b"vless-direct-vless three-hop roundtrip";
            conn.write_all(payload).await.expect("write failed");
            conn.flush().await.expect("flush failed");
            let mut buf = vec![0u8; payload.len()];
            conn.read_exact(&mut buf).await.expect("read_exact failed");
            assert_eq!(&buf, payload, "three-hop relay echo mismatch");
        })
        .await
        .expect("three-hop echo timed out");
    }

    /// Full `RelayGroup [direct → vless]` end-to-end: hop 0 `dial_tcp`s to
    /// the VLESS server, hop 1 `connect_over`s onto that stream and speaks
    /// VLESS to the real target.
    #[tokio::test]
    async fn relay_group_direct_then_vless_roundtrip() {
        let (echo_addr, _echo) = start_tcp_echo_server().await;
        let (vless_addr, _vless) = start_mock_vless_server(TEST_UUID).await;

        let relay = RelayGroup::new(
            "test-relay",
            vec![
                Arc::new(LeafProxy(DirectAdapter::new())) as Arc<dyn Proxy>,
                Arc::new(LeafProxy(vless_adapter(vless_addr.port(), TEST_UUID))) as Arc<dyn Proxy>,
            ],
        );

        let mut conn = timeout(TIMEOUT, relay.dial_tcp(&echo_metadata(echo_addr.port())))
            .await
            .expect("relay dial_tcp timed out")
            .expect("relay dial_tcp failed");

        let payload = b"direct then vless relay roundtrip";
        conn.write_all(payload).await.expect("write failed");
        conn.flush().await.expect("flush failed");
        let mut buf = vec![0u8; payload.len()];
        conn.read_exact(&mut buf).await.expect("read_exact failed");
        assert_eq!(&buf, payload, "relay echo mismatch");
    }
}

// ─── Vision UDP via Mux.Cool — spec item 1 ───────────────────────────────────
//
// sing-box ≥1.12 (its vendored sing-vmess `vless.Service`) verifies
// `request.Flow == account.Flow` on EVERY command, so a vision user's
// bare `Cmd::Udp` request — empty addon — is rejected as a flow
// mismatch, while a `Cmd::Udp` request carrying the addon is rejected by
// all three upstream servers.  Upstream clients therefore route vision
// UDP over a CommandMux session: the physical request is `cmd=0x03`
// with the `xtls-rprx-vision` addon and the association is a
// `network=0x02` Mux.Cool substream.  The strict mock below enforces
// exactly that flow check and serves the mux loopback.
#[cfg(all(feature = "vless-vision", feature = "mux"))]
mod vision_udp_mux {
    use super::vless_tests::{TEST_UUID, TIMEOUT};
    use meow_common::{MeowError, Metadata, Network, ProxyAdapter};
    use meow_proxy::dialer::DirectDialer;
    use meow_proxy::{TransportChain, VlessAdapter, VlessFlow};
    use std::collections::VecDeque;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::timeout;

    const XRV: &str = "xtls-rprx-vision";

    /// Wire observations the mock server records — asserted after the
    /// client exchange (request cmd + flow, Mux.Cool New-frame network).
    type Log = Arc<Mutex<Vec<String>>>;

    fn push(log: &Log, line: String) {
        log.lock().unwrap().push(line);
    }

    /// Buffered stream reader.  A Vision frame's *content* and the bytes
    /// after a bare request belong to the mux/datagram layer — `unread`
    /// pushes them back so one reader serves both layers.
    struct Wire {
        tcp: TcpStream,
        pending: VecDeque<u8>,
    }

    impl Wire {
        fn new(tcp: TcpStream) -> Self {
            Self {
                tcp,
                pending: VecDeque::new(),
            }
        }

        async fn read_n(&mut self, n: usize) -> io::Result<Vec<u8>> {
            while self.pending.len() < n {
                let mut buf = [0u8; 8192];
                let k = self.tcp.read(&mut buf).await?;
                if k == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "wire: eof"));
                }
                self.pending.extend(&buf[..k]);
            }
            Ok(self.pending.drain(..n).collect())
        }

        async fn read_u16(&mut self) -> io::Result<u16> {
            let b = self.read_n(2).await?;
            Ok(u16::from_be_bytes([b[0], b[1]]))
        }

        fn unread(&mut self, bytes: &[u8]) {
            self.pending.reserve(bytes.len());
            for &b in bytes.iter().rev() {
                self.pending.push_front(b);
            }
        }
    }

    /// The request fields the strict mock needs — `read_vless_header`
    /// discards the addon, which carries the flow the check verifies.
    struct Request {
        uuid: [u8; 16],
        flow: Option<String>,
        cmd: u8,
    }

    async fn read_vless_request(w: &mut Wire) -> io::Result<Request> {
        let version = w.read_n(1).await?;
        if version[0] != 0x00 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("strict vless: version {:#04x}", version[0]),
            ));
        }
        let uuid: [u8; 16] = w
            .read_n(16)
            .await?
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "uuid"))?;
        let addon_len = w.read_n(1).await?[0] as usize;
        let addon = w.read_n(addon_len).await?;
        // Addon is protobuf-lite: field 1 (`flow`) is `[0x0A, len, utf8]`.
        let flow = if addon.len() >= 2 && addon[0] == 0x0A {
            let l = addon[1] as usize;
            (addon.len() == 2 + l).then(|| String::from_utf8_lossy(&addon[2..]).into_owned())
        } else {
            None
        };
        let cmd = w.read_n(1).await?[0];
        if cmd != 0x03 {
            // TCP/UDP requests carry port + address — drain them.
            let _port = w.read_n(2).await?;
            match w.read_n(1).await?[0] {
                0x01 => {
                    w.read_n(4).await?;
                }
                0x02 => {
                    let l = w.read_n(1).await?[0] as usize;
                    w.read_n(l).await?;
                }
                0x03 => {
                    w.read_n(16).await?;
                }
                t => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("strict vless: addr_type {t:#04x}"),
                    ))
                }
            }
        }
        Ok(Request { uuid, flow, cmd })
    }

    /// Read the client's first Vision padding frame (uuid + command +
    /// content + padding) and push its content back — after the END
    /// command the rest of the stream passes through raw.
    async fn unwrap_vision_frame(w: &mut Wire) -> io::Result<()> {
        let uuid = w.read_n(16).await?;
        if uuid != TEST_UUID {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "strict vless: vision frame uuid mismatch",
            ));
        }
        let _command = w.read_n(1).await?[0];
        let content_len = w.read_u16().await? as usize;
        let padding_len = w.read_u16().await? as usize;
        let content = w.read_n(content_len).await?;
        let _padding = w.read_n(padding_len).await?;
        w.unread(&content);
        Ok(())
    }

    /// The server side of a Vision conn: the VLESS response header is raw
    /// (`VlessConn` inside `VisionConn` parses it before the Vision layer
    /// unwraps frames), then one padding frame — uuid + END + empty
    /// content — after which both directions pass through raw.
    async fn write_vision_response(w: &mut Wire) -> io::Result<()> {
        let mut bytes = Vec::with_capacity(23);
        bytes.extend_from_slice(&[0x00, 0x00]);
        bytes.extend_from_slice(&TEST_UUID);
        bytes.push(0x01); // END — content is not TLS data
        bytes.extend_from_slice(&0u16.to_be_bytes()); // content_len
        bytes.extend_from_slice(&0u16.to_be_bytes()); // padding_len
        w.tcp.write_all(&bytes).await
    }

    /// Serve Mux.Cool frames: record each UDP New frame and echo every
    /// Keep+Data datagram back with its declared destination, so the
    /// client's `read_packet` reports the target as source.
    async fn mux_loopback(w: &mut Wire, log: &Log) -> io::Result<()> {
        loop {
            let meta_len = w.read_u16().await? as usize;
            let meta = w.read_n(meta_len).await?;
            if meta.len() < 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "strict vless: meta < 4",
                ));
            }
            let sid = u16::from_be_bytes([meta[0], meta[1]]);
            let status = meta[2];
            let option = meta[3];
            let dest_meta = &meta[4..]; // [network][port][atype][addr] when present
            match status {
                0x01 => {
                    // New frame — the spec requires network=0x02 (UDP).
                    if dest_meta.first() != Some(&0x02) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("strict vless: New frame sid={sid} not UDP"),
                        ));
                    }
                    push(log, format!("new udp sid={sid}"));
                }
                0x02 if option & 0x01 != 0 => {
                    // Keep+Data — echo the datagram with the same dest.
                    let dlen = w.read_u16().await? as usize;
                    let data = w.read_n(dlen).await?;
                    let mut frame = Vec::with_capacity(6 + dest_meta.len() + data.len());
                    frame.extend_from_slice(&((4 + dest_meta.len()) as u16).to_be_bytes());
                    frame.extend_from_slice(&meta[..4]);
                    frame.extend_from_slice(dest_meta);
                    frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
                    frame.extend_from_slice(&data);
                    w.tcp.write_all(&frame).await?;
                }
                // Keep without data / End / KeepAlive — nothing to do.
                0x02..=0x04 => {}
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("strict vless: frame status {other:#04x}"),
                    ))
                }
            }
        }
    }

    async fn serve_conn(
        tcp: TcpStream,
        user_flow: Option<&'static str>,
        log: &Log,
    ) -> io::Result<()> {
        let mut w = Wire::new(tcp);
        let req = read_vless_request(&mut w).await?;
        if req.uuid != TEST_UUID {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "strict vless: uuid mismatch",
            ));
        }
        // sing-box ≥1.12 strictness: the addon flow must equal the
        // account's for every command — close without a response on a
        // mismatch, exactly what the bare-UDP vision request hit.
        if req.flow.as_deref() != user_flow {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "strict vless: flow mismatch",
            ));
        }
        push(
            log,
            format!("request cmd={:#04x} flow={:?}", req.cmd, req.flow),
        );
        match req.cmd {
            // Bare UDP — `[u16 len][datagram]` echo after the response.
            0x02 => {
                w.tcp.write_all(&[0x00, 0x00]).await?;
                loop {
                    let n = w.read_u16().await? as usize;
                    let data = w.read_n(n).await?;
                    w.tcp.write_all(&(data.len() as u16).to_be_bytes()).await?;
                    w.tcp.write_all(&data).await?;
                }
            }
            // CommandMux — vision accounts see the request wrapped in the
            // client's first Vision frame and answer with their own.
            0x03 => {
                if user_flow.is_some() {
                    unwrap_vision_frame(&mut w).await?;
                    write_vision_response(&mut w).await?;
                } else {
                    w.tcp.write_all(&[0x00, 0x00]).await?;
                }
                mux_loopback(&mut w, log).await
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("strict vless: cmd {other:#04x}"),
            )),
        }
    }

    /// Mock VLESS server enforcing `request.flow == user_flow` the way
    /// sing-box ≥1.12 does — a flow mismatch closes without a response.
    async fn start_strict_vless_server(
        user_flow: Option<&'static str>,
    ) -> (SocketAddr, Log, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let log: Log = Arc::new(Mutex::new(Vec::new()));
        let server_log = Arc::clone(&log);
        let handle = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let log = Arc::clone(&server_log);
                tokio::spawn(async move {
                    if let Err(e) = serve_conn(tcp, user_flow, &log).await {
                        eprintln!("strict vless: {e}");
                    }
                });
            }
        });
        (addr, log, handle)
    }

    fn vision_adapter(port: u16) -> VlessAdapter {
        VlessAdapter::new(
            "vision-udp",
            "127.0.0.1",
            port,
            TEST_UUID,
            Some(VlessFlow::XtlsRprxVision),
            true, // udp
            TransportChain::empty(),
            Arc::new(DirectDialer),
        )
    }

    fn udp_metadata(target: SocketAddr) -> Metadata {
        Metadata {
            network: Network::Udp,
            host: target.ip().to_string().into(),
            dst_ip: Some(target.ip()),
            dst_port: target.port(),
            ..Default::default()
        }
    }

    /// Spec item 1: vision `dial_udp` must emit a CommandMux request
    /// (cmd=0x03) carrying the xtls-rprx-vision addon, open a
    /// `network=0x02` Mux.Cool substream, and relay the datagram — the
    /// strict server rejects every other shape a flow user can emit.
    #[tokio::test]
    async fn vision_udp_rides_muxcool_session() {
        let (addr, log, _server) = start_strict_vless_server(Some(XRV)).await;
        let adapter = vision_adapter(addr.port());
        assert!(
            adapter.support_udp(),
            "mux + vless-vision compiled in → vision UDP advertised"
        );

        let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53);
        let conn = timeout(TIMEOUT, adapter.dial_udp(&udp_metadata(target)))
            .await
            .expect("vision udp: dial_udp timed out")
            .expect("vision udp: dial_udp failed");

        let payload = b"vision-udp-dns-query";
        conn.write_packet(payload, &target)
            .await
            .expect("vision udp: write_packet failed");
        let mut buf = [0u8; 512];
        let (n, src) = timeout(TIMEOUT, conn.read_packet(&mut buf))
            .await
            .expect("vision udp: read_packet timed out")
            .expect("vision udp: read_packet failed");
        assert_eq!(&buf[..n], payload, "vision udp: datagram echo mismatch");
        assert_eq!(src, target, "vision udp: datagram source");

        // The round-trip already proves the strict flow check passed; the
        // recorded request pins the exact wire shape (cmd=0x03 + addon).
        let seen = log.lock().unwrap();
        assert!(
            seen.iter()
                .any(|l| *l == "request cmd=0x03 flow=Some(\"xtls-rprx-vision\")"),
            "expected CommandMux request with xtls-rprx-vision addon, log: {seen:?}"
        );
        assert!(
            seen.iter().any(|l| l.starts_with("new udp")),
            "expected a network=0x02 Mux.Cool New frame, log: {seen:?}"
        );
    }

    /// A name-only Vision dial declines before writing a bare UDP request.
    /// The literal retry must open a working Mux.Cool association.
    #[tokio::test]
    async fn vision_udp_domain_target_can_retry_with_a_literal() {
        let (addr, log, _server) = start_strict_vless_server(Some(XRV)).await;
        let adapter = vision_adapter(addr.port());
        let mut meta = Metadata {
            network: Network::Udp,
            host: "dns.example".into(),
            dst_port: 5353,
            ..Default::default()
        };
        assert!(matches!(
            timeout(TIMEOUT, adapter.dial_udp(&meta)).await.unwrap(),
            Err(MeowError::NotSupported(_))
        ));

        let target = SocketAddr::from(([203, 0, 113, 12], meta.dst_port));
        meta.dst_ip = Some(target.ip());
        let conn = timeout(TIMEOUT, adapter.dial_udp(&meta))
            .await
            .unwrap()
            .unwrap();
        conn.write_packet(b"literal retry", &target).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, source) = timeout(TIMEOUT, conn.read_packet(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"literal retry");
        assert_eq!(source, target);

        let seen = log.lock().unwrap();
        assert_eq!(
            seen.iter().filter(|l| l.starts_with("request")).count(),
            1,
            "only the literal retry should open a connection: {seen:?}"
        );
        assert!(seen
            .iter()
            .any(|l| l == r#"request cmd=0x03 flow=Some("xtls-rprx-vision")"#));
    }

    /// Regression: a non-vision adapter keeps the plain `Cmd::Udp` path —
    /// no flow addon, no CommandMux — and relays as before.
    #[tokio::test]
    async fn non_vision_udp_stays_bare_cmd_udp() {
        let (addr, log, _server) = start_strict_vless_server(None).await;
        let adapter = VlessAdapter::new(
            "plain-udp",
            "127.0.0.1",
            addr.port(),
            TEST_UUID,
            None,
            true, // udp
            TransportChain::empty(),
            Arc::new(DirectDialer),
        );

        let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5353);
        let conn = timeout(TIMEOUT, adapter.dial_udp(&udp_metadata(target)))
            .await
            .expect("plain udp: dial_udp timed out")
            .expect("plain udp: dial_udp failed");
        let payload = b"plain-udp-query";
        conn.write_packet(payload, &target)
            .await
            .expect("plain udp: write_packet failed");
        let mut buf = [0u8; 512];
        let (n, _) = timeout(TIMEOUT, conn.read_packet(&mut buf))
            .await
            .expect("plain udp: read_packet timed out")
            .expect("plain udp: read_packet failed");
        assert_eq!(&buf[..n], payload, "plain udp: echo mismatch");

        let seen = log.lock().unwrap();
        assert!(
            seen.iter().any(|l| *l == "request cmd=0x02 flow=None"),
            "non-vision UDP must stay a bare Cmd::Udp request, log: {seen:?}"
        );
    }
}
