#![cfg(feature = "listener-http")]

mod common;

use common::direct_tunnel;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn loopback_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (accepted, connected) = tokio::join!(listener.accept(), TcpStream::connect(addr));
    (accepted.unwrap().0, connected.unwrap())
}

async fn assert_bad_request(request: &[u8]) {
    let (server_stream, mut client_stream) = loopback_pair().await;
    let tunnel = direct_tunnel();
    let src: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let handle = tokio::spawn(async move {
        meow_listener::http_proxy::handle_http(
            &tunnel,
            server_stream,
            src,
            None,
            None,
            "test",
            0,
            None,
        )
        .await;
    });

    client_stream.write_all(request).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(1),
        client_stream.read_to_end(&mut response),
    )
    .await
    .expect("proxy did not reject malformed headers promptly")
    .unwrap();
    assert!(
        response.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
        "unexpected response: {:?}",
        String::from_utf8_lossy(&response)
    );
    handle.await.unwrap();
}

#[tokio::test]
async fn bare_lf_header_is_rejected_instead_of_normalized() {
    assert_bad_request(b"GET http://127.0.0.1:9/ HTTP/1.1\r\nX-A: 1\nContent-Length: 0\r\n\r\n")
        .await;
}

#[tokio::test]
async fn bare_cr_header_is_rejected() {
    assert_bad_request(b"GET http://127.0.0.1:9/ HTTP/1.1\r\nX-A: 1\rContent-Length: 0\r\n\r\n")
        .await;
}

#[tokio::test]
async fn conflicting_content_length_and_transfer_encoding_are_rejected() {
    assert_bad_request(
        b"POST http://127.0.0.1:9/ HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\n",
    )
    .await;
    assert_bad_request(
        b"POST http://127.0.0.1:9/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
    )
    .await;
}

#[tokio::test]
async fn transfer_encoding_on_http_1_0_is_rejected() {
    assert_bad_request(b"POST http://127.0.0.1:9/ HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n")
        .await;
}

/// RFC 9110 §5.4: a duplicated `Host` field makes the authority ambiguous.
/// Origin-form requests were already refused on the hostname gate (a dup
/// leaves no authority to route); absolute-form requests forwarded the
/// pair verbatim — both forms now reject the same way (issue #869).
#[tokio::test]
async fn duplicate_host_headers_are_rejected() {
    assert_bad_request(
        b"GET http://127.0.0.1:9/ HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n",
    )
    .await;
    assert_bad_request(b"GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n").await;
}

/// The streaming validator runs per socket read, so a head delivered one byte
/// at a time must reach the same verdict as one delivered in a single write.
#[tokio::test]
async fn bare_lf_is_rejected_when_the_head_arrives_one_byte_per_write() {
    let (server_stream, mut client_stream) = loopback_pair().await;
    let tunnel = direct_tunnel();
    let src: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let handle = tokio::spawn(async move {
        meow_listener::http_proxy::handle_http(
            &tunnel,
            server_stream,
            src,
            None,
            None,
            "test",
            0,
            None,
        )
        .await;
    });

    let request = b"GET http://127.0.0.1:9/ HTTP/1.1\r\nX-A: 1\nContent-Length: 0\r\n\r\n";
    let writer = tokio::spawn(async move {
        for byte in request {
            // A rejection mid-stream closes the connection, so a short write
            // here is the success path, not a failure.
            if client_stream.write_all(&[*byte]).await.is_err() {
                break;
            }
        }
        let mut response = Vec::new();
        let _ = client_stream.read_to_end(&mut response).await;
        response
    });

    let response = tokio::time::timeout(Duration::from_secs(2), writer)
        .await
        .expect("proxy did not reject the dribbled head promptly")
        .unwrap();
    assert!(
        response.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
        "unexpected response: {:?}",
        String::from_utf8_lossy(&response)
    );
    handle.await.unwrap();
}

/// The inverse property: a body containing a bare LF must not be mistaken for a
/// malformed header when it arrives in a later read than the head.
#[tokio::test]
async fn body_line_feeds_in_a_later_read_are_not_header_errors() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let (captured_tx, captured_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let read = stream.read(&mut chunk).await.unwrap();
            assert_ne!(read, 0, "origin saw EOF before the request completed");
            request.extend_from_slice(&chunk[..read]);
            if request
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .is_some_and(|end| request.len() >= end + 4 + 3)
            {
                break;
            }
        }
        captured_tx.send(request).unwrap();
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });

    let (server_stream, mut client_stream) = loopback_pair().await;
    let tunnel = direct_tunnel();
    let src: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let handle = tokio::spawn(async move {
        meow_listener::http_proxy::handle_http(
            &tunnel,
            server_stream,
            src,
            None,
            None,
            "test",
            0,
            None,
        )
        .await;
    });

    let head = format!(
        "POST http://{origin_addr}/upload HTTP/1.1\r\nHost: {origin_addr}\r\nContent-Length: 3\r\n\r\n"
    );
    client_stream.write_all(head.as_bytes()).await.unwrap();
    client_stream.flush().await.unwrap();
    // Force a separate read on the listener side before the body lands.
    tokio::time::sleep(Duration::from_millis(50)).await;
    client_stream.write_all(b"a\nb").await.unwrap();
    client_stream.shutdown().await.unwrap();

    let captured = tokio::time::timeout(Duration::from_secs(2), captured_rx)
        .await
        .expect("origin did not receive the request")
        .unwrap();
    assert!(captured.ends_with(b"Content-Length: 3\r\nConnection: close\r\n\r\na\nb"));

    let mut response = Vec::new();
    client_stream.read_to_end(&mut response).await.unwrap();
    assert!(response.starts_with(b"HTTP/1.1 204 No Content\r\n"));
    handle.await.unwrap();
}

#[tokio::test]
async fn valid_obs_text_is_preserved_and_body_line_feeds_are_not_header_errors() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let (captured_tx, captured_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let read = stream.read(&mut chunk).await.unwrap();
            assert_ne!(read, 0, "origin saw EOF before the request completed");
            request.extend_from_slice(&chunk[..read]);
            if request
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .is_some_and(|end| request.len() >= end + 4 + 3)
            {
                break;
            }
        }
        captured_tx.send(request).unwrap();
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });

    let (server_stream, mut client_stream) = loopback_pair().await;
    let tunnel = direct_tunnel();
    let src: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let handle = tokio::spawn(async move {
        meow_listener::http_proxy::handle_http(
            &tunnel,
            server_stream,
            src,
            None,
            None,
            "test",
            0,
            None,
        )
        .await;
    });

    let mut request =
        format!("POST http://{origin_addr}/upload HTTP/1.1\r\nHost: {origin_addr}\r\nX-Word: caf")
            .into_bytes();
    request.extend_from_slice(b"\xe9\r\nContent-Length: 3\r\n\r\na\nb");
    client_stream.write_all(&request).await.unwrap();
    client_stream.shutdown().await.unwrap();

    let captured = tokio::time::timeout(Duration::from_secs(1), captured_rx)
        .await
        .expect("origin did not receive the request")
        .unwrap();
    let expected_prefix =
        format!("POST /upload HTTP/1.1\r\nHost: {origin_addr}\r\nX-Word: caf").into_bytes();
    assert!(captured.starts_with(&expected_prefix));
    assert!(captured.ends_with(b"\xe9\r\nContent-Length: 3\r\nConnection: close\r\n\r\na\nb"));

    let mut response = Vec::new();
    client_stream.read_to_end(&mut response).await.unwrap();
    assert!(response.starts_with(b"HTTP/1.1 204 No Content\r\n"));
    handle.await.unwrap();
}

#[cfg(feature = "listener-mixed")]
async fn wait_listener_registered(tunnel: &meow_tunnel::Tunnel, addr: SocketAddr) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while !tunnel.direct_policy_cell().is_local_tcp_listener(addr) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("listener did not register its bound endpoint in time");
}

#[cfg(feature = "listener-mixed")]
async fn send_http_request(addr: SocketAddr, request: &str) -> String {
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut response))
        .await
        .expect("listener did not answer promptly (possible self-dial deadlock)")
        .unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

/// Issue #1282 end-to-end: a live `MixedListener` with a tight connection cap
/// (`max_connections = 4`) must reject every self-targeted shape — direct
/// non-proxy origin-form probes, absolute-form self-dials (by IP, `localhost`,
/// or a DNS/`hosts:` hostname), origin-form WebSocket Upgrades naming the
/// listener (including via hostname), and cross-listener dials — with `400 Bad
/// Request` without recursing or saturating its capacity. Subsequent legitimate
/// requests must still succeed immediately.
#[cfg(feature = "listener-mixed")]
#[tokio::test]
async fn live_mixed_listener_refuses_self_dials_including_hostnames_upgrades_and_cross_listener() {
    let mut hosts: meow_trie::DomainTrie<meow_dns::HostEntry> = meow_trie::DomainTrie::new();
    hosts.insert("router.lan", vec!["127.0.0.1".parse().unwrap()].into());
    hosts.insert("localhost", vec!["127.0.0.1".parse().unwrap()].into());
    let resolver = std::sync::Arc::new(meow_dns::Resolver::new(
        vec![],
        vec![],
        meow_common::DnsMode::Normal,
        hosts,
        true,
        true,
    ));
    let tunnel = meow_tunnel::Tunnel::new(resolver);
    tunnel.set_mode(meow_common::TunnelMode::Direct);

    let sock_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_a = sock_a.local_addr().unwrap();
    let listener_a = meow_listener::MixedListener::new(tunnel.clone(), addr_a, "http".into())
        .with_max_connections(4);
    let task_a = tokio::spawn(async move {
        let _ = listener_a.run_on(sock_a).await;
    });

    let sock_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_b = sock_b.local_addr().unwrap();
    let listener_b = meow_listener::MixedListener::new(tunnel.clone(), addr_b, "mixed".into())
        .with_max_connections(4);
    let task_b = tokio::spawn(async move {
        let _ = listener_b.run_on(sock_b).await;
    });

    wait_listener_registered(&tunnel, addr_a).await;
    wait_listener_registered(&tunnel, addr_b).await;

    let port_a = addr_a.port();
    let port_b = addr_b.port();
    let self_targeted_requests = [
        // Direct non-proxy probes (rejected at origin-form gate, mihomo parity).
        format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port_a}\r\n\r\n"),
        format!("GET / HTTP/1.1\r\nHost: localhost:{port_a}\r\n\r\n"),
        format!("GET / HTTP/1.1\r\nHost: router.lan:{port_a}\r\n\r\n"),
        // Absolute-form self-dials (rejected by DirectAdapter bound-listener guard).
        format!("GET http://127.0.0.1:{port_a}/ HTTP/1.1\r\nHost: 127.0.0.1:{port_a}\r\n\r\n"),
        format!("GET http://localhost:{port_a}/ HTTP/1.1\r\nHost: localhost:{port_a}\r\n\r\n"),
        format!("GET http://0.0.0.0:{port_a}/ HTTP/1.1\r\nHost: 0.0.0.0:{port_a}\r\n\r\n"),
        format!("GET http://router.lan:{port_a}/ HTTP/1.1\r\nHost: router.lan:{port_a}\r\n\r\n"),
        // Origin-form Upgrade self-dials (both literal IP and DNS hostname).
        format!(
            "GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{port_a}\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n"
        ),
        format!(
            "GET /ws HTTP/1.1\r\nHost: router.lan:{port_a}\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n"
        ),
        // Cross-listener self-dial (listener A targeting listener B in the same tunnel).
        format!("GET http://127.0.0.1:{port_b}/ HTTP/1.1\r\nHost: 127.0.0.1:{port_b}\r\n\r\n"),
        format!("GET http://router.lan:{port_b}/ HTTP/1.1\r\nHost: router.lan:{port_b}\r\n\r\n"),
    ];

    for request in &self_targeted_requests {
        let resp = send_http_request(addr_a, request).await;
        assert!(
            resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "self-targeted request {request:?} got unexpected response: {resp:?}"
        );
    }

    // HTTP CONNECT targeting the listener itself must close without recursing
    // or wedging the 4-slot semaphore.
    for _ in 0..6 {
        let mut client = TcpStream::connect(addr_a).await.unwrap();
        let req =
            format!("CONNECT router.lan:{port_a} HTTP/1.1\r\nHost: router.lan:{port_a}\r\n\r\n");
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut resp))
            .await
            .expect("CONNECT self-dial did not close promptly")
            .unwrap();
        assert!(
            resp.starts_with(b"HTTP/1.1 200 Connection established\r\n\r\n"),
            "unexpected CONNECT response: {:?}",
            String::from_utf8_lossy(&resp)
        );
    }

    // SOCKS5 CONNECT targeting the listener itself (both literal IP and DNS
    // hostname) must close cleanly without saturating the 4-slot semaphore.
    for _ in 0..6 {
        let mut client = TcpStream::connect(addr_a).await.unwrap();
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 0]);
        let host = b"router.lan";
        let mut req = vec![5, 1, 0, 3, host.len() as u8];
        req.extend_from_slice(host);
        req.extend_from_slice(&port_a.to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut reply = [0u8; 10];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut reply))
            .await
            .expect("SOCKS5 self-dial reply timed out")
            .unwrap();
        let mut tail = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut tail))
            .await
            .expect("SOCKS5 self-dial did not close promptly")
            .unwrap();
    }

    // A legitimate request to a real backend must still succeed immediately,
    // proving the listener's 4 permits were never saturated.
    let backend = common::spawn_http_ok_server().await;
    let ok = send_http_request(
        addr_a,
        &format!(
            "GET http://127.0.0.1:{}/ HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            backend.port(),
            backend.port()
        ),
    )
    .await;
    assert!(
        ok.starts_with("HTTP/1.1 200 OK\r\n"),
        "listener failed to proxy a real backend after self-dial probes: {ok:?}"
    );

    task_a.abort();
    task_b.abort();
}

/// A self-dial guard in `DirectAdapter` must never false-positive when a rule
/// intentionally routes `127.0.0.1:<listener_port>` through a non-DIRECT
/// upstream proxy (e.g. accessing that port on a remote host).
#[cfg(feature = "listener-mixed")]
#[tokio::test]
async fn remote_proxied_request_sharing_listener_port_is_still_forwarded() {
    let (upstream, accepts) = common::spawn_counting_http_upstream().await;
    let yaml = format!(
        "proxies:\n  - name: proxy\n    type: http\n    server: 127.0.0.1\n    port: {}\n\
         rules:\n  - MATCH,proxy\n",
        upstream.port()
    );
    let raw = meow_config::parse_raw_yaml(&yaml).unwrap();
    let res = meow_config::rebuild_from_raw(&raw).unwrap();
    let tunnel = direct_tunnel();
    tunnel.set_mode(meow_common::TunnelMode::Rule);
    tunnel.update_proxies(res.proxies, res.dialer_registry);
    tunnel.update_rules(res.rules);

    let sock = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let tunnel_ref = tunnel.clone();
    let listener = meow_listener::MixedListener::new(tunnel, addr, "http".into());
    let task = tokio::spawn(async move {
        let _ = listener.run_on(sock).await;
    });
    wait_listener_registered(&tunnel_ref, addr).await;

    let mut client = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        addr.port(),
        addr.port()
    );
    client.write_all(req.as_bytes()).await.unwrap();
    let mut head = [0u8; 39];
    tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut head))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&head, b"HTTP/1.1 200 Connection established\r\n\r\n");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        accepts.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "remote-proxied CONNECT sharing the listener's port must still reach the upstream proxy"
    );

    drop(client);
    task.abort();
}

/// The bound-listener guard must not refuse a different service that shares
/// the port number on another local address — including via `localhost`.
/// Linux only: other platforms do not configure all of `127.0.0.0/8` on loopback.
#[cfg(all(feature = "listener-mixed", target_os = "linux"))]
#[tokio::test]
async fn same_port_on_another_local_address_is_still_proxied_including_localhost() {
    let sock = TcpListener::bind("127.0.0.2:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let port = addr.port();
    let backend = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    let backend_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut stream, _) = backend.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let mut len = 0;
                while !buf[..len].windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut buf[len..]).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    len += n;
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            });
        }
    });

    let mut hosts: meow_trie::DomainTrie<meow_dns::HostEntry> = meow_trie::DomainTrie::new();
    hosts.insert("localhost", vec!["127.0.0.1".parse().unwrap()].into());
    let resolver = std::sync::Arc::new(meow_dns::Resolver::new(
        vec![],
        vec![],
        meow_common::DnsMode::Normal,
        hosts,
        true,
        true,
    ));
    let tunnel = meow_tunnel::Tunnel::new(resolver);
    tunnel.set_mode(meow_common::TunnelMode::Direct);

    let tunnel_ref = tunnel.clone();
    let listener = meow_listener::MixedListener::new(tunnel, addr, "http".into());
    let task = tokio::spawn(async move {
        let _ = listener.run_on(sock).await;
    });
    wait_listener_registered(&tunnel_ref, addr).await;

    for host in ["127.0.0.1", "localhost"] {
        let resp = send_http_request(
            addr,
            &format!("GET http://{host}:{port}/ HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n"),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200 OK\r\n"),
            "backend on 127.0.0.1:{port} via {host} must stay reachable: {resp:?}"
        );
    }

    task.abort();
    backend_task.await.unwrap();
}
