//! Integration tests for the XHTTP (`xhttp`) transport layer.
//!
//! All tests require `--features xhttp` (enforced via `required-features` in
//! `Cargo.toml`).

mod support;

use std::collections::HashSet;
use std::time::Duration;

use meow_transport::xhttp::{XhttpConfig, XhttpLayer};
use meow_transport::{Transport, TransportError};
use support::h2_push::spawn_h2_push_server;
use support::loopback::{
    spawn_h2_server, spawn_h2_server_deferred_response, spawn_h2_server_with_body_result,
};
use support::xhttp_server::{spawn_xhttp_server, XhttpRequestInfo, XhttpServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn connect_tcp(addr: std::net::SocketAddr) -> tokio::net::TcpStream {
    let tcp = tokio::net::TcpStream::connect(addr).await.expect("tcp");
    let _ = tcp.set_nodelay(true);
    tcp
}

async fn assert_xhttp_config_error(case: &str, config: XhttpConfig, expected: &str) {
    let (client, server) = tokio::io::duplex(64);
    drop(server);
    let layer = XhttpLayer::new(config);
    let Err(err) = layer.connect(Box::new(client)).await else {
        panic!("[{case}] invalid xhttp config unexpectedly connected");
    };
    match err {
        TransportError::Config(msg) => {
            assert!(
                msg.contains(expected),
                "[{case}] expected config error containing {expected:?}, got: {msg}"
            );
        }
        other => panic!("[{case}] expected TransportError::Config, got: {other:?}"),
    }
}

/// D1: Full loopback echo test over XHTTP (1 MiB bidirectional).
#[tokio::test]
async fn xhttp_round_trip_1mib() {
    const PAYLOAD_SIZE: usize = 1024 * 1024; // 1 MiB

    let (addr, mut rx) = spawn_h2_server(1).await;

    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("tcp connect");

    let layer = XhttpLayer::new(XhttpConfig {
        path: "/xhttp-test?ed=1".into(),
        hosts: vec!["example.com".into()],
        x_padding_bytes: Some((128, 128)),
        ..Default::default()
    });
    let stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");

    let req_info = rx.recv().await.expect("server received request info");
    assert_eq!(req_info.method, "POST");
    assert_eq!(req_info.scheme.as_deref(), Some("https"));
    assert_eq!(req_info.path_and_query, "/xhttp-test/?ed=1");
    assert_eq!(req_info.authority.as_deref(), Some("example.com"));
    assert_eq!(
        req_info
            .headers
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/grpc")
    );
    let referer = req_info
        .headers
        .get("referer")
        .and_then(|v| v.to_str().ok())
        .expect("default padding Referer");
    let padding = referer
        .strip_prefix("https://example.com/xhttp-test/?x_padding=")
        .expect("Referer must replace the original query with x_padding");
    assert_eq!(padding.len(), 128);
    assert!(padding.bytes().all(|b| b == b'X'));
    let (mut read_half, mut write_half) = tokio::io::split(stream);

    let send_buf: Vec<u8> = (0u8..=255).cycle().take(PAYLOAD_SIZE).collect();
    let send_clone = send_buf.clone();

    // Write task: send all bytes then signal EOS (shutdown).
    let write_task = tokio::spawn(async move {
        write_half
            .write_all(&send_clone)
            .await
            .expect("write_all 1 MiB");
        write_half.shutdown().await.expect("shutdown");
    });

    // Read until EOF — server echoes all bytes before closing its response stream.
    let mut recv_buf = Vec::with_capacity(PAYLOAD_SIZE);
    read_half
        .read_to_end(&mut recv_buf)
        .await
        .expect("read_to_end 1 MiB");

    write_task.await.expect("write task");

    assert_eq!(
        recv_buf.len(),
        PAYLOAD_SIZE,
        "received byte count must match sent byte count"
    );
    assert_eq!(recv_buf, send_buf, "round-trip bytes must be identical");
}

/// D2: Multiple hosts selection is uniform.
#[tokio::test]
async fn xhttp_host_selection_is_uniform() {
    let num_conns = 60usize;
    let (addr, mut rx) = spawn_h2_server(num_conns).await;

    let layer = XhttpLayer::new(XhttpConfig {
        path: "/".into(),
        hosts: vec![
            "a.com".into(),
            "b.com".into(),
            "c.com".into(),
            "d.com".into(),
        ],
        ..Default::default()
    });

    let mut seen = HashSet::new();

    for _ in 0..num_conns {
        let tcp = tokio::net::TcpStream::connect(addr)
            .await
            .expect("tcp connect");

        let _stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");

        let info = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("timeout waiting for h2 req info")
            .expect("server channel closed");
        if let Some(auth) = info.authority {
            seen.insert(auth);
        }
    }

    assert_eq!(
        seen.len(),
        4,
        "all 4 hosts must have been selected across {num_conns} connections; seen: {seen:?}"
    );
}

/// D3: Custom headers and no-grpc-header options.
#[tokio::test]
async fn xhttp_headers_and_no_grpc_header() {
    let (addr, mut rx) = spawn_h2_server(1).await;

    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("tcp connect");

    let layer = XhttpLayer::new(XhttpConfig {
        path: "/custom".into(),
        hosts: vec!["custom.host".into()],
        extra_headers: vec![("x-custom-test".into(), "val123".into())],
        no_grpc_header: true,
        x_padding_bytes: None,
        ..Default::default()
    });

    let stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");

    let req_info = rx.recv().await.expect("server received request info");
    assert_eq!(req_info.method, "POST");
    assert_eq!(req_info.scheme.as_deref(), Some("https"));
    assert_eq!(req_info.path_and_query, "/custom/");
    assert_eq!(req_info.authority.as_deref(), Some("custom.host"));
    assert_eq!(
        req_info
            .headers
            .get("x-custom-test")
            .and_then(|v| v.to_str().ok()),
        Some("val123")
    );
    assert!(req_info.headers.get("content-type").is_none());
    assert!(req_info.headers.get("referer").is_none());

    drop(stream);
}

/// D4: Deferred response does not deadlock (issue #377).
#[tokio::test]
async fn xhttp_round_trip_with_deferred_response() {
    let (addr, mut rx) = spawn_h2_server_deferred_response(1).await;

    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("tcp connect");

    let layer = XhttpLayer::new(XhttpConfig {
        path: "/deferred".into(),
        hosts: vec!["deferred.host".into()],
        ..Default::default()
    });

    // connect() must return immediately without waiting for server response
    let mut stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");

    let _info = rx.recv().await.expect("recv H2ReqInfo");

    // Write first data frame to unlock the server
    stream.write_all(b"ping").await.expect("write ping");

    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.expect("read pong");
    assert_eq!(&buf, b"ping");
}

/// D5: Dropping the stream preserves queued payload and sends clean EOS.
#[tokio::test]
async fn xhttp_drop_sends_clean_eos() {
    let (addr, body_rx) = spawn_h2_server_with_body_result().await;

    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("tcp connect");

    let layer = XhttpLayer::new(XhttpConfig::default());
    let mut stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");

    stream
        .write_all(b"payload-before-drop")
        .await
        .expect("write");
    drop(stream);

    let received = tokio::time::timeout(Duration::from_secs(5), body_rx)
        .await
        .expect("server must observe request-body termination")
        .expect("server must report body result")
        .expect("drop must send clean EOS instead of resetting the stream");
    assert_eq!(received, b"payload-before-drop");
}

/// D6: Config validation errors.
#[tokio::test]
async fn xhttp_config_validation() {
    assert_xhttp_config_error(
        "empty_hosts",
        XhttpConfig {
            hosts: vec![],
            ..Default::default()
        },
        "hosts must not be empty",
    )
    .await;

    assert_xhttp_config_error(
        "invalid_path",
        XhttpConfig {
            path: "relative".into(),
            ..Default::default()
        },
        "path must start with '/'",
    )
    .await;

    assert_xhttp_config_error(
        "invalid_mode",
        XhttpConfig {
            mode: "stream-down".into(),
            ..Default::default()
        },
        "unsupported mode",
    )
    .await;

    assert_xhttp_config_error(
        "invalid_padding",
        XhttpConfig {
            x_padding_bytes: Some((500, 100)),
            ..Default::default()
        },
        "min (500) cannot exceed max (100)",
    )
    .await;
}

/// A peer that never sends response headers must not retain the driver forever.
#[tokio::test]
async fn xhttp_drop_bounds_stalled_driver_lifetime() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local address");
    let server = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("accept");
        let mut bytes = Vec::new();
        tcp.read_to_end(&mut bytes)
            .await
            .expect("client closes TCP");
        assert!(bytes.starts_with(b"PRI * HTTP/2.0"));
    });
    let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let stream = XhttpLayer::new(XhttpConfig::default())
        .connect(Box::new(tcp))
        .await
        .expect("lazy XHTTP connect");
    drop(stream);
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("stalled driver must terminate after drop")
        .expect("server task");
}

/// The client must advertise receive windows well above h2's 65 535-byte
/// default (issue #495 item 12).  The server pushes 1 MiB while the client
/// does not read a single byte; with the default windows it would park after
/// 64 KiB waiting for a WINDOW_UPDATE that only a read can produce, and the
/// timeout below would fire.
#[tokio::test]
async fn xhttp_receive_window_absorbs_1mib_before_first_read() {
    const PAYLOAD_SIZE: usize = 1024 * 1024;

    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let payload: Vec<u8> = (0u8..=255).cycle().take(PAYLOAD_SIZE).collect();
    let pushed = spawn_h2_push_server(server_io, payload.clone());

    let layer = XhttpLayer::new(XhttpConfig {
        path: "/".into(),
        hosts: vec!["example.com".into()],
        ..Default::default()
    });
    let mut stream = layer
        .connect(Box::new(client_io))
        .await
        .expect("xhttp connect");

    // Deliberately no read until the server reports the whole push done.
    let pushed = tokio::time::timeout(Duration::from_secs(5), pushed)
        .await
        .expect("server must push 1 MiB into the client's receive window without a read")
        .expect("push server task");
    assert_eq!(pushed, PAYLOAD_SIZE);

    let mut recv_buf = Vec::with_capacity(PAYLOAD_SIZE);
    stream
        .read_to_end(&mut recv_buf)
        .await
        .expect("read_to_end 1 MiB");
    assert_eq!(recv_buf, payload, "pushed bytes must arrive intact");
}

/// stream-one tunnels share one h2 connection, as Xray's
/// xmux does: later tunnels open a new request stream with no dial and no
/// TLS/REALITY handshake. The server sees one TCP connection for all.
#[tokio::test]
async fn xhttp_reuse_multiplexes_streams_on_one_connection() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_srv = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            accepted_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let Ok(mut conn) = h2::server::handshake(tcp).await else {
                    return;
                };
                while let Some(Ok((request, mut respond))) = conn.accept().await {
                    tokio::spawn(async move {
                        let mut body = request.into_body();
                        let response = http::Response::builder().status(200).body(()).unwrap();
                        let mut send = respond.send_response(response, false).unwrap();
                        while let Some(Ok(chunk)) = body.data().await {
                            let _ = body.flow_control().release_capacity(chunk.len());
                            if send.send_data(chunk, false).is_err() {
                                return;
                            }
                        }
                        let _ = send.send_data(bytes::Bytes::new(), true);
                    });
                }
            });
        }
    });

    let layer = XhttpLayer::new(XhttpConfig {
        scheme: "http".into(),
        ..XhttpConfig::default()
    });
    assert!(
        layer.reuse().await.is_none(),
        "nothing to reuse before connect_shared"
    );
    let tcp = connect_tcp(addr).await;
    let mut streams = vec![layer.connect_shared(Box::new(tcp)).await.expect("connect")];
    for _ in 0..3 {
        streams.push(layer.reuse().await.expect("reuse the live connection"));
    }
    for (i, stream) in streams.iter_mut().enumerate() {
        let msg = format!("tunnel {i}");
        stream.write_all(msg.as_bytes()).await.expect("write");
        let mut buf = vec![0u8; msg.len()];
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut buf))
            .await
            .expect("echo in time")
            .expect("read");
        assert_eq!(buf, msg.as_bytes());
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 1, "one TCP connection");
}

// ─── Split modes (stream-up / packet-up) ─────────────────────────────────────

async fn recv_request(
    rx: &mut tokio::sync::mpsc::UnboundedReceiver<XhttpRequestInfo>,
) -> XhttpRequestInfo {
    tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("timed out waiting for xhttp request")
        .expect("xhttp server channel closed")
}

async fn recv_get_and_post(
    rx: &mut tokio::sync::mpsc::UnboundedReceiver<XhttpRequestInfo>,
) -> (XhttpRequestInfo, XhttpRequestInfo) {
    let first = recv_request(rx).await;
    let second = recv_request(rx).await;
    if first.method == "GET" {
        assert_eq!(second.method, "POST");
        (first, second)
    } else {
        assert_eq!(first.method, "POST");
        assert_eq!(second.method, "GET");
        (second, first)
    }
}

/// Collect every request-info message after a packet-up shutdown. The server
/// publishes POST metadata before its response and shutdown waits every
/// response, so POST infos are already queued; only the GET info may still
/// need a wait in upload-only tests.
async fn drain_after_shutdown(
    rx: &mut tokio::sync::mpsc::UnboundedReceiver<XhttpRequestInfo>,
) -> Vec<XhttpRequestInfo> {
    let mut infos = Vec::new();
    while let Ok(info) = rx.try_recv() {
        infos.push(info);
    }
    if !infos.iter().any(|info| info.method == "GET") {
        infos.push(recv_request(rx).await);
        while let Ok(info) = rx.try_recv() {
            infos.push(info);
        }
    }
    infos
}

fn find_get(infos: &[XhttpRequestInfo]) -> &XhttpRequestInfo {
    infos
        .iter()
        .find(|info| info.method == "GET")
        .expect("GET request info")
}

fn session_of(path_and_query: &str, prefix: &str, suffix: &str) -> String {
    path_and_query
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_suffix(suffix))
        .unwrap_or_else(|| panic!("unexpected path {path_and_query:?}"))
        .to_string()
}

/// stream-up: GET downlink + streaming POST uplink, 1 MiB echoed over one h2
/// connection with the Xray wire shape (session in path, padding Referer,
/// grpc Content-Type on the streaming POST only).
#[tokio::test]
async fn xhttp_stream_up_round_trip_and_wire() {
    const PAYLOAD_SIZE: usize = 1024 * 1024;

    let (addr, mut rx, accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x?ed=1".into(),
        hosts: vec!["example.com".into()],
        mode: "stream-up".into(),
        x_padding_bytes: Some((64, 64)),
        ..Default::default()
    });
    let stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");
    let (mut rd, mut wr) = tokio::io::split(stream);
    let payload: Vec<u8> = (0u8..=255).cycle().take(PAYLOAD_SIZE).collect();
    let send = payload.clone();

    let writer = tokio::spawn(async move {
        wr.write_all(&send).await.expect("write 1 MiB");
        wr.shutdown().await.expect("shutdown upload");
    });
    let mut received = Vec::with_capacity(PAYLOAD_SIZE);
    tokio::time::timeout(Duration::from_secs(10), rd.read_to_end(&mut received))
        .await
        .expect("stream-up read in time")
        .expect("read_to_end");
    writer.await.expect("writer task");
    assert_eq!(received, payload);
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);

    let (get, post) = recv_get_and_post(&mut rx).await;
    let get_sid = session_of(&get.path_and_query, "/x/", "?ed=1");
    let post_sid = session_of(&post.path_and_query, "/x/", "?ed=1");
    assert_eq!(get_sid, post_sid, "GET and POST share the session id");
    assert_eq!(get_sid.len(), 36, "UUIDv4 session id");
    assert!(get.headers.get("content-type").is_none());
    assert_eq!(
        post.headers
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/grpc")
    );
    let expected_referer = format!("https://example.com/x/?x_padding={}", "X".repeat(64));
    assert_eq!(
        get.headers.get("referer").and_then(|v| v.to_str().ok()),
        Some(expected_referer.as_str())
    );
    assert_eq!(
        post.headers.get("referer").and_then(|v| v.to_str().ok()),
        Some(expected_referer.as_str())
    );
    assert_eq!(post.body_len, PAYLOAD_SIZE);
}

/// packet-up: GET downlink + seq-numbered POST chunks, 1 MiB echoed; wire
/// paths/headers and chunk bounds match Xray/mihomo defaults.
#[tokio::test]
async fn xhttp_packet_up_round_trip_and_wire() {
    const PAYLOAD_SIZE: usize = 1024 * 1024;
    const MAX_POST: usize = 64 * 1024;

    let (addr, mut rx, accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "packet-up".into(),
        sc_max_each_post_bytes: (MAX_POST, MAX_POST),
        sc_min_posts_interval_ms: (1, 1),
        x_padding_bytes: Some((32, 32)),
        ..Default::default()
    });
    let stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");
    let (mut rd, mut wr) = tokio::io::split(stream);
    let payload: Vec<u8> = (0u8..=255).cycle().take(PAYLOAD_SIZE).collect();
    let send = payload.clone();

    let writer = tokio::spawn(async move {
        wr.write_all(&send).await.expect("write 1 MiB");
        wr.shutdown().await.expect("flush + shutdown");
    });
    let mut received = vec![0u8; PAYLOAD_SIZE];
    tokio::time::timeout(Duration::from_secs(10), rd.read_exact(&mut received))
        .await
        .expect("packet-up read in time")
        .expect("read_exact");
    writer.await.expect("writer task");
    assert_eq!(received, payload);
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);

    let infos = drain_after_shutdown(&mut rx).await;
    let get = find_get(&infos);
    assert!(get.headers.get("content-type").is_none());
    let sid = session_of(&get.path_and_query, "/x/", "");
    assert_eq!(sid.len(), 36, "UUIDv4 session id");
    let expected_referer = format!("https://example.com/x/?x_padding={}", "X".repeat(32));
    assert_eq!(
        get.headers.get("referer").and_then(|v| v.to_str().ok()),
        Some(expected_referer.as_str())
    );

    let mut seqs = Vec::new();
    let mut total = 0usize;
    for info in infos.iter().filter(|info| info.method == "POST") {
        let seq = session_of(&info.path_and_query, &format!("/x/{sid}/"), "");
        seqs.push(seq.parse::<u64>().expect("numeric seq"));
        assert!(
            info.body_len <= MAX_POST,
            "POST body {} exceeds {MAX_POST}",
            info.body_len
        );
        assert_eq!(info.status, 200);
        assert!(
            info.headers.get("content-type").is_none(),
            "packet-up POSTs must not carry the grpc content-type"
        );
        assert_eq!(
            info.headers
                .get("content-length")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string),
            Some(info.body_len.to_string())
        );
        assert_eq!(
            info.headers.get("referer").and_then(|v| v.to_str().ok()),
            Some(expected_referer.as_str())
        );
        total += info.body_len;
    }
    assert_eq!(total, PAYLOAD_SIZE, "concatenated POST bodies");
    assert_eq!(
        seqs,
        (0..seqs.len() as u64).collect::<Vec<_>>(),
        "seq must start at 0 and increase by 1"
    );
}

/// packet-up: the first POST goes out immediately (no interval wait), then
/// consecutive POSTs are paced by `sc-min-posts-interval-ms`.
#[tokio::test]
async fn xhttp_packet_up_interval_flushes_and_paces() {
    let (addr, mut rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "packet-up".into(),
        sc_max_each_post_bytes: (1024, 1024),
        sc_min_posts_interval_ms: (100, 100),
        x_padding_bytes: None,
        ..Default::default()
    });
    let stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");
    let (mut rd, mut wr) = tokio::io::split(stream);

    // Wait for the downlink GET to reach the server first so H2 preface and
    // stream-1 setup do not skew `first_post.at` relative to `last_post`.
    let get = recv_request(&mut rx).await;
    assert_eq!(get.method, "GET");

    wr.write_all(b"hello").await.expect("write first chunk");
    let first_post = recv_request(&mut rx).await;
    assert_eq!(first_post.method, "POST");
    assert_eq!(first_post.body_len, 5);

    let sent_second = std::time::Instant::now();
    wr.write_all(b"world").await.expect("write second chunk");
    let second_post = recv_request(&mut rx).await;
    assert_eq!(second_post.method, "POST");
    assert_eq!(second_post.body_len, 5);
    assert!(
        second_post.at.duration_since(first_post.at) >= Duration::from_millis(70),
        "consecutive POSTs must be paced by the interval (gap {:?})",
        second_post.at.duration_since(first_post.at)
    );
    assert!(sent_second <= second_post.at);

    wr.shutdown().await.expect("shutdown");
    let mut received = [0u8; 10];
    tokio::time::timeout(Duration::from_secs(5), rd.read_exact(&mut received))
        .await
        .expect("echo in time")
        .expect("read_exact");
    assert_eq!(&received, b"helloworld");
}

/// packet-up: `sc-min-posts-interval-ms: 0-N` disables pacing entirely
/// (Xray checks `From > 0` before sampling the range).
#[tokio::test]
async fn xhttp_packet_up_zero_min_interval_disables_pacing() {
    const PAYLOAD_SIZE: usize = 128 * 1024;
    const MAX_POST: usize = 4 * 1024;
    let (addr, _rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "packet-up".into(),
        sc_max_each_post_bytes: (MAX_POST, MAX_POST),
        sc_min_posts_interval_ms: (0, 5000),
        x_padding_bytes: None,
        ..Default::default()
    });
    let stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");
    let (mut rd, mut wr) = tokio::io::split(stream);
    let payload: Vec<u8> = (0u8..=255).cycle().take(PAYLOAD_SIZE).collect();
    let started = std::time::Instant::now();
    let send = payload.clone();
    let writer = tokio::spawn(async move {
        wr.write_all(&send).await.expect("write");
        wr.shutdown().await.expect("shutdown");
    });
    let mut echoed = vec![0u8; PAYLOAD_SIZE];
    tokio::time::timeout(Duration::from_secs(5), rd.read_exact(&mut echoed))
        .await
        .expect("0-N interval must not sleep: upload timed out")
        .expect("read_exact");
    writer.await.expect("writer task");
    assert_eq!(echoed, payload);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "0-N interval must disable pacing (took {:?})",
        started.elapsed()
    );
}

/// packet-up: small `sc-max-each-post-bytes` backpressures a large write
/// into bounded chunks without losing or reordering bytes.
#[tokio::test]
async fn xhttp_packet_up_backpressure_and_chunk_bounds() {
    const PAYLOAD_SIZE: usize = 256 * 1024;
    const MAX_POST: usize = 4 * 1024;

    let (addr, mut rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "packet-up".into(),
        sc_max_each_post_bytes: (MAX_POST, MAX_POST),
        sc_min_posts_interval_ms: (1, 1),
        x_padding_bytes: None,
        ..Default::default()
    });
    let stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");
    let (mut rd, mut wr) = tokio::io::split(stream);
    let payload: Vec<u8> = (0u8..=255).cycle().take(PAYLOAD_SIZE).collect();
    let send = payload.clone();
    let writer = tokio::spawn(async move {
        wr.write_all(&send).await.expect("write 256 KiB");
        wr.shutdown().await.expect("shutdown");
    });
    let mut received = vec![0u8; PAYLOAD_SIZE];
    tokio::time::timeout(Duration::from_secs(10), rd.read_exact(&mut received))
        .await
        .expect("read in time")
        .expect("read_exact");
    writer.await.expect("writer task");
    assert_eq!(received, payload);

    let infos = drain_after_shutdown(&mut rx).await;
    let get = find_get(&infos);
    let sid = session_of(&get.path_and_query, "/x/", "");
    let mut posts = 0;
    let mut total = 0;
    for info in infos.iter().filter(|info| info.method == "POST") {
        let seq = session_of(&info.path_and_query, &format!("/x/{sid}/"), "");
        assert_eq!(seq.parse::<usize>().unwrap(), posts);
        assert!(info.body_len <= MAX_POST);
        total += info.body_len;
        posts += 1;
    }
    assert!(posts >= PAYLOAD_SIZE / MAX_POST, "chunk count {posts}");
    assert_eq!(total, PAYLOAD_SIZE);
}

/// A non-200 POST response must surface as a read error instead of leaving
/// the downlink parked forever.
#[tokio::test]
async fn xhttp_packet_up_post_rejection_propagates() {
    let (addr, mut rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        post_status: Some(500),
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "packet-up".into(),
        sc_max_each_post_bytes: (1024, 1024),
        sc_min_posts_interval_ms: (1, 1),
        x_padding_bytes: None,
        ..Default::default()
    });
    let stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");
    let (mut rd, mut wr) = tokio::io::split(stream);
    wr.write_all(b"hi").await.expect("buffer upload");
    let (_get, post) = recv_get_and_post(&mut rx).await;
    assert_eq!(post.status, 500);

    let mut buf = [0u8; 1];
    let result = tokio::time::timeout(Duration::from_secs(3), rd.read(&mut buf))
        .await
        .expect("read must wake on upload failure");
    assert!(
        result.is_err(),
        "POST 500 must fail the stream, got {result:?}"
    );
    // The parked writer also observes the failure on its next operation.
    let write_result = wr.write_all(b"more").await;
    assert!(write_result.is_err());
}

/// A non-200 downlink GET response (including another 2xx like 204) fails
/// the split stream on first read and on subsequent writes.
#[tokio::test]
async fn xhttp_get_rejection_propagates() {
    for mode in ["stream-up", "packet-up"] {
        for status in [403u16, 204] {
            let (addr, _rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
                base_path: "/x".into(),
                get_status: Some(status),
                ..Default::default()
            })
            .await;
            let tcp = connect_tcp(addr).await;
            let layer = XhttpLayer::new(XhttpConfig {
                path: "/x".into(),
                hosts: vec!["example.com".into()],
                mode: mode.into(),
                sc_max_each_post_bytes: (1024, 1024),
                sc_min_posts_interval_ms: (1, 1),
                x_padding_bytes: None,
                ..Default::default()
            });
            let mut stream = layer
                .connect(Box::new(tcp))
                .await
                .unwrap_or_else(|e| panic!("{mode}/{status}: connect: {e}"));
            let mut buf = [0u8; 1];
            let result = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
                .await
                .unwrap_or_else(|_| panic!("{mode}/{status}: read must not hang"));
            let error =
                result.expect_err(&format!("{mode}/{status}: GET status must fail the stream"));
            assert!(
                error.to_string().contains(&status.to_string()),
                "{mode}/{status}: unexpected error: {error}"
            );
            let write_error = stream.write_all(b"x").await.expect_err(&format!(
                "{mode}/{status}: write after GET failure must fail"
            ));
            assert!(
                write_error.to_string().contains(&status.to_string()),
                "{mode}/{status}: unexpected write error: {write_error}"
            );
        }
    }
}

/// Split-mode tunnels reuse the shared h2 connection (one TCP accept) and
/// each tunnel gets its own session id.
#[tokio::test]
async fn xhttp_split_modes_reuse_shared_connection() {
    for mode in ["stream-up", "packet-up"] {
        let (addr, mut rx, accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
            base_path: "/x".into(),
            ..Default::default()
        })
        .await;
        let layer = XhttpLayer::new(XhttpConfig {
            path: "/x".into(),
            hosts: vec!["example.com".into()],
            scheme: "http".into(),
            mode: mode.into(),
            sc_max_each_post_bytes: (1024, 1024),
            sc_min_posts_interval_ms: (1, 1),
            x_padding_bytes: None,
            ..Default::default()
        });
        let tcp = connect_tcp(addr).await;
        let mut first = layer
            .connect_shared(Box::new(tcp))
            .await
            .unwrap_or_else(|e| panic!("{mode}: connect_shared: {e}"));

        let msg1 = b"one";
        first.write_all(msg1).await.expect("write first");
        first.shutdown().await.expect("shutdown first");
        let mut buf = [0u8; 3];
        tokio::time::timeout(Duration::from_secs(5), first.read_exact(&mut buf))
            .await
            .unwrap_or_else(|_| panic!("{mode}: first echo in time"))
            .expect("first echo");
        assert_eq!(&buf, msg1);

        let mut second = layer
            .reuse()
            .await
            .unwrap_or_else(|| panic!("{mode}: reuse after connect_shared"));
        let msg2 = b"two";
        second.write_all(msg2).await.expect("write second");
        second.shutdown().await.expect("shutdown second");
        let mut buf2 = [0u8; 3];
        tokio::time::timeout(Duration::from_secs(5), second.read_exact(&mut buf2))
            .await
            .unwrap_or_else(|_| panic!("{mode}: second echo in time"))
            .expect("second echo");
        assert_eq!(&buf2, msg2);
        assert_eq!(
            accepted.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "{mode}: both tunnels must share one TCP connection"
        );

        let mut sessions = Vec::new();
        for _ in 0..4 {
            let info = recv_request(&mut rx).await;
            if info.method == "GET" {
                sessions.push(session_of(&info.path_and_query, "/x/", ""));
            }
        }
        sessions.sort();
        sessions.dedup();
        assert_eq!(sessions.len(), 2, "{mode}: distinct session ids per tunnel");
    }
}

/// Dropping a split stream before `shutdown` flushes a paced tail promptly
/// instead of waiting out the (60 s max) pacing interval.
#[tokio::test]
async fn xhttp_packet_up_drop_flushes_buffered_bytes() {
    let (addr, mut rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "packet-up".into(),
        sc_max_each_post_bytes: (1024, 1024),
        sc_min_posts_interval_ms: (60_000, 60_000),
        x_padding_bytes: None,
        ..Default::default()
    });
    let mut stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");
    stream.write_all(b"a").await.expect("first write");
    let (_get, first) = recv_get_and_post(&mut rx).await;
    assert_eq!(first.body_len, 1);

    // This tail lands inside the 60 s pacing window; dropping must wake the
    // worker and flush it right away.
    let dropped_at = std::time::Instant::now();
    stream.write_all(b"b").await.expect("paced tail write");
    drop(stream);
    let tail = recv_request(&mut rx).await;
    assert_eq!(tail.method, "POST");
    assert_eq!(tail.body_len, 1);
    assert_eq!(tail.status, 200);
    assert!(
        dropped_at.elapsed() < Duration::from_secs(2),
        "drop must flush the paced tail promptly (took {:?})",
        dropped_at.elapsed()
    );
}

/// A stream-up POST rejection (non-2xx status) is surfaced by the detached
/// status monitor and wakes a parked downlink reader.
#[tokio::test]
async fn xhttp_stream_up_post_rejection_propagates() {
    let (addr, mut rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        post_status: Some(500),
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "stream-up".into(),
        x_padding_bytes: None,
        ..Default::default()
    });
    let mut stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");
    let (_get, post) = recv_get_and_post(&mut rx).await;
    assert_eq!(post.status, 500);

    let mut buf = [0u8; 1];
    let result = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
        .await
        .expect("read must wake on upload rejection");
    assert!(result.is_err(), "stream-up POST 500 must fail the stream");
}

/// Shutting down an idle packet-up tunnel sends no empty POST.
#[tokio::test]
async fn xhttp_packet_up_shutdown_without_writes_sends_no_post() {
    let (addr, mut rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "packet-up".into(),
        sc_max_each_post_bytes: (1024, 1024),
        sc_min_posts_interval_ms: (50, 50),
        x_padding_bytes: None,
        ..Default::default()
    });
    let mut stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");
    stream.shutdown().await.expect("shutdown idle stream");
    let get = recv_request(&mut rx).await;
    assert_eq!(get.method, "GET");
    assert!(
        tokio::time::timeout(Duration::from_millis(200), rx.recv())
            .await
            .is_err(),
        "idle packet-up stream must not emit a POST"
    );
}

/// packet-up pipelines POST responses: a slow response path does not
/// serialize chunks at one per RTT, and `shutdown` waits for every response.
#[tokio::test]
async fn xhttp_packet_up_pipelines_upload_responses() {
    const DELAY_MS: u64 = 300;
    const PAYLOAD_SIZE: usize = 4096;
    const MAX_POST: usize = 1024;

    let (addr, mut rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        post_delay_ms: DELAY_MS,
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "packet-up".into(),
        sc_max_each_post_bytes: (MAX_POST, MAX_POST),
        sc_min_posts_interval_ms: (1, 1),
        x_padding_bytes: None,
        ..Default::default()
    });
    let stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");
    let (mut rd, mut wr) = tokio::io::split(stream);
    let payload: Vec<u8> = (0u8..=255).cycle().take(PAYLOAD_SIZE).collect();
    let send = payload.clone();

    let started = std::time::Instant::now();
    let writer = tokio::spawn(async move {
        wr.write_all(&send).await.expect("write 4 KiB");
        wr.shutdown().await.expect("shutdown waits for responses");
    });
    let mut received = vec![0u8; PAYLOAD_SIZE];
    tokio::time::timeout(Duration::from_secs(5), rd.read_exact(&mut received))
        .await
        .expect("echo in time")
        .expect("read_exact");
    writer.await.expect("writer task");
    let elapsed = started.elapsed();

    // Pipelined: ~one DELAY_MS; serialized: >= 4 * DELAY_MS (1200 ms).
    assert!(
        elapsed < Duration::from_millis(DELAY_MS * 3),
        "POST responses must pipeline (took {elapsed:?})"
    );
    assert_eq!(received, payload);

    let infos = drain_after_shutdown(&mut rx).await;
    let get = find_get(&infos);
    let sid = session_of(&get.path_and_query, "/x/", "");
    let mut posts = 0usize;
    for info in infos.iter().filter(|info| info.method == "POST") {
        assert_eq!(
            session_of(&info.path_and_query, &format!("/x/{sid}/"), "")
                .parse::<usize>()
                .unwrap(),
            posts
        );
        assert_eq!(info.body_len, MAX_POST);
        posts += 1;
    }
    assert_eq!(posts, PAYLOAD_SIZE / MAX_POST);
}

/// The first POST of a tunnel goes out immediately, even when the pacing
/// interval is the 60 s maximum (Xray's zero `lastWrite` behavior).
#[tokio::test]
async fn xhttp_packet_up_first_post_is_immediate() {
    let (addr, mut rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "packet-up".into(),
        sc_max_each_post_bytes: (1024, 1024),
        sc_min_posts_interval_ms: (60_000, 60_000),
        x_padding_bytes: None,
        ..Default::default()
    });
    let mut stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");
    let started = std::time::Instant::now();
    stream.write_all(b"hi").await.expect("first write");
    let get = recv_request(&mut rx).await;
    assert_eq!(get.method, "GET");
    let post = tokio::time::timeout(Duration::from_millis(800), async {
        loop {
            let info = recv_request(&mut rx).await;
            if info.method == "POST" {
                break info;
            }
        }
    })
    .await
    .expect("first POST must not wait the 60 s interval");
    assert_eq!(post.body_len, 2);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "first POST took {:?}",
        started.elapsed()
    );
    drop(stream);
}

/// Writes accumulating during the pacing interval are batched into the next
/// POST, which still waits out the interval since the previous POST.
#[tokio::test]
async fn xhttp_packet_up_batches_writes_within_interval() {
    let (addr, mut rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "packet-up".into(),
        sc_max_each_post_bytes: (1024, 1024),
        sc_min_posts_interval_ms: (300, 300),
        x_padding_bytes: None,
        ..Default::default()
    });
    let stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");
    let (mut rd, mut wr) = tokio::io::split(stream);
    wr.write_all(b"ab").await.expect("first write");
    let (_get, first) = recv_get_and_post(&mut rx).await;
    assert_eq!(first.body_len, 2);

    // Both writes land while the worker waits out the 300 ms pacing window.
    wr.write_all(b"cd").await.expect("second write");
    wr.write_all(b"ef").await.expect("third write");
    let second = recv_request(&mut rx).await;
    assert_eq!(second.method, "POST");
    assert_eq!(second.body_len, 4, "paced writes must batch into one POST");
    assert!(
        second.at.duration_since(first.at) >= Duration::from_millis(150),
        "second POST must respect the pacing interval"
    );

    wr.shutdown().await.expect("shutdown");
    let mut received = [0u8; 6];
    tokio::time::timeout(Duration::from_secs(5), rd.read_exact(&mut received))
        .await
        .expect("echo in time")
        .expect("read_exact");
    assert_eq!(&received, b"abcdef");
}

/// `shutdown` flushes the tail immediately even when the configured interval
/// is the 60 s maximum.
#[tokio::test]
async fn xhttp_packet_up_shutdown_ignores_long_interval() {
    let (addr, mut rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "packet-up".into(),
        sc_max_each_post_bytes: (1024, 1024),
        sc_min_posts_interval_ms: (60_000, 60_000),
        x_padding_bytes: None,
        ..Default::default()
    });
    let mut stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");
    stream.write_all(b"hi").await.expect("first write");
    let (_get, first) = recv_get_and_post(&mut rx).await;
    assert_eq!(first.body_len, 2);

    // The tail lands inside the 60 s pacing window; shutdown must flush it
    // immediately rather than wait out the interval.
    stream.write_all(b"x").await.expect("paced tail");
    let shutdown_at = std::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(1), stream.shutdown())
        .await
        .expect("shutdown must not wait for the 60 s interval")
        .expect("shutdown");
    let post = recv_request(&mut rx).await;
    assert_eq!(post.method, "POST");
    assert_eq!(post.body_len, 1);
    assert!(shutdown_at.elapsed() < Duration::from_secs(1));
}

/// Minimum allowed post size (`1` byte): every byte becomes its own POST with
/// a strictly increasing seq and arrives intact.
#[tokio::test]
async fn xhttp_packet_up_min_cap_one_byte_posts() {
    const N: usize = 64;
    let (addr, mut rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "packet-up".into(),
        sc_max_each_post_bytes: (1, 1),
        sc_min_posts_interval_ms: (1, 1),
        x_padding_bytes: None,
        ..Default::default()
    });
    let stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");
    let (mut rd, mut wr) = tokio::io::split(stream);
    let payload: Vec<u8> = (0u8..N as u8).collect();
    let send = payload.clone();
    let writer = tokio::spawn(async move {
        wr.write_all(&send).await.expect("write bytes");
        wr.shutdown().await.expect("shutdown");
    });
    let mut received = vec![0u8; N];
    tokio::time::timeout(Duration::from_secs(10), rd.read_exact(&mut received))
        .await
        .expect("echo in time")
        .expect("read_exact");
    writer.await.expect("writer task");
    assert_eq!(received, payload);

    let infos = drain_after_shutdown(&mut rx).await;
    let get = find_get(&infos);
    let sid = session_of(&get.path_and_query, "/x/", "");
    let mut posts = 0usize;
    for info in infos.iter().filter(|info| info.method == "POST") {
        assert_eq!(info.body_len, 1);
        assert_eq!(
            session_of(&info.path_and_query, &format!("/x/{sid}/"), "")
                .parse::<usize>()
                .unwrap(),
            posts
        );
        posts += 1;
    }
    assert_eq!(posts, N);
}

/// A mid-stream POST rejection while earlier responses are still in flight
/// aborts the tunnel promptly (no hang on in-flight response monitors).
#[tokio::test]
async fn xhttp_packet_up_mid_stream_failure_aborts() {
    let (addr, mut rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        post_delay_ms: 200,
        fail_post_index: Some(2),
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "packet-up".into(),
        sc_max_each_post_bytes: (16, 16),
        sc_min_posts_interval_ms: (1, 1),
        x_padding_bytes: None,
        ..Default::default()
    });
    let stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");
    let (mut rd, mut wr) = tokio::io::split(stream);
    let writer = tokio::spawn(async move {
        wr.write_all(&[b'x'; 160]).await?;
        wr.shutdown().await
    });
    let mut buf = [0u8; 1];
    let started = std::time::Instant::now();
    let mut read_error = None;
    while started.elapsed() < Duration::from_secs(3) {
        match tokio::time::timeout(Duration::from_millis(500), rd.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Err(error)) => {
                read_error = Some(error);
                break;
            }
            Ok(Ok(_)) | Err(_) => continue,
        }
    }
    assert!(
        read_error.is_some(),
        "mid-stream 500 must fail the read after earlier echoed bytes"
    );
    let writer_result = tokio::time::timeout(Duration::from_secs(3), writer)
        .await
        .expect("writer task must finish")
        .expect("writer join");
    assert!(
        writer_result.is_err(),
        "write/shutdown must surface the failure too"
    );
    let get = loop {
        let info = recv_request(&mut rx).await;
        if info.method == "GET" {
            break info;
        }
    };
    assert_eq!(get.method, "GET");
}

/// A stream-up POST rejection wakes a writer parked on the h2 send window.
#[tokio::test]
async fn xhttp_stream_up_rejected_post_wakes_parked_writer() {
    let (addr, mut rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        post_status: Some(500),
        hold_rejected_post_body: true,
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "stream-up".into(),
        x_padding_bytes: None,
        ..Default::default()
    });
    let stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");
    let (mut rd, mut wr) = tokio::io::split(stream);
    let writer = tokio::spawn(async move {
        let payload = vec![b'w'; 1024 * 1024];
        wr.write_all(&payload).await
    });
    let mut buf = [0u8; 1];
    let read_result = tokio::time::timeout(Duration::from_secs(3), rd.read(&mut buf))
        .await
        .expect("read must wake on POST rejection");
    assert!(read_result.is_err());

    let write_result = tokio::time::timeout(Duration::from_secs(3), writer)
        .await
        .expect("parked writer must wake on POST rejection")
        .expect("writer join");
    assert!(
        write_result.is_err(),
        "parked writer must observe failure, got {write_result:?}"
    );
    let get = recv_request(&mut rx).await;
    assert_eq!(get.method, "GET");
}

/// Full-duplex concurrent 3 MiB echo through both split modes.
#[tokio::test]
async fn xhttp_split_modes_full_duplex_large_transfer() {
    const PAYLOAD_SIZE: usize = 3 * 1024 * 1024;
    for mode in ["stream-up", "packet-up"] {
        let (addr, _rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
            base_path: "/x".into(),
            ..Default::default()
        })
        .await;
        let tcp = connect_tcp(addr).await;
        let layer = XhttpLayer::new(XhttpConfig {
            path: "/x".into(),
            hosts: vec!["example.com".into()],
            mode: mode.into(),
            sc_max_each_post_bytes: (64 * 1024, 64 * 1024),
            sc_min_posts_interval_ms: (1, 1),
            x_padding_bytes: None,
            ..Default::default()
        });
        let stream = layer
            .connect(Box::new(tcp))
            .await
            .unwrap_or_else(|e| panic!("{mode}: {e}"));
        let (mut rd, mut wr) = tokio::io::split(stream);
        let payload: Vec<u8> = (0u8..=255).cycle().take(PAYLOAD_SIZE).collect();
        let send = payload.clone();
        let writer = tokio::spawn(async move {
            wr.write_all(&send).await.expect("write 3 MiB");
            wr.shutdown().await.expect("shutdown");
        });
        let mut received = vec![0u8; PAYLOAD_SIZE];
        tokio::time::timeout(Duration::from_secs(15), rd.read_exact(&mut received))
            .await
            .unwrap_or_else(|_| panic!("{mode}: echo in time"))
            .expect("read_exact");
        writer.await.expect("writer task");
        assert_eq!(received, payload, "{mode}: echo mismatch");
    }
}

/// The pipelined response monitor cap is exercised and still delivers every
/// chunk in order.
#[tokio::test]
async fn xhttp_packet_up_response_monitor_cap() {
    const MAX_POST: usize = 16;
    const POSTS: usize = 70;

    let (addr, mut rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        post_delay_ms: 150,
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "packet-up".into(),
        sc_max_each_post_bytes: (MAX_POST, MAX_POST),
        sc_min_posts_interval_ms: (1, 1),
        x_padding_bytes: None,
        ..Default::default()
    });
    let stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");
    let (mut rd, mut wr) = tokio::io::split(stream);
    let payload: Vec<u8> = (0u8..=255).cycle().take(POSTS * MAX_POST).collect();
    let send = payload.clone();
    let writer = tokio::spawn(async move {
        wr.write_all(&send).await.expect("write");
        wr.shutdown().await.expect("shutdown");
    });
    let mut received = vec![0u8; POSTS * MAX_POST];
    tokio::time::timeout(Duration::from_secs(10), rd.read_exact(&mut received))
        .await
        .expect("echo in time")
        .expect("read_exact");
    writer.await.expect("writer task");
    assert_eq!(received, payload);

    let infos = drain_after_shutdown(&mut rx).await;
    let get = find_get(&infos);
    let sid = session_of(&get.path_and_query, "/x/", "");
    let mut posts = 0usize;
    for info in infos.iter().filter(|info| info.method == "POST") {
        assert_eq!(info.body_len, MAX_POST);
        assert_eq!(
            session_of(&info.path_and_query, &format!("/x/{sid}/"), "")
                .parse::<usize>()
                .unwrap(),
            posts
        );
        posts += 1;
    }
    assert_eq!(posts, POSTS);
}

/// A single packet-up POST larger than h2's default 65 KiB stream window:
/// SendHalf must honor flow control while the server streams the body in.
#[tokio::test]
async fn xhttp_packet_up_single_post_above_h2_window() {
    const SIZE: usize = 5 * 1024 * 1024;

    let (addr, mut rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        echo: false,
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "packet-up".into(),
        sc_max_each_post_bytes: (SIZE, SIZE),
        sc_min_posts_interval_ms: (1, 1),
        x_padding_bytes: None,
        ..Default::default()
    });
    let stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");
    let payload = vec![b'Q'; SIZE];
    let writer_payload = payload.clone();
    let writer = tokio::spawn(async move {
        let mut s = stream;
        s.write_all(&writer_payload).await?;
        s.shutdown().await
    });
    tokio::time::timeout(Duration::from_secs(10), writer)
        .await
        .expect("large single POST in time")
        .expect("writer join")
        .expect("large single POST must succeed");

    let infos = drain_after_shutdown(&mut rx).await;
    let get = find_get(&infos);
    assert_eq!(get.method, "GET");
    let post = infos
        .iter()
        .find(|info| info.method == "POST")
        .expect("POST info");
    assert_eq!(post.body_len, SIZE);
    assert_eq!(post.status, 200);
}

/// Stream-up's POST stream is counted in the shared h2 stream lease: with
/// `SETTINGS_MAX_CONCURRENT_STREAMS = 2` a GET+POST tunnel fills the
/// connection, so `reuse()` must fail fast via `has_room()` instead of
/// waiting out the 2 s h2 ready timeout.
#[tokio::test]
async fn xhttp_stream_up_counts_post_stream_in_shared_lease() {
    let (addr, _rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        max_concurrent_streams: Some(2),
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "stream-up".into(),
        x_padding_bytes: None,
        ..Default::default()
    });
    let first = layer
        .connect_shared(Box::new(tcp))
        .await
        .expect("first stream-up tunnel opens GET+POST");
    // Let the client h2 connection process the server's SETTINGS frame so
    // `current_max_send_streams()` reflects the advertised limit of 2.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let started = std::time::Instant::now();
    let reused = tokio::time::timeout(Duration::from_millis(800), layer.reuse())
        .await
        .expect("reuse must fail fast when the connection is full");
    assert!(reused.is_none());
    assert!(
        started.elapsed() < Duration::from_millis(800),
        "reuse took {:?}",
        started.elapsed()
    );
    drop(first);
}

/// packet-up: an early non-200 response for a large POST body must abort the
/// upload while it is still parked on h2 flow control (the response monitor
/// must run concurrently with the body write).
#[tokio::test]
async fn xhttp_stream_up_requires_two_stream_slots() {
    let (addr, mut rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        max_concurrent_streams: Some(1),
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "stream-up".into(),
        x_padding_bytes: None,
        ..Default::default()
    });
    let started = std::time::Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(2), layer.connect(Box::new(tcp)))
        .await
        .expect("stream-up with max_concurrent_streams=1 must fail fast");
    assert!(result.is_err(), "stream-up needs two h2 slots");
    assert!(started.elapsed() < Duration::from_secs(2));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(rx.try_recv().is_err(), "no orphan GET may reach the server");
}

#[tokio::test]
async fn xhttp_stream_up_reuse_with_one_slot_keeps_healthy_session() {
    let (addr, mut rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        max_concurrent_streams: Some(3),
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "stream-up".into(),
        x_padding_bytes: None,
        ..Default::default()
    });
    let first = layer
        .connect_shared(Box::new(tcp))
        .await
        .expect("first stream-up opens GET+POST");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut before = 0usize;
    while let Ok(info) = rx.try_recv() {
        if info.method == "GET" {
            before += 1;
        }
    }
    assert_eq!(before, 1);
    let reused = tokio::time::timeout(Duration::from_millis(800), layer.reuse())
        .await
        .expect("reuse must fail fast with one slot left");
    assert!(reused.is_none());
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut after = 0usize;
    while let Ok(info) = rx.try_recv() {
        if info.method == "GET" {
            after += 1;
        }
    }
    assert_eq!(after, 0, "capacity failure must not send an orphan GET");
    drop(first);
    // H2Stream releases its shared lease after a bounded drain task; give it
    // a moment to return the two stream slots.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let second = tokio::time::timeout(Duration::from_secs(2), layer.reuse())
        .await
        .expect("reuse timeout")
        .expect("healthy session must survive a capacity failure");
    drop(second);
}

#[tokio::test]
async fn xhttp_packet_up_max_one_fails_fast() {
    let (addr, mut rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        max_concurrent_streams: Some(1),
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "packet-up".into(),
        x_padding_bytes: None,
        ..Default::default()
    });
    let result = tokio::time::timeout(Duration::from_secs(2), layer.connect(Box::new(tcp)))
        .await
        .expect("packet-up with max_concurrent_streams=1 must fail fast");
    assert!(result.is_err());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        rx.try_recv().is_err(),
        "no GET may be sent without upload headroom"
    );
}

#[tokio::test]
async fn xhttp_packet_up_reserves_upload_headroom() {
    let (addr, mut rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        max_concurrent_streams: Some(2),
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "packet-up".into(),
        sc_max_each_post_bytes: (1024, 1024),
        sc_min_posts_interval_ms: (0, 1),
        x_padding_bytes: None,
        ..Default::default()
    });
    let stream = layer
        .connect_shared(Box::new(tcp))
        .await
        .expect("first packet-up tunnel reserves GET + upload slot");
    let reused = tokio::time::timeout(Duration::from_millis(800), layer.reuse())
        .await
        .expect("second packet-up tunnel must not hang");
    assert!(reused.is_none());
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut gets = 0usize;
    while let Ok(info) = rx.try_recv() {
        if info.method == "GET" {
            gets += 1;
        }
    }
    assert_eq!(gets, 1, "no second GET may consume the upload slot");
    let (mut rd, mut wr) = tokio::io::split(stream);
    wr.write_all(b"hello").await.expect("write packet");
    let mut buf = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(3), rd.read_exact(&mut buf))
        .await
        .expect("echo in time")
        .expect("read echo");
    assert_eq!(&buf, b"hello");
    let _ = wr.shutdown().await;
}

#[tokio::test]
async fn xhttp_packet_up_early_200_then_reset_fails_post() {
    let (addr, mut rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        early_ok_then_reset_packet: true,
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "packet-up".into(),
        sc_max_each_post_bytes: (1024 * 1024, 1024 * 1024),
        sc_min_posts_interval_ms: (0, 1),
        x_padding_bytes: None,
        ..Default::default()
    });
    let stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");
    let (mut rd, mut wr) = tokio::io::split(stream);
    let writer = tokio::spawn(async move {
        let payload = vec![b'p'; 2 * 1024 * 1024];
        wr.write_all(&payload).await?;
        wr.shutdown().await
    });
    let started = std::time::Instant::now();
    let mut buf = [0u8; 1];
    let read_result = tokio::time::timeout(Duration::from_secs(2), rd.read(&mut buf))
        .await
        .expect("early-200 reset must fail promptly");
    assert!(read_result.is_err());
    let write_result = tokio::time::timeout(Duration::from_secs(2), writer)
        .await
        .expect("writer must wake on early-200 reset")
        .expect("writer join");
    assert!(
        write_result.is_err(),
        "write failure after early 200 must fail the POST, got {write_result:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut posts = 0usize;
    while let Ok(info) = rx.try_recv() {
        if info.method == "POST" {
            posts += 1;
        }
    }
    assert_eq!(posts, 1, "failed POST must not be followed by seq+1");
}

/// stream-up: a reset of the upload response stream after 200 headers must
/// surface without keeping `shutdown()` blocked on the session-lifetime body.
#[tokio::test]
async fn xhttp_stream_up_response_reset_surfaces() {
    let (addr, _rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        stream_up_reset_response: true,
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "stream-up".into(),
        x_padding_bytes: None,
        ..Default::default()
    });
    let stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");
    let (mut rd, mut wr) = tokio::io::split(stream);
    wr.write_all(b"hello").await.expect("write body");
    let shutdown = tokio::time::timeout(Duration::from_secs(3), wr.shutdown())
        .await
        .expect("shutdown timeout");
    if shutdown.is_ok() {
        let mut buf = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(2), rd.read(&mut buf))
            .await
            .expect("read must wake on response reset");
        assert!(
            read.is_err(),
            "response reset must fail a subsequent read, got {read:?}"
        );
    }
}

/// stream-up: `shutdown()` completes once the upload half-closes; it must not
/// wait for the server's upload response body, which stays open for the whole
/// session on real Xray/mihomo servers.
#[tokio::test]
async fn xhttp_stream_up_shutdown_does_not_wait_for_upload_response_end() {
    let (addr, _rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        hold_stream_up_upload_response: true,
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "stream-up".into(),
        x_padding_bytes: None,
        ..Default::default()
    });
    let stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");
    let (mut rd, mut wr) = tokio::io::split(stream);
    wr.write_all(b"hello").await.expect("write body");
    let mut echoed = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(2), rd.read_exact(&mut echoed))
        .await
        .expect("downlink active")
        .expect("echo read");
    assert_eq!(&echoed, b"hello");
    let started = std::time::Instant::now();
    let shutdown = tokio::time::timeout(Duration::from_millis(800), wr.shutdown())
        .await
        .expect("shutdown must not wait for the session-lifetime upload response");
    assert!(
        shutdown.is_ok(),
        "half-close should succeed while the upload response stays open: {shutdown:?}"
    );
    assert!(started.elapsed() < Duration::from_millis(800));
}

/// Split modes: a clean downlink EOF ends the session; the upload side must
/// fail instead of accepting writes (packet-up would otherwise POST into a
/// dead server session and see misleading 200 OKs).
#[tokio::test]
async fn xhttp_downlink_eof_fails_upload() {
    for mode in ["packet-up", "stream-up"] {
        let (addr, _rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
            base_path: "/x".into(),
            get_eof_immediately: true,
            ..Default::default()
        })
        .await;
        let tcp = connect_tcp(addr).await;
        let layer = XhttpLayer::new(XhttpConfig {
            path: "/x".into(),
            hosts: vec!["example.com".into()],
            mode: mode.into(),
            x_padding_bytes: None,
            ..Default::default()
        });
        let mut stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");
        let mut buf = [0u8; 8];
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .unwrap_or_else(|_| panic!("{mode}: downlink read timed out"))
            .unwrap_or_else(|e| panic!("{mode}: downlink EOF read failed: {e}"));
        assert_eq!(n, 0, "{mode}: downlink must report a clean EOF");
        let write = tokio::time::timeout(Duration::from_secs(2), stream.write_all(b"after-eof"))
            .await
            .unwrap_or_else(|_| panic!("{mode}: write hung after downlink EOF"));
        assert!(
            write.is_err(),
            "{mode}: write after downlink EOF must fail, got {write:?}"
        );
        let shutdown = tokio::time::timeout(Duration::from_secs(2), stream.shutdown())
            .await
            .unwrap_or_else(|_| panic!("{mode}: shutdown hung after downlink EOF"));
        assert!(
            shutdown.is_err(),
            "{mode}: shutdown after downlink EOF must fail, got {shutdown:?}"
        );
    }
}

/// packet-up: a POST waiting for a stream slot must not abort at the 5s
/// dial/admission budget while a slow prior POST response (still within its
/// own lifetime) holds the slot.
#[tokio::test]
async fn xhttp_packet_up_small_stream_limit_waits_for_slow_response() {
    const MAX_POST: usize = 4;
    let (addr, _rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        max_concurrent_streams: Some(2),
        post_delay_ms: 5_500,
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "packet-up".into(),
        sc_max_each_post_bytes: (MAX_POST, MAX_POST),
        sc_min_posts_interval_ms: (1, 1),
        x_padding_bytes: None,
        ..Default::default()
    });
    let mut stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");
    stream.write_all(b"AB").await.expect("first post data");
    let mut first = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut first))
        .await
        .expect("first echo in time")
        .expect("first echo read");
    assert_eq!(&first, b"AB");
    stream.write_all(b"CD").await.expect("second post data");
    let mut second = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(8), stream.read_exact(&mut second))
        .await
        .expect("second POST must wait for the slow first response, not time out at 5s")
        .expect("second echo read");
    assert_eq!(&second, b"CD");
    drop(stream);
}

/// packet-up: an early non-200 response for a large POST body must abort the
/// upload while it is still parked on h2 flow control (the response monitor
/// must run concurrently with the body write).
#[tokio::test]
async fn xhttp_packet_up_early_rejection_aborts_parked_body_write() {
    let (addr, _rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        post_status: Some(500),
        hold_rejected_post_body: true,
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "packet-up".into(),
        sc_max_each_post_bytes: (1024 * 1024, 1024 * 1024),
        sc_min_posts_interval_ms: (1, 1),
        x_padding_bytes: None,
        ..Default::default()
    });
    let stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");
    let (mut rd, mut wr) = tokio::io::split(stream);
    let writer = tokio::spawn(async move {
        let payload = vec![b'p'; 1024 * 1024];
        wr.write_all(&payload).await?;
        wr.shutdown().await
    });
    let mut buf = [0u8; 1];
    let read_result = tokio::time::timeout(Duration::from_secs(3), rd.read(&mut buf))
        .await
        .expect("read must wake on early rejection");
    assert!(read_result.is_err());
    let write_result = tokio::time::timeout(Duration::from_secs(3), writer)
        .await
        .expect("parked packet-up writer must wake on early rejection")
        .expect("writer join");
    assert!(
        write_result.is_err(),
        "early 500 must abort the body write, got {write_result:?}"
    );
}

/// stream-up: a rejection status sent only after the request body reaches
/// EOF must surface from `shutdown()` (and fail the read side).
#[tokio::test]
async fn xhttp_stream_up_post_eof_rejection_surfaces_on_shutdown() {
    let (addr, _rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        stream_up_post_status_after_eof: Some(500),
        ..Default::default()
    })
    .await;
    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "stream-up".into(),
        x_padding_bytes: None,
        ..Default::default()
    });
    let stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");
    let (mut rd, mut wr) = tokio::io::split(stream);
    wr.write_all(b"hello").await.expect("write body");
    let shutdown = tokio::time::timeout(Duration::from_secs(3), wr.shutdown())
        .await
        .expect("shutdown must not hang waiting for EOF status");
    let error = shutdown.expect_err("post-EOF 500 must fail shutdown");
    assert!(
        error.to_string().contains("500"),
        "unexpected shutdown error: {error}"
    );
    let mut buf = [0u8; 1];
    let read_result = tokio::time::timeout(Duration::from_secs(2), rd.read(&mut buf))
        .await
        .expect("read must observe the rejection");
    assert!(read_result.is_err());
}

/// Split modes: `AsyncRead` after a clean downlink `Ok(0)` EOF must remain
/// idempotent (`Ok(0)` on repeated `read` / `read_to_end`), while upload
/// writes and `shutdown` still fail on the ended session.
#[tokio::test]
async fn xhttp_downlink_eof_read_is_idempotent() {
    for mode in ["packet-up", "stream-up"] {
        let (addr, _rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
            base_path: "/x".into(),
            get_eof_immediately: true,
            ..Default::default()
        })
        .await;
        let tcp = connect_tcp(addr).await;
        let layer = XhttpLayer::new(XhttpConfig {
            path: "/x".into(),
            hosts: vec!["example.com".into()],
            mode: mode.into(),
            x_padding_bytes: None,
            ..Default::default()
        });
        let mut stream = layer.connect(Box::new(tcp)).await.expect("xhttp connect");
        let mut buf = [0u8; 8];
        let first = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .expect("first read timeout")
            .unwrap_or_else(|e| panic!("{mode}: first EOF read failed: {e}"));
        assert_eq!(first, 0);

        let second = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .expect("second read timeout")
            .unwrap_or_else(|e| panic!("{mode}: second EOF read must stay Ok(0), got: {e}"));
        assert_eq!(second, 0);

        let mut tail = Vec::new();
        let drained = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut tail))
            .await
            .expect("read_to_end timeout")
            .unwrap_or_else(|e| panic!("{mode}: read_to_end after EOF failed: {e}"));
        assert_eq!(drained, 0);
        assert!(
            stream.write_all(b"late").await.is_err(),
            "{mode}: upload write after unexpected downlink EOF must still fail"
        );
    }
}

/// Split modes: once the caller initiates upload half-close (`shutdown`), an
/// expected downlink `Ok(0)` arriving before delayed POST `200 OK` headers
/// must not poison `shutdown()` with `BrokenPipe("xhttp: downlink ended")`.
#[tokio::test]
async fn xhttp_split_modes_half_close_not_poisoned_by_downlink_eof() {
    // 1. packet-up: server echoes payload and ends GET once it sees `"done"`,
    // while the POST `200 OK` response is delayed by 150 ms.
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let _ = tcp.set_nodelay(true);
            let mut conn = h2::server::handshake(tcp).await.expect("h2 handshake");
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<bytes::Bytes>();
            let mut tx_opt = Some(tx);
            while let Some(Ok((req, mut respond))) = conn.accept().await {
                if req.method() == http::Method::GET {
                    let mut rx_taken =
                        std::mem::replace(&mut rx, tokio::sync::mpsc::unbounded_channel().1);
                    tokio::spawn(async move {
                        let resp = http::Response::builder().status(200).body(()).unwrap();
                        let mut send = respond.send_response(resp, false).unwrap();
                        while let Some(chunk) = rx_taken.recv().await {
                            let _ = send.send_data(chunk, false);
                        }
                        let _ = send.send_data(bytes::Bytes::new(), true);
                    });
                } else {
                    let tx = tx_opt.take();
                    tokio::spawn(async move {
                        let mut body = req.into_body();
                        let mut data = Vec::new();
                        while let Some(Ok(chunk)) = body.data().await {
                            let _ = body.flow_control().release_capacity(chunk.len());
                            data.extend_from_slice(&chunk);
                        }
                        if let Some(tx) = tx {
                            let _ = tx.send(bytes::Bytes::from(data));
                            drop(tx); // Close GET downlink immediately before POST 200 OK!
                        }
                        tokio::time::sleep(Duration::from_millis(150)).await;
                        let resp = http::Response::builder().status(200).body(()).unwrap();
                        let _ = respond.send_response(resp, true);
                    });
                }
            }
        });

        let tcp = connect_tcp(addr).await;
        let layer = XhttpLayer::new(XhttpConfig {
            path: "/x".into(),
            hosts: vec!["example.com".into()],
            mode: "packet-up".into(),
            sc_max_each_post_bytes: (1024, 1024),
            sc_min_posts_interval_ms: (1, 1),
            x_padding_bytes: None,
            ..Default::default()
        });
        let stream = layer.connect(Box::new(tcp)).await.expect("connect");
        let (mut rd, mut wr) = tokio::io::split(stream);
        wr.write_all(b"ping").await.expect("write");
        let (shut_res, read_res) = tokio::join!(wr.shutdown(), async {
            let mut out = Vec::new();
            rd.read_to_end(&mut out).await.map(|_| out)
        });
        shut_res.expect("packet-up shutdown must succeed when GET ends before delayed POST 200");
        assert_eq!(read_res.expect("packet-up read_to_end"), b"ping");
        server.abort();
    }

    // 2. stream-up: server reads POST body to EOF, closes GET with END_STREAM
    // immediately, and delays POST 200 OK headers by 150 ms.
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let _ = tcp.set_nodelay(true);
            let mut conn = h2::server::handshake(tcp).await.expect("h2 handshake");
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<bytes::Bytes>();
            let mut tx_opt = Some(tx);
            while let Some(Ok((req, mut respond))) = conn.accept().await {
                if req.method() == http::Method::GET {
                    let mut rx_taken =
                        std::mem::replace(&mut rx, tokio::sync::mpsc::unbounded_channel().1);
                    tokio::spawn(async move {
                        let resp = http::Response::builder().status(200).body(()).unwrap();
                        let mut send = respond.send_response(resp, false).unwrap();
                        while let Some(chunk) = rx_taken.recv().await {
                            let _ = send.send_data(chunk, false);
                        }
                        let _ = send.send_data(bytes::Bytes::new(), true);
                    });
                } else {
                    let tx = tx_opt.take();
                    tokio::spawn(async move {
                        let mut body = req.into_body();
                        while let Some(Ok(chunk)) = body.data().await {
                            let _ = body.flow_control().release_capacity(chunk.len());
                            if let Some(tx) = &tx {
                                let _ = tx.send(chunk);
                            }
                        }
                        drop(tx); // Close GET downlink before sending POST 200 OK headers!
                        tokio::time::sleep(Duration::from_millis(150)).await;
                        let resp = http::Response::builder().status(200).body(()).unwrap();
                        let _ = respond.send_response(resp, true);
                    });
                }
            }
        });

        let tcp = connect_tcp(addr).await;
        let layer = XhttpLayer::new(XhttpConfig {
            path: "/x".into(),
            hosts: vec!["example.com".into()],
            mode: "stream-up".into(),
            x_padding_bytes: None,
            ..Default::default()
        });
        let stream = layer.connect(Box::new(tcp)).await.expect("connect");
        let (mut rd, mut wr) = tokio::io::split(stream);
        wr.write_all(b"pong").await.expect("write");
        let (shut_res, read_res) = tokio::join!(wr.shutdown(), async {
            let mut out = Vec::new();
            rd.read_to_end(&mut out).await.map(|_| out)
        });
        shut_res.expect("stream-up shutdown must succeed when GET ends before delayed POST 200");
        assert_eq!(read_res.expect("stream-up read_to_end"), b"pong");
        server.abort();
    }
}

/// packet-up has no upload-EOF wire frame, so an echo server keeps GET open
/// after local `shutdown()`. Once all POSTs are acknowledged and the downlink
/// goes silent for 1 s (`DownlinkOnly`), the client must return clean `Ok(0)`,
/// reset the GET stream immediately, and free its shared-connection slot.
#[tokio::test]
async fn xhttp_packet_up_half_close_reaps_idle_downlink_and_releases_lease() {
    const PAYLOAD_SIZE: usize = 300_000;

    let (addr, _rx, _accepted, _server) = spawn_xhttp_server(XhttpServerConfig {
        base_path: "/x".into(),
        max_concurrent_streams: Some(2),
        post_delay_ms: 150,
        ..Default::default()
    })
    .await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "packet-up".into(),
        sc_max_each_post_bytes: (64 * 1024, 64 * 1024),
        sc_min_posts_interval_ms: (1, 1),
        x_padding_bytes: None,
        ..Default::default()
    });
    let tcp = connect_tcp(addr).await;
    let mut first = layer
        .connect_shared(Box::new(tcp))
        .await
        .expect("connect_shared");

    let payload: Vec<u8> = (0u8..=250).cycle().take(PAYLOAD_SIZE).collect();
    first.write_all(&payload).await.expect("write 300 KiB");

    // Drive `poll_read` and `poll_shutdown` on a single task where `poll_read`
    // drains the echo and parks *before* the 150 ms delayed POST 200 OK lets
    // `poll_shutdown` finish, proving `poll_shutdown -> Ready` wakes the parked
    // reader to arm the 1 s downlink inactivity timer.
    let half_close_started = std::time::Instant::now();
    let echoed = tokio::time::timeout(Duration::from_secs(5), async {
        use std::pin::Pin;
        use std::task::Poll;
        use tokio::io::ReadBuf;

        let mut shut_done = false;
        let mut read_done = false;
        let mut out = Vec::with_capacity(PAYLOAD_SIZE);
        let mut scratch = [0u8; 16 * 1024];
        std::future::poll_fn(|cx| {
            let mut read_parked = false;
            while !read_done && !read_parked {
                let mut rb = ReadBuf::new(&mut scratch);
                match Pin::new(&mut *first).poll_read(cx, &mut rb) {
                    Poll::Ready(Ok(())) => {
                        let filled = rb.filled();
                        if filled.is_empty() {
                            read_done = true;
                        } else {
                            out.extend_from_slice(filled);
                        }
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => read_parked = true,
                }
            }
            if !shut_done {
                match Pin::new(&mut *first).poll_shutdown(cx) {
                    Poll::Ready(Ok(())) => shut_done = true,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => {}
                }
            }
            if shut_done && read_done {
                Poll::Ready(Ok(std::mem::take(&mut out)))
            } else {
                Poll::Pending
            }
        })
        .await
    })
    .await
    .expect("packet-up half-close must not hang past 5s")
    .expect("single-task half-close read");

    let elapsed = half_close_started.elapsed();
    assert_eq!(echoed, payload);
    assert!(
        elapsed >= Duration::from_millis(900) && elapsed < Duration::from_secs(4),
        "expected ~1s post-shutdown downlink idle close (+150ms POST ack), got {elapsed:?}"
    );

    let mut extra = [0u8; 8];
    assert_eq!(
        first.read(&mut extra).await.expect("post-EOF read"),
        0,
        "subsequent reads after idle EOF must stay Ok(0)"
    );
    drop(first);

    // With `max_concurrent_streams = 2`, `this.down.cancel()` already released
    // the GET stream lease immediately (no 1 s detached drain), so reuse must
    // succeed right away.
    let mut second = tokio::time::timeout(Duration::from_secs(1), layer.reuse())
        .await
        .expect("reuse timeout")
        .expect("shared h2 session must remain healthy and immediately reusable");
    second.write_all(b"ok").await.expect("second write");
    second.shutdown().await.expect("second shutdown");
    let mut pong = [0u8; 2];
    second.read_exact(&mut pong).await.expect("second echo");
    assert_eq!(&pong, b"ok");
}

/// Active downlink traffic after local `shutdown()` must reset the 1 s
/// `packet-up` downlink inactivity timer on every chunk so multi-second
/// responses after half-close are never truncated.
#[tokio::test]
async fn xhttp_packet_up_half_close_preserves_active_streaming_downlink() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let _ = tcp.set_nodelay(true);
        let mut conn = h2::server::handshake(tcp).await.expect("h2 handshake");
        let (post_seen_tx, post_seen_rx) = tokio::sync::oneshot::channel::<()>();
        let mut post_seen_tx = Some(post_seen_tx);
        let mut post_seen_rx = Some(post_seen_rx);
        while let Some(Ok((req, mut respond))) = conn.accept().await {
            if req.method() == http::Method::GET {
                let rx = post_seen_rx.take().expect("one GET");
                tokio::spawn(async move {
                    let resp = http::Response::builder().status(200).body(()).unwrap();
                    let mut send = respond.send_response(resp, false).unwrap();
                    let _ = rx.await;
                    for idx in 0u8..6 {
                        tokio::time::sleep(Duration::from_millis(350)).await;
                        if send
                            .send_data(bytes::Bytes::from(vec![b'A' + idx; 1024]), false)
                            .is_err()
                        {
                            return;
                        }
                    }
                    let _ = send.send_data(bytes::Bytes::new(), true);
                });
            } else {
                let tx = post_seen_tx.take();
                tokio::spawn(async move {
                    let mut body = req.into_body();
                    while let Some(Ok(chunk)) = body.data().await {
                        let _ = body.flow_control().release_capacity(chunk.len());
                    }
                    let resp = http::Response::builder().status(200).body(()).unwrap();
                    let _ = respond.send_response(resp, true);
                    if let Some(tx) = tx {
                        let _ = tx.send(());
                    }
                });
            }
        }
    });

    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "packet-up".into(),
        sc_max_each_post_bytes: (1024, 1024),
        sc_min_posts_interval_ms: (1, 1),
        x_padding_bytes: None,
        ..Default::default()
    });
    let stream = layer.connect(Box::new(tcp)).await.expect("connect");
    let (mut rd, mut wr) = tokio::io::split(stream);
    wr.write_all(b"GET /stream").await.expect("write request");
    wr.shutdown().await.expect("shutdown upload");

    // 6 chunks * 350 ms = 2.1 s total (> 1 s timeout), with each inter-chunk
    // pause < 1 s: every chunk must arrive without premature EOF.
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(6), rd.read_to_end(&mut received))
        .await
        .expect("streaming download timed out")
        .expect("read_to_end");
    assert_eq!(received.len(), 6 * 1024);
    for idx in 0u8..6 {
        assert!(
            received[usize::from(idx) * 1024..(usize::from(idx) + 1) * 1024]
                .iter()
                .all(|&b| b == b'A' + idx)
        );
    }
    server.abort();
}

#[tokio::test]
async fn xhttp_packet_up_split_drop_write_half_reaps_idle_downlink_cleanly() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let mut h2 = h2::server::handshake(socket).await.expect("h2 handshake");
        let (post_tx, post_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
        let mut post_tx = Some(post_tx);
        let mut post_rx = Some(post_rx);
        while let Some(Ok((req, mut respond))) = h2.accept().await {
            if req.method() == http::Method::GET {
                let rx = post_rx.take().expect("one GET");
                tokio::spawn(async move {
                    let resp = http::Response::builder().status(200).body(()).unwrap();
                    let mut send = respond.send_response(resp, false).unwrap();
                    if let Ok(payload) = rx.await {
                        let _ = send.send_data(bytes::Bytes::from(payload), false);
                    }
                    // Intentionally keep `send` open without END_STREAM so only
                    // the 1 s packet-up downlink-only reaper closes the reader.
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    drop(send);
                });
            } else {
                let tx = post_tx.take();
                tokio::spawn(async move {
                    let mut body = req.into_body();
                    let mut got = Vec::new();
                    while let Some(Ok(chunk)) = body.data().await {
                        let _ = body.flow_control().release_capacity(chunk.len());
                        got.extend_from_slice(&chunk);
                    }
                    let resp = http::Response::builder().status(200).body(()).unwrap();
                    let _ = respond.send_response(resp, true);
                    if let Some(tx) = tx {
                        let _ = tx.send(got);
                    }
                });
            }
        }
    });

    let tcp = connect_tcp(addr).await;
    let layer = XhttpLayer::new(XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        mode: "packet-up".into(),
        sc_max_each_post_bytes: (4096, 4096),
        sc_min_posts_interval_ms: (1, 1),
        x_padding_bytes: None,
        ..Default::default()
    });
    let stream = layer.connect(Box::new(tcp)).await.expect("connect");
    assert!(meow_transport::can_split_stream(&*stream));
    assert!(meow_transport::supports_write_bytes(&*stream));
    let (mut rd, mut wr) = meow_transport::try_split_stream(stream)
        .ok()
        .expect("split");
    assert!(wr.supports_write_bytes());

    let mut payload = Some(bytes::BytesMut::from(&b"hello-split-drop"[..]));
    std::future::poll_fn(|cx| std::pin::Pin::new(&mut *wr).poll_write_bytes(cx, &mut payload))
        .await
        .expect("poll_write_bytes");
    assert!(payload.is_none());

    // Half-close by dropping `wr` directly without calling `shutdown().await`.
    drop(wr);

    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(4), rd.read_to_end(&mut received))
        .await
        .expect("idle downlink must be reaped after write-half drop")
        .expect("clean EOF without BrokenPipe");
    assert_eq!(received, b"hello-split-drop");
    server.abort();
}
