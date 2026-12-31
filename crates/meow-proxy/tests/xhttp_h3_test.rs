#![cfg(feature = "xhttp-h3")]
//! Loopback HTTP/3 XHTTP transport tests against `support/xhttp_h3_server`.

#[path = "support/xhttp_h3_server.rs"]
mod xhttp_h3_server;

use std::sync::Arc;
use std::time::Duration;

use meow_proxy::xhttp_h3::{XhttpH3Config, XhttpH3Layer};
use meow_transport::xhttp::XhttpConfig;
use meow_transport::{Stream, TransportError};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use xhttp_h3_server::{XhttpH3Server, XhttpH3ServerConfig};

struct Server {
    server: XhttpH3Server,
}

impl Server {
    async fn start(config: XhttpH3ServerConfig) -> Self {
        Self {
            server: XhttpH3Server::start(config).await,
        }
    }
}

fn layer(server: &XhttpH3Server, mode: &str) -> XhttpH3Layer {
    layer_with(server, mode, |_| {})
}

fn layer_with(
    server: &XhttpH3Server,
    mode: &str,
    tweak: impl FnOnce(&mut XhttpConfig),
) -> XhttpH3Layer {
    let mut xhttp = XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        scheme: "https".into(),
        mode: mode.into(),
        x_padding_bytes: Some((16, 16)),
        sc_max_each_post_bytes: (16 * 1024, 16 * 1024),
        sc_min_posts_interval_ms: (1, 1),
        ..Default::default()
    };
    tweak(&mut xhttp);
    XhttpH3Layer::new(XhttpH3Config {
        xhttp,
        host: "127.0.0.1".into(),
        port: server.addr().port(),
        server_name: "localhost".into(),
        skip_cert_verify: true,
        additional_roots: Vec::new(),
        dialer: None,
    })
    .expect("H3 layer")
}

async fn connect(layer: &XhttpH3Layer) -> Box<dyn Stream> {
    tokio::time::timeout(Duration::from_secs(5), layer.connect(false))
        .await
        .expect("H3 connect timeout")
        .expect("H3 connect")
}

async fn connect_shared(layer: &XhttpH3Layer) -> Box<dyn Stream> {
    tokio::time::timeout(Duration::from_secs(5), layer.connect_shared())
        .await
        .expect("H3 connect_shared timeout")
        .expect("H3 connect_shared")
}

async fn echo_stream(stream: Box<dyn Stream>, payload: &[u8]) -> Vec<u8> {
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let send = payload.to_vec();
    let write_task = tokio::spawn(async move {
        write_half.write_all(&send).await.expect("write");
        write_half.shutdown().await.expect("shutdown");
    });
    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), read_half.read_exact(&mut echoed))
        .await
        .expect("read timeout")
        .expect("read exact");
    write_task.await.expect("write task");
    let _ = stream;
    echoed
}

#[tokio::test]
async fn xhttp_h3_stream_one_round_trip_and_wire() {
    let server = Server::start(XhttpH3ServerConfig::stream_one()).await;
    let layer = layer_with(&server.server, "stream-one", |config| {
        config.extra_headers.push(("X-Test".into(), "v".into()));
    });
    let stream = connect(&layer).await;
    let payload: Vec<u8> = (0u8..=255).cycle().take(512 * 1024).collect();
    let echoed = echo_stream(stream, &payload).await;
    assert_eq!(echoed, payload);

    let requests = server.server.requests();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.header(":method"), Some("POST"));
    assert_eq!(request.header(":scheme"), Some("https"));
    assert_eq!(request.header(":authority"), Some("example.com"));
    assert_eq!(request.header(":path"), Some("/x/"));
    assert_eq!(request.header("content-type"), Some("application/grpc"));
    assert_eq!(request.header("x-test"), Some("v"));
    assert_eq!(
        request.header("referer"),
        Some(format!("https://example.com/x/?x_padding={}", "X".repeat(16)).as_str())
    );
}

#[tokio::test]
async fn xhttp_h3_stream_one_deferred_response_does_not_block_connect() {
    let server = Server::start(XhttpH3ServerConfig {
        defer_stream_one_response: true,
        ..XhttpH3ServerConfig::stream_one()
    })
    .await;
    let layer = layer(&server.server, "stream-one");
    let stream = connect(&layer).await;
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    write_half.write_all(b"hello").await.expect("write");
    let mut echoed = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(5), read_half.read_exact(&mut echoed))
        .await
        .expect("deferred response timeout")
        .expect("deferred response read");
    assert_eq!(&echoed, b"hello");
    write_half.shutdown().await.expect("shutdown");
    let mut tail = Vec::new();
    read_half.read_to_end(&mut tail).await.expect("eof");
    assert!(tail.is_empty());
}

#[tokio::test]
async fn xhttp_h3_stream_up_round_trip_and_wire() {
    let server = Server::start(XhttpH3ServerConfig::stream_up()).await;
    let layer = layer_with(&server.server, "stream-up", |config| {
        config.path = "/x?ed=1".into();
    });
    let stream = connect(&layer).await;
    let payload: Vec<u8> = (0u8..=255).cycle().take(512 * 1024).collect();
    let echoed = echo_stream(stream, &payload).await;
    assert_eq!(echoed, payload);

    let requests = server.server.requests();
    let get = requests
        .iter()
        .find(|request| request.header(":method") == Some("GET"))
        .expect("GET downlink");
    let post = requests
        .iter()
        .find(|request| request.header(":method") == Some("POST"))
        .expect("POST uplink");
    let get_path = get.header(":path").expect(":path");
    let post_path = post.header(":path").expect(":path");
    let path = get_path.split('?').next().unwrap();
    let session = path.strip_prefix("/x/").expect("session path");
    assert_eq!(session.len(), 36);
    assert_eq!(
        post_path.split('?').next().unwrap(),
        format!("/x/{session}")
    );
    assert_eq!(get_path.split('?').nth(1), Some("ed=1"));
    assert_eq!(post_path.split('?').nth(1), Some("ed=1"));
    assert_eq!(get.header("content-type"), None);
    assert_eq!(post.header("content-type"), Some("application/grpc"));
    for request in [get, post] {
        assert!(request
            .header("referer")
            .is_some_and(|value| value.starts_with("https://example.com/x/?x_padding=")));
    }
    assert_eq!(server.server.connections(), 1, "one QUIC connection");
}

#[tokio::test]
async fn xhttp_h3_stream_up_post_rejection_propagates() {
    let server = Server::start(XhttpH3ServerConfig {
        post_status: 403,
        ..XhttpH3ServerConfig::stream_up()
    })
    .await;
    let layer = layer(&server.server, "stream-up");
    let stream = connect(&layer).await;
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let _ = write_half.write_all(b"payload").await;
    let mut buf = [0u8; 8];
    let result = tokio::time::timeout(Duration::from_secs(5), read_half.read(&mut buf))
        .await
        .expect("rejection timeout");
    assert!(result.is_err(), "stream-up rejection must surface on read");
}

#[tokio::test]
async fn xhttp_h3_stream_up_post_eof_rejection_surfaces_on_shutdown() {
    let server = Server::start(XhttpH3ServerConfig {
        stream_up_status_after_eof: Some(403),
        ..XhttpH3ServerConfig::stream_up()
    })
    .await;
    let layer = layer(&server.server, "stream-up");
    let stream = connect(&layer).await;
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    write_half.write_all(b"payload").await.expect("write");
    let err = tokio::time::timeout(Duration::from_secs(5), write_half.shutdown())
        .await
        .expect("shutdown timeout")
        .expect_err("post-EOF rejection must surface on shutdown");
    assert!(
        err.to_string().contains("403"),
        "expected 403 error, got: {err}"
    );
    let mut buf = [0u8; 8];
    let read_result = tokio::time::timeout(Duration::from_secs(5), read_half.read(&mut buf))
        .await
        .expect("read timeout");
    assert!(read_result.is_err());
}

#[tokio::test]
async fn xhttp_h3_packet_up_round_trip_and_wire() {
    const SIZE: usize = 100 * 1024;
    let server = Server::start(XhttpH3ServerConfig::packet_up()).await;
    let layer = layer(&server.server, "packet-up");
    let stream = connect(&layer).await;
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let payload: Vec<u8> = (0u8..=255).cycle().take(SIZE).collect();
    write_half.write_all(&payload).await.expect("write");
    write_half.shutdown().await.expect("shutdown");
    let mut echoed = vec![0u8; SIZE];
    tokio::time::timeout(Duration::from_secs(10), read_half.read_exact(&mut echoed))
        .await
        .expect("read timeout")
        .expect("read exact");
    assert_eq!(echoed, payload);

    let requests = server.server.requests();
    let get = requests
        .iter()
        .find(|request| request.header(":method") == Some("GET"))
        .expect("GET downlink");
    let session = get
        .header(":path")
        .expect(":path")
        .strip_prefix("/x/")
        .expect("session in GET path");
    assert_eq!(session.len(), 36);
    let posts: Vec<_> = requests
        .iter()
        .filter(|request| request.header(":method") == Some("POST"))
        .collect();
    assert!(
        posts.len() >= 5,
        "expected multiple POSTs, got {}",
        posts.len()
    );
    let mut seqs = std::collections::BTreeSet::new();
    for post in &posts {
        let path = post.header(":path").expect(":path");
        let seq = path
            .strip_prefix(&format!("/x/{session}/"))
            .expect("seq path")
            .parse::<u64>()
            .expect("numeric seq");
        seqs.insert(seq);
        assert_eq!(post.header("content-type"), None);
        let length: usize = post
            .header("content-length")
            .expect("content-length")
            .parse()
            .expect("numeric content-length");
        assert!(length > 0 && length <= 16 * 1024);
    }
    assert_eq!(seqs.len(), posts.len(), "unique sequence numbers");
    assert_eq!(server.server.connections(), 1);
}

#[tokio::test]
async fn xhttp_h3_packet_up_post_rejection_propagates() {
    let server = Server::start(XhttpH3ServerConfig {
        post_status: 500,
        ..XhttpH3ServerConfig::packet_up()
    })
    .await;
    let layer = layer(&server.server, "packet-up");
    let stream = connect(&layer).await;
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let _ = write_half.write_all(b"payload").await;
    let mut buf = [0u8; 8];
    let result = tokio::time::timeout(Duration::from_secs(5), read_half.read(&mut buf))
        .await
        .expect("rejection timeout");
    assert!(
        result.is_err(),
        "packet POST rejection must surface on read"
    );
    let shutdown = tokio::time::timeout(Duration::from_secs(5), write_half.shutdown())
        .await
        .expect("shutdown timeout");
    assert!(shutdown.is_err(), "shutdown must report the rejection");
}

#[tokio::test]
async fn xhttp_h3_packet_up_get_rejection_propagates() {
    let server = Server::start(XhttpH3ServerConfig {
        get_status: 403,
        ..XhttpH3ServerConfig::packet_up()
    })
    .await;
    let layer = layer(&server.server, "packet-up");
    let stream = connect(&layer).await;
    let (mut read_half, _write_half) = tokio::io::split(stream);
    let mut buf = [0u8; 8];
    let result = tokio::time::timeout(Duration::from_secs(5), read_half.read(&mut buf))
        .await
        .expect("GET rejection timeout");
    assert!(result.is_err(), "GET rejection must surface on read");
}

#[tokio::test]
async fn xhttp_h3_shared_connection_and_reset() {
    let server = Server::start(XhttpH3ServerConfig::stream_one()).await;
    let layer = layer(&server.server, "stream-one");
    let first = connect_shared(&layer).await;
    assert_eq!(echo_stream(first, b"first").await, b"first");
    let second = connect_shared(&layer).await;
    assert_eq!(echo_stream(second, b"second").await, b"second");
    assert_eq!(
        server.server.connections(),
        1,
        "connect_shared must reuse the QUIC connection"
    );

    layer.reset();
    let fresh = connect_shared(&layer).await;
    assert_eq!(echo_stream(fresh, b"fresh").await, b"fresh");
    assert_eq!(
        server.server.connections(),
        2,
        "reset must force a fresh QUIC connection"
    );
}

#[tokio::test]
async fn xhttp_h3_invalid_extra_headers_rejected() {
    let server = Server::start(XhttpH3ServerConfig::stream_one()).await;
    let layer = layer_with(&server.server, "stream-one", |config| {
        config
            .extra_headers
            .push(("Connection".into(), "close".into()));
    });
    let Err(error) = layer.connect(false).await else {
        panic!("connection header must be rejected");
    };
    assert!(
        matches!(error, TransportError::Config(ref message) if message.contains("managed")),
        "unexpected error: {error}"
    );
}

#[tokio::test]
async fn xhttp_h3_stream_one_rejection_propagates() {
    let server = Server::start(XhttpH3ServerConfig {
        post_status: 403,
        ..XhttpH3ServerConfig::stream_one()
    })
    .await;
    let layer = layer(&server.server, "stream-one");
    let stream = connect(&layer).await;
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let _ = write_half.write_all(b"payload").await;
    let mut buf = [0u8; 8];
    let result = tokio::time::timeout(Duration::from_secs(5), read_half.read(&mut buf))
        .await
        .expect("rejection timeout");
    assert!(result.is_err(), "stream-one rejection must surface on read");
}

#[tokio::test]
async fn xhttp_h3_headers_respect_no_grpc_and_custom_referer() {
    let server = Server::start(XhttpH3ServerConfig::stream_one()).await;
    let layer = layer_with(&server.server, "stream-one", |config| {
        config.no_grpc_header = true;
        config.x_padding_bytes = None;
        config.extra_headers = vec![
            ("Content-Type".into(), "text/plain".into()),
            ("Referer".into(), "https://custom.example/keep".into()),
            ("X-Test".into(), "v".into()),
        ];
    });
    let stream = connect(&layer).await;
    assert_eq!(echo_stream(stream, b"ping").await, b"ping");
    let requests = server.server.requests();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.header("content-type"), Some("text/plain"));
    assert_eq!(
        request.header("referer"),
        Some("https://custom.example/keep")
    );
    assert_eq!(request.header("x-test"), Some("v"));
}

#[tokio::test]
async fn xhttp_h3_packet_up_large_concurrent_flow_control() {
    const SIZE: usize = 512 * 1024;
    let server = Server::start(XhttpH3ServerConfig::packet_up()).await;
    let layer = layer(&server.server, "packet-up");
    let stream = connect(&layer).await;
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let payload: Vec<u8> = (0u8..=255).cycle().take(SIZE).collect();
    let read_task = tokio::spawn(async move {
        let mut echoed = vec![0u8; SIZE];
        read_half.read_exact(&mut echoed).await.expect("read exact");
        echoed
    });
    write_half.write_all(&payload).await.expect("write");
    write_half.shutdown().await.expect("shutdown");
    let echoed = tokio::time::timeout(Duration::from_secs(15), read_task)
        .await
        .expect("read timeout")
        .expect("read task");
    assert_eq!(echoed, payload);
    let posts = server
        .server
        .requests()
        .iter()
        .filter(|request| request.header(":method") == Some("POST"))
        .count();
    assert!(posts >= 30, "expected >=30 POSTs, got {posts}");
}

#[tokio::test]
async fn xhttp_h3_connect_shared_single_flight() {
    let server = Server::start(XhttpH3ServerConfig::stream_one()).await;
    let layer = Arc::new(layer(&server.server, "stream-one"));
    let mut tasks = Vec::new();
    for index in 0..4u8 {
        let layer = Arc::clone(&layer);
        tasks.push(tokio::spawn(async move {
            let stream = connect_shared(&layer).await;
            let payload = [index; 64];
            let echoed = echo_stream(stream, &payload).await;
            assert_eq!(echoed, payload);
        }));
    }
    for task in tasks {
        task.await.expect("task");
    }
    assert_eq!(
        server.server.connections(),
        1,
        "concurrent connect_shared callers must share one QUIC connection"
    );
}

fn verified_config(server: &XhttpH3Server) -> XhttpH3Config {
    let xhttp = XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        scheme: "https".into(),
        mode: "stream-one".into(),
        ..Default::default()
    };
    XhttpH3Config {
        xhttp,
        host: "127.0.0.1".into(),
        port: server.addr().port(),
        server_name: "localhost".into(),
        skip_cert_verify: false,
        additional_roots: vec![server.cert_der().to_vec()],
        dialer: None,
    }
}

fn ech_fixture() -> (boring::ssl::SslEchKeys, meow_transport::tls::EchOpts) {
    ech_fixture_for(c"public.example")
}

fn ech_fixture_for(
    public_name: &std::ffi::CStr,
) -> (boring::ssl::SslEchKeys, meow_transport::tls::EchOpts) {
    use foreign_types::ForeignType;
    let key = boring::hpke::HpkeKey::dhkem_p256_sha256(&rand::random::<[u8; 32]>()).unwrap();
    let mut ptr = std::ptr::null_mut();
    let mut len = 0;
    // SAFETY: BoringSSL allocates a single ECHConfig for this ephemeral
    // test key. Copy it before freeing the buffer with the same library.
    let config = unsafe {
        assert_eq!(
            boring_sys::SSL_marshal_ech_config(
                &mut ptr,
                &mut len,
                1,
                key.as_ptr(),
                public_name.as_ptr(),
                32,
            ),
            1
        );
        let config = std::slice::from_raw_parts(ptr, len).to_vec();
        boring_sys::OPENSSL_free(ptr.cast());
        config
    };
    let mut keys = boring::ssl::SslEchKeys::builder().unwrap();
    keys.add_key(true, &config, key).unwrap();
    let mut list = u16::try_from(len).unwrap().to_be_bytes().to_vec();
    list.extend(config);
    (keys.build(), meow_transport::tls::EchOpts::Config(list))
}

#[tokio::test]
async fn xhttp_h3_retries_a_verified_ech_rotation_before_sending_any_request() {
    let (_, stale) = ech_fixture_for(c"public.test");
    let (keys, _) = ech_fixture_for(c"public.test");
    let server =
        XhttpH3Server::start_with_keys(XhttpH3ServerConfig::stream_one(), Some(keys)).await;
    let layer = XhttpH3Layer::new_with_ech(verified_config(&server), Some(stale)).unwrap();
    for payload in [b"first", b"again"] {
        let stream = connect(&layer).await;
        assert_eq!(echo_stream(stream, payload).await, payload);
    }
    // Only the first dial needs a second handshake. No HTTP request is replayed.
    assert_eq!(server.connections(), 3);
    assert_eq!(server.requests().len(), 2);
    layer.reset();
    let stream = connect(&layer).await;
    assert_eq!(echo_stream(stream, b"reset").await, b"reset");
    assert_eq!(server.connections(), 5);
    assert_eq!(server.requests().len(), 3);
}

#[tokio::test]
async fn xhttp_h3_never_caches_a_retry_before_verifying_the_inner_name() {
    let (_, stale) = ech_fixture_for(c"public.test");
    let (keys, _) = ech_fixture_for(c"public.test");
    let server =
        XhttpH3Server::start_with_keys(XhttpH3ServerConfig::stream_one(), Some(keys)).await;
    let mut config = verified_config(&server);
    config.server_name = "wrong.test".into();
    let layer = XhttpH3Layer::new_with_ech(config, Some(stale)).unwrap();
    for expected in [2, 4] {
        assert!(layer.connect(false).await.is_err());
        // Both dials need the original handshake and a retry. Caching the
        // unverified replacement would skip the second original handshake.
        assert_eq!(server.connections(), expected);
        assert!(server.requests().is_empty());
    }
}

#[tokio::test]
async fn xhttp_h3_never_trusts_an_unauthenticated_ech_replacement() {
    for skip in [false, true] {
        let (_, stale) = ech_fixture(); // Outer name not covered by the test certificate.
        let (keys, _) = ech_fixture();
        let server =
            XhttpH3Server::start_with_keys(XhttpH3ServerConfig::stream_one(), Some(keys)).await;
        let mut config = verified_config(&server);
        config.skip_cert_verify = skip;
        let layer = XhttpH3Layer::new_with_ech(config, Some(stale)).unwrap();
        assert!(layer.connect(false).await.is_err());
        assert_eq!(server.connections(), 1);
        assert!(server.requests().is_empty());
    }
}

#[tokio::test]
async fn xhttp_h3_accepts_ech_with_verified_inner_name() {
    let (keys, list) = ech_fixture();
    let server =
        XhttpH3Server::start_with_keys(XhttpH3ServerConfig::stream_one(), Some(keys)).await;
    let layer = XhttpH3Layer::new_with_ech(verified_config(&server), Some(list)).unwrap();
    for _ in 0..2 {
        let stream = connect(&layer).await;
        assert_eq!(echo_stream(stream, b"verified ECH").await, b"verified ECH");
    }
    assert_eq!(server.connections(), 2);
}

#[tokio::test]
async fn xhttp_h3_ech_missing_or_unusable_sends_nothing() {
    let server = XhttpH3Server::start(XhttpH3ServerConfig::stream_one()).await;
    for bytes in [vec![0, 1, 0xff], vec![0, 4, 0xff, 0xff, 0, 0]] {
        let ech = meow_transport::tls::EchOpts::Config(bytes);
        assert!(XhttpH3Layer::new_with_ech(verified_config(&server), Some(ech)).is_err());
    }
    let layer = XhttpH3Layer::new_with_ech(verified_config(&server), None).unwrap();
    assert!(layer.connect(false).await.is_err());
    assert_eq!(server.connections(), 0);
    assert!(server.requests().is_empty());
}

#[tokio::test]
async fn xhttp_h3_ech_rejection_never_sends_http_requests() {
    let (_, list) = ech_fixture();
    let server = XhttpH3Server::start(XhttpH3ServerConfig::stream_one()).await;
    let mut config = verified_config(&server);
    config.skip_cert_verify = true; // ECH is required even on an insecure node.
    let layer = XhttpH3Layer::new_with_ech(config, Some(list)).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), layer.connect(false)).await;
    assert!(result.unwrap().is_err());
    assert!(server.requests().is_empty());
}

#[tokio::test]
async fn xhttp_h3_verifies_certificate_against_additional_root() {
    let server = XhttpH3Server::start(XhttpH3ServerConfig::stream_one()).await;
    let layer = XhttpH3Layer::new(verified_config(&server)).expect("verified H3 layer");
    let stream = connect(&layer).await;
    assert_eq!(echo_stream(stream, b"verified").await, b"verified");
}

#[tokio::test]
async fn xhttp_h3_rejects_untrusted_certificate() {
    let server = Server::start(XhttpH3ServerConfig::stream_one()).await;
    let xhttp = XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        scheme: "https".into(),
        mode: "stream-one".into(),
        ..Default::default()
    };
    let layer = XhttpH3Layer::new(XhttpH3Config {
        xhttp,
        host: "127.0.0.1".into(),
        port: server.server.addr().port(),
        server_name: "localhost".into(),
        skip_cert_verify: false,
        additional_roots: Vec::new(),
        dialer: None,
    })
    .expect("H3 layer");
    let result = tokio::time::timeout(Duration::from_secs(5), layer.connect(false))
        .await
        .expect("untrusted certificate must fail promptly");
    assert!(
        result.is_err(),
        "self-signed certificate must be rejected without trust root"
    );
}

#[tokio::test]
async fn xhttp_h3_rejects_invalid_config_before_dialing() {
    let xhttp = XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        scheme: "https".into(),
        mode: "stream-one".into(),
        extra_headers: vec![("Connection".into(), "close".into())],
        ..Default::default()
    };
    let layer = XhttpH3Layer::new(XhttpH3Config {
        xhttp,
        host: "127.0.0.1".into(),
        port: 1,
        server_name: "localhost".into(),
        skip_cert_verify: true,
        additional_roots: Vec::new(),
        dialer: None,
    })
    .expect("layer construction only builds TLS config");
    let Err(error) = layer.connect(false).await else {
        panic!("connection header must be rejected");
    };
    assert!(
        matches!(error, TransportError::Config(ref message) if message.contains("managed")),
        "expected config error without dialing, got: {error}"
    );
}

#[tokio::test]
async fn xhttp_h3_stream_up_drains_upload_response_padding() {
    const PADDING: usize = 8 * 1024 * 1024;
    const SIZE: usize = 32 * 1024;
    let server = Server::start(XhttpH3ServerConfig {
        stream_up_padding_bytes: PADDING,
        ..XhttpH3ServerConfig::stream_up()
    })
    .await;
    let layer = layer(&server.server, "stream-up");
    let stream = connect(&layer).await;
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let payload: Vec<u8> = (0u8..=255).cycle().take(SIZE).collect();
    write_half
        .write_all(&payload)
        .await
        .expect("padded upload write");
    write_half.shutdown().await.expect("padded upload shutdown");
    let mut echoed = vec![0u8; SIZE];
    tokio::time::timeout(Duration::from_secs(10), read_half.read_exact(&mut echoed))
        .await
        .expect("padded upload read timeout")
        .expect("padded upload read");
    assert_eq!(echoed, payload);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while server.server.padding_sent() < PADDING {
        assert!(
            std::time::Instant::now() < deadline,
            "upload response padding stalled at {} of {PADDING} bytes (response not drained)",
            server.server.padding_sent()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn xhttp_h3_stream_one_ignores_response_trailers() {
    let server = Server::start(XhttpH3ServerConfig {
        stream_one_trailers: true,
        ..XhttpH3ServerConfig::stream_one()
    })
    .await;
    let layer = layer(&server.server, "stream-one");
    let stream = connect(&layer).await;
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let payload: Vec<u8> = (0u8..=255).cycle().take(4096).collect();
    let send = payload.clone();
    let write_task = tokio::spawn(async move {
        write_half.write_all(&send).await.expect("write");
        write_half.shutdown().await.expect("shutdown");
    });
    let mut echoed = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), read_half.read_to_end(&mut echoed))
        .await
        .expect("read timeout")
        .expect("read to end must stay healthy through trailers");
    write_task.await.expect("write task");
    assert_eq!(echoed, payload);
}

#[tokio::test]
async fn xhttp_h3_goaway_rejects_the_named_request_without_waiting_for_headers() {
    let server = XhttpH3Server::start(XhttpH3ServerConfig {
        reject_with_goaway: true,
        ..XhttpH3ServerConfig::stream_one()
    })
    .await;
    let layer = layer(&server, "stream-one");
    let mut stream = connect_shared(&layer).await;
    let error = tokio::time::timeout(Duration::from_secs(2), stream.read_u8())
        .await
        .expect("GOAWAY should wake the pending reader")
        .expect_err("the peer rejected this stream");
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionAborted);
    assert!(error.to_string().contains("GOAWAY"));
}

#[tokio::test]
async fn split_modes_require_credit_for_the_post_before_opening_a_get() {
    for (mode, config) in [
        ("stream-up", XhttpH3ServerConfig::stream_up()),
        ("packet-up", XhttpH3ServerConfig::packet_up()),
    ] {
        let server = XhttpH3Server::start(XhttpH3ServerConfig {
            max_streams_bidi: 1,
            ..config
        })
        .await;
        let layer = layer(&server, mode);
        let result = tokio::time::timeout(Duration::from_secs(3), layer.connect(false))
            .await
            .expect("insufficient credit should fail promptly");
        assert!(
            matches!(result, Err(TransportError::Xhttp(message)) if message.contains("two bidirectional"))
        );
        assert!(server.requests().is_empty(), "orphaned {mode} GET");
    }
}

#[tokio::test]
async fn packet_up_keeps_upload_credit_when_a_second_tunnel_opens() {
    let server = XhttpH3Server::start(XhttpH3ServerConfig {
        max_streams_bidi: 2,
        ..XhttpH3ServerConfig::packet_up()
    })
    .await;
    let layer = layer(&server, "packet-up");
    let first = connect_shared(&layer).await;
    let second = connect_shared(&layer).await;
    assert_eq!(server.connections(), 2);
    let (one, two) = tokio::join!(echo_stream(first, b"first"), echo_stream(second, b"second"));
    assert_eq!(one, b"first");
    assert_eq!(two, b"second");
}

#[tokio::test]
async fn vless_h3_never_bypasses_a_supplied_tcp_relay() {
    use meow_common::{MeowError, Metadata, ProxyAdapter};
    use meow_proxy::{dialer::DirectDialer, vless_adapter::VlessTransport, VlessAdapter};
    use tokio::net::{TcpListener, TcpStream};
    let server = XhttpH3Server::start(XhttpH3ServerConfig::stream_one()).await;
    let transport = VlessTransport::XhttpH3(Box::new(layer(&server, "stream-one")));
    let adapter = VlessAdapter::new(
        "h3",
        "127.0.0.1",
        server.addr().port(),
        [0; 16],
        None,
        false,
        transport,
        Arc::new(DirectDialer),
    );
    let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stream = TcpStream::connect(relay.local_addr().unwrap())
        .await
        .unwrap();
    let result = adapter
        .connect_over(Box::new(stream), &Metadata::default())
        .await;
    assert!(matches!(result, Err(MeowError::NotSupported(message)) if message.contains("HTTP/3")));
    assert_eq!(server.connections(), 0);
}

#[tokio::test]
async fn xhttp_h3_rejects_a_trusted_certificate_for_the_wrong_name() {
    let server = XhttpH3Server::start(XhttpH3ServerConfig::stream_one()).await;
    let mut config = verified_config(&server);
    config.server_name = "wrong.example".into();
    let layer = XhttpH3Layer::new(config).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), layer.connect(false))
        .await
        .expect("name mismatch must fail promptly");
    assert!(result.is_err());
    assert!(server.requests().is_empty());
}

#[tokio::test]
async fn xhttp_h3_packet_up_replenishes_low_stream_credit() {
    const SIZE: usize = 64 * 1024;
    let server = Server::start(XhttpH3ServerConfig {
        max_streams_bidi: 2,
        ..XhttpH3ServerConfig::packet_up()
    })
    .await;
    let layer = layer_with(&server.server, "packet-up", |config| {
        config.sc_max_each_post_bytes = (8 * 1024, 8 * 1024);
        config.sc_min_posts_interval_ms = (1, 1);
    });
    let stream = connect(&layer).await;
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let payload: Vec<u8> = (0u8..=255).cycle().take(SIZE).collect();
    write_half.write_all(&payload).await.expect("write");
    write_half.shutdown().await.expect("shutdown");
    let mut echoed = vec![0u8; SIZE];
    tokio::time::timeout(Duration::from_secs(10), read_half.read_exact(&mut echoed))
        .await
        .expect("low-credit upload timeout")
        .expect("read exact");
    assert_eq!(echoed, payload);
    let posts = server
        .server
        .requests()
        .iter()
        .filter(|request| request.header(":method") == Some("POST"))
        .count();
    assert!(posts >= 5, "expected multiple POSTs, got {posts}");
}

#[tokio::test]
async fn xhttp_h3_dialer_proxy_routes_udp_and_forwards_internal_flag() {
    use std::net::{IpAddr, SocketAddr};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use async_trait::async_trait;
    use meow_common::{MeowError, ProxyPacketConn};
    use meow_proxy::dialer::{TcpDialer, UdpTarget};

    struct ForwardUdpConn {
        socket: tokio::net::UdpSocket,
        peer: SocketAddr,
    }

    #[async_trait]
    impl ProxyPacketConn for ForwardUdpConn {
        async fn read_packet(&self, buf: &mut [u8]) -> meow_common::Result<(usize, SocketAddr)> {
            let n = self.socket.recv(buf).await.map_err(MeowError::Io)?;
            Ok((n, self.peer))
        }

        async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> meow_common::Result<usize> {
            self.socket.send(buf).await.map_err(MeowError::Io)
        }

        fn local_addr(&self) -> meow_common::Result<SocketAddr> {
            self.socket.local_addr().map_err(MeowError::Io)
        }

        fn close(&self) -> meow_common::Result<()> {
            Ok(())
        }
    }

    struct ForwardDialer {
        peer: SocketAddr,
        tcp_dials: Arc<AtomicUsize>,
        udp_dials: Arc<AtomicUsize>,
        seen_internal: Arc<AtomicBool>,
    }

    #[async_trait]
    impl TcpDialer for ForwardDialer {
        async fn dial(
            &self,
            _host: &str,
            _port: u16,
            _internal: bool,
        ) -> std::io::Result<Box<dyn Stream>> {
            self.tcp_dials.fetch_add(1, Ordering::SeqCst);
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "H3 must not use the TCP dial path",
            ))
        }

        async fn dial_udp_conn(
            &self,
            remote: UdpTarget,
            internal: bool,
        ) -> std::io::Result<Arc<dyn ProxyPacketConn>> {
            self.udp_dials.fetch_add(1, Ordering::SeqCst);
            self.seen_internal.store(internal, Ordering::SeqCst);
            let target = match remote {
                UdpTarget::Addr(addr) => addr,
                UdpTarget::Name { host, port } => SocketAddr::new(
                    host.parse::<IpAddr>()
                        .map_err(|_| std::io::Error::other("unexpected name target"))?,
                    port,
                ),
            };
            assert_eq!(target, self.peer);
            let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await?;
            socket.connect(target).await?;
            Ok(Arc::new(ForwardUdpConn {
                socket,
                peer: target,
            }))
        }

        fn is_proxy(&self) -> bool {
            true
        }
    }

    let server = Server::start(XhttpH3ServerConfig::stream_one()).await;
    let peer = SocketAddr::from(([127, 0, 0, 1], server.server.addr().port()));
    let tcp_dials = Arc::new(AtomicUsize::new(0));
    let udp_dials = Arc::new(AtomicUsize::new(0));
    let seen_internal = Arc::new(AtomicBool::new(false));
    let layer = XhttpH3Layer::new(XhttpH3Config {
        xhttp: XhttpConfig {
            path: "/x".into(),
            hosts: vec!["example.com".into()],
            scheme: "https".into(),
            mode: "stream-one".into(),
            x_padding_bytes: Some((16, 16)),
            ..Default::default()
        },
        host: "127.0.0.1".into(),
        port: peer.port(),
        server_name: "localhost".into(),
        skip_cert_verify: true,
        additional_roots: Vec::new(),
        dialer: Some(Arc::new(ForwardDialer {
            peer,
            tcp_dials: Arc::clone(&tcp_dials),
            udp_dials: Arc::clone(&udp_dials),
            seen_internal: Arc::clone(&seen_internal),
        })),
    })
    .expect("H3 layer with dialer");

    let stream = tokio::time::timeout(Duration::from_secs(5), layer.connect(true))
        .await
        .expect("dialer H3 connect timeout")
        .expect("dialer H3 connect");
    let echoed = echo_stream(stream, b"via dialer-proxy").await;
    assert_eq!(echoed, b"via dialer-proxy");
    assert_eq!(tcp_dials.load(Ordering::SeqCst), 0);
    assert_eq!(udp_dials.load(Ordering::SeqCst), 1);
    assert!(
        seen_internal.load(Ordering::SeqCst),
        "H3 dialer-proxy UDP association must receive the caller's internal flag"
    );

    // A fresh socket for a rotated key must still traverse the same front.
    // A direct retry would succeed on loopback while bypassing the dialer.
    let (_, stale) = ech_fixture_for(c"public.test");
    let (keys, _) = ech_fixture_for(c"public.test");
    let rotating =
        XhttpH3Server::start_with_keys(XhttpH3ServerConfig::stream_one(), Some(keys)).await;
    let mut config = verified_config(&rotating);
    let front = Arc::new(ForwardDialer {
        peer: rotating.addr(),
        tcp_dials: Arc::clone(&tcp_dials),
        udp_dials: Arc::new(AtomicUsize::new(0)),
        seen_internal: Arc::new(AtomicBool::new(false)),
    });
    config.dialer = Some(Arc::<ForwardDialer>::clone(&front));
    let layer = XhttpH3Layer::new_with_ech(config, Some(stale)).unwrap();
    let stream = layer.connect(true).await.expect("ECH retry through front");
    assert_eq!(echo_stream(stream, b"retry").await, b"retry");
    assert_eq!(tcp_dials.load(Ordering::SeqCst), 0);
    assert_eq!(front.udp_dials.load(Ordering::SeqCst), 2);
    assert!(front.seen_internal.load(Ordering::SeqCst));
    assert_eq!(rotating.requests().len(), 1);
}
