#![cfg(all(feature = "xhttp", feature = "tls"))]
//! HTTP/1.1 XHTTP transport tests against the loopback `xhttp_h1_server`.

mod support;

use std::time::Duration;

use meow_transport::tls::{TlsConfig, TlsLayer};
use meow_transport::xhttp::{XhttpConfig, XhttpConnector, XhttpHttpVersion, XhttpLayer};
use meow_transport::{Transport, TransportError};
use support::xhttp_h1_server::{XhttpH1Server, XhttpH1ServerConfig};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

// ─── HTTP/1.1 ────────────────────────────────────────────────────────────────

fn h1_layer(addr: std::net::SocketAddr, config: XhttpConfig) -> XhttpLayer {
    assert_eq!(config.http_version, XhttpHttpVersion::Http1);
    let connector: XhttpConnector = std::sync::Arc::new(move |_internal| {
        Box::pin(async move {
            let tcp = tokio::net::TcpStream::connect(addr)
                .await
                .map_err(TransportError::Io)?;
            Ok(Box::new(tcp) as Box<dyn meow_transport::Stream>)
        })
    });
    XhttpLayer::with_connector(config, connector)
}

fn h1_config(mode: &str) -> XhttpConfig {
    XhttpConfig {
        path: "/x".into(),
        hosts: vec!["example.com".into()],
        scheme: "http".into(),
        mode: mode.into(),
        x_padding_bytes: Some((16, 16)),
        http_version: XhttpHttpVersion::Http1,
        sc_max_each_post_bytes: (16 * 1024, 16 * 1024),
        sc_min_posts_interval_ms: (1, 1),
        ..Default::default()
    }
}

async fn connect_h1(
    addr: std::net::SocketAddr,
    config: XhttpConfig,
) -> Box<dyn meow_transport::Stream> {
    let layer = h1_layer(addr, config);
    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("primary tcp connect");
    tokio::time::timeout(Duration::from_secs(5), layer.connect(Box::new(tcp)))
        .await
        .expect("h1 connect timeout")
        .expect("h1 connect")
}

#[tokio::test]
async fn xhttp_h1_stream_one_round_trip_and_wire() {
    const SIZE: usize = 256 * 1024;
    let server = XhttpH1Server::start(XhttpH1ServerConfig::stream_one()).await;
    let mut config = h1_config("stream-one");
    config.extra_headers.push(("X-Test".into(), "v".into()));
    let stream = connect_h1(server.addr(), config).await;
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let payload: Vec<u8> = (0u8..=255).cycle().take(SIZE).collect();
    let send = payload.clone();
    let write_task = tokio::spawn(async move {
        write_half.write_all(&send).await.expect("h1 write");
        write_half.shutdown().await.expect("h1 shutdown");
    });
    let mut echoed = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), read_half.read_to_end(&mut echoed))
        .await
        .expect("h1 read timeout")
        .expect("h1 read");
    write_task.await.expect("write task");
    assert_eq!(echoed, payload);

    let requests = server.requests();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.method, "POST");
    assert_eq!(request.target, "/x/");
    assert_eq!(request.header("host"), Some("example.com"));
    assert_eq!(request.header("content-type"), Some("application/grpc"));
    assert_eq!(request.header("x-test"), Some("v"));
    assert_eq!(
        request.header("connection"),
        Some("close"),
        "streaming POSTs must close so Go net/http does not drain the request body"
    );
    assert_eq!(
        request.header("transfer-encoding"),
        Some("chunked"),
        "stream-one POST must be chunked"
    );
    let referer = request.header("referer").expect("padding referer");
    assert_eq!(
        referer,
        format!("http://example.com/x/?x_padding={}", "X".repeat(16))
    );
}

#[tokio::test]
async fn xhttp_h1_stream_one_deferred_response_does_not_block_connect() {
    let server = XhttpH1Server::start(XhttpH1ServerConfig {
        defer_stream_one_response: true,
        ..XhttpH1ServerConfig::stream_one()
    })
    .await;
    let stream = connect_h1(server.addr(), h1_config("stream-one")).await;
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
async fn xhttp_h1_stream_up_round_trip_and_wire() {
    const SIZE: usize = 256 * 1024;
    let mut server_config = XhttpH1ServerConfig::stream_up();
    server_config.base_path = "/x".into();
    let server = XhttpH1Server::start(server_config).await;
    let mut config = h1_config("stream-up");
    config.path = "/x?ed=1".into();
    let stream = connect_h1(server.addr(), config).await;
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let payload: Vec<u8> = (0u8..=255).cycle().take(SIZE).collect();
    let send = payload.clone();
    let write_task = tokio::spawn(async move {
        write_half.write_all(&send).await.expect("stream-up write");
        write_half.shutdown().await.expect("stream-up shutdown");
    });
    let mut echoed = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), read_half.read_to_end(&mut echoed))
        .await
        .expect("stream-up read timeout")
        .expect("stream-up read");
    write_task.await.expect("write task");
    assert_eq!(echoed, payload);

    let requests = server.requests();
    let get = requests
        .iter()
        .find(|request| request.method == "GET")
        .expect("GET downlink");
    let post = requests
        .iter()
        .find(|request| request.method == "POST")
        .expect("POST uplink");
    let path = get.target.split('?').next().unwrap();
    let session = path.strip_prefix("/x/").expect("session path");
    assert_eq!(session.len(), 36);
    assert_eq!(
        post.target.split('?').next().unwrap(),
        format!("/x/{session}")
    );
    assert_eq!(get.target.split('?').nth(1), Some("ed=1"));
    assert_eq!(post.target.split('?').nth(1), Some("ed=1"));
    assert_eq!(get.header("content-type"), None);
    assert_eq!(get.header("connection"), Some("close"));
    assert_eq!(post.header("content-type"), Some("application/grpc"));
    assert_eq!(post.header("connection"), Some("close"));
    assert_eq!(post.header("transfer-encoding"), Some("chunked"));
    for request in [get, post] {
        assert!(request
            .header("referer")
            .is_some_and(|value| value.starts_with("http://example.com/x/?x_padding=")));
    }
    assert_eq!(server.connections(), 2, "GET + one upload connection");
}

/// Stream that buffers writes until `poll_flush`, like a TLS record layer:
/// catches code paths that forget to flush request bytes.
struct FlushBufferingStream<S> {
    inner: S,
    pending: Vec<u8>,
    pos: usize,
}

impl<S> FlushBufferingStream<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            pending: Vec::new(),
            pos: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FlushBufferingStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FlushBufferingStream<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        this.pending.extend_from_slice(buf);
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        while this.pos < this.pending.len() {
            match std::pin::Pin::new(&mut this.inner).poll_write(cx, &this.pending[this.pos..]) {
                std::task::Poll::Pending => return std::task::Poll::Pending,
                std::task::Poll::Ready(Ok(0)) => {
                    return std::task::Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()))
                }
                std::task::Poll::Ready(Ok(written)) => this.pos += written,
                std::task::Poll::Ready(Err(error)) => return std::task::Poll::Ready(Err(error)),
            }
        }
        this.pending.clear();
        this.pos = 0;
        std::pin::Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(Err(error)) => std::task::Poll::Ready(Err(error)),
            std::task::Poll::Ready(Ok(())) => std::pin::Pin::new(&mut self.inner).poll_shutdown(cx),
        }
    }
}

fn h1_layer_flush_buffered(addr: std::net::SocketAddr, config: XhttpConfig) -> XhttpLayer {
    let connector: XhttpConnector = std::sync::Arc::new(move |_internal| {
        Box::pin(async move {
            let tcp = tokio::net::TcpStream::connect(addr)
                .await
                .map_err(TransportError::Io)?;
            Ok(Box::new(FlushBufferingStream::new(tcp)) as Box<dyn meow_transport::Stream>)
        })
    });
    XhttpLayer::with_connector(config, connector)
}

async fn connect_h1_flush_buffered(
    addr: std::net::SocketAddr,
    config: XhttpConfig,
) -> Box<dyn meow_transport::Stream> {
    let layer = h1_layer_flush_buffered(addr, config);
    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("primary tcp connect");
    let primary = FlushBufferingStream::new(tcp);
    tokio::time::timeout(Duration::from_secs(5), layer.connect(Box::new(primary)))
        .await
        .expect("h1 buffered connect timeout")
        .expect("h1 buffered connect")
}

#[tokio::test]
async fn xhttp_h1_chunked_uploads_flush_in_backed_streams() {
    for mode in ["stream-one", "stream-up"] {
        const SIZE: usize = 64 * 1024;
        let mut server_config = if mode == "stream-one" {
            XhttpH1ServerConfig::stream_one()
        } else {
            XhttpH1ServerConfig::stream_up()
        };
        server_config.base_path = "/x".into();
        let server = XhttpH1Server::start(server_config).await;
        let stream = connect_h1_flush_buffered(server.addr(), h1_config(mode)).await;
        let (mut read_half, mut write_half) = tokio::io::split(stream);
        let payload: Vec<u8> = (0u8..=255).cycle().take(SIZE).collect();
        let send = payload.clone();
        let write_task = tokio::spawn(async move {
            write_half.write_all(&send).await.expect("buffered write");
            write_half.shutdown().await.expect("buffered shutdown");
        });
        let mut echoed = Vec::with_capacity(SIZE);
        tokio::time::timeout(Duration::from_secs(5), read_half.read_to_end(&mut echoed))
            .await
            .unwrap_or_else(|_| panic!("{mode}: read timed out (request was not flushed)"))
            .expect("buffered read");
        write_task.await.expect("write task");
        assert_eq!(echoed, payload, "{mode}: echo mismatch");
    }
}

#[tokio::test]
async fn xhttp_h1_stream_up_post_rejection_propagates() {
    let server = XhttpH1Server::start(XhttpH1ServerConfig {
        post_status: 403,
        ..XhttpH1ServerConfig::stream_up()
    })
    .await;
    let stream = connect_h1(server.addr(), h1_config("stream-up")).await;
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let _ = write_half.write_all(b"payload").await;
    let mut buf = [0u8; 8];
    let result = tokio::time::timeout(Duration::from_secs(5), read_half.read(&mut buf))
        .await
        .expect("rejection timeout");
    assert!(result.is_err(), "stream-up rejection must surface on read");
}

#[tokio::test]
async fn xhttp_h1_stream_up_post_eof_rejection_surfaces_on_shutdown() {
    let server = XhttpH1Server::start(XhttpH1ServerConfig {
        stream_up_status_after_eof: Some(403),
        ..XhttpH1ServerConfig::stream_up()
    })
    .await;
    let stream = connect_h1(server.addr(), h1_config("stream-up")).await;
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    write_half.write_all(b"payload").await.expect("write");
    let err = tokio::time::timeout(Duration::from_secs(5), write_half.shutdown())
        .await
        .expect("shutdown timeout")
        .expect_err("post-EOF rejection must surface on shutdown");
    assert!(
        err.to_string().contains("403") || err.kind() == std::io::ErrorKind::Other,
        "unexpected error: {err}"
    );
    let mut buf = [0u8; 8];
    let read_result = tokio::time::timeout(Duration::from_secs(5), read_half.read(&mut buf))
        .await
        .expect("read timeout");
    assert!(read_result.is_err());
}

#[tokio::test]
async fn xhttp_h1_packet_up_round_trip_and_wire() {
    const SIZE: usize = 100 * 1024;
    let mut server_config = XhttpH1ServerConfig::packet_up();
    server_config.base_path = "/x".into();
    let server = XhttpH1Server::start(server_config).await;
    let mut config = h1_config("packet-up");
    config.sc_max_each_post_bytes = (16 * 1024, 16 * 1024);
    let stream = connect_h1(server.addr(), config).await;
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let payload: Vec<u8> = (0u8..=255).cycle().take(SIZE).collect();
    write_half.write_all(&payload).await.expect("packet write");
    write_half.shutdown().await.expect("packet shutdown");
    let mut echoed = vec![0u8; SIZE];
    tokio::time::timeout(Duration::from_secs(5), read_half.read_exact(&mut echoed))
        .await
        .expect("packet read timeout")
        .expect("packet read");
    assert_eq!(echoed, payload);

    let requests = server.requests();
    let get = requests
        .iter()
        .find(|request| request.method == "GET")
        .expect("GET downlink");
    let session = get
        .target
        .strip_prefix("/x/")
        .expect("session in GET target");
    assert_eq!(session.len(), 36);
    assert_eq!(get.header("connection"), Some("close"));
    let posts: Vec<_> = requests
        .iter()
        .filter(|request| request.method == "POST")
        .collect();
    assert!(
        posts.len() >= 5,
        "expected multiple POSTs, got {}",
        posts.len()
    );
    for (index, post) in posts.iter().enumerate() {
        assert_eq!(post.target, format!("/x/{session}/{index}"));
        assert_eq!(post.header("content-type"), None);
        assert_eq!(post.header("transfer-encoding"), None);
        assert_eq!(
            post.header("connection"),
            None,
            "packet POSTs keep the upload connection alive"
        );
        let length: usize = post
            .header("content-length")
            .expect("content-length")
            .parse()
            .expect("numeric content-length");
        assert!(length > 0 && length <= 16 * 1024);
    }
    assert_eq!(
        server.connections(),
        2,
        "GET + one persistent packet upload connection"
    );
}

#[tokio::test]
async fn xhttp_h1_packet_up_tail_flushes_on_shutdown_and_backpressures() {
    const SIZE: usize = 200 * 1024;
    let mut server_config = XhttpH1ServerConfig::packet_up();
    server_config.base_path = "/x".into();
    let server = XhttpH1Server::start(server_config).await;
    let mut config = h1_config("packet-up");
    config.sc_max_each_post_bytes = (8 * 1024, 8 * 1024);
    let stream = connect_h1(server.addr(), config).await;
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let payload: Vec<u8> = (0u8..=255).cycle().take(SIZE).collect();
    let send = payload.clone();
    let write_task = tokio::spawn(async move {
        write_half
            .write_all(&send)
            .await
            .expect("large packet write");
        write_half.shutdown().await.expect("shutdown");
    });
    let mut echoed = vec![0u8; SIZE];
    tokio::time::timeout(Duration::from_secs(10), read_half.read_exact(&mut echoed))
        .await
        .expect("read timeout")
        .expect("read");
    write_task.await.expect("write task");
    assert_eq!(echoed, payload);
    let posts = server
        .requests()
        .iter()
        .filter(|request| request.method == "POST")
        .count();
    assert!(posts >= 25, "expected >25 chunks, got {posts}");
    assert_eq!(
        server.connections(),
        2,
        "pipelined POSTs share one connection"
    );
}

#[tokio::test]
async fn xhttp_h1_packet_up_early_accept_ignores_late_body_write_error() {
    let mut server_config = XhttpH1ServerConfig::packet_up();
    server_config.base_path = "/x".into();
    server_config.accept_packet_before_body = true;
    let server = XhttpH1Server::start(server_config).await;
    let mut config = h1_config("packet-up");
    config.sc_max_each_post_bytes = (4 * 1024 * 1024, 4 * 1024 * 1024);
    let stream = connect_h1(server.addr(), config).await;
    let (read_half, mut write_half) = tokio::io::split(stream);
    let body = vec![b'x'; 4 * 1024 * 1024];
    let writer = tokio::spawn(async move {
        let _ = write_half.write_all(&body).await;
        write_half.shutdown().await
    });
    let shutdown = tokio::time::timeout(Duration::from_secs(5), writer)
        .await
        .expect("early acceptance shutdown timeout")
        .expect("writer join");
    assert!(
        shutdown.is_ok(),
        "early 200 must be accepted even if the late body write fails: {shutdown:?}"
    );
    let _ = read_half;
}

#[tokio::test]
async fn xhttp_h1_packet_up_post_rejection_propagates() {
    let mut server_config = XhttpH1ServerConfig::packet_up();
    server_config.post_status = 500;
    server_config.reject_packet_before_body = true;
    let server = XhttpH1Server::start(server_config).await;
    let stream = connect_h1(server.addr(), h1_config("packet-up")).await;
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
async fn xhttp_h1_packet_up_get_rejection_propagates() {
    let mut server_config = XhttpH1ServerConfig::packet_up();
    server_config.get_status = 403;
    let server = XhttpH1Server::start(server_config).await;
    let stream = connect_h1(server.addr(), h1_config("packet-up")).await;
    let mut stream = stream;
    let mut buf = [0u8; 8];
    let result = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("GET rejection timeout");
    assert!(result.is_err(), "GET rejection must surface on read");
}

#[tokio::test]
async fn xhttp_h1_packet_up_early_rejection_aborts_large_body() {
    let mut server_config = XhttpH1ServerConfig::packet_up();
    server_config.post_status = 403;
    server_config.reject_packet_before_body = true;
    server_config.reject_packet_hold = true;
    let server = XhttpH1Server::start(server_config).await;
    let mut config = h1_config("packet-up");
    config.sc_max_each_post_bytes = (4 * 1024 * 1024, 4 * 1024 * 1024);
    let stream = connect_h1(server.addr(), config).await;
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let body = vec![b'x'; 4 * 1024 * 1024];
    let writer = tokio::spawn(async move {
        let _ = write_half.write_all(&body).await;
        let _ = write_half.shutdown().await;
    });
    let mut buf = [0u8; 8];
    let result = tokio::time::timeout(Duration::from_secs(3), read_half.read(&mut buf))
        .await
        .expect("early rejection must abort the large upload promptly");
    assert!(result.is_err(), "403 must surface on read");
    let _ = writer.await;
}

#[tokio::test]
async fn xhttp_h1_reuse_returns_none_and_connect_shared_dials_fresh() {
    let server = XhttpH1Server::start(XhttpH1ServerConfig::stream_one()).await;
    let layer = std::sync::Arc::new(h1_layer(server.addr(), h1_config("stream-one")));
    assert!(layer.reuse().await.is_none());
    for _ in 0..2 {
        let tcp = tokio::net::TcpStream::connect(server.addr())
            .await
            .expect("connect");
        let stream = layer
            .connect_shared(Box::new(tcp))
            .await
            .expect("connect_shared");
        let (mut rd, mut wr) = tokio::io::split(stream);
        wr.write_all(b"ping").await.expect("write");
        wr.shutdown().await.expect("shutdown");
        let mut echoed = Vec::new();
        rd.read_to_end(&mut echoed).await.expect("read");
        assert_eq!(echoed, b"ping");
    }
    assert!(
        layer.reuse().await.is_none(),
        "HTTP/1.1 never exposes a reusable connection"
    );
    assert_eq!(
        server.connections(),
        2,
        "each tunnel dialed its own connection"
    );
}

#[tokio::test]
async fn xhttp_h1_rejects_framing_extra_headers() {
    let mut config = h1_config("stream-one");
    config
        .extra_headers
        .push(("Connection".into(), "close".into()));
    let server = XhttpH1Server::start(XhttpH1ServerConfig::stream_one()).await;
    let layer = h1_layer(server.addr(), config);
    let (client, _server) = tokio::io::duplex(64);
    let Err(err) = layer.connect(Box::new(client)).await else {
        panic!("framing header must be rejected");
    };
    assert!(
        matches!(err, TransportError::Config(ref message) if message.contains("managed")),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn xhttp_h1_stream_up_drains_upload_response_padding() {
    const PADDING: usize = 16 * 1024 * 1024;
    const SIZE: usize = 32 * 1024;
    let mut server_config = XhttpH1ServerConfig::stream_up();
    server_config.base_path = "/x".into();
    server_config.stream_up_padding_bytes = PADDING;
    let server = XhttpH1Server::start(server_config).await;
    let stream = connect_h1(server.addr(), h1_config("stream-up")).await;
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
        .expect("padded upload read timeout: upload response likely not drained")
        .expect("padded upload read");
    assert_eq!(echoed, payload);
}

#[tokio::test]
async fn xhttp_h1_packet_up_reconnects_after_connection_close_response() {
    const CHUNK: usize = 8 * 1024;
    let mut server_config = XhttpH1ServerConfig::packet_up();
    server_config.base_path = "/x".into();
    server_config.close_packet_connection_after_response = true;
    let server = XhttpH1Server::start(server_config).await;
    let mut config = h1_config("packet-up");
    config.sc_max_each_post_bytes = (CHUNK, CHUNK);
    config.sc_min_posts_interval_ms = (1, 1);
    let stream = connect_h1(server.addr(), config).await;
    let (mut read_half, mut write_half) = tokio::io::split(stream);

    // The first chunk is one POST; wait for its echoed bytes so the server's
    // 200+Connection: close response has been processed before the next one.
    write_half.write_all(b"a").await.expect("first write");
    let mut first = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(5), read_half.read_exact(&mut first))
        .await
        .expect("first echo timeout")
        .expect("first echo");
    assert_eq!(&first, b"a");
    tokio::time::sleep(Duration::from_millis(100)).await;

    let rest: Vec<u8> = (1u8..=255).cycle().take(CHUNK).collect();
    write_half.write_all(&rest).await.expect("second write");
    write_half.shutdown().await.expect("shutdown");
    let mut echoed = vec![0u8; CHUNK];
    tokio::time::timeout(Duration::from_secs(5), read_half.read_exact(&mut echoed))
        .await
        .expect("second echo timeout")
        .expect("second echo");
    assert_eq!(echoed, rest);
    assert!(
        server.connections() >= 3,
        "expected GET + two upload connections, got {}",
        server.connections()
    );
}

#[tokio::test]
async fn xhttp_h1_packet_up_reconnects_after_silent_idle_close() {
    const CHUNK: usize = 8 * 1024;
    let mut server_config = XhttpH1ServerConfig::packet_up();
    server_config.base_path = "/x".into();
    server_config.silent_close_packet_connection_after_response = true;
    let server = XhttpH1Server::start(server_config).await;
    let mut config = h1_config("packet-up");
    config.sc_max_each_post_bytes = (CHUNK, CHUNK);
    config.sc_min_posts_interval_ms = (1, 1);
    let stream = connect_h1(server.addr(), config).await;
    let (mut read_half, mut write_half) = tokio::io::split(stream);

    write_half.write_all(b"a").await.expect("first write");
    let mut first = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(5), read_half.read_exact(&mut first))
        .await
        .expect("first echo timeout")
        .expect("first echo");
    assert_eq!(&first, b"a");
    tokio::time::sleep(Duration::from_millis(100)).await;

    let rest: Vec<u8> = (1u8..=255).cycle().take(CHUNK).collect();
    write_half.write_all(&rest).await.expect("second write");
    write_half.shutdown().await.expect("shutdown");
    let mut echoed = vec![0u8; CHUNK];
    tokio::time::timeout(Duration::from_secs(5), read_half.read_exact(&mut echoed))
        .await
        .expect("second echo timeout")
        .expect("second echo");
    assert_eq!(echoed, rest);
    assert!(
        server.connections() >= 3,
        "expected GET + two upload connections, got {}",
        server.connections()
    );
}

async fn spawn_tls_http1_terminator(
    backend: std::net::SocketAddr,
    server_alpn: Vec<Vec<u8>>,
) -> (std::net::SocketAddr, Vec<u8>, tokio::task::JoinHandle<()>) {
    support::loopback::install_crypto_provider();
    let (cert_der, key_der, _, _) = support::loopback::gen_cert(&["localhost"]);
    let cert_bytes = cert_der.to_vec();
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("server TLS config");
    config.alpn_protocols = server_alpn;
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("terminator bind");
    let addr = listener.local_addr().expect("terminator addr");
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let Ok(mut upstream) = tokio::net::TcpStream::connect(backend).await else {
                    return;
                };
                let _ = tokio::io::copy_bidirectional(&mut tls, &mut upstream).await;
            });
        }
    });
    (addr, cert_bytes, task)
}

#[tokio::test]
async fn xhttp_tls_auto_alpn_falls_back_to_http1() {
    const SIZE: usize = 16 * 1024;
    let mut server_config = XhttpH1ServerConfig::stream_up();
    server_config.base_path = "/x".into();
    let server = XhttpH1Server::start(server_config).await;
    let (proxy_addr, cert_der, terminator) =
        spawn_tls_http1_terminator(server.addr(), vec![b"http/1.1".to_vec()]).await;

    let mut tls_cfg = TlsConfig::new("localhost");
    tls_cfg.alpn = vec!["h2".into(), "http/1.1".into()];
    tls_cfg.additional_roots = vec![cert_der];
    let tls_layer = std::sync::Arc::new(TlsLayer::new(&tls_cfg).expect("primary TLS layer"));
    let mut h1_cfg = tls_cfg.clone();
    h1_cfg.alpn = vec!["http/1.1".into()];
    let h1_tls = std::sync::Arc::new(TlsLayer::new_quiet(&h1_cfg).expect("H1 connector TLS"));

    let connector: XhttpConnector = std::sync::Arc::new(move |_internal| {
        let tls = std::sync::Arc::clone(&h1_tls);
        Box::pin(async move {
            let tcp = tokio::net::TcpStream::connect(proxy_addr)
                .await
                .map_err(TransportError::Io)?;
            let stream = meow_transport::Transport::connect(
                &*tls,
                Box::new(tcp) as Box<dyn meow_transport::Stream>,
            )
            .await?;
            Ok(stream)
        })
    });
    let mut config = h1_config("stream-up");
    config.http_version = XhttpHttpVersion::Auto;
    config.scheme = "https".into();
    let layer = XhttpLayer::with_connector(config, connector);

    let tcp = tokio::net::TcpStream::connect(proxy_addr)
        .await
        .expect("primary tcp");
    let primary = meow_transport::Transport::connect(
        &*tls_layer,
        Box::new(tcp) as Box<dyn meow_transport::Stream>,
    )
    .await
    .expect("primary TLS");
    let stream = tokio::time::timeout(Duration::from_secs(5), layer.connect_shared(primary))
        .await
        .expect("connect timeout")
        .expect("Auto ALPN must dispatch HTTP/1.1");
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let payload: Vec<u8> = (0u8..=255).cycle().take(SIZE).collect();
    let send = payload.clone();
    let write_task = tokio::spawn(async move {
        write_half.write_all(&send).await.expect("h1 tls write");
        write_half.shutdown().await.expect("h1 tls shutdown");
    });
    let mut echoed = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), read_half.read_to_end(&mut echoed))
        .await
        .expect("h1 tls read timeout")
        .expect("h1 tls read");
    write_task.await.expect("write task");
    assert_eq!(echoed, payload);
    let requests = server.requests();
    assert!(requests.iter().any(|r| r.method == "GET"));
    assert!(requests.iter().any(|r| r.method == "POST"));
    terminator.abort();
}

#[tokio::test]
async fn xhttp_h1_connector_receives_internal_flag() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let mut server_config = XhttpH1ServerConfig::stream_up();
    server_config.base_path = "/x".into();
    let server = XhttpH1Server::start(server_config).await;
    let seen = std::sync::Arc::new(AtomicBool::new(false));
    let seen_connector = std::sync::Arc::clone(&seen);
    let addr = server.addr();
    let connector: XhttpConnector = std::sync::Arc::new(move |internal| {
        seen_connector.store(internal, Ordering::SeqCst);
        Box::pin(async move {
            let tcp = tokio::net::TcpStream::connect(addr)
                .await
                .map_err(TransportError::Io)?;
            Ok(Box::new(tcp) as Box<dyn meow_transport::Stream>)
        })
    });
    let layer = XhttpLayer::with_connector(h1_config("stream-up"), connector);
    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("primary tcp");
    let _stream = tokio::time::timeout(
        Duration::from_secs(5),
        layer.connect_with_internal(Box::new(tcp), true),
    )
    .await
    .expect("connect timeout")
    .expect("connect with internal");
    assert!(
        seen.load(Ordering::SeqCst),
        "H1 upload connector must receive the caller's internal flag"
    );
}
