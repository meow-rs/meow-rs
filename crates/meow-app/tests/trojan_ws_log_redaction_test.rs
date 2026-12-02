//! `RUST_LOG=trace` must never put the reusable Trojan authentication digest
//! into either log distribution path (console output and `GET /logs`).
//!
//! The pinned tungstenite 0.29 logs the full client upgrade request
//! (`Request: …`, including any early-data header) and every frame payload
//! before masking (`Sending frame: …`) at TRACE. The first binary frame of a
//! Trojan-over-WS connection starts with the 56-byte hex SHA-224 password
//! digest — a reusable credential — and early data carries the same bytes
//! base64url-encoded in the upgrade request itself.
//!
//! Each leg below drives real traffic through the spawned `meow` binary and
//! additionally asserts on the server side that the digest genuinely
//! transited the WebSocket layer in the expected form, so a clean log scan
//! can never be vacuous.
#![cfg(feature = "trojan")]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use futures_util::StreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

const T: Duration = Duration::from_secs(15);

/// Throwaway fixture credential: the digest is `sha224` lowercase hex,
/// verifiable offline with
/// `python3 -c "import hashlib; print(hashlib.sha224(b'…').hexdigest())"`.
const PASSWORD: &str = "tr0jan-ws-trace-fixture-Zq29";
const DIGEST_HEX: &str = "8b5fb78ce17fda2f05fc85bd02cc17796a3fcb68f9406b1b607e7b35";

fn free_port() -> u16 {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    port
}

/// What the mock server captured on the wire — proof that the credential
/// really crossed the WebSocket layer in the form each leg exercises.
#[derive(Default)]
struct WireCapture {
    subprotocol: Option<String>,
    first_binary: Vec<u8>,
}

async fn start_mock_trojan_ws_server() -> (u16, Arc<Mutex<WireCapture>>) {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let server = meow_transport::tls::server::TlsServer::new(
        &meow_transport::tls::server::TlsServerConfig {
            certificate_chain_pem: ck.cert.pem().into_bytes(),
            private_key_pem: ck.key_pair.serialize_pem().into_bytes(),
            alpn: vec!["http/1.1".into()],
        },
    )
    .expect("TLS server config");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let capture = Arc::new(Mutex::new(WireCapture::default()));
    let capture_task = Arc::clone(&capture);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let server = server.clone();
            let capture = Arc::clone(&capture_task);
            tokio::spawn(async move {
                let Ok(tls) = server.accept(Box::new(tcp)).await else {
                    return;
                };
                let capture_cb = Arc::clone(&capture);
                #[allow(
                    clippy::result_large_err,
                    reason = "tungstenite callback signature is fixed"
                )]
                let callback = move |request: &http::Request<()>,
                                     mut response: http::Response<()>|
                      -> Result<
                    http::Response<()>,
                    http::Response<Option<String>>,
                > {
                    if let Some(value) = request.headers().get("sec-websocket-protocol") {
                        let text = value.to_str().unwrap_or("").to_owned();
                        capture_cb.lock().unwrap().subprotocol = Some(text);
                        response
                            .headers_mut()
                            .insert(http::header::SEC_WEBSOCKET_PROTOCOL, value.clone());
                    }
                    Ok(response)
                };
                let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(tls, callback).await else {
                    return;
                };
                // Drain binary payloads; the first one carries the Trojan
                // header whenever early data did not absorb it.
                let mut first = true;
                while let Some(message) = ws.next().await {
                    match message {
                        Ok(tokio_tungstenite::tungstenite::Message::Binary(data)) => {
                            if first {
                                capture.lock().unwrap().first_binary = data.to_vec();
                            }
                            first = false;
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            });
        }
    });
    (port, capture)
}

fn runtime_yaml(mixed_port: u16, api_port: u16, server_port: u16, max_early_data: u32) -> String {
    format!(
        "mode: rule\nipv6: false\nallow-lan: false\ndns: {{enable: false}}\nmixed-port: {mixed_port}\nexternal-controller: '127.0.0.1:{api_port}'\nproxies:\n  - name: trojan-ws\n    type: trojan\n    server: 127.0.0.1\n    port: {server_port}\n    password: {PASSWORD}\n    sni: localhost\n    skip-cert-verify: true\n    network: ws\n    ws-opts:\n      path: /ws\n      max-early-data: {max_early_data}\nrules:\n  - MATCH,trojan-ws\n"
    )
}

struct MeowChild {
    child: tokio::process::Child,
    stdout_task: tokio::task::JoinHandle<Vec<u8>>,
    stderr_task: tokio::task::JoinHandle<Vec<u8>>,
}

fn spawn_meow_trace(config: &std::path::Path, cwd: &std::path::Path) -> MeowChild {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_meow"));
    command
        .arg("-f")
        .arg(config)
        .arg("-d")
        .arg(cwd)
        .current_dir(cwd)
        .env("RUST_LOG", "trace")
        .kill_on_drop(true)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    for variable in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        command.env_remove(variable);
    }
    let mut child = command.spawn().expect("spawn meow");
    let mut stdout_pipe = child.stdout.take().expect("stdout piped");
    let mut stderr_pipe = child.stderr.take().expect("stderr piped");
    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buf).await;
        buf
    });
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf).await;
        buf
    });
    MeowChild {
        child,
        stdout_task,
        stderr_task,
    }
}

async fn wait_api_ready(port: u16, child: &mut tokio::process::Child) {
    let ready = timeout(T, async {
        loop {
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                return;
            }
            sleep(Duration::from_millis(40)).await;
        }
    })
    .await;
    if ready.is_err() {
        let _ = child.kill().await;
        panic!("meow did not start within {T:?}");
    }
}

/// SOCKS5 CONNECT through the mixed listener: the success reply proves the
/// outbound dial — TLS, WS upgrade, Trojan header write and flush — all
/// completed, i.e. the leak precondition genuinely happened.
async fn socks5_connect(mixed_port: u16, target: SocketAddr) {
    let mut stream = timeout(T, TcpStream::connect(("127.0.0.1", mixed_port)))
        .await
        .expect("socks5 connect timeout")
        .expect("socks5 connect");
    timeout(T, async {
        stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut greeting = [0u8; 2];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [0x05, 0x00], "socks5 auth negotiation");
        let mut request = vec![0x05, 0x01, 0x00, 0x01];
        let std::net::IpAddr::V4(ip) = target.ip() else {
            panic!("test target must be IPv4");
        };
        request.extend_from_slice(&ip.octets());
        request.extend_from_slice(&target.port().to_be_bytes());
        stream.write_all(&request).await.unwrap();
        let mut reply = [0u8; 4];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0x00, "socks5 connect must succeed: {reply:?}");
        // Exercise the established tunnel so post-upgrade data frames flow.
        stream.write_all(b"ping").await.unwrap();
        stream.flush().await.unwrap();
    })
    .await
    .expect("socks5 exchange timeout");
}

/// Collect the `GET /logs?level=debug` stream. Uses the plain HTTP
/// variant, not the WebSocket upgrade: both subscribe to the same broadcast
/// channel, but the WS variant's own frames are themselves TRACE-logged by
/// tokio-tungstenite, a feedback loop that floods the channel. The chunked
/// body is reassembled so a digest straddling a chunk boundary still scans.
async fn collect_logs_api(api_port: u16) -> tokio::task::JoinHandle<Vec<u8>> {
    tokio::spawn(async move {
        let mut raw = Vec::new();
        let Ok(mut stream) = TcpStream::connect(("127.0.0.1", api_port)).await else {
            return raw;
        };
        let request = format!(
            "GET /logs?level=debug HTTP/1.1\r\nHost: 127.0.0.1:{api_port}\r\nAccept: application/json\r\n\r\n"
        );
        if stream.write_all(request.as_bytes()).await.is_err() {
            return Vec::new();
        }
        // EOF arrives when the meow child exits and closes the stream.
        let _ = stream.read_to_end(&mut raw).await;
        let Some(head_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Vec::new();
        };
        let body = &raw[head_end + 4..];
        let mut collected = Vec::new();
        let mut pos = 0usize;
        while pos < body.len() {
            let Some(line_end) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let size_str = String::from_utf8_lossy(&body[pos..pos + line_end]);
            let size = usize::from_str_radix(size_str.trim(), 16).unwrap_or(0);
            pos += line_end + 2;
            if size == 0 || pos + size > body.len() {
                if size != 0 {
                    // Truncated final chunk: keep what arrived.
                    collected.extend_from_slice(&body[pos..]);
                }
                break;
            }
            collected.extend_from_slice(&body[pos..pos + size]);
            pos += size + 2; // skip the data segment's trailing CRLF
        }
        collected
    })
}

fn scan_for_digest(corpus_label: &str, corpus: &str) {
    assert!(
        !corpus.contains(DIGEST_HEX),
        "{corpus_label} leaks the full Trojan digest"
    );
    for window in DIGEST_HEX.as_bytes().windows(4) {
        let fragment = std::str::from_utf8(window).unwrap();
        assert!(
            !corpus.contains(fragment),
            "{corpus_label} leaks digest fragment {fragment:?}"
        );
    }

    // Early-data encoding: the upgrade header carries base64url of the
    // Trojan header's leading bytes. The first 54 digest bytes fill exactly
    // 72 base64 characters untouched by the trailing CRLF/CMD bytes.
    let digest_bytes = DIGEST_HEX.as_bytes();
    let b64 = URL_SAFE_NO_PAD.encode(&digest_bytes[..54]);
    assert!(
        !corpus.contains(&b64),
        "{corpus_label} leaks the base64url early-data digest"
    );
    for window in b64.as_bytes().windows(6) {
        let fragment = std::str::from_utf8(window).unwrap();
        assert!(
            !corpus.contains(fragment),
            "{corpus_label} leaks base64url digest fragment {fragment:?}"
        );
    }

    // Frame `Display` renders the payload as one hex string (`payload:
    // 0x…`): the digest's ASCII bytes appear hex-encoded byte-wise.
    let hex_of_ascii: String = digest_bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    for window in hex_of_ascii.as_bytes().windows(8) {
        let fragment = std::str::from_utf8(window).unwrap();
        assert!(
            !corpus.contains(fragment),
            "{corpus_label} leaks hex-rendered digest fragment {fragment:?}"
        );
    }
}

async fn run_leg(max_early_data: u32) {
    let (server_port, capture) = start_mock_trojan_ws_server().await;
    let mixed_port = free_port();
    let api_port = free_port();
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config.yaml");
    std::fs::write(
        &config,
        runtime_yaml(mixed_port, api_port, server_port, max_early_data),
    )
    .unwrap();

    let mut meow = spawn_meow_trace(&config, directory.path());
    wait_api_ready(api_port, &mut meow.child).await;
    let logs_task = collect_logs_api(api_port).await;
    sleep(Duration::from_millis(200)).await;

    // Any connect target works: the mock terminates the tunnel itself.
    socks5_connect(mixed_port, "127.0.0.1:9".parse().unwrap()).await;
    // Let the broadcast channel and console pipes flush.
    sleep(Duration::from_millis(400)).await;

    // Non-vacuousness: the credential really crossed the wire in the form
    // this leg exercises, or the clean scan below proves nothing.
    {
        let wire = capture.lock().unwrap();
        if max_early_data == 0 {
            assert!(
                wire.first_binary.starts_with(DIGEST_HEX.as_bytes()),
                "the first WS binary message must carry the Trojan header: {:x?}",
                wire.first_binary
            );
        } else {
            let subprotocol = wire
                .subprotocol
                .as_deref()
                .expect("early-data leg must offer the subprotocol header");
            let early = URL_SAFE_NO_PAD
                .decode(subprotocol.as_bytes())
                .expect("early data must be base64url");
            assert!(
                early.starts_with(DIGEST_HEX.as_bytes()),
                "early data must open with the Trojan digest"
            );
        }
    }

    let _ = meow.child.kill().await;
    let _ = meow.child.wait().await;
    let stdout = meow.stdout_task.await.expect("stdout drain");
    let stderr = meow.stderr_task.await.expect("stderr drain");
    let logs_payloads = timeout(T, logs_task)
        .await
        .expect("logs collector timeout")
        .expect("logs collector task");

    let console = format!(
        "{}{}",
        String::from_utf8_lossy(&stdout),
        String::from_utf8_lossy(&stderr)
    );
    assert!(
        console.contains("Client handshake done"),
        "non-TRACE tungstenite diagnostics must survive the redaction; \
         dropping every tungstenite event would be over-broad"
    );
    let logs_corpus = String::from_utf8_lossy(&logs_payloads);
    assert!(
        logs_corpus.contains("-->"),
        "the /logs stream must carry the runtime connection event or its \
         scan is vacuous: {} bytes",
        logs_corpus.len()
    );
    scan_for_digest("/logs api", &logs_corpus);
    scan_for_digest("console log", &console);
}

#[tokio::test]
async fn trojan_ws_digest_stays_out_of_logs_without_early_data() {
    run_leg(0).await;
}

#[tokio::test]
async fn trojan_ws_digest_stays_out_of_logs_with_full_early_data() {
    run_leg(2048).await;
}
