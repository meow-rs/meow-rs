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
#![cfg(all(feature = "trojan", feature = "listener-mixed"))]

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
/// Only one of its overlapping four-character windows (`1090`) is all digits,
/// which keeps accidental numeric log collisions rare while leaving a
/// port-shaped canary for the scanner tests below.
const PASSWORD: &str = "tr0jan-ws-trace-fixture-Zq29-31";
const DIGEST_HEX: &str = "15a8de1abe68e5ed319c481b2cb2cd6ec2af793d1090c2f04da65a1d";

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
        .env("NO_COLOR", "1")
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

fn early_data_b64() -> String {
    // Early-data encoding: the upgrade header carries base64url of the
    // Trojan header's leading bytes. The first 54 digest bytes fill exactly
    // 72 base64 characters untouched by the trailing CRLF/CMD bytes.
    URL_SAFE_NO_PAD.encode(&DIGEST_HEX.as_bytes()[..54])
}

fn hex_rendered_digest() -> String {
    // Frame `Display` renders the payload as one hex string (`payload:
    // 0x…`): the digest's ASCII bytes appear hex-encoded byte-wise.
    DIGEST_HEX
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Complete encodings are long random strings, so they cannot collide with
/// ordinary ports, paths or timestamps; those may be scanned anywhere. Only
/// the fragment scan below needs credential-shaped input.
fn scan_complete_secrets(corpus_label: &str, corpus: &str) -> Result<(), String> {
    if corpus.contains(DIGEST_HEX) {
        return Err(format!("{corpus_label} leaks the full Trojan digest"));
    }
    if corpus.contains(&early_data_b64()) {
        return Err(format!(
            "{corpus_label} leaks the full base64url early-data digest"
        ));
    }
    if corpus.contains(&hex_rendered_digest()) {
        return Err(format!("{corpus_label} leaks the full hex-rendered digest"));
    }
    Ok(())
}

/// Scan a credential-bearing field or payload fragment-wise. Unlike the
/// complete-string scan, this is only sound once the caller has narrowed the
/// input to a place where Trojan plaintext belongs: four numeric digest
/// characters are also a perfectly ordinary port or path component elsewhere.
fn scan_secret_material(corpus_label: &str, region: &str) -> Result<(), String> {
    scan_complete_secrets(corpus_label, region)?;
    for window in DIGEST_HEX.as_bytes().windows(4) {
        let fragment = std::str::from_utf8(window).unwrap();
        if region.contains(fragment) {
            return Err(format!("{corpus_label} leaks digest fragment {fragment:?}"));
        }
    }

    let b64 = early_data_b64();
    for window in b64.as_bytes().windows(6) {
        let fragment = std::str::from_utf8(window).unwrap();
        if region.contains(fragment) {
            return Err(format!(
                "{corpus_label} leaks base64url digest fragment {fragment:?}"
            ));
        }
    }

    let hex_of_ascii = hex_rendered_digest();
    for window in hex_of_ascii.as_bytes().windows(8) {
        let fragment = std::str::from_utf8(window).unwrap();
        if region.contains(fragment) {
            return Err(format!(
                "{corpus_label} leaks hex-rendered digest fragment {fragment:?}"
            ));
        }
    }
    Ok(())
}

/// `Request:` is logged as the debug representation of the raw HTTP head, so
/// its line endings are literal `\\r\\n` pairs rather than control bytes. Only
/// the early-data header is credential-bearing: `Host` legitimately carries
/// the mock server's port and must not turn a numeric digest fragment into a
/// false positive.
fn scan_upgrade_request(corpus_label: &str, request: &str) -> Result<(), String> {
    for line in request.split("\\r\\n") {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("sec-websocket-protocol") {
            scan_secret_material(corpus_label, value.trim())?;
        }
    }
    Ok(())
}

/// Extract the payload literal from `Sending frame: Frame { … payload:
/// b"…" }`. Escaped quotes do not terminate the literal.
fn debug_bytes_payload(message: &str) -> Option<&str> {
    const MARKER: &str = "payload: b\"";
    let start = message.find(MARKER)? + MARKER.len();
    let bytes = message.as_bytes();
    let mut index = start;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 2,
            b'\"' => return Some(&message[start..index]),
            _ => index += 1,
        }
    }
    None
}

/// Scan only the payload-bearing part of the frame/message records emitted by
/// tungstenite 0.29. Frame metadata such as `payload length: 1090` is not
/// credential material even when it collides with a digest fragment.
fn scan_frame_payload_dump(corpus_label: &str, message: &str) -> Result<(), String> {
    if message.starts_with("Sending frame:") {
        let payload = debug_bytes_payload(message).ok_or_else(|| {
            format!("{corpus_label} cannot locate the byte payload in a Sending frame record")
        })?;
        return scan_secret_material(corpus_label, payload);
    }

    if message.starts_with("writing frame ") || message.starts_with("received frame ") {
        let mut saw_payload = false;
        for line in message.lines() {
            if let Some(payload) = line.trim().strip_prefix("payload: 0x") {
                saw_payload = true;
                scan_secret_material(corpus_label, payload)?;
            }
        }
        if !saw_payload {
            return Err(format!(
                "{corpus_label} cannot locate the hex payload in a frame display record"
            ));
        }
        return Ok(());
    }

    if let Some(payload) = message.strip_prefix("Received message ") {
        return scan_secret_material(corpus_label, payload);
    }
    Ok(())
}

fn scan_sensitive_ws_message(corpus_label: &str, message: &str) -> Result<(), String> {
    if let Some(request) = message.strip_prefix("Request: ") {
        scan_upgrade_request(corpus_label, request)?;
    }
    scan_frame_payload_dump(corpus_label, message)
}

fn is_ws_log_target(target: &str) -> bool {
    target == "tungstenite"
        || target.starts_with("tungstenite::")
        || target == "tokio_tungstenite"
        || target.starts_with("tokio_tungstenite::")
}

struct ConsoleRecord {
    level: &'static str,
    target: String,
    message: String,
}

impl ConsoleRecord {
    /// Only tungstenite's display-form frame/message records embed real
    /// newlines. Request and `Sending frame` debug dumps stay on their own
    /// line, so unrelated stderr must not become part of the last record.
    fn accepts_continuation(&self) -> bool {
        self.level == "TRACE"
            && is_ws_log_target(&self.target)
            && (self.message.starts_with("writing frame ")
                || self.message.starts_with("received frame ")
                || self.message.starts_with("Received message "))
    }
}

fn parse_console_record_start(line: &str) -> Option<ConsoleRecord> {
    let (timestamp, rest) = line.split_once(' ')?;
    if !timestamp.ends_with('Z') {
        return None;
    }
    for level in ["TRACE", "DEBUG", "INFO", "WARN", "ERROR"] {
        let Some(rest) = rest.strip_prefix(level) else {
            continue;
        };
        let Some(rest) = rest.strip_prefix(' ') else {
            continue;
        };
        let Some((target, message)) = rest.split_once(": ") else {
            continue;
        };
        if target.is_empty() || target.chars().any(char::is_whitespace) {
            continue;
        }
        return Some(ConsoleRecord {
            level,
            target: target.to_owned(),
            message: message.to_owned(),
        });
    }
    None
}

/// Reassemble console records. Most records are one line; tungstenite's
/// frame `Display` embeds real newlines, so continuation lines belong to the
/// preceding record until the next timestamped record starts.
fn console_records(console: &str) -> Vec<ConsoleRecord> {
    let mut records = Vec::new();
    for line in console.lines() {
        if let Some(record) = parse_console_record_start(line) {
            records.push(record);
        } else if let Some(record) = records
            .last_mut()
            .filter(|record| record.accepts_continuation())
        {
            record.message.push('\n');
            record.message.push_str(line);
        }
    }
    records
}

fn scan_console_log(console: &str) -> Result<(), String> {
    scan_complete_secrets("console log", console)?;
    for record in console_records(console) {
        if record.level == "TRACE" && is_ws_log_target(&record.target) {
            scan_sensitive_ws_message("console log", &record.message)?;
        }
    }
    Ok(())
}

fn scan_logs_api(corpus: &str) -> Result<(), String> {
    scan_complete_secrets("/logs api", corpus)?;
    for (index, line) in corpus.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let value: serde_json::Value = serde_json::from_str(line).map_err(|error| {
            format!(
                "/logs api emitted a non-JSON record at line {}: {error}",
                index + 1
            )
        })?;
        let payload = value
            .get("payload")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| format!("/logs api record at line {} has no payload", index + 1))?;
        scan_sensitive_ws_message("/logs api", payload)?;
    }
    Ok(())
}

fn has_tungstenite_handshake_debug(console: &str) -> bool {
    console_records(console).iter().any(|record| {
        record.level == "DEBUG"
            && record.target == "tungstenite::handshake::client"
            && record.message.contains("Client handshake done")
    })
}

#[test]
fn scanner_ignores_port_shaped_fragment_in_normal_records() {
    let console = concat!(
        "2026-01-02T03:04:05Z INFO meow_api: REST API listening on 127.0.0.1:10900\n",
        "2026-01-02T03:04:05Z INFO meow_app: loaded configuration from /tmp/redaction-10900/config.yaml\n"
    );
    assert!(scan_console_log(console).is_ok());

    let logs = format!(
        "{}\n",
        serde_json::json!({
            "type": "info",
            "payload": "REST API listening on 127.0.0.1:10900",
        })
    );
    assert!(scan_logs_api(&logs).is_ok());
}

#[test]
fn scanner_scans_early_data_field_not_host_port() {
    let benign = concat!(
        "Request: \"GET /ws HTTP/1.1\\r\\n",
        "Host: 127.0.0.1:10900\\r\\n",
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\\r\\n\\r\\n\""
    );
    assert!(scan_sensitive_ws_message("test", benign).is_ok());

    let leak = format!(
        "Request: \"GET /ws HTTP/1.1\\r\\nHost: 127.0.0.1:10900\\r\\nSec-WebSocket-Protocol: {}\\r\\n\\r\\n\"",
        early_data_b64()
    );
    assert!(scan_sensitive_ws_message("test", &leak).is_err());
}

#[test]
fn scanner_flags_fragment_inside_sensitive_frame_payload() {
    let console = concat!(
        "2026-01-02T03:04:05Z TRACE tungstenite::protocol: ",
        "Sending frame: Frame { payload: b\"xx1090yy\" }\n"
    );
    let error = scan_console_log(console).expect_err("digest fragment must be caught");
    assert!(error.contains("1090"), "unexpected error: {error}");
}

#[test]
fn scanner_scans_display_frame_payload_not_length_metadata() {
    let benign = concat!(
        "writing frame \n<FRAME>\n",
        "final: true\n",
        "payload length: 1090\n",
        "payload: 0x70696e67"
    );
    assert!(scan_sensitive_ws_message("test", benign).is_ok());

    let leak = format!(
        "writing frame \n<FRAME>\npayload length: 1090\npayload: 0x{}",
        &hex_rendered_digest()[..8]
    );
    assert!(scan_sensitive_ws_message("test", &leak).is_err());
}

#[test]
fn console_scanner_reassembles_multiline_frame_records() {
    let console = format!(
        concat!(
            "2026-01-02T03:04:05Z TRACE tungstenite::protocol::frame: writing frame \n",
            "<FRAME>\n",
            "payload length: 64\n",
            "payload: 0x{}\n",
            "2026-01-02T03:04:06Z INFO meow_api: REST API listening on 127.0.0.1:10900\n"
        ),
        &hex_rendered_digest()[..8]
    );
    assert!(scan_console_log(&console).is_err());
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
        has_tungstenite_handshake_debug(&console),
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
    let scan_errors = [scan_logs_api(&logs_corpus), scan_console_log(&console)]
        .into_iter()
        .filter_map(Result::err)
        .collect::<Vec<_>>();
    assert!(scan_errors.is_empty(), "{}", scan_errors.join("\n"));
}

#[tokio::test]
async fn trojan_ws_digest_stays_out_of_logs_without_early_data() {
    run_leg(0).await;
}

#[tokio::test]
async fn trojan_ws_digest_stays_out_of_logs_with_full_early_data() {
    run_leg(2048).await;
}
