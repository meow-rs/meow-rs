//! Loopback HTTP/2 XHTTP (splithttp) server implementing the Xray/mihomo
//! wire semantics for `stream-one`, `stream-up`, and `packet-up`, used by
//! `tests/xhttp_test.rs`.
//!
//! Layout (matching Xray's default placements):
//! - `POST <base>` — stream-one: response streams echoes of the request body.
//! - `GET  <base>/{session}` — downlink stream for stream-up / packet-up.
//! - `POST <base>/{session}` — stream-up: streaming upload folded into the
//!   same session; EOF ends both directions.
//! - `POST <base>/{session}/{seq}` — packet-up: body pushed into the session
//!   in sequence order (out-of-order packets buffered); answered `200`.

// Only the xhttp test binary uses this helper; other test binaries that
// include `support` see it unused (same policy as `loopback.rs`).
#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use bytes::Bytes;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

/// Captured metadata for one request received by the test server.
#[derive(Debug, Clone)]
pub struct XhttpRequestInfo {
    pub method: String,
    pub path_and_query: String,
    pub headers: http::HeaderMap,
    pub body_len: usize,
    /// When the request HEADERS arrived (before body read).
    pub at: Instant,
    /// Response status the server answered with.
    pub status: u16,
}

/// Fault-injection and path settings for the test server.
#[derive(Clone, Debug)]
pub struct XhttpServerConfig {
    /// Base path without trailing slash normalization, e.g. `"/x"`.
    pub base_path: String,
    /// Answer every POST with this status instead of processing it.
    pub post_status: Option<u16>,
    /// Answer every GET with this status instead of opening a session.
    pub get_status: Option<u16>,
    /// Delay before answering a packet-up POST (simulates a high-latency CDN
    /// response path; upload handling happens before the delay).
    pub post_delay_ms: u64,
    /// Reject this 0-based packet-up POST index with `500` after reading its
    /// body (mid-stream failure injection while earlier responses are still
    /// in flight).
    pub fail_post_index: Option<usize>,
    /// Keep the rejected POST request body open instead of dropping it, so a
    /// client parked on h2 send-window flow control is only woken by its own
    /// failure propagation (not by a server-side RST).
    pub hold_rejected_post_body: bool,
    /// Echo uploaded bytes on the GET downlink (default). `false` discards
    /// uploads, for upload-only high-volume tests where the test server's
    /// simple `send_data` loop would otherwise stall on the downlink window.
    pub echo: bool,
    /// Advertise `SETTINGS_MAX_CONCURRENT_STREAMS` on the h2 server.
    pub max_concurrent_streams: Option<u32>,
    /// Answer a stream-up POST with this status only after its body reaches
    /// EOF (Xray handlers that validate the full request before replying).
    pub stream_up_post_status_after_eof: Option<u16>,
    /// packet-up: send early `200 OK` response headers, then reset the POST
    /// stream without reading its body.
    pub early_ok_then_reset_packet: bool,
    /// packet-up: reset the POST stream without sending response headers.
    pub reset_packet_without_response: bool,
    /// stream-up: after sending 200 response headers and receiving the POST
    /// EOF, reset the response stream instead of ending it cleanly.
    pub stream_up_reset_response: bool,
    /// GET: answer 200 with END_STREAM immediately (session ends up front).
    pub get_eof_immediately: bool,
    /// stream-up: keep the POST response (and GET session) open after the
    /// upload body reaches EOF, like a live Xray/mihomo session.
    pub hold_stream_up_upload_response: bool,
}

impl Default for XhttpServerConfig {
    fn default() -> Self {
        Self {
            base_path: "/x".into(),
            post_status: None,
            get_status: None,
            post_delay_ms: 0,
            fail_post_index: None,
            hold_rejected_post_body: false,
            echo: true,
            max_concurrent_streams: None,
            stream_up_post_status_after_eof: None,
            early_ok_then_reset_packet: false,
            reset_packet_without_response: false,
            stream_up_reset_response: false,
            get_eof_immediately: false,
            hold_stream_up_upload_response: false,
        }
    }
}

/// Server-side session shared between the downlink GET and upload POSTs.
struct Session {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    rx: Option<mpsc::UnboundedReceiver<Vec<u8>>>,
    expected_seq: u64,
    pending: BTreeMap<u64, Vec<u8>>,
    /// Stream-up upload EOF: lets the GET side end the downlink.
    upload_done: watch::Sender<bool>,
    /// GET side finished: lets the stream-up POST response end (Xray closes
    /// the upload response with the session, not with the request body).
    download_ended: watch::Sender<bool>,
}

impl Session {
    fn new() -> (Self, mpsc::UnboundedSender<Vec<u8>>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let (upload_done, _) = watch::channel(false);
        let (download_ended, _) = watch::channel(false);
        (
            Self {
                tx: tx.clone(),
                rx: Some(rx),
                expected_seq: 0,
                pending: BTreeMap::new(),
                upload_done,
                download_ended,
            },
            tx,
        )
    }

    fn push_packet(&mut self, seq: u64, body: Vec<u8>) {
        if seq == self.expected_seq {
            let _ = self.tx.send(body);
            self.expected_seq += 1;
            while let Some(next) = self.pending.remove(&self.expected_seq) {
                let _ = self.tx.send(next);
                self.expected_seq += 1;
            }
        } else if seq > self.expected_seq {
            self.pending.insert(seq, body);
        }
    }
}

type Sessions = Arc<Mutex<HashMap<String, Session>>>;

/// Spawn the loopback XHTTP server.
///
/// Returns the address, the request-metadata receiver, and the accept counter.
pub async fn spawn_xhttp_server(
    config: XhttpServerConfig,
) -> (
    SocketAddr,
    mpsc::UnboundedReceiver<XhttpRequestInfo>,
    Arc<AtomicUsize>,
    JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("xhttp loopback bind");
    let addr = listener.local_addr().expect("local_addr");
    let (info_tx, info_rx) = mpsc::unbounded_channel();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_task = Arc::clone(&accepted);
    let config = Arc::new(config);
    let base = {
        let mut base = config.base_path.clone();
        if !base.starts_with('/') {
            base.insert(0, '/');
        }
        if !base.ends_with('/') {
            base.push('/');
        }
        base
    };
    let sessions: Sessions = Arc::new(Mutex::new(HashMap::new()));
    let post_counter = Arc::new(AtomicUsize::new(0));

    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let _ = tcp.set_nodelay(true);
            accepted_task.fetch_add(1, Ordering::SeqCst);
            let info_tx = info_tx.clone();
            let config = Arc::clone(&config);
            let sessions = Arc::clone(&sessions);
            let post_counter = Arc::clone(&post_counter);
            let base = base.clone();
            tokio::spawn(async move {
                let handshake = match config.max_concurrent_streams {
                    Some(max) => {
                        h2::server::Builder::new()
                            .max_concurrent_streams(max)
                            .handshake(tcp)
                            .await
                    }
                    None => h2::server::handshake(tcp).await,
                };
                let Ok(mut conn) = handshake else {
                    return;
                };
                while let Some(result) = conn.accept().await {
                    let Ok((request, respond)) = result else {
                        break;
                    };
                    let info_tx = info_tx.clone();
                    let config = Arc::clone(&config);
                    let sessions = Arc::clone(&sessions);
                    let post_counter = Arc::clone(&post_counter);
                    let base = base.clone();
                    tokio::spawn(async move {
                        handle_request(
                            request,
                            respond,
                            &base,
                            &config,
                            &sessions,
                            &info_tx,
                            &post_counter,
                        )
                        .await;
                    });
                }
            });
        }
    });

    (addr, info_rx, accepted, handle)
}

fn lock_sessions(sessions: &Sessions) -> std::sync::MutexGuard<'_, HashMap<String, Session>> {
    sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

async fn read_body(body: &mut h2::RecvStream) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(chunk) = body.data().await {
        match chunk {
            Ok(chunk) => {
                let _ = body.flow_control().release_capacity(chunk.len());
                out.extend_from_slice(&chunk);
            }
            Err(_) => break,
        }
    }
    out
}

async fn handle_request(
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    base: &str,
    config: &XhttpServerConfig,
    sessions: &Sessions,
    info_tx: &mpsc::UnboundedSender<XhttpRequestInfo>,
    post_counter: &Arc<AtomicUsize>,
) {
    let at = Instant::now();
    let method = request.method().to_string();
    let path_and_query = request
        .uri()
        .path_and_query()
        .map_or_else(|| "/".to_string(), std::string::ToString::to_string);
    let headers = request.headers().clone();
    let path = request.uri().path().to_string();
    let mut body = request.into_body();

    let relative = path.strip_prefix(base).unwrap_or("").to_string();
    let mut segments = relative.split('/').filter(|segment| !segment.is_empty());
    let session_id = segments.next().map(str::to_string);
    let seq = segments.next().map(str::to_string);

    let mut status = 200u16;
    let mut body_len = 0usize;

    if method == "GET" {
        // GET metadata is published immediately: the downlink may stay open
        // for the life of the tunnel, so tests cannot wait for it to end.
        if let Some(reject) = config.get_status {
            let _ = info_tx.send(XhttpRequestInfo {
                method,
                path_and_query,
                headers,
                body_len: 0,
                at,
                status: reject,
            });
            let response = http::Response::builder()
                .status(reject)
                .body(())
                .expect("response build");
            let _ = respond.send_response(response, true);
            return;
        }
        let Some(session_id) = &session_id else {
            let _ = info_tx.send(XhttpRequestInfo {
                method,
                path_and_query,
                headers,
                body_len: 0,
                at,
                status: 400,
            });
            let response = http::Response::builder()
                .status(400)
                .body(())
                .expect("response build");
            let _ = respond.send_response(response, true);
            return;
        };
        if config.get_eof_immediately {
            let _ = info_tx.send(XhttpRequestInfo {
                method,
                path_and_query,
                headers,
                body_len: 0,
                at,
                status,
            });
            let response = http::Response::builder()
                .status(200)
                .body(())
                .expect("response build");
            let _ = respond.send_response(response, true);
            lock_sessions(sessions).remove(session_id);
            return;
        }
        let (rx, mut upload_rx, download_tx) = {
            let mut map = lock_sessions(sessions);
            let entry = map
                .entry(session_id.clone())
                .or_insert_with(|| Session::new().0);
            (
                entry.rx.take(),
                entry.upload_done.subscribe(),
                entry.download_ended.clone(),
            )
        };
        let Some(mut rx) = rx else {
            let _ = info_tx.send(XhttpRequestInfo {
                method,
                path_and_query,
                headers,
                body_len: 0,
                at,
                status: 403,
            });
            let response = http::Response::builder()
                .status(403)
                .body(())
                .expect("response build");
            let _ = respond.send_response(response, true);
            return;
        };
        let _ = info_tx.send(XhttpRequestInfo {
            method,
            path_and_query,
            headers,
            body_len: 0,
            at,
            status,
        });
        let response = http::Response::builder()
            .status(200)
            .header("content-type", "text/event-stream")
            .header("cache-control", "no-store")
            .body(())
            .expect("response build");
        match respond.send_response(response, false) {
            Ok(mut send) => {
                let upload_ended = async {
                    let _ = upload_rx.wait_for(|done| *done).await;
                };
                tokio::pin!(upload_ended);
                loop {
                    tokio::select! {
                        chunk = rx.recv() => {
                            let Some(chunk) = chunk else { break };
                            if config.echo && send.send_data(Bytes::from(chunk), false).is_err() {
                                break;
                            }
                        }
                        () = &mut upload_ended => {
                            while let Ok(chunk) = rx.try_recv() {
                                if config.echo && send.send_data(Bytes::from(chunk), false).is_err() {
                                    break;
                                }
                            }
                            break;
                        }
                    }
                }
                let _ = send.send_data(Bytes::new(), true);
            }
            Err(_) => {
                // Client cancelled the GET while parked; nothing to do.
            }
        }
        let _ = download_tx.send(true);
        // Downlink ended: retire the session so its POST-side clones drop.
        lock_sessions(sessions).remove(session_id);
        return;
    }

    // POST
    if let Some(reject) = config.post_status {
        // Reject before reading the body: a real server rejects early, and
        // stream-up keeps its POST body open until shutdown.
        status = reject;
        if config.hold_rejected_post_body {
            tokio::spawn(async move {
                let _keep = body;
                std::future::pending::<()>().await;
            });
        }
        let response = http::Response::builder()
            .status(reject)
            .body(())
            .expect("response build");
        let _ = respond.send_response(response, true);
    } else if let Some(session_id) = &session_id {
        if let Some(seq_str) = &seq {
            if config.early_ok_then_reset_packet || config.reset_packet_without_response {
                status = 200;
                let _ = info_tx.send(XhttpRequestInfo {
                    method,
                    path_and_query,
                    headers,
                    body_len: 0,
                    at,
                    status,
                });
                if config.early_ok_then_reset_packet {
                    let response = http::Response::builder()
                        .status(200)
                        .body(())
                        .expect("response build");
                    if let Ok(mut send) = respond.send_response(response, false) {
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        send.send_reset(h2::Reason::INTERNAL_ERROR);
                    }
                } else {
                    respond.send_reset(h2::Reason::INTERNAL_ERROR);
                }
                return;
            }
            // packet-up: buffer in sequence order, answer 200.
            let payload = read_body(&mut body).await;
            body_len = payload.len();
            let parsed_seq = seq_str.parse::<u64>().ok();
            let post_index = post_counter.fetch_add(1, Ordering::SeqCst);
            if config.fail_post_index == Some(post_index) {
                status = 500;
            } else {
                let mut map = lock_sessions(sessions);
                // A packet may race ahead of the GET; create the session
                // lazily (its channel buffers until the GET takes rx).
                let session = map
                    .entry(session_id.clone())
                    .or_insert_with(|| Session::new().0);
                if let Some(parsed) = parsed_seq {
                    session.push_packet(parsed, payload);
                } else {
                    status = 400;
                }
            }
            let response = http::Response::builder()
                .status(status)
                .body(())
                .expect("response build");
            // Publish metadata before the response so a client whose
            // shutdown waits all POST responses sees every request-info
            // message already queued.
            let _ = info_tx.send(XhttpRequestInfo {
                method,
                path_and_query,
                headers,
                body_len,
                at,
                status,
            });
            if config.post_delay_ms > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(config.post_delay_ms)).await;
            }
            let _ = respond.send_response(response, true);
            return;
        } else {
            // stream-up: optionally reply only after body EOF (rejection
            // timing), otherwise 200 immediately and fold the streaming body
            // into the session; EOF closes the downlink.
            if let Some(eof_status) = config.stream_up_post_status_after_eof {
                while let Some(chunk) = body.data().await {
                    match chunk {
                        Ok(chunk) => {
                            let _ = body.flow_control().release_capacity(chunk.len());
                            body_len += chunk.len();
                        }
                        Err(_) => break,
                    }
                }
                status = eof_status;
                let _ = info_tx.send(XhttpRequestInfo {
                    method,
                    path_and_query,
                    headers,
                    body_len,
                    at,
                    status,
                });
                let response = http::Response::builder()
                    .status(eof_status)
                    .body(())
                    .expect("response build");
                let _ = respond.send_response(response, true);
                lock_sessions(sessions).remove(session_id);
                return;
            }
            let (tx, upload_done_tx, mut download_rx) = {
                let mut map = lock_sessions(sessions);
                let entry = map
                    .entry(session_id.clone())
                    .or_insert_with(|| Session::new().0);
                (
                    entry.tx.clone(),
                    entry.upload_done.clone(),
                    entry.download_ended.subscribe(),
                )
            };
            let response = http::Response::builder()
                .status(200)
                .body(())
                .expect("response build");
            let Ok(mut send) = respond.send_response(response, false) else {
                return;
            };
            while let Some(chunk) = body.data().await {
                match chunk {
                    Ok(chunk) => {
                        let _ = body.flow_control().release_capacity(chunk.len());
                        body_len += chunk.len();
                        let _ = tx.send(chunk.to_vec());
                    }
                    Err(_) => break,
                }
            }
            if config.hold_stream_up_upload_response {
                // Keep the request body/session and upload response open, like
                // a live server whose downlink is still streaming.
                let _keep_tx = tx.clone();
                std::future::pending::<()>().await;
            }
            if config.stream_up_reset_response {
                send.send_reset(h2::Reason::INTERNAL_ERROR);
                // Keep the downlink open so the reset is what the client
                // observes, not a racing clean GET end.
                let _keep = (tx, upload_done_tx, download_rx, send);
                std::future::pending::<()>().await;
                return;
            }
            drop(tx);
            let _ = upload_done_tx.send(true);
            // Match Xray/mihomo: the upload response ends with the session
            // (GET side), not when the request body reaches EOF.
            let _ = download_rx.wait_for(|ended| *ended).await;
            let _ = send.send_data(Bytes::new(), true);
            lock_sessions(sessions).remove(session_id);
        }
    } else {
        // stream-one: echo the request body on the response stream.
        let response = http::Response::builder()
            .status(200)
            .body(())
            .expect("response build");
        if let Ok(mut send) = respond.send_response(response, false) {
            loop {
                match body.data().await {
                    Some(Ok(chunk)) => {
                        let _ = body.flow_control().release_capacity(chunk.len());
                        body_len += chunk.len();
                        if send.send_data(chunk, false).is_err() {
                            break;
                        }
                    }
                    Some(Err(_)) => break,
                    None => {
                        let _ = send.send_data(Bytes::new(), true);
                        break;
                    }
                }
            }
        }
    }

    let _ = info_tx.send(XhttpRequestInfo {
        method,
        path_and_query,
        headers,
        body_len,
        at,
        status,
    });
}
