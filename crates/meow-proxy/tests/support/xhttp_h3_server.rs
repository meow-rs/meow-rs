//! Loopback QUIC/HTTP/3 XHTTP server for `xhttp_h3_test`: stream-one echo
//! (optionally deferred response headers), stream-up GET downlink + POST
//! upload, packet-up seq-ordered POSTs, status injection, and request capture.

#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use quiche::h3::{self, NameValue as _};
use tokio::net::UdpSocket;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XhttpH3Mode {
    StreamOne,
    StreamUp,
    PacketUp,
}

#[derive(Clone, Debug)]
pub struct XhttpH3ServerConfig {
    pub mode: XhttpH3Mode,
    pub base_path: String,
    pub get_status: u16,
    pub post_status: u16,
    pub defer_stream_one_response: bool,
    pub stream_up_status_after_eof: Option<u16>,
    /// Stream this many padding bytes on the stream-up POST response.
    pub stream_up_padding_bytes: usize,
    /// Send a trailing HEADERS section after the stream-one response body.
    pub stream_one_trailers: bool,
    /// Peer bidirectional stream limit advertised to the client.
    pub max_streams_bidi: u64,
    pub reject_with_goaway: bool,
}

impl Default for XhttpH3ServerConfig {
    fn default() -> Self {
        Self {
            mode: XhttpH3Mode::StreamOne,
            base_path: "/x".into(),
            get_status: 200,
            post_status: 200,
            defer_stream_one_response: false,
            stream_up_status_after_eof: None,
            stream_up_padding_bytes: 0,
            stream_one_trailers: false,
            max_streams_bidi: 128,
            reject_with_goaway: false,
        }
    }
}

impl XhttpH3ServerConfig {
    pub fn stream_one() -> Self {
        Self::default()
    }

    pub fn stream_up() -> Self {
        Self {
            mode: XhttpH3Mode::StreamUp,
            ..Self::default()
        }
    }

    pub fn packet_up() -> Self {
        Self {
            mode: XhttpH3Mode::PacketUp,
            ..Self::default()
        }
    }
}

#[derive(Clone, Debug)]
pub struct H3RequestCapture {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
}

impl H3RequestCapture {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(seen, _)| seen.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

pub struct XhttpH3Server {
    addr: SocketAddr,
    cert: Vec<u8>,
    captures: Arc<Mutex<Vec<H3RequestCapture>>>,
    connections: Arc<AtomicUsize>,
    packet_responses: Arc<AtomicUsize>,
    padding_sent: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl XhttpH3Server {
    pub async fn start(config: XhttpH3ServerConfig) -> Self {
        Self::start_with_keys(config, None).await
    }

    pub async fn start_with_keys(
        config: XhttpH3ServerConfig,
        keys: Option<boring::ssl::SslEchKeys>,
    ) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind H3 server");
        let addr = socket.local_addr().expect("local addr");
        let key =
            rcgen::generate_simple_self_signed(vec!["localhost".into(), "public.test".into()])
                .expect("self-signed cert");
        let cert = key.cert.der().to_vec();
        let identity = (cert.clone(), key.key_pair.serialize_der(), keys);
        let captures = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let packet_responses = Arc::new(AtomicUsize::new(0));
        let padding_sent = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(serve(
            socket,
            addr,
            config,
            identity,
            Arc::clone(&captures),
            Arc::clone(&connections),
            Arc::clone(&packet_responses),
            Arc::clone(&padding_sent),
        ));
        Self {
            addr,
            cert,
            captures,
            connections,
            packet_responses,
            padding_sent,
            task,
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn cert_der(&self) -> &[u8] {
        &self.cert
    }

    pub fn requests(&self) -> Vec<H3RequestCapture> {
        self.captures.lock().unwrap().clone()
    }

    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    pub fn packet_responses(&self) -> usize {
        self.packet_responses.load(Ordering::SeqCst)
    }

    pub fn padding_sent(&self) -> usize {
        self.padding_sent.load(Ordering::SeqCst)
    }
}

impl Drop for XhttpH3Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Session {
    queue: VecDeque<Vec<u8>>,
    eof: bool,
    downlink: Option<u64>,
    next_seq: u64,
    pending_seq: BTreeMap<u64, Vec<u8>>,
}

impl Session {
    fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            eof: false,
            downlink: None,
            next_seq: 0,
            pending_seq: BTreeMap::new(),
        }
    }

    /// Buffer upload bytes in sequence order; returns chunks ready to route.
    fn push(&mut self, seq: Option<u64>, data: Vec<u8>) -> Vec<Vec<u8>> {
        let mut ready = Vec::new();
        match seq {
            None => ready.push(data),
            Some(seq) => {
                self.pending_seq.insert(seq, data);
                while let Some(next) = self.pending_seq.remove(&self.next_seq) {
                    ready.push(next);
                    self.next_seq += 1;
                }
            }
        }
        ready
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamKind {
    StreamOne,
    StreamUpPost,
    PacketPost,
    Downlink,
}

struct ServerStream {
    kind: StreamKind,
    session_id: String,
    seq: Option<u64>,
    inbound: Vec<u8>,
    out: Vec<u8>,
    client_fin: bool,
    response_started: bool,
    response_fin: bool,
    eof_response: bool,
    status_after_eof: Option<u16>,
    padding_left: usize,
}

impl ServerStream {
    fn new(kind: StreamKind, session_id: String, seq: Option<u64>) -> Self {
        Self {
            kind,
            session_id,
            seq,
            inbound: Vec::new(),
            out: Vec::new(),
            client_fin: false,
            response_started: false,
            response_fin: false,
            eof_response: false,
            status_after_eof: None,
            padding_left: 0,
        }
    }
}

struct Peer {
    conn: quiche::Connection,
    h3: Option<h3::Connection>,
    streams: HashMap<u64, ServerStream>,
    sessions: HashMap<String, Session>,
    pending_status: Vec<(u64, u16, bool)>,
}

impl Peer {
    fn step(
        &mut self,
        config: &XhttpH3ServerConfig,
        h3_config: &h3::Config,
        captures: &Mutex<Vec<H3RequestCapture>>,
        body: &mut [u8],
        packet_responses: &AtomicUsize,
        padding_sent: &AtomicUsize,
    ) {
        let Self {
            conn,
            h3,
            streams,
            sessions,
            pending_status,
        } = self;
        if h3.is_none() && conn.is_established() {
            *h3 = Some(h3::Connection::with_transport(conn, h3_config).expect("h3 server"));
        }
        let Some(http3) = h3.as_mut() else {
            return;
        };
        // Retry response HEADERS that hit quiche's per-stream send capacity
        // limit (h3::Error::StreamBlocked) on an earlier wakeup.
        pending_status.retain(|&(id, status, fin)| !send_status(conn, http3, id, status, fin));
        loop {
            match http3.poll(conn) {
                Ok((id, h3::Event::Headers { list, .. })) => {
                    let method = text(&list, b":method");
                    let target = text(&list, b":path");
                    let headers = list
                        .iter()
                        .map(|header| {
                            (
                                String::from_utf8_lossy(header.name()).into_owned(),
                                String::from_utf8_lossy(header.value()).into_owned(),
                            )
                        })
                        .collect();
                    captures.lock().unwrap().push(H3RequestCapture {
                        method: method.clone(),
                        target: target.clone(),
                        headers,
                    });
                    if config.reject_with_goaway {
                        http3.send_goaway(conn, id).expect("send GOAWAY");
                        continue;
                    }
                    handle_headers(conn, http3, streams, sessions, config, id, &method, &target);
                }
                Ok((id, h3::Event::Data)) => {
                    let mut chunks = Vec::new();
                    loop {
                        match http3.recv_body(conn, id, body) {
                            Ok(read) if read > 0 => chunks.push(body[..read].to_vec()),
                            _ => break,
                        }
                    }
                    if chunks.is_empty() {
                        continue;
                    }
                    if let Some(stream) = streams.get_mut(&id) {
                        match stream.kind {
                            StreamKind::StreamOne => {
                                if !stream.response_started {
                                    let _ = send_status(conn, http3, id, 200, false);
                                    stream.response_started = true;
                                }
                                for chunk in &chunks {
                                    stream.out.extend_from_slice(chunk);
                                }
                            }
                            StreamKind::StreamUpPost => {
                                if stream.status_after_eof.is_some() {
                                    for chunk in &chunks {
                                        stream.inbound.extend_from_slice(chunk);
                                    }
                                } else {
                                    let session_id = stream.session_id.clone();
                                    let ready = sessions
                                        .get_mut(&session_id)
                                        .map(|session| {
                                            chunks
                                                .into_iter()
                                                .flat_map(|chunk| session.push(None, chunk))
                                                .collect::<Vec<_>>()
                                        })
                                        .unwrap_or_default();
                                    for data in ready {
                                        route_to_downlink(streams, sessions, &session_id, data);
                                    }
                                }
                            }
                            StreamKind::PacketPost => {
                                for chunk in &chunks {
                                    stream.inbound.extend_from_slice(chunk);
                                }
                            }
                            StreamKind::Downlink => {}
                        }
                    }
                }
                Ok((id, h3::Event::Finished)) => {
                    let Some(stream) = streams.get_mut(&id) else {
                        continue;
                    };
                    stream.client_fin = true;
                    match stream.kind {
                        StreamKind::StreamOne => {
                            if !stream.response_started {
                                let _ = send_status(conn, http3, id, 200, false);
                                stream.response_started = true;
                            }
                            if stream.out.is_empty() {
                                if config.stream_one_trailers {
                                    let _ = http3.send_additional_headers(
                                        conn,
                                        id,
                                        &[h3::Header::new(b"x-trailer", b"1")],
                                        true,
                                        true,
                                    );
                                } else {
                                    let _ = http3.send_body(conn, id, &[], true);
                                }
                                stream.response_fin = true;
                            } else {
                                stream.eof_response = true;
                            }
                        }
                        StreamKind::StreamUpPost => {
                            if let Some(status) = stream.status_after_eof {
                                if status == 200 {
                                    let session_id = stream.session_id.clone();
                                    let payload = std::mem::take(&mut stream.inbound);
                                    let ready = sessions
                                        .get_mut(&session_id)
                                        .map(|session| session.push(None, payload))
                                        .unwrap_or_default();
                                    for data in ready {
                                        route_to_downlink(streams, sessions, &session_id, data);
                                    }
                                }
                                let _ = send_status(conn, http3, id, status, true);
                                streams.get_mut(&id).unwrap().response_fin = true;
                            }
                            let session_id = session_of(streams, id);
                            if let Some(session) = session_id.and_then(|sid| sessions.get_mut(&sid))
                            {
                                session.eof = true;
                                if let Some(downlink) = session.downlink {
                                    if let Some(down) = streams.get_mut(&downlink) {
                                        if down.out.is_empty() {
                                            let _ = http3.send_body(conn, downlink, &[], true);
                                            down.response_fin = true;
                                        } else {
                                            down.eof_response = true;
                                        }
                                    }
                                }
                            }
                            if let Some(stream) = streams.get_mut(&id) {
                                if stream.response_started && !stream.response_fin {
                                    stream.eof_response = true;
                                }
                            }
                        }
                        StreamKind::PacketPost => {
                            let session_id = stream.session_id.clone();
                            let seq = stream.seq;
                            let payload = std::mem::take(&mut stream.inbound);
                            let ready = sessions
                                .get_mut(&session_id)
                                .map(|session| session.push(seq, payload))
                                .unwrap_or_default();
                            for data in ready {
                                route_to_downlink(streams, sessions, &session_id, data);
                            }
                            if send_status(conn, http3, id, 200, true) {
                                packet_responses.fetch_add(1, Ordering::SeqCst);
                            } else {
                                pending_status.push((id, 200, true));
                            }
                            if let Some(stream) = streams.get_mut(&id) {
                                stream.response_fin = true;
                            }
                        }
                        StreamKind::Downlink => {
                            // GET requests are opened with FIN; the downlink
                            // stays open for upload data until the server
                            // closes it.
                        }
                    }
                }
                Ok((id, h3::Event::Reset(_))) => {
                    streams.remove(&id);
                }
                Ok((_, h3::Event::GoAway | h3::Event::PriorityUpdate)) => {}
                Err(h3::Error::Done | _) => break,
            }
        }
        // Pump response bodies and FINs.
        for (&id, stream) in streams.iter_mut() {
            if !stream.response_started || stream.response_fin {
                continue;
            }
            while !stream.out.is_empty() {
                match http3.send_body(conn, id, &stream.out, false) {
                    Ok(0) | Err(_) => break,
                    Ok(written) => {
                        stream.out.drain(..written);
                        if stream.padding_left > 0 {
                            let padded = written.min(stream.padding_left);
                            stream.padding_left -= padded;
                            padding_sent.fetch_add(padded, Ordering::SeqCst);
                        }
                    }
                }
            }
            if stream.out.is_empty()
                && stream.eof_response
                && http3.send_body(conn, id, &[], true).is_ok()
            {
                stream.response_fin = true;
                stream.eof_response = false;
            }
        }
        streams.retain(|_, stream| {
            !(stream.client_fin
                && stream.response_fin
                && stream.out.is_empty()
                && stream.kind != StreamKind::Downlink)
        });
    }
}

fn session_of(streams: &HashMap<u64, ServerStream>, id: u64) -> Option<String> {
    streams.get(&id).map(|stream| stream.session_id.clone())
}

fn route_to_downlink(
    streams: &mut HashMap<u64, ServerStream>,
    sessions: &mut HashMap<String, Session>,
    session_id: &str,
    data: Vec<u8>,
) {
    let Some(session) = sessions.get_mut(session_id) else {
        return;
    };
    if let Some(downlink) = session.downlink {
        if let Some(stream) = streams.get_mut(&downlink) {
            if stream.response_started && !stream.response_fin {
                stream.out.extend_from_slice(&data);
                return;
            }
        }
    }
    session.queue.push_back(data);
}

fn send_status(
    conn: &mut quiche::Connection,
    http3: &mut h3::Connection,
    id: u64,
    status: u16,
    fin: bool,
) -> bool {
    http3
        .send_response(
            conn,
            id,
            &[h3::Header::new(b":status", status.to_string().as_bytes())],
            fin,
        )
        .is_ok()
}

fn path_segments<'a>(target: &'a str, base_path: &str) -> Vec<&'a str> {
    let path = target.split('?').next().unwrap_or(target);
    let base = if base_path.ends_with('/') {
        base_path.to_string()
    } else {
        format!("{base_path}/")
    };
    path.strip_prefix(&base)
        .unwrap_or("")
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect()
}

#[allow(clippy::too_many_arguments, reason = "loopback test server helper")]
fn handle_headers(
    conn: &mut quiche::Connection,
    http3: &mut h3::Connection,
    streams: &mut HashMap<u64, ServerStream>,
    sessions: &mut HashMap<String, Session>,
    config: &XhttpH3ServerConfig,
    id: u64,
    method: &str,
    target: &str,
) {
    let segments = path_segments(target, &config.base_path);
    match config.mode {
        XhttpH3Mode::StreamOne => {
            if method != "POST" {
                let _ = send_status(conn, http3, id, 405, true);
                return;
            }
            if config.post_status != 200 {
                let _ = send_status(conn, http3, id, config.post_status, true);
                return;
            }
            let mut stream = ServerStream::new(StreamKind::StreamOne, String::new(), None);
            if !config.defer_stream_one_response {
                let _ = send_status(conn, http3, id, 200, false);
                stream.response_started = true;
            }
            streams.insert(id, stream);
        }
        XhttpH3Mode::StreamUp => {
            let Some(session_id) = segments.first().copied() else {
                let _ = send_status(conn, http3, id, 404, true);
                return;
            };
            if method == "GET" && segments.len() == 1 {
                if config.get_status != 200 {
                    let _ = send_status(conn, http3, id, config.get_status, true);
                    return;
                }
                let _ = send_status(conn, http3, id, 200, false);
                let session = sessions
                    .entry(session_id.to_string())
                    .or_insert_with(Session::new);
                session.downlink = Some(id);
                let mut stream =
                    ServerStream::new(StreamKind::Downlink, session_id.to_string(), None);
                stream.response_started = true;
                while let Some(data) = session.queue.pop_front() {
                    stream.out.extend_from_slice(&data);
                }
                if session.eof {
                    if stream.out.is_empty() {
                        let _ = http3.send_body(conn, id, &[], true);
                        stream.response_fin = true;
                    } else {
                        stream.eof_response = true;
                    }
                }
                streams.insert(id, stream);
            } else if method == "POST" && segments.len() == 1 {
                if let Some(status) = config.stream_up_status_after_eof {
                    let mut stream =
                        ServerStream::new(StreamKind::StreamUpPost, session_id.to_string(), None);
                    stream.status_after_eof = Some(status);
                    streams.insert(id, stream);
                    return;
                }
                if config.post_status != 200 {
                    let _ = send_status(conn, http3, id, config.post_status, true);
                    return;
                }
                sessions
                    .entry(session_id.to_string())
                    .or_insert_with(Session::new);
                let mut stream =
                    ServerStream::new(StreamKind::StreamUpPost, session_id.to_string(), None);
                stream.response_started = true;
                if config.stream_up_padding_bytes > 0 {
                    let _ = send_status(conn, http3, id, 200, false);
                    stream.out = vec![b'P'; config.stream_up_padding_bytes];
                    stream.padding_left = config.stream_up_padding_bytes;
                    stream.response_fin = false;
                } else {
                    let _ = send_status(conn, http3, id, 200, true);
                    stream.response_fin = true;
                }
                streams.insert(id, stream);
            } else {
                let _ = send_status(conn, http3, id, 404, true);
            }
        }
        XhttpH3Mode::PacketUp => {
            let Some(session_id) = segments.first().copied() else {
                let _ = send_status(conn, http3, id, 404, true);
                return;
            };
            if method == "GET" && segments.len() == 1 {
                if config.get_status != 200 {
                    let _ = send_status(conn, http3, id, config.get_status, true);
                    return;
                }
                let _ = send_status(conn, http3, id, 200, false);
                let session = sessions
                    .entry(session_id.to_string())
                    .or_insert_with(Session::new);
                session.downlink = Some(id);
                let mut stream =
                    ServerStream::new(StreamKind::Downlink, session_id.to_string(), None);
                stream.response_started = true;
                while let Some(data) = session.queue.pop_front() {
                    stream.out.extend_from_slice(&data);
                }
                streams.insert(id, stream);
            } else if method == "POST" && segments.len() == 2 {
                let Ok(seq) = segments[1].parse::<u64>() else {
                    let _ = send_status(conn, http3, id, 400, true);
                    return;
                };
                if config.post_status != 200 {
                    let _ = send_status(conn, http3, id, config.post_status, true);
                    return;
                }
                sessions
                    .entry(session_id.to_string())
                    .or_insert_with(Session::new);
                streams.insert(
                    id,
                    ServerStream::new(StreamKind::PacketPost, session_id.to_string(), Some(seq)),
                );
            } else {
                let _ = send_status(conn, http3, id, 404, true);
            }
        }
    }
}

fn text(list: &[h3::Header], name: &[u8]) -> String {
    list.iter()
        .find(|header| header.name() == name)
        .map(|header| String::from_utf8_lossy(header.value()).into_owned())
        .unwrap_or_default()
}

type Identity = (Vec<u8>, Vec<u8>, Option<boring::ssl::SslEchKeys>);

fn server_config(identity: &Identity, max_streams_bidi: u64) -> quiche::Config {
    let mut ssl = boring::ssl::SslContextBuilder::new(boring::ssl::SslMethod::tls()).unwrap();
    if let Some(keys) = &identity.2 {
        ssl.set_ech_keys(keys).unwrap();
    }
    ssl.set_certificate(&boring::x509::X509::from_der(&identity.0).unwrap())
        .unwrap();
    ssl.set_private_key(&boring::pkey::PKey::private_key_from_der(&identity.1).unwrap())
        .unwrap();
    let mut config =
        quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, ssl).unwrap();
    config.set_application_protos(&[b"h3"]).unwrap();
    config.set_max_idle_timeout(30_000);
    config.set_initial_max_data(16 * 1024 * 1024);
    config.set_initial_max_stream_data_bidi_local(4 * 1024 * 1024);
    config.set_initial_max_stream_data_bidi_remote(4 * 1024 * 1024);
    config.set_initial_max_stream_data_uni(4 * 1024 * 1024);
    config.set_initial_max_streams_bidi(max_streams_bidi);
    config.set_initial_max_streams_uni(16);
    config
}

#[allow(clippy::too_many_arguments, reason = "loopback test server entry")]
async fn serve(
    socket: UdpSocket,
    local: SocketAddr,
    config: XhttpH3ServerConfig,
    identity: Identity,
    captures: Arc<Mutex<Vec<H3RequestCapture>>>,
    connections: Arc<AtomicUsize>,
    packet_responses: Arc<AtomicUsize>,
    padding_sent: Arc<AtomicUsize>,
) {
    let mut quic_config = server_config(&identity, config.max_streams_bidi);
    let h3_config = h3::Config::new().unwrap();
    let mut peers: HashMap<SocketAddr, Peer> = HashMap::new();
    let mut incoming = vec![0u8; 65535];
    let mut outgoing = vec![0u8; 1350];
    let mut body = vec![0u8; 64 * 1024];
    loop {
        let timeout = peers.values().filter_map(|peer| peer.conn.timeout()).min();
        tokio::select! {
            result = socket.recv_from(&mut incoming) => {
                let Ok((n, from)) = result else { continue };
                if let std::collections::hash_map::Entry::Vacant(slot) = peers.entry(from) {
                    let Ok(header) =
                        quiche::Header::from_slice(&mut incoming[..n], quiche::MAX_CONN_ID_LEN)
                    else {
                        continue;
                    };
                    if header.ty != quiche::Type::Initial {
                        continue;
                    }
                    let Ok(conn) = quiche::accept(&header.dcid, None, local, from, &mut quic_config)
                    else {
                        continue;
                    };
                    connections.fetch_add(1, Ordering::SeqCst);
                    slot.insert(Peer {
                        conn,
                        h3: None,
                        streams: HashMap::new(),
                        sessions: HashMap::new(),
                        pending_status: Vec::new(),
                    });
                }
                if let Some(peer) = peers.get_mut(&from) {
                    let info = quiche::RecvInfo { from, to: local };
                    let _ = peer.conn.recv(&mut incoming[..n], info);
                }
            }
            () = sleep_opt(timeout) => {
                for peer in peers.values_mut() {
                    peer.conn.on_timeout();
                }
            }
            () = tokio::time::sleep(Duration::from_millis(2)) => {}
        }
        for peer in peers.values_mut() {
            peer.step(
                &config,
                &h3_config,
                &captures,
                &mut body,
                &packet_responses,
                &padding_sent,
            );
            while let Ok((written, info)) = peer.conn.send(&mut outgoing) {
                let _ = socket.send_to(&outgoing[..written], info.to).await;
            }
        }
        peers.retain(|_, peer| !peer.conn.is_closed());
    }
}

async fn sleep_opt(timeout: Option<Duration>) {
    match timeout {
        Some(duration) => tokio::time::sleep(duration).await,
        None => std::future::pending().await,
    }
}
