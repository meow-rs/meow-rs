#![allow(dead_code)]
//! Loopback HTTP/1.1 XHTTP server for `xhttp_test` (stream-one, stream-up,
//! packet-up): raw HTTP/1.1 framing with chunked uploads/downlinks, keep-alive
//! packet POSTs, and cross-connection session state keyed by session id.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{
    AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadHalf, WriteHalf,
};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XhttpH1Mode {
    StreamOne,
    StreamUp,
    PacketUp,
}

#[derive(Clone, Debug)]
pub struct XhttpH1ServerConfig {
    pub mode: XhttpH1Mode,
    pub base_path: String,
    pub get_status: u16,
    pub post_status: u16,
    /// Delay the stream-up POST response until request EOF, then answer this
    /// status (instead of answering immediately when the request starts).
    pub stream_up_status_after_eof: Option<u16>,
    /// Hold the stream-one response head until the first request chunk
    /// arrives.
    pub defer_stream_one_response: bool,
    /// Answer packet-up POSTs with `post_status` without reading the body
    /// (and close the connection).
    pub reject_packet_before_body: bool,
    /// After the early rejection status, keep the socket open without
    /// reading the request body.
    pub reject_packet_hold: bool,
    /// Answer packet-up POSTs with 200 without reading the body, then close
    /// the upload connection (early acceptance while the client still writes).
    pub accept_packet_before_body: bool,
    /// Stream this many padding bytes on the stream-up POST response before
    /// reading the request body (exercises client-side response draining).
    pub stream_up_padding_bytes: usize,
    /// Answer each packet-up POST with `Connection: close` and close the
    /// upload connection after the response.
    pub close_packet_connection_after_response: bool,
    /// Close the packet-up upload connection after each response without
    /// advertising `Connection: close` (an idle keep-alive close).
    pub silent_close_packet_connection_after_response: bool,
}

impl Default for XhttpH1ServerConfig {
    fn default() -> Self {
        Self {
            mode: XhttpH1Mode::StreamOne,
            base_path: "/".into(),
            get_status: 200,
            post_status: 200,
            stream_up_status_after_eof: None,
            defer_stream_one_response: false,
            reject_packet_before_body: false,
            reject_packet_hold: false,
            accept_packet_before_body: false,
            stream_up_padding_bytes: 0,
            close_packet_connection_after_response: false,
            silent_close_packet_connection_after_response: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct H1RequestCapture {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
}

impl H1RequestCapture {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(seen, _)| seen.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

struct SessionInner {
    queue: VecDeque<Vec<u8>>,
    eof: bool,
    closed: bool,
}

struct Session {
    inner: Mutex<SessionInner>,
    notify: Notify,
}

impl Session {
    fn new() -> Self {
        Self {
            inner: Mutex::new(SessionInner {
                queue: VecDeque::new(),
                eof: false,
                closed: false,
            }),
            notify: Notify::new(),
        }
    }

    fn push(&self, data: Vec<u8>) {
        self.inner.lock().unwrap().queue.push_back(data);
        self.notify.notify_one();
    }

    fn finish(&self) {
        self.inner.lock().unwrap().eof = true;
        self.notify.notify_one();
    }

    fn close(&self) {
        self.inner.lock().unwrap().closed = true;
        self.notify.notify_one();
    }

    async fn recv(&self) -> Option<Vec<u8>> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut inner = self.inner.lock().unwrap();
                if let Some(data) = inner.queue.pop_front() {
                    return Some(data);
                }
                if inner.eof || inner.closed {
                    return None;
                }
            }
            notified.await;
        }
    }
}

struct ServerState {
    config: XhttpH1ServerConfig,
    requests: Mutex<Vec<H1RequestCapture>>,
    sessions: Mutex<HashMap<String, Arc<Session>>>,
    connections: AtomicUsize,
}

impl ServerState {
    fn capture(&self, capture: H1RequestCapture) {
        self.requests.lock().unwrap().push(capture);
    }

    fn session(&self, session_id: &str) -> Arc<Session> {
        let mut sessions = self.sessions.lock().unwrap();
        Arc::clone(
            sessions
                .entry(session_id.to_string())
                .or_insert_with(|| Arc::new(Session::new())),
        )
    }
}

pub struct XhttpH1Server {
    addr: SocketAddr,
    state: Arc<ServerState>,
    task: JoinHandle<()>,
}

impl XhttpH1Server {
    pub async fn start(config: XhttpH1ServerConfig) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind h1 server");
        let addr = listener.local_addr().expect("local addr");
        let state = Arc::new(ServerState {
            config,
            requests: Mutex::new(Vec::new()),
            sessions: Mutex::new(HashMap::new()),
            connections: AtomicUsize::new(0),
        });
        let accept_state = Arc::clone(&state);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let connection_state = Arc::clone(&accept_state);
                tokio::spawn(async move {
                    connection_state.connections.fetch_add(1, Ordering::SeqCst);
                    let _ = handle_connection(stream, connection_state).await;
                });
            }
        });
        Self { addr, state, task }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn requests(&self) -> Vec<H1RequestCapture> {
        self.state.requests.lock().unwrap().clone()
    }

    pub fn connections(&self) -> usize {
        self.state.connections.load(Ordering::SeqCst)
    }
}

impl Drop for XhttpH1Server {
    fn drop(&mut self) {
        self.task.abort();
        for session in self.state.sessions.lock().unwrap().values() {
            session.close();
        }
    }
}

// ─── request head / body reading ─────────────────────────────────────────────

struct RequestHead {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    content_length: Option<u64>,
    chunked: bool,
}

impl RequestHead {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(seen, _)| seen.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

enum RequestBody {
    None,
    Fixed(u64),
    Chunked { stage: ChunkStage },
}

enum ChunkStage {
    Size,
    Data(u64),
    DataCrlf,
    Trailers,
}

struct ServerConn<R> {
    io: R,
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
}

fn find_head_end(input: &[u8]) -> Option<usize> {
    input
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

fn find_crlf(input: &[u8]) -> Option<usize> {
    input.windows(2).position(|window| window == b"\r\n")
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

impl<R: AsyncRead + Unpin> ServerConn<R> {
    fn new(io: R) -> Self {
        Self {
            io,
            buf: Vec::new(),
            pos: 0,
            eof: false,
        }
    }

    fn available(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    fn consume(&mut self, count: usize) {
        self.pos += count;
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= 8192 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    async fn fill(&mut self) -> io::Result<usize> {
        let mut scratch = [0u8; 16 * 1024];
        let read = self.io.read(&mut scratch).await?;
        if read == 0 {
            self.eof = true;
        } else {
            self.buf.extend_from_slice(&scratch[..read]);
        }
        Ok(read)
    }

    async fn read_head(&mut self) -> io::Result<Option<RequestHead>> {
        loop {
            if let Some(end) = find_head_end(self.available()) {
                let bytes = self.available()[..end].to_vec();
                self.consume(end);
                return parse_request_head(&bytes).map(Some);
            }
            if self.eof {
                if self.available().is_empty() {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "server: connection ended inside request head",
                ));
            }
            if self.fill().await? == 0 {
                continue;
            }
        }
    }

    async fn next_body_chunk(&mut self, body: &mut RequestBody) -> io::Result<Option<Vec<u8>>> {
        loop {
            match body {
                RequestBody::None => return Ok(None),
                RequestBody::Fixed(remaining) => {
                    if *remaining == 0 {
                        return Ok(None);
                    }
                    if self.available().is_empty() {
                        if self.eof {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "server: request body truncated",
                            ));
                        }
                        self.fill().await?;
                        continue;
                    }
                    let take = usize::try_from(*remaining)
                        .unwrap_or(usize::MAX)
                        .min(self.available().len())
                        .min(16 * 1024);
                    let chunk = self.available()[..take].to_vec();
                    self.consume(take);
                    *remaining -= take as u64;
                    return Ok(Some(chunk));
                }
                RequestBody::Chunked { stage } => match stage {
                    ChunkStage::Size => {
                        if let Some(line_end) = find_crlf(self.available()) {
                            let line = self.available()[..line_end].to_vec();
                            self.consume(line_end + 2);
                            let digits_end =
                                line.iter().position(|&b| b == b';').unwrap_or(line.len());
                            let text = std::str::from_utf8(&line[..digits_end])
                                .map_err(|_| invalid("server: bad chunk size"))?
                                .trim();
                            let size = u64::from_str_radix(text, 16)
                                .map_err(|_| invalid("server: bad chunk size"))?;
                            *stage = if size == 0 {
                                ChunkStage::Trailers
                            } else {
                                ChunkStage::Data(size)
                            };
                        } else {
                            if self.available().len() > 8 * 1024 {
                                return Err(invalid("server: chunk size line too long"));
                            }
                            if self.eof {
                                return Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "server: chunked body ended early",
                                ));
                            }
                            self.fill().await?;
                        }
                    }
                    ChunkStage::Data(remaining) => {
                        if *remaining == 0 {
                            *stage = ChunkStage::DataCrlf;
                            continue;
                        }
                        if self.available().is_empty() {
                            if self.eof {
                                return Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "server: chunked body truncated",
                                ));
                            }
                            self.fill().await?;
                            continue;
                        }
                        let take = usize::try_from(*remaining)
                            .unwrap_or(usize::MAX)
                            .min(self.available().len())
                            .min(16 * 1024);
                        let chunk = self.available()[..take].to_vec();
                        self.consume(take);
                        *remaining -= take as u64;
                        if *remaining == 0 {
                            *stage = ChunkStage::DataCrlf;
                        }
                        return Ok(Some(chunk));
                    }
                    ChunkStage::DataCrlf => {
                        if self.available().len() < 2 {
                            if self.eof {
                                return Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "server: chunked body ended early",
                                ));
                            }
                            self.fill().await?;
                            continue;
                        }
                        if &self.available()[..2] != b"\r\n" {
                            return Err(invalid("server: missing CRLF after chunk"));
                        }
                        self.consume(2);
                        *stage = ChunkStage::Size;
                    }
                    ChunkStage::Trailers => {
                        if self.available().starts_with(b"\r\n") {
                            self.consume(2);
                            return Ok(None);
                        }
                        if let Some(line_end) = find_crlf(self.available()) {
                            self.consume(line_end + 2);
                        } else {
                            if self.available().len() > 16 * 1024 {
                                return Err(invalid("server: trailers too large"));
                            }
                            if self.eof {
                                return Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "server: chunked trailers truncated",
                                ));
                            }
                            self.fill().await?;
                        }
                    }
                },
            }
        }
    }
}

fn parse_request_head(bytes: &[u8]) -> io::Result<RequestHead> {
    let mut position = 0usize;
    let line_end =
        find_crlf(&bytes[position..]).ok_or_else(|| invalid("server: no request line"))?;
    let line = std::str::from_utf8(&bytes[position..position + line_end])
        .map_err(|_| invalid("server: bad request line"))?;
    position += line_end + 2;
    let mut parts = line.split_ascii_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| invalid("server: no method"))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| invalid("server: no target"))?
        .to_string();
    let _version = parts.next();

    let mut headers = Vec::new();
    let mut content_length = None;
    let mut chunked = false;
    loop {
        let Some(end) = find_crlf(&bytes[position..]) else {
            return Err(invalid("server: truncated headers"));
        };
        let header = &bytes[position..position + end];
        position += end + 2;
        if header.is_empty() {
            break;
        }
        let Some(colon) = header.iter().position(|&b| b == b':') else {
            return Err(invalid("server: malformed header"));
        };
        let name = String::from_utf8_lossy(&header[..colon]).trim().to_string();
        let value = String::from_utf8_lossy(&header[colon + 1..])
            .trim()
            .to_string();
        if name.eq_ignore_ascii_case("content-length") {
            content_length = Some(
                value
                    .parse::<u64>()
                    .map_err(|_| invalid("server: bad content-length"))?,
            );
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && value.eq_ignore_ascii_case("chunked")
        {
            chunked = true;
        }
        headers.push((name, value));
    }
    Ok(RequestHead {
        method,
        target,
        headers,
        content_length,
        chunked,
    })
}

impl RequestHead {
    fn body(&self) -> RequestBody {
        if self.chunked {
            RequestBody::Chunked {
                stage: ChunkStage::Size,
            }
        } else if let Some(0) = self.content_length {
            RequestBody::None
        } else if let Some(length) = self.content_length {
            RequestBody::Fixed(length)
        } else {
            RequestBody::None
        }
    }
}

fn capture(head: &RequestHead) -> H1RequestCapture {
    H1RequestCapture {
        method: head.method.clone(),
        target: head.target.clone(),
        headers: head.headers.clone(),
    }
}

/// Split the request target into base-relative segments (ignoring query).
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
        .filter(|s| !s.is_empty())
        .collect()
}

// ─── responses ───────────────────────────────────────────────────────────────

async fn write_status<W: AsyncWrite + Unpin>(writer: &mut W, status: u16) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Status",
    };
    writer
        .write_all(
            format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await?;
    writer.flush().await
}

async fn write_chunked_head<W: AsyncWrite + Unpin>(writer: &mut W) -> io::Result<()> {
    writer
        .write_all(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nCache-Control: no-store\r\n\r\n",
        )
        .await?;
    writer.flush().await
}

fn encode_chunk(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 16);
    out.extend_from_slice(format!("{:x}\r\n", data.len()).as_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
    out
}

async fn write_chunk<W: AsyncWrite + Unpin>(writer: &mut W, data: &[u8]) -> io::Result<()> {
    writer.write_all(&encode_chunk(data)).await?;
    writer.flush().await
}

async fn write_terminal<W: AsyncWrite + Unpin>(writer: &mut W) -> io::Result<()> {
    writer.write_all(b"0\r\n\r\n").await?;
    writer.flush().await
}

// ─── per-mode handlers ───────────────────────────────────────────────────────

async fn handle_connection(
    stream: tokio::net::TcpStream,
    state: Arc<ServerState>,
) -> io::Result<()> {
    let (read, write) = tokio::io::split(stream);
    let mut conn = ServerConn::new(read);
    let mut writer = write;
    let mode = state.config.mode;
    match mode {
        XhttpH1Mode::StreamOne => {
            let Some(head) = conn.read_head().await? else {
                return Ok(());
            };
            state.capture(capture(&head));
            if head.method != "POST" {
                write_status(&mut writer, 405).await?;
                return Ok(());
            }
            handle_stream_one_body(&mut conn, &mut writer, &head, &state).await
        }
        XhttpH1Mode::StreamUp => {
            let Some(head) = conn.read_head().await? else {
                return Ok(());
            };
            state.capture(capture(&head));
            let segments = path_segments(&head.target, &state.config.base_path);
            let Some(session_id) = segments.first().copied() else {
                write_status(&mut writer, 404).await?;
                return Ok(());
            };
            let session = state.session(session_id);
            if head.method == "GET" {
                handle_session_get(&mut conn, &mut writer, &head, &session, &state).await
            } else if head.method == "POST" && segments.len() == 1 {
                handle_stream_up_post(&mut conn, &mut writer, &head, &session, &state).await
            } else {
                write_status(&mut writer, 404).await?;
                Ok(())
            }
        }
        XhttpH1Mode::PacketUp => handle_packet_connection(conn, writer, &state).await,
    }
}

async fn handle_stream_one_body(
    conn: &mut ServerConn<ReadHalf<tokio::net::TcpStream>>,
    writer: &mut WriteHalf<tokio::net::TcpStream>,
    head: &RequestHead,
    state: &ServerState,
) -> io::Result<()> {
    if state.config.post_status != 200 {
        write_status(writer, state.config.post_status).await?;
        return Ok(());
    }
    let mut body = head.body();
    let mut response_started = false;
    if !state.config.defer_stream_one_response {
        write_chunked_head(writer).await?;
        response_started = true;
    }
    while let Some(chunk) = conn.next_body_chunk(&mut body).await? {
        if !response_started {
            write_chunked_head(writer).await?;
            response_started = true;
        }
        write_chunk(writer, &chunk).await?;
    }
    if !response_started {
        write_chunked_head(writer).await?;
    }
    write_terminal(writer).await?;
    Ok(())
}

async fn handle_session_get(
    conn: &mut ServerConn<ReadHalf<tokio::net::TcpStream>>,
    writer: &mut WriteHalf<tokio::net::TcpStream>,
    head: &RequestHead,
    session: &Session,
    state: &ServerState,
) -> io::Result<()> {
    if state.config.get_status != 200 {
        write_status(writer, state.config.get_status).await?;
        return Ok(());
    }
    write_chunked_head(writer).await?;
    let _ = head;
    let _ = conn;
    while let Some(data) = session.recv().await {
        write_chunk(writer, &data).await?;
    }
    write_terminal(writer).await
}

async fn handle_stream_up_post(
    conn: &mut ServerConn<ReadHalf<tokio::net::TcpStream>>,
    writer: &mut WriteHalf<tokio::net::TcpStream>,
    head: &RequestHead,
    session: &Session,
    state: &ServerState,
) -> io::Result<()> {
    let mut body = head.body();
    if let Some(status_after_eof) = state.config.stream_up_status_after_eof {
        let echo = status_after_eof == 200;
        while let Some(chunk) = conn.next_body_chunk(&mut body).await? {
            if echo {
                session.push(chunk);
            }
        }
        if echo {
            session.finish();
        }
        write_status(writer, status_after_eof).await?;
        return Ok(());
    }
    if state.config.post_status != 200 {
        write_status(writer, state.config.post_status).await?;
        return Ok(());
    }
    if state.config.stream_up_padding_bytes > 0 {
        // Xray streams periodic padding on the upload response and keeps it
        // open for the tunnel's lifetime; write a large burst first so a
        // client that stops reading after the status blocks the server
        // before it can consume the upload body.
        write_chunked_head(writer).await?;
        let remaining = state.config.stream_up_padding_bytes;
        let chunk = vec![b'P'; 16 * 1024];
        let mut written = 0;
        while written < remaining {
            let take = (remaining - written).min(chunk.len());
            write_chunk(writer, &chunk[..take]).await?;
            written += take;
        }
        while let Some(chunk) = conn.next_body_chunk(&mut body).await? {
            session.push(chunk);
        }
        session.finish();
        write_terminal(writer).await?;
        return Ok(());
    }
    // Xray writes the stream-up response head immediately, before the body
    // has finished uploading.
    writer
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        .await?;
    writer.flush().await?;
    while let Some(chunk) = conn.next_body_chunk(&mut body).await? {
        session.push(chunk);
    }
    session.finish();
    Ok(())
}

async fn handle_packet_connection(
    mut conn: ServerConn<ReadHalf<tokio::net::TcpStream>>,
    mut writer: WriteHalf<tokio::net::TcpStream>,
    state: &ServerState,
) -> io::Result<()> {
    loop {
        let Some(head) = conn.read_head().await? else {
            return Ok(());
        };
        state.capture(capture(&head));
        let segments = path_segments(&head.target, &state.config.base_path);
        let Some(session_id) = segments.first().copied() else {
            write_status(&mut writer, 404).await?;
            return Ok(());
        };
        if head.method == "GET" && segments.len() == 1 {
            let session = state.session(session_id);
            if state.config.get_status != 200 {
                write_status(&mut writer, state.config.get_status).await?;
                return Ok(());
            }
            write_chunked_head(&mut writer).await?;
            while let Some(data) = session.recv().await {
                write_chunk(&mut writer, &data).await?;
            }
            write_terminal(&mut writer).await?;
            return Ok(());
        }
        if head.method != "POST" || segments.len() != 2 {
            write_status(&mut writer, 404).await?;
            return Ok(());
        }
        if state.config.accept_packet_before_body && state.config.post_status == 200 {
            writer
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await?;
            writer.flush().await?;
            return Ok(());
        }
        if state.config.post_status != 200 {
            if state.config.reject_packet_before_body {
                write_status(&mut writer, state.config.post_status).await?;
                if state.config.reject_packet_hold {
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                }
            } else {
                let mut body = head.body();
                while conn.next_body_chunk(&mut body).await?.is_some() {}
                write_status(&mut writer, state.config.post_status).await?;
            }
            return Ok(());
        }
        let mut body = head.body();
        let session = state.session(session_id);
        while let Some(chunk) = conn.next_body_chunk(&mut body).await? {
            session.push(chunk);
        }
        if state.config.close_packet_connection_after_response {
            writer
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await?;
            writer.flush().await?;
            return Ok(());
        }
        if state.config.silent_close_packet_connection_after_response {
            writer
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await?;
            writer.flush().await?;
            return Ok(());
        }
        writer
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await?;
        writer.flush().await?;
        if head
            .header("connection")
            .is_some_and(|value| value.eq_ignore_ascii_case("close"))
        {
            return Ok(());
        }
    }
}

impl XhttpH1ServerConfig {
    pub fn stream_one() -> Self {
        Self {
            mode: XhttpH1Mode::StreamOne,
            ..Default::default()
        }
    }

    pub fn stream_up() -> Self {
        Self {
            mode: XhttpH1Mode::StreamUp,
            ..Default::default()
        }
    }

    pub fn packet_up() -> Self {
        Self {
            mode: XhttpH1Mode::PacketUp,
            ..Default::default()
        }
    }
}
