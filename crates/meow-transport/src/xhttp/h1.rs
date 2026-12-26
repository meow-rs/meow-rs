//! HTTP/1.1 client plumbing for XHTTP (`stream-one`, `stream-up`,
//! `packet-up`): request head encoding, response/body framing, and the
//! lazily-parsed response body reader.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

const MAX_HEAD_BYTES: usize = 64 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;
const MAX_TRAILER_BYTES: usize = 16 * 1024;

// ─── Request head ────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BodyMode {
    None,
    Chunked,
    Fixed(usize),
}

/// Serialize an HTTP/1.1 request head (origin-form target, `Host` from the
/// URI authority, framing set from `body_mode`).
pub(super) fn encode_request_head(
    request: &http::Request<()>,
    body_mode: BodyMode,
    connection_close: bool,
) -> io::Result<Vec<u8>> {
    let uri = request.uri();
    let path = uri
        .path_and_query()
        .map(http::uri::PathAndQuery::as_str)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "xhttp h1: request URI has no path",
            )
        })?;
    let authority = uri
        .authority()
        .map(http::uri::Authority::as_str)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "xhttp h1: request URI has no authority",
            )
        })?;
    let mut out = Vec::with_capacity(256 + request.headers().len() * 32);
    out.extend_from_slice(request.method().as_str().as_bytes());
    out.push(b' ');
    out.extend_from_slice(path.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    out.extend_from_slice(authority.as_bytes());
    out.extend_from_slice(b"\r\n");
    for (name, value) in request.headers() {
        let name = name.as_str();
        // Host comes from the authority; framing headers are owned by
        // `body_mode`. A user-configured duplicate could smuggle a second
        // frame or break connection reuse.
        if name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if connection_close {
        // Streaming uploads (stream-one / stream-up) send DATA while the
        // server may already be writing its response. Go's net/http drains
        // an unread request body before writing response headers unless the
        // request asks to close the connection (Xray's Go client does the
        // same through DisableKeepAlives), so without this header the server
        // consumes and discards the upload. Packet-up POSTs are answered only
        // after the body is read and keep their connection alive instead.
        out.extend_from_slice(b"Connection: close\r\n");
    }
    match body_mode {
        BodyMode::None => {}
        BodyMode::Chunked => out.extend_from_slice(b"Transfer-Encoding: chunked\r\n"),
        BodyMode::Fixed(len) => {
            out.extend_from_slice(b"Content-Length: ");
            out.extend_from_slice(len.to_string().as_bytes());
            out.extend_from_slice(b"\r\n");
        }
    }
    out.extend_from_slice(b"\r\n");
    Ok(out)
}

/// Write a serialized request head to a stream (bodyless requests).
pub(super) async fn write_request_head<S: AsyncWrite + Unpin>(
    stream: &mut S,
    head: &[u8],
) -> io::Result<()> {
    stream.write_all(head).await?;
    stream.flush().await
}

// ─── Response head / body framing ────────────────────────────────────────────

fn find_crlf(input: &[u8]) -> Option<usize> {
    input.windows(2).position(|window| window == b"\r\n")
}

fn find_head_end(input: &[u8]) -> Option<usize> {
    input
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn is_skippable_interim(status: u16) -> bool {
    (100..200).contains(&status) && status != 101
}

fn check_ok_status(status: u16) -> io::Result<()> {
    if status == http::StatusCode::OK.as_u16() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "xhttp: unexpected response status {status}"
        )))
    }
}

pub(super) enum BodyDecoder {
    Fixed(u64),
    Chunked {
        stage: ChunkStage,
        trailer_bytes: usize,
    },
    UntilEof,
    Done,
}

pub(super) enum ChunkStage {
    Size,
    Data(u64),
    DataCrlf,
    Trailers,
}

pub(super) struct ResponseHead {
    pub(super) status: u16,
    pub(super) body: BodyDecoder,
    /// Whether the server asked to close the connection after this response.
    pub(super) connection_close: bool,
}

impl BodyDecoder {
    pub(super) fn done() -> Self {
        Self::Done
    }

    fn is_done(&self) -> bool {
        matches!(self, Self::Done)
    }

    /// Called when the underlying stream reached EOF with no buffered bytes.
    /// `Ok(true)` means clean EOF (close-delimited body); an incomplete
    /// framed body is `UnexpectedEof`.
    fn on_eof(&mut self) -> io::Result<bool> {
        match self {
            Self::Done => Ok(true),
            Self::UntilEof => {
                *self = Self::Done;
                Ok(true)
            }
            Self::Fixed(remaining) => {
                if *remaining == 0 {
                    *self = Self::Done;
                    Ok(true)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "xhttp h1: response body ended before Content-Length",
                    ))
                }
            }
            Self::Chunked { .. } => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "xhttp h1: chunked response body ended early",
            )),
        }
    }

    /// Consume as much of `input` as the current framing allows, writing
    /// payload to `out` (or discarding it when `None`). Returns
    /// `(consumed, produced, done)`. Consumed bytes are always a prefix of
    /// `input`; a partial chunk-size line is left for the next call.
    fn process(
        &mut self,
        input: &[u8],
        mut out: Option<&mut ReadBuf<'_>>,
    ) -> io::Result<(usize, usize, bool)> {
        let limit = out.as_ref().map_or(usize::MAX, |buf| buf.remaining());
        let mut consumed = 0usize;
        let mut produced = 0usize;
        loop {
            if produced >= limit {
                return Ok((consumed, produced, self.is_done()));
            }
            match self {
                Self::Done => return Ok((consumed, produced, true)),
                Self::UntilEof => {
                    let available = &input[consumed..];
                    if available.is_empty() {
                        return Ok((consumed, produced, false));
                    }
                    let take = available.len().min(limit - produced);
                    if let Some(buf) = out.as_mut() {
                        (**buf).put_slice(&available[..take]);
                    }
                    consumed += take;
                    produced += take;
                    if take < available.len() {
                        return Ok((consumed, produced, false));
                    }
                }
                Self::Fixed(remaining) => {
                    if *remaining == 0 {
                        *self = Self::Done;
                        continue;
                    }
                    let available = &input[consumed..];
                    if available.is_empty() {
                        return Ok((consumed, produced, false));
                    }
                    let take = available
                        .len()
                        .min(usize::try_from(*remaining).unwrap_or(usize::MAX))
                        .min(limit - produced);
                    if let Some(buf) = out.as_mut() {
                        (**buf).put_slice(&available[..take]);
                    }
                    consumed += take;
                    produced += take;
                    *remaining -= take as u64;
                    if *remaining == 0 {
                        *self = Self::Done;
                    }
                }
                Self::Chunked {
                    stage,
                    trailer_bytes,
                } => match stage {
                    ChunkStage::Size => {
                        let available = &input[consumed..];
                        let Some(line_end) = find_crlf(available) else {
                            if available.len() > MAX_CHUNK_LINE_BYTES {
                                return Err(invalid("xhttp h1: chunk size line too long"));
                            }
                            return Ok((consumed, produced, false));
                        };
                        if line_end > MAX_CHUNK_LINE_BYTES {
                            return Err(invalid("xhttp h1: chunk size line too long"));
                        }
                        let line = &available[..line_end];
                        let digits_end = line.iter().position(|&b| b == b';').unwrap_or(line.len());
                        let digits = trim_ascii(&line[..digits_end]);
                        if digits.is_empty() || !digits.iter().all(u8::is_ascii_hexdigit) {
                            return Err(invalid("xhttp h1: invalid chunk size"));
                        }
                        let text = std::str::from_utf8(digits)
                            .map_err(|_| invalid("xhttp h1: invalid chunk size"))?;
                        let size = u64::from_str_radix(text, 16)
                            .map_err(|_| invalid("xhttp h1: chunk size overflow"))?;
                        consumed += line_end + 2;
                        if size == 0 {
                            *stage = ChunkStage::Trailers;
                        } else {
                            *stage = ChunkStage::Data(size);
                        }
                    }
                    ChunkStage::Data(remaining) => {
                        let available = &input[consumed..];
                        if available.is_empty() {
                            return Ok((consumed, produced, false));
                        }
                        let take = available
                            .len()
                            .min(usize::try_from(*remaining).unwrap_or(usize::MAX))
                            .min(limit - produced);
                        if let Some(buf) = out.as_mut() {
                            (**buf).put_slice(&available[..take]);
                        }
                        consumed += take;
                        produced += take;
                        *remaining -= take as u64;
                        if *remaining == 0 {
                            *stage = ChunkStage::DataCrlf;
                        }
                    }
                    ChunkStage::DataCrlf => {
                        let available = &input[consumed..];
                        if available.len() < 2 {
                            return Ok((consumed, produced, false));
                        }
                        if &available[..2] != b"\r\n" {
                            return Err(invalid("xhttp h1: missing CRLF after chunk data"));
                        }
                        consumed += 2;
                        *stage = ChunkStage::Size;
                    }
                    ChunkStage::Trailers => {
                        let available = &input[consumed..];
                        if available.starts_with(b"\r\n") {
                            consumed += 2;
                            *self = Self::Done;
                            return Ok((consumed, produced, true));
                        }
                        let Some(line_end) = find_crlf(available) else {
                            if available.len() > MAX_TRAILER_BYTES {
                                return Err(invalid("xhttp h1: response trailers too large"));
                            }
                            return Ok((consumed, produced, false));
                        };
                        consumed += line_end + 2;
                        *trailer_bytes += line_end + 2;
                        if *trailer_bytes > MAX_TRAILER_BYTES {
                            return Err(invalid("xhttp h1: response trailers too large"));
                        }
                    }
                },
            }
        }
    }
}

fn trim_ascii(mut input: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = input {
        if first.is_ascii_whitespace() {
            input = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., last] = input {
        if last.is_ascii_whitespace() {
            input = rest;
        } else {
            break;
        }
    }
    input
}

fn parse_response_head(bytes: &[u8]) -> io::Result<ResponseHead> {
    let mut position = 0usize;
    let status_line_end = find_crlf(&bytes[position..])
        .ok_or_else(|| invalid("xhttp h1: malformed response status line"))?;
    let status_line = &bytes[position..position + status_line_end];
    position += status_line_end + 2;
    let status_text = std::str::from_utf8(status_line)
        .map_err(|_| invalid("xhttp h1: non-ASCII response status line"))?;
    let mut parts = status_text.split_ascii_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| invalid("xhttp h1: missing HTTP version"))?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(invalid(format!(
            "xhttp h1: unsupported version {version:?}"
        )));
    }
    let status_text = parts
        .next()
        .ok_or_else(|| invalid("xhttp h1: missing status code"))?;
    if status_text.len() != 3 || !status_text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid("xhttp h1: invalid status code"));
    }
    let status = status_text
        .parse::<u16>()
        .map_err(|_| invalid("xhttp h1: invalid status code"))?;

    let mut content_length: Option<u64> = None;
    let mut chunked = false;
    let mut connection_close = version == "HTTP/1.0";
    let mut saw_close = false;
    let mut saw_keep_alive = false;
    loop {
        let Some(line_end) = find_crlf(&bytes[position..]) else {
            return Err(invalid("xhttp h1: truncated response headers"));
        };
        let line = &bytes[position..position + line_end];
        position += line_end + 2;
        if line.is_empty() {
            break;
        }
        if line[0] == b' ' || line[0] == b'\t' {
            return Err(invalid("xhttp h1: obsolete line folding is not allowed"));
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return Err(invalid("xhttp h1: malformed response header"));
        };
        let name = &line[..colon];
        if name.is_empty() || http::header::HeaderName::from_bytes(name).is_err() {
            return Err(invalid("xhttp h1: invalid response header name"));
        }
        let value = trim_ascii(&line[colon + 1..]);
        if name.eq_ignore_ascii_case(b"content-length") {
            let text = std::str::from_utf8(value)
                .map_err(|_| invalid("xhttp h1: invalid Content-Length"))?;
            if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid("xhttp h1: invalid Content-Length"));
            }
            let parsed = text
                .parse::<u64>()
                .map_err(|_| invalid("xhttp h1: invalid Content-Length"))?;
            if let Some(previous) = content_length {
                if previous != parsed {
                    return Err(invalid("xhttp h1: conflicting Content-Length values"));
                }
            }
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            if !value.eq_ignore_ascii_case(b"chunked") {
                return Err(invalid("xhttp h1: unsupported Transfer-Encoding"));
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case(b"connection") {
            for token in value.split(|&byte| byte == b',') {
                let token = trim_ascii(token);
                if token.eq_ignore_ascii_case(b"close") {
                    saw_close = true;
                } else if token.eq_ignore_ascii_case(b"keep-alive") {
                    saw_keep_alive = true;
                }
            }
        }
    }
    if saw_close {
        connection_close = true;
    } else if saw_keep_alive && version == "HTTP/1.0" {
        connection_close = false;
    }
    if chunked && content_length.is_some() {
        return Err(invalid(
            "xhttp h1: response has both Transfer-Encoding and Content-Length",
        ));
    }
    let body = if chunked {
        BodyDecoder::Chunked {
            stage: ChunkStage::Size,
            trailer_bytes: 0,
        }
    } else {
        match content_length {
            Some(0) => BodyDecoder::done(),
            Some(length) => BodyDecoder::Fixed(length),
            None => BodyDecoder::UntilEof,
        }
    };
    Ok(ResponseHead {
        status,
        body,
        connection_close,
    })
}

// ─── Buffered reader ─────────────────────────────────────────────────────────

pub(super) struct H1Buf<R> {
    io: R,
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
}

impl<R: AsyncRead + Unpin> H1Buf<R> {
    pub(super) fn new(io: R) -> Self {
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

    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let mut scratch = [0u8; 16 * 1024];
        let mut read_buf = ReadBuf::new(&mut scratch);
        match Pin::new(&mut self.io).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => {
                let filled = read_buf.filled();
                let read = filled.len();
                if read == 0 {
                    self.eof = true;
                } else {
                    self.buf.extend_from_slice(filled);
                }
                Poll::Ready(Ok(read))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    async fn fill(&mut self) -> io::Result<usize> {
        std::future::poll_fn(|cx| self.poll_fill(cx)).await
    }

    /// Non-blocking check used before reusing a keep-alive upload connection:
    /// returns `true` when the peer has closed it (EOF/error) or when
    /// unsolicited bytes are already buffered. An idle serialized HTTP/1.1
    /// connection has no outstanding response, so readable bytes are desync
    /// and trigger a fresh connection.
    pub(super) fn idle_closed(&mut self) -> bool {
        if self.eof || self.has_buffered() {
            return true;
        }
        let mut scratch = [0u8; 64];
        let mut read_buf = ReadBuf::new(&mut scratch);
        let mut cx = Context::from_waker(Waker::noop());
        match Pin::new(&mut self.io).poll_read(&mut cx, &mut read_buf) {
            Poll::Pending => false,
            Poll::Ready(Ok(())) => {
                // A serialized keep-alive connection has no outstanding
                // request, so any bytes here are unsolicited response data:
                // treat the connection as desynced/closed and redial.
                self.eof = true;
                true
            }
            Poll::Ready(Err(error))
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                false
            }
            Poll::Ready(Err(_)) => {
                self.eof = true;
                true
            }
        }
    }

    pub(super) fn has_buffered(&self) -> bool {
        !self.available().is_empty()
    }

    async fn read_response_head(&mut self) -> io::Result<ResponseHead> {
        let mut interim = 0u8;
        loop {
            if let Some(end) = find_head_end(self.available()) {
                if end > MAX_HEAD_BYTES {
                    return Err(invalid("xhttp h1: response headers too large"));
                }
                let head = parse_response_head(&self.available()[..end])?;
                self.consume(end);
                if is_skippable_interim(head.status) {
                    interim = interim.saturating_add(1);
                    if interim > 16 {
                        return Err(invalid("xhttp h1: too many interim responses"));
                    }
                    continue;
                }
                return Ok(head);
            }
            if self.available().len() > MAX_HEAD_BYTES {
                return Err(invalid("xhttp h1: response headers too large"));
            }
            if self.eof {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "xhttp h1: connection ended before response headers",
                ));
            }
            self.fill().await?;
        }
    }

    pub(super) async fn expect_ok_head(&mut self) -> io::Result<ResponseHead> {
        let head = self.read_response_head().await?;
        check_ok_status(head.status)?;
        Ok(head)
    }

    pub(super) async fn drain_body(&mut self, mut decoder: BodyDecoder) -> io::Result<()> {
        loop {
            let (consumed, done) = {
                let input = self.available();
                let (consumed, _, done) = decoder.process(input, None)?;
                (consumed, done)
            };
            self.consume(consumed);
            if done {
                return Ok(());
            }
            if self.available().is_empty() || consumed == 0 {
                if self.eof {
                    let _ = decoder.on_eof()?;
                    return Ok(());
                }
                self.fill().await?;
            }
        }
    }
}

/// Downlink response body reader: parses the response head lazily on the
/// first `poll_read` (so connecting never blocks on server response headers)
/// and decodes chunked, Content-Length, or close-delimited bodies.
pub(super) struct H1BodyReader<R> {
    io: H1Buf<R>,
    decoder: Option<BodyDecoder>,
    finished: bool,
    interim_responses: u8,
    failed: Option<(io::ErrorKind, String)>,
    /// Deadline for the response head; armed on the first read that waits
    /// for headers (so upload-connector dial time and idle connect do not
    /// consume the budget), cleared once the head is parsed.
    head_timeout: Option<std::time::Duration>,
    head_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<R: AsyncRead + Unpin> H1BodyReader<R> {
    #[cfg(test)]
    pub(super) fn new(io: R) -> Self {
        Self {
            io: H1Buf::new(io),
            decoder: None,
            finished: false,
            interim_responses: 0,
            failed: None,
            head_timeout: None,
            head_deadline: None,
        }
    }

    pub(super) fn with_timeout(io: R, timeout: std::time::Duration) -> Self {
        Self {
            io: H1Buf::new(io),
            decoder: None,
            finished: false,
            interim_responses: 0,
            failed: None,
            head_timeout: Some(timeout),
            head_deadline: None,
        }
    }

    fn fail(&mut self, error: io::Error) -> io::Error {
        if self.failed.is_none() {
            self.failed = Some((error.kind(), error.to_string()));
        }
        self.finished = true;
        error
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for H1BodyReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some((kind, message)) = &this.failed {
            return Poll::Ready(Err(io::Error::new(*kind, message.clone())));
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.finished {
            return Poll::Ready(Ok(()));
        }
        loop {
            if let Some(decoder) = this.decoder.as_mut() {
                let (consumed, produced, done) = {
                    let input = this.io.available();
                    match decoder.process(input, Some(buf)) {
                        Ok(value) => value,
                        Err(error) => return Poll::Ready(Err(this.fail(error))),
                    }
                };
                this.io.consume(consumed);
                if produced > 0 {
                    if done {
                        this.finished = true;
                    }
                    return Poll::Ready(Ok(()));
                }
                if done {
                    this.finished = true;
                    return Poll::Ready(Ok(()));
                }
                if this.io.available().is_empty() || consumed == 0 {
                    if this.io.eof {
                        match decoder.on_eof() {
                            Ok(true) => {
                                this.finished = true;
                                return Poll::Ready(Ok(()));
                            }
                            Ok(false) => {}
                            Err(error) => return Poll::Ready(Err(this.fail(error))),
                        }
                    }
                    match this.io.poll_fill(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(_)) => continue,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(this.fail(error))),
                    }
                }
                continue;
            }

            if this.head_deadline.is_none() {
                if let Some(timeout) = this.head_timeout {
                    this.head_deadline = Some(Box::pin(tokio::time::sleep(timeout)));
                }
            }
            if let Some(end) = find_head_end(this.io.available()) {
                if end > MAX_HEAD_BYTES {
                    let error = invalid("xhttp h1: response headers too large");
                    return Poll::Ready(Err(this.fail(error)));
                }
                let head = match parse_response_head(&this.io.available()[..end]) {
                    Ok(head) => head,
                    Err(error) => return Poll::Ready(Err(this.fail(error))),
                };
                this.io.consume(end);
                if is_skippable_interim(head.status) {
                    this.interim_responses = this.interim_responses.saturating_add(1);
                    if this.interim_responses > 16 {
                        let error = invalid("xhttp h1: too many interim responses");
                        return Poll::Ready(Err(this.fail(error)));
                    }
                    continue;
                }
                if let Err(error) = check_ok_status(head.status) {
                    return Poll::Ready(Err(this.fail(error)));
                }
                this.decoder = Some(head.body);
                this.head_timeout = None;
                this.head_deadline = None;
                continue;
            }
            if this.io.available().len() > MAX_HEAD_BYTES {
                let error = invalid("xhttp h1: response headers too large");
                return Poll::Ready(Err(this.fail(error)));
            }
            if this.io.eof {
                let error = io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "xhttp h1: connection ended before response headers",
                );
                return Poll::Ready(Err(this.fail(error)));
            }
            match this.io.poll_fill(cx) {
                Poll::Pending => {
                    if let Some(timeout) = this.head_deadline.as_mut() {
                        if timeout.as_mut().poll(cx).is_ready() {
                            this.head_timeout = None;
                            this.head_deadline = None;
                            let error = io::Error::new(
                                io::ErrorKind::TimedOut,
                                "xhttp h1: response timeout",
                            );
                            return Poll::Ready(Err(this.fail(error)));
                        }
                    }
                    return Poll::Pending;
                }
                Poll::Ready(Ok(_)) => continue,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(this.fail(error))),
            }
        }
    }
}

#[cfg(test)]
#[path = "h1_tests.rs"]
mod tests;
