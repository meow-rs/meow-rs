//! XTLS-Vision padding wrapper for VLESS.
//!
//! Client role policy over the shared role-independent [`super::codec`].
//! The read/write state machines below are the long-standing client
//! contract — xray-interoperable and deliberately unchanged by the codec
//! split; only the wire layout definitions are shared with the server role.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use meow_common::ProxyConn;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::super::conn::VlessConn;
use super::codec::{
    build_padding_frame, PaddingCommand, PaddingReadPhase, PaddingReader, COMMAND_PADDING_CONTINUE,
    COMMAND_PADDING_DIRECT, COMMAND_PADDING_END, PADDING_SCRATCH_LEN, TLS13_CIPHER_SUITES,
    TLS13_SUPPORTED_VERSIONS_EXT, TLS_APPLICATION_DATA, TLS_CLIENT_HELLO, TLS_FILTER_PACKETS,
    TLS_HANDSHAKE, TLS_MAJOR, TLS_SERVER_HELLO, UUID_LEN,
};

struct PendingWrite {
    frame: Vec<u8>,
    pos: usize,
    command: u8,
    end_padding_after_drain: bool,
}

pub struct VisionConn {
    inner: VlessConn,
    user_uuid: [u8; UUID_LEN],
    reader: PaddingReader,
    padding_scratch: [u8; PADDING_SCRATCH_LEN],
    write_pending: Option<PendingWrite>,
    write_padding: bool,
    write_sent_uuid: bool,
    write_seen_tls: bool,
    write_direct_enabled: bool,
    /// The transport can switch writes to raw (plain TLS or REALITY over
    /// the socket).  Without it the uplink ends padding with END, which a
    /// Vision server accepts, instead of DIRECT (issue #495).
    raw_write_capable: bool,
    read_tls_filter: ServerHelloFilter,
    /// First-packet markers: the construction timestamp plus one-shot
    /// latches.  The first completed payload write and the first delivered
    /// read log the ms since construction, so a churn run can split the
    /// establish cost (`vless connect breakdown`) from the deferred request
    /// frame's flight to the server and back.
    created_at: Instant,
    logged_first_write: bool,
    logged_first_read: bool,
}

impl VisionConn {
    pub fn new(mut inner: VlessConn, user_uuid: [u8; UUID_LEN]) -> Self {
        let raw_write_capable = inner.supports_raw_passthrough();
        Self {
            inner,
            user_uuid,
            reader: PaddingReader::new(),
            padding_scratch: [0u8; PADDING_SCRATCH_LEN],
            write_pending: None,
            write_padding: true,
            write_sent_uuid: false,
            write_seen_tls: false,
            write_direct_enabled: false,
            raw_write_capable,
            read_tls_filter: ServerHelloFilter::new(),
            created_at: Instant::now(),
            logged_first_write: false,
            logged_first_read: false,
        }
    }

    fn drain_pending_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(pending) = &mut self.write_pending else {
            return Poll::Ready(Ok(()));
        };

        while pending.pos < pending.frame.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &pending.frame[pending.pos..])? {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(0) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vision: zero write during frame drain",
                    )));
                }
                Poll::Ready(n) => pending.pos += n,
            }
        }

        let pending = self.write_pending.take().expect("pending checked above");
        if pending.end_padding_after_drain {
            self.write_padding = false;
            if pending.command == COMMAND_PADDING_DIRECT {
                if !self.enable_inner_raw_write_passthrough() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "vision: DIRECT requested but transport cannot switch to raw passthrough",
                    )));
                }
                tracing::debug!("XTLS Vision direct write passthrough enabled");
            }
        }
        Poll::Ready(Ok(()))
    }

    fn build_write_frame(&mut self, buf: &[u8]) {
        let contains_tls_handshake = contains_tls_client_hello(buf);
        let starts_tls_app_data =
            buf.len() >= 3 && buf[0] == TLS_APPLICATION_DATA && buf[1] == TLS_MAJOR;
        if contains_tls_handshake {
            self.write_seen_tls = true;
        }

        let padding_tls = self.write_seen_tls;
        let mut command = COMMAND_PADDING_CONTINUE;
        let mut end_after_drain = false;
        if starts_tls_app_data && self.write_seen_tls {
            command = if self.write_direct_enabled && self.raw_write_capable {
                COMMAND_PADDING_DIRECT
            } else {
                if self.write_direct_enabled {
                    tracing::debug!("XTLS Vision: transport cannot write raw, sending END");
                }
                COMMAND_PADDING_END
            };
            end_after_drain = true;
        } else if !self.write_seen_tls && !contains_tls_handshake {
            command = COMMAND_PADDING_END;
            end_after_drain = true;
        }

        let frame = build_padding_frame(
            command,
            (!self.write_sent_uuid).then_some(&self.user_uuid),
            buf,
            padding_tls,
        );
        tracing::debug!(
            command,
            content_len = buf.len(),
            frame_len = frame.len(),
            padding_tls,
            contains_tls_handshake,
            starts_tls_app_data,
            "XTLS Vision write padding"
        );
        self.write_sent_uuid = true;
        self.write_pending = Some(PendingWrite {
            frame,
            pos: 0,
            command,
            end_padding_after_drain: end_after_drain,
        });
    }

    fn enable_inner_raw_read_passthrough(&mut self) -> bool {
        self.inner.enable_raw_read_passthrough()
    }

    fn enable_inner_raw_write_passthrough(&mut self) -> bool {
        self.inner.enable_raw_write_passthrough()
    }

    fn filter_server_tls(&mut self, chunk: &[u8]) {
        if !self.write_direct_enabled && self.read_tls_filter.observe(chunk) {
            self.write_direct_enabled = true;
            tracing::debug!("XTLS Vision found TLS 1.3, direct enabled");
        }
    }

    /// One-shot `first_write_ms` marker — the first caller payload bytes
    /// accepted by the inner stream (deferred VLESS header included).
    fn note_first_write(&mut self) {
        if !self.logged_first_write {
            self.logged_first_write = true;
            tracing::debug!(
                first_write_ms = self.created_at.elapsed().as_secs_f64() * 1000.0,
                "vision first payload write"
            );
        }
    }

    /// One-shot `first_read_ms` marker — the first server bytes delivered
    /// to the caller.
    fn note_first_read(&mut self) {
        if !self.logged_first_read {
            self.logged_first_read = true;
            tracing::debug!(
                first_read_ms = self.created_at.elapsed().as_secs_f64() * 1000.0,
                "vision first server data"
            );
        }
    }
}

fn contains_tls_client_hello(buf: &[u8]) -> bool {
    buf.windows(6)
        .any(|w| w[0] == TLS_HANDSHAKE && w[1] == TLS_MAJOR && w[5] == TLS_CLIENT_HELLO)
}

struct ServerHelloFilter {
    packets_left: usize,
    expected_len: Option<usize>,
    buffer: Vec<u8>,
    done: bool,
}

impl ServerHelloFilter {
    fn new() -> Self {
        Self {
            packets_left: TLS_FILTER_PACKETS,
            expected_len: None,
            buffer: Vec::new(),
            done: false,
        }
    }

    fn observe(&mut self, chunk: &[u8]) -> bool {
        if self.done || self.packets_left == 0 || chunk.is_empty() {
            return false;
        }
        self.packets_left -= 1;

        if self.expected_len.is_none() {
            self.buffer.extend_from_slice(chunk);
            let Some(pos) = find_tls_server_hello_start(&self.buffer) else {
                return false;
            };
            if pos > 0 {
                self.buffer.drain(..pos);
            }
            let record_len = u16::from_be_bytes([self.buffer[3], self.buffer[4]]) as usize;
            self.expected_len = Some(5 + record_len);
        } else {
            self.buffer.extend_from_slice(chunk);
        }

        let expected_len = self.expected_len.unwrap_or(self.buffer.len());
        if self.buffer.len() < expected_len {
            return false;
        }

        self.done = true;
        let hello = &self.buffer[..expected_len];
        let Some(cipher) = tls_server_hello_cipher_suite(hello) else {
            return false;
        };
        TLS13_CIPHER_SUITES.contains(&cipher)
            && hello
                .windows(TLS13_SUPPORTED_VERSIONS_EXT.len())
                .any(|w| w == TLS13_SUPPORTED_VERSIONS_EXT)
    }
}

fn find_tls_server_hello_start(buf: &[u8]) -> Option<usize> {
    buf.windows(6).position(|w| {
        w[0] == TLS_HANDSHAKE && w[1] == TLS_MAJOR && w[2] == TLS_MAJOR && w[5] == TLS_SERVER_HELLO
    })
}

fn tls_server_hello_cipher_suite(record: &[u8]) -> Option<u16> {
    if record.len() < 46 || !matches!(find_tls_server_hello_start(record), Some(0)) {
        return None;
    }
    let session_id_len = *record.get(43)? as usize;
    let cipher_offset = 44 + session_id_len;
    let bytes = record.get(cipher_offset..cipher_offset + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

impl AsyncRead for VisionConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match this.reader.phase() {
                PaddingReadPhase::Eof => return Poll::Ready(Ok(())),
                PaddingReadPhase::Through => {
                    let filled_before = buf.filled().len();
                    let poll = Pin::new(&mut this.inner).poll_read(cx, buf);
                    if matches!(poll, Poll::Ready(Ok(()))) && buf.filled().len() > filled_before {
                        this.note_first_read();
                    }
                    return poll;
                }
                PaddingReadPhase::Header { need_uuid } => {
                    while !this.reader.header_complete() {
                        let n = {
                            let mut rb = ReadBuf::new(this.reader.header_write_buf());
                            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                                Poll::Pending => return Poll::Pending,
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(())) => rb.filled().len(),
                            }
                        };
                        if n == 0 {
                            // Vision has no end-of-stream marker: a peer finishes
                            // by closing the transport, possibly mid-padding.
                            if this.reader.header_filled() == 0 && need_uuid {
                                tracing::debug!(
                                    "vision: EOF before first padding frame \
                                     (server closed without data)"
                                );
                            } else if this.reader.header_filled() > 0 {
                                tracing::debug!(
                                    partial = this.reader.header_filled(),
                                    "vision: EOF mid padding header (treated as clean close)"
                                );
                            }
                            this.reader.set_eof();
                            return Poll::Ready(Ok(()));
                        }
                        this.reader.note_header_bytes(n);
                    }

                    let header = match this.reader.finish_header() {
                        Ok(header) => header,
                        Err(other) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("vision: unknown padding command {other}"),
                            )));
                        }
                    };
                    if let Some(uuid) = header.uuid {
                        if uuid != this.user_uuid {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "vision: server responded with unknown UUID",
                            )));
                        }
                    }
                    tracing::debug!(
                        command = ?header.command,
                        content_len = header.content_len,
                        padding_len = header.padding_len,
                        need_uuid,
                        "XTLS Vision read padding"
                    );
                }
                PaddingReadPhase::Content {
                    remaining_content, ..
                } => {
                    if buf.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    let want = remaining_content.min(buf.remaining());
                    let filled_len = {
                        let dst = buf.initialize_unfilled_to(want);
                        let mut rb = ReadBuf::new(dst);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => rb.filled().len(),
                        }
                    };
                    if filled_len == 0 {
                        tracing::debug!(
                            remaining_content,
                            "vision: EOF mid padded content (treated as clean close)"
                        );
                        this.reader.set_eof();
                        return Poll::Ready(Ok(()));
                    }
                    let start = buf.filled().len();
                    buf.advance(filled_len);
                    this.reader.consume_content(filled_len);
                    this.filter_server_tls(&buf.filled()[start..start + filled_len]);
                    this.note_first_read();
                    return Poll::Ready(Ok(()));
                }
                PaddingReadPhase::Padding {
                    command,
                    mut remaining_padding,
                } => {
                    while remaining_padding > 0 {
                        let want = remaining_padding.min(this.padding_scratch.len());
                        let mut rb = ReadBuf::new(&mut this.padding_scratch[..want]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    tracing::debug!(
                                        command = ?command,
                                        remaining_padding,
                                        "vision: EOF mid padding (treated as clean close)"
                                    );
                                    this.reader.set_eof();
                                    return Poll::Ready(Ok(()));
                                }
                                this.reader.consume_padding(n);
                                remaining_padding -= n;
                            }
                        }
                    }

                    if command == PaddingCommand::Direct {
                        if !this.enable_inner_raw_read_passthrough() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::Unsupported,
                                "vision: server sent DIRECT but this transport cannot switch \
                                 reads to raw (Vision needs raw TCP with tls or REALITY)",
                            )));
                        }
                        tracing::debug!("XTLS Vision direct passthrough enabled");
                    } else if command == PaddingCommand::End {
                        // Server ended Vision padding without switching to DIRECT —
                        // reads stay TLS-encrypted for the connection's lifetime, so
                        // multi-record bulk decryption is permanently safe.
                        meow_transport::enable_bulk_read(&mut *this.inner.inner);
                    }
                    this.reader.complete_frame(command);
                }
            }
        }
    }
}

impl AsyncWrite for VisionConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        std::task::ready!(this.drain_pending_write(cx))?;

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !this.write_padding {
            let poll = Pin::new(&mut this.inner).poll_write(cx, buf);
            if matches!(poll, Poll::Ready(Ok(n)) if n > 0) {
                this.note_first_write();
            }
            return poll;
        }
        // The padding frame carries u16 content/padding length fields:
        // chunk large writes so those fields cannot wrap and
        // desynchronise the peer's vision decoder.
        let chunk_len = buf.len().min(16 * 1024);
        this.build_write_frame(&buf[..chunk_len]);
        // The frame is committed; hand `inner` what it accepts now and let the
        // next write/flush/shutdown drain any remainder. Returning `chunk_len`
        // here avoids ever reporting a stale `consumed > buf.len()` if a caller
        // cancels and retries with a smaller buffer.
        if let Poll::Ready(Err(e)) = this.drain_pending_write(cx) {
            return Poll::Ready(Err(e));
        }
        this.note_first_write();
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.drain_pending_write(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.drain_pending_write(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Unpin for VisionConn {}

impl ProxyConn for VisionConn {}

#[cfg(test)]
mod tests {
    use super::super::codec::PADDING_HEADER_LEN;
    use super::*;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    const UUID: [u8; UUID_LEN] = [0x11; UUID_LEN];
    const CLIENT_HELLO: [u8; 6] = [TLS_HANDSHAKE, TLS_MAJOR, 0x01, 0x00, 0x01, TLS_CLIENT_HELLO];
    const APP_DATA: [u8; 7] = [
        TLS_APPLICATION_DATA,
        TLS_MAJOR,
        TLS_MAJOR,
        0x00,
        0x02,
        b'h',
        b'i',
    ];

    /// A Vision conn over an in-memory pipe, which (like ws, gRPC or VLESS
    /// encryption) cannot switch to raw writes.
    fn vision_over_pipe() -> (VisionConn, tokio::io::DuplexStream) {
        let (client, server) = duplex(64 * 1024);
        let vless = VlessConn {
            inner: Box::new(client),
            response_pending: true,
            response_buf: [0; 2],
            response_pos: 0,
            response_addon: Vec::new(),
            header_pending: None,
            header_needs_flush: false,
        };
        (VisionConn::new(vless, UUID), server)
    }

    async fn read_frame(server: &mut tokio::io::DuplexStream, with_uuid: bool) -> (u8, Vec<u8>) {
        if with_uuid {
            let mut uuid = [0u8; UUID_LEN];
            server.read_exact(&mut uuid).await.unwrap();
            assert_eq!(uuid, UUID);
        }
        let mut head = [0u8; PADDING_HEADER_LEN - UUID_LEN];
        server.read_exact(&mut head).await.unwrap();
        let mut content = vec![0u8; u16::from_be_bytes([head[1], head[2]]) as usize];
        server.read_exact(&mut content).await.unwrap();
        let mut padding = vec![0u8; u16::from_be_bytes([head[3], head[4]]) as usize];
        server.read_exact(&mut padding).await.unwrap();
        (head[0], content)
    }

    /// The Vision request plus a server frame carrying the target's TLS 1.3
    /// ServerHello, which arms DIRECT for the next app-data write.
    async fn handshake_with_tls13_target(
        conn: &mut VisionConn,
        server: &mut tokio::io::DuplexStream,
    ) {
        conn.write_all(&CLIENT_HELLO).await.unwrap();
        let hello = tls13_server_hello(0x1301);
        let mut downlink = vec![0x00, 0x00];
        downlink.extend(build_padding_frame(
            COMMAND_PADDING_CONTINUE,
            Some(&UUID),
            &hello,
            true,
        ));
        server.write_all(&downlink).await.unwrap();
        let mut got = vec![0u8; hello.len()];
        conn.read_exact(&mut got).await.unwrap();
        assert_eq!(got, hello);
        assert!(conn.write_direct_enabled);
    }

    #[tokio::test]
    async fn uplink_direct_needs_a_raw_capable_transport() {
        let (mut conn, _server) = vision_over_pipe();
        assert!(!conn.raw_write_capable);
        conn.write_seen_tls = true;
        conn.write_direct_enabled = true;

        conn.build_write_frame(&APP_DATA);
        let pending = conn.write_pending.take().unwrap();
        assert_eq!(pending.command, COMMAND_PADDING_END);
        assert!(pending.end_padding_after_drain);

        conn.raw_write_capable = true;
        conn.build_write_frame(&APP_DATA);
        let pending = conn.write_pending.take().unwrap();
        assert_eq!(pending.command, COMMAND_PADDING_DIRECT);
        assert!(pending.end_padding_after_drain);
    }

    /// Issue #495: a TLS 1.3 target over a transport that cannot write raw
    /// used to fail the first app-data write with "DIRECT requested but
    /// transport cannot switch".  It must end padding and carry on.
    #[tokio::test]
    async fn tls13_target_over_non_raw_transport_ends_padding() {
        let (mut conn, mut server) = vision_over_pipe();
        handshake_with_tls13_target(&mut conn, &mut server).await;

        conn.write_all(&APP_DATA).await.unwrap();
        conn.write_all(b"tail").await.unwrap();
        conn.flush().await.unwrap();

        assert_eq!(
            read_frame(&mut server, true).await,
            (COMMAND_PADDING_CONTINUE, CLIENT_HELLO.to_vec())
        );
        assert_eq!(
            read_frame(&mut server, false).await,
            (COMMAND_PADDING_END, APP_DATA.to_vec())
        );
        let mut tail = [0u8; 4];
        server.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"tail");
    }

    #[tokio::test]
    async fn downlink_direct_over_non_raw_transport_is_a_clear_error() {
        let (mut conn, mut server) = vision_over_pipe();
        handshake_with_tls13_target(&mut conn, &mut server).await;

        let direct = build_padding_frame(COMMAND_PADDING_DIRECT, None, &APP_DATA, true);
        server.write_all(&direct).await.unwrap();
        let mut got = [0u8; APP_DATA.len()];
        conn.read_exact(&mut got).await.unwrap();
        assert_eq!(got, APP_DATA);
        let err = conn.read(&mut [0u8; 8]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }

    /// Vision has no end-of-stream frame: peers terminate by closing the
    /// transport, possibly while the downlink is still padded.  Xray and
    /// mihomo surface that as io.EOF; erroring here would make the relay
    /// skip the graceful half-close (shutdown + linger) and drop the
    /// inbound socket abruptly.
    #[tokio::test]
    async fn eof_between_padding_frames_is_a_clean_eof() {
        let (mut conn, mut server) = vision_over_pipe();
        let mut downlink = vec![0x00, 0x00];
        downlink.extend(build_padding_frame(
            COMMAND_PADDING_CONTINUE,
            Some(&UUID),
            b"payload",
            false,
        ));
        server.write_all(&downlink).await.unwrap();

        let mut got = [0u8; 7];
        conn.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"payload");

        drop(server);
        assert_eq!(conn.read(&mut [0u8; 8]).await.unwrap(), 0);
    }

    /// A server that closes after the bare VLESS response header — before
    /// any padding frame — is still a normal termination (born-dead conn).
    #[tokio::test]
    async fn eof_before_first_padding_frame_is_a_clean_eof() {
        let (mut conn, mut server) = vision_over_pipe();
        server.write_all(&[0x00, 0x00]).await.unwrap();
        drop(server);
        assert_eq!(conn.read(&mut [0u8; 8]).await.unwrap(), 0);
    }

    /// A FIN landing mid-frame likewise ends the stream cleanly: the bytes
    /// already decoded are delivered and the next read observes EOF.
    #[tokio::test]
    async fn eof_mid_padded_content_is_a_clean_eof() {
        let (mut conn, mut server) = vision_over_pipe();
        let mut downlink = vec![0x00, 0x00];
        downlink.extend_from_slice(&UUID);
        downlink.push(COMMAND_PADDING_CONTINUE);
        downlink.extend_from_slice(&100u16.to_be_bytes()); // claims 100 B content
        downlink.extend_from_slice(&0u16.to_be_bytes()); // no padding
        downlink.extend_from_slice(b"only-7b");
        server.write_all(&downlink).await.unwrap();

        let mut got = [0u8; 7];
        conn.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"only-7b");

        drop(server);
        assert_eq!(conn.read(&mut [0u8; 8]).await.unwrap(), 0);
    }

    /// Same for a FIN landing mid-header: the partial header bytes are
    /// undeliverable framing, the conn still ends as a clean EOF.
    #[tokio::test]
    async fn eof_mid_padding_header_is_a_clean_eof() {
        let (mut conn, mut server) = vision_over_pipe();
        let mut downlink = vec![0x00, 0x00];
        downlink.extend_from_slice(&UUID);
        downlink.extend_from_slice(&[COMMAND_PADDING_CONTINUE, 0x00]); // 2 of 5 header bytes
        server.write_all(&downlink).await.unwrap();

        drop(server);
        assert_eq!(conn.read(&mut [0u8; 8]).await.unwrap(), 0);
    }

    /// And mid-padding-bytes: all content was delivered, the truncated
    /// padding run still ends as clean EOF.
    #[tokio::test]
    async fn eof_mid_padding_bytes_is_a_clean_eof() {
        let (mut conn, mut server) = vision_over_pipe();
        let mut downlink = vec![0x00, 0x00];
        downlink.extend_from_slice(&UUID);
        downlink.push(COMMAND_PADDING_CONTINUE);
        downlink.extend_from_slice(&4u16.to_be_bytes()); // 4 B content
        downlink.extend_from_slice(&50u16.to_be_bytes()); // claims 50 B padding
        downlink.extend_from_slice(b"data");
        downlink.extend_from_slice(&[0u8; 20]); // only 20 of 50 padding bytes
        server.write_all(&downlink).await.unwrap();

        let mut got = [0u8; 4];
        conn.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"data");

        drop(server);
        assert_eq!(conn.read(&mut [0u8; 8]).await.unwrap(), 0);
    }

    /// EOF is latched: further reads stay EOF without re-emitting the
    /// mid-frame debug note.
    #[tokio::test]
    async fn eof_is_latched_for_repeated_reads() {
        let (mut conn, mut server) = vision_over_pipe();
        server.write_all(&[0x00, 0x00]).await.unwrap();
        drop(server);
        assert_eq!(conn.read(&mut [0u8; 8]).await.unwrap(), 0);
        assert_eq!(conn.read(&mut [0u8; 8]).await.unwrap(), 0);
    }

    #[test]
    fn padding_frame_with_uuid_matches_mihomo_layout() {
        let content = b"\x16\x03\x01\x00\x01\x01";
        let frame = build_padding_frame(COMMAND_PADDING_CONTINUE, Some(&UUID), content, true);

        assert_eq!(&frame[..UUID_LEN], &UUID);
        assert_eq!(frame[UUID_LEN], COMMAND_PADDING_CONTINUE);

        let content_len = u16::from_be_bytes([frame[UUID_LEN + 1], frame[UUID_LEN + 2]]) as usize;
        let padding_len = u16::from_be_bytes([frame[UUID_LEN + 3], frame[UUID_LEN + 4]]) as usize;

        assert_eq!(content_len, content.len());
        assert_eq!(
            &frame[PADDING_HEADER_LEN..PADDING_HEADER_LEN + content.len()],
            content
        );
        assert_eq!(
            frame.len(),
            PADDING_HEADER_LEN + content.len() + padding_len
        );
        assert!(padding_len >= 900 - content.len());
        assert!(padding_len < 1400 - content.len());
    }

    #[test]
    fn padding_frame_without_uuid_uses_short_header() {
        let content = b"abc";
        let frame = build_padding_frame(COMMAND_PADDING_END, None, content, false);

        assert_eq!(frame[0], COMMAND_PADDING_END);
        let content_len = u16::from_be_bytes([frame[1], frame[2]]) as usize;
        let padding_len = u16::from_be_bytes([frame[3], frame[4]]) as usize;

        assert_eq!(content_len, content.len());
        assert_eq!(&frame[5..8], content);
        assert_eq!(frame.len(), 5 + content.len() + padding_len);
        assert!(padding_len < 256);
    }

    #[test]
    fn detects_client_hello_inside_vless_prefixed_payload() {
        let mut payload = vec![0u8; 56];
        payload.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x01, 0x01]);

        assert!(contains_tls_client_hello(&payload));
        assert!(!contains_tls_client_hello(b"GET / HTTP/1.1\r\n"));
    }

    #[test]
    fn server_hello_filter_detects_tls13() {
        let mut filter = ServerHelloFilter::new();

        assert!(filter.observe(&tls13_server_hello(0x1301)));
    }

    #[test]
    fn server_hello_filter_handles_fragmented_record_header() {
        let hello = tls13_server_hello(0x1301);
        let mut filter = ServerHelloFilter::new();

        assert!(!filter.observe(&hello[..3]));
        assert!(filter.observe(&hello[3..]));
    }

    #[test]
    fn server_hello_filter_rejects_non_tls13_cipher() {
        let mut filter = ServerHelloFilter::new();

        assert!(!filter.observe(&tls13_server_hello(0xc02f)));
    }

    fn tls13_server_hello(cipher_suite: u16) -> Vec<u8> {
        let supported_versions = TLS13_SUPPORTED_VERSIONS_EXT;
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x42; 32]);
        body.push(0);
        body.extend_from_slice(&cipher_suite.to_be_bytes());
        body.push(0);
        body.extend_from_slice(&(supported_versions.len() as u16).to_be_bytes());
        body.extend_from_slice(&supported_versions);

        let mut handshake = Vec::new();
        handshake.push(TLS_SERVER_HELLO);
        handshake.extend_from_slice(&[
            ((body.len() >> 16) & 0xff) as u8,
            ((body.len() >> 8) & 0xff) as u8,
            (body.len() & 0xff) as u8,
        ]);
        handshake.extend_from_slice(&body);

        let mut record = Vec::new();
        record.extend_from_slice(&[
            TLS_HANDSHAKE,
            TLS_MAJOR,
            TLS_MAJOR,
            ((handshake.len() >> 8) & 0xff) as u8,
            (handshake.len() & 0xff) as u8,
        ]);
        record.extend_from_slice(&handshake);
        record
    }

    #[tokio::test]
    async fn poll_write_commits_frame_without_returning_stale_larger_len() {
        // Tiny duplex buffer (64 bytes) so the first padded frame (>900 bytes)
        // cannot drain completely in a single poll.
        let (client, mut server) = duplex(64);
        let vless = VlessConn {
            inner: Box::new(client),
            response_pending: true,
            response_buf: [0; 2],
            response_pos: 0,
            response_addon: Vec::new(),
            header_pending: None,
            header_needs_flush: false,
        };
        let mut conn = VisionConn::new(vless, UUID);

        // First write commits the 6-byte ClientHello frame immediately even
        // though the 64-byte pipe backpressures the padded wire frame.
        let n1 = conn.write(&CLIENT_HELLO).await.unwrap();
        assert_eq!(n1, CLIENT_HELLO.len());

        // Drain the pipe concurrently while writing a smaller 2-byte payload;
        // `write_all` would panic if `poll_write` ever returned the previous
        // larger `consumed` length.
        let reader = tokio::spawn(async move {
            let f1 = read_frame(&mut server, true).await;
            let f2 = read_frame(&mut server, false).await;
            (f1, f2)
        });
        conn.write_all(b"ok").await.unwrap();
        conn.flush().await.unwrap();
        let (f1, f2) = reader.await.unwrap();
        assert_eq!(f1, (COMMAND_PADDING_CONTINUE, CLIENT_HELLO.to_vec()));
        assert_eq!(f2, (COMMAND_PADDING_CONTINUE, b"ok".to_vec()));
    }
}
