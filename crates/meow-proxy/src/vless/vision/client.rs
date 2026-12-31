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
    COMMAND_PADDING_DIRECT, COMMAND_PADDING_END, PADDING_SCRATCH_LEN, TLS_APPLICATION_DATA,
    TLS_FILTER_PACKETS, TLS_MAJOR, UUID_LEN,
};
use super::filter::TlsInspector;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VisionClientMode {
    Tcp,
    #[cfg(any(feature = "mux", test))]
    Mux,
}

fn write_terminated_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "vision: write side terminated after a failed DIRECT switch",
    )
}

struct PendingWrite {
    frame: Vec<u8>,
    pos: usize,
    command: u8,
    end_padding_after_drain: bool,
}

pub struct VisionConn {
    inner: VlessConn,
    user_uuid: [u8; UUID_LEN],
    mode: VisionClientMode,
    reader: PaddingReader,
    inspector: TlsInspector,
    padding_scratch: [u8; PADDING_SCRATCH_LEN],
    write_pending: Option<PendingWrite>,
    write_padding: bool,
    write_sent_uuid: bool,
    write_direct_enabled: bool,
    write_terminated: bool,
    tls_non_appdata_writes: u8,
    /// The immediate record layer (TLS, REALITY or VLESS Encryption) can
    /// switch writes to DIRECT. Otherwise the uplink uses END, which a
    /// Vision server accepts, instead of DIRECT (issue #495).
    raw_write_capable: bool,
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
    pub fn new(inner: VlessConn, user_uuid: [u8; UUID_LEN]) -> Self {
        Self::with_mode(inner, user_uuid, VisionClientMode::Tcp)
    }

    /// Construct a Vision client wrapper for a multiplexed / XUDP session:
    /// padding runs with TLS inspection and DIRECT permanently disabled so
    /// framed mux/UDP payloads can never trigger DIRECT or trap padding in
    /// `CONTINUE`.
    #[cfg(any(feature = "mux", test))]
    pub fn new_mux(inner: VlessConn, user_uuid: [u8; UUID_LEN]) -> Self {
        Self::with_mode(inner, user_uuid, VisionClientMode::Mux)
    }

    fn with_mode(mut inner: VlessConn, user_uuid: [u8; UUID_LEN], mode: VisionClientMode) -> Self {
        let raw_write_capable = mode == VisionClientMode::Tcp && inner.supports_raw_passthrough();
        if mode != VisionClientMode::Tcp {
            meow_transport::enable_bulk_read(&mut *inner.inner);
        }
        Self {
            inner,
            user_uuid,
            mode,
            reader: PaddingReader::new(),
            inspector: TlsInspector::new(),
            padding_scratch: [0u8; PADDING_SCRATCH_LEN],
            write_pending: None,
            write_padding: true,
            write_sent_uuid: false,
            write_direct_enabled: false,
            write_terminated: false,
            tls_non_appdata_writes: 0,
            raw_write_capable,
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

        if pending.command == COMMAND_PADDING_DIRECT {
            // Finish the last padded record before switching the write side
            // of TLS, REALITY or VLESS Encryption to passthrough.
            std::task::ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
        }

        let pending = self.write_pending.take().expect("pending checked above");
        if pending.end_padding_after_drain {
            if pending.command == COMMAND_PADDING_DIRECT {
                if !self.enable_inner_raw_write_passthrough() {
                    self.write_terminated = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "vision: DIRECT requested but transport cannot switch to raw passthrough",
                    )));
                }
                tracing::debug!("XTLS Vision direct write passthrough enabled");
            }
            self.write_padding = false;
        }
        Poll::Ready(Ok(()))
    }

    fn build_write_frame(&mut self, buf: &[u8]) {
        let (command, end_after_drain, padding_tls) = match self.mode {
            #[cfg(any(feature = "mux", test))]
            VisionClientMode::Mux => (COMMAND_PADDING_END, true, false),
            VisionClientMode::Tcp => {
                self.inspector.observe_client_stream(buf);
                let is_tls = self.inspector.is_tls();
                let starts_tls_app_data =
                    buf.len() >= 3 && buf[0] == TLS_APPLICATION_DATA && buf[1] == TLS_MAJOR;

                let mut command = COMMAND_PADDING_CONTINUE;
                let mut end_after_drain = false;
                if starts_tls_app_data && is_tls {
                    command = if self.write_direct_enabled && self.raw_write_capable {
                        COMMAND_PADDING_DIRECT
                    } else {
                        if self.write_direct_enabled {
                            tracing::debug!("XTLS Vision: transport cannot write raw, sending END");
                        }
                        COMMAND_PADDING_END
                    };
                    end_after_drain = true;
                } else if !is_tls
                    && (self.inspector.client_definitely_not_tls()
                        || self.inspector.packets_left() == 0)
                {
                    command = COMMAND_PADDING_END;
                    end_after_drain = true;
                } else if is_tls {
                    self.tls_non_appdata_writes = self.tls_non_appdata_writes.saturating_add(1);
                    if usize::from(self.tls_non_appdata_writes) >= TLS_FILTER_PACKETS {
                        command = COMMAND_PADDING_END;
                        end_after_drain = true;
                    }
                }
                (command, end_after_drain, is_tls)
            }
        };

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
        if self.mode == VisionClientMode::Tcp && !self.write_direct_enabled {
            self.inspector.observe_server_stream(chunk);
            if self.inspector.enable_xtls() {
                self.write_direct_enabled = true;
                tracing::debug!("XTLS Vision found TLS 1.3, direct enabled");
            }
        }
    }

    fn note_first_write(&mut self) {
        if !self.logged_first_write {
            self.logged_first_write = true;
            tracing::debug!(
                first_write_ms = self.created_at.elapsed().as_secs_f64() * 1000.0,
                "vision first payload write"
            );
        }
    }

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
                        if this.mode != VisionClientMode::Tcp {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "vision: server sent DIRECT on a mux/XUDP stream",
                            )));
                        }
                        if !this.enable_inner_raw_read_passthrough() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::Unsupported,
                                "vision: server sent DIRECT but the current record layer \
                                 cannot switch reads to passthrough",
                            )));
                        }
                        tracing::debug!("XTLS Vision direct passthrough enabled");
                    } else if command == PaddingCommand::End {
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
        if this.write_terminated {
            return Poll::Ready(Err(write_terminated_error()));
        }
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
        if self.write_terminated {
            return Poll::Ready(Err(write_terminated_error()));
        }
        std::task::ready!(self.drain_pending_write(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_terminated {
            return Poll::Ready(Err(write_terminated_error()));
        }
        std::task::ready!(self.drain_pending_write(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Unpin for VisionConn {}

impl ProxyConn for VisionConn {
    fn can_split(&self) -> bool {
        self.reader.phase() == PaddingReadPhase::Through
            && !self.write_padding
            && self.write_pending.is_none()
            && !self.write_terminated
            && !self.inner.response_pending
            && self.inner.can_split()
    }

    fn into_split(self: Box<Self>) -> Option<meow_common::SplitConn> {
        if !self.can_split() {
            return None;
        }
        Box::new(self.inner).into_split()
    }
}

#[cfg(test)]
mod tests {
    use super::super::codec::{
        PADDING_HEADER_LEN, TLS13_SUPPORTED_VERSIONS_EXT, TLS_CLIENT_HELLO, TLS_HANDSHAKE,
        TLS_SERVER_HELLO,
    };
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

    /// A bare in-memory pipe has no record layer that can switch to DIRECT.
    fn vision_over_pipe() -> (VisionConn, tokio::io::DuplexStream) {
        let (client, server) = duplex(64 * 1024);
        (vision_over(Box::new(client)), server)
    }

    fn vision_over(inner: Box<dyn meow_transport::Stream>) -> VisionConn {
        let vless = VlessConn {
            inner,
            response_pending: true,
            response_buf: [0; 2],
            response_pos: 0,
            response_addon: Vec::new(),
            header_pending: None,
            header_needs_flush: false,
            header_write_pending: false,
            header_waiters: None,
            pending_coalesced: None,
            header_only_pending: false,
            pending_payload: None,
            pending_payload_accepted: 0,
            consumed_payload: None,
        };
        VisionConn::new(vless, UUID)
    }

    async fn read_frame(server: &mut (impl AsyncRead + Unpin), with_uuid: bool) -> (u8, Vec<u8>) {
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
        server: &mut (impl AsyncWrite + Unpin),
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

    #[cfg(feature = "vless-encryption")]
    async fn encrypted_pair(mode: u32) -> (VisionConn, Box<dyn meow_transport::Stream>) {
        use crate::vless::encryption::{
            server::{ServerInstance, ServerKey},
            ClientInstance,
        };
        use meow_transport::tls::server::{TlsServer, TlsServerConfig};
        use meow_transport::tls::{TlsConfig, TlsLayer};
        use meow_transport::Transport;
        use sha2::{Digest, Sha256};

        // A real outer TLS stream can itself switch to raw I/O. The peer
        // keeps using TLS, so accidentally switching both layers breaks I/O.
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let tls_server = TlsServer::new(&TlsServerConfig {
            certificate_chain_pem: cert.cert.pem().into_bytes(),
            private_key_pem: cert.key_pair.serialize_pem().into_bytes(),
            alpn: Vec::new(),
        })
        .unwrap();
        let tls_client = TlsLayer::new(&TlsConfig {
            cert_pin: Some(Sha256::digest(cert.cert.der()).into()),
            ..TlsConfig::new("localhost")
        })
        .unwrap();
        let (a, b) = duplex(64 * 1024);
        let (a, b) = tokio::join!(
            tls_client.connect(Box::new(a)),
            tls_server.accept(Box::new(b))
        );

        let key = ServerKey::new_x25519();
        let client = ClientInstance::init(vec![key.public_bytes()], mode, 0, "").unwrap();
        let server = ServerInstance::init(vec![key], mode, 0, 0, "").unwrap();
        let (c, s) = tokio::join!(client.handshake(a.unwrap()), server.handshake(b.unwrap()));
        (vision_over(c.unwrap()), s.unwrap())
    }

    // The peer can switch reads before we have sent a DIRECT frame. The
    // first read succeeds even on a broken implementation. It is the next
    // read (after the frame's padding) that used to return Unsupported.
    #[cfg(feature = "vless-encryption")]
    #[tokio::test]
    async fn vision_direct_over_encryption_can_start_on_the_downlink() {
        let (mut conn, mut server) = encrypted_pair(0).await;
        handshake_with_tls13_target(&mut conn, &mut server).await;
        let mut last = build_padding_frame(COMMAND_PADDING_DIRECT, None, &APP_DATA, true);
        last.extend_from_slice(b"tail");
        server.write_all(&last).await.unwrap();
        server.shutdown().await.unwrap();

        let mut first = [0; APP_DATA.len()];
        conn.read_exact(&mut first).await.unwrap();
        assert_eq!(first, APP_DATA);
        let mut rest = Vec::new();
        conn.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"tail");

        // The uplink still owes the peer an encrypted Vision frame.
        assert_eq!(
            read_frame(&mut server, true).await.0,
            COMMAND_PADDING_CONTINUE
        );
        conn.write_all(&APP_DATA).await.unwrap();
        conn.flush().await.unwrap();
        assert_eq!(
            read_frame(&mut server, false).await,
            (COMMAND_PADDING_DIRECT, APP_DATA.to_vec())
        );
    }

    #[cfg(feature = "vless-encryption")]
    #[tokio::test]
    async fn vision_direct_over_encryption_hands_off_one_layer_in_each_direction() {
        use crate::vless::encryption::EncryptedStream;
        for (mode, buffered) in [(0, false), (1, true)] {
            let (mut conn, mut server) = encrypted_pair(mode).await;
            assert!(!conn.enable_inner_raw_read_passthrough());
            assert!(!conn.enable_inner_raw_write_passthrough());
            handshake_with_tls13_target(&mut conn, &mut server).await;
            assert_eq!(
                read_frame(&mut server, true).await,
                (COMMAND_PADDING_CONTINUE, CLIENT_HELLO.to_vec())
            );
            conn.write_all(&APP_DATA).await.unwrap();
            conn.flush().await.unwrap();
            assert_eq!(
                read_frame(&mut server, false).await,
                (COMMAND_PADDING_DIRECT, APP_DATA.to_vec())
            );

            // The downlink is still encrypted after the uplink switched.
            let mut last = build_padding_frame(COMMAND_PADDING_DIRECT, None, &APP_DATA, true);
            if buffered {
                last.extend_from_slice(b"tail");
            }
            server.write_all(&last).await.unwrap();
            server.flush().await.unwrap();
            let mut transport = <dyn meow_transport::Stream>::into_any(server)
                .downcast::<EncryptedStream>()
                .unwrap()
                .into_test_transport();
            transport.write_all(b"next").await.unwrap();
            transport.shutdown().await.unwrap();
            let mut got = Vec::new();
            conn.read_to_end(&mut got).await.unwrap();
            let suffix: &[u8] = if buffered { b"tailnext" } else { b"next" };
            assert_eq!(got, [APP_DATA.as_slice(), suffix].concat());

            // A read half-close must not terminate the other direction.
            conn.write_all(&APP_DATA).await.unwrap();
            conn.shutdown().await.unwrap();
            got.clear();
            transport.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, APP_DATA);
        }
    }

    #[cfg(feature = "vless-encryption")]
    #[tokio::test]
    async fn vision_direct_never_skips_the_random_mode_header_mask() {
        let (mut conn, mut server) = encrypted_pair(2).await;
        handshake_with_tls13_target(&mut conn, &mut server).await;
        conn.write_all(&APP_DATA).await.unwrap();
        conn.flush().await.unwrap();
        assert_eq!(
            read_frame(&mut server, true).await.0,
            COMMAND_PADDING_CONTINUE
        );
        assert_eq!(read_frame(&mut server, false).await.0, COMMAND_PADDING_END);
        let direct = build_padding_frame(COMMAND_PADDING_DIRECT, None, &APP_DATA, true);
        server.write_all(&direct).await.unwrap();
        server.shutdown().await.unwrap();
        let err = conn.read_to_end(&mut Vec::new()).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }

    #[tokio::test]
    async fn uplink_direct_needs_a_raw_capable_transport() {
        let (mut conn, _server) = vision_over_pipe();
        assert!(!conn.raw_write_capable);
        conn.inspector.observe_client_stream(&CLIENT_HELLO);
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
    fn split_client_hello_prefix_still_recognized_without_false_end() {
        let (mut conn, _server) = vision_over_pipe();
        conn.build_write_frame(&CLIENT_HELLO[..3]);
        let f1 = conn.write_pending.take().unwrap();
        assert_eq!(f1.command, COMMAND_PADDING_CONTINUE);
        assert!(!f1.end_padding_after_drain);

        conn.build_write_frame(&CLIENT_HELLO[3..]);
        let f2 = conn.write_pending.take().unwrap();
        assert_eq!(f2.command, COMMAND_PADDING_CONTINUE);
        assert!(conn.inspector.is_tls());
    }

    #[tokio::test]
    async fn mux_mode_never_sniffs_tls_or_emits_direct() {
        let (client, mut server) = duplex(64 * 1024);
        let vless = VlessConn {
            inner: Box::new(client),
            response_pending: true,
            response_buf: [0; 2],
            response_pos: 0,
            response_addon: Vec::new(),
            header_pending: None,
            header_needs_flush: false,
            header_write_pending: false,
            header_waiters: None,
            pending_coalesced: None,
            header_only_pending: false,
            pending_payload: None,
            pending_payload_accepted: 0,
            consumed_payload: None,
        };
        let mut conn = VisionConn::new_mux(vless, UUID);
        // Pretend transport is raw-capable; Mux mode must still refuse DIRECT.
        conn.raw_write_capable = true;

        // First write carries a coalesced Mux.Cool New + TLS ClientHello payload.
        let mut mux_payload = vec![0x00, 0x0b, 0x00, 0x01, 0x01, 0x00, 0x02];
        mux_payload.extend_from_slice(&CLIENT_HELLO);
        conn.write_all(&mux_payload).await.unwrap();
        conn.flush().await.unwrap();
        assert!(!conn.write_padding, "Mux mode must exit padding on frame 1");
        assert!(!conn.write_direct_enabled);

        let (cmd, content) = read_frame(&mut server, true).await;
        assert_eq!(cmd, COMMAND_PADDING_END);
        assert_eq!(content, mux_payload);

        // Even if the server sends a TLS 1.3 ServerHello inside downlink content,
        // Mux mode must never arm DIRECT.
        let hello = tls13_server_hello(0x1301);
        let mut downlink = vec![0x00, 0x00];
        downlink.extend(build_padding_frame(
            COMMAND_PADDING_END,
            Some(&UUID),
            &hello,
            false,
        ));
        server.write_all(&downlink).await.unwrap();
        let mut got = vec![0u8; hello.len()];
        conn.read_exact(&mut got).await.unwrap();
        assert_eq!(got, hello);
        assert!(!conn.write_direct_enabled);

        // A server attempting DIRECT on a Mux/XUDP stream must be rejected as InvalidData.
        let (client2, mut server2) = duplex(64 * 1024);
        let vless2 = VlessConn {
            inner: Box::new(client2),
            response_pending: true,
            response_buf: [0; 2],
            response_pos: 0,
            response_addon: Vec::new(),
            header_pending: None,
            header_needs_flush: false,
            header_write_pending: false,
            header_waiters: None,
            pending_coalesced: None,
            header_only_pending: false,
            pending_payload: None,
            pending_payload_accepted: 0,
            consumed_payload: None,
        };
        let mut mux_conn = VisionConn::new_mux(vless2, UUID);
        let mut bad_downlink = vec![0x00, 0x00];
        bad_downlink.extend(build_padding_frame(
            COMMAND_PADDING_DIRECT,
            Some(&UUID),
            &APP_DATA,
            false,
        ));
        server2.write_all(&bad_downlink).await.unwrap();
        let mut got_app = vec![0u8; APP_DATA.len()];
        mux_conn.read_exact(&mut got_app).await.unwrap();
        let err = mux_conn.read(&mut [0u8; 8]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn failed_direct_raw_switch_latches_write_terminated() {
        let (mut conn, _server) = vision_over_pipe();
        conn.inspector.observe_client_stream(&CLIENT_HELLO);
        conn.write_direct_enabled = true;
        conn.raw_write_capable = true;

        let err = conn.write_all(&APP_DATA).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(conn.write_terminated);
        assert!(conn.write_padding);
        assert!(!conn.can_split());

        let err2 = conn.write_all(b"after-failure").await.unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn inspector_detects_tls13_and_handles_fragmented_header() {
        let hello = tls13_server_hello(0x1301);
        let mut inspector = TlsInspector::new();
        inspector.observe_server_stream(&hello[..3]);
        assert!(!inspector.enable_xtls());
        inspector.observe_server_stream(&hello[3..]);
        assert!(inspector.enable_xtls());

        let mut bad = TlsInspector::new();
        bad.observe_server_stream(&tls13_server_hello(0xc02f));
        assert!(!bad.enable_xtls());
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
            header_write_pending: false,
            header_waiters: None,
            pending_coalesced: None,
            header_only_pending: false,
            pending_payload: None,
            pending_payload_accepted: 0,
            consumed_payload: None,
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
