use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{
    HeaderStripper, ObfsWriteBuf, TlsAppDataReader, TLS_CHUNK_SIZE, TLS_FIRST_RESPONSE_DISCARD,
};

/// Caps unauthenticated ClientHello bodies (16 KiB TLS limit + 1 KiB headroom) to bound pre-allocation.
const MAX_CLIENT_HELLO_RECORD: usize = TLS_CHUNK_SIZE + 1024;
const INITIAL_HELLO_RESERVE_CAP: usize = 4096;

pub struct HttpObfsServer<S> {
    inner: S,
    stripper: HeaderStripper,
    first_response: bool,
    write_buf: ObfsWriteBuf,
}

impl<S> HttpObfsServer<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            stripper: HeaderStripper::new(
                "obfs-server http: peer closed before request headers",
                "obfs-server http: request header exceeds limit",
            ),
            first_response: true,
            write_buf: ObfsWriteBuf::new("obfs-server"),
        }
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

/// Arbitrary headers mimicked for passive observers; clients strip up to `\r\n\r\n`.
fn http_response_header() -> &'static [u8] {
    b"HTTP/1.1 101 Switching Protocols\r\n\
      Server: nginx\r\n\
      Upgrade: websocket\r\n\
      Connection: Upgrade\r\n\
      \r\n"
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for HttpObfsServer<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write_buf.drive_drain_from_read(&mut this.inner, cx);
        this.stripper.poll_read(&mut this.inner, cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HttpObfsServer<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        ready!(this.write_buf.poll_drain_write_side(&mut this.inner, cx))?;

        if this.first_response {
            this.first_response = false;
            let header = http_response_header();
            this.write_buf.clear_for_stage();
            this.write_buf.buf.reserve(header.len() + buf.len());
            this.write_buf.buf.extend_from_slice(header);
            this.write_buf.buf.extend_from_slice(buf);
            if let Poll::Ready(Err(e)) =
                this.write_buf.poll_drain_opportunistic(&mut this.inner, cx)
            {
                return Poll::Ready(Err(e));
            }
            Poll::Ready(Ok(buf.len()))
        } else {
            Pin::new(&mut this.inner).poll_write(cx, buf)
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.write_buf.poll_drain_write_side(&mut this.inner, cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.write_buf.poll_drain_write_side(&mut this.inner, cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

pub struct TlsObfsServer<S> {
    inner: S,
    read_phase: TlsServerReadPhase,
    hello_buf: Vec<u8>,
    leftover: Vec<u8>,
    leftover_off: usize,
    hello_header_buf: [u8; 5],
    hello_header_progress: usize,
    app_reader: TlsAppDataReader,
    first_response: bool,
    write_buf: ObfsWriteBuf,
}

#[derive(Debug, Clone, Copy)]
enum TlsServerReadPhase {
    HelloHeader,
    HelloBody(usize),
    AppData,
}

impl<S> TlsObfsServer<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            read_phase: TlsServerReadPhase::HelloHeader,
            hello_buf: Vec::new(),
            leftover: Vec::new(),
            leftover_off: 0,
            hello_header_buf: [0u8; 5],
            hello_header_progress: 0,
            app_reader: TlsAppDataReader::new_at_record_header("obfs-server tls"),
            first_response: true,
            write_buf: ObfsWriteBuf::new("obfs-server"),
        }
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

/// 105-byte TLS 1.2 prefix matching `obfs-server` (ServerHello 0..96, ChangeCipherSpec 96..102, AppData hdr 102..105),
/// required for both `TlsObfs` 105-byte discard and C `obfs-local` record framing.
static TLS_FAKE_RESPONSE_PREFIX: [u8; TLS_FIRST_RESPONSE_DISCARD] = {
    let mut buf = [0u8; TLS_FIRST_RESPONSE_DISCARD];
    // Record 1: Handshake (0x16), TLS 1.2, 91 B
    buf[0] = 0x16;
    buf[1] = 0x03;
    buf[2] = 0x03;
    buf[3] = 0x00;
    buf[4] = 0x5b;
    // ServerHello (0x02), 87 B, TLS 1.2
    buf[5] = 0x02;
    buf[6] = 0x00;
    buf[7] = 0x00;
    buf[8] = 0x57;
    buf[9] = 0x03;
    buf[10] = 0x03;
    let mut i = 11;
    while i < 43 {
        buf[i] = (i as u8).wrapping_mul(37).wrapping_add(13);
        i += 1;
    }
    buf[43] = 0x20;
    let mut j = 44;
    while j < 76 {
        buf[j] = (j as u8).wrapping_mul(53).wrapping_add(7);
        j += 1;
    }
    // cipher_suite 0xcca8, comp 0x00, extensions (81..96): renegotiation_info, ec_point_formats, extended_master_secret
    buf[76] = 0xcc;
    buf[77] = 0xa8;
    buf[78] = 0x00;
    buf[79] = 0x00;
    buf[80] = 0x0f;
    buf[81] = 0xff;
    buf[82] = 0x01;
    buf[83] = 0x00;
    buf[84] = 0x01;
    buf[85] = 0x00;
    buf[86] = 0x00;
    buf[87] = 0x0b;
    buf[88] = 0x00;
    buf[89] = 0x02;
    buf[90] = 0x01;
    buf[91] = 0x00;
    buf[92] = 0x00;
    buf[93] = 0x17;
    buf[94] = 0x00;
    buf[95] = 0x00;
    // Record 2: ChangeCipherSpec (96..102)
    buf[96] = 0x14;
    buf[97] = 0x03;
    buf[98] = 0x03;
    buf[99] = 0x00;
    buf[100] = 0x01;
    buf[101] = 0x01;
    // Record 3: ApplicationData prefix (102..105)
    buf[102] = 0x17;
    buf[103] = 0x03;
    buf[104] = 0x03;
    buf
};

/// Extracts `session_ticket` (0x0023) via dynamic TLV parsing to support any cipher/extension layout.
fn extract_client_hello_session_ticket(body: &[u8]) -> io::Result<&[u8]> {
    let bad = |msg: &'static str| io::Error::new(io::ErrorKind::InvalidData, msg);
    if body.len() < 4 || body[0] != 0x01 {
        return Err(bad(
            "obfs-server tls: expected ClientHello handshake message",
        ));
    }
    let hs_len = ((body[1] as usize) << 16) | ((body[2] as usize) << 8) | (body[3] as usize);
    let hs_end = 4usize
        .checked_add(hs_len)
        .filter(|&end| end <= body.len())
        .ok_or_else(|| bad("obfs-server tls: ClientHello handshake length truncated"))?;
    let hs = &body[..hs_end];
    // Skip handshake header (4) + version (2) + random (32).
    let mut pos = 4 + 2 + 32;
    if pos >= hs.len() {
        return Err(bad(
            "obfs-server tls: ClientHello truncated before session_id",
        ));
    }
    let sid_len = hs[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > hs.len() {
        return Err(bad(
            "obfs-server tls: ClientHello truncated before cipher_suites",
        ));
    }
    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos >= hs.len() {
        return Err(bad(
            "obfs-server tls: ClientHello truncated before compression_methods",
        ));
    }
    let comp_len = hs[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > hs.len() {
        return Err(bad("obfs-server tls: ClientHello missing extensions"));
    }
    let ext_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let ext_end = pos
        .checked_add(ext_len)
        .filter(|&end| end <= hs.len())
        .ok_or_else(|| bad("obfs-server tls: ClientHello extensions truncated"))?;

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if pos + len > ext_end {
            return Err(bad("obfs-server tls: ClientHello extension truncated"));
        }
        if ext_type == 0x0023 {
            return Ok(&hs[pos..pos + len]);
        }
        pos += len;
    }
    Err(bad(
        "obfs-server tls: ClientHello missing session_ticket extension",
    ))
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsObfsServer<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write_buf.drive_drain_from_read(&mut this.inner, cx);

        if this.leftover_off < this.leftover.len() {
            let avail = &this.leftover[this.leftover_off..];
            let take = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..take]);
            this.leftover_off += take;
            if this.leftover_off >= this.leftover.len() {
                this.leftover.clear();
                this.leftover_off = 0;
            }
            return Poll::Ready(Ok(()));
        }

        loop {
            match this.read_phase {
                TlsServerReadPhase::HelloHeader => {
                    let need = 5 - this.hello_header_progress;
                    let mut tmp = [0u8; 5];
                    let mut rb = ReadBuf::new(&mut tmp[..need]);
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "obfs-server tls: EOF inside ClientHello header",
                        )));
                    }
                    this.hello_header_buf
                        [this.hello_header_progress..this.hello_header_progress + n]
                        .copy_from_slice(&tmp[..n]);
                    this.hello_header_progress += n;
                    if this.hello_header_progress < 5 {
                        continue;
                    }
                    if this.hello_header_buf[0] != 0x16 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "obfs-server tls: expected ClientHello record",
                        )));
                    }
                    let record_len =
                        u16::from_be_bytes([this.hello_header_buf[3], this.hello_header_buf[4]])
                            as usize;
                    if record_len > MAX_CLIENT_HELLO_RECORD {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "obfs-server tls: ClientHello record exceeds limit",
                        )));
                    }
                    this.hello_buf
                        .reserve(record_len.min(INITIAL_HELLO_RESERVE_CAP));
                    this.read_phase = TlsServerReadPhase::HelloBody(record_len);
                }
                TlsServerReadPhase::HelloBody(0) => {
                    let data = extract_client_hello_session_ticket(&this.hello_buf)?;
                    let take = data.len().min(buf.remaining());
                    buf.put_slice(&data[..take]);
                    if take < data.len() {
                        this.leftover.extend_from_slice(&data[take..]);
                        this.leftover_off = 0;
                    }
                    let empty = data.is_empty();
                    this.hello_buf.clear();
                    this.hello_buf.shrink_to_fit();
                    this.read_phase = TlsServerReadPhase::AppData;
                    if empty {
                        // Empty session_ticket: do not return 0 bytes (false EOF).
                        continue;
                    }
                    return Poll::Ready(Ok(()));
                }
                TlsServerReadPhase::HelloBody(remaining) => {
                    let mut tmp = [0u8; 4096];
                    let want = remaining.min(tmp.len());
                    let mut rb = ReadBuf::new(&mut tmp[..want]);
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "obfs-server tls: EOF mid-ClientHello body",
                        )));
                    }
                    this.hello_buf.extend_from_slice(&tmp[..n]);
                    this.read_phase = TlsServerReadPhase::HelloBody(remaining - n);
                }
                TlsServerReadPhase::AppData => {
                    return this.app_reader.poll_read(&mut this.inner, cx, buf);
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TlsObfsServer<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        ready!(this.write_buf.poll_drain_write_side(&mut this.inner, cx))?;

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let take = buf.len().min(TLS_CHUNK_SIZE);
        let chunk = &buf[..take];

        this.write_buf.clear_for_stage();
        if this.first_response {
            this.first_response = false;
            this.write_buf
                .buf
                .reserve(TLS_FIRST_RESPONSE_DISCARD + 2 + chunk.len());
            this.write_buf
                .buf
                .extend_from_slice(&TLS_FAKE_RESPONSE_PREFIX);
            this.write_buf
                .buf
                .extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            this.write_buf.buf.extend_from_slice(chunk);
        } else {
            this.write_buf.buf.reserve(5 + chunk.len());
            this.write_buf.buf.extend_from_slice(&[0x17, 0x03, 0x03]);
            this.write_buf
                .buf
                .extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            this.write_buf.buf.extend_from_slice(chunk);
        }

        if let Poll::Ready(Err(e)) = this.write_buf.poll_drain_opportunistic(&mut this.inner, cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.write_buf.poll_drain_write_side(&mut this.inner, cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.write_buf.poll_drain_write_side(&mut this.inner, cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::simple_obfs::client::{HttpObfs, TlsObfs};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn http_client_to_server_round_trip() {
        let (client_io, server_io) = tokio::io::duplex(8192);
        let mut client = HttpObfs::new(client_io, "example.com".to_string(), 80).unwrap();
        let mut server = HttpObfsServer::new(server_io);

        client.write_all(b"FIRST_PAYLOAD").await.unwrap();
        client.write_all(b"_SECOND").await.unwrap();
        client.flush().await.unwrap();
        client.shutdown().await.unwrap();
        drop(client);

        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"FIRST_PAYLOAD_SECOND");
    }

    #[tokio::test]
    async fn http_server_to_client_round_trip() {
        let (client_io, server_io) = tokio::io::duplex(8192);
        let mut client = HttpObfs::new(client_io, "example.com".to_string(), 80).unwrap();
        let mut server = HttpObfsServer::new(server_io);

        server.write_all(b"REPLY_BODY").await.unwrap();
        server.write_all(b"_MORE").await.unwrap();
        server.flush().await.unwrap();
        server.shutdown().await.unwrap();
        drop(server);

        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"REPLY_BODY_MORE");
    }

    #[tokio::test]
    async fn tls_client_to_server_round_trip() {
        let (client_io, server_io) = tokio::io::duplex(65536);
        let mut client = TlsObfs::new(client_io, "example.com".to_string()).unwrap();
        let mut server = TlsObfsServer::new(server_io);

        client.write_all(b"SECRET_FIRST").await.unwrap();
        client.write_all(b"_SECOND_CHUNK").await.unwrap();
        client.flush().await.unwrap();

        let mut got = vec![0u8; 64];
        let n = server.read(&mut got).await.unwrap();
        assert_eq!(&got[..n], b"SECRET_FIRST");
        let m = server.read(&mut got).await.unwrap();
        assert_eq!(&got[..m], b"_SECOND_CHUNK");
    }

    #[tokio::test]
    async fn tls_server_to_client_round_trip() {
        let (client_io, server_io) = tokio::io::duplex(65536);
        let mut client = TlsObfs::new(client_io, "example.com".to_string()).unwrap();
        let mut server = TlsObfsServer::new(server_io);

        server.write_all(b"SERVER_REPLY").await.unwrap();
        server.write_all(b"_AGAIN").await.unwrap();
        server.flush().await.unwrap();

        let mut got = vec![0u8; 64];
        let n = client.read(&mut got).await.unwrap();
        assert_eq!(&got[..n], b"SERVER_REPLY");
        let m = client.read(&mut got).await.unwrap();
        assert_eq!(&got[..m], b"_AGAIN");
    }

    #[tokio::test]
    async fn tls_large_payload_round_trip() {
        let (client_io, server_io) = tokio::io::duplex(1 << 20);
        let mut client = TlsObfs::new(client_io, "example.com".to_string()).unwrap();
        let mut server = TlsObfsServer::new(server_io);

        let payload: Vec<u8> = (0..40_000).map(|i| (i % 251) as u8).collect();
        client.write_all(&payload).await.unwrap();
        client.flush().await.unwrap();
        client.shutdown().await.unwrap();
        drop(client);

        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, payload);
    }

    #[tokio::test]
    async fn http_server_header_only_segment_does_not_return_false_eof() {
        let (mut client, server_io) = tokio::io::duplex(8192);
        let mut server = HttpObfsServer::new(server_io);

        let sender = tokio::spawn(async move {
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .await
                .unwrap();
            client.flush().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
            client.write_all(b"DELAYED_BODY").await.unwrap();
        });

        let mut got = [0u8; 12];
        server.read_exact(&mut got).await.unwrap();
        sender.await.unwrap();
        assert_eq!(&got, b"DELAYED_BODY");
    }

    #[tokio::test]
    async fn tls_server_empty_session_ticket_continues_to_next_appdata_record() {
        let (client_io, server_io) = tokio::io::duplex(8192);
        let mut server = TlsObfsServer::new(server_io);

        let mut client = client_io;
        let mut ch = Vec::new();
        ch.extend_from_slice(&[0x03, 0x03]);
        ch.extend_from_slice(&[0x11; 32]);
        ch.push(0);
        ch.extend_from_slice(&[0x00, 0x02, 0xc0, 0x2f]);
        ch.extend_from_slice(&[0x01, 0x00]);
        let sni_name = b"obfs-local.test";
        let mut exts = Vec::new();
        exts.extend_from_slice(&[0x00, 0x00]);
        exts.extend_from_slice(&((sni_name.len() + 5) as u16).to_be_bytes());
        exts.extend_from_slice(&((sni_name.len() + 3) as u16).to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(sni_name.len() as u16).to_be_bytes());
        exts.extend_from_slice(sni_name);
        exts.extend_from_slice(&[0x00, 0x23, 0x00, 0x00]);
        ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch.extend_from_slice(&exts);

        let mut rec = Vec::new();
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&((4 + ch.len()) as u16).to_be_bytes());
        rec.push(0x01);
        rec.push(0x00);
        rec.extend_from_slice(&(ch.len() as u16).to_be_bytes());
        rec.extend_from_slice(&ch);
        rec.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x05]);
        rec.extend_from_slice(b"HELLO");

        client.write_all(&rec).await.unwrap();
        drop(client);

        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"HELLO");
    }

    #[test]
    fn tls_fake_response_prefix_is_valid_three_record_tls12_for_obfs_local() {
        let p = &TLS_FAKE_RESPONSE_PREFIX;
        assert_eq!(p.len(), 105);
        assert_eq!(p[0], 0x16);
        assert_eq!(&p[1..3], &[0x03, 0x03]);
        let r1_len = u16::from_be_bytes([p[3], p[4]]) as usize;
        assert_eq!(r1_len, 91);
        assert_eq!(p[5], 0x02);
        let hs_len = ((p[6] as usize) << 16) | ((p[7] as usize) << 8) | (p[8] as usize);
        assert_eq!(hs_len, 87);
        assert_eq!(&p[96..102], &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        assert_eq!(&p[102..105], &[0x17, 0x03, 0x03]);
    }

    #[tokio::test]
    async fn tls_server_rejects_oversized_client_hello_and_midframe_eof() {
        let (mut client, server_io) = tokio::io::duplex(64);
        let mut server = TlsObfsServer::new(server_io);
        client
            .write_all(&[0x16, 0x03, 0x01, 0xff, 0xff])
            .await
            .unwrap();
        let err = server.read(&mut [0u8; 16]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let (client_io, server_io) = tokio::io::duplex(4096);
        let mut client = TlsObfs::new(client_io, "example.com".to_string()).unwrap();
        let mut server = TlsObfsServer::new(server_io);
        client.write_all(b"FIRST").await.unwrap();
        client.flush().await.unwrap();
        let mut first = [0u8; 5];
        server.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"FIRST");
        drop(client);
        let (mut raw_client, server_io) = tokio::io::duplex(4096);
        let mut server = TlsObfsServer::new(server_io);
        let hello =
            crate::simple_obfs::client::TlsObfs::new(tokio::io::sink(), "example.com".to_string());
        assert!(hello.is_ok());
        raw_client.write_all(&[0x16, 0x03, 0x01]).await.unwrap();
        drop(raw_client);
        let err = server.read(&mut [0u8; 16]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn tls_server_rejects_excessive_consecutive_empty_records() {
        let (mut raw_client, server_io) = tokio::io::duplex(4096);
        let mut server = TlsObfsServer::new(server_io);
        // Write a real ClientHello carrying "OK" via a sink TlsObfs into a buffer, then append 33 empty records.
        let (client_io, mut cap) = tokio::io::duplex(4096);
        let mut obfs = TlsObfs::new(client_io, "example.com".to_string()).unwrap();
        obfs.write_all(b"OK").await.unwrap();
        obfs.flush().await.unwrap();
        drop(obfs);
        let mut ch = Vec::new();
        cap.read_to_end(&mut ch).await.unwrap();
        raw_client.write_all(&ch).await.unwrap();
        let mut first = [0u8; 2];
        server.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"OK");

        let empty = [0x17, 0x03, 0x03, 0x00, 0x00];
        for _ in 0..33 {
            raw_client.write_all(&empty).await.unwrap();
        }
        let err = server.read(&mut [0u8; 16]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
