//! Native simple-obfs client implementation (HTTP and TLS modes).
//!
//! Port of Go mihomo's `transport/simple-obfs` package. Wraps an existing byte
//! stream and obfuscates the first request / response so shadowsocks traffic
//! looks like plain HTTP or TLS to a passive observer. After the first
//! request/response handshake, HTTP mode is pure passthrough; TLS mode keeps
//! framing each application chunk inside a fake TLS application-data record.
//!
//! Used as the underlying transport for `ShadowsocksAdapter` when the YAML
//! config sets `plugin: obfs` (with `plugin-opts: {mode: http|tls, host: ...}`).
//! No external `obfs-local` / `simple-obfs` binary is required.

use std::io;
use std::net::Ipv6Addr;
use std::pin::Pin;
use std::task::ready;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[cfg(test)]
use super::TLS_FIRST_RESPONSE_DISCARD;
use super::{HeaderStripper, ObfsWriteBuf, TlsAppDataReader, TLS_CHUNK_SIZE};

const CLIENT_HELLO_FIXED_OVERHEAD: usize = 212;

// ---------------------------------------------------------------------------
// HTTP simple-obfs
// ---------------------------------------------------------------------------

/// HTTP simple-obfs client wrapper.
///
/// On the first write the payload is sent inside a fake `GET / HTTP/1.1`
/// request body with WebSocket upgrade headers. The first response is parsed
/// to strip everything up to and including the `\r\n\r\n` header terminator,
/// then both directions become pure passthrough.
pub struct HttpObfs<S> {
    inner: S,
    host: String,
    port: u16,

    // First-write framing.
    first_request: bool,
    write_buf: ObfsWriteBuf,

    // First-read header stripping.
    stripper: HeaderStripper,
}

/// Whether `host` is safe to emit verbatim inside a `Host:` request
/// header — rejects empty strings and any byte that could split the
/// request line or smuggle headers (`<= 0x20`, `0x7f`). Shared gate for
/// the config parse sites and [`HttpObfs::new`] (issue #648).
pub fn is_valid_obfs_host(host: &str) -> bool {
    // Length bound: the value also lands in the TLS SNI extension
    // (`build_client_hello`), whose u16 length arithmetic would overflow on
    // a >64 KiB hostname — 253 is the RFC 1034 FQDN ceiling and valid SNI.
    !host.is_empty() && host.len() <= 253 && !host.bytes().any(|b| b <= b' ' || b == 0x7f)
}

impl<S> HttpObfs<S> {
    /// `host` lands verbatim in the emitted `Host:` header — reject any
    /// value that could inject request bytes ([`is_valid_obfs_host`]).
    /// Fails closed rather than writing a corrupted request.
    pub fn new(inner: S, host: String, port: u16) -> crate::Result<Self> {
        if !is_valid_obfs_host(&host) {
            return Err(crate::TransportError::Config(
                "simple-obfs: invalid host (empty, over 253 bytes, or contains whitespace/control bytes)"
                    .into(),
            ));
        }
        Ok(Self {
            inner,
            host,
            port,
            first_request: true,
            write_buf: ObfsWriteBuf::new("obfs"),
            stripper: HeaderStripper::new(
                "obfs http: peer closed before response headers",
                "obfs http: response header exceeds limit",
            ),
        })
    }
}

/// Builds the fake HTTP GET request bytes used by `HttpObfs` on the first
/// write. Split out so it can be unit tested independently of any I/O.
#[cfg_attr(not(test), allow(dead_code))]
fn build_http_request(host: &str, port: u16, body: &[u8]) -> Vec<u8> {
    let mut req = Vec::with_capacity(256 + body.len());
    append_http_request(&mut req, host, port, body);
    req
}

fn append_http_request(req: &mut Vec<u8>, host: &str, port: u16, body: &[u8]) {
    let mut rand_bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut rand_bytes);
    let key = encode_websocket_key(rand_bytes);

    // mihomo writes the request through Go's `Request.Write`, which blanks a
    // `Host` that fails `httpguts.ValidHostHeader` (go.dev/issue/61431), and
    // subscriptions rely on it: `host: /` means "send an empty Host". Emitting
    // `/:8443` verbatim instead hands a sniffing hop in a dialer chain (e.g.
    // Xray's HTTP destination override) a bogus target, and the flow dies.
    // Bare IPv6 literals (e.g. fallback from `server: "2001:db8::1"`) are
    // bracketed per RFC 3986 so `Host:` never emits `2001:db8::1:8388`.
    let host_header = if !host.bytes().all(is_go_valid_host_byte) {
        String::new()
    } else if host.parse::<Ipv6Addr>().is_ok() {
        if port == 80 {
            format!("[{host}]")
        } else {
            format!("[{host}]:{port}")
        }
    } else if port == 80 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };

    let mut rng = rand::rng();
    let ua_maj = rng.next_u32() % 54;
    let ua_min = rng.next_u32() % 2;

    use std::io::Write;
    req.reserve(256 + body.len());
    // Match mihomo's github.com/metacubex/http Request.Write byte order. A
    // few deployed simple-obfs frontends use a strict HTTP-shaped matcher
    // instead of a fully conforming parser, so semantically equivalent header
    // permutations can be rejected before the encrypted response begins.
    let _ = write!(
        req,
        "GET / HTTP/1.1\r\n\
         Host: {}\r\n\
         User-Agent: curl/7.{}.{}\r\n\
         Content-Length: {}\r\n\
         Connection: Upgrade\r\n\
         Sec-Websocket-Key: {}\r\n\
         Upgrade: websocket\r\n\
         \r\n",
        host_header,
        ua_maj,
        ua_min,
        body.len(),
        key
    );
    req.extend_from_slice(body);
}

fn encode_websocket_key(random: [u8; 16]) -> String {
    // Match the de-facto simple-obfs HTTP transport used by mihomo. Its
    // WebSocket-shaped handshake deliberately uses URL-safe Base64.
    base64::engine::general_purpose::URL_SAFE.encode(random)
}

/// Go `httpguts.validHostByte`: the bytes `net/http` accepts in a `Host`
/// value. Non-ASCII passes — Go punycodes it before the check.
fn is_go_valid_host_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!$%&'()*+,-.:;=[]_~".contains(&b) || !b.is_ascii()
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for HttpObfs<S> {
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

impl<S: AsyncWrite + Unpin> AsyncWrite for HttpObfs<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        ready!(this.write_buf.poll_drain_write_side(&mut this.inner, cx))?;

        if this.first_request {
            this.first_request = false;
            this.write_buf.clear_for_stage();
            append_http_request(&mut this.write_buf.buf, &this.host, this.port, buf);
            let _ = this.write_buf.poll_drain_write_side(&mut this.inner, cx);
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

// ---------------------------------------------------------------------------
// TLS simple-obfs
// ---------------------------------------------------------------------------

/// TLS simple-obfs client wrapper.
///
/// On the first write the payload is embedded in a fake TLS ClientHello
/// (inside the SessionTicket extension). After that, every chunk (up to 16 KiB)
/// is wrapped as a TLS application-data record (`0x17 0x03 0x03 <len:u16>`).
/// Reads discard the fake TLS framing on the wire and surface only the inner
/// payload.
pub struct TlsObfs<S> {
    inner: S,
    server: String,

    // Read state.
    reader: TlsAppDataReader,

    // Write state.
    first_request: bool,
    write_buf: ObfsWriteBuf,
}

impl<S> TlsObfs<S> {
    /// `server` lands verbatim in the fake ClientHello's SNI — same
    /// injection surface as [`HttpObfs::new`]'s host, same predicate. The
    /// `build_client_hello` `debug_assert!` only covers length; reject
    /// CTL/oversize here for programmatic callers too (config paths are
    /// pre-validated — issue #648 review).
    pub fn new(inner: S, server: String) -> crate::Result<Self> {
        if !is_valid_obfs_host(&server) {
            return Err(crate::TransportError::Config(
                "tls-obfs: invalid server (empty, over 253 bytes, or contains whitespace/control bytes)"
                    .into(),
            ));
        }
        Ok(Self {
            inner,
            server,
            reader: TlsAppDataReader::new_after_prefix("obfs tls"),
            first_request: true,
            write_buf: ObfsWriteBuf::new("obfs"),
        })
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsObfs<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write_buf.drive_drain_from_read(&mut this.inner, cx);
        this.reader.poll_read(&mut this.inner, cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TlsObfs<S> {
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

        this.write_buf.clear_for_stage();
        let take = if this.first_request {
            this.first_request = false;
            // Cap the first payload so the fake ClientHello record stays
            // within the RFC 5246 §6.2.1 16,384-byte TLS record limit.
            let max_first = TLS_CHUNK_SIZE - CLIENT_HELLO_FIXED_OVERHEAD - this.server.len();
            let take = buf.len().min(max_first);
            append_client_hello(&mut this.write_buf.buf, &buf[..take], &this.server);
            take
        } else {
            let take = buf.len().min(TLS_CHUNK_SIZE);
            let chunk = &buf[..take];
            this.write_buf.buf.reserve(5 + chunk.len());
            this.write_buf.buf.extend_from_slice(&[0x17, 0x03, 0x03]);
            this.write_buf
                .buf
                .extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            this.write_buf.buf.extend_from_slice(chunk);
            take
        };

        let _ = this.write_buf.poll_drain_write_side(&mut this.inner, cx);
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

/// Builds a fake TLS ClientHello carrying `data` inside the SessionTicket
/// extension and `server` inside the SNI extension. Byte-for-byte mirror of
/// the Go reference implementation in `transport/simple-obfs/tls.go`.
#[cfg_attr(not(test), allow(dead_code))]
fn build_client_hello(data: &[u8], server: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256 + data.len() + server.len());
    append_client_hello(&mut buf, data, server);
    buf
}

fn append_client_hello(buf: &mut Vec<u8>, data: &[u8], server: &str) {
    // All length fields below are u16 — `server` (SNI) must stay within the
    // RFC 1034 FQDN bound enforced by `is_valid_obfs_host` on every parse
    // path; a programmatic oversized host would otherwise wrap the record
    // length into a malformed ClientHello (debug: panic).
    debug_assert!(server.len() <= 253, "SNI host exceeds u16-safe length");
    let mut random = [0u8; 28];
    let mut session_id = [0u8; 32];
    rand::rng().fill_bytes(&mut random);
    rand::rng().fill_bytes(&mut session_id);

    let server_bytes = server.as_bytes();
    let data_len = data.len();
    let server_len = server_bytes.len();

    buf.reserve(256 + data_len + server_len);

    // Record header: handshake (0x16), TLS 1.0 version, length.
    buf.push(0x16);
    buf.extend_from_slice(&[0x03, 0x01]);
    let record_len = 212u16 + data_len as u16 + server_len as u16;
    buf.extend_from_slice(&record_len.to_be_bytes());

    // Handshake header: ClientHello (1), uint24 length.
    buf.push(0x01);
    buf.push(0x00);
    let handshake_len = 208u16 + data_len as u16 + server_len as u16;
    buf.extend_from_slice(&handshake_len.to_be_bytes());

    // client_version: TLS 1.2.
    buf.extend_from_slice(&[0x03, 0x03]);

    // Random: 4-byte timestamp + 28 random bytes.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as u32);
    buf.extend_from_slice(&now.to_be_bytes());
    buf.extend_from_slice(&random);

    // session_id length + session_id.
    buf.push(32);
    buf.extend_from_slice(&session_id);

    // cipher_suites: length 0x0038, then the suites.
    buf.extend_from_slice(&[0x00, 0x38]);
    buf.extend_from_slice(&[
        0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b, 0xc0,
        0x2f, 0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27, 0x00, 0x67,
        0xc0, 0x0a, 0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d, 0x00,
        0x9c, 0x00, 0x3d, 0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
    ]);

    // compression_methods: 1, null.
    buf.extend_from_slice(&[0x01, 0x00]);

    // extensions length.
    let ext_len = 79u16 + data_len as u16 + server_len as u16;
    buf.extend_from_slice(&ext_len.to_be_bytes());

    // Extension: session_ticket (0x0023), length, data.
    buf.extend_from_slice(&[0x00, 0x23]);
    buf.extend_from_slice(&(data_len as u16).to_be_bytes());
    buf.extend_from_slice(data);

    // Extension: server_name (0x0000).
    buf.extend_from_slice(&[0x00, 0x00]);
    buf.extend_from_slice(&((server_len as u16) + 5).to_be_bytes());
    buf.extend_from_slice(&((server_len as u16) + 3).to_be_bytes());
    buf.push(0x00);
    buf.extend_from_slice(&(server_len as u16).to_be_bytes());
    buf.extend_from_slice(server_bytes);

    // Extension: ec_point_formats.
    buf.extend_from_slice(&[0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02]);

    // Extension: supported_groups.
    buf.extend_from_slice(&[
        0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18,
    ]);

    // Extension: signature_algorithms.
    buf.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01, 0x06, 0x02, 0x06, 0x03, 0x05, 0x01, 0x05,
        0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04, 0x03, 0x03, 0x01, 0x03, 0x02, 0x03, 0x03,
        0x02, 0x01, 0x02, 0x02, 0x02, 0x03,
    ]);

    // Extension: encrypt_then_mac.
    buf.extend_from_slice(&[0x00, 0x16, 0x00, 0x00]);

    // Extension: extended_master_secret.
    buf.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // ---- HTTP request builder ----

    #[test]
    fn http_request_contains_body_and_headers() {
        let body = b"hello world";
        let req = build_http_request("example.com", 80, body);
        let s = std::str::from_utf8(&req[..req.len() - body.len()]).unwrap();
        assert!(s.starts_with("GET / HTTP/1.1\r\n"));
        assert!(s.contains("Host: example.com\r\n"));
        assert!(!s.contains("Host: example.com:80\r\n"));
        assert!(s.contains("Upgrade: websocket\r\n"));
        assert!(s.contains("Connection: Upgrade\r\n"));
        assert!(s.contains(&format!("Content-Length: {}\r\n", body.len())));
        assert!(s.contains("Sec-Websocket-Key: "));
        assert!(s.ends_with("\r\n\r\n"));
        assert_eq!(&req[req.len() - body.len()..], body);
    }

    #[test]
    fn http_request_uses_host_port_when_not_80() {
        let req = build_http_request("example.com", 8080, b"x");
        let s = std::str::from_utf8(&req).unwrap();
        assert!(s.contains("Host: example.com:8080\r\n"));
    }

    #[test]
    fn http_request_matches_mihomo_header_order() {
        let req = build_http_request("example.com", 8080, b"payload");
        let text = String::from_utf8(req).unwrap();
        let header = text.split("\r\n\r\n").next().unwrap();
        let names: Vec<&str> = header
            .lines()
            .skip(1)
            .map(|line| line.split(':').next().unwrap())
            .collect();
        assert_eq!(
            names,
            vec![
                "Host",
                "User-Agent",
                "Content-Length",
                "Connection",
                "Sec-Websocket-Key",
                "Upgrade",
            ]
        );
    }

    #[test]
    fn websocket_key_matches_mihomo_url_safe_alphabet() {
        let key = encode_websocket_key([0xfb; 16]);
        assert_eq!(key, "-_v7-_v7-_v7-_v7-_v7-w==");
        let decoded = base64::engine::general_purpose::URL_SAFE
            .decode(key)
            .unwrap();
        assert_eq!(decoded, vec![0xfb; 16]);
    }

    #[test]
    fn http_request_blanks_host_go_would_reject() {
        // Go's `Request.Write` sends `Host: ` for these, and subscriptions
        // ship `host: /` to get exactly that.
        for (host, port) in [
            ("/", 8443),
            ("/", 80),
            ("a/b", 443),
            ("a?b", 80),
            ("a@b", 80),
        ] {
            let req = build_http_request(host, port, b"x");
            let s = std::str::from_utf8(&req).unwrap();
            assert!(
                s.contains("\r\nHost: \r\nUser-Agent: "),
                "{host:?}:{port}: {s:?}"
            );
        }
        // Go-valid hosts keep their value, including IPv6 literals and
        // non-ASCII (Go punycodes it first; meow sends it as-is).
        for (host, want) in [
            ("[::1]", "Host: [::1]:8443\r\n"),
            ("例え.jp", "Host: 例え.jp:8443\r\n"),
            ("a_b-c.example", "Host: a_b-c.example:8443\r\n"),
        ] {
            let req = build_http_request(host, 8443, b"x");
            let s = std::str::from_utf8(&req).unwrap();
            assert!(s.contains(want), "{host:?}: {s:?}");
        }
    }

    // ---- TLS ClientHello layout ----

    #[test]
    fn tls_client_hello_layout_matches_reference() {
        let data = b"the secret payload";
        let server = "example.com";
        let hello = build_client_hello(data, server);

        // Record header: 0x16 0x03 0x01 <len:u16>
        assert_eq!(hello[0], 0x16);
        assert_eq!(&hello[1..3], &[0x03, 0x01]);
        let record_len = u16::from_be_bytes([hello[3], hello[4]]) as usize;
        assert_eq!(record_len, hello.len() - 5);
        assert_eq!(record_len, 212 + data.len() + server.len());

        // ClientHello handshake header: type(1), uint24 len.
        assert_eq!(hello[5], 0x01);
        assert_eq!(hello[6], 0x00);
        let handshake_len = u16::from_be_bytes([hello[7], hello[8]]) as usize;
        assert_eq!(handshake_len, 208 + data.len() + server.len());

        // client_version 0x0303.
        assert_eq!(&hello[9..11], &[0x03, 0x03]);

        // session_id length 32 at offset 9 + 2 + 4 + 28 = 43.
        assert_eq!(hello[43], 32);

        // The data payload should be embedded somewhere — search for it.
        assert!(hello.windows(data.len()).any(|w| w == data));
        // SNI should contain the server name.
        assert!(hello.windows(server.len()).any(|w| w == server.as_bytes()));
    }

    // ---- HttpObfs round-trip against an in-memory duplex ----

    #[test]
    fn obfs_host_predicate_rejects_injectable_and_oversized() {
        // Shared gate for the SS `plugin-opts`, Snell `obfs-opts`, and
        // `HttpObfs::new` wrap-time check (issue #648).
        assert!(is_valid_obfs_host("example.com"));
        assert!(is_valid_obfs_host(&"a".repeat(253)));
        for bad in [
            "", "a b", "a\tb", "a\rb", "a\nb", "a\0b", "a\x7fb", "a\u{1f}b",
        ] {
            assert!(!is_valid_obfs_host(bad), "{bad:?} must be rejected");
        }
        assert!(!is_valid_obfs_host(&"a".repeat(254)));
        // Non-ASCII is fine — the emitted header is opaque bytes to the peer.
        assert!(is_valid_obfs_host("例え.jp"));
        // Direct ctor check too.
        let (s, _p) = tokio::io::duplex(64);
        assert!(HttpObfs::new(s, "a\rb".to_string(), 80).is_err());
    }

    #[tokio::test]
    async fn http_obfs_first_write_then_passthrough() {
        let (client, mut server) = tokio::io::duplex(8192);
        let mut obfs = HttpObfs::new(client, "example.com".to_string(), 80).unwrap();

        // First write: should be wrapped in HTTP request.
        obfs.write_all(b"PAYLOAD1").await.unwrap();
        // Second write: passthrough, raw bytes.
        obfs.write_all(b"PAYLOAD2").await.unwrap();
        obfs.flush().await.unwrap();

        // Read from the server side: must see HTTP headers + body + raw second write.
        let mut received = vec![0u8; 4096];
        let mut total = 0;
        // Loop until we have at least the full first request + second payload.
        while total < 16 {
            let n = server.read(&mut received[total..]).await.unwrap();
            if n == 0 {
                break;
            }
            total += n;
        }
        let received = &received[..total];
        let s = std::str::from_utf8(received).unwrap_or("");
        assert!(s.starts_with("GET / HTTP/1.1\r\n"), "got: {s:?}");
        // The body PAYLOAD1 follows \r\n\r\n.
        let idx = received
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("header terminator");
        let after = &received[idx + 4..];
        assert!(after.starts_with(b"PAYLOAD1"));
        assert!(after.ends_with(b"PAYLOAD2"));
    }

    #[tokio::test]
    async fn http_obfs_strips_first_response_headers() {
        let (client, mut server) = tokio::io::duplex(8192);
        let mut obfs = HttpObfs::new(client, "example.com".to_string(), 80).unwrap();

        // Server sends a fake HTTP response followed by raw body.
        let response = b"HTTP/1.1 101 Switching Protocols\r\n\
                        Server: nginx\r\n\
                        Upgrade: websocket\r\n\
                        Connection: Upgrade\r\n\
                        \r\nHELLO_BODY_BYTES";
        server.write_all(response).await.unwrap();
        // Then more raw data later.
        server.write_all(b"_AND_MORE").await.unwrap();
        drop(server);

        let mut got = Vec::new();
        obfs.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"HELLO_BODY_BYTES_AND_MORE");
    }

    #[tokio::test]
    async fn http_obfs_waits_when_response_headers_arrive_without_body() {
        let (client, mut server) = tokio::io::duplex(8192);
        let mut obfs = HttpObfs::new(client, "example.com".to_string(), 80).unwrap();

        let sender = tokio::spawn(async move {
            server
                .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\r\n")
                .await
                .unwrap();
            server.flush().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            server.write_all(b"HELLO").await.unwrap();
        });

        let mut got = [0u8; 5];
        obfs.read_exact(&mut got).await.unwrap();
        sender.await.unwrap();
        assert_eq!(&got, b"HELLO");
    }

    /// The simple-obfs C server sends its response headers with an empty
    /// body (`send_empty_response_upon_connection`); a peer that then
    /// closes is a clean EOF after the headers, not an error.
    #[tokio::test]
    async fn http_obfs_header_only_response_then_close_is_clean_eof() {
        let (client, mut server) = tokio::io::duplex(8192);
        let mut obfs = HttpObfs::new(client, "example.com".to_string(), 80).unwrap();
        server
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")
            .await
            .unwrap();
        drop(server);
        let mut got = Vec::new();
        obfs.read_to_end(&mut got).await.unwrap();
        assert!(got.is_empty());
    }

    #[tokio::test]
    async fn http_obfs_close_before_response_headers_is_unexpected_eof() {
        for partial in [&b""[..], b"HTTP/1.1 101 Switching", b"HTTP/1.1 101 OK\r\n"] {
            let (client, mut server) = tokio::io::duplex(8192);
            let mut obfs = HttpObfs::new(client, "example.com".to_string(), 80).unwrap();
            server.write_all(partial).await.unwrap();
            drop(server);
            let err = obfs.read(&mut [0u8; 16]).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof, "{partial:?}");
        }
    }

    /// Headers dribbled in one byte per segment (and the terminator split
    /// across reads) are still found, and the body after them is intact.
    #[tokio::test]
    async fn http_obfs_reassembles_response_headers_split_across_reads() {
        let (client, mut server) = tokio::io::duplex(8192);
        let mut obfs = HttpObfs::new(client, "example.com".to_string(), 80).unwrap();
        let sender = tokio::spawn(async move {
            for b in b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\nBODY" {
                server.write_all(&[*b]).await.unwrap();
                tokio::task::yield_now().await;
            }
        });
        let mut got = [0u8; 4];
        obfs.read_exact(&mut got).await.unwrap();
        sender.await.unwrap();
        assert_eq!(&got, b"BODY");
    }

    // ---- TlsObfs round-trip ----

    #[tokio::test]
    async fn tls_obfs_write_first_then_chunks() {
        let (client, mut server) = tokio::io::duplex(65536);
        let mut obfs = TlsObfs::new(client, "example.com".to_string()).unwrap();

        obfs.write_all(b"FIRST").await.unwrap();
        obfs.write_all(b"SECOND").await.unwrap();
        obfs.flush().await.unwrap();

        // Read everything the client wrote.
        let mut buf = vec![0u8; 4096];
        let mut total = 0;
        loop {
            let n = tokio::time::timeout(
                std::time::Duration::from_millis(100),
                server.read(&mut buf[total..]),
            )
            .await
            .unwrap()
            .unwrap();
            if n == 0 {
                break;
            }
            total += n;
            if total >= 5 + 11 {
                break;
            }
        }
        let received = &buf[..total];

        // Must start with TLS handshake record (0x16 0x03 0x01).
        assert_eq!(received[0], 0x16);
        assert_eq!(&received[1..3], &[0x03, 0x01]);
        let rec_len = u16::from_be_bytes([received[3], received[4]]) as usize;
        let hello_end = 5 + rec_len;

        // The fake handshake should contain the FIRST payload.
        assert!(received[..hello_end]
            .windows(b"FIRST".len())
            .any(|w| w == b"FIRST"));

        // After the handshake we expect an application-data record carrying SECOND.
        let after = &received[hello_end..];
        assert_eq!(after[0], 0x17);
        assert_eq!(&after[1..3], &[0x03, 0x03]);
        let len = u16::from_be_bytes([after[3], after[4]]) as usize;
        assert_eq!(len, b"SECOND".len());
        assert_eq!(&after[5..5 + len], b"SECOND");
    }

    #[tokio::test]
    async fn tls_obfs_read_strips_framing() {
        let (client, mut server) = tokio::io::duplex(65536);
        let mut obfs = TlsObfs::new(client, "example.com".to_string()).unwrap();

        // Server sends 105 bytes of fake handshake / change cipher / record header,
        // then a 2-byte length, then the payload.
        let mut server_msg = vec![0xAAu8; TLS_FIRST_RESPONSE_DISCARD];
        let payload1 = b"hello-from-server";
        server_msg.extend_from_slice(&(payload1.len() as u16).to_be_bytes());
        server_msg.extend_from_slice(payload1);
        // Subsequent frame: 3-byte record header + 2-byte length + payload.
        let payload2 = b"second-frame";
        server_msg.extend_from_slice(&[0x17, 0x03, 0x03]);
        server_msg.extend_from_slice(&(payload2.len() as u16).to_be_bytes());
        server_msg.extend_from_slice(payload2);

        server.write_all(&server_msg).await.unwrap();
        drop(server);

        let mut got = Vec::new();
        obfs.read_to_end(&mut got).await.unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(payload1);
        expected.extend_from_slice(payload2);
        assert_eq!(got, expected);
    }

    #[tokio::test]
    async fn tls_obfs_round_trip_through_two_wrappers() {
        // client → server: client wraps with TlsObfs (write side framing)
        // server → client: server pretends to be a TlsObfs sender, hand-crafted
        //
        // Here we just verify the client's read side can handle frames produced
        // by *another* TlsObfs instance (so write/read are mutually consistent).
        let (a, mut b) = tokio::io::duplex(65536);
        let mut a_obfs = TlsObfs::new(a, "example.com".to_string()).unwrap();

        // a writes two payloads, then drops to close the duplex.
        a_obfs.write_all(b"first-msg").await.unwrap();
        a_obfs.write_all(b"second-msg").await.unwrap();
        a_obfs.shutdown().await.unwrap();
        drop(a_obfs);

        // b reads everything until EOF.
        let mut wire = Vec::new();
        b.read_to_end(&mut wire).await.unwrap();
        let wire = wire.as_slice();

        // Decode: first record is handshake (0x16), contains "first-msg" inside.
        assert_eq!(wire[0], 0x16);
        let rec_len = u16::from_be_bytes([wire[3], wire[4]]) as usize;
        let handshake = &wire[5..5 + rec_len];
        assert!(handshake.windows(9).any(|w| w == b"first-msg"));

        // Second record is application data with "second-msg".
        let app = &wire[5 + rec_len..];
        assert_eq!(app[0], 0x17);
        let len = u16::from_be_bytes([app[3], app[4]]) as usize;
        assert_eq!(&app[5..5 + len], b"second-msg");
    }

    #[test]
    fn http_request_brackets_bare_ipv6_host() {
        let req = build_http_request("2001:db8::1", 8388, b"x");
        let s = std::str::from_utf8(&req).unwrap();
        assert!(s.contains("Host: [2001:db8::1]:8388\r\n"), "{s:?}");
        let req80 = build_http_request("2001:db8::1", 80, b"x");
        let s80 = std::str::from_utf8(&req80).unwrap();
        assert!(s80.contains("Host: [2001:db8::1]\r\n"), "{s80:?}");
    }

    #[tokio::test]
    async fn tls_obfs_first_write_caps_client_hello_record_at_16kib() {
        let (a, mut b) = tokio::io::duplex(128 * 1024);
        let mut obfs = TlsObfs::new(a, "example.com".to_string()).unwrap();
        let big = vec![0x42u8; 20_000];
        obfs.write_all(&big).await.unwrap();
        obfs.shutdown().await.unwrap();
        drop(obfs);

        let mut wire = Vec::new();
        b.read_to_end(&mut wire).await.unwrap();
        assert_eq!(wire[0], 0x16);
        let rec_len = u16::from_be_bytes([wire[3], wire[4]]) as usize;
        assert!(
            rec_len <= TLS_CHUNK_SIZE,
            "ClientHello record length {rec_len} exceeds 16 KiB TLS limit"
        );
    }

    #[tokio::test]
    async fn tls_obfs_poll_write_pending_then_flush_and_shorter_retry_is_safe() {
        use std::task::{Context, Poll, Waker};
        // Tiny duplex triggers backpressure mid-write.
        let (a, mut b) = tokio::io::duplex(16);
        let mut obfs = TlsObfs::new(a, "example.com".to_string()).unwrap();
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        // First write is accepted synchronously into `write_buf`.
        let n = match Pin::new(&mut obfs).poll_write(&mut cx, b"FIRST_MSG") {
            Poll::Ready(Ok(n)) => n,
            other => panic!("expected Ready(Ok), got {other:?}"),
        };
        assert_eq!(n, 9);

        // Second write hits backpressure on the undrained `write_buf` and returns
        // Pending without consuming any bytes.
        assert!(matches!(
            Pin::new(&mut obfs).poll_write(&mut cx, b"LONG_CANCELLED_BUFFER_123456"),
            Poll::Pending
        ));

        // Drain the peer so `flush` empties `write_buf`.
        let reader = tokio::spawn(async move {
            let mut out = Vec::new();
            b.read_to_end(&mut out).await.unwrap();
            out
        });
        obfs.flush().await.unwrap();
        // Now write a *shorter* buffer (must never panic or duplicate).
        obfs.write_all(b"OK").await.unwrap();
        obfs.shutdown().await.unwrap();
        drop(obfs);

        let wire = reader.await.unwrap();
        // Decode through TlsObfsServer to confirm exact payload "FIRST_MSGOK".
        let mut dec = crate::simple_obfs::server::TlsObfsServer::new(std::io::Cursor::new(wire));
        let mut plain = Vec::new();
        dec.read_to_end(&mut plain).await.unwrap();
        assert_eq!(plain, b"FIRST_MSGOK");
    }
}
