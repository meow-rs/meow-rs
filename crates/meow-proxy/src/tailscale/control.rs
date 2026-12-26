//! TS2021 control-plane client: `/key?v=154` discovery, OAuth client-secret
//! exchange, `/ts2021` HTTP Upgrade over BoringSSL TLS or plain HTTP, optional
//! `EarlyNoise` preamble handling, inner `h2c` `/machine/register`, and
//! streaming `zstd` `/machine/map`.

use std::io::{self, Read as _};
use std::pin::Pin;
use std::task::{Context, Poll};

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use bytes::Bytes;
use meow_transport::tls::{TlsConfig, TlsLayer};
use meow_transport::{Stream, Transport as _};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use x25519_dalek::StaticSecret;

use crate::dialer::TcpDialer;

use super::crypto::controlbase::{
    ClientHandshake, ControlBaseStream, MSG_TYPE_ERROR, RESPONSE_LEN,
};
use super::types::{
    format_prefixed_key, parse_prefixed_key, MapRequestWire, MapResponseWire, PublicKeyResponse,
    RegisterRequestWire, RegisterResponseWire, CAPABILITY_VERSION, KEY_PREFIX_MACHINE,
    KEY_PREFIX_NODE,
};

pub const DEFAULT_CONTROL_HOST: &str = "controlplane.tailscale.com";
pub const DEFAULT_OAUTH_API_HOST: &str = "api.tailscale.com";
pub const UPGRADE_HEADER_VALUE: &str = "tailscale-control-protocol";
pub const HANDSHAKE_HEADER_NAME: &str = "X-Tailscale-Handshake";
pub const EARLY_NOISE_MAGIC: &[u8; 5] = b"\xff\xff\xffTS";

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_KEY_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_REGISTER_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_EARLY_NOISE_BYTES: usize = 64 * 1024;
const MAX_MAP_COMPRESSED_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_MAP_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;

/// Parsed, scheme-faithful control-plane origin.
///
/// Explicit `http` origins with custom ports (e.g. self-hosted Headscale) are
/// preserved verbatim on every dial and reconnect, never rewritten to `:443`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlEndpoint {
    pub is_https: bool,
    pub host: String,
    pub port: u16,
    pub base_path: String,
    pub canonical_url: String,
}

impl ControlEndpoint {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Self {
                is_https: true,
                host: DEFAULT_CONTROL_HOST.to_owned(),
                port: 443,
                base_path: String::new(),
                canonical_url: format!("{}://{DEFAULT_CONTROL_HOST}", "https"),
            });
        }
        let parsed = url::Url::parse(trimmed)
            .map_err(|e| format!("invalid control-url '{trimmed}': {e}"))?;
        let is_https = match parsed.scheme() {
            "https" => true,
            "http" => false,
            other => {
                return Err(format!(
                    "unsupported control-url scheme '{other}' (expected http or https)"
                ));
            }
        };
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err("control-url must not include userinfo credentials".into());
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err("control-url must not include query or fragment".into());
        }
        let host = parsed
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or_else(|| format!("control-url '{trimmed}' has no host"))?
            .to_owned();
        let default_port = if is_https { 443 } else { 80 };
        let port = parsed.port().unwrap_or(default_port);
        let path = parsed.path().trim_end_matches('/');
        let base_path = if path.is_empty() || path == "/" {
            String::new()
        } else {
            path.to_owned()
        };
        let scheme = if is_https { "https" } else { "http" };
        let host_authority = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let canonical_url = if port == default_port {
            format!("{scheme}://{host_authority}{base_path}")
        } else {
            format!("{scheme}://{host_authority}:{port}{base_path}")
        };
        Ok(Self {
            is_https,
            host,
            port,
            base_path,
            canonical_url,
        })
    }

    #[must_use]
    pub fn host_header(&self) -> String {
        let default_port = if self.is_https { 443 } else { 80 };
        let host_fmt = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default_port {
            host_fmt
        } else {
            format!("{host_fmt}:{}", self.port)
        }
    }

    #[must_use]
    pub fn path_for(&self, suffix: &str) -> String {
        if self.base_path.is_empty() {
            suffix.to_owned()
        } else {
            format!("{}{suffix}", self.base_path)
        }
    }
}

pub async fn dial_control_stream(
    endpoint: &ControlEndpoint,
    dialer: &dyn TcpDialer,
    skip_cert_verify: bool,
) -> io::Result<Box<dyn Stream>> {
    let tcp = dialer.dial(&endpoint.host, endpoint.port, true).await?;
    if !endpoint.is_https {
        return Ok(tcp);
    }
    let mut tls_cfg = TlsConfig::new(endpoint.host.clone());
    tls_cfg.skip_cert_verify = skip_cert_verify;
    let layer = TlsLayer::with_system_roots(&tls_cfg)
        .map_err(|e| io::Error::other(format!("tailscale control TLS init: {e}")))?;
    layer.connect(tcp).await.map_err(|e| match e {
        meow_transport::TransportError::Io(ioe) => ioe,
        other => io::Error::other(format!("tailscale control TLS handshake: {other}")),
    })
}

/// Discover the control server's Noise `mkey:` static public key via
/// `GET <base>/key?v=154`.
pub async fn fetch_server_key(
    endpoint: &ControlEndpoint,
    dialer: &dyn TcpDialer,
    skip_cert_verify: bool,
) -> io::Result<[u8; 32]> {
    let mut stream = dial_control_stream(endpoint, dialer, skip_cert_verify).await?;
    let path = format!("{}?v={CAPABILITY_VERSION}", endpoint.path_for("/key"));
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept: application/json\r\n\r\n",
        endpoint.host_header()
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let (status, body) = read_http1_response(&mut stream, MAX_KEY_RESPONSE_BYTES).await?;
    if status != 200 {
        return Err(io::Error::other(format!(
            "tailscale control GET {path} returned HTTP {status}"
        )));
    }
    let parsed: PublicKeyResponse = serde_json::from_slice(&body).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid control /key JSON: {e}"),
        )
    })?;
    parse_prefixed_key(&parsed.public_key, KEY_PREFIX_MACHINE)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "control /key returned an all-zero public key",
            )
        })
}

#[derive(Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
}

/// Exchange an OAuth client secret (`<client_id>:<client_secret>` or
/// `tskey-client-<id>-<secret>`) for a short-lived bearer token suitable for
/// `RegisterRequest.Auth.AuthKey`.
pub async fn exchange_oauth_secret(
    endpoint: &ControlEndpoint,
    dialer: &dyn TcpDialer,
    skip_cert_verify: bool,
    raw_secret: &str,
) -> io::Result<String> {
    let trimmed = raw_secret.trim();
    let (client_id, client_secret) = if let Some((id, sec)) = trimmed.split_once(':') {
        (id.trim(), sec.trim())
    } else if let Some(rest) = trimmed.strip_prefix("tskey-client-") {
        let id = rest.split('-').next().unwrap_or_default();
        if id.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid oauth-client-secret format",
            ));
        }
        (id, trimmed)
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "oauth-client-secret must be '<client_id>:<client_secret>' or 'tskey-client-...'",
        ));
    };

    let oauth_ep = if endpoint.host == DEFAULT_CONTROL_HOST {
        ControlEndpoint {
            is_https: true,
            host: DEFAULT_OAUTH_API_HOST.to_owned(),
            port: 443,
            base_path: String::new(),
            canonical_url: format!("{}://{DEFAULT_OAUTH_API_HOST}", "https"),
        }
    } else {
        endpoint.clone()
    };

    let mut stream = dial_control_stream(&oauth_ep, dialer, skip_cert_verify).await?;
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "client_credentials")
        .append_pair("client_id", client_id)
        .append_pair("client_secret", client_secret)
        .finish();
    let path = oauth_ep.path_for("/api/v2/oauth/token");
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
        oauth_ep.host_header(),
        form.len()
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let (status, body) = read_http1_response(&mut stream, MAX_KEY_RESPONSE_BYTES).await?;
    if status != 200 {
        return Err(io::Error::other(format!(
            "tailscale OAuth token exchange returned HTTP {status}"
        )));
    }
    let parsed: OAuthTokenResponse = serde_json::from_slice(&body).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid OAuth token JSON: {e}"),
        )
    })?;
    if parsed.access_token.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "OAuth token exchange returned empty access_token",
        ));
    }
    Ok(parsed.access_token)
}

/// Transparently strips the optional 9-byte + JSON `EarlyNoise` (`\xff\xff\xffTS`)
/// server preamble before the HTTP/2 server `SETTINGS` frame while passing client
/// writes (`PRI * HTTP/2.0...`) straight through without blocking.
struct EarlyNoiseStripStream<S> {
    inner: S,
    phase: EarlyPhase,
    probe: Vec<u8>,
    passthrough_prefix: Vec<u8>,
    passthrough_pos: usize,
}

enum EarlyPhase {
    DetectMagic,
    DiscardPayload { remaining: usize },
    Passthrough,
}

impl<S> EarlyNoiseStripStream<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            phase: EarlyPhase::DetectMagic,
            probe: Vec::with_capacity(9),
            passthrough_prefix: Vec::new(),
            passthrough_pos: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for EarlyNoiseStripStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            match this.phase {
                EarlyPhase::Passthrough => {
                    if this.passthrough_pos < this.passthrough_prefix.len() {
                        let avail = &this.passthrough_prefix[this.passthrough_pos..];
                        let take = avail.len().min(buf.remaining());
                        buf.put_slice(&avail[..take]);
                        this.passthrough_pos += take;
                        if this.passthrough_pos == this.passthrough_prefix.len() {
                            this.passthrough_prefix.clear();
                            this.passthrough_pos = 0;
                        }
                        return Poll::Ready(Ok(()));
                    }
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
                EarlyPhase::DetectMagic => {
                    let mut tmp = [0u8; 64];
                    let mut rb = ReadBuf::new(&mut tmp);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Ready(Ok(())) => {
                            let filled = rb.filled();
                            if filled.is_empty() {
                                this.passthrough_prefix.extend_from_slice(&this.probe);
                                this.probe.clear();
                                this.phase = EarlyPhase::Passthrough;
                                continue;
                            }
                            this.probe.extend_from_slice(filled);
                            let check_len = this.probe.len().min(EARLY_NOISE_MAGIC.len());
                            if this.probe[..check_len] != EARLY_NOISE_MAGIC[..check_len] {
                                this.passthrough_prefix.extend_from_slice(&this.probe);
                                this.probe.clear();
                                this.phase = EarlyPhase::Passthrough;
                                continue;
                            }
                            if this.probe.len() >= 9 {
                                let json_len = u32::from_be_bytes([
                                    this.probe[5],
                                    this.probe[6],
                                    this.probe[7],
                                    this.probe[8],
                                ]) as usize;
                                if json_len > MAX_EARLY_NOISE_BYTES {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!(
                                            "control EarlyNoise payload too large ({json_len} B)"
                                        ),
                                    )));
                                }
                                let extra = this.probe.len() - 9;
                                if extra >= json_len {
                                    this.passthrough_prefix
                                        .extend_from_slice(&this.probe[9 + json_len..]);
                                    this.probe.clear();
                                    this.phase = EarlyPhase::Passthrough;
                                } else {
                                    let remaining = json_len - extra;
                                    this.probe.clear();
                                    this.phase = EarlyPhase::DiscardPayload { remaining };
                                }
                            }
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                EarlyPhase::DiscardPayload { ref mut remaining } => {
                    if *remaining == 0 {
                        this.phase = EarlyPhase::Passthrough;
                        continue;
                    }
                    let mut sink = [0u8; 1024];
                    let cap = (*remaining).min(sink.len());
                    let mut rb = ReadBuf::new(&mut sink[..cap]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "unexpected EOF inside EarlyNoise preamble",
                                )));
                            }
                            *remaining -= n;
                            if *remaining == 0 {
                                this.phase = EarlyPhase::Passthrough;
                            }
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for EarlyNoiseStripStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub struct Ts2021Session {
    pub h2_tx: h2::client::SendRequest<Bytes>,
    pub authority: String,
    driver_task: tokio::task::JoinHandle<()>,
}

impl Drop for Ts2021Session {
    fn drop(&mut self) {
        self.driver_task.abort();
    }
}

impl Ts2021Session {
    /// Upgrade `/ts2021` to a `controlbase` `Noise_IK` stream and complete the
    /// inner `h2c` client handshake.
    pub async fn connect(
        endpoint: &ControlEndpoint,
        dialer: &dyn TcpDialer,
        skip_cert_verify: bool,
        machine_secret: StaticSecret,
        control_pub: &[u8; 32],
    ) -> io::Result<Self> {
        let mut stream = dial_control_stream(endpoint, dialer, skip_cert_verify).await?;
        let (init_msg, hs) =
            ClientHandshake::initiate(machine_secret, control_pub, CAPABILITY_VERSION)?;
        let handshake_b64 = BASE64_STD.encode(init_msg);
        let path = endpoint.path_for("/ts2021");
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\nConnection: upgrade\r\nUpgrade: {UPGRADE_HEADER_VALUE}\r\n{HANDSHAKE_HEADER_NAME}: {handshake_b64}\r\n\r\n",
            endpoint.host_header()
        );
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        let (status, upgrade_hdr, mut remainder) = read_http1_upgrade_headers(&mut stream).await?;
        if status != 101 {
            return Err(io::Error::other(format!(
                "tailscale /ts2021 upgrade rejected with HTTP {status}"
            )));
        }
        if !upgrade_hdr.eq_ignore_ascii_case(UPGRADE_HEADER_VALUE) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected /ts2021 Upgrade header '{upgrade_hdr}'"),
            ));
        }

        // Read 3-byte controlbase handshake header first so `msgTypeError (3)`
        // of arbitrary length is surfaced cleanly rather than waiting for 51 B.
        while remainder.len() < 3 {
            let mut chunk = [0u8; 256];
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF reading controlbase handshake response header",
                ));
            }
            remainder.extend_from_slice(&chunk[..n]);
        }

        if remainder[0] == MSG_TYPE_ERROR {
            let err_len = u16::from_be_bytes([remainder[1], remainder[2]]) as usize;
            let needed = 3 + err_len.min(4096);
            while remainder.len() < needed {
                let mut chunk = [0u8; 512];
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                remainder.extend_from_slice(&chunk[..n]);
            }
            let end = remainder.len().min(3 + err_len);
            let hint = String::from_utf8_lossy(&remainder[3..end]);
            return Err(io::Error::other(format!(
                "tailscale control server handshake error: {hint}"
            )));
        }

        while remainder.len() < RESPONSE_LEN {
            let mut chunk = [0u8; 256];
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF reading 51-byte controlbase handshake response",
                ));
            }
            remainder.extend_from_slice(&chunk[..n]);
        }

        let mut resp_bytes = [0u8; RESPONSE_LEN];
        resp_bytes.copy_from_slice(&remainder[..RESPONSE_LEN]);
        remainder.drain(..RESPONSE_LEN);

        let ciphers = hs.finalize(&resp_bytes)?;
        let noise_stream = ControlBaseStream::new(stream, ciphers, remainder);
        let stripped = EarlyNoiseStripStream::new(noise_stream);

        let mut h2_builder = h2::client::Builder::new();
        h2_builder
            .initial_window_size(4 * 1024 * 1024)
            .initial_connection_window_size(8 * 1024 * 1024);
        let (h2_tx, h2_conn) = h2_builder
            .handshake(stripped)
            .await
            .map_err(|e| io::Error::other(format!("ts2021 inner h2 handshake failed: {e}")))?;
        let driver_task = tokio::spawn(async move {
            if let Err(e) = h2_conn.await {
                tracing::debug!("ts2021 inner h2 connection closed: {e}");
            }
        });

        Ok(Self {
            h2_tx,
            authority: endpoint.host.clone(),
            driver_task,
        })
    }

    pub async fn register(
        &self,
        node_pub: &[u8; 32],
        payload: &RegisterRequestWire,
    ) -> io::Result<RegisterResponseWire> {
        let mut ready = self
            .h2_tx
            .clone()
            .ready()
            .await
            .map_err(|e| io::Error::other(format!("ts2021 h2 not ready: {e}")))?;
        let body_bytes = serde_json::to_vec(payload)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        let uri = http::Uri::builder()
            .scheme("https")
            .authority(self.authority.as_str())
            .path_and_query("/machine/register")
            .build()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri(uri)
            .header("content-type", "application/json")
            .header("ts-lb", format_prefixed_key(KEY_PREFIX_NODE, node_pub))
            .body(())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        let (resp_fut, mut send_stream) = ready
            .send_request(req, false)
            .map_err(|e| io::Error::other(format!("ts2021 /machine/register send: {e}")))?;
        send_stream
            .send_data(Bytes::from(body_bytes), true)
            .map_err(|e| io::Error::other(format!("ts2021 /machine/register body: {e}")))?;

        let resp = resp_fut
            .await
            .map_err(|e| io::Error::other(format!("ts2021 /machine/register response: {e}")))?;
        let status = resp.status();
        let mut recv = resp.into_body();
        let mut buf = Vec::new();
        while let Some(chunk) = recv.data().await {
            let chunk =
                chunk.map_err(|e| io::Error::other(format!("ts2021 register read: {e}")))?;
            let _ = recv.flow_control().release_capacity(chunk.len());
            if buf.len() + chunk.len() > MAX_REGISTER_RESPONSE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ts2021 /machine/register response exceeded 256 KiB cap",
                ));
            }
            buf.extend_from_slice(&chunk);
        }
        if !status.is_success() {
            let text = String::from_utf8_lossy(&buf);
            return Err(io::Error::other(format!(
                "ts2021 /machine/register HTTP {status}: {text}"
            )));
        }
        let parsed: RegisterResponseWire = serde_json::from_slice(&buf).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid RegisterResponse JSON: {e}"),
            )
        })?;
        if !parsed.error.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("tailscale registration rejected: {}", parsed.error),
            ));
        }
        Ok(parsed)
    }

    pub async fn open_map_stream(
        &self,
        node_pub: &[u8; 32],
        payload: &MapRequestWire,
    ) -> io::Result<MapStreamReader> {
        let mut ready = self
            .h2_tx
            .clone()
            .ready()
            .await
            .map_err(|e| io::Error::other(format!("ts2021 h2 not ready: {e}")))?;
        let body_bytes = serde_json::to_vec(payload)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        let uri = http::Uri::builder()
            .scheme("https")
            .authority(self.authority.as_str())
            .path_and_query("/machine/map")
            .build()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri(uri)
            .header("content-type", "application/json")
            .header("ts-lb", format_prefixed_key(KEY_PREFIX_NODE, node_pub))
            .body(())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        let (resp_fut, mut send_stream) = ready
            .send_request(req, false)
            .map_err(|e| io::Error::other(format!("ts2021 /machine/map send: {e}")))?;
        send_stream
            .send_data(Bytes::from(body_bytes), true)
            .map_err(|e| io::Error::other(format!("ts2021 /machine/map body: {e}")))?;

        let resp = resp_fut
            .await
            .map_err(|e| io::Error::other(format!("ts2021 /machine/map response: {e}")))?;
        if !resp.status().is_success() {
            return Err(io::Error::other(format!(
                "ts2021 /machine/map failed with HTTP {}",
                resp.status()
            )));
        }
        Ok(MapStreamReader {
            recv: resp.into_body(),
            buf: Vec::new(),
            compressed: payload.compress == "zstd",
        })
    }
}

/// Streaming reader for `[u32 LE frame_len][zstd-or-json MapResponse]` frames
/// over an HTTP/2 response stream, releasing H2 flow-control credits per chunk.
pub struct MapStreamReader {
    recv: h2::RecvStream,
    buf: Vec<u8>,
    compressed: bool,
}

impl MapStreamReader {
    pub async fn next_response(&mut self) -> io::Result<Option<MapResponseWire>> {
        while self.buf.len() < 4 {
            match self.recv.data().await {
                Some(Ok(chunk)) => {
                    let _ = self.recv.flow_control().release_capacity(chunk.len());
                    self.buf.extend_from_slice(&chunk);
                }
                Some(Err(e)) => {
                    return Err(io::Error::other(format!(
                        "ts2021 /machine/map stream error: {e}"
                    )));
                }
                None => {
                    if self.buf.is_empty() {
                        return Ok(None);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated 4-byte MapResponse length header",
                    ));
                }
            }
        }

        let frame_len =
            u32::from_le_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
        if frame_len == 0 || frame_len > MAX_MAP_COMPRESSED_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid MapResponse frame length {frame_len}"),
            ));
        }

        let total = 4 + frame_len;
        while self.buf.len() < total {
            match self.recv.data().await {
                Some(Ok(chunk)) => {
                    let _ = self.recv.flow_control().release_capacity(chunk.len());
                    self.buf.extend_from_slice(&chunk);
                }
                Some(Err(e)) => {
                    return Err(io::Error::other(format!(
                        "ts2021 /machine/map stream error: {e}"
                    )));
                }
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated MapResponse frame payload",
                    ));
                }
            }
        }

        let json_bytes = if self.compressed {
            decode_zstd_capped(&self.buf[4..total])?
        } else {
            self.buf[4..total].to_vec()
        };
        self.buf.drain(..total);

        serde_json::from_slice(&json_bytes).map(Some).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid MapResponse JSON: {e}"),
            )
        })
    }
}

pub fn decode_zstd_capped(compressed: &[u8]) -> io::Result<Vec<u8>> {
    let decoder = zstd::stream::Decoder::new(compressed)?;
    let mut limited = decoder.take(MAX_MAP_DECOMPRESSED_BYTES + 1);
    let mut out = Vec::new();
    limited.read_to_end(&mut out)?;
    if out.len() as u64 > MAX_MAP_DECOMPRESSED_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "decompressed MapResponse exceeded 64 MiB safety cap",
        ));
    }
    Ok(out)
}

async fn read_http1_upgrade_headers<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
) -> io::Result<(u16, String, Vec<u8>)> {
    let mut raw = Vec::with_capacity(512);
    let header_end = loop {
        if let Some(pos) = find_header_end(&raw) {
            break pos;
        }
        if raw.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP response headers exceeded 16 KiB cap",
            ));
        }
        let mut chunk = [0u8; 1024];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF reading HTTP upgrade headers",
            ));
        }
        raw.extend_from_slice(&chunk[..n]);
    };

    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    match resp.parse(&raw[..header_end]) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed HTTP upgrade response",
            ));
        }
    }
    let code = resp.code.unwrap_or(0);
    let mut upgrade = String::new();
    for h in resp.headers.iter() {
        if h.name.eq_ignore_ascii_case("upgrade") {
            upgrade = String::from_utf8_lossy(h.value).trim().to_owned();
        }
    }
    let remainder = raw[header_end..].to_vec();
    Ok((code, upgrade, remainder))
}

async fn read_http1_response<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
    max_body: usize,
) -> io::Result<(u16, Vec<u8>)> {
    let mut raw = Vec::with_capacity(1024);
    let header_end = loop {
        if let Some(pos) = find_header_end(&raw) {
            break pos;
        }
        if raw.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP response headers exceeded 16 KiB cap",
            ));
        }
        let mut chunk = [0u8; 1024];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF reading HTTP response headers",
            ));
        }
        raw.extend_from_slice(&chunk[..n]);
    };

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let code = {
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut resp = httparse::Response::new(&mut headers);
        if !matches!(
            resp.parse(&raw[..header_end]),
            Ok(httparse::Status::Complete(_))
        ) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed HTTP response",
            ));
        }
        for h in resp.headers.iter() {
            if h.name.eq_ignore_ascii_case("content-length") {
                let text = std::str::from_utf8(h.value).unwrap_or_default().trim();
                content_length = text.parse::<usize>().ok();
            } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
                let text = String::from_utf8_lossy(h.value);
                if text.to_ascii_lowercase().contains("chunked") {
                    chunked = true;
                }
            }
        }
        resp.code.unwrap_or(0)
    };

    let mut body_raw = raw[header_end..].to_vec();
    if let Some(cl) = content_length {
        if cl > max_body {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("HTTP response Content-Length {cl} exceeds {max_body} cap"),
            ));
        }
        while body_raw.len() < cl {
            let mut chunk = [0u8; 4096];
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated HTTP response body",
                ));
            }
            body_raw.extend_from_slice(&chunk[..n]);
        }
        body_raw.truncate(cl);
        return Ok((code, body_raw));
    }

    loop {
        if body_raw.len() > max_body * 2 + 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP response body exceeded safety cap",
            ));
        }
        let mut chunk = [0u8; 4096];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        body_raw.extend_from_slice(&chunk[..n]);
    }

    if chunked {
        let decoded = decode_chunked_body(&body_raw, max_body)?;
        Ok((code, decoded))
    } else {
        if body_raw.len() > max_body {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP response body exceeded safety cap",
            ));
        }
        Ok((code, body_raw))
    }
}

fn decode_chunked_body(raw: &[u8], max_body: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete chunk size line",
            ));
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_end]).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in chunk size")
        })?;
        let hex_size = size_line.split(';').next().unwrap_or_default().trim();
        let chunk_len = usize::from_str_radix(hex_size, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid hex chunk length"))?;
        pos += rel_end + 2;
        if chunk_len == 0 {
            return Ok(out);
        }
        if out.len() + chunk_len > max_body {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunked HTTP body exceeded safety cap",
            ));
        }
        if pos + chunk_len + 2 > raw.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated chunk payload",
            ));
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len + 2;
    }
    Err(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "missing terminal zero chunk",
    ))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|idx| idx + 4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_endpoint_preserves_explicit_http_port_without_rewriting_to_443() {
        let def = ControlEndpoint::parse("").unwrap();
        assert!(def.is_https);
        assert_eq!(def.host, DEFAULT_CONTROL_HOST);
        assert_eq!(def.port, 443);

        let hs_http =
            ControlEndpoint::parse(&format!("{}://hs.corp.example:8080/sub", "http")).unwrap();
        assert!(!hs_http.is_https);
        assert_eq!(hs_http.host, "hs.corp.example");
        assert_eq!(hs_http.port, 8080);
        assert_eq!(hs_http.base_path, "/sub");
        assert_eq!(hs_http.host_header(), "hs.corp.example:8080");
        assert_eq!(hs_http.path_for("/ts2021"), "/sub/ts2021");

        assert!(ControlEndpoint::parse(&format!("{}://bad.example", "ftp")).is_err());
    }

    #[tokio::test]
    async fn early_noise_strip_stream_handles_both_preamble_and_plain_h2() {
        let mut with_early = Vec::new();
        with_early.extend_from_slice(EARLY_NOISE_MAGIC);
        let early_json = br#"{"nodeKeyChallenge":"chalpub:abcd"}"#;
        with_early.extend_from_slice(&(early_json.len() as u32).to_be_bytes());
        with_early.extend_from_slice(early_json);
        with_early.extend_from_slice(b"H2_SETTINGS_FRAME");

        let (mut tx, rx) = tokio::io::duplex(256);
        tx.write_all(&with_early).await.unwrap();
        drop(tx);

        let mut stripped = EarlyNoiseStripStream::new(rx);
        let mut out = Vec::new();
        stripped.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"H2_SETTINGS_FRAME");

        // Without EarlyNoise preamble, every byte passes through untouched.
        let (mut tx2, rx2) = tokio::io::duplex(256);
        tx2.write_all(b"\x00\x00\x06\x04\x00\x00\x00\x00\x00PAYLOAD")
            .await
            .unwrap();
        drop(tx2);

        let mut stripped2 = EarlyNoiseStripStream::new(rx2);
        let mut out2 = Vec::new();
        stripped2.read_to_end(&mut out2).await.unwrap();
        assert_eq!(out2, b"\x00\x00\x06\x04\x00\x00\x00\x00\x00PAYLOAD");
    }
}
