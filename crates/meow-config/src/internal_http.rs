//! Tiny HTTP/1.1 GET client for every internal fetch (subscriptions,
//! proxy/rule providers, geodata, the optional external UI).
//!
//! Dials either directly — through `meow_common::connect_tcp_host`, so the
//! host app's resolver / `SocketProtector` hooks apply — or through a meow
//! `Proxy` adapter, so fetches that target GFW-blocked hosts like
//! `raw.githubusercontent.com` can route through one of the user's upstream
//! nodes. HTTPS goes through `meow_transport::tls::TlsLayer` (BoringSSL), the
//! same stack the proxies use; there is no separate HTTP-client TLS.
//!
//! Scope is intentionally minimal:
//!   * `GET` only.
//!   * HTTP/1.1, `Connection: close`, `Accept-Encoding: identity`.
//!   * Follows up to 5 redirects (`3xx` with `Location`).
//!   * No streaming — full body buffered in memory, capped at
//!     `MAX_BODY_BYTES` (256 MiB).

use anyhow::{anyhow, bail, Result};
use meow_common::adapter::Proxy;
use meow_common::dial::with_dial_deadline;
use meow_common::metadata::Metadata;
use meow_common::{connect_tcp_host, ConnType, Network};
use meow_transport::tls::{TlsConfig, TlsLayer};
use meow_transport::Transport as _;
use smol_str::SmolStr;
use std::ffi::OsStr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::time::Instant;
use tracing::{debug, warn};
use url::Url;

const MAX_REDIRECTS: u8 = 5;
/// Bounds the proxy dial and the TLS handshake. Without it, a fetch through
/// an unreachable upstream (e.g. rule-provider load at startup while the
/// network is down) inherits the adapter's connect behaviour — which for some
/// protocols never times out — and stalls the caller indefinitely
/// (BaoLianDeng#79: config update froze the app until force quit).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const READ_TIMEOUT: Duration = Duration::from_secs(60);
pub(crate) const MAX_BODY_BYTES: usize = 256 * 1024 * 1024; // 256 MiB hard ceiling
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;

#[cfg(test)]
type DirectTcpFuture = std::pin::Pin<
    Box<dyn std::future::Future<Output = std::io::Result<tokio::net::TcpStream>> + Send>,
>;

#[cfg(test)]
type DirectTcpHook = dyn Fn(String, u16) -> DirectTcpFuture + Send + Sync;

#[cfg(test)]
static DIRECT_TCP_HOOK: parking_lot::RwLock<Option<Arc<DirectTcpHook>>> =
    parking_lot::RwLock::new(None);

/// Direct dials stay behind one small function so unit tests can script
/// candidate timing; the OS does not let a loopback peer delay a TCP handshake
/// deterministically.
async fn direct_tcp_connect(host: &str, port: u16) -> std::io::Result<tokio::net::TcpStream> {
    #[cfg(test)]
    let hook = DIRECT_TCP_HOOK.read().clone();
    #[cfg(test)]
    if let Some(hook) = hook {
        return hook(host.to_owned(), port).await;
    }
    connect_tcp_host(host, port).await
}

/// Header names this client writes itself or that frame the request, so a
/// user-supplied entry with one of these names is dropped instead of emitted
/// (RFC 9110 §7.6.1 hop-by-hop set plus the framing lines `fetch_one`
/// controls). Mirrors Go `net/http`'s `reqWriteExcludeHeader`: a second
/// `Host:`/`Content-Length:` line is a request-smuggling primitive, and a
/// configured `Accept-Encoding: gzip` would return an undecodable body.
/// `User-Agent` is not listed — it is handled by replace semantics instead.
const RESERVED_HEADER_NAMES: [&str; 12] = [
    "host",
    "connection",
    "content-length",
    "accept-encoding",
    "transfer-encoding",
    "trailer",
    "te",
    "upgrade",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
];

/// Trust mode for internal HTTPS (`MEOW_HTTP_SYSTEM_CA`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpSystemCa {
    /// Mozilla roots only. Exact `false`.
    Off,
    /// Mozilla roots plus a native-store snapshot. Unset, `true`, or invalid.
    On,
}

/// Parse `MEOW_HTTP_SYSTEM_CA`. Unset and the exact UTF-8 string `true`
/// enable native roots (the default, matching mihomo). Exact `false` is
/// Mozilla-only. Empty, padded, other-cased, and non-Unicode values are
/// invalid: warn and keep the default (Mozilla plus native). Tests pass
/// `OsStr` values so they never mutate the process env.
fn parse_meow_http_system_ca(value: Option<&OsStr>) -> HttpSystemCa {
    match value {
        None => HttpSystemCa::On,
        Some(raw) => match raw.to_str() {
            Some("true") => HttpSystemCa::On,
            Some("false") => HttpSystemCa::Off,
            Some(other) => {
                warn!(
                    value = other,
                    "MEOW_HTTP_SYSTEM_CA must be exactly `true` or `false` (case-sensitive); \
                     ignoring and using the default (Mozilla CA roots plus native store) \
                     for internal HTTPS"
                );
                HttpSystemCa::On
            }
            None => {
                warn!(
                    "MEOW_HTTP_SYSTEM_CA is not valid Unicode; \
                     ignoring and using the default (Mozilla CA roots plus native store) \
                     for internal HTTPS"
                );
                HttpSystemCa::On
            }
        },
    }
}

/// Process-lifetime decision. First internal HTTPS request wins; restart
/// to pick up an env change.
fn http_system_ca() -> HttpSystemCa {
    static DECISION: OnceLock<HttpSystemCa> = OnceLock::new();
    *DECISION.get_or_init(|| {
        parse_meow_http_system_ca(std::env::var_os("MEOW_HTTP_SYSTEM_CA").as_deref())
    })
}

fn is_reserved_header(name: &str) -> bool {
    RESERVED_HEADER_NAMES
        .iter()
        .any(|reserved| name.eq_ignore_ascii_case(reserved))
}

/// RFC 9110 `tchar` set (token characters): the ONLY bytes a header field
/// name may contain. Go's writer enforces the same via `httpguts
/// .ValidHeaderFieldName`.
#[inline]
fn is_tchar(b: u8) -> bool {
    matches!(b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-'
        | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
        | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z')
}

/// A valid header field name is non-empty and all-tchar. In particular this
/// rejects whitespace around/between the name and the colon (`"Host "`,
/// `" Host"`, `"Host\t"`, `"Ho st"`) and any non-ASCII byte: such names miss
/// the exact-match reserved-name filter below and would be emitted as
/// `Host : evil`, which tolerant intermediaries can normalize back to a
/// second `Host:` line — a parser-differential request-smuggling input.
/// Names are rejected, never trimmed/rewritten.
#[inline]
fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(is_tchar)
}

/// A valid header field value per RFC 9110/Go's `ValidHeaderFieldValue`:
/// SP, HTAB, and any byte in the visible range plus 0x80..=0xFF (obs
/// latin-1 values are tolerated, matching Go); every other CTL (including
/// CR/LF, 0x00-0x08, 0x0A-0x1F, DEL) is rejected. Shared with `global-ua`
/// validation as [`meow_common::is_valid_http_header_value`].
#[inline]
fn is_valid_header_value(value: &str) -> bool {
    meow_common::is_valid_http_header_value(value)
}

/// Resolve a `proxy:`-style download-proxy field against the published route
/// map: absent, empty, or `DIRECT` fetch direct; any other name must resolve
/// to a built proxy or group. An unresolvable name fails the fetch loudly —
/// the alternative (silently falling back to direct) would leak egress past a
/// chain the config declared (issue #625).
pub fn resolve_download_proxy(
    registry: &meow_proxy::dialer::ProxyRegistry,
    name: Option<&str>,
) -> Result<Option<Arc<dyn Proxy>>> {
    match name {
        None | Some("") => Ok(None),
        // Whitespace-only is almost surely a typo — reject rather than
        // silently downgrading to a direct fetch (same posture as
        // `dialer-proxy`, proxy_provider.rs).
        Some(s) if s.trim().is_empty() => Err(anyhow!(
            "download proxy name is blank — expected a proxy/group name or DIRECT"
        )),
        Some(s) => {
            let name = s.trim();
            if name.eq_ignore_ascii_case("DIRECT") {
                return Ok(None);
            }
            registry
                .resolve_name(name)
                .map(Some)
                .ok_or_else(|| anyhow!("download proxy '{name}' is not a known proxy or group"))
        }
    }
}

/// Fetch `url` via `proxy` and return the response body.
///
/// Follows up to 5 redirects (302/301/307/308). Returns an
/// error for non-2xx terminal responses, oversize bodies, or transport errors.
pub async fn fetch_via_proxy(url: &str, proxy: &Arc<dyn Proxy>) -> Result<Vec<u8>> {
    fetch(url, Some(proxy), &[]).await
}

/// Fetch `url` over a direct connection (no proxy) and return the body.
pub async fn fetch_direct(url: &str) -> Result<Vec<u8>> {
    fetch(url, None, &[]).await
}

/// Fetch `url`, directly or via `proxy`, sending `headers` in addition to the
/// defaults, and return the response body.
///
/// Follows up to 5 redirects (302/301/307/308). Returns an error for non-2xx
/// terminal responses, oversize bodies, or transport errors.
pub async fn fetch(
    url: &str,
    proxy: Option<&Arc<dyn Proxy>>,
    headers: &[(String, String)],
) -> Result<Vec<u8>> {
    fetch_response(url, proxy, headers)
        .await
        .map(|response| response.body)
}

/// [`fetch`], returning the response header fields along with the body.
pub async fn fetch_response(
    url: &str,
    proxy: Option<&Arc<dyn Proxy>>,
    headers: &[(String, String)],
) -> Result<Response> {
    fetch_capped(url, proxy, headers, MAX_BODY_BYTES, false).await
}

/// [`fetch`] with an opt-in direct fallback, used only by the geodata
/// downloader: when the FIRST request's proxy dial fails (connect-phase
/// only — the `CONNECT_TIMEOUT` bound included), a warn is logged and the
/// whole fetch restarts with `proxy: None`. Post-dial failures (TLS
/// handshake, HTTP status, body framing) and dials on redirect hops NEVER
/// fall back — a mid-chain failure must not silently leak egress past the
/// proxy the config routed the download through.
///
/// Deliberately NOT used by provider/subscription fetches: an explicit
/// `proxy:` there loud-fails instead of degrading to direct (issue #625).
pub(crate) async fn fetch_or_direct(
    url: &str,
    proxy: Option<&Arc<dyn Proxy>>,
    headers: &[(String, String)],
) -> Result<Vec<u8>> {
    fetch_capped(url, proxy, headers, MAX_BODY_BYTES, true)
        .await
        .map(|response| response.body)
}

/// A terminal 2xx response, after redirects.
#[derive(Debug)]
pub struct Response {
    /// The body, with any chunked framing removed.
    pub body: Vec<u8>,
    /// Header fields in the order received. A field whose value is not
    /// UTF-8 is left out.
    headers: Vec<(String, String)>,
}

impl Response {
    /// The value of the first header field named `name`, compared
    /// case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(field, _)| field.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// [`fetch_response`] with the body cap as a parameter, so tests can
/// exercise the oversize paths without transferring hundreds of megabytes.
/// `direct_fallback` is the [`fetch_or_direct`] opt-in described there.
async fn fetch_capped(
    url: &str,
    proxy: Option<&Arc<dyn Proxy>>,
    headers: &[(String, String)],
    limit: usize,
    direct_fallback: bool,
) -> Result<Response> {
    let mut current = Url::parse(url).map_err(|e| anyhow!("invalid URL: {e}"))?;
    let mut headers = headers.to_vec();
    for attempt in 0..=MAX_REDIRECTS {
        match fetch_one(&current, proxy, &headers, limit).await {
            Ok(Outcome::Body(response)) => return Ok(response),
            Ok(Outcome::Redirect(next)) => {
                let next = current
                    .join(&next)
                    .map_err(|e| anyhow!("bad redirect Location: {e}"))?;
                if current.origin() != next.origin() {
                    headers.retain(|(name, _)| {
                        ![
                            "authorization",
                            "cookie",
                            "cookie2",
                            "proxy-authorization",
                            "www-authenticate",
                        ]
                        .iter()
                        .any(|sensitive| name.eq_ignore_ascii_case(sensitive))
                    });
                }
                current = next;
            }
            Err(e) => {
                // Only the very first hop's proxy-dial failure may fall
                // back: `attempt == 0` guards a mid-redirect dial error
                // from silently going direct, and `ProxyDialFailed`
                // confines the retry to the connect phase — TLS, HTTP
                // status and body errors keep their loud failure.
                if direct_fallback && attempt == 0 && e.is::<ProxyDialFailed>() {
                    warn!("{e:#}; falling back to a direct fetch");
                    return Box::pin(fetch_capped(url, None, &headers, limit, false)).await;
                }
                return Err(e);
            }
        }
    }
    bail!("too many redirects (> {MAX_REDIRECTS})")
}

enum Outcome {
    Body(Response),
    Redirect(String),
}

/// Marker wrapping a proxy-dial failure from `fetch_one`. It exists so the
/// [`fetch_or_direct`] opt-in can distinguish "the connect phase through
/// the configured proxy never got a socket" (eligible for a direct retry)
/// from every later failure, which stays loud. Display forwards to the
/// wrapped error's message and `source` to ITS source, so the marker adds
/// no link of its own: `{e:#}` prints each message once and error
/// messages are unchanged for callers that never opt in.
#[derive(Debug)]
struct ProxyDialFailed(anyhow::Error);

impl std::fmt::Display for ProxyDialFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for ProxyDialFailed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.source()
    }
}

async fn fetch_one(
    url: &Url,
    proxy: Option<&Arc<dyn Proxy>>,
    headers: &[(String, String)],
    limit: usize,
) -> Result<Outcome> {
    let scheme = url.scheme();
    let is_https = match scheme {
        "https" => true,
        "http" => false,
        other => bail!("unsupported URL scheme '{other}'"),
    };
    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("URL has no host"))?
        .to_string();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| anyhow!("URL has no port"))?;
    let path_and_query = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    };

    let conn: Box<dyn meow_transport::Stream> = match proxy {
        Some(proxy) => {
            // `host_str()` retains IPv6 brackets — fold *only* the
            // bracketed literal into `dst_ip` so a host-first encoder
            // does not emit `"[::1]"` as a domain; this path bypasses
            // `pre_handle_metadata`. A bare literal like `127.0.0.1`
            // keeps its domain-typed wire form — remote resolvers accept
            // it and the shape is load-bearing in tests.
            let literal = if host.starts_with('[') {
                meow_common::metadata_ip_literal(&host)
            } else {
                None
            };
            let metadata = Metadata {
                network: Network::Tcp,
                conn_type: ConnType::Http,
                host: if literal.is_none() {
                    SmolStr::from(&host)
                } else {
                    SmolStr::default()
                },
                dst_ip: literal,
                dst_port: port,
                // Provider/geodata/subscription fetches are housekeeping —
                // a `lazy` group serving this dial must not count it as use.
                internal: true,
                ..Metadata::default()
            };
            let conn =
                with_dial_deadline(Instant::now() + CONNECT_TIMEOUT, proxy.dial_tcp(&metadata))
                    .await
                    .map_err(|_| {
                        ProxyDialFailed(anyhow!(
                            "dial via proxy '{}' timed out after {CONNECT_TIMEOUT:?}",
                            proxy.name()
                        ))
                    })?
                    .map_err(|e| {
                        ProxyDialFailed(anyhow!("dial via proxy '{}': {e}", proxy.name()))
                    })?;
            Box::new(conn)
        }
        None => {
            // Resolver-aware direct dial: honours the host app's
            // `HostResolver` / `SocketProtector` hooks (VPN apps), then falls
            // back to the system resolver.
            let host_str = host.trim_start_matches('[').trim_end_matches(']');
            let conn = with_dial_deadline(
                Instant::now() + CONNECT_TIMEOUT,
                direct_tcp_connect(host_str, port),
            )
            .await
            .map_err(|_| anyhow!("connect to {host}:{port} timed out after {CONNECT_TIMEOUT:?}"))?
            .map_err(|e| anyhow!("connect to {host}:{port}: {e}"))?;
            Box::new(conn)
        }
    };

    // mihomo parity (component/http/http.go): a user-supplied User-Agent
    // replaces the built-in one instead of duplicating the field line.
    let has_custom_ua = headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("user-agent"));
    let mut request = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Accept: */*\r\n\
         Accept-Encoding: identity\r\n\
         Connection: close\r\n",
        path = path_and_query,
        host_header = host_header(&host, port, is_https),
    );
    if !has_custom_ua {
        request.push_str("User-Agent: ");
        // `global-ua` when set, else clash.meta/<version> (issue #974).
        request.push_str(&meow_common::effective_user_agent());
        request.push_str("\r\n");
    }
    for (name, value) in headers {
        // Full RFC 9110 token validation — NOT a mere CR/LF/colon check:
        // `"Host "`/`" Host"`/`"Host\t"` would dodge the reserved-name match
        // below and be emitted as `Host : evil`, which tolerant intermediaries
        // can normalize into a second `Host:` line (request smuggling).
        // Names/values are rejected as-is, never trimmed or rewritten.
        if !is_valid_header_name(name) || !is_valid_header_value(value) {
            bail!("invalid HTTP header {name:?}");
        }
        if is_reserved_header(name) {
            // mihomo parity (net/http reqWriteExcludeHeader): never let a
            // user header duplicate or override the request's own framing
            // lines — a second `Host:`/`Content-Length:` is a classic
            // request-smuggling primitive, and a configured
            // `Accept-Encoding: gzip` would return a body meow can't decode.
            debug!("ignoring reserved provider header {name:?}");
            continue;
        }
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");

    let mut stream = if is_https {
        // Same TlsLayer the proxies dial with (BoringSSL). Native OS
        // roots are on by default for internal HTTPS (mihomo-like);
        // `MEOW_HTTP_SYSTEM_CA=false` restores Mozilla-only. Outbound
        // proxy TLS is unchanged (always Mozilla-only).
        let tls_config = TlsConfig::new(host.trim_start_matches('[').trim_end_matches(']'));
        let tls = match http_system_ca() {
            HttpSystemCa::On => TlsLayer::with_system_roots(&tls_config),
            HttpSystemCa::Off => TlsLayer::new(&tls_config),
        }
        .map_err(|e| anyhow!("invalid TLS server name '{host}': {e}"))?;
        tokio::time::timeout(CONNECT_TIMEOUT, tls.connect(conn))
            .await
            .map_err(|_| anyhow!("TLS handshake to {host} timed out after {CONNECT_TIMEOUT:?}"))?
            .map_err(|e| anyhow!("TLS handshake to {host}: {e}"))?
    } else {
        conn
    };
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    read_response(&mut stream, limit).await
}

fn host_header(host: &str, port: u16, is_https: bool) -> String {
    let default_port = if is_https { 443 } else { 80 };
    if port == default_port {
        host.to_string()
    } else {
        format!("{host}:{port}")
    }
}

async fn read_response<S>(stream: &mut S, limit: usize) -> Result<Outcome>
where
    S: AsyncRead + Unpin,
{
    let mut reader = BufReader::new(stream);
    tokio::time::timeout(READ_TIMEOUT, read_response_inner(&mut reader, limit))
        .await
        .map_err(|_| anyhow!("response read timed out after {READ_TIMEOUT:?}"))?
}

async fn read_response_inner(
    reader: &mut (impl AsyncBufRead + Unpin),
    limit: usize,
) -> Result<Outcome> {
    let mut head = Vec::new();
    let mut saw_status_line = false;
    loop {
        let remaining = MAX_HEADER_BYTES - head.len();
        if remaining == 0 {
            bail!("HTTP response headers exceed {MAX_HEADER_BYTES} bytes");
        }
        let start = head.len();
        (&mut *reader)
            .take(remaining as u64)
            .read_until(b'\n', &mut head)
            .await?;
        let line = &head[start..];
        if !line.ends_with(b"\n") {
            if head.len() == MAX_HEADER_BYTES {
                bail!("HTTP response headers exceed {MAX_HEADER_BYTES} bytes");
            }
            bail!("incomplete HTTP response (no header terminator)");
        }
        if !matches!(line, b"\r\n" | b"\n") {
            saw_status_line = true;
        } else if saw_status_line {
            break;
        }
    }

    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    let parsed = resp
        .parse(&head)
        .map_err(|e| anyhow!("response parse error: {e}"))?;
    if parsed.is_partial() {
        bail!("incomplete HTTP response (no header terminator)");
    }
    let status = resp
        .code
        .ok_or_else(|| anyhow!("response missing status code"))?;

    if (300..400).contains(&status) {
        for h in resp.headers.iter() {
            if h.name.eq_ignore_ascii_case("location") {
                let loc = std::str::from_utf8(h.value)
                    .map_err(|e| anyhow!("non-UTF-8 Location header: {e}"))?;
                return Ok(Outcome::Redirect(loc.to_string()));
            }
        }
        bail!("HTTP {status} redirect without Location header");
    }
    if !(200..300).contains(&status) {
        // Fetch errors reach provider logs and the logbook. An error page
        // can echo subscription credentials or contain private provider data.
        bail!("HTTP {status}");
    }
    // A declared Content-Length above the cap is rejected outright (issue
    // #431) — a dishonest or huge value must not be trusted over the cap.
    let mut content_length = None;
    for h in resp.headers.iter() {
        if h.name.eq_ignore_ascii_case("content-length") {
            let declared = std::str::from_utf8(h.value)
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .ok_or_else(|| anyhow!("invalid Content-Length header"))?;
            if declared > limit as u64 {
                bail!("response exceeds max body size ({limit} bytes)");
            }
            let declared = declared as usize;
            if content_length.is_some_and(|previous| previous != declared) {
                bail!("conflicting Content-Length headers");
            }
            content_length = Some(declared);
        }
    }
    let chunked = resp.headers.iter().any(|header| {
        header.name.eq_ignore_ascii_case("transfer-encoding")
            && std::str::from_utf8(header.value).is_ok_and(|value| {
                value
                    .split(',')
                    .any(|v| v.trim().eq_ignore_ascii_case("chunked"))
            })
    });
    let headers = resp
        .headers
        .iter()
        .filter_map(|header| {
            let value = std::str::from_utf8(header.value).ok()?;
            Some((header.name.to_owned(), value.trim().to_owned()))
        })
        .collect();
    let body = if chunked {
        // Keep the wire-size bound as well as the decoded-body bound.
        let remaining = limit.saturating_add(MAX_HEADER_BYTES) - head.len();
        read_chunked_body(&mut reader.take(remaining as u64), limit).await?
    } else {
        let size = content_length.unwrap_or(limit);
        let mut body = Vec::new();
        append_body(reader, &mut body, size, size).await?;
        if let Some(declared) = content_length {
            // We request Connection: close. An EOF check also rejects
            // bytes sent beyond the declared length.
            if body.len() != declared || !reader.fill_buf().await?.is_empty() {
                bail!("response body length does not match Content-Length");
            }
        } else if body.len() == limit && !reader.fill_buf().await?.is_empty() {
            bail!("response exceeds max body size ({limit} bytes)");
        }
        body
    };
    Ok(Outcome::Body(Response { body, headers }))
}

async fn append_body(
    reader: &mut (impl AsyncBufRead + Unpin),
    body: &mut Vec<u8>,
    size: usize,
    limit: usize,
) -> std::io::Result<()> {
    let end = body.len() + size;
    while body.len() < end {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            break;
        }
        let count = available.len().min(end - body.len());
        let needed = body.len() + count;
        if needed > body.capacity() {
            // Grow as bytes arrive and clamp geometric growth to the cap.
            let capacity = needed.max(body.capacity().saturating_mul(2).min(limit));
            body.reserve_exact(capacity - body.len());
        }
        body.extend_from_slice(&available[..count]);
        reader.consume(count);
    }
    Ok(())
}

async fn read_chunked_body(
    reader: &mut (impl AsyncBufRead + Unpin),
    limit: usize,
) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        (&mut *reader)
            .take(MAX_CHUNK_LINE_BYTES as u64)
            .read_until(b'\n', &mut line)
            .await?;
        let size_text = line
            .strip_suffix(b"\r\n")
            .ok_or_else(|| anyhow!("incomplete chunk-size line"))?;
        let size_text =
            std::str::from_utf8(size_text).map_err(|e| anyhow!("non-UTF-8 chunk size: {e}"))?;
        let size =
            usize::from_str_radix(size_text.split(';').next().unwrap_or_default().trim(), 16)
                .map_err(|e| anyhow!("invalid chunk size: {e}"))?;

        if size == 0 {
            break;
        }
        if size > limit - body.len() {
            bail!("response exceeds max body size ({limit} bytes)");
        }
        let end = body.len() + size;
        append_body(reader, &mut body, size, limit).await?;
        let mut crlf = [0; 2];
        if body.len() != end {
            bail!("incomplete chunk data");
        }
        reader.read_exact(&mut crlf).await?;
        if crlf != *b"\r\n" {
            bail!("incomplete chunk data");
        }
    }

    // A zero chunk is followed by optional trailers and a final CRLF.
    let mut trailers = reader.take(MAX_HEADER_BYTES as u64);
    loop {
        line.clear();
        trailers.read_until(b'\n', &mut line).await?;
        match line.as_slice() {
            b"\r\n" => return Ok(body),
            line if line.ends_with(b"\r\n") => {}
            _ => bail!("incomplete chunked response trailers"),
        }
    }
}

/// Pick the first proxy named in the user's `proxies:` config block and look
/// it up in the supplied proxy map.
///
/// Returns `None` if there are no `proxies:` entries, if the first entry has
/// no `name:` field, or if that name isn't in the map (e.g. it failed to
/// load during proxy construction).
pub fn first_named_proxy(
    raw_proxies: Option<&[std::collections::HashMap<String, serde_json::Value>]>,
    proxies: &std::collections::HashMap<smol_str::SmolStr, Arc<dyn Proxy>>,
) -> Option<Arc<dyn Proxy>> {
    let entry = raw_proxies?.first()?;
    let name = entry.get("name")?.as_str()?;
    proxies.get(name).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{Dial, ScriptedProxy};
    use std::net::{IpAddr, SocketAddr};

    const CONTROLLED_HOST: &str = "controlled.invalid";

    type CandidateDial = dyn Fn(SocketAddr) -> DirectTcpFuture + Send + Sync;

    struct ControlledResolver {
        addrs: Vec<IpAddr>,
    }

    #[async_trait::async_trait]
    impl meow_common::HostResolver for ControlledResolver {
        async fn resolve(&self, host: &str) -> std::io::Result<IpAddr> {
            self.resolve_all(host)
                .await?
                .first()
                .copied()
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no address"))
        }

        async fn resolve_all(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
            if host == CONTROLLED_HOST {
                return Ok(self.addrs.clone());
            }
            // Keep the process-global hook transparent to sibling tests that
            // resolve ordinary loopback URLs while this one is installed.
            let addrs = tokio::net::lookup_host((host, 0)).await?;
            Ok(addrs.map(|addr| addr.ip()).collect())
        }
    }

    struct DirectControlGuard {
        previous_resolver: Option<Arc<dyn meow_common::HostResolver>>,
    }

    impl DirectControlGuard {
        fn install(addrs: Vec<IpAddr>, dial: Arc<CandidateDial>) -> Self {
            let previous_resolver = meow_common::host_resolver();
            let hook: Arc<DirectTcpHook> = Arc::new(move |host, port| {
                let dial = Arc::clone(&dial);
                let fut: DirectTcpFuture = Box::pin(async move {
                    if host != CONTROLLED_HOST {
                        return connect_tcp_host(&host, port).await;
                    }
                    // Mirror `connect_tcp_host` — production resolution and
                    // candidate scheduling; only the terminal kernel connect is scripted.
                    let addrs = meow_common::resolve_host_all(&host, port).await?;
                    meow_common::connect_tcp_candidates(addrs, move |addr| dial(addr)).await
                });
                fut
            });
            *DIRECT_TCP_HOOK.write() = Some(hook);
            meow_common::set_host_resolver(Arc::new(ControlledResolver { addrs }));
            Self { previous_resolver }
        }
    }

    impl Drop for DirectControlGuard {
        fn drop(&mut self) {
            *DIRECT_TCP_HOOK.write() = None;
            match self.previous_resolver.take() {
                Some(resolver) => meow_common::set_host_resolver(resolver),
                None => meow_common::clear_host_resolver(),
            }
        }
    }

    fn direct_control_serial() -> &'static tokio::sync::Mutex<()> {
        static SERIAL: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
        SERIAL.get_or_init(|| tokio::sync::Mutex::new(()))
    }

    #[tokio::test]
    async fn read_response_decodes_chunked_body_and_extensions() {
        let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;foo=bar\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Trailer: yes\r\n\r\n";
        let (mut client, mut server) = tokio::io::duplex(response.len());
        server.write_all(response).await.unwrap();
        // The terminal chunk finishes the response even if the socket is
        // still open.
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            read_response(&mut client, MAX_BODY_BYTES),
        )
        .await
        .unwrap()
        .unwrap();
        match result {
            Outcome::Body(response) => assert_eq!(response.body, b"Wikipedia"),
            Outcome::Redirect(_) => panic!("unexpected redirect"),
        }
    }

    #[tokio::test]
    async fn read_response_keeps_header_fields_for_lookup() {
        let mut response = &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nSubscription-Userinfo:  upload=1; total=2 \r\nX-Dup: first\r\nx-dup: second\r\nX-Bin: \xff\r\n\r\nok"[..];
        let Outcome::Body(response) = read_response(&mut response, MAX_BODY_BYTES).await.unwrap()
        else {
            panic!("unexpected redirect");
        };
        assert_eq!(response.body, b"ok");
        assert_eq!(
            response.header("subscription-userinfo"),
            Some("upload=1; total=2"),
            "names compare case-insensitively and values are trimmed"
        );
        assert_eq!(
            response.header("X-DUP"),
            Some("first"),
            "the first field wins"
        );
        assert_eq!(
            response.header("x-bin"),
            None,
            "a non-UTF-8 value reads as absent"
        );
        assert_eq!(response.header("etag"), None);
    }

    #[tokio::test]
    async fn read_response_rejects_truncated_chunk() {
        let mut response = &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabc"[..];
        assert!(read_response(&mut response, MAX_BODY_BYTES).await.is_err());
    }

    #[tokio::test]
    async fn read_response_bounds_headers_chunk_lines_and_trailers() {
        let oversized_headers = format!(
            "HTTP/1.1 200 OK\r\nX-Header: {}\r\n\r\n",
            "a".repeat(MAX_HEADER_BYTES)
        );
        let oversized_chunk_line = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0;ext={}\r\n\r\n",
            "a".repeat(MAX_CHUNK_LINE_BYTES)
        );
        let oversized_trailers = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Trailer: {}\r\n\r\n",
            "a".repeat(MAX_HEADER_BYTES)
        );
        for response in [oversized_headers, oversized_chunk_line, oversized_trailers] {
            assert!(read_response(&mut response.as_bytes(), MAX_BODY_BYTES)
                .await
                .is_err());
        }
    }

    #[tokio::test]
    async fn fetch_errors_omit_url_credentials() {
        for (url, category) in [
            (
                "http://user:secret-password@127.0.0.1:invalid/private-token?token=query-secret",
                "invalid URL",
            ),
            (
                "file:///private-token?token=query-secret",
                "unsupported URL scheme",
            ),
        ] {
            let error = fetch_direct(url).await.unwrap_err();
            assert!(error.to_string().contains(category), "{error}");
            let diagnostic = format!("{error} {error:#} {error:?}");
            for secret in ["secret-password", "private-token", "query-secret"] {
                assert!(!diagnostic.contains(secret), "{diagnostic}");
            }
        }
    }

    #[tokio::test]
    async fn fetch_status_errors_omit_response_content() {
        for response in [
            b"HTTP/1.1 403 body-secret\r\nContent-Length: 11\r\n\r\nbody-secret".as_slice(),
            b"HTTP/1.1 503 Unavailable\r\nTransfer-Encoding: chunked\r\n\r\nb\r\nbody-secret\r\n0\r\n\r\n".as_slice(),
        ] {
            let url = spawn_raw_http_server(response).await;
            let error = fetch_direct(&url).await.unwrap_err();
            let status = std::str::from_utf8(&response[9..12]).unwrap();
            assert_eq!(error.to_string(), format!("HTTP {status}"));
            assert!(!format!("{error:#} {error:?}").contains("body-secret"));
        }
    }

    #[tokio::test]
    async fn fetch_redirect_errors_omit_location() {
        let url = spawn_raw_http_server(
            b"HTTP/1.1 302 Found\r\nLocation: http://user:secret-password@127.0.0.1:invalid/private-token?token=query-secret\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        let error = fetch_direct(&url).await.unwrap_err();
        assert!(error.to_string().contains("bad redirect Location"));
        let diagnostic = format!("{error} {error:#} {error:?}");
        for secret in ["secret-password", "private-token", "query-secret"] {
            assert!(!diagnostic.contains(secret), "{diagnostic}");
        }
    }

    #[tokio::test]
    async fn fetch_redirect_limit_omits_original_url() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/private-token?token=query-secret",
            listener.local_addr().unwrap()
        );
        let server = tokio::spawn(async move {
            for _ in 0..=MAX_REDIRECTS {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = [0u8; 1024];
                let received = stream.read(&mut request).await.unwrap();
                assert!(received > 0);
                stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: /private-token?token=query-secret\r\nContent-Length: 0\r\n\r\n").await.unwrap();
                stream.shutdown().await.unwrap();
            }
        });
        let error = tokio::time::timeout(Duration::from_secs(5), fetch_direct(&url))
            .await
            .unwrap()
            .unwrap_err();
        server.await.unwrap();
        assert!(error.to_string().contains("too many redirects"));
        let diagnostic = format!("{error} {error:#} {error:?}");
        for secret in ["private-token", "query-secret"] {
            assert!(!diagnostic.contains(secret), "{diagnostic}");
        }
    }

    // start_paused: tokio auto-advances the clock when every task is idle, so
    // the CONNECT_TIMEOUT fires immediately instead of after a real 15 s.
    #[tokio::test(start_paused = true)]
    async fn connect_timeout_bounds_hung_dial() {
        let proxy: Arc<dyn Proxy> = ScriptedProxy::arc("hang", Dial::Hang);
        let err = fetch_via_proxy("http://192.0.2.1/rules.yaml", &proxy)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("timed out"),
            "expected connect timeout, got: {err}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn proxy_fetch_reaches_next_address_within_connect_timeout() {
        let _serial = meow_common::dial::tcp_concurrent_serial().lock().await;
        let (origin, _) = crate::test_support::serve_body(b"ok").await;
        let proxy = ScriptedProxy::arc("two-address", Dial::StallFirstCandidate(origin));

        let body = fetch_via_proxy("http://example.invalid/rules.yaml", &proxy)
            .await
            .expect("the fetch connect budget should leave time for the second address");

        assert_eq!(body, b"ok");
    }

    #[tokio::test(start_paused = true)]
    async fn direct_fetch_deadline_rotates_past_a_blackholed_first_candidate() {
        let _tcp_serial = meow_common::dial::tcp_concurrent_serial().lock().await;
        let _direct_serial = direct_control_serial().lock().await;
        let (origin, hits) = crate::test_support::serve_body(b"ok").await;
        let first = IpAddr::from([127, 0, 0, 1]);
        let second = IpAddr::from([127, 0, 0, 2]);
        let started = Arc::new(std::sync::Mutex::new(Vec::new()));
        let dial_started = Arc::clone(&started);
        let dial: Arc<CandidateDial> = Arc::new(move |addr| {
            let started = Arc::clone(&dial_started);
            let fut: DirectTcpFuture = Box::pin(async move {
                started.lock().unwrap().push(addr);
                if addr.ip() == first {
                    std::future::pending::<std::io::Result<tokio::net::TcpStream>>().await
                } else {
                    // The blackhole uses virtual time; the winning origin is real TCP.
                    tokio::time::resume();
                    tokio::net::TcpStream::connect(origin).await
                }
            });
            fut
        });
        let _control = DirectControlGuard::install(vec![first, second], dial);

        let body = fetch_direct(&format!("http://{CONTROLLED_HOST}/rules.yaml"))
            .await
            .expect("the propagated connect deadline must rotate past the blackhole");

        assert_eq!(body, b"ok");
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            started
                .lock()
                .unwrap()
                .iter()
                .map(SocketAddr::ip)
                .collect::<Vec<_>>(),
            vec![first, second],
            "both resolved candidates must be exercised in resolver order"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn direct_fetch_keeps_slow_viable_first_candidate_while_backups_rotate() {
        let _tcp_serial = meow_common::dial::tcp_concurrent_serial().lock().await;
        let _direct_serial = direct_control_serial().lock().await;
        let (origin, hits) = crate::test_support::serve_body(b"ok").await;
        let first = IpAddr::from([127, 0, 0, 1]);
        let second = IpAddr::from([127, 0, 0, 2]);
        let third = IpAddr::from([127, 0, 0, 3]);
        let started = Arc::new(std::sync::Mutex::new(Vec::new()));
        let dial_started = Arc::clone(&started);
        let dial: Arc<CandidateDial> = Arc::new(move |addr| {
            let started = Arc::clone(&dial_started);
            let fut: DirectTcpFuture = Box::pin(async move {
                started.lock().unwrap().push(addr);
                if addr.ip() == first {
                    tokio::time::sleep(Duration::from_secs(8)).await;
                    // The stall uses virtual time; the winning origin is real TCP.
                    tokio::time::resume();
                    tokio::net::TcpStream::connect(origin).await
                } else if addr.ip() == second {
                    std::future::pending::<std::io::Result<tokio::net::TcpStream>>().await
                } else {
                    Err(std::io::ErrorKind::ConnectionRefused.into())
                }
            });
            fut
        });
        let _control = DirectControlGuard::install(vec![first, second, third], dial);

        let body = fetch_direct(&format!("http://{CONTROLLED_HOST}/rules.yaml"))
            .await
            .expect("a slow viable first candidate must not be cancelled for queued backups");

        assert_eq!(body, b"ok");
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            started
                .lock()
                .unwrap()
                .iter()
                .map(SocketAddr::ip)
                .collect::<Vec<_>>(),
            vec![first, second, third],
            "the backups must rotate while the slow winner stays connected"
        );
    }

    /// Spawns a bare TCP server on `127.0.0.1` that writes `raw_response`
    /// verbatim to the first connection it accepts, then returns its URL.
    async fn spawn_raw_http_server(raw_response: &'static [u8]) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            // Drain (part of) the request so the exchange is well-formed;
            // the response below doesn't depend on what was sent.
            let _ = stream.read(&mut buf).await;
            let _ = stream.write_all(raw_response).await;
            let _ = stream.shutdown().await;
        });
        format!("http://{addr}/")
    }

    // Regression test for issue #431: a dishonest (or merely huge)
    // Content-Length must be rejected before any of the body is read.
    #[tokio::test]
    async fn response_bytes_capped_rejects_oversize_content_length() {
        let url =
            spawn_raw_http_server(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\nshort").await;
        let err = fetch_capped(&url, None, &[], 16, false).await.unwrap_err();
        assert!(
            err.to_string().contains("exceeds max body size"),
            "unexpected error: {err}"
        );
    }

    // Regression test for issue #431: with no (or an absent) Content-Length
    // — e.g. chunked encoding — the streaming cap must still catch an
    // oversized body instead of buffering it in full.
    #[tokio::test]
    async fn response_bytes_capped_rejects_oversize_stream_without_content_length() {
        let url = spawn_raw_http_server(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n0123456789abcdef\r\n0\r\n\r\n",
        )
        .await;
        let err = fetch_capped(&url, None, &[], 8, false).await.unwrap_err();
        assert!(
            err.to_string().contains("exceeds max body size"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn response_bytes_capped_accepts_body_within_limit() {
        let url = spawn_raw_http_server(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello").await;
        let response = fetch_capped(&url, None, &[], 16, false).await.unwrap();
        assert_eq!(response.body, b"hello");
    }

    #[tokio::test]
    async fn direct_fetch_rejects_truncated_content_length() {
        let url = spawn_raw_http_server(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc").await;
        let error = fetch_direct(&url).await.unwrap_err();
        assert!(error.to_string().contains("does not match Content-Length"));
    }

    #[tokio::test]
    async fn content_length_framing_rejects_extra_bytes_and_conflicting_lengths() {
        for mut response in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nabc"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabc"[..],
        ] {
            assert!(read_response(&mut response, MAX_BODY_BYTES).await.is_err());
        }
        let mut response = &b"HTTP/1.1 200 OK\r\n\r\nabc"[..];
        assert!(
            matches!(read_response(&mut response, MAX_BODY_BYTES).await.unwrap(), Outcome::Body(response) if response.body == b"abc")
        );
    }

    async fn read_request(stream: &mut tokio::net::TcpStream) -> String {
        let mut request = Vec::new();
        let mut byte = [0];
        while !request.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).await.unwrap();
            request.push(byte[0]);
        }
        String::from_utf8(request).unwrap().to_ascii_lowercase()
    }

    #[tokio::test]
    async fn redirects_preserve_same_origin_headers_and_strip_cross_origin_credentials() {
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let other = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/start", origin.local_addr().unwrap());
        let destination = format!("http://{}/end", other.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for location in ["/same-origin", &destination] {
                let (mut stream, _) = origin.accept().await.unwrap();
                let request = read_request(&mut stream).await;
                assert!(request.contains("authorization: bearer test-token\r\n"));
                assert!(request.contains("cookie: session=test\r\n"));
                stream.write_all(format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n").as_bytes()).await.unwrap();
            }
            let (mut stream, _) = other.accept().await.unwrap();
            let request = read_request(&mut stream).await;
            for name in [
                "authorization",
                "cookie",
                "cookie2",
                "proxy-authorization",
                "www-authenticate",
            ] {
                assert!(!request.contains(&format!("\r\n{name}:")), "leaked {name}");
            }
            assert!(request.contains("x-custom: retained\r\n"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });
        let headers = [
            ("AuThOrIzAtIoN", "Bearer test-token"),
            ("Cookie", "session=test"),
            ("Cookie2", "test"),
            ("Proxy-Authorization", "test"),
            ("WWW-Authenticate", "test"),
            ("X-Custom", "retained"),
        ]
        .map(|(name, value)| (name.to_string(), value.to_string()));
        let body = tokio::time::timeout(Duration::from_secs(5), fetch(&url, None, &headers))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(body, b"ok");
        server.await.unwrap();
    }

    // User headers must never duplicate or override the request's own
    // framing lines — a second `Host:` is a request-smuggling primitive, a
    // custom `Accept-Encoding: gzip` an undecodable body.
    #[tokio::test]
    async fn reserved_header_names_are_dropped_at_emission() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/rules.yaml", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_request(&mut stream).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            request
        });
        let headers = [
            ("Host", "evil.example.com"),
            ("Content-Length", "999"),
            ("Accept-Encoding", "gzip"),
            ("Connection", "keep-alive"),
            ("X-Custom", "kept"),
        ]
        .map(|(name, value)| (name.to_string(), value.to_string()));
        let body = tokio::time::timeout(Duration::from_secs(5), fetch(&url, None, &headers))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(body, b"ok");
        let request = server.await.unwrap();
        // Custom non-reserved header reaches the wire...
        assert!(request.contains("x-custom: kept\r\n"));
        // ...but each framing line appears exactly once, with this
        // client's own value — the configured ones never made it out.
        assert_eq!(
            request.lines().filter(|l| l.starts_with("host:")).count(),
            1
        );
        assert!(request.contains("accept-encoding: identity\r\n"));
        assert_eq!(
            request
                .lines()
                .filter(|l| l.starts_with("accept-encoding:"))
                .count(),
            1
        );
        assert!(request.contains("connection: close\r\n"));
        assert!(!request.contains("content-length: 999"));
    }

    // The `bail!("invalid HTTP header")` guard — CRLF in a
    // header value is a header-injection attempt, not a fetch error to
    // paper over.
    #[tokio::test]
    async fn header_values_with_crlf_are_rejected() {
        let url = spawn_raw_http_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let headers = vec![("X-Bad".to_string(), "evil\r\nHost: injected".to_string())];
        let err = tokio::time::timeout(Duration::from_secs(5), fetch(&url, None, &headers))
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            err.to_string().contains("invalid HTTP header"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn header_names_with_colons_are_rejected() {
        let url = spawn_raw_http_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let headers = vec![("X-Bad:injected".to_string(), "v".to_string())];
        let err = tokio::time::timeout(Duration::from_secs(5), fetch(&url, None, &headers))
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            err.to_string().contains("invalid HTTP header"),
            "unexpected error: {err}"
        );
    }

    // `"Host "`, `" Host"`, `"Host\t"` are not RFC 9110 tokens: they dodge
    // the exact reserved-name match and would be emitted as `Host : evil`,
    // which a tolerant intermediary can normalize into a second `Host:`
    // line (parser-differential request smuggling). Names must be rejected,
    // not trimmed.
    #[tokio::test]
    async fn header_names_with_padding_whitespace_are_rejected() {
        // One single-shot server per case: an invalid-header fetch still
        // dials before bailing, so a shared server would be consumed.
        for name in ["Host ", " Host", "Host\t", "Ho st", "Content-Length "] {
            let url =
                spawn_raw_http_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
            let headers = vec![(name.to_string(), "evil".to_string())];
            let err = tokio::time::timeout(Duration::from_secs(5), fetch(&url, None, &headers))
                .await
                .unwrap()
                .unwrap_err();
            assert!(
                err.to_string().contains("invalid HTTP header"),
                "name {name:?} should be rejected as a non-token header name: {err}"
            );
        }
    }

    // Non-token bytes beyond whitespace: non-ASCII (Unicode), DEL, and other
    // separators must all be rejected too — the whole tchar table applies.
    #[tokio::test]
    async fn header_names_with_non_token_bytes_are_rejected() {
        for name in [
            "Hösí",
            "Host\u{7f}",
            "Host\u{0b}",
            "()",
            "Host\\",
            "Host\x1f",
        ] {
            let url =
                spawn_raw_http_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
            let headers = vec![(name.to_string(), "v".to_string())];
            let err = tokio::time::timeout(Duration::from_secs(5), fetch(&url, None, &headers))
                .await
                .unwrap()
                .unwrap_err();
            assert!(
                err.to_string().contains("invalid HTTP header"),
                "name {name:?} should be rejected as a non-token header name: {err}"
            );
        }
    }

    // Values may only contain SP, HTAB, and visible/8-bit bytes (Go
    // `ValidHeaderFieldValue`); other CTLs (NUL, vertical tab, DEL) are
    // injection primitives.
    #[tokio::test]
    async fn header_values_with_control_characters_are_rejected() {
        for value in ["evil\u{0}x", "evil\u{0b}x", "evil\u{7f}x"] {
            let url =
                spawn_raw_http_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
            let headers = vec![("X-Test".to_string(), value.to_string())];
            let err = tokio::time::timeout(Duration::from_secs(5), fetch(&url, None, &headers))
                .await
                .unwrap()
                .unwrap_err();
            assert!(
                err.to_string().contains("invalid HTTP header"),
                "value {value:?} should be rejected: {err}"
            );
        }
        // SP and HTAB ARE legal field-value bytes — round-trip one.
        let url = spawn_raw_http_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let headers = vec![("X-Test".to_string(), "a \t b".to_string())];
        let body = tokio::time::timeout(Duration::from_secs(5), fetch(&url, None, &headers))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(body, b"ok");
    }

    /// `Proxy` that records the `Metadata` of every `dial_tcp` and refuses
    /// the connection — pins the `internal` marker on housekeeping fetches
    /// (#555): a `lazy` group serving provider/geodata downloads must not
    /// count them as use.
    struct CapturingMetaProxy {
        seen: std::sync::Mutex<Vec<Metadata>>,
        health: meow_common::ProxyHealth,
    }

    #[async_trait::async_trait]
    impl meow_common::ProxyAdapter for CapturingMetaProxy {
        fn name(&self) -> &str {
            "capture"
        }
        fn adapter_type(&self) -> meow_common::AdapterType {
            meow_common::AdapterType::Direct
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(
            &self,
            m: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
            self.seen.lock().unwrap().push(m.clone());
            Err(meow_common::MeowError::NotSupported(
                "capture mock refuses connections".into(),
            ))
        }
        async fn dial_udp(
            &self,
            _m: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
            unimplemented!("capture mock has no UDP")
        }
        fn health(&self) -> &meow_common::ProxyHealth {
            &self.health
        }
    }

    impl Proxy for CapturingMetaProxy {
        fn alive(&self) -> bool {
            true
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            true
        }
        fn last_delay(&self) -> u16 {
            0
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            0
        }
        fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
            Vec::new()
        }
    }

    #[tokio::test]
    async fn fetch_via_proxy_marks_metadata_internal() {
        let proxy = Arc::new(CapturingMetaProxy {
            seen: std::sync::Mutex::new(Vec::new()),
            health: meow_common::ProxyHealth::new(),
        });
        let dyn_proxy: Arc<dyn Proxy> = Arc::<CapturingMetaProxy>::clone(&proxy);
        let _ = fetch_via_proxy("http://192.0.2.1/rules.yaml", &dyn_proxy).await;
        let seen = proxy.seen.lock().unwrap();
        let meta = seen.first().expect("the fetch must reach dial_tcp");
        assert!(
            meta.internal,
            "provider/geodata downloads are housekeeping — a lazy group \
             must not count them as use"
        );
        assert_eq!(meta.conn_type, ConnType::Http);
    }

    /// Issue #701: a provider URL with a bracketed IPv6 host
    /// (`http://[::1]/…`) must not reach `dial_tcp` with the bracketed
    /// string in `metadata.host` — host-first encoders would emit it as
    /// a domain. The fold puts the typed IP in `dst_ip` and clears
    /// `host`; this path bypasses `pre_handle_metadata`.
    #[tokio::test]
    async fn fetch_via_proxy_folds_bracketed_ipv6_host() {
        let proxy = Arc::new(CapturingMetaProxy {
            seen: std::sync::Mutex::new(Vec::new()),
            health: meow_common::ProxyHealth::new(),
        });
        let dyn_proxy: Arc<dyn Proxy> = Arc::<CapturingMetaProxy>::clone(&proxy);
        let _ = fetch_via_proxy("http://[::1]:8080/rules.yaml", &dyn_proxy).await;
        let seen = proxy.seen.lock().unwrap();
        let meta = seen.first().expect("the fetch must reach dial_tcp");
        assert_eq!(
            meta.dst_ip,
            Some(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST))
        );
        assert!(
            meta.host.is_empty(),
            "the literal must not reach the encoder as a domain"
        );
    }

    /// `resolve_download_proxy` (issue #625): absent/empty/`DIRECT` fetch
    /// direct, a published name resolves to its entry, anything else fails
    /// closed — a silent direct fallback would leak egress past a chain the
    /// config declared. Whitespace-only is rejected like `dialer-proxy` —
    /// a typo must not silently downgrade to direct either.
    #[test]
    fn resolve_download_proxy_variants() {
        let registry = meow_proxy::dialer::ProxyRegistry::default();
        for absent in [
            None,
            Some(""),
            Some("DIRECT"),
            Some("direct"),
            Some(" DIRECT "),
        ] {
            let resolved = resolve_download_proxy(&registry, absent).unwrap();
            assert!(resolved.is_none(), "{absent:?} must fetch direct");
        }
        assert!(resolve_download_proxy(&registry, Some("   ")).is_err());
        // Unpublished registry: every real name is unresolvable.
        assert!(resolve_download_proxy(&registry, Some("front")).is_err());

        let front: Arc<dyn Proxy> = Arc::new(CapturingMetaProxy {
            seen: std::sync::Mutex::new(Vec::new()),
            health: meow_common::ProxyHealth::new(),
        });
        registry.publish(Arc::new(std::collections::HashMap::from([(
            SmolStr::from("front"),
            Arc::clone(&front),
        )])));
        let resolved = resolve_download_proxy(&registry, Some("front"))
            .unwrap()
            .expect("published name resolves");
        assert!(Arc::ptr_eq(&resolved, &front));
        // Surrounding whitespace is trimmed before lookup.
        assert!(resolve_download_proxy(&registry, Some(" front ")).is_ok());
        assert!(resolve_download_proxy(&registry, Some("missing")).is_err());
    }

    /// `Proxy` that succeeds the first `dial_tcp` and fails the second —
    /// pins "only the first hop's dial failure may fall back": a mid-chain
    /// (redirect-hop) dial error must NOT retry the fetch direct.
    struct FailOnSecondDialProxy {
        dials: std::sync::atomic::AtomicUsize,
        health: meow_common::ProxyHealth,
    }

    #[async_trait::async_trait]
    impl meow_common::ProxyAdapter for FailOnSecondDialProxy {
        fn name(&self) -> &str {
            "fail-second"
        }
        fn adapter_type(&self) -> meow_common::AdapterType {
            meow_common::AdapterType::Direct
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(
            &self,
            _m: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
            if self.dials.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                // First dial "succeeds" — stand up a loopback stream pair
                // so the request can be written and the redirect read.
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let client = tokio::net::TcpStream::connect(addr).await.unwrap();
                let (server, _) = listener.accept().await.unwrap();
                // Speak the HTTP/1.1 redirect the test origin would send.
                tokio::spawn(async move {
                    let mut server = server;
                    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                    let mut buf = [0u8; 2048];
                    let _ = server.read(&mut buf).await;
                    let _ = server
                        .write_all(
                            b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/next\r\nContent-Length: 0\r\n\r\n",
                        )
                        .await;
                });
                return Ok(Box::new(client));
            }
            Err(meow_common::MeowError::NotSupported(
                "fail-second: second dial refused".into(),
            ))
        }
        async fn dial_udp(
            &self,
            _m: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
            Err(meow_common::MeowError::NotSupported(
                "fail-second: dial_udp".into(),
            ))
        }
        fn health(&self) -> &meow_common::ProxyHealth {
            &self.health
        }
    }

    impl Proxy for FailOnSecondDialProxy {
        fn alive(&self) -> bool {
            true
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            true
        }
        fn last_delay(&self) -> u16 {
            0
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            0
        }
        fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
            Vec::new()
        }
    }

    /// The geodata-only fallback: a failed proxy dial on the FIRST hop
    /// retries the fetch direct and still returns the body.
    #[tokio::test]
    async fn fetch_or_direct_falls_back_on_initial_dial_failure() {
        let url = spawn_raw_http_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let proxy: Arc<dyn Proxy> = ScriptedProxy::arc("failing", Dial::Fail);
        let body = tokio::time::timeout(
            Duration::from_secs(5),
            fetch_or_direct(&url, Some(&proxy), &[]),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(body, b"ok");
    }

    /// Without the opt-in the same failing dial stays a loud error.
    #[tokio::test]
    async fn fetch_does_not_fall_back_without_opt_in() {
        let url = spawn_raw_http_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let proxy: Arc<dyn Proxy> = ScriptedProxy::arc("failing", Dial::Fail);
        let err = fetch(&url, Some(&proxy), &[]).await.unwrap_err();
        assert!(
            err.to_string().contains("dial via proxy"),
            "unexpected error: {err}"
        );
        // The `ProxyDialFailed` marker adds no link of its own to the
        // chain, so the alternate format names the failure once.
        let chain = format!("{err:#}");
        assert_eq!(chain.matches("dial via proxy").count(), 1, "{chain}");
    }

    /// A dial failure on a REDIRECT hop is mid-chain — it must surface as
    /// an error rather than restarting the fetch direct (attempt 0 only).
    #[tokio::test]
    async fn fetch_or_direct_does_not_fall_back_after_redirect() {
        let proxy: Arc<dyn Proxy> = Arc::new(FailOnSecondDialProxy {
            dials: std::sync::atomic::AtomicUsize::new(0),
            health: meow_common::ProxyHealth::new(),
        });
        let err = tokio::time::timeout(
            Duration::from_secs(5),
            fetch_or_direct("http://example.invalid/start", Some(&proxy), &[]),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(
            err.to_string().contains("dial via proxy"),
            "the second-hop dial failure must stay loud: {err}"
        );
    }

    /// A failed proxy dial times out the first hop and still falls back
    /// when the opt-in is on — the CONNECT_TIMEOUT marker counts as a
    /// connect-phase failure too.
    #[tokio::test(start_paused = true)]
    async fn fetch_or_direct_falls_back_on_dial_timeout() {
        let url = spawn_raw_http_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let proxy: Arc<dyn Proxy> = ScriptedProxy::arc(
            "expire",
            Dial::Expire {
                by: CONNECT_TIMEOUT + Duration::from_secs(1),
            },
        );
        let body = fetch_or_direct(&url, Some(&proxy), &[]).await.unwrap();
        assert_eq!(body, b"ok");
    }

    /// `Proxy` whose `dial_tcp` SUCCEEDS by connecting to a fixed upstream
    /// address — models a working proxy whose origin then answers an HTTP
    /// error.
    struct StaticDialProxy {
        addr: std::net::SocketAddr,
        health: meow_common::ProxyHealth,
    }

    #[async_trait::async_trait]
    impl meow_common::ProxyAdapter for StaticDialProxy {
        fn name(&self) -> &str {
            "static-dial"
        }
        fn adapter_type(&self) -> meow_common::AdapterType {
            meow_common::AdapterType::Direct
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(
            &self,
            _m: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
            let stream = tokio::net::TcpStream::connect(self.addr).await?;
            Ok(Box::new(stream))
        }
        async fn dial_udp(
            &self,
            _m: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
            Err(meow_common::MeowError::NotSupported(
                "static-dial: dial_udp".into(),
            ))
        }
        fn health(&self) -> &meow_common::ProxyHealth {
            &self.health
        }
    }

    impl Proxy for StaticDialProxy {
        fn alive(&self) -> bool {
            true
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            true
        }
        fn last_delay(&self) -> u16 {
            0
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            0
        }
        fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
            Vec::new()
        }
    }

    /// The other arm of "connect-phase only": the dial succeeds but the
    /// origin answers HTTP 5xx — a post-dial failure, so NO direct retry
    /// may run. Proof: the fetch URL itself is a healthy origin, so a
    /// fallback would have returned its body; the 5xx must surface.
    #[tokio::test]
    async fn fetch_or_direct_does_not_fall_back_on_http_error() {
        let bad_url = spawn_raw_http_server(
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        let good_url =
            spawn_raw_http_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let bad_addr = bad_url
            .strip_prefix("http://")
            .and_then(|s| s.strip_suffix('/'))
            .unwrap()
            .parse::<std::net::SocketAddr>()
            .unwrap();
        let proxy: Arc<dyn Proxy> = Arc::new(StaticDialProxy {
            addr: bad_addr,
            health: meow_common::ProxyHealth::new(),
        });
        let err = fetch_or_direct(&good_url, Some(&proxy), &[])
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("HTTP 500"),
            "the post-dial 5xx must stay loud, no direct retry: {err}"
        );
    }

    #[test]
    fn parse_meow_http_system_ca_table() {
        use std::ffi::OsStr;
        assert_eq!(parse_meow_http_system_ca(None), HttpSystemCa::On);
        assert_eq!(
            parse_meow_http_system_ca(Some(OsStr::new("true"))),
            HttpSystemCa::On
        );
        assert_eq!(
            parse_meow_http_system_ca(Some(OsStr::new("false"))),
            HttpSystemCa::Off
        );
        for invalid in ["", " true", "true ", "TRUE", "True", "1", "yes", "on"] {
            assert_eq!(
                parse_meow_http_system_ca(Some(OsStr::new(invalid))),
                HttpSystemCa::On,
                "{invalid:?} must be invalid and fall back to the default"
            );
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStringExt;
            let invalid = std::ffi::OsString::from_wide(&[0xD800]);
            assert_eq!(parse_meow_http_system_ca(Some(&invalid)), HttpSystemCa::On);
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let invalid = std::ffi::OsString::from_vec(vec![0xff]);
            assert_eq!(parse_meow_http_system_ca(Some(&invalid)), HttpSystemCa::On);
        }
    }

    const CHILD_KIND: &str = "MEOW_INTERNAL_HTTP_CA_CHILD";
    const CHILD_URL: &str = "MEOW_INTERNAL_HTTP_CA_URL";

    struct TestCert {
        cert: boring::x509::X509,
        key: boring::pkey::PKey<boring::pkey::Private>,
    }

    fn make_ca(cn: &str) -> TestCert {
        make_test_cert(cn, true, &[], &[], None)
    }

    fn make_leaf(cn: &str, dns: &[&str], ips: &[&str], issuer: &TestCert) -> TestCert {
        make_test_cert(cn, false, dns, ips, Some(issuer))
    }

    fn make_test_cert(
        cn: &str,
        is_ca: bool,
        dns: &[&str],
        ips: &[&str],
        issuer: Option<&TestCert>,
    ) -> TestCert {
        use boring::{
            asn1::{Asn1Integer, Asn1Time},
            bn::BigNum,
            ec::{EcGroup, EcKey},
            hash::MessageDigest,
            nid::Nid,
            pkey::PKey,
            x509::{
                extension::{BasicConstraints, KeyUsage, SubjectAlternativeName},
                X509Name, X509,
            },
        };
        let key = PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
        )
        .unwrap();
        let mut name_b = X509Name::builder().unwrap();
        name_b.append_entry_by_text("CN", cn).unwrap();
        let subject = name_b.build();
        let mut b = X509::builder().unwrap();
        b.set_version(2).unwrap();
        let serial = Asn1Integer::from_bn(&BigNum::from_u32(7).unwrap()).unwrap();
        b.set_serial_number(&serial).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_subject_name(&subject).unwrap();
        match issuer {
            Some(iss) => b.set_issuer_name(iss.cert.subject_name()).unwrap(),
            None => b.set_issuer_name(&subject).unwrap(),
        }
        if is_ca {
            b.append_extension(&BasicConstraints::new().critical().ca().build().unwrap())
                .unwrap();
            b.append_extension(
                &KeyUsage::new()
                    .critical()
                    .key_cert_sign()
                    .crl_sign()
                    .build()
                    .unwrap(),
            )
            .unwrap();
        } else {
            let mut san = SubjectAlternativeName::new();
            for name in dns {
                san.dns(name);
            }
            for ip in ips {
                san.ip(ip);
            }
            let ctx = b.x509v3_context(issuer.map(|iss| &*iss.cert), None);
            b.append_extension(&san.build(&ctx).unwrap()).unwrap();
        }
        let issuer_key = issuer.map_or(&key, |iss| &iss.key);
        b.sign(issuer_key, MessageDigest::sha256()).unwrap();
        TestCert {
            cert: b.build(),
            key,
        }
    }

    impl TestCert {
        fn pem_pair(&self) -> (Vec<u8>, Vec<u8>) {
            (
                self.cert.to_pem().unwrap(),
                self.key.private_key_to_pem_pkcs8().unwrap(),
            )
        }
    }

    async fn spawn_https_origin(leaf: &TestCert, bodies: &'static [&'static [u8]]) -> String {
        use meow_transport::tls::server::{TlsServer, TlsServerConfig};
        let (cert_pem, key_pem) = leaf.pem_pair();
        let server = TlsServer::new(&TlsServerConfig {
            certificate_chain_pem: cert_pem,
            private_key_pem: key_pem,
            alpn: Vec::new(),
        })
        .expect("tls server");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let server = server.clone();
                let hits = std::sync::Arc::clone(&hits);
                tokio::spawn(async move {
                    let Ok(mut stream) = server.accept(Box::new(tcp)).await else {
                        return;
                    };
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    let i = hits
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                        .min(bodies.len().saturating_sub(1));
                    let body = bodies[i];
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(body).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        format!("https://127.0.0.1:{}/", addr.port())
    }

    fn write_ca_pem(ca: &TestCert) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca.pem");
        std::fs::write(&path, ca.cert.to_pem().unwrap()).unwrap();
        (dir, path)
    }

    async fn run_system_ca_child(
        kind: &str,
        url: &str,
        ca_pem: Option<&std::path::Path>,
        system_ca: Option<&str>,
    ) -> std::process::Output {
        let mut cmd = tokio::process::Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "internal_http::tests::https_system_ca_child",
            "--exact",
            "--nocapture",
        ]);
        cmd.env(CHILD_KIND, kind);
        cmd.env(CHILD_URL, url);
        cmd.env_remove("MEOW_HTTP_SYSTEM_CA");
        cmd.env_remove("SSL_CERT_FILE");
        cmd.env_remove("SSL_CERT_DIR");
        if let Some(value) = system_ca {
            cmd.env("MEOW_HTTP_SYSTEM_CA", value);
        }
        if let Some(path) = ca_pem {
            cmd.env("SSL_CERT_FILE", path);
        }
        cmd.output().await.expect("spawn system-ca child")
    }

    fn assert_child_ok(output: &std::process::Output) {
        assert!(
            output.status.success(),
            "child failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// Child entry for env-sensitive HTTPS fetches. No-op in the parent
    /// suite; the parent re-executes this binary with `--exact`.
    #[tokio::test]
    async fn https_system_ca_child() {
        let Ok(kind) = std::env::var(CHILD_KIND) else {
            return;
        };
        let url = std::env::var(CHILD_URL).expect("child url");
        match kind.as_str() {
            "accept-refresh" => {
                let first = fetch_direct(&url).await.expect("first fetch");
                let second = fetch_direct(&url).await.expect("refresh fetch");
                assert_eq!(first, b"v1");
                assert_eq!(second, b"v2");
            }
            "reject" => {
                let err = fetch_direct(&url).await.expect_err("must reject");
                let msg = format!("{err:#}").to_ascii_lowercase();
                assert!(
                    !msg.contains("timed out"),
                    "reject must be a verify failure, not a hang: {err:#}"
                );
                assert!(
                    msg.contains("tls") || msg.contains("certificate") || msg.contains("handshake"),
                    "expected a TLS failure, got {err:#}"
                );
            }
            other => panic!("unknown child kind {other}"),
        }
    }

    /// BEFORE: a matching-hostname leaf signed by a private CA is rejected
    /// when `MEOW_HTTP_SYSTEM_CA=false` even if `SSL_CERT_FILE` points at
    /// the CA (Mozilla-only; native loader not used). A CA that is not in
    /// the native store also fails under default On (this process, env
    /// unset, no `SSL_CERT_FILE`).
    #[tokio::test]
    async fn https_private_ca_rejected_without_system_ca() {
        if std::env::var_os(CHILD_KIND).is_some() {
            return;
        }
        let ca = make_ca("provider-test CA");
        let leaf = make_leaf("127.0.0.1", &[], &["127.0.0.1"], &ca);
        let url = spawn_https_origin(&leaf, &[b"v1"]).await;
        let err = fetch_direct(&url).await.expect_err("untrusted private CA");
        let msg = format!("{err:#}").to_ascii_lowercase();
        assert!(
            !msg.contains("timed out"),
            "a CA absent from the native store must reject, not hang: {err:#}"
        );
        assert!(
            msg.contains("tls") || msg.contains("certificate") || msg.contains("handshake"),
            "a CA absent from the native store must fail under default On: {err:#}"
        );

        let (_dir, pem) = write_ca_pem(&ca);
        let false_child = run_system_ca_child("reject", &url, Some(&pem), Some("false")).await;
        assert_child_ok(&false_child);
    }

    /// AFTER: unset (default On) and `MEOW_HTTP_SYSTEM_CA=true` plus the
    /// CA visible to the native loader (`SSL_CERT_FILE`) accept the initial
    /// fetch and a refresh with a changed payload. Wrong hostname and an
    /// untrusted CA still fail with On.
    #[tokio::test]
    async fn https_private_ca_accepted_with_system_ca() {
        if std::env::var_os(CHILD_KIND).is_some() {
            return;
        }
        let ca = make_ca("provider-test CA");
        let leaf = make_leaf("127.0.0.1", &[], &["127.0.0.1"], &ca);
        let url_unset = spawn_https_origin(&leaf, &[b"v1", b"v2"]).await;
        let url_true = spawn_https_origin(&leaf, &[b"v1", b"v2"]).await;
        let (_dir, pem) = write_ca_pem(&ca);
        let default_on = run_system_ca_child("accept-refresh", &url_unset, Some(&pem), None).await;
        assert_child_ok(&default_on);
        let accepted =
            run_system_ca_child("accept-refresh", &url_true, Some(&pem), Some("true")).await;
        assert_child_ok(&accepted);

        let wrong = make_leaf("wrong.example", &["wrong.example"], &[], &ca);
        let wrong_url = spawn_https_origin(&wrong, &[b"nope"]).await;
        let wrong_child = run_system_ca_child("reject", &wrong_url, Some(&pem), None).await;
        assert_child_ok(&wrong_child);

        let other = make_ca("untrusted CA");
        let untrusted = make_leaf("127.0.0.1", &[], &["127.0.0.1"], &other);
        let untrusted_url = spawn_https_origin(&untrusted, &[b"nope"]).await;
        let untrusted_child = run_system_ca_child("reject", &untrusted_url, Some(&pem), None).await;
        assert_child_ok(&untrusted_child);
    }
}
