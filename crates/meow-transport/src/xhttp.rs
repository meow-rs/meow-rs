//! XHTTP (SplitHTTP) transport layer (`xhttp` feature).
//!
//! Tunnels bidirectional streams over HTTP/2 using the Xray-core / mihomo
//! `splithttp` (XHTTP) protocol in `stream-one` mode.
//!
//! upstream: transport/internet/splithttp/dialer.go

use std::time::Duration;

use async_trait::async_trait;
use rand::seq::IndexedRandom as _;
use rand::Rng as _;

use crate::h2_common::{H2Stream, RecvState, SharedH2, SharedH2Slot};
use crate::{Result, Stream, Transport, TransportError};

/// Upper bound for `x-padding-bytes` — the padding becomes a `String` of that
/// length inside a Referer header on every connect, so an unbounded value is
/// a remotely-configurable allocation (a provider/subscription node could
/// request exabytes and abort the process at the first health check or dial).
/// 64 KiB is far beyond any real deployment (Xray ships 100–1000) while still
/// admitting every sane configuration (issue #648).
///
/// Enforced twice, deliberately: `parse_vless_xhttp_config` rejects at config
/// load (fail-fast, per-node vocabulary) and `validate_config` re-checks at
/// `connect()` (backstop for programmatic `XhttpConfig` construction).
pub const MAX_X_PADDING_BYTES: usize = 64 * 1024;

/// Same remotely-configurable memory concern as [`MAX_X_PADDING_BYTES`],
/// much smaller blast radius. Enforced at both layers like the padding cap
/// (issue #648). Defined at the crate root because `httpupgrade` shares the
/// bound and the two features compile independently.
pub use crate::MAX_EXTRA_HEADERS;

// ─── Public types ─────────────────────────────────────────────────────────────

/// Configuration for the XHTTP transport layer.
///
/// upstream: `xhttp-opts` YAML key block.
#[derive(Debug, Clone)]
pub struct XhttpConfig {
    /// The `:path` pseudo-header sent with every request.
    ///
    /// upstream: `xhttp-opts.path`; default `"/"`.
    pub path: String,

    /// Candidate `:authority` values. One is chosen uniformly at random per
    /// connection. The config layer resolves an omitted host from the effective
    /// TLS/REALITY server name and then the dial host.
    ///
    /// upstream: `xhttp-opts.host`.
    pub hosts: Vec<String>,

    /// HTTP scheme used for the `:scheme` pseudo-header and generated Referer.
    /// The config layer sets this to `https` when TLS/REALITY wraps XHTTP and
    /// to `http` for h2c.
    pub scheme: String,

    /// Extra custom HTTP headers sent with the request.
    /// Bounded to [`MAX_EXTRA_HEADERS`] entries — `connect()` rejects more.
    ///
    /// upstream: `xhttp-opts.headers`.
    pub extra_headers: Vec<(String, String)>,

    /// XHTTP mode. Only `stream-one` is currently implemented.
    ///
    /// upstream: `xhttp-opts.mode`.
    pub mode: String,

    /// If true, suppress setting the `Content-Type: application/grpc` header.
    /// Default is `false` (the header is set by default per Xray-core spec).
    ///
    /// upstream: `xhttp-opts.no-grpc-header`.
    pub no_grpc_header: bool,

    /// Range for random padding bytes `(min, max)`.
    /// When set and `max > 0`, a random padding string of length between `min`
    /// and `max` is generated and sent in the `Referer` header. The generated
    /// Referer replaces any request query with `x_padding=<padding>`, matching
    /// Xray's `queryInHeader` placement.
    ///
    /// upstream: `xhttp-opts.x-padding-bytes`; default `Some((100, 1000))`.
    /// `max` must not exceed [`MAX_X_PADDING_BYTES`].
    pub x_padding_bytes: Option<(usize, usize)>,
}

impl Default for XhttpConfig {
    fn default() -> Self {
        Self {
            path: "/".into(),
            hosts: vec!["localhost".into()],
            scheme: "https".into(),
            extra_headers: Vec::new(),
            mode: "stream-one".into(),
            no_grpc_header: false,
            x_padding_bytes: Some((100, 1000)),
        }
    }
}

// ─── XhttpLayer ───────────────────────────────────────────────────────────────

/// Transport layer that wraps an inner stream with an XHTTP tunnel.
pub struct XhttpLayer {
    config: XhttpConfig,
    /// stream-one tunnels share one h2 connection, as Xray's xmux does
    ///: no new TCP + TLS/REALITY handshake per tunnel.
    session: SharedH2Slot,
}

impl XhttpLayer {
    /// Create an `XhttpLayer` from the given configuration.
    pub fn new(config: XhttpConfig) -> Self {
        Self {
            config,
            session: SharedH2Slot::default(),
        }
    }

    /// Open one stream-one tunnel on `session`.
    async fn open(&self, session: &SharedH2, wait: bool) -> Result<Box<dyn Stream>> {
        let request = self.request()?;
        // `wait` bounds readiness by `h2_common::OPEN_TIMEOUT` (5 s, like
        // H2Layer's and h2mux's); readiness resolves instantly once the
        // peer's SETTINGS arrive, so only a `max_concurrent_streams=0`
        // peer runs it out.
        let (response_future, send_stream) = session
            .send_request(request, wait, TransportError::Xhttp)
            .await?;
        // Do NOT await the response here: upstream's handler reads the
        // client's first DATA frame before it writes response headers.
        // The response is resolved lazily on the first read via RecvState.
        Ok(Box::new(
            H2Stream::new(
                send_stream,
                RecvState::with_timeout(
                    response_future,
                    Duration::from_secs(15),
                    crate::h2_common::StatusPolicy::Success,
                    "xhttp",
                ),
            )
            .with_shared_driver(session.lease()),
        ))
    }

    /// A stream-one request: fresh host pick and padding every time.
    fn request(&self) -> Result<http::Request<()>> {
        validate_config(&self.config)?;

        let host = self
            .config
            .hosts
            .choose(&mut rand::rng())
            .cloned()
            .unwrap_or_else(|| "localhost".to_string());
        let path_and_query = normalize_path(&self.config.path);
        let uri =
            crate::h2_common::build_h2_uri(&self.config.scheme, &host, &path_and_query, "xhttp")?;
        let authority = uri
            .authority()
            .map_or("localhost", http::uri::Authority::as_str);

        let mut request_builder = http::Request::builder()
            .method(http::Method::POST)
            .uri(uri.clone());

        let has_content_type = self
            .config
            .extra_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"));
        if !self.config.no_grpc_header && !has_content_type {
            request_builder = request_builder.header("content-type", "application/grpc");
        }

        let has_referer = self
            .config
            .extra_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("referer"));
        for (k, v) in &self.config.extra_headers {
            request_builder = request_builder.header(k.as_str(), v.as_str());
        }

        // Xray places default padding in a Referer query so it is not exposed
        // as an unusual request-URI query parameter.
        if !has_referer {
            if let Some((min, max)) = self.config.x_padding_bytes {
                if max > 0 {
                    let pad_len = if min >= max {
                        min
                    } else {
                        rand::rng().random_range(min..=max)
                    };
                    if pad_len > 0 {
                        let padding = "X".repeat(pad_len);
                        let path = path_and_query
                            .split_once('?')
                            .map_or(path_and_query.as_str(), |(path, _)| path);
                        let referer = format!(
                            "{}://{}{}?x_padding={padding}",
                            self.config.scheme, authority, path
                        );
                        request_builder = request_builder.header("referer", referer);
                    }
                }
            }
        }

        request_builder
            .body(())
            .map_err(|e| TransportError::Config(format!("xhttp: invalid request config: {e}")))
    }
}

#[async_trait]
impl Transport for XhttpLayer {
    async fn reuse(&self) -> Option<Box<dyn Stream>> {
        let session = self.session.live().await?;
        match self.open(&session, false).await {
            Ok(stream) => Some(stream),
            Err(_) => {
                self.session.forget(&session);
                None
            }
        }
    }

    async fn connect(&self, inner: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
        self.dial(inner, false).await
    }

    async fn connect_shared(&self, inner: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
        // Single-flight on a slot miss: without the gate two concurrent
        // misses each dial and `set` last-writer-wins, orphaning a conn.
        // The second caller re-checks `reuse` behind the gate and opens a
        // stream on the winner's connection instead (`MuxClient::offer`
        // holds its pool lock across the dial the same way). Held across
        // the dial, so it is a tokio Mutex; plain `connect` never takes it.
        let _gate = self.session.dial.lock().await;
        if let Some(stream) = self.reuse().await {
            return Ok(stream);
        }
        self.dial(inner, true).await
    }

    fn reset(&self) {
        self.session.clear();
    }
}

impl XhttpLayer {
    /// Open the h2 connection and its first stream; `share` keeps the
    /// connection for [`Transport::reuse`].
    async fn dial(&self, mut inner: Box<dyn Stream>, share: bool) -> Result<Box<dyn Stream>> {
        crate::enable_bulk_read(&mut *inner);
        // Configuration errors surface before the h2 handshake.
        self.request()?;

        // A `reset` landing mid-dial invalidates the connection being set
        // up — its socket may predate a new outbound binding (issue #695)
        // — so `set` discards it when the generation captured here has
        // moved on (`MuxClient::offer_new_locked` drops a straddling
        // session the same way).
        let generation = self.session.generation();

        // Proxy-sized receive windows — see `h2_common::client_builder`.
        // Bounded: `connect_shared` callers hold the slot's dial gate, so
        // the handshake needs its own ceiling independent of the caller's
        // dial deadline.
        let (h2, conn) = tokio::time::timeout(
            crate::h2_common::OPEN_TIMEOUT,
            crate::h2_common::client_builder().handshake::<_, bytes::Bytes>(inner),
        )
        .await
        .map_err(|_| TransportError::Xhttp("timed out in h2 handshake".into()))?
        .map_err(|e| crate::h2_common::h2_to_transport(e, TransportError::Xhttp))?;

        // A failed first stream drops `session`, whose driver aborts
        // (issue #669); only a working connection is offered for reuse.
        let session = SharedH2::spawn(h2, conn);
        let stream = self.open(&session, true).await?;
        if share {
            if let Some(generation) = generation {
                self.session.set(session, generation);
            }
        }
        Ok(stream)
    }
}

// ─── Validation Helpers ───────────────────────────────────────────────────────

// Xray normalizes the base path with a trailing slash before matching it,
// including stream-one requests that carry no session ID in the path.
fn normalize_path(path_and_query: &str) -> String {
    let (path, query) = path_and_query
        .split_once('?')
        .map_or((path_and_query, None), |(path, query)| (path, Some(query)));
    let mut normalized = path.to_string();
    if !normalized.ends_with('/') {
        normalized.push('/');
    }
    if let Some(query) = query {
        normalized.push('?');
        normalized.push_str(query);
    }
    normalized
}

fn validate_config(config: &XhttpConfig) -> Result<()> {
    validate_path(&config.path)?;
    if config.hosts.is_empty() {
        return Err(TransportError::Config(
            "xhttp: hosts must not be empty".into(),
        ));
    }
    for host in &config.hosts {
        validate_host(host)?;
    }
    // Structural bound before the per-entry scan — an oversized list bails
    // without paying the O(n) byte checks first.
    if config.extra_headers.len() > MAX_EXTRA_HEADERS {
        return Err(TransportError::Config(format!(
            "xhttp: too many extra headers ({}, max {MAX_EXTRA_HEADERS})",
            config.extra_headers.len()
        )));
    }
    for (name, value) in &config.extra_headers {
        validate_header_name(name)?;
        validate_header_value(name, value)?;
    }
    if !config.mode.eq_ignore_ascii_case("stream-one") {
        return Err(TransportError::Config(format!(
            "xhttp: unsupported mode {:?}; only 'stream-one' is implemented",
            config.mode
        )));
    }
    validate_scheme(&config.scheme)?;
    if let Some((min, max)) = config.x_padding_bytes {
        if min > max {
            return Err(TransportError::Config(format!(
                "xhttp: invalid x_padding_bytes: min ({min}) cannot exceed max ({max})"
            )));
        }
        if max > MAX_X_PADDING_BYTES {
            return Err(TransportError::Config(format!(
                "xhttp: x_padding_bytes max ({max}) exceeds {MAX_X_PADDING_BYTES}"
            )));
        }
    }
    Ok(())
}

fn validate_scheme(scheme: &str) -> Result<()> {
    if matches!(scheme, "http" | "https") {
        Ok(())
    } else {
        Err(TransportError::Config(format!(
            "xhttp: unsupported scheme {scheme:?}; expected 'http' or 'https'"
        )))
    }
}

fn validate_path(path: &str) -> Result<()> {
    if !path.starts_with('/') {
        return Err(TransportError::Config(
            "xhttp: path must start with '/'".into(),
        ));
    }
    if path.bytes().any(|b| b <= b' ' || b == 0x7f || b == b'#') {
        return Err(TransportError::Config(
            "xhttp: path contains whitespace, fragment, or control bytes".into(),
        ));
    }
    Ok(())
}

fn validate_host(host: &str) -> Result<()> {
    crate::h2_common::parse_h2_authority(host, "xhttp")?;
    Ok(())
}

fn validate_header_name(name: &str) -> Result<()> {
    if name.is_empty() || !name.bytes().all(is_header_token_byte) {
        return Err(TransportError::Config(format!(
            "xhttp: invalid extra header name {name:?}"
        )));
    }
    Ok(())
}

fn validate_header_value(name: &str, value: &str) -> Result<()> {
    if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        return Err(TransportError::Config(format!(
            "xhttp: invalid value for extra header {name:?}"
        )));
    }
    Ok(())
}

fn is_header_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_valid() {
        let config = XhttpConfig::default();
        assert!(validate_config(&config).is_ok());
    }

    #[test]
    fn invalid_path() {
        let config = XhttpConfig {
            path: "no_slash".into(),
            ..Default::default()
        };
        assert!(validate_config(&config).is_err());

        let config = XhttpConfig {
            path: "/has space".into(),
            ..Default::default()
        };
        assert!(validate_config(&config).is_err());
    }

    #[test]
    fn empty_hosts_rejected() {
        let config = XhttpConfig {
            hosts: vec![],
            ..Default::default()
        };
        assert!(validate_config(&config).is_err());
    }

    #[test]
    fn invalid_mode() {
        for mode in ["packet-up", "auto", ""] {
            let config = XhttpConfig {
                mode: mode.into(),
                ..Default::default()
            };
            assert!(validate_config(&config).is_err(), "mode {mode:?}");
        }

        let config = XhttpConfig {
            mode: "stream-one".into(),
            ..Default::default()
        };
        assert!(validate_config(&config).is_ok());
    }

    #[test]
    fn validates_scheme_and_formats_ipv6_authority() {
        let config = XhttpConfig {
            scheme: "ftp".into(),
            ..Default::default()
        };
        assert!(validate_config(&config).is_err());
        assert_eq!(
            crate::h2_common::parse_h2_authority("2001:db8::1", "xhttp")
                .unwrap()
                .as_str(),
            "[2001:db8::1]"
        );
        assert_eq!(
            crate::h2_common::parse_h2_authority("[2001:db8::1]", "xhttp")
                .unwrap()
                .as_str(),
            "[2001:db8::1]"
        );
        assert_eq!(
            crate::h2_common::parse_h2_authority("example.com", "xhttp")
                .unwrap()
                .as_str(),
            "example.com"
        );
        assert!(crate::h2_common::parse_h2_authority("user@example.com", "xhttp").is_err());
        assert!(crate::h2_common::parse_h2_authority("example.com/inject", "xhttp").is_err());
    }

    #[test]
    fn invalid_padding_range() {
        let config = XhttpConfig {
            x_padding_bytes: Some((500, 100)),
            ..Default::default()
        };
        assert!(validate_config(&config).is_err());

        let config = XhttpConfig {
            x_padding_bytes: Some((100, 500)),
            ..Default::default()
        };
        assert!(validate_config(&config).is_ok());
    }
    #[test]
    fn padding_and_header_count_bounded() {
        // An over-cap padding range is a remotely-configurable allocation
        // (issue #648) — reject at validation, before `connect` allocates.
        let config = XhttpConfig {
            x_padding_bytes: Some((0, MAX_X_PADDING_BYTES + 1)),
            ..Default::default()
        };
        assert!(validate_config(&config).is_err());

        let config = XhttpConfig {
            x_padding_bytes: Some((0, MAX_X_PADDING_BYTES)),
            ..Default::default()
        };
        assert!(validate_config(&config).is_ok());

        // Inverted and disable ranges.
        let config = XhttpConfig {
            x_padding_bytes: Some((200, 100)),
            ..Default::default()
        };
        assert!(validate_config(&config).is_err());
        let config = XhttpConfig {
            x_padding_bytes: Some((0, 0)),
            ..Default::default()
        };
        assert!(validate_config(&config).is_ok());

        let config = XhttpConfig {
            extra_headers: (0..=MAX_EXTRA_HEADERS)
                .map(|i| (format!("X-H{i}"), "v".into()))
                .collect(),
            ..Default::default()
        };
        assert!(validate_config(&config).is_err());
    }

    #[test]
    fn invalid_headers() {
        let mut config = XhttpConfig::default();
        config.extra_headers.push(("Bad:Name".into(), "val".into()));
        assert!(validate_config(&config).is_err());

        config.extra_headers.clear();
        config
            .extra_headers
            .push(("Good-Name".into(), "val\r\nbad".into()));
        assert!(validate_config(&config).is_err());

        config.extra_headers.clear();
        config
            .extra_headers
            .push(("Good-Name".into(), "good-value".into()));
        assert!(validate_config(&config).is_ok());
    }
}
