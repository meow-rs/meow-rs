//! XHTTP (SplitHTTP) transport layer (`xhttp` feature).
//!
//! Tunnels bidirectional streams over HTTP/2 using the Xray-core / mihomo
//! `splithttp` (XHTTP) protocol in `stream-one`, `stream-up`, or `packet-up`
//! mode.
//!
//! upstream: transport/internet/splithttp/dialer.go

mod packet;
mod request;
pub(crate) mod split;

use async_trait::async_trait;
use rand::Rng as _;

use crate::h2_common::{
    H2Stream, PendingLease, RecvState, SharedH2, SharedH2Slot, StatusPolicy, StreamLease,
};
use crate::{Result, Stream, Transport, TransportError};

// The QUIC client lives in meow-proxy. Share the wire format, packet
// scheduling and half-close logic without making this crate own UDP sockets.
pub use packet::{packet_stream_external, XhttpPacketResponse, XhttpPacketSender};
pub use request::RequestFactory;
use split::XhttpSplitStream;
pub use split::{split_stream, FailureState, XhttpDownlink};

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

/// Upper bound for `sc-max-each-post-bytes` — a packet-up body is buffered up
/// to this size in process memory before it is POSTed. Xray's default is
/// 1,000,000 bytes; 16 MiB admits any real deployment while bounding a
/// remotely-configurable allocation. Enforced at parse time and in
/// `validate_config`, like [`MAX_X_PADDING_BYTES`].
pub const MAX_SC_MAX_EACH_POST_BYTES: usize = 16 * 1024 * 1024;

/// Upper bound for `sc-min-posts-interval-ms` — the pacing delay between
/// packet-up POSTs.
pub const MAX_SC_MIN_POSTS_INTERVAL_MS: usize = 60_000;

/// Xray/mihomo default for `sc-max-each-post-bytes`.
pub const DEFAULT_SC_MAX_EACH_POST_BYTES: usize = 1_000_000;

/// Xray/mihomo default for `sc-min-posts-interval-ms`.
pub const DEFAULT_SC_MIN_POSTS_INTERVAL_MS: usize = 30;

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

    /// Resolved XHTTP mode: `stream-one`, `stream-up`, or `packet-up`
    /// (`auto` is resolved by the config parser).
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

    /// Range for the size of one packet-up POST body `(min, max)`, drawn per
    /// tunnel. Defaults to `(1_000_000, 1_000_000)`.
    ///
    /// upstream: `xhttp-opts.sc-max-each-post-bytes`.
    pub sc_max_each_post_bytes: (usize, usize),

    /// Range for the minimum delay in milliseconds between packet-up POSTs
    /// `(min, max)`, drawn per POST. Defaults to `(30, 30)`.
    ///
    /// upstream: `xhttp-opts.sc-min-posts-interval-ms`.
    pub sc_min_posts_interval_ms: (usize, usize),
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
            sc_max_each_post_bytes: (
                DEFAULT_SC_MAX_EACH_POST_BYTES,
                DEFAULT_SC_MAX_EACH_POST_BYTES,
            ),
            sc_min_posts_interval_ms: (
                DEFAULT_SC_MIN_POSTS_INTERVAL_MS,
                DEFAULT_SC_MIN_POSTS_INTERVAL_MS,
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XhttpMode {
    StreamOne,
    StreamUp,
    PacketUp,
}

impl XhttpMode {
    /// Parse a resolved mode string (`auto` is resolved by the config parser).
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.eq_ignore_ascii_case("stream-one") {
            Ok(Self::StreamOne)
        } else if raw.eq_ignore_ascii_case("stream-up") {
            Ok(Self::StreamUp)
        } else if raw.eq_ignore_ascii_case("packet-up") {
            Ok(Self::PacketUp)
        } else {
            Err(TransportError::Config(format!(
                "xhttp: unsupported mode {raw:?}; expected 'stream-one', 'stream-up', or 'packet-up'"
            )))
        }
    }
}

// ─── XhttpLayer ───────────────────────────────────────────────────────────────

/// Transport layer that wraps an inner stream with an XHTTP tunnel.
pub struct XhttpLayer {
    config: XhttpConfig,
    /// Tunnels share one h2 connection, as Xray's xmux does: no new TCP +
    /// TLS/REALITY handshake per tunnel.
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

    /// Open one tunnel stream on `session`, dispatching on the resolved mode.
    async fn open_h2(&self, session: &SharedH2, wait: bool) -> Result<Box<dyn Stream>> {
        validate_config(&self.config)?;
        let mode = XhttpMode::parse(&self.config.mode)?;
        let factory = RequestFactory::with_random_host(self.config.clone());
        match mode {
            XhttpMode::StreamOne => self.open_stream_one(session, wait, &factory).await,
            XhttpMode::StreamUp => self.open_stream_up(session, wait, &factory).await,
            XhttpMode::PacketUp => self.open_packet_up(session, wait, &factory).await,
        }
    }

    async fn reuse_conn(&self) -> Option<Box<dyn Stream>> {
        let session = self.session.live().await?;
        match self.open_h2(&session, false).await {
            Ok(stream) => Some(stream),
            Err(error) => {
                // Capacity exhaustion is not a broken connection: keep the
                // healthy shared h2 session and let the caller dial a fresh
                // connection if it needs another tunnel.
                let capacity_exhausted = matches!(
                    &error,
                    TransportError::Xhttp(message) if message == "connection full"
                );
                if !capacity_exhausted {
                    self.session.forget(&session);
                }
                None
            }
        }
    }

    /// `stream-one`: one bidirectional POST `<base>`.
    async fn open_stream_one(
        &self,
        session: &SharedH2,
        wait: bool,
        factory: &RequestFactory,
    ) -> Result<Box<dyn Stream>> {
        let request = factory.build(http::Method::POST, None, None, true)?;
        // `wait` bounds readiness by `h2_common::OPEN_TIMEOUT` (5 s, like
        // H2Layer's and h2mux's); readiness resolves instantly once the
        // peer's SETTINGS arrive, so only a `max_concurrent_streams=0`
        // peer runs it out.
        let (response_future, send_stream, lease) = session
            .send_request(request, wait, false, TransportError::Xhttp)
            .await?;
        // Do NOT await the response here: upstream's handler reads the
        // client's first DATA frame before it writes response headers.
        // The response is resolved lazily on the first read via RecvState.
        Ok(Box::new(downlink_h2_stream(
            response_future,
            send_stream,
            lease,
        )))
    }

    /// `stream-up`: `GET <base>/{session}` downlink + streaming
    /// `POST <base>/{session}` uplink.
    async fn open_stream_up(
        &self,
        session: &SharedH2,
        wait: bool,
        factory: &RequestFactory,
    ) -> Result<Box<dyn Stream>> {
        let session_id = generate_session_id();
        let failure = FailureState::new();
        // Build both requests and reserve both stream slots before putting
        // anything on the wire: a GET sent without room for its POST would
        // orphan a server session and falsely suspect a healthy connection.
        let get_request = factory.build(http::Method::GET, Some(&session_id), None, false)?;
        let post_request = factory.build(http::Method::POST, Some(&session_id), None, true)?;
        let mut leases = session
            .acquire_stream_leases(2, wait, TransportError::Xhttp)
            .await?;
        let post_lease = PendingLease::new(leases.pop().expect("post stream lease"));
        let get_lease = leases.pop().expect("get stream lease");
        let (get_response, get_send, get_lease) = session
            .send_request_with_lease(get_request, wait, true, get_lease, TransportError::Xhttp)
            .await?;
        let get_send = ResetOnDrop(Some(get_send));
        let (post_response, post_send, post_lease) = session
            .send_request_with_lease(
                post_request,
                wait,
                false,
                post_lease.take(),
                TransportError::Xhttp,
            )
            .await?;
        let down = downlink_h2_stream(get_response, get_send.take(), get_lease);
        Ok(Box::new(XhttpSplitStream::stream_up(
            down,
            post_send,
            post_response,
            failure,
            post_lease,
        )))
    }

    /// `packet-up`: `GET <base>/{session}` downlink + `POST
    /// <base>/{session}/{seq}` per chunk.
    async fn open_packet_up(
        &self,
        session: &SharedH2,
        wait: bool,
        factory: &RequestFactory,
    ) -> Result<Box<dyn Stream>> {
        let session_id = generate_session_id();
        let failure = FailureState::new();
        let get_request = factory.build(http::Method::GET, Some(&session_id), None, false)?;
        let (get_lease, reservation) = session
            .acquire_packet_up_lease(wait, TransportError::Xhttp)
            .await?;
        let (get_response, get_send, get_lease) = session
            .send_request_with_lease(get_request, wait, true, get_lease, TransportError::Xhttp)
            .await?;
        let down = downlink_h2_stream(get_response, get_send, get_lease);
        Ok(packet::open_h2_packet_stream(
            down,
            &self.config,
            session.clone(),
            factory.clone(),
            session_id,
            failure,
            reservation,
        ))
    }
}

struct ResetOnDrop(Option<h2::SendStream<bytes::Bytes>>);

impl ResetOnDrop {
    fn take(mut self) -> h2::SendStream<bytes::Bytes> {
        self.0.take().expect("send stream taken once")
    }
}

impl Drop for ResetOnDrop {
    fn drop(&mut self) {
        if let Some(mut send) = self.0.take() {
            send.send_reset(h2::Reason::CANCEL);
        }
    }
}

fn downlink_h2_stream(
    response_future: h2::client::ResponseFuture,
    send_stream: h2::SendStream<bytes::Bytes>,
    lease: StreamLease,
) -> H2Stream {
    H2Stream::new(
        send_stream,
        RecvState::with_status(
            response_future,
            StatusPolicy::Exact(http::StatusCode::OK),
            "xhttp",
        ),
    )
    .with_shared_driver(lease)
}

fn draw_range((min, max): (usize, usize)) -> usize {
    if min >= max {
        min
    } else {
        rand::rng().random_range(min..=max)
    }
}

/// Generate a random UUIDv4 session identifier (Xray's default shape).
pub fn generate_session_id() -> String {
    let mut bytes = [0u8; 16];
    for byte in &mut bytes {
        *byte = rand::random::<u8>();
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let mut id = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            id.push('-');
        }
        id.push(char::from_digit(u32::from(byte >> 4), 16).expect("hex nibble"));
        id.push(char::from_digit(u32::from(byte & 0x0f), 16).expect("hex nibble"));
    }
    id
}

#[async_trait]
impl Transport for XhttpLayer {
    async fn reuse(&self) -> Option<Box<dyn Stream>> {
        self.reuse_conn().await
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
        if let Some(stream) = self.reuse_conn().await {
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
        validate_config(&self.config)?;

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
        // Split modes must know the peer's initial SETTINGS limit before
        // reserving their 2-stream footprint; stream-one stays lazy (a peer
        // that never answers must not block connect).
        let mode = XhttpMode::parse(&self.config.mode)?;
        if mode != XhttpMode::StreamOne {
            session.wait_ready(TransportError::Xhttp).await?;
        }
        let stream = self.open_h2(&session, true).await?;
        if share {
            if let Some(generation) = generation {
                self.session.set(session, generation);
            }
        }
        Ok(stream)
    }
}

// ─── Validation ───────────────────────────────────────────────────────────────

/// Validate an [`XhttpConfig`] (path, hosts, headers, mode, ranges). Called
/// by the request builder and by transport layers before dialing.
pub fn validate_config(config: &XhttpConfig) -> Result<()> {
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
        if is_framing_header(name) {
            return Err(TransportError::Config(format!(
                "xhttp: extra header {name:?} is managed by the HTTP framing layer"
            )));
        }
    }
    XhttpMode::parse(&config.mode)?;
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
    validate_range(
        "sc_max_each_post_bytes",
        config.sc_max_each_post_bytes,
        MAX_SC_MAX_EACH_POST_BYTES,
        false,
    )?;
    validate_range(
        "sc_min_posts_interval_ms",
        config.sc_min_posts_interval_ms,
        MAX_SC_MIN_POSTS_INTERVAL_MS,
        true,
    )?;
    Ok(())
}

fn validate_range(
    name: &str,
    (min, max): (usize, usize),
    cap: usize,
    allow_zero_min: bool,
) -> Result<()> {
    if max == 0 || (!allow_zero_min && min == 0) {
        return Err(TransportError::Config(format!(
            "xhttp: {name} must be greater than zero (got {min}-{max})"
        )));
    }
    if min > max {
        return Err(TransportError::Config(format!(
            "xhttp: invalid {name}: min ({min}) cannot exceed max ({max})"
        )));
    }
    if max > cap {
        return Err(TransportError::Config(format!(
            "xhttp: {name} max ({max}) exceeds {cap}"
        )));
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
    if path.bytes().any(|b| b <= b' ' || b >= 0x7f || b == b'#') {
        return Err(TransportError::Config(
            "xhttp: path contains whitespace, fragment, control, or non-ASCII bytes".into(),
        ));
    }
    let base = request::normalize_path(path);
    let sample = request::path_with_session(
        &base,
        Some("00000000-0000-4000-8000-000000000000"),
        Some("18446744073709551615"),
    );
    if http::uri::PathAndQuery::try_from(base.as_str()).is_err()
        || http::uri::PathAndQuery::try_from(sample.as_str()).is_err()
    {
        return Err(TransportError::Config(
            "xhttp: path is not a valid URI path/query".into(),
        ));
    }
    Ok(())
}

fn validate_host(host: &str) -> Result<()> {
    crate::h2_common::parse_h2_authority(host, "xhttp")?;
    Ok(())
}

fn validate_header_name(name: &str) -> Result<()> {
    if http::header::HeaderName::from_bytes(name.as_bytes()).is_err() {
        return Err(TransportError::Config(format!(
            "xhttp: invalid extra header name {name:?}"
        )));
    }
    Ok(())
}

fn validate_header_value(name: &str, value: &str) -> Result<()> {
    if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b >= 0x7f)
        || http::HeaderValue::from_str(value).is_err()
    {
        return Err(TransportError::Config(format!(
            "xhttp: invalid value for extra header {name:?}"
        )));
    }
    Ok(())
}

fn is_framing_header(name: &str) -> bool {
    [
        "host",
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "content-length",
        "upgrade",
        "te",
        "expect",
    ]
    .iter()
    .any(|managed| name.eq_ignore_ascii_case(managed))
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

        for path in [
            "/has space",
            "/x<y",
            "/x?q=\"",
            "/测试",
            &format!("/{}", "a".repeat(65_534)),
        ] {
            let config = XhttpConfig {
                path: path.into(),
                ..Default::default()
            };
            assert!(validate_config(&config).is_err(), "path {path:?}");
        }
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
    fn modes_validated() {
        for mode in ["stream-down", "", "auto", "bogus"] {
            let config = XhttpConfig {
                mode: mode.into(),
                ..Default::default()
            };
            assert!(validate_config(&config).is_err(), "mode {mode:?}");
        }
        for mode in ["stream-one", "stream-up", "packet-up"] {
            let config = XhttpConfig {
                mode: mode.into(),
                ..Default::default()
            };
            assert!(validate_config(&config).is_ok(), "mode {mode:?}");
        }
    }

    #[test]
    fn post_ranges_validated() {
        for (range, ok) in [
            ((1, 1), true),
            ((1000, 1_000_000), true),
            ((0, 100), false),
            ((100, 0), false),
            ((500, 100), false),
            ((0, 0), false),
            ((1, MAX_SC_MAX_EACH_POST_BYTES + 1), false),
        ] {
            let config = XhttpConfig {
                sc_max_each_post_bytes: range,
                ..Default::default()
            };
            assert_eq!(
                validate_config(&config).is_ok(),
                ok,
                "sc_max_each_post_bytes {range:?}"
            );
        }
        for (range, ok) in [
            ((1, 1), true),
            ((0, 50), true),
            ((0, 0), false),
            ((50, 0), false),
            ((80, 20), false),
            ((1, MAX_SC_MIN_POSTS_INTERVAL_MS + 1), false),
        ] {
            let config = XhttpConfig {
                sc_min_posts_interval_ms: range,
                ..Default::default()
            };
            assert_eq!(
                validate_config(&config).is_ok(),
                ok,
                "sc_min_posts_interval_ms {range:?}"
            );
        }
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
            .push(("Good-Name".into(), "中文".into()));
        assert!(validate_config(&config).is_err());

        config.extra_headers.clear();
        config
            .extra_headers
            .push(("Expect".into(), "100-continue".into()));
        assert!(validate_config(&config).is_err());

        config.extra_headers.clear();
        config
            .extra_headers
            .push(("Good-Name".into(), "good-value".into()));
        assert!(validate_config(&config).is_ok());
    }

    #[test]
    fn session_id_is_uuid_v4_shaped() {
        let id = generate_session_id();
        assert_eq!(id.len(), 36);
        assert_eq!(id.as_bytes()[14], b'4');
        assert!(matches!(id.as_bytes()[19], b'8' | b'9' | b'a' | b'b'));
        assert_eq!(id.as_bytes()[8], b'-');
        assert_eq!(id.as_bytes()[13], b'-');
        assert_eq!(id.as_bytes()[18], b'-');
        assert_eq!(id.as_bytes()[23], b'-');
        assert_ne!(id, generate_session_id());
    }

    #[tokio::test]
    async fn open_stream_up_resets_orphan_get_on_post_failure_and_cancellation() {
        use std::time::Duration;

        let config = XhttpConfig {
            path: "/x".into(),
            hosts: vec!["example.com".into()],
            mode: "stream-up".into(),
            x_padding_bytes: None,
            ..Default::default()
        };
        let factory = RequestFactory::with_random_host(config.clone());

        // Leg 1: if `open_stream_up` fails before `POST` (e.g. `GET` submission
        // hits GOAWAY after `acquire_stream_leases(2)`), both `get_lease` and
        // `post_lease` disarm cleanly without leaking slots or marking suspect.
        {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let server = tokio::spawn(async move {
                let mut conn = h2::server::Builder::new()
                    .max_concurrent_streams(4)
                    .handshake::<_, bytes::Bytes>(server_io)
                    .await
                    .expect("server handshake");
                if let Some(res) = conn.accept().await {
                    let (_req, mut resp) = res.expect("req");
                    conn.abrupt_shutdown(h2::Reason::REFUSED_STREAM);
                    resp.send_reset(h2::Reason::REFUSED_STREAM);
                }
                while conn.accept().await.is_some() {}
            });

            let (raw_h2, conn) = crate::h2_common::client_builder()
                .handshake::<_, bytes::Bytes>(client_io)
                .await
                .expect("client handshake");
            let probe_h2 = raw_h2.clone();
            let session = SharedH2::spawn(raw_h2, conn);
            session
                .wait_ready(TransportError::Xhttp)
                .await
                .expect("wait_ready");
            let (probe_resp, _probe_send) = probe_h2
                .ready()
                .await
                .expect("probe ready")
                .send_request(
                    factory
                        .build(http::Method::POST, None, None, true)
                        .expect("probe req"),
                    true,
                )
                .expect("probe send");
            let _ = probe_resp.await;

            let layer = XhttpLayer::new(config.clone());
            assert!(layer.open_h2(&session, false).await.is_err());
            assert_eq!(session.open_count(), 0);
            assert!(
                !session.is_suspect(),
                "unsubmitted GET/POST leases must both disarm on send failure"
            );
            server.abort();
        }

        // Leg 2: unwinding after GET is sent (before POST completes) resets the
        // orphaned GET immediately with `RST_STREAM(CANCEL)` instead of spawning
        // a 1 s `DRIVER_DRAIN_TIMEOUT` drain task.
        {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let (get_seen_tx, get_seen_rx) = tokio::sync::oneshot::channel::<()>();
            let (rst_tx, rst_rx) = tokio::sync::oneshot::channel::<h2::Reason>();
            let server = tokio::spawn(async move {
                let mut conn = h2::server::Builder::new()
                    .max_concurrent_streams(4)
                    .handshake::<_, bytes::Bytes>(server_io)
                    .await
                    .expect("server handshake");
                let (get_req, mut get_resp) = conn.accept().await.expect("GET").expect("GET ok");
                assert_eq!(get_req.method(), http::Method::GET);
                let _ = get_seen_tx.send(());
                tokio::spawn(async move {
                    let reason = std::future::poll_fn(|cx| get_resp.poll_reset(cx))
                        .await
                        .expect("GET reset");
                    let _ = rst_tx.send(reason);
                });
                while conn.accept().await.is_some() {}
            });

            let (raw_h2, conn) = crate::h2_common::client_builder()
                .handshake::<_, bytes::Bytes>(client_io)
                .await
                .expect("client handshake");
            let session = SharedH2::spawn(raw_h2, conn);
            session
                .wait_ready(TransportError::Xhttp)
                .await
                .expect("wait_ready");

            let started = std::time::Instant::now();
            {
                let session_id = generate_session_id();
                let get_request = factory
                    .build(http::Method::GET, Some(&session_id), None, false)
                    .expect("GET req");
                let mut leases = session
                    .acquire_stream_leases(2, true, TransportError::Xhttp)
                    .await
                    .expect("leases");
                let _post_lease = PendingLease::new(leases.pop().expect("post lease"));
                let get_lease = leases.pop().expect("get lease");
                let (_get_response, get_send, _get_lease) = session
                    .send_request_with_lease(
                        get_request,
                        true,
                        true,
                        get_lease,
                        TransportError::Xhttp,
                    )
                    .await
                    .expect("GET send");
                let _get_send = ResetOnDrop(Some(get_send));
                get_seen_rx.await.expect("server saw GET");
            }
            assert_eq!(session.open_count(), 0);
            assert!(session.is_suspect());
            let reason = tokio::time::timeout(Duration::from_millis(300), rst_rx)
                .await
                .expect("orphan GET must be reset immediately")
                .expect("reset reason");
            assert_eq!(reason, h2::Reason::CANCEL);
            assert!(started.elapsed() < Duration::from_millis(300));
            server.abort();
        }
    }
}
