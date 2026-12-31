//! XHTTP request composition: path/session/seq placement, padding Referer,
//! extra headers and the per-mode `Content-Type` rule.

use rand::seq::IndexedRandom as _;
use rand::Rng as _;

use super::{validate_config, XhttpConfig};
use crate::{Result, TransportError};

/// Owned factory for the requests of one tunnel: the layer picks a host once
/// per tunnel and every request of that tunnel (downlink GET + uploads)
/// carries it, matching Xray/mihomo.
#[derive(Clone)]
pub struct RequestFactory {
    config: XhttpConfig,
    host: String,
}

impl RequestFactory {
    pub fn new(config: XhttpConfig, host: String) -> Self {
        Self { config, host }
    }

    /// Pick one configured host uniformly at random for one tunnel.
    pub fn with_random_host(config: XhttpConfig) -> Self {
        let host = config
            .hosts
            .choose(&mut rand::rng())
            .cloned()
            .unwrap_or_else(|| "localhost".to_string());
        Self::new(config, host)
    }

    /// Build one request for the given session/seq (both `None` for
    /// stream-one). `stream_body` controls the default
    /// `Content-Type: application/grpc` header: Xray/mihomo set it only on
    /// streaming POSTs (`stream-one`/`stream-up`), never on the GET downlink
    /// or `packet-up` POSTs.
    pub fn build(
        &self,
        method: http::Method,
        session: Option<&str>,
        seq: Option<&str>,
        stream_body: bool,
    ) -> Result<http::Request<()>> {
        validate_config(&self.config)?;

        let base = normalize_path(&self.config.path);
        let path_and_query = path_with_session(&base, session, seq);
        let uri = crate::h2_common::build_h2_uri(
            &self.config.scheme,
            &self.host,
            &path_and_query,
            "xhttp",
        )?;
        let authority = uri
            .authority()
            .map_or_else(|| "localhost".to_string(), ToString::to_string);

        let mut request_builder = http::Request::builder().method(method).uri(uri);

        // Xray/mihomo overwrite a user-supplied Content-Type with the grpc
        // default on streaming POSTs (unless `no-grpc-header`), and always
        // overwrite Referer with the padded one when padding is enabled.
        let set_grpc = stream_body && !self.config.no_grpc_header;
        let pad_config = self.config.x_padding_bytes.filter(|(_, max)| *max > 0);
        for (k, v) in &self.config.extra_headers {
            if (set_grpc && k.eq_ignore_ascii_case("content-type"))
                || (pad_config.is_some() && k.eq_ignore_ascii_case("referer"))
            {
                continue;
            }
            request_builder = request_builder.header(k.as_str(), v.as_str());
        }
        if set_grpc {
            request_builder = request_builder.header("content-type", "application/grpc");
        }

        // Xray places default padding in a Referer query so it is not exposed
        // as an unusual request-URI query parameter. Padding is applied at the
        // base path, before the session/seq segments are appended, matching
        // Xray's `FillStreamRequest`/`FillPacketRequest` order. Draws never
        // collapse to zero when padding is enabled: an empty `x_padding` is
        // rejected by the server as invalid padding.
        if let Some((min, max)) = pad_config {
            let pad_len = if min >= max {
                min
            } else {
                rand::rng().random_range(min..=max)
            }
            .max(1);
            if pad_len > 0 {
                let padding = "X".repeat(pad_len);
                let path = base.split_once('?').map_or(base.as_str(), |(path, _)| path);
                let referer = format!(
                    "{}://{}{}?x_padding={padding}",
                    self.config.scheme, authority, path
                );
                request_builder = request_builder.header("referer", referer);
            }
        }

        request_builder
            .body(())
            .map_err(|e| TransportError::Config(format!("xhttp: invalid request config: {e}")))
    }
}

// Xray normalizes the base path with a trailing slash before matching it,
// including requests that carry no session ID in the path.
pub(super) fn normalize_path(path_and_query: &str) -> String {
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

/// Append `session` and `seq` as path segments before any query string.
/// `base` is already normalized to end with `/`.
pub(super) fn path_with_session(base: &str, session: Option<&str>, seq: Option<&str>) -> String {
    let (path, query) = base
        .split_once('?')
        .map_or((base, None), |(path, query)| (path, Some(query)));
    let mut out = String::with_capacity(path.len() + 64);
    out.push_str(path);
    if let Some(session) = session {
        out.push_str(session);
    }
    if let Some(seq) = seq {
        out.push('/');
        out.push_str(seq);
    }
    if let Some(query) = query {
        out.push('?');
        out.push_str(query);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn factory(path: &str) -> RequestFactory {
        RequestFactory::new(
            XhttpConfig {
                path: path.into(),
                ..Default::default()
            },
            "example.com".into(),
        )
    }

    #[test]
    fn path_appends_session_and_seq_before_query() {
        assert_eq!(
            path_with_session("/x/?ed=1", Some("sid"), Some("7")),
            "/x/sid/7?ed=1"
        );
        assert_eq!(
            path_with_session("/x/?ed=1", Some("sid"), None),
            "/x/sid?ed=1"
        );
        assert_eq!(path_with_session("/x/?ed=1", None, None), "/x/?ed=1");
        // Root path and multi-parameter query keep the session before `?`.
        assert_eq!(path_with_session("/", Some("sid"), None), "/sid");
        assert_eq!(
            path_with_session("/x/?a=1&b=2", Some("sid"), Some("0")),
            "/x/sid/0?a=1&b=2"
        );
        // Trailing slash is not doubled.
        assert_eq!(
            normalize_path("/x/"),
            "/x/",
            "already-normalized path stays as-is"
        );
        assert_eq!(normalize_path("/x?a=1"), "/x/?a=1");
        assert_eq!(normalize_path("/"), "/");
    }

    #[test]
    fn root_path_requests_keep_session_and_seq_segments() {
        let f = factory("/");
        let get = f
            .build(
                http::Method::GET,
                Some("11111111-2222-4333-8444-555555555555"),
                None,
                false,
            )
            .unwrap();
        assert_eq!(
            get.uri().path_and_query().unwrap(),
            "/11111111-2222-4333-8444-555555555555"
        );
        let post = f
            .build(
                http::Method::POST,
                Some("11111111-2222-4333-8444-555555555555"),
                Some("42"),
                false,
            )
            .unwrap();
        assert_eq!(
            post.uri().path_and_query().unwrap(),
            "/11111111-2222-4333-8444-555555555555/42"
        );
    }

    #[test]
    fn request_paths_per_mode() {
        let f = factory("/x?ed=1");
        let get = f
            .build(http::Method::GET, Some("sid"), None, false)
            .unwrap();
        assert_eq!(get.uri().path_and_query().unwrap(), "/x/sid?ed=1");
        assert!(get.headers().get("content-type").is_none());
        assert!(get
            .headers()
            .get("referer")
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("https://example.com/x/?x_padding="));

        let packet = f
            .build(http::Method::POST, Some("sid"), Some("0"), false)
            .unwrap();
        assert_eq!(packet.uri().path_and_query().unwrap(), "/x/sid/0?ed=1");
        assert!(packet.headers().get("content-type").is_none());

        let stream_up = f
            .build(http::Method::POST, Some("sid"), None, true)
            .unwrap();
        assert_eq!(stream_up.uri().path_and_query().unwrap(), "/x/sid?ed=1");
        assert_eq!(
            stream_up
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("application/grpc")
        );
    }
}

#[cfg(test)]
mod overwrite_tests {
    use super::*;

    fn factory_with(headers: Vec<(&str, &str)>, padding: Option<(usize, usize)>) -> RequestFactory {
        RequestFactory::new(
            XhttpConfig {
                path: "/x".into(),
                extra_headers: headers
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                x_padding_bytes: padding,
                ..Default::default()
            },
            "example.com".into(),
        )
    }

    #[test]
    fn xray_overrides_user_referer_and_content_type() {
        let f = factory_with(
            vec![
                ("Referer", "https://custom.example/keep"),
                ("Content-Type", "text/plain"),
                ("X-Keep", "v"),
            ],
            Some((16, 16)),
        );
        let req = f
            .build(http::Method::POST, Some("sid"), None, true)
            .unwrap();
        let referer = req
            .headers()
            .get("referer")
            .and_then(|v| v.to_str().ok())
            .unwrap();
        assert_eq!(
            referer,
            format!("https://example.com/x/?x_padding={}", "X".repeat(16))
        );
        assert_eq!(
            req.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("application/grpc")
        );
        assert_eq!(
            req.headers().get("x-keep").and_then(|v| v.to_str().ok()),
            Some("v")
        );

        // Without padding, a user Referer is preserved.
        let f = factory_with(vec![("Referer", "https://custom.example/keep")], None);
        let req = f
            .build(http::Method::GET, Some("sid"), None, false)
            .unwrap();
        assert_eq!(
            req.headers().get("referer").and_then(|v| v.to_str().ok()),
            Some("https://custom.example/keep")
        );
    }

    #[test]
    fn zero_min_padding_never_emits_empty_x_padding() {
        let f = factory_with(vec![], Some((0, 8)));
        for _ in 0..32 {
            let req = f
                .build(http::Method::GET, Some("sid"), None, false)
                .unwrap();
            let referer = req
                .headers()
                .get("referer")
                .and_then(|v| v.to_str().ok())
                .expect("padding Referer present");
            let pad = referer.split("x_padding=").nth(1).expect("x_padding");
            assert!(!pad.is_empty() && pad.len() <= 8, "pad len {}", pad.len());
        }
    }
}
