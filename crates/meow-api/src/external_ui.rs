//! Static file serving and redirect handling for `external-ui` at `/ui/`.
//!
//! Dashboards like metacubexd emit relative asset URLs (`./_nuxt/...`,
//! `config.js`, `favicon.svg`). Serving `index.html` at bare `/ui` leaves the
//! browser's base URL at `/`, breaking every relative asset with 404/401.
//! Mounting `/ui` with an explicit trailing-slash redirect and wrapping
//! `ServeDir` preserves the `/ui` prefix across both root and subdirectory
//! redirects while letting `ServeDir` own all path normalization and traversal
//! checks.

use crate::routes::AppState;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tower::ServiceExt;
use tower_http::services::ServeDir;

/// Resolved external Web UI directory mounted at `/ui/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalUiConfig {
    /// Static root directory served at `/ui/` (from `external-ui`).
    pub root: PathBuf,
    /// Optional validated relative subdirectory under `root` (from
    /// `external-ui-name`, e.g. `"metacubexd"`).
    pub default_subdir: Option<String>,
}

/// Mount either the external static UI or the built-in single-page fallback at
/// `/ui`, `/ui/`, and `/ui/{*rest}` outside controller authentication.
pub(crate) fn mount_routes(
    router: Router<Arc<AppState>>,
    config: Option<ExternalUiConfig>,
) -> Router<Arc<AppState>> {
    // A previously saved recording can predate this UI configuration, even
    // when the running binary no longer includes the recorder.
    let Some(cfg) = config.filter(|cfg| {
        let archive = meow_common::resolved_home_dir().join("capture");
        if archive.join("sessions.db").exists() && serves_directory(&cfg.root, &archive) {
            tracing::warn!("external-ui overlaps the capture archive, serving the built-in UI");
            return false;
        }
        true
    }) else {
        let router = router
            .route("/ui", get(crate::ui::serve_ui))
            .route("/ui/", get(crate::ui::serve_ui));
        #[cfg(feature = "ui-i18n")]
        let router = router.route("/ui/i18n/{file}", get(crate::ui::serve_i18n));
        return router.route("/ui/{*rest}", get(crate::ui::serve_ui));
    };

    let serve_dir = ServeDir::new(&cfg.root);
    let root_cfg = cfg.clone();
    let index_serve_dir = serve_dir.clone();
    let index_cfg = cfg.clone();
    let asset_cfg = cfg;
    router
        .route(
            "/ui",
            get(move |req: Request| redirect_root(root_cfg.clone(), req)),
        )
        .route(
            "/ui/",
            get(move |req: Request| serve_index(index_cfg.clone(), index_serve_dir.clone(), req)),
        )
        .route(
            "/ui/{*rest}",
            get(move |req: Request| serve_asset(asset_cfg.clone(), serve_dir.clone(), req)),
        )
}

async fn external_root_exists(root: &Path) -> bool {
    tokio::fs::metadata(root).await.is_ok_and(|m| m.is_dir())
}

async fn redirect_root(cfg: ExternalUiConfig, req: Request) -> Response {
    if !external_root_exists(&cfg.root).await {
        return crate::ui::serve_ui().await.into_response();
    }
    redirect_response("/ui/", req.uri().query())
}

async fn serve_index(cfg: ExternalUiConfig, serve_dir: ServeDir, mut req: Request) -> Response {
    if !external_root_exists(&cfg.root).await {
        return crate::ui::serve_ui().await.into_response();
    }
    let orig_query = req.uri().query().map(str::to_owned);
    *req.uri_mut() = strip_ui_prefix(req.uri());

    let resp = serve_dir_response(serve_dir, req).await;
    if resp.status() != StatusCode::NOT_FOUND {
        return resp;
    }

    if let Some(ref subdir) = cfg.default_subdir {
        let candidate = cfg.root.join(subdir).join("index.html");
        if tokio::fs::metadata(&candidate)
            .await
            .is_ok_and(|m| m.is_file())
        {
            let target = format!("/ui/{}/", encode_relative_path(subdir));
            return redirect_response(&target, orig_query.as_deref());
        }
    }

    render_directory_index(&cfg.root).await
}

async fn serve_asset(cfg: ExternalUiConfig, serve_dir: ServeDir, mut req: Request) -> Response {
    if !external_root_exists(&cfg.root).await {
        #[cfg(feature = "ui-i18n")]
        if let Some(file) = req.uri().path().strip_prefix("/ui/i18n/") {
            return crate::ui::serve_i18n_file(file);
        }
        return crate::ui::serve_ui().await.into_response();
    }
    let orig_query = req.uri().query().map(str::to_owned);
    *req.uri_mut() = strip_ui_prefix(req.uri());

    let mut resp = serve_dir_response(serve_dir, req).await;
    rewrite_servedir_redirect(&mut resp, orig_query.as_deref());
    resp
}

/// Resolve the outbound proxy (if any) that should carry an external-UI
/// download according to the live tunnel's routing rules and mode.
///
/// Returns `Ok(None)` for direct egress, `Ok(Some((proxy, route)))` when a
/// proxy/group should carry the request (callers must keep `route` alive until
/// the fetch finishes so `dialer-proxy` lookups stay valid across reloads), or
/// an error when the URL is invalid or blocked by a reject rule.
#[cfg(all(
    feature = "external-ui-download",
    not(any(target_os = "ios", target_os = "android"))
))]
pub async fn resolve_download_proxy(
    tunnel: &meow_tunnel::Tunnel,
    url: &str,
) -> anyhow::Result<
    Option<(
        Arc<dyn meow_common::adapter::Proxy>,
        Arc<meow_tunnel::tunnel::RouteTable>,
    )>,
> {
    use meow_common::metadata::metadata_ip_literal;
    use meow_common::{AdapterType, ConnType, Metadata, Network};

    let (host, port) = meow_config::external_ui::parse_external_ui_url(url)?;
    let mut meta = Metadata {
        network: Network::Tcp,
        conn_type: ConnType::Inner,
        dst_port: port,
        ..Metadata::default()
    };
    if let Some(ip) = metadata_ip_literal(&host) {
        meta.dst_ip = Some(ip);
    } else {
        meta.host = Metadata::lower_host(&host);
    }

    let Some(resolved) = tunnel.inner().resolve_proxy(&meta).await else {
        return Ok(None);
    };
    match resolved.adapter.adapter_type() {
        AdapterType::Direct | AdapterType::Compatible | AdapterType::Pass => Ok(None),
        AdapterType::Reject
        | AdapterType::RejectDrop
        | AdapterType::PassRule
        | AdapterType::Unavailable
        | AdapterType::Dns
        | AdapterType::Rematch => Err(anyhow::anyhow!(
            "external UI download blocked by rule targeting {}",
            resolved.adapter.name()
        )),
        _ => {
            let name = resolved.adapter.name();
            let proxy = resolved
                .route
                .proxies
                .get(name)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("resolved outbound '{name}' is unavailable"))?;
            Ok(Some((proxy, resolved.route)))
        }
    }
}

pub(crate) fn serves_directory(root: &Path, dir: &Path) -> bool {
    normalized_path(dir).starts_with(normalized_path(root))
}

fn normalized_path(target: &Path) -> PathBuf {
    // Canonicalize the longest existing ancestor prefix so the lock key stays
    // identical before and after `target` is first created (e.g. `/tmp` ->
    // `/private/tmp` on macOS).
    let mut suffix = Vec::new();
    let mut cursor = target;
    loop {
        if let Ok(canon) = std::fs::canonicalize(cursor) {
            return suffix
                .into_iter()
                .rev()
                .fold(canon, |acc, part| acc.join(part));
        }
        let Some(name) = cursor.file_name() else {
            return target.to_path_buf();
        };
        suffix.push(name.to_os_string());
        match cursor.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => cursor = parent,
            _ => return target.to_path_buf(),
        }
    }
}

#[cfg(all(
    feature = "external-ui-download",
    not(any(target_os = "ios", target_os = "android"))
))]
fn upgrade_lock_for(target: &Path) -> Arc<tokio::sync::Mutex<()>> {
    use parking_lot::Mutex;
    use std::collections::HashMap;
    use std::sync::{LazyLock, Weak};

    static LOCKS: LazyLock<Mutex<HashMap<PathBuf, Weak<tokio::sync::Mutex<()>>>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));

    let key = normalized_path(target);
    let mut guard = LOCKS.lock();
    guard.retain(|_, weak| weak.strong_count() > 0);
    if let Some(existing) = guard.get(&key).and_then(Weak::upgrade) {
        return existing;
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    guard.insert(key, Arc::downgrade(&lock));
    lock
}

/// `POST /upgrade/ui` — download and atomically replace the configured
/// `external-ui` dashboard, matching upstream mihomo's controller endpoint.
#[cfg(all(
    feature = "external-ui-download",
    not(any(target_os = "ios", target_os = "android"))
))]
pub(crate) async fn upgrade_ui(State(state): State<Arc<AppState>>) -> Response {
    let Some(cfg) = state.external_ui.as_ref() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "message": "external-ui is not configured" })),
        )
            .into_response();
    };
    if let Err(e) = meow_config::validate_external_ui_name(cfg.default_subdir.as_deref()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "message": e.to_string() })),
        )
            .into_response();
    }

    let target_dir = match cfg.default_subdir.as_deref() {
        Some(subdir) => cfg.root.join(subdir),
        None => cfg.root.clone(),
    };
    let url = state
        .raw_config
        .read()
        .external_ui_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(
            || meow_config::external_ui::DEFAULT_EXTERNAL_UI_URL.to_owned(),
            str::to_owned,
        );

    if let Err(e) = meow_config::external_ui::parse_external_ui_url(&url) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "message": format!("invalid external-ui-url: {e}") })),
        )
            .into_response();
    }

    let lock = upgrade_lock_for(&target_dir);
    let _guard = lock.lock().await;

    let routed = match resolve_download_proxy(&state.tunnel, &url).await {
        Ok(routed) => routed,
        Err(e) => {
            tracing::warn!("POST /upgrade/ui routing failed for {url}: {e:#}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "message": e.to_string() })),
            )
                .into_response();
        }
    };
    let (proxy, _route) = match routed {
        Some((p, r)) => (Some(p), Some(r)),
        None => (None, None),
    };

    match meow_config::external_ui::download_external_ui_with_proxy(
        &url,
        &target_dir,
        proxy.as_ref(),
    )
    .await
    {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({ "status": "ok" }))).into_response(),
        Err(e) => {
            tracing::warn!("POST /upgrade/ui failed for {url}: {e:#}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "message": format!("external UI upgrade failed: {e}") })),
            )
                .into_response()
        }
    }
}

/// Fallback when `external-ui-download` is compiled out (e.g. `minimal` or
/// mobile builds): keep the route registered so callers get a clear 501 instead
/// of 404 while preserving ADR-0007 size caps.
#[cfg(not(all(
    feature = "external-ui-download",
    not(any(target_os = "ios", target_os = "android"))
)))]
pub(crate) async fn upgrade_ui(State(_state): State<Arc<AppState>>) -> Response {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(serde_json::json!({
            "message": "external-ui download is not enabled in this build"
        })),
    )
        .into_response()
}

async fn serve_dir_response(serve_dir: ServeDir, req: Request) -> Response {
    match serve_dir.oneshot(req).await {
        Ok(resp) => resp.map(Body::new),
        Err(never) => match never {},
    }
}

fn strip_ui_prefix(uri: &Uri) -> Uri {
    let path = uri.path();
    let stripped = path.strip_prefix("/ui").unwrap_or(path);
    let stripped = if stripped.is_empty() { "/" } else { stripped };
    let mut pq = String::with_capacity(stripped.len() + uri.query().map_or(0, |q| q.len() + 1));
    pq.push_str(stripped);
    if let Some(q) = uri.query() {
        pq.push('?');
        pq.push_str(q);
    }
    let mut parts = uri.clone().into_parts();
    if let Ok(parsed) = pq.parse() {
        parts.path_and_query = Some(parsed);
    }
    Uri::from_parts(parts).unwrap_or_else(|_| uri.clone())
}

/// `ServeDir` sees paths stripped of `/ui`, so its directory trailing-slash
/// redirects (`Location: /metacubexd/`) omit the mount prefix. Re-prepend
/// `/ui` unconditionally for any root-relative redirect target.
fn rewrite_servedir_redirect(resp: &mut Response, orig_query: Option<&str>) {
    if !resp.status().is_redirection() {
        return;
    }
    let Some(loc) = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
    else {
        return;
    };
    if !loc.starts_with('/') || loc.starts_with("//") {
        return;
    }
    let mut rewritten =
        String::with_capacity(3 + loc.len() + orig_query.map_or(0, |q| q.len() + 1));
    rewritten.push_str("/ui");
    rewritten.push_str(loc);
    if let Some(q) = orig_query {
        if !rewritten.contains('?') {
            rewritten.push('?');
            rewritten.push_str(q);
        }
    }
    if let Ok(val) = HeaderValue::from_str(&rewritten) {
        resp.headers_mut().insert(header::LOCATION, val);
    }
}

fn redirect_response(path: &str, query: Option<&str>) -> Response {
    let mut location = String::with_capacity(path.len() + query.map_or(0, |q| q.len() + 1));
    location.push_str(path);
    if let Some(q) = query {
        location.push('?');
        location.push_str(q);
    }
    let header_val =
        HeaderValue::from_str(&location).unwrap_or_else(|_| HeaderValue::from_static("/ui/"));
    let body = format!(
        "<a href=\"{}\">Temporary Redirect</a>.\n\n",
        escape_html(&location)
    );
    (
        StatusCode::TEMPORARY_REDIRECT,
        [
            (header::LOCATION, header_val),
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
        ],
        body,
    )
        .into_response()
}

/// Render a mihomo / Go `http.FileServer`-compatible directory index when the
/// external-UI root has no `index.html` (and no matching `external-ui-name`),
/// enabling multi-dashboard discovery under `/ui/`.
async fn render_directory_index(root: &Path) -> Response {
    let Ok(mut rd) = tokio::fs::read_dir(root).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut entries: Vec<(String, bool)> = Vec::new();
    while let Ok(Some(entry)) = rd.next_entry().await {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let is_dir = match entry.file_type().await {
            Ok(ft) if ft.is_dir() => true,
            Ok(ft) if ft.is_symlink() => tokio::fs::metadata(entry.path())
                .await
                .is_ok_and(|m| m.is_dir()),
            _ => false,
        };
        entries.push((name.to_owned(), is_dir));
    }
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));

    let mut html = String::from(
        "<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n<pre>\n",
    );
    for (name, is_dir) in entries {
        let encoded = encode_path_segment(&name);
        let escaped = escape_html(&name);
        let slash = if is_dir { "/" } else { "" };
        let _ = writeln!(html, "<a href=\"{encoded}{slash}\">{escaped}{slash}</a>");
    }
    html.push_str("</pre>\n");

    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        )],
        html,
    )
        .into_response()
}

fn encode_relative_path(path: &str) -> String {
    path.split('/')
        .filter(|s| !s.is_empty())
        .map(encode_path_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn encode_path_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_directory_cannot_be_published_by_a_parent_ui_root() {
        let root = tempfile::tempdir().unwrap();
        let archive = root.path().join("capture");
        assert!(serves_directory(root.path(), &archive));
        assert!(serves_directory(&archive, &archive));
        assert!(!serves_directory(&root.path().join("ui"), &archive));
        std::fs::create_dir(&archive).unwrap();
        assert!(serves_directory(root.path(), &archive));
        #[cfg(unix)]
        {
            let alias = root.path().join("ui");
            std::os::unix::fs::symlink(&archive, &alias).unwrap();
            assert!(serves_directory(&alias, &archive));
        }
    }

    #[test]
    fn escapes_html_and_encodes_path_segments() {
        assert_eq!(escape_html("a<b>&\"'c"), "a&lt;b&gt;&amp;&quot;&#39;c");
        assert_eq!(encode_path_segment("a<b>&\" 'c"), "a%3Cb%3E%26%22%20%27c");
        assert_eq!(encode_relative_path("/sub/my panel/"), "sub/my%20panel");
    }
}
