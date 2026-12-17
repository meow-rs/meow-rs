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
use axum::extract::Request;
use axum::http::{header, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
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
    let Some(cfg) = config else {
        return router
            .route("/ui", get(crate::ui::serve_ui))
            .route("/ui/", get(crate::ui::serve_ui))
            .route("/ui/{*rest}", get(crate::ui::serve_ui));
    };

    let serve_dir = ServeDir::new(&cfg.root);
    let index_serve_dir = serve_dir.clone();
    let index_cfg = cfg;
    router
        .route("/ui", get(redirect_root))
        .route(
            "/ui/",
            get(move |req: Request| serve_index(index_cfg.clone(), index_serve_dir.clone(), req)),
        )
        .route(
            "/ui/{*rest}",
            get(move |req: Request| serve_asset(serve_dir.clone(), req)),
        )
}

async fn redirect_root(req: Request) -> Response {
    redirect_response("/ui/", req.uri().query())
}

async fn serve_index(cfg: ExternalUiConfig, serve_dir: ServeDir, mut req: Request) -> Response {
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

async fn serve_asset(serve_dir: ServeDir, mut req: Request) -> Response {
    let orig_query = req.uri().query().map(str::to_owned);
    *req.uri_mut() = strip_ui_prefix(req.uri());

    let mut resp = serve_dir_response(serve_dir, req).await;
    rewrite_servedir_redirect(&mut resp, orig_query.as_deref());
    resp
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
    fn escapes_html_and_encodes_path_segments() {
        assert_eq!(escape_html("a<b>&\"'c"), "a&lt;b&gt;&amp;&quot;&#39;c");
        assert_eq!(encode_path_segment("a<b>&\" 'c"), "a%3Cb%3E%26%22%20%27c");
        assert_eq!(encode_relative_path("/sub/my panel/"), "sub/my%20panel");
    }
}
