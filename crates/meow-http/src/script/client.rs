//! Policy-owned HTTP/1.1 connections. Each invocation owns a separate jar.
mod cookies;
mod pool;

use super::events::Budget;
use super::host::Reply;
use super::{check_headers, headers, BodyValue, Fields, MAX_BODY};
use anyhow::{ensure, Result};
pub(super) use cookies::Jar;
use http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use meow_common::Proxy;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;
use url::Url;

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) struct HttpOptions {
    url: String,
    headers: Option<Fields>,
    #[serde(skip)]
    pub body: Option<BodyValue>,
    pub timeout: Option<f64>,
    #[serde(default)]
    binary_mode: bool,
    #[serde(default)]
    full_header_mode: bool,
    policy: Option<String>,
    policy_descriptor: Option<String>,
    auto_redirect: Option<bool>,
    auto_cookie: Option<bool>,
    #[serde(alias = "max-size")]
    max_response_size: Option<usize>,
}

#[derive(Default)]
pub(super) struct Client {
    proxies: HashMap<String, Arc<dyn Proxy>>,
    roots: Vec<Vec<u8>>,
    pool: pool::Pool,
}

impl Client {
    pub fn new(
        authority: &crate::Authority,
        proxies: impl Iterator<Item = (String, Arc<dyn Proxy>)>,
    ) -> Self {
        Self {
            proxies: proxies.collect(),
            roots: authority.upstream_roots.clone(),
            pool: pool::Pool::default(),
        }
    }

    pub async fn fetch(
        &self,
        method: &str,
        options: HttpOptions,
        deadline: Instant,
        budget: &Budget,
        jar: &Jar,
    ) -> Result<(Value, Reply)> {
        ensure!(
            matches!(
                method,
                "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
            ),
            "invalid script HTTP method"
        );
        let mut method = Method::from_bytes(method.as_bytes())?;
        ensure!(
            options.policy_descriptor.is_none(),
            "unsupported policy descriptor"
        );
        let policy = options.policy.as_deref().unwrap_or("DIRECT");
        ensure!(
            policy == "DIRECT" || self.proxies.contains_key(policy),
            "unknown script policy"
        );
        let mut url = Url::parse(&options.url)?;
        let mut fields = HeaderMap::new();
        if let Some(headers) = options.headers {
            headers.replace(&mut fields)?;
        }
        let mut body = options
            .body
            .map(BodyValue::bytes)
            .transpose()?
            .unwrap_or_default();
        let limit = options.max_response_size.unwrap_or(MAX_BODY).min(MAX_BODY);
        let cookies = options.auto_cookie.unwrap_or(true);
        let mut redirects = 0;
        loop {
            ensure!(
                matches!(url.scheme(), "http" | "https")
                    && url[url::Position::BeforeUsername..url::Position::BeforeHost].is_empty(),
                "invalid script URL"
            );
            let origin = url.origin().ascii_serialization();
            let mut request = Request::builder()
                .method(method.clone())
                .uri(&url[url::Position::BeforePath..url::Position::AfterQuery])
                .body(Full::new(body.clone()))?;
            let outgoing = request.headers_mut();
            outgoing.clone_from(&fields);
            outgoing.insert(
                header::HOST,
                HeaderValue::from_str(&url[url::Position::BeforeHost..url::Position::AfterPort])?,
            );
            outgoing.insert(
                header::ACCEPT_ENCODING,
                HeaderValue::from_static("identity"),
            );
            if cookies {
                jar.apply(policy, &url, outgoing);
            }
            check_headers(outgoing)?;
            // The host already charged the initial submission.
            if redirects > 0 {
                budget.charge(
                    body.len()
                        + outgoing
                            .iter()
                            .map(|(k, v)| k.as_str().len() + v.len() + 4)
                            .sum::<usize>(),
                )?;
            }
            let (response, connection) =
                self.send(&url, &origin, policy, request, deadline).await?;
            let (parts, incoming) = response.into_parts();
            let mut incoming = Limited::new(incoming, limit);
            let mut bytes = Vec::new();
            while let Some(frame) = incoming.frame().await {
                let frame = frame.map_err(|_| anyhow::anyhow!("script HTTP body error"))?;
                if let Some(chunk) = frame.data_ref() {
                    budget.charge(chunk.len())?;
                    bytes.extend_from_slice(chunk);
                }
            }
            let metadata = json!({
                "status": parts.status.as_u16(),
                "headers": headers(&parts.headers, options.full_header_mode),
            });
            budget.charge(serde_json::to_vec(&metadata)?.len())?;
            ensure!(Instant::now() < deadline, "script HTTP deadline exceeded");
            if cookies {
                jar.store(policy, &url, &parts.headers);
            }
            self.pool.release(connection);
            let status = parts.status;
            let follow = options.auto_redirect.unwrap_or(true)
                && matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308);
            let Some(location) = parts.headers.get(header::LOCATION).filter(|_| follow) else {
                return Ok((metadata, Reply::body(bytes.into(), options.binary_mode)?));
            };
            ensure!(redirects < 5, "script HTTP redirect limit");
            redirects += 1;
            let next = url.join(location.to_str()?)?;
            ensure!(
                url.scheme() != "https" || next.scheme() == "https",
                "script HTTP downgrade"
            );
            if (matches!(status.as_u16(), 301 | 302) && method == Method::POST)
                || (status == StatusCode::SEE_OTHER && method != Method::HEAD)
            {
                method = Method::GET;
                body = Default::default();
                fields.remove(header::CONTENT_TYPE);
                fields.remove(header::CONTENT_ENCODING);
            }
            if next.origin() != url.origin() {
                // Only carry representation headers with a replayed body.
                // Arbitrary custom fields may contain credentials.
                let mut replay = HeaderMap::new();
                if !body.is_empty() {
                    for name in [header::CONTENT_TYPE, header::CONTENT_ENCODING] {
                        for value in fields.get_all(&name) {
                            replay.append(&name, value.clone());
                        }
                    }
                }
                fields = replay;
            }
            url = next;
        }
    }
}
