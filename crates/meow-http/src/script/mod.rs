//! Compiled HTTP hooks. Module expansion, source resolution and cache
//! admission are finished before the policy enters the tunnel.
mod body;
mod client;
#[cfg_attr(target_os = "linux", path = "quickjs.rs")]
#[cfg_attr(any(target_os = "macos", target_os = "ios"), path = "jsc.rs")]
mod engine;
mod events;
mod fixture;
mod host;
use crate::diagnostics::{label, Event, History};
pub use fixture::test_script;
#[cfg(test)]
mod tests;

pub use host::{subscribe_notifications, Notification};

use super::policy::{check_headers, protected};
use super::{same_https_authority, HttpBody, PolicyBuilder};
use anyhow::{ensure, Context, Result};
use body::BodyValue;
use bytes::Bytes;
use http::{
    header, HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri,
};
use meow_module::Script;
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use uuid::Uuid;

const MAX_BODY: usize = if cfg!(target_os = "ios") {
    1024 * 1024
} else {
    10 * 1024 * 1024
};
const MAX_MESSAGE: usize = 2 * MAX_BODY + 128 * 1024;
const MAX_HTTP_REQUESTS: usize = 16;
const MAX_SCRIPT_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_EXECUTION_TIME: Duration = Duration::from_secs(30);
static SESSIONS: Semaphore = Semaphore::const_new(if cfg!(target_os = "ios") { 4 } else { 8 });
static SLOTS: Semaphore = Semaphore::const_new(if cfg!(target_os = "ios") { 2 } else { 4 });

/// Keys are scoped and resolved by the host. The guest never sees a path.
pub trait Storage: Send + Sync {
    fn read(&self, key: Option<&str>) -> Option<String>;
    fn write(&self, key: Option<&str>, data: Option<&str>) -> bool;
}

#[derive(Default)]
pub(crate) struct Scripts {
    client: Arc<client::Client>,
    requests: Vec<Arc<Hook>>,
    responses: Vec<Arc<Hook>>,
}

struct Hook {
    history: History,
    module: Option<String>,
    pattern: Regex,
    name: String,
    argument: Option<String>,
    limit: Option<usize>,
    timeout: Duration,
    binary: bool,
    full: bool,
    source: Arc<str>,
    storage: Arc<dyn Storage>,
}

impl PolicyBuilder {
    /// Bind the script client to the same immutable profile generation as
    /// these hooks. Dynamic proxy groups are resolved on every dial.
    pub fn script_client(
        &mut self,
        authority: &crate::Authority,
        proxies: impl Iterator<Item = (String, Arc<dyn meow_common::Proxy>)>,
    ) {
        if !self.scripts.requests.is_empty() || !self.scripts.responses.is_empty() {
            self.scripts.client = Arc::new(client::Client::new(authority, proxies));
        }
    }

    pub fn add_script(
        &mut self,
        script: &Script,
        source: Arc<str>,
        storage: Arc<dyn Storage>,
    ) -> Result<()> {
        let hooks = match script.kind.as_str() {
            "http-request" => &mut self.scripts.requests,
            "http-response" => &mut self.scripts.responses,
            _ => anyhow::bail!("expected an HTTP script"),
        };
        ensure!(hooks.len() < 256, "too many HTTP scripts");
        let flag = |key| match script.options.get(key).map(String::as_str) {
            Some("1" | "true") => Ok(true),
            None | Some("0" | "false") => Ok(false),
            _ => anyhow::bail!("invalid {key} flag"),
        };
        let timeout = script
            .options
            .get("timeout")
            .map(|s| s.parse::<f64>())
            .transpose()?
            .unwrap_or(5.0);
        ensure!(
            timeout > 0.0 && timeout <= MAX_SCRIPT_TIMEOUT.as_secs_f64(),
            "script timeout outside (0, {}]",
            MAX_SCRIPT_TIMEOUT.as_secs()
        );
        let timeout = Duration::try_from_secs_f64(timeout)?;
        ensure!(!timeout.is_zero(), "script timeout too short");
        let pattern = script
            .pattern
            .as_deref()
            .context("missing script URL pattern")?;
        let pattern = regex::RegexBuilder::new(pattern)
            .size_limit(512 * 1024)
            .build()
            .map_err(|_| anyhow::anyhow!("invalid or oversized script URL pattern"))?;
        let limit = script
            .requires_body
            .unwrap_or(false)
            .then(|| match script.max_size {
                Some(limit) if limit > 0 => limit.min(MAX_BODY as u64) as usize,
                _ => MAX_BODY,
            });
        engine::validate(&source)?;
        hooks.push(Arc::new(Hook {
            pattern,
            name: script.name.clone(),
            history: self.history.clone(),
            module: script.from_module.as_deref().map(label),
            argument: script.options.get("argument").cloned(),
            limit,
            timeout,
            binary: flag("binary-body-mode")?,
            full: flag("full-header-mode")?,
            source,
            storage,
        }));
        Ok(())
    }
}

fn headers(headers: &HeaderMap, full: bool) -> Value {
    let fields = headers
        .iter()
        .map(|(name, value)| (name.as_str(), String::from_utf8_lossy(value.as_bytes())));
    if full {
        Value::Array(
            fields
                .map(|(field, value)| json!({ "field": field, "value": value }))
                .collect(),
        )
    } else {
        Value::Object(
            fields
                .map(|(name, value)| (name.to_owned(), Value::String(value.into_owned())))
                .collect(),
        )
    }
}

#[derive(Deserialize)]
struct Field {
    field: String,
    value: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Fields {
    Map(std::collections::BTreeMap<String, String>),
    List(Vec<Field>),
}

impl Fields {
    fn replace(self, headers: &mut HeaderMap) -> Result<()> {
        let mut next = HeaderMap::new();
        for (name, value) in headers.iter().filter(|(name, _)| protected(name.as_str())) {
            next.try_append(name.clone(), value.clone())?;
        }
        let fields = match self {
            Self::Map(map) => map
                .into_iter()
                .map(|(field, value)| Field { field, value })
                .collect(),
            Self::List(fields) => fields,
        };
        for field in fields {
            let name: HeaderName = field.field.parse()?;
            if !protected(name.as_str()) {
                next.try_append(name, HeaderValue::from_str(&field.value)?)?;
            }
        }
        check_headers(&next)?;
        *headers = next;
        Ok(())
    }
}

// Decoding a large escaped string can exhaust the budget. Check here before
// dispatching a host call or returning a result, even if Tokio polls the
// completed worker before its expired timer.
fn decode_message<T: serde::de::DeserializeOwned>(input: &str, deadline: Instant) -> Result<T> {
    let message = serde_json::from_str(input)?;
    ensure!(Instant::now() < deadline, host::DeadlineExceeded);
    Ok(message)
}

#[derive(Default, Deserialize)]
struct Output {
    #[serde(default)]
    abort: bool,
    url: Option<String>,
    response: Option<Changes>,
    #[serde(flatten)]
    changes: Changes,
}

#[derive(Default, Deserialize)]
struct Changes {
    status: Option<u16>,
    headers: Option<Fields>,
    #[serde(skip)]
    body: Option<BodyValue>,
}

impl Changes {
    // Validate the body before touching headers. Fields::replace builds and
    // checks a separate map, so everything after it succeeds is infallible.
    fn apply(self, headers: &mut HeaderMap, allow_body: bool) -> Result<Option<HttpBody>> {
        ensure!(
            allow_body || self.body.is_none(),
            "script body requires requires-body=true"
        );
        let bytes = self.body.map(BodyValue::bytes).transpose()?;
        if let Some(fields) = self.headers {
            fields.replace(headers)?;
        }
        Ok(bytes.map(|bytes| body::replacement(headers, bytes)))
    }

    fn response(
        self,
        response: &mut Response<HttpBody>,
        allow_body: bool,
        head: bool,
    ) -> Result<()> {
        let status = match self.status {
            Some(code) => {
                ensure!(
                    (200..=599).contains(&code),
                    "invalid script response status"
                );
                StatusCode::from_u16(code)?
            }
            None => response.status(),
        };
        let replacement = self.apply(response.headers_mut(), allow_body)?;
        if head || matches!(status.as_u16(), 204 | 205 | 304) {
            response.headers_mut().remove(header::TRANSFER_ENCODING);
            if matches!(status.as_u16(), 204 | 205) {
                response.headers_mut().remove(header::CONTENT_LENGTH);
            }
            *response.body_mut() = body::full(Bytes::new());
        } else if let Some(body) = replacement {
            *response.body_mut() = body;
        } else if response.status() == StatusCode::NOT_MODIFIED {
            // A 304 may advertise the size of the selected representation,
            // even though the wire response has no payload.
            response.headers_mut().remove(header::CONTENT_LENGTH);
        }
        *response.status_mut() = status;
        Ok(())
    }
}

impl Output {
    fn apply_request(
        self,
        request: &mut Request<HttpBody>,
        url: &mut String,
        allow_body: bool,
    ) -> Result<Option<Response<HttpBody>>> {
        ensure!(self.changes.status.is_none(), "unexpected request status");
        if let Some(local) = self.response {
            ensure!(
                self.url.is_none() && self.changes.headers.is_none() && self.changes.body.is_none(),
                "mixed request and local response"
            );
            let mut response = Response::new(body::full(Bytes::new()));
            local.response(&mut response, true, request.method() == Method::HEAD)?;
            return Ok(Some(response));
        }

        let target = self
            .url
            .map(|target| routed_uri(url, &target))
            .transpose()?;
        if let Some(body) = self.changes.apply(request.headers_mut(), allow_body)? {
            *request.body_mut() = body;
        }
        if let Some((uri, absolute)) = target {
            *request.uri_mut() = uri;
            *url = absolute;
        }
        Ok(None)
    }
}

fn routed_uri(url: &str, target: &str) -> Result<(Uri, String)> {
    let original: Uri = url.parse()?;
    ensure!(!target.contains('#'), "fragment in script URL");
    let target: Uri = target.parse()?;
    let authority = original.authority().context("missing routed authority")?;
    let requested = target.authority().context("missing script authority")?;
    ensure!(
        target.scheme_str() == Some("https")
            && same_https_authority(requested.as_str(), authority.as_str()),
        "script URL outside routed origin"
    );
    let uri = Uri::builder()
        .path_and_query(target.path_and_query().context("missing URL path")?.clone())
        .build()?;
    let absolute = format!("https://{authority}{uri}");
    Ok((uri, absolute))
}

impl Hook {
    fn metadata(&self, phase: &'static str) -> Value {
        json!({"name": label(&self.name), "module": self.module, "phase":phase,
            "engine":if cfg!(target_os="linux") {"QuickJS-NG"} else {"JavaScriptCore"},
            "max_bytes": self.limit, "timeout_ms":self.timeout.as_millis()})
    }

    fn event(&self, request: &Value, kind: &'static str) -> Event<'_> {
        let host = request["url"]
            .as_str()
            .and_then(|url| url.strip_prefix("https://"))
            .and_then(|url| url.split(['/', '?', '#']).next())
            .unwrap_or_default();
        let mut event = self.history.event(host, kind);
        let fields = event.fields();
        fields["script"] = self.metadata(kind);
        fields["request_id"] = request["id"].clone();
        fields["session_id"] = Uuid::new_v4().simple().to_string().into();
        event
    }

    fn request_data(&self, request: &Request<HttpBody>, url: &str, id: &str) -> Value {
        json!({ "url": url, "method": request.method().as_str(), "id": id,
                "headers": headers(request.headers(), self.full) })
    }

    async fn run(
        self: &Arc<Self>,
        client: &Arc<client::Client>,
        request: Value,
        response: Option<Value>,
        fields: &HeaderMap,
        body: &mut HttpBody,
        event: &mut Event<'_>,
    ) -> Result<Output> {
        let kind = if response.is_some() {
            "http-response"
        } else {
            "http-request"
        };
        let input_body = if let Some(limit) = self.limit {
            let bytes = match body::read(body, fields, limit, response.is_some()).await {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(reason)) => {
                    event.result = reason;
                    return Ok(Output::default());
                }
                Err(error) => {
                    event.result = "body-error";
                    return Err(error);
                }
            };
            event.fields()["body_bytes"] = bytes.len().into();
            // Skip binary data in text mode before joining the worker queue.
            if !self.binary && std::str::from_utf8(&bytes).is_err() {
                event.result = "invalid-utf8";
                return Ok(Output::default());
            }
            Some(bytes)
        } else {
            None
        };
        meow_common::conn::https_idle::during_script(self.execute(
            Arc::clone(client),
            request,
            response,
            kind,
            input_body,
            event,
        ))
        .await
    }

    async fn execute(
        self: &Arc<Self>,
        client: Arc<client::Client>,
        request: Value,
        response: Option<Value>,
        kind: &'static str,
        input_body: Option<Bytes>,
        event: &mut Event<'_>,
    ) -> Result<Output> {
        // Queue time counts toward the script budget. Waiting for network
        // frames must never reserve a JavaScript worker.
        let queued = Instant::now();
        let deadline = queued + self.timeout;
        let admission = async {
            let resident = SESSIONS.acquire().await?;
            Ok::<_, tokio::sync::AcquireError>((resident, SLOTS.acquire().await?))
        };
        let Ok(permits) = tokio::time::timeout_at(deadline.into(), admission).await else {
            event.result = "queue-timeout";
            event.fields()["queue_us"] = json!(queued.elapsed().as_micros());
            tracing::warn!(kind, "script worker queue timed out");
            return Ok(Output::default());
        };
        let (resident, permit) = permits?;
        // Dropping this future closes the channel, including during a reload
        // or when the client disconnects while a script is suspended.
        let (_alive, cancelled) = tokio::sync::watch::channel(());
        let session_id = event.fields()["session_id"].clone();
        event.fields()["queue_us"] = json!(queued.elapsed().as_micros());
        let started = Instant::now();
        let hook = Arc::clone(self);
        let worker = tokio::task::spawn_blocking(move || -> Result<Output> {
            let _resident = resident;
            ensure!(cancelled.has_changed().is_ok(), "script cancelled");
            #[derive(serde::Serialize)]
            #[serde(rename_all = "camelCase")]
            struct Input<'a> {
                request: Value,
                response: Option<Value>,
                has_body: bool,
                max_body: usize,
                max_requests: usize,
                argument: Option<&'a str>,
                system: &'static str,
                meow_version: &'static str,
                script: Value,
            }
            let input = serde_json::to_string(&Input {
                request,
                response,
                has_body: input_body.is_some(),
                max_body: MAX_BODY,
                max_requests: MAX_HTTP_REQUESTS,
                argument: hook.argument.as_deref(),
                meow_version: env!("CARGO_PKG_VERSION"),
                system: match std::env::consts::OS {
                    "ios" => "iOS",
                    "macos" => "macOS",
                    "linux" => "Linux",
                    _ => unreachable!(),
                },
                script: json!({ "name": hook.name, "type": kind, "binaryBodyMode": hook.binary,
                    "sessionID": session_id }),
            })?;
            let session = host::Session {
                deadline,
                execution_deadline: deadline.min(Instant::now() + MAX_EXECUTION_TIME),
                events: events::Events::new(permit, cancelled, client),
                storage: Arc::clone(&hook.storage),
                calls: 0,
                requests: 0,
                pending: input_body
                    .map(|bytes| host::Reply::body(bytes, hook.binary))
                    .transpose()?,
                output: None,
            };
            engine::run(&hook.source, &input, session)
        });
        let result = tokio::time::timeout_at(deadline.into(), worker).await;
        event.fields()["execution_us"] = json!(started.elapsed().as_micros());
        let output = match result {
            Ok(Ok(Ok(value))) => value,
            failure => {
                event.result = match failure {
                    Err(_) => "timeout",
                    Ok(Err(_)) => "worker-failed",
                    _ if Instant::now() >= deadline => "timeout",
                    Ok(Ok(Err(error))) if error.is::<host::DeadlineExceeded>() => "timeout",
                    Ok(Ok(Err(error))) if error.is::<host::InvalidOutput>() => "invalid-result",
                    _ => "exception",
                };
                tracing::warn!(kind, reason = event.result, "script failed");
                return Ok(Output::default());
            }
        };
        event.result = if output.abort {
            "aborted"
        } else if output.response.is_some() {
            "local-response"
        } else if output.url.is_some()
            || output.changes.body.is_some()
            || output.changes.status.is_some()
            || output.changes.headers.is_some()
        {
            "modified"
        } else {
            "pass"
        };
        ensure!(!output.abort, "request aborted by script");
        Ok(output)
    }
}

impl Scripts {
    pub(crate) fn list(&self) -> Vec<Value> {
        self.requests
            .iter()
            .map(|h| h.metadata("http-request"))
            .chain(self.responses.iter().map(|h| h.metadata("http-response")))
            .collect()
    }

    pub(crate) fn request_id(&self) -> String {
        if self.requests.is_empty() && self.responses.is_empty() {
            String::new()
        } else {
            Uuid::new_v4().simple().to_string()
        }
    }

    pub(crate) async fn request(
        &self,
        request: &mut Request<HttpBody>,
        url: &mut String,
        id: &str,
    ) -> Result<Option<Response<HttpBody>>> {
        let Some(hook) = self.requests.iter().find(|hook| hook.pattern.is_match(url)) else {
            return Ok(None);
        };
        let data = hook.request_data(request, url, id);
        let mut body = std::mem::replace(request.body_mut(), body::full(Bytes::new()));
        let mut event = hook.event(&data, "http-request");
        let result = hook
            .run(
                &self.client,
                data,
                None,
                request.headers(),
                &mut body,
                &mut event,
            )
            .await;
        *request.body_mut() = body;
        let output = result?;
        match output.apply_request(request, url, hook.limit.is_some()) {
            Ok(local) => Ok(local),
            Err(_) => {
                event.result = "invalid-result";
                tracing::warn!("discarded invalid script request changes");
                Ok(None)
            }
        }
    }

    pub(crate) fn response_hook<'a>(
        &'a self,
        url: &str,
        id: &str,
        request: &mut Request<HttpBody>,
    ) -> Option<ResponseHook<'a>> {
        let hook = self
            .responses
            .iter()
            .find(|hook| hook.pattern.is_match(url))?;
        if hook.limit.is_some() {
            request.headers_mut().insert(
                header::ACCEPT_ENCODING,
                HeaderValue::from_static("identity"),
            );
        }
        Some(ResponseHook {
            client: &self.client,
            hook,
            head: request.method() == Method::HEAD,
            request: hook.request_data(request, url, id),
        })
    }
}

pub(crate) struct ResponseHook<'a> {
    client: &'a Arc<client::Client>,
    hook: &'a Arc<Hook>,
    head: bool,
    request: Value,
}

impl ResponseHook<'_> {
    pub(crate) async fn apply(self, response: &mut Response<HttpBody>) -> Result<()> {
        let data = json!({ "status": response.status().as_u16(), "headers": headers(response.headers(), self.hook.full) });
        let mut body = std::mem::replace(response.body_mut(), body::full(Bytes::new()));
        let mut event = self.hook.event(&self.request, "http-response");
        let result = self
            .hook
            .run(
                self.client,
                self.request,
                Some(data),
                response.headers(),
                &mut body,
                &mut event,
            )
            .await;
        *response.body_mut() = body;
        let output = result?;
        if output.url.is_some()
            || output.response.is_some()
            || output
                .changes
                .response(response, self.hook.limit.is_some(), self.head)
                .is_err()
        {
            event.result = "invalid-result";
            tracing::warn!("discarded invalid script response changes");
        }
        Ok(())
    }
}
