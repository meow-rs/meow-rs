use super::{headers, BodyValue, Fields, Storage, MAX_BODY};
use anyhow::{bail, ensure, Context, Result};
use bytes::Bytes;
use http::header;
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use meow_transport::tls::{TlsConfig, TlsLayer};
use meow_transport::{Stream, Transport};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;
use url::Url;

/// The embedding app owns notification permissions and presentation.
#[derive(Clone)]
pub struct Notification {
    pub title: String,
    pub subtitle: String,
    pub body: String,
}

static NOTIFICATIONS: LazyLock<broadcast::Sender<Notification>> =
    LazyLock::new(|| broadcast::channel(32).0);

pub fn subscribe_notifications() -> broadcast::Receiver<Notification> {
    NOTIFICATIONS.subscribe()
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
enum Call {
    Read {
        key: Option<String>,
    },
    Write {
        key: Option<String>,
        data: Option<String>,
    },
    Log {
        message: String,
    },
    Notify {
        title: String,
        subtitle: String,
        body: String,
    },
    Http {
        method: String,
        options: HttpOptions,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct HttpOptions {
    url: String,
    headers: Option<Fields>,
    #[serde(skip)]
    body: Option<BodyValue>,
    timeout: Option<f64>,
    #[serde(default)]
    binary_mode: bool,
    #[serde(default)]
    full_header_mode: bool,
    policy: Option<String>,
    policy_descriptor: Option<String>,
}

#[derive(Debug)]
pub(super) enum Reply {
    Json(String),
    Text(String),
    Binary(Vec<u8>),
}

impl Reply {
    pub fn body(bytes: Bytes, binary: bool) -> Result<Self> {
        if binary {
            Ok(Self::Binary(bytes.into()))
        } else {
            Ok(Self::Text(String::from_utf8(bytes.into())?))
        }
    }
}

pub(super) enum OutputBody {
    Message(BodyValue),
    LocalResponse(BodyValue),
}

#[derive(Debug)]
pub(super) struct InvalidOutput;
impl std::fmt::Display for InvalidOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid script result")
    }
}

pub(super) struct Session {
    pub deadline: Instant,
    pub storage: Arc<dyn Storage>,
    pub calls: usize,
    pub requests: usize,
    pub pending: Option<Reply>,
    pub output: Option<OutputBody>,
}

impl Session {
    pub fn remaining(&self) -> Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .context("script deadline exceeded")
    }

    pub fn finish(&mut self, json: &str) -> Result<super::Output> {
        let mut result: super::Output =
            super::decode_message(json, self.deadline).context(InvalidOutput)?;
        match (self.output.take(), result.response.as_mut()) {
            (None, _) => {}
            (Some(OutputBody::Message(body)), None) => result.changes.body = Some(body),
            (Some(OutputBody::LocalResponse(body)), Some(local)) => local.body = Some(body),
            _ => bail!("script body destination changed"),
        }
        Ok(result)
    }

    pub fn call(&mut self, input: &str, bytes: Option<Vec<u8>>) -> Result<Reply> {
        self.remaining()?;
        // Private bootstrap operations transfer one snapshot at a time.
        // They do not consume the guest's host API call quota.
        if input == "body" && bytes.is_none() {
            if let Some(reply) = self.pending.take() {
                return Ok(reply);
            }
        }
        let body = bytes.map(|data| BodyValue(Bytes::from(data)));
        if self.output.is_none() && matches!(input, "done" | "done-response") {
            let body = body.context("missing script body")?;
            self.output = Some(if input == "done" {
                OutputBody::Message(body)
            } else {
                OutputBody::LocalResponse(body)
            });
            return Ok(Reply::Json("true".into()));
        }
        self.calls += 1;
        ensure!(self.calls <= 256, "script host call limit");
        let result = match super::decode_message(input, self.deadline)? {
            Call::Read { key } => json!(self.storage.read(key.as_deref())),
            Call::Write { key, data } => {
                json!(self.storage.write(key.as_deref(), data.as_deref()))
            }
            Call::Log { message } => {
                tracing::debug!(target: "meow_http::script", message = ?message, "console.log");
                Value::Null
            }
            Call::Notify {
                title,
                subtitle,
                body,
            } => {
                ensure!(
                    title.len() + subtitle.len() + body.len() <= 8192,
                    "notification too large"
                );
                let _ = NOTIFICATIONS.send(Notification {
                    title,
                    subtitle,
                    body,
                });
                Value::Null
            }
            Call::Http {
                method,
                mut options,
            } => {
                options.body = body;
                self.pending = None;
                self.requests += 1;
                ensure!(
                    self.requests <= super::MAX_HTTP_REQUESTS,
                    "script HTTP request limit"
                );
                let timeout = Duration::try_from_secs_f64(options.timeout.unwrap_or(5.0))?;
                let deadline = Instant::now()
                    .checked_add(timeout)
                    .unwrap_or(self.deadline)
                    .min(self.deadline);
                // The script worker is a blocking task. The socket and TLS futures
                // use the daemon's runtime and its resolver and protector hooks.
                let (metadata, data) = tokio::runtime::Handle::current().block_on(async {
                    tokio::time::timeout_at(deadline.into(), fetch(&method, options, deadline))
                        .await?
                })?;
                self.pending = Some(data);
                metadata
            }
        };
        Ok(Reply::Json(serde_json::to_string(&result)?))
    }
}

async fn fetch(method: &str, options: HttpOptions, deadline: Instant) -> Result<(Value, Reply)> {
    ensure!(
        matches!(method, "GET" | "POST"),
        "invalid script HTTP method"
    );
    ensure!(
        options.policy.as_deref().is_none_or(|s| s == "DIRECT")
            && options.policy_descriptor.is_none(),
        "unsupported script HTTP policy"
    );
    let url = Url::parse(&options.url)?;
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && url[url::Position::BeforeUsername..url::Position::BeforeHost].is_empty(),
        "invalid script URL"
    );
    let host = url
        .host_str()
        .context("missing script HTTP host")?
        .trim_start_matches('[')
        .trim_end_matches(']');
    let port = url.port_or_known_default().context("missing port")?;
    let mut request = http::Request::builder()
        .method(method)
        .uri(&url[url::Position::BeforePath..url::Position::AfterQuery])
        .header(
            header::HOST,
            &url[url::Position::BeforeHost..url::Position::AfterPort],
        )
        .body(Full::new(
            options
                .body
                .map(BodyValue::bytes)
                .transpose()?
                .unwrap_or_default(),
        ))?;
    if let Some(fields) = options.headers {
        fields.replace(request.headers_mut())?;
    }
    request.headers_mut().insert(
        header::ACCEPT_ENCODING,
        header::HeaderValue::from_static("identity"),
    );
    // Body conversion runs synchronously before the first await.
    ensure!(Instant::now() < deadline, "script HTTP deadline exceeded");
    let socket = meow_common::connect_tcp_host(host, port).await?;
    let mut stream: Box<dyn Stream> = Box::new(socket);
    if url.scheme() == "https" {
        let mut tls = TlsConfig::new(host);
        tls.alpn.push("http/1.1".to_owned());
        stream = TlsLayer::with_system_roots(&tls)?.connect(stream).await?;
    }
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
    let exchange = async {
        ensure!(Instant::now() < deadline, "script HTTP deadline exceeded");
        let response = sender.send_request(request).await?;
        let (parts, body) = response.into_parts();
        let bytes: Bytes = Limited::new(body, MAX_BODY)
            .collect()
            .await
            .map_err(|_| anyhow::anyhow!("script HTTP body error"))?
            .to_bytes();
        let metadata = json!({
            "status": parts.status.as_u16(),
            "headers": headers(&parts.headers, options.full_header_mode),
        });
        Ok((metadata, Reply::body(bytes, options.binary_mode)?))
    };
    tokio::pin!(exchange);
    tokio::select! {
        result = &mut exchange => result,
        result = connection => {
            if result.is_err() {
                bail!("script HTTP connection error");
            }
            exchange.await
        }
    }
}
