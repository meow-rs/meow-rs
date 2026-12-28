use super::client::HttpOptions;
use super::events::Events;
use super::{BodyValue, Storage};
use anyhow::{bail, ensure, Context, Result};
use bytes::Bytes;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;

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
    Timer {
        id: u32,
        delay: u64,
    },
    Clear {
        id: u32,
    },
    Http {
        id: Option<u32>,
        method: String,
        options: HttpOptions,
    },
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

#[derive(Debug)]
pub(super) struct DeadlineExceeded;
impl std::fmt::Display for DeadlineExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("script deadline exceeded")
    }
}

pub(super) struct Session {
    /// Fixed when the hook enters the queue. Bounds HTTP calls and event waits.
    pub deadline: Instant,
    /// Paused while the VM yields its slot, always capped by the wall deadline.
    pub execution_deadline: Instant,
    pub events: Events,
    pub storage: Arc<dyn Storage>,
    pub calls: usize,
    pub requests: usize,
    pub pending: Option<Reply>,
    pub output: Option<OutputBody>,
}

impl Session {
    pub fn remaining(&self) -> Result<Duration> {
        ensure!(
            self.events.cancelled.has_changed().is_ok(),
            "script cancelled"
        );
        self.execution_deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .context(DeadlineExceeded)
    }

    pub fn finish(&mut self, json: &str) -> Result<super::Output> {
        let mut result: super::Output =
            super::decode_message(json, self.execution_deadline).context(InvalidOutput)?;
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
        if input == "event" {
            let value = self.events.take().context("missing script event")?;
            return Ok(Reply::Json(serde_json::to_string(&value)?));
        }
        if input == "complete" {
            self.events.complete();
            return Ok(Reply::Json("true".into()));
        }
        let size = input.len() + bytes.as_ref().map_or(0, Vec::len);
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
        let message = super::decode_message(input, self.execution_deadline)?;
        self.remaining()?;
        let result = match message {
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
            Call::Timer { id, delay } => {
                self.events.timer(id, delay)?;
                Value::Bool(true)
            }
            Call::Clear { id } => {
                self.events.clear(id);
                Value::Bool(true)
            }
            Call::Http {
                id,
                method,
                mut options,
            } => {
                options.body = body;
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
                self.events.submit(id, method, options, deadline, size)?;
                Value::Bool(true)
            }
        };
        Ok(Reply::Json(serde_json::to_string(&result)?))
    }
}
