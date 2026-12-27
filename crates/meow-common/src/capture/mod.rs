//! Per-tunnel, opt-in HTTP recording. The live session owns all payloads.
//! Stream observers only carry a generation and an index. Clearing or stopping
//! a session immediately detaches even a stalled upload or long-lived response.
mod archive;
#[cfg(test)]
mod tests;

pub use archive::Archive;
use base64::{engine::general_purpose::STANDARD, Engine};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use uuid::Uuid;

const MIB: usize = 1024 * 1024;
const MAX_BYTES: usize = if cfg!(target_os = "ios") {
    4 * MIB
} else {
    32 * MIB
};

#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Options {
    pub host: String,
    pub keyword: String,
    pub seconds: u64,
    pub limit: usize,
    pub max_bytes: usize,
    pub body_bytes: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            host: String::new(),
            keyword: String::new(),
            seconds: 180,
            limit: 100,
            max_bytes: MAX_BYTES.min(8 * MIB),
            body_bytes: 64 * 1024,
        }
    }
}

impl Options {
    fn validate(&self) -> Result<(), &'static str> {
        if !(1..=3600).contains(&self.seconds) || !(1..=500).contains(&self.limit) {
            return Err("seconds must be 1..3600 and limit 1..500");
        }
        if self.body_bytes > MIB || !(1024..=MAX_BYTES).contains(&self.max_bytes) {
            return Err("invalid body_bytes or max_bytes budget");
        }
        if self.host.len() > 253
            || self.keyword.len() > 512
            || self
                .host
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
            || self.keyword.chars().any(char::is_control)
        {
            return Err("invalid capture filter");
        }
        Ok(())
    }

    fn matches(&self, host: &str, url: &str) -> bool {
        (self.host.is_empty()
            || host
                .trim_end_matches('.')
                .eq_ignore_ascii_case(self.host.trim_end_matches('.')))
            && url.contains(&self.keyword)
    }
}

#[derive(Clone, Serialize)]
pub struct Overview {
    pub id: Uuid,
    pub started_ms: u64,
    pub options: Options,
    pub stopped: Option<&'static str>,
    pub bytes: usize,
    pub entries: Vec<Summary>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Summary {
    pub index: usize,
    pub time_ms: u64,
    pub method: Arc<str>,
    pub url: Arc<str>,
    pub status: Option<u16>,
    pub elapsed_ms: u64,
    pub complete: bool,
    pub request_id: Option<String>,
}

#[derive(Clone, Default, Serialize)]
pub struct Message {
    pub headers: Vec<(String, String)>,
    #[serde(rename = "body_base64", serialize_with = "serialize_body")]
    pub body: Vec<u8>,
    pub bytes: u64,
    pub truncated: bool,
    pub complete: bool,
}

fn serialize_body<S: serde::Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&STANDARD.encode(bytes))
}

#[derive(Clone, Serialize)]
pub struct Record {
    #[serde(flatten)]
    pub summary: Summary,
    pub request: Message,
    pub upstream_request: Option<Message>,
    pub upstream_url: Option<String>,
    pub origin_response: Option<Message>,
    pub origin_status: Option<u16>,
    pub response: Option<Message>,
}

struct Session {
    id: Uuid,
    start: Instant,
    started_ms: u64,
    options: Options,
    stopped: Option<&'static str>,
    bytes: usize,
    records: Vec<Record>,
    in_flight: usize,
}

impl Session {
    fn running(&mut self) -> bool {
        if self.stopped.is_none()
            && self.start.elapsed() >= Duration::from_secs(self.options.seconds)
        {
            self.stopped = Some("time");
        }
        self.stopped.is_none()
    }

    fn settle(&mut self) {
        self.in_flight -= 1;
        if self.in_flight == 0 && self.records.len() == self.options.limit {
            self.stopped = Some("count");
        }
    }

    fn overview(&self) -> Overview {
        Overview {
            id: self.id,
            started_ms: self.started_ms,
            options: self.options.clone(),
            stopped: self.stopped,
            bytes: self.bytes,
            entries: self.records.iter().map(|r| r.summary.clone()).collect(),
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Default, Clone)]
pub struct Capture(Arc<Mutex<Option<Session>>>);

tokio::task_local! {
    static CURRENT: Capture;
}

impl Capture {
    /// HTTPS drivers share a connection task. Look up the active recording
    /// afresh for each request on a keep-alive connection.
    pub async fn scope<F: Future>(&self, future: F) -> F::Output {
        CURRENT.scope(self.clone(), future).await
    }

    pub fn current() -> Option<Self> {
        CURRENT.try_with(Clone::clone).ok()
    }

    pub fn start(&self, options: Options) -> Result<Overview, &'static str> {
        options.validate()?;
        let mut current = self.0.lock();
        if current.as_mut().is_some_and(Session::running) {
            return Err("capture already running");
        }
        let session = Session {
            id: Uuid::new_v4(),
            start: Instant::now(),
            started_ms: now_ms(),
            options,
            stopped: None,
            bytes: 0,
            records: Vec::new(),
            in_flight: 0,
        };
        let overview = session.overview();
        let old = current.replace(session);
        drop(current);
        drop(old);
        Ok(overview)
    }

    pub fn overview(&self) -> Option<Overview> {
        let mut current = self.0.lock();
        let session = current.as_mut()?;
        session.running();
        Some(session.overview())
    }

    pub fn stop(&self, id: Uuid) -> Option<Overview> {
        let mut current = self.0.lock();
        let session = current.as_mut().filter(|s| s.id == id)?;
        if session.running() {
            session.stopped = Some("manual");
        }
        Some(session.overview())
    }

    pub fn clear(&self, id: Uuid) -> bool {
        let mut current = self.0.lock();
        let removed = current.take_if(|s| s.id == id);
        drop(current);
        removed.is_some()
    }

    pub fn record(&self, id: Uuid, index: usize) -> Option<Record> {
        let current = self.0.lock();
        let session = current.as_ref().filter(|s| s.id == id)?;
        session.records.get(index).cloned()
    }

    pub fn active(&self) -> bool {
        self.0.lock().as_mut().is_some_and(Session::running)
    }

    pub fn begin(&self, host: &str, method: &str, url: &str) -> Option<Arc<Exchange>> {
        let mut current = self.0.lock();
        let session = current.as_mut()?;
        let index = session.records.len();
        if !session.running()
            || index >= session.options.limit
            || !session.options.matches(host, url)
        {
            return None;
        }
        let cost = method.len() + url.len();
        if cost > session.options.max_bytes - session.bytes {
            session.stopped = Some("bytes");
            return None;
        }
        session.bytes += cost;
        session.in_flight += 1;
        session.records.push(Record {
            summary: Summary {
                index,
                time_ms: now_ms(),
                method: method.into(),
                url: url.into(),
                status: None,
                elapsed_ms: 0,
                complete: false,
                request_id: None,
            },
            request: Message::default(),
            upstream_request: None,
            upstream_url: None,
            origin_response: None,
            origin_status: None,
            response: None,
        });
        Some(Arc::new(Exchange {
            capture: self.clone(),
            id: session.id,
            index,
            start: Instant::now(),
        }))
    }
}

#[derive(Clone, Copy)]
pub enum Stage {
    Request,
    UpstreamRequest,
    OriginResponse,
    Response,
}

impl Record {
    fn message(&mut self, stage: Stage) -> &mut Message {
        match stage {
            Stage::Request => &mut self.request,
            Stage::UpstreamRequest => self.upstream_request.get_or_insert_default(),
            Stage::OriginResponse => self.origin_response.get_or_insert_default(),
            Stage::Response => self.response.get_or_insert_default(),
        }
    }
}

pub struct Exchange {
    capture: Capture,
    id: Uuid,
    index: usize,
    start: Instant,
}

// A cancelled transfer may never reach the last body frame. Count it once
// the last observer drops, keeping the entry explicitly incomplete.
impl Drop for Exchange {
    fn drop(&mut self) {
        let mut current = self.capture.0.lock();
        let Some(session) = current.as_mut().filter(|s| s.id == self.id) else {
            return;
        };
        let record = &mut session.records[self.index];
        if !record.summary.complete && session.running() {
            session.records[self.index].summary.elapsed_ms =
                self.start.elapsed().as_millis() as u64;
            session.settle();
        }
    }
}

impl Exchange {
    fn update(&self, apply: impl FnOnce(&mut Record, &mut usize, usize)) {
        let mut current = self.capture.0.lock();
        let Some(session) = current.as_mut().filter(|s| s.id == self.id) else {
            return;
        };
        if !session.running() {
            return;
        }
        let mut remaining = session.options.max_bytes - session.bytes;
        let record = &mut session.records[self.index];
        let complete = record.summary.complete;
        apply(record, &mut remaining, session.options.body_bytes);
        if !complete && record.summary.complete {
            session.settle();
        }
        session.bytes = session.options.max_bytes - remaining;
        if remaining == 0 {
            session.stopped = Some("bytes");
        }
    }

    pub fn request_id(&self, id: &str) {
        self.update(|record, remaining, _| {
            if !id.is_empty() && id.len() <= *remaining {
                record.summary.request_id = Some(id.to_owned());
                *remaining -= id.len();
            }
        });
    }

    pub fn head<'a>(
        &self,
        stage: Stage,
        url: Option<&str>,
        status: Option<u16>,
        fields: impl IntoIterator<Item = (&'a str, &'a [u8])>,
    ) {
        self.update(|record, remaining, _| {
            match stage {
                Stage::Response => record.summary.status = status,
                Stage::OriginResponse => record.origin_status = status,
                Stage::UpstreamRequest => {
                    if let Some(url) = url {
                        if url.len() > *remaining {
                            *remaining = 0;
                            return;
                        }
                        *remaining -= url.len();
                        record.upstream_url = Some(url.into());
                    }
                }
                Stage::Request => {}
            }
            let message = record.message(stage);
            for (name, value) in fields {
                let name = name.trim_ascii();
                let sensitive = [
                    "authorization",
                    "proxy-authorization",
                    "cookie",
                    "set-cookie",
                    "x-api-key",
                ]
                .iter()
                .any(|key| name.eq_ignore_ascii_case(key));
                let value = if sensitive {
                    "[redacted]".into()
                } else {
                    String::from_utf8_lossy(value)
                };
                let cost = name.len() + value.len() + std::mem::size_of::<(String, String)>();
                if cost > *remaining {
                    message.truncated = true;
                    *remaining = 0;
                    break;
                }
                message.headers.push((name.into(), value.into_owned()));
                *remaining -= cost;
            }
        });
    }

    pub fn data(&self, stage: Stage, bytes: &[u8]) {
        self.update(|record, remaining, limit| {
            let message = record.message(stage);
            let count = bytes.len().min(*remaining).min(limit - message.body.len());
            message.bytes = message.bytes.saturating_add(bytes.len() as u64);
            message.body.extend_from_slice(&bytes[..count]);
            message.truncated |= count != bytes.len();
            *remaining -= count;
        });
    }

    pub fn finish(&self, stage: Stage) {
        self.update(|record, _, _| {
            record.message(stage).complete = true;
            if matches!(stage, Stage::Response) {
                record.summary.elapsed_ms = self.start.elapsed().as_millis() as u64;
                record.summary.complete = true;
            }
        });
    }
}
