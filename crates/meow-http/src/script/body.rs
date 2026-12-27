use super::{HttpBody, MAX_BODY};
use anyhow::{ensure, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::Bytes;
use flate2::read::{MultiGzDecoder, ZlibDecoder};
use futures_util::{stream, StreamExt};
use http::{header, HeaderMap, HeaderValue};
use http_body_util::{BodyExt, BodyStream, Full, StreamBody};
use hyper::body::{Body, Frame};
use serde::Deserialize;
use std::io::Read;
use tokio::sync::{Semaphore, SemaphorePermit};

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum BodyValue {
    Text(String),
    Binary { base64: String },
}

impl BodyValue {
    pub fn bytes(self) -> Result<Bytes> {
        let bytes = match self {
            Self::Text(text) => Bytes::from(text),
            Self::Binary { base64 } => Bytes::from(STANDARD.decode(base64)?),
        };
        ensure!(bytes.len() <= MAX_BODY, "script output too large");
        Ok(bytes)
    }
}

pub(super) fn body_text(bytes: &[u8], binary: bool) -> Result<String> {
    if binary {
        Ok(STANDARD.encode(bytes))
    } else {
        Ok(std::str::from_utf8(bytes)?.to_owned())
    }
}

pub(super) fn full(bytes: Bytes) -> HttpBody {
    Full::new(bytes)
        .map_err(|never| match never {})
        .boxed_unsync()
}

pub(super) fn replace(headers: &mut HeaderMap, body: &mut HttpBody, bytes: Bytes) {
    headers.remove("content-md5");
    for name in [
        header::TRANSFER_ENCODING,
        header::CONTENT_ENCODING,
        header::ETAG,
    ] {
        headers.remove(name);
    }
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(bytes.len()));
    *body = full(bytes);
}

// Keep a replayable prefix while polling an unknown-length response. Crossing
// max-size must not truncate the response or collect the remaining stream.
pub(super) async fn read(
    body: &mut HttpBody,
    fields: &HeaderMap,
    limit: usize,
    response: bool,
) -> Result<Option<Bytes>> {
    static BUDGET: Semaphore = Semaphore::const_new(if cfg!(target_os = "ios") {
        16 * 1024 * 1024
    } else {
        128 * 1024 * 1024
    });
    read_with_budget(body, fields, limit, response, &BUDGET).await
}

async fn read_with_budget(
    body: &mut HttpBody,
    fields: &HeaderMap,
    limit: usize,
    response: bool,
    budget: &'static Semaphore,
) -> Result<Option<Bytes>> {
    let oversized = || {
        ensure!(response, "script request body exceeds max-size");
        Ok(None)
    };
    if body.size_hint().lower() > limit as u64 {
        return oversized();
    }
    // Multiple field lines are a single coding list. Only decode a single
    // supported coding, otherwise leave the entire wire body untouched.
    let mut encodings = fields.get_all(header::CONTENT_ENCODING).iter();
    let encoding = encodings
        .next()
        .map_or("identity", |v| v.to_str().unwrap_or("").trim());
    let gzip = encoding.eq_ignore_ascii_case("gzip");
    let identity = encoding.eq_ignore_ascii_case("identity");
    if encodings.next().is_some() || !(identity || gzip || encoding.eq_ignore_ascii_case("deflate"))
    {
        return Ok(None);
    }
    let mut bytes = Buffer::new(budget);
    while let Some(frame) = body.frame().await {
        let frame = frame?;
        if let Some(data) = frame.data_ref() {
            if data.len() <= limit - bytes.data.len() && bytes.extend(data, limit) {
                continue;
            }
            if !response {
                anyhow::bail!("script request body exceeds size or memory limit");
            }
        }
        let rest = std::mem::replace(body, full(Bytes::new()));
        let prefix = stream::iter([Ok(Frame::data(bytes.freeze())), Ok(frame)]);
        *body = StreamBody::new(prefix.chain(BodyStream::new(rest))).boxed_unsync();
        return Ok(None);
    }
    let bytes = bytes.freeze();
    *body = full(bytes.clone());
    if identity || bytes.is_empty() {
        return Ok(Some(bytes));
    }
    tokio::task::spawn_blocking(move || {
        let mut reader: Box<dyn Read + '_> = if gzip {
            Box::new(MultiGzDecoder::new(bytes.as_ref()))
        } else {
            Box::new(ZlibDecoder::new(bytes.as_ref()))
        };
        let mut decoded = Buffer::new(budget);
        let mut scratch = [0; 16 * 1024];
        loop {
            // Never retain more decoded data than we can charge. Reading
            // one extra byte distinguishes EOF at the exact per-hook limit.
            let remaining = limit - decoded.data.len();
            let size = scratch.len().min(remaining + 1);
            let Ok(count) = reader.read(&mut scratch[..size]) else {
                // Malformed compression still has a complete wire replay.
                return Ok(None);
            };
            if count == 0 {
                return Ok(Some(decoded.freeze()));
            }
            if count > remaining || !decoded.extend(&scratch[..count], limit) {
                ensure!(
                    response,
                    "decoded script request exceeds size or memory limit"
                );
                return Ok(None);
            }
        }
    })
    .await?
}

// Charge capacity before growing. Waiting here could deadlock readers
// holding partial bodies. Bytes clones (including a detached blocking
// worker and the replay stream) share the charge until the final drop.
struct Buffer {
    data: Vec<u8>,
    budget: &'static Semaphore,
    charge: SemaphorePermit<'static>,
}

impl Buffer {
    fn new(budget: &'static Semaphore) -> Self {
        Self {
            data: Vec::new(),
            budget,
            charge: budget.try_acquire_many(0).expect("open body budget"),
        }
    }

    fn extend(&mut self, bytes: &[u8], limit: usize) -> bool {
        let required = self.data.len() + bytes.len();
        let capacity = self.data.capacity();
        if required > capacity {
            // Even under pressure, grow geometrically. Reserving just the
            // next byte of a chunked stream could repeatedly copy the prefix.
            let preferred = required.max((capacity * 2).min(limit));
            let minimum = required.max((capacity + capacity / 8).min(limit));
            let reserve = |size: usize| self.budget.try_acquire_many((size - capacity) as u32);
            let Ok(extra) = reserve(preferred).or_else(|_| reserve(minimum)) else {
                return false;
            };
            let target = capacity + extra.num_permits();
            if self
                .data
                .try_reserve_exact(target - self.data.len())
                .is_err()
            {
                return false;
            }
            self.charge.merge(extra);
        }
        self.data.extend_from_slice(bytes);
        true
    }

    fn freeze(self) -> Bytes {
        Bytes::from_owner(self)
    }
}

impl AsRef<[u8]> for Buffer {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

#[cfg(test)]
#[path = "budget_tests.rs"]
mod budget_tests;
