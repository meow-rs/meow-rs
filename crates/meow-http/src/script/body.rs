use super::{HttpBody, MAX_BODY};
use anyhow::{ensure, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::{Bytes, BytesMut};
use flate2::read::{MultiGzDecoder, ZlibDecoder};
use futures_util::{stream, StreamExt};
use http::{header, HeaderMap, HeaderValue};
use http_body_util::{BodyExt, BodyStream, Full, StreamBody};
use hyper::body::{Body, Frame};
use serde::Deserialize;
use std::io::Read;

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
    binary: bool,
    response: bool,
) -> Result<Option<String>> {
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
    let mut bytes = BytesMut::new();
    while let Some(frame) = body.frame().await {
        let frame = frame?;
        if let Some(data) = frame.data_ref() {
            if bytes.len() + data.len() <= limit {
                bytes.extend_from_slice(data);
                continue;
            }
        }
        let overflow = frame.is_data();
        let rest = std::mem::replace(body, full(Bytes::new()));
        let prefix = stream::iter([Ok(Frame::data(bytes.freeze())), Ok(frame)]);
        *body = StreamBody::new(prefix.chain(BodyStream::new(rest))).boxed_unsync();
        return if overflow { oversized() } else { Ok(None) };
    }
    let bytes = bytes.freeze();
    *body = full(bytes.clone());
    if identity || bytes.is_empty() {
        return Ok(body_text(&bytes, binary).ok());
    }
    let Ok(decoded) = tokio::task::spawn_blocking(move || {
        let mut decoded = Vec::new();
        let reader: Box<dyn Read + '_> = if gzip {
            Box::new(MultiGzDecoder::new(bytes.as_ref()))
        } else {
            Box::new(ZlibDecoder::new(bytes.as_ref()))
        };
        reader.take(limit as u64 + 1).read_to_end(&mut decoded)?;
        Ok::<_, std::io::Error>(decoded)
    })
    .await?
    else {
        // A stale Content-Encoding or malformed compressed body must still
        // reach the client with the original bytes and framing intact.
        return Ok(None);
    };
    if decoded.len() > limit {
        return oversized();
    }
    Ok(body_text(&decoded, binary).ok())
}
