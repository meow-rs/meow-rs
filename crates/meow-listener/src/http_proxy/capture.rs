//! Observe the one exchange accepted by the plain HTTP proxy. The relay
//! handles raw transfer framing, so remove chunk delimiters from previews
//! and stop at the message boundary (including HEAD and upgrades).
use super::{trim_ows, ChunkState, CrlfLines, RequestBodyKind, RequestHead};
use meow_common::capture::{Capture, Exchange, Stage};
use std::sync::Arc;

pub(super) struct Plain {
    exchange: Arc<Exchange>,
    upload: Framing,
    download: Framing,
    head: bool,
}

enum Framing {
    Length(u64),
    Chunked(ChunkState),
    Close,
    Done,
}

impl Plain {
    pub(super) fn begin(
        capture: &Capture,
        host: &str,
        port: u16,
        path: &str,
        request: &RequestHead<'_>,
    ) -> Option<Self> {
        let url = if port == 80 {
            format!("http://{host}{path}")
        } else {
            format!("http://{host}:{port}{path}")
        };
        let exchange = capture.begin(host, request.method, &url)?;
        exchange.head(
            Stage::Request,
            None,
            None,
            request
                .headers
                .iter()
                .filter_map(|h| Some((std::str::from_utf8(h.name).ok()?, h.value))),
        );
        let upload = match request.body_kind {
            RequestBodyKind::Chunked => Framing::Chunked(ChunkState::size_line()),
            RequestBodyKind::ContentLength(size) if size > 0 => Framing::Length(size),
            _ => {
                exchange.finish(Stage::Request);
                Framing::Done
            }
        };
        Some(Self {
            exchange,
            upload,
            download: Framing::Done,
            head: request.method == "HEAD",
        })
    }

    pub(super) fn response_head(&mut self, status: u16, bytes: &[u8]) {
        let mut length = None;
        let mut transfer = None;
        let fields = CrlfLines {
            remaining: Some(bytes),
        }
        .skip(1)
        .filter_map(|line| {
            let pos = line.iter().position(|&b| b == b':')?;
            let name = std::str::from_utf8(&line[..pos]).ok()?;
            let value = trim_ows(&line[pos + 1..]);
            if name.eq_ignore_ascii_case("transfer-encoding") {
                transfer = Some(
                    trim_ows(value.rsplit(|&b| b == b',').next()?).eq_ignore_ascii_case(b"chunked"),
                );
            } else if name.eq_ignore_ascii_case("content-length") {
                length = std::str::from_utf8(value)
                    .ok()
                    .and_then(|v| v.parse::<u64>().ok());
            }
            Some((name, value))
        });
        self.exchange
            .head(Stage::Response, None, Some(status), fields);
        self.download = if self.head
            || matches!(status, 101 | 204 | 304)
            || (transfer.is_none() && length == Some(0))
        {
            self.exchange.finish(Stage::Response);
            Framing::Done
        } else {
            match (transfer, length) {
                (Some(true), _) => Framing::Chunked(ChunkState::size_line()),
                (None, Some(n)) => Framing::Length(n),
                _ => Framing::Close,
            }
        };
    }

    pub(super) fn upload(&mut self, bytes: &[u8]) {
        self.upload.observe(&self.exchange, Stage::Request, bytes);
    }

    pub(super) fn download(&mut self, bytes: &[u8]) {
        self.download
            .observe(&self.exchange, Stage::Response, bytes);
    }

    pub(super) fn eof(&mut self) {
        if matches!(self.download, Framing::Close) {
            self.exchange.finish(Stage::Response);
            self.download = Framing::Done;
        }
    }
}

impl Framing {
    fn observe(&mut self, exchange: &Exchange, stage: Stage, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            match self {
                Self::Done => return,
                Self::Close => return exchange.data(stage, bytes),
                Self::Length(remaining) => {
                    let n = (*remaining).min(bytes.len() as u64) as usize;
                    exchange.data(stage, &bytes[..n]);
                    *remaining -= n as u64;
                    if *remaining > 0 {
                        return;
                    }
                }
                Self::Chunked(state) => {
                    if let ChunkState::Data(remaining) = state {
                        let n = (*remaining).min(bytes.len() as u64) as usize;
                        exchange.data(stage, &bytes[..n]);
                        bytes = &bytes[n..];
                        *remaining -= n as u64;
                        if *remaining == 0 {
                            *state = ChunkState::DataCr;
                        }
                        continue;
                    }
                    let byte = bytes[0];
                    bytes = &bytes[1..];
                    match state.consume(byte) {
                        Ok(false) => continue,
                        Ok(true) => {}
                        Err(_) => {
                            *self = Self::Done;
                            return;
                        }
                    }
                }
            }
            exchange.finish(stage);
            *self = Self::Done;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_proxy::parse_request_head;
    use meow_common::capture::Options;

    #[test]
    fn plain_boundaries_ignore_pipeline_trailers_and_upgraded_frames() {
        for (method, status, headers, body, expected) in [
            ("GET", 200, "Content-Length: 3", "abcsecond", "abc"),
            (
                "GET",
                200,
                "Transfer-Encoding: chunked",
                "3;ext=t\r\nabc\r\n0\r\nX-End: end\r\n\r\nsecond",
                "abc",
            ),
            ("GET", 200, "Connection: close", "abc", "abc"),
            ("HEAD", 200, "Content-Length: 42", "ignored", ""),
            ("GET", 101, "Connection: Upgrade", "frames", ""),
            ("GET", 204, "Connection: close", "ignored", ""),
            ("GET", 304, "Content-Length: 42", "ignored", ""),
        ] {
            let capture = Capture::default();
            let id = capture.start(Options::default()).unwrap().id;
            let raw = format!("{method} / HTTP/1.1\r\nHost: local\r\nContent-Length: 3\r\n\r\n");
            let head = parse_request_head(raw.as_bytes()).unwrap();
            let mut plain = Plain::begin(&capture, "local", 80, "/", &head).unwrap();
            plain.upload(b"abcGET / HTTP/1.1\r\n\r\n");
            plain.response_head(
                status,
                format!("HTTP/1.1 {status} Test\r\n{headers}\r\n\r\n").as_bytes(),
            );
            for byte in body.as_bytes().chunks(1) {
                plain.download(byte);
            }
            plain.eof();
            let record = capture.record(id, 0).unwrap();
            assert_eq!(record.request.body, b"abc");
            assert_eq!(record.response.unwrap().body, expected.as_bytes());
            assert!(record.summary.complete);
        }
    }
}
