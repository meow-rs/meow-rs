//! Observe only frames Hyper would poll anyway. In particular, do not drain
//! the upload on a local script reply or buffer the rest of a large download.
use super::HttpBody;
use http::{HeaderMap, Request, Response};
use http_body_util::BodyExt;
use hyper::body::{Body, Bytes, Frame, SizeHint};
use meow_common::capture::{Capture, Exchange, Stage};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

pub(super) fn begin(
    host: &str,
    url: &str,
    request: &mut Request<HttpBody>,
) -> Option<Arc<Exchange>> {
    let exchange = Capture::current()?.begin(host, request.method().as_str(), url)?;
    observe_request(&exchange, Stage::Request, url, request);
    Some(exchange)
}

pub(super) fn observe_request(
    exchange: &Arc<Exchange>,
    stage: Stage,
    url: &str,
    request: &mut Request<HttpBody>,
) {
    exchange.head(stage, Some(url), None, headers(request.headers()));
    observe(exchange, stage, request.body_mut());
}

pub(super) fn observe_response(
    exchange: &Arc<Exchange>,
    stage: Stage,
    response: &mut Response<HttpBody>,
) {
    exchange.head(
        stage,
        None,
        Some(response.status().as_u16()),
        headers(response.headers()),
    );
    observe(exchange, stage, response.body_mut());
}

fn headers(fields: &HeaderMap) -> impl Iterator<Item = (&str, &[u8])> {
    fields.iter().map(|(k, v)| (k.as_str(), v.as_bytes()))
}

fn observe(exchange: &Arc<Exchange>, stage: Stage, body: &mut HttpBody) {
    if body.is_end_stream() {
        exchange.finish(stage);
    } else {
        let inner = std::mem::take(body);
        *body = Observed {
            exchange: Arc::clone(exchange),
            stage,
            inner,
        }
        .boxed_unsync();
    }
}

struct Observed {
    inner: HttpBody,
    exchange: Arc<Exchange>,
    stage: Stage,
}

impl Body for Observed {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let result = std::task::ready!(Pin::new(&mut self.inner).poll_frame(cx));
        match &result {
            Some(Ok(frame)) => {
                if let Some(bytes) = frame.data_ref() {
                    self.exchange.data(self.stage, bytes);
                }
                if self.inner.is_end_stream() {
                    self.exchange.finish(self.stage);
                }
            }
            None => self.exchange.finish(self.stage),
            Some(Err(_)) => {}
        }
        Poll::Ready(result)
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
}
