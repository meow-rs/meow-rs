//! Client-side wire accounting for terminated HTTPS, including bytes already
//! read by CONNECT or a sniffer. Normal TCP stays on the splice-capable relay.
use super::{InboundStream, Metadata, ProxyConn, Statistics, TunnelInner};
use crate::statistics::ConnCounters;
use meow_common::atomic::Int;
use meow_common::conn::{ClientStream, HttpsHandler};
use parking_lot::Mutex;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

pub(super) async fn run<C: ClientStream>(
    handler: &dyn HttpsHandler,
    mut conn: InboundStream<'_, C>,
    prefix: &[u8],
    remote: Box<dyn ProxyConn>,
    metadata: &Metadata,
    inner: &TunnelInner,
    counters: &ConnCounters,
) -> io::Result<()> {
    let stream: &mut dyn ClientStream = match &mut conn {
        InboundStream::Borrowed(client) => *client,
        InboundStream::OwnedTcp(client) => client,
        InboundStream::OwnedConn(client) => client,
    };
    let last_io = Mutex::new(Instant::now());
    let mut client = TrackedClient {
        stream,
        prefix,
        counters,
        stats: &inner.stats,
        last_io: &last_io,
    };
    let serve = handler.serve(metadata.rule_host(), metadata.dst_port, &mut client, remote);
    let Some(timeout) = inner.tcp_idle_timeout() else {
        return serve.await;
    };
    let idle = async {
        loop {
            let deadline = *last_io.lock() + timeout;
            tokio::time::sleep_until(deadline).await;
            if last_io.lock().elapsed() >= timeout {
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
    };
    tokio::select! {
        result = serve => result,
        result = idle => result,
    }
}

struct TrackedClient<'a> {
    stream: &'a mut dyn ClientStream,
    prefix: &'a [u8],
    counters: &'a ConnCounters,
    stats: &'a Statistics,
    last_io: &'a Mutex<Instant>,
}

impl AsyncRead for TrackedClient<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        if this.prefix.is_empty() {
            std::task::ready!(Pin::new(&mut *this.stream).poll_read(cx, buf))?;
        } else {
            let (part, rest) = this.prefix.split_at(buf.remaining().min(this.prefix.len()));
            buf.put_slice(part);
            this.prefix = rest;
        }
        let read = buf.filled().len() - before;
        if read > 0 {
            this.stats.record_upload(this.counters, read as Int);
            *this.last_io.lock() = Instant::now();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TrackedClient<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let written = std::task::ready!(Pin::new(&mut *this.stream).poll_write(cx, buf))?;
        if written > 0 {
            this.stats.record_download(this.counters, written as Int);
            *this.last_io.lock() = Instant::now();
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.stream).poll_shutdown(cx)
    }
}
