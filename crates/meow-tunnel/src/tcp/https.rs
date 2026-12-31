//! Client-side wire accounting for terminated HTTPS, including bytes already
//! read by CONNECT or a sniffer. Normal TCP stays on the splice-capable relay.
use super::{InboundStream, Metadata, ProxyConn, Statistics, TunnelInner};
use crate::statistics::ConnCounters;
use meow_common::atomic::Int;
use meow_common::conn::{https_idle, ClientStream, HttpsHandler};
use meow_common::AdapterType;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

pub(super) fn can_forward(adapter: AdapterType) -> bool {
    !matches!(
        adapter,
        AdapterType::Reject
            | AdapterType::RejectDrop
            | AdapterType::Pass
            | AdapterType::PassRule
            | AdapterType::Dns
            | AdapterType::Rematch
            | AdapterType::Unavailable
    )
}

impl<C: ClientStream> InboundStream<'_, C> {
    fn stream(&mut self) -> &mut dyn ClientStream {
        match self {
            Self::Borrowed(client) => *client,
            Self::OwnedTcp(client) => client,
            Self::OwnedConn(client) => client,
        }
    }
}

/// Inspect just the record header and handshake type. Both paths replay
/// exactly the bytes consumed, including any partial prefix from CONNECT.
pub(super) async fn probe<'a, C: ClientStream>(
    conn: &mut InboundStream<'_, C>,
    remote: &mut dyn ProxyConn,
    prefix: &'a [u8],
    buf: &'a mut [u8; 6],
    inner: &TunnelInner,
    counters: &ConnCounters,
) -> io::Result<(&'a [u8], bool)> {
    if prefix.len() >= buf.len() {
        return Ok((prefix, is_client_hello(prefix)));
    }
    let client = conn.stream();
    let probe = async {
        let mut n = prefix.len();
        buf[..n].copy_from_slice(prefix);
        while n < buf.len() {
            if (n >= 1 && buf[0] != 0x16) || (n >= 2 && buf[1] != 3) {
                break;
            }
            let mut greeting = [0; 1];
            let read = tokio::select! {
                biased;
                read = client.read(&mut buf[n..]) => read?,
                // A server greeting (e.g. SSH) must reach a waiting client.
                read = remote.read(&mut greeting), if n == 0 => {
                    if read? == 0 {
                        // Let the relay propagate FIN and keep uploads open.
                        break;
                    }
                    client.write_all(&greeting).await?;
                    client.flush().await?;
                    inner.stats.record_download(counters, 1);
                    break;
                }
            };
            if read == 0 {
                break;
            }
            n += read;
        }
        Ok::<_, io::Error>(n)
    };
    let limit = Duration::from_secs(15);
    let timeout = inner.tcp_idle_timeout().unwrap_or(limit).min(limit);
    let n = tokio::time::timeout(timeout, probe).await??;
    Ok((&buf[..n], is_client_hello(&buf[..n])))
}

fn is_client_hello(bytes: &[u8]) -> bool {
    matches!(bytes, [0x16, 3, _, hi, lo, 1, ..] if (1..=16384).contains(&u16::from_be_bytes([*hi, *lo])))
}

pub(super) async fn run<C: ClientStream>(
    handler: &dyn HttpsHandler,
    mut conn: InboundStream<'_, C>,
    prefix: &[u8],
    remote: Box<dyn ProxyConn>,
    metadata: &Metadata,
    inner: &TunnelInner,
    counters: &ConnCounters,
) -> io::Result<()> {
    let mut client = TrackedStream {
        stream: conn.stream(),
        prefix,
        accounting: Some((&inner.stats, counters)),
    };
    let upstream = TrackedStream {
        stream: remote,
        prefix: &[],
        accounting: None,
    };
    let serve = handler.serve(
        metadata.rule_host(),
        metadata.dst_port,
        &mut client,
        Box::new(upstream),
    );
    let timeout = inner.tcp_idle_timeout().unwrap_or(Duration::from_secs(60));
    #[cfg(feature = "http-capture")]
    let serve = inner.capture.scope(serve);
    https_idle::watch(timeout, serve).await
}

struct TrackedStream<'a, S> {
    stream: S,
    prefix: &'a [u8],
    accounting: Option<(&'a Statistics, &'a ConnCounters)>,
}

impl ProxyConn for TrackedStream<'_, Box<dyn ProxyConn>> {
    fn open_observation(&self) -> Option<&meow_common::conn::OpenObservation> {
        self.stream.open_observation()
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TrackedStream<'_, S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        if this.prefix.is_empty() {
            std::task::ready!(Pin::new(&mut this.stream).poll_read(cx, buf))?;
        } else {
            let (part, rest) = this.prefix.split_at(buf.remaining().min(this.prefix.len()));
            buf.put_slice(part);
            this.prefix = rest;
        }
        let read = buf.filled().len() - before;
        if read > 0 {
            https_idle::progress();
            if let Some((stats, counters)) = this.accounting {
                stats.record_upload(counters, read as Int);
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TrackedStream<'_, S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let written = std::task::ready!(Pin::new(&mut this.stream).poll_write(cx, buf))?;
        if written > 0 {
            https_idle::progress();
            if let Some((stats, counters)) = this.accounting {
                stats.record_download(counters, written as Int);
            }
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn idle_clock_tracks_upstream_and_resumes_after_script_completion() {
        let (stream, mut peer) = tokio::io::duplex(8);
        let mut upstream = TrackedStream {
            stream,
            prefix: &[],
            accounting: None,
        };
        let start = tokio::time::Instant::now();
        let result = https_idle::watch(Duration::from_secs(5), async {
            for _ in 0..3 {
                tokio::time::sleep(Duration::from_secs(4)).await;
                peer.write_u8(1).await?;
                assert_eq!(upstream.read_u8().await?, 1);
            }
            https_idle::during_script(tokio::time::sleep(Duration::from_secs(7))).await;
            std::future::pending().await
        })
        .await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(start.elapsed().as_secs(), 24);
    }
}
