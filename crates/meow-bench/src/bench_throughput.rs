use anyhow::Context;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;

use crate::socks5_client::socks5_connect;

/// Stall bound on post-connect IO: a datapath that accepts but never
/// echoes must fail the leg, not hang the suite.  Generous — a healthy
/// 64 MB loopback transfer finishes in well under a second.
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(120);
/// Per-round-trip bound for the small-message loop.
const MSG_TIMEOUT: Duration = Duration::from_secs(10);

/// The single bulk sample shared by the throughput suite's last case and
/// the server-inbound matrix's W1: 64 MiB uploaded and echoed
/// concurrently, 134,217,728 total bytes on the wire.
pub const BULK_LABEL: &str = "64 MB x 1";
pub const BULK_SIZE: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, serde::Serialize)]
pub struct ThroughputResult {
    pub label: String,
    pub total_bytes: u64,
    pub elapsed_secs: f64,
    pub gbps: f64,
}

type TransferWriteHalf = tokio::io::WriteHalf<tokio::net::TcpStream>;

/// Which full-duplex worker a joined `JoinSet` result belongs to. The
/// write side returns its half on success so socket teardown stays outside
/// the measured interval; the read side carries the echoed byte count the
/// transfer validates.
enum BulkWorker {
    Write(std::io::Result<TransferWriteHalf>),
    Read(std::io::Result<usize>),
}

/// Complete a 1-byte echo round-trip so optimistic SOCKS5 replies and lazy
/// outbound handshakes (TLS/VLESS/REALITY/AnyTLS) finish before throughput
/// timing starts.
async fn sync_tunnel_ready(
    stream: &mut tokio::net::TcpStream,
    echo: SocketAddr,
) -> anyhow::Result<()> {
    const SYNC_BYTE: u8 = 0x5A;
    tokio::time::timeout(MSG_TIMEOUT, async {
        stream.write_all(&[SYNC_BYTE]).await?;
        let mut ack = [0u8; 1];
        stream.read_exact(&mut ack).await?;
        if ack[0] != SYNC_BYTE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "tunnel sync echo mismatch: got {:#04x}, expected {SYNC_BYTE:#04x}",
                    ack[0]
                ),
            ));
        }
        Ok::<_, std::io::Error>(())
    })
    .await
    .map_err(|_| anyhow::anyhow!("tunnel sync to {echo} timed out after {MSG_TIMEOUT:?}"))?
    .with_context(|| format!("tunnel sync to {echo}"))
}

/// Large transfer: write `size` bytes, read them back, using concurrent read+write.
///
/// The two workers are scoped to a `JoinSet` under the transfer deadline:
/// both are joined on success, an ordinary error in either shuts the set
/// down, and dropping the set aborts the survivor when the deadline or a
/// caller-side cancellation hits — no spawned half of the measurement
/// outlives the function.
async fn run_large_transfer(
    proxy: SocketAddr,
    echo: SocketAddr,
    size: usize,
) -> anyhow::Result<(u64, f64)> {
    let mut stream = socks5_connect(proxy, echo)
        .await
        .with_context(|| format!("large transfer connect to {echo}"))?;
    sync_tunnel_ready(&mut stream, echo).await?;
    let (rd, wr) = tokio::io::split(stream);

    let start = Instant::now();

    let mut workers = JoinSet::new();
    workers.spawn(async move {
        let mut wr = wr;
        let chunk = vec![0xABu8; 64 * 1024];
        let mut remaining = size;
        let mut result: std::io::Result<()> = Ok(());
        while remaining > 0 {
            let n = remaining.min(chunk.len());
            if let Err(e) = wr.write_all(&chunk[..n]).await {
                result = Err(e);
                break;
            }
            remaining -= n;
        }
        BulkWorker::Write(result.map(|()| wr))
    });
    workers.spawn(async move {
        let mut rd = rd;
        let mut buf = vec![0u8; 64 * 1024];
        let mut received = 0usize;
        let result = loop {
            if received >= size {
                break Ok(received);
            }
            match rd.read(&mut buf).await {
                Ok(0) => {
                    break Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        format!(
                            "large transfer ended early: received {received} of {size} echo bytes"
                        ),
                    ));
                }
                Ok(n) => received += n,
                Err(e) => break Err(e),
            }
        };
        BulkWorker::Read(result)
    });

    let join = async {
        let mut received = None;
        let mut write_half = None;
        while let Some(joined) = workers.join_next().await {
            let out = match joined {
                Ok(out) => out,
                Err(e) => {
                    workers.shutdown().await;
                    anyhow::bail!("large transfer worker failed to join: {e}");
                }
            };
            match out {
                BulkWorker::Write(Ok(wr)) => write_half = Some(wr),
                BulkWorker::Write(Err(e)) => {
                    workers.shutdown().await;
                    return Err(e).context("large transfer write failed");
                }
                BulkWorker::Read(Ok(n)) => received = Some(n),
                BulkWorker::Read(Err(e)) => {
                    workers.shutdown().await;
                    return Err(e).context("large transfer read failed");
                }
            }
        }
        let received =
            received.ok_or_else(|| anyhow::anyhow!("large transfer read worker never reported"))?;
        let write_half = write_half
            .ok_or_else(|| anyhow::anyhow!("large transfer write worker never reported"))?;
        Ok::<_, anyhow::Error>((received, write_half))
    };

    let (received, write_half) = tokio::time::timeout(TRANSFER_TIMEOUT, join)
        .await
        .map_err(|_| anyhow::anyhow!("large transfer read stalled after {TRANSFER_TIMEOUT:?}"))??;
    // The base measurement boundary includes full read and write
    // completion but excludes socket teardown: the joined write half must
    // stay alive until after this elapsed read.
    let elapsed = start.elapsed().as_secs_f64();
    drop(write_half);
    anyhow::ensure!(
        received == size,
        "large transfer ended early: received {received} of {size} echo bytes"
    );

    let total = (size + received) as u64;
    Ok((total, elapsed))
}

/// Small-message test: single connection, many round-trips of `msg_size` bytes.
async fn run_small_messages(
    proxy: SocketAddr,
    echo: SocketAddr,
    msg_size: usize,
    count: usize,
) -> anyhow::Result<(u64, f64)> {
    let mut stream = socks5_connect(proxy, echo)
        .await
        .with_context(|| format!("small messages connect to {echo}"))?;
    sync_tunnel_ready(&mut stream, echo).await?;
    let msg = vec![0xABu8; msg_size];
    let mut buf = vec![0u8; msg_size];
    let mut total_bytes = 0u64;

    let start = Instant::now();
    for _ in 0..count {
        tokio::time::timeout(MSG_TIMEOUT, async {
            stream.write_all(&msg).await?;
            stream.read_exact(&mut buf).await?;
            Ok::<_, std::io::Error>(())
        })
        .await
        .map_err(|_| anyhow::anyhow!("small message round-trip stalled after {MSG_TIMEOUT:?}"))??;
        total_bytes += (msg_size * 2) as u64;
    }
    let elapsed = start.elapsed().as_secs_f64();

    Ok((total_bytes, elapsed))
}

/// The `64 MB x 1` bulk sample as a labeled result — the one large-transfer
/// measurement the throughput suite's last case and the server-inbound
/// matrix's W1 share. The timer starts after the SOCKS5 connect, covers
/// full read and write completion, and the score is bidirectional Gbps.
pub async fn bench_bulk_sample(
    proxy: SocketAddr,
    echo: SocketAddr,
) -> anyhow::Result<ThroughputResult> {
    let (total_bytes, elapsed) = run_large_transfer(proxy, echo, BULK_SIZE).await?;
    let gbps = (total_bytes as f64 * 8.0) / elapsed / 1e9;
    eprintln!("  throughput {BULK_LABEL}: {gbps:.2} Gbps");
    Ok(ThroughputResult {
        label: BULK_LABEL.to_string(),
        total_bytes,
        elapsed_secs: elapsed,
        gbps,
    })
}

pub async fn bench_throughput(
    proxy: SocketAddr,
    echo: SocketAddr,
) -> anyhow::Result<Vec<ThroughputResult>> {
    let mut results = Vec::new();

    // Small messages: single connection, many round-trips
    {
        let label = "4 KB x 10000";
        let (total_bytes, elapsed) = run_small_messages(proxy, echo, 4 * 1024, 10_000).await?;
        let gbps = (total_bytes as f64 * 8.0) / elapsed / 1e9;
        eprintln!("  throughput {label}: {gbps:.2} Gbps");
        results.push(ThroughputResult {
            label: label.to_string(),
            total_bytes,
            elapsed_secs: elapsed,
            gbps,
        });
    }

    // Medium transfers: multiple connections
    {
        let label = "1 MB x 10";
        let mut total_bytes = 0u64;
        let mut total_elapsed = 0.0f64;
        for _ in 0..10 {
            let (bytes, elapsed) = run_large_transfer(proxy, echo, 1024 * 1024).await?;
            total_bytes += bytes;
            total_elapsed += elapsed;
        }
        let gbps = (total_bytes as f64 * 8.0) / total_elapsed / 1e9;
        eprintln!("  throughput {label}: {gbps:.2} Gbps");
        results.push(ThroughputResult {
            label: label.to_string(),
            total_bytes,
            elapsed_secs: total_elapsed,
            gbps,
        });
    }

    // Large single transfer
    results.push(bench_bulk_sample(proxy, echo).await?);

    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn half_closed_truncated_echo_fails_fast_without_write_close() {
        // The peer echoes a prefix, half-closes only its sending side,
        // then keeps the connection open without reading further. A full
        // close could make this pass on a write error alone; here the
        // writer remains viable and eventually blocks on the unread
        // upload, so only prompt handling of the reader's short EOF can
        // finish within the test bound.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            stream.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 10];
            stream.read_exact(&mut request).await.unwrap();
            stream
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut sync = [0u8; 1];
            stream.read_exact(&mut sync).await.unwrap();
            stream.write_all(&sync).await.unwrap();
            let mut payload = [0; 4096];
            stream.read_exact(&mut payload).await.unwrap();
            stream.write_all(&payload[..2048]).await.unwrap();
            stream.shutdown().await.unwrap();
            tokio::time::sleep(Duration::from_secs(60)).await;
            drop(stream);
        });
        let started = Instant::now();
        let error = tokio::time::timeout(
            Duration::from_secs(2),
            run_large_transfer(proxy, "127.0.0.1:9".parse().unwrap(), BULK_SIZE),
        )
        .await
        .expect("half-closed truncated echo should fail fast")
        .expect_err("an incomplete transfer must not produce a throughput score");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the sample must not burn the transfer or pair deadline"
        );
        assert!(
            format!("{error:#}").contains("received 2048 of"),
            "the short read is reported, got: {error:#}"
        );
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn large_transfer_excludes_lazy_handshake_delay_from_elapsed() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            stream.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 10];
            stream.read_exact(&mut request).await.unwrap();
            stream
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            // Simulate a 120 ms lazy outbound handshake triggered by the first payload byte.
            let mut sync = [0u8; 1];
            stream.read_exact(&mut sync).await.unwrap();
            tokio::time::sleep(Duration::from_millis(120)).await;
            stream.write_all(&sync).await.unwrap();
            let mut payload = vec![0u8; 4096];
            stream.read_exact(&mut payload).await.unwrap();
            stream.write_all(&payload).await.unwrap();
        });
        let wall = Instant::now();
        let (total, elapsed) = run_large_transfer(proxy, "127.0.0.1:9".parse().unwrap(), 4096)
            .await
            .unwrap();
        assert_eq!(total, 8192);
        assert!(wall.elapsed() >= Duration::from_millis(110));
        assert!(
            elapsed < 0.08,
            "120 ms lazy handshake must not be billed into transfer elapsed: {elapsed:.4}s"
        );
        server.await.unwrap();
    }
}
