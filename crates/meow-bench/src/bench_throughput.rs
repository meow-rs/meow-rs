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

/// Which full-duplex worker a joined `JoinSet` result belongs to — the
/// read side carries the echoed byte count the transfer validates.
enum BulkWorker {
    Write(std::io::Result<()>),
    Read(std::io::Result<usize>),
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
    let stream = socks5_connect(proxy, echo)
        .await
        .with_context(|| format!("large transfer connect to {echo}"))?;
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
        BulkWorker::Write(result)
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
                Ok(0) => break Ok(received),
                Ok(n) => received += n,
                Err(e) => break Err(e),
            }
        };
        BulkWorker::Read(result)
    });

    let join = async {
        let mut received = None;
        let mut write_done = false;
        while let Some(joined) = workers.join_next().await {
            let out = match joined {
                Ok(out) => out,
                Err(e) => {
                    workers.shutdown().await;
                    anyhow::bail!("large transfer worker failed to join: {e}");
                }
            };
            match out {
                BulkWorker::Write(Ok(())) => write_done = true,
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
        debug_assert!(write_done, "the write worker cannot vanish silently");
        let received =
            received.ok_or_else(|| anyhow::anyhow!("large transfer read worker never reported"))?;
        Ok::<_, anyhow::Error>(received)
    };

    let received = tokio::time::timeout(TRANSFER_TIMEOUT, join)
        .await
        .map_err(|_| anyhow::anyhow!("large transfer read stalled after {TRANSFER_TIMEOUT:?}"))??;
    let elapsed = start.elapsed().as_secs_f64();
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
    async fn truncated_echo_is_not_a_throughput_result() {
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
            let mut payload = [0; 4096];
            stream.read_exact(&mut payload).await.unwrap();
            // Accept the entire upload but return only half of its echo.
            stream.write_all(&payload[..2048]).await.unwrap();
        });
        let error = tokio::time::timeout(
            Duration::from_secs(5),
            run_large_transfer(proxy, "127.0.0.1:9".parse().unwrap(), 4096),
        )
        .await
        .expect("truncated echo should finish promptly")
        .expect_err("an incomplete transfer must not produce a throughput score");
        assert!(error.to_string().contains("received 2048 of 4096"));
        server.await.unwrap();
    }
}
