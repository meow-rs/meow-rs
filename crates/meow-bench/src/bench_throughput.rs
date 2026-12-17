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

/// The bulk sample shared by the throughput suite's last case and the
/// server-inbound matrix's W1: 64 MiB uploaded and echoed concurrently,
/// 134,217,728 total bytes on the wire per transfer.
pub const BULK_LABEL: &str = "64 MB x 1";
pub const BULK_SIZE: usize = 64 * 1024 * 1024;
/// Untimed full-duplex transfer run before measurement so allocators,
/// slab pools, and kernel TCP buffers reach steady state.
pub const BULK_WARMUP_ROUNDS: usize = 1;
/// Default measured repetitions for the direct/proxied bulk sample; odd
/// count so the reported result is an exact observed median sample.
pub const BULK_MEASURE_ROUNDS: usize = 5;

#[derive(Debug, Clone, serde::Serialize)]
pub struct ThroughputResult {
    pub label: String,
    pub total_bytes: u64,
    pub elapsed_secs: f64,
    pub gbps: f64,
}

type TransferWriteHalf = tokio::net::tcp::OwnedWriteHalf;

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
    // Lock-free split avoids `tokio::io::split`'s `BiLock` contention between
    // the concurrent writer and reader tasks on high-throughput loopback runs.
    let (rd, wr) = stream.into_split();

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

/// Select the median sample by `gbps`, returning the actual observed
/// [`ThroughputResult`] so `total_bytes`, `elapsed_secs`, and `gbps` stay
/// mutually consistent.
pub(crate) fn select_median_throughput(
    mut samples: Vec<ThroughputResult>,
) -> anyhow::Result<ThroughputResult> {
    anyhow::ensure!(
        !samples.is_empty(),
        "throughput median requires at least 1 sample"
    );
    for sample in &samples {
        anyhow::ensure!(
            sample.gbps.is_finite() && sample.gbps > 0.0,
            "throughput sample has non-positive or non-finite gbps: {}",
            sample.gbps
        );
    }
    samples.sort_by(|a, b| a.gbps.total_cmp(&b.gbps));
    Ok(samples.remove(samples.len() / 2))
}

async fn bench_bulk_sized(
    proxy: SocketAddr,
    echo: SocketAddr,
    size: usize,
    warmup: usize,
    samples: usize,
) -> anyhow::Result<ThroughputResult> {
    anyhow::ensure!(samples > 0, "bulk throughput requires at least 1 sample");
    for round in 1..=warmup {
        run_large_transfer(proxy, echo, size)
            .await
            .with_context(|| format!("bulk warmup round {round}/{warmup}"))?;
    }

    let mut measured = Vec::with_capacity(samples);
    let mut min_gbps = f64::INFINITY;
    let mut max_gbps = 0.0f64;
    for round in 1..=samples {
        let (total_bytes, elapsed) = run_large_transfer(proxy, echo, size)
            .await
            .with_context(|| format!("bulk sample {round}/{samples}"))?;
        let gbps = (total_bytes as f64 * 8.0) / elapsed / 1e9;
        anyhow::ensure!(
            gbps.is_finite() && gbps > 0.0,
            "bulk sample {round}/{samples} produced non-positive or non-finite gbps ({gbps})"
        );
        min_gbps = min_gbps.min(gbps);
        max_gbps = max_gbps.max(gbps);
        measured.push(ThroughputResult {
            label: BULK_LABEL.to_string(),
            total_bytes,
            elapsed_secs: elapsed,
            gbps,
        });
    }

    let median = select_median_throughput(measured)?;
    if samples > 1 {
        eprintln!(
            "  throughput {BULK_LABEL}: {:.2} Gbps (median of {samples}, range {min_gbps:.2}..{max_gbps:.2})",
            median.gbps
        );
    } else {
        eprintln!("  throughput {BULK_LABEL}: {:.2} Gbps", median.gbps);
    }
    Ok(median)
}

/// The `64 MB x 1` bulk sample with explicit warmup and repetition counts.
/// Runs `warmup` untimed transfers (propagating any error) followed by
/// `samples` timed transfers and returns the median observed sample.
pub async fn bench_bulk_sample_with_rounds(
    proxy: SocketAddr,
    echo: SocketAddr,
    warmup: usize,
    samples: usize,
) -> anyhow::Result<ThroughputResult> {
    bench_bulk_sized(proxy, echo, BULK_SIZE, warmup, samples).await
}

pub async fn bench_throughput_with_bulk(
    proxy: SocketAddr,
    echo: SocketAddr,
    bulk_warmup: usize,
    bulk_samples: usize,
) -> anyhow::Result<Vec<ThroughputResult>> {
    let mut results = Vec::new();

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

    results.push(bench_bulk_sample_with_rounds(proxy, echo, bulk_warmup, bulk_samples).await?);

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

    #[test]
    fn select_median_throughput_picks_exact_middle_sample_and_rejects_invalid() {
        let make = |elapsed: f64| ThroughputResult {
            label: BULK_LABEL.to_string(),
            total_bytes: 2 * BULK_SIZE as u64,
            elapsed_secs: elapsed,
            gbps: (2 * BULK_SIZE as u64) as f64 * 8.0 / elapsed / 1e9,
        };
        let samples = vec![make(0.50), make(0.10), make(0.25), make(0.40), make(0.20)];
        let median = select_median_throughput(samples).unwrap();
        assert_eq!(median.elapsed_secs, 0.25);
        assert_eq!(median.total_bytes, 2 * BULK_SIZE as u64);

        assert!(select_median_throughput(vec![]).is_err());
        let mut bad = make(0.25);
        bad.gbps = f64::NAN;
        assert!(select_median_throughput(vec![make(0.2), bad]).is_err());
    }

    #[tokio::test]
    async fn bench_bulk_sized_discards_warmup_and_returns_median_sample() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        // Delays per connection: warmup (250ms, must be discarded), then 3
        // measured samples (150ms, 5ms, 60ms) whose median is the 60ms sample.
        let delays_ms = [250u64, 150, 5, 60];
        let server = tokio::spawn(async move {
            for delay in delays_ms {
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
                let mut payload = vec![0u8; 4096];
                stream.read_exact(&mut payload).await.unwrap();
                tokio::time::sleep(Duration::from_millis(delay)).await;
                stream.write_all(&payload).await.unwrap();
            }
        });

        let result = bench_bulk_sized(proxy, "127.0.0.1:9".parse().unwrap(), 4096, 1, 3)
            .await
            .unwrap();
        assert_eq!(result.label, BULK_LABEL);
        assert_eq!(result.total_bytes, 8192);
        assert!(
            result.elapsed_secs >= 0.05 && result.elapsed_secs < 0.13,
            "expected median 60ms sample (warmup 250ms discarded), got {:.4}s",
            result.elapsed_secs
        );
        let expected_gbps = (result.total_bytes as f64 * 8.0) / result.elapsed_secs / 1e9;
        assert!((result.gbps - expected_gbps).abs() < 1e-12);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn bench_bulk_sized_propagates_warmup_failure() {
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
            // Drop without echoing payload during warmup.
        });

        let err = bench_bulk_sized(proxy, "127.0.0.1:9".parse().unwrap(), 4096, 1, 3)
            .await
            .expect_err("warmup failure must abort bulk benchmark");
        assert!(
            format!("{err:#}").contains("warmup round 1/1"),
            "error should report warmup context, got: {err:#}"
        );
        server.abort();
        let _ = server.await;
    }
}
