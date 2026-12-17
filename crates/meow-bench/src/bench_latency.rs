use anyhow::Context as _;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::socks5_client::socks5_connect;

/// Per-iteration deadline: the connect itself is bounded inside
/// `socks5_connect`, but the post-connect echo IO is not — a wedged
/// datapath must fail the leg, not hang it forever.
const ITER_TIMEOUT: Duration = Duration::from_secs(10);
/// Default untimed connect+echo iterations discarded before latency sampling
/// so cold-start session setup does not pollute tail percentiles.
pub const LATENCY_WARMUP: usize = 20;

#[derive(Debug, Clone, serde::Serialize)]
pub struct LatencyResult {
    pub iterations: usize,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub min_us: f64,
    pub max_us: f64,
}

async fn run_one_echo(proxy: SocketAddr, echo: SocketAddr) -> anyhow::Result<f64> {
    const PROBE_BYTE: u8 = 0x42;
    let start = Instant::now();
    tokio::time::timeout(ITER_TIMEOUT, async {
        let mut stream = socks5_connect(proxy, echo).await?;
        stream.write_all(&[PROBE_BYTE]).await?;
        let mut buf = [0u8; 1];
        stream.read_exact(&mut buf).await?;
        if buf[0] != PROBE_BYTE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "latency echo mismatch: got {:#04x}, expected {PROBE_BYTE:#04x}",
                    buf[0]
                ),
            ));
        }
        Ok::<_, std::io::Error>(())
    })
    .await
    .map_err(|_| anyhow::anyhow!("latency iteration timed out after {ITER_TIMEOUT:?}"))??;
    Ok(start.elapsed().as_secs_f64() * 1e6)
}

/// Collect raw latency samples in microseconds after discarding `warmup`
/// untimed connect+echo iterations (any warmup error aborts the run).
pub async fn collect_latency_samples(
    proxy: SocketAddr,
    echo: SocketAddr,
    warmup: usize,
    iterations: usize,
) -> anyhow::Result<Vec<f64>> {
    anyhow::ensure!(iterations > 0, "latency requires at least 1 iteration");
    for round in 1..=warmup {
        run_one_echo(proxy, echo)
            .await
            .with_context(|| format!("latency warmup {round}/{warmup}"))?;
    }

    let mut latencies = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        latencies.push(run_one_echo(proxy, echo).await?);
    }
    Ok(latencies)
}

/// Compute exact percentiles over a pooled set of raw latency samples (µs),
/// guaranteeing `min_us <= p50_us <= p95_us <= p99_us <= max_us`.
pub fn summarize_latency_samples(mut latencies: Vec<f64>) -> anyhow::Result<LatencyResult> {
    anyhow::ensure!(!latencies.is_empty(), "latency requires at least 1 sample");
    for &sample in &latencies {
        anyhow::ensure!(
            sample.is_finite() && sample >= 0.0,
            "latency sample is not finite non-negative ({sample})"
        );
    }
    latencies.sort_by(f64::total_cmp);

    let percentile = |p: f64| -> f64 {
        let idx = ((p / 100.0) * (latencies.len() - 1) as f64).round() as usize;
        latencies[idx]
    };

    Ok(LatencyResult {
        iterations: latencies.len(),
        p50_us: percentile(50.0),
        p95_us: percentile(95.0),
        p99_us: percentile(99.0),
        min_us: latencies[0],
        max_us: *latencies.last().unwrap(),
    })
}

pub async fn bench_latency(
    proxy: SocketAddr,
    echo: SocketAddr,
    iterations: usize,
) -> anyhow::Result<LatencyResult> {
    let latencies = collect_latency_samples(proxy, echo, LATENCY_WARMUP, iterations).await?;
    let result = summarize_latency_samples(latencies)?;

    eprintln!(
        "  latency p50={:.0}us p99={:.0}us min={:.0}us max={:.0}us",
        result.p50_us, result.p99_us, result.min_us, result.max_us,
    );

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarize_latency_samples_preserves_monotonicity_and_rejects_invalid() {
        let samples: Vec<f64> = (1..=1500).rev().map(|n| n as f64).collect();
        let res = summarize_latency_samples(samples).unwrap();
        assert_eq!(res.iterations, 1500);
        assert_eq!(res.min_us, 1.0);
        assert_eq!(res.max_us, 1500.0);
        assert!(res.min_us <= res.p50_us);
        assert!(res.p50_us <= res.p95_us);
        assert!(res.p95_us <= res.p99_us);
        assert!(res.p99_us <= res.max_us);

        assert!(summarize_latency_samples(vec![]).is_err());
        assert!(summarize_latency_samples(vec![10.0, f64::NAN]).is_err());
        assert!(summarize_latency_samples(vec![10.0, -1.0]).is_err());
    }

    #[tokio::test]
    async fn collect_latency_samples_discards_slow_warmup_iterations() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        // 2 slow warmup connections (120ms each), followed by 5 fast measured connections.
        let server = tokio::spawn(async move {
            for idx in 0..7 {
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
                let mut byte = [0u8; 1];
                stream.read_exact(&mut byte).await.unwrap();
                if idx < 2 {
                    tokio::time::sleep(Duration::from_millis(120)).await;
                }
                stream.write_all(&byte).await.unwrap();
            }
        });

        let samples = collect_latency_samples(proxy, "127.0.0.1:9".parse().unwrap(), 2, 5)
            .await
            .unwrap();
        assert_eq!(samples.len(), 5);
        let summary = summarize_latency_samples(samples).unwrap();
        assert!(
            summary.max_us < 80_000.0,
            "120ms warmup spikes must be discarded, got max={:.0}us",
            summary.max_us
        );
        server.await.unwrap();
    }
}
