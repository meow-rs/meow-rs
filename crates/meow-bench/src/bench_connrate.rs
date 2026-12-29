use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::bench_memory::measure_rss;
use crate::socks5_client::socks5_connect;

/// Per-connection echo deadline: a proxy whose echo never returns must not
/// wedge a worker forever — time it out and move on to the next conn.
const ECHO_TIMEOUT: Duration = Duration::from_secs(10);
/// Post-window drain grace for connects already initiated before `window_end`.
/// Bounds trailing stalled handshakes (e.g. loopback ephemeral-port exhaustion)
/// so a 10 s `CONNECT_TIMEOUT` cannot stretch a 10 s window to ~20 s.
const CONNECT_DRAIN_GRACE: Duration = Duration::from_millis(200);
/// Hard post-window cutoff for any already-connected stream's 1-byte echo,
/// leaving at least 100 ms after `CONNECT_DRAIN_GRACE` for a healthy echo.
const WINDOW_DRAIN_GRACE: Duration = Duration::from_millis(300);
/// Worker backoff after a dial/echo failure to avoid hot-spinning against an
/// exhausted ephemeral port table or dead listener.
const ERROR_BACKOFF: Duration = Duration::from_millis(10);
const PROBE_BYTE: u8 = 0x42;

#[derive(Debug, Clone, serde::Serialize)]
pub struct ConnRateResult {
    pub duration_secs: f64,
    pub total_connections: u64,
    pub connections_per_sec: f64,
    /// Attempts that failed during SOCKS5 dial/handshake or closed/errored
    /// before echoing the 1-byte payload (e.g. `EADDRNOTAVAIL` or upstream EOF).
    pub connect_errors: u64,
    /// Connections whose echo phase hit the deadline (a proxy that
    /// accepted the CONNECT but never answered).
    pub echo_timeouts: u64,
}

enum AttemptOutcome {
    Completed,
    ConnectError,
    EchoTimeout,
}

async fn sleep_until_or_window_end(backoff: Duration, window_end: Instant) {
    let now = Instant::now();
    if let Some(remaining) = window_end.checked_duration_since(now) {
        if !remaining.is_zero() {
            tokio::time::sleep(remaining.min(backoff)).await;
        }
    }
}

async fn run_one_connrate_attempt(
    proxy: SocketAddr,
    echo: SocketAddr,
    connect_cutoff: Instant,
    hard_cutoff: Instant,
) -> AttemptOutcome {
    let Ok(Ok(mut stream)) =
        tokio::time::timeout_at(connect_cutoff, socks5_connect(proxy, echo)).await
    else {
        return AttemptOutcome::ConnectError;
    };

    let echo_deadline = (Instant::now() + ECHO_TIMEOUT).min(hard_cutoff);
    let echo_res = tokio::time::timeout_at(echo_deadline, async {
        stream.write_all(&[PROBE_BYTE]).await?;
        let mut buf = [0u8; 1];
        stream.read_exact(&mut buf).await?;
        if buf[0] != PROBE_BYTE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "conn-rate echo mismatch: got {:#04x}, expected {PROBE_BYTE:#04x}",
                    buf[0]
                ),
            ));
        }
        Ok::<(), std::io::Error>(())
    })
    .await;
    drop(stream);

    match echo_res {
        Ok(Ok(())) => AttemptOutcome::Completed,
        Ok(Err(_)) => AttemptOutcome::ConnectError,
        Err(_) => AttemptOutcome::EchoTimeout,
    }
}

pub async fn bench_conn_rate(
    proxy: SocketAddr,
    echo: SocketAddr,
    duration_secs: u64,
    concurrency: usize,
) -> anyhow::Result<ConnRateResult> {
    let counter = Arc::new(AtomicU64::new(0));
    let connect_errors = Arc::new(AtomicU64::new(0));
    let echo_timeouts = Arc::new(AtomicU64::new(0));
    let start = Instant::now();
    let window_end = start + Duration::from_secs(duration_secs);
    let connect_cutoff = window_end + CONNECT_DRAIN_GRACE;
    let hard_cutoff = window_end + WINDOW_DRAIN_GRACE;

    let mut handles = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let counter = Arc::clone(&counter);
        let connect_errors = Arc::clone(&connect_errors);
        let echo_timeouts = Arc::clone(&echo_timeouts);
        handles.push(tokio::spawn(async move {
            while Instant::now() < window_end {
                match run_one_connrate_attempt(proxy, echo, connect_cutoff, hard_cutoff).await {
                    AttemptOutcome::Completed => {
                        counter.fetch_add(1, Ordering::Relaxed);
                    }
                    AttemptOutcome::ConnectError => {
                        connect_errors.fetch_add(1, Ordering::Relaxed);
                        sleep_until_or_window_end(ERROR_BACKOFF, window_end).await;
                    }
                    AttemptOutcome::EchoTimeout => {
                        echo_timeouts.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
    }

    for h in handles {
        let _ = h.await;
    }

    let total = counter.load(Ordering::Relaxed);
    let errors = connect_errors.load(Ordering::Relaxed);
    let timeouts = echo_timeouts.load(Ordering::Relaxed);
    let actual_elapsed = start.elapsed().as_secs_f64();
    let cps = total as f64 / actual_elapsed;

    eprintln!("  conn-rate: {total} connections in {actual_elapsed:.1}s = {cps:.0}/s");
    if errors > 0 {
        eprintln!("  connect-errors: {errors} attempts failed dial or first-byte echo");
    }
    if timeouts > 0 {
        eprintln!("  echo-timeouts: {timeouts} connections never answered their echo");
    }

    Ok(ConnRateResult {
        duration_secs: actual_elapsed,
        total_connections: total,
        connections_per_sec: cps,
        connect_errors: errors,
        echo_timeouts: timeouts,
    })
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct SteadyStateResult {
    pub sample_count: usize,
    /// Median `(rss - idle_rss) / concurrency` — the per-connection heap
    /// delta the documented ~35 KB baseline and <32 KB M2 target use.
    pub median_bytes_per_conn: f64,
    pub p95_bytes_per_conn: f64,
    /// Median absolute RSS under load (context for the delta).
    pub median_rss_bytes: u64,
    /// RSS sampled before the workload started — the delta baseline.
    pub idle_rss_bytes: u64,
}

/// Steady-state bytes-per-connection measurement (ADR-0011 §2 M-steady).
///
/// Runs a `bench_conn_rate`-style workload for `duration_secs`, then samples
/// the proxy's RSS at 4 Hz over the **middle** `sample_secs` window.
/// Returns the median and p95 of `(rss - idle_rss) / live_conn_count` — the
/// *delta* over the idle baseline captured before workers spawn, matching
/// the ~35 KB/conn figure in `docs/benchmarks/footprint-rss-baseline.md`
/// and the <32 KB M2 target (absolute RSS/conn can never reach it: even a
/// zero-overhead conn carries the ~9 MB idle floor).
///
/// `live_conn_count` is approximated as `concurrency` (the number of
/// inflight concurrent requests) — the true live count converges to it at
/// steady state since each worker keeps one connection open at a time.
///
/// This is the headline M2 close-summary number per architect directive
/// 2026-05-12.
pub async fn bench_connrate_steady_state(
    proxy: SocketAddr,
    echo: SocketAddr,
    duration_secs: u64,
    concurrency: usize,
    proxy_pid: u32,
) -> anyhow::Result<SteadyStateResult> {
    anyhow::ensure!(
        duration_secs >= 3,
        "steady-state needs --duration >= 3 (middle-third sample window)"
    );
    // Warm the datapath before the baseline: first-conn lazy init
    // (resolver/rule caches, adapter warm paths) would otherwise land in
    // the per-conn delta.
    for _ in 0..8 {
        if let Ok(mut s) = socks5_connect(proxy, echo).await {
            let _ = tokio::time::timeout(ECHO_TIMEOUT, async {
                s.write_all(&[PROBE_BYTE]).await?;
                let mut b = [0u8; 1];
                s.read_exact(&mut b).await?;
                Ok::<_, std::io::Error>(())
            })
            .await;
        }
    }
    // Idle baseline: the proxy is already up but no load has run — the
    // delta against the loaded samples is the per-conn footprint.  A
    // failed `ps` must fail the leg: `unwrap_or(0)` would silently turn
    // the delta metric into absolute RSS/conn.
    let idle_rss = measure_rss(proxy_pid)?;
    let counter = Arc::new(AtomicU64::new(0));
    let start = Instant::now();
    let window_end = start + Duration::from_secs(duration_secs);
    let connect_cutoff = window_end + CONNECT_DRAIN_GRACE;
    let hard_cutoff = window_end + WINDOW_DRAIN_GRACE;

    // Spawn connrate workers (same bounded window pattern as bench_conn_rate).
    let mut handles = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let counter = Arc::clone(&counter);
        handles.push(tokio::spawn(async move {
            while Instant::now() < window_end {
                match run_one_connrate_attempt(proxy, echo, connect_cutoff, hard_cutoff).await {
                    AttemptOutcome::Completed => {
                        counter.fetch_add(1, Ordering::Relaxed);
                    }
                    AttemptOutcome::ConnectError => {
                        sleep_until_or_window_end(ERROR_BACKOFF, window_end).await;
                    }
                    AttemptOutcome::EchoTimeout => {}
                }
            }
        }));
    }

    // Compute the middle-third sampling window.
    let warmup = duration_secs / 3;
    let sample_end = 2 * duration_secs / 3;

    // Skip warmup.
    while start.elapsed().as_secs() < warmup {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // Sample at 4 Hz over the middle third — at the default
    // `--duration 10` the window is only ~3 s, and single-digit n makes
    // p95 pure noise.
    let mut samples: Vec<f64> = Vec::new();
    let mut rss_samples: Vec<u64> = Vec::new();
    while start.elapsed().as_secs() < sample_end {
        if let Ok(rss) = measure_rss(proxy_pid) {
            // At steady state, concurrency == number of inflight connections.
            // The metric is the DELTA over the idle baseline — absolute
            // RSS/conn counts the ~9 MB idle floor toward every conn.
            let bytes_per_conn = rss.saturating_sub(idle_rss) as f64 / concurrency as f64;
            samples.push(bytes_per_conn);
            rss_samples.push(rss);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    // Wait for workers.
    for h in handles {
        let _ = h.await;
    }

    // Zero samples means every `ps` call failed — serializing a zeroed
    // result would poison the trend with a plausible-looking garbage
    // point; fail the leg instead.
    anyhow::ensure!(
        !samples.is_empty(),
        "steady-state: no RSS samples collected (every measure_rss call failed)"
    );

    // Compute median + p95.
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    rss_samples.sort_unstable();

    let n = samples.len();
    let median_bytes_per_conn = samples[n / 2];
    let p95_bytes_per_conn = samples[((n as f64 * 0.95) as usize).min(n - 1)];
    let median_rss_bytes = rss_samples[rss_samples.len() / 2];

    eprintln!(
        "  steady-state: {n} samples  median {:.0} bytes/conn  p95 {:.0} bytes/conn  median RSS {:.1} MB (idle {:.1} MB)",
        median_bytes_per_conn,
        p95_bytes_per_conn,
        median_rss_bytes as f64 / 1_048_576.0,
        idle_rss as f64 / 1_048_576.0,
    );

    Ok(SteadyStateResult {
        sample_count: n,
        median_bytes_per_conn,
        p95_bytes_per_conn,
        median_rss_bytes,
        idle_rss_bytes: idle_rss,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[tokio::test]
    async fn wedged_connect_and_echo_are_truncated_at_window_drain_grace() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_server = Arc::clone(&accepted);
        let server = tokio::spawn(async move {
            let mut parked = Vec::new();
            while let Ok((mut stream, _)) = listener.accept().await {
                let idx = accepted_server.fetch_add(1, Ordering::Relaxed);
                if idx.is_multiple_of(2) {
                    // Half wedge mid-SOCKS5 greeting (never answer auth).
                    parked.push(stream);
                } else {
                    // Half complete SOCKS5 CONNECT, then never echo payload.
                    tokio::spawn(async move {
                        let mut greeting = [0u8; 3];
                        if stream.read_exact(&mut greeting).await.is_err() {
                            return;
                        }
                        if stream.write_all(&[0x05, 0x00]).await.is_err() {
                            return;
                        }
                        let mut req = [0u8; 10];
                        if stream.read_exact(&mut req).await.is_err() {
                            return;
                        }
                        let _ = stream
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .await;
                        tokio::time::sleep(Duration::from_secs(60)).await;
                    });
                }
            }
        });

        let started = std::time::Instant::now();
        let res = bench_conn_rate(proxy, "127.0.0.1:9".parse().unwrap(), 1, 8)
            .await
            .unwrap();
        let wall = started.elapsed();

        assert!(
            wall < Duration::from_secs(2),
            "10s CONNECT/ECHO timeouts must be truncated at window drain grace, took {wall:?}"
        );
        assert_eq!(
            res.total_connections, 0,
            "stalled attempts must never score as completed connections"
        );
        assert!(res.connect_errors > 0, "expected wedged connect_errors > 0");
        assert!(res.echo_timeouts > 0, "expected wedged echo_timeouts > 0");

        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn post_connect_eof_counts_as_connect_error_not_completed_connection() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut greeting = [0u8; 3];
                    if stream.read_exact(&mut greeting).await.is_err() {
                        return;
                    }
                    if stream.write_all(&[0x05, 0x00]).await.is_err() {
                        return;
                    }
                    let mut req = [0u8; 10];
                    if stream.read_exact(&mut req).await.is_err() {
                        return;
                    }
                    // Optimistic SOCKS5 success followed by immediate upstream dial EOF.
                    let _ = stream
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let res = bench_conn_rate(proxy, "127.0.0.1:9".parse().unwrap(), 1, 4)
            .await
            .unwrap();

        assert_eq!(
            res.total_connections, 0,
            "upstream EOF before 1-byte echo must not count as a completed connection"
        );
        assert!(
            res.connect_errors > 0,
            "upstream EOF before 1-byte echo must increment connect_errors"
        );
        assert_eq!(res.echo_timeouts, 0);

        server.abort();
        let _ = server.await;
    }
}
