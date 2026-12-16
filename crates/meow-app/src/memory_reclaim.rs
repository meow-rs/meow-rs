//! Epoch-gated idle and low-traffic memory reclamation for Linux `mimalloc`
//! deployments (issues #1156, #1171).
//!
//! Under Tokio's work-stealing runtime, buffers allocated on one worker are
//! routinely dropped on another. `mimalloc` v2 queues those cross-thread frees
//! (`xthread_free`) onto the owning worker's delayed-free list and only drains
//! them every `MIMALLOC_GENERIC_COLLECT` (10,000) slow-path allocations on that
//! worker. When traffic subsides and workers park on `epoll_wait`, freed slices
//! stay resident indefinitely; on `linux-gnu`, C dependencies (BoringSSL,
//! SQLite) also retain fragmented glibc arenas because `mimalloc` symbol
//! override is disabled.
//!
//! This module avoids hot-path overhead by:
//! 1. Installing an `on_thread_park` hook that performs a single relaxed atomic
//!    load plus a thread-local compare (~1 ns) during normal traffic.
//! 2. Running a low-frequency scavenger driven by existing tunnel byte/conn
//!    counters and periodic `RssAnon` checks, suppressed during high-throughput
//!    transfers so benchmarks and bulk downloads see zero interference.
//! 3. Advancing a packed epoch counter and fanning out probe tasks in a brief
//!    (`<= 10 ms`) rendezvous so parked workers wake and collect their own
//!    heaps.

use meow_tunnel::Statistics;
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;

const COUNT_BITS: u32 = 16;
const COUNT_MASK: u64 = (1 << COUNT_BITS) - 1;
const EPOCH_MASK: u64 = (1 << (64 - COUNT_BITS)) - 1;

static NEXT_RECLAIMER_ID: AtomicU64 = AtomicU64::new(1);

thread_local! {
    /// `(reclaimer_id, epoch)` last collected on this OS thread. Each Tokio
    /// runtime owns dedicated OS worker threads, so pairing with `reclaimer_id`
    /// keeps parallel test runtimes isolated with zero heap allocation.
    static LAST_SEEN_EPOCH: Cell<(u64, u64)> = const { Cell::new((0, 0)) };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScavengerPolicy {
    pub tick_interval: Duration,
    pub quiet_ticks: u32,
    pub backstop_ticks: u32,
    /// Traffic ceiling per tick below which the backstop may run; keeps active
    /// bulk downloads and benchmarks untouched.
    pub backstop_max_bytes_per_tick: u64,
    /// `RssAnon` growth (KiB) above the post-sweep baseline that triggers a
    /// backstop sweep even when tunnel counters did not move (url-test probes,
    /// DNS queries, provider refreshes).
    pub rss_growth_trigger_kib: u64,
}

impl Default for ScavengerPolicy {
    fn default() -> Self {
        Self {
            tick_interval: Duration::from_secs(5),
            quiet_ticks: 3,
            backstop_ticks: 24,
            backstop_max_bytes_per_tick: 1024 * 1024,
            rss_growth_trigger_kib: 2048,
        }
    }
}

#[derive(Debug)]
pub struct ScavengerState {
    policy: ScavengerPolicy,
    last_total_bytes: u64,
    last_active_conns: usize,
    dirty: bool,
    quiet_ticks: u32,
    ticks_since_sweep: u32,
    last_swept_rss_kib: Option<u64>,
}

impl ScavengerState {
    pub fn new(policy: ScavengerPolicy) -> Self {
        Self {
            policy,
            last_total_bytes: 0,
            last_active_conns: 0,
            // Start dirty so temporary config/geodata parsing buffers are
            // reclaimed once startup settles.
            dirty: true,
            quiet_ticks: 0,
            ticks_since_sweep: 0,
            last_swept_rss_kib: None,
        }
    }

    /// `read_rss_kib` is only invoked on backstop ticks when tunnel counters
    /// showed no activity.
    pub fn on_tick(
        &mut self,
        total_bytes: u64,
        active_conns: usize,
        read_rss_kib: impl FnOnce() -> Option<u64>,
    ) -> bool {
        let delta_bytes = total_bytes.saturating_sub(self.last_total_bytes);
        let conns_changed = active_conns != self.last_active_conns;
        self.last_total_bytes = total_bytes;
        self.last_active_conns = active_conns;

        if delta_bytes > 0 || conns_changed {
            self.dirty = true;
            self.quiet_ticks = 0;
        } else {
            self.quiet_ticks = self.quiet_ticks.saturating_add(1);
        }
        self.ticks_since_sweep = self.ticks_since_sweep.saturating_add(1);

        if self.dirty && self.quiet_ticks >= self.policy.quiet_ticks {
            return true;
        }

        if self.ticks_since_sweep >= self.policy.backstop_ticks
            && delta_bytes <= self.policy.backstop_max_bytes_per_tick
        {
            if self.dirty {
                return true;
            }
            // No tunnel traffic changed; check whether non-tunnel churn
            // (url-test probes, DNS queries, provider refreshes) grew RssAnon.
            self.ticks_since_sweep = 0;
            if let (Some(baseline), Some(current)) = (self.last_swept_rss_kib, read_rss_kib()) {
                if current.saturating_sub(baseline) >= self.policy.rss_growth_trigger_kib {
                    return true;
                }
                if current < baseline {
                    self.last_swept_rss_kib = Some(current);
                }
            }
        }

        false
    }

    pub fn record_sweep(&mut self, post_sweep_rss_kib: Option<u64>) {
        self.dirty = false;
        self.quiet_ticks = 0;
        self.ticks_since_sweep = 0;
        self.last_swept_rss_kib = post_sweep_rss_kib;
    }
}

struct ReclaimInner {
    id: u64,
    /// Upper 48 bits hold the target epoch; lower 16 bits hold the distinct
    /// worker count collected for that epoch. Packing both into one atomic
    /// prevents a late worker from incrementing a newer epoch's count.
    epoch_and_count: AtomicU64,
    /// Coordinates the brief rendezvous that keeps already-collected probe
    /// tasks occupying their workers long enough for Tokio to unpark every
    /// sleeping sibling worker (bounded by `HOLD_TIMEOUT` so it can never block
    /// indefinitely).
    rendezvous_lock: Mutex<()>,
    rendezvous_cv: Condvar,
    on_worker: fn(),
    after_workers: Option<fn()>,
}

impl ReclaimInner {
    fn target_epoch(&self) -> u64 {
        self.epoch_and_count.load(Ordering::Relaxed) >> COUNT_BITS
    }

    fn collected_for(&self, target: u64) -> usize {
        let packed = self.epoch_and_count.load(Ordering::Acquire);
        if (packed >> COUNT_BITS) == target {
            (packed & COUNT_MASK) as usize
        } else {
            0
        }
    }

    fn increment_collected(&self, target: u64) -> usize {
        let mut cur = self.epoch_and_count.load(Ordering::Relaxed);
        loop {
            if (cur >> COUNT_BITS) != target {
                return 0;
            }
            let count = cur & COUNT_MASK;
            if count == COUNT_MASK {
                return count as usize;
            }
            let next = (target << COUNT_BITS) | (count + 1);
            match self.epoch_and_count.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return (count + 1) as usize,
                Err(actual) => cur = actual,
            }
        }
    }

    fn collect_current_thread_for(&self, target: u64) -> (bool, usize) {
        if target == 0 {
            return (false, 0);
        }
        let ran = LAST_SEEN_EPOCH.with(|seen| {
            let key = (self.id, target);
            if seen.get() == key {
                return false;
            }
            seen.set(key);
            (self.on_worker)();
            true
        });
        let count = if ran {
            self.increment_collected(target)
        } else {
            self.collected_for(target)
        };
        (ran, count)
    }

    fn collect_current_thread_if_due(&self) -> bool {
        let target = self.target_epoch();
        let (ran, _) = self.collect_current_thread_for(target);
        if ran {
            self.notify_rendezvous();
        }
        ran
    }

    /// Hold this worker briefly until all `num_workers` have collected for
    /// `target` or `timeout` elapses, preventing one awake worker from draining
    /// all probe tasks before sleeping siblings are unparked.
    fn hold_until_epoch_complete(&self, target: u64, num_workers: usize, timeout: Duration) {
        if self.collected_for(target) >= num_workers {
            return;
        }
        let deadline = Instant::now() + timeout;
        let mut guard = self
            .rendezvous_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while self.target_epoch() == target && self.collected_for(target) < num_workers {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if remaining.is_zero() {
                break;
            }
            let (next_guard, wait_res) = self
                .rendezvous_cv
                .wait_timeout(guard, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard = next_guard;
            if wait_res.timed_out() {
                break;
            }
        }
    }

    fn notify_rendezvous(&self) {
        let _guard = self
            .rendezvous_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.rendezvous_cv.notify_all();
    }
}

#[derive(Clone)]
pub struct MemoryReclaimer {
    inner: Arc<ReclaimInner>,
}

pub struct ScavengerGuard {
    handle: JoinHandle<()>,
}

impl Drop for ScavengerGuard {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl MemoryReclaimer {
    pub fn new(on_worker: fn(), after_workers: Option<fn()>) -> Self {
        let id = NEXT_RECLAIMER_ID.fetch_add(1, Ordering::Relaxed);
        Self {
            inner: Arc::new(ReclaimInner {
                id,
                epoch_and_count: AtomicU64::new(0),
                rendezvous_lock: Mutex::new(()),
                rendezvous_cv: Condvar::new(),
                on_worker,
                after_workers,
            }),
        }
    }

    pub fn park_hook(&self) -> impl Fn() + Send + Sync + 'static {
        let inner = Arc::clone(&self.inner);
        move || {
            inner.collect_current_thread_if_due();
        }
    }

    /// Used once on the main thread after startup config/geodata loading
    /// completes and before parking on the shutdown signal.
    pub fn reclaim_current_thread_and_c_heap(&self) {
        (self.inner.on_worker)();
        if let Some(after) = self.inner.after_workers {
            after();
        }
    }

    /// Advance the epoch, collect every Tokio worker (holding probes in a
    /// `<= 10 ms` rendezvous so Tokio unparks sleeping siblings), and run
    /// `after_workers` once via `spawn_blocking`.
    pub async fn sweep(&self) -> usize {
        let handle = tokio::runtime::Handle::current();
        let num_workers = handle.metrics().num_workers().max(1);
        let prev = self.inner.epoch_and_count.load(Ordering::Relaxed) >> COUNT_BITS;
        let next = prev.wrapping_add(1) & EPOCH_MASK;
        let target = if next == 0 { 1 } else { next };
        self.inner
            .epoch_and_count
            .store(target << COUNT_BITS, Ordering::Release);
        self.inner.notify_rendezvous();

        const MAX_WAVES: usize = 2;
        const HOLD_TIMEOUT: Duration = Duration::from_millis(10);
        const WAVE_GAP: Duration = Duration::from_millis(15);

        for wave in 0..MAX_WAVES {
            let done = self.inner.collected_for(target);
            if done >= num_workers {
                break;
            }
            let mut probes = Vec::with_capacity(num_workers);
            for _ in 0..num_workers {
                let inner = Arc::clone(&self.inner);
                probes.push(tokio::spawn(async move {
                    let (_, count) = inner.collect_current_thread_for(target);
                    if count >= num_workers {
                        inner.notify_rendezvous();
                    } else {
                        inner.hold_until_epoch_complete(target, num_workers, HOLD_TIMEOUT);
                    }
                }));
            }
            for probe in probes {
                let _ = probe.await;
            }
            if self.inner.collected_for(target) >= num_workers {
                break;
            }
            if wave + 1 < MAX_WAVES {
                tokio::time::sleep(WAVE_GAP).await;
            }
        }

        if let Some(after) = self.inner.after_workers {
            let _ = tokio::task::spawn_blocking(after).await;
        }

        self.inner.collected_for(target)
    }

    pub fn spawn_scavenger(
        &self,
        stats: Weak<Statistics>,
        policy: ScavengerPolicy,
    ) -> ScavengerGuard {
        let reclaimer = self.clone();
        let handle = tokio::spawn(async move {
            let mut state = ScavengerState::new(policy);
            let mut interval = tokio::time::interval(policy.tick_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Skip the immediate first tick so startup settles for at least one
            // quiet window before the post-startup sweep runs.
            interval.tick().await;
            loop {
                interval.tick().await;
                let Some(stats) = stats.upgrade() else {
                    return;
                };
                let (up, down) = stats.snapshot();
                let total_bytes = u64::try_from(up)
                    .unwrap_or(0)
                    .saturating_add(u64::try_from(down).unwrap_or(0));
                let active_conns = stats.active_connection_count();
                drop(stats);

                if state.on_tick(total_bytes, active_conns, read_rss_anon_kib) {
                    let collected = reclaimer.sweep().await;
                    let after_kib = read_rss_anon_kib();
                    state.record_sweep(after_kib);
                    tracing::debug!(
                        workers_collected = collected,
                        rss_anon_kib = ?after_kib,
                        "idle memory reclaim sweep finished"
                    );
                }
            }
        });
        ScavengerGuard { handle }
    }
}

pub fn parse_rss_anon_kib(status: &str) -> Option<u64> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("RssAnon:") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn read_rss_anon_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    parse_rss_anon_kib(&status)
}

#[cfg(not(target_os = "linux"))]
fn read_rss_anon_kib() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex;

    fn test_policy() -> ScavengerPolicy {
        ScavengerPolicy {
            tick_interval: Duration::from_millis(10),
            quiet_ticks: 3,
            backstop_ticks: 6,
            backstop_max_bytes_per_tick: 1024,
            rss_growth_trigger_kib: 2048,
        }
    }

    #[test]
    fn startup_dirty_sweeps_once_then_stays_silent_while_idle() {
        let mut s = ScavengerState::new(test_policy());
        let rss_reads = Cell::new(0usize);
        let read_rss = || {
            rss_reads.set(rss_reads.get() + 1);
            Some(10_000)
        };

        assert!(!s.on_tick(0, 0, read_rss));
        assert!(!s.on_tick(0, 0, read_rss));
        assert!(s.on_tick(0, 0, read_rss));
        s.record_sweep(Some(10_000));
        assert_eq!(rss_reads.get(), 0, "quiet sweep must not read /proc");

        // Next 18 idle ticks: no sweeps; /proc checked once every backstop_ticks.
        for _ in 0..18 {
            assert!(!s.on_tick(0, 0, read_rss));
        }
        assert_eq!(rss_reads.get(), 3);
    }

    #[test]
    fn post_burst_quiet_triggers_after_connections_settle() {
        let mut s = ScavengerState::new(test_policy());
        s.record_sweep(Some(10_000));

        assert!(!s.on_tick(50_000, 64, || None));
        assert!(!s.on_tick(50_000, 0, || None));
        assert!(!s.on_tick(50_000, 0, || None));
        assert!(!s.on_tick(50_000, 0, || None));
        assert!(s.on_tick(50_000, 0, || None));
        s.record_sweep(Some(10_200));

        for _ in 0..5 {
            assert!(!s.on_tick(50_000, 0, || None));
        }
    }

    #[test]
    fn continuous_trickle_triggers_backstop_but_high_throughput_does_not() {
        let mut s = ScavengerState::new(test_policy());
        s.record_sweep(Some(10_000));

        // High throughput (> 1024 B/tick) for 10 ticks: never sweeps.
        let mut bytes = 0u64;
        for _ in 0..10 {
            bytes += 4096;
            assert!(!s.on_tick(bytes, 4, || None));
        }

        // Drops to trickle (100 B/tick): backstop fires immediately because
        // ticks_since_sweep >= backstop_ticks and dirty == true.
        bytes += 100;
        assert!(s.on_tick(bytes, 2, || None));
        s.record_sweep(Some(12_000));

        // Continuous trickle triggers again after backstop_ticks (6).
        for tick in 1..=6 {
            bytes += 100;
            let swept = s.on_tick(bytes, 2, || None);
            assert_eq!(swept, tick == 6);
        }
    }

    #[test]
    fn rss_growth_without_tunnel_traffic_triggers_backstop_without_looping() {
        let mut s = ScavengerState::new(test_policy());
        s.record_sweep(Some(10_000));

        // 5 ticks below backstop_ticks: no check.
        for _ in 0..5 {
            assert!(!s.on_tick(0, 0, || Some(20_000)));
        }
        // Tick 6: RssAnon jumped +3000 KiB (>= 2048 KiB trigger) -> sweeps.
        assert!(s.on_tick(0, 0, || Some(13_000)));
        // Live heap genuinely stayed at 12_500 KiB after sweep.
        s.record_sweep(Some(12_500));

        // Next backstop window at same 12_500 KiB: must not loop.
        for _ in 0..6 {
            assert!(!s.on_tick(0, 0, || Some(12_500)));
        }
        // If RSS later drops naturally to 9_000 KiB, baseline ratchets down so a
        // subsequent jump to 11_500 KiB (+2500 KiB) triggers.
        for _ in 0..6 {
            assert!(!s.on_tick(0, 0, || Some(9_000)));
        }
        for _ in 0..5 {
            assert!(!s.on_tick(0, 0, || Some(11_500)));
        }
        assert!(s.on_tick(0, 0, || Some(11_500)));
    }

    #[test]
    fn parse_rss_anon_kib_handles_normal_missing_and_malformed() {
        let status =
            "Name:\tmeow\nVmRSS:\t   45678 kB\nRssAnon:\t   12345 kB\nRssFile:\t   33333 kB\n";
        assert_eq!(parse_rss_anon_kib(status), Some(12345));
        assert_eq!(parse_rss_anon_kib("VmRSS:\t 100 kB\n"), None);
        assert_eq!(parse_rss_anon_kib("RssAnon:\t notanumber kB\n"), None);
        assert_eq!(parse_rss_anon_kib("RssAnon:\n"), None);
    }

    #[test]
    fn multi_thread_sweep_wakes_and_collects_all_workers_and_deduplicates_park() {
        static WORKER_THREADS: Mutex<Option<HashSet<std::thread::ThreadId>>> = Mutex::new(None);
        static WORKER_CALLS: AtomicUsize = AtomicUsize::new(0);
        static AFTER_CALLS: AtomicUsize = AtomicUsize::new(0);

        fn record_worker() {
            WORKER_CALLS.fetch_add(1, Ordering::Relaxed);
            let mut guard = WORKER_THREADS.lock().unwrap();
            if let Some(set) = guard.as_mut() {
                set.insert(std::thread::current().id());
            }
        }

        fn record_after() {
            AFTER_CALLS.fetch_add(1, Ordering::Relaxed);
        }

        *WORKER_THREADS.lock().unwrap() = Some(HashSet::new());
        WORKER_CALLS.store(0, Ordering::Relaxed);
        AFTER_CALLS.store(0, Ordering::Relaxed);

        let reclaimer = MemoryReclaimer::new(record_worker, Some(record_after));
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(8)
            .enable_all()
            .on_thread_park(reclaimer.park_hook())
            .build()
            .unwrap();

        rt.block_on(async {
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert_eq!(WORKER_CALLS.load(Ordering::Relaxed), 0);

            let collected = reclaimer.sweep().await;
            assert_eq!(collected, 8, "every parked worker should collect");
            assert_eq!(AFTER_CALLS.load(Ordering::Relaxed), 1);

            let distinct = WORKER_THREADS.lock().unwrap().as_ref().unwrap().len();
            assert_eq!(distinct, 8);
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert_eq!(WORKER_CALLS.load(Ordering::Relaxed), 8);
        });
    }

    #[test]
    fn scavenger_runs_post_startup_sweep_and_exits_when_stats_drop() {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        fn count_worker() {
            CALLS.fetch_add(1, Ordering::Relaxed);
        }

        CALLS.store(0, Ordering::Relaxed);
        let reclaimer = MemoryReclaimer::new(count_worker, None);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .on_thread_park(reclaimer.park_hook())
            .build()
            .unwrap();

        rt.block_on(async {
            let stats = Arc::new(Statistics::new());
            let policy = ScavengerPolicy {
                tick_interval: Duration::from_millis(10),
                quiet_ticks: 2,
                backstop_ticks: 20,
                backstop_max_bytes_per_tick: 1024,
                rss_growth_trigger_kib: 2048,
            };
            let guard = reclaimer.spawn_scavenger(Arc::downgrade(&stats), policy);
            tokio::time::sleep(Duration::from_millis(120)).await;
            assert!(CALLS.load(Ordering::Relaxed) >= 2);
            drop(stats);
            tokio::time::sleep(Duration::from_millis(40)).await;
            assert!(guard.handle.is_finished());
        });
    }
}
