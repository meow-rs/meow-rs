//! AnyTLS exclusive-checkout client session pool (`D4` / `D5` invariants).
//!
//! ## Pool Concurrency & Lease Lifecycle Invariants
//!
//! 1. **Exclusive Checkout-and-Return (`LiveState::Idle | CheckedOut`)**:
//!    Unlike upstream `anytls-rs` (which discarded idle entries on pop and leaked live
//!    heartbeat tasks on reuse — issue #201) or multi-stream sharing on a single client
//!    session (issue #1015), each `PooledStream` holds an exclusive lease (`checkout_id`)
//!    over one `Session`. The session returns to `Idle` only after its stream's `OwnerEnd`
//!    confirms a clean wire `Fin` commit (`LocalFinCommitted`) or peer `Fin` (`RemoteFin`)
//!    while the session itself remains healthy.
//! 2. **Newest-First Reuse (LIFO) & Newest-Retained Expiry**:
//!    `PoolState::idle` is a `BTreeMap<u64, u64>` keyed by monotonic `seq`. Checkouts pop
//!    from the back (`pop_last`) so warm sessions are reused first while cold tail sessions
//!    age out. `evict_expired_locked` scans `idle` from newest to oldest (`rev()`) so
//!    `min_idle_sessions` always preserves the newest sessions that checkout will actually
//!    reuse, evicting older surplus ones both on periodic sweeps and eagerly on checkout.
//! 3. **Bounded Closing-Return Rendezvous (`closing_count` / `closing_waiters`)**:
//!    When `PooledStream` begins closing (`mark_closing`), a concurrent dialer seeing an
//!    empty `idle` tree claims one `ClosingWaitGuard` slot (up to `closing_count`) and waits
//!    up to `2 ms` for the returning session before dialing a fresh TLS connection.
//! 4. **Generation Fence (`reset()`) & Eager Close Unregistration**:
//!    `reset()` increments `PoolState::generation`, drains `live`/`idle`, and closes every
//!    drained session outside the pool mutex (`#695`). In-flight dials or returns carrying
//!    a stale `generation` are rejected and closed. Every registered session also installs
//!    `Session::set_pool_close_notify` so asynchronous transport/heartbeat/watchdog deaths
//!    unregister from `live` and `idle` immediately without waiting for a reaper tick.
//! 5. **Off-Runtime Teardown Safety (`spawn_close`)**:
//!    Session teardown prefers the `tokio::runtime::Handle` captured when the `Session` was
//!    constructed, falls back to `Handle::try_current()`, and when dropped outside any Tokio
//!    runtime invokes `Session::mark_closed_sync()` rather than panicking.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};

use crate::anytls::padding::{PaddingFactory, SharedPaddingFactory};
use crate::anytls::session::{OwnerEnd, Session, SessionHeartbeatConfig, Stream};
use crate::anytls::{
    hash_password, send_authentication, AnyTlsError, Result, TlsConnect, TransportDialer,
};

pub const UDP_OVER_TCP_MAGIC_ADDR: &str = "sp.v2.udp-over-tcp.arpa";
const MAX_IDLE_SESSIONS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionPoolConfig {
    pub check_interval: Duration,
    pub idle_timeout: Duration,
    pub min_idle_sessions: usize,
    pub disable_reuse: bool,
}

impl Default for SessionPoolConfig {
    fn default() -> Self {
        Self {
            check_interval: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(30),
            min_idle_sessions: 0,
            disable_reuse: false,
        }
    }
}

enum LiveState {
    Idle,
    CheckedOut { checkout_id: u64, closing: bool },
}

struct LiveEntry {
    session: Arc<Session>,
    seq: u64,
    idle_since: Instant,
    generation: usize,
    state: LiveState,
}

struct PoolState {
    generation: usize,
    live: HashMap<u64, LiveEntry>,
    idle: BTreeMap<u64, u64>,
    closing_count: usize,
    closing_waiters: usize,
    next_seq: u64,
    next_checkout: u64,
    cleanup_id: u64,
    cleanup_task: Option<(u64, JoinHandle<()>)>,
}

impl PoolState {
    fn take_live(&mut self, session_id: u64) -> Option<Arc<Session>> {
        let seq = self.live.get(&session_id).map(|e| e.seq);
        if let Some(seq) = seq {
            self.idle.remove(&seq);
        }
        self.live.remove(&session_id).map(|e| {
            if matches!(e.state, LiveState::CheckedOut { closing: true, .. }) {
                self.closing_count = self.closing_count.saturating_sub(1);
            }
            e.session
        })
    }

    fn abort_cleanup_task(&mut self) {
        if let Some((_, h)) = self.cleanup_task.take() {
            h.abort();
        }
    }
}

fn spawn_close(session: Arc<Session>) {
    let handle = session
        .runtime_handle()
        .cloned()
        .or_else(|| tokio::runtime::Handle::try_current().ok());
    if let Some(h) = handle {
        h.spawn(async move {
            let _ = session.close().await;
        });
    } else {
        session.mark_closed_sync();
    }
}

struct PoolInner {
    state: Mutex<PoolState>,
    config: SessionPoolConfig,
    this: Weak<PoolInner>,
    return_notify: Notify,
}

struct ClosingWaitGuard(Weak<PoolInner>);

impl Drop for ClosingWaitGuard {
    fn drop(&mut self) {
        if let Some(pool) = self.0.upgrade() {
            let mut st = pool
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.closing_waiters = st.closing_waiters.saturating_sub(1);
        }
    }
}

enum CheckoutAttempt {
    CheckedOut(Checkout),
    WaitClosing(ClosingWaitGuard),
    Dial(usize),
}

struct Checkout {
    session: Arc<Session>,
    generation: usize,
    session_id: u64,
    checkout_id: u64,
    pool: Weak<PoolInner>,
    armed: bool,
}

impl Checkout {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for Checkout {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        if let Some(pool) = self.pool.upgrade() {
            pool.discard_checkout(self.generation, self.session_id, self.checkout_id);
        } else {
            spawn_close(Arc::clone(&self.session));
        }
    }
}

const CHECKOUT_UNSETTLED: u8 = 0;
const CHECKOUT_CLEAN: u8 = 1;
const CHECKOUT_BROKEN: u8 = 2;

struct CheckoutState {
    pool: Weak<PoolInner>,
    generation: usize,
    session_id: u64,
    checkout_id: u64,
    session: Arc<Session>,
    taken: AtomicBool,
    closing_marked: AtomicBool,
    settled: AtomicU8,
    done: Notify,
}

impl CheckoutState {
    fn from_checkout(pool: Weak<PoolInner>, mut checkout: Checkout) -> Arc<Self> {
        checkout.disarm();
        Arc::new(Self {
            pool,
            generation: checkout.generation,
            session_id: checkout.session_id,
            checkout_id: checkout.checkout_id,
            session: Arc::clone(&checkout.session),
            taken: AtomicBool::new(false),
            closing_marked: AtomicBool::new(false),
            settled: AtomicU8::new(CHECKOUT_UNSETTLED),
            done: Notify::new(),
        })
    }

    fn mark_closing(&self) {
        if self.taken.load(Ordering::Acquire) || self.closing_marked.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(pool) = self.pool.upgrade() {
            pool.mark_closing(self.generation, self.session_id, self.checkout_id);
        }
    }

    fn is_completed(&self) -> bool {
        self.settled.load(Ordering::SeqCst) != CHECKOUT_UNSETTLED
    }

    fn lease_shutdown_succeeded(&self) -> bool {
        self.settled.load(Ordering::SeqCst) == CHECKOUT_CLEAN
    }

    fn checkout_generation_is_current(&self) -> bool {
        self.pool
            .upgrade()
            .is_some_and(|p| p.generation_is_current(self.generation))
    }

    fn finish_return(&self) {
        if self.taken.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(pool) = self.pool.upgrade() {
            pool.return_checkout(
                self.generation,
                self.session_id,
                self.checkout_id,
                &self.session,
            );
        } else {
            spawn_close(Arc::clone(&self.session));
        }
        self.settled.store(CHECKOUT_CLEAN, Ordering::SeqCst);
        self.done.notify_waiters();
    }

    fn finish_discard_with_outcome(&self, outcome: u8) {
        if self.taken.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(pool) = self.pool.upgrade() {
            pool.discard_checkout(self.generation, self.session_id, self.checkout_id);
        } else {
            spawn_close(Arc::clone(&self.session));
        }
        self.settled.store(outcome, Ordering::SeqCst);
        self.done.notify_waiters();
    }

    fn finish_discard(&self) {
        self.finish_discard_with_outcome(CHECKOUT_BROKEN);
    }

    fn finish_discard_after_clean_end(&self) {
        self.finish_discard_with_outcome(CHECKOUT_CLEAN);
    }
}

struct CheckoutGuard(Option<Arc<CheckoutState>>);

impl CheckoutGuard {
    fn new(state: Arc<CheckoutState>) -> Self {
        Self(Some(state))
    }

    fn state_arc(&self) -> Option<Arc<CheckoutState>> {
        self.0.clone()
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for CheckoutGuard {
    fn drop(&mut self) {
        if let Some(st) = self.0.take() {
            st.finish_discard();
        }
    }
}

impl PoolInner {
    fn new(config: SessionPoolConfig) -> Arc<Self> {
        Arc::new_cyclic(|weak| Self {
            state: Mutex::new(PoolState {
                generation: 1,
                live: HashMap::new(),
                idle: BTreeMap::new(),
                closing_count: 0,
                closing_waiters: 0,
                next_seq: 1,
                next_checkout: 1,
                cleanup_id: 0,
                cleanup_task: None,
            }),
            config,
            this: Weak::clone(weak),
            return_notify: Notify::new(),
        })
    }

    fn generation_is_current(&self, generation: usize) -> bool {
        let st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.generation == generation
    }

    /// Scan `idle` from newest to oldest (`rev()`), preserving fresh sessions and up to
    /// `min_idle_sessions` newest expired sessions while collecting older expired/dead ones.
    fn evict_expired_locked(
        &self,
        st: &mut PoolState,
        now: Instant,
        stale: &mut Vec<Arc<Session>>,
    ) {
        let generation = st.generation;
        let timeout = self.config.idle_timeout;
        let min_idle = self.config.min_idle_sessions;
        let mut keep = 0usize;
        let mut remove_seqs = Vec::new();

        for (&seq, &session_id) in st.idle.iter().rev() {
            let Some(entry) = st.live.get(&session_id) else {
                remove_seqs.push(seq);
                continue;
            };
            if entry.session.is_closed() || entry.generation != generation {
                remove_seqs.push(seq);
                continue;
            }
            if now.duration_since(entry.idle_since) < timeout || keep < min_idle {
                keep += 1;
                continue;
            }
            remove_seqs.push(seq);
        }

        for seq in remove_seqs {
            if let Some(session_id) = st.idle.remove(&seq) {
                if let Some(entry) = st.live.remove(&session_id) {
                    stale.push(entry.session);
                }
            }
        }
    }

    fn sweep_expired(&self, task_id: Option<u64>) -> bool {
        let now = Instant::now();
        let (to_close, keep_running) = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(expected) = task_id {
                if st.cleanup_task.as_ref().map(|(id, _)| *id) != Some(expected) {
                    return false;
                }
            }
            if st.idle.is_empty() {
                if task_id.is_some() {
                    st.cleanup_task = None;
                }
                return false;
            }
            let mut evicted = Vec::new();
            self.evict_expired_locked(&mut st, now, &mut evicted);
            let keep_running = !st.idle.is_empty();
            if task_id.is_some() && !keep_running {
                st.cleanup_task = None;
            }
            (evicted, keep_running)
        };
        for s in to_close {
            spawn_close(s);
        }
        keep_running
    }

    fn ensure_cleanup_locked(&self, st: &mut PoolState, session: &Session) {
        if self.config.disable_reuse || self.config.check_interval.is_zero() {
            return;
        }
        if st
            .cleanup_task
            .as_ref()
            .is_some_and(|(_, handle)| !handle.is_finished())
        {
            return;
        }
        let Some(first_tick) = Instant::now().checked_add(self.config.check_interval) else {
            return;
        };
        let Some(handle) = session
            .runtime_handle()
            .cloned()
            .or_else(|| tokio::runtime::Handle::try_current().ok())
        else {
            return;
        };
        st.cleanup_id = st.cleanup_id.wrapping_add(1);
        let task_id = st.cleanup_id;
        let weak = Weak::clone(&self.this);
        let interval = self.config.check_interval;
        let join = handle.spawn(async move {
            let mut ticker = tokio::time::interval_at(first_tick, interval);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                let Some(pool) = weak.upgrade() else {
                    break;
                };
                if !pool.sweep_expired(Some(task_id)) {
                    break;
                }
            }
        });
        st.cleanup_task = Some((task_id, join));
    }

    fn pop_idle_locked(
        &self,
        st: &mut PoolState,
        stale: &mut Vec<Arc<Session>>,
    ) -> Option<Checkout> {
        let now = Instant::now();
        let generation = st.generation;
        let timeout = self.config.idle_timeout;
        let min_idle = self.config.min_idle_sessions;

        if min_idle > 0 {
            let oldest_fresh = st
                .idle
                .first_key_value()
                .and_then(|(_, &id)| st.live.get(&id))
                .is_some_and(|entry| {
                    !entry.session.is_closed()
                        && entry.generation == generation
                        && now.duration_since(entry.idle_since) < timeout
                });
            if !oldest_fresh {
                self.evict_expired_locked(st, now, stale);
            }
        }

        let enforce_expiry_on_pop = min_idle == 0;
        while let Some((_seq, id)) = st.idle.pop_last() {
            let expired_or_stale = match st.live.get(&id) {
                Some(entry) => {
                    entry.session.is_closed()
                        || entry.generation != generation
                        || (enforce_expiry_on_pop
                            && now.duration_since(entry.idle_since) >= timeout)
                }
                None => continue,
            };
            if expired_or_stale {
                if let Some(s) = st.live.remove(&id).map(|e| e.session) {
                    stale.push(s);
                }
                continue;
            }
            let checkout_id = st.next_checkout;
            st.next_checkout = st.next_checkout.wrapping_add(1);
            let entry = st.live.get_mut(&id).expect("checked live entry");
            entry.state = LiveState::CheckedOut {
                checkout_id,
                closing: false,
            };
            return Some(Checkout {
                session: Arc::clone(&entry.session),
                generation,
                session_id: id,
                checkout_id,
                pool: Weak::clone(&self.this),
                armed: true,
            });
        }
        None
    }

    fn checkout_or_claim_closing_wait(&self) -> CheckoutAttempt {
        if self.config.disable_reuse {
            let st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            return CheckoutAttempt::Dial(st.generation);
        }
        let mut stale = Vec::new();
        let out = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(c) = self.pop_idle_locked(&mut st, &mut stale) {
                CheckoutAttempt::CheckedOut(c)
            } else if st.closing_count > st.closing_waiters {
                st.closing_waiters += 1;
                CheckoutAttempt::WaitClosing(ClosingWaitGuard(Weak::clone(&self.this)))
            } else {
                CheckoutAttempt::Dial(st.generation)
            }
        };
        for s in stale {
            spawn_close(s);
        }
        out
    }

    fn poll_closing_checkout(&self) -> std::result::Result<Option<Checkout>, usize> {
        if self.config.disable_reuse {
            let st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            return Err(st.generation);
        }
        let mut stale = Vec::new();
        let out = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(c) = self.pop_idle_locked(&mut st, &mut stale) {
                Ok(Some(c))
            } else if st.closing_count == 0 {
                Err(st.generation)
            } else {
                Ok(None)
            }
        };
        for s in stale {
            spawn_close(s);
        }
        out
    }

    fn checkout(&self) -> std::result::Result<Checkout, usize> {
        if self.config.disable_reuse {
            let st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            return Err(st.generation);
        }
        let mut stale = Vec::new();
        let out = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.pop_idle_locked(&mut st, &mut stale)
                .ok_or(st.generation)
        };
        for s in stale {
            spawn_close(s);
        }
        out
    }

    fn register_checked_out(&self, session: &Arc<Session>, generation: usize) -> Option<Checkout> {
        let session_id = session.id();
        let checkout = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if st.generation != generation
                || session.is_closed()
                || st.live.contains_key(&session_id)
            {
                return None;
            }
            let checkout_id = st.next_checkout;
            st.next_checkout = st.next_checkout.wrapping_add(1);
            st.live.insert(
                session_id,
                LiveEntry {
                    session: Arc::clone(session),
                    seq: 0,
                    idle_since: Instant::now(),
                    generation,
                    state: LiveState::CheckedOut {
                        checkout_id,
                        closing: false,
                    },
                },
            );
            Checkout {
                session: Arc::clone(session),
                generation,
                session_id,
                checkout_id,
                pool: Weak::clone(&self.this),
                armed: true,
            }
        };
        let weak = Weak::clone(&self.this);
        session.set_pool_close_notify(Box::new(move || {
            if let Some(pool) = weak.upgrade() {
                pool.unregister_session(session_id);
            }
        }));
        Some(checkout)
    }

    fn unregister_session(&self, session_id: u64) {
        let notify = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let was_closing = st
                .live
                .get(&session_id)
                .is_some_and(|e| matches!(e.state, LiveState::CheckedOut { closing: true, .. }));
            st.take_live(session_id);
            was_closing
        };
        if notify {
            self.return_notify.notify_waiters();
        }
    }

    fn mark_closing(&self, generation: usize, session_id: u64, checkout_id: u64) {
        if self.config.disable_reuse {
            return;
        }
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if st.generation != generation {
            return;
        }
        if let Some(entry) = st.live.get_mut(&session_id) {
            if let LiveState::CheckedOut {
                checkout_id: cid,
                closing,
            } = &mut entry.state
            {
                if *cid == checkout_id && !*closing {
                    *closing = true;
                    st.closing_count += 1;
                }
            }
        }
    }

    fn return_checkout(
        &self,
        generation: usize,
        session_id: u64,
        checkout_id: u64,
        session: &Arc<Session>,
    ) {
        let (to_close, parked_idle, notify) = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if st.generation != generation {
                return;
            }
            let valid = st.live.get(&session_id).is_some_and(|e| {
                matches!(
                    e.state,
                    LiveState::CheckedOut {
                        checkout_id: cid,
                        ..
                    } if cid == checkout_id
                )
            });
            if !valid {
                return;
            }
            if self.config.disable_reuse
                || session.is_closed()
                || st
                    .live
                    .get(&session_id)
                    .is_some_and(|e| e.session.is_closed())
            {
                let was_closing = st.live.get(&session_id).is_some_and(|e| {
                    matches!(e.state, LiveState::CheckedOut { closing: true, .. })
                });
                (st.take_live(session_id), false, was_closing)
            } else {
                let seq = st.next_seq;
                st.next_seq = st.next_seq.wrapping_add(1);
                let (was_closing, old_seq) = {
                    let entry = st.live.get_mut(&session_id).expect("checked above");
                    let was_closing =
                        matches!(entry.state, LiveState::CheckedOut { closing: true, .. });
                    let old_seq = entry.seq;
                    entry.seq = seq;
                    entry.idle_since = Instant::now();
                    entry.state = LiveState::Idle;
                    (was_closing, old_seq)
                };
                if was_closing {
                    st.closing_count = st.closing_count.saturating_sub(1);
                }
                if old_seq != 0 {
                    st.idle.remove(&old_seq);
                }
                st.idle.insert(seq, session_id);
                let evicted = if st.idle.len() > MAX_IDLE_SESSIONS {
                    st.idle
                        .pop_first()
                        .and_then(|(_, old_id)| st.take_live(old_id))
                } else {
                    None
                };
                self.ensure_cleanup_locked(&mut st, session);
                (evicted, true, true)
            }
        };
        if parked_idle {
            session.trim_idle_pool_return();
        }
        if notify {
            self.return_notify.notify_waiters();
        }
        if let Some(s) = to_close {
            spawn_close(s);
        }
    }

    fn discard_checkout(&self, generation: usize, session_id: u64, checkout_id: u64) {
        let (removed, notify) = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if st.generation != generation {
                return;
            }
            let valid = st.live.get(&session_id).is_some_and(|e| {
                matches!(
                    e.state,
                    LiveState::CheckedOut {
                        checkout_id: cid,
                        ..
                    } if cid == checkout_id
                )
            });
            if !valid {
                return;
            }
            let was_closing = st
                .live
                .get(&session_id)
                .is_some_and(|e| matches!(e.state, LiveState::CheckedOut { closing: true, .. }));
            (st.take_live(session_id), was_closing)
        };
        if notify {
            self.return_notify.notify_waiters();
        }
        if let Some(s) = removed {
            spawn_close(s);
        }
    }

    fn reset(&self) {
        let to_close: Vec<Arc<Session>> = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.generation = st.generation.wrapping_add(1);
            st.idle.clear();
            st.closing_count = 0;
            st.abort_cleanup_task();
            st.live.drain().map(|(_, e)| e.session).collect()
        };
        for s in to_close {
            spawn_close(s);
        }
        self.return_notify.notify_waiters();
    }

    fn counts(&self) -> (usize, usize) {
        let st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (st.live.len(), st.idle.len())
    }

    fn has_cleanup_task(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .cleanup_task
            .as_ref()
            .is_some_and(|(_, handle)| !handle.is_finished())
    }

    fn stop_cleanup_task(&self) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .abort_cleanup_task();
    }
}

/// Buffers early `OwnerEnd` callbacks fired while `open_proxy_stream_inner` is still
/// completing so settlement cannot race the post-open `checkout_generation_is_current` check.
struct OwnerEndGate {
    state: Weak<CheckoutState>,
    inner: Mutex<(bool, Option<OwnerEnd>)>,
}

impl OwnerEndGate {
    fn new_open(state: &Arc<CheckoutState>) -> Arc<Self> {
        Arc::new(Self {
            state: Arc::downgrade(state),
            inner: Mutex::new((true, None)),
        })
    }

    fn fire(&self, end: OwnerEnd) {
        let settle = {
            let mut g = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if g.0 {
                g.1 = Some(end);
                None
            } else {
                Some(end)
            }
        };
        if let Some(end) = settle {
            self.settle(end);
        }
    }

    fn close_open_window(&self) {
        let pending = {
            let mut g = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            g.0 = false;
            g.1.take()
        };
        if let Some(end) = pending {
            self.settle(end);
        }
    }

    fn settle(&self, end: OwnerEnd) {
        let Some(state) = self.state.upgrade() else {
            return;
        };
        match end {
            OwnerEnd::LocalFinCommitted | OwnerEnd::RemoteFin => {
                if state.session.is_closed() {
                    state.finish_discard_after_clean_end();
                } else {
                    state.finish_return();
                }
            }
            OwnerEnd::Discard => state.finish_discard(),
        }
    }
}

struct OwnerEndOpenWindow(Arc<OwnerEndGate>);

impl Drop for OwnerEndOpenWindow {
    fn drop(&mut self) {
        self.0.close_open_window();
    }
}

struct SessionCloseGuard(Option<Arc<Session>>);

impl SessionCloseGuard {
    fn new(session: Arc<Session>) -> Self {
        Self(Some(session))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for SessionCloseGuard {
    fn drop(&mut self) {
        if let Some(s) = self.0.take() {
            spawn_close(s);
        }
    }
}

fn parse_host_port(addr: &str) -> Result<(String, u16)> {
    if let Ok(sa) = addr.parse::<SocketAddr>() {
        return Ok((sa.ip().to_string(), sa.port()));
    }
    if let Some(rest) = addr.strip_prefix('[') {
        if let Some((host, port_part)) = rest.split_once("]:") {
            if let Ok(port) = port_part.parse::<u16>() {
                return Ok((host.to_string(), port));
            }
        }
    }
    let (host, port_str) = addr
        .rsplit_once(':')
        .ok_or_else(|| AnyTlsError::Config(format!("invalid endpoint address: {addr}")))?;
    let port = port_str
        .parse::<u16>()
        .map_err(|_| AnyTlsError::Config(format!("invalid endpoint port: {addr}")))?;
    Ok((host.to_string(), port))
}

static SEQ_COUNTER: AtomicUsize = AtomicUsize::new(1);

pub struct Client {
    password_hash: [u8; 32],
    endpoint_addr: String,
    tls: Arc<dyn TlsConnect>,
    transport_dialer: Option<Arc<dyn TransportDialer>>,
    padding: SharedPaddingFactory,
    pool: Arc<PoolInner>,
    pool_config: SessionPoolConfig,
}

impl Client {
    pub fn new(
        password: &str,
        endpoint_addr: String,
        tls: Arc<dyn TlsConnect>,
        padding: Arc<PaddingFactory>,
    ) -> Self {
        Self::with_pool_config(
            password,
            endpoint_addr,
            tls,
            padding,
            SessionPoolConfig::default(),
        )
    }

    pub fn with_pool_config(
        password: &str,
        endpoint_addr: String,
        tls: Arc<dyn TlsConnect>,
        padding: Arc<PaddingFactory>,
        pool_config: SessionPoolConfig,
    ) -> Self {
        Self {
            password_hash: hash_password(password),
            endpoint_addr,
            tls,
            transport_dialer: None,
            padding: padding.into_shared(),
            pool: PoolInner::new(pool_config),
            pool_config,
        }
    }

    pub fn set_transport_dialer(&mut self, dialer: Arc<dyn TransportDialer>) {
        self.transport_dialer = Some(dialer);
    }

    pub async fn create_proxy_stream(&self, destination: (String, u16)) -> Result<PooledStream> {
        self.create_proxy_stream_with_payload(destination, None)
            .await
    }

    pub async fn create_proxy_stream_with_payload(
        &self,
        destination: (String, u16),
        payload: Option<Bytes>,
    ) -> Result<PooledStream> {
        let checkout = self.checkout_or_dial().await?;
        let state = CheckoutState::from_checkout(Arc::downgrade(&self.pool), checkout);
        let mut open_guard = CheckoutGuard::new(Arc::clone(&state));
        let session = Arc::clone(&state.session);
        let gate = OwnerEndGate::new_open(&state);
        let cb_gate = Arc::clone(&gate);
        let _window = OwnerEndOpenWindow(gate);
        let stream = Self::open_proxy_stream_inner(
            &session,
            destination,
            payload,
            Some(Box::new(move |end| cb_gate.fire(end))),
        )
        .await?;
        if !state.checkout_generation_is_current() {
            stream.close();
            return Err(AnyTlsError::SessionClosed);
        }
        open_guard.disarm();
        Ok(PooledStream::from_checkout(stream, session, state))
    }

    pub async fn create_proxy_stream_on_tls<S>(
        &self,
        tls_stream: S,
        destination: (String, u16),
    ) -> Result<(Arc<Stream>, Arc<Session>)>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
    {
        let session = self.session_over_transport(tls_stream).await?;
        let mut guard = SessionCloseGuard::new(Arc::clone(&session));
        let stream = Self::open_proxy_stream_inner(&session, destination, None, None).await?;
        guard.disarm();
        Ok((stream, session))
    }

    async fn open_proxy_stream_inner(
        session: &Arc<Session>,
        destination: (String, u16),
        payload: Option<Bytes>,
        owner_end: Option<Box<dyn FnOnce(OwnerEnd) + Send + 'static>>,
    ) -> Result<Arc<Stream>> {
        let (addr, port) = destination;
        let mut stack_buf = [0u8; 1 + 1 + 255 + 2];
        let addr_len = if let Ok(ipv4) = addr.parse::<Ipv4Addr>() {
            stack_buf[0] = 0x01;
            stack_buf[1..5].copy_from_slice(&ipv4.octets());
            stack_buf[5..7].copy_from_slice(&port.to_be_bytes());
            7
        } else if let Ok(ipv6) = addr.parse::<Ipv6Addr>() {
            stack_buf[0] = 0x04;
            stack_buf[1..17].copy_from_slice(&ipv6.octets());
            stack_buf[17..19].copy_from_slice(&port.to_be_bytes());
            19
        } else {
            let domain_bytes = addr.as_bytes();
            if domain_bytes.len() > 255 {
                return Err(AnyTlsError::Protocol("Domain name too long".into()));
            }
            let len = domain_bytes.len();
            stack_buf[0] = 0x03;
            stack_buf[1] = len as u8;
            stack_buf[2..2 + len].copy_from_slice(domain_bytes);
            stack_buf[2 + len..4 + len].copy_from_slice(&port.to_be_bytes());
            4 + len
        };
        let addr_bytes = Bytes::copy_from_slice(&stack_buf[..addr_len]);
        session
            .open_stream_with_initial_frames(addr_bytes, payload, owner_end)
            .await
    }

    async fn checkout_or_dial(&self) -> Result<Checkout> {
        const CLOSING_RETURN_WAIT: Duration = Duration::from_millis(2);

        let generation = match self.pool.checkout_or_claim_closing_wait() {
            CheckoutAttempt::CheckedOut(c) => return Ok(c),
            CheckoutAttempt::Dial(generation) => generation,
            CheckoutAttempt::WaitClosing(_wait_guard) => {
                let deadline = Instant::now() + CLOSING_RETURN_WAIT;
                loop {
                    let notified = self.pool.return_notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    match self.pool.poll_closing_checkout() {
                        Ok(Some(c)) => return Ok(c),
                        Err(generation) => break generation,
                        Ok(None) => {}
                    }
                    if tokio::time::timeout_at(deadline, notified).await.is_err() {
                        match self.pool.checkout() {
                            Ok(c) => return Ok(c),
                            Err(generation) => break generation,
                        }
                    }
                }
            }
        };

        let dialer = self.transport_dialer.as_ref().ok_or_else(|| {
            AnyTlsError::Config("AnyTLS Client requires an installed TransportDialer".into())
        })?;
        let (host, port) = parse_host_port(&self.endpoint_addr)?;
        let raw_stream = dialer.dial(&host, port).await?;
        let tls_stream = self.tls.connect_stream(raw_stream).await?;
        let session = self.session_over_transport(tls_stream).await?;
        let mut guard = SessionCloseGuard::new(Arc::clone(&session));
        let Some(checkout) = self.pool.register_checked_out(&session, generation) else {
            return Err(AnyTlsError::SessionClosed);
        };
        guard.disarm();
        Ok(checkout)
    }

    async fn session_over_transport<S>(&self, tls_stream: S) -> Result<Arc<Session>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
    {
        let (reader, mut writer) = tokio::io::split(tls_stream);
        let padding = self.padding.load();
        send_authentication(&mut writer, &self.password_hash, &padding).await?;

        let heartbeat =
            (!self.pool_config.check_interval.is_zero()).then(|| SessionHeartbeatConfig {
                interval: self.pool_config.check_interval,
                timeout: self.pool_config.check_interval.saturating_mul(2),
            });
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            self.padding.clone(),
            heartbeat,
        ));
        session.set_seq(SEQ_COUNTER.fetch_add(1, Ordering::Relaxed) as u64);
        Arc::clone(&session).start_client().await?;
        Ok(session)
    }

    pub fn reset_sessions(&self) {
        self.pool.reset();
    }

    pub fn session_pool_counts(&self) -> (usize, usize) {
        self.pool.counts()
    }

    pub fn pool_config(&self) -> &SessionPoolConfig {
        &self.pool_config
    }

    pub fn has_cleanup_task(&self) -> bool {
        self.pool.has_cleanup_task()
    }

    pub async fn stop_session_pool_cleanup(&self) {
        self.pool.stop_cleanup_task();
    }
}

pub struct PooledStream {
    stream: Arc<Stream>,
    session: Arc<Session>,
    state: Arc<CheckoutState>,
    guard: Option<CheckoutGuard>,
    close_wait: Option<Pin<Box<dyn Future<Output = ()> + Send + Sync>>>,
}

impl PooledStream {
    fn from_checkout(
        stream: Arc<Stream>,
        session: Arc<Session>,
        state: Arc<CheckoutState>,
    ) -> Self {
        Self {
            stream,
            session,
            state: Arc::clone(&state),
            guard: Some(CheckoutGuard::new(state)),
            close_wait: None,
        }
    }

    fn wait_for_checkout_done(
        state: Arc<CheckoutState>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + Sync>> {
        Box::pin(async move {
            let notified = state.done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !state.is_completed() {
                notified.await;
            }
        })
    }

    pub fn id(&self) -> u32 {
        self.stream.id()
    }

    pub fn stream(&self) -> &Arc<Stream> {
        &self.stream
    }

    fn shutdown_result(&self) -> io::Result<()> {
        if self.state.lease_shutdown_succeeded() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "session checkout discarded before shutdown completed",
            ))
        }
    }

    pub fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.state.is_completed() {
            return Poll::Ready(self.shutdown_result());
        }
        self.state.mark_closing();
        self.stream.close();
        let wait = self
            .close_wait
            .get_or_insert_with(|| Self::wait_for_checkout_done(Arc::clone(&self.state)));
        match wait.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(()) => {
                self.close_wait = None;
                Poll::Ready(self.shutdown_result())
            }
        }
    }

    pub fn start_close(&mut self) {
        self.state.mark_closing();
        self.stream.close();
        let Some(guard) = self.guard.take() else {
            return;
        };
        let Some(state) = guard.state_arc() else {
            return;
        };
        let handle = self
            .session
            .runtime_handle()
            .cloned()
            .or_else(|| tokio::runtime::Handle::try_current().ok());
        match handle {
            Some(handle) => {
                handle.spawn(async move {
                    let notified = state.done.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if !state.is_completed() {
                        tokio::select! {
                            biased;
                            () = notified => {}
                            () = state.session.wait_closed() => {
                                state.finish_discard();
                            }
                        }
                    }
                    drop(guard);
                });
            }
            None => drop(guard),
        }
    }

    pub async fn close(self) {
        self.state.mark_closing();
        self.stream.close();
        let notified = self.state.done.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if !self.state.is_completed() {
            notified.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    fn make_session() -> Arc<Session> {
        let (a, _b) = tokio::io::duplex(4096);
        let (r, w) = tokio::io::split(a);
        Arc::new(Session::new_client(
            r,
            w,
            PaddingFactory::default().into_shared(),
            None,
        ))
    }

    fn register_and_return_idle(pool: &Arc<PoolInner>, session: &Arc<Session>) {
        let mut c = pool.register_checked_out(session, 1).unwrap();
        let gen = c.generation;
        let sid = c.session_id;
        let cid = c.checkout_id;
        c.disarm();
        pool.return_checkout(gen, sid, cid, session);
    }

    #[test]
    fn non_tokio_construction_and_drop_marks_closed_without_panicking() {
        let pool = PoolInner::new(SessionPoolConfig::default());
        let sess = make_session();
        let c = pool.register_checked_out(&sess, 1).unwrap();
        drop(c);
        assert!(
            sess.is_closed(),
            "off-runtime Checkout drop must mark session closed"
        );
        assert_eq!(pool.counts(), (0, 0));
    }

    #[test]
    fn parse_host_port_handles_ipv4_domain_and_bracketed_or_scoped_ipv6() {
        assert_eq!(
            parse_host_port("192.0.2.1:443").unwrap(),
            ("192.0.2.1".to_string(), 443)
        );
        assert_eq!(
            parse_host_port("example.com:8443").unwrap(),
            ("example.com".to_string(), 8443)
        );
        assert_eq!(
            parse_host_port("[2001:db8::1]:443").unwrap(),
            ("2001:db8::1".to_string(), 443)
        );
        assert_eq!(
            parse_host_port("[fe80::1%en0]:443").unwrap(),
            ("fe80::1%en0".to_string(), 443)
        );
        assert!(parse_host_port("missing-port").is_err());
        assert!(parse_host_port("example.com:99999").is_err());
    }

    #[tokio::test]
    async fn exclusive_checkout_removes_from_idle_and_lifo_reuses_newest_first() {
        let pool = PoolInner::new(SessionPoolConfig::default());
        let s1 = make_session();
        let s2 = make_session();
        register_and_return_idle(&pool, &s1);
        register_and_return_idle(&pool, &s2);
        assert_eq!(pool.counts(), (2, 2));

        let mut c_newest = pool.checkout().unwrap();
        assert_eq!(
            c_newest.session_id,
            s2.id(),
            "LIFO must hand out newest idle session"
        );
        assert_eq!(pool.counts(), (2, 1));

        let mut c_oldest = pool.checkout().unwrap();
        assert_eq!(c_oldest.session_id, s1.id());
        assert_eq!(pool.counts(), (2, 0));
        assert!(
            pool.checkout().is_err(),
            "third checkout must miss while both are leased"
        );

        let (g1, id1, cid1) = (
            c_oldest.generation,
            c_oldest.session_id,
            c_oldest.checkout_id,
        );
        c_oldest.disarm();
        pool.return_checkout(g1, id1, cid1, &s1);

        let (g2, id2, cid2) = (
            c_newest.generation,
            c_newest.session_id,
            c_newest.checkout_id,
        );
        c_newest.disarm();
        pool.return_checkout(g2, id2, cid2, &s2);
        pool.stop_cleanup_task();
    }

    #[tokio::test]
    async fn stale_or_duplicate_return_cannot_clobber_subsequent_checkout() {
        let pool = PoolInner::new(SessionPoolConfig::default());
        let s = make_session();
        let mut c1 = pool.register_checked_out(&s, 1).unwrap();
        let (gen1, sid, cid1) = (c1.generation, c1.session_id, c1.checkout_id);
        c1.disarm();

        pool.return_checkout(gen1, sid, cid1, &s);
        // Duplicate return with same checkout_id is a no-op.
        pool.return_checkout(gen1, sid, cid1, &s);
        assert_eq!(pool.counts(), (1, 1));

        // Re-checkout gets cid2; stale return/discard with cid1 must be ignored!
        let mut c2 = pool.checkout().unwrap();
        assert_ne!(c2.checkout_id, cid1);
        pool.return_checkout(gen1, sid, cid1, &s);
        pool.discard_checkout(gen1, sid, cid1);
        assert_eq!(
            pool.counts(),
            (1, 0),
            "stale cid1 must not return or discard active cid2"
        );
        assert!(!s.is_closed());

        c2.disarm();
        pool.discard_checkout(c2.generation, sid, c2.checkout_id);
        tokio::task::yield_now().await;
        assert!(s.is_closed());
        assert_eq!(pool.counts(), (0, 0));
    }

    #[tokio::test]
    async fn async_session_close_immediately_unregisters_from_live_and_idle() {
        let pool = PoolInner::new(SessionPoolConfig {
            check_interval: Duration::ZERO,
            ..Default::default()
        });
        let s_idle = make_session();
        let s_leased = make_session();
        register_and_return_idle(&pool, &s_idle);
        let mut c_leased = pool.register_checked_out(&s_leased, 1).unwrap();
        assert_eq!(pool.counts(), (2, 1));

        s_idle.close().await.unwrap();
        assert_eq!(
            pool.counts(),
            (1, 0),
            "closed idle session must unregister immediately"
        );

        s_leased.close().await.unwrap();
        assert_eq!(
            pool.counts(),
            (0, 0),
            "closed leased session must unregister immediately"
        );
        c_leased.disarm();
    }

    #[tokio::test]
    async fn reset_closes_all_sessions_and_rejects_straddling_in_flight_dials() {
        let pool = PoolInner::new(SessionPoolConfig::default());
        let s_idle = make_session();
        let s_leased = make_session();
        register_and_return_idle(&pool, &s_idle);
        let mut c_leased = pool.register_checked_out(&s_leased, 1).unwrap();
        let pre_reset_gen = 1;

        pool.reset();
        assert_eq!(pool.counts(), (0, 0));
        tokio::time::timeout(Duration::from_secs(1), async {
            s_idle.wait_closed().await;
            s_leased.wait_closed().await;
        })
        .await
        .unwrap();

        // A dial that captured generation 1 before `reset()` must be rejected upon registration.
        let s_straddling = make_session();
        assert!(pool
            .register_checked_out(&s_straddling, pre_reset_gen)
            .is_none());

        // Stale lease return from generation 1 is ignored.
        let cid = c_leased.checkout_id;
        c_leased.disarm();
        pool.return_checkout(pre_reset_gen, s_leased.id(), cid, &s_leased);
        assert_eq!(pool.counts(), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn checkout_evicts_expired_idle_sessions_promptly_even_before_reaper_tick() {
        let pool = PoolInner::new(SessionPoolConfig {
            check_interval: Duration::from_secs(300),
            idle_timeout: Duration::from_secs(10),
            min_idle_sessions: 0,
            disable_reuse: false,
        });
        let s1 = make_session();
        register_and_return_idle(&pool, &s1);
        assert_eq!(pool.counts(), (1, 1));

        tokio::time::advance(Duration::from_secs(11)).await;
        assert!(
            pool.checkout().is_err(),
            "expired session must be evicted on checkout even before check_interval fires"
        );
        assert_eq!(pool.counts(), (0, 0));
        tokio::task::yield_now().await;
        assert!(s1.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn checkout_with_min_idle_retains_newest_and_evicts_surplus_expired() {
        let pool = PoolInner::new(SessionPoolConfig {
            check_interval: Duration::from_secs(300),
            idle_timeout: Duration::from_secs(10),
            min_idle_sessions: 1,
            disable_reuse: false,
        });
        let s_old = make_session();
        let s_new = make_session();
        register_and_return_idle(&pool, &s_old);
        tokio::time::advance(Duration::from_secs(2)).await;
        register_and_return_idle(&pool, &s_new);

        // Both expire, but `min_idle_sessions = 1` must keep `s_new` and evict `s_old`!
        tokio::time::advance(Duration::from_secs(15)).await;
        let mut picked = pool
            .checkout()
            .expect("min_idle=1 must retain newest session across idle_timeout");
        assert_eq!(picked.session_id, s_new.id());
        assert_eq!(pool.counts(), (1, 0));
        tokio::task::yield_now().await;
        assert!(
            s_old.is_closed(),
            "older surplus expired session must close"
        );
        assert!(!s_new.is_closed());

        picked.disarm();
        pool.discard_checkout(picked.generation, picked.session_id, picked.checkout_id);
    }

    #[tokio::test(start_paused = true)]
    async fn lazy_reaper_starts_on_idle_evicts_at_timeout_and_stops_when_idle_empties() {
        let pool = PoolInner::new(SessionPoolConfig {
            check_interval: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(10),
            min_idle_sessions: 0,
            disable_reuse: false,
        });
        assert!(!pool.has_cleanup_task());

        let s = make_session();
        register_and_return_idle(&pool, &s);
        assert!(pool.has_cleanup_task());

        tokio::time::advance(Duration::from_secs(6)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            pool.counts(),
            (1, 1),
            "still within 10s idle_timeout at t=6s"
        );

        tokio::time::advance(Duration::from_secs(5)).await;
        tokio::task::yield_now().await;
        assert_eq!(pool.counts(), (0, 0), "evicted at t=10s sweep");
        tokio::task::yield_now().await;
        assert!(s.is_closed());
        assert!(
            !pool.has_cleanup_task(),
            "reaper must self-exit once idle is empty"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn zero_idle_timeout_allows_reaper_and_checkout_to_evict_immediately() {
        let pool = PoolInner::new(SessionPoolConfig {
            check_interval: Duration::from_secs(5),
            idle_timeout: Duration::ZERO,
            min_idle_sessions: 0,
            disable_reuse: false,
        });
        let s = make_session();
        register_and_return_idle(&pool, &s);
        assert!(pool.has_cleanup_task());
        assert!(
            pool.checkout().is_err(),
            "idle_timeout=0 must expire immediately on checkout"
        );
        tokio::task::yield_now().await;
        assert!(s.is_closed());
    }

    #[tokio::test]
    async fn disable_reuse_bypasses_idle_and_closes_session_on_return() {
        let pool = PoolInner::new(SessionPoolConfig {
            disable_reuse: true,
            ..Default::default()
        });
        let s = make_session();
        let mut c = pool.register_checked_out(&s, 1).unwrap();
        let (gen, sid, cid) = (c.generation, c.session_id, c.checkout_id);
        c.disarm();
        pool.return_checkout(gen, sid, cid, &s);

        assert_eq!(pool.counts(), (0, 0));
        assert!(!pool.has_cleanup_task());
        tokio::time::timeout(Duration::from_secs(1), s.wait_closed())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn max_idle_sessions_cap_evicts_oldest_when_surplus_returned() {
        let pool = PoolInner::new(SessionPoolConfig {
            check_interval: Duration::ZERO,
            ..Default::default()
        });
        let mut sessions = Vec::new();
        for _ in 0..=MAX_IDLE_SESSIONS {
            let s = make_session();
            register_and_return_idle(&pool, &s);
            sessions.push(s);
        }
        assert_eq!(pool.counts(), (MAX_IDLE_SESSIONS, MAX_IDLE_SESSIONS));
        tokio::time::timeout(Duration::from_secs(1), sessions[0].wait_closed())
            .await
            .expect("oldest session exceeding MAX_IDLE_SESSIONS must be evicted and closed");
        assert!(!sessions[MAX_IDLE_SESSIONS].is_closed());
    }

    #[tokio::test]
    async fn closing_wait_rendezvous_hands_returning_session_to_waiting_dialer() {
        let pool = PoolInner::new(SessionPoolConfig::default());
        let s = make_session();
        let mut c1 = pool.register_checked_out(&s, 1).unwrap();
        let (gen, sid, cid) = (c1.generation, c1.session_id, c1.checkout_id);
        c1.disarm();

        pool.mark_closing(gen, sid, cid);
        // First contender sees closing_count=1 > closing_waiters=0 -> claims WaitClosing.
        let attempt1 = pool.checkout_or_claim_closing_wait();
        assert!(matches!(attempt1, CheckoutAttempt::WaitClosing(_)));
        // Second contender sees closing_count=1 == closing_waiters=1 -> goes straight to Dial.
        let attempt2 = pool.checkout_or_claim_closing_wait();
        assert!(matches!(attempt2, CheckoutAttempt::Dial(1)));

        pool.return_checkout(gen, sid, cid, &s);
        let picked = pool
            .poll_closing_checkout()
            .unwrap()
            .expect("returned session picked");
        assert_eq!(picked.session_id, sid);
        drop(attempt1);
        drop(picked);
    }

    struct PassThroughTls;
    impl TlsConnect for PassThroughTls {
        fn connect_stream(
            &self,
            stream: Box<dyn crate::Stream>,
        ) -> crate::anytls::TlsConnectFuture<'_> {
            Box::pin(async move { Ok(stream) })
        }
    }

    struct SinkDialer {
        dials: Arc<AtomicUsize>,
    }

    impl TransportDialer for SinkDialer {
        fn dial<'a>(
            &'a self,
            _host: &'a str,
            _port: u16,
        ) -> crate::anytls::TransportDialFuture<'a> {
            Box::pin(async move {
                self.dials.fetch_add(1, Ordering::SeqCst);
                let (cli, mut srv) = tokio::io::duplex(64 * 1024);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = srv.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                    }
                });
                Ok(Box::new(cli) as Box<dyn crate::Stream>)
            })
        }
    }

    #[tokio::test]
    async fn client_without_transport_dialer_fails_loudly_without_direct_fallback() {
        let client = Client::new(
            "secret",
            "example.com:443".to_string(),
            Arc::new(PassThroughTls),
            PaddingFactory::default(),
        );
        let res = client
            .create_proxy_stream(("example.com".to_string(), 80))
            .await;
        assert!(matches!(res, Err(AnyTlsError::Config(_))));
    }

    #[tokio::test]
    async fn client_pooled_stream_reuses_across_close_and_unpooled_on_tls_stays_isolated() {
        let dials = Arc::new(AtomicUsize::new(0));
        let mut client = Client::new(
            "secret",
            "[2001:db8::1]:443".to_string(),
            Arc::new(PassThroughTls),
            PaddingFactory::default(),
        );
        client.set_transport_dialer(Arc::new(SinkDialer {
            dials: Arc::clone(&dials),
        }));

        let s1 = client
            .create_proxy_stream(("example.com".to_string(), 443))
            .await
            .unwrap();
        assert_eq!(dials.load(Ordering::SeqCst), 1);
        assert_eq!(client.session_pool_counts(), (1, 0));
        s1.close().await;
        assert_eq!(client.session_pool_counts(), (1, 1));

        let s2 = client
            .create_proxy_stream(("192.0.2.10".to_string(), 80))
            .await
            .unwrap();
        assert_eq!(
            dials.load(Ordering::SeqCst),
            1,
            "must reuse warm idle session"
        );

        // `create_proxy_stream_on_tls` never enters the pool (`D5`).
        let (relay_cli, mut relay_srv) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok(n) = relay_srv.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
        });
        let (_unpooled_stream, unpooled_sess) = client
            .create_proxy_stream_on_tls(relay_cli, ("2001:db8::2".to_string(), 443))
            .await
            .unwrap();
        assert_eq!(client.session_pool_counts(), (1, 0));
        unpooled_sess.close().await.unwrap();
        s2.close().await;
        client.stop_session_pool_cleanup().await;
    }

    #[tokio::test]
    async fn return_checkout_trims_surplus_write_slabs_and_close_clears_all() {
        use crate::anytls::session::StreamIo;
        use bytes::BytesMut;

        let pool = PoolInner::new(SessionPoolConfig {
            check_interval: Duration::ZERO,
            ..Default::default()
        });
        let (sess_io, mut peer) = tokio::io::duplex(512 * 1024);
        let (r, w) = tokio::io::split(sess_io);
        let sess = Arc::new(Session::new_server(r, w, PaddingFactory::default()));
        let writer = Arc::clone(&sess);
        tokio::spawn(async move {
            let _ = writer.process_stream_data().await;
        });
        tokio::spawn(async move {
            let mut sink = [0u8; 16 * 1024];
            while let Ok(n) = peer.read(&mut sink).await {
                if n == 0 {
                    break;
                }
            }
        });

        let mut checkout = pool.register_checked_out(&sess, 1).unwrap();
        let (stream, _) = sess.open_stream().await.unwrap();
        let mut io = StreamIo::new(Arc::clone(&stream));
        let slabs: Vec<BytesMut> = (0..6)
            .map(|_| {
                let mut b = BytesMut::with_capacity(64 * 1024);
                b.resize(7 + 1024, 0);
                b[7..].fill(0x44);
                b
            })
            .collect();
        for slab in slabs {
            let mut slot = Some(slab);
            std::future::poll_fn(|cx| io.poll_write_bytes_data(cx, &mut slot))
                .await
                .unwrap();
        }
        std::future::poll_fn(|cx| io.poll_flush_data(cx))
            .await
            .unwrap();
        assert_eq!(sess.pooled_write_slab_count(), 6);

        let (gen, sid, cid) = (
            checkout.generation,
            checkout.session_id,
            checkout.checkout_id,
        );
        checkout.disarm();
        pool.return_checkout(gen, sid, cid, &sess);
        assert_eq!(
            sess.pooled_write_slab_count(),
            2,
            "returning a session to idle must immediately cap retained TX slabs to 2"
        );

        sess.close().await.unwrap();
        assert_eq!(sess.pooled_write_slab_count(), 0);
    }
}
