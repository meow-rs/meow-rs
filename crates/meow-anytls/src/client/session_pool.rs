//! Exclusive checkout-and-return session pool (issue #1015).

use crate::session::Session;
use meow_common::atomic::Uint;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, Weak};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::{Duration, Instant, MissedTickBehavior, interval_at};
use tracing::{field, info_span};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionPoolConfig {
    /// Interval for checking idle sessions (default: 30s)
    pub check_interval: Duration,

    /// Idle timeout for sessions (default: 30s)
    pub idle_timeout: Duration,

    /// Minimum number of idle sessions to keep across idle timeouts (default: 0)
    pub min_idle_sessions: usize,

    /// Disable session reuse so every stream dials and closes its own session (default: false)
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
    generation: Uint,
    state: LiveState,
}

struct PoolState {
    generation: Uint,
    /// All managed sessions keyed by [`Session::id`].
    live: HashMap<u64, LiveEntry>,
    /// Idle sessions only, ordered by return seq (newest last).
    idle: BTreeMap<u64, u64>,
    closing_count: usize,
    closing_waiters: usize,
    next_seq: u64,
    next_checkout: u64,
    cleanup_id: u64,
    cleanup_task: Option<(u64, JoinHandle<()>)>,
}

impl PoolState {
    /// Remove `session_id` from `live` and its `seq` slot from `idle`.
    /// O(log n) via `LiveEntry::seq`; do not scan `idle` with `retain`.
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

    fn abort_cleanup_task(&mut self) -> bool {
        if let Some((_, handle)) = self.cleanup_task.take() {
            handle.abort();
            true
        } else {
            false
        }
    }
}

pub(crate) struct PoolInner {
    state: Mutex<PoolState>,
    config: SessionPoolConfig,
    this: Weak<PoolInner>,
    return_notify: Notify,
}

pub(crate) struct ClosingWaitGuard(Weak<PoolInner>);

impl Drop for ClosingWaitGuard {
    fn drop(&mut self) {
        if let Some(pool) = self.0.upgrade() {
            let mut state = pool.state.lock().unwrap();
            state.closing_waiters = state.closing_waiters.saturating_sub(1);
        }
    }
}

pub(crate) enum CheckoutAttempt {
    CheckedOut(Checkout),
    WaitClosing(ClosingWaitGuard),
    Dial(Uint),
}

/// Identity of one exclusive checkout.
pub struct Checkout {
    session: Arc<Session>,
    generation: Uint,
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

/// Shared checkout identity used by the open-window guard and owner-end
/// callback. Completing return or discard is a no-op for late duplicates.
/// `taken` claims the one-shot; `settled` publishes the lease shutdown
/// outcome only after the pool transition so waiters cannot observe
/// completion before idle insert / discard.
pub(crate) struct CheckoutState {
    pool: Weak<PoolInner>,
    generation: Uint,
    session_id: u64,
    checkout_id: u64,
    session: Arc<Session>,
    taken: AtomicBool,
    closing_marked: AtomicBool,
    settled: AtomicU8,
    done: Notify,
    /// Test hook: park [`finish_return`](Self::finish_return) after `taken`
    /// and before `return_checkout`.
    #[cfg(test)]
    return_hold: std::sync::Mutex<Option<(Arc<std::sync::Barrier>, std::sync::mpsc::Receiver<()>)>>,
}

impl CheckoutState {
    pub(crate) fn from_checkout(pool: Weak<PoolInner>, mut checkout: Checkout) -> Arc<Self> {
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
            #[cfg(test)]
            return_hold: std::sync::Mutex::new(None),
        })
    }

    /// Park the next [`finish_return`](Self::finish_return) after `taken`
    /// until `release` fires, after the `entered` barrier.
    #[cfg(test)]
    pub(crate) fn hold_finish_return(
        &self,
        entered: Arc<std::sync::Barrier>,
        release: std::sync::mpsc::Receiver<()>,
    ) {
        *self.return_hold.lock().unwrap() = Some((entered, release));
    }

    pub(crate) fn session(&self) -> &Arc<Session> {
        &self.session
    }

    /// Idempotent.
    pub(crate) fn mark_closing(&self) {
        if self.taken.load(Ordering::Acquire) || self.closing_marked.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(pool) = self.pool.upgrade() {
            pool.mark_closing(self.generation, self.session_id, self.checkout_id);
        }
    }

    pub(crate) fn done(&self) -> &Notify {
        &self.done
    }

    pub(crate) fn is_completed(&self) -> bool {
        self.settled.load(Ordering::SeqCst) != CHECKOUT_UNSETTLED
    }

    pub(crate) fn lease_shutdown_succeeded(&self) -> bool {
        self.settled.load(Ordering::SeqCst) == CHECKOUT_CLEAN
    }

    pub(crate) fn checkout_is_current(&self) -> bool {
        self.pool.upgrade().is_some_and(|pool| {
            pool.checkout_is_current(self.generation, self.session_id, self.checkout_id)
        })
    }

    /// Whether this checkout belongs to the pool generation that owned it.
    /// Session-close unregisters the live entry before a deferred handoff can
    /// run; reset, by contrast, linearizes by bumping the generation.
    pub(crate) fn checkout_generation_is_current(&self) -> bool {
        self.pool
            .upgrade()
            .is_some_and(|pool| pool.generation_is_current(self.generation))
    }

    pub(crate) fn finish_return(&self) {
        if self.taken.swap(true, Ordering::SeqCst) {
            return;
        }
        #[cfg(test)]
        {
            let hold = self.return_hold.lock().unwrap().take();
            if let Some((entered, release)) = hold {
                entered.wait();
                let _ = release.recv();
            }
        }
        if let Some(pool) = self.pool.upgrade() {
            pool.return_checkout(
                self.generation,
                self.session_id,
                self.checkout_id,
                &self.session,
            );
        }
        self.settled.store(CHECKOUT_CLEAN, Ordering::SeqCst);
        self.done.notify_waiters();
    }

    pub(crate) fn finish_discard(&self) {
        self.finish_discard_with_outcome(CHECKOUT_BROKEN);
    }

    /// Discard the session without poisoning the lease outcome: the owner's
    /// FIN already committed (or the peer ended first), but the session is
    /// no longer reusable.
    pub(crate) fn finish_discard_after_clean_end(&self) {
        self.finish_discard_with_outcome(CHECKOUT_CLEAN);
    }

    fn finish_discard_with_outcome(&self, outcome: u8) {
        if self.taken.swap(true, Ordering::SeqCst) {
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
}

/// SessionPool manages exclusive session checkouts with automatic idle cleanup.
pub struct SessionPool {
    inner: Arc<PoolInner>,
}

impl Default for SessionPool {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionPool {
    pub fn new() -> Self {
        Self::with_config(SessionPoolConfig::default())
    }

    pub fn with_config(config: SessionPoolConfig) -> Self {
        let inner = Arc::new_cyclic(|weak| PoolInner {
            state: Mutex::new(PoolState {
                generation: 0,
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
            this: weak.clone(),
            return_notify: Notify::new(),
        });
        Self { inner }
    }

    pub(crate) fn inner(&self) -> &Arc<PoolInner> {
        &self.inner
    }

    #[cfg(test)]
    pub fn next_seq(&self) -> u64 {
        let mut state = self.inner.state.lock().unwrap();
        let seq = state.next_seq;
        state.next_seq = state.next_seq.wrapping_add(1);
        seq
    }

    /// Current pool generation. Capture it as a dial ticket when checkout
    /// misses; a session whose dial straddles a [`reset`](Self::reset) is
    /// never registered.
    #[cfg(test)]
    pub fn generation(&self) -> Uint {
        self.inner.state.lock().unwrap().generation
    }

    /// Close every managed session — idle and in-use — so the next stream
    /// dials a fresh connection. Called when the host's outbound-interface
    /// binding changes (meow-rs issue #695).
    ///
    /// Linearization is the generation bump plus live drain under the pool
    /// lock. Close itself runs outside the lock.
    pub fn reset(&self) {
        let stale = self.inner.take_all(true);
        tracing::debug!("[SessionPool] Reset: closing {} sessions", stale.len());
        for session in stale {
            spawn_close(session);
        }
    }

    /// Take the newest idle session and mark it `CheckedOut`. `Err(generation)`
    /// is the dial ticket captured in the same critical section.
    pub fn checkout(&self) -> Result<Checkout, Uint> {
        self.inner.checkout()
    }

    pub(crate) fn checkout_or_claim_closing_wait(&self) -> CheckoutAttempt {
        self.inner.checkout_or_claim_closing_wait()
    }

    pub(crate) fn poll_closing_checkout(&self) -> Result<Option<Checkout>, Uint> {
        self.inner.poll_closing_checkout()
    }

    pub(crate) fn return_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.inner.return_notify.notified()
    }

    /// Register a newly dialled session as `CheckedOut` only. Returns `None`
    /// (caller must close) if a reset ran, the session is already closed, or
    /// close won the register race.
    pub fn register_checked_out(
        &self,
        session: Arc<Session>,
        generation: Uint,
    ) -> Option<Checkout> {
        let checkout = self
            .inner
            .register_checked_out(Arc::clone(&session), generation)?;
        let inner = Arc::downgrade(&self.inner);
        let session_id = checkout.session_id;
        session.set_pool_close_notify(Box::new(move || {
            if let Some(inner) = inner.upgrade() {
                inner.unregister_session(session_id);
            }
        }));
        if session.is_closed() {
            self.inner.unregister_session(session_id);
            return None;
        }
        tracing::debug!("[SessionPool] Registered checked-out session (id={session_id})");
        Some(checkout)
    }

    /// Return a matching healthy checkout to idle. Stale/duplicate calls are
    /// no-ops. A matching but unhealthy checkout is unregistered and closed.
    #[cfg(test)]
    pub fn return_checkout(&self, checkout: &Checkout) {
        self.inner.return_checkout(
            checkout.generation,
            checkout.session_id,
            checkout.checkout_id,
            &checkout.session,
        );
    }

    /// Unregister a matching checkout and close that session. Stale/duplicate
    /// calls are no-ops and do not close a later checkout of the same session.
    #[cfg(test)]
    pub fn discard_checkout(&self, checkout: &Checkout) {
        self.inner.discard_checkout(
            checkout.generation,
            checkout.session_id,
            checkout.checkout_id,
        );
    }

    #[cfg(test)]
    pub fn idle_count(&self) -> usize {
        self.inner.idle_count()
    }

    #[cfg(test)]
    pub fn live_count(&self) -> usize {
        self.inner.live_count()
    }

    pub fn idle_len(&self) -> usize {
        self.inner.idle_count()
    }

    pub fn live_len(&self) -> usize {
        self.inner.live_count()
    }

    pub fn has_cleanup_task(&self) -> bool {
        self.inner.has_cleanup_task()
    }

    #[cfg(test)]
    pub async fn cleanup_expired(&self) {
        self.inner.sweep_expired(None);
    }

    pub async fn stop_cleanup_task(&self) {
        self.inner.stop_cleanup_task();
    }
}

impl Drop for SessionPool {
    fn drop(&mut self) {
        let remaining = self.inner.take_all(true);
        for session in remaining {
            spawn_close(session);
        }
    }
}

impl PoolInner {
    fn pop_idle_locked(
        &self,
        state: &mut PoolState,
        stale: &mut Vec<Arc<Session>>,
    ) -> Option<Checkout> {
        if state.idle.is_empty() {
            return None;
        }
        let now = Instant::now();
        let generation = state.generation;
        let timeout = self.config.idle_timeout;
        let min_idle = self.config.min_idle_sessions;
        if min_idle > 0 && state.idle.len() > min_idle {
            // `return_checkout` assigns monotonic `seq` and `idle_since` under
            // the pool mutex, so if the oldest idle entry is open and fresh,
            // no entry in `state.idle` can be expired.
            let oldest_fresh = state
                .idle
                .first_key_value()
                .and_then(|(_, session_id)| state.live.get(session_id))
                .is_some_and(|entry| {
                    !entry.session.is_closed()
                        && entry.generation == generation
                        && now.duration_since(entry.idle_since) < timeout
                });
            if !oldest_fresh {
                self.evict_expired_locked(state, now, stale);
            }
        }
        let enforce_expiry_on_pop = min_idle == 0;
        loop {
            let (seq, session_id) = state.idle.iter().next_back().map(|(&s, &id)| (s, id))?;
            state.idle.remove(&seq);
            let expired_or_stale = match state.live.get(&session_id) {
                Some(entry) => {
                    if entry.session.is_closed() || entry.generation != generation {
                        true
                    } else if enforce_expiry_on_pop {
                        let idle_for = now.duration_since(entry.idle_since);
                        if idle_for >= timeout {
                            tracing::debug!(
                                "[SessionPool] Evicting expired idle session on checkout (id={session_id}, idle_for={:.1}s)",
                                idle_for.as_secs_f64()
                            );
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                }
                None => continue,
            };
            if expired_or_stale {
                if let Some(entry) = state.live.remove(&session_id) {
                    stale.push(entry.session);
                }
                continue;
            }
            let checkout_id = state.next_checkout;
            state.next_checkout = state.next_checkout.wrapping_add(1);
            let entry = state.live.get_mut(&session_id).expect("live entry");
            entry.state = LiveState::CheckedOut {
                checkout_id,
                closing: false,
            };
            tracing::debug!("[SessionPool] Checking out idle session (id={session_id})");
            return Some(Checkout {
                session: Arc::clone(&entry.session),
                generation,
                session_id,
                checkout_id,
                pool: self.this.clone(),
                armed: true,
            });
        }
    }

    fn checkout(&self) -> Result<Checkout, Uint> {
        if self.config.disable_reuse {
            return Err(self.state.lock().unwrap().generation);
        }
        let mut stale = Vec::new();
        let result = {
            let mut state = self.state.lock().unwrap();
            self.pop_idle_locked(&mut state, &mut stale)
                .ok_or(state.generation)
        };
        for session in stale {
            spawn_close(session);
        }
        result
    }

    fn checkout_or_claim_closing_wait(&self) -> CheckoutAttempt {
        if self.config.disable_reuse {
            return CheckoutAttempt::Dial(self.state.lock().unwrap().generation);
        }
        let mut stale = Vec::new();
        let result = {
            let mut state = self.state.lock().unwrap();
            if let Some(checkout) = self.pop_idle_locked(&mut state, &mut stale) {
                CheckoutAttempt::CheckedOut(checkout)
            } else if state.closing_count > state.closing_waiters {
                state.closing_waiters += 1;
                CheckoutAttempt::WaitClosing(ClosingWaitGuard(self.this.clone()))
            } else {
                CheckoutAttempt::Dial(state.generation)
            }
        };
        for session in stale {
            spawn_close(session);
        }
        result
    }

    fn poll_closing_checkout(&self) -> Result<Option<Checkout>, Uint> {
        if self.config.disable_reuse {
            return Err(self.state.lock().unwrap().generation);
        }
        let mut stale = Vec::new();
        let result = {
            let mut state = self.state.lock().unwrap();
            if let Some(checkout) = self.pop_idle_locked(&mut state, &mut stale) {
                Ok(Some(checkout))
            } else if state.closing_count == 0 {
                Err(state.generation)
            } else {
                Ok(None)
            }
        };
        for session in stale {
            spawn_close(session);
        }
        result
    }

    fn register_checked_out(&self, session: Arc<Session>, generation: Uint) -> Option<Checkout> {
        let mut state = self.state.lock().unwrap();
        if generation != state.generation || session.is_closed() {
            return None;
        }
        let session_id = session.id();
        if state.live.contains_key(&session_id) {
            return None;
        }
        let checkout_id = state.next_checkout;
        state.next_checkout = state.next_checkout.wrapping_add(1);
        state.live.insert(
            session_id,
            LiveEntry {
                session: Arc::clone(&session),
                seq: 0,
                idle_since: Instant::now(),
                generation,
                state: LiveState::CheckedOut {
                    checkout_id,
                    closing: false,
                },
            },
        );
        Some(Checkout {
            session,
            generation,
            session_id,
            checkout_id,
            pool: self.this.clone(),
            armed: true,
        })
    }

    fn mark_closing(&self, generation: Uint, session_id: u64, checkout_id: u64) {
        if self.config.disable_reuse {
            return;
        }
        let mut state = self.state.lock().unwrap();
        if generation != state.generation {
            return;
        }
        if let Some(entry) = state.live.get_mut(&session_id)
            && let LiveState::CheckedOut {
                checkout_id: id,
                closing,
            } = &mut entry.state
            && *id == checkout_id
            && !*closing
        {
            *closing = true;
            state.closing_count += 1;
        }
    }

    fn ensure_cleanup_task_locked(&self, state: &mut PoolState, session: &Session) {
        if self.config.disable_reuse || self.config.check_interval.is_zero() {
            return;
        }
        if state
            .cleanup_task
            .as_ref()
            .is_some_and(|(_, handle)| !handle.is_finished())
        {
            return;
        }
        let Some(first_tick) = Instant::now().checked_add(self.config.check_interval) else {
            return;
        };
        let Some(rt) = session
            .runtime_handle()
            .cloned()
            .or_else(|| tokio::runtime::Handle::try_current().ok())
        else {
            return;
        };
        state.cleanup_id = state.cleanup_id.wrapping_add(1);
        let task_id = state.cleanup_id;
        let inner = self.this.clone();
        let check_interval = self.config.check_interval;
        let handle = rt.spawn(async move {
            let mut interval_timer = interval_at(first_tick, check_interval);
            interval_timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
            tracing::debug!(
                "[SessionPool] Cleanup task started (id={task_id}, interval={:?})",
                check_interval
            );
            loop {
                interval_timer.tick().await;
                let Some(inner) = inner.upgrade() else {
                    break;
                };
                if !inner.sweep_expired(Some(task_id)) {
                    break;
                }
            }
            tracing::debug!("[SessionPool] Cleanup task stopped (id={task_id})");
        });
        state.cleanup_task = Some((task_id, handle));
    }

    fn return_checkout(
        &self,
        generation: Uint,
        session_id: u64,
        checkout_id: u64,
        session: &Arc<Session>,
    ) {
        let (to_close, notify) = {
            let mut state = self.state.lock().unwrap();
            if generation != state.generation {
                return;
            }
            let matches = match state.live.get(&session_id) {
                Some(entry) => {
                    matches!(entry.state, LiveState::CheckedOut { checkout_id: id, .. } if id == checkout_id)
                }
                None => false,
            };
            if !matches {
                return;
            }
            if self.config.disable_reuse
                || session.is_closed()
                || state
                    .live
                    .get(&session_id)
                    .is_some_and(|e| e.session.is_closed())
            {
                let was_closing = state.live.get(&session_id).is_some_and(|e| {
                    matches!(e.state, LiveState::CheckedOut { closing: true, .. })
                });
                (state.take_live(session_id), was_closing)
            } else {
                let seq = state.next_seq;
                state.next_seq = state.next_seq.wrapping_add(1);
                let mut was_closing = false;
                if let Some(entry) = state.live.get_mut(&session_id) {
                    if matches!(entry.state, LiveState::CheckedOut { closing: true, .. }) {
                        was_closing = true;
                    }
                    entry.state = LiveState::Idle;
                    entry.idle_since = Instant::now();
                    entry.seq = seq;
                }
                if was_closing {
                    state.closing_count = state.closing_count.saturating_sub(1);
                }
                const MAX_IDLE_SESSIONS: usize = 64;
                state.idle.insert(seq, session_id);
                let evicted = if state.idle.len() > MAX_IDLE_SESSIONS {
                    state
                        .idle
                        .pop_first()
                        .and_then(|(_, old_id)| state.take_live(old_id))
                } else {
                    None
                };
                self.ensure_cleanup_task_locked(&mut state, session);
                tracing::debug!(
                    "[SessionPool] Returned session to idle (id={session_id}, idle={})",
                    state.idle.len()
                );
                (evicted, true)
            }
        };
        if notify {
            self.return_notify.notify_waiters();
        }
        if let Some(session) = to_close {
            spawn_close(session);
        }
    }

    fn discard_checkout(&self, generation: Uint, session_id: u64, checkout_id: u64) {
        let (to_close, notify) = {
            let mut state = self.state.lock().unwrap();
            if generation != state.generation {
                return;
            }
            let matches = match state.live.get(&session_id) {
                Some(entry) => {
                    matches!(entry.state, LiveState::CheckedOut { checkout_id: id, .. } if id == checkout_id)
                }
                None => false,
            };
            if !matches {
                return;
            }
            let was_closing = state
                .live
                .get(&session_id)
                .is_some_and(|e| matches!(e.state, LiveState::CheckedOut { closing: true, .. }));
            (state.take_live(session_id), was_closing)
        };
        if notify {
            self.return_notify.notify_waiters();
        }
        if let Some(session) = to_close {
            spawn_close(session);
        }
    }

    fn unregister_session(&self, session_id: u64) {
        let notify = {
            let mut state = self.state.lock().unwrap();
            let was_closing = state
                .live
                .get(&session_id)
                .is_some_and(|e| matches!(e.state, LiveState::CheckedOut { closing: true, .. }));
            state.take_live(session_id);
            was_closing
        };
        if notify {
            self.return_notify.notify_waiters();
        }
    }

    fn checkout_is_current(&self, generation: Uint, session_id: u64, checkout_id: u64) -> bool {
        let state = self.state.lock().unwrap();
        if state.generation != generation {
            return false;
        }
        match state.live.get(&session_id) {
            Some(entry) => {
                !entry.session.is_closed()
                    && matches!(entry.state, LiveState::CheckedOut { checkout_id: id, .. } if id == checkout_id)
            }
            None => false,
        }
    }

    fn generation_is_current(&self, generation: Uint) -> bool {
        self.state.lock().unwrap().generation == generation
    }

    fn take_all(&self, bump_generation: bool) -> Vec<Arc<Session>> {
        let (sessions, notify) = {
            let mut state = self.state.lock().unwrap();
            state.abort_cleanup_task();
            if bump_generation {
                state.generation = state.generation.wrapping_add(1);
            }
            let had_closing = state.closing_count > 0;
            state.closing_count = 0;
            state.idle.clear();
            (
                state.live.drain().map(|(_, e)| e.session).collect(),
                had_closing,
            )
        };
        if notify {
            self.return_notify.notify_waiters();
        }
        sessions
    }

    fn stop_cleanup_task(&self) {
        if self.state.lock().unwrap().abort_cleanup_task() {
            tracing::debug!("[SessionPool] Cleanup task stopped");
        }
    }

    fn has_cleanup_task(&self) -> bool {
        self.state
            .lock()
            .unwrap()
            .cleanup_task
            .as_ref()
            .is_some_and(|(_, handle)| !handle.is_finished())
    }

    fn idle_count(&self) -> usize {
        self.state.lock().unwrap().idle.len()
    }

    fn live_count(&self) -> usize {
        self.state.lock().unwrap().live.len()
    }

    fn evict_expired_locked(
        &self,
        state: &mut PoolState,
        now: Instant,
        stale: &mut Vec<Arc<Session>>,
    ) {
        let generation = state.generation;
        let timeout = self.config.idle_timeout;
        let min_idle = self.config.min_idle_sessions;
        let mut keep = 0usize;
        let mut remove_seqs = Vec::new();
        // Keep the sessions checkout will reuse, not the oldest expired ones.
        for (&seq, &session_id) in state.idle.iter().rev() {
            let Some(entry) = state.live.get(&session_id) else {
                remove_seqs.push(seq);
                continue;
            };
            if entry.session.is_closed() || entry.generation != generation {
                remove_seqs.push(seq);
                continue;
            }
            if now.duration_since(entry.idle_since) < timeout {
                keep += 1;
                continue;
            }
            if keep < min_idle {
                keep += 1;
                tracing::trace!(
                    "[SessionPool] Keeping expired session (id={session_id}) to maintain min_idle={min_idle}"
                );
                continue;
            }
            tracing::debug!(
                "[SessionPool] Marking session for cleanup (id={session_id}, idle_for={:.1}s)",
                now.duration_since(entry.idle_since).as_secs_f64()
            );
            remove_seqs.push(seq);
        }
        for seq in remove_seqs {
            if let Some(session_id) = state.idle.remove(&seq)
                && let Some(entry) = state.live.remove(&session_id)
            {
                stale.push(entry.session);
            }
        }
    }

    fn sweep_expired(&self, task_id: Option<u64>) -> bool {
        let now = Instant::now();
        let (to_close, keep_running) = {
            let mut state = self.state.lock().unwrap();
            if let Some(expected) = task_id
                && state.cleanup_task.as_ref().map(|(id, _)| *id) != Some(expected)
            {
                return false;
            }
            if state.idle.is_empty() {
                if task_id.is_some() {
                    state.cleanup_task = None;
                }
                return false;
            }
            let initial_count = state.idle.len();
            let cleanup_span = info_span!(
                "anytls.session_pool.cleanup",
                idle_initial = initial_count as u64,
                removed = field::Empty,
                remaining = field::Empty
            );
            let mut sessions = Vec::new();
            self.evict_expired_locked(&mut state, now, &mut sessions);
            if !sessions.is_empty() {
                tracing::debug!(
                    "[SessionPool] Cleaned up {} expired sessions ({} -> {} idle)",
                    sessions.len(),
                    initial_count,
                    state.idle.len()
                );
            }
            cleanup_span.record("removed", sessions.len() as u64);
            cleanup_span.record("remaining", state.idle.len() as u64);
            let keep_running = !state.idle.is_empty();
            if task_id.is_some() && !keep_running {
                state.cleanup_task = None;
            }
            (sessions, keep_running)
        };
        // Spawn each close independently so aborting the cleanup task
        // cannot drop already-evicted sessions without `Session::close`.
        for session in to_close {
            spawn_close(session);
        }
        keep_running
    }
}

fn spawn_close(session: Arc<Session>) {
    session.spawn_close();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::sync::Barrier;

    #[test]
    fn test_default_config() {
        let config = SessionPoolConfig::default();
        assert_eq!(config.check_interval, Duration::from_secs(30));
        assert_eq!(config.idle_timeout, Duration::from_secs(30));
        assert_eq!(config.min_idle_sessions, 0);
        assert!(!config.disable_reuse);
    }

    #[test]
    fn test_custom_config() {
        let config = SessionPoolConfig {
            check_interval: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(45),
            min_idle_sessions: 5,
            disable_reuse: true,
        };

        assert_eq!(config.check_interval, Duration::from_secs(10));
        assert_eq!(config.idle_timeout, Duration::from_secs(45));
        assert_eq!(config.min_idle_sessions, 5);
        assert!(config.disable_reuse);
    }

    #[test]
    fn non_tokio_construction_and_drop_spawns_no_task() {
        let pool = SessionPool::new();
        assert_eq!(pool.idle_count(), 0);
        assert_eq!(pool.live_count(), 0);
        assert!(!pool.has_cleanup_task());
        drop(pool);
    }

    #[tokio::test]
    async fn test_session_pool_creation() {
        let pool = SessionPool::new();
        assert_eq!(pool.idle_count(), 0);
        assert_eq!(pool.live_count(), 0);
        assert!(!pool.has_cleanup_task());
        pool.stop_cleanup_task().await;
    }

    #[tokio::test]
    async fn test_next_seq() {
        let pool = SessionPool::new();
        let seq1 = pool.next_seq();
        let seq2 = pool.next_seq();
        let seq3 = pool.next_seq();

        assert_eq!(seq1, 1);
        assert_eq!(seq2, 2);
        assert_eq!(seq3, 3);
    }

    #[tokio::test]
    async fn test_checkout_empty() {
        let pool = SessionPool::new();
        assert!(pool.checkout().is_err());
    }

    fn test_session() -> Arc<Session> {
        Arc::new(Session::new_client(
            tokio::io::empty(),
            tokio::io::sink(),
            crate::padding::PaddingFactory::default().into_shared(),
            None,
        ))
    }

    fn register_idle(pool: &SessionPool, session: Arc<Session>) -> Checkout {
        let generation = pool.generation();
        let checkout = pool
            .register_checked_out(Arc::clone(&session), generation)
            .expect("register");
        pool.return_checkout(&checkout);
        checkout
    }

    #[tokio::test]
    async fn checkout_removes_from_idle_and_return_restores() {
        let pool = SessionPool::new();
        let session = test_session();
        register_idle(&pool, Arc::clone(&session));
        assert_eq!(pool.idle_len(), 1);
        assert_eq!(pool.live_len(), 1);

        let checkout = pool.checkout().expect("idle session");
        assert!(Arc::ptr_eq(&checkout.session, &session));
        assert_eq!(pool.idle_len(), 0);
        assert_eq!(pool.live_len(), 1);

        pool.return_checkout(&checkout);
        assert_eq!(pool.idle_len(), 1);
        assert_eq!(pool.live_len(), 1);
    }

    #[tokio::test]
    async fn exclusive_checkout_second_misses() {
        let pool = SessionPool::new();
        let session = test_session();
        register_idle(&pool, session);
        let first = pool.checkout().expect("first checkout");
        assert!(
            pool.checkout().is_err(),
            "idle must be empty while checked out"
        );
        pool.return_checkout(&first);
        assert!(pool.checkout().is_ok());
    }

    #[tokio::test]
    async fn newest_returned_is_checked_out_first() {
        let pool = SessionPool::new();
        let older = test_session();
        let newer = test_session();
        register_idle(&pool, Arc::clone(&older));
        register_idle(&pool, Arc::clone(&newer));
        let checkout = pool.checkout().expect("newest");
        assert!(Arc::ptr_eq(&checkout.session, &newer));
    }

    #[tokio::test]
    async fn stale_return_does_not_close_next_checkout() {
        let pool = SessionPool::new();
        let session = test_session();
        register_idle(&pool, Arc::clone(&session));
        let first = pool.checkout().expect("first");
        pool.return_checkout(&first);
        let second = pool.checkout().expect("second");
        pool.return_checkout(&first);
        assert!(
            !second.session.is_closed(),
            "stale return must not close the new checkout"
        );
        assert_eq!(pool.live_len(), 1);
        assert_eq!(
            pool.idle_len(),
            0,
            "stale return must not double-insert idle"
        );
        pool.return_checkout(&second);
        assert_eq!(pool.idle_len(), 1);
    }

    #[tokio::test]
    async fn duplicate_return_is_noop() {
        let pool = SessionPool::new();
        let session = test_session();
        register_idle(&pool, session);
        let checkout = pool.checkout().expect("checkout");
        pool.return_checkout(&checkout);
        pool.return_checkout(&checkout);
        assert_eq!(pool.idle_len(), 1);
        assert_eq!(pool.live_len(), 1);
    }

    #[tokio::test]
    async fn discard_unregisters_and_closes() {
        let pool = SessionPool::new();
        let session = test_session();
        let generation = pool.generation();
        let checkout = pool
            .register_checked_out(Arc::clone(&session), generation)
            .expect("register");
        pool.discard_checkout(&checkout);
        tokio::time::timeout(Duration::from_secs(5), session.wait_closed())
            .await
            .expect("discard closes the session");
        assert_eq!(pool.live_len(), 0);
        assert_eq!(pool.idle_len(), 0);
    }

    #[tokio::test]
    async fn session_close_unregisters_from_live_and_idle() {
        let pool = SessionPool::new();
        let session = test_session();
        register_idle(&pool, Arc::clone(&session));
        session.close().await.unwrap();
        assert_eq!(pool.live_len(), 0);
        assert_eq!(pool.idle_len(), 0);
    }

    #[tokio::test]
    async fn unregister_many_idle_sessions_clears_indexes() {
        let pool = SessionPool::new();
        let sessions: Vec<Arc<Session>> = (0..32).map(|_| test_session()).collect();
        for session in &sessions {
            register_idle(&pool, Arc::clone(session));
        }
        assert_eq!(pool.idle_len(), 32);
        assert_eq!(pool.live_len(), 32);
        for session in &sessions {
            session.close().await.unwrap();
        }
        assert_eq!(pool.idle_len(), 0);
        assert_eq!(pool.live_len(), 0);
    }

    /// meow-rs issue #695: reset closes idle and in-use sessions, refuses a
    /// session dialled across it, and pools post-reset sessions normally.
    #[tokio::test]
    async fn reset_closes_live_sessions_and_refuses_straddling_ones() {
        let pool = SessionPool::new();
        let idle = test_session();
        register_idle(&pool, Arc::clone(&idle));
        let busy = test_session();
        let dialled_at = pool.generation();
        let busy_checkout = pool
            .register_checked_out(Arc::clone(&busy), dialled_at)
            .expect("busy register");
        assert_eq!(pool.live_len(), 2);
        assert_eq!(pool.idle_len(), 1);
        assert!(pool.has_cleanup_task());

        pool.reset();
        assert!(!pool.has_cleanup_task());
        assert!(
            pool.checkout().is_err(),
            "a pre-reset session is never handed out again"
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            idle.wait_closed().await;
            busy.wait_closed().await;
        })
        .await
        .expect("the reset closes idle and in-use sessions");
        assert_eq!(pool.idle_len(), 0);
        assert_eq!(pool.live_len(), 0);

        assert!(
            pool.register_checked_out(test_session(), dialled_at)
                .is_none(),
            "a session dialled before the reset is refused"
        );
        assert_eq!(pool.idle_len(), 0);

        let fresh = test_session();
        let checkout = pool
            .register_checked_out(Arc::clone(&fresh), pool.generation())
            .expect("post-reset session registered");
        assert!(Arc::ptr_eq(&checkout.session, &fresh));
        pool.return_checkout(&busy_checkout);
        assert_eq!(
            pool.live_len(),
            1,
            "late old return must not mutate the new generation"
        );
        assert_eq!(pool.idle_len(), 0);
    }

    #[tokio::test]
    async fn idle_cleanup_skips_checked_out_sessions() {
        let pool = SessionPool::with_config(SessionPoolConfig {
            check_interval: Duration::from_secs(30),
            idle_timeout: Duration::ZERO,
            min_idle_sessions: 0,
            disable_reuse: false,
        });
        let idle = test_session();
        register_idle(&pool, Arc::clone(&idle));
        let busy = test_session();
        let busy_checkout = pool
            .register_checked_out(Arc::clone(&busy), pool.generation())
            .expect("busy");
        pool.cleanup_expired().await;
        tokio::time::timeout(Duration::from_secs(5), idle.wait_closed())
            .await
            .expect("expired idle is closed");
        assert!(
            !busy.is_closed(),
            "cleanup must not close a checked-out session"
        );
        assert_eq!(pool.live_len(), 1);
        assert_eq!(pool.idle_len(), 0);
        pool.return_checkout(&busy_checkout);
        assert_eq!(pool.idle_len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_cleanup_keeps_the_newest_session() {
        let pool = SessionPool::with_config(SessionPoolConfig {
            check_interval: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(60),
            min_idle_sessions: 1,
            disable_reuse: false,
        });
        let old = test_session();
        register_idle(&pool, Arc::clone(&old));
        pool.stop_cleanup_task().await;
        tokio::time::advance(Duration::from_secs(61)).await;
        let recent = test_session();
        register_idle(&pool, Arc::clone(&recent));
        pool.stop_cleanup_task().await;

        pool.cleanup_expired().await;
        assert_eq!(pool.idle_len(), 1);
        tokio::time::timeout(Duration::from_secs(1), old.wait_closed())
            .await
            .expect("the unused session is closed");

        tokio::time::advance(Duration::from_secs(61)).await;
        pool.cleanup_expired().await;
        let checkout = pool.checkout().expect("keep one idle session");
        assert!(Arc::ptr_eq(&checkout.session, &recent));
    }

    #[tokio::test(start_paused = true)]
    async fn lazy_reaper_starts_on_idle_evicts_all_at_default_timeout_and_exits() {
        let pool = SessionPool::new();
        assert!(!pool.has_cleanup_task());

        let first = test_session();
        let checkout = pool
            .register_checked_out(Arc::clone(&first), pool.generation())
            .expect("register");
        assert!(
            !pool.has_cleanup_task(),
            "checked-out session alone must not spawn the idle reaper"
        );

        pool.return_checkout(&checkout);
        assert_eq!(pool.idle_len(), 1);
        assert!(pool.has_cleanup_task());

        tokio::time::advance(Duration::from_secs(29)).await;
        tokio::task::yield_now().await;
        assert_eq!(pool.idle_len(), 1);
        assert!(!first.is_closed());

        tokio::time::advance(Duration::from_secs(2)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
            if !pool.has_cleanup_task() && first.is_closed() {
                break;
            }
        }
        assert_eq!(pool.idle_len(), 0);
        assert_eq!(pool.live_len(), 0);
        assert!(first.is_closed());
        assert!(
            !pool.has_cleanup_task(),
            "reaper must exit once the idle map empties"
        );

        let second = test_session();
        register_idle(&pool, Arc::clone(&second));
        assert_eq!(pool.idle_len(), 1);
        assert!(
            pool.has_cleanup_task(),
            "returning a new session must respawn the reaper"
        );
    }

    #[tokio::test]
    async fn disable_reuse_bypasses_idle_and_closes_on_return() {
        let pool = SessionPool::with_config(SessionPoolConfig {
            disable_reuse: true,
            ..SessionPoolConfig::default()
        });
        assert!(!pool.has_cleanup_task());

        let first = test_session();
        let checkout = pool
            .register_checked_out(Arc::clone(&first), pool.generation())
            .expect("register");
        assert_eq!(pool.live_len(), 1);
        assert_eq!(pool.idle_len(), 0);
        assert!(pool.checkout().is_err());
        assert!(matches!(
            pool.checkout_or_claim_closing_wait(),
            CheckoutAttempt::Dial(_)
        ));

        pool.return_checkout(&checkout);
        assert_eq!(pool.idle_len(), 0);
        assert_eq!(pool.live_len(), 0);
        assert!(!pool.has_cleanup_task());
        tokio::time::timeout(Duration::from_secs(2), first.wait_closed())
            .await
            .expect("disable_reuse return must close the session immediately");

        let active = test_session();
        let _active_checkout = pool
            .register_checked_out(Arc::clone(&active), pool.generation())
            .expect("register active");
        assert_eq!(pool.live_len(), 1);
        pool.reset();
        assert_eq!(pool.live_len(), 0);
        tokio::time::timeout(Duration::from_secs(2), active.wait_closed())
            .await
            .expect("reset must still close active disable_reuse sessions");
    }

    #[tokio::test]
    async fn concurrent_checkouts_are_exclusive() {
        let pool = Arc::new(SessionPool::new());
        for _ in 0..4 {
            register_idle(&pool, test_session());
        }
        let start = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let pool = Arc::clone(&pool);
            let start = Arc::clone(&start);
            handles.push(tokio::spawn(async move {
                start.wait().await;
                pool.checkout()
            }));
        }
        let mut seen = Vec::new();
        let mut checkouts = Vec::new();
        for handle in handles {
            let checkout = handle.await.unwrap().expect("idle available");
            seen.push(checkout.session.id());
            checkouts.push(checkout);
        }
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), 4, "each checkout must be a distinct session");
        assert_eq!(pool.idle_len(), 0);
        assert_eq!(pool.live_len(), 4);
        drop(checkouts);
    }

    #[tokio::test]
    async fn dropped_checkout_discards_and_closes() {
        let pool = SessionPool::new();
        let session = test_session();
        register_idle(&pool, Arc::clone(&session));
        let checkout = pool.checkout().expect("checkout");
        assert_eq!(pool.live_len(), 1);
        assert_eq!(pool.idle_len(), 0);
        drop(checkout);
        tokio::time::timeout(Duration::from_secs(5), session.wait_closed())
            .await
            .expect("dropped Checkout must close the session");
        assert_eq!(pool.live_len(), 0);
        assert_eq!(pool.idle_len(), 0);
    }

    #[tokio::test]
    async fn aborting_cleanup_closes_already_evicted_sessions() {
        let pool = Arc::new(SessionPool::with_config(SessionPoolConfig {
            check_interval: Duration::from_secs(60),
            idle_timeout: Duration::ZERO,
            min_idle_sessions: 0,
            disable_reuse: false,
        }));
        let sessions: Vec<Arc<Session>> = (0..3).map(|_| test_session()).collect();
        for session in &sessions {
            register_idle(&pool, Arc::clone(session));
        }
        assert_eq!(pool.live_len(), 3);
        assert_eq!(pool.idle_len(), 3);

        let entered = Arc::new(Barrier::new(2));
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        sessions[0].hold_close(Arc::clone(&entered), release_rx);

        let cleanup = {
            let pool = Arc::clone(&pool);
            tokio::spawn(async move {
                pool.cleanup_expired().await;
            })
        };
        tokio::time::timeout(Duration::from_secs(5), entered.wait())
            .await
            .expect("cleanup must start closing an evicted session");
        cleanup.abort();
        let _ = cleanup.await;
        drop(release_tx);
        drop(pool);

        tokio::time::timeout(Duration::from_secs(5), async {
            for session in &sessions {
                session.wait_closed().await;
            }
        })
        .await
        .expect("aborting cleanup must still close every evicted session");
    }

    #[tokio::test(start_paused = true)]
    async fn checkout_evicts_expired_idle_sessions_before_sweep() {
        let pool = SessionPool::with_config(SessionPoolConfig {
            check_interval: Duration::from_secs(60),
            idle_timeout: Duration::from_secs(30),
            min_idle_sessions: 0,
            disable_reuse: false,
        });
        let sessions: Vec<Arc<Session>> = (0..4).map(|_| test_session()).collect();
        for session in &sessions {
            register_idle(&pool, Arc::clone(session));
        }
        assert_eq!(pool.idle_len(), 4);

        // Just before idle_timeout: newest session is still fresh and reusable.
        tokio::time::advance(Duration::from_secs(29)).await;
        let fresh_checkout = pool.checkout().expect("session before timeout is fresh");
        assert!(Arc::ptr_eq(&fresh_checkout.session, &sessions[3]));
        pool.return_checkout(&fresh_checkout);
        assert_eq!(pool.idle_len(), 4);

        // Advance to exact idle_timeout boundary (30s after the newest return,
        // still before the 60s background sweep tick): checkout must evict and
        // close all expired idle sessions rather than handing any of them out.
        tokio::time::advance(Duration::from_secs(30)).await;
        assert!(
            pool.checkout().is_err(),
            "expired idle sessions must not be checked out"
        );
        assert_eq!(pool.idle_len(), 0);
        assert_eq!(pool.live_len(), 0);
        tokio::time::timeout(Duration::from_secs(1), async {
            for session in &sessions {
                session.wait_closed().await;
            }
        })
        .await
        .expect("checkout must close every expired idle session");
    }

    #[tokio::test(start_paused = true)]
    async fn checkout_with_short_idle_timeout_and_long_check_interval_evicts_promptly() {
        let pool = SessionPool::with_config(SessionPoolConfig {
            check_interval: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(10),
            min_idle_sessions: 0,
            disable_reuse: false,
        });
        let session = test_session();
        register_idle(&pool, Arc::clone(&session));

        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(pool.checkout().is_err());
        assert_eq!(pool.idle_len(), 0);
        assert_eq!(pool.live_len(), 0);
        tokio::time::timeout(Duration::from_secs(1), session.wait_closed())
            .await
            .expect("expired session must be closed on checkout");
    }

    #[tokio::test(start_paused = true)]
    async fn checkout_reuses_fresh_session_then_evicts_older_expired_sessions() {
        let pool = SessionPool::with_config(SessionPoolConfig {
            check_interval: Duration::from_secs(60),
            idle_timeout: Duration::from_secs(30),
            min_idle_sessions: 0,
            disable_reuse: false,
        });
        let old1 = test_session();
        let old2 = test_session();
        register_idle(&pool, Arc::clone(&old1));
        register_idle(&pool, Arc::clone(&old2));

        tokio::time::advance(Duration::from_secs(20)).await;
        let fresh = test_session();
        register_idle(&pool, Arc::clone(&fresh));

        // t=35s: old1/old2 are 35s idle (expired), fresh is 15s idle (valid).
        tokio::time::advance(Duration::from_secs(15)).await;
        let first = pool.checkout().expect("fresh session must be reused");
        assert!(Arc::ptr_eq(&first.session, &fresh));

        assert!(
            pool.checkout().is_err(),
            "older expired sessions must be evicted instead of checked out"
        );
        assert_eq!(pool.idle_len(), 0);
        assert_eq!(pool.live_len(), 1);
        tokio::time::timeout(Duration::from_secs(1), async {
            old1.wait_closed().await;
            old2.wait_closed().await;
        })
        .await
        .expect("expired sessions must be closed");
        assert!(!fresh.is_closed());
        drop(first);
    }

    #[tokio::test(start_paused = true)]
    async fn checkout_with_min_idle_retains_newest_and_evicts_surplus_expired() {
        let pool = SessionPool::with_config(SessionPoolConfig {
            check_interval: Duration::from_secs(60),
            idle_timeout: Duration::from_secs(30),
            min_idle_sessions: 2,
            disable_reuse: false,
        });
        let sessions: Vec<Arc<Session>> = (0..5).map(|_| test_session()).collect();
        for session in &sessions {
            register_idle(&pool, Arc::clone(session));
        }

        // All 5 sessions are expired, but sweep has not run yet.
        tokio::time::advance(Duration::from_secs(35)).await;
        let first = pool
            .checkout()
            .expect("newest session retained by min_idle_sessions");
        assert!(Arc::ptr_eq(&first.session, &sessions[4]));
        assert_eq!(pool.idle_len(), 1);
        assert_eq!(pool.live_len(), 2);

        // Surplus expired sessions (0..3) must already be evicted and closed.
        tokio::time::timeout(Duration::from_secs(1), async {
            for session in &sessions[..3] {
                session.wait_closed().await;
            }
        })
        .await
        .expect("surplus expired sessions beyond min_idle_sessions must close");

        let second = pool
            .checkout()
            .expect("second newest session retained by min_idle_sessions");
        assert!(Arc::ptr_eq(&second.session, &sessions[3]));
        assert!(
            pool.checkout().is_err(),
            "surplus expired sessions must never be checked out"
        );
        drop(first);
        drop(second);
    }

    #[tokio::test(start_paused = true)]
    async fn checkout_with_min_idle_evicts_expired_when_fresh_sessions_satisfy_floor() {
        let pool = SessionPool::with_config(SessionPoolConfig {
            check_interval: Duration::from_secs(60),
            idle_timeout: Duration::from_secs(30),
            min_idle_sessions: 2,
            disable_reuse: false,
        });
        let old1 = test_session();
        let old2 = test_session();
        register_idle(&pool, Arc::clone(&old1));
        register_idle(&pool, Arc::clone(&old2));

        tokio::time::advance(Duration::from_secs(20)).await;
        let fresh1 = test_session();
        let fresh2 = test_session();
        register_idle(&pool, Arc::clone(&fresh1));
        register_idle(&pool, Arc::clone(&fresh2));

        // t=35s: fresh1/fresh2 satisfy min_idle_sessions=2, so old1/old2 are
        // surplus expired and must be evicted before checkout can reach them.
        tokio::time::advance(Duration::from_secs(15)).await;
        let first = pool.checkout().expect("fresh2");
        assert!(Arc::ptr_eq(&first.session, &fresh2));
        assert_eq!(pool.idle_len(), 1);
        tokio::time::timeout(Duration::from_secs(1), async {
            old1.wait_closed().await;
            old2.wait_closed().await;
        })
        .await
        .expect("surplus expired sessions behind fresh floor must close");

        let second = pool.checkout().expect("fresh1");
        assert!(Arc::ptr_eq(&second.session, &fresh1));
        assert!(pool.checkout().is_err());
        drop(first);
        drop(second);
    }

    #[tokio::test(start_paused = true)]
    async fn checkout_or_claim_closing_wait_evicts_expired_and_waits_for_closing() {
        let pool = SessionPool::with_config(SessionPoolConfig {
            check_interval: Duration::from_secs(60),
            idle_timeout: Duration::from_secs(30),
            min_idle_sessions: 0,
            disable_reuse: false,
        });
        let expired = test_session();
        register_idle(&pool, Arc::clone(&expired));

        let closing_session = test_session();
        let closing_checkout = pool
            .register_checked_out(Arc::clone(&closing_session), pool.generation())
            .expect("register closing");
        let closing_state =
            CheckoutState::from_checkout(Arc::downgrade(pool.inner()), closing_checkout);

        tokio::time::advance(Duration::from_secs(31)).await;
        closing_state.mark_closing();

        let attempt = pool.checkout_or_claim_closing_wait();
        assert!(
            matches!(attempt, CheckoutAttempt::WaitClosing(_)),
            "must evict expired idle session and wait for closing session"
        );
        assert_eq!(pool.idle_len(), 0);
        tokio::time::timeout(Duration::from_secs(1), expired.wait_closed())
            .await
            .expect("expired idle session must be closed");

        closing_state.finish_return();
        let reused = pool
            .poll_closing_checkout()
            .expect("closing return")
            .expect("freshly returned session");
        assert!(Arc::ptr_eq(&reused.session, &closing_session));
        drop(attempt);
        drop(reused);
    }

    #[tokio::test(start_paused = true)]
    async fn checkout_zero_idle_timeout_matches_sweep_expiry() {
        let zero_min = SessionPool::with_config(SessionPoolConfig {
            check_interval: Duration::from_secs(60),
            idle_timeout: Duration::ZERO,
            min_idle_sessions: 0,
            disable_reuse: false,
        });
        let session = test_session();
        register_idle(&zero_min, Arc::clone(&session));
        assert!(zero_min.checkout().is_err());
        tokio::time::timeout(Duration::from_secs(1), session.wait_closed())
            .await
            .expect("zero idle_timeout must expire on checkout");

        let keep_one = SessionPool::with_config(SessionPoolConfig {
            check_interval: Duration::from_secs(60),
            idle_timeout: Duration::ZERO,
            min_idle_sessions: 1,
            disable_reuse: false,
        });
        let older = test_session();
        let newer = test_session();
        register_idle(&keep_one, Arc::clone(&older));
        register_idle(&keep_one, Arc::clone(&newer));
        let checkout = keep_one
            .checkout()
            .expect("min_idle_sessions=1 keeps newest");
        assert!(Arc::ptr_eq(&checkout.session, &newer));
        assert!(keep_one.checkout().is_err());
        tokio::time::timeout(Duration::from_secs(1), older.wait_closed())
            .await
            .expect("surplus session beyond min_idle_sessions=1 must close");
        drop(checkout);
    }
}
