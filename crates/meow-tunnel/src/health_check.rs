use crate::tunnel::TunnelInner;
use meow_common::{ChainHealth, HealthCheckSpec, Proxy};
use smol_str::SmolStr;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tracing::{debug, info, warn};

const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// Minimum cooldown between dial-failure-triggered on-demand probes (capped by
/// `spec.interval_secs` so short intervals are never slowed down).
const WAKE_COOLDOWN: Duration = Duration::from_secs(10);
/// Base retry delay when a probe round observes `0/N` alive members; doubles
/// per consecutive all-dead round up to `spec.interval_secs`.
const ALL_DEAD_RETRY_BASE_SECS: u64 = 10;

// A child may have switched its selected member while remaining alive.
// Preserve that distinction from an ordinary all-dead recovery notification.
#[derive(Default)]
struct ParentWake {
    notify: tokio::sync::Notify,
    refreshed: std::sync::atomic::AtomicBool,
    interval: Duration,
}

type WakeList = Arc<parking_lot::Mutex<Vec<(String, Arc<ParentWake>)>>>;

/// Owns the set of running health-check tasks, keyed by group name.
/// `reconcile` is called on every config commit (startup, `PUT /configs`,
/// section mutations, subscription refresh): new groups get a task, removed
/// or no-longer-probing groups are aborted, changed specs (url / interval /
/// lazy) are respawned, and a task that died on its own is restarted —
/// previously checks were spawned once at startup and a reload could leave
/// stale tasks running or new groups unprobed (issue #514).
///
/// Tasks hold a `Weak<TunnelInner>` and exit when it can't be upgraded —
/// the same pattern the NAT sweeper uses — so an embedder dropping the
/// last `Tunnel` doesn't leave probes running (and pinning inner state)
/// forever.
#[derive(Default)]
pub struct HealthCheckSupervisor {
    tasks: HashMap<String, (HealthCheckSpec, tokio::task::JoinHandle<()>)>,
    /// Shared per-group wake handles used to notify dependent parent groups
    /// when a child automatic group recovers from `0/N` alive (issue #1266).
    wakes: WakeList,
    // Each version invalidates the preceding network's measurements. Only
    // in-flight sweeps wait on this channel, so idle loops stay asleep.
    offline: tokio::sync::watch::Sender<bool>,
}

fn probe_interval(spec: &HealthCheckSpec) -> Duration {
    // `interval(Duration::ZERO)` panics — extract clamps 0→300, but a
    // spec constructed directly (embedders) must not kill the task.
    // The ceiling matters too: `PUT /configs?force=true` persists a raw
    // candidate that `build_proxy_layer` rejected, and the reconcile
    // below still extracts its interval — clamping at the consumer
    // covers every population path (issue #648 review).
    Duration::from_secs(spec.interval_secs.clamp(1, meow_common::MAX_DURATION_SECS))
}

impl HealthCheckSupervisor {
    // None is a binding change. A flush during a connectivity gap must
    // not resume probes before the caller publishes the new network.
    pub(crate) fn network_changed(&self, inner: &TunnelInner, available: Option<bool>) {
        let offline = *self.offline.borrow();
        match available {
            Some(false) => {
                if !offline {
                    self.offline.send_replace(true);
                }
                return;
            }
            Some(true) if !offline => return,
            None if offline => return,
            _ => self.offline.send_replace(false),
        };
        let route = inner.route();
        for (name, (spec, _)) in &self.tasks {
            let Some(group) = route.proxies.get(name.as_str()) else {
                continue;
            };
            // Arm before checking usage so a concurrent first dial can't be lost.
            group.set_lazy_wake(true);
            if group.used_within(probe_interval(spec)) {
                if let Some(wake) = group.probe_wake() {
                    wake.notify_one();
                }
            }
        }
    }

    pub fn reconcile(&mut self, inner: &Arc<TunnelInner>, specs: &[HealthCheckSpec]) {
        let wanted: HashMap<&str, &HealthCheckSpec> =
            specs.iter().map(|s| (s.group_name.as_str(), s)).collect();

        // Abort tasks for removed groups, changed specs, and reap dead
        // tasks so a crashed probe loop self-heals on the next reconcile.
        self.tasks.retain(|name, (spec, task)| {
            let keep =
                matches!(wanted.get(name.as_str()), Some(s) if *s == spec) && !task.is_finished();
            if !keep {
                task.abort();
            }
            keep
        });
        self.wakes
            .lock()
            .retain(|(name, _)| self.tasks.contains_key(name));

        // Spawn from `wanted` (last-wins), not `specs` — a caller that
        // passes conflicting duplicate names would otherwise store the
        // first spec while `wanted` compares against the last, churning
        // the task on every reconcile.
        for spec in wanted.values() {
            if self.tasks.contains_key(spec.group_name.as_str()) {
                continue;
            }
            let spec = (*spec).clone();
            let parent_wake = Arc::new(ParentWake {
                interval: probe_interval(&spec),
                ..Default::default()
            });
            self.wakes
                .lock()
                .push((spec.group_name.clone(), Arc::clone(&parent_wake)));
            let task = tokio::spawn(run_health_check_loop_with_wakes(
                Arc::downgrade(inner),
                spec.clone(),
                Arc::clone(&self.wakes),
                parent_wake,
                self.offline.subscribe(),
            ));
            self.tasks.insert(spec.group_name.clone(), (spec, task));
        }
    }

    /// Number of tracked tasks — includes dead-but-unreaped entries that
    /// the next `reconcile` will replace (test/diagnostic surface).
    pub fn task_count(&self) -> usize {
        self.tasks.len()
    }
}

impl Drop for HealthCheckSupervisor {
    fn drop(&mut self) {
        self.wakes.lock().clear();
        for (_, (_, task)) in self.tasks.drain() {
            task.abort();
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WakeReason {
    Scheduled,
    GroupWake,
    ChildRecovered,
}

fn should_probe(lazy: bool, generation: u64, last_probed_generation: u64) -> bool {
    !lazy || (generation != 0 && generation != last_probed_generation)
}

fn should_probe_on_wake(
    lazy: bool,
    generation: u64,
    last_probed_generation: u64,
    last_alive_count: Option<u32>,
    wake_reason: WakeReason,
) -> bool {
    if should_probe(lazy, generation, last_probed_generation) {
        return true;
    }
    // A lazy parent that was actively used and entered 0/N all-dead state
    // should re-probe once when a child group transitions 0 -> >0 alive.
    lazy && generation != 0
        && wake_reason == WakeReason::ChildRecovered
        && last_alive_count == Some(0)
}

fn all_dead_retry_delay(interval_secs: u64, all_dead_streak: u32) -> Duration {
    let shift = all_dead_streak.saturating_sub(1).min(6);
    let backoff_secs = ALL_DEAD_RETRY_BASE_SECS
        .saturating_mul(1u64 << shift)
        .min(interval_secs);
    Duration::from_secs(backoff_secs.max(1))
}

fn deadline_after(base: tokio::time::Instant, delay: Duration) -> tokio::time::Instant {
    base.checked_add(delay)
        .unwrap_or_else(|| base + Duration::from_secs(86_400 * 365))
}

fn consume_notify_permit(notify: &tokio::sync::Notify) {
    let mut cx = Context::from_waker(Waker::noop());
    let fut = notify.notified();
    tokio::pin!(fut);
    let _ = Future::poll(fut, &mut cx);
}

/// Whether `candidate` immediately depends on `child_name` as a member or
/// `dialer-proxy` front, descending through non-supervised wrappers (`select`,
/// `relay`, chained leaves) while stopping at intermediate supervised groups
/// so nested recoveries cascade cleanly bottom-up.
fn group_immediately_depends_on(
    candidate: &Arc<dyn Proxy>,
    child_name: &str,
    entries: &[(String, Arc<ParentWake>)],
) -> bool {
    let mut visited: Vec<*const ()> = vec![Arc::as_ptr(candidate).cast::<()>()];
    let mut stack: Vec<Arc<dyn Proxy>> = candidate.member_proxies().unwrap_or_default();
    while let Some(proxy) = stack.pop() {
        if proxy.name() == child_name {
            return true;
        }
        let ptr = Arc::as_ptr(&proxy).cast::<()>();
        if visited.contains(&ptr) {
            continue;
        }
        visited.push(ptr);
        if entries.iter().any(|(name, _)| name == proxy.name()) {
            continue;
        }
        if let Some(front) = proxy.dialer_front() {
            stack.push(front);
        }
        if let Some(members) = proxy.member_proxies() {
            stack.extend(members);
        }
    }
    false
}

fn wake_dependent_parents(
    child_name: &str,
    proxies: &HashMap<SmolStr, Arc<dyn Proxy>>,
    wakes: &WakeList,
    after_change: bool,
    recovered_from_all_dead: bool,
) {
    // Snapshot wake entries before touching any `Proxy::member_proxies()`
    // (`ProviderSlot` read lock) so `wakes` is never held across slot locks.
    let entries = wakes.lock().clone();
    if entries.len() <= 1 {
        return;
    }
    for (parent_name, wake) in &entries {
        if parent_name == child_name {
            continue;
        }
        let Some(candidate) = proxies.get(parent_name.as_str()) else {
            continue;
        };
        // Recovery also matters to idle parents (#1266). Only a refresh
        // without recovery requires recent traffic.
        let refreshed = after_change && candidate.used_within(wake.interval);
        if !recovered_from_all_dead && !refreshed {
            continue;
        }
        if group_immediately_depends_on(candidate, child_name, &entries) {
            if refreshed {
                wake.refreshed
                    .store(true, std::sync::atomic::Ordering::Release);
            }
            debug!(
                "health-check: child '{}' updated, waking parent '{}'",
                child_name, parent_name
            );
            wake.notify.notify_one();
        }
    }
}

enum WaitEvent {
    Deadline,
    ParentWake,
    GroupWake,
    RouteChanged,
    TunnelDropped,
}

async fn wait_next_event(
    deadline: tokio::time::Instant,
    parent_wake: &tokio::sync::Notify,
    group_wake: Option<&tokio::sync::Notify>,
    route_rx: &mut tokio::sync::watch::Receiver<u64>,
) -> WaitEvent {
    let sleep = tokio::time::sleep_until(deadline);
    let parent = parent_wake.notified();
    let group = group_wake.map(tokio::sync::Notify::notified);
    let route = route_rx.changed();
    tokio::pin!(sleep, parent, group, route);
    std::future::poll_fn(|cx| {
        if sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(WaitEvent::Deadline);
        }
        if parent.as_mut().poll(cx).is_ready() {
            return Poll::Ready(WaitEvent::ParentWake);
        }
        if let Some(g) = group.as_mut().as_pin_mut() {
            if g.poll(cx).is_ready() {
                return Poll::Ready(WaitEvent::GroupWake);
            }
        }
        if let Poll::Ready(res) = route.as_mut().poll(cx) {
            return Poll::Ready(match res {
                Ok(()) => WaitEvent::RouteChanged,
                Err(_) => WaitEvent::TunnelDropped,
            });
        }
        Poll::Pending
    })
    .await
}

#[cfg(test)]
async fn run_health_check_loop(inner: Weak<TunnelInner>, spec: HealthCheckSpec) {
    let (_tx, rx) = tokio::sync::watch::channel(false);
    run_health_check_loop_with_wakes(inner, spec, Arc::default(), Arc::default(), rx).await;
}

#[derive(Default)]
struct SoftBudget {
    epoch: u64,
    missed: bool,
    last: Option<(tokio::time::Instant, Duration)>,
}

fn bind_soft_probe(
    group: &Arc<dyn Proxy>,
    interval: Duration,
) -> Arc<meow_common::adapter::SoftProbe> {
    use meow_common::conn::OpenOutcome;
    let owner = Arc::downgrade(group);
    let budget = parking_lot::Mutex::new(SoftBudget::default());
    let probe: Arc<meow_common::adapter::SoftProbe> = Arc::new(move |member, epoch, outcome| {
        let mut state = budget.lock();
        if state.epoch != epoch {
            *state = SoftBudget {
                epoch,
                ..Default::default()
            };
        }
        match outcome {
            OpenOutcome::Confirmed => state.missed = false,
            OpenOutcome::Failed(_) => {}
            OpenOutcome::Unanswered => {
                let Some(group) = owner.upgrade() else { return };
                if !group
                    .automatic_member()
                    .is_some_and(|p| Arc::ptr_eq(&p, member))
                {
                    state.missed = false;
                    return;
                }
                if !std::mem::replace(&mut state.missed, true) {
                    return;
                }
                // Only fresh evidence spends the budget. No deferred wake,
                // and successful traffic cannot refill it.
                let now = tokio::time::Instant::now();
                let spacing = match state.last {
                    Some((at, gap)) if now - at < gap => return,
                    Some((at, gap)) if now - at < interval => gap * 2,
                    _ => WAKE_COOLDOWN,
                };
                state.missed = false;
                state.last = Some((now, spacing.min(interval)));
                if let Some(wake) = group.probe_wake() {
                    wake.notify_one();
                }
            }
        }
    });
    group.set_soft_probe(Arc::downgrade(&probe));
    probe
}

async fn run_health_check_loop_with_wakes(
    inner: Weak<TunnelInner>,
    spec: HealthCheckSpec,
    wakes: WakeList,
    parent_wake: Arc<ParentWake>,
    mut offline: tokio::sync::watch::Receiver<bool>,
) {
    let interval = probe_interval(&spec);
    let interval_secs = interval.as_secs();
    let wake_cooldown = WAKE_COOLDOWN.min(interval);
    let mut route_rx = match inner.upgrade() {
        Some(inner) => inner.proxies_epoch.subscribe(),
        None => {
            debug!(
                "health-check: tunnel dropped, stopping '{}'",
                spec.group_name
            );
            return;
        }
    };

    let mut last_probed_generation = 0u64;
    let mut last_group: Option<Weak<dyn Proxy>> = None;
    let mut _soft_probe = None;
    let mut last_probe_finished: Option<tokio::time::Instant> = None;
    let mut last_alive_count: Option<u32> = None;
    let mut all_dead_streak = 0u32;
    let mut dead_members: HashSet<SmolStr> = HashSet::new();
    let mut waiting_for_use = spec.lazy;
    let mut stale = false;
    let mut retry_change = false;
    let mut last_change_start = None;
    let now = tokio::time::Instant::now();
    let mut next_deadline = if spec.lazy {
        deadline_after(now, interval)
    } else {
        now
    };

    loop {
        let wake_reason = loop {
            // Mark the current proxies epoch seen *before* reading `group_wake`
            // so a concurrent `update_proxies` / `install_routing` cannot land
            // unnoticed between the lookup and the `select!` below.
            let _ = route_rx.borrow_and_update();
            let (group_wake, ready_on_use) = {
                let Some(inner) = inner.upgrade() else {
                    debug!(
                        "health-check: tunnel dropped, stopping '{}'",
                        spec.group_name
                    );
                    return;
                };
                let group = inner.route().proxies.get(spec.group_name.as_str()).cloned();
                if let Some(group) = group.as_ref() {
                    let current = Arc::downgrade(group);
                    if last_group
                        .as_ref()
                        .is_none_or(|prev| !prev.ptr_eq(&current))
                    {
                        _soft_probe =
                            (spec.interval_secs != 0).then(|| bind_soft_probe(group, interval));
                        last_probed_generation = 0;
                        // A route swap replaces the one-shot wake, including
                        // one armed on an idle group during a handover.
                        waiting_for_use |= stale
                            || (spec.lazy && retry_change)
                            || offline.has_changed().unwrap_or(false);
                        retry_change = false;
                    }
                    last_group = Some(current);
                } else {
                    last_group = None;
                    _soft_probe = None;
                }
                let ready_on_use = if waiting_for_use {
                    if let Some(group) = group.as_ref() {
                        group.set_lazy_wake(true);
                        should_probe(true, group.usage_generation(), last_probed_generation)
                    } else {
                        false
                    }
                } else {
                    false
                };
                (group.and_then(|g| g.probe_wake().cloned()), ready_on_use)
            };
            if ready_on_use {
                break WakeReason::GroupWake;
            }

            match wait_next_event(
                next_deadline,
                &parent_wake.notify,
                group_wake.as_deref(),
                &mut route_rx,
            )
            .await
            {
                WaitEvent::Deadline => break WakeReason::Scheduled,
                WaitEvent::ParentWake => break WakeReason::ChildRecovered,
                WaitEvent::GroupWake if stale || offline.has_changed().unwrap_or(false) => {
                    break WakeReason::GroupWake;
                }
                WaitEvent::GroupWake => {
                    let now = tokio::time::Instant::now();
                    match last_probe_finished.map(|t| deadline_after(t, wake_cooldown)) {
                        Some(earliest) if earliest > now => {
                            if earliest < next_deadline {
                                next_deadline = earliest;
                            }
                        }
                        _ => break WakeReason::GroupWake,
                    }
                }
                WaitEvent::RouteChanged => {}
                WaitEvent::TunnelDropped => {
                    debug!(
                        "health-check: tunnel dropped, stopping '{}'",
                        spec.group_name
                    );
                    return;
                }
            }
        };

        // Advance an elapsed deadline before any early `continue` (missing
        // group, lazy skip, empty members) so the loop can never busy-spin on
        // a past `sleep_until`.
        let now = tokio::time::Instant::now();
        if next_deadline <= now {
            next_deadline = deadline_after(now, interval);
        }

        // Weak capture: a tunnel that no external handle pins means the
        // embedder dropped it — stop probing instead of keeping
        // `TunnelInner` alive forever through this task (issue #514).
        let Some(inner) = inner.upgrade() else {
            debug!(
                "health-check: tunnel dropped, stopping '{}'",
                spec.group_name
            );
            return;
        };
        let route = inner.route();
        let proxies = &route.proxies;
        let Some(group) = proxies.get(spec.group_name.as_str()).cloned() else {
            debug!(
                "health-check: group '{}' not found, skipping tick",
                spec.group_name
            );
            continue;
        };
        // A deadline or child wake can win the race with the route watch.
        // Rebind before applying any of the previous group's probe state.
        if last_group
            .as_ref()
            .is_none_or(|prev| !prev.ptr_eq(&Arc::downgrade(&group)))
        {
            if wake_reason == WakeReason::Scheduled {
                next_deadline = now;
            }
            continue;
        }
        let generation = group.usage_generation();
        {
            let network = offline.borrow_and_update();
            if network.has_changed() {
                _soft_probe = (spec.interval_secs != 0).then(|| bind_soft_probe(&group, interval));
                stale = true;
            }
            if *network {
                retry_change = false;
                waiting_for_use = false;
                continue;
            }
        }
        if parent_wake
            .refreshed
            .swap(false, std::sync::atomic::Ordering::Acquire)
        {
            stale = true;
        }
        let due = should_probe_on_wake(
            spec.lazy,
            generation,
            last_probed_generation,
            last_alive_count,
            wake_reason,
        );
        if stale {
            waiting_for_use = false;
            // An idle parent may first see the network change on recovery.
            let scheduled = !spec.lazy && wake_reason == WakeReason::Scheduled;
            let recovering = wake_reason == WakeReason::ChildRecovered && due;
            if !scheduled && !recovering && !group.used_within(interval) {
                // Close the race with first use before going back to sleep.
                group.set_lazy_wake(true);
                if !group.used_within(interval) {
                    continue;
                }
            }
            // The leading edge bypasses the dial-failure cooldown. Collapse
            // rapid subsequent switches onto the loop's existing deadline.
            if let Some(start) = last_change_start {
                let earliest = deadline_after(start, Duration::from_secs(1));
                if now < earliest {
                    group.set_lazy_wake(false);
                    next_deadline = earliest;
                    continue;
                }
            }
            last_change_start = Some(now);
            all_dead_streak = 0;
        }
        let after_change = stale || retry_change;
        if !after_change && !due {
            let probe_stale =
                last_probe_finished.is_none_or(|t| now >= deadline_after(t, interval));
            if spec.lazy && wake_reason == WakeReason::Scheduled && probe_stale {
                waiting_for_use = true;
            }
            debug!(
                "health-check: lazy group '{}' has no traffic since its last probe, skipping tick",
                spec.group_name
            );
            continue;
        }
        waiting_for_use = false;
        // Resolve through the group, not the route table: `use:` /
        // `include-all` provider members are not registry keys, so a
        // name lookup found zero of them and a `use:`-only group woke
        // every interval to probe nothing (issue #543 item 1).
        let Some(member_proxies) = group.member_proxies() else {
            continue;
        };

        // Disarm any pending one-shot lazy wake and consume wake permits that
        // accumulated *before* this probe round started so they do not trigger
        // a redundant follow-up immediately after the sweep; wakes arriving
        // *during* the sweep stay pending.
        group.set_lazy_wake(false);
        consume_notify_permit(&parent_wake.notify);
        // Drain first so a refresh racing member lookup cannot leave a
        // flag without a permit. This sweep covers the refreshed child.
        let refreshed = parent_wake
            .refreshed
            .swap(false, std::sync::atomic::Ordering::Acquire);
        if let Some(group_wake) = group.probe_wake() {
            consume_notify_permit(group_wake);
        }

        let had_any_alive_before = member_proxies.iter().any(|p| p.alive());
        let members: Vec<_> = member_proxies
            .into_iter()
            .map(|p| (p.name().to_string(), p))
            .collect();
        // `expected-status` narrows the acceptance set — a periodic probe
        // must use the same set the group's set-triggered probes use,
        // otherwise the two can disagree on member health (issue #514).
        let expected_status = group.expected_status().filter(|s| !s.is_empty());
        // Keep `route` alive across the probe: it owns this generation's
        // dialer registry, and a mid-probe `update_routing` would otherwise
        // fail chained members closed and mark live nodes dead (issue #533).

        // Automatic groups that carry `dialer-proxy` chains: a chained
        // member that fails its probe is checked through them before it
        // is taken for down.
        let fronts: Vec<Arc<dyn Proxy>> = proxies
            .values()
            .filter(|p| p.chain_health().is_some())
            .cloned()
            .collect();
        let hold = Duration::from_secs(interval_secs).saturating_mul(2);

        let mut alive_count = 0u32;
        let mut total_count = 0u32;
        let mut current_dead = HashSet::new();
        let sweep = meow_proxy::health::sweep_members(
            members,
            &fronts,
            &spec.url,
            spec.chain_url.as_deref(),
            expected_status,
            PROBE_TIMEOUT,
            meow_proxy::health::PROVIDER_HEALTHCHECK_CONCURRENCY,
            hold,
        );
        // Cancellation consumes the watch version. Leave it unseen by the
        // loop so the next wake also rebinds the soft budget, even if loss
        // and recovery were coalesced into a single change.
        let mut sweep_network = offline.clone();
        let results = tokio::select! {
            biased;
            _ = sweep_network.changed() => {
                stale = true;
                // The pre-sweep drain may have consumed the change's permit.
                if !*offline.borrow() {
                    if let Some(wake) = group.probe_wake() {
                        wake.notify_one();
                    }
                }
                continue;
            }
            results = sweep => results,
        };
        for member in results {
            total_count += 1;
            if member.delay > 0 {
                alive_count += 1;
                if dead_members.contains(member.name.as_str()) {
                    info!(
                        "health-check: {} / {} recovered ({}ms)",
                        spec.group_name, member.name, member.delay
                    );
                }
            } else {
                let reason = member.error.as_deref().unwrap_or("probe failed");
                let was_dead = dead_members.contains(member.name.as_str());
                let first_in_tick = current_dead.insert(SmolStr::from(&member.name));
                if !was_dead && first_in_tick {
                    warn!(
                        "health-check: {} / {} is dead ({})",
                        spec.group_name, member.name, reason
                    );
                } else {
                    debug!(
                        "health-check: {} / {} is still dead ({})",
                        spec.group_name, member.name, reason
                    );
                }
            }
        }
        dead_members = current_dead;

        // Record the generation only now that a probe round actually ran
        // (and only the pre-probe snapshot: any use that arrived *during*
        // the probes must still trigger the next tick).  Consuming it
        // earlier would let a tick with zero resolved members starve a
        // lazy group of its next probe.
        if total_count > 0 {
            last_probed_generation = generation;
        }

        info!(
            "health-check: {} — {}/{} alive",
            spec.group_name, alive_count, total_count
        );

        if let Some(chain) = group.chain_health() {
            // A block outlives the gap to the next round, which probes
            // the member again if it is among those the round tries: one
            // that still fails stays blocked, one that passes is cleared.
            tokio::select! {
                biased;
                _ = sweep_network.changed() => {
                    stale = true;
                    continue;
                }
                () = probe_chain_targets(&spec, &group, chain, proxies, expected_status, hold) => {}
            }
        }

        let after_change = after_change || refreshed;
        let was_all_dead = !had_any_alive_before || last_alive_count == Some(0);
        if alive_count > 0 && (was_all_dead || after_change) {
            wake_dependent_parents(
                &spec.group_name,
                proxies,
                &wakes,
                after_change,
                was_all_dead,
            );
        }

        let finished_at = tokio::time::Instant::now();
        last_probe_finished = Some(finished_at);
        last_alive_count = (total_count > 0).then_some(alive_count);

        // One retry at the existing all-dead deadline even for a lazy
        // group whose first sweep raced network setup.
        retry_change = stale && total_count > 0 && alive_count == 0;
        stale = false;
        let next_delay = if total_count > 0 && alive_count == 0 {
            all_dead_streak = all_dead_streak.saturating_add(1);
            // Eager groups always use capped exponential backoff while 0/N;
            // lazy groups fast-retry only when new traffic arrived during this
            // probe (otherwise they wait for `probe_wake` or `parent_wake`).
            if retry_change || !spec.lazy || group.usage_generation() != last_probed_generation {
                all_dead_retry_delay(interval_secs, all_dead_streak)
            } else {
                interval
            }
        } else {
            all_dead_streak = 0;
            interval
        };
        next_deadline = deadline_after(finished_at, next_delay);
    }
}

/// Probe the `dialer-proxy` chains that run through `group`, once its own
/// URL test has refreshed the member delays the probes are ordered by. See
/// [`meow_common::chain_health`].
async fn probe_chain_targets(
    spec: &HealthCheckSpec,
    group: &Arc<dyn Proxy>,
    chain: &ChainHealth,
    proxies: &HashMap<SmolStr, Arc<dyn Proxy>>,
    expected_status: Option<&str>,
    hold: Duration,
) {
    for (target, owners) in chain.targets() {
        let Some(owner) = owners
            .iter()
            .rev()
            .find_map(|name| resolve_owner(proxies, name))
        else {
            debug!(
                "health-check: {} — no outbound left that dials {target} through it",
                spec.group_name
            );
            continue;
        };
        let (probe_url, probe_expected, fell_back) = meow_proxy::health::resolve_chain_probe_url(
            &spec.url,
            spec.chain_url.as_deref(),
            expected_status,
            &target,
        );
        if fell_back {
            debug!(
                "health-check: {} — url '{}' targets chain server {target}; probing chain via                  '{}' against {probe_url}",
                spec.group_name,
                spec.url,
                owner.name(),
            );
        }
        let report = meow_proxy::health::probe_chain_target(
            group,
            &target,
            &owner,
            probe_url,
            probe_expected,
            PROBE_TIMEOUT,
            hold,
        )
        .await;
        if !report.reached.is_empty() || !report.blocked.is_empty() || !report.failed.is_empty() {
            info!(
                "health-check: {} — dialer-proxy chain to {target} via '{}': {} reached, {} \
                 blocked, {} failed",
                spec.group_name,
                owner.name(),
                report.reached.len(),
                report.blocked.len(),
                report.failed.len()
            );
        }
    }
}

/// The outbound `name` names: a route-table entry, or a provider-sourced
/// member of a group there. Provider nodes that carry their own
/// `dialer-proxy` are not route-table keys.
fn resolve_owner(proxies: &HashMap<SmolStr, Arc<dyn Proxy>>, name: &str) -> Option<Arc<dyn Proxy>> {
    if let Some(proxy) = proxies.get(name) {
        return Some(Arc::clone(proxy));
    }
    proxies
        .values()
        .filter_map(|p| p.member_proxies())
        .flatten()
        .find(|p| p.name() == name)
}

#[cfg(test)]
mod tests {
    mod network_change;
    use super::*;
    use crate::Tunnel;
    use meow_common::{Metadata, Proxy, ProxyAdapter};
    use meow_config::extract_health_check_specs as extract_specs;

    fn stub_tunnel() -> Tunnel {
        let resolver = std::sync::Arc::new(meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            true,
            false,
        ));
        Tunnel::new(resolver)
    }

    fn raw_group(
        name: &str,
        group_type: &str,
        interval: Option<u64>,
    ) -> meow_config::raw::RawProxyGroup {
        meow_config::raw::RawProxyGroup {
            name: name.into(),
            group_type: group_type.into(),
            interval,
            ..Default::default()
        }
    }

    /// Issue #648 review: `PUT /configs?force=true` persists raw intervals
    /// that never passed `build_proxy_layer` — the consumer-side clamp in
    /// `run_health_check_loop` must keep a `u64::MAX` spec from panicking
    /// or hanging the task's first poll. A dead `Weak` exits after the
    /// first tick regardless.
    #[tokio::test]
    async fn absurd_interval_spec_exits_cleanly() {
        let spec = HealthCheckSpec {
            group_name: "x".into(),
            url: "http://probe.test/204".into(),
            chain_url: None,
            interval_secs: u64::MAX,
            lazy: false,
        };
        let dead: Weak<TunnelInner> = Weak::new();
        tokio::time::timeout(Duration::from_secs(5), run_health_check_loop(dead, spec))
            .await
            .expect("absurd interval spec must not hang or panic");
    }

    /// Issue #514: the supervisor must spawn for added groups, abort for
    /// removed ones, respawn on spec change, and restart dead tasks —
    /// previously checks were startup-only.
    #[tokio::test]
    async fn reconcile_adds_removes_and_respawns_specs() {
        let tunnel = stub_tunnel();
        let mut sup = HealthCheckSupervisor::default();

        // Add a group → task spawned.
        sup.reconcile(
            tunnel.inner(),
            &extract_specs(&[raw_group("a", "url-test", Some(3600))]),
        );
        assert_eq!(sup.task_count(), 1);
        let first = sup.tasks["a"].1.id();

        // Identical spec → no churn.
        sup.reconcile(
            tunnel.inner(),
            &extract_specs(&[raw_group("a", "url-test", Some(3600))]),
        );
        assert_eq!(sup.task_count(), 1);
        assert_eq!(sup.tasks["a"].1.id(), first, "same spec keeps task");

        // Changed interval → respawn (new task identity).
        sup.reconcile(
            tunnel.inner(),
            &extract_specs(&[raw_group("a", "url-test", Some(60))]),
        );
        assert_eq!(sup.task_count(), 1);
        assert_ne!(sup.tasks["a"].1.id(), first, "changed spec respawns");

        // Type change to non-probing → task removed.
        sup.reconcile(
            tunnel.inner(),
            &extract_specs(&[raw_group("a", "select", None)]),
        );
        assert_eq!(sup.task_count(), 0, "non-checkable group aborts task");

        // Removed entirely → abort.
        sup.reconcile(
            tunnel.inner(),
            &extract_specs(&[
                raw_group("a", "url-test", None),
                raw_group("b", "fallback", None),
            ]),
        );
        assert_eq!(sup.task_count(), 2);
        sup.reconcile(tunnel.inner(), &extract_specs(&[]));
        assert_eq!(sup.task_count(), 0, "empty group set aborts all tasks");
    }

    /// Upstream `HealthCheck.auto()` is `interval != 0`: an explicit
    /// `interval: 0` must disable periodic checks — no spec is emitted and
    /// a previously-running task is removed by reconcile.
    #[tokio::test]
    async fn interval_zero_disables_periodic_checks() {
        let tunnel = stub_tunnel();
        let mut sup = HealthCheckSupervisor::default();
        sup.reconcile(
            tunnel.inner(),
            &extract_specs(&[raw_group("a", "url-test", Some(3600))]),
        );
        assert_eq!(sup.task_count(), 1);

        assert!(
            extract_specs(&[raw_group("a", "url-test", Some(0))]).is_empty(),
            "interval: 0 must not emit a probe spec"
        );
        sup.reconcile(
            tunnel.inner(),
            &extract_specs(&[raw_group("a", "url-test", Some(0))]),
        );
        assert_eq!(sup.task_count(), 0, "interval 0 removes the task");
    }

    /// Issue #485: `load-balance` accepts `url`/`interval`/`lazy` and must
    /// be swept like `url-test`/`fallback` instead of silently never probing.
    #[test]
    fn extract_specs_includes_load_balance_with_defaults() {
        let specs = extract_specs(&[raw_group("lb", "load-balance", None)]);
        assert_eq!(specs.len(), 1, "load-balance must produce a probe spec");
        assert_eq!(specs[0].group_name, "lb");
        assert_eq!(specs[0].url, "https://www.gstatic.com/generate_204");
        assert_eq!(specs[0].interval_secs, 300);
        assert!(specs[0].lazy);
    }

    #[tokio::test]
    async fn extract_specs_with_default_lazy_honors_global_default_and_group_override() {
        let groups = [
            raw_group("inherit-ut", "url-test", Some(3600)),
            raw_group("inherit-fb", "fallback", Some(3600)),
            raw_group("inherit-lb", "load-balance", Some(3600)),
            meow_config::raw::RawProxyGroup {
                lazy: Some(true),
                ..raw_group("explicit-true", "url-test", Some(3600))
            },
            meow_config::raw::RawProxyGroup {
                lazy: Some(false),
                ..raw_group("explicit-false", "fallback", Some(3600))
            },
        ];

        let default_true = meow_config::extract_health_check_specs_with_default(&groups, true);
        let by_name = |specs: &[HealthCheckSpec], name: &str| {
            specs.iter().find(|s| s.group_name == name).unwrap().lazy
        };
        assert!(by_name(&default_true, "inherit-ut"));
        assert!(by_name(&default_true, "inherit-fb"));
        assert!(by_name(&default_true, "inherit-lb"));
        assert!(by_name(&default_true, "explicit-true"));
        assert!(!by_name(&default_true, "explicit-false"));

        let default_false = meow_config::extract_health_check_specs_with_default(&groups, false);
        assert!(!by_name(&default_false, "inherit-ut"));
        assert!(!by_name(&default_false, "inherit-fb"));
        assert!(!by_name(&default_false, "inherit-lb"));
        assert!(by_name(&default_false, "explicit-true"));
        assert!(!by_name(&default_false, "explicit-false"));

        // Reconcile respawns inheriting tasks when global default flips,
        // without churning tasks whose explicit `lazy` stayed identical.
        let tunnel = stub_tunnel();
        let mut sup = HealthCheckSupervisor::default();
        sup.reconcile(tunnel.inner(), &default_true);
        let inherit_id = sup.tasks["inherit-ut"].1.id();
        let explicit_id = sup.tasks["explicit-true"].1.id();

        sup.reconcile(tunnel.inner(), &default_false);
        assert_ne!(
            sup.tasks["inherit-ut"].1.id(),
            inherit_id,
            "flipping global default must respawn groups inheriting lazy"
        );
        assert_eq!(
            sup.tasks["explicit-true"].1.id(),
            explicit_id,
            "groups with explicit lazy must not churn on global default flip"
        );
    }

    /// Issue #555: `select`/`relay` accept `url`/`interval`/`lazy` in the
    /// flat `RawProxyGroup` shape but never run probes — even when the
    /// fields are set explicitly, no spec may be emitted.  Upstream
    /// sweeps static members of every group type (mihomo `90bf158`);
    /// meow warns at parse instead (Class B, ADR-0002).
    #[test]
    fn extract_specs_skips_select_and_relay_with_health_fields() {
        for group_type in ["select", "relay"] {
            let g = meow_config::raw::RawProxyGroup {
                name: "g".into(),
                group_type: group_type.into(),
                url: Some("https://example.com/204".into()),
                chain_url: Some("http://probe.example/204".into()),
                interval: Some(60),
                lazy: Some(true),
                tolerance: Some(100),
                expected_status: Some("204".into()),
                ..Default::default()
            };
            assert!(
                extract_specs(&[g]).is_empty(),
                "{group_type} with health fields must not emit a probe spec"
            );
        }
    }

    /// A task that died on its own is restarted at the next reconcile.
    #[tokio::test]
    async fn reconcile_restarts_dead_tasks() {
        let tunnel = stub_tunnel();
        let mut sup = HealthCheckSupervisor::default();
        sup.reconcile(
            tunnel.inner(),
            &extract_specs(&[raw_group("a", "url-test", Some(3600))]),
        );
        assert_eq!(sup.task_count(), 1);
        let first = sup.tasks["a"].1.id();
        // Simulate a crashed loop — abort only schedules cancellation, so
        // poll `is_finished` to a deadline instead of assuming one yield
        // is enough.
        sup.tasks["a"].1.abort();
        until(Duration::from_secs(5), || sup.tasks["a"].1.is_finished()).await;
        sup.reconcile(
            tunnel.inner(),
            &extract_specs(&[raw_group("a", "url-test", Some(3600))]),
        );
        assert_eq!(sup.task_count(), 1, "dead task is reaped and respawned");
        assert_ne!(
            sup.tasks["a"].1.id(),
            first,
            "replacement must be a new task"
        );
        assert!(
            !sup.tasks["a"].1.is_finished(),
            "replacement task must be running"
        );
    }

    /// Duplicate group names: last spec wins. Production rejects
    /// duplicate names at config build (issue #561), so this is the
    /// defensive contract for callers that hand `reconcile` raw
    /// declarations — including `PUT /configs?force=true` commits whose
    /// candidate failed the build but was persisted. A duplicate must
    /// not churn the task on every reconcile.
    #[tokio::test]
    async fn reconcile_dedups_duplicate_names_last_wins() {
        let tunnel = stub_tunnel();
        let mut sup = HealthCheckSupervisor::default();
        let groups = [
            raw_group("a", "url-test", Some(3600)),
            raw_group("a", "url-test", Some(60)),
        ];
        sup.reconcile(tunnel.inner(), &extract_specs(&groups));
        assert_eq!(sup.task_count(), 1);
        assert_eq!(sup.tasks["a"].0.interval_secs, 60, "last spec wins");
        let first = sup.tasks["a"].1.id();
        // Reconciling the same duplicate set must not respawn.
        sup.reconcile(tunnel.inner(), &extract_specs(&groups));
        assert_eq!(sup.tasks["a"].1.id(), first, "no churn on duplicates");
    }

    /// A checkable declaration shadowed by a same-named non-checkable one
    /// emits no spec — the defensive last-wins resolution applies across
    /// types too, so the select group would not be probed.
    #[test]
    fn extract_skips_checkable_shadowed_by_select() {
        let groups = [
            raw_group("a", "url-test", Some(60)),
            raw_group("a", "select", None),
        ];
        assert!(
            extract_specs(&groups).is_empty(),
            "last declaration is select — no health check"
        );
    }

    /// Probe tasks exit on their own once the tunnel is dropped — a
    /// `Weak` capture means an embedder that drops the last `Tunnel`
    /// doesn't leave check loops running forever (issue #514 review).
    #[tokio::test(start_paused = true)]
    async fn health_task_exits_when_tunnel_dropped() {
        let tunnel = stub_tunnel();
        let mut sup = HealthCheckSupervisor::default();
        sup.reconcile(
            tunnel.inner(),
            &extract_specs(&[raw_group("a", "url-test", Some(1))]),
        );
        let handle = sup.tasks.remove("a").unwrap().1;
        drop(tunnel);
        // The loop exits at the next tick when `upgrade` fails.
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(handle.is_finished(), "task exits after tunnel drop");
    }

    #[test]
    fn lazy_probe_requires_new_group_use() {
        assert!(!should_probe(true, 0, 0));
        assert!(should_probe(true, 1, 0));
        assert!(!should_probe(true, 1, 1));
        assert!(should_probe(true, 2, 1));
        assert!(should_probe(false, 0, 0));
    }

    // --- End-to-end scheduler tests -------------------------------------------------
    //
    // These drive the real `run_health_check_loop` against a `Tunnel` whose
    // group members are probe-answering mocks, so the tick → generation →
    // probe/skip state machine is exercised instead of just `should_probe`.

    /// A `ProxyConn` that answers any write with a canned `204 No Content`
    /// response, so `probe_and_record` completes without network I/O — the
    /// loop stays deterministic under `start_paused`.
    struct Canned204Conn {
        reply: &'static [u8],
        pos: usize,
    }

    impl Canned204Conn {
        fn new() -> Self {
            Self {
                reply: b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
                pos: 0,
            }
        }
    }

    impl tokio::io::AsyncRead for Canned204Conn {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if self.pos >= self.reply.len() {
                return std::task::Poll::Ready(Ok(()));
            }
            let n = buf.remaining().min(self.reply.len() - self.pos);
            let start = self.pos;
            self.pos += n;
            let reply = self.reply;
            buf.put_slice(&reply[start..start + n]);
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl tokio::io::AsyncWrite for Canned204Conn {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl meow_common::ProxyConn for Canned204Conn {}

    /// Leaf `Proxy` whose `dial_tcp` always succeeds and counts every dial,
    /// so tests can tell probe dials apart from group-use dials.
    struct ProbeMock {
        name: String,
        refresh_on_lookup: Option<Arc<ParentWake>>,
        health: meow_common::ProxyHealth,
        dials: std::sync::atomic::AtomicUsize,
    }

    impl ProbeMock {
        fn named(name: &str) -> std::sync::Arc<Self> {
            std::sync::Arc::new(Self {
                name: name.to_string(),
                refresh_on_lookup: None,
                health: meow_common::ProxyHealth::new(),
                dials: std::sync::atomic::AtomicUsize::new(0),
            })
        }

        fn dials(&self) -> usize {
            self.dials.load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    #[async_trait::async_trait]
    impl meow_common::ProxyAdapter for ProbeMock {
        fn name(&self) -> &str {
            &self.name
        }

        fn adapter_type(&self) -> meow_common::AdapterType {
            meow_common::AdapterType::Shadowsocks
        }

        fn addr(&self) -> &str {
            ""
        }

        fn support_udp(&self) -> bool {
            false
        }

        async fn dial_tcp(
            &self,
            _metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
            self.dials
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(Box::new(Canned204Conn::new()))
        }

        async fn dial_udp(
            &self,
            _metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
            Err(meow_common::MeowError::NotSupported(
                "probe mock has no udp".into(),
            ))
        }

        fn health(&self) -> &meow_common::ProxyHealth {
            &self.health
        }
    }

    impl meow_common::Proxy for ProbeMock {
        fn member_proxies(&self) -> Option<Vec<Arc<dyn Proxy>>> {
            let wake = self.refresh_on_lookup.as_ref()?;
            wake.refreshed
                .store(true, std::sync::atomic::Ordering::Release);
            wake.notify.notify_one();
            Some(vec![])
        }

        fn alive(&self) -> bool {
            self.health.alive()
        }

        fn alive_for_url(&self, _url: &str) -> bool {
            self.health.alive()
        }

        fn last_delay(&self) -> u16 {
            self.health.last_delay()
        }

        fn last_delay_for_url(&self, _url: &str) -> u16 {
            self.health.last_delay()
        }

        fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
            self.health.delay_history()
        }
    }

    /// Poll `cond` every 50 virtual ms until it holds; panic past `deadline`.
    async fn until(deadline: Duration, cond: impl Fn() -> bool) {
        let end = tokio::time::Instant::now() + deadline;
        while !cond() {
            assert!(
                tokio::time::Instant::now() < end,
                "condition not met within {deadline:?}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn tunnel_with_lazy_fallback(
        tunnel: &Tunnel,
        group: &std::sync::Arc<meow_proxy::group::fallback::FallbackGroup>,
        members: &[(&str, std::sync::Arc<ProbeMock>)],
    ) {
        use std::collections::HashMap;
        let mut proxies: HashMap<smol_str::SmolStr, std::sync::Arc<dyn Proxy>> = HashMap::new();
        for (name, mock) in members {
            proxies.insert((*name).into(), std::sync::Arc::<ProbeMock>::clone(mock));
        }
        proxies.insert(
            "lazy-fb".into(),
            std::sync::Arc::<meow_proxy::group::fallback::FallbackGroup>::clone(group),
        );
        tunnel.update_proxies(proxies, Default::default());
    }

    #[tokio::test(start_paused = true)]
    async fn lazy_loop_probes_only_after_new_group_use() {
        let resolver = std::sync::Arc::new(meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            true,
            false,
        ));
        let tunnel = Tunnel::new(resolver);
        let a = ProbeMock::named("a");
        let b = ProbeMock::named("b");
        let group = std::sync::Arc::new(meow_proxy::group::fallback::FallbackGroup::new(
            "lazy-fb",
            vec![
                std::sync::Arc::clone(&a) as std::sync::Arc<dyn Proxy>,
                std::sync::Arc::clone(&b) as std::sync::Arc<dyn Proxy>,
            ],
        ));
        tunnel_with_lazy_fallback(
            &tunnel,
            &group,
            &[
                ("a", std::sync::Arc::clone(&a)),
                ("b", std::sync::Arc::clone(&b)),
            ],
        );

        let spec = HealthCheckSpec {
            group_name: "lazy-fb".into(),
            url: "http://probe.test/204".into(),
            chain_url: None,
            interval_secs: 1,
            lazy: true,
        };
        let task = tokio::spawn(run_health_check_loop(Arc::downgrade(tunnel.inner()), spec));

        // Before the first interval elapses the loop has only consumed the
        // immediate first tick — an unused lazy group must not probe.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(a.dials(), 0, "unused lazy group must not probe");
        assert_eq!(b.dials(), 0, "unused lazy group must not probe");
        assert_eq!(group.usage_generation(), 0);

        // First use: the dial itself reaches member a but is not a probe.
        let _ = group
            .dial_tcp(&Metadata::default())
            .await
            .expect("mock member dials succeed");
        assert_eq!(a.dials(), 1, "use dial hit the first alive member");
        assert_eq!(group.usage_generation(), 1, "dial records group use");

        // The next tick probes both members (use since last probe).
        until(Duration::from_secs(3), || a.dials() >= 2 && b.dials() >= 1).await;
        assert_eq!(a.dials(), 2, "one probe dial in addition to the use dial");
        assert_eq!(b.dials(), 1, "every member is probed");
        assert!(a.last_delay() >= 1, "probe result recorded into health");

        // No new use since the probe: later ticks must not probe again.
        let a_before = a.dials();
        let b_before = b.dials();
        tokio::time::sleep(Duration::from_millis(2_500)).await;
        assert_eq!(a.dials(), a_before, "no new use means no new probe");
        assert_eq!(b.dials(), b_before, "no new use means no new probe");

        // Use again — probing resumes at the next tick.
        let _ = group
            .dial_tcp(&Metadata::default())
            .await
            .expect("mock member dials succeed");
        assert_eq!(a.dials(), a_before + 1, "second use dial");
        until(Duration::from_secs(3), || {
            a.dials() > a_before + 1 && b.dials() > b_before
        })
        .await;
        assert_eq!(a.dials(), a_before + 2, "probe resumed after new use");
        assert_eq!(b.dials(), b_before + 1, "probe resumed after new use");

        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn eager_loop_probes_without_use() {
        let resolver = std::sync::Arc::new(meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            true,
            false,
        ));
        let tunnel = Tunnel::new(resolver);
        let a = ProbeMock::named("a");
        let b = ProbeMock::named("b");
        let group = std::sync::Arc::new(meow_proxy::group::fallback::FallbackGroup::new(
            "lazy-fb",
            vec![
                std::sync::Arc::clone(&a) as std::sync::Arc<dyn Proxy>,
                std::sync::Arc::clone(&b) as std::sync::Arc<dyn Proxy>,
            ],
        ));
        tunnel_with_lazy_fallback(
            &tunnel,
            &group,
            &[
                ("a", std::sync::Arc::clone(&a)),
                ("b", std::sync::Arc::clone(&b)),
            ],
        );

        let spec = HealthCheckSpec {
            group_name: "lazy-fb".into(),
            url: "http://probe.test/204".into(),
            chain_url: None,
            interval_secs: 1,
            lazy: false,
        };
        let task = tokio::spawn(run_health_check_loop(Arc::downgrade(tunnel.inner()), spec));

        // Non-lazy: the first tick completes immediately and probes even
        // though the group has never been used.
        until(Duration::from_secs(5), || a.dials() >= 1 && b.dials() >= 1).await;
        assert_eq!(a.dials(), 1, "immediate first tick probes unused members");
        assert!(a.last_delay() >= 1);

        task.abort();
    }

    /// Issue #555: `expected-status` on a `load-balance` group must reach
    /// the sweep — a canned 204 answer against `expected_status("200")`
    /// marks the member dead. Without the `with_expected_status` wiring
    /// the probe would accept the default range and the member would
    /// stay alive, so this fails if the plumbing is reverted.
    #[tokio::test(start_paused = true)]
    async fn lb_expected_status_reaches_probe() {
        let tunnel = stub_tunnel();
        let a = ProbeMock::named("a");
        let group = std::sync::Arc::new(
            meow_proxy::group::load_balance::LoadBalanceGroup::new(
                "lb",
                vec![std::sync::Arc::clone(&a) as std::sync::Arc<dyn Proxy>],
                meow_proxy::group::load_balance::LbStrategy::RoundRobin,
            )
            .with_expected_status("200".to_string()),
        );

        let mut proxies: HashMap<smol_str::SmolStr, std::sync::Arc<dyn Proxy>> = HashMap::new();
        proxies.insert("a".into(), std::sync::Arc::<ProbeMock>::clone(&a));
        proxies.insert(
            "lb".into(),
            std::sync::Arc::<meow_proxy::group::load_balance::LoadBalanceGroup>::clone(&group),
        );
        tunnel.update_proxies(proxies, Default::default());

        let spec = HealthCheckSpec {
            group_name: "lb".into(),
            url: "http://probe.test/204".into(),
            chain_url: None,
            interval_secs: 1,
            lazy: false,
        };
        let task = tokio::spawn(run_health_check_loop(Arc::downgrade(tunnel.inner()), spec));

        until(Duration::from_secs(5), || a.dials() >= 1).await;
        assert!(
            !a.alive(),
            "expected-status '200' must reject the canned 204 — member dead"
        );
        assert_eq!(a.last_delay(), 0, "failed probe records delay 0");

        task.abort();
    }

    /// Issue #543 item 1: members that come from a `use:` / `include-all`
    /// provider slot are not keys of the route table. The sweep used to
    /// resolve `members()` names through that table, so a provider-backed
    /// member was never probed and a `use:`-only group woke every interval
    /// to probe nothing.
    #[tokio::test(start_paused = true)]
    async fn eager_loop_probes_provider_slot_members() {
        let tunnel = stub_tunnel();
        let static_member = ProbeMock::named("static");
        let provider_member = ProbeMock::named("from-provider");
        let slot: meow_common::ProviderSlot =
            std::sync::Arc::new(parking_lot::RwLock::new(vec![std::sync::Arc::clone(
                &provider_member,
            )
                as std::sync::Arc<dyn Proxy>]));
        let group = std::sync::Arc::new(
            meow_proxy::group::fallback::FallbackGroup::new_with_providers(
                "use-fb",
                vec![std::sync::Arc::clone(&static_member) as std::sync::Arc<dyn Proxy>],
                vec![slot],
            ),
        );

        // Mirror a real registry: the static node and the group are keys,
        // the provider node is only reachable through the group's slot.
        let mut proxies: HashMap<smol_str::SmolStr, std::sync::Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(
            "static".into(),
            std::sync::Arc::<ProbeMock>::clone(&static_member),
        );
        proxies.insert(
            "use-fb".into(),
            std::sync::Arc::<meow_proxy::group::fallback::FallbackGroup>::clone(&group),
        );
        tunnel.update_proxies(proxies, Default::default());

        let spec = HealthCheckSpec {
            group_name: "use-fb".into(),
            url: "http://probe.test/204".into(),
            chain_url: None,
            interval_secs: 1,
            lazy: false,
        };
        let task = tokio::spawn(run_health_check_loop(Arc::downgrade(tunnel.inner()), spec));

        until(Duration::from_secs(5), || {
            static_member.dials() >= 1 && provider_member.dials() >= 1
        })
        .await;
        assert_eq!(static_member.dials(), 1, "static member probed once");
        assert_eq!(
            provider_member.dials(),
            1,
            "provider-slot member must be probed by the sweep (issue #543)"
        );
        assert!(
            provider_member.last_delay() >= 1,
            "probe result recorded into the provider member's health"
        );
        assert!(
            group.alive(),
            "group becomes alive through its provider member"
        );

        task.abort();
    }

    struct TransitHopMock {
        name: String,
        health: meow_common::ProxyHealth,
        audit_port: Option<u16>,
        single_hop_targets: parking_lot::Mutex<Vec<(String, u16)>>,
    }

    impl TransitHopMock {
        fn clean(name: &str) -> std::sync::Arc<Self> {
            std::sync::Arc::new(Self {
                name: name.to_string(),
                health: meow_common::ProxyHealth::new(),
                audit_port: None,
                single_hop_targets: parking_lot::Mutex::new(Vec::new()),
            })
        }

        fn auditing(name: &str, port: u16) -> std::sync::Arc<Self> {
            std::sync::Arc::new(Self {
                name: name.to_string(),
                health: meow_common::ProxyHealth::new(),
                audit_port: Some(port),
                single_hop_targets: parking_lot::Mutex::new(Vec::new()),
            })
        }

        fn single_hop_targets(&self) -> Vec<(String, u16)> {
            self.single_hop_targets.lock().clone()
        }
    }

    struct ClosedStreamConn;

    impl tokio::io::AsyncRead for ClosedStreamConn {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl tokio::io::AsyncWrite for ClosedStreamConn {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl meow_common::ProxyConn for ClosedStreamConn {}

    #[async_trait::async_trait]
    impl meow_common::ProxyAdapter for TransitHopMock {
        fn name(&self) -> &str {
            &self.name
        }

        fn adapter_type(&self) -> meow_common::AdapterType {
            meow_common::AdapterType::Shadowsocks
        }

        fn addr(&self) -> &str {
            "198.51.100.1:443"
        }

        fn support_udp(&self) -> bool {
            false
        }

        async fn dial_tcp(
            &self,
            metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
            if self.audit_port == Some(metadata.dst_port) {
                return Ok(Box::new(ClosedStreamConn));
            }
            if metadata.dst_port == 18999 {
                self.single_hop_targets
                    .lock()
                    .push((metadata.host.to_string(), metadata.dst_port));
                return Ok(Box::new(Canned204Conn {
                    reply: b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    pos: 0,
                }));
            }
            Ok(Box::new(Canned204Conn::new()))
        }

        async fn dial_udp(
            &self,
            _metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
            Err(meow_common::MeowError::UdpNotSupported)
        }

        fn health(&self) -> &meow_common::ProxyHealth {
            &self.health
        }
    }

    impl meow_common::Proxy for TransitHopMock {
        fn alive(&self) -> bool {
            self.health.alive()
        }

        fn alive_for_url(&self, _url: &str) -> bool {
            self.health.alive()
        }

        fn last_delay(&self) -> u16 {
            self.health.last_delay()
        }

        fn last_delay_for_url(&self, _url: &str) -> u16 {
            self.health.last_delay()
        }

        fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
            self.health.delay_history()
        }
    }

    struct StreamAsProxyConn<S>(S);

    impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for StreamAsProxyConn<S> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for StreamAsProxyConn<S> {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync>
        meow_common::ProxyConn for StreamAsProxyConn<S>
    {
    }

    struct SelfIsolatedLandingMock {
        name: String,
        server_ip: &'static str,
        port: u16,
        addr: String,
        dialer: Option<meow_proxy::dialer::NamedProxyDialer>,
        health: meow_common::ProxyHealth,
        relayed_targets: parking_lot::Mutex<Vec<(String, u16)>>,
        self_dial_hits: std::sync::atomic::AtomicUsize,
    }

    impl SelfIsolatedLandingMock {
        fn new(name: &str, server_ip: &'static str, port: u16) -> std::sync::Arc<Self> {
            std::sync::Arc::new(Self {
                name: name.to_string(),
                server_ip,
                port,
                addr: format!("{server_ip}:{port}"),
                dialer: None,
                health: meow_common::ProxyHealth::new(),
                relayed_targets: parking_lot::Mutex::new(Vec::new()),
                self_dial_hits: std::sync::atomic::AtomicUsize::new(0),
            })
        }

        fn chained(
            name: &str,
            server_ip: &'static str,
            port: u16,
            dialer_name: &str,
            registry: &meow_proxy::dialer::ProxyRegistry,
        ) -> std::sync::Arc<Self> {
            let dialer = meow_proxy::dialer::NamedProxyDialer::new(
                meow_proxy::dialer::DialerTarget::new(dialer_name, registry),
            )
            .owned_by(name);
            std::sync::Arc::new(Self {
                name: name.to_string(),
                server_ip,
                port,
                addr: format!("{server_ip}:{port}"),
                dialer: Some(dialer),
                health: meow_common::ProxyHealth::new(),
                relayed_targets: parking_lot::Mutex::new(Vec::new()),
                self_dial_hits: std::sync::atomic::AtomicUsize::new(0),
            })
        }

        fn relayed_targets(&self) -> Vec<(String, u16)> {
            self.relayed_targets.lock().clone()
        }

        fn self_dial_hits(&self) -> usize {
            self.self_dial_hits
                .load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    #[async_trait::async_trait]
    impl meow_common::ProxyAdapter for SelfIsolatedLandingMock {
        fn name(&self) -> &str {
            &self.name
        }

        fn adapter_type(&self) -> meow_common::AdapterType {
            meow_common::AdapterType::Shadowsocks
        }

        fn addr(&self) -> &str {
            &self.addr
        }

        fn support_udp(&self) -> bool {
            false
        }

        fn has_configured_dialer(&self) -> bool {
            self.dialer.is_some()
        }

        fn dialer_front(&self) -> Option<std::sync::Arc<dyn Proxy>> {
            self.dialer
                .as_ref()
                .and_then(meow_proxy::dialer::TcpDialer::front_proxy)
        }

        async fn dial_tcp(
            &self,
            metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
            use meow_proxy::dialer::TcpDialer as _;
            let Some(dialer) = &self.dialer else {
                return Err(meow_common::MeowError::Proxy("direct dial unused".into()));
            };
            let stream = dialer
                .dial(self.server_ip, self.port, metadata.is_internal())
                .await
                .map_err(|e| meow_common::MeowError::Proxy(e.to_string()))?;
            self.connect_over(Box::new(StreamAsProxyConn(stream)), metadata)
                .await
        }

        async fn connect_over(
            &self,
            mut stream: Box<dyn meow_common::ProxyConn>,
            metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            stream
                .write_all(b"handshake")
                .await
                .map_err(meow_common::MeowError::Io)?;
            let mut probe_byte = [0u8; 1];
            let n = stream
                .read(&mut probe_byte)
                .await
                .map_err(meow_common::MeowError::Io)?;
            if n == 0 {
                return Err(meow_common::MeowError::Proxy("ss: EOF inside salt".into()));
            }
            self.relayed_targets
                .lock()
                .push((metadata.host.to_string(), metadata.dst_port));
            if metadata.host.as_str() == self.server_ip {
                self.self_dial_hits
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return Err(meow_common::MeowError::Proxy(format!(
                    "direct dial to private/non-global target {}:{} blocked (disallow-private policy)",
                    metadata.host, metadata.dst_port
                )));
            }
            Ok(Box::new(Canned204Conn::new()))
        }

        async fn dial_udp(
            &self,
            _metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
            Err(meow_common::MeowError::UdpNotSupported)
        }

        fn health(&self) -> &meow_common::ProxyHealth {
            &self.health
        }
    }

    impl meow_common::Proxy for SelfIsolatedLandingMock {
        fn alive(&self) -> bool {
            self.health.alive()
        }

        fn alive_for_url(&self, _url: &str) -> bool {
            self.health.alive()
        }

        fn last_delay(&self) -> u16 {
            self.health.last_delay()
        }

        fn last_delay_for_url(&self, _url: &str) -> u16 {
            self.health.last_delay()
        }

        fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
            self.health.delay_history()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn chain_probe_decouples_from_landing_url_blocks_audited_hop_and_revives_owner() {
        let tunnel = stub_tunnel();
        let jp_audited = TransitHopMock::auditing("jp-01", 23302);
        let us_clean = TransitHopMock::clean("us-01");
        let landing = SelfIsolatedLandingMock::new("landing-ss", "203.0.113.10", 23302);
        landing.health.set_alive(false);

        let group = std::sync::Arc::new(
            meow_proxy::group::urltest::UrlTestGroup::new(
                "transit-pool",
                vec![
                    std::sync::Arc::clone(&jp_audited) as std::sync::Arc<dyn Proxy>,
                    std::sync::Arc::clone(&us_clean) as std::sync::Arc<dyn Proxy>,
                ],
                80,
            )
            .with_runtime_options(
                "http://203.0.113.10:18999/".to_string(),
                "200".to_string(),
                None,
            ),
        );
        let target = meow_common::ChainTarget::from_server_addr(landing.addr()).unwrap();
        group
            .chain_health()
            .unwrap()
            .note_owner(&target, "landing-ss");

        let mut proxies: HashMap<smol_str::SmolStr, std::sync::Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(
            "jp-01".into(),
            std::sync::Arc::<TransitHopMock>::clone(&jp_audited),
        );
        proxies.insert(
            "us-01".into(),
            std::sync::Arc::<TransitHopMock>::clone(&us_clean),
        );
        proxies.insert(
            "landing-ss".into(),
            std::sync::Arc::<SelfIsolatedLandingMock>::clone(&landing),
        );
        proxies.insert(
            "transit-pool".into(),
            std::sync::Arc::<meow_proxy::group::urltest::UrlTestGroup>::clone(&group),
        );
        tunnel.update_proxies(proxies, Default::default());

        let auto_spec = HealthCheckSpec {
            group_name: "transit-pool".into(),
            url: "http://203.0.113.10:18999/".into(),
            chain_url: None,
            interval_secs: 60,
            lazy: false,
        };
        let auto_task = tokio::spawn(run_health_check_loop(
            Arc::downgrade(tunnel.inner()),
            auto_spec,
        ));
        until(Duration::from_secs(5), || {
            !landing.relayed_targets().is_empty()
        })
        .await;
        auto_task.abort();

        assert_eq!(
            jp_audited.single_hop_targets(),
            vec![("203.0.113.10".to_string(), 18999)]
        );
        assert_eq!(
            us_clean.single_hop_targets(),
            vec![("203.0.113.10".to_string(), 18999)]
        );
        assert_eq!(landing.self_dial_hits(), 0);
        assert_eq!(
            landing.relayed_targets(),
            vec![("www.gstatic.com".to_string(), 443)]
        );

        let chain_url_spec = HealthCheckSpec {
            group_name: "transit-pool".into(),
            url: "http://203.0.113.10:18999/".into(),
            chain_url: Some("http://probe.example/generate_204".into()),
            interval_secs: 60,
            lazy: false,
        };
        let chain_task = tokio::spawn(run_health_check_loop(
            Arc::downgrade(tunnel.inner()),
            chain_url_spec,
        ));
        until(Duration::from_secs(5), || landing.alive()).await;
        chain_task.abort();

        assert_eq!(landing.self_dial_hits(), 0);
        let chain_health = group.chain_health().unwrap();
        assert!(chain_health.is_blocked(&target, "jp-01"));
        assert!(!chain_health.is_blocked(&target, "us-01"));
        assert_eq!(chain_health.carrier(&target).as_deref(), Some("us-01"));
    }

    #[tokio::test(start_paused = true)]
    async fn outer_group_sweep_decouples_chained_landing_member_from_self_targeted_url() {
        let tunnel = stub_tunnel();
        let jp_audited = TransitHopMock::auditing("jp-01", 23302);
        jp_audited.health.record_delay(10);
        let us_clean = TransitHopMock::clean("us-01");
        us_clean.health.record_delay(20);

        let transit_group = std::sync::Arc::new(
            meow_proxy::group::urltest::UrlTestGroup::new(
                "transit-pool",
                vec![
                    std::sync::Arc::clone(&jp_audited) as std::sync::Arc<dyn Proxy>,
                    std::sync::Arc::clone(&us_clean) as std::sync::Arc<dyn Proxy>,
                ],
                0,
            )
            .with_runtime_options(
                "http://203.0.113.10:18999/".to_string(),
                "200".to_string(),
                None,
            )
            .with_chain_url(Some("http://probe.example/generate_204".to_string())),
        );

        let registry = meow_proxy::dialer::ProxyRegistry::default();
        let chained_landing = SelfIsolatedLandingMock::chained(
            "landing-ss",
            "203.0.113.10",
            23302,
            "transit-pool",
            &registry,
        );
        let chained_landing_dyn: std::sync::Arc<dyn Proxy> =
            std::sync::Arc::<SelfIsolatedLandingMock>::clone(&chained_landing);
        let wrapper_inner = SelfIsolatedLandingMock::new("landing-wrap", "203.0.113.10", 23302);
        let clean_front = std::sync::Arc::new(
            meow_proxy::group::urltest::UrlTestGroup::new(
                "clean-front",
                vec![std::sync::Arc::clone(&us_clean) as std::sync::Arc<dyn Proxy>],
                0,
            )
            .with_chain_url(Some("http://probe.example/generate_204".to_string())),
        );
        let wrapper_landing: std::sync::Arc<dyn Proxy> =
            std::sync::Arc::new(meow_proxy::DialerProxyAdapter::new(
                std::sync::Arc::clone(&wrapper_inner) as std::sync::Arc<dyn Proxy>,
                meow_proxy::dialer::DialerTarget::new("clean-front", &registry),
            ));
        let outer_group = std::sync::Arc::new(
            meow_proxy::group::fallback::FallbackGroup::new(
                "landing-pool",
                vec![
                    std::sync::Arc::clone(&chained_landing_dyn),
                    std::sync::Arc::clone(&wrapper_landing),
                ],
            )
            .with_runtime_options(
                "http://203.0.113.10:18999/".to_string(),
                "200".to_string(),
                None,
            ),
        );

        let mut proxies: HashMap<smol_str::SmolStr, std::sync::Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(
            "jp-01".into(),
            std::sync::Arc::<TransitHopMock>::clone(&jp_audited),
        );
        proxies.insert(
            "us-01".into(),
            std::sync::Arc::<TransitHopMock>::clone(&us_clean),
        );
        proxies.insert(
            "landing-ss".into(),
            std::sync::Arc::clone(&chained_landing_dyn),
        );
        proxies.insert(
            "landing-wrap".into(),
            std::sync::Arc::clone(&wrapper_landing),
        );
        proxies.insert(
            "transit-pool".into(),
            std::sync::Arc::<meow_proxy::group::urltest::UrlTestGroup>::clone(&transit_group),
        );
        proxies.insert(
            "clean-front".into(),
            std::sync::Arc::<meow_proxy::group::urltest::UrlTestGroup>::clone(&clean_front),
        );
        proxies.insert(
            "landing-pool".into(),
            std::sync::Arc::<meow_proxy::group::fallback::FallbackGroup>::clone(&outer_group),
        );
        registry.publish(std::sync::Arc::new(proxies.clone()));
        tunnel.update_proxies(proxies, registry);

        let outer_spec = HealthCheckSpec {
            group_name: "landing-pool".into(),
            url: "http://203.0.113.10:18999/".into(),
            chain_url: None,
            interval_secs: 60,
            lazy: false,
        };
        let task = tokio::spawn(run_health_check_loop(
            Arc::downgrade(tunnel.inner()),
            outer_spec,
        ));
        until(Duration::from_secs(5), || {
            chained_landing_dyn.last_delay() >= 1 && wrapper_landing.last_delay() >= 1
        })
        .await;
        task.abort();

        assert!(chained_landing_dyn.alive());
        assert!(wrapper_landing.alive());
        assert_eq!(chained_landing.self_dial_hits(), 0);
        assert_eq!(wrapper_inner.self_dial_hits(), 0);
        assert_eq!(
            chained_landing.relayed_targets(),
            vec![("probe.example".to_string(), 80)],
        );
        assert_eq!(
            wrapper_inner.relayed_targets(),
            vec![("probe.example".to_string(), 80)],
        );
        let target = meow_common::ChainTarget::from_server_addr(chained_landing.addr()).unwrap();
        let chain_health = transit_group.chain_health().unwrap();
        assert!(chain_health.is_blocked(&target, "jp-01"));
        assert!(!chain_health.is_blocked(&target, "us-01"));
        assert_eq!(chain_health.carrier(&target).as_deref(), Some("us-01"));
    }

    #[tokio::test]
    async fn reconcile_respawns_when_chain_url_changes() {
        let tunnel = stub_tunnel();
        let mut sup = HealthCheckSupervisor::default();

        let mut group = raw_group("transit", "url-test", Some(3600));
        sup.reconcile(tunnel.inner(), &extract_specs(std::slice::from_ref(&group)));
        let first = sup.tasks["transit"].1.id();

        group.chain_url = Some("http://probe.example/generate_204".into());
        sup.reconcile(tunnel.inner(), &extract_specs(std::slice::from_ref(&group)));
        let second = sup.tasks["transit"].1.id();
        assert_ne!(second, first);

        sup.reconcile(tunnel.inner(), &extract_specs(std::slice::from_ref(&group)));
        assert_eq!(sup.tasks["transit"].1.id(), second);
    }

    #[derive(Clone, Copy)]
    enum ProbeMode {
        Opening,
        Healthy,
        Refused,
        Timeout,
    }

    struct SwitchableProbeMock {
        name: String,
        health: meow_common::ProxyHealth,
        mode: std::sync::Mutex<ProbeMode>,
    }

    impl SwitchableProbeMock {
        fn named(name: &str, mode: ProbeMode) -> Arc<Self> {
            Arc::new(Self {
                name: name.to_string(),
                health: meow_common::ProxyHealth::new(),
                mode: std::sync::Mutex::new(mode),
            })
        }

        fn set_mode(&self, mode: ProbeMode) {
            *self.mode.lock().unwrap() = mode;
        }
    }

    #[async_trait::async_trait]
    impl ProxyAdapter for SwitchableProbeMock {
        fn name(&self) -> &str {
            &self.name
        }
        fn adapter_type(&self) -> meow_common::AdapterType {
            meow_common::AdapterType::Shadowsocks
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(
            &self,
            _metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
            let mode = *self.mode.lock().unwrap();
            match mode {
                ProbeMode::Healthy => Ok(Box::new(Canned204Conn::new())),
                ProbeMode::Refused => {
                    Err(meow_common::MeowError::Proxy("connection refused".into()))
                }
                ProbeMode::Opening => Ok(Box::new(network_change::PendingOpen::new())),
                ProbeMode::Timeout => std::future::pending().await,
            }
        }
        async fn dial_udp(
            &self,
            _metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
            Err(meow_common::MeowError::NotSupported("no udp".into()))
        }
        fn health(&self) -> &meow_common::ProxyHealth {
            &self.health
        }
    }

    impl Proxy for SwitchableProbeMock {
        fn alive(&self) -> bool {
            self.health.alive()
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            self.health.alive()
        }
        fn last_delay(&self) -> u16 {
            self.health.last_delay()
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            self.health.last_delay()
        }
        fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
            self.health.delay_history()
        }
    }

    #[test]
    fn health_check_logs_dead_once_downgrades_repeats_and_logs_recovery() {
        crate::install_capture_fallback();
        #[derive(Clone)]
        struct Sink(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
            type Writer = Sink;
            fn make_writer(&'a self) -> Sink {
                self.clone()
            }
        }

        let sink = Sink(Arc::new(std::sync::Mutex::new(Vec::new())));
        let take_logs = || {
            let mut buf = sink.0.lock().unwrap();
            let s = String::from_utf8_lossy(&buf).into_owned();
            buf.clear();
            s
        };
        let subscriber = tracing_subscriber::fmt()
            .with_writer(sink.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .start_paused(true)
                .build()
                .unwrap()
                .block_on(async {
                    let tunnel = stub_tunnel();
                    let hk = SwitchableProbeMock::named("hk-01", ProbeMode::Healthy);
                    let jp = SwitchableProbeMock::named("jp-01", ProbeMode::Refused);
                    let sg = SwitchableProbeMock::named("sg-01", ProbeMode::Timeout);

                    let install_group =
                        |tunnel: &Tunnel, members: Vec<Arc<dyn Proxy>>| {
                            let group: Arc<dyn Proxy> =
                                Arc::new(meow_proxy::UrlTestGroup::new("auto", members, 50));
                            let mut proxies = HashMap::new();
                            proxies.insert("auto".into(), group);
                            tunnel.update_proxies(proxies, Default::default());
                        };

                    install_group(
                        &tunnel,
                        vec![
                            Arc::clone(&hk) as _,
                            Arc::clone(&jp) as _,
                            Arc::clone(&sg) as _,
                        ],
                    );

                    let probe_url = format!("{}://probe.example/generate_204", "http");
                    let spec = HealthCheckSpec {
                        group_name: "auto".into(),
                        url: probe_url,
                        chain_url: None,
                        interval_secs: 10,
                        lazy: false,
                    };
                    let mut sup = HealthCheckSupervisor::default();
                    sup.reconcile(tunnel.inner(), std::slice::from_ref(&spec));

                    let sink_ref = &sink;
                    let wait_for_summary = |expected_summary: &'static str| async move {
                        until(Duration::from_secs(25), || {
                            String::from_utf8_lossy(&sink_ref.0.lock().unwrap())
                                .contains(expected_summary)
                        })
                        .await;
                    };

                    wait_for_summary("health-check: auto — 1/3 alive").await;
                    let tick1 = take_logs();
                    let tick1_warns: Vec<_> =
                        tick1.lines().filter(|l| l.contains(" WARN ")).collect();
                    assert_eq!(
                        tick1_warns.len(),
                        2,
                        "expected exactly 1 WARN per newly dead member (no duplicate url_test WARN), got: {tick1}"
                    );
                    assert!(
                        tick1_warns.iter().any(|l| {
                            l.contains("health-check: auto / jp-01 is dead (dial: Proxy error: connection refused)")
                        }),
                        "expected transport reason on jp-01 WARN, got: {tick1}"
                    );
                    assert!(
                        tick1_warns.iter().any(|l| {
                            l.contains("health-check: auto / sg-01 is dead (timeout after 5s)")
                        }),
                        "expected timeout reason on sg-01 WARN, got: {tick1}"
                    );
                    assert!(
                        !tick1.contains("hk-01 recovered"),
                        "initially healthy member must not log recovered: {tick1}"
                    );

                    wait_for_summary("health-check: auto — 1/3 alive").await;
                    let tick2 = take_logs();
                    assert!(
                        !tick2.lines().any(|l| l.contains(" WARN ")),
                        "persistently dead members must emit 0 WARN lines on tick 2, got: {tick2}"
                    );
                    assert!(
                        tick2.contains(
                            "health-check: auto / jp-01 is still dead (dial: Proxy error: connection refused)"
                        ),
                        "expected DEBUG still-dead line for jp-01, got: {tick2}"
                    );
                    assert!(
                        tick2.contains(
                            "health-check: auto / sg-01 is still dead (timeout after 5s)"
                        ),
                        "expected DEBUG still-dead line for sg-01, got: {tick2}"
                    );

                    let jp_rebuilt = SwitchableProbeMock::named("jp-01", ProbeMode::Refused);
                    assert!(jp_rebuilt.alive(), "freshly built proxy starts alive=true");
                    sg.set_mode(ProbeMode::Healthy);
                    install_group(
                        &tunnel,
                        vec![
                            Arc::clone(&hk) as _,
                            Arc::clone(&jp_rebuilt) as _,
                            Arc::clone(&sg) as _,
                        ],
                    );
                    wait_for_summary("health-check: auto — 2/3 alive").await;
                    let tick3 = take_logs();
                    assert!(
                        !tick3.lines().any(|l| l.contains(" WARN ")),
                        "rebuilt provider Arc for same dead member must not re-warn, got: {tick3}"
                    );
                    assert!(
                        tick3.lines().any(|l| {
                            l.contains(" INFO ")
                                && l.contains("health-check: auto / sg-01 recovered (")
                        }),
                        "recovered member must emit INFO recovery line, got: {tick3}"
                    );

                    wait_for_summary("health-check: auto — 2/3 alive").await;
                    let tick4 = take_logs();
                    assert!(
                        !tick4.contains("sg-01 recovered"),
                        "steady healthy ticks must not repeat recovery log, got: {tick4}"
                    );

                    sg.set_mode(ProbeMode::Refused);
                    wait_for_summary("health-check: auto — 1/3 alive").await;
                    let tick5 = take_logs();
                    let tick5_warns: Vec<_> =
                        tick5.lines().filter(|l| l.contains(" WARN ")).collect();
                    assert_eq!(
                        tick5_warns.len(),
                        1,
                        "new outage after recovery must emit 1 WARN, got: {tick5}"
                    );
                    assert!(
                        tick5_warns[0].contains(
                            "health-check: auto / sg-01 is dead (dial: Proxy error: connection refused)"
                        ),
                        "expected fresh WARN for sg-01 outage, got: {tick5}"
                    );

                    install_group(&tunnel, vec![Arc::clone(&hk) as _]);
                    wait_for_summary("health-check: auto — 1/1 alive").await;
                    let _ = take_logs();
                    install_group(
                        &tunnel,
                        vec![Arc::clone(&hk) as _, Arc::clone(&jp_rebuilt) as _],
                    );
                    wait_for_summary("health-check: auto — 1/2 alive").await;
                    let tick7 = take_logs();
                    let tick7_warns: Vec<_> =
                        tick7.lines().filter(|l| l.contains(" WARN ")).collect();
                    assert_eq!(
                        tick7_warns.len(),
                        1,
                        "re-added dead member after removal must warn once, got: {tick7}"
                    );
                    assert!(tick7_warns[0].contains("health-check: auto / jp-01 is dead ("));
                });
        });
    }

    struct CountingSwitchableProbeMock {
        name: String,
        health: meow_common::ProxyHealth,
        mode: std::sync::Mutex<ProbeMode>,
        dials: std::sync::atomic::AtomicUsize,
    }

    impl CountingSwitchableProbeMock {
        fn named(name: &str, mode: ProbeMode) -> Arc<Self> {
            Arc::new(Self {
                name: name.to_string(),
                health: meow_common::ProxyHealth::new(),
                mode: std::sync::Mutex::new(mode),
                dials: std::sync::atomic::AtomicUsize::new(0),
            })
        }

        fn set_mode(&self, mode: ProbeMode) {
            *self.mode.lock().unwrap() = mode;
        }

        fn dials(&self) -> usize {
            self.dials.load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    #[async_trait::async_trait]
    impl ProxyAdapter for CountingSwitchableProbeMock {
        fn name(&self) -> &str {
            &self.name
        }
        fn adapter_type(&self) -> meow_common::AdapterType {
            meow_common::AdapterType::Shadowsocks
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(
            &self,
            _metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
            self.dials
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let mode = *self.mode.lock().unwrap();
            match mode {
                ProbeMode::Healthy => Ok(Box::new(Canned204Conn::new())),
                ProbeMode::Refused => {
                    Err(meow_common::MeowError::Proxy("connection refused".into()))
                }
                ProbeMode::Opening => Ok(Box::new(network_change::PendingOpen::new())),
                ProbeMode::Timeout => std::future::pending().await,
            }
        }
        async fn dial_udp(
            &self,
            _metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
            Err(meow_common::MeowError::NotSupported("no udp".into()))
        }
        fn health(&self) -> &meow_common::ProxyHealth {
            &self.health
        }
    }

    impl Proxy for CountingSwitchableProbeMock {
        fn alive(&self) -> bool {
            self.health.alive()
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            self.health.alive()
        }
        fn last_delay(&self) -> u16 {
            self.health.last_delay()
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            self.health.last_delay()
        }
        fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
            self.health.delay_history()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn all_dead_eager_group_retries_with_exponential_backoff_and_resets_on_recovery() {
        let tunnel = stub_tunnel();
        let node = CountingSwitchableProbeMock::named("n1", ProbeMode::Refused);
        let group: Arc<dyn Proxy> = Arc::new(meow_proxy::UrlTestGroup::new(
            "auto",
            vec![Arc::clone(&node) as _],
            50,
        ));
        let mut proxies = HashMap::new();
        proxies.insert("n1".into(), Arc::clone(&node) as Arc<dyn Proxy>);
        proxies.insert("auto".into(), Arc::clone(&group));
        tunnel.update_proxies(proxies, Default::default());

        let spec = HealthCheckSpec {
            group_name: "auto".into(),
            url: "http://probe.example/204".into(),
            chain_url: None,
            interval_secs: 300,
            lazy: false,
        };
        let mut sup = HealthCheckSupervisor::default();
        sup.reconcile(tunnel.inner(), std::slice::from_ref(&spec));

        // T=0: initial probe fails (0/1 alive).
        until(Duration::from_secs(1), || node.dials() == 1).await;
        assert!(!node.alive());

        // Backoff #1: 10s (well before 300s interval).
        tokio::time::sleep(Duration::from_secs(9)).await;
        assert_eq!(node.dials(), 1);
        until(Duration::from_secs(2), || node.dials() == 2).await;

        // Backoff #2: 20s.
        tokio::time::sleep(Duration::from_secs(19)).await;
        assert_eq!(node.dials(), 2);
        until(Duration::from_secs(2), || node.dials() == 3).await;

        // Node comes back online: Backoff #3 (40s) recovers well before 300s.
        node.set_mode(ProbeMode::Healthy);
        tokio::time::sleep(Duration::from_secs(39)).await;
        assert_eq!(node.dials(), 3);
        until(Duration::from_secs(2), || node.dials() == 4 && node.alive()).await;

        // Backoff must reset after recovery: no probe for the next 150s (< 300s).
        tokio::time::sleep(Duration::from_secs(150)).await;
        assert_eq!(
            node.dials(),
            4,
            "normal 300s interval must resume after recovery"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn all_dead_lazy_group_stays_quiet_when_idle_and_wakes_with_cooldown_on_dial_failure() {
        let tunnel = stub_tunnel();
        let node = CountingSwitchableProbeMock::named("n1", ProbeMode::Refused);
        let group = Arc::new(meow_proxy::group::fallback::FallbackGroup::new(
            "lazy-fb",
            vec![Arc::clone(&node) as _],
        ));
        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert("n1".into(), Arc::clone(&node) as _);
        proxies.insert("lazy-fb".into(), Arc::clone(&group) as _);
        tunnel.update_proxies(proxies, Default::default());

        let spec = HealthCheckSpec {
            group_name: "lazy-fb".into(),
            url: "http://probe.example/204".into(),
            chain_url: None,
            interval_secs: 300,
            lazy: true,
        };
        let mut sup = HealthCheckSupervisor::default();
        sup.reconcile(tunnel.inner(), std::slice::from_ref(&spec));

        // Unused lazy group stays silent.
        tokio::time::sleep(Duration::from_secs(50)).await;
        assert_eq!(node.dials(), 0);

        // First live user dial hits Refused -> escalates and wakes probe immediately
        // instead of waiting the remaining 250s.
        assert!(group.dial_tcp(&Metadata::default()).await.is_err());
        assert_eq!(node.dials(), 1);
        until(Duration::from_secs(2), || node.dials() == 2).await;
        assert!(!node.alive());

        // With no further user traffic, the all-dead lazy group must stay quiet
        // (no background backoff probes while idle).
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(node.dials(), 2, "idle all-dead lazy group must not probe");

        // Burst of 5 failed dials right after recovery-probe starts: cooldown
        // must coalesce them into a single probe (no probe storm).
        assert!(group.dial_tcp(&Metadata::default()).await.is_err());
        // Last probe finished 60s ago (> 10s cooldown), so this wakes immediately.
        until(Duration::from_secs(2), || node.dials() == 4).await;

        // Immediately send 5 more failed dials within 1s of the completed probe:
        // cooldown (10s) must defer the probe to T+10s and run only once.
        for _ in 0..5 {
            assert!(group.dial_tcp(&Metadata::default()).await.is_err());
        }
        let after_burst = node.dials();
        tokio::time::sleep(Duration::from_secs(8)).await;
        assert_eq!(
            node.dials(),
            after_burst,
            "cooldown must prevent immediate probe storm"
        );
        node.set_mode(ProbeMode::Healthy);
        until(Duration::from_secs(4), || {
            node.dials() == after_burst + 1 && node.alive()
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn nested_child_recovery_wakes_parent_immediately_and_converges_in_one_cycle() {
        let tunnel = stub_tunnel();
        let dead_a = CountingSwitchableProbeMock::named("dead-a", ProbeMode::Refused);
        let node_b = CountingSwitchableProbeMock::named("node-b", ProbeMode::Refused);

        let pool_a = Arc::new(meow_proxy::UrlTestGroup::new(
            "pool-a",
            vec![Arc::clone(&dead_a) as _],
            50,
        ));
        let pool_b = Arc::new(meow_proxy::UrlTestGroup::new(
            "pool-b",
            vec![Arc::clone(&node_b) as _],
            50,
        ));
        let outer = Arc::new(meow_proxy::group::fallback::FallbackGroup::new(
            "outer",
            vec![Arc::clone(&pool_a) as _, Arc::clone(&pool_b) as _],
        ));

        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert("dead-a".into(), Arc::clone(&dead_a) as _);
        proxies.insert("node-b".into(), Arc::clone(&node_b) as _);
        proxies.insert("pool-a".into(), Arc::clone(&pool_a) as _);
        proxies.insert("pool-b".into(), Arc::clone(&pool_b) as _);
        proxies.insert("outer".into(), Arc::clone(&outer) as _);
        tunnel.update_proxies(proxies, Default::default());

        // Deliberately use a long interval on outer (300s) and pool-b (60s)
        // so without child-recovery parent waking, outer would stay dead long
        // after pool-b recovers.
        let specs = vec![
            HealthCheckSpec {
                group_name: "pool-a".into(),
                url: "http://probe.example/204".into(),
                chain_url: None,
                interval_secs: 60,
                lazy: false,
            },
            HealthCheckSpec {
                group_name: "pool-b".into(),
                url: "http://probe.example/204".into(),
                chain_url: None,
                interval_secs: 60,
                lazy: false,
            },
            HealthCheckSpec {
                group_name: "outer".into(),
                url: "http://probe.example/204".into(),
                chain_url: None,
                interval_secs: 300,
                lazy: false,
            },
        ];
        let mut sup = HealthCheckSupervisor::default();
        sup.reconcile(tunnel.inner(), &specs);

        // Initial tick marks everything dead (0/N alive).
        until(Duration::from_secs(2), || {
            !dead_a.alive() && !node_b.alive() && !pool_b.alive() && !outer.alive()
        })
        .await;

        // Node B recovers at T=2s; pool-b retries at T=10s, transitions 0->1,
        // and must wake outer immediately so both converge well under 15s.
        tokio::time::sleep(Duration::from_secs(2)).await;
        node_b.set_mode(ProbeMode::Healthy);

        until(Duration::from_secs(12), || {
            pool_b.alive() && outer.alive() && outer.current().as_deref() == Some("pool-b")
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn nested_lazy_parent_respects_usage_gate_on_child_recovery() {
        let tunnel = stub_tunnel();
        let node = CountingSwitchableProbeMock::named("node", ProbeMode::Refused);
        let child = Arc::new(meow_proxy::UrlTestGroup::new(
            "child",
            vec![Arc::clone(&node) as _],
            50,
        ));
        let unused_parent = Arc::new(meow_proxy::group::fallback::FallbackGroup::new(
            "unused-parent",
            vec![Arc::clone(&child) as _],
        ));
        let used_parent = Arc::new(meow_proxy::group::fallback::FallbackGroup::new(
            "used-parent",
            vec![Arc::clone(&child) as _],
        ));

        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert("node".into(), Arc::clone(&node) as _);
        proxies.insert("child".into(), Arc::clone(&child) as _);
        proxies.insert("unused-parent".into(), Arc::clone(&unused_parent) as _);
        proxies.insert("used-parent".into(), Arc::clone(&used_parent) as _);
        tunnel.update_proxies(proxies, Default::default());

        let specs = vec![
            HealthCheckSpec {
                group_name: "child".into(),
                url: "http://probe.example/204".into(),
                chain_url: None,
                interval_secs: 60,
                lazy: false,
            },
            HealthCheckSpec {
                group_name: "unused-parent".into(),
                url: "http://probe.example/204".into(),
                chain_url: None,
                interval_secs: 300,
                lazy: true,
            },
            HealthCheckSpec {
                group_name: "used-parent".into(),
                url: "http://probe.example/204".into(),
                chain_url: None,
                interval_secs: 300,
                lazy: true,
            },
        ];
        let mut sup = HealthCheckSupervisor::default();
        sup.reconcile(tunnel.inner(), &specs);

        // Child runs initial probe (0/1 -> dial #1). Use `used-parent` once
        // (dial #2) and wait for `used-parent`'s dial-failure-triggered probe
        // (dial #3) to finish while `node` is still failing, so `used-parent`
        // settles into `last_probed_generation == 1, last_alive_count == Some(0)`
        // and `child.health().alive() == false`, while `unused-parent` stays unused.
        until(Duration::from_secs(2), || {
            node.dials() == 1 && !node.alive()
        })
        .await;
        assert!(used_parent.dial_tcp(&Metadata::default()).await.is_err());
        until(Duration::from_secs(2), || {
            node.dials() == 3 && !child.health().alive()
        })
        .await;
        assert_eq!(unused_parent.usage_generation(), 0);

        // Recover node; child retries at ~T+10s (dial #4) and wakes parents.
        // `used-parent` must wake (dial #5) and heal `child.health()`, while
        // `unused-parent` must not probe (generation == 0).
        node.set_mode(ProbeMode::Healthy);
        until(Duration::from_secs(15), || {
            child.alive() && used_parent.alive()
        })
        .await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(unused_parent.usage_generation(), 0);
        assert_eq!(
            node.dials(),
            5,
            "unused lazy parent must not probe on child recovery"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn route_swap_rebinds_probe_wake_for_existing_task() {
        let tunnel = stub_tunnel();
        let node1 = CountingSwitchableProbeMock::named("n1", ProbeMode::Healthy);
        let group1: Arc<dyn Proxy> = Arc::new(meow_proxy::UrlTestGroup::new(
            "auto",
            vec![Arc::clone(&node1) as _],
            50,
        ));
        let mut proxies1 = HashMap::new();
        proxies1.insert("n1".into(), Arc::clone(&node1) as Arc<dyn Proxy>);
        proxies1.insert("auto".into(), group1);
        tunnel.update_proxies(proxies1, Default::default());

        let spec = HealthCheckSpec {
            group_name: "auto".into(),
            url: "http://probe.example/204".into(),
            chain_url: None,
            interval_secs: 300,
            lazy: false,
        };
        let mut sup = HealthCheckSupervisor::default();
        sup.reconcile(tunnel.inner(), std::slice::from_ref(&spec));
        let task_id = sup.tasks["auto"].1.id();

        until(Duration::from_secs(2), || node1.dials() == 1).await;

        // Swap in a brand-new group Arc with identical spec (like PUT /configs).
        let node2 = CountingSwitchableProbeMock::named("n2", ProbeMode::Refused);
        let group2 = Arc::new(meow_proxy::UrlTestGroup::new(
            "auto",
            vec![Arc::clone(&node2) as _],
            50,
        ));
        let mut proxies2: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies2.insert("n2".into(), Arc::clone(&node2) as _);
        proxies2.insert("auto".into(), Arc::clone(&group2) as _);
        tunnel.update_proxies(proxies2, Default::default());
        sup.reconcile(tunnel.inner(), std::slice::from_ref(&spec));
        assert_eq!(
            sup.tasks["auto"].1.id(),
            task_id,
            "unchanged spec keeps the same task"
        );

        // Wait past the 10s cooldown, then escalate a failure on group2:
        // the existing sleeping task must have re-bound its `probe_wake` to
        // group2 and probe immediately (well before 300s).
        tokio::time::sleep(Duration::from_secs(15)).await;
        assert_eq!(node2.dials(), 0);
        assert!(group2.dial_tcp(&Metadata::default()).await.is_err());
        assert_eq!(node2.dials(), 1);
        until(Duration::from_secs(2), || node2.dials() == 2).await;
    }

    #[tokio::test(start_paused = true)]
    async fn nested_all_lazy_groups_converge_when_live_dial_succeeds_after_outage() {
        let tunnel = stub_tunnel();
        let dead_a = CountingSwitchableProbeMock::named("dead-a", ProbeMode::Refused);
        let node_b = CountingSwitchableProbeMock::named("node-b", ProbeMode::Refused);

        let pool_a = Arc::new(meow_proxy::UrlTestGroup::new(
            "pool-a",
            vec![Arc::clone(&dead_a) as _],
            50,
        ));
        let pool_b = Arc::new(meow_proxy::UrlTestGroup::new(
            "pool-b",
            vec![Arc::clone(&node_b) as _],
            50,
        ));
        let outer = Arc::new(meow_proxy::group::fallback::FallbackGroup::new(
            "outer",
            vec![Arc::clone(&pool_a) as _, Arc::clone(&pool_b) as _],
        ));

        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert("dead-a".into(), Arc::clone(&dead_a) as _);
        proxies.insert("node-b".into(), Arc::clone(&node_b) as _);
        proxies.insert("pool-a".into(), Arc::clone(&pool_a) as _);
        proxies.insert("pool-b".into(), Arc::clone(&pool_b) as _);
        proxies.insert("outer".into(), Arc::clone(&outer) as _);
        tunnel.update_proxies(proxies, Default::default());

        // Every group uses the post-#1264 default `lazy: true` with a long 300s interval.
        let specs = vec![
            HealthCheckSpec {
                group_name: "pool-a".into(),
                url: "http://probe.example/204".into(),
                chain_url: None,
                interval_secs: 300,
                lazy: true,
            },
            HealthCheckSpec {
                group_name: "pool-b".into(),
                url: "http://probe.example/204".into(),
                chain_url: None,
                interval_secs: 300,
                lazy: true,
            },
            HealthCheckSpec {
                group_name: "outer".into(),
                url: "http://probe.example/204".into(),
                chain_url: None,
                interval_secs: 300,
                lazy: true,
            },
        ];
        let mut sup = HealthCheckSupervisor::default();
        sup.reconcile(tunnel.inner(), &specs);

        // Outage: live user dials drive outer, pool-a, and pool-b into 0/N dead state.
        assert!(outer.dial_tcp(&Metadata::default()).await.is_err());
        assert!(outer.dial_tcp(&Metadata::default()).await.is_err());
        until(Duration::from_secs(2), || {
            !dead_a.alive()
                && !node_b.alive()
                && !pool_a.alive()
                && !pool_b.alive()
                && !outer.alive()
        })
        .await;

        // Wait past the 10s wake cooldown, then bring node-b back online.
        tokio::time::sleep(Duration::from_secs(12)).await;
        node_b.set_mode(ProbeMode::Healthy);

        // Live user traffic hits outer: all-dead exploration reaches pool-b
        // and succeeds directly, which must wake pool-b's lazy probe, which
        // in turn wakes outer via ChildRecovered — converging well under 300s.
        let mut succeeded = false;
        for _ in 0..2 {
            if outer.dial_tcp(&Metadata::default()).await.is_ok() {
                succeeded = true;
            }
        }
        assert!(
            succeeded,
            "all-dead exploration must reach recovered pool-b"
        );
        until(Duration::from_secs(5), || {
            node_b.alive()
                && pool_b.alive()
                && outer.alive()
                && outer.current().as_deref() == Some("pool-b")
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn lazy_url_test_probes_immediately_on_first_user_traffic_and_after_idle_gap() {
        let tunnel = stub_tunnel();
        let a = ProbeMock::named("a");
        let b = ProbeMock::named("b");
        let group = Arc::new(meow_proxy::UrlTestGroup::new(
            "auto",
            vec![Arc::clone(&a) as _, Arc::clone(&b) as _],
            50,
        ));
        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert("a".into(), Arc::clone(&a) as _);
        proxies.insert("b".into(), Arc::clone(&b) as _);
        proxies.insert("auto".into(), Arc::clone(&group) as _);
        tunnel.update_proxies(proxies, Default::default());

        let spec = HealthCheckSpec {
            group_name: "auto".into(),
            url: "http://probe.example/204".into(),
            chain_url: None,
            interval_secs: 300,
            lazy: true,
        };
        let mut sup = HealthCheckSupervisor::default();
        sup.reconcile(tunnel.inner(), std::slice::from_ref(&spec));

        // Unused lazy group stays silent.
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(a.dials(), 0);
        assert_eq!(b.dials(), 0);

        // Internal/housekeeping traffic must not trigger the lazy wake.
        let internal = Metadata {
            internal: true,
            ..Metadata::default()
        };
        let _ = group.dial_tcp(&internal).await.unwrap();
        assert_eq!(a.dials(), 1);
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(a.dials(), 1, "internal traffic must not wake lazy probe");
        assert_eq!(b.dials(), 0, "internal traffic must not wake lazy probe");

        // First real user traffic wakes the lazy probe immediately instead of
        // waiting the remaining ~235s of the initial 300s interval.
        let _ = group.dial_tcp(&Metadata::default()).await.unwrap();
        until(Duration::from_secs(2), || a.dials() == 3 && b.dials() == 1).await;
        assert!(a.last_delay() >= 1);
        assert!(b.last_delay() >= 1);

        // Additional user traffic inside the active interval must not trigger
        // an extra immediate probe.
        tokio::time::sleep(Duration::from_secs(15)).await;
        let _ = group.dial_tcp(&Metadata::default()).await.unwrap();
        let a_after_use = a.dials();
        let b_after_use = b.dials();
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert_eq!(
            (a.dials(), b.dials()),
            (a_after_use, b_after_use),
            "active lazy group must wait for its scheduled interval"
        );

        // Advance past the scheduled interval so that traffic gets probed once,
        // then sit completely idle past the following interval so a scheduled
        // tick is skipped and re-arms the lazy wake.
        tokio::time::sleep(Duration::from_secs(280)).await;
        assert_eq!(a.dials(), a_after_use + 1);
        assert_eq!(b.dials(), b_after_use + 1);

        let a_idle = a.dials();
        let b_idle = b.dials();
        tokio::time::sleep(Duration::from_secs(350)).await;
        assert_eq!(
            (a.dials(), b.dials()),
            (a_idle, b_idle),
            "idle lazy group must skip scheduled ticks"
        );

        // Resuming user traffic after the idle gap wakes an immediate probe
        // without waiting another 300s.
        let _ = group.dial_tcp(&Metadata::default()).await.unwrap();
        until(Duration::from_secs(2), || {
            a.dials() == a_idle + 2 && b.dials() == b_idle + 1
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn eager_group_first_user_traffic_does_not_trigger_extra_probe() {
        let tunnel = stub_tunnel();
        let a = ProbeMock::named("a");
        let b = ProbeMock::named("b");
        let group = Arc::new(meow_proxy::group::fallback::FallbackGroup::new(
            "eager-fb",
            vec![Arc::clone(&a) as _, Arc::clone(&b) as _],
        ));
        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert("a".into(), Arc::clone(&a) as _);
        proxies.insert("b".into(), Arc::clone(&b) as _);
        proxies.insert("eager-fb".into(), Arc::clone(&group) as _);
        tunnel.update_proxies(proxies, Default::default());

        let spec = HealthCheckSpec {
            group_name: "eager-fb".into(),
            url: "http://probe.example/204".into(),
            chain_url: None,
            interval_secs: 300,
            lazy: false,
        };
        let mut sup = HealthCheckSupervisor::default();
        sup.reconcile(tunnel.inner(), std::slice::from_ref(&spec));

        // Eager startup probe runs at t=0.
        until(Duration::from_secs(2), || a.dials() == 1 && b.dials() == 1).await;

        // First user traffic past wake_cooldown (20s > 10s) must not trigger
        // a second probe before the 300s interval.
        tokio::time::sleep(Duration::from_secs(20)).await;
        let _ = group.dial_tcp(&Metadata::default()).await.unwrap();
        assert_eq!(a.dials(), 2);
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert_eq!(
            (a.dials(), b.dials()),
            (2, 1),
            "eager group must not run an extra probe on first user traffic"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn lazy_group_replaced_by_route_reload_probes_on_first_user_traffic() {
        let tunnel = stub_tunnel();
        let a1 = ProbeMock::named("a");
        let g1 = Arc::new(meow_proxy::UrlTestGroup::new(
            "auto",
            vec![Arc::clone(&a1) as _],
            50,
        ));
        let mut p1: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        p1.insert("a".into(), Arc::clone(&a1) as _);
        p1.insert("auto".into(), Arc::clone(&g1) as _);
        tunnel.update_proxies(p1, Default::default());

        let spec = HealthCheckSpec {
            group_name: "auto".into(),
            url: "http://probe.example/204".into(),
            chain_url: None,
            interval_secs: 300,
            lazy: true,
        };
        let mut sup = HealthCheckSupervisor::default();
        sup.reconcile(tunnel.inner(), std::slice::from_ref(&spec));

        // Probe old group once (`last_probed_generation == 1`), then go idle
        // past its interval so waiting_for_use re-arms.
        let _ = g1.dial_tcp(&Metadata::default()).await.unwrap();
        until(Duration::from_secs(2), || a1.dials() == 2).await;
        tokio::time::sleep(Duration::from_secs(350)).await;

        // Replace with a brand-new group instance whose usage_generation starts at 0.
        let a2 = ProbeMock::named("a");
        let b2 = ProbeMock::named("b");
        let g2 = Arc::new(meow_proxy::UrlTestGroup::new(
            "auto",
            vec![Arc::clone(&a2) as _, Arc::clone(&b2) as _],
            50,
        ));
        let mut p2: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        p2.insert("a".into(), Arc::clone(&a2) as _);
        p2.insert("b".into(), Arc::clone(&b2) as _);
        p2.insert("auto".into(), Arc::clone(&g2) as _);
        tunnel.update_proxies(p2, Default::default());

        // Idle new group must remain quiet until user traffic arrives.
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!((a2.dials(), b2.dials()), (0, 0));

        // First real dial sets generation=1 (matching old last_probed_generation)
        // and must still trigger an immediate probe on the new group.
        let _ = g2.dial_tcp(&Metadata::default()).await.unwrap();
        until(Duration::from_secs(2), || {
            a2.dials() == 2 && b2.dials() == 1
        })
        .await;

        // A follow-up dial within the active interval must not spuriously
        // re-trigger a probe (the one-shot lazy wake was cleared on sweep).
        tokio::time::sleep(Duration::from_secs(15)).await;
        let _ = g2.dial_tcp(&Metadata::default()).await.unwrap();
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert_eq!(
            (a2.dials(), b2.dials()),
            (3, 1),
            "lazy wake must stay disarmed after sweep until next idle skip"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn lazy_group_dialed_before_loop_starts_probes_once_and_disarms_wake() {
        let tunnel = stub_tunnel();
        let a = ProbeMock::named("a");
        let b = ProbeMock::named("b");
        let group = Arc::new(meow_proxy::UrlTestGroup::new(
            "auto",
            vec![Arc::clone(&a) as _, Arc::clone(&b) as _],
            50,
        ));
        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert("a".into(), Arc::clone(&a) as _);
        proxies.insert("b".into(), Arc::clone(&b) as _);
        proxies.insert("auto".into(), Arc::clone(&group) as _);
        tunnel.update_proxies(proxies, Default::default());

        // Real user traffic arrives *before* the lazy health-check loop even
        // starts, exercising the `ready_on_use` immediate-break path.
        let _ = group.dial_tcp(&Metadata::default()).await.unwrap();
        assert_eq!((a.dials(), b.dials()), (1, 0));

        let spec = HealthCheckSpec {
            group_name: "auto".into(),
            url: "http://probe.example/204".into(),
            chain_url: None,
            interval_secs: 300,
            lazy: true,
        };
        let mut sup = HealthCheckSupervisor::default();
        sup.reconcile(tunnel.inner(), std::slice::from_ref(&spec));

        until(Duration::from_secs(2), || a.dials() == 2 && b.dials() == 1).await;

        // The immediate-break path must disarm `set_lazy_wake(false)` so a
        // later dial past wake_cooldown does not trigger an extra probe.
        tokio::time::sleep(Duration::from_secs(15)).await;
        let _ = group.dial_tcp(&Metadata::default()).await.unwrap();
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert_eq!(
            (a.dials(), b.dials()),
            (3, 1),
            "ready_on_use must disarm lazy wake before running the sweep"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn cooldown_deferred_idle_deadline_does_not_rearm_lazy_wake_early() {
        let tunnel = stub_tunnel();
        let a = CountingSwitchableProbeMock::named("a", ProbeMode::Healthy);
        let b = CountingSwitchableProbeMock::named("b", ProbeMode::Healthy);
        let group = Arc::new(meow_proxy::group::fallback::FallbackGroup::new(
            "lazy-fb",
            vec![Arc::clone(&a) as _, Arc::clone(&b) as _],
        ));
        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert("a".into(), Arc::clone(&a) as _);
        proxies.insert("b".into(), Arc::clone(&b) as _);
        proxies.insert("lazy-fb".into(), Arc::clone(&group) as _);
        tunnel.update_proxies(proxies, Default::default());

        let spec = HealthCheckSpec {
            group_name: "lazy-fb".into(),
            url: "http://probe.example/204".into(),
            chain_url: None,
            interval_secs: 300,
            lazy: true,
        };
        let mut sup = HealthCheckSupervisor::default();
        sup.reconcile(tunnel.inner(), std::slice::from_ref(&spec));

        // First real user dial triggers the initial sweep at t=0.
        let _ = group.dial_tcp(&Metadata::default()).await.unwrap();
        until(Duration::from_secs(2), || a.dials() == 2 && b.dials() == 1).await;

        // An internal dial fails 1s after the sweep: DialFailureTracker signals
        // `probe_wake` without advancing `usage_generation`, so `GroupWake`
        // shortens `next_deadline` to the 10s cooldown boundary. When that
        // cooldown deadline fires and is skipped (no new user traffic), the
        // probe is only 10s old (< 300s interval) and must NOT re-arm lazy wake.
        tokio::time::sleep(Duration::from_secs(1)).await;
        a.set_mode(ProbeMode::Refused);
        let internal = Metadata {
            internal: true,
            ..Metadata::default()
        };
        assert!(group.dial_tcp(&internal).await.is_err());
        a.set_mode(ProbeMode::Healthy);

        // Let the 10s cooldown deadline fire and skip.
        tokio::time::sleep(Duration::from_secs(12)).await;
        let a_before = a.dials();
        let b_before = b.dials();

        // Normal user traffic arriving right after hits alive fallback `b` and
        // must NOT trigger an early probe before the 300s interval elapses.
        let _ = group.dial_tcp(&Metadata::default()).await.unwrap();
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert_eq!(
            (a.dials(), b.dials()),
            (a_before, b_before + 1),
            "cooldown-deferred deadline must not prematurely re-arm lazy wake"
        );
    }
}
