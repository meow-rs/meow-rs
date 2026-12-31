use meow_common::atomic::AtomicU;
use meow_common::conn::{OpenObservation, OpenOutcome};
use meow_common::logbook::{self, Level};
use meow_common::{
    conn_note, failure_reason, AdapterType, Blame, CarrierChange, ChainHealth, ChainTarget,
    ChainVerdict, MeowError, Metadata, Proxy, ProxyAdapter, ProxyConn, CLOSED_BEFORE_REPLY,
};
use parking_lot::Mutex;
use smol_str::SmolStr;
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;
use tracing::{debug, info};

/// Last real use of one lazy provider, shared across all its group views.
/// The origin belongs to the provider so paused runtimes have independent clocks.
#[doc(hidden)]
pub struct ProviderUsage {
    origin: tokio::time::Instant,
    last: AtomicU,
}

impl Default for ProviderUsage {
    fn default() -> Self {
        Self {
            origin: tokio::time::Instant::now(),
            last: AtomicU::new(0),
        }
    }
}

impl ProviderUsage {
    // Reserve zero for "never". Use 100 ms units without 64-bit atomics
    // to cover the ten-year interval ceiling with subsecond precision.
    fn stamp(&self, now: tokio::time::Instant, ceil_subtick: bool) -> meow_common::atomic::Uint {
        let elapsed = now.saturating_duration_since(self.origin);
        #[cfg(target_has_atomic = "64")]
        let ticks = {
            let _ = ceil_subtick;
            u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX - 1)
        };
        #[cfg(not(target_has_atomic = "64"))]
        let ticks = {
            let millis = elapsed.as_millis();
            let units = if ceil_subtick {
                millis.div_ceil(100)
            } else {
                millis / 100
            };
            u32::try_from(units).unwrap_or(u32::MAX - 1)
        };
        ticks.saturating_add(1)
    }

    fn touch(&self, now: Instant) {
        // Concurrent dials may publish their timestamps out of order.
        // For group usage, publish before checking wake_on_use in the
        // same total order as the supervisor's arm-then-check pair.
        self.last.fetch_max(self.stamp(now, true), Ordering::SeqCst);
    }

    pub fn used_within(&self, interval: Duration) -> bool {
        let last = self.last.load(Ordering::SeqCst);
        if last == 0 {
            return false;
        }
        let age = self
            .stamp(tokio::time::Instant::now(), false)
            .saturating_sub(last);
        #[cfg(target_has_atomic = "64")]
        let age = Duration::from_nanos(age);
        #[cfg(not(target_has_atomic = "64"))]
        let age = Duration::from_millis(u64::from(age) * 100);
        age < interval
    }
}

fn touch_providers(providers: &[Arc<ProviderUsage>], metadata: &Metadata) {
    if providers.is_empty() || metadata.is_internal() {
        return;
    }
    let now = tokio::time::Instant::now();
    for provider in providers {
        provider.touch(now);
    }
}

/// Lock-free traffic-use generation shared by automatic proxy groups. A lazy
/// health-check loop remembers the last generation it probed and sleeps until
/// another dial increments this counter; when `wake_on_use` is armed, the next
/// real user dial also signals the group's `probe_wake` so the loop does not
/// wait for a full `interval` before running its initial or post-idle sweep.
pub(super) struct UsageTracker {
    generation: AtomicU,
    recent: ProviderUsage,
    wake_on_use: AtomicBool,
    providers: Vec<Arc<ProviderUsage>>,
}

impl UsageTracker {
    pub(super) fn new() -> Self {
        Self {
            generation: AtomicU::new(0),
            recent: ProviderUsage::default(),
            wake_on_use: AtomicBool::new(false),
            providers: Vec::new(),
        }
    }

    pub(super) fn used_within(&self, interval: Duration) -> bool {
        self.recent.used_within(interval)
    }

    pub(super) fn set_wake(&self, armed: bool) {
        self.wake_on_use.store(armed, Ordering::SeqCst);
    }

    /// Record a use, but only for real user traffic.
    ///
    /// Health-check probes dial with [`meow_common::ConnType::Tunnel`] — an internal
    /// marker set by `health::url_test` (no production dialer uses the
    /// variant) — and housekeeping traffic (provider/geodata/subscription
    /// fetches, DNS-via-proxy) carries [`Metadata::internal`].  Counting
    /// either as uses would defeat lazy mode: a parent group's periodic
    /// probes or a background refresh would mark a lazy child as used and
    /// keep its own probe loop awake forever without any real traffic.
    pub(super) fn touch_user_traffic(&self, metadata: &Metadata, wake: &tokio::sync::Notify) {
        if metadata.is_internal() {
            return;
        }
        self.recent.touch(tokio::time::Instant::now());
        self.generation.fetch_add(1, Ordering::SeqCst);
        touch_providers(&self.providers, metadata);
        if self.wake_on_use.load(Ordering::SeqCst) && self.wake_on_use.swap(false, Ordering::AcqRel)
        {
            wake.notify_one();
        }
    }

    pub(super) fn generation(&self) -> u64 {
        #[allow(
            clippy::useless_conversion,
            reason = "identity on 64-bit; u32→u64 widening on targets without 64-bit atomics"
        )]
        u64::from(self.generation.load(Ordering::SeqCst))
    }
}

/// Escalation threshold and window, matching mihomo's `GroupBase` defaults
/// (`maxFailedTimes = 5`, `testTimeout = 5000` ms —
/// adapter/outboundgroup/groupbase.go).
///
/// Note the window interaction with the dial deadline: each
/// `with_dial_timeout` failure burns the full 5s dial budget, so *serial*
/// deadline-timeout dials land >5s apart and always reset the streak —
/// a serially-blackholed member is dead-marked only by the probe sweep.
/// Concurrent dials sharing an expiry do escalate. Same shape as
/// upstream's `failedTime` window.
const DIAL_FAILURE_THRESHOLD: u32 = 5;
const DIAL_FAILURE_WINDOW: Duration = Duration::from_secs(5);

/// Dial-failure escalation state shared by the automatic groups, modeled on
/// mihomo's `GroupBase.onDialFailed`.
///
/// Escalation marks the failed member dead immediately (so routing stops
/// selecting it) and signals `probe_wake` so the health-check supervisor can
/// run a rate-limited recovery probe without waiting for the next scheduled
/// tick (issue #1266). When a non-exempt dial fails on an already-dead member
/// (all-dead fallback), `record_dial_failure` also signals `probe_wake` so
/// serial live traffic wakes recovery even when timeouts land farther apart
/// than `DIAL_FAILURE_WINDOW`.
///
/// Unlike [`UsageTracker::touch_user_traffic`], failure recording does NOT
/// skip internal traffic (mihomo's `onDialFailed` ignores the touch flag
/// the same way): a failed dial is real evidence the member is down,
/// regardless of who asked.  The asymmetry is deliberate — housekeeping
/// traffic neither keeps a lazy group awake nor hides a dead member.
pub(super) struct DialFailureTracker {
    selection: parking_lot::RwLock<Selection>,
    state: Mutex<DialFailureState>,
    probe_wake: Arc<tokio::sync::Notify>,
}

struct DialFailureState {
    count: u32,
    first_at: Option<Instant>,
}

#[derive(Default)]
struct Selection {
    epoch: u64,
    member: Option<std::sync::Weak<dyn Proxy>>,
    soft: Option<std::sync::Weak<meow_common::adapter::SoftProbe>>,
}

impl Selection {
    fn note(&self, member: &Arc<dyn Proxy>, epoch: u64, outcome: &OpenOutcome) {
        if self.epoch == epoch
            && self
                .member
                .as_ref()
                .is_some_and(|p| p.ptr_eq(&Arc::downgrade(member)))
        {
            if let Some(probe) = self.soft.as_ref().and_then(std::sync::Weak::upgrade) {
                probe(member, epoch, outcome);
            }
        }
    }
}

impl DialFailureTracker {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            selection: Default::default(),
            state: Mutex::new(DialFailureState {
                count: 0,
                first_at: None,
            }),
            probe_wake: Arc::new(tokio::sync::Notify::new()),
        })
    }

    fn invalidate(&self) {
        self.selection.write().epoch += 1;
    }

    fn select(&self, member: &Arc<dyn Proxy>) {
        // Common case: the selected incumbent has not changed; avoid an
        // exclusive write lock and Weak refcount churn on every TCP dial.
        if self
            .selection
            .read()
            .member
            .as_ref()
            .is_some_and(|old| std::ptr::addr_eq(old.as_ptr(), Arc::as_ptr(member)))
        {
            return;
        }
        let mut selection = self.selection.write();
        let next = Arc::downgrade(member);
        if selection
            .member
            .as_ref()
            .is_none_or(|old| !old.ptr_eq(&next))
        {
            selection.epoch += 1;
            selection.member = Some(next);
        }
    }

    pub(super) fn probe_wake(&self) -> &Arc<tokio::sync::Notify> {
        &self.probe_wake
    }

    pub(super) fn wake_probe(&self) {
        self.probe_wake.notify_one();
    }

    /// mihomo resets the failure streak on dial success
    /// (`GroupBase.onDialSuccess`).
    pub(super) fn on_success(&self) {
        let mut state = self.state.lock();
        state.count = 0;
        state.first_at = None;
    }

    /// Record a failed dial; returns `true` when the failure should escalate
    /// (the caller then marks the failed member dead).
    pub(super) fn on_failure(&self, err: &MeowError) -> bool {
        // mihomo ignores C.ErrNotSupport failures outright; meow splits that
        // sentinel into `NotSupported` and `UdpNotSupported`. Both describe a
        // member's capabilities, not its health (e.g. a relay chain without
        // UDP support), so neither may count toward marking a member dead.
        // The check walks `RelayHopFailed` chains and io-boundary
        // reconstitution — a refusal from hop N of a chained front is the
        // same permanent property (issue #663).
        //
        // Local resource exhaustion (EMFILE/ENFILE/ENOBUFS/ENOMEM at any
        // hop depth, errno preserved across the dialer io boundary) is
        // likewise not evidence the member is down: dead-marking a healthy
        // node for local fd pressure blackholes the group until the next
        // probe sweep (issue #668).
        //
        // Exemption trade-off: a member that fails *permanently* with an
        // exempt class (e.g. a hop that can never carry UDP) keeps being
        // selected — fail-fast each dial — until the health sweep's
        // `record_delay(0)` marks it dead (or the delay API does). Groups
        // with probing disabled (`interval: 0`) have no such bound, the
        // same shape mihomo's ErrNotSupport exemption already carries.
        if err.is_capability_error() || err.is_local_resource_error() || err.is_local_self_dial() {
            return false;
        }
        // mihomo escalates immediately on "connection refused" and leaves the
        // streak untouched.
        if err.is_io_kind(io::ErrorKind::ConnectionRefused) || err.to_string().contains("refused") {
            return true;
        }
        let mut state = self.state.lock();
        state.count += 1;
        if state.count == 1 {
            state.first_at = Some(Instant::now());
            return false;
        }
        if state
            .first_at
            .is_some_and(|at| Instant::now().duration_since(at) > DIAL_FAILURE_WINDOW)
        {
            // mihomo drops the stale streak and starts a fresh window.
            state.count = 0;
            state.first_at = None;
            return false;
        }
        if state.count >= DIAL_FAILURE_THRESHOLD {
            state.count = 0;
            state.first_at = None;
            return true;
        }
        false
    }
}

fn exempt(kind: AdapterType) -> bool {
    matches!(
        kind,
        AdapterType::Direct
            | AdapterType::Compatible
            | AdapterType::Reject
            | AdapterType::RejectDrop
            | AdapterType::Pass
            | AdapterType::PassRule
    )
}

/// Shared dial-failure policy for automatic groups, mirroring the exemptions
/// in mihomo's `GroupBase.onDialFailed`: adapter types whose dial errors
/// describe the *target* (Direct / Reject family) are never tracked, and
/// everything else escalates through the group's [`DialFailureTracker`].
/// Escalation marks the failed member dead — see [`DialFailureTracker`] for
/// why this stands in for mihomo's forced health check. A chained outbound
/// marked dead so is recorded in the logbook (`chain` is the dial's path,
/// see [`record_chained_down`]).
pub(super) fn record_dial_failure(
    group_name: &str,
    tracker: &DialFailureTracker,
    member: &Arc<dyn Proxy>,
    err: &MeowError,
    chain: Option<&ChainedDial>,
) {
    if exempt(member.adapter_type()) {
        return;
    }
    if err.is_capability_error() || err.is_local_resource_error() || err.is_local_self_dial() {
        return;
    }
    if tracker.on_failure(err) {
        debug!(
            "proxy-group '{group_name}': marking member '{}' dead after repeated dial failures \
             ({err})",
            member.name()
        );
        member.health().set_alive(false);
        if let Some(chain) = chain {
            record_chained_down(group_name, member.name(), err, chain);
        }
        tracker.wake_probe();
    } else if !member.alive() {
        // Live dial hit an already-dead member (all-dead group state): signal
        // the rate-limited recovery wake even when serial timeouts exceed
        // `DIAL_FAILURE_WINDOW`.
        tracker.wake_probe();
    }
}

/// The `dialer-proxy` front hop a member dial went through: an automatic
/// group ([`dialled_through`]), and the member of it the dial took, when it
/// got that far.
pub(super) struct ChainedDial {
    front: Arc<dyn Proxy>,
    member: Option<Arc<dyn Proxy>>,
}

/// Record that `group`'s dial failures took `owner`, a chained outbound,
/// down. No health check saw it fail, and the outbound is out of every
/// group that holds it until its next one passes, or a chain probe of its
/// `dialer-proxy` group reaches its server; either records the recovery.
/// The reason is [`failure_reason`]'s, so no error text reaches the
/// logbook.
fn record_chained_down(group: &str, owner: &str, err: &MeowError, chain: &ChainedDial) {
    let front = chain.front.name();
    let reason = failure_reason(&err.to_string());
    let path = match &chain.member {
        Some(member) => format!("'{}' of '{front}'", member.name()),
        None => format!("'{front}'"),
    };
    let mut event = logbook::event(
        logbook::kind::DIALER_PROXY_CHECK,
        Level::Error,
        format!("'{owner}' is down: its dials from '{group}' failed ({reason}) through {path}"),
    )
    .subject(owner)
    .field("group", front)
    .field("reason", reason)
    .field("by", group);
    if let Some(member) = &chain.member {
        event = event.field("member", member.name());
    }
    event.coalesce().record();
}

tokio::task_local! {
    /// Set while an automatic group dials a member, and while the health
    /// check probes one ([`watch_member_dial`]): what the groups and
    /// `dialer-proxy` front hops on the member's path report.
    static MEMBER_DIAL: MemberDial;
}

#[derive(Default)]
struct MemberDial {
    /// A front hop on the path failed for its own member
    /// ([`front_hop_failed`]).
    front_failed: Cell<bool>,
    /// The member the last group dialled on the path took. A front hop
    /// that fails reads it ([`last_pick_is`]).
    pick: RefCell<Option<Arc<dyn Proxy>>>,
    /// The automatic group a `dialer-proxy` front hop on the path dialled
    /// through ([`dialled_through`]).
    front: RefCell<Option<Arc<dyn Proxy>>>,
}

impl MemberDial {
    /// The front hop the dial went through, if any.
    fn chain(&self) -> Option<ChainedDial> {
        Some(ChainedDial {
            front: self.front.take()?,
            member: self.pick.take(),
        })
    }
}

/// Resolve the automatic group carrying `dialer-proxy` chain health behind
/// `front`: `front` itself when it keeps chain verdicts, or the active member
/// behind manual wrappers (`SelectorGroup`) walked via `unwrap_proxy` without
/// allocating a `member_proxies()` list.
pub fn active_chain_front(mut front: Arc<dyn Proxy>) -> Option<Arc<dyn Proxy>> {
    let peek = Metadata::default();
    for _ in 0..crate::dialer::MAX_DIALER_CHAIN_DEPTH {
        if front.chain_health().is_some() {
            return Some(front);
        }
        let next = front.unwrap_proxy(&peek, false)?;
        if Arc::ptr_eq(&front, &next) {
            return None;
        }
        front = next;
    }
    None
}

/// A `dialer-proxy` front hop on the current member dial resolved to
/// `front`. An automatic group — directly or behind a manual selector — is
/// noted, so a group that takes the chained outbound down for its dial
/// failures can say through which member.
pub(crate) fn dialled_through(front: &Arc<dyn Proxy>) {
    if let Some(auto) = active_chain_front(Arc::clone(front)) {
        let _ = MEMBER_DIAL.try_with(|dial| dial.front.replace(Some(auto)));
    }
}

/// The current dial failed at a `dialer-proxy` front hop, for the front
/// group's member: it failed to dial while the group still has another
/// live member, or it closed the chain before any reply, or let the dial's
/// deadline pass with the request unanswered, without having carried a
/// chain to that server before. The front group counts the member; the
/// group dialling the chained outbound does not count the outbound. A front
/// member refusing a connection would otherwise mark a healthy chained
/// outbound dead at once, and a burst of connections through a member that
/// drops the server's port would mark it dead after five
/// (`DialFailureTracker`). A carrier that fails still counts against the
/// outbound: a member known to reach the server failing is the likelier
/// sign that the server is down. So does any member once more than
/// [`meow_common::chain_health::BLAMED_MEMBERS`] have failed the server in
/// a row ([`ChainHealth::blame`]): a server that is down would otherwise
/// fail through each member of the group in turn before the outbound
/// counted it. And so does a member the group took with every usable one
/// blocked for the server ([`note_front_hop_member`]), which no other
/// member can stand in for.
pub(crate) fn front_hop_failed() {
    let _ = MEMBER_DIAL.try_with(|dial| dial.front_failed.set(true));
}

/// The member the last group dialled on the current member dial took.
pub(crate) fn last_pick() -> Option<Arc<dyn Proxy>> {
    MEMBER_DIAL
        .try_with(|dial| dial.pick.borrow().clone())
        .ok()
        .flatten()
}

/// Whether the last group dialled on the current member dial took the
/// member named `name`.
pub(crate) fn last_pick_is(name: &str) -> bool {
    MEMBER_DIAL
        .try_with(|dial| {
            dial.pick
                .borrow()
                .as_ref()
                .is_some_and(|p| p.name() == name)
        })
        .unwrap_or(false)
}

tokio::task_local! {
    /// One chained UDP preparation's pinned front selections. The scope
    /// belongs to a single association setup: a group records the exact
    /// member instance its first real UDP dispatch chose, and every
    /// same-scope retry replays that instance instead of advancing the
    /// group's strategy again.
    static UDP_FRONT_LEASE: std::cell::RefCell<UdpFrontLeaseState>;

    /// Marks a lease created specifically for one DNS-via-proxy dial. The
    /// marker lets nested frames inherit that independent lease while the
    /// first DNS dial inside a payload association is kept out of the
    /// payload's lease.
    static DNS_UDP_SELECTION: ();

    /// Selection-shape priming writes convergence picks only. It has not
    /// dispatched through those members, so it must not append them to the
    /// lease's chronological dispatch proof.
    static UDP_SELECTION_PRIME: ();
}

/// True inside a DNS-via-proxy dial that has not yet entered its own
/// independent UDP selection lease. Such a dial must neither replay nor
/// contaminate the payload association's picks.
fn dns_pick_outside_payload_lease() -> bool {
    meow_common::socket_protect::in_dns_via_proxy_dial()
        && DNS_UDP_SELECTION.try_with(|()| ()).is_err()
}

fn udp_selection_prime_active() -> bool {
    UDP_SELECTION_PRIME.try_with(|()| ()).is_ok()
}

/// Prime every group pick on the would-be UDP dial path with the metadata
/// shape rule matching saw. UDP selection leases are keyed per group, so a
/// touch probe writes the same pick the subsequent dial replays. The marker
/// keeps these probes out of the lease's event proof — they are convergence
/// state, not successful dispatches.
///
/// The walk is iterative. Registry-resolved relay exits and transparent
/// dialer fronts are deferred onto an explicit work list instead of invoking
/// this function recursively: provider configurations can create much deeper
/// acyclic chains than a tokio worker stack survives. Object identity is
/// still tracked; visiting the same adapter object twice means the linear
/// dial path has folded back on itself and is cut conservatively. No dial-hop
/// cap is applied here because configured transparent wrappers and named UDP
/// hops are not counted identically by the real dial guard — an approximate
/// cap could again prime a member the real dial cannot use.
pub(crate) fn prime_udp_selection_shape_sync(proxy: &dyn ProxyAdapter, metadata: &Metadata) {
    let mut visited = std::collections::HashSet::new();
    let mut current: Option<Arc<dyn Proxy>> = None;
    loop {
        let adapter: &dyn ProxyAdapter = match current.as_deref() {
            Some(p) => p,
            None => proxy,
        };
        let identity = adapter as *const dyn ProxyAdapter as *const () as usize;
        if !visited.insert(identity) {
            break;
        }
        current = match adapter.prime_udp_selection_shape(metadata) {
            Some(next) => next,
            None => adapter.unwrap_proxy(metadata, true),
        };
        if current.is_none() {
            break;
        }
    }
}

pub async fn prime_udp_selection_shape(proxy: &dyn ProxyAdapter, metadata: &Metadata) {
    UDP_SELECTION_PRIME
        .scope((), async {
            prime_udp_selection_shape_sync(proxy, metadata);
        })
        .await;
}

/// Scope a freshly allocated UDP front lease. A DNS-via-proxy association
/// that has no lease of its own yet must mark the scope before the first
/// dispatch: otherwise each dispatch would mistake the fresh lease for the
/// payload association's and shadow it with another one-shot lease.
async fn scope_fresh_udp_front_lease<T>(
    state: RefCell<UdpFrontLeaseState>,
    future: impl Future<Output = T>,
) -> (T, RefCell<UdpFrontLeaseState>) {
    let scoped = UDP_FRONT_LEASE.scope(state, async {
        if dns_pick_outside_payload_lease() {
            DNS_UDP_SELECTION.scope((), future).await
        } else {
            future.await
        }
    });
    tokio::pin!(scoped);
    let result = scoped.as_mut().await;
    let state = scoped
        .take_value()
        .expect("UDP dial scope retains its lease");
    (result, state)
}

#[derive(Default)]
struct UdpFrontLeaseState {
    /// Convergence state only: the group object's allocation identity maps
    /// to the member instance this association must keep replaying. The
    /// chronological dispatch proof is `events`; this map is not a path.
    picks: std::collections::HashMap<usize, Arc<dyn Proxy>>,
    /// Ordered successful-dispatch traversal: dialer roots and group picks,
    /// including transparent nested delegation. Failed or cancelled frames
    /// truncate their events again; the fixed picks table may survive them.
    events: Vec<Arc<dyn Proxy>>,
    /// Live `ProxyDialer` frames, innermost last. A frame boundary is what
    /// lets nested protocol associations in one task account separately.
    frames: Vec<UdpDialFrame>,
    /// Monotonic frame identifier so `Drop` / `commit` always operate on
    /// their own frame rather than blindly popping the top of the stack.
    next_frame_id: u64,
}

/// Keeps the group members picked by one UDP association across dial attempts.
/// Scope each attempt separately so work between attempts (such as resolving
/// the destination through a proxied nameserver) can make its own picks.
#[derive(Default)]
pub struct UdpSelectionLease(RefCell<UdpFrontLeaseState>);

fn use_active_outer_udp_lease() -> bool {
    UDP_FRONT_LEASE.try_with(|_| ()).is_ok() && !dns_pick_outside_payload_lease()
}

impl UdpSelectionLease {
    /// Run a dial with the picks from any earlier attempt on this lease. An
    /// active outer lease wins — nested protocol preparation belongs to that
    /// association — unless this is DNS-via-proxy traffic, which receives an
    /// independent lease rather than replaying the payload's member.
    pub async fn dial<T>(&mut self, future: impl Future<Output = T>) -> T {
        if use_active_outer_udp_lease() {
            return future.await;
        }
        let (result, state) =
            scope_fresh_udp_front_lease(std::mem::take(&mut self.0), future).await;
        self.0 = state;
        result
    }

    /// Mark the dispatch-event length of the lease `dial` will actually
    /// use. DNS-via-proxy preparation deliberately receives a private lease
    /// even when a payload lease is active, so the identity check must use
    /// the same predicate as [`Self::dial`] rather than merely testing whether
    /// an outer lease exists.
    pub(crate) fn dispatch_mark(&self) -> usize {
        if use_active_outer_udp_lease() {
            return UDP_FRONT_LEASE.with(|lease| lease.borrow().events.len());
        }
        self.0.borrow().events.len()
    }

    /// Discard committed dispatch events belonging to an association the
    /// caller abandoned before payload use. Group picks stay pinned for the
    /// retry; only the dead association's traversal proof is removed.
    pub(crate) fn discard_dispatch_since(&mut self, mark: usize) {
        if use_active_outer_udp_lease() {
            let _ = UDP_FRONT_LEASE.try_with(|lease| {
                let mut lease = lease.borrow_mut();
                if lease.events.len() >= mark {
                    lease.events.truncate(mark);
                    for frame in &mut lease.frames {
                        frame.nested_roots.retain(|&idx| idx < mark);
                    }
                }
            });
            return;
        }
        let mut state = self.0.borrow_mut();
        if state.events.len() >= mark {
            state.events.truncate(mark);
            for frame in &mut state.frames {
                frame.nested_roots.retain(|&idx| idx < mark);
            }
        }
    }
}

struct UdpDialFrame {
    id: u64,
    root: Arc<dyn Proxy>,
    /// Index in `events` at which this frame's root was appended.
    start: usize,
    /// Event positions at which nested `ProxyDialer` frames started. The
    /// first one ends this frame's own dispatch segment; later events belong
    /// to the protocol's underlying association, not to this boundary.
    nested_roots: Vec<usize>,
    /// Set by a transparent shim after it forwarded a child association.
    transparent_child: bool,
    child_carrier: Option<Arc<dyn Proxy>>,
    child_path: Option<Vec<Arc<dyn Proxy>>>,
}

/// The accounting and path facts one committed `ProxyDialer` frame owns.
pub(crate) struct UdpFrontDialFacts {
    pub(crate) carrier: Arc<dyn Proxy>,
    pub(crate) path: Vec<Arc<dyn Proxy>>,
    pub(crate) transparent_child: bool,
}

/// The actual UDP front path committed inside one association setup, in
/// dispatch order. Group-order state is not a substitute for this —
/// replayed peeks and nested convergence are exactly what the lease exists
/// to distinguish.
#[cfg(feature = "masque")]
pub(crate) struct UdpFrontLeasePath {
    events: Vec<Arc<dyn Proxy>>,
}

#[cfg(feature = "masque")]
impl UdpFrontLeasePath {
    pub(crate) fn path(&self) -> Vec<Arc<dyn Proxy>> {
        self.events.clone()
    }
}

/// Enter one concrete `ProxyDialer` UDP dispatch and append its root to
/// the dispatch proof. The guard is cancellation-safe: unless it is
/// committed, popping the frame also discards every path event the attempt
/// added (while leaving the fixed group-pick table intact for convergence).
pub(crate) fn enter_udp_front_dial(root: &Arc<dyn Proxy>) -> UdpFrontDialGuard {
    let mut frame_id = 0;
    let active = UDP_FRONT_LEASE
        .try_with(|lease| {
            let mut lease = lease.borrow_mut();
            lease.next_frame_id = lease.next_frame_id.wrapping_add(1);
            frame_id = lease.next_frame_id;
            let start = lease.events.len();
            lease.events.push(Arc::clone(root));
            if let Some(parent) = lease.frames.last_mut() {
                parent.nested_roots.push(start);
            }
            lease.frames.push(UdpDialFrame {
                id: frame_id,
                root: Arc::clone(root),
                start,
                nested_roots: Vec::new(),
                transparent_child: false,
                child_carrier: None,
                child_path: None,
            });
        })
        .is_ok();
    UdpFrontDialGuard {
        id: frame_id,
        active,
        committed: false,
    }
}

pub(crate) struct UdpFrontDialGuard {
    id: u64,
    active: bool,
    committed: bool,
}

impl UdpFrontDialGuard {
    /// Commit the successful dispatch and return the facts belonging to
    /// this frame's own protocol boundary. A transparently forwarded child
    /// keeps the child's terminal carrier; otherwise the carrier is the
    /// terminal object of this frame's own dispatch segment.
    pub(crate) fn commit(mut self) -> Option<UdpFrontDialFacts> {
        if !self.active {
            return None;
        }
        let id = self.id;
        let facts = UDP_FRONT_LEASE.try_with(|lease| {
            let mut lease = lease.borrow_mut();
            let pos = lease.frames.iter().rposition(|f| f.id == id)?;
            let frame = lease.frames.remove(pos);
            let len = lease.events.len();
            let own_end = frame
                .nested_roots
                .iter()
                .copied()
                .min()
                .unwrap_or(len)
                .min(len);
            let own_carrier = if own_end > frame.start {
                Arc::clone(&lease.events[own_end - 1])
            } else {
                Arc::clone(&frame.root)
            };
            let path = lease.events.clone();
            let transparent_child = frame.transparent_child;
            let carrier = if transparent_child {
                frame.child_carrier.unwrap_or(own_carrier)
            } else {
                own_carrier
            };
            let path = if transparent_child {
                frame.child_path.unwrap_or(path)
            } else {
                path
            };
            Some(UdpFrontDialFacts {
                carrier,
                path,
                transparent_child,
            })
        });
        self.committed = facts.is_ok();
        facts.ok().flatten()
    }
}

impl Drop for UdpFrontDialGuard {
    fn drop(&mut self) {
        if !self.active || self.committed {
            return;
        }
        let id = self.id;
        let _ = UDP_FRONT_LEASE.try_with(|lease| {
            let mut lease = lease.borrow_mut();
            let Some(pos) = lease.frames.iter().rposition(|f| f.id == id) else {
                return;
            };
            let is_tail = pos + 1 == lease.frames.len();
            let frame = lease.frames.remove(pos);
            if is_tail {
                lease.events.truncate(frame.start);
                for parent in &mut lease.frames {
                    parent.nested_roots.retain(|&idx| idx < frame.start);
                }
            }
            // When `!is_tail` (non-LIFO drop of an earlier frame while a later
            // sibling frame is still active), `lease.events` cannot be
            // truncated without clobbering the sibling's events; keeping
            // `frame.start` in any ancestor's `nested_roots` ensures the
            // ancestor's `own_end` still stops before this frame's abandoned
            // events and the later sibling's events.
        });
    }
}

/// Mark the frame now completing as a transparent forwarder of the child
/// association described by `carrier`/`path`. Only shims that return the
/// child association unchanged may call this; an encapsulating protocol
/// must create its own counted boundary instead.
pub(crate) fn mark_udp_transparent_delegation(carrier: Arc<dyn Proxy>, path: Vec<Arc<dyn Proxy>>) {
    let _ = UDP_FRONT_LEASE.try_with(|lease| {
        if let Some(frame) = lease.borrow_mut().frames.last_mut() {
            frame.transparent_child = true;
            frame.child_carrier = Some(carrier);
            frame.child_path = Some(path);
        }
    });
}

/// Run a UDP association inside the caller's lease when one exists, or
/// create the leaf scope every direct `ProxyDialer` UDP dispatch needs.
/// The scope is what turns group selection into dispatch evidence; without
/// it callers would have to re-read mutable round-robin state afterwards.
pub(crate) async fn inherit_or_scope_udp_front_lease<T>(f: impl Future<Output = T>) -> T {
    if use_active_outer_udp_lease() {
        f.await
    } else {
        scope_fresh_udp_front_lease(RefCell::new(UdpFrontLeaseState::default()), f)
            .await
            .0
    }
}

pub(crate) fn udp_front_lease_order_len() -> usize {
    UDP_FRONT_LEASE
        .try_with(|lease| lease.borrow().events.len())
        .unwrap_or(0)
}

/// Relay flattening commits speculative member resolutions only so retries
/// converge. Once the relay independently chooses its UDP exit, that exit
/// — not the last speculative transparent pick — is the local dispatch fact.
pub(crate) fn replace_udp_front_lease_order_from(len: usize, exit: &Arc<dyn Proxy>) {
    let _ = UDP_FRONT_LEASE.try_with(|lease| {
        let mut lease = lease.borrow_mut();
        lease.events.truncate(len);
        lease.events.push(Arc::clone(exit));
    });
}

/// Run one chained UDP association setup with a pinned-front lease.
/// Returns the setup result plus the actual committed front path. A
/// fresh call is a fresh lease, so provider replacement and round-robin
/// movement remain available to later rounds.
#[cfg(feature = "masque")]
pub(crate) async fn with_udp_front_lease<T>(f: impl Future<Output = T>) -> (T, UdpFrontLeasePath) {
    let ((output, events), _) = scope_fresh_udp_front_lease(
        std::cell::RefCell::new(UdpFrontLeaseState::default()),
        async {
            let output = f.await;
            let events = UDP_FRONT_LEASE.with(|lease| lease.borrow().events.clone());
            (output, events)
        },
    )
    .await;
    (output, UdpFrontLeasePath { events })
}

/// Replay `key`'s leased UDP pick when one exists, otherwise commit and
/// remember `pick`'s result. `key` is the group object's allocation
/// identity for the lifetime of the lease; the value is the strong member
/// instance itself, so provider-slot replacement cannot substitute a
/// same-name member into an in-flight association.
pub(crate) fn udp_pick_with_lease(
    key: usize,
    pick: impl FnOnce() -> Option<Arc<dyn Proxy>>,
) -> Option<Arc<dyn Proxy>> {
    if dns_pick_outside_payload_lease() {
        // The DNS exchange's group selection is keyed by the nameserver and
        // is not part of the payload association being dialed around it.
        // Before the independent DNS lease exists, bypass the outer lease
        // entirely: neither replay its member nor write this pick into it.
        return pick();
    }
    let existing = UDP_FRONT_LEASE
        .try_with(|lease| lease.borrow().picks.get(&key).cloned())
        .ok()
        .flatten();
    if let Some(existing) = existing {
        if udp_selection_prime_active() {
            return Some(existing);
        }
        let _ = UDP_FRONT_LEASE.try_with(|lease| {
            let mut lease = lease.borrow_mut();
            let (start, end) = lease
                .frames
                .last()
                .map_or((0, lease.events.len()), |frame| {
                    (
                        frame.start,
                        frame
                            .nested_roots
                            .iter()
                            .copied()
                            .min()
                            .unwrap_or(lease.events.len())
                            .min(lease.events.len()),
                    )
                });
            if !lease.events[start..end]
                .iter()
                .any(|event| Arc::ptr_eq(event, &existing))
            {
                lease.events.push(Arc::clone(&existing));
            }
        });
        return Some(existing);
    }
    let picked = pick()?;
    let _ = UDP_FRONT_LEASE.try_with(|lease| {
        let mut lease = lease.borrow_mut();
        lease.picks.insert(key, Arc::clone(&picked));
        if !udp_selection_prime_active() {
            lease.events.push(Arc::clone(&picked));
        }
    });
    Some(picked)
}

tokio::task_local! {
    /// Set by [`watch_dial_pick`] or [`watch_dial_chain`] for one connection's dial.
    static DIAL_PICK: DialPick;
}

// A leaf-only watch never spills, even through nested groups.
type DialPicks = smallvec::SmallVec<[Arc<dyn Proxy>; 1]>;

struct DialPick {
    /// The `dialer-proxy` nesting depth the dial started at. Groups dialled
    /// deeper are on a front hop's path, not the connection's.
    depth: usize,
    full_chain: bool,
    picks: RefCell<DialPicks>,
}

/// Run `dial`, a connection's dial through its rule's outbound, and name the
/// member the last group on the connection's path committed to at its dial
/// point: the member the dial went through, where an `unwrap_proxy` peek
/// beforehand can name another (a concurrent dial moves a round-robin
/// load-balance group on between the peek and the dial). Groups on a
/// `dialer-proxy` front hop's path leave it as it is. `None` when no group
/// dialled: the outbound is a node, or the dial failed before a group
/// picked.
///
/// A separate scope from `MEMBER_DIAL`, which a group's own member dial
/// and a front hop's blame read: setting that one for a whole connection
/// would change whom a top-level chained outbound's failed front hop is
/// put down to.
pub async fn watch_dial_pick<T>(dial: impl Future<Output = T>) -> (T, Option<Arc<dyn Proxy>>) {
    let (output, mut picks) = watch_dial_members(dial, false).await;
    (output, picks.pop())
}

/// Collect the members each group actually dialled, outermost first.
/// The caller supplies the rule target. A dialer-proxy front hop is
/// outside this chain, as in [`watch_dial_pick`].
pub async fn watch_dial_chain<T>(dial: impl Future<Output = T>) -> (T, DialPicks) {
    watch_dial_members(dial, true).await
}

async fn watch_dial_members<T>(dial: impl Future<Output = T>, full_chain: bool) -> (T, DialPicks) {
    let watch = DialPick {
        depth: crate::dialer::chain_depth(),
        full_chain,
        picks: RefCell::default(),
    };
    DIAL_PICK
        .scope(watch, async {
            let output = dial.await;
            (output, DIAL_PICK.with(|watch| watch.picks.take()))
        })
        .await
}

/// A group on the watched connection's path took `member`.
fn note_dial_pick(group: &str, member: &Arc<dyn Proxy>) {
    let _ = DIAL_PICK.try_with(|watch| {
        if watch.depth != crate::dialer::chain_depth() {
            return;
        }
        let mut picks = watch.picks.borrow_mut();
        // On a retry, replace the previous choice and all its descendants.
        // The outermost group (the rule target) is absent from the list.
        let keep = if watch.full_chain {
            picks
                .iter()
                .rposition(|p| p.name() == group)
                .map_or(0, |i| i + 1)
        } else {
            0
        };
        picks.truncate(keep);
        picks.push(Arc::clone(member));
    });
}

/// Run `dial`, a dial or probe of a member, and name the member that the
/// last group dialled on its path took: a chained outbound's front hop.
pub(crate) async fn watch_member_dial<T>(
    dial: impl Future<Output = T>,
) -> (T, Option<Arc<dyn Proxy>>) {
    MEMBER_DIAL
        .scope(MemberDial::default(), async {
            let output = dial.await;
            (output, MEMBER_DIAL.with(|dial| dial.pick.take()))
        })
        .await
}

type MemberSources<'a> = (&'a [Arc<dyn Proxy>], &'a [meow_common::ProviderSlot]);

/// Counts the outcome of one member dial. The dial runs under the outer
/// dial deadline itself, so expiry settles like any failure, front-hop
/// verdicts included: the innermost dial on a path times out first, and a
/// front hop's member takes the blame before the group dialling the chained
/// outbound sees the error. A dial dropped at or past the deadline without
/// being polled to its end still counts on drop, for the member alone.
/// Capturing the deadline avoids consulting task-local state during
/// destruction. Ordinary cancellation before expiry is not a node failure,
/// and completed dials are counted once.
struct DialAttempt<'a> {
    epoch: u64,
    user_tcp: bool,
    sources: MemberSources<'a>,
    group_name: &'a SmolStr,
    tracker: &'a Arc<DialFailureTracker>,
    member: &'a Arc<dyn Proxy>,
    deadline: Option<tokio::time::Instant>,
}

impl<'a> DialAttempt<'a> {
    fn new(
        group_name: &'a SmolStr,
        tracker: &'a Arc<DialFailureTracker>,
        member: &'a Arc<dyn Proxy>,
    ) -> Self {
        Self {
            group_name,
            tracker,
            member,
            epoch: tracker.selection.read().epoch,
            user_tcp: false,
            sources: (&[], &[]),
            deadline: meow_common::dial::dial_deadline(),
        }
    }

    /// Dial the member with `dial` and count the outcome.
    async fn run<T>(
        mut self,
        dial: impl Future<Output = meow_common::Result<T>>,
        observation: impl FnOnce(&T) -> Option<&OpenObservation>,
    ) -> meow_common::Result<T> {
        // The member dial enclosing this one learns which member was taken.
        let _ = MEMBER_DIAL.try_with(|outer| outer.pick.replace(Some(Arc::clone(self.member))));
        note_dial_pick(self.group_name, self.member);
        let deadline = self.deadline;
        let member = self.member.name();
        let (result, (front_failed, chain)) = MEMBER_DIAL
            .scope(MemberDial::default(), async {
                let result = match deadline {
                    Some(_) => meow_common::with_dial_timeout(member, dial).await,
                    None => dial.await,
                };
                (
                    result,
                    MEMBER_DIAL.with(|dial| (dial.front_failed.get(), dial.chain())),
                )
            })
            .await;
        self.deadline = None;
        if let Some(open) = result.as_ref().ok().and_then(observation) {
            let name = self.group_name.clone();
            let tracker = Arc::clone(self.tracker);
            let member = Arc::clone(self.member);
            let epoch = self.epoch;
            let user_tcp = self.user_tcp;
            // Resolve a live slot only on the provisional path. A refresh
            // can replace a member even while its dial is returning.
            let (fixed, slots) = self.sources;
            let slot = if slots.is_empty() || fixed.iter().any(|p| Arc::ptr_eq(p, &member)) {
                None
            } else {
                let Some(slot) = slots
                    .iter()
                    .find(|s| s.read().iter().any(|p| Arc::ptr_eq(p, &member)))
                else {
                    return result;
                };
                Some(Arc::clone(slot))
            };
            open.observe(move |outcome| {
                let selection = tracker.selection.read();
                if epoch != selection.epoch
                    || slot.is_some_and(|s| !s.read().iter().any(|p| Arc::ptr_eq(p, &member)))
                {
                    return;
                }
                if user_tcp && !front_failed {
                    selection.note(&member, epoch, outcome);
                }
                let error = match outcome {
                    OpenOutcome::Confirmed => None,
                    OpenOutcome::Failed(err) => Some(err),
                    OpenOutcome::Unanswered => {
                        if !member.alive() {
                            tracker.wake_probe();
                        }
                        return;
                    }
                };
                settle_dial_attempt(
                    &name,
                    &tracker,
                    &member,
                    error,
                    front_failed,
                    chain.as_ref(),
                );
            });
            return result;
        }
        let error = result.as_ref().err();
        if self.user_tcp && !front_failed {
            match error {
                None => self.note(&OpenOutcome::Confirmed),
                Some(e)
                    if e.is_io_kind(io::ErrorKind::TimedOut)
                        && deadline.is_some_and(|d| Instant::now() >= d) =>
                {
                    self.note(&OpenOutcome::Unanswered);
                }
                _ => {}
            }
        }
        settle_dial_attempt(
            self.group_name,
            self.tracker,
            self.member,
            error,
            front_failed,
            chain.as_ref(),
        );
        result
    }

    fn note(&self, outcome: &OpenOutcome) {
        self.tracker
            .selection
            .read()
            .note(self.member, self.epoch, outcome);
    }
}

#[inline(never)]
fn settle_dial_attempt(
    group_name: &str,
    tracker: &DialFailureTracker,
    member: &Arc<dyn Proxy>,
    err: Option<&MeowError>,
    front_failed: bool,
    chain: Option<&ChainedDial>,
) {
    match err {
        None => {
            tracker.on_success();
            if !member.alive() {
                // A live dial succeeded through a member still marked dead
                // (all-dead recovery): trigger a rate-limited probe so the
                // group refreshes member liveness/delays instead of staying
                // in 0/N state for a full interval under `lazy: true`.
                tracker.wake_probe();
            }
        }
        Some(err) if front_failed => debug!(
            "proxy-group '{group_name}': not counting a failed dial of '{}' against it: its \
             dialer-proxy front hop failed ({err})",
            member.name()
        ),
        Some(err) => record_dial_failure(group_name, tracker, member, err, chain),
    }
}

impl Drop for DialAttempt<'_> {
    fn drop(&mut self) {
        if self
            .deadline
            .is_some_and(|deadline| tokio::time::Instant::now() >= deadline)
        {
            let err = MeowError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "outbound dial deadline elapsed",
            ));
            if self.user_tcp {
                self.note(&OpenOutcome::Unanswered);
            }
            // The dial's path went with its scope: a chained outbound taken
            // down here is not in the logbook until its health check fails.
            record_dial_failure(self.group_name, self.tracker, self.member, &err, None);
        }
    }
}

/// The chain target when the dial for `metadata` is a `dialer-proxy` front
/// hop through this group. A dial (`dial`) also records the chained
/// outbound as an owner of the target, for the health check's chain probe;
/// a peek does not.
pub(super) fn front_hop_target(
    health: &ChainHealth,
    metadata: &Metadata,
    dial: bool,
) -> Option<ChainTarget> {
    let hop = crate::dialer::front_hop_for(metadata)?;
    if dial {
        if let Some(owner) = &hop.owner {
            health.note_owner(&hop.target, owner);
        }
    }
    Some(hop.target)
}

/// Note on the connection that `pick` cannot reach `target` and `alternative`
/// is being used instead.
pub(super) fn note_front_hop_reroute(
    group: &str,
    target: &ChainTarget,
    pick: &Arc<dyn Proxy>,
    alternative: &Arc<dyn Proxy>,
) {
    conn_note!(
        Dial,
        "{group}: {} cannot reach {target} as a dialer-proxy front, using {}",
        pick.name(),
        alternative.name()
    );
}

/// Note on the front hop in flight whether `member`, the member a group is
/// about to dial for it, is blocked for `target`. A group takes a blocked
/// member only with every usable one blocked, and then
/// the target is the likelier fault: a failure through the member counts
/// against the chained outbound, on a dial error and on a chain closed
/// before any reply alike, and strikes no member. Without this, a group
/// with members blocked before the server went down, or with no more
/// members than [`meow_common::chain_health::BLAMED_MEMBERS`], had too few
/// left to fail it in a row, and the outbound was excused for as long as
/// the server stayed down.
pub(super) fn note_front_hop_member(
    health: &ChainHealth,
    target: &ChainTarget,
    member: &Arc<dyn Proxy>,
) {
    crate::dialer::note_last_resort(health.is_blocked(target, member.name()));
}

/// Record a synchronous `dial_tcp` failure on a front-hop member against
/// `health` so fronts that refuse a specific destination during handshake
/// (e.g. HTTP 403, SOCKS5 ruleset denied, non-refused timeout) accumulate
/// passive strikes for `target` without having to fail enough times to get
/// globally dead-marked.
#[inline(never)]
fn record_front_hop_dial_failure(
    group_name: &str,
    health: &ChainHealth,
    target: &ChainTarget,
    member: &Arc<dyn Proxy>,
    err: &MeowError,
) {
    if member.chain_health().is_some()
        || err.is_capability_error()
        || err.is_local_resource_error()
        || err.is_local_self_dial()
    {
        return;
    }
    let member_name = member.name();
    let reason = failure_reason(&err.to_string());
    let blame = health.blame(target, member_name);
    if blame == Blame::Target || crate::dialer::front_hop_last_resort() {
        debug!(
            "proxy-group '{group_name}': dialer-proxy chain to {target} failed to dial \
             through '{member_name}' ({reason}), the likelier fault of that server"
        );
        return;
    }
    if let Some(length) = health.record_failed(target, member_name, ChainVerdict::Passive, reason) {
        info!(
            "proxy-group '{group_name}': member '{member_name}' failed to dial \
             dialer-proxy chains to {target} ({reason}); skipping it for that target \
             for {}s",
            length.as_secs()
        );
    }
}

/// Shared TCP member dial path for automatic groups (`FallbackGroup`,
/// `UrlTestGroup`, `LoadBalanceGroup`): records last-resort status for
/// `front_hop`, tracks dial failure escalation, records passive chain-health
/// strikes on active front-hop dial errors, and wraps successful front-hop
/// streams in [`FrontHopConn`].
#[inline(never)]
pub(super) async fn dial_group_member_tcp(
    group_name: &SmolStr,
    tracker: &Arc<DialFailureTracker>,
    chain_health: &Arc<ChainHealth>,
    sources: MemberSources<'_>,
    proxy: &Arc<dyn Proxy>,
    front_hop: Option<ChainTarget>,
    metadata: &Metadata,
) -> meow_common::Result<Box<dyn ProxyConn>> {
    if let Some(target) = &front_hop {
        note_front_hop_member(chain_health, target, proxy);
    }
    let mut attempt = DialAttempt::new(group_name, tracker, proxy);
    attempt.sources = sources;
    attempt.user_tcp =
        front_hop.is_none() && !metadata.is_internal() && !exempt(proxy.adapter_type());
    let conn = match attempt
        .run(proxy.dial_tcp(metadata), ProxyConn::open_observation)
        .await
    {
        Ok(conn) => conn,
        Err(err) => {
            if let Some(target) = &front_hop {
                record_front_hop_dial_failure(group_name, chain_health, target, proxy, &err);
            }
            return Err(err);
        }
    };
    Ok(match front_hop {
        Some(target) => watch_front_hop(conn, group_name, chain_health, target, proxy),
        None => conn,
    })
}

/// Judge `conn`, a front hop to `target` through `member`, on its first
/// read (see [`meow_common::chain_health`]). A member that is an automatic
/// group itself judges its own pick, so it is not wrapped again.
pub(super) fn watch_front_hop(
    mut conn: Box<dyn ProxyConn>,
    group: &str,
    health: &Arc<ChainHealth>,
    target: ChainTarget,
    member: &Arc<dyn Proxy>,
) -> Box<dyn ProxyConn> {
    if member.chain_health().is_some() {
        return conn;
    }
    let carrier = health.carrier(&target).as_deref() == Some(member.name());
    let (wb_headroom, wb_recycles) = conn.write_bytes().map_or((None, false), |wb| {
        (Some(wb.want_write_headroom()), wb.recycles_write_bufs())
    });
    Box::new(FrontHopConn {
        conn,
        wb_headroom,
        wb_recycles,
        pending: FrontHopVerdict(Some(PendingVerdict {
            group: SmolStr::new(group),
            health: Arc::clone(health),
            target,
            member: Arc::clone(member),
            carrier,
            last_resort: crate::dialer::front_hop_last_resort(),
            wrote: false,
            shut: false,
        })),
    })
}

/// Log and record that `member` took over the chains to `target` through
/// `group` from `change.from`. The logbook entry's subject is the chained
/// outbound, so a user following it sees every front-hop move in one place.
pub(crate) fn carrier_changed(
    group: &str,
    target: &ChainTarget,
    member: &str,
    change: &CarrierChange,
) {
    let from = change.from.as_str();
    let why = change
        .reason
        .map_or_else(String::new, |reason| format!(": {reason}"));
    info!(
        "proxy-group '{group}': dialer-proxy chains to {target} moved from '{from}'{why} to \
         '{member}'"
    );
    let subject = change.owner.as_deref().unwrap_or(group);
    let mut event = logbook::event(
        logbook::kind::DIALER_PROXY_SWITCH,
        Level::Info,
        format!("'{subject}' now dials through '{member}' of '{group}' (was '{from}'{why})"),
    )
    .subject(subject)
    .field("group", group)
    .field("from", from)
    .field("to", member);
    if let Some(reason) = change.reason {
        event = event.field("reason", reason);
    }
    event.coalesce().record();
}

/// A front-hop stream that settles one verdict for its member: reached on
/// the first byte read; failed on EOF or an error before that, or on the
/// dial's deadline, once the chained protocol has written. EOF before any
/// write, or after our own shutdown, says nothing about the member. A
/// failure the table puts down to the target ([`ChainHealth::blame`])
/// strikes no member and counts against the chained outbound, as does one
/// through a member the group took as its last resort
/// ([`note_front_hop_member`]).
struct FrontHopConn {
    conn: Box<dyn ProxyConn>,
    wb_headroom: Option<usize>,
    wb_recycles: bool,
    /// `None` once the verdict is in. Held in a separate `Drop` guard so
    /// [`ProxyConn::into_split`] can move `conn` out once settled.
    pending: FrontHopVerdict,
}

struct FrontHopVerdict(Option<PendingVerdict>);

struct PendingVerdict {
    group: SmolStr,
    health: Arc<ChainHealth>,
    target: ChainTarget,
    member: Arc<dyn Proxy>,
    /// The member carried the target's chains when this one started.
    carrier: bool,
    /// The group took the member with every usable one blocked for the
    /// target ([`note_front_hop_member`]).
    last_resort: bool,
    wrote: bool,
    shut: bool,
}

impl FrontHopVerdict {
    /// Settle the verdict: reached, or failed for the reason given.
    fn settle(&mut self, failure: Option<&'static str>) {
        let Some(verdict) = self.0.take() else {
            return;
        };
        let member = verdict.member.name();
        let Some(reason) = failure else {
            if let Some(change) = verdict.health.record_reached(&verdict.target, member) {
                carrier_changed(&verdict.group, &verdict.target, member, &change);
            }
            return;
        };
        let blame = verdict.health.blame(&verdict.target, member);
        if blame == Blame::Target || verdict.last_resort {
            debug!(
                "proxy-group '{}': dialer-proxy chain to {} failed through '{member}' \
                 ({reason}), the likelier fault of that server; counting it against the \
                 chained outbound",
                verdict.group, verdict.target
            );
            return;
        }
        if !verdict.carrier {
            front_hop_failed();
        }
        if let Some(length) =
            verdict
                .health
                .record_failed(&verdict.target, member, ChainVerdict::Passive, reason)
        {
            info!(
                "proxy-group '{}': member '{member}' failed dialer-proxy chains to {} \
                 ({reason}); skipping it for that target for {}s",
                verdict.group,
                verdict.target,
                length.as_secs()
            );
        }
    }
}

impl Drop for FrontHopVerdict {
    /// A stream that the dial's deadline drops with the chained request
    /// unanswered fails like EOF before a reply: a front member that
    /// black-holes the server's port shows only so while the chained
    /// protocol's handshake waits. Any other drop before a reply, such as a
    /// client giving up, says nothing about the member. The deadline is read
    /// where the stream is dropped: a dial that returned left it behind, so
    /// the end of a relay never counts.
    fn drop(&mut self) {
        let unanswered = self.0.as_ref().is_some_and(|v| v.wrote && !v.shut);
        if unanswered
            && meow_common::dial::dial_deadline()
                .is_some_and(|deadline| tokio::time::Instant::now() >= deadline)
        {
            self.settle(Some(failure_reason("timed out")));
        }
    }
}

impl FrontHopConn {
    fn settle(&mut self, failure: Option<&'static str>) {
        self.pending.settle(failure);
    }

    /// Settle a write: an error before the first byte read is a failure.
    fn on_write(&mut self, poll: &Poll<io::Result<usize>>) {
        let Some(verdict) = self.pending.0.as_mut() else {
            return;
        };
        match poll {
            Poll::Ready(Ok(n)) if *n > 0 => verdict.wrote = true,
            Poll::Ready(Err(e)) => self.settle(Some(failure_reason(&e.to_string()))),
            _ => {}
        }
    }
}

impl AsyncRead for FrontHopConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let capacity = buf.remaining();
        let before = buf.filled().len();
        let poll = Pin::new(&mut this.conn).poll_read(cx, buf);
        if let (Some(verdict), Poll::Ready(result)) = (&this.pending.0, &poll) {
            let read = buf.filled().len() - before;
            let judged = verdict.wrote && !verdict.shut;
            match result {
                Ok(()) if read > 0 => this.settle(None),
                Ok(()) if capacity == 0 => {}
                Ok(()) if judged => this.settle(Some(CLOSED_BEFORE_REPLY)),
                Err(e) if judged => this.settle(Some(failure_reason(&e.to_string()))),
                Ok(()) | Err(_) => this.pending.0 = None,
            }
        }
        poll
    }
}

impl AsyncWrite for FrontHopConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.conn).poll_write(cx, buf);
        this.on_write(&poll);
        poll
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.conn).poll_write_vectored(cx, bufs);
        this.on_write(&poll);
        poll
    }

    fn is_write_vectored(&self) -> bool {
        self.conn.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().conn).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(verdict) = this.pending.0.as_mut() {
            verdict.shut = true;
        }
        Pin::new(&mut this.conn).poll_shutdown(cx)
    }
}

impl meow_common::WriteBytes for FrontHopConn {
    fn poll_write_bytes(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut Option<bytes::BytesMut>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let Some(wb) = this.conn.write_bytes() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "front hop inner lost WriteBytes path",
            )));
        };
        let headroom = this.wb_headroom.unwrap_or(0);
        let before = bytes
            .as_ref()
            .map_or(0, |b| b.len().saturating_sub(headroom));
        let poll = Pin::new(wb).poll_write_bytes(cx, bytes);
        if let Some(verdict) = this.pending.0.as_mut() {
            match &poll {
                Poll::Ready(Ok(())) | Poll::Pending => {
                    let after = bytes
                        .as_ref()
                        .map_or(0, |b| b.len().saturating_sub(headroom));
                    if before.saturating_sub(after) > 0 {
                        verdict.wrote = true;
                    }
                }
                Poll::Ready(Err(e)) => this.settle(Some(failure_reason(&e.to_string()))),
            }
        }
        poll
    }

    fn want_write_headroom(&self) -> usize {
        self.wb_headroom.unwrap_or(0)
    }

    fn take_write_buf(&mut self, min_cap: usize) -> Option<bytes::BytesMut> {
        self.conn
            .write_bytes()
            .and_then(|wb| wb.take_write_buf(min_cap))
    }

    fn recycles_write_bufs(&self) -> bool {
        self.wb_recycles
    }
}

impl ProxyConn for FrontHopConn {
    fn open_observation(&self) -> Option<&meow_common::conn::OpenObservation> {
        self.conn.open_observation()
    }

    fn remote_destination(&self) -> String {
        self.conn.remote_destination()
    }

    fn write_bytes(&mut self) -> Option<&mut dyn meow_common::WriteBytes> {
        self.wb_headroom
            .map(|_| self as &mut dyn meow_common::WriteBytes)
    }

    fn preferred_bulk_write_size(&self) -> Option<usize> {
        self.conn.preferred_bulk_write_size()
    }

    fn can_split(&self) -> bool {
        self.pending.0.is_none() && self.conn.can_split()
    }

    fn into_split(self: Box<Self>) -> Option<meow_common::SplitConn> {
        if !self.can_split() {
            return None;
        }
        self.conn.into_split()
    }
}

pub mod dialer_proxy;
pub mod fallback;
pub mod load_balance;
pub mod relay;
pub mod selector;
pub mod selector_store;
pub mod urltest;

#[cfg(test)]
pub(crate) mod test_support;

#[cfg(test)]
mod tests {
    use super::*;

    /// DNS-via-proxy preparation runs on its own lease even inside a payload
    /// lease. Rollback marks must therefore follow `dial`'s lease-identity
    /// predicate; truncating the outer payload lease would discard unrelated
    /// dispatch proof while leaving the abandoned DNS association accounted.
    #[tokio::test]
    async fn udp_lease_rollback_targets_private_dns_lease() {
        use crate::group::test_support::MockProxy;

        let outer_event: Arc<dyn Proxy> = MockProxy::new("outer");
        let private_event: Arc<dyn Proxy> = MockProxy::new("private");
        let mut outer_state = UdpFrontLeaseState::default();
        outer_state.events.push(outer_event);
        UDP_FRONT_LEASE
            .scope(
                RefCell::new(outer_state),
                meow_common::socket_protect::dns_via_proxy_dial_scope(async move {
                    let mut lease = UdpSelectionLease::default();
                    let mark = lease.dispatch_mark();
                    assert_eq!(mark, 0, "the private DNS lease starts empty");
                    lease.0.borrow_mut().events.push(private_event);
                    lease.discard_dispatch_since(mark);
                    assert!(
                        lease.0.borrow().events.is_empty(),
                        "the private lease's abandoned dispatch is rolled back"
                    );
                    let outer_len = UDP_FRONT_LEASE.with(|outer| outer.borrow().events.len());
                    assert_eq!(outer_len, 1, "the outer payload lease is untouched");
                }),
            )
            .await;
    }

    #[test]
    fn explicit_pool_pressure_never_escalates() {
        let tracker = DialFailureTracker::new();
        let error = MeowError::RelayHopFailed {
            hop: 1,
            source: Box::new(MeowError::io_with(
                "adapter",
                meow_common::error::local_resource_limit("bounded pool full"),
            )),
        };
        for _ in 0..100 {
            assert!(!tracker.on_failure(&error));
        }
        for _ in 1..DIAL_FAILURE_THRESHOLD {
            assert!(!tracker.on_failure(&proxy_err("timed out")));
        }
        assert!(tracker.on_failure(&proxy_err("timed out")));
    }

    fn proxy_err(msg: &str) -> MeowError {
        MeowError::Proxy(msg.into())
    }

    /// The watched pick is the member the dial took, not the one a peek
    /// before it named: a dial in between moves round-robin on.
    #[tokio::test]
    async fn dial_pick_names_the_member_the_dial_took() {
        use crate::group::load_balance::{LbStrategy, LoadBalanceGroup};
        use crate::group::test_support::MockProxy;
        use meow_common::ProxyAdapter;
        let members: Vec<Arc<dyn Proxy>> = vec![MockProxy::new("A"), MockProxy::new("B")];
        let rr = LoadBalanceGroup::new("RR", members, LbStrategy::RoundRobin);
        let meta = Metadata::default();
        let peeked = rr.unwrap_proxy(&meta, false).unwrap();
        let _ = rr.dial_tcp(&meta).await;
        let (result, pick) = watch_dial_pick(rr.dial_tcp(&meta)).await;
        assert!(result.is_err());
        let pick = pick.expect("the group's dial is watched");
        assert_ne!(pick.name(), peeked.name());

        // A group nested in another records its own member, the node.
        let rr: Arc<dyn Proxy> = Arc::new(rr);
        let outer = crate::group::fallback::FallbackGroup::new("Auto", vec![rr]);
        let (_, pick) = watch_dial_pick(outer.dial_tcp(&meta)).await;
        assert!(["A", "B"].contains(&pick.unwrap().name()));

        // A selector reports the member its dial went through too — a
        // later re-selection must not rename it (issue #974 review).
        let sel: Vec<Arc<dyn Proxy>> = vec![MockProxy::new("M1"), MockProxy::new("M2")];
        let sel = crate::group::selector::SelectorGroup::new("Sel", sel);
        let (_, pick) = watch_dial_pick(sel.dial_tcp(&meta)).await;
        assert_eq!(pick.unwrap().name(), "M1");

        // A node dials no group.
        let node = MockProxy::new("C");
        let (_, pick) = watch_dial_pick(node.dial_tcp(&meta)).await;
        assert!(pick.is_none());
    }

    #[tokio::test]
    async fn dial_chain_follows_nested_udp_picks_and_ignores_front_hops() {
        use crate::group::selector::SelectorGroup;
        use crate::group::test_support::MockProxy;

        let inner = Arc::new(SelectorGroup::new(
            "Inner",
            vec![MockProxy::new_udp("A"), MockProxy::new_udp("B")],
        ));
        let outer = SelectorGroup::new("Outer", vec![Arc::clone(&inner) as Arc<dyn Proxy>]);
        let front = SelectorGroup::new("Front", vec![MockProxy::new_udp("C")]);
        let meta = Metadata {
            network: meow_common::Network::Udp,
            ..Metadata::default()
        };
        let (_, chain) = watch_dial_chain(async {
            let _ = outer.dial_udp(&meta).await;
            assert!(inner.select("B"));
            let _ = inner.dial_udp(&meta).await;
            let _ = crate::dialer::scoped_chain_dial(
                "Front",
                |_| MeowError::NoProxyAvailable,
                front.dial_udp(&meta),
            )
            .await;
        })
        .await;
        assert_eq!(
            chain.iter().map(|p| p.name()).collect::<Vec<_>>(),
            ["Inner", "B"]
        );
    }

    #[test]
    fn five_failures_within_window_escalate() {
        let tracker = DialFailureTracker::new();
        for i in 1..DIAL_FAILURE_THRESHOLD {
            assert!(
                !tracker.on_failure(&proxy_err("dial timed out")),
                "failure {i} is below the threshold"
            );
        }
        assert!(
            tracker.on_failure(&proxy_err("dial timed out")),
            "the 5th failure within the window escalates"
        );
        // Escalation resets the streak, so a fresh window starts over.
        assert!(!tracker.on_failure(&proxy_err("dial timed out")));
    }

    #[test]
    fn connection_refused_escalates_immediately() {
        let tracker = DialFailureTracker::new();
        assert!(tracker.on_failure(&proxy_err("connection refused")));
    }

    #[test]
    fn connection_refused_leaves_the_streak_intact() {
        // mihomo's refused fast path does not touch failedTimes.
        let tracker = DialFailureTracker::new();
        for _ in 1..DIAL_FAILURE_THRESHOLD {
            tracker.on_failure(&proxy_err("dial timed out"));
        }
        assert!(tracker.on_failure(&proxy_err("connection refused")));
        assert!(
            tracker.on_failure(&proxy_err("dial timed out")),
            "the pre-refused streak still counts toward the threshold"
        );
    }

    #[test]
    fn success_resets_the_streak() {
        let tracker = DialFailureTracker::new();
        for _ in 1..DIAL_FAILURE_THRESHOLD {
            tracker.on_failure(&proxy_err("dial timed out"));
        }
        tracker.on_success();
        for i in 1..DIAL_FAILURE_THRESHOLD {
            assert!(
                !tracker.on_failure(&proxy_err("dial timed out")),
                "failure {i} after a success does not escalate"
            );
        }
        assert!(tracker.on_failure(&proxy_err("dial timed out")));
    }

    #[test]
    fn not_supported_failures_never_escalate() {
        let tracker = DialFailureTracker::new();
        for _ in 0..100 {
            assert!(!tracker.on_failure(&MeowError::NotSupported("udp".into())));
        }
    }

    #[test]
    fn udp_unsupported_failures_never_escalate() {
        let tracker = DialFailureTracker::new();
        for _ in 0..100 {
            assert!(!tracker.on_failure(&MeowError::UdpNotSupported));
        }
    }

    #[test]
    fn capability_errors_inside_relay_hops_never_escalate() {
        // A refusal from hop N of a chained front is the same permanent
        // property as a top-level NotSupported (issue #663).
        let tracker = DialFailureTracker::new();
        let err = MeowError::RelayHopFailed {
            hop: 2,
            source: Box::new(MeowError::NotSupported("udp".into())),
        };
        for _ in 0..100 {
            assert!(!tracker.on_failure(&err));
        }
        // io-boundary reconstitution reaches the tracker as
        // `MeowError::Io` with `Unsupported` kind.
        let io = MeowError::Io(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "dialer-proxy udp: refused",
        ));
        for _ in 0..100 {
            assert!(!tracker.on_failure(&io));
        }
    }

    #[cfg(unix)]
    #[test]
    fn local_resource_errors_never_escalate() {
        // EMFILE & friends mean this process is out of fds — dead-marking
        // a healthy member for local pressure blackholes the group
        // (issue #668).
        let tracker = DialFailureTracker::new();
        for errno in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            let err = MeowError::Io(std::io::Error::from_raw_os_error(errno));
            for _ in 0..100 {
                assert!(
                    !tracker.on_failure(&err),
                    "errno {errno} must not count toward dead-marking"
                );
            }
        }
        // The same errno inside a relay-hop wrapper is equally local.
        let nested = MeowError::RelayHopFailed {
            hop: 1,
            source: Box::new(MeowError::Io(std::io::Error::from_raw_os_error(
                libc::EMFILE,
            ))),
        };
        for _ in 0..100 {
            assert!(!tracker.on_failure(&nested));
        }
        // ...while an unrelated errno still counts toward the threshold.
        let timed_out = MeowError::Io(std::io::Error::from_raw_os_error(libc::ETIMEDOUT));
        for _ in 1..DIAL_FAILURE_THRESHOLD {
            assert!(!tracker.on_failure(&timed_out));
        }
        assert!(tracker.on_failure(&timed_out));
    }

    #[test]
    fn window_expiry_drops_the_streak() {
        let tracker = DialFailureTracker::new();
        for _ in 1..DIAL_FAILURE_THRESHOLD {
            tracker.on_failure(&proxy_err("dial timed out"));
        }
        // Age the window without sleeping in the test.
        tracker.state.lock().first_at =
            Some(Instant::now() - DIAL_FAILURE_WINDOW - Duration::from_millis(50));
        assert!(
            !tracker.on_failure(&proxy_err("dial timed out")),
            "a streak older than the window is dropped"
        );
        // A fresh window needs a full new streak to escalate.
        for _ in 1..DIAL_FAILURE_THRESHOLD {
            assert!(!tracker.on_failure(&proxy_err("dial timed out")));
        }
        assert!(tracker.on_failure(&proxy_err("dial timed out")));
    }

    /// Regression: rolling back a nested `ProxyDialer` frame (via `Drop` or
    /// `discard_dispatch_since`) must prune stale indices from the parent
    /// frame's `nested_roots` so a subsequent pick recorded by the parent is
    /// not truncated out of `own_carrier`; and a non-LIFO drop of an earlier
    /// frame must not clobber a later sibling frame's events.
    #[tokio::test]
    async fn udp_front_dial_guard_prunes_stale_nested_roots_on_drop_and_discard() {
        use super::test_support::MockProxy;

        let outer_root: Arc<dyn Proxy> = MockProxy::new("outer-root");
        let nested_root: Arc<dyn Proxy> = MockProxy::new("nested-root");
        let later_pick: Arc<dyn Proxy> = MockProxy::new("later-pick");
        let sibling_root: Arc<dyn Proxy> = MockProxy::new("sibling-root");

        let mut lease = UdpSelectionLease::default();
        lease
            .dial(async {
                let outer_guard = enter_udp_front_dial(&outer_root);
                // Simulate a nested dial that enters and rolls back on drop.
                {
                    let _failed_nested = enter_udp_front_dial(&nested_root);
                }
                // Parent now records its own committed pick at index 1.
                UDP_FRONT_LEASE.with(|l| l.borrow_mut().events.push(Arc::clone(&later_pick)));
                let facts = outer_guard.commit().expect("outer commits");
                assert!(
                    Arc::ptr_eq(&facts.carrier, &later_pick),
                    "stale nested_roots must not truncate own_carrier back to outer_root (got {})",
                    facts.carrier.name()
                );
            })
            .await;

        // `discard_dispatch_since` must also prune `nested_roots`.
        let mut lease2 = UdpSelectionLease::default();
        let mark = lease2.dispatch_mark();
        let outer_guard = lease2
            .dial(async {
                let g = enter_udp_front_dial(&outer_root);
                let inner_mark = UDP_FRONT_LEASE.with(|l| l.borrow().events.len());
                {
                    let nested_guard = enter_udp_front_dial(&nested_root);
                    let _ = nested_guard.commit();
                }
                // Discard the committed nested attempt and replace with a new pick.
                let mut inner_lease = UdpSelectionLease::default();
                inner_lease.discard_dispatch_since(inner_mark);
                UDP_FRONT_LEASE.with(|l| l.borrow_mut().events.push(Arc::clone(&later_pick)));
                let facts = g.commit().expect("outer commits after discard");
                assert!(
                    Arc::ptr_eq(&facts.carrier, &later_pick),
                    "discard_dispatch_since must prune nested_roots (got {})",
                    facts.carrier.name()
                );
            })
            .await;
        let _ = (mark, outer_guard);

        // Non-LIFO drop: dropping an earlier frame must not truncate a later
        // sibling frame's events, AND must keep an enclosing ancestor's
        // boundary intact so the ancestor does not sweep up the dropped
        // frame's abandoned events or the later sibling's events.
        let mut lease3 = UdpSelectionLease::default();
        lease3
            .dial(async {
                let ancestor = enter_udp_front_dial(&outer_root);
                let first = enter_udp_front_dial(&nested_root);
                let second = enter_udp_front_dial(&sibling_root);
                drop(first);
                let sibling_facts = second.commit().expect("second sibling still commits");
                assert!(Arc::ptr_eq(&sibling_facts.carrier, &sibling_root));
                let ancestor_facts = ancestor.commit().expect("ancestor still commits");
                assert!(
                    Arc::ptr_eq(&ancestor_facts.carrier, &outer_root),
                    "ancestor must not sweep up non-LIFO dropped/sibling events (got {})",
                    ancestor_facts.carrier.name()
                );
            })
            .await;
    }
}

#[cfg(test)]
mod dial_timeout_tests;

#[cfg(test)]
mod front_hop_tests;
