//! `MasqueAdapter` — the [`ProxyAdapter`] face of the Cloudflare WARP
//! MASQUE outbound (#1043, phase 2).
//!
//! Thin by the WG adapter's design: it resolves dial targets, owns the
//! one lazy session actor ([`super::driver`]) per generation, enforces
//! the spec §4 redial policy (typed failure cache: network-class
//! establishment failures back off, deterministic rejections are
//! terminal until reset), and relays dial/bind over the actor mailbox.
//! All QUIC/H3/smoltcp state lives inside the driver task.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant as StdInstant};

use meow_common::{
    AdapterType, HostResolver, MeowError, Metadata, Network, ProxyAdapter, ProxyConn, ProxyHealth,
    ProxyPacketConn, Result,
};
use tokio::sync::{mpsc, oneshot, watch};

use crate::dialer::{PacketConnSocket, TcpDialer, UdpTarget};

use super::config::{MasqueConfig, TCP_SOCKET_BUF};
use super::driver::{self, DeadlineAdjudication, ExitClass, ExitVerdict, MasqueMsg, MasqueSocket};

tokio::task_local! {
    /// Establishment rounds owned by the current preparation chain. A
    /// chained front that selects this same adapter must not join the
    /// round whose owner is waiting for that very front association.
    static OWNED_DIAL_ROUNDS: Arc<Mutex<Vec<usize>>>
}

/// Outer dial deadline — the WG adapter's shape: the driver answers a
/// `DialTcp` well inside this (Established, refusal, or its own
/// in-driver deadlines), so a timeout here means "the actor is gone or
/// stuffed".
const DIAL_TIMEOUT: Duration = Duration::from_secs(30);

/// Spec §4 redial policy: network-class establishment failures (path
/// loss, timeout, 429, 5xx) back off at least one second; dials landing
/// inside the window get the cached error without a new connection
/// attempt.
const RETRY_BACKOFF: Duration = Duration::from_secs(1);

/// §6 shrink memory endpoint identity. A literal association uses only
/// locally attested destination evidence; a name-bound association keys
/// the delegated endpoint name the front actually accepted.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum MtuEndpointKey {
    Addr(SocketAddr),
}

/// §6 shrink memory key: path truth belongs to one endpoint over one
/// transport path. Chained keys carry a process-local instance id of the
/// selected carrier, not merely its display name, so provider replacement
/// with a same-name member cannot inherit the old path's ceiling.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum MtuHintKey {
    Direct {
        endpoint: SocketAddr,
    },
    Chained {
        front_path: Vec<u64>,
        endpoint: MtuEndpointKey,
    },
}

type ProxyInstanceIds = Mutex<Vec<(std::sync::Weak<dyn meow_common::Proxy>, u64)>>;

fn proxy_instance_id(proxy: &Arc<dyn meow_common::Proxy>) -> u64 {
    static IDS: std::sync::OnceLock<ProxyInstanceIds> = std::sync::OnceLock::new();
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let ids = IDS.get_or_init(|| Mutex::new(Vec::new()));
    let weak = Arc::downgrade(proxy);
    let mut ids = ids
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    ids.retain(|(old, _)| old.upgrade().is_some());
    if let Some((_, id)) = ids.iter().find(|(old, _)| old.ptr_eq(&weak)) {
        return *id;
    }
    let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    ids.push((weak, id));
    id
}

/// A live session: the mailbox, the task handle and the exit verdict
/// the driver publishes on its way out. Never awaited — dropping the
/// handle detaches (a `JoinHandle` drop is not an abort), the WG
/// adapter's reaping semantics.
struct SessionHandle {
    tx: mpsc::Sender<MasqueMsg>,
    task: Option<tokio::task::JoinHandle<()>>,
    verdict: ExitVerdict,
    /// The generation this session was spawned under — failure records
    /// and install races check it so an old generation never overwrites
    /// a newer one's state (spec §4 reset semantics).
    gen: u64,
    mtu_key: Option<MtuHintKey>,
}

impl SessionHandle {
    /// Death is either task completion or a published exit verdict —
    /// the driver marks its verdict before tearing down, so a session
    /// still winding down already reports dead. Without the verdict
    /// half, a dial landing in the teardown window would queue into a
    /// mailbox whose receiver is mid-drop and wait out the full outer
    /// dial deadline.
    fn is_dead(&self) -> bool {
        self.task
            .as_ref()
            .is_some_and(tokio::task::JoinHandle::is_finished)
            || self.verdict.class() != ExitClass::Running
    }
}

impl Drop for SessionHandle {
    fn drop(&mut self) {
        // Sender close is the guaranteed terminator — the driver exits
        // on `Disconnected`/`is_closed` even when this `try_send` drops
        // `Shutdown` against a full mailbox. That is the spec §4
        // "shutdown must not depend on command-queue free slots" rule:
        // the close, not the message, carries the cancellation.
        let _ = self.tx.try_send(MasqueMsg::Shutdown);
        drop(self.task.take());
    }
}

/// One establishment attempt's outcome — Ready publish, typed
/// terminal verdict, budget exhaustion (network-class) or a reset
/// moving the generation underneath the attempt.
enum AttemptOutcome {
    Ready,
    Terminal(ExitClass),
    TimedOut,
    Reset,
}

/// The outwardly visible error of one establishment round, separated
/// from the cache policy that carries it. io payloads keep the
/// classification facts dead-marking reads — raw errno where one was
/// live, the explicit local-resource mark, and the io kind otherwise.
#[derive(Clone)]
enum FailureKind {
    /// Pin mismatch or HTTP 401/403/407 — `ProxyAuthFailed`.
    Auth,
    /// Final non-2xx CONNECT status — `HttpConnectFailed`.
    HttpStatus(u16),
    Io {
        errno: Option<i32>,
        kind: std::io::ErrorKind,
        local_limit: bool,
        message: String,
    },
    Unsupported(String),
    Dns(String),
    Proxy(String),
}

impl FailureKind {
    fn rebuild(&self) -> MeowError {
        match self {
            Self::Auth => MeowError::ProxyAuthFailed,
            Self::HttpStatus(status) => MeowError::HttpConnectFailed(*status),
            Self::Io {
                errno,
                kind,
                local_limit,
                message,
            } => {
                if let Some(errno) = errno {
                    return MeowError::Io(std::io::Error::from_raw_os_error(*errno));
                }
                if *local_limit {
                    return MeowError::Io(meow_common::local_resource_limit(
                        "local resource exhausted",
                    ));
                }
                MeowError::Io(std::io::Error::new(*kind, message.clone()))
            }
            Self::Unsupported(message) => MeowError::NotSupported(message.clone()),
            Self::Dns(message) => MeowError::Dns(message.clone()),
            Self::Proxy(message) => MeowError::Proxy(message.clone()),
        }
    }

    fn capture(err: &MeowError) -> Self {
        match err {
            MeowError::ProxyAuthFailed => Self::Auth,
            MeowError::HttpConnectFailed(status) => Self::HttpStatus(*status),
            MeowError::NotSupported(message) => Self::Unsupported(message.clone()),
            MeowError::Dns(message) => Self::Dns(message.clone()),
            MeowError::Io(e) => Self::Io {
                errno: e.raw_os_error(),
                kind: e.kind(),
                local_limit: err.is_local_resource_error(),
                message: e.to_string(),
            },
            other => Self::Proxy(other.to_string()),
        }
    }

    fn capture_io(e: &std::io::Error) -> Self {
        let typed = MeowError::Io(meow_common::rebuild_io_error_preserving_type(e));
        Self::Io {
            errno: e.raw_os_error(),
            kind: e.kind(),
            local_limit: typed.is_local_resource_error(),
            message: e.to_string(),
        }
    }

    fn timed_out(message: String) -> Self {
        Self::Io {
            errno: None,
            kind: std::io::ErrorKind::TimedOut,
            local_limit: false,
            message,
        }
    }

    /// Classification precedence for the final whole-round result: a
    /// concrete HTTP status is the server's own verdict, a live errno is
    /// the local socket truth, and both outrank context-only failures.
    fn rank(&self) -> u8 {
        match self {
            Self::HttpStatus(_) => 4,
            Self::Auth => 3,
            Self::Io { errno: Some(_), .. } => 2,
            Self::Io { kind, .. } if *kind == std::io::ErrorKind::OutOfMemory => 2,
            _ => 1,
        }
    }

    fn prefer(prev: Option<Self>, next: Self) -> Self {
        match prev {
            Some(prev) if prev.rank() > next.rank() => prev,
            _ => next,
        }
    }
}

/// The durable result of the generation's one establishment round.
/// Waiters join this object rather than reinterpreting the backoff cache,
/// so a backoff expiry while they wait cannot split them into a second
/// overlapping handshake.
#[derive(Clone)]
enum RoundOutcome {
    Ready(Arc<SessionHandle>),
    Failed(FailureKind),
    Cancelled,
}

/// One registered establishment round. Preparation runs in the owner's
/// task outside the state lock; completion is published here exactly once.
struct DialRound {
    outcome: watch::Sender<Option<RoundOutcome>>,
    /// Owner cancellation edge delivered directly to the candidate
    /// driver; mailbox close remains the independent fallback.
    cancel: watch::Sender<u64>,
    /// The candidate currently owned by this round. Owner cancellation
    /// transfers its terminal-verdict barrier into adapter state so a
    /// successor round can prove old wire emission stopped before it
    /// sends its own first datagram.
    candidate: Mutex<Option<ExitVerdict>>,
}

impl DialRound {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            outcome: watch::channel(None).0,
            cancel: watch::channel(0).0,
            candidate: Mutex::new(None),
        })
    }

    fn cancel_candidates(&self) {
        self.cancel.send_replace(1);
    }

    fn cancel_rx(&self) -> watch::Receiver<u64> {
        self.cancel.subscribe()
    }

    fn take_candidate(&self) -> Option<ExitVerdict> {
        self.candidate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    fn publish(&self, outcome: RoundOutcome) {
        // `send` drops the value when no waiter has subscribed yet;
        // joined dials subscribe outside the state lock, so a fast
        // owner could otherwise erase the round's only terminal result.
        self.outcome.send_replace(Some(outcome));
    }

    fn key(self: &Arc<Self>) -> usize {
        Arc::as_ptr(self) as usize
    }
}

/// Owner-cancellation guard: if the future that registered the round is
/// dropped while preparing or awaiting a candidate, joined dials receive
/// a non-cacheable cancellation instead of parking forever.
struct RoundOwner<'a> {
    adapter: &'a MasqueAdapter,
    round: Arc<DialRound>,
    gen: u64,
}

impl Drop for RoundOwner<'_> {
    fn drop(&mut self) {
        let key = self.round.key();
        let _ = OWNED_DIAL_ROUNDS.try_with(|owned| {
            owned
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .retain(|owned_key| *owned_key != key);
        });
        self.adapter.cancel_round(self.gen, &self.round);
    }
}

/// The typed failure cache (spec §4): one per generation. `until` is
/// the backoff window for network-class establishment failures;
/// `None` marks a deterministic rejection — pin mismatch, auth-class
/// refusal, capability incompatibility — cached until `reset_sessions`
/// or config replacement.
struct CachedFailure {
    gen: u64,
    until: Option<StdInstant>,
    kind: FailureKind,
}

/// One bounded preparation step's outcome: the future's value, reset
/// advancing the generation, or the session's one absolute deadline
/// expiring while the step was still parked.
enum PrepStep<T> {
    Done(T),
    Reset,
    TimedOut,
}

/// Race one preparation wait against generation cancellation and the
/// session-wide deadline. This is the reset reach spec §4 requires:
/// DNS, association and bind waits end on the same transition instead
/// of depending on their own incidental timeouts.
async fn bounded_preparation<T>(
    gen_rx: &mut watch::Receiver<u64>,
    deadline: tokio::time::Instant,
    fut: impl std::future::Future<Output = T>,
) -> PrepStep<T> {
    tokio::select! {
        biased;
        _ = gen_rx.changed() => PrepStep::Reset,
        out = tokio::time::timeout_at(deadline, fut) => match out {
            Ok(v) => PrepStep::Done(v),
            Err(_) => PrepStep::TimedOut,
        },
    }
}

/// One already-established generation's cancellation edge around a
/// post-Ready wait. This deliberately has no success deadline of its
/// own — DNS, command admission and the actor reply each keep their
/// existing bounds; the generation transition is the additional truth
/// they must observe.
enum GenerationStep<T> {
    Done(T),
    Reset,
}

async fn generation_watched<T>(
    gen_rx: &mut watch::Receiver<u64>,
    gen: u64,
    fut: impl std::future::Future<Output = T>,
) -> GenerationStep<T> {
    if *gen_rx.borrow() != gen {
        return GenerationStep::Reset;
    }
    tokio::select! {
        biased;
        _ = gen_rx.changed() => GenerationStep::Reset,
        out = fut => GenerationStep::Done(out),
    }
}

/// The Cloudflare WARP MASQUE outbound. Constructed per proxy entry by
/// the config parser; boxed as `Arc<dyn ProxyAdapter>` from there.
pub struct MasqueAdapter {
    config: MasqueConfig,
    /// `server:port` display form for `addr()`.
    addr: String,
    /// Endpoint resolver hook — the proxy-server resolution view. Inner
    /// destination names deliberately do not use it.
    resolver: Option<Arc<dyn HostResolver>>,
    /// Live inner destination resolver view, populated through the
    /// config/provider DNS cell so hot swaps are observed per dial.
    destination_dns: Option<meow_dns::DnsOutboundCell>,
    /// Optional `dialer-proxy` dialer the endpoint's QUIC/UDP transport
    /// dials through — the hysteria2 injection shape: a bound UDP
    /// association wrapped in a [`PacketConnSocket`] becomes the
    /// driver's `SocketIo` endpoint.
    dialer: Option<Arc<dyn TcpDialer>>,
    /// Session state mutated as one synchronous transition: the live
    /// session, the per-generation failure cache and the MTU hints all
    /// move under this single lock, and the generation watch is only
    /// advanced while holding it — so a writer validating its
    /// generation inside the lock can never be overtaken by a reset
    /// interleaving between separate field updates.
    state: Mutex<SessionState>,
    /// Serializes cold-start spawns: a burst of concurrent first dials
    /// must open exactly one QUIC connection — the WG adapter's
    /// spawn-lock discipline, same rate-limit reasoning.
    spawn_lock: tokio::sync::Mutex<()>,
    /// Generation notification mirror: advanced once per reset, always
    /// inside the `state` lock. Its value is the cancellation edge
    /// preparation waits and drivers observe; authoritative generation
    /// validation happens inside the state lock where the value cannot
    /// move mid-check.
    session_gen: watch::Sender<u64>,
    health: ProxyHealth,
}

/// The mutex-shared half of the adapter's session machine. Nothing in
/// here has independent mutability: a generation's Ready publication,
/// its final typed failure and its path-memory hints are one state.
#[derive(Default)]
struct SessionState {
    session: Option<Arc<SessionHandle>>,
    failure: Option<CachedFailure>,
    /// The generation's registered in-flight establishment round.
    round: Option<Arc<DialRound>>,
    /// Candidates whose owner vanished before reaping them. They are
    /// few by construction (one per cancelled establishment round) and
    /// are drained before a successor may emit.
    retired_candidates: Vec<ExitVerdict>,
    /// §6 shrink memory: inner-payload ceilings established by
    /// collapsing paths, keyed by endpoint and transport shape. Reset
    /// clears it with the generation rather than letting stale path
    /// state pin every future session forever.
    mtu_hints: HashMap<MtuHintKey, usize>,
}

impl std::fmt::Debug for MasqueAdapter {
    /// Name and endpoint only — the config carries key material whose
    /// redaction must survive any accidental debug chain.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasqueAdapter")
            .field("name", &self.config.name)
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

/// Derive one candidate's absolute deadline from the single clock reading
/// taken at candidate-loop entry. Only the first of two candidates receives
/// half the remaining round; a sole or fallback candidate owns the round end
/// directly, so scheduling delay can consume budget but never extend it.
fn candidate_attempt_deadline(
    round_deadline: StdInstant,
    captured_at: StdInstant,
    split_first_candidate: bool,
) -> StdInstant {
    if split_first_candidate {
        let remaining = round_deadline.saturating_duration_since(captured_at);
        captured_at + remaining / 2
    } else {
        round_deadline
    }
}

/// Convert a Ready candidate's publication-liveness failure back into the
/// candidate state machine. A missing typed snapshot means the write end
/// died without a more specific protocol verdict, which is network-class
/// endpoint failure rather than a generic owner error.
fn install_liveness_outcome(verdict: &ExitVerdict) -> AttemptOutcome {
    let class = verdict
        .terminal_evidence()
        .map(|evidence| evidence.class)
        .filter(|class| *class != ExitClass::Running)
        .unwrap_or(ExitClass::Network);
    AttemptOutcome::Terminal(class)
}

#[cfg(test)]
thread_local! {
    static ATTEMPT_SNAPSHOT_TEST_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
type SessionInstallTestHook = Box<dyn FnOnce(&ExitVerdict) + Send>;

// Hooks are keyed per session name and coexist: the harness runs tests
// in parallel, and a single-slot static would silently drop one test's
// interposition whenever another installs its own.
#[cfg(test)]
static SESSION_INSTALL_TEST_HOOK: Mutex<Vec<(String, SessionInstallTestHook)>> =
    Mutex::new(Vec::new());

#[cfg(test)]
pub(crate) fn set_session_install_test_hook(session_name: &str, hook: SessionInstallTestHook) {
    SESSION_INSTALL_TEST_HOOK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push((session_name.to_owned(), hook));
}

#[cfg(test)]
fn run_session_install_test_hook(session_name: &str, verdict: &ExitVerdict) {
    let hook = {
        let mut guard = SESSION_INSTALL_TEST_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .iter()
            .position(|(wanted, _)| wanted == session_name)
            .map(|index| guard.remove(index).1)
    };
    if let Some(hook) = hook {
        hook(verdict);
    }
}

/// Authoritative verdict of a round-failure publication, decided inside
/// the state lock: either this owner's round was still the live one and
/// now carries the typed outcome, or a reset (or cancellation) had
/// already retired it — in which case the owner must observe the same
/// cancellation its waiters received, never the stale typed error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RoundPublication {
    Published,
    Superseded,
}

#[cfg(test)]
type RoundPublishTestHook = Box<dyn FnOnce() + Send>;

#[cfg(test)]
static ROUND_PUBLISH_TEST_HOOK: Mutex<Vec<(String, RoundPublishTestHook)>> = Mutex::new(Vec::new());

/// Interpose exactly at the round-failure publication point — before the
/// state lock is taken — so a test can land a reset inside the window the
/// owner cannot distinguish from a concurrent one.
#[cfg(test)]
pub(crate) fn set_round_publish_test_hook(session_name: &str, hook: RoundPublishTestHook) {
    ROUND_PUBLISH_TEST_HOOK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push((session_name.to_owned(), hook));
}

#[cfg(test)]
fn run_round_publish_test_hook(session_name: &str) {
    let hook = {
        let mut guard = ROUND_PUBLISH_TEST_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .iter()
            .position(|(wanted, _)| wanted == session_name)
            .map(|index| guard.remove(index).1)
    };
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(test)]
type AwaitRoundTestHook = Box<dyn FnOnce() + Send>;

#[cfg(test)]
type CandidateRetireTestHook = Box<dyn FnOnce() + Send>;

#[cfg(test)]
static AWAIT_ROUND_TEST_HOOK: Mutex<Vec<(String, AwaitRoundTestHook)>> = Mutex::new(Vec::new());

#[cfg(test)]
static CANDIDATE_RETIRE_TEST_HOOK: Mutex<Vec<(String, CandidateRetireTestHook)>> =
    Mutex::new(Vec::new());

#[cfg(test)]
fn set_await_round_test_hook(session_name: &str, hook: AwaitRoundTestHook) {
    AWAIT_ROUND_TEST_HOOK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push((session_name.to_owned(), hook));
}

#[cfg(test)]
fn run_await_round_test_hook(session_name: &str) {
    let hook = {
        let mut guard = AWAIT_ROUND_TEST_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .iter()
            .position(|(wanted, _)| wanted == session_name)
            .map(|index| guard.remove(index).1)
    };
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(test)]
fn set_candidate_retire_test_hook(session_name: &str, hook: CandidateRetireTestHook) {
    CANDIDATE_RETIRE_TEST_HOOK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push((session_name.to_owned(), hook));
}

#[cfg(test)]
fn run_candidate_retire_test_hook(session_name: &str) {
    let hook = {
        let mut guard = CANDIDATE_RETIRE_TEST_HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .iter()
            .position(|(wanted, _)| wanted == session_name)
            .map(|index| guard.remove(index).1)
    };
    if let Some(hook) = hook {
        hook();
    }
}

/// Deterministic scheduling edge for the owner-adjudication regression:
/// tests can interpose exactly after the owner has consumed its pre-sleep
/// establishment view but before it decides whether the deadline expired.
#[cfg(test)]
fn run_attempt_snapshot_test_hook() {
    let hook = ATTEMPT_SNAPSHOT_TEST_HOOK.with(|cell| cell.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

impl MasqueAdapter {
    pub fn new(config: MasqueConfig) -> Self {
        let addr = match config.server.parse::<IpAddr>() {
            Ok(IpAddr::V6(ip)) => format!("[{ip}]:{}", config.port),
            _ => format!("{}:{}", config.server, config.port),
        };
        Self {
            config,
            addr,
            resolver: None,
            destination_dns: None,
            dialer: None,
            state: Mutex::new(SessionState::default()),
            spawn_lock: tokio::sync::Mutex::new(()),
            session_gen: watch::channel(0).0,
            health: ProxyHealth::new(),
        }
    }

    /// Inject the resolver hook the wiring layer prefers over the
    /// global one — the WG adapter's builder shape.
    pub fn with_resolver(mut self, resolver: Arc<dyn HostResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// Bind the live inner-DNS indirection. The cell is read at dial
    /// time, so adapters parsed before the DNS build still observe the
    /// populated and later hot-swapped resolver generation.
    pub fn with_destination_dns_cell(mut self, cell: meow_dns::DnsOutboundCell) -> Self {
        self.destination_dns = Some(cell);
        self
    }

    #[doc(hidden)]
    pub fn shares_destination_dns_cell(&self, cell: &meow_dns::DnsOutboundCell) -> bool {
        self.destination_dns
            .as_ref()
            .is_some_and(|held| Arc::ptr_eq(held, cell))
    }

    /// Inject the `dialer-proxy` dialer the endpoint transport dials
    /// through.
    pub fn with_dialer(mut self, dialer: Arc<dyn TcpDialer>) -> Self {
        self.dialer = Some(dialer);
        self
    }

    #[cfg(all(test, any(unix, windows)))]
    pub(crate) fn live_session_task_finished(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .session
            .as_ref()
            .and_then(|handle| handle.task.as_ref())
            .is_some_and(tokio::task::JoinHandle::is_finished)
    }

    /// `resolve_host_all` with the WG adapter's re-entrancy scoping.
    async fn resolve_all(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        if let Some(resolver) = &self.resolver {
            return meow_common::resolve_host_all_via(resolver.as_ref(), host, port).await;
        }
        meow_common::resolve_host_all(host, port).await
    }

    async fn resolve_checked(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        self.resolve_all(host, port).await.map_err(|e| {
            if meow_common::MeowError::io_errno_backed(&e) {
                MeowError::Io(e)
            } else {
                MeowError::Dns(format!("{host}:{port}: {e}"))
            }
        })
    }

    fn destination_resolver(&self) -> Option<Arc<meow_dns::Resolver>> {
        let slot = self.destination_dns.as_ref()?.read().clone()?;
        let resolver = Arc::clone(&slot.read().resolver);
        Some(resolver)
    }

    /// Resolve an inner destination through the tunnel resolver view.
    /// Without that view (standalone/tests) use the system resolver —
    /// never the endpoint hook, whose proxy-server policy and bootstrap
    /// exemptions belong to a different namespace.
    async fn resolve_inner_checked(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        if let Some(resolver) = self.destination_resolver() {
            return match resolver.resolve_ips(host).await {
                Ok(Some(ips)) if !ips.is_empty() => Ok(ips
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect()),
                Ok(_) => Err(MeowError::Dns(format!(
                    "masque {}: {host} resolved to no addresses",
                    self.config.name
                ))),
                Err(e) => Err(MeowError::Io(e)),
            };
        }
        // No destination-resolver slot: fall back to the platform
        // system path (OpenHarmony's protected bootstrap included),
        // never the endpoint hook — its proxy-server policy belongs to
        // a different DNS namespace.
        meow_common::resolve_host_all_system(host, port)
            .await
            .map_err(|e| {
                if meow_common::MeowError::io_errno_backed(&e) {
                    MeowError::Io(e)
                } else {
                    MeowError::Dns(format!("{host}:{port}: {e}"))
                }
            })
    }

    /// Resolve the dial destination to a literal `SocketAddr` — the WG
    /// adapter's contract: `dst_ip` wins, bare-IP hosts parse directly,
    /// domains need the resolver. MASQUE carries any family the tunnel
    /// has an address for; there is no `remote-dns-resolve` (spec §2:
    /// `true` is a parse-time unimplemented error), so domain targets
    /// resolve locally through the live destination resolver view.
    async fn resolve_destination(
        &self,
        metadata: &Metadata,
        has_v4: bool,
        has_v6: bool,
    ) -> Result<SocketAddr> {
        if let Some(addr) = Self::literal_destination(metadata) {
            return Ok(addr);
        }
        let host = metadata.host.as_str();
        if host.is_empty() {
            return Err(MeowError::Dns(format!(
                "masque {}: empty dial destination",
                self.config.name
            )));
        }
        let unfiltered = meow_common::DialerOpts {
            ip_version: meow_common::IpVersion::Dual,
            ..meow_common::dialer_opts()
        };
        let resolved = meow_common::dialer_opts_scope(
            unfiltered,
            self.resolve_inner_checked(host, metadata.dst_port),
        )
        .await?;
        // Spec §7: answers are selected against the node's effective
        // inner families, not taken head-first — a v4-only node facing
        // `AAAA, A` answers must reach the `A`, not reject a reachable
        // target because the first answer was the wrong family. Within
        // the usable families the resolver's own order is preserved.
        resolved
            .into_iter()
            .find(|addr| if addr.ip().is_ipv4() { has_v4 } else { has_v6 })
            .ok_or_else(|| {
                // Resolution succeeded — this is not a DNS failure but a
                // capability mismatch, the same class the literal path
                // returns. Group health must not dead-mark a member that
                // can still carry the family's reachable traffic.
                MeowError::NotSupported(format!(
                    "masque {}: {host} resolved to no address in the effective tunnel families",
                    self.config.name
                ))
            })
    }

    fn literal_destination(metadata: &Metadata) -> Option<SocketAddr> {
        if let Some(ip) = metadata.dst_ip {
            return Some(SocketAddr::new(ip, metadata.dst_port));
        }
        meow_common::metadata_ip_literal(metadata.host.as_str())
            .map(|ip| SocketAddr::new(ip, metadata.dst_port))
    }

    /// cf-connect-ip is a full tunnel — the ROUTE_ADVERTISEMENT covers
    /// everything — so per-target policy is the family check alone
    /// (spec §2: a target of a disabled family is a capability error).
    fn check_tunnel_target_families(
        &self,
        addr: SocketAddr,
        has_v4: bool,
        has_v6: bool,
    ) -> Result<()> {
        let ip = addr.ip();
        let has_family = if ip.is_ipv4() { has_v4 } else { has_v6 };
        if !has_family {
            return Err(MeowError::NotSupported(format!(
                "masque {}: no {} tunnel address configured",
                self.config.name,
                if ip.is_ipv4() { "IPv4" } else { "IPv6" }
            )));
        }
        Ok(())
    }

    fn check_configured_tunnel_target(&self, addr: SocketAddr) -> Result<()> {
        self.check_tunnel_target_families(
            addr,
            self.config.src_v4.is_some(),
            self.config.src_v6.is_some(),
        )
    }

    fn check_effective_tunnel_target(&self, addr: SocketAddr, verdict: &ExitVerdict) -> Result<()> {
        self.check_tunnel_target_families(addr, verdict.ready_v4(), verdict.ready_v6())
    }

    /// Bind + connect the raw endpoint socket through the outbound
    /// chokepoint — `bind_udp_for_peer`, never a raw `UdpSocket::bind`,
    /// so TUN global-route interface binding and Android `protect()`
    /// apply before the first QUIC Initial leaves (issue #695
    /// precedent, same as the WG adapter).
    async fn bind_endpoint(&self, addr: SocketAddr) -> std::io::Result<MasqueSocket> {
        let peer = meow_common::canonical_socket_addr(addr);
        let socket = meow_common::bind_udp_for_peer(peer.ip()).await?;
        meow_wgstack::enlarge_recv_buffer(&socket);
        meow_wgstack::enlarge_send_buffer(&socket);
        let std_sock = socket.into_std()?;
        std_sock.connect(peer)?;
        std_sock.set_nonblocking(true)?;
        Ok(MasqueSocket::Raw(tokio::net::UdpSocket::from_std(
            std_sock,
        )?))
    }

    /// The `dialer-proxy` arm: one UDP association through the front
    /// hop, wrapped as the driver's `SocketIo` endpoint — the
    /// hysteria2/WireGuard injection shape, including the documented
    /// `Unsupported` fallback for fronts that cannot carry a domain
    /// target.
    async fn bind_via_dialer(
        &self,
        dialer: &Arc<dyn TcpDialer>,
    ) -> Result<(
        MasqueSocket,
        SocketAddr,
        Vec<Arc<dyn meow_common::Proxy>>,
        Option<MtuEndpointKey>,
    )> {
        let (result, lease) =
            crate::group::with_udp_front_lease(async { self.bind_via_dialer_inner(dialer).await })
                .await;
        result.map(|(socket, peer, endpoint)| (socket, peer, lease.path(), endpoint))
    }

    async fn bind_via_dialer_inner(
        &self,
        dialer: &Arc<dyn TcpDialer>,
    ) -> Result<(MasqueSocket, SocketAddr, Option<MtuEndpointKey>)> {
        // `UdpTarget::named` collapses an IP-literal server to `Addr`
        // and delegates a domain to the front's own resolver view —
        // the original-spec chaining contract: a front that can carry
        // the name resolves private/zero-view names the local bootstrap
        // cannot, and the bound association needs no second local
        // lookup. MASQUE-specific difference from the WG shape: quiche
        // pins one fixed path tuple for the session, so a name-bound
        // association uses the target's placeholder as the path
        // identity — inert, because a name-bound conn ignores the
        // stamped write address — while the source filter keeps the
        // `Name` port-only semantics. A front that cannot carry a
        // domain refuses `Unsupported` and the caller-side fallback
        // resolves locally and redials each literal candidate through
        // the same front. An explicit endpoint-family constraint
        // (`ip-version` not dual) takes the literal path directly: the
        // front's own resolution view cannot be trusted to honor it.
        let target = UdpTarget::named(&self.config.server, self.config.port);
        let family_constrained =
            meow_common::dialer_opts().ip_version != meow_common::IpVersion::Dual;
        let name_first = matches!(target, UdpTarget::Name { .. }) && !family_constrained;

        let mut last_err: Option<std::io::Error> = None;
        if name_first {
            match dialer.dial_udp_conn(target.clone(), false).await {
                Ok(conn) => {
                    let peer = target.write_dst();
                    let socket = PacketConnSocket::new_source_filtered(
                        Arc::clone(&conn),
                        peer,
                        target.clone(),
                    );
                    // A hostname alone is not path truth: the front may
                    // resolve it differently on the next association.
                    // Only the association's attested literal destination
                    // may enter cross-association MTU memory; an opaque
                    // name-bound conn keeps any collapse local to itself.
                    let endpoint = conn
                        .local_udp_destination(peer)
                        .filter(|actual| !actual.ip().is_unspecified())
                        .map(meow_common::canonical_socket_addr)
                        .map(MtuEndpointKey::Addr);
                    return Ok((
                        MasqueSocket::Io {
                            io: Box::new(socket),
                        },
                        peer,
                        endpoint,
                    ));
                }
                Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {}
                Err(e) => return Err(MeowError::Io(e)),
            }
        }

        // The literal path: literal servers directly, domains after a
        // refused `Name` or when the family constraint requires a
        // verifiable literal. Resolution stays in this dial's task
        // scope — never inside the session lock.
        let literals: Vec<SocketAddr> =
            if let Some(ip) = meow_common::metadata_ip_literal(&self.config.server) {
                vec![SocketAddr::new(ip, self.config.port)]
            } else {
                self.resolve_checked(&self.config.server, self.config.port)
                    .await?
            };
        for addr in literals {
            match dialer.dial_udp_conn(UdpTarget::Addr(addr), false).await {
                Ok(conn) => {
                    let endpoint = conn
                        .local_udp_destination(addr)
                        .filter(|actual| !actual.ip().is_unspecified())
                        .map(meow_common::canonical_socket_addr)
                        .map(MtuEndpointKey::Addr);
                    let socket =
                        PacketConnSocket::new_source_filtered(conn, addr, UdpTarget::Addr(addr));
                    return Ok((
                        MasqueSocket::Io {
                            io: Box::new(socket),
                        },
                        addr,
                        endpoint,
                    ));
                }
                Err(e) => last_err = MeowError::prefer_errno_io(last_err, e),
            }
        }
        Err(match last_err {
            Some(e) => MeowError::Io(e),
            None => MeowError::Proxy(format!(
                "masque {}: no usable endpoint address",
                self.config.name
            )),
        })
    }

    /// The typed establishment failure a terminal driver verdict
    /// carries, with cache treatment and endpoint-fallback eligibility
    /// kept separate. A definitive HTTP 429/non-deterministic 5xx is
    /// network-class for backoff, but it is still a server response —
    /// spec §4 does not permit blaming the endpoint address and trying
    /// the next one.
    fn typed_verdict_failure(
        &self,
        class: ExitClass,
        verdict: &ExitVerdict,
    ) -> Option<(FailureKind, bool, bool)> {
        let evidence = verdict.terminal_evidence();
        let class = evidence.map_or(class, |evidence| evidence.class);
        let status = evidence
            .and_then(|evidence| evidence.http_status)
            .or_else(|| verdict.http_status());
        match class {
            ExitClass::Network => Some((
                status.map_or_else(
                    || {
                        // The causal record belongs to the same terminal
                        // commit the owner adjudicated; legacy history slots
                        // are only fallback detail because the driver may
                        // publish them after the owner has already woken.
                        // Either way errno/kind survive the typed rebuild —
                        // ENOBUFS-style local pressure must stay visible to
                        // group health instead of flattening into the
                        // timeout/backoff a blackholed path earns.
                        match verdict
                            .causal_io_error_for_terminal()
                            .or_else(|| verdict.io_error_detail())
                        {
                            Some(e) => FailureKind::capture_io(&e),
                            None => FailureKind::timed_out(format!(
                                "masque {}: session establishment timed out or the path failed",
                                self.config.name
                            )),
                        }
                    },
                    FailureKind::HttpStatus,
                ),
                true,
                status.is_none(),
            )),
            ExitClass::PinMismatch | ExitClass::Auth => Some((FailureKind::Auth, false, false)),
            ExitClass::Incompatible => Some((
                status.map_or_else(
                    || {
                        FailureKind::Proxy(format!(
                            "masque {}: server rejected the session deterministically",
                            self.config.name
                        ))
                    },
                    FailureKind::HttpStatus,
                ),
                false,
                false,
            )),
            ExitClass::Running | ExitClass::Shutdown => None,
        }
    }

    /// Write this generation's single whole-round failure record. The
    /// cache gate itself is the single-flight sharing mechanism: every
    /// waiter that queued behind the round re-reads this same typed
    /// result instead of observing a per-candidate partial failure.
    /// Generation and round identity are validated inside the same lock
    /// as the write, so a reset that already retired this round yields
    /// `Superseded` and the owner must surface the cancellation its
    /// waiters received rather than the stale typed error.
    fn cache_round_failure(
        &self,
        gen: u64,
        round: &Arc<DialRound>,
        kind: FailureKind,
        network_class: bool,
    ) -> RoundPublication {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // The watch can only advance inside this same lock, so the
        // validation and the write are one indivisible generation
        // transition — a reset can never slip in between.
        if *self.session_gen.borrow() != gen
            || !guard
                .round
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, round))
        {
            return RoundPublication::Superseded;
        }
        guard.failure = Some(CachedFailure {
            gen,
            until: network_class.then(|| StdInstant::now() + RETRY_BACKOFF),
            kind: kind.clone(),
        });
        if let Some(round) = guard.round.take() {
            round.publish(RoundOutcome::Failed(kind));
        }
        RoundPublication::Published
    }

    /// Resolve the round without creating a failure-cache entry. This is
    /// the proven-then-lost session case: current waiters still share one
    /// typed error, while the next dial may start a fresh round as soon as
    /// the retired writer has gone quiet.
    fn publish_uncached_round_failure(
        &self,
        gen: u64,
        round: &Arc<DialRound>,
        kind: FailureKind,
    ) -> RoundPublication {
        #[cfg(test)]
        run_round_publish_test_hook(&self.config.name);
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *self.session_gen.borrow() != gen
            || !guard
                .round
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, round))
        {
            return RoundPublication::Superseded;
        }
        if let Some(round) = guard.round.take() {
            round.publish(RoundOutcome::Failed(kind));
        }
        RoundPublication::Published
    }

    /// The cancellation every waiter of a retired round observes; a
    /// superseded owner must surface the identical result.
    fn cancelled_round_error(&self) -> MeowError {
        MeowError::Proxy(format!(
            "masque {}: session establishment was cancelled",
            self.config.name
        ))
    }

    /// Move one still-unstopped verdict into the shared write-silence
    /// barrier set. Terminal publication is only the outcome edge; the
    /// successor must not emit while the old socket or an injected write
    /// pump can still carry bytes.
    fn retire_unstopped_locked(guard: &mut SessionState, verdict: &ExitVerdict) {
        if !verdict.is_stopped()
            && !guard
                .retired_candidates
                .iter()
                .any(|retired| retired.id() == verdict.id())
        {
            guard.retired_candidates.push(verdict.clone());
        }
    }

    /// Candidate registration is the first point at which wire-send rights
    /// may exist. It therefore happens inside the adapter state lock, after
    /// driver construction but before the task is spawned: reset cannot
    /// remove an empty slot and miss a writer that is already able to emit.
    fn register_candidate(&self, gen: u64, round: &Arc<DialRound>, verdict: &ExitVerdict) -> bool {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *self.session_gen.borrow() != gen {
            return false;
        }
        if !guard
            .round
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, round))
        {
            return false;
        }
        if guard
            .retired_candidates
            .iter()
            .any(|retired| retired.id() == verdict.id())
        {
            return false;
        }
        let mut slot = round
            .candidate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.is_some() {
            return false;
        }
        *slot = Some(verdict.clone());
        true
    }

    /// Cancel a round and retire its live candidate in the same state-lock
    /// transition. Owner cancellation and reset share this exact shape so a
    /// late owner drop cannot bypass or duplicate the reset bookkeeping.
    fn cancel_round_locked(guard: &mut SessionState, round: &Arc<DialRound>) {
        round.cancel_candidates();
        if let Some(candidate) = round
            .candidate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            Self::retire_unstopped_locked(guard, &candidate);
        }
        round.publish(RoundOutcome::Cancelled);
    }

    /// Owner cancellation is deliberately not a cacheable network
    /// failure: only the caller whose task vanished is responsible for
    /// the missing preparation, and a later dial may start a fresh round.
    fn cancel_round(&self, gen: u64, round: &Arc<DialRound>) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *self.session_gen.borrow() != gen {
            return;
        }
        if guard
            .round
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, round))
        {
            let round = guard.round.take().expect("identity checked");
            Self::cancel_round_locked(&mut guard, &round);
        }
    }

    /// Record a dead published session's verdict into the per-generation
    /// failure cache — nothing at all for a proven-then-lost session,
    /// the backoff window for establishment-time network failure,
    /// terminal for deterministic rejections. A stale generation records
    /// nothing: its verdict must never overwrite the successor's state.
    #[cfg(test)]
    fn note_dead_session(&self, handle: &SessionHandle) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.note_dead_session_locked(&mut guard, handle);
    }

    /// §6 shrink memory is path truth, but only for this generation:
    /// harvesting a pre-reset corpse after reset would undo the
    /// operator's cache invalidation. The most conservative hint for
    /// the same key wins. Callers run this in the same state-lock
    /// acquisition that removes the corpse so a concurrent redial can
    /// never slip a fresh round in before the hint/failure harvest.
    fn note_dead_session_locked(&self, guard: &mut SessionState, handle: &SessionHandle) {
        let gen = *self.session_gen.borrow();
        if handle.gen != gen {
            return;
        }
        if let (Some(hint), Some(key)) = (handle.verdict.shrink_hint(), handle.mtu_key.clone()) {
            guard
                .mtu_hints
                .entry(key)
                .and_modify(|cur| *cur = (*cur).min(hint))
                .or_insert(hint);
        }
        if handle.verdict.was_ready() {
            return;
        }
        if let Some((kind, network_class, _fallback)) =
            self.typed_verdict_failure(handle.verdict.class(), &handle.verdict)
        {
            guard.failure = Some(CachedFailure {
                gen,
                until: network_class.then(|| StdInstant::now() + RETRY_BACKOFF),
                kind,
            });
        }
    }

    /// The cached failure for this generation, if it still applies.
    fn cached_failure(&self) -> Option<MeowError> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let gen = *self.session_gen.borrow();
        let cached = guard.failure.as_ref()?;
        if cached.gen != gen {
            return None;
        }
        match cached.until {
            Some(until) if StdInstant::now() < until => Some(cached.kind.rebuild()),
            Some(_) => None,
            None => Some(cached.kind.rebuild()),
        }
    }

    fn install_session(
        &self,
        gen: u64,
        tx: mpsc::Sender<MasqueMsg>,
        task: tokio::task::JoinHandle<()>,
        verdict: ExitVerdict,
        mtu_key: Option<MtuHintKey>,
    ) -> Result<Arc<SessionHandle>> {
        #[cfg(test)]
        run_session_install_test_hook(&self.config.name, &verdict);
        if !verdict.is_ready() || verdict.class() != ExitClass::Running || task.is_finished() {
            return Err(MeowError::Proxy(format!(
                "masque {}: session candidate exited before publication",
                self.config.name
            )));
        }
        let handle = Arc::new(SessionHandle {
            tx,
            task: Some(task),
            verdict,
            gen,
            mtu_key,
        });
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *self.session_gen.borrow() != gen {
            return Err(MeowError::Proxy(format!(
                "masque {}: sessions reset during startup",
                self.config.name
            )));
        }
        if !handle.verdict.is_ready()
            || handle.verdict.class() != ExitClass::Running
            || handle
                .task
                .as_ref()
                .is_some_and(tokio::task::JoinHandle::is_finished)
        {
            return Err(MeowError::Proxy(format!(
                "masque {}: session candidate exited before publication",
                self.config.name
            )));
        }
        if let Some(existing) = guard.session.as_ref() {
            return Ok(Arc::clone(existing));
        }
        guard.session = Some(Arc::clone(&handle));
        if let Some(round) = guard.round.take() {
            round.publish(RoundOutcome::Ready(Arc::clone(&handle)));
        }
        Ok(handle)
    }

    /// Harvest a failed candidate's path memory before its verdict is
    /// dropped: EMSGSIZE shrink truth belongs to the generation's hint
    /// table no matter which establishment stage observed it — a
    /// pre-Ready rejection must constrain the next dial exactly like a
    /// post-Ready collapse, or every redial re-probes the same ceiling.
    fn harvest_candidate_hint(&self, gen: u64, mtu_key: Option<MtuHintKey>, verdict: &ExitVerdict) {
        let (Some(hint), Some(mtu_key)) = (verdict.shrink_hint(), mtu_key) else {
            return;
        };
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *self.session_gen.borrow() != gen {
            return;
        }
        guard
            .mtu_hints
            .entry(mtu_key)
            .and_modify(|cur| *cur = (*cur).min(hint))
            .or_insert(hint);
    }

    /// Wait for the registered round this dial joined. The published
    /// outcome is authoritative even if the one-second backoff expires
    /// while the waiter is parked: expiring backoff only gates *new*
    /// rounds, never reinterprets an in-flight one. Reset and owner loss
    /// both publish their cancellation into this same durable slot, so a
    /// joined dial never substitutes the generation edge for the round's
    /// already committed result.
    async fn await_round_result(&self, round: Arc<DialRound>) -> Result<Arc<SessionHandle>> {
        let mut outcome_rx = round.outcome.subscribe();
        loop {
            if let Some(outcome) = outcome_rx.borrow().clone() {
                return match outcome {
                    RoundOutcome::Ready(handle) => Ok(handle),
                    RoundOutcome::Failed(kind) => Err(kind.rebuild()),
                    RoundOutcome::Cancelled => Err(self.cancelled_round_error()),
                };
            }
            #[cfg(test)]
            run_await_round_test_hook(&self.config.name);
            if outcome_rx.changed().await.is_err() {
                return Err(MeowError::Proxy(format!(
                    "masque {}: session establishment round vanished",
                    self.config.name
                )));
            }
        }
    }

    /// Timeout adjudication must not erase causal errno evidence already
    /// observed inside the candidate budget merely because the driver's
    /// terminal mark landed later. Terminal errors keep their errno; among
    /// recoverable noise, only local pressure replaces timeout because it
    /// also exempts the endpoint from group-health blame.
    fn timeout_attempt_failure(
        &self,
        verdict: &ExitVerdict,
        attempt_deadline: StdInstant,
    ) -> FailureKind {
        if let Some((error, terminal)) =
            verdict.io_error_detail_before_with_terminal(attempt_deadline)
        {
            let typed = MeowError::Io(meow_common::rebuild_io_error_preserving_type(&error));
            if terminal || typed.is_local_resource_error() {
                return FailureKind::capture_io(&error);
            }
        }
        FailureKind::timed_out(format!(
            "masque {}: session establishment deadline expired while waiting for the session to establish",
            self.config.name
        ))
    }

    /// Wait one establishment attempt to its outcome: Ready, a typed
    /// terminal verdict, the attempt budget expiring, or reset moving
    /// the generation underneath it — the reset arm is what releases
    /// old waiters without depending on command-queue slots (spec §4).
    async fn await_attempt(
        &self,
        verdict: &ExitVerdict,
        gen_rx: &mut watch::Receiver<u64>,
        gen: u64,
        attempt_deadline: StdInstant,
    ) -> AttemptOutcome {
        let deadline = tokio::time::Instant::from_std(attempt_deadline);
        loop {
            // Ready, typed terminal evidence and expiry are adjudicated in
            // the verdict's own commit critical section. If the deadline is
            // already past, that same acquisition seals timeout before this
            // waiter can return it; there is no second post-retirement or
            // timer-side expiry entrance.
            match verdict.adjudicate_deadline(attempt_deadline) {
                DeadlineAdjudication::Ready => return AttemptOutcome::Ready,
                DeadlineAdjudication::Terminal(class) => {
                    return AttemptOutcome::Terminal(class);
                }
                DeadlineAdjudication::Expired => return AttemptOutcome::TimedOut,
                DeadlineAdjudication::Pending => {}
            }
            #[cfg(test)]
            run_attempt_snapshot_test_hook();
            if *gen_rx.borrow() != gen {
                return AttemptOutcome::Reset;
            }
            tokio::select! {
                biased;
                _ = gen_rx.changed() => return AttemptOutcome::Reset,
                _ = verdict.state_changed() => {}
                _ = tokio::time::sleep_until(deadline) => {}
            }
        }
    }

    /// The live session, lazily established. Spec §4 shape: the cache
    /// gate first, then — all outside the spawn lock, so a chained
    /// resolver or front association can never self-join — endpoint
    /// resolution and candidate binding. Inside the single-flight
    /// section only driver spawns and verdict waits run: exactly one
    /// establishment per adapter, losers take the winner's published
    /// session. Nothing is published before Ready; the deadline is one
    /// absolute budget from Preparing across DNS, association and
    /// establishment; the first of at most two endpoint addresses gets
    /// half the remaining budget, and only network-class failure may
    /// move on to the second.
    async fn ensure_session(&self) -> Result<Arc<SessionHandle>> {
        if OWNED_DIAL_ROUNDS.try_with(|_| ()).is_ok() {
            return self.ensure_session_inherited().await;
        }
        let owned = Arc::new(Mutex::new(Vec::new()));
        OWNED_DIAL_ROUNDS
            .scope(owned, self.ensure_session_inherited())
            .await
    }

    async fn ensure_session_inherited(&self) -> Result<Arc<SessionHandle>> {
        let mut gen_rx = self.session_gen.subscribe();
        let entry_gen = *gen_rx.borrow();
        let reset_error = || {
            MeowError::Proxy(format!(
                "masque {}: sessions reset during startup",
                self.config.name
            ))
        };

        // Register the generation's round before any DNS/front I/O. A
        // slow owner can no longer lose to a fast preparation failure:
        // every same-generation dial either joins this object or starts
        // it, and only its durable typed outcome is shared.
        enum RoundClaim {
            Owner(Arc<DialRound>),
            Joined(Arc<DialRound>),
        }
        let claim = loop {
            enum Step {
                Claim(RoundClaim),
                Harvested,
            }
            let step = {
                let mut guard = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if *gen_rx.borrow() != entry_gen {
                    return Err(reset_error());
                }
                if let Some(h) = guard.session.as_ref() {
                    if !h.is_dead() {
                        return Ok(Arc::clone(h));
                    }
                    if let Some(dead) = guard.session.take() {
                        Self::retire_unstopped_locked(&mut guard, &dead.verdict);
                        self.note_dead_session_locked(&mut guard, &dead);
                    }
                    Step::Harvested
                } else {
                    if let Some(cached) = guard.failure.as_ref() {
                        let applies = cached.gen == entry_gen
                            && cached.until.is_none_or(|until| StdInstant::now() < until);
                        if applies {
                            return Err(cached.kind.rebuild());
                        }
                    }
                    if let Some(round) = guard.round.as_ref() {
                        Step::Claim(RoundClaim::Joined(Arc::clone(round)))
                    } else {
                        let round = DialRound::new();
                        guard.round = Some(Arc::clone(&round));
                        Step::Claim(RoundClaim::Owner(round))
                    }
                }
            };
            match step {
                Step::Harvested => continue,
                Step::Claim(claim) => break claim,
            }
        };
        let round = match claim {
            RoundClaim::Owner(round) => round,
            RoundClaim::Joined(round) => {
                let key = round.key();
                let circular = OWNED_DIAL_ROUNDS
                    .try_with(|owned| {
                        owned
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .contains(&key)
                    })
                    .unwrap_or(false);
                if circular {
                    return Err(MeowError::Proxy(format!(
                        "masque {}: chained front selection loops back into its own establishment round",
                        self.config.name
                    )));
                }
                return self.await_round_result(round).await;
            }
        };
        let _owner_guard = RoundOwner {
            adapter: self,
            round: Arc::clone(&round),
            gen: entry_gen,
        };
        let _ = OWNED_DIAL_ROUNDS.try_with(|owned| {
            owned
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(round.key());
        });

        let timeout_kind = |stage: &str| {
            FailureKind::timed_out(format!(
                "masque {}: session establishment deadline expired while {stage}",
                self.config.name
            ))
        };

        // ── Preparation in the round owner's task, outside all state locks ──
        // One absolute deadline begins at Preparing and covers
        // resolution, association, binding and establishment alike;
        // every wait also observes the generation watch, so reset
        // terminates this dial even while it is parked.
        let preparing = StdInstant::now();
        let deadline = preparing + self.config.handshake_timeout;
        let tokio_deadline = tokio::time::Instant::from_std(deadline);

        enum Prepared {
            Direct(Vec<(MasqueSocket, SocketAddr)>),
            Chained(
                MasqueSocket,
                SocketAddr,
                Vec<Arc<dyn meow_common::Proxy>>,
                Option<MtuEndpointKey>,
            ),
        }
        // Preparation failures are not cached here: writing the round
        // record before lock admission would let a failing dial
        // contradict a concurrent round's success — or overwrite its
        // permanent rejection with a short-backoff result. The outcome
        // travels into the same single-flight adjudication every
        // handshake result uses; only reset terminates the dial
        // immediately, since reset invalidates the round itself.
        enum Prep {
            Prepared(Prepared),
            Failed(FailureKind),
        }
        let prep: Prep = 'prep: {
            if let Some(dialer) = &self.dialer {
                break 'prep match bounded_preparation(
                    &mut gen_rx,
                    tokio_deadline,
                    self.bind_via_dialer(dialer),
                )
                .await
                {
                    PrepStep::Done(Ok((socket, peer, front, endpoint))) => {
                        Prep::Prepared(Prepared::Chained(socket, peer, front, endpoint))
                    }
                    PrepStep::Done(Err(e)) => Prep::Failed(FailureKind::capture(&e)),
                    PrepStep::Reset => return Err(reset_error()),
                    PrepStep::TimedOut => {
                        Prep::Failed(timeout_kind("waiting for the front association"))
                    }
                };
            }
            let endpoints = match bounded_preparation(
                &mut gen_rx,
                tokio_deadline,
                self.resolve_checked(&self.config.server, self.config.port),
            )
            .await
            {
                PrepStep::Done(Ok(v)) => v,
                PrepStep::Done(Err(e)) => {
                    break 'prep Prep::Failed(FailureKind::capture(&e));
                }
                PrepStep::Reset => return Err(reset_error()),
                PrepStep::TimedOut => {
                    break 'prep Prep::Failed(timeout_kind("resolving the endpoint"));
                }
            };
            // At most the first two candidates enter the fallback
            // contract; each is bound up front so the critical section
            // never performs reentrant I/O. A bind failure is local to
            // its candidate, but its errno/kind is preserved for the
            // final whole-round result instead of being dropped.
            let mut candidates = Vec::new();
            let mut bind_failure: Option<FailureKind> = None;
            for addr in endpoints.into_iter().take(2) {
                if StdInstant::now() >= deadline {
                    break;
                }
                match bounded_preparation(&mut gen_rx, tokio_deadline, self.bind_endpoint(addr))
                    .await
                {
                    PrepStep::Done(Ok(socket)) => {
                        candidates.push((socket, meow_common::canonical_socket_addr(addr)));
                    }
                    PrepStep::Done(Err(e)) => {
                        bind_failure = Some(FailureKind::prefer(
                            bind_failure,
                            FailureKind::capture_io(&e),
                        ));
                    }
                    PrepStep::Reset => return Err(reset_error()),
                    PrepStep::TimedOut => {
                        bind_failure = Some(FailureKind::prefer(
                            bind_failure,
                            timeout_kind("binding the endpoint socket"),
                        ));
                        break;
                    }
                }
            }
            if candidates.is_empty() {
                break 'prep Prep::Failed(bind_failure.unwrap_or_else(|| FailureKind::Io {
                    errno: None,
                    kind: std::io::ErrorKind::Other,
                    local_limit: false,
                    message: format!("masque {}: no bindable endpoint address", self.config.name),
                }));
            }
            Prep::Prepared(Prepared::Direct(candidates))
        };

        // Lock admission deliberately has no per-dial deadline: the
        // in-flight round itself is bounded by the deadline of the dial
        // that owns it, and a queued waiter must observe that round's
        // final session/cache result rather than substitute its own
        // timeout. Reset remains an independent cancellation edge.
        let _spawn_guard = tokio::select! {
            biased;
            _ = gen_rx.changed() => return Err(reset_error()),
            guard = self.spawn_lock.lock() => guard,
        };
        if *gen_rx.borrow() != entry_gen {
            return Err(reset_error());
        }
        // Re-check inside the critical section: the winner's session or
        // the round's final failure record may have landed while this
        // dial prepared or queued. This is what makes same-generation
        // waiters share the whole round's typed result.
        {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match guard.session.take() {
                Some(h) if !h.is_dead() => {
                    guard.session = Some(Arc::clone(&h));
                    return Ok(h);
                }
                Some(dead) => {
                    Self::retire_unstopped_locked(&mut guard, &dead.verdict);
                    self.note_dead_session_locked(&mut guard, &dead);
                }
                None => {}
            }
        }
        if let Some(err) = self.cached_failure() {
            return Err(err);
        }
        let gen = entry_gen;
        // Single adjudication point: a failed preparation becomes the
        // round's typed outcome only here — after the winner's session
        // and the earlier round's final record have had their claim —
        // so concurrent same-generation dials can never observe
        // contradictory results.
        let prepared = match prep {
            Prep::Prepared(p) => p,
            Prep::Failed(kind) => {
                if self.cache_round_failure(gen, &round, kind.clone(), true)
                    == RoundPublication::Superseded
                {
                    return Err(self.cancelled_round_error());
                }
                return Err(kind.rebuild());
            }
        };

        // ── Establishment attempts: spawns and verdict waits only ──
        let chained_transport = matches!(&prepared, Prepared::Chained(_, _, _, _));
        type Candidate = (
            MasqueSocket,
            SocketAddr,
            Vec<Arc<dyn meow_common::Proxy>>,
            Option<MtuEndpointKey>,
        );
        let candidates: Vec<Candidate> = match prepared {
            Prepared::Chained(socket, peer, front, endpoint) => {
                vec![(socket, peer, front, endpoint)]
            }
            Prepared::Direct(v) => v
                .into_iter()
                .map(|(socket, peer)| (socket, peer, Vec::new(), None))
                .collect(),
        };
        let retired: Vec<ExitVerdict> = {
            let guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.retired_candidates.clone()
        };
        for retired in retired {
            match bounded_preparation(&mut gen_rx, tokio_deadline, retired.quiesced()).await {
                PrepStep::Done(_) => {}
                PrepStep::Reset => return Err(reset_error()),
                PrepStep::TimedOut => {
                    let kind = timeout_kind("waiting for the previous candidate to stop");
                    if self.cache_round_failure(gen, &round, kind.clone(), true)
                        == RoundPublication::Superseded
                    {
                        return Err(self.cancelled_round_error());
                    }
                    return Err(kind.rebuild());
                }
            }
        }
        // Cancellation of this successor must never lose the shared
        // barrier list. Entries therefore stay in state until they have
        // actually stopped; a successful wait only prunes completed ones.
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retired_candidates
            .retain(|candidate| !candidate.is_stopped());
        let two = candidates.len() > 1;
        let mut round_failure: Option<FailureKind> = None;
        let mut fallback_barriers: Vec<ExitVerdict> = Vec::new();
        for (idx, (socket, peer, front, endpoint)) in candidates.into_iter().enumerate() {
            if idx > 0 && !fallback_barriers.is_empty() {
                let mut barrier_timed_out = false;
                for retired in &fallback_barriers {
                    match bounded_preparation(&mut gen_rx, tokio_deadline, retired.quiesced()).await
                    {
                        PrepStep::Done(_) => {}
                        PrepStep::Reset => return Err(reset_error()),
                        PrepStep::TimedOut => {
                            round_failure = Some(FailureKind::prefer(
                                round_failure,
                                timeout_kind("waiting for the previous candidate to stop"),
                            ));
                            barrier_timed_out = true;
                            break;
                        }
                    }
                }
                fallback_barriers.retain(|candidate| !candidate.is_stopped());
                if barrier_timed_out {
                    break;
                }
            }
            if *gen_rx.borrow() != gen {
                return Err(reset_error());
            }
            let captured_at = StdInstant::now();
            if deadline.saturating_duration_since(captured_at).is_zero() {
                round_failure = Some(FailureKind::prefer(
                    round_failure,
                    timeout_kind("before the next endpoint candidate"),
                ));
                break;
            }
            // The first of two candidates gets half the remaining budget —
            // no floor: when DNS has consumed most of the round, a fixed
            // minimum would hand the first candidate every millisecond that
            // is left and the second address would never be tried. A sole
            // or fallback candidate uses the round end itself; in both cases
            // this one clock reading is the only budget measurement.
            let attempt_deadline =
                candidate_attempt_deadline(deadline, captured_at, idx == 0 && two);
            let mtu_key = if chained_transport {
                endpoint.clone().and_then(|endpoint| {
                    let front_path: Vec<u64> = front.iter().map(proxy_instance_id).collect();
                    (!front_path.is_empty()).then_some(MtuHintKey::Chained {
                        front_path,
                        endpoint,
                    })
                })
            } else {
                Some(MtuHintKey::Direct { endpoint: peer })
            };
            let hinted_mtu = mtu_key
                .as_ref()
                .and_then(|key| {
                    self.state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .mtu_hints
                        .get(key)
                        .copied()
                })
                .map_or(self.config.mtu, |hint| self.config.mtu.min(hint));
            let (tx, driver, verdict) = match driver::build_driver_with_cancel(
                driver::DriverInput {
                    name: self.config.name.clone(),
                    sni: self.config.sni.clone(),
                    identity: self.config.identity.clone(),
                    pin: self.config.pin.clone(),
                    socket,
                    peer,
                    src_v4: self.config.src_v4,
                    src_v6: self.config.src_v6,
                    inner_mtu: hinted_mtu,
                    handshake_deadline: attempt_deadline,
                    tcp_socket_buf: TCP_SOCKET_BUF,
                    congestion_control: self.config.congestion_control,
                },
                // The receiver subscribed before preparation began —
                // every reset since is a visible change in it. A fresh
                // subscribe here would start up-to-date with the
                // current generation and make a reset that landed
                // between the candidate-loop check and the spawn
                // invisible to the driver (first-Initial race).
                Some(gen_rx.clone()),
                Some(round.cancel_rx()),
            ) {
                Ok(v) => v,
                Err(e) => {
                    // Driver construction failing is endpoint-local
                    // resource pressure. Preserve the io classification
                    // in the whole-round result rather than dropping it.
                    tracing::debug!(
                        "masque {}: driver spawn failed for a candidate: {e}",
                        self.config.name
                    );
                    round_failure = Some(FailureKind::prefer(
                        round_failure,
                        FailureKind::capture_io(&e),
                    ));
                    continue;
                }
            };
            if !self.register_candidate(gen, &round, &verdict) {
                drop(tx);
                return Err(reset_error());
            }
            let task = tokio::spawn(driver.run());
            let mut outcome = self
                .await_attempt(&verdict, &mut gen_rx, gen, attempt_deadline)
                .await;
            let mut tx = Some(tx);
            let mut task = Some(task);
            if matches!(outcome, AttemptOutcome::Ready) {
                // Installation is part of candidacy, not a side door out of
                // the round. A candidate that reached Ready in budget but
                // died before the publication recheck must re-enter the
                // same teardown, typing and endpoint-fallback state machine
                // as any other terminal candidate.
                match self.install_session(
                    gen,
                    tx.take().expect("ready candidate retains its mailbox"),
                    task.take().expect("ready candidate retains its task"),
                    verdict.clone(),
                    mtu_key.clone(),
                ) {
                    Ok(handle) => return Ok(handle),
                    Err(_) if *gen_rx.borrow() != gen => return Err(reset_error()),
                    Err(_) => {
                        outcome = install_liveness_outcome(&verdict);
                    }
                }
            }
            if !matches!(outcome, AttemptOutcome::Ready) {
                // The outcome is already determined here; endpoint teardown
                // may legally outlive the round budget. Revoke admission,
                // detach the driver task (dropping a tokio JoinHandle does
                // not cancel it), and publish the unstopped verdict into
                // the shared retired barrier instead of joining it without
                // a deadline while holding `spawn_lock`.
                drop(tx.take());
                drop(task.take());
                {
                    // Removal from the round and publication into the reset-
                    // visible retired barrier are one state transition. Lock
                    // order stays state → candidate, the same order reset uses.
                    let mut guard = self
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let candidate = round.take_candidate();
                    #[cfg(test)]
                    run_candidate_retire_test_hook(&self.config.name);
                    if let Some(candidate) = candidate {
                        Self::retire_unstopped_locked(&mut guard, &candidate);
                    }
                    Self::retire_unstopped_locked(&mut guard, &verdict);
                }
                if !verdict.is_stopped()
                    && !fallback_barriers
                        .iter()
                        .any(|retired| retired.id() == verdict.id())
                {
                    fallback_barriers.push(verdict.clone());
                }
                self.harvest_candidate_hint(gen, mtu_key.clone(), &verdict);
            }
            match outcome {
                AttemptOutcome::Ready => {
                    unreachable!("ready candidates either install or become terminal feedback")
                }
                AttemptOutcome::Terminal(class) => {
                    if verdict.ready_committed_before(attempt_deadline) {
                        // Ready history changes the meaning of every later
                        // terminal class: even a capsule/H3 incompatibility
                        // is runtime loss of a proven session, not proof
                        // that a never-Ready server deterministically
                        // refuses this configuration. Resolve the round but
                        // leave no cache entry; successor rounds still wait
                        // on the retired writer barrier collected above.
                        let kind = verdict.causal_io_error_for_terminal().map_or_else(
                            || {
                                FailureKind::Proxy(format!(
                                    "masque {}: session lost after Ready before publication",
                                    self.config.name
                                ))
                            },
                            |error| FailureKind::capture_io(&error),
                        );
                        if self.publish_uncached_round_failure(gen, &round, kind.clone())
                            == RoundPublication::Superseded
                        {
                            return Err(self.cancelled_round_error());
                        }
                        return Err(kind.rebuild());
                    }
                    let typed = self.typed_verdict_failure(class, &verdict);
                    match typed {
                        Some((kind, true, true)) => {
                            // Endpoint-I/O/no-response/timeout failure
                            // may fall through to the next endpoint
                            // candidate; the cache is written once,
                            // when the whole round concludes.
                            round_failure = Some(FailureKind::prefer(round_failure, kind));
                        }
                        Some((kind, true, false)) => {
                            // 429/non-deterministic 5xx still earns the
                            // short backoff, but a definitive server
                            // response ends endpoint-address fallback.
                            round_failure = Some(FailureKind::prefer(round_failure, kind));
                            break;
                        }
                        Some((kind, false, _)) => {
                            if self.cache_round_failure(gen, &round, kind.clone(), false)
                                == RoundPublication::Superseded
                            {
                                return Err(self.cancelled_round_error());
                            }
                            return Err(kind.rebuild());
                        }
                        None if *gen_rx.borrow() != gen => {
                            return Err(reset_error());
                        }
                        None => {
                            round_failure = Some(FailureKind::prefer(
                                round_failure,
                                FailureKind::timed_out(format!(
                                    "masque {}: session actor stopped during establishment",
                                    self.config.name
                                )),
                            ));
                        }
                    }
                }
                AttemptOutcome::TimedOut => {
                    round_failure = Some(FailureKind::prefer(
                        round_failure,
                        self.timeout_attempt_failure(&verdict, attempt_deadline),
                    ));
                }
                AttemptOutcome::Reset => {
                    return Err(reset_error());
                }
            }
        }
        let kind = round_failure.unwrap_or_else(|| {
            FailureKind::timed_out(format!(
                "masque {}: session establishment failed (network)",
                self.config.name
            ))
        });
        if self.cache_round_failure(gen, &round, kind.clone(), true) == RoundPublication::Superseded
        {
            return Err(self.cancelled_round_error());
        }
        Err(kind.rebuild())
    }

    fn dead_session() -> MeowError {
        MeowError::Proxy("masque: session actor stopped".into())
    }
}

#[async_trait::async_trait]
impl ProxyAdapter for MasqueAdapter {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn adapter_type(&self) -> AdapterType {
        AdapterType::Masque
    }

    fn addr(&self) -> &str {
        &self.addr
    }

    fn support_udp(&self) -> bool {
        self.config.udp
    }

    /// Every flow's hop to the peer travels as a QUIC datagram over
    /// UDP, TCP flows included — the same whole-transport shape as
    /// WireGuard and hysteria2.
    fn dialer_hop_network(&self, _flow: Network) -> Network {
        Network::Udp
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        // Literal configured-family mismatches still fail before any
        // endpoint work. Domain destinations cannot be family-filtered
        // until Ready because only the freeze knows the effective mask.
        if let Some(addr) = Self::literal_destination(metadata) {
            self.check_configured_tunnel_target(addr)?;
        }
        let handle = self.ensure_session().await?;
        let mut gen_rx = self.session_gen.subscribe();
        let reset_dial = || {
            MeowError::Proxy(format!(
                "masque {}: sessions reset during dial",
                self.config.name
            ))
        };
        let remote = match generation_watched(
            &mut gen_rx,
            handle.gen,
            self.resolve_destination(
                metadata,
                handle.verdict.ready_v4(),
                handle.verdict.ready_v6(),
            ),
        )
        .await
        {
            GenerationStep::Done(remote) => remote?,
            GenerationStep::Reset => return Err(reset_dial()),
        };
        self.check_effective_tunnel_target(remote, &handle.verdict)?;
        if *gen_rx.borrow() != handle.gen {
            return Err(reset_dial());
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        handle
            .tx
            .try_send(MasqueMsg::DialTcp {
                remote,
                display: metadata.host.to_string(),
                reply: reply_tx,
            })
            .map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => MeowError::Io(
                    meow_common::local_resource_limit("masque actor mailbox capacity exhausted"),
                ),
                mpsc::error::TrySendError::Closed(_) => Self::dead_session(),
            })?;
        let reply = match generation_watched(
            &mut gen_rx,
            handle.gen,
            tokio::time::timeout(DIAL_TIMEOUT, reply_rx),
        )
        .await
        {
            GenerationStep::Done(reply) => reply,
            GenerationStep::Reset => return Err(reset_dial()),
        };
        match reply {
            Ok(Ok(conn)) => {
                // A reply admitted just before reset may win the race
                // against the actor's own cancellation edge. The conn
                // belongs to the retired generation either way — never
                // hand it to the caller as a success.
                if *self.session_gen.borrow() != handle.gen {
                    return Err(MeowError::Proxy(format!(
                        "masque {}: sessions reset during dial",
                        self.config.name
                    )));
                }
                conn
            }
            Ok(Err(_)) => Err(Self::dead_session()),
            Err(_) => Err(MeowError::Proxy(format!(
                "masque {}: dial timed out after {DIAL_TIMEOUT:?}",
                self.config.name
            ))),
        }
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        if !self.config.udp {
            return Err(MeowError::UdpNotSupported);
        }
        // smoltcp sockets take literal endpoints; a domain-only UDP
        // target cannot be expressed — the WG precedent: answer
        // NotSupported rather than binding a conn whose write_packet
        // would stamp an address the caller never had (spec §5).
        if metadata.domain_udp_target().is_some() {
            return Err(MeowError::NotSupported(format!(
                "masque {}: domain UDP target",
                self.config.name
            )));
        }
        if let Some(ip) = metadata.dst_ip {
            self.check_configured_tunnel_target(SocketAddr::new(ip, metadata.dst_port))?;
        }
        let handle = self.ensure_session().await?;
        if let Some(ip) = metadata.dst_ip {
            self.check_effective_tunnel_target(
                SocketAddr::new(ip, metadata.dst_port),
                &handle.verdict,
            )?;
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        handle
            .tx
            .try_send(MasqueMsg::UdpBind {
                has_v4: handle.verdict.ready_v4(),
                has_v6: handle.verdict.ready_v6(),
                reply: reply_tx,
            })
            .map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => MeowError::Io(
                    meow_common::local_resource_limit("masque actor mailbox capacity exhausted"),
                ),
                mpsc::error::TrySendError::Closed(_) => Self::dead_session(),
            })?;
        let mut gen_rx = self.session_gen.subscribe();
        if *gen_rx.borrow() != handle.gen {
            return Err(MeowError::Proxy(format!(
                "masque {}: sessions reset during dial",
                self.config.name
            )));
        }
        let reply = match generation_watched(
            &mut gen_rx,
            handle.gen,
            tokio::time::timeout(DIAL_TIMEOUT, reply_rx),
        )
        .await
        {
            GenerationStep::Done(reply) => reply,
            GenerationStep::Reset => {
                return Err(MeowError::Proxy(format!(
                    "masque {}: sessions reset during dial",
                    self.config.name
                )))
            }
        };
        match reply {
            Ok(Ok(conn)) => {
                if *self.session_gen.borrow() != handle.gen {
                    return Err(MeowError::Proxy(format!(
                        "masque {}: sessions reset during dial",
                        self.config.name
                    )));
                }
                conn
            }
            Ok(Err(_)) => Err(Self::dead_session()),
            Err(_) => Err(MeowError::Proxy(format!(
                "masque {}: udp bind timed out after {DIAL_TIMEOUT:?}",
                self.config.name
            ))),
        }
    }

    /// Spec §4 reset: atomically advance the generation, clear the
    /// failure cache, cancel the in-flight establishment and the actor
    /// — the cancellation rides the sender close, never a command-queue
    /// slot. Waiting dials terminate with their replies; old streams
    /// end (read EOF, write broken pipe) as their channels close.
    fn reset_sessions(&self) {
        // One synchronous transition: the generation edge is published
        // inside the same lock acquisition that retires the session,
        // clears the failure cache and drops the path memory, so no
        // writer validated against the old generation can land a write
        // after any part of the reset is visible.
        let handle = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.session_gen.send_modify(|gen| *gen += 1);
            guard.failure = None;
            guard.mtu_hints.clear();
            if let Some(round) = guard.round.take() {
                Self::cancel_round_locked(&mut guard, &round);
            }
            // Reset revokes use of the old generation; it does not erase
            // proof that an old wire has stopped. Incomplete retired
            // candidates remain shared state until their teardown finishes.
            guard
                .retired_candidates
                .retain(|candidate| !candidate.is_stopped());
            if let Some(handle) = guard.session.take() {
                Self::retire_unstopped_locked(&mut guard, &handle.verdict);
                Some(handle)
            } else {
                None
            }
        };
        if let Some(handle) = handle.as_deref() {
            handle.verdict.revoke_ready();
        }
    }

    fn health(&self) -> &ProxyHealth {
        &self.health
    }
}

impl Drop for MasqueAdapter {
    fn drop(&mut self) {
        // The final drop reuses the reset termination path (spec §4).
        self.reset_sessions();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future as _;
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// Answers in `AAAA, A` resolver order regardless of query.
    struct V6FirstResolver;

    #[async_trait::async_trait]
    impl HostResolver for V6FirstResolver {
        async fn resolve(&self, _host: &str) -> std::io::Result<IpAddr> {
            Ok(IpAddr::V6(Ipv6Addr::LOCALHOST))
        }
        async fn resolve_all(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
            Ok(vec![
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            ])
        }
    }

    fn v4_only_config() -> MasqueConfig {
        MasqueConfig {
            name: "t".into(),
            server: "127.0.0.1".into(),
            port: 443,
            sni: "consumer-masque.cloudflareclient.com".into(),
            identity: super::super::keys::ClientIdentity::parse_base64(
                "MHcCAQEEIJCrtswrYZwmb8p21CcYA0rvN/udndmQtFJZPKNTbEGDoAoGCCqGSM49AwEHoUQDQgAE+D4id65dWu1FAYkhNCsuxGJxjMqQ9SGjxi1TAiyotUpW03Jrm/J4Z3j7r6kx+BOyOXZG1yQNzVm8ssSSUCobBg==",
            )
            .unwrap(),
            pin: super::super::keys::ServerPin::parse_base64(
                "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE+D4id65dWu1FAYkhNCsuxGJxjMqQ9SGjxi1TAiyotUpW03Jrm/J4Z3j7r6kx+BOyOXZG1yQNzVm8ssSSUCobBg==",
            )
            .unwrap(),
            src_v4: Some(Ipv4Addr::new(172, 16, 0, 2)),
            src_v6: None,
            mtu: 1280,
            udp: true,
            handshake_timeout: Duration::from_secs(4),
            congestion_control: None,
        }
    }

    /// The terminal round result is durable even when the owner wins
    /// the race against every joined waiter: a waiter that subscribes
    /// only after publication must still read the typed outcome rather
    /// than observe a valueless channel and park forever.
    #[test]
    fn round_outcome_published_before_subscribe_is_durable() {
        let round = DialRound::new();
        round.publish(RoundOutcome::Failed(FailureKind::timed_out(
            "owner finished first".into(),
        )));
        let rx = round.outcome.subscribe();
        assert!(
            matches!(rx.borrow().as_ref(), Some(RoundOutcome::Failed(_))),
            "the terminal outcome must survive publication before subscription"
        );
    }

    fn named_v4_only_config(name: &str) -> MasqueConfig {
        let mut config = v4_only_config();
        config.name = name.into();
        config
    }

    /// Once a joined waiter has observed the round's empty slot, a typed
    /// publication followed by reset is still the round's durable result.
    /// The waiter must not reinterpret the generation edge and skip the
    /// already committed HTTP failure.
    #[tokio::test(flavor = "current_thread")]
    async fn joined_waiter_consumes_failure_published_before_reset() {
        let adapter = Arc::new(MasqueAdapter::new(named_v4_only_config(
            "await-failure-then-reset",
        )));
        let round = DialRound::new();
        adapter.state.lock().unwrap().round = Some(Arc::clone(&round));
        let hook_adapter = Arc::clone(&adapter);
        let hook_round = Arc::clone(&round);
        set_await_round_test_hook(
            "await-failure-then-reset",
            Box::new(move || {
                assert_eq!(
                    hook_adapter.cache_round_failure(
                        0,
                        &hook_round,
                        FailureKind::HttpStatus(503),
                        true,
                    ),
                    RoundPublication::Published
                );
                hook_adapter.reset_sessions();
            }),
        );

        let err = adapter
            .await_round_result(round)
            .await
            .err()
            .expect("a failed round cannot install a session");
        assert!(
            matches!(err, MeowError::HttpConnectFailed(503)),
            "the waiter must consume the durable typed outcome, got {err:?}"
        );
    }

    /// When reset is the winning publication, the cancellation waiters
    /// consume is the same persistent round outcome a superseded owner
    /// reports — not a separate generation interpretation.
    #[tokio::test(flavor = "current_thread")]
    async fn joined_waiter_consumes_reset_published_cancellation() {
        let adapter = Arc::new(MasqueAdapter::new(named_v4_only_config("await-reset-wins")));
        let round = DialRound::new();
        adapter.state.lock().unwrap().round = Some(Arc::clone(&round));
        let hook_adapter = Arc::clone(&adapter);
        set_await_round_test_hook(
            "await-reset-wins",
            Box::new(move || hook_adapter.reset_sessions()),
        );

        let err = adapter
            .await_round_result(round)
            .await
            .err()
            .expect("a reset round cannot install a session");
        assert_eq!(
            err.to_string(),
            adapter.cancelled_round_error().to_string(),
            "waiter and superseded owner must share the round cancellation"
        );
    }

    /// The typed cache is classification-preserving, not a string bag:
    /// an EMFILE rebuild is still errno-backed Io (what group health's
    /// local-resource exemption reads), and a synthesized local-resource
    /// marker survives even without an errno.
    #[cfg(unix)]
    #[test]
    fn failure_kind_preserves_errno_and_local_resource_marks() {
        let emfile = MeowError::Io(std::io::Error::from_raw_os_error(libc::EMFILE));
        let kind = super::FailureKind::capture(&emfile);
        let rebuilt = kind.rebuild();
        assert!(
            matches!(rebuilt, MeowError::Io(ref e) if e.raw_os_error() == Some(libc::EMFILE)),
            "EMFILE must survive the typed round trip, got {rebuilt:?}"
        );
        assert!(rebuilt.is_errno_backed());
        assert!(rebuilt.is_local_resource_error());

        let local = MeowError::Io(meow_common::local_resource_limit("pool full"));
        let rebuilt = super::FailureKind::capture(&local).rebuild();
        assert!(rebuilt.is_local_resource_error());
        assert!(!rebuilt.is_errno_backed());
    }

    /// MTU identity is instance truth, not display-name truth: replacing a
    /// member with a same-name instance must miss the old path's hint,
    /// while the same instance keeps its identity stable.
    #[test]
    fn mtu_path_instance_identity_distinguishes_same_name_replacement() {
        let first: Arc<dyn meow_common::Proxy> = crate::group::test_support::MockProxy::new("same");
        let replacement: Arc<dyn meow_common::Proxy> =
            crate::group::test_support::MockProxy::new("same");
        assert_eq!(proxy_instance_id(&first), proxy_instance_id(&first));
        assert_ne!(proxy_instance_id(&first), proxy_instance_id(&replacement));
    }

    /// Canonical endpoint evidence folds IPv4-mapped IPv6 literals into the
    /// IPv4 key before hint lookup or harvest.
    #[test]
    fn mtu_endpoint_identity_canonicalizes_ipv4_mapped_literals() {
        let mapped: SocketAddr = "[::ffff:192.0.2.1]:443".parse().unwrap();
        assert_eq!(
            meow_common::canonical_socket_addr(mapped),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443)
        );
    }

    /// §6 shrink memory is path truth for one endpoint over one
    /// transport shape: direct and chained sessions to the same peer do
    /// not share hints, and reset clears the table with the generation.
    #[test]
    fn mtu_hints_are_keyed_and_cleared_on_reset() {
        let adapter = MasqueAdapter::new(v4_only_config());
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let direct = MtuHintKey::Direct { endpoint: peer };
        let chained = MtuHintKey::Chained {
            front_path: vec![7],
            endpoint: super::MtuEndpointKey::Addr(peer),
        };
        assert_ne!(direct, chained);

        for (key, hint) in [(direct.clone(), 1100usize), (chained.clone(), 1000usize)] {
            let (tx, _rx) = mpsc::channel(1);
            let verdict = ExitVerdict::default();
            verdict.record_shrink_hint(hint);
            let handle = SessionHandle {
                tx,
                task: None,
                verdict,
                gen: 0,
                mtu_key: Some(key),
            };
            adapter.note_dead_session(&handle);
        }
        {
            let hints = adapter.state.lock().unwrap();
            let hints = &hints.mtu_hints;
            assert_eq!(hints.get(&direct), Some(&1100));
            assert_eq!(hints.get(&chained), Some(&1000));
        }
        adapter.reset_sessions();
        assert!(adapter.state.lock().unwrap().mtu_hints.is_empty());
    }

    /// Owner cancellation must not strand a still-running candidate in a
    /// dropped round object: the round moves it into the retire list so a
    /// successor establishment cannot overlap its wire writes.
    #[test]
    fn owner_cancel_retires_running_candidate_for_successor_barrier() {
        let adapter = MasqueAdapter::new(v4_only_config());
        let round = DialRound::new();
        round
            .candidate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .replace(ExitVerdict::default());
        adapter.state.lock().unwrap().round = Some(Arc::clone(&round));

        adapter.cancel_round(0, &round);

        assert_eq!(
            *round.cancel.borrow(),
            1,
            "owner loss is an explicit round edge"
        );
        assert!(
            matches!(
                round.outcome.borrow().as_ref(),
                Some(RoundOutcome::Cancelled)
            ),
            "owner cancellation publishes a durable terminal outcome"
        );
        assert_eq!(
            adapter.state.lock().unwrap().retired_candidates.len(),
            1,
            "the running candidate must remain reachable for the successor barrier"
        );
    }

    /// Terminal publication and wire silence are separate facts. A
    /// candidate whose refusal is already known but whose write teardown
    /// is incomplete still belongs on the successor barrier list.
    #[test]
    fn owner_cancel_retires_terminal_candidate_until_wire_teardown_stops() {
        let adapter = MasqueAdapter::new(v4_only_config());
        let round = DialRound::new();
        let verdict = ExitVerdict::default();
        verdict.mark(ExitClass::Auth);
        round
            .candidate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .replace(verdict.clone());
        adapter.state.lock().unwrap().round = Some(Arc::clone(&round));

        adapter.cancel_round(0, &round);

        assert_eq!(
            adapter.state.lock().unwrap().retired_candidates.len(),
            1,
            "a terminal class is not the wire-stop barrier"
        );
        verdict.mark_stopped();
        adapter.cancel_round(0, &round);
        assert_eq!(
            adapter.state.lock().unwrap().retired_candidates.len(),
            1,
            "cancellation never drops the shared barrier list; completion pruning is separate"
        );
    }

    /// Reset revokes the generation, but it must not erase unfinished
    /// no-old-wire-emission barriers. Completed entries may be pruned;
    /// incomplete ones survive for the next establishment round.
    #[test]
    fn reset_preserves_incomplete_retired_candidate_barriers() {
        let adapter = MasqueAdapter::new(v4_only_config());
        let incomplete = ExitVerdict::default();
        incomplete.mark(ExitClass::Network);
        let complete = ExitVerdict::default();
        complete.mark(ExitClass::Network);
        complete.mark_stopped();
        adapter.state.lock().unwrap().retired_candidates = vec![incomplete, complete];

        adapter.reset_sessions();

        let retired = adapter.state.lock().unwrap().retired_candidates.clone();
        assert_eq!(retired.len(), 1);
        assert!(!retired[0].is_stopped());
    }

    /// A preparation step that would otherwise park forever must end as
    /// soon as reset advances the session generation. This is the edge
    /// target DNS resolution and admission waits use instead of inventing
    /// a second success deadline.
    #[tokio::test]
    async fn generation_watched_releases_pending_step_on_reset() {
        let adapter = MasqueAdapter::new(v4_only_config());
        let mut generation = adapter.session_gen.subscribe();
        let waiter = tokio::spawn(async move {
            generation_watched(&mut generation, 0, std::future::pending::<()>()).await
        });
        tokio::task::yield_now().await;
        adapter.reset_sessions();
        let result = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("reset must release the generation-watched step")
            .expect("waiter task joins");
        assert!(matches!(result, GenerationStep::Reset));
    }

    /// The fatal endpoint commit carries its causal errno in the same
    /// establishment snapshot as the Network terminal evidence. A
    /// never-Ready owner that adjudicates before the older historical I/O
    /// slot is written must still rebuild ECONNREFUSED rather than the
    /// timeout fallback.
    #[cfg(unix)]
    #[test]
    fn network_terminal_failure_reads_causal_snapshot_before_history_slots() {
        let adapter = MasqueAdapter::new(v4_only_config());
        let verdict = ExitVerdict::default();
        let observed_at = StdInstant::now();
        let deadline = observed_at + Duration::from_secs(1);
        verdict.commit_fatal_io_terminal(
            &std::io::Error::from_raw_os_error(libc::ECONNREFUSED),
            observed_at,
            Some(deadline),
        );
        assert!(
            verdict.io_error_detail().is_none(),
            "the fixture intentionally precedes the legacy history-slot write"
        );

        let (kind, network_class, fallback) = adapter
            .typed_verdict_failure(ExitClass::Network, &verdict)
            .expect("a never-Ready Network exit is typed");
        assert!(network_class);
        assert!(fallback);
        match kind {
            FailureKind::Io { errno, .. } => assert_eq!(errno, Some(libc::ECONNREFUSED)),
            other => panic!("expected causal ECONNREFUSED, got {}", other.rebuild()),
        }
    }

    /// Local pressure observed inside the candidate budget survives a
    /// no-response timeout: group health must see local exhaustion rather
    /// than dead-marking the remote member for this process's ENOBUFS.
    #[cfg(unix)]
    #[test]
    fn timeout_adjudication_preserves_predeadline_local_pressure() {
        let adapter = MasqueAdapter::new(v4_only_config());
        let verdict = ExitVerdict::default();
        verdict.record_recoverable_io_error(std::io::Error::from_raw_os_error(libc::ENOBUFS));
        let deadline = StdInstant::now() + Duration::from_millis(50);
        let kind = adapter.timeout_attempt_failure(&verdict, deadline);
        match kind {
            FailureKind::Io {
                errno, local_limit, ..
            } => {
                assert_eq!(errno, Some(libc::ENOBUFS));
                assert!(local_limit);
            }
            _ => panic!("expected typed local pressure"),
        }
    }

    /// A round removed by reset is closed to late registration even if the
    /// old owner resumes afterwards. Registration is the send-rights edge,
    /// so the state-lock validation must reject the stale generation before
    /// a driver task can exist.
    #[test]
    fn candidate_registration_rejects_a_reset_removed_round() {
        let adapter = MasqueAdapter::new(v4_only_config());
        let round = DialRound::new();
        adapter.state.lock().unwrap().round = Some(Arc::clone(&round));
        adapter.reset_sessions();

        let verdict = ExitVerdict::default();
        assert!(!adapter.register_candidate(0, &round, &verdict));
        assert!(round.candidate.lock().unwrap().is_none());
    }

    /// Positive registration is unique per round and cannot duplicate an
    /// already retired barrier identity.
    #[test]
    fn candidate_registration_is_unique_against_round_and_retirement_table() {
        let adapter = MasqueAdapter::new(v4_only_config());
        let round = DialRound::new();
        adapter.state.lock().unwrap().round = Some(Arc::clone(&round));
        let verdict = ExitVerdict::default();
        assert!(adapter.register_candidate(0, &round, &verdict));
        assert!(!adapter.register_candidate(0, &round, &ExitVerdict::default()));

        let other = DialRound::new();
        let retired = ExitVerdict::default();
        {
            let mut guard = adapter.state.lock().unwrap();
            guard.round = Some(Arc::clone(&other));
            guard.retired_candidates.push(retired.clone());
        }
        assert!(!adapter.register_candidate(0, &other, &retired));
    }

    struct NeverQuiescentConn;

    #[async_trait::async_trait]
    impl ProxyPacketConn for NeverQuiescentConn {
        async fn read_packet(&self, _buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
            std::future::pending().await
        }
        async fn write_packet(&self, _buf: &[u8], _addr: &SocketAddr) -> Result<usize> {
            std::future::pending().await
        }
        fn local_addr(&self) -> Result<SocketAddr> {
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345))
        }
        fn close(&self) -> Result<()> {
            Ok(())
        }
        fn tracked_write_capability(&self) -> bool {
            true
        }
        async fn write_packet_tracked(
            &self,
            _buf: &[u8],
            _addr: &SocketAddr,
            _writes: &mut Option<meow_common::WritePermitBatch>,
        ) -> Result<usize> {
            std::future::pending::<Result<usize>>().await
        }
        async fn writes_quiesced(&self) {
            std::future::pending::<()>().await;
        }
    }

    struct NeverQuiescentDialer;

    #[async_trait::async_trait]
    impl TcpDialer for NeverQuiescentDialer {
        async fn dial(
            &self,
            _host: &str,
            _port: u16,
            _internal: bool,
        ) -> std::io::Result<Box<dyn meow_transport::Stream>> {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "udp-only fixture",
            ))
        }
        async fn dial_udp_conn(
            &self,
            _remote: UdpTarget,
            _internal: bool,
        ) -> std::io::Result<Arc<dyn ProxyPacketConn>> {
            Ok(Arc::new(NeverQuiescentConn))
        }
    }

    struct GatedWritesConn {
        writes: Arc<std::sync::atomic::AtomicUsize>,
        quiesce: Option<watch::Receiver<bool>>,
    }

    impl GatedWritesConn {
        async fn wait_gate(&self) {
            if let Some(mut rx) = self.quiesce.clone() {
                while !*rx.borrow() {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            }
        }
    }

    #[async_trait::async_trait]
    impl ProxyPacketConn for GatedWritesConn {
        async fn read_packet(&self, _buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
            std::future::pending().await
        }
        async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> Result<usize> {
            self.wait_gate().await;
            self.writes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(buf.len())
        }
        fn local_addr(&self) -> Result<SocketAddr> {
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345))
        }
        fn close(&self) -> Result<()> {
            Ok(())
        }
        fn tracked_write_capability(&self) -> bool {
            true
        }
        async fn write_packet_tracked(
            &self,
            buf: &[u8],
            addr: &SocketAddr,
            writes: &mut Option<meow_common::WritePermitBatch>,
        ) -> Result<usize> {
            let writes = writes.take().unwrap_or_default();
            let result = self.write_packet(buf, addr).await;
            drop(writes);
            result
        }
        async fn writes_quiesced(&self) {
            if let Some(mut rx) = self.quiesce.clone() {
                while !*rx.borrow() {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            }
        }
    }

    struct ControlledWritesDialer {
        calls: std::sync::atomic::AtomicUsize,
        first_writes: Arc<std::sync::atomic::AtomicUsize>,
        successor_writes: Arc<std::sync::atomic::AtomicUsize>,
        first_quiesce: watch::Receiver<bool>,
    }

    #[async_trait::async_trait]
    impl TcpDialer for ControlledWritesDialer {
        async fn dial(
            &self,
            _host: &str,
            _port: u16,
            _internal: bool,
        ) -> std::io::Result<Box<dyn meow_transport::Stream>> {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "udp-only fixture",
            ))
        }
        async fn dial_udp_conn(
            &self,
            _remote: UdpTarget,
            _internal: bool,
        ) -> std::io::Result<Arc<dyn ProxyPacketConn>> {
            let invocation = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let (writes, quiesce) = if invocation == 0 {
                (
                    Arc::clone(&self.first_writes),
                    Some(self.first_quiesce.clone()),
                )
            } else {
                (Arc::clone(&self.successor_writes), None)
            };
            Ok(Arc::new(GatedWritesConn { writes, quiesce }))
        }
    }

    /// Candidate removal and retired-barrier registration are one state
    /// transition. The hook parks the failed owner between those operations
    /// while reset runs; without that atomicity reset observes an empty
    /// candidate slot and the successor emits while the old writer is still
    /// unquiesced.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn reset_cannot_open_successor_before_failed_candidate_barrier_registration() {
        let name = "retire-reset-successor-order";
        let mut config = named_v4_only_config(name);
        config.handshake_timeout = Duration::from_millis(500);
        let (quiesce_tx, quiesce_rx) = watch::channel(false);
        let successor_writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let dialer = Arc::new(ControlledWritesDialer {
            calls: std::sync::atomic::AtomicUsize::new(0),
            first_writes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            successor_writes: Arc::clone(&successor_writes),
            first_quiesce: quiesce_rx,
        });
        let adapter =
            Arc::new(MasqueAdapter::new(config).with_dialer(dialer as Arc<dyn TcpDialer>));

        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        set_candidate_retire_test_hook(
            name,
            Box::new(move || {
                let _ = entered_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(2));
            }),
        );

        let meta = Metadata {
            network: Network::Tcp,
            host: "192.0.2.1".into(),
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            dst_port: 443,
            ..Default::default()
        };
        let first_adapter = Arc::clone(&adapter);
        let first_meta = meta.clone();
        let first = tokio::spawn(async move { first_adapter.dial_tcp(&first_meta).await });
        tokio::time::timeout(Duration::from_secs(3), entered_rx)
            .await
            .expect("the failed owner must reach the retirement edge")
            .expect("retirement hook entered");

        let reset_adapter = Arc::clone(&adapter);
        let reset_completed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reset_before_release = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let release_sent = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (reset_done_tx, reset_done_rx) = oneshot::channel();
        let reset_completed_thread = Arc::clone(&reset_completed);
        std::thread::spawn(move || {
            reset_adapter.reset_sessions();
            reset_completed_thread.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = reset_done_tx.send(());
        });
        let reset_completed_probe = Arc::clone(&reset_completed);
        let reset_before_release_probe = Arc::clone(&reset_before_release);
        let release_sent_probe = Arc::clone(&release_sent);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            reset_before_release_probe.store(
                reset_completed_probe.load(std::sync::atomic::Ordering::SeqCst),
                std::sync::atomic::Ordering::SeqCst,
            );
            release_sent_probe.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = release_tx.send(());
        });
        while !release_sent.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            !reset_before_release.load(std::sync::atomic::Ordering::SeqCst),
            "reset completed inside the candidate-removal/retirement window"
        );

        tokio::time::timeout(Duration::from_secs(2), reset_done_rx)
            .await
            .expect("reset must finish after the atomic retirement transition")
            .expect("reset thread joins");
        assert!(
            adapter
                .state
                .lock()
                .unwrap()
                .retired_candidates
                .iter()
                .any(|candidate| !candidate.is_stopped()),
            "reset must observe the retired writer barrier"
        );

        let second_adapter = Arc::clone(&adapter);
        let second = tokio::spawn(async move { second_adapter.dial_tcp(&meta).await });
        for _ in 0..12 {
            assert_eq!(
                successor_writes.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "successor emitted before the superseded writer settled"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        quiesce_tx
            .send(true)
            .expect("the first conn fixture is still alive");
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if successor_writes.load(std::sync::atomic::Ordering::SeqCst) > 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("successor must emit once the retired writer settles");

        first.abort();
        second.abort();
    }

    /// A candidate whose lower write pump may settle only after the round
    /// deadline still has a determined timeout outcome. The owner must
    /// publish that outcome and detach the writer rather than join its
    /// unbounded teardown while holding the establishment lock.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn timeout_returns_before_unbounded_lower_write_teardown() {
        let mut config = v4_only_config();
        config.handshake_timeout = Duration::from_millis(120);
        let adapter = MasqueAdapter::new(config)
            .with_dialer(Arc::new(NeverQuiescentDialer) as Arc<dyn TcpDialer>);
        let meta = Metadata {
            network: Network::Tcp,
            host: "192.0.2.1".into(),
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            dst_port: 443,
            ..Default::default()
        };
        let started = StdInstant::now();
        let result = tokio::time::timeout(Duration::from_secs(1), adapter.dial_tcp(&meta)).await;
        let Err(err) = result.expect("owner must not join the unbounded lower write barrier")
        else {
            panic!("the blackholed fixture cannot establish")
        };
        assert!(
            matches!(err, MeowError::Io(ref e) if e.kind() == std::io::ErrorKind::TimedOut),
            "expected typed timeout, got {err:?}"
        );
        assert!(
            started.elapsed() < Duration::from_millis(700),
            "the determined outcome arrived only after lower teardown: {:?}",
            started.elapsed()
        );
    }

    /// A live session whose actor mailbox is already full must fail
    /// admission immediately as typed local-resource pressure. Waiting
    /// `.send().await` here is what let commands accumulate outside the
    /// mailbox's 64-slot bound.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn full_actor_mailbox_admission_is_typed_local_resource() {
        let adapter = MasqueAdapter::new(v4_only_config());
        let (tx, rx) = mpsc::channel(64);
        for _ in 0..64 {
            tx.try_send(MasqueMsg::Shutdown).expect("fill test mailbox");
        }
        let task = tokio::spawn(async { std::future::pending::<()>().await });
        let verdict = ExitVerdict::default();
        verdict.mark_ready(true, false);
        let handle = Arc::new(SessionHandle {
            tx,
            task: Some(task),
            verdict,
            gen: 0,
            mtu_key: Some(MtuHintKey::Direct {
                endpoint: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            }),
        });
        adapter.state.lock().unwrap().session = Some(handle);
        let meta = Metadata {
            network: Network::Tcp,
            host: "203.0.113.10".into(),
            dst_ip: Some(IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 10))),
            dst_port: 443,
            ..Default::default()
        };
        let result = tokio::time::timeout(Duration::from_millis(300), adapter.dial_tcp(&meta))
            .await
            .expect("a full mailbox must fail fast rather than park admission");
        let err = result.err().expect("the full mailbox cannot admit");
        assert!(
            err.is_local_resource_error(),
            "mailbox overflow must be typed local-resource, got {err:?}"
        );
        drop(rx);
    }

    /// A resolver that never answers: preparation waits are exactly the
    /// shape reset must cancel without depending on a command-queue slot.
    struct PendingResolver;

    #[async_trait::async_trait]
    impl HostResolver for PendingResolver {
        async fn resolve(&self, _host: &str) -> std::io::Result<IpAddr> {
            std::future::pending().await
        }
        async fn resolve_all(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
            std::future::pending().await
        }
    }

    fn hosts_resolver_ips(host: &str, ips: Vec<IpAddr>) -> meow_dns::Resolver {
        let mut hosts = meow_trie::DomainTrie::new();
        assert!(hosts.insert(host, meow_dns::HostEntry::Addresses(ips),));
        meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::Normal,
            hosts,
            true,
            true,
        )
    }

    fn hosts_resolver(host: &str, ip: IpAddr) -> meow_dns::Resolver {
        hosts_resolver_ips(host, vec![ip])
    }

    /// Inner destination answers come from the tunnel resolver generation,
    /// not the endpoint hook: the endpoint resolver exists for the proxy
    /// server name, while inner names follow the live DNS cell and observe
    /// its hot-swapped generation.
    #[tokio::test]
    async fn destination_resolution_uses_live_dns_cell_not_endpoint_hook() {
        let cell = meow_dns::new_dns_outbound_cell();
        *cell.write() = Some(meow_dns::new_resolver_slot(Arc::new(hosts_resolver(
            "inner.example",
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
        ))));
        let adapter = MasqueAdapter::new(v4_only_config())
            .with_resolver(Arc::new(V6FirstResolver))
            .with_destination_dns_cell(std::sync::Arc::clone(&cell));
        let meta = Metadata {
            network: Network::Tcp,
            host: "inner.example".into(),
            dst_ip: None,
            dst_port: 443,
            ..Default::default()
        };
        let first = adapter
            .resolve_destination(&meta, true, true)
            .await
            .expect("destination resolver answer");
        assert_eq!(first.ip(), IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)));

        *cell.write() = Some(meow_dns::new_resolver_slot(Arc::new(hosts_resolver(
            "inner.example",
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8)),
        ))));
        let second = adapter
            .resolve_destination(&meta, true, true)
            .await
            .expect("hot-swapped destination resolver answer");
        assert_eq!(second.ip(), IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8)));
    }

    /// Records UDP association targets, then fails — enough to observe
    /// which identity MASQUE delegates to the front. `refuse_names`
    /// mimics a front that cannot carry domain targets.
    struct TargetCapturingDialer {
        targets: Mutex<Vec<UdpTarget>>,
        refuse_names: bool,
    }

    #[async_trait::async_trait]
    impl TcpDialer for TargetCapturingDialer {
        async fn dial(
            &self,
            _host: &str,
            _port: u16,
            _internal: bool,
        ) -> std::io::Result<Box<dyn meow_transport::Stream>> {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "no tcp in capture dialer",
            ))
        }

        async fn dial_udp_conn(
            &self,
            remote: UdpTarget,
            _internal: bool,
        ) -> std::io::Result<Arc<dyn ProxyPacketConn>> {
            let refuse = self.refuse_names && matches!(remote, UdpTarget::Name { .. });
            self.targets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(remote);
            if refuse {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "this front cannot carry domain targets",
                ));
            }
            Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "capture only",
            ))
        }
    }

    /// Spec §7 chaining contract: an unconstrained domain endpoint is
    /// delegated to the front as `UdpTarget::Name` first — the front's
    /// own resolver view carries private names the local bootstrap
    /// cannot, and no local lookup is needed for the association. Only
    /// a front that refuses `Unsupported` falls back to locally
    /// resolved literal candidates retried through the same front.
    #[tokio::test]
    async fn chained_endpoint_association_is_name_first_with_literal_fallback() {
        let mut config = v4_only_config();
        config.server = "endpoint.example".into();

        // Name-first: the very first association target delegates the
        // name, and the dialer erroring out ends the attempt without a
        // local-resolution retry.
        let adapter = MasqueAdapter::new({
            let mut c = v4_only_config();
            c.server = "endpoint.example".into();
            c
        })
        .with_resolver(Arc::new(V6FirstResolver));
        let dialer = Arc::new(TargetCapturingDialer {
            targets: Mutex::new(Vec::new()),
            refuse_names: false,
        });
        let dialer_dyn: Arc<dyn TcpDialer> = Arc::<TargetCapturingDialer>::clone(&dialer);
        let _ = adapter.bind_via_dialer(&dialer_dyn).await;
        {
            let targets = dialer.targets.lock().unwrap();
            assert_eq!(
                targets.as_slice(),
                &[UdpTarget::Name {
                    host: "endpoint.example".into(),
                    port: 443,
                }],
                "an unconstrained domain endpoint must delegate the name first, got {targets:?}"
            );
        }

        // `Unsupported` from the front: resolve locally and retry each
        // literal candidate through the same front.
        let adapter = MasqueAdapter::new({
            let mut c = v4_only_config();
            c.server = "endpoint.example".into();
            c
        })
        .with_resolver(Arc::new(V6FirstResolver));
        let dialer = Arc::new(TargetCapturingDialer {
            targets: Mutex::new(Vec::new()),
            refuse_names: true,
        });
        let dialer_dyn: Arc<dyn TcpDialer> = Arc::<TargetCapturingDialer>::clone(&dialer);
        let _ = adapter.bind_via_dialer(&dialer_dyn).await;
        let targets = dialer.targets.lock().unwrap();
        assert!(
            matches!(targets.first(), Some(UdpTarget::Name { .. })),
            "the name attempt comes first, got {targets:?}"
        );
        assert!(
            targets[1..]
                .iter()
                .all(|target| matches!(target, UdpTarget::Addr(_))),
            "the fallback retries are literal, got {targets:?}"
        );
        assert_eq!(
            targets[1],
            UdpTarget::Addr(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443))
        );
    }

    /// A chained front that re-enters this same adapter must not join
    /// the round whose owner is waiting for that front association —
    /// that join is a control-plane cycle, not result sharing. The
    /// loop is rejected immediately; an independent concurrent dial in
    /// another task still joins and shares the round.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn chained_front_reentry_into_own_round_fails_fast() {
        struct LoopingDialer {
            adapter: Mutex<Option<std::sync::Weak<MasqueAdapter>>>,
        }
        #[async_trait::async_trait]
        impl TcpDialer for LoopingDialer {
            async fn dial(
                &self,
                _host: &str,
                _port: u16,
                _internal: bool,
            ) -> std::io::Result<Box<dyn meow_transport::Stream>> {
                Err(std::io::Error::other("tcp is unused by the loop fixture"))
            }
            async fn dial_udp_conn(
                &self,
                _remote: UdpTarget,
                _internal: bool,
            ) -> std::io::Result<Arc<dyn ProxyPacketConn>> {
                let adapter = self
                    .adapter
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .as_ref()
                    .and_then(std::sync::Weak::upgrade)
                    .expect("fixture adapter installed");
                let meta = Metadata {
                    network: Network::Udp,
                    dst_ip: Some(IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 20))),
                    dst_port: 53,
                    ..Default::default()
                };
                let Err(err) = adapter.dial_udp(&meta).await else {
                    panic!("the recursive dial must not establish")
                };
                Err(err.into_io_error("looping front"))
            }
        }

        let mut config = v4_only_config();
        config.server = "endpoint.example".into();
        config.handshake_timeout = Duration::from_millis(300);
        let dialer = Arc::new(LoopingDialer {
            adapter: Mutex::new(None),
        });
        let adapter = Arc::new(
            MasqueAdapter::new(config)
                .with_dialer(Arc::<LoopingDialer>::clone(&dialer) as Arc<dyn TcpDialer>),
        );
        *dialer
            .adapter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::downgrade(&adapter));

        let meta = Metadata {
            network: Network::Udp,
            dst_ip: Some(IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 10))),
            dst_port: 53,
            ..Default::default()
        };
        let started = StdInstant::now();
        let Err(err) = adapter.dial_udp(&meta).await else {
            panic!("the recursive front selection must not establish")
        };
        assert!(
            err.to_string()
                .contains("loops back into its own establishment round"),
            "the cycle must be identified explicitly, got {err:?}"
        );
        assert!(
            started.elapsed() < Duration::from_millis(250),
            "the cycle must fail before the establishment deadline, took {:?}",
            started.elapsed()
        );
    }

    /// Same-generation dials join the round before endpoint preparation:
    /// even while the owner's DNS wait is still parked, a concurrent dial
    /// must not start a second resolution/preparation path of its own.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_dials_share_preparation_round() {
        struct CountingPendingResolver {
            calls: std::sync::atomic::AtomicUsize,
        }
        #[async_trait::async_trait]
        impl HostResolver for CountingPendingResolver {
            async fn resolve(&self, _host: &str) -> std::io::Result<IpAddr> {
                std::future::pending().await
            }
            async fn resolve_all(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
                self.calls
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                std::future::pending().await
            }
        }

        let mut config = v4_only_config();
        config.server = "endpoint.example".into();
        let resolver = Arc::new(CountingPendingResolver {
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let adapter = Arc::new(
            MasqueAdapter::new(config)
                .with_resolver(Arc::clone(&resolver) as Arc<dyn HostResolver>),
        );
        let meta = Metadata {
            network: Network::Tcp,
            host: "203.0.113.10".into(),
            dst_ip: Some(IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 10))),
            dst_port: 443,
            ..Default::default()
        };
        let mut tasks = Vec::new();
        for _ in 0..2 {
            let adapter = Arc::clone(&adapter);
            let meta = meta.clone();
            tasks.push(tokio::spawn(async move { adapter.dial_tcp(&meta).await }));
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            resolver.calls.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "the second same-generation dial must join, not prepare independently"
        );
        adapter.reset_sessions();
        for task in tasks {
            let result = tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .expect("reset releases both waiters")
                .expect("dial task joins");
            assert!(result.is_err(), "the reset generation cannot dial");
        }
    }

    /// Dropping the round owner must resolve joined waiters as
    /// cancellation without writing the network-failure cache: the owner
    /// vanished before adjudication, so a later dial gets a fresh round
    /// rather than inheriting a spurious backoff.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropped_round_owner_cancels_joined_waiters_without_cache_poisoning() {
        struct CountingPendingResolver {
            calls: std::sync::atomic::AtomicUsize,
        }
        #[async_trait::async_trait]
        impl HostResolver for CountingPendingResolver {
            async fn resolve(&self, _host: &str) -> std::io::Result<IpAddr> {
                std::future::pending().await
            }
            async fn resolve_all(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
                self.calls
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                std::future::pending().await
            }
        }

        let mut config = v4_only_config();
        config.server = "endpoint.example".into();
        let resolver = Arc::new(CountingPendingResolver {
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let adapter = Arc::new(
            MasqueAdapter::new(config)
                .with_resolver(Arc::clone(&resolver) as Arc<dyn HostResolver>),
        );
        let meta = Metadata {
            network: Network::Tcp,
            host: "203.0.113.10".into(),
            dst_ip: Some(IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 10))),
            dst_port: 443,
            ..Default::default()
        };
        let owner = {
            let adapter = Arc::clone(&adapter);
            let meta = meta.clone();
            tokio::spawn(async move { adapter.dial_tcp(&meta).await })
        };
        tokio::time::sleep(Duration::from_millis(40)).await;
        let joiner = {
            let adapter = Arc::clone(&adapter);
            let meta = meta.clone();
            tokio::spawn(async move { adapter.dial_tcp(&meta).await })
        };
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(
            resolver.calls.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "the joiner must be attached to the owner's preparation round"
        );

        owner.abort();
        let err = tokio::time::timeout(Duration::from_secs(1), joiner)
            .await
            .expect("owner cancellation must release the joined waiter")
            .expect("joiner task joins");
        let Err(err) = err else {
            panic!("a cancelled round cannot establish")
        };
        assert!(
            err.to_string().contains("cancelled"),
            "joined waiter observes cancellation, got {err:?}"
        );
        assert!(
            adapter.cached_failure().is_none(),
            "owner cancellation must not write network backoff"
        );

        let later = {
            let adapter = Arc::clone(&adapter);
            tokio::spawn(async move { adapter.dial_tcp(&meta).await })
        };
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(
            resolver.calls.load(std::sync::atomic::Ordering::Relaxed),
            2,
            "a later dial starts a fresh round rather than inheriting cancellation"
        );
        later.abort();
    }

    /// Round-robin front groups must not reselect between the Name-first
    /// association and its `Unsupported` literal retry: both are one
    /// front lease. The first leaf refuses names and accepts literals;
    /// the second would accept the literal if the group advanced.
    #[tokio::test]
    async fn chained_literal_fallback_replays_the_same_front_member() {
        use meow_common::{DelayHistory, Proxy, ProxyHealth};

        struct IdlePacketConn;
        #[async_trait::async_trait]
        impl ProxyPacketConn for IdlePacketConn {
            async fn read_packet(&self, _buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
                std::future::pending().await
            }
            async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> Result<usize> {
                Ok(buf.len())
            }
            fn local_addr(&self) -> Result<SocketAddr> {
                Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345))
            }
            fn close(&self) -> Result<()> {
                Ok(())
            }
        }

        struct LeaseLeaf {
            name: String,
            health: ProxyHealth,
            seen: Mutex<Vec<String>>,
        }
        #[async_trait::async_trait]
        impl ProxyAdapter for LeaseLeaf {
            fn name(&self) -> &str {
                &self.name
            }
            fn adapter_type(&self) -> AdapterType {
                if self.name == "DIRECT" {
                    AdapterType::Direct
                } else {
                    AdapterType::Trojan
                }
            }
            fn addr(&self) -> &str {
                "front.invalid:443"
            }
            fn support_udp(&self) -> bool {
                true
            }
            async fn dial_tcp(&self, _metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
                Err(MeowError::NotSupported("no tcp in lease leaf".into()))
            }
            async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
                if !metadata.host.is_empty() {
                    self.seen
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(format!("name:{}", metadata.host));
                    return Err(MeowError::NotSupported(
                        "front cannot carry domain UDP targets".into(),
                    ));
                }
                self.seen
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(format!(
                        "addr:{}",
                        metadata.dst_ip.expect("literal fallback carries dst_ip")
                    ));
                Ok(Box::new(IdlePacketConn))
            }
            fn health(&self) -> &ProxyHealth {
                &self.health
            }
        }
        impl Proxy for LeaseLeaf {
            fn alive(&self) -> bool {
                self.health.alive()
            }
            fn alive_for_url(&self, _url: &str) -> bool {
                self.health.alive()
            }
            fn last_delay(&self) -> u16 {
                1
            }
            fn last_delay_for_url(&self, _url: &str) -> u16 {
                1
            }
            fn delay_history(&self) -> Vec<DelayHistory> {
                Vec::new()
            }
        }
        fn leaf(name: &str) -> Arc<LeaseLeaf> {
            Arc::new(LeaseLeaf {
                name: name.into(),
                health: ProxyHealth::new(),
                seen: Mutex::new(Vec::new()),
            })
        }

        let a = leaf("A");
        let b = leaf("B");
        let group: Arc<dyn meow_common::Proxy> = Arc::new(crate::LoadBalanceGroup::new(
            "front",
            vec![
                Arc::clone(&a) as Arc<dyn meow_common::Proxy>,
                Arc::clone(&b) as Arc<dyn meow_common::Proxy>,
            ],
            crate::LbStrategy::RoundRobin,
        ));
        let registry = crate::dialer::ProxyRegistry::default();
        registry.publish(Arc::new(std::collections::HashMap::from([(
            smol_str::SmolStr::from("front"),
            group,
        )])));
        let dialer: Arc<dyn TcpDialer> = Arc::new(crate::dialer::NamedProxyDialer::new(
            crate::dialer::DialerTarget::new("front", &registry),
        ));
        let mut config = v4_only_config();
        config.server = "endpoint.example".into();
        struct LeaseEndpointResolver;
        #[async_trait::async_trait]
        impl HostResolver for LeaseEndpointResolver {
            async fn resolve(&self, _host: &str) -> std::io::Result<IpAddr> {
                Ok(IpAddr::V4(Ipv4Addr::LOCALHOST))
            }
            async fn resolve_all(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
                Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
            }
        }
        let adapter = MasqueAdapter::new(config).with_resolver(Arc::new(LeaseEndpointResolver));
        let _ = adapter
            .bind_via_dialer(&dialer)
            .await
            .expect("the literal fallback through the pinned member succeeds");
        assert_eq!(
            a.seen.lock().unwrap().as_slice(),
            ["name:endpoint.example", "addr:127.0.0.1"],
            "the literal retry must replay the member that refused Name"
        );
        assert!(
            b.seen.lock().unwrap().is_empty(),
            "round-robin must not advance to B inside one front lease"
        );

        // A separate preparation round is a fresh lease: round-robin may
        // legitimately move to B there.
        let _ = adapter.bind_via_dialer(&dialer).await;
        assert!(
            !b.seen.lock().unwrap().is_empty(),
            "the next lease must be free to use the next round-robin member"
        );

        // Provider replacement is instance substitution, not a rename.
        // Swap the slot after the Name refusal but before local DNS
        // answers: the in-flight literal must still reach the old Arc,
        // while the next fresh lease sees the replacement.
        let old_a = leaf("A");
        let new_a = leaf("A");
        let slot: meow_common::ProviderSlot =
            Arc::new(parking_lot::RwLock::new(vec![
                Arc::clone(&old_a) as Arc<dyn meow_common::Proxy>
            ]));
        let provider_group: Arc<dyn meow_common::Proxy> =
            Arc::new(crate::LoadBalanceGroup::new_with_providers(
                "provider-front",
                vec![],
                crate::LbStrategy::RoundRobin,
                vec![Arc::clone(&slot)],
            ));
        registry.publish(Arc::new(std::collections::HashMap::from([(
            smol_str::SmolStr::from("provider-front"),
            provider_group,
        )])));
        struct ReplacingResolver {
            slot: meow_common::ProviderSlot,
            replacement: Arc<LeaseLeaf>,
        }
        #[async_trait::async_trait]
        impl HostResolver for ReplacingResolver {
            async fn resolve(&self, _host: &str) -> std::io::Result<IpAddr> {
                Ok(IpAddr::V4(Ipv4Addr::LOCALHOST))
            }
            async fn resolve_all(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
                *self.slot.write() =
                    vec![Arc::clone(&self.replacement) as Arc<dyn meow_common::Proxy>];
                Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
            }
        }
        let provider_dialer: Arc<dyn TcpDialer> = Arc::new(crate::dialer::NamedProxyDialer::new(
            crate::dialer::DialerTarget::new("provider-front", &registry),
        ));
        let mut provider_config = v4_only_config();
        provider_config.server = "endpoint.example".into();
        let provider_adapter =
            MasqueAdapter::new(provider_config).with_resolver(Arc::new(ReplacingResolver {
                slot: Arc::clone(&slot),
                replacement: Arc::clone(&new_a),
            }));
        let _ = provider_adapter
            .bind_via_dialer(&provider_dialer)
            .await
            .expect("the leased provider member remains usable after replacement");
        assert_eq!(
            old_a.seen.lock().unwrap().as_slice(),
            ["name:endpoint.example", "addr:127.0.0.1"],
            "the in-flight lease pins the replaced member instance"
        );
        assert!(
            new_a.seen.lock().unwrap().is_empty(),
            "the replacement must not join an already committed lease"
        );
        let _ = provider_adapter.bind_via_dialer(&provider_dialer).await;
        assert!(
            !new_a.seen.lock().unwrap().is_empty(),
            "a fresh lease observes the provider replacement"
        );

        // Relay splices a group through `unwrap_proxy` and then dials the
        // leaf directly, bypassing `LoadBalanceGroup::dial_udp`; the lease
        // therefore has to capture the real UDP unwrap pick too.
        let relay_a = leaf("RA");
        let relay_b = leaf("RB");
        let relay_lb: Arc<dyn meow_common::Proxy> = Arc::new(crate::LoadBalanceGroup::new(
            "relay-lb",
            vec![
                Arc::clone(&relay_a) as Arc<dyn meow_common::Proxy>,
                Arc::clone(&relay_b) as Arc<dyn meow_common::Proxy>,
            ],
            crate::LbStrategy::RoundRobin,
        ));
        let direct: Arc<dyn meow_common::Proxy> = leaf("DIRECT");
        let relay: Arc<dyn meow_common::Proxy> = Arc::new(crate::RelayGroup::new(
            "relay-front",
            vec![direct, relay_lb],
        ));
        registry.publish(Arc::new(std::collections::HashMap::from([(
            smol_str::SmolStr::from("relay-front"),
            relay,
        )])));
        let relay_dialer: Arc<dyn TcpDialer> = Arc::new(crate::dialer::NamedProxyDialer::new(
            crate::dialer::DialerTarget::new("relay-front", &registry),
        ));
        let mut relay_config = v4_only_config();
        relay_config.server = "endpoint.example".into();
        let relay_adapter =
            MasqueAdapter::new(relay_config).with_resolver(Arc::new(LeaseEndpointResolver));
        let _ = relay_adapter
            .bind_via_dialer(&relay_dialer)
            .await
            .expect("relay exit literal fallback succeeds");
        assert_eq!(
            relay_a.seen.lock().unwrap().as_slice(),
            ["name:endpoint.example", "addr:127.0.0.1"],
            "relay unwrap replay must keep the literal retry on the first exit"
        );
        assert!(
            relay_b.seen.lock().unwrap().is_empty(),
            "a relay-spliced round-robin group must not advance inside the lease"
        );
    }

    /// Spec §4: reset terminates even a dial still inside endpoint
    /// preparation. The waiter must wake with a terminal reset error;
    /// the old generation cannot keep preparation alive behind it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reset_releases_preparation_waiters() {
        let mut config = v4_only_config();
        config.server = "endpoint.example".into();
        let adapter = Arc::new(MasqueAdapter::new(config).with_resolver(Arc::new(PendingResolver)));
        let meta = Metadata {
            network: Network::Tcp,
            host: "203.0.113.10".into(),
            dst_ip: Some(IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 10))),
            dst_port: 443,
            ..Default::default()
        };
        let dialing = {
            let adapter = Arc::clone(&adapter);
            tokio::spawn(async move { adapter.dial_tcp(&meta).await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        adapter.reset_sessions();
        let result = tokio::time::timeout(Duration::from_secs(1), dialing)
            .await
            .expect("reset must release the preparing waiter")
            .expect("dial task joins");
        let err = result.err().expect("the reset dial cannot succeed");
        assert!(
            err.to_string().contains("reset"),
            "the waiter must receive the reset outcome, got {err:?}"
        );
    }

    /// Spec §7: a v4-only node resolving a dual answer in `AAAA, A`
    /// order must select the `A` — the old head-first logic rejected
    /// the reachable target as a family mismatch.
    #[tokio::test]
    async fn dns_selection_filters_to_effective_families() {
        let cell = meow_dns::new_dns_outbound_cell();
        *cell.write() = Some(meow_dns::new_resolver_slot(Arc::new(hosts_resolver_ips(
            "dual.example",
            vec![
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            ],
        ))));
        let adapter = MasqueAdapter::new(v4_only_config()).with_destination_dns_cell(cell);
        let meta = Metadata {
            network: Network::Tcp,
            host: "dual.example".into(),
            dst_ip: None,
            dst_port: 443,
            ..Default::default()
        };
        let addr = adapter
            .resolve_destination(&meta, true, false)
            .await
            .expect("the A answer is reachable for a v4-only node");
        assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    }

    fn poll_once<T>(
        future: &mut std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + '_>>,
    ) -> std::task::Poll<T> {
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        future.as_mut().poll(&mut cx)
    }

    /// The exact pre-first-poll interleaving: the owner has registered
    /// its candidate, the driver task exists but has never run, and the
    /// owner future is then destroyed. Cancellation must still reach the
    /// driver's unified teardown and complete the successor write barrier.
    #[tokio::test(flavor = "current_thread")]
    async fn owner_drop_before_driver_first_poll_completes_retired_write_barrier() {
        let adapter = MasqueAdapter::new(v4_only_config());
        let mut future: std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Arc<SessionHandle>>> + Send + '_>,
        > = Box::pin(adapter.ensure_session());
        for _ in 0..16 {
            assert!(
                poll_once(&mut future).is_pending(),
                "the owner must still be awaiting the unpolled candidate"
            );
            if adapter
                .state
                .lock()
                .unwrap()
                .round
                .as_ref()
                .and_then(|round| round.candidate.lock().unwrap().clone())
                .is_some()
            {
                break;
            }
        }
        assert!(
            adapter
                .state
                .lock()
                .unwrap()
                .round
                .as_ref()
                .and_then(|round| round.candidate.lock().unwrap().clone())
                .is_some(),
            "the owner future must reach candidate registration before it is dropped"
        );
        drop(future);

        let retired = {
            let guard = adapter.state.lock().unwrap();
            guard.retired_candidates.clone()
        };
        assert_eq!(
            retired.len(),
            1,
            "owner loss must move the unpolled candidate into the shared retired set"
        );
        tokio::time::timeout(Duration::from_millis(250), retired[0].quiesced())
            .await
            .expect("first-poll cancellation must still complete the write-stop barrier");
    }

    /// Removing a dead published session is a state transition too: a
    /// terminal verdict is not wire silence, so the unstopped session must
    /// remain in the shared retired set for the next establishment.
    #[tokio::test(flavor = "current_thread")]
    async fn harvesting_dead_session_retires_unstopped_write_barrier() {
        let adapter = MasqueAdapter::new(v4_only_config());
        let (tx, _rx) = mpsc::channel(1);
        let verdict = ExitVerdict::default();
        verdict.mark(ExitClass::Network);
        adapter.state.lock().unwrap().session = Some(Arc::new(SessionHandle {
            tx,
            task: None,
            verdict,
            gen: 0,
            mtu_key: None,
        }));
        let mut future: std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Arc<SessionHandle>>> + Send + '_>,
        > = Box::pin(adapter.ensure_session());
        let _ = poll_once(&mut future);
        drop(future);

        assert!(
            !adapter.state.lock().unwrap().retired_candidates.is_empty(),
            "ordinary removal of a dead published session must preserve its write-stop barrier"
        );
    }

    /// A published session that reached Ready and then dies from protocol
    /// input is proven-then-lost state: harvest must not install even a
    /// deterministic terminal refusal into the failure cache.
    #[test]
    fn post_ready_terminal_dead_session_does_not_cache_failure() {
        let adapter = MasqueAdapter::new(v4_only_config());
        let (tx, _rx) = mpsc::channel(1);
        let verdict = ExitVerdict::default();
        verdict.mark_ready(true, false);
        verdict.publish_terminal_evidence(ExitClass::Incompatible, None, None);
        let handle = SessionHandle {
            tx,
            task: None,
            verdict,
            gen: 0,
            mtu_key: None,
        };
        adapter.note_dead_session(&handle);
        assert!(
            adapter.state.lock().unwrap().failure.is_none(),
            "proven-then-lost sessions redial without an establishment failure cache"
        );
    }

    /// Reset must move both the active round's candidate and the published
    /// session into the same retired barrier set. A later owner drop is only
    /// a duplicate, generation-stale notification.
    #[test]
    fn reset_retires_active_candidate_and_published_session() {
        let adapter = MasqueAdapter::new(v4_only_config());
        let round = DialRound::new();
        round
            .candidate
            .lock()
            .unwrap()
            .replace(ExitVerdict::default());
        let (tx, _rx) = mpsc::channel(1);
        let session_verdict = ExitVerdict::default();
        session_verdict.mark_ready(true, false);
        session_verdict.mark(ExitClass::Network);
        {
            let mut guard = adapter.state.lock().unwrap();
            guard.round = Some(round);
            guard.session = Some(Arc::new(SessionHandle {
                tx,
                task: None,
                verdict: session_verdict,
                gen: 0,
                mtu_key: None,
            }));
        }

        adapter.reset_sessions();

        assert_eq!(
            adapter.state.lock().unwrap().retired_candidates.len(),
            2,
            "reset must preserve both unstopped write barriers"
        );
    }

    /// A candidate that was timely Ready but lost its write end before
    /// publication re-enters terminal adjudication as endpoint/network
    /// evidence. It must not escape the round as a generic proxy error.
    #[test]
    fn install_liveness_failure_reenters_terminal_candidate_state() {
        let verdict = ExitVerdict::default();
        verdict.mark(ExitClass::Network);
        assert!(matches!(
            install_liveness_outcome(&verdict),
            AttemptOutcome::Terminal(ExitClass::Network)
        ));

        let unspecified = ExitVerdict::default();
        assert!(matches!(
            install_liveness_outcome(&unspecified),
            AttemptOutcome::Terminal(ExitClass::Network)
        ));
    }

    /// A candidate that reached Ready inside its budget but then lost its
    /// endpoint after that budget remains a post-Ready liveness failure, not
    /// an establishment timeout. The persistent Ready edge is what lets the
    /// owner recover that causality after missing the brief publication.
    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn timely_ready_then_postdeadline_death_uses_liveness_outcome() {
        let adapter = MasqueAdapter::new(v4_only_config());
        let verdict = ExitVerdict::default();
        let mut gen_rx = adapter.session_gen.subscribe();
        let ready_at = StdInstant::now();
        let deadline = ready_at + Duration::from_millis(10);
        verdict.mark_ready_at(true, false, ready_at);
        std::thread::sleep(Duration::from_millis(20));
        verdict.record_io_error(std::io::Error::from_raw_os_error(libc::ECONNREFUSED));
        verdict.mark(ExitClass::Network);

        let outcome = adapter
            .await_attempt(&verdict, &mut gen_rx, 0, deadline)
            .await;
        assert!(
            matches!(outcome, AttemptOutcome::Terminal(ExitClass::Network)),
            "timely Ready plus later death must re-enter terminal liveness adjudication"
        );
    }

    /// A terminal write error is owner-visible evidence before any driver
    /// pass consumes feedback. In particular ECONNREFUSED must keep its
    /// errno instead of being replaced by the candidate's ordinary timeout.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn timeout_adjudication_reads_terminal_pump_evidence_directly() {
        use meow_transport::datagram::SocketIo;

        struct RefusingConn;

        #[async_trait::async_trait]
        impl meow_common::ProxyPacketConn for RefusingConn {
            async fn read_packet(
                &self,
                _buf: &mut [u8],
            ) -> meow_common::Result<(usize, SocketAddr)> {
                std::future::pending().await
            }
            async fn write_packet(
                &self,
                _buf: &[u8],
                _addr: &SocketAddr,
            ) -> meow_common::Result<usize> {
                Err(std::io::Error::from_raw_os_error(libc::ECONNREFUSED).into())
            }
            fn local_addr(&self) -> meow_common::Result<SocketAddr> {
                Ok("10.0.0.2:7777".parse().unwrap())
            }
            fn close(&self) -> meow_common::Result<()> {
                Ok(())
            }
        }

        let adapter = MasqueAdapter::new(v4_only_config());
        let remote: SocketAddr = "10.0.0.1:7777".parse().unwrap();
        let conn: Arc<dyn meow_common::ProxyPacketConn> = Arc::new(RefusingConn);
        let mut socket =
            PacketConnSocket::new_source_filtered(conn, remote, UdpTarget::Addr(remote));
        futures::future::poll_fn(|cx| socket.poll_send(cx, b"x"))
            .await
            .expect("the first terminal write is accepted into the async pump");
        let evidence = socket
            .send_error_evidence()
            .expect("the async write pump owns direct evidence");
        let stop = socket
            .write_stop()
            .expect("the async bridge has a write pump");
        tokio::time::timeout(Duration::from_secs(2), stop.wait())
            .await
            .expect("terminal write stops the pump");

        let verdict = ExitVerdict::default();
        verdict.attach_send_error_evidence(evidence);
        match adapter.timeout_attempt_failure(&verdict, StdInstant::now()) {
            FailureKind::Io { errno, .. } => assert_eq!(errno, Some(libc::ECONNREFUSED)),
            _ => panic!("timely terminal ECONNREFUSED must stay typed I/O evidence"),
        }
    }

    /// Timeout adjudication reads pump-owned local-resource evidence
    /// directly. No driver flush or feedback-queue consumption needs to run
    /// before the owner can preserve ENOBUFS for group-health exemption.
    #[cfg(unix)]
    #[test]
    fn timeout_adjudication_reads_pump_evidence_directly() {
        let adapter = MasqueAdapter::new(v4_only_config());
        let verdict = ExitVerdict::default();
        let evidence = meow_transport::datagram::SocketSendErrorEvidence::default();
        evidence.record(
            std::io::Error::from_raw_os_error(libc::ENOBUFS),
            false,
            true,
        );
        verdict.attach_send_error_evidence(evidence);

        match adapter.timeout_attempt_failure(&verdict, StdInstant::now()) {
            FailureKind::Io { errno, .. } => assert_eq!(errno, Some(libc::ENOBUFS)),
            _ => panic!("timely ENOBUFS must stay typed I/O evidence"),
        }
    }

    /// A probe-sized EMSGSIZE is recoverable path feedback, not local
    /// pressure. It must not occupy the only recoverable-evidence slot so
    /// completely that a later ENOBUFS — the outcome that exempts local
    /// resource exhaustion from group-health blame — is invisible at expiry.
    #[cfg(unix)]
    #[test]
    fn timeout_adjudication_preserves_local_pressure_after_size_feedback() {
        let adapter = MasqueAdapter::new(v4_only_config());
        let verdict = ExitVerdict::default();
        let evidence = meow_transport::datagram::SocketSendErrorEvidence::default();
        evidence.record(
            std::io::Error::from_raw_os_error(libc::EMSGSIZE),
            false,
            false,
        );
        evidence.record(
            std::io::Error::from_raw_os_error(libc::ENOBUFS),
            false,
            true,
        );
        verdict.attach_send_error_evidence(evidence);

        match adapter.timeout_attempt_failure(&verdict, StdInstant::now()) {
            FailureKind::Io {
                errno, local_limit, ..
            } => {
                assert_eq!(errno, Some(libc::ENOBUFS));
                assert!(local_limit);
            }
            _ => panic!("ENOBUFS after EMSGSIZE must stay typed local pressure"),
        }
    }

    /// Candidate deadlines derive from one clock reading. The first of two
    /// candidates receives half the remaining round, while a sole or second
    /// candidate uses the round end directly rather than re-adding a budget
    /// to a later `now`.
    #[test]
    fn candidate_deadline_uses_one_capture_and_round_end() {
        let captured = StdInstant::now();
        let round_deadline = captured + Duration::from_millis(900);
        assert_eq!(
            candidate_attempt_deadline(round_deadline, captured, true),
            captured + Duration::from_millis(450)
        );
        assert_eq!(
            candidate_attempt_deadline(round_deadline, captured, false),
            round_deadline
        );
    }

    /// The owner can be preempted after consuming a pre-Ready view while
    /// another worker commits Ready inside the budget. Timeout adjudication
    /// must re-read the committed establishment state at the expiry boundary
    /// instead of sealing the stale pre-Ready view.
    #[tokio::test(flavor = "current_thread")]
    async fn ready_committed_during_owner_preemption_survives_expiry() {
        let adapter = MasqueAdapter::new(v4_only_config());
        let verdict = ExitVerdict::default();
        let mut gen_rx = adapter.session_gen.subscribe();
        let ready_at = StdInstant::now();
        let deadline = ready_at + Duration::from_millis(20);
        let publisher = verdict.clone();
        ATTEMPT_SNAPSHOT_TEST_HOOK.with(|cell| {
            *cell.borrow_mut() = Some(Box::new(move || {
                publisher.mark_ready_at(true, false, ready_at);
                std::thread::sleep(Duration::from_millis(40));
            }));
        });
        let mut future = Box::pin(adapter.await_attempt(&verdict, &mut gen_rx, 0, deadline));
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);

        assert!(matches!(
            future.as_mut().poll(&mut cx),
            std::task::Poll::Ready(AttemptOutcome::Ready)
        ));
    }

    /// Readiness visible only after the first candidate's half-budget is
    /// not eligible merely because the waiter woke late. The timestamp of
    /// the Ready edge, not the waiter's resume time, decides.
    #[tokio::test(flavor = "current_thread")]
    async fn late_ready_after_attempt_deadline_is_not_eligible() {
        let adapter = MasqueAdapter::new(v4_only_config());
        let verdict = ExitVerdict::default();
        let mut gen_rx = adapter.session_gen.subscribe();
        let deadline = StdInstant::now() + Duration::from_millis(10);
        let mut future = Box::pin(adapter.await_attempt(&verdict, &mut gen_rx, 0, deadline));
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        assert!(future.as_mut().poll(&mut cx).is_pending());
        std::thread::sleep(Duration::from_millis(20));
        verdict.mark_ready(true, false);
        assert!(matches!(
            future.as_mut().poll(&mut cx),
            std::task::Poll::Ready(AttemptOutcome::TimedOut)
        ));
    }

    /// A producer paused after choosing its Ready time but before committing
    /// the result must not expose an empty snapshot to deadline adjudication.
    /// The effective timestamp and the commit have to be one critical section:
    /// either the owner seals first (making the sample late), or it blocks on
    /// the same mutex and observes Ready after the producer is released.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ready_commit_in_progress_cannot_be_split_by_expiry() {
        let adapter = Arc::new(MasqueAdapter::new(v4_only_config()));
        let verdict = ExitVerdict::default();
        let deadline = StdInstant::now() + Duration::from_millis(80);
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let publisher = verdict.clone();
        let producer = std::thread::spawn(move || {
            super::super::driver::install_ready_commit_test_hook(Box::new(move || {
                let _ = entered_tx.send(());
                let _ = release_rx.recv();
            }));
            publisher.mark_ready(true, false);
        });
        entered_rx
            .await
            .expect("producer enters the Ready commit pause");

        let mut gen_rx = adapter.session_gen.subscribe();
        let owner_adapter = Arc::clone(&adapter);
        let owner_verdict = verdict.clone();
        let owner = tokio::spawn(async move {
            owner_adapter
                .await_attempt(&owner_verdict, &mut gen_rx, 0, deadline)
                .await
        });

        while StdInstant::now() < deadline + Duration::from_millis(30) {
            std::thread::sleep(Duration::from_millis(1));
        }
        let _ = release_tx.send(());
        let outcome = tokio::time::timeout(Duration::from_secs(2), owner)
            .await
            .expect("owner adjudication joins")
            .expect("owner task does not panic");
        producer
            .join()
            .expect("producer finishes Ready publication");
        assert!(
            matches!(outcome, AttemptOutcome::Ready),
            "a pre-deadline Ready commit in progress must not become a timeout"
        );
    }

    /// A late terminal refusal is likewise ineligible: it must not install
    /// a permanent HTTP/auth result after the first candidate's budget.
    #[tokio::test(flavor = "current_thread")]
    async fn late_terminal_after_attempt_deadline_is_not_eligible() {
        let adapter = MasqueAdapter::new(v4_only_config());
        let verdict = ExitVerdict::default();
        let mut gen_rx = adapter.session_gen.subscribe();
        let deadline = StdInstant::now() + Duration::from_millis(10);
        let mut future = Box::pin(adapter.await_attempt(&verdict, &mut gen_rx, 0, deadline));
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        assert!(future.as_mut().poll(&mut cx).is_pending());
        std::thread::sleep(Duration::from_millis(20));
        verdict.mark(ExitClass::Auth);
        assert!(matches!(
            future.as_mut().poll(&mut cx),
            std::task::Poll::Ready(AttemptOutcome::TimedOut)
        ));
    }

    /// Once owner adjudication seals expiry, protocol truth that arrives
    /// afterwards is diagnostic only. In particular a late 501 cannot
    /// retroactively occupy the terminal snapshot and disable endpoint
    /// fallback after the owner has already correctly settled timeout.
    #[tokio::test(flavor = "current_thread")]
    async fn sealed_expiry_keeps_late_terminal_evidence_diagnostic() {
        let adapter = MasqueAdapter::new(v4_only_config());
        let verdict = ExitVerdict::default();
        let mut gen_rx = adapter.session_gen.subscribe();
        let deadline = StdInstant::now() + Duration::from_millis(5);
        let outcome = adapter
            .await_attempt(&verdict, &mut gen_rx, 0, deadline)
            .await;
        assert!(matches!(outcome, AttemptOutcome::TimedOut));

        verdict.publish_terminal_evidence(ExitClass::Incompatible, Some(501), Some(deadline));
        let evidence = verdict
            .terminal_evidence()
            .expect("owner expiry must seal the establishment outcome");
        assert_eq!(evidence.class, ExitClass::Network);
        assert_eq!(evidence.http_status, None);
    }
}
