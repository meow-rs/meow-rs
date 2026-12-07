//! Dynamically discovered operating-network DNS endpoints for the explicit
//! `system` upstream.

use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use ipnet::IpNet;
use meow_common::{system_dns_state_snapshot, SystemDnsStateSnapshot};
use tokio::sync::{broadcast, Mutex};

pub(crate) const SYSTEM_DNS_PORT: u16 = 53;
pub(crate) const SUCCESS_TTL: Duration = Duration::from_secs(30);
pub(crate) const FAILURE_BACKOFF: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct SystemDnsServer {
    pub(crate) ip: IpAddr,
    /// Numeric interface scope for scoped IPv6 endpoints. `IpAddr` cannot
    /// carry a zone, so the scope must survive discovery separately.
    pub(crate) scope_id: u32,
    /// Production sources always use 53. The field exists so injected test
    /// sources can exercise the real wire path on unprivileged loopback ports.
    pub(crate) port: u16,
}

impl SystemDnsServer {
    #[cfg(any(
        test,
        target_os = "macos",
        all(target_os = "linux", not(target_env = "ohos"))
    ))]
    pub(crate) fn new(ip: IpAddr) -> Self {
        Self {
            ip,
            scope_id: 0,
            port: SYSTEM_DNS_PORT,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    pub(crate) fn socket_addr(self) -> SocketAddr {
        match self.ip.to_canonical() {
            IpAddr::V4(ip) => SocketAddr::new(ip.into(), self.port),
            IpAddr::V6(ip) => SocketAddr::V6(SocketAddrV6::new(ip, self.port, 0, self.scope_id)),
        }
    }

    fn canonical_ip(self) -> IpAddr {
        self.ip.to_canonical()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct SystemDnsRead {
    pub(crate) servers: Vec<SystemDnsServer>,
    /// Remaining DHCP lease validity when the source knows it. Discovery
    /// freshness is capped by this value.
    pub(crate) lease_valid_for: Option<Duration>,
}

#[derive(Clone, Debug, thiserror::Error)]
pub(crate) enum SystemDnsError {
    #[error("no usable system DNS endpoint ({0})")]
    Empty(Arc<str>),
    #[error("system DNS discovery failed: {0}")]
    Read(Arc<str>),
    #[cfg_attr(
        not(all(target_os = "linux", not(target_env = "ohos"))),
        allow(dead_code)
    )]
    #[error("system DNS discovery failed: {0}")]
    Io(Arc<io::Error>),
    #[error("system DNS state changed during discovery")]
    Stale,
}

impl SystemDnsError {
    fn read(err: impl std::fmt::Display) -> Self {
        Self::Read(Arc::from(err.to_string()))
    }

    #[cfg_attr(
        not(all(target_os = "linux", not(target_env = "ohos"))),
        allow(dead_code)
    )]
    pub(crate) fn io(err: io::Error) -> Self {
        Self::Io(Arc::new(err))
    }
}

pub(crate) trait SystemDnsBackend: Send + Sync {
    fn discover(&self, state: &SystemDnsStateSnapshot) -> Result<SystemDnsRead, SystemDnsError>;
}

pub(crate) trait MonoClock: Send + Sync {
    fn now(&self) -> Instant;
}

struct RealClock;
impl MonoClock for RealClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// Private addresses belonging to one resolver generation. Unlike the
/// process-wide owner registry, these exist before the candidate is accepted
/// (fake-IP pools are installed only at the end of a successful build), so
/// they travel with the System source instead of mutating the online view.
///
/// `prior_fake_ip_nets` are needed only while the candidate is being built:
/// they describe pools owned by the generation still online. Commit calls
/// [`SystemDnsContext::activate`], which retires that half while retaining
/// the candidate's own pools for the life of the new generation.
#[derive(Debug, Default)]
pub(crate) struct SystemDnsScope {
    fake_ip_nets: Vec<IpNet>,
    prior_fake_ip_nets: Vec<IpNet>,
    listeners: Vec<SocketAddr>,
    version: u64,
    activated: bool,
    /// Process-wide owner installed only when the candidate commits. Keeping
    /// it in the scope ties the exclusion to every retained System client of
    /// exactly this generation, while a rejected candidate never publishes.
    active_fake_ip_registration: Option<meow_common::SystemDnsRegistration>,
}

type SharedSystemDnsScope = Arc<parking_lot::RwLock<SystemDnsScope>>;

/// Opaque per-configuration System source handle. Clones share one discovery
/// cache; separate configurations do not publish their pending fake-IP or
/// listen addresses to each other.
#[derive(Clone)]
pub struct SystemDnsContext {
    inner: Arc<SystemDns>,
    process_registry: bool,
    /// Online generation this candidate replaces. Activation, not object
    /// lifetime, transfers ownership of the predecessor's process-wide
    /// fake-IP registration; startup code may retain the old resolver object
    /// without retaining its filtering authority.
    predecessor_scope: Option<std::sync::Weak<parking_lot::RwLock<SystemDnsScope>>>,
}

impl SystemDnsContext {
    pub fn production() -> Self {
        Self {
            inner: SystemDns::production(),
            process_registry: true,
            predecessor_scope: None,
        }
    }

    pub fn scoped(fake_ip_nets: Vec<IpNet>, listeners: Vec<SocketAddr>) -> Self {
        Self::scoped_with_prior(fake_ip_nets, Vec::new(), listeners)
    }

    /// Candidate-generation variant. `prior_fake_ip_nets` are private only
    /// until commit activation; keeping them immutable would exclude the old
    /// pool for the whole life of a generation that may have disabled
    /// fake-IP altogether.
    pub fn scoped_with_prior(
        fake_ip_nets: Vec<IpNet>,
        prior_fake_ip_nets: Vec<IpNet>,
        listeners: Vec<SocketAddr>,
    ) -> Self {
        let scope = Arc::new(parking_lot::RwLock::new(SystemDnsScope {
            fake_ip_nets,
            prior_fake_ip_nets,
            listeners,
            version: 0,
            activated: false,
            active_fake_ip_registration: None,
        }));
        Self {
            inner: Arc::new(SystemDns::with_scope(
                default_backend(),
                Arc::new(RealClock),
                scope,
            )),
            process_registry: false,
            predecessor_scope: None,
        }
    }

    /// Build the candidate that will replace `predecessor`. The predecessor
    /// link is deliberately weak: it is an ownership-transfer edge for one
    /// commit, not a reason to keep the old resolver generation alive.
    pub fn scoped_replacing(
        fake_ip_nets: Vec<IpNet>,
        prior_fake_ip_nets: Vec<IpNet>,
        listeners: Vec<SocketAddr>,
        predecessor: &SystemDnsContext,
    ) -> Self {
        let mut candidate = Self::scoped_with_prior(fake_ip_nets, prior_fake_ip_nets, listeners);
        if !predecessor.process_registry {
            candidate.predecessor_scope = Some(Arc::downgrade(&predecessor.inner.scope));
        }
        candidate
    }

    /// Mark this candidate generation as committed. Publication of the new
    /// pool and retirement of the predecessor's process-wide owner are one
    /// ownership transfer under the System first-send publication mutex.
    pub fn activate(&self) {
        if self.process_registry {
            return;
        }
        let _publication = meow_common::lock_system_dns_publication();
        let predecessor = self
            .predecessor_scope
            .as_ref()
            .and_then(std::sync::Weak::upgrade)
            .filter(|scope| !Arc::ptr_eq(scope, &self.inner.scope));
        let mut scope = self.inner.scope.write();
        if scope.activated {
            return;
        }
        if !scope.fake_ip_nets.is_empty() && scope.active_fake_ip_registration.is_none() {
            // Publish the successor first: overlapping ranges never lose
            // self-reference coverage during the transfer. Lock order is
            // publication → scope → process registry, matching discovery.
            scope.active_fake_ip_registration = Some(meow_common::register_system_dns_exclusions(
                scope.fake_ip_nets.clone(),
                Default::default(),
                Vec::new(),
            ));
        }
        scope.activated = true;
        scope.prior_fake_ip_nets.clear();
        // Even when the prior half is empty, activation is a generation
        // ownership transition. Bump the scope-local version so any cached
        // pending-candidate discovery is re-sampled rather than inherited
        // wholesale by the committed generation.
        scope.version = scope.version.wrapping_add(1);

        if let Some(predecessor) = predecessor {
            let mut prior = predecessor.write();
            // Dropping this registration is what removes the old pool from
            // the process-wide filter. It happens at commit even when the
            // application still retains the startup resolver object.
            drop(prior.active_fake_ip_registration.take());
            prior.version = prior.version.wrapping_add(1);
        }
    }

    pub(crate) fn registers_process_wide(&self) -> bool {
        self.process_registry
    }

    pub(crate) fn source(&self) -> Arc<SystemDns> {
        Arc::clone(&self.inner)
    }
}

#[cfg(any(test, feature = "test-support"))]
struct StaticSystemBackend {
    servers: Arc<parking_lot::Mutex<Vec<SystemDnsServer>>>,
}

#[cfg(any(test, feature = "test-support"))]
impl SystemDnsBackend for StaticSystemBackend {
    fn discover(&self, _state: &SystemDnsStateSnapshot) -> Result<SystemDnsRead, SystemDnsError> {
        Ok(SystemDnsRead {
            servers: self.servers.lock().clone(),
            lease_valid_for: None,
        })
    }
}

/// Debug/test control for cross-crate TUN integration tests. It is not part
/// of the stable configuration API and is compiled only in debug/test builds.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone)]
pub struct SystemDnsTestControl {
    servers: Arc<parking_lot::Mutex<Vec<SystemDnsServer>>>,
}

#[cfg(any(test, feature = "test-support"))]
impl SystemDnsTestControl {
    pub fn set_servers(&self, servers: Vec<(IpAddr, u16)>) {
        *self.servers.lock() = servers
            .into_iter()
            .map(|(ip, port)| SystemDnsServer::new(ip).with_port(port))
            .collect();
    }
}

/// Build an isolated System source whose discovery result is controlled by
/// the returned handle. Debug/test-only cross-crate wiring; production uses
/// platform discovery.
#[cfg(any(test, feature = "test-support"))]
pub fn system_dns_context_for_test(
    servers: Vec<(IpAddr, u16)>,
) -> (SystemDnsContext, SystemDnsTestControl) {
    let control = SystemDnsTestControl {
        servers: Arc::new(parking_lot::Mutex::new(Vec::new())),
    };
    control.set_servers(servers);
    let backend: Arc<dyn SystemDnsBackend> = Arc::new(StaticSystemBackend {
        servers: Arc::clone(&control.servers),
    });
    let context = SystemDnsContext {
        inner: Arc::new(SystemDns::with_scope(
            backend,
            Arc::new(RealClock),
            Arc::new(parking_lot::RwLock::new(SystemDnsScope::default())),
        )),
        process_registry: false,
        predecessor_scope: None,
    };
    (context, control)
}

/// Construct the dynamic System client for a test-controlled context.
#[cfg(any(test, feature = "test-support"))]
pub fn system_dns_test_client(context: &SystemDnsContext) -> crate::DnsClient {
    crate::DnsClient::system(context.source())
}

type SystemUdpSenderKey = (SocketAddr, u16);

#[derive(Clone, Copy, Debug)]
struct SystemUdpSenderEntry {
    id: u64,
    destination: SocketAddr,
}

/// Bounded time granted to the listener to drain a datagram that was already
/// queued when its exchange future ended. Successful exchanges release this
/// identity immediately; cancelled/losing exchanges keep both the identity
/// and (for production callers) the socket, so the tuple cannot be reused
/// while the tombstone is authoritative.
const SYSTEM_UDP_SENDER_DRAIN_GRACE: Duration = Duration::from_secs(1);
/// Positive identification is a race close-out, not a reason to hold an
/// unbounded number of file descriptors. Identity tombstones are cheap and
/// have their own bound; the stricter socket bound only controls FD pressure.
const MAX_DEFERRED_SYSTEM_UDP_SENDERS: usize = 1024;
const MAX_DEFERRED_SYSTEM_UDP_SENDER_SOCKETS: usize = 64;
/// Ordinary destinations are conservative drain tombstones too, but they do
/// not get the whole budget: the remainder is reserved for destinations that
/// currently conflict with a live meow listener and can therefore represent
/// a packet already queued inside that listener.
const MAX_ORDINARY_DEFERRED_SYSTEM_UDP_SENDERS: usize = 768;
const MAX_ORDINARY_DEFERRED_SYSTEM_UDP_SENDER_SOCKETS: usize = 48;

static SYSTEM_UDP_SENDERS: OnceLock<
    dashmap::DashMap<SystemUdpSenderKey, Vec<SystemUdpSenderEntry>>,
> = OnceLock::new();
static SYSTEM_UDP_SENDER_IDS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
static SYSTEM_UDP_SENDER_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
// The channel bound alone cannot cap retention: the reaper drains it into
// its own pending list, freeing channel capacity for more sockets. Count
// accepted tombstones until their final release so the total number of
// retained file descriptors stays bounded even under a sustained cancel race.
static DEFERRED_SYSTEM_UDP_SENDER_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
static DEFERRED_SYSTEM_UDP_SENDER_SOCKET_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
static ORDINARY_DEFERRED_SYSTEM_UDP_SENDER_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
static ORDINARY_DEFERRED_SYSTEM_UDP_SENDER_SOCKET_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

fn system_udp_senders() -> &'static dashmap::DashMap<SystemUdpSenderKey, Vec<SystemUdpSenderEntry>>
{
    SYSTEM_UDP_SENDERS.get_or_init(dashmap::DashMap::new)
}

/// Remove exactly one registration ID. The decrement and the empty-key
/// removal intentionally happen in one DashMap entry operation: an embedded
/// socket factory that permits address reuse can register the same tuple at
/// the zero crossing, and splitting these operations could delete that new
/// registration.
fn release_system_udp_sender(key: SystemUdpSenderKey, id: u64) {
    match system_udp_senders().entry(key) {
        dashmap::Entry::Occupied(mut entry) => {
            let ids = entry.get_mut();
            if let Some(position) = ids.iter().position(|candidate| candidate.id == id) {
                ids.swap_remove(position);
                SYSTEM_UDP_SENDER_COUNT.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            }
            if ids.is_empty() {
                entry.remove();
            }
        }
        dashmap::Entry::Vacant(_) => {}
    }
}

struct DeferredSystemUdpSender {
    key: SystemUdpSenderKey,
    id: u64,
    release_at: Instant,
    socket: Option<Arc<tokio::net::UdpSocket>>,
    /// True when the destination conflicts with a live meow DNS listener or
    /// is wildcard-covered non-loopback and therefore cannot be proven remote
    /// for the whole drain window. Only those tombstones may spend the
    /// reserved portion of the identity/FD budget; ordinary losers are capped
    /// below it.
    listener_protected: bool,
}

struct DeferredSystemUdpSenderSink {
    generation: u64,
    sender: std::sync::mpsc::SyncSender<DeferredSystemUdpSender>,
}

// Unlike a OnceLock, a failed reaper spawn stores nothing. Once the thread
// pressure is relieved, the next cancelled exchange can establish a fresh
// receiver instead of forever using the first failure's disconnected sender.
static DEFERRED_SYSTEM_UDP_SENDER_SINK: std::sync::Mutex<(
    u64,
    Option<DeferredSystemUdpSenderSink>,
)> = std::sync::Mutex::new((0, None));

fn release_expired_system_udp_senders(pending: &mut Vec<DeferredSystemUdpSender>) {
    let now = Instant::now();
    let mut index = 0;
    while index < pending.len() {
        if pending[index].release_at <= now {
            let expired = pending.swap_remove(index);
            release_system_udp_sender(expired.key, expired.id);
            if expired.socket.is_some() {
                drop(expired.socket);
                DEFERRED_SYSTEM_UDP_SENDER_SOCKET_COUNT
                    .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                if !expired.listener_protected {
                    ORDINARY_DEFERRED_SYSTEM_UDP_SENDER_SOCKET_COUNT
                        .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
            if !expired.listener_protected {
                ORDINARY_DEFERRED_SYSTEM_UDP_SENDER_COUNT
                    .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            }
            DEFERRED_SYSTEM_UDP_SENDER_COUNT.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        } else {
            index += 1;
        }
    }
}

// The receiver must move into the reaper thread; its methods happen to use
// `&self`, but borrowing it here cannot satisfy the thread's `'static` owner.
#[allow(clippy::needless_pass_by_value)]
fn deferred_system_udp_sender_reaper(rx: std::sync::mpsc::Receiver<DeferredSystemUdpSender>) {
    let mut pending = Vec::new();
    loop {
        if pending.is_empty() {
            match rx.recv() {
                Ok(deferred) => pending.push(deferred),
                Err(_) => return,
            }
            continue;
        }
        release_expired_system_udp_senders(&mut pending);
        if pending.is_empty() {
            continue;
        }
        let now = Instant::now();
        let wait = pending
            .iter()
            .map(|deferred| deferred.release_at.saturating_duration_since(now))
            .min()
            .unwrap_or(Duration::ZERO);
        match rx.recv_timeout(wait) {
            Ok(deferred) => pending.push(deferred),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
        }
    }
}

fn deferred_system_udp_sender_sink(
) -> Option<(u64, std::sync::mpsc::SyncSender<DeferredSystemUdpSender>)> {
    let mut state = DEFERRED_SYSTEM_UDP_SENDER_SINK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(sink) = &state.1 {
        return Some((sink.generation, sink.sender.clone()));
    }
    let generation = state.0.wrapping_add(1);
    state.0 = generation;
    let (tx, rx) = std::sync::mpsc::sync_channel(MAX_DEFERRED_SYSTEM_UDP_SENDERS);
    match std::thread::Builder::new()
        .name("system-udp-sender-reaper".into())
        .spawn(move || deferred_system_udp_sender_reaper(rx))
    {
        Ok(_) => {
            state.1 = Some(DeferredSystemUdpSenderSink {
                generation,
                sender: tx.clone(),
            });
            Some((generation, tx))
        }
        Err(error) => {
            tracing::warn!(%error, "system UDP sender reaper unavailable; deferred closes disabled");
            None
        }
    }
}

fn reset_deferred_system_udp_sender_sink(generation: u64) {
    let mut state = DEFERRED_SYSTEM_UDP_SENDER_SINK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if state
        .1
        .as_ref()
        .is_some_and(|sink| sink.generation == generation)
    {
        state.1 = None;
    }
}

#[cfg(test)]
thread_local! {
    static DEFERRED_TOTAL_BUDGET_TOUCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static DEFERRED_TOTAL_SOCKET_BUDGET_TOUCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn reserve_deferred_system_udp_sender_socket_total() -> usize {
    let prior =
        DEFERRED_SYSTEM_UDP_SENDER_SOCKET_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    #[cfg(test)]
    DEFERRED_TOTAL_SOCKET_BUDGET_TOUCHES.with(|touches| touches.set(touches.get() + 1));
    prior
}

fn try_defer_system_udp_sender(
    mut deferred: DeferredSystemUdpSender,
) -> Result<(), DeferredSystemUdpSender> {
    let protected = deferred.listener_protected;
    // The ordinary class must prove its own sub-budget before touching the
    // shared total. Rejecting it after a transient total increment can
    // otherwise close the protected reserve window for a concurrent decisive
    // local exchange even though the rejected sender never occupies a slot.
    let mut ordinary_identity_reserved = false;
    if !protected {
        let prior = ORDINARY_DEFERRED_SYSTEM_UDP_SENDER_COUNT
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if prior >= MAX_ORDINARY_DEFERRED_SYSTEM_UDP_SENDERS {
            ORDINARY_DEFERRED_SYSTEM_UDP_SENDER_COUNT
                .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            return Err(deferred);
        }
        ordinary_identity_reserved = true;
    }
    let prior = DEFERRED_SYSTEM_UDP_SENDER_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    #[cfg(test)]
    DEFERRED_TOTAL_BUDGET_TOUCHES.with(|touches| touches.set(touches.get() + 1));
    if prior >= MAX_DEFERRED_SYSTEM_UDP_SENDERS {
        DEFERRED_SYSTEM_UDP_SENDER_COUNT.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        if ordinary_identity_reserved {
            ORDINARY_DEFERRED_SYSTEM_UDP_SENDER_COUNT
                .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        }
        return Err(deferred);
    }

    let socket_reserved = if deferred.socket.is_some() {
        if protected {
            let prior = reserve_deferred_system_udp_sender_socket_total();
            if prior >= MAX_DEFERRED_SYSTEM_UDP_SENDER_SOCKETS {
                DEFERRED_SYSTEM_UDP_SENDER_SOCKET_COUNT
                    .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                drop(deferred.socket.take());
                false
            } else {
                true
            }
        } else {
            let ordinary_prior = ORDINARY_DEFERRED_SYSTEM_UDP_SENDER_SOCKET_COUNT
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if ordinary_prior >= MAX_ORDINARY_DEFERRED_SYSTEM_UDP_SENDER_SOCKETS {
                ORDINARY_DEFERRED_SYSTEM_UDP_SENDER_SOCKET_COUNT
                    .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                // File descriptors are the scarce resource. Strip only the FD;
                // the cheap identity tombstone still protects the already-sent
                // packet for the remainder of its bounded drain grace.
                drop(deferred.socket.take());
                false
            } else {
                let prior = reserve_deferred_system_udp_sender_socket_total();
                if prior >= MAX_DEFERRED_SYSTEM_UDP_SENDER_SOCKETS {
                    DEFERRED_SYSTEM_UDP_SENDER_SOCKET_COUNT
                        .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                    ORDINARY_DEFERRED_SYSTEM_UDP_SENDER_SOCKET_COUNT
                        .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                    drop(deferred.socket.take());
                    false
                } else {
                    true
                }
            }
        }
    } else {
        false
    };

    let release_counts = |socket_reserved: bool, ordinary_identity_reserved: bool| {
        DEFERRED_SYSTEM_UDP_SENDER_COUNT.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        if ordinary_identity_reserved {
            ORDINARY_DEFERRED_SYSTEM_UDP_SENDER_COUNT
                .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        }
        if socket_reserved {
            DEFERRED_SYSTEM_UDP_SENDER_SOCKET_COUNT
                .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            if ordinary_identity_reserved {
                ORDINARY_DEFERRED_SYSTEM_UDP_SENDER_SOCKET_COUNT
                    .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    };

    let Some((generation, sink)) = deferred_system_udp_sender_sink() else {
        release_counts(socket_reserved, ordinary_identity_reserved);
        return Err(deferred);
    };
    if let Err(error) = sink.try_send(deferred) {
        release_counts(socket_reserved, ordinary_identity_reserved);
        let disconnected = matches!(error, std::sync::mpsc::TrySendError::Disconnected(_));
        let deferred = match error {
            std::sync::mpsc::TrySendError::Full(deferred)
            | std::sync::mpsc::TrySendError::Disconnected(deferred) => deferred,
        };
        if disconnected {
            reset_deferred_system_udp_sender_sink(generation);
        }
        return Err(deferred);
    }
    Ok(())
}

/// Positive identity of one System UDP query. Endpoint exclusions prevent new
/// self-reference sends; this registration closes the residual race for a
/// packet already queued before an externally supplied listener socket could
/// be registered. Dropping the exchange leaves a bounded drain tombstone;
/// production callers attach the socket so its tuple cannot be reused while
/// that tombstone is visible.
#[derive(Debug)]
pub(crate) struct SystemUdpSenderRegistration {
    key: SystemUdpSenderKey,
    id: u64,
    destination: SocketAddr,
    socket: Option<Arc<tokio::net::UdpSocket>>,
    defer_on_drop: bool,
}

impl SystemUdpSenderRegistration {
    pub(crate) fn retain_socket(mut self, socket: Arc<tokio::net::UdpSocket>) -> Self {
        self.socket = Some(socket);
        self
    }

    /// The first successful send is the point where a packet can already be
    /// queued inside an externally supplied listener socket. Before that
    /// point there is no drain race, so cancellation releases immediately.
    /// After it, every destination is conservatively drain-protected: an
    /// address absent from the discovery-time interface set can be assigned
    /// locally by a VPN or address change before a delayed packet drains.
    pub(crate) fn note_first_datagram_sent(&mut self) {
        self.defer_on_drop = true;
    }

    /// A response proves this exchange was consumed as a real upstream
    /// exchange rather than being cancelled before the listener drained.
    /// There is no queued-packet window left, so release immediately.
    pub(crate) fn complete_now(mut self) {
        self.defer_on_drop = false;
    }
}

impl Drop for SystemUdpSenderRegistration {
    fn drop(&mut self) {
        if self.defer_on_drop {
            let deferred = DeferredSystemUdpSender {
                key: self.key,
                id: self.id,
                release_at: Instant::now() + SYSTEM_UDP_SENDER_DRAIN_GRACE,
                socket: self.socket.take(),
                listener_protected: destination_conflicts_with_live_listener(self.destination),
            };
            match try_defer_system_udp_sender(deferred) {
                Ok(()) => return,
                Err(rejected) => {
                    release_system_udp_sender(self.key, self.id);
                    drop(rejected.socket);
                    return;
                }
            }
        }
        release_system_udp_sender(self.key, self.id);
    }
}

fn destination_conflicts_with_live_listener(destination: SocketAddr) -> bool {
    let snapshot = system_dns_state_snapshot();
    // Only decisive listener conflicts spend the protected reserve: exact
    // listener addresses, plus loopback shapes that a wildcard listener
    // provably covers. A non-loopback address merely covered by wildcard is
    // ambiguous without interface enumeration. Its tombstone is still
    // retained, but under the ordinary budget so a remote-loser flood cannot
    // starve high-confidence local exchanges; enumerating interfaces here
    // would synchronously block a Tokio worker in Drop.
    snapshot
        .listeners
        .iter()
        .any(|listener| listener_conflicts(destination, *listener, &BTreeSet::new()))
}

pub(crate) fn register_system_udp_sender(
    local_addr: SocketAddr,
    destination: SocketAddr,
    query_id: u16,
) -> SystemUdpSenderRegistration {
    let key = (meow_common::canonical_socket_addr(local_addr), query_id);
    let destination = meow_common::canonical_socket_addr(destination);
    let id = SYSTEM_UDP_SENDER_IDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    system_udp_senders()
        .entry(key)
        .or_default()
        .push(SystemUdpSenderEntry { id, destination });
    SYSTEM_UDP_SENDER_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    SystemUdpSenderRegistration {
        key,
        id,
        destination,
        socket: None,
        defer_on_drop: false,
    }
}

#[cfg(test)]
pub(crate) fn is_system_udp_sender(
    source: SocketAddr,
    destination: SocketAddr,
    query_id: u16,
) -> bool {
    is_system_udp_sender_for_listener(source, destination, query_id, false)
}

pub(crate) fn is_system_udp_sender_for_listener(
    source: SocketAddr,
    destination: SocketAddr,
    query_id: u16,
    wildcard_dual_stack: bool,
) -> bool {
    SYSTEM_UDP_SENDER_COUNT.load(std::sync::atomic::Ordering::Relaxed) != 0
        && system_udp_senders()
            .get(&(meow_common::canonical_socket_addr(source), query_id))
            .is_some_and(|entries| {
                let destination = meow_common::canonical_socket_addr(destination);
                if entries.iter().any(|entry| entry.destination == destination) {
                    return true;
                }
                if !destination.ip().is_unspecified() {
                    return false;
                }
                // recv_from does not report the local packet destination. A
                // wildcard fallback is therefore only a best-effort
                // disambiguation of last resort, not a fail-closed guard:
                // it must understand that a dual-stack IPv6 wildcard can
                // receive IPv4 packets, and when several entries collide on
                // the same key the ambiguous match answers false here — the
                // packet is processed rather than dropped.
                let mut matches = entries.iter().filter(|entry| {
                    entry.destination.port() == destination.port()
                        && (entry.destination.is_ipv4() == destination.is_ipv4()
                            || (wildcard_dual_stack
                                && destination.is_ipv6()
                                && entry.destination.is_ipv4()))
                });
                matches.next().is_some() && matches.next().is_none()
            })
}

#[derive(Clone)]
pub(crate) struct SystemDnsSnapshot {
    pub(crate) endpoints: Arc<Vec<SocketAddr>>,
    version: u64,
    fresh_until: Instant,
}

#[derive(Clone)]
struct Outcome {
    result: Result<SystemDnsSnapshot, SystemDnsError>,
    valid_until: Instant,
    state_version: u64,
}

enum Phase {
    Idle(Option<Outcome>),
    InFlight(broadcast::Sender<Outcome>),
}

/// Shared lazily refreshed discovery state. Endpoint snapshots are immutable;
/// callers race the endpoints they receive and never mutate this object.
pub(crate) struct SystemDns {
    backend: Arc<dyn SystemDnsBackend>,
    clock: Arc<dyn MonoClock>,
    phase: Mutex<Phase>,
    scope: SharedSystemDnsScope,
}

impl SystemDns {
    pub(crate) fn new(backend: Arc<dyn SystemDnsBackend>, clock: Arc<dyn MonoClock>) -> Self {
        Self::with_scope(
            backend,
            clock,
            Arc::new(parking_lot::RwLock::new(SystemDnsScope::default())),
        )
    }

    fn with_scope(
        backend: Arc<dyn SystemDnsBackend>,
        clock: Arc<dyn MonoClock>,
        scope: SharedSystemDnsScope,
    ) -> Self {
        Self {
            backend,
            clock,
            phase: Mutex::new(Phase::Idle(None)),
            scope,
        }
    }

    pub(crate) fn production() -> Arc<Self> {
        static SHARED: OnceLock<Arc<SystemDns>> = OnceLock::new();
        Arc::clone(
            SHARED.get_or_init(|| Arc::new(SystemDns::new(default_backend(), Arc::new(RealClock)))),
        )
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        backend: Arc<dyn SystemDnsBackend>,
        clock: Arc<dyn MonoClock>,
    ) -> Arc<Self> {
        Arc::new(Self::new(backend, clock))
    }

    #[cfg(test)]
    pub(crate) async fn endpoints(
        self: &Arc<Self>,
    ) -> Result<Arc<Vec<SocketAddr>>, SystemDnsError> {
        self.snapshot().await.map(|snapshot| snapshot.endpoints)
    }

    pub(crate) async fn snapshot(self: &Arc<Self>) -> Result<SystemDnsSnapshot, SystemDnsError> {
        loop {
            let mut receiver = {
                let mut phase = self.phase.lock().await;
                if let Phase::Idle(Some(outcome)) = &*phase {
                    let now = self.clock.now();
                    let current_version = scoped_state_snapshot(&self.scope).version;
                    if now < outcome.valid_until && outcome.state_version == current_version {
                        return outcome.result.clone();
                    }
                }
                match &mut *phase {
                    Phase::InFlight(sender) => sender.subscribe(),
                    slot @ Phase::Idle(_) => {
                        let (sender, receiver) = broadcast::channel(1);
                        *slot = Phase::InFlight(sender.clone());
                        tokio::spawn(run_discovery(Arc::clone(self), sender));
                        receiver
                    }
                }
            };
            match receiver.recv().await {
                Ok(outcome) => {
                    let now = self.clock.now();
                    let current_version = scoped_state_snapshot(&self.scope).version;
                    if outcome_usable(&outcome, now, current_version) {
                        return outcome.result;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_))
                | Err(broadcast::error::RecvError::Closed) => {}
            }
        }
    }

    pub(crate) fn snapshot_current(&self, snapshot: &SystemDnsSnapshot) -> bool {
        self.clock.now() < snapshot.fresh_until
            && snapshot.version == scoped_state_snapshot(&self.scope).version
    }
}

fn outcome_usable(outcome: &Outcome, now: Instant, current_version: u64) -> bool {
    now < outcome.valid_until
        && outcome.state_version == current_version
        && outcome
            .result
            .as_ref()
            .ok()
            .is_none_or(|snapshot| snapshot.version == current_version)
}

struct DiscoveryOutcome {
    result: Result<SystemDnsSnapshot, SystemDnsError>,
    /// Registry version the discovery attempt actually covered. Errors need
    /// it too: a failure sampled under old owners must not back off a newer
    /// network/listener generation.
    state_version: u64,
}

async fn run_discovery(system: Arc<SystemDns>, sender: broadcast::Sender<Outcome>) {
    let backend = Arc::clone(&system.backend);
    let clock = Arc::clone(&system.clock);
    let scope = Arc::clone(&system.scope);
    let outcome = tokio::task::spawn_blocking(move || discover_stable(&*backend, &*clock, &scope))
        .await
        .unwrap_or_else(|err| DiscoveryOutcome {
            result: Err(SystemDnsError::read(format!(
                "discovery task failed: {err}"
            ))),
            state_version: system_dns_state_snapshot().version,
        });

    // Publish even if every waiter was cancelled: a later query must not
    // subscribe to an already-closed generation and wait forever. The
    // outcome remains bound to the version it sampled, never to whichever
    // version happens to be current when the blocking read finishes.
    let now = system.clock.now();
    let valid_until = match &outcome.result {
        Ok(snapshot) => snapshot.fresh_until,
        Err(SystemDnsError::Stale) => now,
        Err(_) => now + FAILURE_BACKOFF,
    };
    let outcome = Outcome {
        result: outcome.result,
        valid_until,
        state_version: outcome.state_version,
    };
    {
        let mut phase = system.phase.lock().await;
        *phase = Phase::Idle(Some(outcome.clone()));
    }
    let _ = sender.send(outcome);
}

fn scoped_state_snapshot(scope: &SharedSystemDnsScope) -> SystemDnsStateSnapshot {
    let scope = scope.read();
    let mut snapshot = system_dns_state_snapshot();
    snapshot
        .fake_ip_nets
        .extend(scope.fake_ip_nets.iter().copied());
    snapshot
        .fake_ip_nets
        .extend(scope.prior_fake_ip_nets.iter().copied());
    let bound_addrs: BTreeSet<SocketAddr> = snapshot
        .listeners
        .iter()
        .map(|listener| listener.addr)
        .collect();
    snapshot.listeners.extend(
        scope
            .listeners
            .iter()
            .copied()
            .filter(|addr| !bound_addrs.contains(addr))
            .map(meow_common::SystemDnsListener::conservative),
    );
    snapshot.fake_ip_nets.sort_unstable();
    snapshot.fake_ip_nets.dedup();
    snapshot.listeners.sort_unstable();
    snapshot.listeners.dedup();
    // Scope activation is private state, not a process-registry mutation.
    // Fold its monotonically increasing version into the comparison domain
    // so cached discoveries are invalidated exactly like owner changes.
    snapshot.version = snapshot.version.wrapping_add(scope.version);
    snapshot
}

fn discover_stable(
    backend: &dyn SystemDnsBackend,
    clock: &dyn MonoClock,
    scope: &SharedSystemDnsScope,
) -> DiscoveryOutcome {
    // Owner registration/removal can race a blocking read. This applies to
    // failures just as much as to server lists: re-read after a version
    // change, and report a constantly mutating registry as stale rather than
    // binding either kind of outcome to the wrong owners.
    let mut last_version = scoped_state_snapshot(scope).version;
    for _ in 0..3 {
        let before = scoped_state_snapshot(scope);
        let started = clock.now();
        let read = backend.discover(&before);
        let after = scoped_state_snapshot(scope);
        last_version = after.version;
        if before.version != after.version {
            continue;
        }
        let result = match read {
            Ok(read) => {
                let ttl = read
                    .lease_valid_for
                    .map_or(SUCCESS_TTL, |lease| lease.min(SUCCESS_TTL));
                // Interface enumeration is a blocking syscall; this is the
                // blocking discovery closure, the one place it may run. The
                // set filters the endpoint snapshot itself. First-send drain
                // protection deliberately does not consume it: interface
                // ownership can change while the snapshot is still fresh.
                let local_ips = local_interface_ips().unwrap_or_default();
                filter_endpoints_with_local(&read, &after, &local_ips).map(|endpoints| {
                    SystemDnsSnapshot {
                        endpoints: Arc::new(endpoints),
                        version: after.version,
                        fresh_until: started + ttl,
                    }
                })
            }
            Err(err) => Err(err),
        };
        return DiscoveryOutcome {
            result,
            state_version: after.version,
        };
    }
    DiscoveryOutcome {
        result: Err(SystemDnsError::Stale),
        state_version: last_version,
    }
}

/// Filtering with a freshly enumerated interface set. Stable discovery
/// enumerates once inside its blocking closure and calls
/// `filter_endpoints_with_local` directly so the same immutable set can ride
/// the snapshot; this enumerating wrapper remains for the macOS source-choice
/// probe (already inside the blocking discovery read) and for tests.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn filter_endpoints(
    read: &SystemDnsRead,
    state: &SystemDnsStateSnapshot,
) -> Result<Vec<SocketAddr>, SystemDnsError> {
    let local_ips = local_interface_ips().unwrap_or_default();
    filter_endpoints_with_local(read, state, &local_ips)
}

fn filter_endpoints_with_local(
    read: &SystemDnsRead,
    state: &SystemDnsStateSnapshot,
    local_ips: &BTreeSet<IpAddr>,
) -> Result<Vec<SocketAddr>, SystemDnsError> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut self_filtered = 0usize;
    let mut invalid = 0usize;
    for server in &read.servers {
        let ip = server.ip.to_canonical();
        // Only link-local unicast has a meaningful interface zone on the
        // wire; `::1%lo` and plain `::1` are the same endpoint to a datagram
        // connect, so keying the dedup on the invalid scope would send one
        // query per spelling. The listener-conflict side already compares
        // this way; mirror it here.
        let scope_id = match ip {
            IpAddr::V6(v6) if is_ipv6_link_local(v6) => server.scope_id,
            _ => 0,
        };
        let scoped = SystemDnsServer {
            ip,
            scope_id,
            port: server.port,
        };
        if !valid_upstream(&scoped) {
            invalid += 1;
            continue;
        }
        if is_self_reference(&scoped, state, local_ips) {
            self_filtered += 1;
            continue;
        }
        if seen.insert(scoped) {
            out.push(scoped.socket_addr());
        }
    }
    if out.is_empty() {
        let reason = if self_filtered > 0 && invalid == 0 {
            "all discovered endpoints belong to meow"
        } else if read.servers.is_empty() {
            "source is empty"
        } else {
            "all discovered endpoints are invalid or filtered"
        };
        return Err(SystemDnsError::Empty(Arc::from(reason)));
    }
    Ok(out)
}

fn valid_upstream(server: &SystemDnsServer) -> bool {
    match server.ip {
        IpAddr::V4(ip) => !ip.is_unspecified() && !ip.is_multicast() && ip != Ipv4Addr::BROADCAST,
        IpAddr::V6(ip) => {
            if ip.is_unspecified() || ip.is_multicast() {
                return false;
            }
            // A zoneless link-local endpoint is not dialable in a meaningful
            // way; dropping the zone and guessing an interface is expressly
            // worse than skipping it.
            !(is_ipv6_link_local(ip) && server.scope_id == 0)
        }
    }
}

fn is_ipv6_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

fn is_self_reference(
    server: &SystemDnsServer,
    state: &SystemDnsStateSnapshot,
    local_ips: &BTreeSet<IpAddr>,
) -> bool {
    let ip = server.canonical_ip();
    if state
        .fake_ip_nets
        .iter()
        .any(|net| ipnet_contains(*net, ip))
    {
        return true;
    }
    if state.excluded_ips.contains(&ip)
        || state.guard_reserved_ips.contains(&ip)
        || state.guard_injected_ips.contains(&ip)
    {
        return true;
    }
    state
        .listeners
        .iter()
        .any(|listener| listener_conflicts(server.socket_addr(), *listener, local_ips))
}

fn ipnet_contains(net: IpNet, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpNet::V4(net), IpAddr::V4(ip)) => net.contains(&ip),
        (IpNet::V6(net), IpAddr::V6(ip)) => net.contains(&ip),
        _ => false,
    }
}

fn wildcard_covers_candidate_family(
    listener: meow_common::SystemDnsListener,
    candidate_ip: IpAddr,
) -> bool {
    match listener.addr.ip().to_canonical() {
        IpAddr::V4(_) => candidate_ip.is_ipv4(),
        IpAddr::V6(_) => {
            candidate_ip.is_ipv6() || (listener.wildcard_dual_stack && candidate_ip.is_ipv4())
        }
    }
}

fn listener_conflicts(
    candidate: SocketAddr,
    listener: meow_common::SystemDnsListener,
    local_ips: &BTreeSet<IpAddr>,
) -> bool {
    let listener_addr = listener.addr;
    if listener_addr.port() != candidate.port() {
        return false;
    }
    let candidate_ip = candidate.ip().to_canonical();
    let listener_ip = listener_addr.ip().to_canonical();
    if listener_ip == candidate_ip {
        return match (listener_addr, candidate) {
            (SocketAddr::V6(listener), SocketAddr::V6(candidate)) => {
                // Only link-local unicast has a meaningful interface zone on
                // the wire. Loopback and global scoped constants compare equal
                // without it; in particular Linux drops `%lo` when connecting
                // a datagram socket to ::1, so treating that spelling as a
                // separate endpoint reopens the self-recursion this filter
                // exists to prevent.
                listener.scope_id() == candidate.scope_id() || !is_ipv6_link_local(*listener.ip())
            }
            _ => true,
        };
    }
    if !listener_ip.is_unspecified() {
        return false;
    }
    // `0.0.0.0` covers IPv4 locals. Whether `::` also covers them is a
    // property of the bound socket (`IPV6_V6ONLY`), not of the address
    // family. Loopback is included explicitly because wildcard listeners
    // always cover it even when interface enumeration fails.
    wildcard_covers_candidate_family(listener, candidate_ip)
        && (candidate_ip.is_loopback() || local_ips.contains(&candidate_ip))
}

fn local_interface_ips() -> io::Result<BTreeSet<IpAddr>> {
    let mut out = BTreeSet::from([
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ]);
    for interface in getifaddrs::getifaddrs()? {
        use getifaddrs::Address;
        let ip = match interface.address {
            Address::V4(addr) => Some(IpAddr::V4(addr.address)),
            Address::V6(addr) => Some(IpAddr::V6(addr.address)),
            _ => None,
        };
        if let Some(ip) = ip {
            out.insert(ip.to_canonical());
        }
    }
    Ok(out)
}

/// Parse a resolver token, preserving a usable numeric or interface-name
/// IPv6 zone. Returns `Some(None)` for a syntactically valid but scopeless
/// address; filtering performs that rejection uniformly.
#[cfg(any(
    test,
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos"))
))]
pub(crate) fn parse_server_token(token: &str) -> Option<Option<SystemDnsServer>> {
    let (addr, zone) = match token.split_once('%') {
        Some((addr, zone)) => (addr, Some(zone)),
        None => (token, None),
    };
    let ip: IpAddr = addr.parse().ok()?;
    let scope_id = match zone {
        Some(zone) => zone_index(zone)?,
        None => 0,
    };
    let mut server = SystemDnsServer::new(ip);
    server.scope_id = scope_id;
    Some(Some(server))
}

#[cfg(all(
    unix,
    any(
        test,
        target_os = "macos",
        all(target_os = "linux", not(target_env = "ohos"))
    )
))]
fn zone_index(zone: &str) -> Option<u32> {
    use std::ffi::CString;
    if let Ok(index) = zone.parse::<u32>() {
        return (index != 0).then_some(index);
    }
    let zone = CString::new(zone).ok()?;
    let index = unsafe { libc::if_nametoindex(zone.as_ptr()) };
    (index != 0).then_some(index)
}

#[cfg(all(
    not(unix),
    any(
        test,
        target_os = "macos",
        all(target_os = "linux", not(target_env = "ohos"))
    )
))]
fn zone_index(zone: &str) -> Option<u32> {
    zone.parse::<u32>().ok().filter(|index| *index != 0)
}

#[cfg(any(all(target_os = "linux", not(target_env = "ohos")), all(test, unix)))]
pub(crate) fn parse_resolv_conf(content: &str) -> Vec<SystemDnsServer> {
    content
        .lines()
        .filter_map(|line| {
            let line = line.split(['#', ';']).next().unwrap_or_default();
            let mut fields = line.split_whitespace();
            if fields.next()? != "nameserver" {
                return None;
            }
            parse_server_token(fields.next()?).flatten()
        })
        .collect()
}

pub(crate) fn default_backend() -> Arc<dyn SystemDnsBackend> {
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    {
        Arc::new(linux::LinuxBackend::default_paths())
    }
    #[cfg(target_os = "macos")]
    {
        Arc::new(macos::MacosBackend)
    }
    #[cfg(not(any(
        target_os = "macos",
        all(target_os = "linux", not(target_env = "ohos"))
    )))]
    {
        Arc::new(UnsupportedBackend)
    }
}

#[cfg(not(any(
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos"))
)))]
struct UnsupportedBackend;
#[cfg(not(any(
    target_os = "macos",
    all(target_os = "linux", not(target_env = "ohos"))
)))]
impl SystemDnsBackend for UnsupportedBackend {
    fn discover(&self, _state: &SystemDnsStateSnapshot) -> Result<SystemDnsRead, SystemDnsError> {
        Err(SystemDnsError::Empty(Arc::from(
            "system upstream is unsupported on this platform",
        )))
    }
}

#[cfg(any(all(target_os = "linux", not(target_env = "ohos")), all(test, unix)))]
pub(crate) mod linux {
    use super::*;
    use std::fs;
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::path::PathBuf;

    pub(crate) const GUARD_MARKER: &str = "# Generated by meow-rs TUN dns-guard";
    pub(crate) const PUBLIC_RECOVERY_MARKER: &str = "the original /etc/resolv.conf was lost in an";

    #[derive(Clone, Debug)]
    pub(crate) struct LinuxBackend {
        pub(crate) active: PathBuf,
        pub(crate) sidecar: PathBuf,
    }

    /// ASCII marker search over raw file bytes, matching what
    /// `str::contains` did when the whole file was decoded up front. The
    /// byte form admits no decoding order: a frame with a valid identity
    /// head is classified before any damage in its tail can matter.
    fn bytes_contain(haystack: &[u8], needle: &[u8]) -> bool {
        if needle.is_empty() {
            return true;
        }
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    impl LinuxBackend {
        #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
        pub(crate) fn default_paths() -> Self {
            Self {
                active: PathBuf::from("/etc/resolv.conf"),
                sidecar: PathBuf::from("/etc/resolv.conf.meow-backup"),
            }
        }

        #[cfg(test)]
        pub(crate) fn fixture(active: PathBuf, sidecar: PathBuf) -> Self {
            Self { active, sidecar }
        }
    }

    #[cfg(test)]
    thread_local! {
        static AFTER_TARGET_RESOLVE_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::RefCell::new(None) };
        static AFTER_ACTIVE_READ_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::RefCell::new(None) };
    }

    #[cfg(test)]
    fn run_after_target_resolve_hook() {
        let hook = AFTER_TARGET_RESOLVE_HOOK.with(|hook| hook.borrow_mut().take());
        if let Some(hook) = hook {
            hook();
        }
    }

    #[cfg(test)]
    fn run_after_active_read_hook() {
        let hook = AFTER_ACTIVE_READ_HOOK.with(|hook| hook.borrow_mut().take());
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Match the listener guard's canonical target spelling even when the
    /// resolver file transiently disappears or a final symlink is dangling.
    /// The shared resolver applies `..` only after intermediate symlink
    /// expansion, so conditional residual keys use the kernel's target.
    fn canonical_target(path: &std::path::Path) -> PathBuf {
        meow_common::canonicalize_or_resolve_dangling(path)
    }

    fn active_target_bytes_unchanged(
        logical_path: &std::path::Path,
        target: &std::path::Path,
        expected: &[u8],
    ) -> bool {
        canonical_target(logical_path) == target
            && fs::read(target).is_ok_and(|bytes| bytes.as_slice() == expected)
    }

    /// A read failure is evidence only while the same canonical target still
    /// fails in the same way. If the symlink moved away, or the file became
    /// readable again, the failure belongs to a retired generation.
    fn active_target_error_unchanged(
        logical_path: &std::path::Path,
        target: &std::path::Path,
        kind: io::ErrorKind,
    ) -> bool {
        canonical_target(logical_path) == target
            && fs::read(target).is_err_and(|error| error.kind() == kind)
    }

    /// Read the guard sidecar without ever letting a FIFO occupant block the
    /// DNS worker. Opening a read-only FIFO normally waits for a writer even
    /// though the subsequent type check would reject it, so O_NONBLOCK is part
    /// of object authentication rather than an I/O optimization.
    fn read_sidecar_nonblocking(path: &std::path::Path) -> io::Result<Vec<u8>> {
        let mut file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)?;
        if !file.metadata()?.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "guard sidecar is not a regular file",
            ));
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    fn archive_digest(text: &str) -> bool {
        text.len() == 64
            && text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }

    /// Recognize the target-archive filename grammar without deriving the
    /// digest itself. The journal's embedded target bytes remain the actual
    /// authentication check; the filename grammar only keeps this scan away
    /// from unrelated operator files.
    fn target_archive_candidate_name(name: &str) -> bool {
        let Some((_, rest)) = name.rsplit_once(".target-") else {
            return false;
        };
        if archive_digest(rest) {
            return true;
        }
        let Some((target_digest, payload_digest)) = rest.split_once(".payload-") else {
            return false;
        };
        archive_digest(target_digest) && archive_digest(payload_digest)
    }

    /// Whether cold evidence proves that the visible install adopted exactly
    /// the fixed journal's decoded baseline. Retakeover intentionally leaves
    /// a predecessor journal in the fixed slot so cancellation can roll back
    /// to a consistent predecessor pair; once the successor frame is visible,
    /// that journal is valid online only when the successor's own
    /// identity-bound archive carries the same target, state, and payload.
    fn adoption_archive_proves_fixed_journal(
        sidecar: &std::path::Path,
        target: &std::path::Path,
        fixed: &meow_common::SystemDnsBackupJournal,
        visible: &meow_common::SystemDnsBackupInstallIdentity,
    ) -> bool {
        let target_bytes = target.as_os_str().as_encoded_bytes();
        // The writer's own read-only enumeration — including every directory
        // any generation registered in the archive-dir index — so online
        // adoption can never miss evidence recovery would find.
        for dir in meow_common::system_dns_guard_evidence_scan_dirs(sidecar, target) {
            let Ok(entries) = fs::read_dir(dir) else {
                continue;
            };
            for entry in entries.flatten() {
                if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
                    continue;
                }
                let name = entry.file_name();
                let Some(name) = name.to_str() else {
                    continue;
                };
                if !target_archive_candidate_name(name) {
                    continue;
                }
                let Ok(bytes) = read_sidecar_nonblocking(&entry.path()) else {
                    continue;
                };
                let Some(journal) = meow_common::decode_system_dns_backup_journal(&bytes) else {
                    continue;
                };
                if journal.install.as_ref() == Some(visible)
                    && journal.target.as_deref() == Some(target_bytes)
                    && journal.state == fixed.state
                    && journal.payload == fixed.payload
                {
                    return true;
                }
            }
        }
        false
    }

    fn fixed_journal_matches_visible_guard(
        sidecar: &std::path::Path,
        target: &std::path::Path,
        journal: &meow_common::SystemDnsBackupJournal,
        visible: &meow_common::SystemDnsGuardFrameClassification,
    ) -> bool {
        match visible {
            meow_common::SystemDnsGuardFrameClassification::Current(visible) => {
                journal.install.as_ref() == Some(visible)
                    || adoption_archive_proves_fixed_journal(sidecar, target, journal, visible)
            }
            meow_common::SystemDnsGuardFrameClassification::Legacy => {
                // Pre-install-identity frames can only be paired with the
                // target-bound journals their writers actually produced. A
                // v3 install-bound journal belongs to an identity the legacy
                // frame cannot validate.
                journal.install.is_none()
            }
            meow_common::SystemDnsGuardFrameClassification::CorruptedIdentity => false,
        }
    }

    impl SystemDnsBackend for LinuxBackend {
        fn discover(
            &self,
            state: &SystemDnsStateSnapshot,
        ) -> Result<SystemDnsRead, SystemDnsError> {
            // Resolve first, then read that exact canonical target. A resolver
            // symlink switch must not let one read supply the active bytes
            // while a later resolution supplies the sidecar's target identity.
            let target = canonical_target(&self.active);
            #[cfg(test)]
            run_after_target_resolve_hook();
            let active_bytes = match fs::read(&target) {
                Ok(bytes) => bytes,
                Err(error) => {
                    if !active_target_error_unchanged(&self.active, &target, error.kind()) {
                        return Err(SystemDnsError::Stale);
                    }
                    return Err(SystemDnsError::io(error));
                }
            };
            #[cfg(test)]
            run_after_active_read_hook();
            // Marker and identity signals are byte-level: guard frames are
            // classified before any text decoding, so damage in the tail of
            // the file cannot preempt the install-identity check the head
            // still carries. Only the bytes finally selected as the DNS
            // source are decoded as resolv.conf text — for a marked frame
            // that is the journal payload, never the visible override.
            let guard_active = bytes_contain(&active_bytes, GUARD_MARKER.as_bytes());
            if !guard_active && bytes_contain(&active_bytes, PUBLIC_RECOVERY_MARKER.as_bytes()) {
                if !active_target_bytes_unchanged(&self.active, &target, &active_bytes) {
                    return Err(SystemDnsError::Stale);
                }
                return Err(SystemDnsError::Empty(Arc::from(
                    "active resolv.conf is meow's public-resolver recovery text",
                )));
            }
            // Two distinct signals: the file marker says the override has
            // landed on disk; the registry guard says the install has
            // begun. Between pre-registration and the rewrite the file is
            // unmarked, but a cached snapshot outlives the rewrite until the
            // completion invalidate — a loopback stub admitted here would
            // keep receiving queries pointed at the overridden system view.
            let selected = if guard_active {
                let sidecar = read_sidecar_nonblocking(&self.sidecar);
                // Even a sidecar-level failure is meaningful only for the
                // target generation whose marker was sampled. Revalidate before
                // classifying it so a symlink switch cannot turn that failure
                // into a cacheable ordinary error instead of a stale retry.
                if !active_target_bytes_unchanged(&self.active, &target, &active_bytes) {
                    return Err(SystemDnsError::Stale);
                }
                let bytes = match sidecar {
                    Ok(bytes) => bytes,
                    Err(error) if error.kind() == io::ErrorKind::InvalidInput => {
                        return Err(SystemDnsError::Empty(Arc::from(
                            "guard sidecar is not a regular file and is unavailable as a baseline",
                        )));
                    }
                    Err(error) => return Err(SystemDnsError::io(error)),
                };
                // The sidecar is interpreted exclusively through the shared
                // versioned journal parser: exact magic/state/length/checksum
                // for v1 frames, legacy raw bytes otherwise. A corrupt frame
                // yields nothing — its bytes must never reach the dialer.
                let Some(journal) = meow_common::parse_system_dns_backup_sidecar(&bytes) else {
                    return Err(SystemDnsError::Empty(Arc::from(
                        "guard sidecar is missing, corrupt, or not a usable pre-override baseline",
                    )));
                };
                if journal.target.is_none() {
                    // Identity-less v1/raw frames cannot prove which resolver
                    // file target their bytes were copied from; the shared
                    // sidecar pathname is evidence of nothing. Treating them
                    // as this target's baseline can dial one target's
                    // resolvers through another's configuration, so they are
                    // never consumed — only operator recovery may use them.
                    return Err(SystemDnsError::Empty(Arc::from(
                        "guard sidecar baseline carries no target identity and cannot be attributed",
                    )));
                }
                if !meow_common::system_dns_backup_journal_matches_target(
                    &journal,
                    target.as_os_str().as_encoded_bytes(),
                ) {
                    return Err(SystemDnsError::Empty(Arc::from(
                        "guard sidecar baseline belongs to another resolv.conf target",
                    )));
                }
                let visible_frame = meow_common::classify_system_dns_guard_frame(&active_bytes);
                if !matches!(
                    visible_frame,
                    Some(
                        meow_common::SystemDnsGuardFrameClassification::Current(_)
                            | meow_common::SystemDnsGuardFrameClassification::Legacy
                    )
                ) {
                    return Err(SystemDnsError::Empty(Arc::from(
                        "guard frame install identity is present but not parseable",
                    )));
                }
                let visible_frame = visible_frame.expect("validated guard frame classification");
                if !fixed_journal_matches_visible_guard(
                    &self.sidecar,
                    &target,
                    &journal,
                    &visible_frame,
                ) {
                    return Err(SystemDnsError::Empty(Arc::from(
                        "guard sidecar baseline is not bound to or adopted by the visible guard install",
                    )));
                }
                if !active_target_bytes_unchanged(&self.active, &target, &active_bytes) {
                    return Err(SystemDnsError::Stale);
                }
                String::from_utf8(journal.payload).map_err(|_| {
                    SystemDnsError::Empty(Arc::from(
                        "guard sidecar baseline is not valid resolv.conf text",
                    ))
                })?
            } else {
                if !active_target_bytes_unchanged(&self.active, &target, &active_bytes) {
                    return Err(SystemDnsError::Stale);
                }
                // The unmarked active file is itself the selected source —
                // this is the only decode of its bytes, so damage here
                // cannot preempt a guard frame's identity classification.
                match String::from_utf8(active_bytes.clone()) {
                    Ok(active) => active,
                    Err(error) => {
                        return Err(SystemDnsError::io(io::Error::new(
                            io::ErrorKind::InvalidData,
                            error,
                        )));
                    }
                }
            };
            let mut servers = parse_resolv_conf(&selected);
            if guard_active {
                // Rollback residuals are not ordinary permanent exclusions:
                // they exist only because this resolver file may still carry
                // meow's injected override. While that override is visible,
                // a baseline server equal to a residual can recurse into
                // meow and stays filtered. Once an external unmarked file is
                // read, none of these addresses is filtered here at all.
                if let Some(residuals) = state.residual_guard_ips.get(&target) {
                    servers.retain(|server| !residuals.contains(&server.ip.to_canonical()));
                }
            }
            if guard_active || state.guard_rewriting {
                // During a guard override a loopback stub can recursively
                // consume the same overridden system view meow is trying to
                // escape — and once the registry shows the guard installing,
                // the file's view is forfeit even before the rewrite lands.
                // A stub in an unmanaged active file is independent and
                // remains legal when it does not conflict with meow.
                servers.retain(|server| !server.ip.to_canonical().is_loopback());
            }
            Ok(SystemDnsRead {
                servers,
                lease_valid_for: None,
            })
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::Write;
        use std::path::Path;

        static RESIDUAL_TEST_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

        fn complete_guard_frame(generation: u64, owner: &str) -> String {
            format!(
                "{GUARD_MARKER}\n# meow-rs-guard-generation: {generation}\n# meow-rs-guard-owner: {owner}\nnameserver 198.18.0.2\n# meow-rs-guard-end\n"
            )
        }

        fn install_bound_journal(
            target: &Path,
            payload: &[u8],
            generation: u64,
            owner: &str,
        ) -> Vec<u8> {
            meow_common::encode_system_dns_backup_journal_for_install(
                meow_common::SystemDnsJournalState::Guarded,
                target.as_os_str().as_encoded_bytes(),
                generation,
                owner.as_bytes(),
                payload,
            )
        }

        /// r29 P0-1 red: target binding is necessary but not sufficient once
        /// the visible guard carries an install identity. A valid fixed-slot
        /// journal left by another install must not supply system DNS.
        #[test]
        fn complete_guard_rejects_fixed_journal_from_another_install() {
            let dir = tempfile::tempdir().unwrap();
            let active = dir.path().join("resolv.conf");
            let sidecar = dir.path().join("backup");
            let target = fs::canonicalize(active.parent().unwrap())
                .unwrap()
                .join("resolv.conf");
            fs::write(&active, complete_guard_frame(2, "2222-bbbb")).unwrap();
            fs::write(
                &sidecar,
                install_bound_journal(&target, b"nameserver 192.0.2.1\n", 1, "1111-aaaa"),
            )
            .unwrap();

            let result =
                LinuxBackend::fixture(active, sidecar).discover(&SystemDnsStateSnapshot::default());
            assert!(
                matches!(result, Err(SystemDnsError::Empty(_))),
                "another install's fixed journal must not be dialed: {result:?}"
            );
        }

        /// Retakeover deliberately keeps the predecessor journal in the fixed
        /// slot. It remains usable only because the visible successor's cold
        /// archive carries the same target/state/payload as explicit adoption
        /// evidence.
        #[test]
        fn predecessor_fixed_journal_requires_visible_install_adoption_archive() {
            let dir = tempfile::tempdir().unwrap();
            let active = dir.path().join("resolv.conf");
            let sidecar = dir.path().join("backup");
            let target = fs::canonicalize(active.parent().unwrap())
                .unwrap()
                .join("resolv.conf");
            let payload = b"nameserver 192.0.2.1\n";
            fs::write(&active, complete_guard_frame(2, "2222-bbbb")).unwrap();
            fs::write(
                &sidecar,
                install_bound_journal(&target, payload, 1, "1111-aaaa"),
            )
            .unwrap();
            fs::write(
                dir.path().join(format!(
                    "backup.target-{}.payload-{}",
                    "a".repeat(64),
                    "b".repeat(64)
                )),
                install_bound_journal(&target, payload, 2, "2222-bbbb"),
            )
            .unwrap();

            let read = LinuxBackend::fixture(active, sidecar)
                .discover(&SystemDnsStateSnapshot::default())
                .expect("the visible install's archive proves the retained predecessor baseline");
            assert_eq!(
                read.servers,
                vec![SystemDnsServer::new("192.0.2.1".parse().unwrap())]
            );
        }

        /// r30 P1-2 red: pre-owner writers emitted `marker -> generation ->
        /// nameserver -> end` with no owner line, and the listener still
        /// accepts that complete layout. Upgrading must not demote it to
        /// corruption: with a legitimate target-matching fixed journal the
        /// baseline stays dialable. This is a real legacy-format fixture —
        /// the exact bytes the old writer emitted.
        #[test]
        fn legacy_generation_frame_without_owner_keeps_its_target_bound_baseline() {
            let dir = tempfile::tempdir().unwrap();
            let active = dir.path().join("resolv.conf");
            let sidecar = dir.path().join("backup");
            let target = fs::canonicalize(active.parent().unwrap())
                .unwrap()
                .join("resolv.conf");
            fs::write(
                &active,
                format!(
                    "{GUARD_MARKER}\n# meow-rs-guard-generation: 2\nnameserver 198.18.0.2\n# meow-rs-guard-end\n"
                ),
            )
            .unwrap();
            fs::write(
                &sidecar,
                meow_common::encode_system_dns_backup_journal_for_target(
                    meow_common::SystemDnsJournalState::Guarded,
                    target.as_os_str().as_encoded_bytes(),
                    b"nameserver 192.0.2.1\n",
                ),
            )
            .unwrap();

            let read = LinuxBackend::fixture(active, sidecar)
                .discover(&SystemDnsStateSnapshot::default())
                .expect("a complete legacy generation frame keeps its target-bound baseline");
            assert_eq!(
                read.servers,
                vec![SystemDnsServer::new("192.0.2.1".parse().unwrap())]
            );
        }

        /// The upgrade tolerance is closed-world: an owner line that exists
        /// but cannot be parsed is corruption in the current layout, never a
        /// legacy frame, and stays unusable.
        #[test]
        fn guard_frame_with_corrupted_owner_is_still_rejected() {
            let dir = tempfile::tempdir().unwrap();
            let active = dir.path().join("resolv.conf");
            let sidecar = dir.path().join("backup");
            let target = fs::canonicalize(active.parent().unwrap())
                .unwrap()
                .join("resolv.conf");
            fs::write(
                &active,
                format!(
                    "{GUARD_MARKER}\n# meow-rs-guard-generation: 2\n# meow-rs-guard-owner: \nnameserver 198.18.0.2\n# meow-rs-guard-end\n"
                ),
            )
            .unwrap();
            fs::write(
                &sidecar,
                meow_common::encode_system_dns_backup_journal_for_target(
                    meow_common::SystemDnsJournalState::Guarded,
                    target.as_os_str().as_encoded_bytes(),
                    b"nameserver 192.0.2.1\n",
                ),
            )
            .unwrap();

            let result =
                LinuxBackend::fixture(active, sidecar).discover(&SystemDnsStateSnapshot::default());
            assert!(
                matches!(result, Err(SystemDnsError::Empty(_))),
                "a corrupted owner line is not a legacy frame: {result:?}"
            );
        }

        /// r31 P0-2 red: damaging the exact generation prefix must not bypass
        /// identity classification altogether. The bytes still form a meow
        /// guard frame, but they fit neither the current identity grammar nor
        /// either legacy layout actually written.
        #[test]
        fn damaged_generation_identity_is_not_a_legacy_frame() {
            let dir = tempfile::tempdir().unwrap();
            let active = dir.path().join("resolv.conf");
            let sidecar = dir.path().join("backup");
            let target = fs::canonicalize(active.parent().unwrap())
                .unwrap()
                .join("resolv.conf");
            fs::write(
                &active,
                format!(
                    "{GUARD_MARKER}\n# meow-rs-guard-generatXon: 2\nnameserver 198.18.0.2\n# meow-rs-guard-end\n"
                ),
            )
            .unwrap();
            fs::write(
                &sidecar,
                meow_common::encode_system_dns_backup_journal_for_target(
                    meow_common::SystemDnsJournalState::Guarded,
                    target.as_os_str().as_encoded_bytes(),
                    b"nameserver 192.0.2.1\n",
                ),
            )
            .unwrap();

            let result =
                LinuxBackend::fixture(active, sidecar).discover(&SystemDnsStateSnapshot::default());
            assert!(
                matches!(result, Err(SystemDnsError::Empty(_))),
                "a damaged generation identity line must be corruption, not legacy: {result:?}"
            );
        }

        /// The legacy grammar is the exact numeric `nameserver` line the old
        /// writer emitted. Text after the keyword is not a legacy frame merely
        /// because it occupies the same line position.
        #[test]
        fn legacy_frame_requires_numeric_nameserver() {
            let dir = tempfile::tempdir().unwrap();
            let active = dir.path().join("resolv.conf");
            let sidecar = dir.path().join("backup");
            let target = fs::canonicalize(active.parent().unwrap())
                .unwrap()
                .join("resolv.conf");
            fs::write(
                &active,
                format!(
                    "{GUARD_MARKER}\n# meow-rs-guard-generation: 2\nnameserver not-an-ip\n# meow-rs-guard-end\n"
                ),
            )
            .unwrap();
            fs::write(
                &sidecar,
                meow_common::encode_system_dns_backup_journal_for_target(
                    meow_common::SystemDnsJournalState::Guarded,
                    target.as_os_str().as_encoded_bytes(),
                    b"nameserver 192.0.2.1\n",
                ),
            )
            .unwrap();

            let result =
                LinuxBackend::fixture(active, sidecar).discover(&SystemDnsStateSnapshot::default());
            assert!(
                matches!(result, Err(SystemDnsError::Empty(_))),
                "a non-numeric legacy nameserver must be rejected: {result:?}"
            );
        }

        /// Legacy visible frames cannot validate a journal cemented for a
        /// newer install identity. Their compatible fixed-slot binding is a
        /// target-bound journal that likewise carries no install identity.
        #[test]
        fn legacy_frame_rejects_install_bound_fixed_journal() {
            let dir = tempfile::tempdir().unwrap();
            let active = dir.path().join("resolv.conf");
            let sidecar = dir.path().join("backup");
            let target = fs::canonicalize(active.parent().unwrap())
                .unwrap()
                .join("resolv.conf");
            fs::write(
                &active,
                format!(
                    "{GUARD_MARKER}\n# meow-rs-guard-generation: 2\nnameserver 198.18.0.2\n# meow-rs-guard-end\n"
                ),
            )
            .unwrap();
            fs::write(
                &sidecar,
                install_bound_journal(&target, b"nameserver 192.0.2.1\n", 1, "1111-aaaa"),
            )
            .unwrap();

            let result =
                LinuxBackend::fixture(active, sidecar).discover(&SystemDnsStateSnapshot::default());
            assert!(
                matches!(result, Err(SystemDnsError::Empty(_))),
                "an install-bound journal is not compatible with a legacy visible frame: {result:?}"
            );
        }

        /// r32 P1-1 red: discovery reads active bytes, not decoded text. A
        /// frame whose identity head is intact but whose tail corruption
        /// includes non-UTF8 bytes still carries a parseable install
        /// identity, so the identity-matching fixed journal must supply the
        /// baseline. Decoding the whole file before classification would
        /// reject the frame for damage that never touches the head.
        #[test]
        fn valid_identity_head_with_non_utf8_tail_still_validates_the_journal() {
            let dir = tempfile::tempdir().unwrap();
            let active = dir.path().join("resolv.conf");
            let sidecar = dir.path().join("backup");
            let target = fs::canonicalize(active.parent().unwrap())
                .unwrap()
                .join("resolv.conf");
            let mut frame = format!(
                "{GUARD_MARKER}\n# meow-rs-guard-generation: 2\n# meow-rs-guard-owner: 2222-bbbb\n"
            )
            .into_bytes();
            frame.extend_from_slice(&[0xff, 0xfe, b'\n']);
            fs::write(&active, &frame).unwrap();
            fs::write(
                &sidecar,
                install_bound_journal(&target, b"nameserver 192.0.2.1\n", 2, "2222-bbbb"),
            )
            .unwrap();

            let read = LinuxBackend::fixture(active, sidecar)
                .discover(&SystemDnsStateSnapshot::default())
                .expect("a valid identity head must validate the journal despite tail damage");
            assert_eq!(
                read.servers,
                vec![SystemDnsServer::new("192.0.2.1".parse().unwrap())]
            );
        }

        /// r30 P1-3 red: the writer archives takeover evidence into
        /// separate directories registered in the `.archive-dirs` index.
        /// Online adoption must scan the same set recovery scans: a proof
        /// archive that exists only in an index-registered directory still
        /// validates the retained predecessor baseline.
        #[test]
        fn predecessor_fixed_journal_adopts_proof_from_index_registered_directory() {
            let dir = tempfile::tempdir().unwrap();
            let archive_dir = tempfile::tempdir().unwrap();
            let active = dir.path().join("resolv.conf");
            let sidecar = dir.path().join("backup");
            let target = fs::canonicalize(active.parent().unwrap())
                .unwrap()
                .join("resolv.conf");
            let payload = b"nameserver 192.0.2.1\n";
            fs::write(&active, complete_guard_frame(2, "2222-bbbb")).unwrap();
            fs::write(
                &sidecar,
                install_bound_journal(&target, payload, 1, "1111-aaaa"),
            )
            .unwrap();
            // The proof archive lives in a directory none of the fixed
            // scan paths can see; only the index registration names it.
            fs::write(
                archive_dir.path().join(format!(
                    "backup.target-{}.payload-{}",
                    "a".repeat(64),
                    "b".repeat(64)
                )),
                install_bound_journal(&target, payload, 2, "2222-bbbb"),
            )
            .unwrap();
            let hex_path: String = archive_dir
                .path()
                .as_os_str()
                .as_encoded_bytes()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            let index_path = meow_common::system_dns_archive_dir_index_path(&sidecar);
            fs::write(
                index_path,
                format!(
                    "{}\n{hex_path}\n",
                    meow_common::SYSTEM_DNS_ARCHIVE_DIR_INDEX_HEADER
                ),
            )
            .unwrap();

            let read = LinuxBackend::fixture(active, sidecar)
                .discover(&SystemDnsStateSnapshot::default())
                .expect("the index-registered archive proves the retained predecessor baseline");
            assert_eq!(
                read.servers,
                vec![SystemDnsServer::new("192.0.2.1".parse().unwrap())]
            );
        }

        #[test]
        fn active_file_precedes_sidecar() {
            let dir = tempfile::tempdir().unwrap();
            let active = dir.path().join("resolv.conf");
            let sidecar = dir.path().join("backup");
            fs::write(&active, "nameserver 192.0.2.1\n").unwrap();
            fs::write(&sidecar, "nameserver 192.0.2.2\n").unwrap();
            let read = LinuxBackend::fixture(active, sidecar)
                .discover(&SystemDnsStateSnapshot::default())
                .unwrap();
            assert_eq!(
                read.servers,
                vec![SystemDnsServer::new("192.0.2.1".parse().unwrap())]
            );
        }

        #[test]
        fn marked_file_uses_clean_sidecar_and_drops_stub() {
            let dir = tempfile::tempdir().unwrap();
            let active = dir.path().join("resolv.conf");
            let sidecar = dir.path().join("backup");
            fs::write(&active, format!("{GUARD_MARKER}\nnameserver 198.18.0.1\n")).unwrap();
            fs::write(
                &sidecar,
                meow_common::encode_system_dns_backup_journal_for_target(
                    meow_common::SystemDnsJournalState::Guarded,
                    meow_common::canonicalize_or_resolve_dangling(&active)
                        .as_os_str()
                        .as_encoded_bytes(),
                    b"nameserver 127.0.0.53\nnameserver 192.0.2.2\n",
                ),
            )
            .unwrap();
            let read = LinuxBackend::fixture(active, sidecar)
                .discover(&SystemDnsStateSnapshot::default())
                .unwrap();
            assert_eq!(
                read.servers,
                vec![SystemDnsServer::new("192.0.2.2".parse().unwrap())]
            );
        }

        /// A FIFO sidecar is unavailable input, never a blocking read. The
        /// nonblocking open is essential: without it a read-only FIFO waits
        /// forever for a writer before type authentication can reject it.
        #[cfg(unix)]
        #[test]
        fn fifo_sidecar_is_unavailable_without_blocking() {
            let dir = tempfile::tempdir().unwrap();
            let active = dir.path().join("resolv.conf");
            let sidecar = dir.path().join("backup");
            fs::write(&active, format!("{GUARD_MARKER}\nnameserver 198.18.0.1\n")).unwrap();
            let path = std::ffi::CString::new(sidecar.as_os_str().as_encoded_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let result = LinuxBackend::fixture(active, sidecar)
                    .discover(&SystemDnsStateSnapshot::default());
                let _ = tx.send(result);
            });
            let result = rx
                .recv_timeout(std::time::Duration::from_secs(2))
                .expect("FIFO sidecar authentication blocked the discovery worker");
            assert!(
                matches!(result, Err(SystemDnsError::Empty(_))),
                "FIFO sidecar must be unavailable input, not an I/O error or block: {result:?}"
            );
        }

        /// Identity-less raw bytes can no longer prove they belong to the
        /// guard-marked target, so they are never a discovery baseline —
        /// only operator recovery may still read them.
        #[test]
        fn raw_sidecar_without_target_identity_is_never_discovery_text() {
            let dir = tempfile::tempdir().unwrap();
            let active = dir.path().join("resolv.conf");
            let sidecar = dir.path().join("backup");
            fs::write(&active, format!("{GUARD_MARKER}\nnameserver 198.18.0.1\n")).unwrap();
            fs::write(&sidecar, "nameserver 127.0.0.53\nnameserver 192.0.2.2\n").unwrap();
            assert!(LinuxBackend::fixture(active, sidecar)
                .discover(&SystemDnsStateSnapshot::default())
                .is_err());
        }

        /// A symlink switch between the active-file read and target/sidecar
        /// resolution must not splice X's guard marker together with Y's
        /// journal. The read is either one consistent target generation or a
        /// stale/error outcome; it is never accepted as a cacheable baseline.
        #[cfg(unix)]
        #[test]
        fn target_switch_cannot_mix_active_bytes_with_foreign_journal() {
            let dir = tempfile::tempdir().unwrap();
            let active = dir.path().join("resolv.conf");
            let target_x = dir.path().join("resolv.conf.x");
            let target_y = dir.path().join("resolv.conf.y");
            let sidecar = dir.path().join("backup");
            fs::write(
                &target_x,
                format!("{GUARD_MARKER}\nnameserver 198.18.0.1\n"),
            )
            .unwrap();
            fs::write(&target_y, "nameserver 203.0.113.10\n").unwrap();
            std::os::unix::fs::symlink(&target_x, &active).unwrap();
            fs::write(&sidecar, b"stale\n").unwrap();

            let hook_active = active.clone();
            let hook_target_y = target_y;
            let hook_sidecar = sidecar.clone();
            AFTER_ACTIVE_READ_HOOK.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    fs::remove_file(&hook_active).unwrap();
                    std::os::unix::fs::symlink(&hook_target_y, &hook_active).unwrap();
                    fs::write(
                        &hook_sidecar,
                        meow_common::encode_system_dns_backup_journal_for_target(
                            meow_common::SystemDnsJournalState::Guarded,
                            meow_common::canonicalize_or_resolve_dangling(&hook_target_y)
                                .as_os_str()
                                .as_encoded_bytes(),
                            b"nameserver 192.0.2.55\n",
                        ),
                    )
                    .unwrap();
                }));
            });

            let result =
                LinuxBackend::fixture(active, sidecar).discover(&SystemDnsStateSnapshot::default());
            assert!(
                matches!(result, Err(SystemDnsError::Stale)),
                "mixed X/Y discovery must be a stale retry, not a cacheable outcome: {result:?}"
            );
        }

        /// The same target generation check applies to the ordinary unmarked
        /// path: bytes read from X must never be cached as the current source
        /// after the resolver symlink has already moved to Y.
        #[cfg(unix)]
        #[test]
        fn unmarked_target_switch_is_stale_not_a_cached_source() {
            let dir = tempfile::tempdir().unwrap();
            let active = dir.path().join("resolv.conf");
            let target_x = dir.path().join("resolv.conf.x");
            let target_y = dir.path().join("resolv.conf.y");
            let sidecar = dir.path().join("backup");
            fs::write(&target_x, "nameserver 192.0.2.1\n").unwrap();
            fs::write(&target_y, "nameserver 203.0.113.10\n").unwrap();
            std::os::unix::fs::symlink(&target_x, &active).unwrap();

            let hook_active = active.clone();
            let hook_target_y = target_y;
            AFTER_ACTIVE_READ_HOOK.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    fs::remove_file(&hook_active).unwrap();
                    std::os::unix::fs::symlink(&hook_target_y, &hook_active).unwrap();
                }));
            });
            let result =
                LinuxBackend::fixture(active, sidecar).discover(&SystemDnsStateSnapshot::default());
            assert!(
                matches!(result, Err(SystemDnsError::Stale)),
                "unmarked X bytes must not survive the switch to Y: {result:?}"
            );
        }

        /// A failed read of the old canonical target is also generationed
        /// evidence. If the symlink moved to Y before X was removed, the
        /// ENOENT belongs to the old generation and must retry immediately.
        #[cfg(unix)]
        #[test]
        fn removed_old_target_after_switch_is_stale_not_cached_io() {
            let dir = tempfile::tempdir().unwrap();
            let active = dir.path().join("resolv.conf");
            let target_x = dir.path().join("resolv.conf.x");
            let target_y = dir.path().join("resolv.conf.y");
            let sidecar = dir.path().join("backup");
            fs::write(&target_x, "nameserver 192.0.2.1\n").unwrap();
            fs::write(&target_y, "nameserver 203.0.113.10\n").unwrap();
            std::os::unix::fs::symlink(&target_x, &active).unwrap();

            let hook_active = active.clone();
            let hook_target_x = target_x;
            let hook_target_y = target_y;
            AFTER_TARGET_RESOLVE_HOOK.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    fs::remove_file(&hook_active).unwrap();
                    std::os::unix::fs::symlink(&hook_target_y, &hook_active).unwrap();
                    fs::remove_file(&hook_target_x).unwrap();
                }));
            });
            let result =
                LinuxBackend::fixture(active, sidecar).discover(&SystemDnsStateSnapshot::default());
            assert!(
                matches!(result, Err(SystemDnsError::Stale)),
                "X's ENOENT must not become a cacheable failure after the switch to Y: {result:?}"
            );
        }

        /// The public-recovery classifier is an early error return too: it
        /// may only be cached when the marked bytes still belong to the active
        /// canonical target generation.
        #[cfg(unix)]
        #[test]
        fn public_recovery_target_switch_is_stale_not_cached_empty() {
            let dir = tempfile::tempdir().unwrap();
            let active = dir.path().join("resolv.conf");
            let target_x = dir.path().join("resolv.conf.x");
            let target_y = dir.path().join("resolv.conf.y");
            let sidecar = dir.path().join("backup");
            fs::write(
                &target_x,
                format!("# meow recovery: {PUBLIC_RECOVERY_MARKER}\nnameserver 1.1.1.1\n"),
            )
            .unwrap();
            fs::write(&target_y, "nameserver 203.0.113.10\n").unwrap();
            std::os::unix::fs::symlink(&target_x, &active).unwrap();

            let hook_active = active.clone();
            let hook_target_y = target_y;
            AFTER_ACTIVE_READ_HOOK.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    fs::remove_file(&hook_active).unwrap();
                    std::os::unix::fs::symlink(&hook_target_y, &hook_active).unwrap();
                }));
            });
            let result =
                LinuxBackend::fixture(active, sidecar).discover(&SystemDnsStateSnapshot::default());
            assert!(
                matches!(result, Err(SystemDnsError::Stale)),
                "the old target's recovery marker must not be cached after the switch: {result:?}"
            );
        }

        /// The install window, driven at its exact state: the guard is
        /// registered in the process registry (pre-registration complete)
        /// but the file rewrite has not landed, so the active file is still
        /// the unmanaged original pointing at a loopback stub. Discovery —
        /// and therefore any snapshot cacheable into the new version — must
        /// already exclude the stub: after the rewrite lands and before the
        /// completion invalidate, a reused snapshot would otherwise keep
        /// sending at the stub, which now forwards through the overridden
        /// system view back into meow.
        #[test]
        fn registry_guard_filters_stub_before_file_rewrite() {
            let dir = tempfile::tempdir().unwrap();
            let active = dir.path().join("resolv.conf");
            let sidecar = dir.path().join("backup");
            fs::write(&active, "nameserver 127.0.0.53\nnameserver 192.0.2.1\n").unwrap();
            let read = LinuxBackend::fixture(active, sidecar)
                .discover(&SystemDnsStateSnapshot {
                    guard_active: true,
                    guard_rewriting: true,
                    ..SystemDnsStateSnapshot::default()
                })
                .unwrap();
            assert_eq!(
                read.servers,
                vec![SystemDnsServer::new("192.0.2.1".parse().unwrap())],
                "the window snapshot must carry no loopback stub"
            );
        }

        /// Counterpoint: with no guard anywhere, an unmanaged loopback stub
        /// stays a legal independent upstream.
        #[test]
        fn unmanaged_stub_is_legal_without_a_guard() {
            let dir = tempfile::tempdir().unwrap();
            let active = dir.path().join("resolv.conf");
            let sidecar = dir.path().join("backup");
            fs::write(&active, "nameserver 127.0.0.53\n").unwrap();
            let read = LinuxBackend::fixture(active, sidecar)
                .discover(&SystemDnsStateSnapshot::default())
                .unwrap();
            assert_eq!(read.servers.len(), 1);
        }

        /// A cancelled install whose rollback failed can leave residual
        /// exclusions without any successful guard owner to retire them.
        /// They are dangerous only while meow's override remains visible;
        /// when a network manager later writes an unmarked configuration
        /// reusing one address, that legitimate resolver must be dialable.
        #[test]
        fn rollback_residual_does_not_filter_unmarked_external_reuse() {
            let _serial = RESIDUAL_TEST_LOCK.lock();
            let dir = tempfile::tempdir().unwrap();
            let active = dir.path().join("resolv.conf");
            let sidecar = dir.path().join("backup");
            let reused: IpAddr = "192.0.2.249".parse().unwrap();
            fs::write(&active, format!("nameserver {reused}\n")).unwrap();
            let target = fs::canonicalize(&active).unwrap();
            let installation =
                meow_common::begin_system_dns_guard_install(std::collections::BTreeSet::new());
            installation
                .registration()
                .set_injected(std::collections::BTreeSet::from([reused]));
            installation.preserve_residual_exclusions(target.clone());

            let state = meow_common::system_dns_state_snapshot();
            let read = LinuxBackend::fixture(active, sidecar)
                .discover(&state)
                .unwrap();
            let outcome = super::super::filter_endpoints(&read, &state);
            meow_common::retire_residual_system_dns_guard_exclusions_for_target(&target);
            let endpoints = outcome.expect(
                "an unmarked external replacement must release rollback-residual filtering",
            );
            assert_eq!(endpoints, vec![std::net::SocketAddr::new(reused, 53)]);
        }

        /// The same residual must still filter while the overridden file is
        /// visible: the sidecar baseline could otherwise point system DNS
        /// straight back into meow's injected resolver address.
        #[test]
        fn rollback_residual_still_filters_while_guard_file_is_visible() {
            let _serial = RESIDUAL_TEST_LOCK.lock();
            let dir = tempfile::tempdir().unwrap();
            let active = dir.path().join("resolv.conf");
            let sidecar = dir.path().join("backup");
            let residual: IpAddr = "192.0.2.249".parse().unwrap();
            let legitimate: IpAddr = "192.0.2.250".parse().unwrap();
            fs::write(&active, format!("{GUARD_MARKER}\nnameserver 198.18.0.2\n")).unwrap();
            let target = fs::canonicalize(&active).unwrap();
            fs::write(
                &sidecar,
                meow_common::encode_system_dns_backup_journal_for_target(
                    meow_common::SystemDnsJournalState::Guarded,
                    target.as_os_str().as_encoded_bytes(),
                    format!("nameserver {residual}\nnameserver {legitimate}\n").as_bytes(),
                ),
            )
            .unwrap();
            let installation =
                meow_common::begin_system_dns_guard_install(std::collections::BTreeSet::new());
            installation
                .registration()
                .set_injected(std::collections::BTreeSet::from([residual]));
            installation.preserve_residual_exclusions(target.clone());

            let state = meow_common::system_dns_state_snapshot();
            let read = LinuxBackend::fixture(active, sidecar)
                .discover(&state)
                .unwrap();
            let outcome = super::super::filter_endpoints(&read, &state);
            meow_common::retire_residual_system_dns_guard_exclusions_for_target(&target);
            let endpoints = outcome.unwrap();
            assert_eq!(endpoints, vec![std::net::SocketAddr::new(legitimate, 53)]);
        }

        #[test]
        fn v2_sidecar_for_another_target_is_not_a_discovery_baseline() {
            let dir = tempfile::tempdir().unwrap();
            let active = dir.path().join("resolv.conf");
            let other = dir.path().join("other-resolv.conf");
            let sidecar = dir.path().join("backup");
            fs::write(&active, format!("{GUARD_MARKER}\nnameserver 198.18.0.1\n")).unwrap();
            let foreign = meow_common::encode_system_dns_backup_journal_for_target(
                meow_common::SystemDnsJournalState::Guarded,
                other.as_os_str().as_encoded_bytes(),
                b"nameserver 192.0.2.9\n",
            );
            fs::write(&sidecar, foreign).unwrap();
            assert!(LinuxBackend::fixture(active, sidecar)
                .discover(&SystemDnsStateSnapshot::default())
                .is_err());
        }

        /// Non-UTF-8 bytes were never dialable resolv.conf text; under strict
        /// target binding they are additionally identity-less, so discovery
        /// rejects them before payload validation is even reached.
        #[test]
        fn local_encoded_raw_sidecar_is_never_discovery_text() {
            let dir = tempfile::tempdir().unwrap();
            let active = dir.path().join("resolv.conf");
            let sidecar = dir.path().join("backup");
            fs::write(&active, format!("{GUARD_MARKER}\nnameserver 198.18.0.1\n")).unwrap();
            fs::write(&sidecar, b"nameserver 192.0.2.9\n# local enc: \xff\xfe\n").unwrap();
            assert!(LinuxBackend::fixture(active, sidecar)
                .discover(&SystemDnsStateSnapshot::default())
                .is_err());
        }

        #[test]
        fn marked_file_with_missing_sidecar_is_unavailable() {
            let dir = tempfile::tempdir().unwrap();
            let active = dir.path().join("resolv.conf");
            let sidecar = dir.path().join("missing");
            let mut file = fs::File::create(&active).unwrap();
            writeln!(file, "{GUARD_MARKER}").unwrap();
            drop(file);
            assert!(LinuxBackend::fixture(active, sidecar)
                .discover(&SystemDnsStateSnapshot::default())
                .is_err());
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) mod macos;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TestClock {
        now: StdMutex<Instant>,
    }

    impl TestClock {
        fn new() -> Self {
            Self {
                now: StdMutex::new(Instant::now()),
            }
        }
        fn advance(&self, duration: Duration) {
            let mut now = self.now.lock().unwrap();
            *now += duration;
        }
    }

    impl MonoClock for TestClock {
        fn now(&self) -> Instant {
            *self.now.lock().unwrap()
        }
    }

    struct FakeBackend {
        generations: StdMutex<Vec<Result<Vec<IpAddr>, &'static str>>>,
        reads: AtomicUsize,
    }

    impl FakeBackend {
        fn new(generations: Vec<Result<Vec<IpAddr>, &'static str>>) -> Self {
            Self {
                generations: StdMutex::new(generations),
                reads: AtomicUsize::new(0),
            }
        }
    }

    impl SystemDnsBackend for FakeBackend {
        fn discover(
            &self,
            _state: &SystemDnsStateSnapshot,
        ) -> Result<SystemDnsRead, SystemDnsError> {
            let read = self.reads.fetch_add(1, Ordering::SeqCst);
            let generations = self.generations.lock().unwrap();
            let index = read.min(generations.len().saturating_sub(1));
            let generation = generations[index].clone();
            drop(generations);
            generation
                .map(|ips| SystemDnsRead {
                    servers: ips.into_iter().map(SystemDnsServer::new).collect(),
                    lease_valid_for: None,
                })
                .map_err(SystemDnsError::read)
        }
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn fake_system(
        generations: Vec<Result<Vec<IpAddr>, &'static str>>,
    ) -> (Arc<SystemDns>, Arc<FakeBackend>, Arc<TestClock>) {
        let backend = Arc::new(FakeBackend::new(generations));
        let clock = Arc::new(TestClock::new());
        let cloned_backend = Arc::clone(&backend);
        let cloned_clock = Arc::clone(&clock);
        let backend_trait: Arc<dyn SystemDnsBackend> = cloned_backend;
        let clock_trait: Arc<dyn MonoClock> = cloned_clock;
        (
            SystemDns::for_test(backend_trait, clock_trait),
            backend,
            clock,
        )
    }

    /// A request is allowed to retain its old resolver generation across a
    /// reload. Committing the new generation must therefore publish its
    /// active fake-IP range where that retained System source can observe
    /// it; the candidate remains private until activation.
    #[tokio::test]
    async fn activation_publishes_fake_pool_to_retained_prior_resolvers() {
        let _serial = SERIAL.lock().await;
        let (prior, _backend, _clock) = fake_system(vec![Ok(vec![ip("198.19.0.10")])]);
        assert!(
            prior.endpoints().await.is_ok(),
            "a pending candidate pool must not pollute the prior generation"
        );

        let candidate =
            SystemDnsContext::scoped(vec!["198.19.0.0/16".parse().unwrap()], Vec::new());
        candidate.activate();

        assert!(
            prior.endpoints().await.is_err(),
            "a retained prior resolver must observe the newly active fake-IP pool"
        );
        drop(candidate);
    }

    /// An address-reusing socket factory may register the same tuple exactly
    /// while another owner releases the final old reference. Registration IDs
    /// make release/remove a single entry operation; this contended loop is a
    /// regression probe for the zero-crossing removal eating the new owner.
    #[test]
    fn same_tuple_registration_survives_a_contended_zero_crossing() {
        let local: SocketAddr = "127.0.0.1:23993".parse().unwrap();
        let destination: SocketAddr = "192.0.2.53:53".parse().unwrap();
        for round in 0..64u16 {
            let query_id = 0x5100u16.wrapping_add(round);
            let key = (local, query_id);
            let first = register_system_udp_sender(local, destination, query_id);
            // Hold the DashMap shard while both contenders start. The old
            // implementation released this shard between decrement-to-zero
            // and key removal, so a queued same-key registration could be
            // inserted and then deleted by the stale remover. `complete_now`
            // is deliberate here: a deferred close would keep the old owner
            // alive for the drain grace and never exercise this interleaving.
            let shard = system_udp_senders().get_mut(&key).unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            let registrar = std::thread::spawn(move || {
                tx.send(register_system_udp_sender(local, destination, query_id))
                    .unwrap();
            });
            let releaser = std::thread::spawn(move || first.complete_now());
            std::thread::sleep(Duration::from_millis(2));
            drop(shard);
            releaser.join().unwrap();
            let second = rx
                .recv_timeout(Duration::from_secs(1))
                .expect("same-tuple registration must complete");
            registrar.join().unwrap();
            assert!(
                is_system_udp_sender(local, destination, query_id),
                "round {round}: the replacement registration was removed by the old owner's release"
            );
            drop(second);
        }
    }

    /// A datagram may already be sitting in an externally supplied listener
    /// socket when the exchange future is cancelled or loses the endpoint
    /// race. Dropping the exchange must therefore leave a bounded tombstone
    /// long enough for that queued datagram to be positively identified.
    #[test]
    fn sender_identity_survives_exchange_drop_for_the_drain_grace() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let local = socket.local_addr().unwrap();
        let destination: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let mut registration = register_system_udp_sender(local, destination, 0x6d31);
        assert!(is_system_udp_sender(local, destination, 0x6d31));
        registration.note_first_datagram_sent();
        drop(registration);
        assert!(
            is_system_udp_sender(local, destination, 0x6d31),
            "identity must remain briefly after exchange drop so an already queued datagram can be drained"
        );
        std::thread::sleep(SYSTEM_UDP_SENDER_DRAIN_GRACE + Duration::from_millis(250));
        assert!(
            !is_system_udp_sender(local, destination, 0x6d31),
            "the drain tombstone is bounded and must expire"
        );
    }

    /// A registration that never reached its first send has no queued-packet
    /// window. Cancellation must not retain its identity or socket for the
    /// drain grace.
    #[test]
    fn unsent_system_sender_releases_without_the_drain_grace() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let local = socket.local_addr().unwrap();
        let destination: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let registration = register_system_udp_sender(local, destination, 0x6d32);
        assert!(is_system_udp_sender(local, destination, 0x6d32));
        drop(registration);
        assert!(
            !is_system_udp_sender(local, destination, 0x6d32),
            "no datagram was emitted, so there is no drain race to close"
        );
    }

    /// Cancelled queries may retain sockets for the drain grace, but retention
    /// itself must stay bounded. The reaper drains the channel into its own
    /// pending list, so a channel-only bound still lets a sustained race grow
    /// the process FD footprint without limit.
    #[test]
    fn deferred_sender_tombstones_are_bounded() {
        // Filling the process-wide cap would race the other tombstone tests in
        // this harness, so the measurement runs in a filtered child process
        // whose registry is independent.
        if std::env::var_os("MEOW_DNS_SENDER_CAP_CHILD").is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("system_dns::tests::deferred_sender_tombstones_are_bounded")
                .arg("--exact")
                .arg("--test-threads=1")
                .env("MEOW_DNS_SENDER_CAP_CHILD", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "isolated cap regression failed with {:?}\nstdout:\n{}\nstderr:\n{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let local: SocketAddr = "127.0.0.1:23994".parse().unwrap();
        let destination: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let rounds = MAX_ORDINARY_DEFERRED_SYSTEM_UDP_SENDER_SOCKETS + 16;
        for round in 0..rounds {
            let query_id = 0x7200u16.wrapping_add(round as u16);
            let mut registration = register_system_udp_sender(local, destination, query_id);
            registration.note_first_datagram_sent();
            drop(registration);
        }
        let retained = (0..rounds)
            .filter(|round| {
                is_system_udp_sender(local, destination, 0x7200u16.wrapping_add(*round as u16))
            })
            .count();
        assert_eq!(
            retained, rounds,
            "FD pressure may strip sockets, but every already-sent identity must remain visible for its grace"
        );
    }

    /// The FD cap may strip the 65th retained socket, but stripping must not
    /// strip the identity tombstone itself: port reuse plus the same upstream
    /// endpoint and transaction ID remains conservatively positive.
    #[tokio::test(flavor = "current_thread")]
    async fn socket_cap_strips_fds_without_losing_identity() {
        if std::env::var_os("MEOW_DNS_SENDER_SOCKET_CAP_CHILD").is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("system_dns::tests::socket_cap_strips_fds_without_losing_identity")
                .arg("--exact")
                .arg("--test-threads=1")
                .env("MEOW_DNS_SENDER_SOCKET_CAP_CHILD", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "isolated socket-cap regression failed with {:?}
stdout:
{}
stderr:
{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let local = socket.local_addr().unwrap();
        let destination: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let rounds = MAX_DEFERRED_SYSTEM_UDP_SENDER_SOCKETS + 16;
        for round in 0..rounds {
            let query_id = 0x7300u16.wrapping_add(round as u16);
            let registration = register_system_udp_sender(local, destination, query_id)
                .retain_socket(Arc::clone(&socket));
            let mut registration = registration;
            registration.note_first_datagram_sent();
            drop(registration);
        }
        assert_eq!(
            DEFERRED_SYSTEM_UDP_SENDER_SOCKET_COUNT.load(std::sync::atomic::Ordering::Relaxed),
            MAX_ORDINARY_DEFERRED_SYSTEM_UDP_SENDER_SOCKETS,
            "the ordinary scarce-FD cap must strip later sockets"
        );
        for round in 0..rounds {
            assert!(
                is_system_udp_sender(local, destination, 0x7300u16.wrapping_add(round as u16),),
                "round {round}: FD stripping must not erase the conservative identity tombstone"
            );
        }
    }

    /// An ordinary sender whose own sub-budget is already full is rejected
    /// before it touches the shared total budget. Otherwise even a fully
    /// rolled-back transient increment can close the last protected slot for
    /// a concurrent decisive listener exchange.
    #[test]
    fn ordinary_identity_overflow_never_touches_protected_total_budget() {
        if std::env::var_os("MEOW_DNS_BUDGET_ORDER_CHILD").is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("system_dns::tests::ordinary_identity_overflow_never_touches_protected_total_budget")
                .arg("--exact")
                .arg("--test-threads=1")
                .env("MEOW_DNS_BUDGET_ORDER_CHILD", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "isolated budget-order regression failed with {:?}
stdout:
{}
stderr:
{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let deferred = |protected: bool, id: u64| DeferredSystemUdpSender {
            key: ("127.0.0.1:24100".parse().unwrap(), 0x7400),
            id,
            release_at: Instant::now() + SYSTEM_UDP_SENDER_DRAIN_GRACE,
            socket: None,
            listener_protected: protected,
        };
        DEFERRED_SYSTEM_UDP_SENDER_COUNT.store(
            MAX_DEFERRED_SYSTEM_UDP_SENDERS - 1,
            std::sync::atomic::Ordering::Relaxed,
        );
        ORDINARY_DEFERRED_SYSTEM_UDP_SENDER_COUNT.store(
            MAX_ORDINARY_DEFERRED_SYSTEM_UDP_SENDERS,
            std::sync::atomic::Ordering::Relaxed,
        );
        DEFERRED_TOTAL_BUDGET_TOUCHES.with(|touches| touches.set(0));

        let rejected = try_defer_system_udp_sender(deferred(false, 1)).unwrap_err();
        assert!(!rejected.listener_protected);
        assert_eq!(
            DEFERRED_TOTAL_BUDGET_TOUCHES.with(std::cell::Cell::get),
            0,
            "an ordinary sub-budget rejection must not occupy the shared total even transiently"
        );
        assert_eq!(
            DEFERRED_SYSTEM_UDP_SENDER_COUNT.load(std::sync::atomic::Ordering::Relaxed),
            MAX_DEFERRED_SYSTEM_UDP_SENDERS - 1
        );
        assert!(
            try_defer_system_udp_sender(deferred(true, 2)).is_ok(),
            "the final total slot remains available to a protected exchange"
        );
    }

    /// The FD budget has the same class-ordering contract as identities:
    /// ordinary FD overflow may strip that sender's socket, but must never
    /// transiently occupy the shared total that reserves room for decisive
    /// listener exchanges.
    #[test]
    fn ordinary_socket_overflow_never_touches_protected_total_budget() {
        if std::env::var_os("MEOW_DNS_SOCKET_BUDGET_ORDER_CHILD").is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("system_dns::tests::ordinary_socket_overflow_never_touches_protected_total_budget")
                .arg("--exact")
                .arg("--test-threads=1")
                .env("MEOW_DNS_SOCKET_BUDGET_ORDER_CHILD", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "isolated socket-budget-order regression failed with {:?}
stdout:
{}
stderr:
{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        let _runtime = runtime.enter();
        let socket = |port: u16| {
            let std_socket = std::net::UdpSocket::bind(("127.0.0.1", port)).unwrap();
            std_socket.set_nonblocking(true).unwrap();
            Arc::new(tokio::net::UdpSocket::from_std(std_socket).unwrap())
        };
        let deferred = |protected: bool, id: u64, port: u16| DeferredSystemUdpSender {
            key: ("127.0.0.1:24101".parse().unwrap(), 0x7401),
            id,
            release_at: Instant::now() + SYSTEM_UDP_SENDER_DRAIN_GRACE,
            socket: Some(socket(port)),
            listener_protected: protected,
        };
        DEFERRED_SYSTEM_UDP_SENDER_SOCKET_COUNT.store(
            MAX_DEFERRED_SYSTEM_UDP_SENDER_SOCKETS - 1,
            std::sync::atomic::Ordering::Relaxed,
        );
        ORDINARY_DEFERRED_SYSTEM_UDP_SENDER_SOCKET_COUNT.store(
            MAX_ORDINARY_DEFERRED_SYSTEM_UDP_SENDER_SOCKETS,
            std::sync::atomic::Ordering::Relaxed,
        );
        DEFERRED_TOTAL_SOCKET_BUDGET_TOUCHES.with(|touches| touches.set(0));

        assert!(
            try_defer_system_udp_sender(deferred(false, 1, 24201)).is_ok(),
            "FD overflow strips the socket but retains the cheap identity tombstone"
        );
        assert_eq!(
            DEFERRED_TOTAL_SOCKET_BUDGET_TOUCHES.with(std::cell::Cell::get),
            0,
            "an ordinary FD sub-budget overflow must not occupy the shared FD total even transiently"
        );
        assert!(
            try_defer_system_udp_sender(deferred(true, 2, 24202)).is_ok(),
            "the final FD slot remains available to a protected exchange"
        );
        assert_eq!(
            DEFERRED_SYSTEM_UDP_SENDER_SOCKET_COUNT.load(std::sync::atomic::Ordering::Relaxed),
            MAX_DEFERRED_SYSTEM_UDP_SENDER_SOCKETS
        );
    }

    /// Once the process-wide identity tombstone budget is exhausted, a new
    /// already-sent packet must fail closed by losing positive identity
    /// immediately rather than evicting or corrupting older tombstones.
    #[test]
    fn identity_cap_rejects_new_sender_identity_immediately() {
        if std::env::var_os("MEOW_DNS_SENDER_IDENTITY_CAP_CHILD").is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("system_dns::tests::identity_cap_rejects_new_sender_identity_immediately")
                .arg("--exact")
                .arg("--test-threads=1")
                .env("MEOW_DNS_SENDER_IDENTITY_CAP_CHILD", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "isolated identity-cap regression failed with {:?}
stdout:
{}
stderr:
{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        DEFERRED_SYSTEM_UDP_SENDER_COUNT.store(
            MAX_DEFERRED_SYSTEM_UDP_SENDERS,
            std::sync::atomic::Ordering::Relaxed,
        );
        let local: SocketAddr = "127.0.0.1:23995".parse().unwrap();
        let destination: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let mut registration = register_system_udp_sender(local, destination, 0x73ff);
        registration.note_first_datagram_sent();
        drop(registration);
        DEFERRED_SYSTEM_UDP_SENDER_COUNT.store(0, std::sync::atomic::Ordering::Relaxed);
        assert!(!is_system_udp_sender(local, destination, 0x73ff));
    }

    /// Remote losers share a bounded ordinary budget instead of consuming
    /// the identities reserved for datagrams that can really be queued in a
    /// live meow listener. This remains true when a wildcard listener makes
    /// those remote destinations ambiguous: ambiguity may retain a tombstone,
    /// but must not spend the high-confidence protected reserve.
    #[test]
    fn remote_loser_flood_cannot_consume_listener_identity_reserve() {
        if std::env::var_os("MEOW_DNS_SENDER_RESERVE_CHILD").is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("system_dns::tests::remote_loser_flood_cannot_consume_listener_identity_reserve")
                .arg("--exact")
                .arg("--test-threads=1")
                .env("MEOW_DNS_SENDER_RESERVE_CHILD", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "isolated sender-reserve regression failed with {:?}
stdout:
{}
stderr:
{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let listener_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let listener_addr = listener_socket.local_addr().unwrap();
        let _listener_owner = meow_common::register_system_dns_exclusions(
            Vec::new(),
            Default::default(),
            vec![meow_common::SystemDnsListener::new(listener_addr, false)],
        );
        let _wildcard_owner = meow_common::register_system_dns_exclusions(
            Vec::new(),
            Default::default(),
            vec![meow_common::SystemDnsListener::new(
                "0.0.0.0:53".parse().unwrap(),
                false,
            )],
        );
        let remote_local: SocketAddr = "127.0.0.1:24001".parse().unwrap();
        let remote_destination: SocketAddr = "192.0.2.53:53".parse().unwrap();
        for index in 0..MAX_DEFERRED_SYSTEM_UDP_SENDERS {
            let mut registration =
                register_system_udp_sender(remote_local, remote_destination, index as u16);
            registration.note_first_datagram_sent();
            drop(registration);
        }

        let local: SocketAddr = "127.0.0.1:24002".parse().unwrap();
        let mut registration = register_system_udp_sender(local, listener_addr, 0x7311);
        registration.note_first_datagram_sent();
        drop(registration);
        assert!(
            is_system_udp_sender(local, listener_addr, 0x7311),
            "ordinary remote losers must not consume the listener-protected identity reserve"
        );
    }

    /// Wildcard ambiguity retains a tombstone but does not spend the
    /// protected reserve. Loopback remains decisively protected; remote-only
    /// non-loopback shapes and unmatched ports stay ordinary without doing
    /// blocking interface enumeration in Drop.
    #[test]
    fn wildcard_listener_ambiguity_does_not_spend_protected_reserve() {
        if std::env::var_os("MEOW_DNS_WILDCARD_CLASSIFY_CHILD").is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg(
                    "system_dns::tests::wildcard_listener_ambiguity_does_not_spend_protected_reserve",
                )
                .arg("--exact")
                .arg("--test-threads=1")
                .env("MEOW_DNS_WILDCARD_CLASSIFY_CHILD", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "isolated wildcard-classification regression failed with {:?}\nstdout:\n{}\nstderr:\n{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let listener = meow_common::SystemDnsListener::new("0.0.0.0:53".parse().unwrap(), false);
        let _owner = meow_common::register_system_dns_exclusions(
            Vec::new(),
            Default::default(),
            vec![listener],
        );
        assert!(
            super::destination_conflicts_with_live_listener("127.0.0.1:53".parse().unwrap()),
            "loopback is a decisive wildcard listener conflict"
        );
        assert!(
            !super::destination_conflicts_with_live_listener("192.0.2.8:53".parse().unwrap()),
            "non-loopback wildcard ambiguity must not consume the protected reserve"
        );
        assert!(
            !super::destination_conflicts_with_live_listener("192.0.2.8:54".parse().unwrap()),
            "a different port remains outside the wildcard listener conflict shape"
        );
    }

    /// Interface ownership can change after the discovery snapshot was
    /// enumerated: an address that was remote then can be assigned to a
    /// local VPN or physical interface before a delayed packet drains. The
    /// first-send tombstone is therefore conservative for every destination;
    /// the bounded reaper — not a stale locality verdict — controls cost.
    #[test]
    fn potentially_remote_system_sender_uses_the_drain_grace() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let local = socket.local_addr().unwrap();
        let destination: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let mut registration = register_system_udp_sender(local, destination, 0x6d34);
        registration.note_first_datagram_sent();
        drop(registration);
        assert!(
            is_system_udp_sender(local, destination, 0x6d34),
            "a destination remote only in a stale interface snapshot can later be local"
        );
    }

    /// Exercise the thread-exhaustion branch for real. The test is ignored in
    /// the normal suite because it deliberately consumes every task slot in
    /// its process; run it filtered inside a PID-limited container.
    #[test]
    #[ignore = "requires a constrained PID budget"]
    fn reaper_spawn_failure_reclaims_sender_without_panicking() {
        let stop = Arc::new(AtomicUsize::new(0));
        let mut threads = Vec::new();
        let mut exhausted = false;
        for _ in 0..2048 {
            let thread_stop = Arc::clone(&stop);
            match std::thread::Builder::new()
                .name("system-udp-test-pid-filler".into())
                .spawn(move || {
                    while thread_stop.load(Ordering::Relaxed) == 0 {
                        std::thread::park();
                    }
                }) {
                Ok(handle) => threads.push(handle),
                Err(_) => {
                    exhausted = true;
                    break;
                }
            }
        }
        assert!(
            exhausted,
            "the container PID budget was not exhausted; rerun with a constrained pids limit"
        );

        let local: SocketAddr = "127.0.0.1:23995".parse().unwrap();
        let destination: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let mut registration = register_system_udp_sender(local, destination, 0x72ff);
        registration.note_first_datagram_sent();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drop(registration);
        }));

        stop.store(1, Ordering::Relaxed);
        for handle in &threads {
            handle.thread().unpark();
        }
        for handle in threads {
            handle.join().unwrap();
        }
        assert!(
            outcome.is_ok(),
            "reaper thread exhaustion must fall back to synchronous reclamation"
        );
        assert!(!is_system_udp_sender(local, destination, 0x72ff));

        // The initial failed spawn must not poison the sink. Once the PID
        // pressure is gone, a later tombstone can again receive its bounded
        // drain grace instead of using the first failure's disconnected
        // channel forever.
        let mut recovered = register_system_udp_sender(local, destination, 0x72fe);
        recovered.note_first_datagram_sent();
        drop(recovered);
        assert!(
            is_system_udp_sender(local, destination, 0x72fe),
            "reaper recovery must restore deferred identity retention"
        );
    }

    /// Address reuse alone must not condemn a legitimate query: the sender
    /// tombstone is scoped to the upstream endpoint that the System exchange
    /// actually targeted, not merely to source address plus transaction ID.
    #[test]
    fn sender_identity_is_scoped_to_the_query_destination() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let local = socket.local_addr().unwrap();
        let first_destination: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let second_destination: SocketAddr = "127.0.0.1:5354".parse().unwrap();
        let mut registration = register_system_udp_sender(local, first_destination, 0x6d33);
        registration.note_first_datagram_sent();
        drop(registration);
        assert!(is_system_udp_sender(local, first_destination, 0x6d33));
        assert!(
            is_system_udp_sender(local, "0.0.0.0:5353".parse().unwrap(), 0x6d33),
            "a wildcard listener cannot recover the packet destination and must remain conservative"
        );
        assert!(
            !is_system_udp_sender(local, second_destination, 0x6d33),
            "same source and transaction ID toward another endpoint must not match"
        );
    }

    /// A dual-stack IPv6 wildcard receives IPv4 datagrams even though its
    /// own `local_addr` family is IPv6. Positive identity must not be lost
    /// merely because the wildcard's family differs from the queued sender.
    #[test]
    fn dual_stack_wildcard_matches_ipv4_sender_destination() {
        let local: SocketAddr = "127.0.0.1:23996".parse().unwrap();
        let destination: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let registration = register_system_udp_sender(local, destination, 0x6d35);
        let wildcard: SocketAddr = "[::]:5353".parse().unwrap();
        assert!(!is_system_udp_sender(local, wildcard, 0x6d35));
        assert!(is_system_udp_sender_for_listener(
            local, wildcard, 0x6d35, true
        ));
        drop(registration);
    }

    /// When source tuple reuse creates multiple endpoint candidates, the
    /// wildcard listener must not guess. Dropping a legitimate packet is
    /// safer than falsely condemning unrelated traffic for the other
    /// endpoint.
    #[test]
    fn wildcard_identity_does_not_guess_between_endpoint_collisions() {
        let local: SocketAddr = "127.0.0.1:23997".parse().unwrap();
        let first: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let second: SocketAddr = "127.0.0.2:5353".parse().unwrap();
        let first_registration = register_system_udp_sender(local, first, 0x6d36);
        let second_registration = register_system_udp_sender(local, second, 0x6d36);
        assert!(!is_system_udp_sender_for_listener(
            local,
            "0.0.0.0:5353".parse().unwrap(),
            0x6d36,
            false,
        ));
        drop(first_registration);
        drop(second_registration);
    }

    /// Publishing a committed fake-IP pool is an externally visible state
    /// transition and must use the same mutex as System first-packet
    /// validation/send. Otherwise a request that has already validated can
    /// be resumed after activation and send into the newly self-referential
    /// endpoint.
    #[test]
    fn activation_shares_the_system_publication_boundary() {
        let publication = meow_common::lock_system_dns_publication();
        let context = SystemDnsContext::scoped(vec!["198.23.0.0/16".parse().unwrap()], Vec::new());
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let thread_barrier = Arc::clone(&barrier);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            thread_barrier.wait();
            context.activate();
            done_tx.send(()).unwrap();
        });
        barrier.wait();
        assert!(
            done_rx.recv_timeout(Duration::from_millis(100)).is_err(),
            "activation must not publish while the first-send publication mutex is held"
        );
        drop(publication);
        done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("activation must complete once the publication mutex is released");
        worker.join().unwrap();
    }

    /// Commit activation must retire only the prior generation's pool. The
    /// candidate's own pool remains a self-reference exclusion for its whole
    /// life; the old pool becomes ordinary address space as soon as the new
    /// generation is online — critical when the new config disables fake-IP
    /// and a DHCP server happens to fall inside that retired range.
    #[tokio::test]
    async fn activation_retires_prior_pool_but_keeps_candidate_pool() {
        let servers = Arc::new(parking_lot::Mutex::new(vec![SystemDnsServer::new(ip(
            "198.18.0.10",
        ))]));
        let backend: Arc<dyn SystemDnsBackend> = Arc::new(StaticSystemBackend {
            servers: Arc::clone(&servers),
        });
        let scope = Arc::new(parking_lot::RwLock::new(SystemDnsScope {
            fake_ip_nets: vec!["198.19.0.0/16".parse().unwrap()],
            prior_fake_ip_nets: vec!["198.18.0.0/16".parse().unwrap()],
            listeners: Vec::new(),
            version: 0,
            activated: false,
            active_fake_ip_registration: None,
        }));
        let clock = Arc::new(TestClock::new());
        let clock_trait: Arc<dyn MonoClock> = Arc::<TestClock>::clone(&clock);
        let context = SystemDnsContext {
            inner: Arc::new(SystemDns::with_scope(backend, clock_trait, scope)),
            process_registry: false,
            predecessor_scope: None,
        };
        assert!(
            context.inner.endpoints().await.is_err(),
            "prior pool is correctly private while the candidate is pending"
        );
        context.activate();
        assert_eq!(
            context.inner.endpoints().await.unwrap().as_slice(),
            &["198.18.0.10:53".parse().unwrap()],
            "commit must retire the prior generation's pool"
        );
        servers
            .lock()
            .iter_mut()
            .for_each(|server| *server = SystemDnsServer::new(ip("198.19.0.10")));
        // Force rediscovery rather than consuming the success cache: the own-pool
        // exclusion is the invariant under test, not cache expiry.
        clock.advance(Duration::from_secs(31));
        context.inner.endpoints().await.ok();
        assert!(
            context.inner.endpoints().await.is_err(),
            "candidate pool must remain excluded after activation"
        );
    }

    /// The Linux guard install window, driven end-to-end through the real
    /// process registry and real file fixtures: pre-registration is complete
    /// (the guard registration exists, injecting loopback) while the active
    /// resolv.conf is still the unmanaged original pointing at a loopback
    /// stub. Snapshots taken inside the window must already exclude the
    /// stub, because they can be reused after the rewrite lands and before
    /// the completion invalidate — a window in which the stub forwards
    /// through the overridden system view back into meow.
    /// Residual guard registrations keep exact injected/reserved exclusions
    /// alive after a failed restore, but they must not keep treating every
    /// unmanaged loopback stub as recursive. Once the rewrite window is over
    /// and the active file carries no meow marker, an independent stub owned
    /// by the network manager is a legal upstream again.
    #[cfg(all(test, unix))]
    #[tokio::test]
    async fn linux_residual_guard_does_not_filter_independent_unmarked_stub() {
        let _serial = SERIAL.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let active = dir.path().join("resolv.conf");
        let sidecar = dir.path().join("backup");
        std::fs::write(&active, "nameserver 127.0.0.53\n").unwrap();
        let backend: Arc<dyn SystemDnsBackend> = Arc::new(linux::LinuxBackend::fixture(
            active.clone(),
            sidecar.clone(),
        ));
        let clock: Arc<dyn MonoClock> = Arc::new(TestClock::new());
        let system = SystemDns::for_test(backend, clock);
        let guard = meow_common::register_system_dns_guard(std::collections::BTreeSet::from([ip(
            "198.18.0.1",
        )]));
        guard.set_injected(std::collections::BTreeSet::from([ip("127.0.0.1")]));
        // Restore/teardown has ended. The registration is residual only;
        // the file is now independently managed and unmarked.
        guard.set_rewriting(false);
        assert_eq!(
            system.endpoints().await.unwrap().as_slice(),
            &["127.0.0.53:53".parse().unwrap()],
            "an unmarked independently managed stub must remain visible"
        );
        drop(guard);
    }

    #[cfg(all(test, unix))]
    #[tokio::test]
    async fn linux_install_window_snapshots_carry_no_stub() {
        let _serial = SERIAL.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let active = dir.path().join("resolv.conf");
        let sidecar = dir.path().join("backup");
        // Unmanaged original: a loopback stub plus — for the pre-window
        // baseline — nothing else, mirroring a stock systemd-resolved host.
        std::fs::write(&active, "nameserver 127.0.0.53\n").unwrap();

        let backend: Arc<dyn SystemDnsBackend> = Arc::new(linux::LinuxBackend::fixture(
            active.clone(),
            sidecar.clone(),
        ));
        let clock: Arc<dyn MonoClock> = Arc::new(TestClock::new());
        let system = SystemDns::for_test(backend, clock);

        // Pre-window: the unmanaged stub is a legal independent upstream.
        assert_eq!(system.endpoints().await.unwrap().len(), 1);

        // The install begins: pre-registration publishes the guard.
        let guard = meow_common::register_system_dns_guard(std::collections::BTreeSet::from([ip(
            "198.18.0.1",
        )]));
        guard.set_injected(std::collections::BTreeSet::from([ip("127.0.0.1")]));

        // Inside the window the file is unmarked, yet the fresh snapshot
        // must carry no stub — the registry already proves the system view
        // is forfeit. Everything filtered out is reported unavailable,
        // never recursive.
        assert!(
            system.endpoints().await.is_err(),
            "window snapshot must not admit the loopback stub"
        );

        // The rewrite lands: sidecar holds the pre-override baseline as a
        // target-bound journal and the active file carries the marker. Before
        // the completion invalidate the previous (empty) snapshot may still
        // be reused — it is safe precisely because it admits nothing.
        std::fs::write(
            &sidecar,
            meow_common::encode_system_dns_backup_journal_for_target(
                meow_common::SystemDnsJournalState::Guarded,
                meow_common::canonicalize_or_resolve_dangling(&active)
                    .as_os_str()
                    .as_encoded_bytes(),
                b"nameserver 127.0.0.53\nnameserver 192.0.2.9\n",
            ),
        )
        .unwrap();
        std::fs::write(
            &active,
            format!("{}\nnameserver 127.0.0.1\n", linux::GUARD_MARKER),
        )
        .unwrap();
        assert!(system.endpoints().await.is_err());

        // Production marks the rewrite window complete once the file write
        // lands. The marker — not residual registry ownership — now selects
        // and filters the sidecar baseline.
        guard.set_rewriting(false);
        // Completion invalidates; the sidecar baseline becomes visible and
        // the stub is still filtered from it.
        guard.invalidate();
        assert_eq!(
            system.endpoints().await.unwrap().as_slice(),
            &["192.0.2.9:53".parse().unwrap()]
        );
        drop(guard);
    }

    #[tokio::test]
    async fn success_is_cached_for_thirty_seconds_then_refreshed() {
        let _serial = SERIAL.lock().await;
        let (system, backend, clock) =
            fake_system(vec![Ok(vec![ip("192.0.2.1")]), Ok(vec![ip("192.0.2.2")])]);
        assert_eq!(
            system.endpoints().await.unwrap()[0],
            "192.0.2.1:53".parse().unwrap()
        );
        assert_eq!(
            system.endpoints().await.unwrap()[0],
            "192.0.2.1:53".parse().unwrap()
        );
        assert_eq!(backend.reads.load(Ordering::SeqCst), 1);
        clock.advance(Duration::from_secs(31));
        assert_eq!(
            system.endpoints().await.unwrap()[0],
            "192.0.2.2:53".parse().unwrap()
        );
        assert_eq!(backend.reads.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn failure_backs_off_for_three_seconds_and_recovers() {
        let _serial = SERIAL.lock().await;
        let (system, backend, clock) =
            fake_system(vec![Err("read failed"), Ok(vec![ip("192.0.2.3")])]);
        assert!(system.endpoints().await.is_err());
        assert!(system.endpoints().await.is_err());
        assert_eq!(backend.reads.load(Ordering::SeqCst), 1);
        clock.advance(Duration::from_millis(3100));
        assert!(system.endpoints().await.is_ok());
        assert_eq!(backend.reads.load(Ordering::SeqCst), 2);
    }

    struct ReleaseBackend {
        started: std::sync::atomic::AtomicBool,
        release: std::sync::atomic::AtomicBool,
        inner: FakeBackend,
    }

    impl SystemDnsBackend for ReleaseBackend {
        fn discover(
            &self,
            _state: &SystemDnsStateSnapshot,
        ) -> Result<SystemDnsRead, SystemDnsError> {
            self.started.store(true, Ordering::SeqCst);
            while !self.release.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
            self.inner.discover(_state)
        }
    }

    #[tokio::test]
    async fn failure_sampled_before_owner_change_does_not_back_off_new_version() {
        let _serial = SERIAL.lock().await;
        let inner = FakeBackend::new(vec![Err("read failed"), Ok(vec![ip("192.0.2.6")])]);
        let backend = Arc::new(ReleaseBackend {
            started: std::sync::atomic::AtomicBool::new(false),
            release: std::sync::atomic::AtomicBool::new(false),
            inner,
        });
        let clock = Arc::new(TestClock::new());
        let backend_trait: Arc<dyn SystemDnsBackend> = Arc::<ReleaseBackend>::clone(&backend);
        let clock_trait: Arc<dyn MonoClock> = Arc::<TestClock>::clone(&clock);
        let system = SystemDns::for_test(backend_trait, clock_trait);

        let first = tokio::spawn({
            let system = Arc::clone(&system);
            async move { system.endpoints().await }
        });
        while !backend.started.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
        let registration = meow_common::register_system_dns_exclusions(
            Vec::new(),
            BTreeSet::from([ip("198.51.100.98")]),
            Vec::new(),
        );
        backend.release.store(true, Ordering::SeqCst);
        let _ = first.await.unwrap();

        // Observe the query directly after the first owner change: if the
        // pre-change failure were published into the new version, this call
        // would serve the cached backoff instead of re-reading. A second
        // artificial version change here would mask exactly that regression,
        // so none is made — the lenient read count alone absorbs whatever
        // parallel tests do to the shared registry.
        assert!(
            system.endpoints().await.is_ok(),
            "the post-change query must re-read rather than serve the stale failure"
        );
        assert!(
            backend.inner.reads.load(Ordering::SeqCst) >= 2,
            "the owner change must invalidate the cached failure"
        );
        drop(registration);
    }

    #[tokio::test]
    async fn owner_change_invalidates_failure_backoff() {
        // The backend's scripted reads are count-indexed and the registry is
        // process-global: a parallel test's version mutation can discard the
        // first read and shift the whole sequence. Only a filtered child
        // process gives this assertion a private registry.
        if std::env::var_os("MEOW_DNS_OWNER_CHANGE_CHILD").is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("system_dns::tests::owner_change_invalidates_failure_backoff")
                .arg("--exact")
                .arg("--test-threads=1")
                .env("MEOW_DNS_OWNER_CHANGE_CHILD", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "isolated owner-change regression failed with {:?}",
                output.status
            );
            return;
        }
        let (system, backend, _) = fake_system(vec![Err("read failed"), Ok(vec![ip("192.0.2.4")])]);
        assert!(system.endpoints().await.is_err());
        let registration = meow_common::register_system_dns_exclusions(
            Vec::new(),
            BTreeSet::from([ip("198.51.100.99")]),
            Vec::new(),
        );
        assert!(system.endpoints().await.is_ok());
        assert_eq!(backend.reads.load(Ordering::SeqCst), 2);
        drop(registration);
    }

    #[tokio::test]
    async fn concurrent_waiters_share_one_read() {
        // Same process-global registry exposure as the owner-change test: a
        // parallel test's version mutation mid-read forces a re-sample and
        // the exact read count drifts. Isolate the registry in a child.
        if std::env::var_os("MEOW_DNS_WAITERS_CHILD").is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("system_dns::tests::concurrent_waiters_share_one_read")
                .arg("--exact")
                .arg("--test-threads=1")
                .env("MEOW_DNS_WAITERS_CHILD", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "isolated concurrent-waiters regression failed with {:?}",
                output.status
            );
            return;
        }
        let (system, backend, _) = fake_system(vec![Ok(vec![ip("192.0.2.5")])]);
        let (a, b) = tokio::join!(system.endpoints(), system.endpoints());
        assert!(a.is_ok());
        assert!(b.is_ok());
        assert_eq!(backend.reads.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn discovery_backend_receives_scoped_private_state() {
        struct ScopeProbe {
            saw_private_net: std::sync::atomic::AtomicBool,
        }
        impl SystemDnsBackend for ScopeProbe {
            fn discover(
                &self,
                state: &SystemDnsStateSnapshot,
            ) -> Result<SystemDnsRead, SystemDnsError> {
                self.saw_private_net.store(
                    state
                        .fake_ip_nets
                        .iter()
                        .any(|net| net.to_string() == "198.18.0.0/30"),
                    Ordering::SeqCst,
                );
                Ok(SystemDnsRead {
                    servers: vec![SystemDnsServer::new(ip("192.0.2.20"))],
                    lease_valid_for: None,
                })
            }
        }

        let backend = Arc::new(ScopeProbe {
            saw_private_net: std::sync::atomic::AtomicBool::new(false),
        });
        let scope = Arc::new(parking_lot::RwLock::new(SystemDnsScope {
            fake_ip_nets: vec!["198.18.0.0/30".parse().unwrap()],
            listeners: Vec::new(),
            ..SystemDnsScope::default()
        }));
        let clock = TestClock::new();
        let outcome = discover_stable(&*backend, &clock, &scope);
        assert!(outcome.result.is_ok());
        assert!(
            backend.saw_private_net.load(Ordering::SeqCst),
            "backend source selection ran without the generation-private fake-IP range"
        );
    }

    #[tokio::test]
    async fn scoped_candidate_listener_yields_to_real_socket_metadata() {
        let _serial = SERIAL.lock().await;
        let candidate: SocketAddr = "[::]:53".parse().unwrap();
        let scope = Arc::new(parking_lot::RwLock::new(SystemDnsScope {
            fake_ip_nets: Vec::new(),
            listeners: vec![candidate],
            ..SystemDnsScope::default()
        }));
        assert!(scoped_state_snapshot(&scope)
            .listeners
            .iter()
            .any(|listener| listener.addr == candidate && listener.wildcard_dual_stack));
        let registration = meow_common::register_system_dns_exclusions(
            Vec::new(),
            BTreeSet::new(),
            vec![meow_common::SystemDnsListener::new(candidate, false)],
        );
        let snapshot = scoped_state_snapshot(&scope);
        assert!(
            !snapshot
                .listeners
                .iter()
                .any(|listener| listener.addr == candidate && listener.wildcard_dual_stack),
            "candidate conservative metadata must not overshadow the bound socket: {snapshot:?}"
        );
        assert!(snapshot
            .listeners
            .iter()
            .any(|listener| listener.addr == candidate && !listener.wildcard_dual_stack));
        drop(registration);
    }

    #[test]
    fn filtering_excludes_fakeip_guard_tun_and_listener_conflicts() {
        let state = SystemDnsStateSnapshot {
            fake_ip_nets: vec!["198.18.0.0/30".parse().unwrap()],
            excluded_ips: BTreeSet::from([ip("172.19.0.1")]),
            guard_reserved_ips: BTreeSet::from([ip("198.18.0.2")]),
            listeners: vec![meow_common::SystemDnsListener::conservative(
                "0.0.0.0:53".parse().unwrap(),
            )],
            ..SystemDnsStateSnapshot::default()
        };
        let local = ip("192.168.1.10");
        let read = SystemDnsRead {
            servers: vec![
                SystemDnsServer::new(ip("198.18.0.1")),
                SystemDnsServer::new(ip("198.18.0.2")),
                SystemDnsServer::new(ip("172.19.0.1")),
                SystemDnsServer::new(local),
                SystemDnsServer::new(ip("192.0.2.8")),
                SystemDnsServer::new(ip("192.0.2.8")),
            ],
            lease_valid_for: None,
        };
        let endpoints =
            filter_endpoints_with_local(&read, &state, &BTreeSet::from([local])).unwrap();
        assert_eq!(endpoints, vec!["192.0.2.8:53".parse().unwrap()]);
    }

    #[test]
    fn filtering_reports_all_self_endpoints_distinctly() {
        let mut state = SystemDnsStateSnapshot::default();
        state
            .listeners
            .push(meow_common::SystemDnsListener::conservative(
                "127.0.0.1:53".parse().unwrap(),
            ));
        let read = SystemDnsRead {
            servers: vec![SystemDnsServer::new(ip("127.0.0.1"))],
            lease_valid_for: None,
        };
        let err = filter_endpoints(&read, &state).unwrap_err();
        assert!(err.to_string().contains("belong to meow"), "{err}");
    }

    #[test]
    fn dual_stack_v6_wildcard_listener_conflicts_with_ipv4_loopback() {
        let mut state = SystemDnsStateSnapshot::default();
        state.listeners.push(meow_common::SystemDnsListener::new(
            "[::]:53".parse().unwrap(),
            true,
        ));
        let read = SystemDnsRead {
            servers: vec![SystemDnsServer::new(ip("127.0.0.1"))],
            lease_valid_for: None,
        };
        let err = filter_endpoints(&read, &state).unwrap_err();
        assert!(err.to_string().contains("belong to meow"), "{err}");
    }

    #[test]
    fn listener_ipv6_scope_is_part_of_the_conflict_key() {
        let listener = SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 53, 0, 2));
        let mut state = SystemDnsStateSnapshot::default();
        state
            .listeners
            .push(meow_common::SystemDnsListener::conservative(listener));
        let mut server = SystemDnsServer::new("fe80::1".parse().unwrap());
        server.scope_id = 1;
        let read = SystemDnsRead {
            servers: vec![server],
            lease_valid_for: None,
        };
        assert!(
            filter_endpoints(&read, &state).is_ok(),
            "the same link-local address on another interface is a distinct listener"
        );
    }

    #[test]
    fn loopback_scope_does_not_make_a_distinct_ipv6_endpoint() {
        let listener = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 53, 0, 0));
        let mut state = SystemDnsStateSnapshot::default();
        state
            .listeners
            .push(meow_common::SystemDnsListener::conservative(listener));
        let mut server = SystemDnsServer::new(ip("::1"));
        server.scope_id = 1;
        let read = SystemDnsRead {
            servers: vec![server],
            lease_valid_for: None,
        };
        let err = filter_endpoints(&read, &state).unwrap_err();
        assert!(err.to_string().contains("belong to meow"), "{err}");
    }

    #[test]
    fn invalid_loopback_scope_does_not_duplicate_ipv6_endpoints() {
        // Linux connects to `::1` ignore the passed zone, so an active file
        // listing both `::1` and `::1%lo` describes one endpoint, not two.
        let state = SystemDnsStateSnapshot::default();
        let mut zoned = SystemDnsServer::new(ip("::1"));
        zoned.scope_id = 1;
        let read = SystemDnsRead {
            servers: vec![SystemDnsServer::new(ip("::1")), zoned],
            lease_valid_for: None,
        };
        let endpoints = filter_endpoints(&read, &state).unwrap();
        assert_eq!(endpoints.len(), 1, "{endpoints:?}");
    }

    #[test]
    fn v4_mapped_scope_is_dropped_before_endpoint_dedup() {
        let state = SystemDnsStateSnapshot::default();
        let first = parse_server_token("::ffff:192.0.2.1%5").flatten().unwrap();
        let second = parse_server_token("::ffff:192.0.2.1%6").flatten().unwrap();
        let read = SystemDnsRead {
            servers: vec![first, second],
            lease_valid_for: None,
        };
        let endpoints = filter_endpoints(&read, &state).unwrap();
        assert_eq!(endpoints, vec!["192.0.2.1:53".parse().unwrap()]);
    }

    #[test]
    fn invalid_and_scopeless_link_local_endpoints_are_rejected() {
        let state = SystemDnsStateSnapshot::default();
        for raw in ["0.0.0.0", "255.255.255.255", "224.0.0.1", "fe80::1"] {
            let read = SystemDnsRead {
                servers: vec![SystemDnsServer::new(ip(raw))],
                lease_valid_for: None,
            };
            assert!(filter_endpoints(&read, &state).is_err(), "{raw}");
        }
    }
}
