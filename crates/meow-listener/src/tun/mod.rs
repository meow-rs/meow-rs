//! TUN inbound — transparent proxying via an L3 device (issue #326).
//!
//! This is the transparent-proxy path for platforms without a
//! tproxy/REDIRECT firewall — Windows first and foremost — and works the
//! same on Linux and macOS. A `tun-rs` device receives raw IP packets;
//! by default the lwIP userspace TCP/IP stack
//! ([`lwip`](https://github.com/madeye/lwip))
//! terminates them and hands us ordinary `AsyncRead + AsyncWrite` streams
//! (TCP) and a packet-level UDP socket, which are dispatched into the
//! tunnel exactly like every other inbound. On Linux `tun.stack: system`
//! instead hands TCP to the host kernel through an in-pump NAT and parses
//! UDP off the device directly (`system.rs`); lwIP still terminates
//! whatever those two leave (fragments, extension headers, ICMP).
//!
//! lwIP's accept hook runs only after the TCP handshake, so a SYN-only
//! packet never becomes a `TcpStream`. PCB / window / heap caps live in
//! that crate's `lwipopts.h` (`MEMP_NUM_TCP_PCB`, `TCP_WND`, `MEM_SIZE`).
//! An accepted flow then gets a short sniff window (`TUN_SNIFF_WINDOW`,
//! 200 ms) for the client's first bytes, which are replayed upstream as
//! the relay prefix. A flow that closes or resets inside the window
//! (connect scans, aborted reconnects) is dropped before rule-match /
//! stats / dial. A flow that stays silent is dialed anyway with an empty
//! prefix: server-first protocols (SMTP, POP3, IMAP, FTP, MySQL, VNC,
//! SSH) wait for the server's banner and would otherwise never get one
//! (#695).
//!
//! ## Route scope
//!
//! `auto-route` installs one of two scopes ([`TunRouteScope`]). The
//! classic TUN failure mode is the routing loop: a route into the device
//! that meow's *own* outbound dials also follow. Each scope rules it out
//! differently.
//!
//! **Global** (#375; the default on Linux, macOS and Windows) captures
//! everything the host originates, IPv6 too when the device has an
//! `inet6-address`. Loop freedom lives on the outbound path: every socket
//! meow creates is bound to the physical interface
//! (`meow_common::install_outbound_interface`: `SO_BINDTODEVICE` on Linux,
//! `IP_BOUND_IF` on macOS, `IP_UNICAST_IF` on Windows) before
//! connect/bind, and hostname dials resolve through meow's own resolver
//! hook. Startup fails closed if the binding cannot be installed.
//!
//! On Linux the device's default routes live in a routing table of their
//! own, which policy rules send only the flows the host originates to
//! (`policy_route.rs`): the replies on connections the host accepted from
//! another network keep the physical route, and traffic the host forwards
//! keeps the main table, where the fake-IP range is routed into the
//! device. Elsewhere — and on a Linux kernel without policy routing —
//! split default routes go in the main table: `0.0.0.0/1` + `128.0.0.0/1`
//! (on macOS an equivalent set that avoids the all-zero destination),
//! plus `::/1` + `8000::/1`.
//!
//! **Fake-IP** captures only the fake-IP range, loop-free by construction:
//!
//! 1. The OS resolver is pointed at an address inside the routed range, so
//!    DNS queries enter the tun and `dns-hijack` answers them with fake IPs.
//! 2. Client connections to those fake IPs route into the tun; the fake-IP
//!    rewrite recovers the hostname and rules match on domain.
//! 3. Outbound dials — proxy upstreams *and* DIRECT — go to real IPs, which
//!    are never inside the fake range, so they take the physical route and
//!    cannot loop. No SO_MARK, interface binding, or bypass routes needed.
//!
//! The trade-off: IP-literal traffic (no DNS lookup) is not captured.
//!
//! On Windows the device is a Wintun adapter. `wintun.dll` is resolved next
//! to the executable (official Windows zips ship it there), then the working
//! directory; if neither exists the official signed DLL embedded in the
//! binary is written out. The process must run elevated. On Linux/macOS
//! creating the device requires root (CAP_NET_ADMIN).

mod device;
mod direct_udp;
mod dns;
#[cfg(target_os = "linux")]
mod linux_address;
#[cfg(target_os = "windows")]
mod local_dns;
mod outbound_binding;
#[cfg(target_os = "linux")]
mod policy_route;
mod route;
mod system;
mod udp;
mod vnet;
#[cfg(target_os = "windows")]
mod windows_device;
#[cfg(any(test, target_os = "windows"))]
mod wintun;

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures::StreamExt;
use ipnet::{Ipv4Net, Ipv6Net};
use meow_common::{ConnType, Metadata, Network, ProxyConn};
use meow_tunnel::Tunnel;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tracing::{debug, info, warn};

// The sniff window/read helpers moved to `crate::stream_sniff`, shared
// with the WireGuard inbound's smoltcp path — the aliases keep this file's
// existing call sites and test imports unchanged.
use crate::stream_sniff::sniff_first_payload;

/// Bound on the first bytes gathered for a TLS sniff on lwIP flows.
const TUN_SNIFF_GATHER_MAX: usize = crate::stream_sniff::STREAM_SNIFF_GATHER_MAX;

/// Post-handshake sniff window: how long an accepted TUN TCP flow may stay
/// silent before it is dialed anyway with an empty prefix (#695).
///
/// Server-first clients (SMTP, POP3, IMAP, FTP, MySQL, VNC, SSH) send
/// nothing until they see the server's banner, so they pay this window
/// once before the dial — it must stay well under a second. 200 ms is
/// mihomo's pre-dial peek window (`tunnel/tunnel.go` `handleTCPConn`:
/// `SetReadDeadline(now + 200ms)` + `Peek(1)`, deadline error ignored).
/// A client-first flow's first segment normally follows the handshake ACK
/// back-to-back and lands well inside it; one that misses the window just
/// relays its bytes without a prefix. Routing reads the first bytes only
/// for a flow the tunnel cannot name (an unmapped fake IP):
/// `meow_tunnel::tcp::handle_tcp` sniffs its SNI / `Host`, through the
/// replayed prefix or its own short wait.
const TUN_SNIFF_WINDOW: Duration = crate::stream_sniff::STREAM_SNIFF_WINDOW;

use route::RouteGuard;

pub use outbound_binding::OutboundBinding;

/// Process-global serialization point for lwIP generations (issue #514).
/// `NetStack::new` must not run while a previous core is still tearing
/// down — aborted pump tasks are reaped asynchronously, so the core's
/// `core_done` signal is the only reliable barrier. The mutex is held
/// across the (synchronous) stack build so two listeners can never
/// interleave through the gate.
static PREVIOUS_CORE: tokio::sync::Mutex<Option<tokio::sync::watch::Receiver<bool>>> =
    tokio::sync::Mutex::const_new(None);

/// Serialization for uncancellable macOS/Windows DNS installs. The permit
/// wait happens in the async listener before the blocking install worker is
/// spawned: a startup cancelled or timed out while queued simply drops that
/// wait and never enters the install phase at all. Once acquired the permit
/// travels into the uncancellable worker and back out with its output; when
/// a timed-out startup abandons that output, the contained guard drops (and
/// synchronously restores) before the permit releases the next install.
#[cfg(not(target_os = "linux"))]
fn dns_guard_startup_semaphore() -> &'static Semaphore {
    static SEMAPHORE: std::sync::OnceLock<Semaphore> = std::sync::OnceLock::new();
    SEMAPHORE.get_or_init(|| Semaphore::new(1))
}

/// Field order is load-bearing: an abandoned output drops `result` — and
/// therefore an installed guard's synchronous restore — first, then the
/// windows loopback owner reclaims the service the override was pointed
/// at, and only then may the startup permit release the next installer.
/// The permit is shared behind an `Arc` because the loopback sockets hold
/// their own references inside their registrations until the last strong
/// reference — serve loop or in-flight reply — closes the port, so a
/// successor waiting on the same semaphore gate cannot bind port 53 before
/// the previous generation's sockets have actually let go of it.
#[cfg(not(target_os = "linux"))]
struct DnsGuardStartupOutcome {
    result: Option<dns::DnsGuard>,
    #[cfg(target_os = "windows")]
    loopback: LoopbackDnsOwner,
    permit: Arc<tokio::sync::SemaphorePermit<'static>>,
}

/// Upper bound on waiting for a previous lwIP core's teardown. Teardown is
/// a synchronous pcb sweep — well under a second — so this only bounds a
/// wedged-core scenario; proceeding past it logs loudly because two live
/// cores risk corrupting lwIP's process-global pcb lists.
const PREVIOUS_CORE_TEARDOWN_WAIT: Duration = Duration::from_secs(10);

/// Tracks all child `JoinHandle`s spawned by a TUN listener. On drop,
/// aborts every tracked task — this guarantees the TUN device and all its
/// resources are fully released even when the parent task is externally
/// aborted. `shutdown()` additionally awaits the owned children so a
/// natural exit leaves nothing still touching the old stack's channels.
struct TaskGroup {
    /// Children this group can join (uniform `()` output): per-flow TCP
    /// handlers, the UDP dispatcher, the Windows local-DNS task.
    owned: Vec<tokio::task::JoinHandle<()>>,
    /// Abort handles for tasks whose `JoinHandle` is awaited elsewhere —
    /// the device↔stack pumps are polled inside `run_inner`'s select loop.
    tracked: Vec<tokio::task::AbortHandle>,
}

impl TaskGroup {
    fn new() -> Self {
        Self {
            owned: Vec::new(),
            tracked: Vec::new(),
        }
    }

    /// Track a `JoinHandle<T>` by recording its `AbortHandle`. Used for
    /// tasks whose join is owned by `run_inner` itself (the pumps).
    fn push<T>(&mut self, h: &tokio::task::JoinHandle<T>) {
        self.tracked.retain(|a| !a.is_finished());
        self.tracked.push(h.abort_handle());
    }

    /// Spawn a future and automatically track its handle. Reaps finished
    /// tasks first so the group does not grow unboundedly with every
    /// accepted TCP flow.
    fn spawn(&mut self, f: impl std::future::Future<Output = ()> + Send + 'static) {
        self.owned.retain(|h| !h.is_finished());
        self.owned.push(tokio::spawn(f));
    }

    /// Abort every tracked child, then await the owned set (issue #514):
    /// `run_inner` returns only when no child can still hold a stack
    /// handle — the lwIP core's `core_done` (which the next generation
    /// gates on) only fires after all those handles are gone.
    async fn shutdown(&mut self) {
        for a in &self.tracked {
            a.abort();
        }
        for h in &self.owned {
            h.abort();
        }
        for h in self.owned.drain(..) {
            let _ = h.await;
        }
        self.tracked.clear();
    }
}

impl Drop for TaskGroup {
    fn drop(&mut self) {
        for a in &self.tracked {
            a.abort();
        }
        for h in &self.owned {
            h.abort();
        }
    }
}

/// Windows loopback DNS ownership, held purely for its position in the
/// frame's drop order. The service answers the system resolver while the
/// guard points it at loopback, so the task must not be stopped with the
/// pump/forward group: aborting here happens only when the frame itself
/// is torn down — after the guard's synchronous restore has run, because
/// the owner is declared before `_dns_guard`.
#[cfg(target_os = "windows")]
struct LoopbackDnsOwner(Option<tokio::task::JoinHandle<()>>);

#[cfg(target_os = "windows")]
impl Drop for LoopbackDnsOwner {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// Ordered teardown for a listener whose pumps and child tasks have already
/// been spawned. The traffic-import guards are dropped only after no pump or
/// subtask can still consume imported traffic. Callers keep any DNS guard
/// outside this helper so its synchronous restore happens after traffic
/// import has been revoked.
async fn shutdown_started_listener(
    pump_in: tokio::task::JoinHandle<io::Result<()>>,
    pump_out: tokio::task::JoinHandle<io::Result<()>>,
    mut tasks: TaskGroup,
    route_teardown: TunRouteTeardown,
) {
    pump_in.abort();
    pump_out.abort();
    if !pump_in.is_finished() {
        let _ = pump_in.await;
    }
    if !pump_out.is_finished() {
        let _ = pump_out.await;
    }
    tasks.shutdown().await;
    drop(route_teardown);
}

/// Listener-facing subset of the `tun:` config section, mapped from
/// `meow_config::TunConfig` by the app layer (mirrors how the other
/// listeners take plain ctor args rather than depending on meow-config).
#[derive(Debug, Clone)]
pub struct TunListenerConfig {
    /// Device name. `None` lets the platform pick (`utunN` on macOS).
    pub device: Option<String>,
    /// Device MTU. The config layer enforces ≥ 1280 (RFC 8200 §5).
    pub mtu: u16,
    /// Address + prefix assigned to the device.
    pub inet4_address: Ipv4Net,
    /// IPv6 address + prefix assigned to the device; `None` = IPv4-only.
    /// In global scope it also adds the IPv6 split default routes (#375).
    pub inet6_address: Option<Ipv6Net>,
    /// Install routes on startup (removed on shutdown). What gets routed is
    /// selected by `route_scope`.
    pub auto_route: bool,
    /// Scope of the installed routes (#375).
    pub route_scope: TunRouteScope,
    /// Physical interface outbound sockets bind to in global scope; `None`
    /// = auto-detect from the default route. Ignored in fake-IP scope.
    pub outbound_interface: Option<String>,
    /// Answer UDP :53 flows with the in-process DNS resolver.
    pub dns_hijack: bool,
    /// Idle timeout for UDP flows (flow-table eviction).
    pub udp_timeout: Duration,
    /// Cap on concurrent TUN TCP handler tasks. Inherited from the
    /// top-level `max-connections` key (default 256; `0` = unlimited).
    pub max_connections: usize,
    /// Which stack terminates TCP (see [`TunStack`]).
    pub stack: TunStack,
}

/// Which stack terminates the device's TCP flows (`tun.stack`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TunStack {
    /// The userspace lwIP stack, for every protocol.
    #[default]
    Lwip,
    /// TCP goes to the host kernel's stack through an address rewrite in
    /// the packet pump (`system.rs`), as mihomo's system stack does; UDP
    /// is parsed and built in the pump, with fragments and IPv6 extension
    /// headers (and ICMP) left to lwIP. Linux only — elsewhere it falls back to
    /// [`TunStack::Lwip`].
    System,
}

/// Which routes `auto_route` installs (#375; see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TunRouteScope {
    /// Route only the fake-IP range — loop-free by construction.
    #[default]
    FakeIp,
    /// Route everything the host originates — IPv4, and IPv6 when the
    /// device has an IPv6 address — into the device; outbound sockets bind
    /// to the physical interface for loop avoidance.
    Global,
}

/// Outcome of TUN listener startup, sent through the readiness channel.
/// Allows callers to distinguish immediate setup failure from a timeout
/// without waiting for the full `TUN_STARTUP_TIMEOUT`.
/// Revoke every Linux dns-guard install intent allocated so far. A config
/// reload whose final document has no effective guard calls this after
/// stopping TUN: the serialized file mutation lets any in-flight install
/// finish first, and every still-queued pending generation then fails its
/// ownership re-check instead of writing to system DNS after its generation
/// died. No-op off Linux.
pub fn revoke_pending_dns_guard_installs() {
    #[cfg(target_os = "linux")]
    dns::linux::revoke_pending_guard_installs();
}

pub enum TunReady {
    /// Device + stack + child tasks are fully initialized.
    Ready {
        /// The lwIP core's done signal — it flips `true` once that
        /// generation's teardown fully completes, which the owner must
        /// await before permitting a successor stack (issue #514).
        core_done: tokio::sync::watch::Receiver<bool>,
        /// Live UDP flow-table occupancy — the sum over every UDP read
        /// loop's table (each applies only its own deltas), readable at
        /// any time for observability (issue #515).
        udp_flows: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    },
    /// Setup failed before reaching the accept loop.  The String carries
    /// the underlying error message so callers can surface it directly.
    Failed(String),
}

/// RAII helper that guarantees the readiness oneshot is always fired.
///
/// If `ready()` is called, the sender sends `TunReady::Ready` and is
/// consumed (no drop-side-effect).  If the notifier is dropped without
/// a prior `ready()` call — e.g. because `run()` hit a `?` and the
/// local variable goes out of scope — the sender fires
/// `TunReady::Failed(...)` so the caller gets an immediate,
/// descriptive error instead of a bare `RecvError`.
struct ReadyNotifier {
    tx: Option<tokio::sync::oneshot::Sender<TunReady>>,
}

impl ReadyNotifier {
    fn new(tx: tokio::sync::oneshot::Sender<TunReady>) -> Self {
        Self { tx: Some(tx) }
    }

    /// Consume the notifier and send `TunReady::Ready` carrying the lwIP
    /// core's done signal and the UDP flow-table gauge.
    fn ready(
        mut self,
        core_done: tokio::sync::watch::Receiver<bool>,
        udp_flows: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(TunReady::Ready {
                core_done,
                udp_flows,
            });
        } else {
            tracing::warn!("ReadyNotifier::ready called but tx was already None");
        }
    }

    /// Consume the notifier and send `TunReady::Failed` carrying the real
    /// setup error, so callers surface the underlying cause instead of the
    /// generic drop-time message.
    fn fail(mut self, msg: String) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(TunReady::Failed(msg));
        }
    }
}

impl Drop for ReadyNotifier {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(TunReady::Failed(
                "listener setup failed before reaching readiness".into(),
            ));
        }
    }
}

/// Linux only: the dns guard write-once slot and its exclusion
/// registration in one shared object. The blocking install deposits the
/// guard here directly, so its join output is only the install status and
/// a completed-but-unreceived output can never drop a bare guard inside
/// the async frame — ahead of the route teardown and the device fd — when
/// a same-pass pump death or the startup timeout abandons the JoinHandle.
/// The blocking thread holds this object alone, never the device: the fd
/// still closes at the async frame's last close regardless of how long the
/// uncancellable file transaction takes, while the registration stays
/// active for exactly as long as the install can still publish or restore
/// a resolv.conf pointing at these addresses. Field order is load-bearing:
/// the guard's synchronous restore runs first and only then may the
/// exclusion registration retire.
#[cfg(target_os = "linux")]
struct LinuxDnsGuardSlot {
    /// Write-once because one guard install exists per listener generation.
    /// It stays empty when the install is cancelled before its fill, so
    /// every pre-install failure teardown restores nothing; an install
    /// completing after the frame died deposits here anyway, and the
    /// closure's own last reference then runs the restore in the blocking
    /// thread — still after the device fd is gone.
    guard: std::sync::OnceLock<dns::DnsGuard>,
    /// Kept after the guard slot so the exclusion outlives the restore:
    /// a resolv.conf still pointing at these addresses must never become
    /// discoverable as a System upstream.
    #[allow(dead_code)]
    registration: meow_common::SystemDnsRegistration,
}

/// The reference-counted device half shared by the pumps and the route
/// teardown frame — deliberately nothing else, so the transient Linux
/// device is destroyed at teardown's last close. Routes are intentionally
/// not in this object; see [`TunRouteTeardown`].
struct TunDevice {
    pub(super) device: tun_rs::AsyncDevice,
    /// Linux only: the shared guard slot, released after the device fd so
    /// the restore and the exclusion retirement it contains can never begin
    /// while this fd is still open. Because the pumps and the teardown
    /// frame share the device through `Arc`, those steps happen at the last
    /// close — after every pump is dead and the kernel-connected subnet
    /// route is already gone — instead of inside the listener frame while
    /// the ownerless device keeps importing traffic into a black hole.
    #[cfg(target_os = "linux")]
    linux_dns_guard_slot: Arc<LinuxDnsGuardSlot>,
    /// Kept after the device so the exclusion outlives every pump-held route
    /// owner; dropping the parent task must not retire it first.
    #[cfg(not(target_os = "linux"))]
    #[allow(dead_code)]
    system_dns_registration: Arc<meow_common::SystemDnsRegistration>,
}

/// Output of the blocking device builder.
struct OpenedTunDevice {
    device: tun_rs::AsyncDevice,
    if_index: u32,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LinuxTunProvenance {
    /// The kernel assigned an unused temporary name to a new transient
    /// device, and renaming that object to the requested name succeeded.
    /// Because name allocation and rename both serialize in the kernel, this
    /// object cannot be an operator-created device that won a name race.
    Created,
    /// The requested name already existed before the open. This device is
    /// operator state: meow may use a complete configuration but must not
    /// add or delete its addresses.
    AttachedPreexisting,
}

#[cfg(target_os = "linux")]
fn linux_interface_name_present(name: &str) -> bool {
    let Ok(name) = std::ffi::CString::new(name) else {
        // Invalid input must fail closed as operator-occupied rather than be
        // treated as a safely vacant creation name.
        return true;
    };
    unsafe { libc::if_nametoindex(name.as_ptr()) != 0 }
}

#[cfg(all(test, target_os = "linux"))]
static HIDE_CONFIRMED_NETWORKS: AtomicBool = AtomicBool::new(false);

/// Test-only pre-readiness settle gate; see the startup liveness close.
#[cfg(test)]
static PRE_READINESS_SETTLE: AtomicBool = AtomicBool::new(false);

#[cfg(all(test, target_os = "linux"))]
fn hide_confirmed_networks_for_test() {
    HIDE_CONFIRMED_NETWORKS.store(true, Ordering::SeqCst);
}

#[cfg(all(test, target_os = "linux"))]
fn clear_hidden_confirmed_networks_for_test() {
    HIDE_CONFIRMED_NETWORKS.store(false, Ordering::SeqCst);
}

/// Test-only interposition immediately before the post-write address
/// confirmation. Real-device probes use it to model a network manager that
/// changes operator state after meow captured its initial evidence.
#[cfg(all(test, target_os = "linux"))]
type BeforeConfirmAction = fn() -> io::Result<()>;

#[cfg(all(test, target_os = "linux"))]
static BEFORE_CONFIRM_ACTION_FOR_TEST: std::sync::Mutex<Option<BeforeConfirmAction>> =
    std::sync::Mutex::new(None);

#[cfg(all(test, target_os = "linux"))]
fn set_before_confirm_action_for_test(action: BeforeConfirmAction) {
    *BEFORE_CONFIRM_ACTION_FOR_TEST
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(action);
}

#[cfg(all(test, target_os = "linux"))]
fn clear_before_confirm_action_for_test() {
    *BEFORE_CONFIRM_ACTION_FOR_TEST
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
}

/// Route ownership deliberately outside `Arc<TunDevice>`. An aborted
/// listener task must stop traffic import immediately even if a blocking
/// dns-guard file transaction is still in flight: once the pumps are
/// cancelled, every imported packet is a black hole. Keeping these guards
/// in the async listener frame makes abort drop them immediately, while
/// the final `device` clone inside this frame keeps the adapter alive for
/// the deletion itself even if pump tasks still hold other clones. Field
/// order is load-bearing: policy rules and main-table routes go first,
/// then the outbound binding they required, then the device reference.
///
/// Linux retirement of a created device is the transient fd's last close,
/// never a link write: an ifindex is recycled as soon as the kernel
/// unregisters its device, so no netlink message addressed by index or
/// name can provably hit the object meow created rather than a later
/// occupant of either identifier. Because nothing outside the pumps and
/// this frame holds the device, that close is exactly what withdraws the
/// kernel-connected subnet once the pumps stop.
struct TunRouteTeardown {
    #[cfg(target_os = "linux")]
    #[allow(dead_code, reason = "held only for its Drop side effect")]
    policy_routes: Option<policy_route::PolicyRoutes>,
    #[allow(dead_code, reason = "held only for its Drop side effect")]
    route_guard: Option<RouteGuard>,
    #[allow(dead_code, reason = "held only for its Drop side effect")]
    iface_guard: Option<OutboundBinding>,
    #[allow(dead_code, reason = "keeps the adapter alive while routes are deleted")]
    device: Arc<TunDevice>,
}

/// Linux promised an OS-resolver redirect whenever fake-ip `dns-hijack` is
/// active. A guard that failed — or one that was cancelled before becoming
/// active — therefore cannot be just another optional startup decoration:
/// readiness without it would be silent false success. The blocking install
/// deposits the guard itself into the device's shared slot, so the join
/// output is only the activation status: the guard object never travels
/// through the async frame.
#[cfg(target_os = "linux")]
fn require_linux_dns_guard(outcome: io::Result<bool>) -> io::Result<()> {
    match outcome {
        Ok(true) => Ok(()),
        Ok(false) => Err(io::Error::other(
            "linux dns-guard install did not become active",
        )),
        Err(error) => Err(error),
    }
}

pub struct TunListener {
    tunnel: Tunnel,
    cfg: TunListenerConfig,
    name: String,
    /// Optional readiness signal: sent once after the device, stack, and
    /// child tasks are fully initialized (before the accept loop).
    /// If the listener fails before reaching that point the notifier's
    /// `Drop` impl sends `TunReady::Failed`, giving callers an immediate
    /// error without waiting for a timeout.
    ready: Option<tokio::sync::oneshot::Sender<TunReady>>,
    /// Global-scope binding installed by the caller before this listener
    /// was built (see [`Self::with_outbound_binding`]).
    outbound_binding: Option<OutboundBinding>,
    /// The top-level `sniffer:` (TLS SNI / HTTP Host), as mihomo applies it
    /// to TUN flows too.
    sniffer: Option<Arc<crate::sniffer::SnifferRuntime>>,
    /// `proxy`/`rule` override a `listeners: type: tun` entry declares —
    /// stamped onto every flow's metadata before routing (upstream's
    /// `Additions` shape). `None` on the top-level `tun:` device.
    route_override: Option<meow_common::InboundRouteOverride>,
    /// Divert TCP :53 flows into the in-process DNS service — part of the
    /// top-level `tun:` section's `dns-hijack` contract (docs/tun.md), not
    /// the named `type: tun` entry's: a named entry's `dns-hijack` admits
    /// wildcard UDP targets only, so this stays `false` on that path.
    tcp_dns_hijack: bool,
    /// Linux resolv.conf ownership generation allocated when this listener
    /// generation is launched, not when its delayed filesystem worker happens
    /// to reach the DNS stage.
    #[cfg(target_os = "linux")]
    linux_guard_control: dns::LinuxGuardInstallControl,
    /// Fake-IP geometry (gateway, routed ranges) setup reads instead of
    /// the tunnel's live slot. A reload that changes `dns.fake-ip-range*`
    /// builds the candidate resolver before it is published;
    /// [`Self::with_setup_resolver`] extracts this geometry eagerly so the
    /// device's gateway/routes come from the generation being committed.
    setup_geometry: Option<FakeIpGeometry>,
    /// Bounded candidate-resolver pin used only by DNS hijack until the
    /// tunnel publishes that very resolver at commit. It is self-releasing
    /// and therefore does not recreate the lifetime problem the geometry
    /// snapshot solved.
    setup_resolver_pin: Option<SetupResolverPin>,
}

impl TunListener {
    pub fn new(tunnel: Tunnel, cfg: TunListenerConfig, name: String) -> Self {
        Self {
            tunnel,
            cfg,
            name,
            ready: None,
            outbound_binding: None,
            sniffer: None,
            route_override: None,
            tcp_dns_hijack: false,
            #[cfg(target_os = "linux")]
            linux_guard_control: dns::LinuxGuardInstallControl::new(),
            setup_geometry: None,
            setup_resolver_pin: None,
        }
    }

    /// Stamp the named entry's `proxy`/`rule` override onto each flow
    /// (`InboundRouteOverride::apply`), as every socket listener does.
    pub fn with_route_override(mut self, ov: Option<meow_common::InboundRouteOverride>) -> Self {
        self.route_override = ov;
        self
    }

    /// Whether this device also diverts TCP :53 into the DNS service —
    /// the top-level `tun:` spawn paths pass their `dns_hijack` here; the
    /// named `type: tun` path never calls it (UDP-only contract).
    pub fn with_tcp_dns_hijack(mut self, on: bool) -> Self {
        self.tcp_dns_hijack = on;
        self
    }

    /// Name TCP flows with the configured sniffer (ignored when disabled).
    pub fn with_sniffer(mut self, sniffer: Arc<crate::sniffer::SnifferRuntime>) -> Self {
        if sniffer.is_enabled() {
            self.sniffer = Some(sniffer);
        }
        self
    }

    /// Override the resolver setup reads for fake-IP geometry and pin the
    /// same generation for the bounded UDP-hijack startup window. `None`
    /// (the default) keeps both setup geometry and traffic resolver reads
    /// on the tunnel's live resolver.
    pub fn with_setup_resolver(mut self, resolver: Option<Arc<meow_dns::Resolver>>) -> Self {
        self.setup_geometry = resolver.as_deref().map(FakeIpGeometry::extract);
        let predecessor = self.tunnel.resolver();
        self.setup_resolver_pin =
            resolver.map(|resolver| SetupResolverPin::new(resolver, Arc::downgrade(&predecessor)));
        self
    }

    /// Hand over an [`OutboundBinding`] the caller installed early — the
    /// binary does so before its first startup dial, and a config reload
    /// before the reload's first dial, so no socket predates the binding
    /// (issue #695). The listener uses it instead of installing its own
    /// and owns it from here on: it is given up with the routes on
    /// teardown, or straight away if startup fails or the listener is
    /// dropped without running. Ignored (and so given up) outside global
    /// route scope.
    pub fn with_outbound_binding(mut self, binding: OutboundBinding) -> Self {
        self.outbound_binding = Some(binding);
        self
    }

    /// Attach a readiness signal. The sender will fire `TunReady::Ready`
    /// after device creation + stack init + child-task setup succeeds,
    /// and before the accept loop starts.  If `run()` fails before
    /// reaching that point the notifier's `Drop` impl sends
    /// `TunReady::Failed(msg)`, giving callers an immediate error without
    /// waiting for a timeout.
    pub fn with_readiness_signal(mut self, tx: tokio::sync::oneshot::Sender<TunReady>) -> Self {
        self.ready = Some(tx);
        self
    }

    pub async fn run(mut self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        // Extract the readiness sender into a notifier so setup failures
        // reach the caller immediately: an `Err` from `run_inner` sends
        // `TunReady::Failed` with the real error message, and if the future
        // is dropped mid-setup the notifier's `Drop` impl sends a generic
        // failure — either way no timeout wait.
        let mut notifier = self.ready.take().map(ReadyNotifier::new);
        let preinstalled = self.outbound_binding.take();
        let result = self.run_inner(&mut notifier, preinstalled).await;
        if let Err(e) = &result {
            if let Some(n) = notifier.take() {
                n.fail(e.to_string());
            }
        }
        result
    }

    async fn run_inner(
        &self,
        notifier: &mut Option<ReadyNotifier>,
        preinstalled: Option<OutboundBinding>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let t0 = Instant::now();
        info!("TUN listener '{}' starting...", self.name);

        let cfg = &self.cfg;
        // Fake-IP gateway/range geometry is setup-time state: a reload
        // that changes `dns.fake-ip-range*` hands the candidate resolver
        // in via `with_setup_resolver`, which extracts the geometry so
        // the device is built for the generation being committed — and
        // so the resolver is not retained for the listener's life (a
        // survivor of a DNS-only reload would otherwise pin the retired
        // resolver's caches). The fallback snapshot reads the live slot
        // once and drops the Arc the same way. Everything that serves
        // live flows below keeps reading `self.tunnel`'s slot.
        let geometry = self
            .setup_geometry
            .unwrap_or_else(|| FakeIpGeometry::extract(self.tunnel.resolver().as_ref()));
        // Capture geometry is known before the device exists. Registering it
        // before address/policy-route setup removes the startup self-query
        // window; a failed attempt simply drops its conservative registration.
        let fake_ip_nets = fake_ip_route_nets(&geometry, cfg.inet6_address.is_some());

        // Windows: sidecar wintun.dll next to the exe / in cwd, else extract
        // the official DLL embedded in this binary. Fail before the retry
        // loop so a missing library is not a generic device-create error.
        #[cfg(target_os = "windows")]
        let wintun_file = {
            let path = wintun::resolve_wintun_dll()?;
            info!("using Wintun library {}", path.display());
            path.to_string_lossy().into_owned()
        };

        // Try up to 5 device names and IPs in case the previous instance
        // left a stale adapter that hasn't been cleaned up yet (common on
        // Windows after an unclean shutdown).  After the first retry fails,
        // we also rotate the TUN addresses (IPv4 and IPv6 alike) to work
        // around address conflicts.
        //
        // Each attempt runs on a blocking thread; the outer caller's
        // TUN_STARTUP_TIMEOUT guards the overall time spent here.
        const MAX_TUN_RETRIES: u32 = 5;
        const TUN_CREATE_RETRY_DELAY: Duration = Duration::from_millis(500);
        let base_addr = cfg.inet4_address.addr();
        let prefix = cfg.inet4_address.prefix_len();
        let fake_ip_gateway = match geometry.v4_gateway {
            Some(std::net::IpAddr::V4(gateway)) => Some(gateway),
            _ => None,
        };
        let mut device: Option<tun_rs::AsyncDevice> = None;
        let mut dev_name = String::new();
        let mut used_addr = base_addr;
        // The IPv6 address the device actually carries: attempt >= 2
        // rotates it inside the configured subnet, so the startup log
        // records the rotated value, not just the configured one.
        let mut used_addr6 = cfg.inet6_address.map(|net| net.addr());
        let mut last_err: Option<String>;
        let mut if_index: Option<u32> = None;
        let mut system_dns_registration = None;
        for attempt in 0..MAX_TUN_RETRIES {
            let name = device_name_for_attempt(cfg.device.as_deref(), attempt);

            // Rotate the addresses after the first retry fails
            // (attempt >= 2), so a conflict with an address another
            // adapter still holds is worked around (`rotate_v4`); the
            // IPv6 one steps within the configured subnet.
            let addr = if cfg.device.is_some() {
                // An explicit persistent device is configured by its operator
                // with the exact requested addresses. Rotating those inputs on
                // retry would turn a transient failure into a permanent missing
                // address on the same read-only device.
                base_addr
            } else {
                rotate_v4(base_addr, attempt, fake_ip_gateway)
            };
            let ip_display = format!("{addr}/{prefix}");

            // Copy the values we need inside `spawn_blocking` so we don't
            // borrow `cfg` across the closure boundary.
            let mtu = cfg.mtu;
            let inet6 = cfg.inet6_address.map(|net| {
                if cfg.device.is_some() {
                    net
                } else {
                    rotate_v6(net, attempt)
                }
            });
            let name_for_closure = name.clone();
            #[cfg(target_os = "windows")]
            let wintun_file = wintun_file.clone();

            // Publish this attempt's exact device addresses and capture
            // ranges before the blocking builder can assign either address.
            // On retry the new registration is installed before the old one
            // drops, so there is no unregistered gap while an adapter is
            // being torn down asynchronously.
            let mut attempt_owned = std::collections::BTreeSet::from([std::net::IpAddr::V4(addr)]);
            if let Some(v6) = inet6 {
                attempt_owned.insert(std::net::IpAddr::V6(v6.addr()));
            }
            if let Some(gateway) = fake_ip_gateway {
                attempt_owned.insert(std::net::IpAddr::V4(gateway));
            }
            let routed_fake_ip_nets = if cfg.auto_route {
                fake_ip_nets.clone()
            } else {
                Vec::new()
            };
            system_dns_registration = Some({
                let _publication = meow_common::lock_system_dns_publication();
                meow_common::register_system_dns_exclusions(
                    routed_fake_ip_nets,
                    attempt_owned,
                    Vec::new(),
                )
            });

            let display_name = name.as_deref().unwrap_or("<platform default>");
            info!(
                "creating TUN device '{}' with {} (attempt {}/{})...",
                display_name,
                ip_display,
                attempt + 1,
                MAX_TUN_RETRIES,
            );

            // Only Linux opens the device with offload (the system
            // stack's virtio framing): elsewhere `stack: system` falls
            // back to lwIP, so the flag must not turn a plain
            // device-create failure into a bogus "offload unavailable"
            // warn-and-retry.
            let offload = cfg!(target_os = "linux") && cfg.stack == TunStack::System;
            // The registration moves INTO the blocking closure and travels
            // back out with its result. A cancelled startup cannot detach it
            // early: the builder keeps running to completion, and when the
            // abandoned output is dropped the device teardown is ordered
            // before the exclusion release — the device addresses are never
            // exposed unregistered while the builder can still assign them.
            let attempt_registration = system_dns_registration
                .take()
                .expect("each attempt registers its exclusions before building");
            match tokio::task::spawn_blocking(move || -> (
                io::Result<OpenedTunDevice>,
                meow_common::SystemDnsRegistration,
            ) {
                let outcome: io::Result<OpenedTunDevice> = (|| {
                #[cfg(target_os = "linux")]
                let attach_preexisting = name_for_closure
                    .as_deref()
                    .is_some_and(linux_interface_name_present);
                let make = |offload: bool| {
                let mut builder = tun_rs::DeviceBuilder::new();
                // Linux must not let tun-rs apply SIOCSIFMTU before the
                // opened interface's ownership evidence exists; the exact
                // device is examined first and MTU is applied only after
                // that evidence has been captured below.
                #[cfg(not(target_os = "linux"))]
                {
                    builder = builder.mtu(mtu);
                }
                // The system stack takes TSO/GRO aggregates: one NAT
                // rewrite and one write per up-to-64 KiB segment.
                #[cfg(target_os = "linux")]
                if offload {
                    builder = builder.offload(true);
                }
                #[cfg(not(target_os = "linux"))]
                let _ = offload;
                // Windows assigns addresses after the adapter exists because
                // builder-assigned ones start out tentative. Linux does the
                // same for ownership: builder assignment would happen before
                // the opened interface's exact ifindex could be enumerated.
                #[cfg(all(not(target_os = "windows"), not(target_os = "linux")))]
                {
                    builder = builder.ipv4(addr, prefix, None);
                    if let Some(v6) = inet6 {
                        builder = builder.ipv6(v6.addr(), v6.prefix_len());
                    }
                }
                #[cfg(target_os = "linux")]
                {
                    // Opening a persistent device must not clear IFF_UP: on
                    // Linux that transition can make the kernel drop every
                    // static IPv6 address before ownership evidence exists.
                    builder = builder.inherit_enable_state();
                }
                if let Some(n) = &name_for_closure {
                    #[cfg(target_os = "linux")]
                    if attach_preexisting {
                        builder = builder.name(n);
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        builder = builder.name(n);
                    }
                }
                // Pin the Wintun DLL we resolved above so tun-rs does not
                // walk the process DLL search path. The clone keeps
                // `make` callable a second time — moving the String out
                // would make it FnOnce and the no-offload fallback below
                // would not compile.
                #[cfg(target_os = "windows")]
                {
                    builder = builder.wintun_file(wintun_file.clone()).wintun_log(true);
                }
                // tun-rs opens a same-named, non-orphaned adapter instead
                // of creating one (an orphaned one it replaces), and
                // Wintun does not delete a merely-opened adapter when it
                // is closed: this run then replaces that adapter's
                // addresses. Warn so the reuse is visible.
                #[cfg(target_os = "windows")]
                if let Some(n) = &name_for_closure {
                    match windows_device::adapter_exists(n) {
                        Ok(true) => warn!(
                            "adapter '{n}' already exists; opening it and replacing the addresses it carries"
                        ),
                        Ok(false) => {}
                        Err(e) => {
                            warn!("could not check whether adapter '{n}' already exists: {e}");
                        }
                    }
                }
                builder
                };
                // A kernel without TSO on TUN keeps the plain framing.
                let device = match make(offload).build_async() {
                    Err(e) if offload => {
                        warn!("tun: offload unavailable ({e}); the system stack runs without TSO/GRO");
                        make(false).build_async()?
                    }
                    r => r?,
                };
                #[cfg(target_os = "linux")]
                let provenance = if attach_preexisting {
                    LinuxTunProvenance::AttachedPreexisting
                } else {
                    if let Some(name) = &name_for_closure {
                        if device.name()? != *name {
                            // A fresh TUN whose kernel-assigned temporary name
                            // is renamed to the requested name cannot be an
                            // operator device that lost a create race: a racing
                            // occupant makes this exact rename fail instead.
                            device.set_name(name)?;
                        }
                        if device.name()? != *name {
                            return Err(io::Error::other(format!(
                                "fresh TUN device did not retain requested name {name}"
                            )));
                        }
                    }
                    LinuxTunProvenance::Created
                };
                // One read of the index serves both the address setup
                // and the caller.
                let if_index = device.if_index()?;
                // On failure the adapter drops here and the attempt retries.
                #[cfg(target_os = "windows")]
                windows_device::configure_addresses(
                    if_index,
                    Ipv4Net::new_assert(addr, prefix),
                    inet6,
                )?;
                #[cfg(target_os = "linux")]
                {
                    let mut socket = linux_address::AddressSocket::new()?;
                    // State evidence precedes the first mutation. In
                    // particular SIOCSIFMTU is not inside tun-rs' builder on
                    // Linux anymore: lowering MTU can make the kernel drop a
                    // reused interface's IPv6 state before meow even knows
                    // that state exists.
                    let initial_link = socket.link_info(if_index)?;
                    let opened_networks = socket.networks(if_index)?;
                    let v4 = ipnet::IpNet::V4(ipnet::Ipv4Net::new_assert(addr, prefix));
                    let mut required_networks = vec![v4];
                    if let Some(v6net) = inet6 {
                        required_networks.push(ipnet::IpNet::V6(ipnet::Ipv6Net::new_assert(
                            v6net.addr(),
                            v6net.prefix_len(),
                        )));
                    }
                    if provenance == LinuxTunProvenance::AttachedPreexisting {
                        if let Some(missing) = required_networks
                            .iter()
                            .find(|network| !opened_networks.contains(network))
                        {
                            return Err(io::Error::other(format!(
                                "preexisting TUN interface lacks required address {missing}: meow never adds addresses to operator-owned devices"
                            )));
                        }
                    }
                    let current_mtu = initial_link.mtu.ok_or_else(|| {
                        io::Error::other("opened TUN interface did not report an MTU")
                    })?;
                    if current_mtu != u32::from(mtu) {
                        device.set_mtu(mtu)?;
                    }
                    let configure = (|| {
                        if provenance == LinuxTunProvenance::Created {
                            for network in required_networks.iter().copied() {
                                match socket.add_address_exclusive(if_index, network)? {
                                    linux_address::AddressAddOutcome::Created
                                    | linux_address::AddressAddOutcome::AlreadyPresent => {}
                                    linux_address::AddressAddOutcome::CommitUnknown(error) => {
                                        // A post-send receipt failure is not
                                        // proof of creation, and even proof of
                                        // creation could not make a later kernel
                                        // object continuously attributable. The
                                        // fresh transient device is simply
                                        // dropped here; its fd teardown is the
                                        // only cleanup whose ownership is proof.
                                        return Err(io::Error::other(format!(
                                            "commit state of required TUN address {network} is unknown: {error}"
                                        )));
                                    }
                                }
                            }
                        }
                        #[cfg(test)]
                        if let Some(action) = *BEFORE_CONFIRM_ACTION_FOR_TEST
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                        {
                            action()?;
                        }
                        // Readiness needs positive evidence that every required
                        // address object is present on this exact interface
                        // before the device is enabled.
                        #[allow(unused_mut)]
                        let mut confirmed = socket.networks(if_index)?;
                        #[cfg(test)]
                        if HIDE_CONFIRMED_NETWORKS.load(Ordering::SeqCst) {
                            confirmed.clear();
                        }
                        if let Some(missing) = required_networks
                            .iter()
                            .find(|network| !confirmed.contains(network))
                        {
                            return Err(io::Error::other(format!(
                                "required TUN address {missing} is absent after configuration"
                            )));
                        }
                        device.enabled(true)
                    })();
                    // Every fallible step above precedes the first and only
                    // `enabled(true)`. A failure therefore must not write the
                    // enable state at all: the initial bit is already stale in
                    // exactly the window where an operator may have brought a
                    // persistent interface up, and rewriting it can delete the
                    // operator's IPv6 configuration.
                    configure?;
                }
                Ok(OpenedTunDevice { device, if_index })
                })();
                (outcome, attempt_registration)
            })
            .await
            {
                Ok((Ok(opened), registration)) => {
                    system_dns_registration = Some(registration);
                    let OpenedTunDevice {
                        device: d,
                        if_index: idx,
                    } = opened;
                    dev_name = d
                        .name()
                        .unwrap_or_else(|_| name.clone().unwrap_or_default());
                    used_addr = addr;
                    used_addr6 = inet6.map(|net| net.addr());
                    device = Some(d);
                    if_index = Some(idx);
                    break;
                }
                Ok((Err(e), registration)) => {
                    system_dns_registration = Some(registration);
                    warn!("failed to create or configure TUN device '{display_name}': {e}");
                    last_err = Some(e.to_string());
                }
                Err(join_err) => {
                    warn!(
                        "spawn_blocking for TUN device '{}' panicked: {join_err}",
                        display_name
                    );
                    last_err = Some(join_err.to_string());
                }
            }

            if attempt + 1 >= MAX_TUN_RETRIES {
                let detail = last_err.map(|e| format!(": {e}")).unwrap_or_default();
                return Err(Box::new(io::Error::other(format!(
                    "failed to set up TUN device after {MAX_TUN_RETRIES} attempts{detail}"
                ))));
            }

            // The point of retrying is to outlast an asynchronously
            // closing stale adapter (common on Windows after an unclean
            // shutdown) — back-to-back attempts would race ahead of the
            // cleanup they exist to wait for. Bounded by TUN_STARTUP_TIMEOUT
            // (issue #641).
            tokio::time::sleep(TUN_CREATE_RETRY_DELAY).await;
        }
        // SAFETY: the loop either breaks with `device = Some(...)` and
        // `dev_name` set, or returns `Err` above.
        let device = device.unwrap();
        // SAFETY: set on the same break that sets `device`.
        let if_index = if_index.unwrap();

        let tun_create_ms = t0.elapsed().as_secs_f64() * 1000.0;
        info!("TUN device '{dev_name}' created in {tun_create_ms:.0}ms");

        // Global route scope (#375): before any routes go in, the
        // outbound-interface binding must be installed so meow's own dials
        // cannot loop back into the device — usually it already is (the
        // binary installs it before its first startup dial, a config
        // reload before the reload's first dial; issue #695).
        // Fail closed — a global default route without working loop
        // avoidance would blackhole the host's connectivity.
        let iface_guard = if cfg.auto_route && cfg.route_scope == TunRouteScope::Global {
            Some(match preinstalled {
                Some(binding) => binding,
                None => OutboundBinding::install(cfg.outbound_interface.as_deref())?,
            })
        } else {
            drop(preinstalled);
            None
        };

        // The subnet of the address the device took: a retry can step
        // off the configured one (`rotate_v4`). The IPv6 one stays inside
        // the configured subnet (`rotate_v6`). `nat` is filled in once
        // the system stack binds and picks its peer addresses.
        let mut tun_net = udp::TunNets {
            v4: Ipv4Net::new_assert(used_addr, prefix),
            v6: cfg.inet6_address,
            nat: None,
        };
        let fake_ip_nets = fake_ip_route_nets(&geometry, cfg.inet6_address.is_some());
        if cfg.inet6_address.is_none() && geometry.v6_net.is_some() {
            warn!(
                "tun '{}': 'dns.fake-ip-range6' is configured but the device has no \
                 'inet6-address' — fake AAAA answers have no route into '{dev_name}'. \
                 'inet6-address' applies only under 'auto-route: true'.",
                self.name
            );
        }

        // Global scope on Linux: the device's default routes go in a table
        // of their own, which policy rules send only the flows this host
        // originates to (see `policy_route.rs`). Without policy routing
        // the split defaults below go in the main table instead.
        #[cfg(target_os = "linux")]
        let policy_routes = if cfg.auto_route && cfg.route_scope == TunRouteScope::Global {
            let (v4, v6) = (tun_net.v4, tun_net.v6);
            match tokio::task::spawn_blocking(move || {
                policy_route::PolicyRoutes::setup(if_index, v4, v6)
            })
            .await
            {
                Ok(Ok(routes)) => Some(routes),
                Ok(Err(e)) => {
                    warn!(
                        "tun '{}': policy routing unavailable ({e}); routing everything \
                         through the main table instead, which also sends the replies on \
                         connections accepted from other networks into '{dev_name}'",
                        self.name
                    );
                    None
                }
                Err(join_err) => {
                    return Err(Box::new(io::Error::other(format!(
                        "policy-route spawn_blocking panicked: {join_err}"
                    ))));
                }
            }
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        let policy_routed = policy_routes.is_some();
        #[cfg(not(target_os = "linux"))]
        let policy_routed = false;

        // The winning attempt's registration has been continuously owned by
        // the retry loop since before its device address was assigned.
        let tun_system_dns_registration = system_dns_registration
            .expect("a successful TUN attempt always leaves its DNS exclusion registration");

        // auto-route: install the scope's routes in the main table (see
        // module docs).
        let route_nets: Vec<ipnet::IpNet> = match (cfg.auto_route, cfg.route_scope) {
            (false, _) => Vec::new(),
            // The policy rules leave traffic the host forwards
            // (containers, VMs, a gateway's LAN clients) to the main table,
            // where both configured fake-IP ranges catch its domain flows.
            (true, TunRouteScope::Global) if policy_routed => fake_ip_nets,
            // Split defaults: two /1s (macOS: eight routes that avoid the
            // all-zero key) cover all IPv4 while staying more specific
            // than the physical 0/0 default, so the original route
            // survives untouched and restore-on-drop is trivial. The
            // device's own /30 and the fake-IP range (if any) are inside
            // the /1s already.
            (true, TunRouteScope::Global) => global_route_nets(cfg.inet6_address.is_some()),
            (true, TunRouteScope::FakeIp) => {
                if fake_ip_nets.is_empty() {
                    warn!(
                        "tun '{}': 'auto-route: fake-ip' only routes the fake-IP range, but \
                         DNS is not in fake-ip mode — no routes installed. Use \
                         'auto-route: true', or add routes to '{dev_name}' manually.",
                        self.name
                    );
                }
                fake_ip_nets
            }
        };

        // RouteManager::add() calls into OS routing APIs that may block
        // (PowerShell on Windows), so it runs on a blocking thread. The
        // outer TUN_STARTUP_TIMEOUT guards the overall startup.
        let route_guard = if route_nets.is_empty() {
            None
        } else {
            let t_route = Instant::now();
            match tokio::task::spawn_blocking(move || RouteGuard::setup(if_index, &route_nets))
                .await
            {
                Ok(Ok(g)) => {
                    let route_ms = t_route.elapsed().as_secs_f64() * 1000.0;
                    info!("auto-route installed in {route_ms:.0}ms");
                    Some(g)
                }
                Ok(Err(e)) => {
                    return Err(Box::new(io::Error::other(format!(
                        "failed to install auto-route: {e}"
                    ))));
                }
                Err(join_err) => {
                    return Err(Box::new(io::Error::other(format!(
                        "auto-route spawn_blocking panicked: {join_err}"
                    ))));
                }
            }
        };

        // The device lives inside the teardown object itself: the pumps
        // clone their `Arc` out of it and the blocking install clones only
        // the DNS exclusion registration, so this frame holds no device
        // reference of its own. The ordered failure teardown consumes the
        // object — closing the last fd and destroying the transient Linux
        // device with its connected route — *before* the DNS guard's
        // synchronous restore begins, instead of leaving the interface up
        // through whatever the filesystem recovery stalls on.
        let route_teardown = TunRouteTeardown {
            #[cfg(target_os = "linux")]
            policy_routes,
            route_guard,
            iface_guard,
            device: Arc::new(TunDevice {
                device,
                #[cfg(target_os = "linux")]
                linux_dns_guard_slot: Arc::new(LinuxDnsGuardSlot {
                    guard: std::sync::OnceLock::new(),
                    registration: tun_system_dns_registration,
                }),
                #[cfg(not(target_os = "linux"))]
                system_dns_registration: Arc::new(tun_system_dns_registration),
            }),
        };

        // Windows: bind the loopback DNS sockets *before* DnsGuard repoints
        // the OS resolver at them. If port 53 is already taken (ICS, Docker,
        // another resolver), this fails startup loudly instead of silently
        // leaving the whole machine with DNS aimed at a dead address.
        //
        // The startup permit is won before the ports are even bound: the
        // bound sockets keep references to it inside their registrations
        // until their last strong reference closes the port, so a successor
        // listener queued on the same semaphore gate cannot bind port 53
        // while the previous generation's sockets — including any reply
        // still being sent — still own it. The bind condition is the same
        // fake-ip-gateway condition that gates the guarded install below,
        // which is what makes the pre-acquired permit always available
        // there.
        #[cfg(target_os = "windows")]
        let (local_dns_sockets, mut windows_startup_permit) =
            if cfg.dns_hijack && cfg.auto_route && fake_ip_gateway.is_some() {
                let permit = Arc::new(
                    dns_guard_startup_semaphore()
                        .acquire()
                        .await
                        .expect("dns guard startup semaphore is never closed"),
                );
                (
                    Some(local_dns::bind().await.map_err(|e| {
                        io::Error::other(format!("loopback DNS server startup failed: {e}"))
                    })?),
                    Some(permit),
                )
            } else {
                (None, None)
            };

        // lwIP answers ICMP echo itself. The core task is spawned inside
        // `NetStack::new` (one live stack per process — await `core_done`
        // before building a successor, e.g. on config reload).
        //
        // Issue #514: the previous generation's teardown finishes only
        // after every stack handle — including the split halves held by the
        // device pumps — is dropped. An aborted parent task cannot await
        // that reaping, so gate construction on the previous core's
        // `core_done` signal instead of trusting task ordering.
        let t_stack = Instant::now();
        let mut prev_slot = PREVIOUS_CORE.lock().await;
        // Clone, not take: if this task is dropped mid-wait (startup
        // timeout, `NetStack::new` error via `?`), the slot must keep the
        // barrier so the next generation still gates on this core's
        // teardown rather than building a second stack over a live one.
        if let Some(mut prev_done) = prev_slot.clone() {
            match timeout(
                PREVIOUS_CORE_TEARDOWN_WAIT,
                prev_done.wait_for(|done| *done),
            )
            .await
            {
                // Teardown signalled, or the core's sender vanished entirely
                // (core panicked/exited without signalling — nothing left to
                // wait on either way).
                Ok(_) => {}
                // A still-living predecessor owns the process-global pcb
                // lists `NetStack::new` is about to overwrite — proceeding
                // is a data race on C state, not a recoverable wait. Fail
                // the listener; the caller rolls `tun.enable` back.
                Err(_) => {
                    return Err(io::Error::other(format!(
                        "previous lwIP core did not finish teardown within \
                         {PREVIOUS_CORE_TEARDOWN_WAIT:?}; refusing to build \
                         a second stack over live pcb globals"
                    ))
                    .into());
                }
            }
        }
        let (stack, tcp_listener, udp_socket) = lwip::NetStack::with_mtu(cfg.mtu)
            .map_err(|e| io::Error::other(format!("lwIP netstack: {e}")))?;
        // Publish this generation's done signal so the next stack build
        // gates on it — including the case where this listener is aborted
        // before readiness fires.
        let core_done = stack.core_done();
        *prev_slot = Some(core_done.clone());
        drop(prev_slot);

        let stack_ms = t_stack.elapsed().as_secs_f64() * 1000.0;
        info!("lwIP netstack built in {stack_ms:.0}ms");

        let mut tasks = TaskGroup::new();

        // Windows: start the local DNS server on the sockets bound earlier
        // (before DnsGuard repointed system DNS at 127.0.0.1 / ::1). The
        // server answers queries using the same DnsServer::handle_query
        // pipeline as the TUN dns-hijack path, returning fake IPs.
        //
        // Ownership deliberately stays out of the pump/forward task group,
        // and during the install wait it does not stay in this frame
        // either: the owner moves into the blocking install's outcome, so
        // an abandoned startup retires guard restore first, loopback
        // reclaim second, permit release last — never the service while the
        // blocking thread can still point system DNS at it. The service
        // frame itself holds NO reference to the startup permit: the two
        // references move inside the two socket registrations, so aborting
        // the service cannot open the successor's bind gate while an
        // in-flight reply still holds an upgraded socket reference — the
        // gate opens only when the last strong socket reference closes the
        // port. On the success path the owner returns to the frame,
        // declared before `_dns_guard`, so a later teardown still aborts
        // the service only after the guard has restored.
        #[cfg(target_os = "windows")]
        let loopback_dns = {
            let mut owner = LoopbackDnsOwner(None);
            if let Some(sockets) = local_dns_sockets {
                let resolver = self.tunnel.resolver_slot();
                let socket_permit = windows_startup_permit
                    .clone()
                    .expect("windows loopback permit is acquired with the loopback sockets");
                owner.0 = Some(tokio::spawn(async move {
                    local_dns::run(sockets, resolver, socket_permit).await;
                }));
            }
            owner
        };

        // Nothing past here fails: the listener is up, and its binding is
        // the running one.
        if let Some(binding) = &route_teardown.iface_guard {
            binding.commit();
        }
        // `tun.stack: system`: TCP to the kernel through the pump's NAT.
        // Built before the pumps so the first SYN is already translated.
        let system = if cfg.stack == TunStack::System {
            if cfg!(target_os = "linux") {
                match system::SystemStack::bind(tun_net, used_addr, used_addr6, self.tcp_dns_hijack)
                    .await
                {
                    Ok(sys) => Some(sys),
                    Err(e) => {
                        warn!("tun.stack system unavailable ({e}); TCP stays on lwIP");
                        None
                    }
                }
            } else {
                warn!("tun.stack system is implemented on Linux only; TCP stays on lwIP");
                None
            }
        } else {
            None
        };
        let stack_name = if system.is_some() { "system" } else { "lwip" };
        // The NAT peer addresses join the device's address plan so both
        // UDP loops can drop forged peer-sourced datagrams.
        tun_net.nat = system.as_ref().map(|s| s.nat.addrs);
        if let Some(sys) = &system {
            let nat = Arc::clone(&sys.nat);
            tasks.spawn(async move {
                let mut tick = tokio::time::interval(system::SWEEP_EVERY);
                loop {
                    tick.tick().await;
                    nat.sweep();
                }
            });
        }
        // System stack: UDP skips lwIP too — the pumps parse and build it.
        // What they leave to lwIP (fragments, IPv6 extension headers) is
        // still served from its socket, by a flow table of its own.
        let mut lwip_udp = None;
        let (udp_io, direct_udp) = if system.is_some() {
            lwip_udp = Some(udp_socket);
            let (in_tx, in_rx) = tokio::sync::mpsc::channel(udp::DIRECT_QUEUE);
            let (reply_tx, reply_rx) = tokio::sync::mpsc::channel(udp::DIRECT_REPLY_QUEUE);
            (
                udp::UdpIo::Direct {
                    incoming: in_rx,
                    replies: reply_tx,
                },
                Some(device::DirectUdp {
                    incoming: in_tx,
                    replies: reply_rx,
                }),
            )
        } else {
            (udp::UdpIo::Lwip(udp_socket), None)
        };
        let (mut pump_in, mut pump_out) = device::spawn_pumps(
            Arc::clone(&route_teardown.device),
            stack,
            system.as_ref().map(|s| Arc::clone(&s.nat)),
            direct_udp,
        );
        tasks.push(&pump_in);
        tasks.push(&pump_out);
        // Live UDP flow-table occupancy, readable via `TunReady::Ready` →
        // `TunHandle` for observability (issue #515). Both `run_udp` tasks
        // share this gauge: each applies only its own table's deltas, so
        // it always reads the sum of the two tables.
        let udp_flows = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        tasks.spawn(udp::run_udp_with_setup_resolver(
            self.tunnel.clone(),
            udp_io,
            cfg.dns_hijack,
            cfg.udp_timeout,
            self.name.clone(),
            tun_net,
            std::sync::Arc::clone(&udp_flows),
            self.sniffer.clone(),
            self.route_override.clone(),
            self.setup_resolver_pin.clone(),
        ));
        if let Some(socket) = lwip_udp {
            tasks.spawn(udp::run_udp_with_setup_resolver(
                self.tunnel.clone(),
                udp::UdpIo::Lwip(socket),
                cfg.dns_hijack,
                cfg.udp_timeout,
                self.name.clone(),
                tun_net,
                std::sync::Arc::clone(&udp_flows),
                self.sniffer.clone(),
                self.route_override.clone(),
                self.setup_resolver_pin.clone(),
            ));
        }

        // When dns-hijack is on and we're in fake-IP mode, point the OS
        // resolver at the loopback DNS server. The backup + set calls into
        // PowerShell (Get-DnsClientServerAddress / Set-DnsClientServerAddress)
        // which can take tens of seconds on Windows, so run them on a
        // blocking thread. The outer TUN_STARTUP_TIMEOUT guards the overall
        // startup.
        //
        // Ordering is the point on Linux: the install's filesystem writes
        // (journals, fsync, the vacate-then-fill transfer) may block for as
        // long as the kernel cares to take, and the routes installed above
        // already deliver traffic into the device. The pumps and UDP
        // pipelines therefore exist *before* this install begins, so packets
        // keep being read and served through a slow or stalled install —
        // including the post-completion archive cleanup inside it — instead
        // of blackholing into an unread device. Cancellation semantics are
        // unchanged: the control token still rolls a cancelled install back,
        // and a startup abort still tears the listener down in the usual
        // order.
        #[cfg(not(target_os = "linux"))]
        let mut dns_guard_startup_permit = None;
        // Windows: the loopback owner returns from the install outcome into
        // this slot — declared after the startup permit and before
        // `_dns_guard` so reverse drop order retires the guard's
        // synchronous restore first, the loopback service second, and the
        // permit reference last on every post-install exit path, matching
        // the outcome's own field order for the abandoned case.
        #[cfg(target_os = "windows")]
        let mut _loopback_after_install = LoopbackDnsOwner(None);
        let _dns_guard = if cfg.dns_hijack && cfg.auto_route {
            let t_dns = Instant::now();
            let guard = match fake_ip_gateway {
                Some(gateway) => {
                    let addrs = dns::GuardAddrs::new(gateway, used_addr);
                    #[cfg(target_os = "linux")]
                    let install_control = self.linux_guard_control.clone();
                    #[cfg(target_os = "linux")]
                    let cancel_control = install_control.cancel_on_drop();
                    // A startup timeout can abandon the outer JoinHandle, but
                    // not this already-running blocking closure. The closure
                    // retains only the shared guard slot — never the device
                    // fd: a resolv.conf the late fill/rollback pair can still
                    // publish or restore must keep these addresses
                    // undiscoverable as System upstreams, while the transient
                    // device itself is owned by the async frame and the pumps
                    // alone, so its kernel object — and with it the connected
                    // subnet route — is destroyed at their last close instead
                    // of waiting on uncancellable filesystem I/O.
                    #[cfg(target_os = "linux")]
                    let dns_install_slot =
                        Arc::clone(&route_teardown.device.linux_dns_guard_slot);
                    // The macOS/Windows install worker cannot be cancelled
                    // once it starts, so the startup permit must be won
                    // *before* that worker exists: this async wait is the
                    // only queue a timed-out startup can still leave. A
                    // listener cancelled here drops the wait and never
                    // spawns an install nobody would own; a listener that
                    // wins the permit carries it through the uncancellable
                    // install and the readiness decision below.
                    // Windows pre-acquired this permit before binding the
                    // loopback ports — the bind and this install are gated
                    // by the same fake-ip-gateway condition, so the slot is
                    // always filled here; the loopback owner travels into
                    // the uncancellable outcome with it, and an abandoned
                    // output retires guard restore, loopback reclaim, and
                    // permit release in that field order instead of
                    // stopping the service while the blocking thread can
                    // still point system DNS at it.
                    #[cfg(target_os = "windows")]
                    let startup_permit = windows_startup_permit
                        .take()
                        .expect("windows loopback permit is acquired before the guarded install");
                    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
                    let startup_permit = Arc::new(
                        dns_guard_startup_semaphore()
                            .acquire()
                            .await
                            .expect("dns guard startup semaphore is never closed"),
                    );
                    let install_join = tokio::task::spawn_blocking(move || {
                        #[cfg(target_os = "linux")]
                        {
                            // The guard moves into the shared slot the moment
                            // the install produces it, so the join output is
                            // only the activation status. A completed output
                            // the async frame never receives — a same-pass
                            // pump death or the startup timeout dropping the
                            // JoinHandle — now destroys nothing but a boolean:
                            // the restore can only run where the slot dies,
                            // after the device fd, never inside the frame
                            // ahead of the route teardown. The slot reference
                            // this closure holds until it returns is also what
                            // keeps the exclusion registration active for the
                            // whole file transaction.
                            match dns::DnsGuard::setup_with_control(addrs, &install_control) {
                                Ok(Some(guard)) => Ok(dns_install_slot.guard.set(guard).is_ok()),
                                Ok(None) => Ok(false),
                                Err(error) => Err(error),
                            }
                        }
                        #[cfg(not(target_os = "linux"))]
                        {
                            let result = dns::DnsGuard::setup(addrs);
                            DnsGuardStartupOutcome {
                                result,
                                #[cfg(target_os = "windows")]
                                loopback: loopback_dns,
                                permit: startup_permit,
                            }
                        }
                    });
                    tokio::pin!(install_join);
                    // Startup is not live while only the blocking install is
                    // still progressing: a pump exit already means the routes
                    // import into a black hole. Only Linux takes the early
                    // return here — its cancellation protocol owns the
                    // not-yet-published install and rolls an already-filling
                    // one back through the armed token that drops with this
                    // error return. macOS and Windows installs cannot be
                    // cancelled: abandoning their JoinHandle would let a
                    // still-running override race the next startup's backup,
                    // so those platforms wait the install out below and
                    // report the pump death only after the guard is acquired
                    // and released through the synchronous restore boundary.
                    let joined = tokio::select! {
                        biased;
                        joined = &mut pump_in, if cfg!(target_os = "linux") => {
                            return Err(pump_error("device→stack", joined).into());
                        }
                        joined = &mut pump_out, if cfg!(target_os = "linux") => {
                            return Err(pump_error("stack→device", joined).into());
                        }
                        joined = &mut install_join => joined,
                    };
                    #[cfg(target_os = "linux")]
                    cancel_control.disarm();
                    let g = joined.map_err(|join_err| {
                        Box::new(io::Error::other(format!(
                            "dns-guard spawn_blocking panicked: {join_err}"
                        )))
                    })?;
                    #[cfg(not(target_os = "linux"))]
                    let g = {
                        #[cfg(target_os = "windows")]
                        let DnsGuardStartupOutcome {
                            result,
                            loopback,
                            permit,
                        } = g;
                        #[cfg(not(target_os = "windows"))]
                        let DnsGuardStartupOutcome { result, permit } = g;
                        dns_guard_startup_permit = Some(permit);
                        #[cfg(target_os = "windows")]
                        {
                            _loopback_after_install = loopback;
                        }
                        // The live async frame has accepted the install result.
                        // Releasing the startup permit now does not release the
                        // guard, which remains owned by this listener generation.
                        result
                    };
                    // Linux: the guard never travels through this frame —
                    // the blocking install deposited it into the device's
                    // shared slot itself, so the only question the join
                    // output answers is whether the install became active.
                    // An abort, a late startup failure, or the ordered
                    // teardown now all reach the restore only through the
                    // last `Arc<TunDevice>` close — device fd first,
                    // synchronous restore second, exclusion retirement
                    // last — or through the install closure's own final
                    // slot reference when the frame is already gone.
                    #[cfg(target_os = "linux")]
                    let g: Option<dns::DnsGuard> = match require_linux_dns_guard(g) {
                        Ok(()) => None,
                        Err(error) => {
                            return Err(Box::new(io::Error::other(format!(
                                "dns-guard setup failed: {error}"
                            ))));
                        }
                    };
                    let dns_ms = t_dns.elapsed().as_secs_f64() * 1000.0;
                    #[cfg(target_os = "linux")]
                    let dns_active = true;
                    #[cfg(not(target_os = "linux"))]
                    let dns_active = g.is_some();
                    info!("dns-guard setup took {dns_ms:.0}ms (active: {dns_active})");
                    g
                }
                None => None,
            };
            guard
        } else {
            None
        };

        // `biased` only ordered the final poll — it did not make startup
        // liveness atomic. A pump can exit on another worker after its arm
        // returned `Pending` in the very select pass whose install arm then
        // completed, and the same window exists on every startup path that
        // never entered the install wait. Close it here, once, for all of
        // them: a pump already finished at the readiness boundary means the
        // routes import into a black hole, so the listener must fail and
        // let an installed guard restore through its existing destructor
        // rather than publish a `Ready` the API would accept.
        //
        // Test-only settle hook: the pre-readiness probes delete the device
        // from another thread, and only the test can know the deletion has
        // landed. Yielding here when armed lets a same-startup pump death
        // actually complete before the liveness close below reads it; in
        // production builds this compiles to nothing.
        #[cfg(test)]
        {
            if PRE_READINESS_SETTLE.swap(false, Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }

        // Startup formatting can synchronously wait on a full log pipeline.
        // Do it before the liveness close so no blocking logging sits in the
        // check→ready interval below.
        let total_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let max_conn = cfg.max_connections;
        info!(
            "TUN listener '{}' started on device '{dev_name}' ({}/{}{}, mtu {}, auto-route: {}, \
             dns-hijack: {}, max-connections: {}, stack: {stack_name}, total startup {total_ms:.0}ms)",
            self.name,
            used_addr,
            prefix,
            match (used_addr6, cfg.inet6_address) {
                (Some(addr), Some(net)) => format!(" + {addr}/{}", net.prefix_len()),
                _ => String::new(),
            },
            cfg.mtu,
            cfg.auto_route,
            cfg.dns_hijack,
            if max_conn == 0 {
                "unlimited".to_string()
            } else {
                max_conn.to_string()
            },
        );

        // Both handles are already finished on the failure branches, so
        // awaiting them cannot block; a still-running pump is exactly the
        // live startup this check must not disturb. A failure this late runs
        // the same ordered pump/subtask/traffic-import teardown as runtime;
        // only then may the DNS guard's synchronous restore begin.
        if pump_in.is_finished() {
            let joined = (&mut pump_in).await;
            let error = pump_error("device→stack", joined);
            shutdown_started_listener(pump_in, pump_out, tasks, route_teardown).await;
            return Err(error.into());
        }
        if pump_out.is_finished() {
            let joined = (&mut pump_out).await;
            let error = pump_error("stack→device", joined);
            shutdown_started_listener(pump_in, pump_out, tasks, route_teardown).await;
            return Err(error.into());
        }

        // Signal readiness: device, stack, and child tasks are all up.
        // The payload hands the owner the lwIP core's done signal so a
        // later `stop_tun` can await real teardown (issue #514). An `Err`
        // return from this function sends `TunReady::Failed` (with the
        // real error) from `run` instead.
        if let Some(notifier) = notifier.take() {
            notifier.ready(core_done.clone(), udp_flows);
            debug!("TUN listener '{}' readiness signalled", self.name);
        }
        // The startup permit outlives every failure branch above: those
        // return with it still held, so the guard's synchronous restore
        // completes before the next install may begin. Only a live startup
        // that owns its guard releases the queue here.
        #[cfg(not(target_os = "linux"))]
        drop(dns_guard_startup_permit.take());

        let conn_limit: Option<Arc<Semaphore>> = if max_conn > 0 {
            Some(Arc::new(Semaphore::new(max_conn)))
        } else {
            None
        };
        let warned_saturated = Arc::new(AtomicBool::new(false));
        // Bound upstream DNS work across all intercepted TCP streams.
        let tcp_dns_budget = Arc::new(Semaphore::new(64));
        // System stack: kernel accept errors (ECONNABORTED, EMFILE under a
        // flow storm) back off and retry, as the other listeners do.
        // The accept future is pinned across `select!` iterations — the
        // macro drops and rebuilds ordinary arm expressions on every loop
        // pass, which would kill a parked `flow_slot` wait's queue place
        // and any accepted socket held across it. `accept_system` hands
        // its `ErrorBackoff` back on completion so the next future can
        // continue the same sequence without a live `&mut` in the way.
        let mut accept_fut = std::pin::pin!(accept_system(
            system.as_ref(),
            conn_limit.clone(),
            &warned_saturated,
            &self.name,
            meow_common::ErrorBackoff::new(),
        ));

        // Both admission futures remain in the outer select. A semaphore
        // permit reserved for one backend must not prevent polling that backend.
        let mut lwip_accept_fut = Box::pin(accept_lwip(
            tcp_listener,
            conn_limit.clone(),
            &warned_saturated,
            &self.name,
        ));

        let result = loop {
            tokio::select! {
                accepted = lwip_accept_fut.as_mut() => {
                    let (listener, accepted) = accepted;
                    lwip_accept_fut.set(accept_lwip(
                        listener, conn_limit.clone(), &warned_saturated, &self.name,
                    ));
                    match accepted {
                        Some(((stream, src, dst), permit)) => {
                            // A dial to the TUN's own subnet routes back into
                            // the device — except TCP :53 when the top-level
                            // DNS diversion is on.
                            if tcp_loop_guard(dst, self.tcp_dns_hijack, tun_net) {
                                debug!("tun TCP: dropping non-routable dst {dst} (from {src})");
                                drop(stream);
                                continue;
                            }
                            let tcp_dns_hijack = self.tcp_dns_hijack;
                            let dns_budget = Arc::clone(&tcp_dns_budget);
                            let tunnel = self.tunnel.clone();
                            let name = self.name.clone();
                            let sniffer = self.sniffer.clone();
                            let route_override = self.route_override.clone();
                            tasks.spawn(async move {
                                let _permit = permit;
                                // lwIP only delivers this stream after the
                                // handshake. Sniff the client's first bytes for
                                // up to TUN_SNIFF_WINDOW; a close/reset inside
                                // the window drops the flow, silence dials it
                                // with an empty prefix (server-first, #695).
                                let mut stream = stream;
                                let prefix = match sniff_first_payload(&mut stream).await {
                                    Ok(p) => {
                                        if p.is_empty() {
                                            debug!(
                                                "tun TCP: {src} -> {dst} silent for {}ms, \
                                                 dialing without prefix",
                                                TUN_SNIFF_WINDOW.as_millis()
                                            );
                                        }
                                        p
                                    }
                                    Err(e) => {
                                        debug!(
                                            "tun TCP: dropping {src} -> {dst} before payload: {e}"
                                        );
                                        return;
                                    }
                                };
                                if tcp_dns_hijack && dst.port() == 53 {
                                    let stream = TunTcpConn {
                                        prefix,
                                        pos: 0,
                                        inner: std::sync::Mutex::new(stream),
                                    };
                                    if let Err(e) = meow_dns::server::serve_tcp_stream(
                                        stream,
                                        tunnel.resolver_slot(),
                                        dns_budget,
                                    )
                                    .await
                                    {
                                        debug!("tun TCP DNS: {src} -> {dst}: {e}");
                                    }
                                } else {
                                    handle_tcp_flow(
                                        tunnel,
                                        stream,
                                        prefix,
                                        src,
                                        dst,
                                        &name,
                                        sniffer.as_deref(),
                                        route_override.as_ref(),
                                    )
                                    .await;
                                }
                            });
                        }
                        None => break Err("netstack TCP listener or connection quota closed".into()),
                    }
                },
                accepted = accept_fut.as_mut() => match accepted {
                    Some((accepted, backoff)) => {
                        // Re-arm before handling: the select keeps polling
                        // the same future slot, so the next accept starts
                        // now, not after the handler returns.
                        accept_fut.set(accept_system(
                            system.as_ref(),
                            conn_limit.clone(),
                            &warned_saturated,
                            &self.name,
                            backoff,
                        ));
                        let AcceptedSystem {
                            permit,
                            stream,
                            src,
                            dst,
                            guard,
                        } = accepted;
                        if tcp_loop_guard(dst, self.tcp_dns_hijack, tun_net) { continue; }
                        let tcp_dns_hijack = self.tcp_dns_hijack;
                        let dns_budget = Arc::clone(&tcp_dns_budget);
                        let tunnel = self.tunnel.clone();
                        let name = self.name.clone();
                        let sniffer = self.sniffer.clone();
                        let route_override = self.route_override.clone();
                        tasks.spawn(async move {
                            let _guard = guard;
                            // The same post-handshake window as the lwIP
                            // path, peeked so the bytes stay queued: a
                            // close or reset before any payload drops the
                            // flow, silence dials it (server-first, #695).
                            // Both backends hold their slot before spawning.
                            // Waiting here would accumulate handler tasks and
                            // accepted sockets outside the explicit quota.
                            let mut probe = [0u8; 1];
                            match timeout(TUN_SNIFF_WINDOW, stream.peek(&mut probe)).await {
                                Ok(Ok(0)) => {
                                    debug!("tun TCP: dropping {src} -> {dst}: closed before payload");
                                    return;
                                }
                                Ok(Err(e)) => {
                                    debug!("tun TCP: dropping {src} -> {dst} before payload: {e}");
                                    return;
                                }
                                Ok(Ok(_)) | Err(_) => {}
                            }
                            let _permit = permit;
                            if tcp_dns_hijack && dst.port() == 53 {
                                if let Err(e) = meow_dns::server::serve_tcp_stream(
                                    stream,
                                    tunnel.resolver_slot(),
                                    dns_budget,
                                )
                                .await
                                {
                                    debug!("tun TCP DNS: {src} -> {dst}: {e}");
                                }
                                return;
                            }
                            let mut metadata = Metadata {
                                network: Network::Tcp,
                                conn_type: ConnType::Tun,
                                src_ip: Some(src.ip()),
                                src_port: src.port(),
                                dst_ip: Some(dst.ip()),
                                dst_port: dst.port(),
                                in_name: name.as_str().into(),
                                ..Default::default()
                            };
                            if let Some(ov) = route_override {
                                ov.apply(&mut metadata);
                            }
                            if let Some(rt) = sniffer.as_deref() {
                                crate::sniffer::prefill_host(
                                    &tunnel.inner().resolver(),
                                    &mut metadata,
                                );
                                rt.sniff(&stream, &mut metadata).await;
                            }
                            meow_tunnel::tcp::handle_tcp_socket(tunnel.inner(), stream, metadata)
                                .await;
                        });
                    }
                    // `accept_system` yields None only when `flow_slot`
                    // fails — the max-connections semaphore closed, which
                    // nothing does while the listener holds it; this arm
                    // is effectively unreachable.
                    None => {
                        break Err(
                            "system stack accept loop ended: connection-limit semaphore closed"
                                .into(),
                        )
                    }
                },
                joined = &mut pump_in => {
                    break Err(pump_error("device→stack", joined).into());
                }
                joined = &mut pump_out => {
                    break Err(pump_error("stack→device", joined).into());
                }
            }
        };

        // Ordered teardown (issue #514): the lwIP core begins teardown only
        // once every stack handle is dropped — the pumps hold the split
        // halves and children hold the UDP socket — so abort and JOIN them
        // before returning. When this future is aborted mid-loop the tail
        // never runs, but `TaskGroup::drop` still requests the aborts and
        // the `core_done` gate above serializes the next generation once
        // the reaping completes.
        //
        // A pump arm that won the select! already consumed that handle's
        // output — re-polling a consumed JoinHandle panics, so the shared
        // teardown only awaits a pump that is still running.
        shutdown_started_listener(pump_in, pump_out, tasks, route_teardown).await;
        drop(lwip_accept_fut);
        result
    }
}

/// Retain one accepted stream while waiting for a slot. The caller pins this
/// future alongside system admission and both pumps, preserving FIFO progress.
/// Return the listener so the next future can own it without overlapping borrows.
async fn accept_lwip<S: futures::Stream + Unpin>(
    mut listener: S,
    sem: Option<Arc<Semaphore>>,
    warned: &AtomicBool,
    name: &str,
) -> (
    S,
    Option<(S::Item, Option<tokio::sync::OwnedSemaphorePermit>)>,
) {
    let Some(stream) = listener.next().await else {
        return (listener, None);
    };
    let Ok(permit) = flow_slot(sem, warned, name).await else {
        return (listener, None);
    };
    (listener, Some((stream, permit)))
}

/// What one completed kernel accept hands the select arm.
struct AcceptedSystem {
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
    stream: tokio::net::TcpStream,
    src: SocketAddr,
    dst: SocketAddr,
    guard: system::FlowGuard,
}

/// The next kernel-terminated TCP flow, or never when the system stack is
/// off (a `select!` arm that stays pending). The caller pins this future
/// across loop iterations, so a sibling arm winning never drops it —
/// a parked semaphore wait keeps its queue place and an accepted socket
/// held across it is never killed mid-wait.
///
/// The `max-connections` slot is taken only once a connection exists:
/// accept errors back off and retry holding no slot — a permit parked
/// across an `EMFILE` retry storm would take one place out of the pool
/// for the whole storm — and a saturated listener parks at most this one
/// accepted fd on the semaphore instead of parking a task per connection.
/// The `ErrorBackoff` travels by value (the future is rebuilt per flow,
/// so it cannot borrow one). `None` only when the limit is gone with the
/// listener.
async fn accept_system(
    system: Option<&system::SystemStack>,
    sem: Option<Arc<Semaphore>>,
    warned: &AtomicBool,
    name: &str,
    mut backoff: meow_common::ErrorBackoff,
) -> Option<(AcceptedSystem, meow_common::ErrorBackoff)> {
    let Some(sys) = system else {
        return std::future::pending().await;
    };
    loop {
        match sys.accept().await {
            Ok((stream, src, dst, guard)) => {
                backoff.succeeded();
                let permit = flow_slot(sem.clone(), warned, name).await.ok()?;
                return Some((
                    AcceptedSystem {
                        permit,
                        stream,
                        src,
                        dst,
                        guard,
                    },
                    backoff,
                ));
            }
            Err(e) => {
                if backoff.failed(&e).await {
                    warn!("TUN listener '{name}' system stack accept error: {e}");
                } else {
                    debug!("TUN listener '{name}' system stack accept error: {e}");
                }
            }
        }
    }
}

/// A `max-connections` slot for an accepted flow (`Ok(None)`
/// when unlimited; `Err` when the limit is gone with the listener). Warns
/// once per saturation episode.
async fn flow_slot(
    sem: Option<Arc<Semaphore>>,
    warned: &AtomicBool,
    name: &str,
) -> Result<Option<tokio::sync::OwnedSemaphorePermit>, ()> {
    let Some(sem) = sem else {
        return Ok(None);
    };
    if sem.available_permits() == 0 && !warned.swap(true, Ordering::Relaxed) {
        warn!(
            "TUN listener '{name}' saturated at max-connections; \
             new flows will wait for a free slot before dialing"
        );
    }
    let permit = Arc::clone(&sem).acquire_owned().await.map_err(|_| ())?;
    if sem.available_permits() > 0 {
        warned.store(false, Ordering::Relaxed);
    }
    Ok(Some(permit))
}

/// The fake-IP geometry a TUN setup needs, snapshotted from the resolver
/// generation being committed — so the listener never retains the
/// resolver itself for its whole life.
#[derive(Debug, Clone, Copy)]
struct FakeIpGeometry {
    v4_gateway: Option<std::net::IpAddr>,
    v4_net: Option<ipnet::IpNet>,
    v6_net: Option<ipnet::IpNet>,
}

impl FakeIpGeometry {
    fn extract(resolver: &meow_dns::Resolver) -> Self {
        Self {
            v4_gateway: resolver.fake_ip_v4_gateway(),
            v4_net: resolver.fake_ip_v4_net(),
            v6_net: resolver.fake_ip_v6_net(),
        }
    }
}

/// Bounded pin of the resolver whose fake-IP pool a candidate TUN device was
/// routed for. UDP hijack must allocate in that pool until the commit edge
/// publishes that resolver — or until any newer live generation proves the
/// commit edge was missed. The predecessor observed when the listener was
/// assembled is the only live object the pin may temporarily override.
#[derive(Clone)]
pub(super) struct SetupResolverPin {
    inner: Arc<parking_lot::Mutex<Option<Arc<meow_dns::Resolver>>>>,
    predecessor: std::sync::Weak<meow_dns::Resolver>,
}

impl SetupResolverPin {
    fn new(
        resolver: Arc<meow_dns::Resolver>,
        predecessor: std::sync::Weak<meow_dns::Resolver>,
    ) -> Self {
        Self {
            inner: Arc::new(parking_lot::Mutex::new(Some(resolver))),
            predecessor,
        }
    }

    pub(super) fn select(&self, live: Arc<meow_dns::Resolver>) -> Arc<meow_dns::Resolver> {
        let mut slot = self.inner.lock();
        let Some(pinned) = slot.as_ref() else {
            return live;
        };
        let live_is_predecessor = self
            .predecessor
            .upgrade()
            .is_some_and(|predecessor| Arc::ptr_eq(&predecessor, &live));
        if Arc::ptr_eq(pinned, &live) || !live_is_predecessor {
            *slot = None;
            live
        } else {
            Arc::clone(pinned)
        }
    }

    #[cfg(test)]
    fn is_released(&self) -> bool {
        self.inner.lock().is_none()
    }
}

/// Main-table fake-IP routes also capture forwarded LAN/container traffic,
/// which Linux's host-originated policy rules deliberately leave untouched.
fn fake_ip_route_nets(geometry: &FakeIpGeometry, ipv6: bool) -> Vec<ipnet::IpNet> {
    [geometry.v4_net, ipv6.then_some(geometry.v6_net).flatten()]
        .into_iter()
        .flatten()
        .collect()
}

/// The split default routes of global route scope (#375): more specific
/// than the physical default so it is never touched. IPv6 is included only
/// when the device carries an IPv6 address — routes into a device that
/// cannot source IPv6 would blackhole that traffic.
fn global_route_nets(ipv6: bool) -> Vec<ipnet::IpNet> {
    global_route_nets_for(ipv6, cfg!(target_os = "macos"))
}

/// Pure selection behind [`global_route_nets`], split out so both shapes
/// are unit-tested on every host.
///
/// Everywhere but macOS a family is two `/1`s. On macOS
/// (`zero_key_shadows_default`) the lower half is instead split into seven
/// routes that skip the first `/8`, so that **no installed route has the
/// all-zero destination**.
///
/// The reason is XNU's scoped route lookup, which is what an outbound
/// socket bound with `IP_BOUND_IF` / `IPV6_BOUND_IF` gets. When the best
/// match belongs to another interface (the TUN) and the bound interface
/// has no scoped route of its own — the primary interface's default is
/// unscoped — the kernel falls back to looking the default route up *by
/// key*, `0.0.0.0` / `::`. A `0.0.0.0/1` (or `::/1`) route shares that key
/// and is returned instead of the real default; its interface is not the
/// bound one, so the lookup fails and every dial meow makes dies with
/// `ENETUNREACH` (IPv4) / `EHOSTUNREACH` (IPv6) — for destinations in
/// *both* halves. Observed on macOS 26.6 (#375); removing the zero-keyed
/// route alone restores the bound sockets.
///
/// The skipped `0.0.0.0/8` is "this network" and never a destination. The
/// skipped `::/8` holds the unspecified/loopback addresses and the
/// IPv4-mapped and NAT64 (`64:ff9b::/96`) ranges, which therefore bypass
/// the device on macOS.
fn global_route_nets_for(ipv6: bool, zero_key_shadows_default: bool) -> Vec<ipnet::IpNet> {
    const V4: &[&str] = &["0.0.0.0/1", "128.0.0.0/1"];
    const V6: &[&str] = &["::/1", "8000::/1"];
    const V4_NO_ZERO_KEY: &[&str] = &[
        "1.0.0.0/8",
        "2.0.0.0/7",
        "4.0.0.0/6",
        "8.0.0.0/5",
        "16.0.0.0/4",
        "32.0.0.0/3",
        "64.0.0.0/2",
        "128.0.0.0/1",
    ];
    const V6_NO_ZERO_KEY: &[&str] = &[
        "100::/8", "200::/7", "400::/6", "800::/5", "1000::/4", "2000::/3", "4000::/2", "8000::/1",
    ];
    let (v4, v6) = if zero_key_shadows_default {
        (V4_NO_ZERO_KEY, V6_NO_ZERO_KEY)
    } else {
        (V4, V6)
    };
    v4.iter()
        .chain(v6.iter().filter(|_| ipv6))
        .map(|net| net.parse().expect("static CIDR parses"))
        .collect()
}

/// Device name to try on creation `attempt` (0-based).
///
/// macOS only accepts `utunN` device names and picks one itself when none is
/// given, so never invent a name there — pass the configured name through
/// unchanged (suffix rotation would produce an invalid `utunN-1`). Elsewhere
/// default to "meow-tun" and rotate a numeric suffix to sidestep stale
/// adapters from unclean shutdowns (common with wintun).
fn device_name_for_attempt(configured: Option<&str>, attempt: u32) -> Option<String> {
    if let Some(configured) = configured {
        // An explicit device is exact operator input, not a collision stem.
        // Readiness on `name-N` would silently move the listener away from
        // the interface the operator maintains.
        return Some(configured.to_string());
    }
    if cfg!(target_os = "macos") {
        None
    } else {
        let base = "meow-tun";
        Some(if attempt == 0 {
            base.to_string()
        } else {
            format!("{base}-{attempt}")
        })
    }
}

/// The IPv4 address for `attempt`: the configured one for the first two,
/// then another, so a conflict with an address another adapter still holds
/// is worked around. An address in the fake-IP pool's reserved block
/// (network, gateway and the two above; the default device address is the
/// gateway) moves to the block's other host: the next /30 holds fake IPs
/// the pool hands out, and a device owning one would make it local.
/// Elsewhere each /30 subnet spans 4 addresses, so it steps to the next.
fn rotate_v4(base: Ipv4Addr, attempt: u32, fake_ip_gateway: Option<Ipv4Addr>) -> Ipv4Addr {
    if attempt < 2 {
        return base;
    }
    if let Some(gateway) = fake_ip_gateway {
        let spare = Ipv4Addr::from(u32::from(gateway).wrapping_add(1));
        if base == gateway {
            return spare;
        }
        if base == spare {
            return gateway;
        }
    }
    Ipv4Addr::from(u32::from(base).wrapping_add((attempt - 1) * 4))
}

/// The configured IPv6 net for `attempt`: from the third attempt the host
/// bits step by one address, wrapping inside the subnet, so a conflict
/// with an address another adapter still holds is worked around like the
/// IPv4 rotation above does. An all-zero interface identifier is skipped
/// (RFC 7136 reserves it for the subnet-router anycast on a /64); a
/// subnet with fewer than two host bits has nothing to rotate.
fn rotate_v6(net: Ipv6Net, attempt: u32) -> Ipv6Net {
    if attempt < 2 {
        return net;
    }
    let host_bits = 128 - u32::from(net.prefix_len());
    if host_bits < 2 {
        return net;
    }
    let bits = u128::from(net.addr());
    // `u128::MAX >> prefix` keeps the shift under 128 here (the early
    // return took care of /127 and /128) and gives the right mask for a
    // /0 config too.
    let host_mask = u128::MAX >> u32::from(net.prefix_len());
    // The host part steps through 1..=host_mask without repeating: the
    // all-zero identifier stays skipped, and a base address sitting on
    // the subnet's top host still moves to a fresh address per attempt.
    // A tiny subnet can cycle back onto the configured address; the
    // retry still moves to a fresh adapter name.
    //
    // The offset is added modulo host_mask, not modulo 2^128: for a /0
    // config host_mask is u128::MAX and a base host at the very top of
    // the space would otherwise wrap one above the residue ring, which
    // folds two attempts onto the same address. `host0` may equal
    // host_mask (≡ 0), where the wrapped sum is just `step`.
    let host0 = bits & host_mask;
    let step = u128::from(attempt - 2) % host_mask;
    let host = if host0 >= host_mask - step {
        host0 - (host_mask - step)
    } else {
        host0 + step
    } + 1;
    Ipv6Net::new_assert(
        std::net::Ipv6Addr::from((bits & !host_mask) | host),
        net.prefix_len(),
    )
}

fn pump_error(direction: &str, joined: Result<io::Result<()>, tokio::task::JoinError>) -> String {
    match joined {
        Ok(Ok(())) => format!("tun {direction} pump exited"),
        Ok(Err(e)) => format!("tun {direction} pump failed: {e}"),
        Err(e) => format!("tun {direction} pump panicked: {e}"),
    }
}

// Intercept DNS to the TUN address before rejecting subnet loopback traffic.
// `tcp_dns` is the top-level device's TCP :53 diversion only — a named
// `type: tun` entry keeps the UDP-only hijack contract and drops a :53
// subnet dial like any other port.
fn tcp_loop_guard(dst: SocketAddr, tcp_dns: bool, nets: udp::TunNets) -> bool {
    !(tcp_dns && dst.port() == 53) && udp::is_looping_dst(dst.ip(), nets)
}

#[allow(
    clippy::too_many_arguments,
    reason = "the listener's TCP knobs, passed once per accepted flow"
)]
async fn handle_tcp_flow(
    tunnel: Tunnel,
    tcp: lwip::TcpStream,
    prefix: Vec<u8>,
    src: SocketAddr, // client behind the tun
    dst: SocketAddr, // original destination
    in_name: &str,
    sniffer: Option<&crate::sniffer::SnifferRuntime>,
    route_override: Option<&meow_common::InboundRouteOverride>,
) {
    let mut metadata = Metadata {
        network: Network::Tcp,
        conn_type: ConnType::Tun,
        src_ip: Some(src.ip()),
        src_port: src.port(),
        dst_ip: Some(dst.ip()),
        dst_port: dst.port(),
        in_name: in_name.into(),
        ..Default::default()
    };
    // The named entry's `proxy`/`rule` override stamps before sniffing
    // and routing, as on every socket listener (upstream's `Additions`).
    if let Some(ov) = route_override {
        ov.apply(&mut metadata);
    }
    let mut tcp = tcp;
    let mut prefix = prefix;
    if let Some(rt) = sniffer {
        crate::sniffer::prefill_host(&tunnel.inner().resolver(), &mut metadata);
        // A ClientHello (often 1.5–2 KB) outgrows the first read: gather
        // the whole record within the sniffer's own timeout; the extra
        // bytes only extend the replayed prefix.
        let deadline = tokio::time::Instant::now() + rt.timeout();
        let mut chunk = [0u8; 2048];
        while prefix.len() < TUN_SNIFF_GATHER_MAX && crate::sniffer::tls_record_incomplete(&prefix)
        {
            match tokio::time::timeout_at(deadline, tcp.read(&mut chunk)).await {
                Ok(Ok(n)) if n > 0 => prefix.extend_from_slice(&chunk[..n]),
                _ => break,
            }
        }
        rt.sniff_bytes(&prefix, &mut metadata);
    }

    // handle_tcp does the rest: name sniff for an unmapped fake IP,
    // fake-IP rewrite, lazy rule match, stats guard, dial, zero-alloc
    // relay. `prefix` is the first payload read during the sniff window; it
    // reaches the upstream as the relay's first client read (counted as
    // upload there). It is empty for a flow that stayed silent
    // (server-first): `TunTcpConn` then reads straight from the stream and
    // nothing is written upstream until a side speaks — no zero-length
    // write, no synthetic EOF.
    meow_tunnel::tcp::handle_tcp(
        tunnel.inner(),
        Box::new(TunTcpConn {
            prefix,
            pos: 0,
            inner: std::sync::Mutex::new(tcp),
        }),
        metadata,
    )
    .await;
}

/// Netstack TCP stream plus the bytes already consumed during the sniff
/// window (possibly none). The inner stream sits in a `Mutex` so the type is
/// `Sync` (`ProxyConn` requires it); lwIP's `TcpStream` is `Send` but not
/// `Sync`. Only one task ever polls a given connection.
struct TunTcpConn<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: std::sync::Mutex<S>,
}

impl<S: AsyncRead + Unpin> AsyncRead for TunTcpConn<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let rest = &this.prefix[this.pos..];
            let n = rest.len().min(buf.remaining());
            buf.put_slice(&rest[..n]);
            this.pos += n;
            if this.pos == this.prefix.len() {
                this.prefix.clear();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        let mut inner = this
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Pin::new(&mut *inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TunTcpConn<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut inner = this
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Pin::new(&mut *inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut inner = this
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Pin::new(&mut *inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut inner = this
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Pin::new(&mut *inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Send + Sync + Unpin> ProxyConn for TunTcpConn<S> {}

#[cfg(test)]
mod tests {
    use super::{
        device_name_for_attempt, global_route_nets, global_route_nets_for, rotate_v4, rotate_v6,
        sniff_first_payload, Ipv4Addr, Ipv6Net, TunTcpConn, TUN_SNIFF_WINDOW,
    };
    use super::{timeout, Arc, AtomicBool, Semaphore};
    use crate::stream_sniff::sniff_first_payload_within;
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};

    #[cfg(target_os = "linux")]
    fn probe_guard_marker_absent(bytes: io::Result<Vec<u8>>) -> bool {
        let Ok(bytes) = bytes else { return false };
        !bytes.windows(10).any(|w| w == b"meow-rs-gu")
    }

    /// Restoration evidence is byte equality with the resolver file captured
    /// before the install. Marker absence alone would accept an empty file or
    /// an unrelated public-resolver replacement.
    #[cfg(target_os = "linux")]
    fn probe_original_resolver_restored(bytes: io::Result<Vec<u8>>, original: &[u8]) -> bool {
        bytes.is_ok_and(|bytes| bytes == original)
    }

    #[cfg(target_os = "linux")]
    fn interface_has_network_for_test(name: &str, network: netconfig_rs::ipnet::IpNet) -> bool {
        netconfig_rs::Interface::try_from_name(name)
            .and_then(|interface| interface.addresses())
            .is_ok_and(|networks| networks.contains(&network))
    }

    #[cfg(target_os = "linux")]
    fn interface_is_up_for_test(name: &str) -> bool {
        std::fs::read_to_string(format!("/sys/class/net/{name}/flags"))
            .ok()
            .and_then(|flags| u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).ok())
            .is_some_and(|flags| flags & 1 != 0)
    }

    #[cfg(target_os = "linux")]
    fn interface_exists_for_test(name: &str) -> bool {
        std::path::Path::new(&format!("/sys/class/net/{name}")).exists()
    }

    #[cfg(target_os = "linux")]
    fn run_ip_for_test(args: &[&str]) -> io::Result<()> {
        let output = std::process::Command::new("ip")
            .args(args)
            .output()
            .map_err(|error| io::Error::other(format!("failed to execute ip {args:?}: {error}")))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "ip {args:?} exited with {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            )))
        }
    }

    #[cfg(target_os = "linux")]
    fn restore_persistent_probe_device_for_test() {
        // fd00:250::1 is the address under meow's ownership in this probe
        // namespace. Delete it explicitly so a mutation/probe ordering artifact
        // cannot be mistaken for operator state by the next reuse.
        let _ = run_ip_for_test(&["-6", "addr", "del", "fd00:250::1/64", "dev", "meowpersist0"]);
        let _ = run_ip_for_test(&["link", "set", "dev", "meowpersist0", "mtu", "1500"]);
        let _ = run_ip_for_test(&["link", "set", "dev", "meowpersist0", "up"]);
        let _ = run_ip_for_test(&["addr", "replace", "172.31.250.1/30", "dev", "meowpersist0"]);
        let _ = run_ip_for_test(&[
            "-6",
            "addr",
            "replace",
            "fd00:250::2/64",
            "dev",
            "meowpersist0",
        ]);
    }

    #[cfg(target_os = "linux")]
    fn interface_has_network_netlink_for_test(
        name: &str,
        network: netconfig_rs::ipnet::IpNet,
    ) -> bool {
        (|| -> io::Result<bool> {
            let interface = netconfig_rs::Interface::try_from_name(name)
                .map_err(|error| io::Error::other(error.to_string()))?;
            let if_index = interface
                .index()
                .map_err(|error| io::Error::other(error.to_string()))?;
            let mut socket = super::linux_address::AddressSocket::new()?;
            Ok(socket.networks(if_index)?.contains(&network))
        })()
        .unwrap_or(false)
    }

    #[cfg(target_os = "linux")]
    fn persistent_probe_prerequisites_for_test() -> bool {
        let operator_v4: netconfig_rs::ipnet::IpNet = "172.31.250.1/30".parse().unwrap();
        let operator_v6: netconfig_rs::ipnet::IpNet = "fd00:250::2/64".parse().unwrap();
        std::path::Path::new("/dev/net/tun").exists()
            && interface_is_up_for_test("meowpersist0")
            && interface_has_network_netlink_for_test("meowpersist0", operator_v4)
            && interface_has_network_netlink_for_test("meowpersist0", operator_v6)
    }

    #[cfg(target_os = "linux")]
    fn operator_reenables_persistent_device_for_test() -> io::Result<()> {
        run_ip_for_test(&["link", "set", "dev", "meowpersist0", "up"])?;
        // Link-down can make the kernel withdraw IPv6 addresses before meow
        // ever runs. The interposed operator therefore restores its complete
        // address configuration, including the address meow requires but does
        // not own, when bringing the persistent device back up.
        run_ip_for_test(&[
            "-6",
            "addr",
            "replace",
            "fd00:250::2/64",
            "dev",
            "meowpersist0",
        ])?;
        run_ip_for_test(&[
            "-6",
            "addr",
            "replace",
            "fd00:250::1/64",
            "dev",
            "meowpersist0",
        ])
    }

    #[cfg(target_os = "linux")]
    fn persistent_probe_listener_for_test(mtu: u16, label: &str) -> super::TunListener {
        super::TunListener::new(
            crate::test_rule_tunnel(),
            super::TunListenerConfig {
                device: Some("meowpersist0".into()),
                mtu,
                inet4_address: "172.31.250.1/30".parse().unwrap(),
                inet6_address: Some("fd00:250::1/64".parse().unwrap()),
                auto_route: false,
                route_scope: super::TunRouteScope::Global,
                outbound_interface: None,
                dns_hijack: false,
                udp_timeout: Duration::from_secs(60),
                max_connections: 0,
                stack: super::TunStack::Lwip,
            },
            label.into(),
        )
    }

    /// Serialize every opt-in real-device probe in this process. The probes
    /// share `meowpersist0`, kernel addresses, routes and test hooks, so the
    /// external one-process-at-a-time script is not sufficient isolation.
    /// The guard also restores the device and clears process-global hooks on
    /// panic, making cross-test contamination fail closed rather than silent.
    #[cfg(target_os = "linux")]
    static REAL_TUN_PROBE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[cfg(target_os = "linux")]
    struct RealTunProbeGuard {
        _permit: tokio::sync::MutexGuard<'static, ()>,
    }

    #[cfg(target_os = "linux")]
    impl Drop for RealTunProbeGuard {
        fn drop(&mut self) {
            super::clear_hidden_confirmed_networks_for_test();
            super::clear_before_confirm_action_for_test();
            restore_persistent_probe_device_for_test();
        }
    }

    #[cfg(target_os = "linux")]
    async fn real_tun_probe_guard_for_test() -> RealTunProbeGuard {
        let permit = REAL_TUN_PROBE_LOCK.lock().await;
        restore_persistent_probe_device_for_test();
        RealTunProbeGuard { _permit: permit }
    }

    #[cfg(target_os = "linux")]
    struct CreatedNameProbeCleanup;

    #[cfg(target_os = "linux")]
    impl CreatedNameProbeCleanup {
        fn start() -> Self {
            Self::cleanup();
            Self
        }

        fn cleanup() {
            let _ = run_ip_for_test(&["link", "del", "meowtest0"]);
            let _ = run_ip_for_test(&["link", "del", "meowold0"]);
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for CreatedNameProbeCleanup {
        fn drop(&mut self) {
            Self::cleanup();
        }
    }

    #[cfg(target_os = "linux")]
    fn operator_renames_created_device_and_enables_replacement_for_test() {
        run_ip_for_test(&["link", "set", "dev", "meowtest0", "name", "meowold0"])
            .expect("probe must rename the created device before retirement");
        run_ip_for_test(&["tuntap", "add", "dev", "meowtest0", "mode", "tun"])
            .expect("probe must create the replacement under the original name");
        run_ip_for_test(&["link", "set", "dev", "meowtest0", "up"])
            .expect("probe must enable the replacement");
    }

    #[cfg(target_os = "linux")]
    fn preprovision_required_ipv6_for_test() {
        run_ip_for_test(&[
            "-6",
            "addr",
            "replace",
            "fd00:250::1/64",
            "dev",
            "meowpersist0",
        ])
        .unwrap();
    }

    /// Linux cannot treat a missing OS-resolver redirect as an active guard:
    /// both the file-algebra error and a cancelled/not-active install must
    /// fail TUN startup rather than let readiness report a silent illusory
    /// hijack.
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_dns_guard_failure_is_a_startup_error() {
        assert!(
            super::require_linux_dns_guard(Err(io::Error::other("injected EBUSY"))).is_err(),
            "replacement failure must propagate instead of degrading to inactive"
        );
        assert!(
            super::require_linux_dns_guard(Ok(false)).is_err(),
            "an install that never became active must not be reported as a ready guard"
        );
        assert!(
            super::require_linux_dns_guard(Ok(true)).is_ok(),
            "an active install passes the readiness boundary"
        );
    }

    #[test]
    fn forwarded_fake_ip_routes_include_the_configured_ipv6_pool() {
        let mut resolver = meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::FakeIp,
            meow_trie::DomainTrie::new(),
            false,
            true,
        );
        let v4 = "198.18.0.0/16".parse().unwrap();
        let v6 = "fdfe:dcba:9876::/64".parse().unwrap();
        for (range, ipv6) in [(v4, false), (v6, true)] {
            let pool = Arc::new(
                meow_dns::Pool::new(range, Arc::new(meow_dns::MemoryStore::new(16))).unwrap(),
            );
            if ipv6 {
                resolver.set_fakeip_v6(pool);
            } else {
                resolver.set_fakeip_v4(pool);
            }
        }
        let geometry = super::FakeIpGeometry::extract(&resolver);
        assert_eq!(super::fake_ip_route_nets(&geometry, true), vec![v4, v6]);
        assert_eq!(
            super::fake_ip_route_nets(&geometry, false),
            vec![v4],
            "an IPv4-only device must not claim IPv6 routes"
        );
    }

    /// `with_setup_resolver` snapshots geometry independently of the
    /// resolver. The bounded startup pin is not a leak path either: when a
    /// listener never runs and is dropped, its pin drops with it.
    #[test]
    fn dropping_listener_releases_the_setup_resolver_pin() {
        let resolver = Arc::new(meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::FakeIp,
            meow_trie::DomainTrie::new(),
            false,
            true,
        ));
        let listener = super::TunListener::new(
            crate::test_rule_tunnel(),
            super::TunListenerConfig {
                device: None,
                mtu: 1500,
                inet4_address: "172.19.0.1/30".parse().unwrap(),
                inet6_address: None,
                auto_route: true,
                route_scope: super::TunRouteScope::Global,
                outbound_interface: None,
                dns_hijack: false,
                udp_timeout: Duration::from_secs(60),
                max_connections: 0,
                stack: super::TunStack::Lwip,
            },
            "t".into(),
        )
        .with_setup_resolver(Some(Arc::clone(&resolver)));
        assert!(listener.setup_geometry.is_some());
        drop(listener);
        assert_eq!(
            Arc::strong_count(&resolver),
            1,
            "dropping a never-run listener must release the setup resolver pin"
        );
    }

    /// r22 P1-4 red: the pin's commit edge is not itself a hijack query.
    /// If a same-geometry DNS-only reload replaces the committed generation
    /// before any query observes that commit, the next hijack must follow
    /// the newer live resolver rather than pinning the superseded one.
    #[test]
    fn a_superseded_setup_resolver_pin_releases_to_the_live_generation() {
        fn resolver() -> Arc<meow_dns::Resolver> {
            Arc::new(meow_dns::Resolver::new(
                vec![],
                vec![],
                meow_common::DnsMode::FakeIp,
                meow_trie::DomainTrie::new(),
                false,
                true,
            ))
        }
        let candidate = resolver();
        let next = resolver();
        let pin = super::SetupResolverPin::new(candidate, Arc::downgrade(&resolver()));
        let selected = pin.select(Arc::clone(&next));
        assert!(
            Arc::ptr_eq(&selected, &next),
            "a resolver generation after the pinned candidate must release the pin"
        );
        assert!(pin.is_released());
    }

    #[test]
    fn released_setup_pin_does_not_strongly_own_the_predecessor_resolver() {
        fn resolver() -> Arc<meow_dns::Resolver> {
            Arc::new(meow_dns::Resolver::new(
                vec![],
                vec![],
                meow_common::DnsMode::FakeIp,
                meow_trie::DomainTrie::new(),
                false,
                true,
            ))
        }
        let predecessor = resolver();
        let candidate = resolver();
        let pin = super::SetupResolverPin::new(candidate, Arc::downgrade(&predecessor));
        let newer = resolver();
        assert!(Arc::ptr_eq(&pin.select(Arc::clone(&newer)), &newer));
        let flow_retained = pin.clone();
        drop(pin);
        assert_eq!(
            Arc::strong_count(&predecessor),
            1,
            "a flow-retained released setup pin must not keep the predecessor resolver alive"
        );
        drop(flow_retained);
    }

    /// r28 P0-2 ownership-boundary probe: when a persistent operator device
    /// lacks a required address, startup must fail instead of adding an object
    /// whose creator/continuity rtnetlink cannot later prove.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn preexisting_device_missing_required_address_is_never_added() {
        if std::env::var_os("MEOW_TEST_REAL_TUN").as_deref() != Some(std::ffi::OsStr::new("1")) {
            eprintln!("SKIP read-only persistent-device probe: set MEOW_TEST_REAL_TUN=1");
            return;
        }

        let _probe = real_tun_probe_guard_for_test().await;
        restore_persistent_probe_device_for_test();
        if !persistent_probe_prerequisites_for_test() {
            eprintln!(
                "SKIP read-only persistent-device probe: preconfigure meowpersist0 as in the persistent probe"
            );
            return;
        }
        let meow_v6: netconfig_rs::ipnet::IpNet = "fd00:250::1/64".parse().unwrap();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let listener = persistent_probe_listener_for_test(1500, "read-only-persistent-probe")
            .with_readiness_signal(ready_tx);
        let run = tokio::spawn(listener.run());
        let outcome = timeout(Duration::from_secs(15), ready_rx).await;
        let failed = matches!(&outcome, Ok(Ok(super::TunReady::Failed(_))));
        if !failed {
            run.abort();
        }
        let _ = run.await;
        let absent = !interface_has_network_netlink_for_test("meowpersist0", meow_v6);
        restore_persistent_probe_device_for_test();
        assert!(
            failed,
            "a preexisting device missing a required address must fail loudly"
        );
        assert!(
            absent,
            "meow must not add uncertain ownership state to an operator-preexisting device"
        );
        eprintln!("READONLY_PERSISTENT_PROBE_OK: missing address was not added");
    }

    /// End-to-end ownership evidence for the persistent-device case: the
    /// device and exact address are operator state before meow opens them,
    /// so aborting the listener may tear down meow's pumps while leaving that
    /// address — and its kernel-connected route — attached to the persistent
    /// device for the next owner. The device is intentionally prepared outside
    /// the test with `ip tuntap`, matching how operators create persistent TUNs.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn persistent_preconfigured_device_address_survives_teardown() {
        if std::env::var_os("MEOW_TEST_REAL_TUN").as_deref() != Some(std::ffi::OsStr::new("1")) {
            eprintln!(
                "SKIP persistent-TUN probe: set MEOW_TEST_REAL_TUN=1 to enable                  (opens a preconfigured persistent TUN in this network namespace)"
            );
            return;
        }

        let _probe = real_tun_probe_guard_for_test().await;
        if !std::path::Path::new("/dev/net/tun").exists() {
            eprintln!("SKIP persistent-TUN probe: /dev/net/tun unavailable");
            return;
        }
        let name = "meowpersist0";
        let expected_v4: netconfig_rs::ipnet::IpNet = "172.31.250.1/30".parse().unwrap();
        let expected_v6: netconfig_rs::ipnet::IpNet = "fd00:250::2/64".parse().unwrap();
        let meow_v6: netconfig_rs::ipnet::IpNet = "fd00:250::1/64".parse().unwrap();
        if !interface_is_up_for_test(name)
            || !interface_has_network_for_test(name, expected_v4)
            || !interface_has_network_for_test(name, expected_v6)
        {
            eprintln!(
                "SKIP persistent-TUN probe: preconfigure it with:                  ip tuntap add dev {name} mode tun && ip addr add 172.31.250.1/30 dev {name} && ip -6 addr add fd00:250::2/64 dev {name} && ip link set {name} up"
            );
            return;
        }

        // Persistent devices are read-only for addresses, so the exact
        // required IPv6 address must itself be operator-provisioned state.
        preprovision_required_ipv6_for_test();

        let tunnel = crate::test_rule_tunnel();

        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let listener = super::TunListener::new(
            tunnel,
            super::TunListenerConfig {
                device: Some(name.into()),
                mtu: 1500,
                inet4_address: "172.31.250.1/30".parse().unwrap(),
                inet6_address: Some("fd00:250::1/64".parse().unwrap()),
                auto_route: false,
                route_scope: super::TunRouteScope::Global,
                outbound_interface: None,
                dns_hijack: false,
                udp_timeout: Duration::from_secs(60),
                max_connections: 0,
                stack: super::TunStack::Lwip,
            },
            "persistent-address-probe".into(),
        )
        .with_readiness_signal(ready_tx);
        let run = tokio::spawn(listener.run());
        let mut core_done = match timeout(Duration::from_secs(15), ready_rx).await {
            Ok(Ok(super::TunReady::Ready { core_done, .. })) => core_done,
            Ok(Ok(super::TunReady::Failed(error))) => {
                let outcome = run.await;
                panic!("persistent-device listener startup failed: {error}; join: {outcome:?}");
            }
            Ok(Err(error)) => {
                run.abort();
                let _ = run.await;
                panic!("persistent-device listener readiness channel closed: {error}");
            }
            Err(error) => {
                run.abort();
                let _ = run.await;
                panic!("persistent-device listener startup timed out: {error}");
            }
        };

        run.abort();
        let _ = run.await;
        let _ = timeout(Duration::from_secs(5), core_done.wait_for(|done| *done)).await;
        assert!(
            interface_has_network_for_test(name, expected_v4),
            "the operator-preconfigured persistent-device IPv4 address must survive listener teardown"
        );
        assert!(
            interface_has_network_for_test(name, expected_v6),
            "opening the persistent device must not clear IFF_UP and sacrifice the operator's static IPv6 address"
        );
        assert!(
            interface_has_network_for_test(name, meow_v6),
            "the operator-preconfigured required IPv6 address must survive listener teardown"
        );
        eprintln!(
            "PERSISTENT_TUN_PROBE_OK: {expected_v4} and {expected_v6} on {name} survived listener teardown"
        );
    }

    /// r28 P1-1 behavioral probe: 1400 is a legal configured MTU (above the
    /// IPv6 1280 floor and above lwIP's own minimum). Adjusting it on the
    /// exact operator-selected persistent device must not be rejected merely
    /// because that device is up or already carries addresses, and startup
    /// must never escape to a `-1` retry device.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn legal_mtu_adjustment_uses_the_exact_persistent_device() {
        if std::env::var_os("MEOW_TEST_REAL_TUN").as_deref() != Some(std::ffi::OsStr::new("1")) {
            eprintln!("SKIP legal-MTU probe: set MEOW_TEST_REAL_TUN=1");
            return;
        }

        let _probe = real_tun_probe_guard_for_test().await;
        restore_persistent_probe_device_for_test();
        if !persistent_probe_prerequisites_for_test() {
            eprintln!("SKIP legal-MTU probe: preconfigure meowpersist0 as in the persistent probe");
            return;
        }
        // Persistent devices are read-only for addresses. The operator has
        // therefore provisioned the complete required set before startup.
        run_ip_for_test(&[
            "-6",
            "addr",
            "replace",
            "fd00:250::1/64",
            "dev",
            "meowpersist0",
        ])
        .unwrap();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let listener = persistent_probe_listener_for_test(1400, "legal-mtu-probe")
            .with_readiness_signal(ready_tx);
        let run = tokio::spawn(listener.run());
        let outcome = timeout(Duration::from_secs(15), ready_rx).await;
        let mut core_done = match outcome {
            Ok(Ok(super::TunReady::Ready { core_done, .. })) => core_done,
            Ok(Ok(super::TunReady::Failed(error))) => {
                run.abort();
                let _ = run.await;
                restore_persistent_probe_device_for_test();
                panic!("legal MTU startup failed: {error}");
            }
            _ => {
                run.abort();
                let _ = run.await;
                restore_persistent_probe_device_for_test();
                panic!("legal MTU startup did not report readiness");
            }
        };
        let mtu = std::fs::read_to_string("/sys/class/net/meowpersist0/mtu")
            .ok()
            .and_then(|mtu| mtu.trim().parse::<u32>().ok());
        let rotated_device_present = std::path::Path::new("/sys/class/net/meowpersist0-1").exists();
        run.abort();
        let _ = run.await;
        let _ = timeout(Duration::from_secs(5), core_done.wait_for(|done| *done)).await;
        restore_persistent_probe_device_for_test();
        assert_eq!(mtu, Some(1400), "the legal MTU must be applied in place");
        assert!(
            !rotated_device_present,
            "an explicit device name must never rotate to meowpersist0-1"
        );
        eprintln!("LEGAL_MTU_PROBE_OK: mtu=1400 on exact persistent device");
    }

    /// r27 P0-2 behavioral probe: a pre-enable configuration failure must
    /// not write the initially sampled enable bit. The injected operator
    /// action happens after that sample and before confirmation failure.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pre_enable_failure_does_not_down_operator_enabled_device() {
        if std::env::var_os("MEOW_TEST_REAL_TUN").as_deref() != Some(std::ffi::OsStr::new("1")) {
            eprintln!("SKIP stale-enable probe: set MEOW_TEST_REAL_TUN=1");
            return;
        }

        let _probe = real_tun_probe_guard_for_test().await;
        restore_persistent_probe_device_for_test();
        if !persistent_probe_prerequisites_for_test() {
            eprintln!(
                "SKIP stale-enable probe: preconfigure meowpersist0 as in the persistent probe"
            );
            return;
        }
        preprovision_required_ipv6_for_test();
        run_ip_for_test(&["link", "set", "dev", "meowpersist0", "down"]).unwrap();
        super::hide_confirmed_networks_for_test();
        super::set_before_confirm_action_for_test(operator_reenables_persistent_device_for_test);
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        // Use the IPv4-only shape here: Linux itself withdraws IPv6 state
        // while the persistent interface is down, so requiring IPv6 would
        // fail the new read-only preexisting-device validation before the
        // enable/confirmation window this probe exists to exercise.
        let mut listener = persistent_probe_listener_for_test(1500, "stale-enable-probe");
        listener.cfg.inet6_address = None;
        let listener = listener.with_readiness_signal(ready_tx);
        let run = tokio::spawn(listener.run());
        let outcome = timeout(Duration::from_secs(15), ready_rx).await;
        super::clear_hidden_confirmed_networks_for_test();
        super::clear_before_confirm_action_for_test();
        let failed = matches!(&outcome, Ok(Ok(super::TunReady::Failed(_))));
        if !failed {
            run.abort();
        }
        let _ = run.await;
        let operator_v6: netconfig_rs::ipnet::IpNet = "fd00:250::2/64".parse().unwrap();
        let meow_v6: netconfig_rs::ipnet::IpNet = "fd00:250::1/64".parse().unwrap();
        let final_up = interface_is_up_for_test("meowpersist0");
        let operator_v6_survived =
            interface_has_network_netlink_for_test("meowpersist0", operator_v6);
        let meow_v6_survived = interface_has_network_netlink_for_test("meowpersist0", meow_v6);
        restore_persistent_probe_device_for_test();
        assert!(
            failed,
            "hidden post-write address evidence must make setup fail before enable"
        );
        assert!(
            final_up,
            "failure before meow's first enable write must not down an operator-enabled device"
        );
        assert!(
            operator_v6_survived,
            "operator IPv6 added after the initial enable sample must survive setup failure"
        );
        assert!(
            meow_v6_survived,
            "operator-preconfigured required IPv6 state must survive setup failure"
        );
        eprintln!("STALE_ENABLE_PROBE_OK: operator-up state and IPv6 survived setup failure");
    }

    /// r27 P1-1 behavioral probe: an IPv4 label is not the interface name in
    /// getifaddrs, but the rtnetlink ifindex evidence must still confirm the
    /// required address and use the operator-selected persistent device.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn labeled_ipv4_on_persistent_device_is_confirmed_by_ifindex() {
        if std::env::var_os("MEOW_TEST_REAL_TUN").as_deref() != Some(std::ffi::OsStr::new("1")) {
            eprintln!("SKIP IFA_LABEL probe: set MEOW_TEST_REAL_TUN=1");
            return;
        }

        let _probe = real_tun_probe_guard_for_test().await;
        restore_persistent_probe_device_for_test();
        if !persistent_probe_prerequisites_for_test() {
            eprintln!("SKIP IFA_LABEL probe: preconfigure meowpersist0 as in the persistent probe");
            return;
        }
        run_ip_for_test(&["addr", "del", "172.31.250.1/30", "dev", "meowpersist0"]).unwrap();
        run_ip_for_test(&[
            "addr",
            "add",
            "172.31.250.1/30",
            "dev",
            "meowpersist0",
            "label",
            "meowpersist0:o",
        ])
        .unwrap();
        let operator_v4: netconfig_rs::ipnet::IpNet = "172.31.250.1/30".parse().unwrap();
        assert!(
            !interface_has_network_for_test("meowpersist0", operator_v4),
            "probe precondition failed: getifaddrs must hide the labeled IPv4 object behind its alias name"
        );
        assert!(
            interface_has_network_netlink_for_test("meowpersist0", operator_v4),
            "probe precondition failed: rtnetlink ifindex evidence must see the labeled IPv4 object"
        );
        preprovision_required_ipv6_for_test();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let listener = persistent_probe_listener_for_test(1500, "ifa-label-probe")
            .with_readiness_signal(ready_tx);
        let run = tokio::spawn(listener.run());
        let outcome = timeout(Duration::from_secs(15), ready_rx).await;
        let ready = matches!(&outcome, Ok(Ok(super::TunReady::Ready { .. })));
        // This probe specifically accepts the labeled object on the exact
        // persistent device. A false-negative confirmation would be disguised
        // if a later retry became ready on meowpersist0-1, so readiness alone
        // is not sufficient evidence.
        let rotated_device_present = std::path::Path::new("/sys/class/net/meowpersist0-1").exists();
        run.abort();
        let _ = run.await;
        let operator_v4_visible =
            interface_has_network_netlink_for_test("meowpersist0", operator_v4);
        let _ = run_ip_for_test(&["addr", "del", "172.31.250.1/30", "dev", "meowpersist0"]);
        let _ = run_ip_for_test(&["addr", "add", "172.31.250.1/30", "dev", "meowpersist0"]);
        restore_persistent_probe_device_for_test();
        assert!(
            ready,
            "the labeled operator IPv4 address must satisfy rtnetlink ifindex confirmation"
        );
        assert!(
            !rotated_device_present,
            "the probe must not escape the labeled persistent device through retry rotation"
        );
        assert!(
            operator_v4_visible,
            "the labeled operator IPv4 object must survive probe teardown"
        );
        eprintln!("IFA_LABEL_PROBE_OK: labeled IPv4 accepted by ifindex evidence");
    }

    /// r26 P1-1/P1-2 evidence, adapted to the read-only persistent-device
    /// contract: required addresses are operator-provisioned before startup,
    /// so hidden post-write evidence must still fail readiness while every
    /// operator-owned address survives the failed setup unchanged.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn missing_required_address_confirmation_fails_without_touching_operator_addresses() {
        if std::env::var_os("MEOW_TEST_REAL_TUN").as_deref() != Some(std::ffi::OsStr::new("1")) {
            eprintln!("SKIP missing-address probe: set MEOW_TEST_REAL_TUN=1");
            return;
        }

        let _probe = real_tun_probe_guard_for_test().await;
        if !std::path::Path::new("/dev/net/tun").exists() {
            eprintln!("SKIP missing-address probe: /dev/net/tun unavailable");
            return;
        }
        let name = "meowpersist0";
        let operator_v4: netconfig_rs::ipnet::IpNet = "172.31.250.1/30".parse().unwrap();
        let operator_v6: netconfig_rs::ipnet::IpNet = "fd00:250::2/64".parse().unwrap();
        let meow_v6: netconfig_rs::ipnet::IpNet = "fd00:250::1/64".parse().unwrap();
        if !interface_is_up_for_test(name)
            || !interface_has_network_for_test(name, operator_v4)
            || !interface_has_network_for_test(name, operator_v6)
        {
            eprintln!(
                "SKIP missing-address probe: preconfigure meowpersist0 as in the persistent-address probe"
            );
            return;
        }
        preprovision_required_ipv6_for_test();
        super::hide_confirmed_networks_for_test();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let listener = super::TunListener::new(
            crate::test_rule_tunnel(),
            super::TunListenerConfig {
                device: Some(name.into()),
                mtu: 1500,
                inet4_address: "172.31.250.1/30".parse().unwrap(),
                inet6_address: Some("fd00:250::1/64".parse().unwrap()),
                auto_route: false,
                route_scope: super::TunRouteScope::Global,
                outbound_interface: None,
                dns_hijack: false,
                udp_timeout: Duration::from_secs(60),
                max_connections: 0,
                stack: super::TunStack::Lwip,
            },
            "missing-address-probe".into(),
        )
        .with_readiness_signal(ready_tx);
        let run = tokio::spawn(listener.run());
        let outcome = timeout(Duration::from_secs(15), ready_rx).await;
        super::clear_hidden_confirmed_networks_for_test();
        match outcome {
            Ok(Ok(super::TunReady::Failed(_))) => {}
            Ok(Ok(super::TunReady::Ready { .. })) => {
                run.abort();
                let _ = run.await;
                panic!("missing post-write address evidence must not report readiness");
            }
            Ok(Err(error)) => {
                run.abort();
                let _ = run.await;
                panic!("missing-address probe readiness channel closed: {error}");
            }
            Err(error) => {
                run.abort();
                let _ = run.await;
                panic!("missing-address probe timed out: {error}");
            }
        }
        let _ = run.await;
        assert!(
            interface_has_network_for_test(name, meow_v6),
            "operator-preconfigured required IPv6 state must survive confirmation failure"
        );
        assert!(interface_has_network_for_test(name, operator_v4));
        assert!(interface_has_network_for_test(name, operator_v6));
        eprintln!("MISSING_ADDRESS_PROBE_OK: startup failed and operator IPv6 state survived");
    }

    /// Linux guard ownership is an intent-launch epoch. The sequence number
    /// must be allocated when the listener object is created, before device,
    /// route, or blocking filesystem work can reorder the two generations.
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_guard_generation_is_allocated_with_listener_intent() {
        fn listener() -> super::TunListener {
            super::TunListener::new(
                crate::test_rule_tunnel(),
                super::TunListenerConfig {
                    device: None,
                    mtu: 1500,
                    inet4_address: "172.19.0.1/30".parse().unwrap(),
                    inet6_address: None,
                    auto_route: true,
                    route_scope: super::TunRouteScope::Global,
                    outbound_interface: None,
                    dns_hijack: false,
                    udp_timeout: Duration::from_secs(60),
                    max_connections: 0,
                    stack: super::TunStack::Lwip,
                },
                "t".into(),
            )
        }
        let first = listener();
        let second = listener();
        assert!(
            first.linux_guard_control.generation() < second.linux_guard_control.generation(),
            "listener construction order must fix guard generation order"
        );
    }

    /// r22 P2 red: ENOENT during the vacate/fill window is not proof that
    /// restoration completed; it is precisely the unresolved state the real
    /// probe must keep waiting on.
    #[cfg(target_os = "linux")]
    #[test]
    fn probe_enoent_is_not_restore_success() {
        assert!(
            !probe_guard_marker_absent(io::Result::Err(io::Error::from(io::ErrorKind::NotFound,))),
            "a missing resolver file must not satisfy the restore check"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn probe_restore_requires_the_original_resolver_bytes() {
        let original = b"nameserver 192.0.2.1
";
        assert!(probe_original_resolver_restored(
            Ok(original.to_vec()),
            original
        ));
        for bytes in [
            Ok(Vec::new()),
            Ok(b"nameserver 1.1.1.1
"
            .to_vec()),
            Err(io::Error::other("read failed")),
        ] {
            assert!(
                !probe_original_resolver_restored(bytes, original),
                "only byte-identical restoration is evidence"
            );
        }
    }

    /// Created-device teardown is ownership of a kernel object, not of a
    /// string. Rename the object while the listener is live, enable a fresh
    /// replacement under the original name, then retire the listener: the
    /// renamed object meow created must disappear with its fd close, while
    /// the operator-visible replacement must remain up. Requires the
    /// privileged real-TUN probe environment.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn created_device_retirement_never_downs_name_replacement() {
        if std::env::var_os("MEOW_TEST_REAL_TUN").as_deref() != Some(std::ffi::OsStr::new("1")) {
            eprintln!("SKIP rename-retirement probe: set MEOW_TEST_REAL_TUN=1");
            return;
        }
        let _probe = real_tun_probe_guard_for_test().await;
        if !std::path::Path::new("/dev/net/tun").exists() {
            eprintln!("SKIP rename-retirement probe: /dev/net/tun unavailable");
            return;
        }
        let _cleanup = CreatedNameProbeCleanup::start();

        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let listener = super::TunListener::new(
            crate::test_rule_tunnel(),
            super::TunListenerConfig {
                device: Some("meowtest0".into()),
                mtu: 1500,
                inet4_address: "172.19.0.1/30".parse().unwrap(),
                inet6_address: None,
                auto_route: false,
                route_scope: super::TunRouteScope::Global,
                outbound_interface: None,
                dns_hijack: false,
                udp_timeout: Duration::from_secs(60),
                max_connections: 0,
                stack: super::TunStack::Lwip,
            },
            "rename-retirement-probe".into(),
        )
        .with_readiness_signal(ready_tx);
        let mut run = tokio::spawn(listener.run());
        let readiness = tokio::time::timeout(Duration::from_secs(20), ready_rx).await;
        match readiness {
            Ok(Ok(super::TunReady::Ready { .. })) => {}
            _other => {
                if !run.is_finished() {
                    run.abort();
                }
                panic!("rename-retirement probe listener did not become ready");
            }
        }

        // The operator race no longer needs a retirement-edge interposition:
        // teardown performs no link write at all, so every interleaving of
        // the rename and the replacement's enable is equally safe. Renaming
        // before the abort still proves the positive half — retirement is
        // the created object's own fd close, which cannot be steered onto
        // the wrong kernel object by either a stale name or a recycled
        // ifindex.
        operator_renames_created_device_and_enables_replacement_for_test();
        run.abort();
        let _ = tokio::time::timeout(Duration::from_secs(5), &mut run).await;
        let original_retired = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if !interface_exists_for_test("meowold0") {
                    break true;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap_or(false);
        let replacement_up = interface_is_up_for_test("meowtest0");
        assert!(
            original_retired,
            "retirement must retire the exact renamed object meow created"
        );
        assert!(
            replacement_up,
            "retirement must not down the replacement now using the original name"
        );
    }

    /// r29 P1-2 red: either pump is part of startup liveness, not merely of
    /// the post-ready accept loop. If one dies while the blocking dns-guard
    /// fill is stalled, the listener must cancel/roll back that install and
    /// report failure rather than publishing `Ready` first.
    /// Requires the privileged real-TUN probe environment.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pump_exit_during_stalled_guard_install_prevents_ready() {
        use super::dns::linux::{
            fill_stall_entered_for_test, new_fill_stall_gate, release_fill_stall_for_test,
            stall_next_fill_for_test,
        };
        if std::env::var_os("MEOW_TEST_REAL_TUN").as_deref() != Some(std::ffi::OsStr::new("1")) {
            eprintln!("SKIP pump-exit install probe: set MEOW_TEST_REAL_TUN=1");
            return;
        }
        let _probe = real_tun_probe_guard_for_test().await;
        if !std::path::Path::new("/dev/net/tun").exists() {
            eprintln!("SKIP pump-exit install probe: /dev/net/tun unavailable");
            return;
        }
        let original_resolv_conf = match std::fs::read("/etc/resolv.conf") {
            Ok(bytes) => bytes,
            Err(error) => {
                eprintln!("SKIP pump-exit install probe: cannot read /etc/resolv.conf: {error}");
                return;
            }
        };

        let mut resolver = meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::FakeIp,
            meow_trie::DomainTrie::new(),
            false,
            true,
        );
        let pool = Arc::new(
            meow_dns::Pool::new(
                "198.18.0.0/16".parse().unwrap(),
                Arc::new(meow_dns::MemoryStore::new(64)),
            )
            .unwrap(),
        );
        resolver.set_fakeip_v4(pool);
        let tunnel = meow_tunnel::Tunnel::new(Arc::new(resolver));
        let res = meow_config::rebuild_from_raw(&Default::default()).unwrap();
        tunnel.update_proxies(res.proxies, res.dialer_registry);
        tunnel.update_rules(vec![Box::new(meow_rules::final_rule::FinalRule::new(
            "REJECT",
        ))]);

        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let listener = super::TunListener::new(
            tunnel,
            super::TunListenerConfig {
                device: Some("meowtest0".into()),
                mtu: 1500,
                inet4_address: "172.19.0.1/30".parse().unwrap(),
                inet6_address: None,
                auto_route: true,
                route_scope: super::TunRouteScope::FakeIp,
                outbound_interface: None,
                dns_hijack: true,
                udp_timeout: Duration::from_secs(60),
                max_connections: 0,
                stack: super::TunStack::Lwip,
            },
            "pump-exit-install-probe".into(),
        )
        .with_readiness_signal(ready_tx);

        let gate = new_fill_stall_gate();
        stall_next_fill_for_test(std::path::Path::new("/etc/resolv.conf"), Arc::clone(&gate));
        let mut run = tokio::spawn(listener.run());
        let entered = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if fill_stall_entered_for_test(&gate) {
                    break true;
                }
                if run.is_finished() {
                    break false;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap_or(false);
        if !entered {
            release_fill_stall_for_test(&gate);
            if !run.is_finished() {
                run.abort();
            }
            let outcome = tokio::time::timeout(Duration::from_secs(10), &mut run).await;
            eprintln!(
                "SKIP pump-exit install probe: install never reached the fill stall: {outcome:?}"
            );
            return;
        }

        // Linux accepts writes to an open TUN queue even after IFF_UP is
        // cleared, so link-down alone is not a reliable pump-exit witness.
        // Removing the operator-visible device detaches its queues and makes
        // the input pump fail; the lifecycle bug being exercised is the pump
        // exit itself, not the specific netlink cause. Keep the fill stalled
        // briefly afterwards so the pump task has actually been scheduled and
        // has exited before the install is allowed to complete. Every exit
        // path — including a deletion failure — must release the gate first:
        // the parked blocking fill otherwise outlives the test and hangs the
        // process at exit, and the listener join itself stays bounded.
        if let Err(error) = run_ip_for_test(&["link", "del", "meowtest0"]) {
            release_fill_stall_for_test(&gate);
            if !run.is_finished() {
                run.abort();
            }
            let _ = tokio::time::timeout(Duration::from_secs(10), &mut run).await;
            panic!("probe must be able to remove its own TUN device: {error}");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        release_fill_stall_for_test(&gate);

        let readiness = tokio::time::timeout(Duration::from_secs(10), ready_rx).await;
        let readiness = readiness.ok().and_then(Result::ok);
        if !run.is_finished() {
            run.abort();
        }
        let run_outcome = tokio::time::timeout(Duration::from_secs(10), &mut run).await;
        let restored = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                if probe_original_resolver_restored(
                    std::fs::read("/etc/resolv.conf"),
                    &original_resolv_conf,
                ) {
                    break true;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap_or(false);
        assert!(
            restored,
            "the probe must restore /etc/resolv.conf before asserting readiness semantics"
        );
        let readiness_kind = match &readiness {
            Some(super::TunReady::Ready { .. }) => "ready",
            Some(super::TunReady::Failed(_)) => "failed",
            None => "none",
        };
        assert!(
            matches!(readiness, Some(super::TunReady::Failed(_))),
            "pump death during install must not publish Ready; readiness={readiness_kind} run={run_outcome:?}"
        );
    }

    /// r30 P1-5 red: a startup path without the dns-guard install wait
    /// never polled the pumps before publishing `Ready` at all. Deleting
    /// the device the moment it exists makes the input pump die inside the
    /// startup window; the pre-readiness liveness close must turn that
    /// into `Failed` instead of admitting the listener. Requires the
    /// privileged real-TUN probe environment.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pump_exit_before_readiness_fails_the_guardless_startup() {
        if std::env::var_os("MEOW_TEST_REAL_TUN").as_deref() != Some(std::ffi::OsStr::new("1")) {
            eprintln!("SKIP pump-exit guardless probe: set MEOW_TEST_REAL_TUN=1");
            return;
        }
        let _probe = real_tun_probe_guard_for_test().await;
        if !std::path::Path::new("/dev/net/tun").exists() {
            eprintln!("SKIP pump-exit guardless probe: /dev/net/tun unavailable");
            return;
        }
        let _cleanup = CreatedNameProbeCleanup::start();

        // Delete the device once it is up — the enable write is the last
        // device-setup step, so the deletion lands inside the route-install
        // window strictly before the pumps are spawned. The input pump then
        // fails at birth inside the startup window rather than after
        // readiness. (Deleting earlier would fail device setup itself and
        // prove nothing about pump liveness.)
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (delete_tx, delete_rx) = std::sync::mpsc::channel();
        let reaper = {
            let stop = std::sync::Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    if interface_is_up_for_test("meowtest0") {
                        let _ = delete_tx.send(run_ip_for_test(&["link", "del", "meowtest0"]));
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            })
        };

        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let listener = super::TunListener::new(
            crate::test_rule_tunnel(),
            super::TunListenerConfig {
                device: Some("meowtest0".into()),
                mtu: 1500,
                inet4_address: "172.19.0.1/30".parse().unwrap(),
                inet6_address: None,
                auto_route: false,
                route_scope: super::TunRouteScope::Global,
                outbound_interface: None,
                dns_hijack: false,
                udp_timeout: Duration::from_secs(60),
                max_connections: 0,
                stack: super::TunStack::Lwip,
            },
            "pump-exit-guardless-probe".into(),
        )
        .with_readiness_signal(ready_tx);
        super::PRE_READINESS_SETTLE.store(true, std::sync::atomic::Ordering::SeqCst);
        let mut run = tokio::spawn(listener.run());
        let readiness = tokio::time::timeout(Duration::from_secs(20), ready_rx).await;
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = reaper.join();
        if !run.is_finished() {
            run.abort();
        }
        let run_outcome = tokio::time::timeout(Duration::from_secs(10), &mut run).await;
        let readiness = readiness.ok().and_then(Result::ok);
        let delete_result = delete_rx
            .try_recv()
            .expect("the probe must observe the device before deleting it");
        assert!(
            delete_result.is_ok(),
            "the probe's device deletion must succeed for the pump-exit witness to mean anything: {delete_result:?}"
        );
        let readiness_kind = match &readiness {
            Some(super::TunReady::Ready { .. }) => "ready",
            Some(super::TunReady::Failed(_)) => "failed",
            None => "none",
        };
        let input_pump_failed = matches!(
            &readiness,
            Some(super::TunReady::Failed(message)) if message.contains("device→stack pump")
        );
        assert!(
            input_pump_failed,
            "pump death before readiness must fail even a guardless startup through the input-pump witness; \
             readiness={readiness_kind} run={run_outcome:?}"
        );
    }

    /// The routes go in before the guard install begins, so a stalled
    /// install must not blackhole traffic the device already took over:
    /// the packet pumps and UDP pipelines are started *before* the blocking
    /// install, and a hijacked DNS query must still be answered while the
    /// fill is parked inside its filesystem write. Requires a real TUN
    /// device (privileged container); skips cleanly where none exists.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pumps_answer_hijacked_dns_while_the_guard_install_is_stalled() {
        use super::dns::linux::{
            fill_stall_entered_for_test, new_fill_stall_gate, release_fill_stall_for_test,
            stall_next_fill_for_test,
        };
        // This probe is destructive by design: it creates a real TUN device
        // in the *current* network namespace, installs real routes, and
        // rewrites the real /etc/resolv.conf through the production guard
        // machinery. That is acceptable inside the disposable privileged
        // container the evidence harness runs, but a bare `cargo test` on a
        // privileged Linux host would enter the same path and mutate the
        // host. It is therefore opt-in: without MEOW_TEST_REAL_TUN=1 the
        // probe skips even when a TUN device is available.
        if std::env::var_os("MEOW_TEST_REAL_TUN").as_deref() != Some(std::ffi::OsStr::new("1")) {
            eprintln!(
                "SKIP pump-ordering probe: set MEOW_TEST_REAL_TUN=1 to enable                  (mutates this namespace's routes and /etc/resolv.conf)"
            );
            return;
        }

        let _probe = real_tun_probe_guard_for_test().await;
        if !std::path::Path::new("/dev/net/tun").exists() {
            eprintln!("SKIP pump-ordering probe: /dev/net/tun unavailable");
            return;
        }
        let original_resolv_conf = match std::fs::read("/etc/resolv.conf") {
            Ok(bytes) => bytes,
            Err(error) => {
                eprintln!(
                    "SKIP pump-ordering probe: cannot capture original /etc/resolv.conf bytes: {error}"
                );
                return;
            }
        };

        // A fake-ip resolver answers A queries out of the pool without any
        // upstream, so the probe never leaves the lab.
        let mut resolver = meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::FakeIp,
            meow_trie::DomainTrie::new(),
            false,
            true,
        );
        let pool = Arc::new(
            meow_dns::Pool::new(
                "198.18.0.0/16".parse().unwrap(),
                Arc::new(meow_dns::MemoryStore::new(64)),
            )
            .unwrap(),
        );
        resolver.set_fakeip_v4(pool);
        let tunnel = meow_tunnel::Tunnel::new(Arc::new(resolver));
        let res = meow_config::rebuild_from_raw(&Default::default()).unwrap();
        tunnel.update_proxies(res.proxies, res.dialer_registry);
        tunnel.update_rules(vec![Box::new(meow_rules::final_rule::FinalRule::new(
            "REJECT",
        ))]);

        let listener = super::TunListener::new(
            tunnel,
            super::TunListenerConfig {
                device: Some("meowtest0".into()),
                mtu: 1500,
                inet4_address: "172.19.0.1/30".parse().unwrap(),
                inet6_address: None,
                auto_route: true,
                route_scope: super::TunRouteScope::FakeIp,
                outbound_interface: None,
                dns_hijack: true,
                udp_timeout: Duration::from_secs(60),
                max_connections: 0,
                stack: super::TunStack::Lwip,
            },
            "pump-ordering-probe".into(),
        );

        let gate = new_fill_stall_gate();
        stall_next_fill_for_test(std::path::Path::new("/etc/resolv.conf"), Arc::clone(&gate));
        let mut run = tokio::spawn(listener.run());

        // Wait until the install is genuinely parked inside the fill — or
        // bail out as a skip when the device cannot be created here.
        let entered = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if fill_stall_entered_for_test(&gate) {
                    break true;
                }
                if run.is_finished() {
                    break false;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap_or(false);
        if !entered {
            release_fill_stall_for_test(&gate);
            if !run.is_finished() {
                run.abort();
            }
            let outcome = tokio::time::timeout(Duration::from_secs(10), &mut run).await;
            eprintln!(
                "SKIP pump-ordering probe: install never reached the fill stall \
                 (device or routes unavailable in this environment): {outcome:?}"
            );
            return;
        }

        // The probe: a hand-built A query to a fake-range address port 53.
        // The packet enters the device through the fake-ip route; only a
        // running pump + UDP pipeline can hijack and answer it.
        let probe = async {
            let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
            let mut query = Vec::with_capacity(35);
            query.extend([
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ]);
            for label in ["example", "com"] {
                query.push(label.len() as u8);
                query.extend(label.bytes());
            }
            query.extend([0x00, 0x00, 0x01, 0x00, 0x01]);
            socket.send_to(&query, "198.18.0.5:53").await?;
            let mut buf = [0u8; 512];
            let (len, _) = socket.recv_from(&mut buf).await?;
            std::io::Result::Ok(len)
        };
        let answered = tokio::time::timeout(Duration::from_secs(5), probe).await;

        // Abort while the filesystem fill is still parked. Cancelling the
        // listener must stop importing traffic even though the blocking file
        // transaction cannot be killed: pumps and UDP loops are cancelled,
        // so leaving the routes up would import every new packet into a
        // black hole for the rest of that transaction.
        fn proc_net_route_has_fake_ip(iface: &str) -> bool {
            std::fs::read_to_string("/proc/net/route")
                .unwrap_or_else(|error| panic!("probe could not read /proc/net/route: {error}"))
                .lines()
                .skip(1)
                .any(|line| {
                    let mut cols = line.split_whitespace();
                    cols.next() == Some(iface) && cols.next() == Some("000012C6")
                })
        }
        // 172.19.0.0/30 is the kernel-connected route created merely by
        // configuring 172.19.0.1/30. It is not one of RouteGuard's manually
        // added fake-IP routes, so only retiring the device address (or the
        // device itself) removes it. Keeping it after abort still routes the
        // guard resolver address 172.19.0.2 into the unread device.
        fn proc_net_route_has_device_subnet(iface: &str) -> bool {
            std::fs::read_to_string("/proc/net/route")
                .unwrap_or_else(|error| panic!("probe could not read /proc/net/route: {error}"))
                .lines()
                .skip(1)
                .any(|line| {
                    let mut cols = line.split_whitespace();
                    cols.next() == Some(iface) && cols.next() == Some("000013AC")
                })
        }
        run.abort();
        let routes_removed = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if !proc_net_route_has_fake_ip("meowtest0")
                    && !proc_net_route_has_device_subnet("meowtest0")
                {
                    break true;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or(false);
        release_fill_stall_for_test(&gate);
        assert!(
            routes_removed,
            "aborting the listener while the blocking fill remains stalled must remove \
             both the installed routes and the kernel-connected device /30 instead of \
             importing traffic into dead pumps"
        );
        // The abort drops every guard handle the listener held, and each
        // drop runs the restore path — but the stalled install may still be
        // finishing inside its blocking closure, so the restoration lands
        // asynchronously. A test that exits before it lands leaves this
        // namespace's /etc/resolv.conf pointing at a device that no longer
        // exists. Wait bounded for the guard residue to disappear; whatever
        // remains afterwards is still recoverable through the journal, and
        // the wait upper bound keeps a genuinely broken environment from
        // hanging the suite.
        let restored = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                if probe_original_resolver_restored(
                    std::fs::read("/etc/resolv.conf"),
                    &original_resolv_conf,
                ) {
                    break true;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap_or(false);
        assert!(
            restored,
            "the probe must not pass before the resolver file's original bytes are restored"
        );
        match answered {
            Ok(Ok(len)) if len >= 12 => {
                eprintln!("PROBE_OK: hijacked DNS answered during stalled fill ({len} bytes)");
            }
            other => {
                panic!(
                    "the hijacked DNS query was not answered while the guard install \
                     was stalled — traffic the routes already deliver into the device \
                     blackholes for the whole blocking write: {other:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn lwip_admission_cancel_closes_waiting_stream() {
        let sem = Arc::new(Semaphore::new(1));
        let held = Arc::clone(&sem).acquire_owned().await.unwrap();
        let warned = AtomicBool::new(false);
        let (stream, mut peer) = tokio::io::duplex(8);
        let mut admission = Box::pin(super::accept_lwip(
            futures::stream::iter([stream]),
            Some(Arc::clone(&sem)),
            &warned,
            "test",
        ));
        assert!(futures::poll!(&mut admission).is_pending());
        drop(admission);
        // A non-empty buffer proves EOF; bound the wait so a retained
        // stream fails the regression rather than hanging the test.
        let mut byte = [0u8; 1];
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(1), peer.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        drop(held);
        assert_eq!(sem.available_permits(), 1);
    }

    #[tokio::test]
    async fn lwip_admission_progresses_behind_system_waiter() {
        for system_first in [false, true] {
            let sem = Arc::new(Semaphore::new(1));
            let held = Arc::clone(&sem).acquire_owned().await.unwrap();
            let warned = AtomicBool::new(false);
            let mut system = Box::pin(super::flow_slot(Some(Arc::clone(&sem)), &warned, "system"));
            let mut lwip = Box::pin(super::accept_lwip(
                futures::stream::iter([42]),
                Some(Arc::clone(&sem)),
                &warned,
                "lwip",
            ));
            if system_first {
                assert!(futures::poll!(&mut system).is_pending());
                assert!(futures::poll!(&mut lwip).is_pending());
            } else {
                assert!(futures::poll!(&mut lwip).is_pending());
                assert!(futures::poll!(&mut system).is_pending());
            }
            drop(held);
            timeout(Duration::from_secs(1), async {
                tokio::select! {
                    permit = &mut system => {
                        assert!(system_first);
                        drop(permit.unwrap());
                        let (_, accepted) = lwip.await;
                        let (stream, permit) = accepted.unwrap();
                        assert_eq!(stream, 42); drop(permit);
                    }
                    (_, accepted) = &mut lwip => {
                        assert!(!system_first);
                        let (stream, permit) = accepted.unwrap();
                        assert_eq!(stream, 42); drop(permit);
                        drop(system.await.unwrap());
                    }
                }
            })
            .await
            .expect("both backends must progress through a shared FIFO quota");
            assert_eq!(sem.available_permits(), 1);
        }
    }

    #[tokio::test]
    async fn lwip_admission_observes_either_pump_exit_while_saturated() {
        for failed_input in [false, true] {
            let sem = Arc::new(Semaphore::new(0));
            let warned = AtomicBool::new(false);
            let mut input = tokio::spawn(std::future::pending::<io::Result<()>>());
            let mut output = tokio::spawn(std::future::pending::<io::Result<()>>());
            if failed_input {
                input.abort();
            } else {
                output.abort();
            }
            let (stream, mut peer) = tokio::io::duplex(8);
            let mut admission = Box::pin(super::accept_lwip(
                futures::stream::iter([stream]),
                Some(sem),
                &warned,
                "test",
            ));
            timeout(Duration::from_secs(1), async {
                tokio::select! {
                    _ = &mut admission => panic!("saturated admission completed"),
                    _ = &mut input => assert!(failed_input),
                    _ = &mut output => assert!(!failed_input),
                }
            })
            .await
            .unwrap();
            drop(admission);
            let mut byte = [0u8; 1];
            assert_eq!(
                tokio::time::timeout(std::time::Duration::from_secs(1), peer.read(&mut byte))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
            if failed_input {
                output.abort();
                let _ = output.await;
            } else {
                input.abort();
                let _ = input.await;
            }
        }
    }

    #[test]
    fn tcp_dns_hijack_precedes_subnet_loop_guard() {
        // On the top-level device the TCP :53 diversion must see a dial
        // at the TUN's own subnet address before the loop guard drops it;
        // a named device (tcp_dns off) drops it like any other port.
        let nets = super::udp::TunNets {
            v4: "172.19.0.1/30".parse().unwrap(),
            v6: Some("fd00::1/126".parse().unwrap()),
            nat: None,
        };
        for ip in ["172.19.0.1", "fd00::1"] {
            let dns = std::net::SocketAddr::new(ip.parse().unwrap(), 53);
            assert!(!super::tcp_loop_guard(dns, true, nets));
            assert!(super::tcp_loop_guard(dns, false, nets));
            assert!(super::tcp_loop_guard(
                std::net::SocketAddr::new(dns.ip(), 80),
                true,
                nets
            ));
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_never_invents_a_device_name() {
        // Regression: passing a non-`utun` name to tun-rs fails device
        // creation on macOS ("device name must start with utun"), so an
        // unset `tun.device` must stay unset — the platform picks `utunN`.
        for attempt in 0..5 {
            assert_eq!(device_name_for_attempt(None, attempt), None);
            assert_eq!(
                device_name_for_attempt(Some("utun7"), attempt),
                Some("utun7".to_string()),
                "configured name passes through without suffix rotation"
            );
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn default_name_rotates_suffix_on_retries() {
        assert_eq!(
            device_name_for_attempt(None, 0),
            Some("meow-tun".to_string())
        );
        assert_eq!(
            device_name_for_attempt(None, 2),
            Some("meow-tun-2".to_string())
        );
        assert_eq!(
            device_name_for_attempt(Some("mytun"), 1),
            Some("mytun".to_string()),
            "an explicit device is exact operator input and never rotates"
        );
    }

    #[test]
    fn ipv4_address_steps_to_the_next_subnet_from_the_third_attempt() {
        let ip = |s: &str| -> Ipv4Addr { s.parse().unwrap() };
        let base = ip("172.19.0.1");
        let gateway = Some(ip("198.18.0.1"));
        assert_eq!(rotate_v4(base, 0, gateway), base);
        assert_eq!(rotate_v4(base, 1, gateway), base);
        assert_eq!(rotate_v4(base, 2, gateway), ip("172.19.0.5"));
        assert_eq!(rotate_v4(base, 3, gateway), ip("172.19.0.9"));
        // Without a fake-IP pool even the gateway's address steps on.
        assert_eq!(rotate_v4(ip("198.18.0.1"), 2, None), ip("198.18.0.5"));
    }

    #[test]
    fn ipv4_address_stays_in_the_fake_ip_reserved_block() {
        let ip = |s: &str| -> Ipv4Addr { s.parse().unwrap() };
        let gateway = ip("198.18.0.1");
        let spare = ip("198.18.0.2");
        // 198.18.0.5 is a fake IP the pool hands out: the device on the
        // gateway (the default) moves to the block's other host instead.
        assert_eq!(rotate_v4(gateway, 1, Some(gateway)), gateway);
        for attempt in 2..5 {
            assert_eq!(rotate_v4(gateway, attempt, Some(gateway)), spare);
            assert_eq!(rotate_v4(spare, attempt, Some(gateway)), gateway);
        }
    }

    #[test]
    fn ipv6_address_rotates_inside_the_configured_subnet_from_the_third_attempt() {
        let net = |s: &str| -> Ipv6Net { s.parse().unwrap() };
        let base = net("fdfe:dcba:9876::1/126");
        // The first two attempts keep the configured address, like the
        // IPv4 rotation keeps the first two.
        assert_eq!(rotate_v6(base, 0), base);
        assert_eq!(rotate_v6(base, 1), base);
        // From the third attempt the host bits step by one, inside the
        // subnet.
        assert_eq!(rotate_v6(base, 2), net("fdfe:dcba:9876::2/126"));
        assert_eq!(rotate_v6(base, 3), net("fdfe:dcba:9876::3/126"));
        // A two-bit subnet wraps back; the all-zero interface
        // identifier is skipped (RFC 7136).
        assert_eq!(rotate_v6(base, 4), base);
        // A /64 has the same interface-identifier space to step in.
        let wide = net("fd00::1/64");
        assert_eq!(rotate_v6(wide, 2), net("fd00::2/64"));
        assert_eq!(rotate_v6(wide, 4), net("fd00::4/64"));
        // A single-address subnet cannot rotate.
        assert_eq!(rotate_v6(net("fd00::1/128"), 4), net("fd00::1/128"));
        // A /0 config makes the mask u128::MAX: even a base host at the
        // very top of the space must yield three distinct nonzero
        // addresses (the offset is added modulo the mask, not 2^128).
        for top in [
            "::1/0",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/0",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/0",
        ] {
            let base = net(top);
            let rotated: Vec<u128> = (2..5)
                .map(|attempt| u128::from(rotate_v6(base, attempt).addr()))
                .collect();
            for (i, host) in rotated.iter().enumerate() {
                assert_ne!(*host, 0, "{top} attempt {}", i + 2);
                assert!(
                    rotated[i + 1..].iter().all(|other| other != host),
                    "{top} attempt {} repeats {host:#x}",
                    i + 2
                );
            }
        }
    }

    #[test]
    fn global_routes_cover_ipv6_only_for_a_dual_stack_device() {
        let nets = |ipv6| -> Vec<String> {
            global_route_nets_for(ipv6, false)
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        // The platform's own set is one of the two shapes.
        assert_eq!(
            global_route_nets(true),
            global_route_nets_for(true, cfg!(target_os = "macos"))
        );
        assert_eq!(nets(false), ["0.0.0.0/1", "128.0.0.0/1"]);
        assert_eq!(nets(true), ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"]);
        // Each family's pair covers the whole space without being a default.
        for family in [&nets(true)[..2], &nets(true)[2..]] {
            let pair: Vec<ipnet::IpNet> = family.iter().map(|n| n.parse().unwrap()).collect();
            assert!(pair.iter().all(|n| n.prefix_len() == 1));
            assert_ne!(pair[0].network(), pair[1].network());
        }
    }

    /// macOS (#375): a route keyed on the all-zero address shadows the
    /// physical default in the scoped lookup an `IP_BOUND_IF` socket gets,
    /// so the set must cover everything from the second `/8` up without
    /// ever using that key.
    #[test]
    fn macos_global_routes_never_use_the_all_zero_destination() {
        let nets = global_route_nets_for(true, true);
        assert!(nets.iter().all(|n| !n.network().is_unspecified()));
        assert_eq!(nets.iter().filter(|n| n.addr().is_ipv4()).count(), 8);
        assert_eq!(nets.iter().filter(|n| n.addr().is_ipv6()).count(), 8);
        assert_eq!(global_route_nets_for(false, true).len(), 8);

        let covering = |ip: &str| {
            let ip: std::net::IpAddr = ip.parse().unwrap();
            nets.iter().filter(|n| n.contains(&ip)).count()
        };
        // Exactly one route per address: contiguous, no overlap.
        for ip in [
            "1.0.0.0",
            "1.1.1.1",
            "8.8.8.8",
            "100.64.0.1",
            "127.255.255.255",
            "128.0.0.0",
            "198.18.0.1",
            "255.255.255.254",
            "100::1",
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
            "7fff::1",
            "8000::",
            "fd00::1",
        ] {
            assert_eq!(covering(ip), 1, "{ip}");
        }
        // Only the first /8 of each family is left out.
        for ip in ["0.0.0.0", "0.255.255.255", "::", "::1", "64:ff9b::101:101"] {
            assert_eq!(covering(ip), 0, "{ip}");
        }
    }

    #[test]
    fn sniff_window_is_short_enough_for_server_first_banners() {
        // #695: a server-first client (SMTP/IMAP/FTP/MySQL/SSH) waits this
        // long for its banner on every connect. Keep it on mihomo's
        // pre-dial peek (200 ms), never back up toward the 15 s handshake
        // timeout that used to drop these flows.
        assert_eq!(TUN_SNIFF_WINDOW, Duration::from_millis(200));
        assert!(TUN_SNIFF_WINDOW < crate::DEFAULT_HANDSHAKE_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn sniff_returns_client_first_payload_inside_window() {
        let (mut client, mut server) = tokio::io::duplex(64);
        tokio::spawn(async move {
            // Late but inside the production window.
            tokio::time::sleep(TUN_SNIFF_WINDOW - Duration::from_millis(50)).await;
            server.write_all(b"GET /").await.unwrap();
            // Keep the peer open so the read sees data, not EOF.
            std::future::pending::<()>().await;
        });
        let got = sniff_first_payload(&mut client).await.expect("payload");
        assert_eq!(got, b"GET /");
    }

    #[tokio::test(start_paused = true)]
    async fn sniff_window_expiry_dials_with_empty_prefix() {
        // Server-first flow (#695): the client stays silent until it sees
        // a banner. Window expiry must proceed (empty prefix), not drop.
        let (mut client, mut server) = tokio::io::duplex(64);
        let start = tokio::time::Instant::now();
        let got = sniff_first_payload(&mut client)
            .await
            .expect("silence past the window proceeds instead of dropping");
        assert!(got.is_empty(), "no prefix for a silent flow");
        assert_eq!(got.capacity(), 0, "the scratch buffer is not kept");
        // Proceeds right at the window (paused clock; the timer wheel may
        // round the deadline up by a tick).
        let waited = start.elapsed();
        assert!(
            waited >= TUN_SNIFF_WINDOW && waited < TUN_SNIFF_WINDOW + Duration::from_millis(5),
            "waited {waited:?}"
        );

        // The abandoned read lost nothing: the client's reply to the
        // banner arrives after the window and the relay side reads it
        // through the (prefix-less) TunTcpConn.
        let mut conn = TunTcpConn {
            prefix: got,
            pos: 0,
            inner: std::sync::Mutex::new(client),
        };
        server.write_all(b"EHLO meow\r\n").await.unwrap();
        let mut buf = [0u8; 32];
        let n = conn.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"EHLO meow\r\n");
    }

    #[tokio::test]
    async fn sniff_eof_before_payload_drops_the_flow() {
        let (mut client, server) = tokio::io::duplex(64);
        drop(server);
        let err = sniff_first_payload_within(&mut client, Duration::from_secs(5))
            .await
            .expect_err("eof");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn sniff_reset_before_payload_drops_the_flow() {
        // lwIP surfaces an RST (tcp_err_cb) as a read error.
        struct Reset;
        impl AsyncRead for Reset {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            }
        }
        let err = sniff_first_payload_within(&mut Reset, Duration::from_secs(5))
            .await
            .expect_err("reset");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test(start_paused = true)]
    async fn empty_prefix_waits_for_inner_instead_of_reporting_eof() {
        // An empty prefix must not surface as a zero-length read — the
        // relay would take that as client EOF and half-close upstream
        // before the server's banner arrives.
        let (client, _server) = tokio::io::duplex(64);
        let mut conn = TunTcpConn {
            prefix: Vec::new(),
            pos: 0,
            inner: std::sync::Mutex::new(client),
        };
        let mut buf = [0u8; 8];
        let pending = tokio::time::timeout(Duration::from_secs(30), conn.read(&mut buf)).await;
        assert!(pending.is_err(), "read must pend, got {pending:?}");
    }

    #[tokio::test]
    async fn prefix_is_replayed_then_inner_bytes() {
        let (client, mut server) = tokio::io::duplex(64);
        server.write_all(b"world").await.unwrap();
        let mut conn = TunTcpConn {
            prefix: b"hello".to_vec(),
            pos: 0,
            inner: std::sync::Mutex::new(client),
        };
        let mut buf = vec![0u8; 16];
        let n = conn.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello");
        let n = conn.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"world");
    }

    #[tokio::test]
    async fn prefix_read_can_be_split_across_calls() {
        let (client, _server) = tokio::io::duplex(64);
        let mut conn = TunTcpConn {
            prefix: b"abcdef".to_vec(),
            pos: 0,
            inner: std::sync::Mutex::new(client),
        };
        let mut buf = [0u8; 2];
        assert_eq!(conn.read(&mut buf).await.unwrap(), 2);
        assert_eq!(&buf, b"ab");
        assert_eq!(conn.read(&mut buf).await.unwrap(), 2);
        assert_eq!(&buf, b"cd");
        assert_eq!(conn.read(&mut buf).await.unwrap(), 2);
        assert_eq!(&buf, b"ef");
    }

    /// r32 P0 regression: the startup permit is won in the async listener
    /// before the uncancellable install worker exists. A startup cancelled
    /// while queued drops that wait and never runs an install, and its
    /// cancellation must not poison the queue for the next generation.
    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn cancelled_queued_startup_never_installs() {
        use std::sync::atomic::Ordering;
        // Generation A holds the startup permit through its install.
        let permit_a = super::dns_guard_startup_semaphore()
            .acquire()
            .await
            .unwrap();
        // Generation B replicates the production startup shape: wait for
        // the permit in the async listener, then carry it into the
        // uncancellable blocking install worker.
        let waiting = Arc::new(AtomicBool::new(false));
        let installed = Arc::new(AtomicBool::new(false));
        let (b_waiting, b_installed) = (Arc::clone(&waiting), Arc::clone(&installed));
        let b = tokio::spawn(async move {
            b_waiting.store(true, Ordering::SeqCst);
            let permit = super::dns_guard_startup_semaphore()
                .acquire()
                .await
                .unwrap();
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                b_installed.store(true, Ordering::SeqCst);
            })
            .await
        });
        // There is no await point between the store and the acquire, so
        // once the flag lands B is either queued in the permit wait or
        // not yet polled — both cancel cleanly.
        timeout(Duration::from_secs(5), async {
            while !waiting.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("B must reach the permit wait");
        // The startup timeout fires: B's outer listener task is cancelled
        // before its install worker exists.
        b.abort();
        let _ = b.await;
        // Generation A finishes its install and releases the permit.
        drop(permit_a);
        // Generation C must still win the permit — B's cancelled wait
        // consumed nothing — while B's install never runs.
        let permit_c = timeout(
            Duration::from_secs(5),
            super::dns_guard_startup_semaphore().acquire(),
        )
        .await
        .expect("cancelled queue waiters must not consume the permit")
        .unwrap();
        drop(permit_c);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !installed.load(Ordering::SeqCst),
            "a cancelled queued startup must never run its install"
        );
    }
}
