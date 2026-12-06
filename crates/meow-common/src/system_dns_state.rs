//! Shared process state the `system` DNS upstream uses to avoid resolving
//! through meow itself.
//!
//! The values are deliberately centralized here: DNS resolver construction,
//! TUN setup, DNS-server binding and the DNS override guard live in separate
//! crates, while the system upstream must evaluate their union at discovery
//! time. Every registration is owned by the object that created it and is
//! removed when that object is dropped.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};

use ipnet::IpNet;
use parking_lot::{Mutex, MutexGuard, RwLock};

/// One bound meow DNS endpoint. `wildcard_dual_stack` records whether a
/// `[::]` UDP socket also accepts IPv4 packets; it is meaningless for
/// non-wildcard endpoints but is kept with the socket so conflict decisions
/// do not depend on platform defaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SystemDnsListener {
    pub addr: SocketAddr,
    pub wildcard_dual_stack: bool,
}

impl SystemDnsListener {
    pub fn new(addr: SocketAddr, wildcard_dual_stack: bool) -> Self {
        Self {
            addr,
            wildcard_dual_stack,
        }
    }

    /// Conservative registration for an endpoint whose socket options are
    /// unavailable: treat an IPv6 wildcard as dual-stack rather than risking
    /// IPv4 recursion into meow.
    pub fn conservative(addr: SocketAddr) -> Self {
        Self::new(addr, addr.ip().is_ipv6() && addr.ip().is_unspecified())
    }
}

#[derive(Debug, Default)]
struct State {
    version: u64,
    next_id: u64,
    entries: BTreeMap<u64, Entry>,
}

#[derive(Debug, Default)]
struct Entry {
    fake_ip_nets: Vec<IpNet>,
    excluded_ips: BTreeSet<IpAddr>,
    listeners: Vec<SystemDnsListener>,
    guard: Option<GuardEntry>,
    /// Addresses retained only because a resolver-file rollback failed,
    /// keyed by the canonical resolver-file target they belong to. They
    /// have no RAII owner: their lifetime ends when the guard of that same
    /// target proves the file is no longer meow's override — either by
    /// restoring the baseline or by observing that an external owner took
    /// over. Keying by target is what keeps one platform file's residuals
    /// from being batch-deleted by another file's restore, and what lets an
    /// external takeover release them instead of filtering a legitimate
    /// reinstalled resolver forever.
    residual_guard_target: Option<std::path::PathBuf>,
}

#[derive(Debug, Default)]
struct GuardEntry {
    reserved_ips: BTreeSet<IpAddr>,
    injected_ips: BTreeSet<IpAddr>,
    backups: BTreeMap<Option<String>, Vec<IpAddr>>,
    /// True only while the guard owns the resolver-file rewrite window.
    /// Residual injected/reserved exclusions must not make an unmanaged,
    /// independently owned loopback stub disappear after control is lost.
    rewriting: bool,
    /// Services actually carrying this guard's injected address, keyed by
    /// stable service ID where known and otherwise by unique display name.
    covered_services: BTreeSet<String>,
}

/// Point-in-time exclusion and DNS-override state used by system-resolver
/// discovery. `version` changes on every mutation, including removal.
#[derive(Clone, Debug, Default)]
pub struct SystemDnsStateSnapshot {
    pub version: u64,
    pub fake_ip_nets: Vec<IpNet>,
    pub excluded_ips: BTreeSet<IpAddr>,
    pub listeners: Vec<SystemDnsListener>,
    pub guard_reserved_ips: BTreeSet<IpAddr>,
    pub guard_injected_ips: BTreeSet<IpAddr>,
    /// Manual DNS backups captured before an override, keyed by network
    /// service where the platform has one (`None` is the host-wide backup).
    pub guard_backups: BTreeMap<Option<String>, Vec<IpAddr>>,
    pub guard_covered_services: BTreeSet<String>,
    /// Rollback-failure residuals keyed by their canonical resolver-file
    /// target. Unlike ordinary exclusions these are conditional: platform
    /// discovery applies them only while that file still carries meow's
    /// override, so a later external configuration may legitimately reuse
    /// the same address.
    pub residual_guard_ips: BTreeMap<std::path::PathBuf, BTreeSet<IpAddr>>,
    pub guard_active: bool,
    pub guard_rewriting: bool,
}

static STATE: OnceLock<RwLock<State>> = OnceLock::new();
static PUBLICATION: OnceLock<Mutex<()>> = OnceLock::new();

fn state() -> &'static RwLock<State> {
    STATE.get_or_init(|| RwLock::new(State::default()))
}

/// Serialization point shared by the two sides of the internal-listener
/// publication handshake.
///
/// A system-upstream UDP datagram validates its endpoint snapshot and
/// performs the actual send syscall while holding this mutex. Internal DNS
/// listeners bind and register themselves under the same mutex. The two
/// orderings are therefore exhaustive:
///
/// - listener first: registration is already visible at validation time and
///   the snapshot is rejected as stale;
/// - sender first: the datagram is emitted before the socket is even bound,
///   so no pre-registration queue can form.
///
/// The guard is synchronous by contract: it may cover socket construction and
/// registration, never `.await` or a server accept loop.
pub fn lock_system_dns_publication() -> MutexGuard<'static, ()> {
    PUBLICATION.get_or_init(|| Mutex::new(())).lock()
}

/// Non-blocking variant used by synchronization-boundary tests. Production
/// callers should use [`lock_system_dns_publication`]; probing with this
/// function does not establish ordering.
pub fn try_lock_system_dns_publication() -> Option<MutexGuard<'static, ()>> {
    PUBLICATION.get_or_init(|| Mutex::new(())).try_lock()
}

fn snapshot_from(state: &State) -> SystemDnsStateSnapshot {
    let mut fake_ip_nets = Vec::new();
    let mut excluded_ips = BTreeSet::new();
    let mut listeners = Vec::new();
    let mut guard_reserved_ips = BTreeSet::new();
    let mut guard_injected_ips = BTreeSet::new();
    let mut guard_backups: BTreeMap<Option<String>, Vec<IpAddr>> = BTreeMap::new();
    let mut guard_covered_services = BTreeSet::new();
    let mut residual_guard_ips: BTreeMap<std::path::PathBuf, BTreeSet<IpAddr>> = BTreeMap::new();
    let mut guard_rewriting = false;
    for entry in state.entries.values() {
        fake_ip_nets.extend(entry.fake_ip_nets.iter().copied());
        if let Some(target) = &entry.residual_guard_target {
            residual_guard_ips
                .entry(target.clone())
                .or_default()
                .extend(entry.excluded_ips.iter().copied());
        } else {
            excluded_ips.extend(entry.excluded_ips.iter().copied());
        }
        listeners.extend(entry.listeners.iter().copied());
        if let Some(guard) = &entry.guard {
            guard_reserved_ips.extend(guard.reserved_ips.iter().copied());
            guard_injected_ips.extend(guard.injected_ips.iter().copied());
            guard_covered_services.extend(guard.covered_services.iter().cloned());
            guard_rewriting |= guard.rewriting;
            for (service, servers) in &guard.backups {
                guard_backups
                    .entry(service.clone())
                    .or_default()
                    .extend(servers.iter().copied());
            }
        }
    }
    for servers in guard_backups.values_mut() {
        servers.sort_unstable();
        servers.dedup();
    }
    listeners.sort_unstable();
    listeners.dedup();
    SystemDnsStateSnapshot {
        version: state.version,
        fake_ip_nets,
        excluded_ips,
        listeners,
        guard_reserved_ips,
        guard_injected_ips,
        guard_backups,
        guard_covered_services,
        residual_guard_ips,
        guard_active: state.entries.values().any(|entry| entry.guard.is_some()),
        guard_rewriting,
    }
}

pub fn system_dns_state_snapshot() -> SystemDnsStateSnapshot {
    snapshot_from(&state().read())
}

pub fn system_dns_state_version() -> u64 {
    state().read().version
}

/// RAII ownership of one registration. Dropping it mutates the shared state
/// and therefore invalidates every previously discovered system-DNS snapshot.
#[derive(Debug)]
pub struct SystemDnsRegistration {
    id: u64,
}

impl Drop for SystemDnsRegistration {
    fn drop(&mut self) {
        let mut state = state().write();
        if state.entries.remove(&self.id).is_some() {
            state.version = state.version.wrapping_add(1);
        }
    }
}

fn insert_entry(entry: Entry) -> SystemDnsRegistration {
    let mut state = state().write();
    let id = state.next_id;
    state.next_id = state.next_id.wrapping_add(1);
    state.entries.insert(id, entry);
    state.version = state.version.wrapping_add(1);
    SystemDnsRegistration { id }
}

/// Register fake-IP ranges, exact self-owned addresses and/or DNS listen
/// endpoints. All inputs belong to the returned registration's owner.
pub fn register_system_dns_exclusions(
    fake_ip_nets: Vec<IpNet>,
    excluded_ips: BTreeSet<IpAddr>,
    listeners: Vec<SystemDnsListener>,
) -> SystemDnsRegistration {
    insert_entry(Entry {
        fake_ip_nets,
        excluded_ips,
        listeners,
        guard: None,
        residual_guard_target: None,
    })
}

/// Shared-owner handle for one active DNS-override guard. Linux restore can
/// hand a clone to its bounded retry thread: the registry entry then retires
/// only when every recovery owner has finished, rather than being forgotten
/// merely because the synchronous drop path timed out.
#[derive(Clone)]
pub struct SystemDnsGuardRegistration {
    registration: Arc<SystemDnsRegistration>,
}

impl SystemDnsGuardRegistration {
    /// Save the manual DNS backup for one service (`Some(service)`) or the
    /// host-wide resolver (`None`). Re-reading the platform state replaces
    /// the old value for that key.
    pub fn set_backup(&self, service: Option<String>, servers: Vec<IpAddr>) {
        self.mutate_guard(|guard| {
            guard.backups.insert(service, servers);
        });
    }

    pub fn clear_backup(&self, service: Option<&str>) {
        let service = service.map(str::to_string);
        self.mutate_guard(|guard| {
            guard.backups.remove(&service);
        });
    }

    pub fn set_covered_service(&self, service: String, covered: bool) {
        self.mutate_guard(|guard| {
            if covered {
                guard.covered_services.insert(service);
            } else {
                guard.covered_services.remove(&service);
            }
        });
    }

    pub fn set_injected(&self, injected_ips: BTreeSet<IpAddr>) {
        self.mutate_guard(|guard| guard.injected_ips = injected_ips);
    }

    /// Mark whether this guard currently owns the resolver-file rewrite
    /// window. Linux discovery uses this narrow state to suppress loopback
    /// stubs only while an install can still leave a cached snapshot pointed
    /// at the soon-to-be-overridden system view.
    pub fn set_rewriting(&self, rewriting: bool) {
        self.mutate_guard(|guard| guard.rewriting = rewriting);
    }

    /// Invalidate discovery snapshots without changing the published values.
    /// Platform guard backends use this after an externally visible resolver
    /// file write: the write itself cannot participate in this registry's
    /// versioning, so completion must still invalidate a sample taken while
    /// the write was in progress.
    pub fn invalidate(&self) {
        self.mutate_guard(|_| {});
    }

    fn mutate_guard(&self, f: impl FnOnce(&mut GuardEntry)) {
        let mut state = state().write();
        if let Some(entry) = state.entries.get_mut(&self.registration.id) {
            if let Some(guard) = entry.guard.as_mut() {
                f(guard);
                state.version = state.version.wrapping_add(1);
            }
        }
    }
}

/// One in-progress guard installation. Construction performs the short
/// externally visible pre-registration under the System publication mutex.
/// The platform override write itself is intentionally outside that mutex:
/// it may perform unbounded file or framework I/O and must not block System
/// first-packet validation. `rewriting` covers the intervening discovery
/// window, and [`SystemDnsGuardInstall::complete`] performs the completion
/// state transition under the same publication boundary.
pub struct SystemDnsGuardInstall {
    registration: SystemDnsGuardRegistration,
}

impl SystemDnsGuardInstall {
    pub fn registration(&self) -> &SystemDnsGuardRegistration {
        &self.registration
    }

    /// Mark the install complete and hand the long-lived registration to the
    /// platform guard. Clearing `rewriting` and invalidating snapshots are a
    /// single publication-side state transition; no I/O is performed here.
    pub fn complete(self) -> SystemDnsGuardRegistration {
        let _publication = lock_system_dns_publication();
        self.registration.set_rewriting(false);
        self.registration.invalidate();
        self.registration
    }

    /// Preserve only the address exclusions after an install that wrote the
    /// override but could not roll it back. The replacement registration is
    /// published before the in-progress guard is dropped, and it carries no
    /// `rewriting` bit: a finished rollback failure must not make every later
    /// loopback-stub sample look like an active rewrite.
    pub fn preserve_residual_exclusions(self, target: std::path::PathBuf) {
        let _publication = lock_system_dns_publication();
        let residual_ips = {
            let state = state().read();
            state
                .entries
                .get(&self.registration.registration.id)
                .and_then(|entry| entry.guard.as_ref())
                .map(|guard| {
                    guard
                        .reserved_ips
                        .union(&guard.injected_ips)
                        .copied()
                        .collect::<BTreeSet<_>>()
                })
                .unwrap_or_default()
        };
        if residual_ips.is_empty() {
            return;
        }
        let residual = insert_entry(Entry {
            excluded_ips: residual_ips,
            residual_guard_target: Some(target),
            ..Entry::default()
        });
        std::mem::forget(residual);
    }
}

/// Retire rollback-failure residuals belonging to one canonical resolver
/// target after that file verifiably left meow ownership — restored to its
/// unmarked baseline or observably taken over by an external writer. The
/// exclusion addresses are dangerous only while meow's injected file may
/// still be visible; once it is gone they must not keep filtering a
/// legitimate system resolver that later reuses the same address. Residuals
/// keyed to a different canonical target are untouched.
pub fn retire_residual_system_dns_guard_exclusions_for_target(target: &std::path::Path) {
    // The file decision has already happened under the platform guard's file
    // lock; this is only a registry mutation, so it must not lengthen the
    // synchronous first-packet publication critical section.
    let mut state = state().write();
    let before = state.entries.len();
    state
        .entries
        .retain(|_, entry| entry.residual_guard_target.as_deref() != Some(target));
    if state.entries.len() != before {
        state.version = state.version.wrapping_add(1);
    }
}

/// Pre-register a guard installation under the System publication mutex.
/// Either a System UDP first send completes before this registration begins,
/// or its endpoint exclusion sees `rewriting=true`/reserved addresses and a
/// later completion invalidation forces a fresh sample.
pub fn begin_system_dns_guard_install(reserved_ips: BTreeSet<IpAddr>) -> SystemDnsGuardInstall {
    let _publication = lock_system_dns_publication();
    SystemDnsGuardInstall {
        registration: register_system_dns_guard(reserved_ips),
    }
}

pub fn register_system_dns_guard(reserved_ips: BTreeSet<IpAddr>) -> SystemDnsGuardRegistration {
    let registration = insert_entry(Entry {
        guard: Some(GuardEntry {
            reserved_ips,
            // Guards are registered immediately before their platform override
            // is installed. Until the backend reports completion the rewrite
            // window is the conservative default; non-file platforms simply do
            // not consume this bit.
            rewriting: true,
            ..GuardEntry::default()
        }),
        ..Entry::default()
    });
    SystemDnsGuardRegistration {
        registration: Arc::new(registration),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    static TEST_SERIAL: Mutex<()> = Mutex::new(());

    #[test]
    fn registrations_are_owner_scoped_and_versioned() {
        let _serial = TEST_SERIAL.lock();
        let before = system_dns_state_version();
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 44));
        let reg = register_system_dns_exclusions(Vec::new(), BTreeSet::from([ip]), Vec::new());
        let with = system_dns_state_snapshot();
        assert!(with.excluded_ips.contains(&ip));
        assert_ne!(with.version, before);
        drop(reg);
        let without = system_dns_state_snapshot();
        assert!(!without.excluded_ips.contains(&ip));
        assert_ne!(without.version, with.version);
    }

    #[test]
    fn guard_backup_updates_invalidate_the_version() {
        let _serial = TEST_SERIAL.lock();
        let guard = register_system_dns_guard(BTreeSet::new());
        let before = system_dns_state_version();
        guard.set_backup(
            Some("Wi-Fi".into()),
            vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))],
        );
        let snap = system_dns_state_snapshot();
        assert_ne!(snap.version, before);
        assert_eq!(
            snap.guard_backups.get(&Some("Wi-Fi".to_string())),
            Some(&vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))])
        );
    }

    #[test]
    fn guard_platform_write_is_outside_the_publication_mutex() {
        let _serial = TEST_SERIAL.lock();
        let install = begin_system_dns_guard_install(BTreeSet::new());
        let id = install.registration.registration.id;
        let rewriting = || {
            state()
                .read()
                .entries
                .get(&id)
                .and_then(|entry| entry.guard.as_ref())
                .map(|guard| guard.rewriting)
        };
        assert_eq!(
            rewriting(),
            Some(true),
            "pre-registration must cover the platform write window"
        );
        assert!(
            try_lock_system_dns_publication().is_some(),
            "unbounded platform I/O happens after begin returns and must not occupy the System first-packet publication mutex"
        );
        let before = system_dns_state_version();
        let registration = install.complete();
        assert_eq!(rewriting(), Some(false));
        assert_ne!(system_dns_state_version(), before);
        drop(registration);
    }

    #[test]
    fn guard_completion_invalidation_bumps_the_version() {
        let _serial = TEST_SERIAL.lock();
        let guard = register_system_dns_guard(BTreeSet::new());
        let before = system_dns_state_version();
        guard.invalidate();
        assert_ne!(system_dns_state_version(), before);
    }

    #[test]
    fn successful_restore_retires_residual_guard_exclusions() {
        let _serial = TEST_SERIAL.lock();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2));
        let install = begin_system_dns_guard_install(BTreeSet::from([ip]));
        install.registration().set_injected(BTreeSet::from([ip]));
        let target = std::path::PathBuf::from("/etc/resolv.conf");
        install.preserve_residual_exclusions(target.clone());
        let residual_ips = |snapshot: &SystemDnsStateSnapshot| {
            snapshot
                .residual_guard_ips
                .get(&target)
                .is_some_and(|ips| ips.contains(&ip))
        };
        let snapshot = system_dns_state_snapshot();
        assert!(residual_ips(&snapshot));
        assert!(
            !snapshot.excluded_ips.contains(&ip),
            "conditional residuals must not become permanent ordinary exclusions"
        );
        // A different canonical target must not release this file's residuals.
        retire_residual_system_dns_guard_exclusions_for_target(std::path::Path::new(
            "/run/systemd/resolve/stub-resolv.conf",
        ));
        assert!(residual_ips(&system_dns_state_snapshot()));
        retire_residual_system_dns_guard_exclusions_for_target(&target);
        assert!(!residual_ips(&system_dns_state_snapshot()));
    }
}
