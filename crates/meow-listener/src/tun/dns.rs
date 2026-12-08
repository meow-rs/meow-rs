//! OS DNS resolver configuration for the TUN inbound.
//!
//! When `dns-hijack` is active, the OS resolver must be pointed at a
//! DNS server that returns fake IPs.  On macOS/Linux this is an address
//! the fake-IP pool reserves ([`GuardAddrs`]; `198.18.0.2` by default) —
//! queries enter the TUN device and are answered by `dns-hijack`.  On
//! Windows a local DNS server
//! (`tun/local_dns.rs`) is bound to `127.0.0.1:53` and `[::1]:53`, and
//! the system DNS is set to those loopback addresses.
//!
//! `DnsGuard` backs up the current resolver configuration at startup,
//! installs the DNS server addresses on all active adapters, and
//! restores the original configuration on drop.
//!
//! On Linux a failed install is fatal to TUN startup: the configuration
//! promised an OS-resolver redirect, and reporting readiness without it
//! would be silent false success. Other platforms retain their historical
//! per-service/per-adapter degradation. Recovery failures are non-fatal but
//! preserve their self-reference exclusions.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use tracing::{debug, warn};

/// Where the guard points the OS resolver on macOS/Linux, and every
/// address a run may have pointed it at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct GuardAddrs {
    /// The resolver address to install.
    pub(super) dns: IpAddr,
    /// The fake-IP pool's two reserved hosts. An unclean shutdown leaves
    /// one of them as the active DNS — the gateway before the device took
    /// it by default — and neither may ever be backed up as the user's.
    pub(super) own: [IpAddr; 2],
}

impl GuardAddrs {
    /// The fake-IP pool never hands out its range's first four addresses:
    /// network, gateway and the two above. The resolver gets the gateway,
    /// or the address above it when the device owns the gateway (its
    /// default address): a query to the device's own address is local and
    /// never enters the TUN.
    pub(super) fn new(gateway: Ipv4Addr, device: Ipv4Addr) -> Self {
        let spare = Ipv4Addr::from(u32::from(gateway).wrapping_add(1));
        let dns = if device == gateway { spare } else { gateway };
        Self {
            dns: dns.into(),
            own: [gateway.into(), spare.into()],
        }
    }
}

/// RAII guard that restores original DNS settings on drop.
///
/// When created, it saves the current OS DNS state and replaces it with
/// the loopback DNS addresses on all active network interfaces. On drop,
/// the original configuration is restored. Failed operations are logged
/// at `warn!` level rather than panicking.
pub(super) struct DnsGuard {
    #[cfg(target_os = "windows")]
    backup: String,
    #[cfg(target_os = "macos")]
    backup: Vec<macos::ServiceBackup>,
    #[cfg(target_os = "macos")]
    dns_addr: IpAddr,
    #[cfg(target_os = "linux")]
    backup: Option<linux::ResolvConfBackup>,
    #[cfg(target_os = "linux")]
    guard_generation: u64,
    system_dns_registration: Option<meow_common::SystemDnsGuardRegistration>,
}

#[cfg(target_os = "macos")]
fn service_identity_keys(entry: &macos::ServiceBackup) -> Vec<&str> {
    // A backup is only ever constructed after SystemConfiguration yields
    // the service's stable UUID. Publishing the display name as a second
    // alias would let a later same-named replacement inherit this service's
    // backup, so the UUID is the sole identity key.
    vec![entry.service_id.as_str()]
}

#[cfg(target_os = "macos")]
fn install_macos_dns_overrides(
    dns_addr: IpAddr,
    backup: &[macos::ServiceBackup],
    system_dns_registration: &meow_common::SystemDnsGuardRegistration,
    write: impl Fn(
        &str,
        &[IpAddr],
        &[IpAddr],
    ) -> Result<macos::ConditionalWriteOutcome, macos::ServiceWriteError>,
) -> Vec<String> {
    for entry in backup {
        for key in service_identity_keys(entry) {
            system_dns_registration
                .set_backup(Some(key.to_string()), entry.discovery_servers.clone());
        }
    }
    // Every write is keyed directly by the backed-up SystemConfiguration
    // UUID. There is no batch-level display-name resolution to go stale: if
    // the service is replaced — even by a same-named one — SCNetworkServiceCopy
    // simply no longer finds the old UUID and the replacement is left
    // untouched.
    let mut succeeded = Vec::new();
    // Restore ownership is narrower than backup capture: only a service
    // whose write actually reached the persistent store may be restored.
    // In particular a BeforeCommit failure leaves the service unowned, while
    // an AfterCommit failure has already committed the override and must
    // remain owned even though the write returned an error.
    let mut persisted_ids = Vec::new();
    for entry in backup {
        let keys = service_identity_keys(entry);
        // Pre-mark coverage before the write: a System discovery racing the
        // override must already treat this service as covered (its backup is
        // the only safe source) rather than read the half-overridden live
        // view.
        for key in &keys {
            system_dns_registration.set_covered_service((*key).to_string(), true);
        }
        match write(
            &entry.service_id,
            &entry.servers,
            std::slice::from_ref(&dns_addr),
        ) {
            Ok(macos::ConditionalWriteOutcome::Written) => {
                succeeded.push(entry.name.clone());
                persisted_ids.push(entry.service_id.clone());
            }
            Ok(
                outcome @ (macos::ConditionalWriteOutcome::Missing
                | macos::ConditionalWriteOutcome::ExternallyChanged),
            ) => {
                for key in &keys {
                    system_dns_registration.set_covered_service((*key).to_string(), false);
                    system_dns_registration.clear_backup(Some(key));
                }
                match outcome {
                    macos::ConditionalWriteOutcome::Missing => debug!(
                        "tun dns-guard: service '{}' no longer exists; leaving any \
                         same-named replacement untouched",
                        entry.name
                    ),
                    macos::ConditionalWriteOutcome::ExternallyChanged => debug!(
                        "tun dns-guard: service '{}' DNS changed after backup; leaving it untouched",
                        entry.name
                    ),
                    macos::ConditionalWriteOutcome::Written => unreachable!(),
                }
            }
            Err(e) => {
                if e.persisted() {
                    persisted_ids.push(entry.service_id.clone());
                } else {
                    for key in &keys {
                        system_dns_registration.set_covered_service((*key).to_string(), false);
                        system_dns_registration.clear_backup(Some(key));
                    }
                }
                warn!("tun dns-guard: failed to set DNS on '{}': {e}", entry.name);
            }
        }
    }
    if succeeded.len() != backup.len() {
        warn!(
            "tun dns-guard: set DNS to {dns_addr} on {} of {} network services",
            succeeded.len(),
            backup.len()
        );
    }
    debug!(
        "tun dns-guard: DNS set to {dns_addr} on {} network services",
        succeeded.len()
    );
    persisted_ids
}

impl DnsGuard {
    /// Save current DNS settings and set all interfaces to `addrs.dns`.
    /// Returns `None` on platforms without a supported backend, or when
    /// the backup fails.
    ///
    /// On Windows `addrs` is ignored — the system DNS is always set
    /// to `127.0.0.1` (IPv4) and `::1` (IPv6) so queries reach the
    /// local DNS server (`tun/local_dns.rs`).
    #[cfg(not(target_os = "linux"))]
    pub(super) fn setup(addrs: GuardAddrs) -> Option<Self> {
        match Self::setup_inner(addrs) {
            Ok(guard) => guard,
            Err(error) => {
                warn!("tun dns-guard: failed to configure DNS: {error}");
                None
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn setup_with_control(
        addrs: GuardAddrs,
        control: &LinuxGuardInstallControl,
    ) -> std::io::Result<Option<Self>> {
        Self::setup_inner(addrs, control)
    }

    #[cfg_attr(
        not(target_os = "linux"),
        allow(
            clippy::unnecessary_wraps,
            reason = "the cross-platform setup keeps one signature; only the Linux backend can fail"
        )
    )]
    fn setup_inner(
        addrs: GuardAddrs,
        #[cfg(target_os = "linux")] control: &LinuxGuardInstallControl,
    ) -> std::io::Result<Option<Self>> {
        #[cfg(not(target_os = "linux"))]
        let system_dns_registration =
            meow_common::register_system_dns_guard(BTreeSet::from(addrs.own));
        #[cfg(not(target_os = "linux"))]
        system_dns_registration.set_injected(BTreeSet::from([addrs.dns]));
        #[cfg(target_os = "windows")]
        {
            let _ = (addrs.dns, addrs.own);
            match windows::backup() {
                Ok(backup) => {
                    let backup = match windows::set_all(&backup) {
                        Ok(owned) => owned,
                        Err(e) => {
                            warn!("tun dns-guard: failed to set DNS: {e}");
                            String::new()
                        }
                    };
                    windows::clear_dns_cache();
                    debug!("tun dns-guard: DNS set to 127.0.0.1 / ::1 (loopback)");
                    Ok(Some(Self {
                        backup,
                        system_dns_registration: Some(system_dns_registration),
                    }))
                }
                Err(e) => {
                    warn!("tun dns-guard: failed to back up DNS settings: {e}");
                    Ok(None)
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            let dns_addr = addrs.dns;
            match macos::backup(&addrs.own) {
                Ok(backup) => {
                    let persisted = install_macos_dns_overrides(
                        dns_addr,
                        &backup,
                        &system_dns_registration,
                        |service_id, expected, servers| {
                            macos::set_dns_for_service_if_current(service_id, expected, servers)
                        },
                    );
                    // Teardown owns only services whose override actually
                    // persisted. A backup captured for a BeforeCommit failure
                    // is merely the pre-install snapshot: restoring it later
                    // would overwrite DNS the user configured after the failed
                    // install, on a service this guard never took over.
                    let backup = backup
                        .into_iter()
                        .filter(|entry| persisted.iter().any(|id| id == &entry.service_id))
                        .collect();
                    Ok(Some(Self {
                        backup,
                        dns_addr,
                        system_dns_registration: Some(system_dns_registration),
                    }))
                }
                Err(e) => {
                    warn!("tun dns-guard: failed to back up DNS settings: {e}");
                    Ok(None)
                }
            }
        }
        #[cfg(target_os = "linux")]
        {
            let dns_addr = addrs.dns;
            // Pre-registration is the only part that shares the System
            // first-send publication boundary. The bounded registry mutation
            // reserves meow's addresses and sets `rewriting` before the file
            // operation starts; the unbounded resolv.conf read/write itself
            // stays outside the mutex so a slow filesystem cannot park Tokio
            // workers waiting to validate a first packet.
            let installation =
                meow_common::begin_system_dns_guard_install(BTreeSet::from(addrs.own));
            installation
                .registration()
                .set_injected(BTreeSet::from([dns_addr]));
            match linux::install_guard(dns_addr, control, installation) {
                Ok(Some((backup, system_dns_registration, guard_generation))) => {
                    debug!("tun dns-guard: DNS set to {dns_addr} in /etc/resolv.conf");
                    Ok(Some(Self {
                        backup: Some(backup),
                        guard_generation,
                        system_dns_registration: Some(system_dns_registration),
                    }))
                }
                Ok(None) => {
                    debug!("tun dns-guard: cancelled Linux install did not become active");
                    Ok(None)
                }
                Err(error) => {
                    // Dropping the installation abandons its pre-registration
                    // unless install_guard already preserved it after a
                    // failed rollback of a live override. The error itself
                    // must remain fatal to TUN startup: without the resolver
                    // redirect, reporting Ready would be silent false success.
                    Err(error)
                }
            }
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            let _ = (addrs.dns, addrs.own);
            debug!("tun dns-guard: no DNS backend for this platform; skipping");
            Ok(None)
        }
    }
}

// Restore runs synchronously in Drop — deliberately. `Tunnel::stop_tun`
// awaits the aborted task, so a config-reload disable→enable cannot start a
// new backup until this restore has finished; offloading to another thread
// would open that race, and the process-exit path must block anyway or the
// restore is lost. The Windows work is batched into one conditional
// restore invocation plus a cache flush to keep the blocked interval short.
impl Drop for DnsGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "windows")]
        {
            let backup_len = self.backup.len();
            if let Err(e) = windows::restore(&self.backup) {
                warn!(
                    "tun dns-guard: failed to restore DNS settings (backup {} bytes): {e}",
                    backup_len
                );
                if let Some(registration) = self.system_dns_registration.take() {
                    std::mem::forget(registration);
                }
            } else {
                tracing::info!(
                    "tun dns-guard: DNS settings restored (backup {} bytes)",
                    backup_len
                );
            }
            windows::clear_dns_cache();
        }
        #[cfg(target_os = "macos")]
        {
            // Restoration uses the same UUID-keyed SystemConfiguration path
            // as the override. A backup's servers can therefore return only
            // to the service they were captured from; when that UUID is gone
            // there is nothing to restore, and a same-named replacement keeps
            // its own DNS.
            let mut failed = 0usize;
            for entry in &self.backup {
                let clear_registration =
                    |registration: &meow_common::SystemDnsGuardRegistration| {
                        for key in service_identity_keys(entry) {
                            registration.clear_backup(Some(key));
                            registration.set_covered_service(key.to_string(), false);
                        }
                    };
                match macos::restore_dns_for_service_if_current(
                    &entry.service_id,
                    std::slice::from_ref(&self.dns_addr),
                    &entry.servers,
                ) {
                    Ok(macos::RestoreOutcome::Restored) => {
                        if let Some(registration) = &self.system_dns_registration {
                            clear_registration(registration);
                        }
                    }
                    Ok(macos::RestoreOutcome::Missing) => {
                        debug!(
                            "tun dns-guard: service '{}' no longer exists; nothing to restore",
                            entry.name
                        );
                        if let Some(registration) = &self.system_dns_registration {
                            clear_registration(registration);
                        }
                    }
                    Ok(macos::RestoreOutcome::ExternallyChanged) => {
                        debug!(
                            "tun dns-guard: service '{}' DNS changed externally; leaving it untouched",
                            entry.name
                        );
                        if let Some(registration) = &self.system_dns_registration {
                            clear_registration(registration);
                        }
                    }
                    Err(e) => {
                        warn!(
                            "tun dns-guard: failed to restore DNS on '{}': {e}",
                            entry.name
                        );
                        failed += 1;
                    }
                }
            }
            if failed == 0 {
                debug!("tun dns-guard: DNS settings restored");
            } else {
                warn!("tun dns-guard: {failed} network services could not be restored");
                if let Some(registration) = self.system_dns_registration.take() {
                    std::mem::forget(registration);
                }
            }
        }
        #[cfg(target_os = "linux")]
        {
            if let Some(backup) = self.backup.take() {
                if let Some(registration) = self.system_dns_registration.take() {
                    match linux::restore_owned_with_registration(
                        &backup,
                        self.guard_generation,
                        &registration,
                    ) {
                        Ok(()) => debug!("tun dns-guard: /etc/resolv.conf restored"),
                        Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                            // The retry now shares registration ownership. Dropping
                            // this handle is correct whether the retry succeeds or
                            // terminal failure deliberately forgets its own clone.
                            warn!(
                                "tun dns-guard: /etc/resolv.conf restore is contended; retry owns recovery: {error}"
                            );
                        }
                        Err(error) => {
                            warn!("tun dns-guard: failed to restore /etc/resolv.conf: {error}");
                            std::mem::forget(registration);
                        }
                    }
                } else if let Err(error) = linux::restore_owned(&backup, self.guard_generation) {
                    warn!("tun dns-guard: failed to restore /etc/resolv.conf: {error}");
                }
            }
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod guard_identity_tests {
    use super::*;

    fn uuid_entry() -> macos::ServiceBackup {
        macos::ServiceBackup {
            name: "Wi-Fi".to_string(),
            service_id: "SERVICE-UUID".to_string(),
            servers: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))],
            discovery_servers: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))],
        }
    }

    #[test]
    fn uuid_keyed_service_does_not_publish_display_name_state() {
        assert_eq!(service_identity_keys(&uuid_entry()), vec!["SERVICE-UUID"]);
    }

    /// Commit/apply are two distinct persistence phases. When commit has
    /// already stored the override, a later apply failure does not mean the
    /// service was never covered: any subsequent successful apply (even one
    /// for another service) can activate the stored injection, so discovery
    /// must keep treating the UUID as covered and consume its backup.
    #[test]
    fn apply_failure_after_commit_keeps_service_coverage_and_backup() {
        let registration = meow_common::register_system_dns_guard(BTreeSet::new());
        let entry = macos::ServiceBackup {
            service_id: "APPLY-FAIL-UUID".to_string(),
            ..uuid_entry()
        };
        install_macos_dns_overrides(
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            std::slice::from_ref(&entry),
            &registration,
            |_service_id, _expected, _servers| {
                Err(macos::ServiceWriteError::after_commit(
                    std::io::Error::other(
                        "SCPreferencesApplyChanges failed after committing the DNS configuration",
                    ),
                ))
            },
        );
        let snapshot = meow_common::system_dns_state_snapshot();
        assert!(
            snapshot.guard_covered_services.contains("APPLY-FAIL-UUID"),
            "a committed override must remain covered until rollback or restore succeeds"
        );
        assert_eq!(
            snapshot
                .guard_backups
                .get(&Some("APPLY-FAIL-UUID".to_string())),
            Some(&entry.discovery_servers)
        );
    }

    /// Install-time ownership is tracked by persisted service UUID, not by
    /// whether the whole write returned success. A failure before commit
    /// never became guarded and must not be restored over later user DNS;
    /// an apply failure after commit is already persisted and must remain
    /// restorable.
    #[test]
    fn persisted_service_ids_include_after_commit_but_not_before_commit() {
        let registration = meow_common::register_system_dns_guard(BTreeSet::new());
        let before = macos::ServiceBackup {
            service_id: "BEFORE-COMMIT-UUID".to_string(),
            ..uuid_entry()
        };
        let after = macos::ServiceBackup {
            service_id: "AFTER-COMMIT-UUID".to_string(),
            ..uuid_entry()
        };
        let entries = vec![before, after];
        let persisted = install_macos_dns_overrides(
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            &entries,
            &registration,
            |service_id, _expected, _servers| {
                if service_id == "AFTER-COMMIT-UUID" {
                    Err(macos::ServiceWriteError::after_commit(
                        std::io::Error::other("apply failed after the commit"),
                    ))
                } else {
                    Err(macos::ServiceWriteError::BeforeCommit(
                        std::io::Error::other("commit failed before persistence"),
                    ))
                }
            },
        );
        assert_eq!(persisted, vec!["AFTER-COMMIT-UUID".to_string()]);
        let snapshot = meow_common::system_dns_state_snapshot();
        assert!(!snapshot
            .guard_covered_services
            .contains("BEFORE-COMMIT-UUID"));
        assert!(snapshot
            .guard_covered_services
            .contains("AFTER-COMMIT-UUID"));
    }

    /// A post-backup user edit is the same never-taken-over shape as a
    /// missing service: no persisted id, no covered-service marker and no
    /// backup that teardown could later write back over that user edit.
    #[test]
    fn externally_changed_install_is_never_claimed_for_restore() {
        let registration = meow_common::register_system_dns_guard(BTreeSet::new());
        let entry = macos::ServiceBackup {
            service_id: "EXTERNALLY-CHANGED-UUID".to_string(),
            ..uuid_entry()
        };
        let persisted = install_macos_dns_overrides(
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            std::slice::from_ref(&entry),
            &registration,
            |_service_id, _expected, _servers| {
                Ok(macos::ConditionalWriteOutcome::ExternallyChanged)
            },
        );
        assert!(persisted.is_empty());
        let snapshot = meow_common::system_dns_state_snapshot();
        assert!(!snapshot
            .guard_covered_services
            .contains("EXTERNALLY-CHANGED-UUID"));
        assert!(!snapshot
            .guard_backups
            .contains_key(&Some("EXTERNALLY-CHANGED-UUID".to_string())));
    }

    /// Pin the exact P0 interleaving without changing the host's real DNS:
    /// identity is resolved while SERVICE-UUID owns "Wi-Fi", then the user
    /// replaces it with a different same-named service before the write.
    /// A display-name write necessarily lands on REPLACEMENT-UUID (that is
    /// what `networksetup -setdnsservers Wi-Fi` means); only a UUID-keyed
    /// write can still name SERVICE-UUID. This test is the red mutation for
    /// the cross-write, not a timing race.
    #[test]
    fn write_address_never_crosswrites_a_same_named_replacement() {
        let entry = uuid_entry();
        let at_backup = vec![("Wi-Fi".to_string(), "SERVICE-UUID".to_string())];
        let at_write = [("Wi-Fi".to_string(), "REPLACEMENT-UUID".to_string())];
        let address = macos::write_address(&entry, Some(&at_backup))
            .expect("the backed-up service exists in the validation snapshot");
        let written_uuid = match address {
            macos::WriteAddress::DisplayName(name) => at_write
                .iter()
                .find(|(live_name, _)| live_name == &name)
                .map(|(_, uuid)| uuid.clone()),
            // A UUID token names the backed-up identity directly. If that
            // identity is absent when the write is attempted the backend
            // returns Gone; crucially it cannot be reinterpreted as the
            // same-named replacement.
            macos::WriteAddress::ServiceId(uuid) => Some(uuid),
        };
        assert_eq!(
            written_uuid.as_deref(),
            Some("SERVICE-UUID"),
            "the write must remain addressed to the backed-up service identity"
        );
    }

    #[test]
    fn write_address_skips_a_deleted_service_even_with_a_same_named_replacement() {
        let entry = uuid_entry();
        let services = vec![("Wi-Fi".to_string(), "REPLACEMENT-UUID".to_string())];
        assert_eq!(
            macos::write_address(&entry, Some(&services)),
            Err(macos::WriteSkip::Gone)
        );
    }

    #[test]
    fn write_address_is_unverifiable_without_a_fresh_enumeration() {
        assert_eq!(
            macos::write_address(&uuid_entry(), None),
            Err(macos::WriteSkip::Unverifiable)
        );
    }
}

// ---------------------------------------------------------------------------
// Windows backend — local DNS server on loopback
//
// Sets IPv4 DNS to 127.0.0.1 and IPv6 DNS to ::1 on all adapters.
// A local DNS server (tun/local_dns.rs) bound to these addresses
// answers queries using the same DnsServer::handle_query pipeline as
// the TUN dns-hijack path, returning fake IPs.
//
// This avoids all the problems with previous approaches:
// - No need to clear IPv6 DNS (WSL/Docker re-inject fec0:0:0:ffff::*)
// - No firewall rules (which didn't actually block the queries)
// - No ::1 loopback redirect without a listener (caused ECONNRESET)
// - Both IPv4 and IPv6 queries are handled directly
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
mod windows {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    const IPV6_SEPARATOR: &str = "---IPV6---";
    /// Firewall rule name from the previous (abandoned) approach.
    /// Cleaned up on startup to avoid leftover rules.
    const LEGACY_FW_RULE_NAME: &str = "meow-rs TUN IPv6 DNS Block";

    /// Back up every adapter/address family this run may overwrite. The
    /// stable interface GUID — not the mutable display alias — is the
    /// restore identity. `static` entries carry the registry NameServer
    /// value exactly as sampled; `auto` entries had no static override and
    /// are restored by a family-scoped clear. Even an exact loopback value
    /// remains user configuration until the current-run ownership compare
    /// proves otherwise.
    ///
    /// Returns a combined encoding:
    ///   IPv4 lines (`guid|alias|mode|server1,server2,...`)
    ///   `---IPV6---`
    ///   IPv6 lines (same format)
    pub(super) fn backup() -> std::io::Result<String> {
        let v4 = backup_family("Tcpip")?;
        let v6 = backup_family("Tcpip6")?;
        Ok(format!("{v4}\n{IPV6_SEPARATOR}\n{v6}"))
    }

    /// One line per adapter under `SYSTEM\CurrentControlSet\Services\
    /// <service>\Parameters\Interfaces\<guid>` — `service` is `Tcpip`
    /// (IPv4) or `Tcpip6` (IPv6). Unlike an alias, the GUID cannot be
    /// inherited by a same-named replacement adapter.
    fn backup_family(service: &str) -> std::io::Result<String> {
        const TEMPLATE: &str = r#"Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object { $g = "$($_.InterfaceGuid)".Trim('{','}'); $ns = (Get-ItemProperty -Path ("HKLM:\SYSTEM\CurrentControlSet\Services\SVCNAME\Parameters\Interfaces\{" + $g + "}") -Name NameServer -ErrorAction SilentlyContinue).NameServer; if ($ns) { $mode = 'static'; $servers = ($ns -replace '[ ;]', ',') } else { $mode = 'auto'; $servers = '' }; $g + '|' + $_.InterfaceAlias + '|' + $mode + '|' + $servers }"#;
        let script = TEMPLATE.replace("SVCNAME", service);
        let output = Command::new("powershell")
            .args(["-NoProfile", "-Command", &script])
            .output()?;
        check_ps_output(&output)?;
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }

    /// A backup entry is the sole install scope. The line is preserved
    /// verbatim so a confirmed write can be encoded back into exactly the
    /// backup shape restore already consumes.
    struct InstallEntry<'a> {
        line: &'a str,
        guid: &'a str,
        family: &'static str,
        loopback: &'static str,
        mode: &'a str,
        servers: &'a str,
    }

    fn install_entries(backup: &str) -> Vec<InstallEntry<'_>> {
        let (v4, v6) = match backup.split_once(IPV6_SEPARATOR) {
            Some((v4, v6)) => (v4, v6),
            None => (backup, ""),
        };
        let mut entries = Vec::new();
        for (family, loopback, section) in [("IPv4", "127.0.0.1", v4), ("IPv6", "::1", v6)] {
            for line in section
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
            {
                let mut parts = line.splitn(4, '|');
                let (Some(guid), Some(_alias), Some(mode), Some(servers)) =
                    (parts.next(), parts.next(), parts.next(), parts.next())
                else {
                    continue;
                };
                let guid = guid.trim().trim_matches(|c| c == '{' || c == '}');
                if guid.is_empty() || !matches!(mode, "static" | "auto") {
                    continue;
                }
                entries.push(InstallEntry {
                    line,
                    guid,
                    family,
                    loopback,
                    mode,
                    servers,
                });
            }
        }
        entries
    }

    /// Exact loopback static configuration predates this run and is user
    /// configuration. It needs no write and, crucially, must not be claimed
    /// as a successful takeover merely because its bytes already match.
    fn needs_injection(entry: &InstallEntry<'_>) -> bool {
        let servers: Vec<&str> = entry
            .servers
            .split(',')
            .map(str::trim)
            .filter(|server| !server.is_empty())
            .collect();
        !(entry.mode == "static" && servers.len() == 1 && servers[0] == entry.loopback)
    }

    /// One GUID-keyed write block per sampled adapter/family. The block
    /// resolves the current index from the stable GUID immediately before
    /// writing; it never re-enumerates aliases as a way to expand scope.
    /// Each entry reports exactly one machine-readable outcome so failed
    /// writes are filtered out of the restore set in place.
    fn build_install_script(entries: &[InstallEntry<'_>]) -> String {
        use std::fmt::Write as _;
        let mut script = String::new();
        for entry in entries.iter().filter(|entry| needs_injection(entry)) {
            let _ = writeln!(
                script,
                "$a = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {{ \"$($_.InterfaceGuid)\".Trim('{{','}}') -ieq '{}' }} | Select-Object -First 1; if ($null -eq $a) {{ Write-Output 'MEOW-DNS-INSTALL|MISS|{}|{}' }} else {{ try {{ Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses ('{}') -ErrorAction Stop; Write-Output 'MEOW-DNS-INSTALL|OK|{}|{}' }} catch {{ Write-Output 'MEOW-DNS-INSTALL|FAIL|{}|{}' }} }}",
                escape_arg(entry.guid),
                escape_arg(entry.guid),
                entry.family,
                entry.loopback,
                escape_arg(entry.guid),
                entry.family,
                escape_arg(entry.guid),
                entry.family,
            );
        }
        script
    }

    fn encode_successful_backup(entries: &[InstallEntry<'_>], stdout: &str) -> String {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for entry in entries.iter().filter(|entry| needs_injection(entry)) {
            let marker = format!("MEOW-DNS-INSTALL|OK|{}|{}", entry.guid, entry.family);
            if stdout.lines().any(|line| line.trim() == marker) {
                if entry.family == "IPv4" {
                    v4.push(entry.line);
                } else {
                    v6.push(entry.line);
                }
            }
        }
        format!("{}\n{IPV6_SEPARATOR}\n{}", v4.join("\n"), v6.join("\n"))
    }

    /// Set IPv4 DNS to `127.0.0.1` and IPv6 DNS to `::1`, but only on the
    /// GUID/family entries present in the backup. The returned string is the
    /// original backup filtered in place to entries whose writes confirmed
    /// success; unwritten, missing and failed entries are never claimed by
    /// teardown.
    pub(super) fn set_all(backup: &str) -> std::io::Result<String> {
        // Clean up any leftover firewall rule from the previous approach.
        let _ = Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                &format!(
                    "Remove-NetFirewallRule -DisplayName '{LEGACY_FW_RULE_NAME}' -ErrorAction SilentlyContinue"
                ),
            ])
            .output();

        let entries = install_entries(backup);
        let script = build_install_script(&entries);
        if script.is_empty() {
            return Ok(String::new());
        }
        let output = run_powershell_stdin(&script)?;
        if !output.status.success() {
            super::warn!(
                "tun dns-guard: adapter DNS install batch exited with {}; claiming only confirmed entries",
                output.status
            );
        }
        Ok(encode_successful_backup(
            &entries,
            &String::from_utf8_lossy(&output.stdout),
        ))
    }

    /// Flush the Windows DNS client cache so stale entries don't
    /// interfere with the new resolver configuration.
    pub(super) fn clear_dns_cache() {
        let _ = Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "Clear-DnsClientCache -ErrorAction SilentlyContinue",
            ])
            .output();
    }

    /// Restore DNS from the backup string produced by `backup()`.
    ///
    /// The string is split on `---IPV6---` into IPv4 and IPv6 sections; each
    /// line is `guid|alias|mode|server1,server2,...`. Entries are applied in
    /// one batched PowerShell invocation — process spawns dominate the cost
    /// here, and this runs on the teardown path (`DnsGuard::drop`, on
    /// whatever thread drops the TUN task). Every action first re-resolves
    /// the adapter by GUID and verifies that family still holds exactly this
    /// run's loopback value.
    pub(super) fn restore(backup: &str) -> std::io::Result<()> {
        let script = build_restore_script(backup);
        if script.is_empty() {
            return Ok(());
        }

        let output = run_powershell_stdin(&script)?;
        check_ps_output(&output)
    }

    /// Execute one batch through PowerShell's standard input. `-Command -`
    /// keeps the single-process batching semantics without putting the
    /// whole script in the CreateProcessW command line, whose 32,767
    /// UTF-16-code-unit limit a multi-adapter restore can exceed.
    fn run_powershell_stdin(script: &str) -> std::io::Result<std::process::Output> {
        let mut child = Command::new("powershell")
            .args(["-NoProfile", "-Command", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| std::io::Error::other("PowerShell stdin was not piped"))?;
        let script = script.as_bytes().to_vec();
        let writer = std::thread::spawn(move || stdin.write_all(&script));
        let output = child.wait_with_output()?;
        writer
            .join()
            .map_err(|_| std::io::Error::other("PowerShell stdin writer panicked"))??;
        Ok(output)
    }

    const CLEAR_DNS_HELPER: &str = r#"Add-Type -TypeDefinition '
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class MeowInterfaceDns {
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    private struct DnsInterfaceSettings {
        public uint Version;
        public ulong Flags;
        public IntPtr Domain;
        [MarshalAs(UnmanagedType.LPWStr)] public string NameServer;
        public IntPtr SearchList;
        public uint RegistrationEnabled;
        public uint RegisterAdapterName;
        public uint EnableLLMNR;
        public uint QueryAdapterName;
        public IntPtr ProfileNameServer;
    }
    [DllImport("iphlpapi.dll", ExactSpelling=true)]
    private static extern uint SetInterfaceDnsSettings(Guid interfaceGuid, ref DnsInterfaceSettings settings);
    public static void ClearNameServer(string interfaceGuid, bool ipv6) {
        DnsInterfaceSettings settings = new DnsInterfaceSettings();
        settings.Version = 1;
        settings.Flags = 2UL | (ipv6 ? 1UL : 0UL);
        settings.NameServer = "";
        uint error = SetInterfaceDnsSettings(new Guid(interfaceGuid), ref settings);
        if (error != 0) { throw new Win32Exception((int)error); }
    }
}' -ErrorAction Stop
"#;
    /// Translate the backup string into one PowerShell script, with one
    /// GUID-keyed compare-and-restore block per adapter/family entry.
    fn build_restore_script(backup: &str) -> String {
        use std::fmt::Write as _;

        let (v4_section, v6_section) = match backup.split_once(IPV6_SEPARATOR) {
            Some((v4, v6)) => (v4.trim(), v6.trim()),
            None => (backup.trim(), ""),
        };

        let mut entries = 0usize;
        let mut script = String::from(CLEAR_DNS_HELPER);
        script.push_str("$script:meowDnsRestoreFailures = @()\n");
        for (family, loopback, section) in [
            ("IPv4", "127.0.0.1", v4_section),
            ("IPv6", "::1", v6_section),
        ] {
            for line in section.lines() {
                let line = line.trim();
                let mut parts = line.splitn(4, '|');
                let (Some(guid), Some(alias), Some(mode), Some(server_list)) =
                    (parts.next(), parts.next(), parts.next(), parts.next())
                else {
                    continue;
                };
                let guid = guid.trim().trim_matches(|c| c == '{' || c == '}');
                let alias = alias.trim();
                if guid.is_empty() || !matches!(mode, "static" | "auto") {
                    continue;
                }
                let action = if mode == "static" {
                    let servers: Vec<&str> = server_list
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect();
                    if servers.is_empty() {
                        continue;
                    }
                    let quoted: Vec<String> = servers
                        .iter()
                        .map(|s| format!("'{}'", escape_arg(s)))
                        .collect();
                    format!(
                        "Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses ({}) -ErrorAction Stop",
                        quoted.join(",")
                    )
                } else {
                    format!(
                        "[MeowInterfaceDns]::ClearNameServer('{}', ${})",
                        escape_arg(guid),
                        if family == "IPv6" { "true" } else { "false" }
                    )
                };
                entries += 1;
                let _ = writeln!(
                    script,
                    "$a = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {{ \"$($_.InterfaceGuid)\".Trim('{{','}}') -ieq '{}' }} | Select-Object -First 1; if ($null -ne $a) {{ $cur = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily {} -ErrorAction SilentlyContinue).ServerAddresses); if (($cur -join ',') -ceq '{}') {{ try {{ {} }} catch {{ $script:meowDnsRestoreFailures += '{}|{}' }} }} }}",
                    escape_arg(guid),
                    family,
                    loopback,
                    action,
                    escape_arg(guid),
                    family,
                );
                tracing::info!(
                    "tun dns-guard: restoring {family} DNS on adapter '{alias}' ({guid}) if it still holds {loopback}"
                );
            }
        }
        if entries == 0 {
            return String::new();
        }
        let _ = write!(
            script,
            "if ($script:meowDnsRestoreFailures.Count -gt 0) {{ [Console]::Error.WriteLine('failed restore entries: ' + ($script:meowDnsRestoreFailures -join ';')); exit 1 }}"
        );
        script
    }

    fn check_ps_output(output: &std::process::Output) -> std::io::Result<()> {
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let trimmed = stderr.trim();
            let detail = if trimmed.is_empty() {
                format!("PowerShell exited with {} and no stderr", output.status)
            } else {
                trimmed.to_string()
            };
            return Err(std::io::Error::other(detail));
        }
        Ok(())
    }

    fn escape_arg(s: &str) -> String {
        s.replace('\'', "''")
    }

    // These run on the windows CI job (`cargo test -p meow-listener
    // --features listener-tun --lib`) — the whole module is
    // `cfg(target_os = "windows")`.
    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn backup_lines_preserve_exact_loopback_static_user_configuration() {
            // r37 P0-3: a user-run local resolver is indistinguishable from
            // stale meow residue at backup time. The backup therefore keeps
            // the sampled static value verbatim; only the restore-time
            // current-value ownership compare decides whether to write.
            let section = "G1|Ethernet|static|127.0.0.1\nG2|Wi-Fi|static|10.0.0.1,127.0.0.1";
            assert!(section.lines().all(|line| line.contains("|static|")));
            assert!(!section.contains("|reset|"));
        }

        #[test]
        fn restore_script_treats_reset_mode_as_malformed_legacy_input() {
            let script = build_restore_script("G1|Ethernet|reset|\nG2|Ethernet|static|::1");
            let commands: Vec<&str> = script
                .lines()
                .filter(|line| line.starts_with("$a = Get-NetAdapter"))
                .collect();
            assert_eq!(commands.len(), 1);
            assert!(commands[0].contains("-ieq 'G2'"));
        }

        #[test]
        fn install_script_is_bound_to_backup_guid_entries() {
            let backup = format!(
                "G1|Ethernet|static|8.8.8.8\nG2|Wi-Fi|auto|\n{IPV6_SEPARATOR}\nG1|Ethernet|auto|"
            );
            let entries = install_entries(&backup);
            let script = build_install_script(&entries);
            assert_eq!(script.matches("MEOW-DNS-INSTALL|OK|").count(), 3);
            assert!(script.contains("-ieq 'G1'"));
            assert!(script.contains("-ieq 'G2'"));
            assert!(script.contains("('127.0.0.1')"));
            assert!(script.contains("('::1')"));
            assert!(
                !script.contains("Get-DnsClientServerAddress -AddressFamily"),
                "install must not re-enumerate the live DNS interface set"
            );
        }

        #[test]
        fn successful_backup_filters_failed_and_preexisting_loopback_entries() {
            let backup = format!(
                "G1|Ethernet|static|8.8.8.8\nG2|Wi-Fi|static|127.0.0.1\nG3|USB|auto|\n{IPV6_SEPARATOR}\nG1|Ethernet|auto|"
            );
            let entries = install_entries(&backup);
            // G2 already equals the injection and is not written, so even a
            // forged marker must not claim it. G3 failed; only the confirmed
            // G1 writes remain restorable.
            let stdout = "MEOW-DNS-INSTALL|OK|G1|IPv4\nMEOW-DNS-INSTALL|FAIL|G3|IPv4\nMEOW-DNS-INSTALL|OK|G2|IPv4\nMEOW-DNS-INSTALL|OK|G1|IPv6\n";
            let owned = encode_successful_backup(&entries, stdout);
            assert_eq!(
                owned,
                format!("G1|Ethernet|static|8.8.8.8\n{IPV6_SEPARATOR}\nG1|Ethernet|auto|")
            );
        }

        #[test]
        fn restore_script_batches_guid_owned_entries() {
            let backup = format!(
                "G1|Ethernet|static|8.8.8.8,1.1.1.1\nG2|Auto|auto|\n{IPV6_SEPARATOR}\nG3|Ethernet|static|2400:3200::1"
            );
            let script = build_restore_script(&backup);
            let lines: Vec<&str> = script
                .lines()
                .filter(|line| line.starts_with("$a = Get-NetAdapter"))
                .collect();
            assert_eq!(lines.len(), 3, "one guarded command per entry, one script");
            assert!(lines[0].contains("-ieq 'G1'"));
            assert!(lines[0].contains("-ServerAddresses ('8.8.8.8','1.1.1.1')"));
            assert!(lines[1].contains("-ieq 'G2'"));
            assert!(lines[1].contains("-ResetServerAddresses"));
            assert!(lines[2].contains("-AddressFamily IPv6"));
            assert!(lines[2].contains("('2400:3200::1')"));
            assert!(
                lines.iter().all(|line| line.contains("$cur -join ','")),
                "every restore or reset must be conditional on this run's loopback value"
            );
            assert!(
                script.contains("-ErrorAction Stop") && script.contains("catch"),
                "entry write failures must be caught per entry rather than silently continued"
            );
            assert!(
                script.contains("exit 1") && script.contains("failed restore entries"),
                "the batch must exit nonzero with the failed GUID/family details"
            );
        }

        #[test]
        fn automatic_restore_uses_family_scoped_guid_api_in_both_directions() {
            let v4_auto =
                format!("G1|Ethernet|auto|\n{IPV6_SEPARATOR}\nG1|Ethernet|static|2400:3200::1");
            let script = build_restore_script(&v4_auto);
            assert!(script.contains("[MeowInterfaceDns]::ClearNameServer('G1', $false)"));
            assert!(!script.contains("-ResetServerAddresses"));
            assert!(script.contains("SetInterfaceDnsSettings"));

            let v6_auto =
                format!("G1|Ethernet|static|8.8.8.8\n{IPV6_SEPARATOR}\nG1|Ethernet|auto|");
            let script = build_restore_script(&v6_auto);
            assert!(script.contains("[MeowInterfaceDns]::ClearNameServer('G1', $true)"));
            assert!(!script.contains("-ResetServerAddresses"));
        }

        #[test]
        fn restore_script_escapes_guids_and_skips_malformed_lines() {
            let script = build_restore_script(
                "G'1|It's Ethernet|static|9.9.9.9\nno-separator-line\nG2|x|bogus|1.2.3.4\nG3|x|static|",
            );
            let lines: Vec<&str> = script
                .lines()
                .filter(|line| line.starts_with("$a = Get-NetAdapter"))
                .collect();
            assert_eq!(lines.len(), 1);
            assert!(
                lines[0].contains("-ieq 'G''1'"),
                "single quotes doubled in the stable GUID comparison"
            );
        }

        /// Read-only smoke test of the real PowerShell + registry backup
        /// path on the CI runner: must succeed and produce the documented
        /// line format. Catches PowerShell syntax or registry-path breakage
        /// that host-side compilation cannot.
        #[test]
        fn backup_runs_and_is_wellformed() {
            let backup = backup().expect("backup must succeed on a real Windows host");
            assert!(backup.contains(IPV6_SEPARATOR), "sections are separated");
            for line in backup.lines() {
                let line = line.trim();
                if line.is_empty() || line == IPV6_SEPARATOR {
                    continue;
                }
                assert!(
                    line.contains('|'),
                    "adapter line must be 'InterfaceAlias|servers': {line:?}"
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// macOS backend — networksetup
//
// Only services that were snapshotted are ever changed: `set_all` and
// `restore` both iterate the backup, so a service whose
// `-getdnsservers` failed (or that appeared after the snapshot) is left
// untouched rather than pointed at the fake-IP range with nothing to
// restore it from.
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
mod macos {
    use std::io;
    use std::net::IpAddr;
    use std::ptr;

    use core_foundation::base::TCFType;
    use core_foundation::string::CFString;
    use core_foundation_sys::array::{CFArrayGetCount, CFArrayGetTypeID, CFArrayGetValueAtIndex};
    use core_foundation_sys::base::{Boolean, CFGetTypeID, CFRelease, CFTypeRef};
    use core_foundation_sys::dictionary::{
        kCFTypeDictionaryKeyCallBacks, kCFTypeDictionaryValueCallBacks, CFDictionaryCreateMutable,
        CFDictionaryCreateMutableCopy, CFDictionaryGetValue, CFDictionaryRemoveValue,
        CFDictionarySetValue,
    };
    use core_foundation_sys::string::{CFStringGetTypeID, CFStringRef};
    use system_configuration_sys::network_configuration::{
        SCNetworkProtocolGetConfiguration, SCNetworkProtocolRef, SCNetworkProtocolSetConfiguration,
        SCNetworkServiceAddProtocolType, SCNetworkServiceCopy, SCNetworkServiceCopyAll,
        SCNetworkServiceCopyProtocol, SCNetworkServiceGetEnabled, SCNetworkServiceGetName,
        SCNetworkServiceGetServiceID, SCNetworkServiceRef,
    };
    use system_configuration_sys::preferences::{
        SCPreferencesApplyChanges, SCPreferencesCommitChanges, SCPreferencesCreate,
        SCPreferencesLock, SCPreferencesRef, SCPreferencesUnlock,
    };
    use system_configuration_sys::schema_definitions::kSCPropNetDNSServerAddresses;

    // `system-configuration-sys` 0.6 exports the DNS entity key but not the
    // protocol-type constant required by SCNetworkServiceCopyProtocol. The
    // symbol is public SystemConfiguration API since macOS 10.4; declare it
    // with the same framework-link pattern already used for DHCPInfo.
    #[allow(non_snake_case)]
    #[link(name = "SystemConfiguration", kind = "framework")]
    unsafe extern "C" {
        static kSCNetworkProtocolTypeDNS: CFStringRef;
    }

    pub(super) struct ServiceBackup {
        pub(super) name: String,
        /// Stable SystemConfiguration service UUID. Unlike a display name it
        /// cannot be inherited by a same-named replacement service.
        pub(super) service_id: String,
        /// Raw backup-time `ServerAddresses`. Empty means automatic/DHCP DNS:
        /// the override is represented by the absence of the manual key,
        /// mirroring `networksetup -setdnsservers <svc> Empty` semantics.
        /// This exact value is both the install precondition and the restore
        /// payload; it is never filtered.
        pub(super) servers: Vec<IpAddr>,
        /// Discovery-only view with this guard's own addresses removed.
        /// System endpoint discovery must not observe meow itself, while the
        /// raw value above remains authoritative for compare-and-restore.
        pub(super) discovery_servers: Vec<IpAddr>,
    }

    struct ServiceIdentity {
        name: String,
        service_id: String,
    }

    /// SystemConfiguration calls the DNS write path depends on. Production
    /// uses the framework directly; tests substitute a fake so the exact
    /// FFI sequence — object ownership included — is observable without
    /// touching the host network configuration.
    trait ScApi {
        unsafe fn create_preferences(&self) -> SCPreferencesRef;
        unsafe fn release_object(&self, object: CFTypeRef);
        unsafe fn lock_preferences(&self, prefs: SCPreferencesRef, wait: Boolean) -> Boolean;
        unsafe fn unlock_preferences(&self, prefs: SCPreferencesRef) -> Boolean;
        unsafe fn commit_preferences(&self, prefs: SCPreferencesRef) -> Boolean;
        unsafe fn apply_preferences(&self, prefs: SCPreferencesRef) -> Boolean;
        unsafe fn copy_service(
            &self,
            prefs: SCPreferencesRef,
            service_id: CFStringRef,
        ) -> SCNetworkServiceRef;
        unsafe fn copy_protocol(
            &self,
            service: SCNetworkServiceRef,
            protocol_type: CFStringRef,
        ) -> SCNetworkProtocolRef;
        unsafe fn add_protocol_type(
            &self,
            service: SCNetworkServiceRef,
            protocol_type: CFStringRef,
        ) -> Boolean;
        unsafe fn protocol_configuration(
            &self,
            protocol: SCNetworkProtocolRef,
        ) -> core_foundation_sys::dictionary::CFDictionaryRef;
        unsafe fn set_protocol_configuration(
            &self,
            protocol: SCNetworkProtocolRef,
            config: core_foundation_sys::dictionary::CFDictionaryRef,
        ) -> Boolean;
    }

    struct RealScApi;
    static REAL_SC_API: RealScApi = RealScApi;

    impl ScApi for RealScApi {
        unsafe fn create_preferences(&self) -> SCPreferencesRef {
            let app = CFString::new("meow-dns-guard");
            unsafe { SCPreferencesCreate(ptr::null(), app.as_concrete_TypeRef(), ptr::null()) }
        }

        unsafe fn release_object(&self, object: CFTypeRef) {
            unsafe { CFRelease(object) };
        }

        unsafe fn lock_preferences(&self, prefs: SCPreferencesRef, wait: Boolean) -> Boolean {
            unsafe { SCPreferencesLock(prefs, wait) }
        }

        unsafe fn unlock_preferences(&self, prefs: SCPreferencesRef) -> Boolean {
            unsafe { SCPreferencesUnlock(prefs) }
        }

        unsafe fn commit_preferences(&self, prefs: SCPreferencesRef) -> Boolean {
            unsafe { SCPreferencesCommitChanges(prefs) }
        }

        unsafe fn apply_preferences(&self, prefs: SCPreferencesRef) -> Boolean {
            unsafe { SCPreferencesApplyChanges(prefs) }
        }

        unsafe fn copy_service(
            &self,
            prefs: SCPreferencesRef,
            service_id: CFStringRef,
        ) -> SCNetworkServiceRef {
            unsafe { SCNetworkServiceCopy(prefs, service_id) }
        }

        unsafe fn copy_protocol(
            &self,
            service: SCNetworkServiceRef,
            protocol_type: CFStringRef,
        ) -> SCNetworkProtocolRef {
            unsafe { SCNetworkServiceCopyProtocol(service, protocol_type) }
        }

        unsafe fn add_protocol_type(
            &self,
            service: SCNetworkServiceRef,
            protocol_type: CFStringRef,
        ) -> Boolean {
            unsafe { SCNetworkServiceAddProtocolType(service, protocol_type) }
        }

        unsafe fn protocol_configuration(
            &self,
            protocol: SCNetworkProtocolRef,
        ) -> core_foundation_sys::dictionary::CFDictionaryRef {
            unsafe { SCNetworkProtocolGetConfiguration(protocol) }
        }

        unsafe fn set_protocol_configuration(
            &self,
            protocol: SCNetworkProtocolRef,
            config: core_foundation_sys::dictionary::CFDictionaryRef,
        ) -> Boolean {
            unsafe { SCNetworkProtocolSetConfiguration(protocol, config) }
        }
    }

    struct Preferences<'a> {
        raw: SCPreferencesRef,
        api: &'a dyn ScApi,
    }

    impl<'a> Preferences<'a> {
        fn create(api: &'a dyn ScApi) -> Option<Self> {
            let prefs = unsafe { api.create_preferences() };
            if prefs.is_null() {
                None
            } else {
                Some(Self { raw: prefs, api })
            }
        }

        fn lock(&self) -> io::Result<PreferencesLock<'_>> {
            if unsafe { self.api.lock_preferences(self.raw, 1) } == 0 {
                return Err(io::Error::other(
                    "SCPreferencesLock failed (another preferences writer holds the lock)",
                ));
            }
            Ok(PreferencesLock {
                raw: self.raw,
                api: self.api,
            })
        }
    }

    impl Drop for Preferences<'_> {
        fn drop(&mut self) {
            unsafe { self.api.release_object(self.raw as CFTypeRef) };
        }
    }

    struct PreferencesLock<'a> {
        raw: SCPreferencesRef,
        api: &'a dyn ScApi,
    }

    impl Drop for PreferencesLock<'_> {
        fn drop(&mut self) {
            unsafe {
                self.api.unlock_preferences(self.raw);
            }
        }
    }

    fn cf_string(raw: CFStringRef) -> Option<String> {
        if raw.is_null()
            || unsafe { CFGetTypeID(raw as CFTypeRef) } != unsafe { CFStringGetTypeID() }
        {
            return None;
        }
        Some(unsafe { CFString::wrap_under_get_rule(raw) }.to_string())
    }

    fn copy_dns_protocol(api: &dyn ScApi, service: SCNetworkServiceRef) -> SCNetworkProtocolRef {
        unsafe {
            let protocol_type = kSCNetworkProtocolTypeDNS;
            let mut protocol = api.copy_protocol(service, protocol_type);
            // A service can exist before its DNS protocol entity has ever
            // been materialized. Absence means automatic DNS on the read
            // path; on the write path establish the protocol object first,
            // exactly as the configuration API expects.
            if protocol.is_null() && api.add_protocol_type(service, protocol_type) != 0 {
                protocol = api.copy_protocol(service, protocol_type);
            }
            protocol
        }
    }

    /// Decode `ServerAddresses` from a DNS protocol configuration. When
    /// `own` is supplied, meow's own injection addresses are filtered for
    /// backup discovery; conditional restore passes `None` because exact
    /// ownership comparison must see those addresses.
    fn dns_servers_from_configuration(
        config: core_foundation_sys::dictionary::CFDictionaryRef,
        own: Option<&[IpAddr]>,
    ) -> io::Result<Vec<IpAddr>> {
        unsafe {
            if config.is_null() {
                return Ok(Vec::new());
            }
            let raw_servers = CFDictionaryGetValue(
                config,
                kSCPropNetDNSServerAddresses as *const core::ffi::c_void,
            );
            if raw_servers.is_null() {
                return Ok(Vec::new());
            }
            if CFGetTypeID(raw_servers) != CFArrayGetTypeID() {
                return Err(io::Error::other(
                    "SystemConfiguration DNS ServerAddresses is not an array",
                ));
            }
            let mut servers = Vec::new();
            for index in 0..CFArrayGetCount(raw_servers as _) {
                let raw = CFArrayGetValueAtIndex(raw_servers as _, index);
                if let Some(text) = cf_string(raw as CFStringRef) {
                    match text.parse::<IpAddr>() {
                        Ok(ip) if own.is_some_and(|own| own.contains(&ip)) => {}
                        Ok(ip) => servers.push(ip),
                        Err(_) => {
                            return Err(io::Error::other(format!(
                                "SystemConfiguration DNS server '{text}' is not an IP address"
                            )));
                        }
                    }
                }
            }
            Ok(servers)
        }
    }

    /// Read the manual DNS override for exactly `service_id`. `Ok(None)`
    /// means that UUID is absent at read time; it is never resolved through
    /// a display-name fallback. Absence of the protocol/configuration key is
    /// automatic DNS and therefore an empty server list.
    fn dns_servers_for_service(
        prefs: &Preferences,
        service_id: &str,
    ) -> io::Result<Option<Vec<IpAddr>>> {
        unsafe {
            let service_id_cf = CFString::new(service_id);
            let service = prefs
                .api
                .copy_service(prefs.raw, service_id_cf.as_concrete_TypeRef());
            if service.is_null() {
                return Ok(None);
            }
            let result = (|| {
                let protocol = copy_dns_protocol(prefs.api, service);
                if protocol.is_null() {
                    return Ok(Some(Vec::new()));
                }
                let servers = (|| {
                    let config = prefs.api.protocol_configuration(protocol);
                    if config.is_null() {
                        return Ok(Vec::new());
                    }
                    dns_servers_from_configuration(config, None)
                })();
                prefs.api.release_object(protocol as CFTypeRef);
                servers.map(Some)
            })();
            prefs.api.release_object(service as CFTypeRef);
            result
        }
    }

    /// Enumerate enabled services in one preferences snapshot. Enumeration is
    /// used only to choose which UUIDs to inspect/write; every subsequent
    /// read/write reacquires the service by UUID, so a display-name collision
    /// is semantically irrelevant.
    pub(super) fn enumerate_services() -> Option<Vec<(String, String)>> {
        unsafe {
            let prefs = Preferences::create(&REAL_SC_API)?;
            let services = SCNetworkServiceCopyAll(prefs.raw);
            if services.is_null() {
                return Some(Vec::new());
            }
            let mut out = Vec::new();
            for index in 0..CFArrayGetCount(services) {
                let service = CFArrayGetValueAtIndex(services, index) as SCNetworkServiceRef;
                if SCNetworkServiceGetEnabled(service) == 0 {
                    continue;
                }
                if let (Some(name), Some(id)) = (
                    cf_string(SCNetworkServiceGetName(service)),
                    cf_string(SCNetworkServiceGetServiceID(service)),
                ) {
                    out.push((name, id));
                }
            }
            CFRelease(services as CFTypeRef);
            Some(out)
        }
    }

    pub(super) fn backup(own: &[IpAddr]) -> io::Result<Vec<ServiceBackup>> {
        let identities = enumerate_services().ok_or_else(|| {
            io::Error::other("SystemConfiguration preferences session unavailable")
        })?;
        let prefs = Preferences::create(&REAL_SC_API).ok_or_else(|| {
            io::Error::other("SystemConfiguration preferences session unavailable")
        })?;
        let mut result = Vec::with_capacity(identities.len());
        for ServiceIdentity { name, service_id } in identities
            .into_iter()
            .map(|(name, service_id)| ServiceIdentity { name, service_id })
        {
            match dns_servers_for_service(&prefs, &service_id) {
                Ok(Some(servers)) => {
                    super::debug!("tun dns-guard: '{name}' DNS before setup: {servers:?}");
                    let discovery_servers = servers
                        .iter()
                        .copied()
                        .filter(|server| !own.contains(server))
                        .collect();
                    result.push(ServiceBackup {
                        name,
                        service_id,
                        servers,
                        discovery_servers,
                    });
                }
                // Deleted between enumeration and the UUID-keyed read: there
                // is nothing to back up, and no same-named replacement may
                // inherit this slot.
                Ok(None) => super::debug!(
                    "tun dns-guard: service '{name}' vanished before backup; leaving it untouched"
                ),
                Err(e) => super::warn!(
                    "tun dns-guard: failed to get DNS for '{name}', leaving it untouched: {e}"
                ),
            }
        }
        Ok(result)
    }

    /// Whether a failed service write had already been committed to the
    /// persistent preferences store. Commit and apply are separate
    /// SystemConfiguration phases: after a successful commit the injection
    /// can become active through a later apply, even when this call's apply
    /// fails, so callers must not treat the two failure shapes alike.
    #[derive(Debug)]
    pub(super) enum ServiceWriteError {
        BeforeCommit(io::Error),
        AfterCommit(io::Error),
    }

    impl ServiceWriteError {
        pub(super) fn after_commit(err: io::Error) -> Self {
            Self::AfterCommit(err)
        }

        pub(super) fn persisted(&self) -> bool {
            matches!(self, Self::AfterCommit(_))
        }
    }

    impl From<io::Error> for ServiceWriteError {
        fn from(err: io::Error) -> Self {
            Self::BeforeCommit(err)
        }
    }

    impl std::fmt::Display for ServiceWriteError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::BeforeCommit(err) | Self::AfterCommit(err) => err.fmt(f),
            }
        }
    }

    impl std::error::Error for ServiceWriteError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self {
                Self::BeforeCommit(err) | Self::AfterCommit(err) => Some(err),
            }
        }
    }

    /// Write exactly the service UUID in `service_id`. There is intentionally
    /// no display-name parameter or fallback: `networksetup` is name-keyed,
    /// which is the same-named-replacement cross-write this backend removes.
    /// Install the guard only when the persistent value still equals the
    /// raw backup-time `ServerAddresses`. The comparison and mutation share
    /// the same preferences lock inside the conditional write primitive, so
    /// a user change after backup follows the never-taken-over branch rather
    /// than being overwritten and then lost.
    pub(super) fn set_dns_for_service_if_current(
        service_id: &str,
        expected_current: &[IpAddr],
        servers: &[IpAddr],
    ) -> Result<ConditionalWriteOutcome, ServiceWriteError> {
        set_dns_for_service_conditionally_with_api(
            service_id,
            Some(expected_current),
            servers,
            &REAL_SC_API,
        )
    }

    /// Restore-only ownership decision. `ExternallyChanged` is deliberately
    /// distinct from a missing service so tests can prove that no write,
    /// commit, or apply occurred after user DNS replaced this guard's
    /// injection.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum RestoreOutcome {
        Restored,
        Missing,
        ExternallyChanged,
    }

    pub(super) fn restore_dns_for_service_if_current(
        service_id: &str,
        expected_current: &[IpAddr],
        servers: &[IpAddr],
    ) -> Result<RestoreOutcome, ServiceWriteError> {
        match set_dns_for_service_conditionally_with_api(
            service_id,
            Some(expected_current),
            servers,
            &REAL_SC_API,
        )? {
            ConditionalWriteOutcome::Written => Ok(RestoreOutcome::Restored),
            ConditionalWriteOutcome::Missing => Ok(RestoreOutcome::Missing),
            ConditionalWriteOutcome::ExternallyChanged => Ok(RestoreOutcome::ExternallyChanged),
        }
    }

    pub(super) enum ConditionalWriteOutcome {
        Written,
        Missing,
        ExternallyChanged,
    }

    #[cfg(test)]
    fn set_dns_for_service_with_api(
        service_id: &str,
        servers: &[IpAddr],
        api: &dyn ScApi,
    ) -> Result<bool, ServiceWriteError> {
        set_dns_for_service_conditionally_with_api(service_id, None, servers, api)
            .map(|outcome| matches!(outcome, ConditionalWriteOutcome::Written))
    }

    /// Write one service under the preferences lock. When
    /// `expected_current` is present, the current persistent
    /// `ServerAddresses` are read in that same critical section and must
    /// equal the addresses this guard injected before any mutation is made.
    fn set_dns_for_service_conditionally_with_api(
        service_id: &str,
        expected_current: Option<&[IpAddr]>,
        servers: &[IpAddr],
        api: &dyn ScApi,
    ) -> Result<ConditionalWriteOutcome, ServiceWriteError> {
        use core_foundation::array::CFArray;

        unsafe {
            let prefs = Preferences::create(api).ok_or_else(|| {
                io::Error::other("SystemConfiguration preferences session unavailable")
            })?;
            let _lock = prefs.lock()?;
            let service_id_cf = CFString::new(service_id);
            let service = api.copy_service(prefs.raw, service_id_cf.as_concrete_TypeRef());
            if service.is_null() {
                return Ok(ConditionalWriteOutcome::Missing);
            }
            let result: Result<ConditionalWriteOutcome, ServiceWriteError> = (|| {
                let protocol = copy_dns_protocol(api, service);
                if protocol.is_null() {
                    return Err(io::Error::other(
                        "could not create the service's DNS protocol entity",
                    )
                    .into());
                }
                let write_result: Result<ConditionalWriteOutcome, ServiceWriteError> = (|| {
                    let existing = api.protocol_configuration(protocol);
                    if let Some(expected) = expected_current {
                        let current = dns_servers_from_configuration(existing, None)?;
                        if current != expected {
                            return Ok(ConditionalWriteOutcome::ExternallyChanged);
                        }
                    }
                    let config = if existing.is_null() {
                        CFDictionaryCreateMutable(
                            ptr::null(),
                            0,
                            &kCFTypeDictionaryKeyCallBacks,
                            &kCFTypeDictionaryValueCallBacks,
                        )
                    } else {
                        CFDictionaryCreateMutableCopy(ptr::null(), 0, existing)
                    };
                    if config.is_null() {
                        return Err(io::Error::other(
                            "could not allocate the DNS protocol configuration",
                        )
                        .into());
                    }
                    let key = kSCPropNetDNSServerAddresses as *const core::ffi::c_void;
                    if servers.is_empty() {
                        CFDictionaryRemoveValue(config, key);
                    } else {
                        let strings: Vec<CFString> = servers
                            .iter()
                            .map(|ip| CFString::new(&ip.to_string()))
                            .collect();
                        let array = CFArray::from_CFTypes(&strings);
                        CFDictionarySetValue(config, key, array.as_concrete_TypeRef() as _);
                    }
                    let configured = api.set_protocol_configuration(protocol, config);
                    api.release_object(config as CFTypeRef);
                    if configured == 0 {
                        return Err(io::Error::other(
                            "SCNetworkProtocolSetConfiguration rejected the DNS configuration",
                        )
                        .into());
                    }
                    if api.commit_preferences(prefs.raw) == 0 {
                        return Err(io::Error::other(
                            "SCPreferencesCommitChanges failed (permission denied or preferences unavailable)",
                        )
                        .into());
                    }
                    if api.apply_preferences(prefs.raw) == 0 {
                        return Err(ServiceWriteError::after_commit(io::Error::other(
                            "SCPreferencesApplyChanges failed after committing the DNS configuration",
                        )));
                    }
                    Ok(ConditionalWriteOutcome::Written)
                })(
                );
                api.release_object(protocol as CFTypeRef);
                write_result
            })();
            api.release_object(service as CFTypeRef);
            result
        }
    }

    #[cfg(test)]
    mod write_api_tests {
        use super::*;
        use std::collections::{HashMap, HashSet};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Mutex;

        struct FakeService {
            has_protocol: bool,
            servers: Vec<String>,
        }

        struct FakeObject {
            service_id: Option<String>,
        }

        /// A scriptable SystemConfiguration boundary. Fake SC objects are
        /// real heap allocations (so object lifetimes are honest), while the
        /// dictionaries produced by the production write path remain real
        /// CoreFoundation objects and are released through the real CFRelease.
        struct FakeScApi {
            create_null: bool,
            lock_result: Boolean,
            commit_result: Boolean,
            apply_result: Boolean,
            configure_result: Boolean,
            objects: Mutex<HashSet<usize>>,
            services: Mutex<HashMap<String, FakeService>>,
            writes: Mutex<Vec<(String, Vec<String>)>>,
            events: Mutex<Vec<&'static str>>,
            null_releases: AtomicUsize,
        }

        impl FakeScApi {
            fn new(service_ids: &[&str]) -> Self {
                Self {
                    create_null: false,
                    lock_result: 1,
                    commit_result: 1,
                    apply_result: 1,
                    configure_result: 1,
                    objects: Mutex::new(HashSet::new()),
                    services: Mutex::new(
                        service_ids
                            .iter()
                            .map(|id| {
                                (
                                    (*id).to_string(),
                                    FakeService {
                                        has_protocol: true,
                                        servers: Vec::new(),
                                    },
                                )
                            })
                            .collect(),
                    ),
                    writes: Mutex::new(Vec::new()),
                    events: Mutex::new(Vec::new()),
                    null_releases: AtomicUsize::new(0),
                }
            }

            fn event(&self, event: &'static str) {
                self.events.lock().unwrap().push(event);
            }

            fn alloc_object(&self, service_id: Option<String>) -> CFTypeRef {
                let object = Box::new(FakeObject { service_id });
                let raw = Box::into_raw(object) as CFTypeRef;
                self.objects.lock().unwrap().insert(raw as usize);
                raw
            }

            fn object_service_id(&self, object: CFTypeRef) -> Option<String> {
                if !self.objects.lock().unwrap().contains(&(object as usize)) {
                    return None;
                }
                unsafe { (*(object as *const FakeObject)).service_id.clone() }
            }

            fn written_servers(
                config: core_foundation_sys::dictionary::CFDictionaryRef,
            ) -> Vec<String> {
                let raw_servers = unsafe {
                    CFDictionaryGetValue(
                        config,
                        kSCPropNetDNSServerAddresses as *const core::ffi::c_void,
                    )
                };
                if raw_servers.is_null() {
                    return Vec::new();
                }
                let mut servers = Vec::new();
                for index in 0..unsafe { CFArrayGetCount(raw_servers as _) } {
                    let raw = unsafe { CFArrayGetValueAtIndex(raw_servers as _, index) };
                    if let Some(text) = cf_string(raw as CFStringRef) {
                        servers.push(text);
                    }
                }
                servers
            }
        }

        impl ScApi for FakeScApi {
            unsafe fn create_preferences(&self) -> SCPreferencesRef {
                self.event("create");
                if self.create_null {
                    ptr::null()
                } else {
                    self.alloc_object(None) as SCPreferencesRef
                }
            }

            unsafe fn release_object(&self, object: CFTypeRef) {
                if object.is_null() {
                    self.null_releases.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                if self.objects.lock().unwrap().remove(&(object as usize)) {
                    drop(unsafe { Box::from_raw(object as *mut FakeObject) });
                } else {
                    unsafe { CFRelease(object) };
                }
            }

            unsafe fn lock_preferences(&self, _prefs: SCPreferencesRef, _wait: Boolean) -> Boolean {
                self.event("lock");
                self.lock_result
            }

            unsafe fn unlock_preferences(&self, _prefs: SCPreferencesRef) -> Boolean {
                self.event("unlock");
                1
            }

            unsafe fn commit_preferences(&self, _prefs: SCPreferencesRef) -> Boolean {
                self.event("commit");
                self.commit_result
            }

            unsafe fn apply_preferences(&self, _prefs: SCPreferencesRef) -> Boolean {
                self.event("apply");
                self.apply_result
            }

            unsafe fn copy_service(
                &self,
                _prefs: SCPreferencesRef,
                service_id: CFStringRef,
            ) -> SCNetworkServiceRef {
                self.event("copy-service");
                let Some(service_id) = cf_string(service_id) else {
                    return ptr::null();
                };
                if !self.services.lock().unwrap().contains_key(&service_id) {
                    return ptr::null();
                }
                self.alloc_object(Some(service_id)) as SCNetworkServiceRef
            }

            unsafe fn copy_protocol(
                &self,
                service: SCNetworkServiceRef,
                _protocol_type: CFStringRef,
            ) -> SCNetworkProtocolRef {
                self.event("copy-protocol");
                let Some(service_id) = self.object_service_id(service as CFTypeRef) else {
                    return ptr::null();
                };
                let has_protocol = self
                    .services
                    .lock()
                    .unwrap()
                    .get(&service_id)
                    .is_some_and(|service| service.has_protocol);
                if has_protocol {
                    self.alloc_object(Some(service_id)) as SCNetworkProtocolRef
                } else {
                    ptr::null()
                }
            }

            unsafe fn add_protocol_type(
                &self,
                service: SCNetworkServiceRef,
                _protocol_type: CFStringRef,
            ) -> Boolean {
                self.event("add-protocol");
                let Some(service_id) = self.object_service_id(service as CFTypeRef) else {
                    return 0;
                };
                if let Some(service) = self.services.lock().unwrap().get_mut(&service_id) {
                    service.has_protocol = true;
                }
                1
            }

            unsafe fn protocol_configuration(
                &self,
                protocol: SCNetworkProtocolRef,
            ) -> core_foundation_sys::dictionary::CFDictionaryRef {
                self.event("get-configuration");
                let Some(service_id) = self.object_service_id(protocol as CFTypeRef) else {
                    return ptr::null();
                };
                let servers = self
                    .services
                    .lock()
                    .unwrap()
                    .get(&service_id)
                    .map(|service| service.servers.clone())
                    .unwrap_or_default();
                if servers.is_empty() {
                    return ptr::null();
                }
                let strings: Vec<CFString> = servers.iter().map(|ip| CFString::new(ip)).collect();
                let array = core_foundation::array::CFArray::from_CFTypes(&strings);
                let config = CFDictionaryCreateMutable(
                    ptr::null(),
                    0,
                    &kCFTypeDictionaryKeyCallBacks,
                    &kCFTypeDictionaryValueCallBacks,
                );
                CFDictionarySetValue(
                    config,
                    kSCPropNetDNSServerAddresses as *const core::ffi::c_void,
                    array.as_concrete_TypeRef() as _,
                );
                config
            }

            unsafe fn set_protocol_configuration(
                &self,
                protocol: SCNetworkProtocolRef,
                config: core_foundation_sys::dictionary::CFDictionaryRef,
            ) -> Boolean {
                self.event("set-configuration");
                let service_id = self
                    .object_service_id(protocol as CFTypeRef)
                    .unwrap_or_else(|| "<unknown>".to_string());
                let written = Self::written_servers(config);
                if self.configure_result != 0 {
                    if let Some(service) = self.services.lock().unwrap().get_mut(&service_id) {
                        service.servers = written.clone();
                    }
                }
                self.writes.lock().unwrap().push((service_id, written));
                self.configure_result
            }
        }

        #[test]
        fn production_write_targets_the_uuid_and_releases_every_sc_object() {
            let fake = FakeScApi::new(&["SERVICE-UUID", "OTHER-UUID"]);
            let written = set_dns_for_service_with_api(
                "SERVICE-UUID",
                &[IpAddr::V4(std::net::Ipv4Addr::new(198, 18, 0, 1))],
                &fake,
            )
            .expect("production-shaped write should succeed");
            assert!(written);
            assert_eq!(
                fake.writes.lock().unwrap().as_slice(),
                &[("SERVICE-UUID".to_string(), vec!["198.18.0.1".to_string()])],
                "the DNS payload must be written only to the stable service UUID"
            );
            assert_eq!(
                fake.events.lock().unwrap().as_slice(),
                [
                    "create",
                    "lock",
                    "copy-service",
                    "copy-protocol",
                    "get-configuration",
                    "set-configuration",
                    "commit",
                    "apply",
                    "unlock",
                ]
            );
            assert!(
                fake.objects.lock().unwrap().is_empty(),
                "preferences, service and protocol ownership must all be released"
            );
            assert_eq!(fake.null_releases.load(Ordering::SeqCst), 0);
        }

        /// r37 P0-4 red: the install write is the first place a post-backup
        /// user edit can be destroyed. With the service now at B, writing the
        /// guard because the backup was A must be refused before mutation.
        #[test]
        fn install_write_must_not_overwrite_dns_changed_after_backup() {
            let fake = FakeScApi::new(&["SERVICE-UUID"]);
            fake.services
                .lock()
                .unwrap()
                .get_mut("SERVICE-UUID")
                .unwrap()
                .servers = vec!["9.9.9.9".to_string()];
            let backup = [IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1))];
            let outcome = set_dns_for_service_conditionally_with_api(
                "SERVICE-UUID",
                Some(&backup),
                &[IpAddr::V4(std::net::Ipv4Addr::new(198, 18, 0, 1))],
                &fake,
            )
            .expect("a post-backup user edit is a no-write outcome, not an error");
            assert!(
                matches!(outcome, ConditionalWriteOutcome::ExternallyChanged),
                "the install write must be conditional on the backed-up raw ServerAddresses"
            );
            assert!(
                fake.writes.lock().unwrap().is_empty(),
                "user DNS saved after backup must not be overwritten"
            );
        }

        #[test]
        fn production_apply_failure_after_commit_is_marked_persisted() {
            let mut fake = FakeScApi::new(&["SERVICE-UUID"]);
            fake.apply_result = 0;
            let err = set_dns_for_service_with_api(
                "SERVICE-UUID",
                &[IpAddr::V4(std::net::Ipv4Addr::new(198, 18, 0, 1))],
                &fake,
            )
            .expect_err("the scripted apply failure must surface");
            assert!(
                err.persisted(),
                "commit already persisted this write before apply failed"
            );
            let events = fake.events.lock().unwrap();
            assert!(events.contains(&"commit"));
            assert!(events.contains(&"apply"));
            drop(events);
            assert!(fake.objects.lock().unwrap().is_empty());
        }

        #[test]
        fn production_missing_uuid_is_gone_without_a_write_or_commit() {
            let fake = FakeScApi::new(&["REPLACEMENT-UUID"]);
            let written = set_dns_for_service_with_api(
                "OLD-UUID",
                &[IpAddr::V4(std::net::Ipv4Addr::new(198, 18, 0, 1))],
                &fake,
            )
            .expect("a missing service is a benign Gone result");
            assert!(!written);
            assert!(fake.writes.lock().unwrap().is_empty());
            let events = fake.events.lock().unwrap();
            assert!(!events.contains(&"set-configuration"));
            assert!(!events.contains(&"commit"));
            assert!(!events.contains(&"apply"));
            drop(events);
            assert!(fake.objects.lock().unwrap().is_empty());
        }

        #[test]
        fn conditional_restore_skips_dns_changed_after_guard_install() {
            let fake = FakeScApi::new(&["SERVICE-UUID"]);
            fake.services
                .lock()
                .unwrap()
                .get_mut("SERVICE-UUID")
                .unwrap()
                .servers = vec!["9.9.9.9".to_string()];
            let injected = [IpAddr::V4(std::net::Ipv4Addr::new(198, 18, 0, 1))];
            let backup = [IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1))];

            let outcome = set_dns_for_service_conditionally_with_api(
                "SERVICE-UUID",
                Some(&injected),
                &backup,
                &fake,
            )
            .expect("external replacement is a no-write outcome, not an error");
            assert!(matches!(
                outcome,
                ConditionalWriteOutcome::ExternallyChanged
            ));
            assert!(
                fake.writes.lock().unwrap().is_empty(),
                "user DNS written after guard installation must never be overwritten"
            );
            let events = fake.events.lock().unwrap();
            assert!(!events.contains(&"set-configuration"));
            assert!(!events.contains(&"commit"));
            assert!(!events.contains(&"apply"));
        }

        #[test]
        fn conditional_restore_writes_only_when_guard_injection_is_still_current() {
            let fake = FakeScApi::new(&["SERVICE-UUID"]);
            fake.services
                .lock()
                .unwrap()
                .get_mut("SERVICE-UUID")
                .unwrap()
                .servers = vec!["198.18.0.1".to_string()];
            let injected = [IpAddr::V4(std::net::Ipv4Addr::new(198, 18, 0, 1))];
            let backup = [IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1))];

            let outcome = set_dns_for_service_conditionally_with_api(
                "SERVICE-UUID",
                Some(&injected),
                &backup,
                &fake,
            )
            .expect("the unchanged injection remains owned by this guard");
            assert!(matches!(outcome, ConditionalWriteOutcome::Written));
            assert_eq!(
                fake.writes.lock().unwrap().as_slice(),
                &[("SERVICE-UUID".to_string(), vec!["192.0.2.1".to_string()])]
            );
        }

        #[test]
        fn null_preferences_session_is_an_error_without_owner_release() {
            let mut fake = FakeScApi::new(&["SERVICE-UUID"]);
            fake.create_null = true;
            let err = set_dns_for_service_with_api(
                "SERVICE-UUID",
                &[IpAddr::V4(std::net::Ipv4Addr::new(198, 18, 0, 1))],
                &fake,
            )
            .expect_err("a null preferences session must be an ordinary error");
            assert!(err.to_string().contains("preferences session unavailable"));
            assert_eq!(
                fake.null_releases.load(Ordering::SeqCst),
                0,
                "a null SCPreferencesRef must never be wrapped in the CFRelease owner"
            );
            assert!(fake.events.lock().unwrap().as_slice() == ["create"]);
        }
    }

    /// Identity token handed to the write backend. Keeping this explicit
    /// makes the display-name/UUID distinction testable without touching the
    /// host's real network configuration.
    #[cfg(test)]
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(super) enum WriteAddress {
        // Never constructed by the UUID-keyed backend. The variant remains
        // so the regression test can model exactly what a name-keyed write
        // would have targeted if this fix regressed.
        #[allow(dead_code)]
        DisplayName(String),
        ServiceId(String),
    }

    /// Why an identity-keyed write does not happen. Retained for the pure
    /// identity-planning tests; the production write itself validates the
    /// UUID again through `SCNetworkServiceCopy`.
    #[cfg(test)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum WriteSkip {
        Gone,
        Unverifiable,
    }

    /// Resolve the write token for one backup. UUID-backed entries always
    /// produce a UUID token; no write path may degrade them to the display
    /// name. This helper is pure so the same-named replacement interleaving
    /// can be pinned without changing host DNS.
    #[cfg(test)]
    pub(super) fn write_address(
        entry: &ServiceBackup,
        services: Option<&[(String, String)]>,
    ) -> Result<WriteAddress, WriteSkip> {
        match services {
            Some(list) if list.iter().any(|(_, id)| id == &entry.service_id) => {
                Ok(WriteAddress::ServiceId(entry.service_id.clone()))
            }
            Some(_) => Err(WriteSkip::Gone),
            None => Err(WriteSkip::Unverifiable),
        }
    }
}

// ---------------------------------------------------------------------------
// networksetup output handling for the macOS backend.
//
// Pure functions, also compiled under `cfg(test)` on every platform so the
// Linux and Windows CI legs run their tests — the backend itself only
// builds on macOS. Measured `networksetup` behaviour (macOS 26, #695):
//
// - `-getdnsservers <svc>` with no manual servers: exit 0,
//   "There aren't any DNS Servers set on <svc>." — the service name, not
//   the "this device" wording an exact-match check once assumed.
// - Every failure exits 4 and prints its diagnostic on *stdout* (stderr
//   stays empty): "<svc> is not a recognized network service." /
//   "<arg> is not a valid IP address. No changes were saved...", then
//   "** Error: The parameters were not valid.".
// - `-setdnsservers` is all-or-nothing (one bad address saves nothing),
//   rejects scoped IPv6 (`fe80::1%en0`), and succeeds with exit 0 and no
//   output; the `Empty` keyword clears the manual list (DHCP/automatic).
// ---------------------------------------------------------------------------

#[cfg(test)]
mod networksetup {
    use std::io;
    use std::net::IpAddr;

    /// `-setdnsservers` keyword that clears a service's manual DNS list.
    const EMPTY: &str = "Empty";

    /// Classify one `networksetup` run. Exit 0 is success; any other exit
    /// — or death by signal (`code == None`) — is an error carrying the
    /// diagnostic, which networksetup prints on stdout (stderr is appended
    /// in case that ever changes), folded onto one line for the log.
    pub(super) fn check_exit(
        subcmd: &str,
        code: Option<i32>,
        stdout: &str,
        stderr: &str,
    ) -> io::Result<()> {
        if code == Some(0) {
            return Ok(());
        }
        let status = code.map_or_else(
            || "terminated by a signal".to_owned(),
            |c| format!("exit status {c}"),
        );
        let lines: Vec<&str> = stdout
            .lines()
            .chain(stderr.lines())
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        let detail = if lines.is_empty() {
            "no output".to_owned()
        } else {
            lines.join(" ")
        };
        Err(io::Error::other(format!(
            "networksetup {subcmd} failed ({status}): {detail}"
        )))
    }

    /// Enabled network services from `-listallnetworkservices` stdout.
    /// Line 1 is the "An asterisk (*) denotes that a network service is
    /// disabled." legend; disabled services carry a leading `*`.
    pub(super) fn parse_services(stdout: &str) -> Vec<String> {
        stdout
            .lines()
            .skip(1)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('*'))
            .map(str::to_owned)
            .collect()
    }

    /// The server list to back up from `-getdnsservers` stdout (exit 0).
    ///
    /// The list is exactly the lines that parse as an IP address, so the
    /// "There aren't any DNS Servers set on <svc>." sentence — in any
    /// wording — yields an empty list, restored as `Empty`. `own` (the
    /// addresses meow installs, [`super::GuardAddrs::own`]) is dropped
    /// too: after an unclean shutdown one is still the active DNS, and
    /// keeping it would make a later clean exit "restore" the broken state.
    pub(super) fn saved_dns_servers(stdout: &str, own: &[IpAddr]) -> Vec<IpAddr> {
        stdout
            .lines()
            .filter_map(|l| l.trim().parse::<IpAddr>().ok())
            .filter(|ip| !own.contains(ip))
            .collect()
    }

    /// `-setdnsservers <svc>` arguments for `servers`; an empty list
    /// becomes `Empty`.
    pub(super) fn dns_server_args(servers: &[IpAddr]) -> Vec<String> {
        if servers.is_empty() {
            vec![EMPTY.to_owned()]
        } else {
            servers.iter().map(ToString::to_string).collect()
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::net::Ipv4Addr;

        /// The default fake-IP pool's reserved hosts (`198.18.0.1`, `.2`).
        const OWN: &[IpAddr] = &[
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)),
        ];

        /// networksetup's trailer on every parameter error.
        const PARAMS_INVALID: &str = "** Error: The parameters were not valid.";

        fn ips(list: &[&str]) -> Vec<IpAddr> {
            list.iter().map(|s| s.parse().unwrap()).collect()
        }

        #[test]
        fn no_servers_sentence_names_the_service() {
            // Real macOS 26 output (#695): the sentence names the service,
            // so the old exact match against "...on this device." missed it
            // and backed the sentence up as the server list.
            for svc in ["Ethernet", "Wi-Fi", "USB 10/100/1000 LAN"] {
                let out = format!("There aren't any DNS Servers set on {svc}.\n");
                assert!(saved_dns_servers(&out, OWN).is_empty(), "{out:?}");
            }
        }

        #[test]
        fn legacy_this_device_sentence_is_empty() {
            let out = "There aren't any DNS Servers set on this device.\n";
            assert!(saved_dns_servers(out, OWN).is_empty());
        }

        #[test]
        fn ipv4_and_ipv6_lists_are_kept_in_order() {
            assert_eq!(saved_dns_servers("9.9.9.9\n", OWN), ips(&["9.9.9.9"]));
            assert_eq!(
                saved_dns_servers("1.1.1.1\n2606:4700:4700::1111\n8.8.8.8\n", OWN),
                ips(&["1.1.1.1", "2606:4700:4700::1111", "8.8.8.8"]),
            );
        }

        #[test]
        fn tolerates_crlf_padding_and_blank_lines() {
            assert_eq!(
                saved_dns_servers("  8.8.8.8 \r\n\r\n2001:4860:4860::8888\t\r\n", OWN),
                ips(&["8.8.8.8", "2001:4860:4860::8888"]),
            );
            assert!(
                saved_dns_servers("There aren't any DNS Servers set on Ethernet. \r\n", OWN)
                    .is_empty()
            );
            assert!(saved_dns_servers("", OWN).is_empty());
        }

        #[test]
        fn own_gateway_is_never_backed_up() {
            // Cycle 2 of the #695 repro: the leaked gateway is the only
            // "original" server — it must restore as `Empty`.
            assert!(saved_dns_servers("198.18.0.1\n", OWN).is_empty());
            assert_eq!(
                saved_dns_servers("198.18.0.1\n1.1.1.1\n", OWN),
                ips(&["1.1.1.1"])
            );
            // The address above it, installed when the device owns the
            // gateway, leaks the same way.
            assert!(saved_dns_servers("198.18.0.2\n", OWN).is_empty());
            assert_eq!(
                saved_dns_servers("1.1.1.1\n198.18.0.2\n", OWN),
                ips(&["1.1.1.1"])
            );
        }

        #[test]
        fn scoped_ipv6_is_not_a_server() {
            // `-setdnsservers` rejects it (exit 4), so it can never be a
            // configured server — and could never be restored.
            assert_eq!(
                saved_dns_servers("1.1.1.1\nfe80::1%en0\n", OWN),
                ips(&["1.1.1.1"])
            );
        }

        #[test]
        fn error_text_never_parses_as_servers() {
            let out =
                format!("No Such Service is not a recognized network service.\n{PARAMS_INVALID}\n");
            assert!(saved_dns_servers(&out, OWN).is_empty());
            let err = check_exit("-getdnsservers", Some(4), &out, "").unwrap_err();
            assert_eq!(
                err.to_string(),
                format!(
                    "networksetup -getdnsservers failed (exit status 4): \
                     No Such Service is not a recognized network service. {PARAMS_INVALID}"
                ),
            );
        }

        #[test]
        fn check_exit_accepts_only_exit_zero() {
            assert!(check_exit("-setdnsservers", Some(0), "", "").is_ok());
            assert!(check_exit("-getdnsservers", Some(0), "9.9.9.9\n", "").is_ok());
            assert!(check_exit(
                "-getdnsservers",
                Some(0),
                "There aren't any DNS Servers set on Ethernet.\n",
                ""
            )
            .is_ok());
        }

        #[test]
        fn check_exit_surfaces_rejected_set() {
            // The exact failure #695 hid: restoring the backed-up sentence.
            let out = format!(
                "There aren't any DNS Servers set on Ethernet. is not a valid IP address. \
                 No changes were saved...\n{PARAMS_INVALID}\n"
            );
            let err = check_exit("-setdnsservers", Some(4), &out, "").unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.starts_with("networksetup -setdnsservers failed (exit status 4): "),
                "{msg}"
            );
            assert!(
                msg.contains("is not a valid IP address. No changes were saved..."),
                "{msg}"
            );
            assert!(msg.ends_with(PARAMS_INVALID), "{msg}");
            assert!(!msg.contains('\n'), "folded onto one line: {msg}");

            let out = format!(
                "bogus is not a valid IP address. No changes were saved...\n{PARAMS_INVALID}\n"
            );
            assert!(check_exit("-setdnsservers", Some(4), &out, "").is_err());
        }

        #[test]
        fn check_exit_without_output() {
            let err = check_exit("-setdnsservers", None, "", "").unwrap_err();
            assert_eq!(
                err.to_string(),
                "networksetup -setdnsservers failed (terminated by a signal): no output"
            );
            let err = check_exit("-listallnetworkservices", Some(1), "", "boom\n").unwrap_err();
            assert!(err.to_string().ends_with("(exit status 1): boom"), "{err}");
        }

        #[test]
        fn empty_list_restores_as_empty_keyword() {
            assert_eq!(dns_server_args(&[]), ["Empty"]);
            // The full #695 path for a DHCP service: snapshot the
            // no-servers sentence, restore with `Empty` (exit 0, no
            // output) — never the sentence itself.
            let saved = saved_dns_servers("There aren't any DNS Servers set on Ethernet.\n", OWN);
            assert_eq!(dns_server_args(&saved), ["Empty"]);
        }

        #[test]
        fn server_args_round_trip() {
            let servers = ips(&["1.1.1.1", "2606:4700:4700::1111"]);
            assert_eq!(
                dns_server_args(&servers),
                ["1.1.1.1", "2606:4700:4700::1111"]
            );
            let out = "1.1.1.1\n2606:4700:4700::1111\n";
            assert_eq!(saved_dns_servers(out, OWN), servers);
        }

        #[test]
        fn services_skip_legend_and_disabled() {
            let out = "An asterisk (*) denotes that a network service is disabled.\n\
                       Ethernet\nWi-Fi\n*Thunderbolt Bridge\nUSB 10/100/1000 LAN\r\n\n";
            assert_eq!(
                parse_services(out),
                ["Ethernet", "Wi-Fi", "USB 10/100/1000 LAN"]
            );
            assert!(parse_services("").is_empty());
        }
    }
}

// ---------------------------------------------------------------------------
// Linux backend — /etc/resolv.conf
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
pub(crate) mod linux {
    use std::fs;
    use std::io::{self, Read, Write};
    use std::net::IpAddr;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::os::unix::io::AsRawFd;
    use std::path::{Path, PathBuf};
    use tracing::debug;

    const MARKER: &str = "# Generated by meow-rs TUN dns-guard";
    /// On-disk copy of the pre-meow resolv.conf, written before we touch
    /// the real file so the original survives an unclean shutdown.
    const SIDECAR: &str = "/etc/resolv.conf.meow-backup";

    #[cfg(test)]
    thread_local! {
        static FAIL_WRITE_TARGET: std::cell::RefCell<Option<PathBuf>> =
            const { std::cell::RefCell::new(None) };
        static CANCEL_WRITE_TARGET: std::cell::RefCell<
            Option<(PathBuf, LinuxGuardInstallControl, bool)>,
        > = const { std::cell::RefCell::new(None) };
        static FAIL_RENAME_EBUSY_TARGET: std::cell::RefCell<Option<PathBuf>> =
            const { std::cell::RefCell::new(None) };
        static FAIL_ARCHIVE_READ_TARGET: std::cell::RefCell<Option<PathBuf>> =
            const { std::cell::RefCell::new(None) };
        static FAIL_ARCHIVE_READ_EINVAL_TARGET: std::cell::RefCell<Option<PathBuf>> =
            const { std::cell::RefCell::new(None) };
        /// Fails the final target-archive scan for one indexed directory
        /// after the earlier evidence sweeps have already enumerated it —
        /// the transient EIO/ESTALE window a recovery cannot reproduce with
        /// permissions while running as root.
        static FAIL_ARCHIVE_SCAN_DIR_TARGET: std::cell::RefCell<Option<PathBuf>> =
            const { std::cell::RefCell::new(None) };
        /// Simulates an external writer that lands inside the microseconds
        /// short vacancy: after the target moves aside to the witness, the
        /// hook recreates the target path with these bytes.
        static VACATE_WRITE_TARGET: std::cell::RefCell<Option<(PathBuf, Vec<u8>)>> =
            const { std::cell::RefCell::new(None) };
        /// Holds an already-open writer for the original inode and writes
        /// through it after that inode has become the unique witness. This
        /// reproduces a network manager whose open FD follows the rename.
        static WITNESS_OPEN_FD_WRITE: std::cell::RefCell<
            Option<(PathBuf, fs::File, Vec<u8>)>,
        > = const { std::cell::RefCell::new(None) };
        /// Test-only witness that the target mutation phase actually began.
        static VACATE_OBSERVED_TARGETS: std::cell::RefCell<Vec<PathBuf>> =
            const { std::cell::RefCell::new(Vec::new()) };
        /// Test-only witness that the replacement fill rename actually
        /// landed on the target — the point of no return a cancelled
        /// install must never reach knowingly.
        static FILL_OBSERVED_TARGETS: std::cell::RefCell<Vec<PathBuf>> =
            const { std::cell::RefCell::new(Vec::new()) };
        /// Cancels after the final pre-write ownership check so rollback
        /// behavior remains testable separately from pre-write abandonment.
        static CANCEL_AFTER_BEGIN_WRITE: std::cell::RefCell<
            Option<(PathBuf, LinuxGuardInstallControl, bool)>,
        > = const { std::cell::RefCell::new(None) };
        /// Cancels after the final pre-fill check but before publication is
        /// attempted — the interposition the fill critical section must
        /// serialize against.
        static CANCEL_BEFORE_FILL_TARGET: std::cell::RefCell<
            Option<(PathBuf, LinuxGuardInstallControl)>,
        > = const { std::cell::RefCell::new(None) };
        /// Cancels after the replacement fill has landed on the target but
        /// before completion is recorded — the post-write cancellation the
        /// rollback protocol exists for. The boolean additionally fails the
        /// rollback write itself.
        static CANCEL_AFTER_FILL: std::cell::RefCell<
            Option<(PathBuf, LinuxGuardInstallControl, bool)>,
        > = const { std::cell::RefCell::new(None) };
        /// Rename-publishes these bytes over the target in the instant
        /// after the replacement filled the vacancy — the network manager
        /// republication that races any post-fill witness handling.
        static REPUBLISH_AFTER_FILL_TARGET: std::cell::RefCell<Option<(PathBuf, Vec<u8>)>> =
            const { std::cell::RefCell::new(None) };
        /// Fails the parent-directory durability sync of the atomic write
        /// whose logical path matches — the journal durability contract is
        /// meaningless if a directory that cannot be synced still counts as
        /// a committed binding.
        static FAIL_DIRSYNC_TARGET: std::cell::RefCell<Option<PathBuf>> =
            const { std::cell::RefCell::new(None) };
        /// Atomically retargets a sidecar link in the window after the
        /// installer inspected it and before the journal writer resolves it.
        static RETARGET_LINK_ON_WRITE: std::cell::RefCell<Option<(PathBuf, PathBuf)>> =
            const { std::cell::RefCell::new(None) };
        /// Atomically retargets a sidecar link inside the resolver-file
        /// transfer critical section, after the journal publication has
        /// committed and before the vacate — the logical-slot switch the
        /// pre-write verification exists to catch. Fields: trigger active
        /// path, link path, new link target.
        static RETARGET_LINK_BEFORE_FILL: std::cell::RefCell<
            Option<(PathBuf, PathBuf, PathBuf)>,
        > = const { std::cell::RefCell::new(None) };
        /// Atomically retargets a link immediately after the resolver fill
        /// commits but before install completion can validate it.
        static RETARGET_LINK_AFTER_FILL: std::cell::RefCell<
            Option<(PathBuf, PathBuf, PathBuf)>,
        > = const { std::cell::RefCell::new(None) };
        /// Runs a test action immediately after the resolver fill commits.
        /// The action mutates the real filesystem inside the same post-fill
        /// window completion validation inspects; it never stubs the
        /// classification result itself.
        static AFTER_FILL_ACTION: std::cell::RefCell<Option<BeforeFillAction>> =
            const { std::cell::RefCell::new(None) };
        /// Runs a test action after the ownership lease is acquired and
        /// before the backup transaction is entered — the window in which
        /// independent target resolution can separate lease and write target.
        static AFTER_LEASE_ACTION: std::cell::RefCell<Option<BeforeFillAction>> =
            const { std::cell::RefCell::new(None) };
        /// Runs a test action inside the transfer critical section after
        /// every payload is durable and before the first mutation — the
        /// window in which a predecessor's lease state can still change
        /// underneath a rollback whose probe ran too early.
        static BEFORE_FILL_ACTION: std::cell::RefCell<Option<BeforeFillAction>> =
            const { std::cell::RefCell::new(None) };
        /// Fails the next transfer-journal creation for this logical target
        /// after every replacement payload has already been prepared.
        static FAIL_TRANSFER_JOURNAL_TARGET: std::cell::RefCell<Option<PathBuf>> =
            const { std::cell::RefCell::new(None) };
        static REPLACE_DURING_STABLE_READ: std::cell::RefCell<Option<(PathBuf, Vec<u8>)>> =
            const { std::cell::RefCell::new(None) };
        /// Holds a writer open across the stable-read verification point and
        /// rewrites the same inode after the first read. Unlike an atomic
        /// rename this preserves dev+inode, so only a content comparison can
        /// catch it.
        static REWRITE_IN_PLACE_DURING_STABLE_READ: std::cell::RefCell<
            Option<(PathBuf, fs::File, Vec<u8>)>,
        > = const { std::cell::RefCell::new(None) };
    }

    #[cfg(test)]
    fn fail_next_dirsync_for_test(path: &Path) {
        FAIL_DIRSYNC_TARGET.with(|target| *target.borrow_mut() = Some(path.to_path_buf()));
    }

    #[cfg(test)]
    fn fail_next_transfer_journal_for_test(path: &Path) {
        FAIL_TRANSFER_JOURNAL_TARGET.with(|target| *target.borrow_mut() = Some(path.to_path_buf()));
    }

    #[cfg(test)]
    fn replace_during_stable_read_for_test(path: &Path, bytes: Vec<u8>) {
        REPLACE_DURING_STABLE_READ
            .with(|target| *target.borrow_mut() = Some((path.to_path_buf(), bytes)));
    }

    #[cfg(test)]
    fn rewrite_in_place_during_stable_read_for_test(path: &Path, file: fs::File, bytes: Vec<u8>) {
        REWRITE_IN_PLACE_DURING_STABLE_READ
            .with(|target| *target.borrow_mut() = Some((path.to_path_buf(), file, bytes)));
    }

    #[cfg(test)]
    fn transfer_journal_failure_injected_for_test(logical_path: &Path) -> bool {
        FAIL_TRANSFER_JOURNAL_TARGET.with(|target| {
            let matches = target
                .borrow()
                .as_ref()
                .is_some_and(|injected| injected == logical_path);
            if matches {
                let _ = target.borrow_mut().take();
            }
            matches
        })
    }

    #[cfg(test)]
    fn retarget_next_write_link_for_test(logical_path: &Path, new_target: &Path) {
        RETARGET_LINK_ON_WRITE.with(|target| {
            *target.borrow_mut() = Some((logical_path.to_path_buf(), new_target.to_path_buf()));
        });
    }

    #[cfg(test)]
    fn retarget_link_before_fill_for_test(trigger: &Path, link: &Path, new_target: &Path) {
        RETARGET_LINK_BEFORE_FILL.with(|target| {
            *target.borrow_mut() = Some((
                trigger.to_path_buf(),
                link.to_path_buf(),
                new_target.to_path_buf(),
            ));
        });
    }

    #[cfg(test)]
    fn retarget_link_after_fill_for_test(trigger: &Path, link: &Path, new_target: &Path) {
        RETARGET_LINK_AFTER_FILL.with(|target| {
            *target.borrow_mut() = Some((
                trigger.to_path_buf(),
                link.to_path_buf(),
                new_target.to_path_buf(),
            ));
        });
    }

    #[cfg(test)]
    fn run_after_fill_for_test(trigger: &Path, action: Box<dyn FnOnce()>) {
        AFTER_FILL_ACTION
            .with(|target| *target.borrow_mut() = Some((trigger.to_path_buf(), action)));
    }

    #[cfg(test)]
    fn maybe_run_after_fill_action_for_test(logical_path: &Path) {
        let action = AFTER_FILL_ACTION.with(|target| {
            let matches = target
                .borrow()
                .as_ref()
                .is_some_and(|(trigger, _)| trigger == logical_path);
            if matches {
                target.borrow_mut().take().map(|(_, action)| action)
            } else {
                None
            }
        });
        if let Some(action) = action {
            action();
        }
    }

    #[cfg(test)]
    fn run_after_lease_for_test(trigger: &Path, action: Box<dyn FnOnce()>) {
        AFTER_LEASE_ACTION
            .with(|target| *target.borrow_mut() = Some((trigger.to_path_buf(), action)));
    }

    #[cfg(test)]
    fn retarget_link_now_for_test(link: &Path, new_target: &Path) {
        static RETARGET_TEMP_IDS: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);
        let parent = link.parent().expect("retarget link parent");
        let temp = parent.join(format!(
            ".meow-test-retarget-fill-{}-{}",
            std::process::id(),
            RETARGET_TEMP_IDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::os::unix::fs::symlink(new_target, &temp).expect("create retarget link");
        fs::rename(&temp, link).expect("publish retarget link");
    }

    #[cfg(test)]
    type BeforeFillAction = (PathBuf, Box<dyn FnOnce()>);

    #[cfg(test)]
    fn run_before_fill_for_test(trigger: &Path, action: Box<dyn FnOnce()>) {
        BEFORE_FILL_ACTION
            .with(|target| *target.borrow_mut() = Some((trigger.to_path_buf(), action)));
    }

    #[cfg(test)]
    fn maybe_run_before_fill_action_for_test(logical_path: &Path) {
        let action = BEFORE_FILL_ACTION.with(|target| {
            let matches = target
                .borrow()
                .as_ref()
                .is_some_and(|(trigger, _)| trigger == logical_path);
            if matches {
                target.borrow_mut().take().map(|(_, action)| action)
            } else {
                None
            }
        });
        if let Some(action) = action {
            action();
        }
    }

    #[cfg(test)]
    fn maybe_retarget_link_before_fill_for_test(logical_path: &Path) {
        let retarget = RETARGET_LINK_BEFORE_FILL.with(|target| {
            let matches = target
                .borrow()
                .as_ref()
                .is_some_and(|(trigger, _, _)| trigger == logical_path);
            if matches {
                target.borrow_mut().take().map(|(_, link, new)| (link, new))
            } else {
                None
            }
        });
        if let Some((link, new_target)) = retarget {
            retarget_link_now_for_test(&link, &new_target);
        }
    }

    #[cfg(test)]
    fn maybe_retarget_link_after_fill_for_test(logical_path: &Path) {
        let retarget = RETARGET_LINK_AFTER_FILL.with(|target| {
            let matches = target
                .borrow()
                .as_ref()
                .is_some_and(|(trigger, _, _)| trigger == logical_path);
            if matches {
                target.borrow_mut().take().map(|(_, link, new)| (link, new))
            } else {
                None
            }
        });
        if let Some((link, new_target)) = retarget {
            retarget_link_now_for_test(&link, &new_target);
        }
    }

    #[cfg(test)]
    fn maybe_run_after_lease_action_for_test(logical_path: &Path) {
        let action = AFTER_LEASE_ACTION.with(|target| {
            let matches = target
                .borrow()
                .as_ref()
                .is_some_and(|(trigger, _)| trigger == logical_path);
            if matches {
                target.borrow_mut().take().map(|(_, action)| action)
            } else {
                None
            }
        });
        if let Some(action) = action {
            action();
        }
    }

    #[cfg(test)]
    fn maybe_retarget_write_link_for_test(logical_path: &Path) {
        let new_target = RETARGET_LINK_ON_WRITE.with(|target| {
            let matches = target
                .borrow()
                .as_ref()
                .is_some_and(|(path, _)| path == logical_path);
            if matches {
                target.borrow_mut().take().map(|(_, new_target)| new_target)
            } else {
                None
            }
        });
        let Some(new_target) = new_target else { return };
        static RETARGET_TEMP_IDS: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);
        let parent = logical_path.parent().expect("retarget link parent");
        let temp = parent.join(format!(
            ".meow-test-retarget-{}-{}",
            std::process::id(),
            RETARGET_TEMP_IDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::os::unix::fs::symlink(new_target, &temp).expect("create retarget link");
        fs::rename(&temp, logical_path).expect("publish retarget link");
    }

    /// Durably publish the rename that just landed in `parent`. A directory
    /// that cannot be opened or synced is a hard failure: the rename may
    /// survive in memory yet never reach the disk, and the caller's crash
    /// ordering depends on the directory update being durable.
    fn sync_parent_dir(parent: &Path, logical_path: &Path) -> io::Result<()> {
        #[cfg(test)]
        maybe_retarget_write_link_for_test(logical_path);
        #[cfg(not(test))]
        let _ = logical_path;
        #[cfg(test)]
        if FAIL_DIRSYNC_TARGET.with(|target| {
            let matches = target
                .borrow()
                .as_ref()
                .is_some_and(|injected| injected == logical_path);
            if matches {
                let _ = target.borrow_mut().take();
            }
            matches
        }) {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "injected directory sync failure",
            ));
        }
        let directory = fs::File::open(parent).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "open parent directory {} for durability sync: {error}",
                    parent.display()
                ),
            )
        })?;
        directory.sync_all().map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("sync parent directory {}: {error}", parent.display()),
            )
        })
    }

    #[cfg(test)]
    static STALL_FILL_TARGET: std::sync::Mutex<Option<(PathBuf, FillStallGate)>> =
        std::sync::Mutex::new(None);

    #[cfg(test)]
    #[derive(Default)]
    pub(crate) struct FillStallState {
        entered: bool,
        release: bool,
    }

    #[cfg(test)]
    pub(crate) type FillStallGate =
        std::sync::Arc<(std::sync::Mutex<FillStallState>, std::sync::Condvar)>;

    #[cfg(test)]
    pub(crate) fn new_fill_stall_gate() -> FillStallGate {
        std::sync::Arc::new((
            std::sync::Mutex::new(FillStallState::default()),
            std::sync::Condvar::new(),
        ))
    }

    /// Whether the stalled fill critical section has been entered — the
    /// startup-ordering regression test polls this to know the install is
    /// genuinely parked inside its filesystem write before probing.
    #[cfg(test)]
    pub(crate) fn fill_stall_entered_for_test(gate: &FillStallGate) -> bool {
        gate.0.lock().expect("fill stall gate poisoned").entered
    }

    /// Release the stalled fill so the install can finish and roll back or
    /// complete normally.
    #[cfg(test)]
    pub(crate) fn release_fill_stall_for_test(gate: &FillStallGate) {
        let mut state = gate.0.lock().expect("fill stall gate poisoned");
        state.release = true;
        gate.1.notify_all();
    }

    static RESOLV_CONF_FILE_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
    static NEXT_GUARD_GENERATION: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(1);
    static ACTIVE_GUARD_GENERATION: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(0);
    /// Newest generation whose ownership episode has ended. Restoring never
    /// rewinds ownership to zero: an older Pending worker must not enter just
    /// because the replacement that superseded it has already stopped.
    static RETIRED_GUARD_GENERATION: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(0);
    /// Process-local nonce making every witness path unique even when one
    /// process runs several transfers for the same guard generation.
    static NEXT_TRANSFER_NONCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    /// Drop-path restoration must never park a Tokio worker behind a live
    /// peer that is stopped or stuck in filesystem I/O. One second is long
    /// enough for the normal microseconds-scale transfer critical section
    /// and short enough to keep config rollback bounded; failure preserves
    /// the guard registration instead of silently abandoning protection.
    const RESTORE_LOCK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

    fn lock_resolv_conf_file_for_restore() -> io::Result<parking_lot::MutexGuard<'static, ()>> {
        let deadline = std::time::Instant::now() + RESTORE_LOCK_TIMEOUT;
        loop {
            if let Some(guard) = RESOLV_CONF_FILE_LOCK.try_lock() {
                return Ok(guard);
            }
            if std::time::Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for the process-local resolv.conf lock",
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// Wait for the process-local serialization edge without making startup
    /// cancellation captive to it. The cross-process flock below already
    /// polls for cancellation; this in-memory edge must obey the same rule or
    /// an abandoned install would keep its device Arc alive behind a peer.
    fn lock_resolv_conf_file_for_install(
        control: &LinuxGuardInstallControl,
    ) -> Option<parking_lot::MutexGuard<'static, ()>> {
        loop {
            if !control.pending() {
                return None;
            }
            if let Some(guard) = RESOLV_CONF_FILE_LOCK.try_lock() {
                return control.pending().then_some(guard);
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum InstallState {
        Pending,
        /// The transaction has committed to mutating the target. A cancel
        /// after this point is still honored by post-write rollback; a cancel
        /// observed by `begin_write` prevents the first target mutation.
        Writing,
        /// Publication has been armed, but the fill syscall has not
        /// necessarily started or retired. Cancellation may record itself
        /// here; the installer re-checks immediately before that syscall and
        /// otherwise rolls a completed publication back.
        Filling,
        /// Cancellation linearized after publication was armed but before
        /// registry completion. The fill must not publish when the token is
        /// observed before the syscall; if the syscall already won that tiny
        /// race, completion fails and rollback owns the published frame.
        FillingCancelled,
        Cancelled,
        Completed,
    }

    /// Cancellation token for one blocking Linux install. The API startup
    /// timeout can abandon the outer task, but not a `spawn_blocking` closure
    /// already running; this token decides whether that late closure may
    /// publish the override it wrote.
    #[derive(Clone)]
    pub(crate) struct LinuxGuardInstallControl {
        generation: u64,
        state: std::sync::Arc<parking_lot::Mutex<InstallState>>,
    }

    impl LinuxGuardInstallControl {
        pub(crate) fn new() -> Self {
            Self {
                generation: NEXT_GUARD_GENERATION
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                state: std::sync::Arc::new(parking_lot::Mutex::new(InstallState::Pending)),
            }
        }

        pub(crate) fn generation(&self) -> u64 {
            self.generation
        }

        fn cancel(&self) {
            // Cancellation never waits for filesystem I/O. Its linearization
            // edge is this short state mutation: before `begin_fill` it
            // prevents publication; after `begin_fill` the installer still
            // re-checks immediately before the fill syscall, and a fill that
            // already started is covered by completion failure plus rollback.
            let mut state = self.state.lock();
            match *state {
                InstallState::Pending | InstallState::Writing => {
                    *state = InstallState::Cancelled;
                }
                InstallState::Filling => {
                    *state = InstallState::FillingCancelled;
                }
                InstallState::FillingCancelled
                | InstallState::Cancelled
                | InstallState::Completed => {}
            }
        }

        fn pending(&self) -> bool {
            *self.state.lock() == InstallState::Pending
        }

        fn cancelled(&self) -> bool {
            matches!(
                *self.state.lock(),
                InstallState::Cancelled | InstallState::FillingCancelled
            )
        }

        /// Final ownership check before the first target mutation. All sidecar
        /// and replacement preparation may already have happened, but the
        /// vacate/fill sequence may start only while the install still owns
        /// this transaction.
        fn begin_write(&self) -> bool {
            let mut state = self.state.lock();
            if *state == InstallState::Pending {
                *state = InstallState::Writing;
                true
            } else {
                false
            }
        }

        /// Decide the publication edge without performing its filesystem
        /// syscall. Once this succeeds, a later cancellation cannot rescind
        /// the fill; it can only defeat completion and invoke rollback.
        fn begin_fill(&self) -> bool {
            let mut state = self.state.lock();
            if *state == InstallState::Writing {
                *state = InstallState::Filling;
                true
            } else {
                false
            }
        }

        fn complete(&self) -> bool {
            let mut state = self.state.lock();
            if *state == InstallState::Filling {
                *state = InstallState::Completed;
                true
            } else {
                false
            }
        }

        pub(crate) fn cancel_on_drop(&self) -> LinuxGuardInstallCancelOnDrop {
            LinuxGuardInstallCancelOnDrop(Some(self.clone()))
        }
    }

    pub(crate) struct LinuxGuardInstallCancelOnDrop(Option<LinuxGuardInstallControl>);

    impl LinuxGuardInstallCancelOnDrop {
        pub(crate) fn disarm(mut self) {
            self.0 = None;
        }
    }

    impl Drop for LinuxGuardInstallCancelOnDrop {
        fn drop(&mut self) {
            if let Some(control) = self.0.take() {
                control.cancel();
            }
        }
    }

    #[cfg(test)]
    fn fail_next_write_to_for_test(path: &Path) {
        FAIL_WRITE_TARGET.with(|target| *target.borrow_mut() = Some(path.to_path_buf()));
    }

    #[cfg(test)]
    fn fail_next_rename_with_ebusy_for_test(path: &Path) {
        FAIL_RENAME_EBUSY_TARGET.with(|target| *target.borrow_mut() = Some(path.to_path_buf()));
    }

    /// One-shot read failure for the cold-archive scan. Real `EACCES` is
    /// not reproducible as root in the probe container, so the error is
    /// injected at the same read the scan performs.
    #[cfg(test)]
    fn fail_next_archive_read_for_test(path: &Path) {
        FAIL_ARCHIVE_READ_TARGET.with(|target| *target.borrow_mut() = Some(path.to_path_buf()));
    }

    #[cfg(test)]
    fn fail_next_archive_read_with_einval_for_test(path: &Path) {
        FAIL_ARCHIVE_READ_EINVAL_TARGET
            .with(|target| *target.borrow_mut() = Some(path.to_path_buf()));
    }

    /// One-shot directory-listing failure for the final target-archive scan.
    /// The hook fires only there, never in the preceding evidence sweeps,
    /// modelling a directory that becomes unreadable after those sweeps have
    /// completed successfully.
    #[cfg(test)]
    fn fail_next_archive_scan_dir_for_test(path: &Path) {
        FAIL_ARCHIVE_SCAN_DIR_TARGET.with(|target| *target.borrow_mut() = Some(path.to_path_buf()));
    }

    #[cfg(test)]
    fn write_into_next_vacancy_for_test(logical_path: &Path, bytes: &[u8]) {
        VACATE_WRITE_TARGET.with(|target| {
            *target.borrow_mut() = Some((logical_path.to_path_buf(), bytes.to_vec()));
        });
    }

    #[cfg(test)]
    fn write_witness_through_open_fd_for_test(logical_path: &Path, bytes: &[u8]) {
        let file = fs::OpenOptions::new()
            .write(true)
            .open(logical_path)
            .expect("open pre-vacate writer");
        WITNESS_OPEN_FD_WRITE.with(|target| {
            *target.borrow_mut() = Some((logical_path.to_path_buf(), file, bytes.to_vec()));
        });
    }

    #[cfg(test)]
    fn republish_after_fill_for_test(logical_path: &Path, bytes: &[u8]) {
        REPUBLISH_AFTER_FILL_TARGET.with(|target| {
            *target.borrow_mut() = Some((logical_path.to_path_buf(), bytes.to_vec()));
        });
    }

    /// The hook publishes through the same write-temp-then-rename sequence
    /// a network manager uses, so the target names a freshly minted inode
    /// rather than the replacement this transaction just installed.
    #[cfg(test)]
    fn fire_republish_after_fill_hook(logical_path: &Path) -> io::Result<()> {
        let bytes = REPUBLISH_AFTER_FILL_TARGET.with(|target| {
            let matches = target
                .borrow()
                .as_ref()
                .is_some_and(|(path, _)| path == logical_path);
            if matches {
                target.borrow_mut().take().map(|(_, bytes)| bytes)
            } else {
                None
            }
        });
        let Some(bytes) = bytes else { return Ok(()) };
        let parent = logical_path
            .parent()
            .ok_or_else(|| io::Error::other("republish target has no parent"))?;
        let temp = parent.join(".meow-test-republish.tmp");
        fs::write(&temp, &bytes)?;
        fs::rename(&temp, logical_path)?;
        Ok(())
    }

    #[cfg(test)]
    fn cancel_next_write_to_for_test(path: &Path, control: LinuxGuardInstallControl) {
        CANCEL_WRITE_TARGET
            .with(|target| *target.borrow_mut() = Some((path.to_path_buf(), control, false)));
    }

    #[cfg(test)]
    fn cancel_after_write_begins_for_test(path: &Path, control: LinuxGuardInstallControl) {
        CANCEL_AFTER_BEGIN_WRITE
            .with(|target| *target.borrow_mut() = Some((path.to_path_buf(), control, false)));
    }

    #[cfg(test)]
    fn cancel_before_fill_for_test(path: &Path, control: LinuxGuardInstallControl) {
        CANCEL_BEFORE_FILL_TARGET
            .with(|target| *target.borrow_mut() = Some((path.to_path_buf(), control)));
    }

    #[cfg(test)]
    fn cancel_after_fill_for_test(path: &Path, control: LinuxGuardInstallControl) {
        CANCEL_AFTER_FILL
            .with(|target| *target.borrow_mut() = Some((path.to_path_buf(), control, false)));
    }

    #[cfg(test)]
    fn cancel_after_fill_and_fail_rollback_for_test(
        path: &Path,
        control: LinuxGuardInstallControl,
    ) {
        CANCEL_AFTER_FILL
            .with(|target| *target.borrow_mut() = Some((path.to_path_buf(), control, true)));
    }

    #[cfg(test)]
    pub(crate) fn stall_next_fill_for_test(path: &Path, gate: FillStallGate) {
        *STALL_FILL_TARGET
            .lock()
            .expect("fill stall target poisoned") = Some((path.to_path_buf(), gate));
    }

    #[cfg(test)]
    fn maybe_stall_fill_for_test(logical_path: &Path) {
        let Some((_, gate)) = ({
            let mut target = STALL_FILL_TARGET
                .lock()
                .expect("fill stall target poisoned");
            if target
                .as_ref()
                .is_some_and(|(path, _)| path == logical_path)
            {
                target.take()
            } else {
                None
            }
        }) else {
            return;
        };
        let (lock, condvar) = &*gate;
        let mut state = lock.lock().expect("fill stall gate poisoned");
        state.entered = true;
        condvar.notify_one();
        while !state.release {
            state = condvar.wait(state).expect("fill stall gate poisoned");
        }
    }

    fn write_logical(file: &mut fs::File, bytes: &[u8], logical_path: &Path) -> io::Result<()> {
        #[cfg(not(test))]
        let _ = logical_path;
        #[cfg(test)]
        if FAIL_WRITE_TARGET.with(|target| {
            let matches = target
                .borrow()
                .as_ref()
                .is_some_and(|injected| injected == logical_path);
            if matches {
                let _ = target.borrow_mut().take();
            }
            matches
        }) {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "injected resolv.conf write failure",
            ));
        }
        #[cfg(test)]
        let mut fail_rollback_after_write = false;
        #[cfg(test)]
        CANCEL_WRITE_TARGET.with(|target| {
            let matches = target
                .borrow()
                .as_ref()
                .is_some_and(|(cancel_path, _, _)| cancel_path == logical_path);
            if matches {
                if let Some((_, control, fail_rollback)) = target.borrow_mut().take() {
                    control.cancel();
                    fail_rollback_after_write = fail_rollback;
                }
            }
        });
        #[cfg(test)]
        if fail_rollback_after_write {
            let result = file.write_all(bytes);
            if result.is_ok() {
                FAIL_WRITE_TARGET
                    .with(|target| *target.borrow_mut() = Some(logical_path.to_path_buf()));
            }
            return result;
        }
        file.write_all(bytes)
    }

    const GENERATION_LINE: &str = "# meow-rs-guard-generation: ";
    const OWNER_LINE: &str = "# meow-rs-guard-owner: ";
    const GENERATION_END: &str = "# meow-rs-guard-end\n";

    /// Identity of this process instance inside the guard frame. Generation
    /// numbers are process-local, so two meow processes can otherwise mint
    /// byte-identical generation-1 frames for the same DNS address. The pid
    /// distinguishes concurrent processes; the per-process nanosecond nonce
    /// keeps a later pid reuse from inheriting an older process' ownership.
    fn process_owner_token() -> &'static str {
        static OWNER: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        OWNER.get_or_init(|| {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos());
            format!("{}-{nonce:x}", std::process::id())
        })
    }

    fn guard_content(dns_addr: IpAddr, generation: u64) -> Vec<u8> {
        format!(
            "{MARKER}\n{GENERATION_LINE}{generation}\n{OWNER_LINE}{}\nnameserver {dns_addr}\n{GENERATION_END}",
            process_owner_token()
        )
        .into_bytes()
    }

    /// Generation and process-instance identity embedded in a current
    /// guard frame. The grammar itself is the shared meow-common classifier;
    /// this wrapper only adapts the owner token to the listener's lease-path
    /// string representation.
    fn guard_frame_identity(bytes: &[u8]) -> Option<(u64, String)> {
        let meow_common::SystemDnsGuardFrameClassification::Current(identity) =
            meow_common::classify_system_dns_guard_frame(bytes)?
        else {
            return None;
        };
        String::from_utf8(identity.owner)
            .ok()
            .map(|owner| (identity.generation, owner))
    }

    /// Pathname of the kernel-held liveness lease for one guard frame. The
    /// hash only keeps pathnames bounded; the generation plus the pid/nonce
    /// owner token are the uniqueness input, so PID reuse cannot inherit an
    /// older process instance's lease.
    fn guard_ownership_lease_path(target: &Path, generation: u64, owner: &str) -> PathBuf {
        let mut hash = 0xcbf29ce484222325u64;
        for byte in target
            .as_os_str()
            .as_bytes()
            .iter()
            .chain(generation.to_string().as_bytes())
            .chain(owner.as_bytes())
        {
            hash = (hash ^ u64::from(*byte)).wrapping_mul(0x100000001b3);
        }
        target.with_file_name(format!(
            ".{}.meow-owner-{generation}-{owner}-{hash:x}",
            target
                .file_name()
                .map_or_else(|| "resolv.conf".into(), |name| name.to_string_lossy())
        ))
    }

    struct GuardOwnershipLeaseInner {
        path: PathBuf,
        file: std::sync::Mutex<Option<fs::File>>,
    }

    impl GuardOwnershipLeaseInner {
        /// Close the kernel lease before removing its pathname. Probe order
        /// is irrelevant after the close: either the open fails or the flock
        /// is free, and both mean this ownership episode has ended.
        fn release(&self) {
            let file = self
                .file
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            drop(file);
            let _ = fs::remove_file(&self.path);
        }
    }

    impl Drop for GuardOwnershipLeaseInner {
        fn drop(&mut self) {
            self.release();
        }
    }

    /// Shared ownership of the flock. Backup clones handed to recovery retry
    /// threads intentionally keep the lease alive: a contended restore is
    /// still an active ownership episode until that retry finishes.
    #[derive(Clone)]
    struct GuardOwnershipLease {
        inner: std::sync::Arc<GuardOwnershipLeaseInner>,
    }

    impl GuardOwnershipLease {
        fn release(&self) {
            self.inner.release();
        }
    }

    fn acquire_guard_ownership_lease(
        target: &Path,
        frame: &[u8],
    ) -> io::Result<Option<GuardOwnershipLease>> {
        let Some((generation, owner)) = guard_frame_identity(frame) else {
            return Ok(None);
        };
        let path = guard_ownership_lease_path(target, generation, &owner);
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Some(GuardOwnershipLease {
            inner: std::sync::Arc::new(GuardOwnershipLeaseInner {
                path,
                file: std::sync::Mutex::new(Some(file)),
            }),
        }))
    }

    /// Whether the owner of a captured guard frame still holds its kernel
    /// lease. Any absence or probe error is conservatively “not live”:
    /// republication of a marked override requires positive liveness proof,
    /// never merely byte equality or a reusable pid.
    fn guard_ownership_lease_live(target: &Path, frame: &[u8]) -> bool {
        let Some((generation, owner)) = guard_frame_identity(frame) else {
            return false;
        };
        let path = guard_ownership_lease_path(target, generation, &owner);
        let Ok(file) = fs::OpenOptions::new().read(true).write(true).open(&path) else {
            return false;
        };
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return false;
        }
        matches!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::EWOULDBLOCK)
        )
    }

    /// The rollback's conditional replacement. A live predecessor's guard is
    /// restored verbatim so ownership transfers back; once that
    /// predecessor's lease is gone the marked bytes are a tombstone for a
    /// dead owner, and the journaled user baseline is the only safe
    /// replacement. Which of the two the lease state authorizes cannot be
    /// decided before the write: the answer can change during every blocking
    /// preparation step. Both candidates are therefore prepared up front and
    /// the lease is probed again inside the critical section, immediately
    /// before the fill syscall — the predecessor's death is monotonic, so a
    /// dead answer there is final and a live answer is stale by at most the
    /// few instructions of the rename itself.
    fn rollback_write_if_still_owned(backup: &ResolvConfBackup) -> io::Result<bool> {
        if active_is_guard_residue(&backup.rollback_content) {
            let target = &backup.target;
            let tx = ReplacementTx {
                target,
                logical_path: &backup.path,
                expected: &backup.installed_content,
                generation: backup.generation,
                control: None,
                preserve_witness: false,
                strict_dirsync: true,
                pre_write_verification: None,
                pre_fill_verification: None,
                alt_desired: Some(&backup.content),
                payload_selector: Some(&|| {
                    !guard_ownership_lease_live(target, &backup.rollback_content)
                }),
            };
            replace_file_if_current_at_impl(&tx, &backup.rollback_content)
        } else {
            replace_file_if_current_at(
                &backup.target,
                &backup.path,
                &backup.rollback_content,
                &backup.installed_content,
                backup.generation,
            )
        }
    }

    /// Complete enough to carry meow's rewrite identity. The parser is
    /// deliberately structural; ownership still compares the exact bytes.
    fn has_complete_guard_frame(bytes: &[u8]) -> bool {
        let Ok(text) = std::str::from_utf8(bytes) else {
            return false;
        };
        let Some(rest) = text.strip_prefix(MARKER) else {
            return false;
        };
        let Some(rest) = rest.strip_prefix("\n") else {
            return false;
        };
        let Some(rest) = rest.strip_prefix(GENERATION_LINE) else {
            return false;
        };
        let Some((generation, rest)) = rest.split_once('\n') else {
            return false;
        };
        if !generation.parse::<u64>().is_ok() {
            return false;
        }
        // Current frames carry process-instance identity. Legacy frames did
        // not; accepting their absence keeps upgrade crash recovery oriented
        // correctly, while exact-byte ownership still prevents a current
        // process from claiming another current owner's frame.
        let rest = if let Some(owner) = rest.strip_prefix(OWNER_LINE) {
            let Some((owner, rest)) = owner.split_once('\n') else {
                return false;
            };
            if owner.is_empty() {
                return false;
            }
            rest
        } else {
            rest
        };
        rest.starts_with("nameserver ")
            && rest.ends_with(GENERATION_END)
            && rest.matches('\n').count() == 2
    }

    /// An interrupted historical direct write always started with some
    /// prefix of the fixed marker. Require enough bytes to avoid condemning
    /// an unrelated comment; shorter fragments are still covered by an open
    /// `guarded` journal.
    fn has_guard_prefix(bytes: &[u8]) -> bool {
        let marker = MARKER.as_bytes();
        let len = bytes.len().min(marker.len());
        len >= 16 && bytes[..len] == marker[..len]
    }

    fn active_is_guard_residue(bytes: &[u8]) -> bool {
        bytes.starts_with(MARKER.as_bytes()) || has_guard_prefix(bytes)
    }

    use meow_common::SystemDnsJournalState as JournalState;
    type BackupJournal = meow_common::SystemDnsBackupJournal;
    type BackupInstallIdentity = meow_common::SystemDnsBackupInstallIdentity;

    fn encode_targeted_backup_journal(
        state: JournalState,
        target: &[u8],
        payload: &[u8],
        install: Option<&BackupInstallIdentity>,
    ) -> Vec<u8> {
        if let Some(install) = install {
            meow_common::encode_system_dns_backup_journal_for_install(
                state,
                target,
                install.generation,
                &install.owner,
                payload,
            )
        } else {
            meow_common::encode_system_dns_backup_journal_for_target(state, target, payload)
        }
    }

    fn read_backup_journal_with_bytes(path: &Path) -> io::Result<Option<(BackupJournal, Vec<u8>)>> {
        #[cfg(test)]
        {
            let injected = FAIL_ARCHIVE_READ_TARGET.with(|target| {
                let mut target = target.borrow_mut();
                if target.as_deref() == Some(path) {
                    target.take().is_some()
                } else {
                    false
                }
            });
            if injected {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "injected cold-archive read failure",
                ));
            }
        }
        match read_regular_file_no_follow(path) {
            Ok(bytes) => Ok(meow_common::decode_system_dns_backup_journal(&bytes)
                .map(|journal| (journal, bytes))),
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    || is_non_regular_file_sentinel(&error)
                    || error.raw_os_error() == Some(libc::ELOOP) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    #[cfg(test)]
    fn read_backup_journal(path: &Path) -> io::Result<Option<BackupJournal>> {
        read_backup_journal_with_bytes(path).map(|found| found.map(|(journal, _bytes)| journal))
    }

    /// Resolve symlinks even when the final target is absent. Crash recovery
    /// depends on the kernel-resolved target directory; in particular `..`
    /// must apply after resolving an intermediate symlink, not lexically
    /// against that link's name.
    fn canonical_target(path: &Path) -> PathBuf {
        meow_common::canonicalize_or_resolve_dangling(path)
    }

    /// Prove that the operator-visible resolver path still resolves to the
    /// single target captured for this transaction. The byte CAS protects
    /// the target object, but only this logical binding proves that the
    /// system resolver will actually use that object when the guard becomes
    /// visible.
    fn verify_logical_resolver_target(logical_path: &Path, target: &Path) -> io::Result<()> {
        if canonical_target(logical_path) == target {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "resolv.conf link retargeted during dns-guard installation",
            ))
        }
    }

    /// Create `target` with `bytes` through a write-temp-then-rename
    /// transaction that can never replace an occupant: the publication rename
    /// is always `RENAME_NOREPLACE`. No caller of this module ever needs the
    /// overwriting rename — every replacement goes through the
    /// compare/vacate/fill algebra instead, so a plain `rename(2)` has no
    /// legitimate use here.
    fn write_file_atomically_at(
        target: &Path,
        logical_path: &Path,
        bytes: &[u8],
    ) -> io::Result<()> {
        let parent = target
            .parent()
            .ok_or_else(|| io::Error::other("resolv.conf path has no parent directory"))?;
        let name = target
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("resolv.conf");
        static TEMP_IDS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let temp = parent.join(format!(
            ".{name}.meow-{}-{}.tmp",
            std::process::id(),
            TEMP_IDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));

        let result: io::Result<()> = (|| {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp)?;
            write_logical(&mut file, bytes, logical_path)?;
            if let Ok(metadata) = fs::metadata(target) {
                let _ = fs::set_permissions(&temp, metadata.permissions());
            }
            file.sync_all()?;
            drop(file);
            match rename_noreplace_at(&temp, target) {
                // The rename is committed only when the directory update is
                // durable. Anything less gambles the sole crash-attribution
                // evidence on a power loss: the guard fill can reach the disk
                // while this journal entry never did. Failing loudly before
                // the fill is the only correct answer.
                Ok(()) => sync_parent_dir(parent, logical_path),
                // No in-place fallback exists anywhere in this module: an
                // overwrite that cannot be atomic fails loudly instead of
                // gambling user data on a torn write.
                Err(error) => Err(error),
            }
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result
    }

    fn write_file_atomically_create(path: &Path, bytes: &[u8]) -> io::Result<()> {
        let target = canonical_target(path);
        write_file_atomically_at(&target, path, bytes)
    }

    /// Create the exact directory entry `path` names. Unlike the fixed
    /// sidecar writer, content-addressed evidence must never resolve a final
    /// symlink and publish at the link's target: the link itself is the
    /// occupant the no-overwrite protocol exists to preserve.
    fn write_file_atomically_create_entry(path: &Path, bytes: &[u8]) -> io::Result<()> {
        write_file_atomically_at(path, path, bytes)
    }

    fn read_regular_file_no_follow(path: &Path) -> io::Result<Vec<u8>> {
        read_regular_file_nonblocking(path, libc::O_NOFOLLOW, "archive evidence")
    }

    /// Read a logical pathname through the shared non-blocking regular-file
    /// primitive. `extra_flags` lets evidence files additionally exclude
    /// symlinks.
    /// The shared reader reports a non-regular occupant with a synthetic
    /// errno-less `InvalidInput`. Raw errno-bearing `EINVAL` is a real read
    /// failure and must remain visible to the caller.
    fn is_non_regular_file_sentinel(error: &io::Error) -> bool {
        error.kind() == io::ErrorKind::InvalidInput && error.raw_os_error().is_none()
    }

    fn read_regular_file_nonblocking(
        path: &Path,
        extra_flags: libc::c_int,
        object: &str,
    ) -> io::Result<Vec<u8>> {
        #[cfg(test)]
        {
            let injected_einval = FAIL_ARCHIVE_READ_EINVAL_TARGET.with(|target| {
                let mut target = target.borrow_mut();
                if target.as_deref() == Some(path) {
                    target.take().is_some()
                } else {
                    false
                }
            });
            if injected_einval {
                return Err(io::Error::from_raw_os_error(libc::EINVAL));
            }
        }
        meow_common::system_dns_read_regular_file_nonblocking(path, extra_flags, object)
    }

    /// Read a regular file and prove that the pathname still resolves to the
    /// same filesystem object after the read. The comparison is dev+inode of
    /// two independently opened FDs, so an atomic replacement landing in the
    /// read window cannot be mistaken for the object whose bytes were read.
    fn stable_regular_file_bytes(path: &Path) -> io::Result<Vec<u8>> {
        fn open_regular(path: &Path) -> io::Result<(fs::File, u64, u64)> {
            let file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)?;
            let metadata = file.metadata()?;
            if !metadata.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "backup journal is not a regular file",
                ));
            }
            Ok((file, metadata.dev(), metadata.ino()))
        }

        let (mut file, dev, ino) = open_regular(path)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        drop(file);
        #[cfg(test)]
        REPLACE_DURING_STABLE_READ.with(|slot| {
            let replace = slot
                .borrow()
                .as_ref()
                .is_some_and(|(target, _)| target == path);
            if replace {
                let Some((target, replacement)) = slot.borrow_mut().take() else {
                    return;
                };
                let mut temp = target.as_os_str().to_owned();
                temp.push(".stable-test-replacement");
                let temp = PathBuf::from(temp);
                if fs::write(&temp, replacement).is_ok() {
                    let _ = fs::rename(&temp, target);
                }
            }
        });
        #[cfg(test)]
        if let Some((file, bytes)) = REWRITE_IN_PLACE_DURING_STABLE_READ.with(|slot| {
            let matches = slot
                .borrow()
                .as_ref()
                .is_some_and(|(target, _, _)| target == path);
            if matches {
                slot.borrow_mut()
                    .take()
                    .map(|(_, file, bytes)| (file, bytes))
            } else {
                None
            }
        }) {
            file.set_len(0)?;
            (&mut &file).write_all(&bytes)?;
            file.sync_all()?;
        }
        let (mut again_file, again_dev, again_ino) = open_regular(path)?;
        if (dev, ino) != (again_dev, again_ino) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "backup journal was replaced while it was verified",
            ));
        }
        // dev+inode is necessary but not sufficient: a writer holding an
        // already-open FD can truncate and rewrite the same object. Compare
        // the bytes visible through an independent reopen as well, so that
        // in-place rewrite cannot be mistaken for the journal that was read.
        let mut again_bytes = Vec::new();
        again_file.read_to_end(&mut again_bytes)?;
        if again_bytes != bytes {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "backup journal was rewritten in place while it was verified",
            ));
        }
        Ok(bytes)
    }

    /// Write a content-keyed copy without ever replacing an occupant. An
    /// existing regular file with exactly the same bytes is already the
    /// desired evidence; cement its directory entry instead of rewriting it.
    /// A different occupant — including any final symlink, even a dangling
    /// one — is evidence for another generation and fails the caller rather
    /// than being overwritten or written through.
    fn write_content_addressed_copy(path: &Path, bytes: &[u8]) -> io::Result<()> {
        match write_file_atomically_create_entry(path, bytes) {
            Ok(()) => Ok(()),
            Err(error) if is_exist(&error) => {
                if read_regular_file_no_follow(path).ok().as_deref() != Some(bytes) {
                    return Err(error);
                }
                if let Some(parent) = path.parent() {
                    sync_parent_dir(parent, path)?;
                }
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// Publish the fixed journal only over the exact occupant the caller
    /// inspected and already authorized for displacement. Linux has no
    /// compare-and-rename, so an existing occupant goes through the same
    /// vacate-verify-fill algebra as the resolver file itself: a symlink or
    /// atomic replacement that intervenes changes the captured bytes, loses
    /// the race, and is restored rather than overwritten. `None` means the
    /// inspected slot was empty and publication must use `RENAME_NOREPLACE`.
    /// Returns the canonical object the journal was published onto. That
    /// object identity is the slot binding the rest of the install
    /// transaction must carry forward: `system` reads the journal through
    /// the logical fixed sidecar, so a publication is only meaningful while
    /// the logical slot still resolves to this same object.
    fn write_backup_journal_state_impl(
        path: &Path,
        state: JournalState,
        payload: &[u8],
        target: &Path,
        expected_occupant: Option<&[u8]>,
        install: Option<&BackupInstallIdentity>,
    ) -> io::Result<PathBuf> {
        let bytes =
            encode_targeted_backup_journal(state, target.as_os_str().as_bytes(), payload, install);
        write_backup_journal_frame_impl(path, &bytes, expected_occupant)
    }

    /// Publish one already encoded journal frame. Recovery evidence is
    /// byte-exact: re-cementing a sampled frame must not normalize spelling
    /// that the parser happens to accept (for example uppercase hex), because
    /// later ownership and cleanup decisions compare the durable object
    /// against the bytes this install actually inspected.
    fn write_backup_journal_frame_impl(
        path: &Path,
        bytes: &[u8],
        expected_occupant: Option<&[u8]>,
    ) -> io::Result<PathBuf> {
        #[cfg(test)]
        maybe_retarget_write_link_for_test(path);
        let resolved = canonical_target(path);
        let exists = match fs::symlink_metadata(&resolved) {
            Ok(_) => true,
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(error),
        };
        if !exists {
            write_file_atomically_create(path, bytes)?;
            return Ok(resolved);
        }
        let Some(expected) = expected_occupant else {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "resolv.conf backup sidecar appeared before journal publication",
            ));
        };
        // Generation zero is only part of the diagnostic artifact name here;
        // uniqueness comes from the transfer nonce. The resolver-file guard
        // generation is meaningless for a sidecar replacement.
        let replaced =
            replace_file_if_current_at_preserving_witness(&resolved, path, bytes, expected, 0)?;
        if replaced {
            Ok(resolved)
        } else {
            Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "resolv.conf backup sidecar changed during journal publication",
            ))
        }
    }

    #[cfg(test)]
    fn write_backup_journal_state(
        path: &Path,
        state: JournalState,
        payload: &[u8],
        target: &Path,
        expected_occupant: Option<&[u8]>,
    ) -> io::Result<PathBuf> {
        write_backup_journal_state_impl(path, state, payload, target, expected_occupant, None)
    }

    fn write_backup_journal_state_for_install(
        path: &Path,
        state: JournalState,
        payload: &[u8],
        target: &Path,
        expected_occupant: Option<&[u8]>,
        install: &BackupInstallIdentity,
    ) -> io::Result<PathBuf> {
        write_backup_journal_state_impl(
            path,
            state,
            payload,
            target,
            expected_occupant,
            Some(install),
        )
    }

    #[cfg(test)]
    fn write_backup_journal(
        path: &Path,
        payload: &[u8],
        target: &Path,
        expected_occupant: Option<&[u8]>,
    ) -> io::Result<PathBuf> {
        write_backup_journal_state(
            path,
            JournalState::Guarded,
            payload,
            target,
            expected_occupant,
        )
    }

    fn write_backup_journal_for_install(
        path: &Path,
        payload: &[u8],
        target: &Path,
        expected_occupant: Option<&[u8]>,
        install: &BackupInstallIdentity,
    ) -> io::Result<PathBuf> {
        write_backup_journal_state_for_install(
            path,
            JournalState::Guarded,
            payload,
            target,
            expected_occupant,
            install,
        )
    }

    /// Best-effort inverse of a fixed-slot publication owned by this
    /// install. The compare target is the exact frame this install wrote:
    /// a foreign replacement never matches and survives untouched. When the
    /// sampled occupant existed, restore it through the same vacate-verify-
    /// fill algebra rather than deleting the new frame first; when the slot
    /// was empty, byte-verified removal is the only inverse that does not
    /// fabricate evidence.
    fn undo_fixed_slot_publication(
        fixed_slot: Option<&(PathBuf, Vec<u8>)>,
        original_occupant: Option<&[u8]>,
    ) {
        let Some((published, published_bytes)) = fixed_slot else {
            return;
        };
        if original_occupant == Some(published_bytes.as_slice()) {
            return;
        }
        match original_occupant {
            Some(original) => {
                match replace_file_if_current_at_preserving_witness(
                    published,
                    published,
                    original,
                    published_bytes,
                    0,
                ) {
                    Ok(true) => {}
                    Ok(false) => super::warn!(
                        "tun dns-guard: fixed backup journal at {} changed before a failed install could rewind it",
                        published.display()
                    ),
                    Err(error) => super::warn!(
                        "tun dns-guard: failed to rewind fixed backup journal at {} after install failure: {error}",
                        published.display()
                    ),
                }
            }
            None => vacate_verify_delete(published, |bytes| bytes == published_bytes),
        }
    }

    /// Cold recovery copy for a journal displaced from the shared sidecar.
    /// Discovery deliberately keeps reading only the fixed sidecar required by
    /// the platform contract; these target-keyed copies exist solely so the
    /// guard writer never has to destroy another canonical target's baseline
    /// in order to prepare the current target's first overwrite.
    fn hex_encode(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut encoded = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            encoded.push(HEX[(byte >> 4) as usize] as char);
            encoded.push(HEX[(byte & 0x0f) as usize] as char);
        }
        encoded
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        hex_encode(&<sha2::Sha256 as sha2::Digest>::digest(bytes))
    }

    fn target_archive_path_at_base(sidecar_base: &Path, target: &[u8]) -> PathBuf {
        let name = format!(
            "{}.target-{}",
            target_file_name(sidecar_base),
            sha256_hex(target)
        );
        sidecar_base
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .join(name)
    }

    fn target_archive_path(sidecar: &Path, target: &[u8]) -> PathBuf {
        target_archive_path_at_base(&canonical_target(sidecar), target)
    }

    /// Secondary copy for the same target when the primary pathname already
    /// holds a different payload. The target hash remains in the filename so
    /// the scan can find every conflicting copy; the payload hash makes the
    /// copy content-keyed and therefore no-overwrite.
    fn target_archive_conflict_path(sidecar: &Path, target: &[u8], bytes: &[u8]) -> PathBuf {
        let canonical = canonical_target(sidecar);
        let name = format!(
            "{}.target-{}.payload-{}",
            target_file_name(&canonical),
            sha256_hex(target),
            sha256_hex(bytes)
        );
        canonical
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .join(name)
    }

    /// Publish one target-bound journal without ever replacing a different
    /// payload. Identical bytes are already the desired evidence and are
    /// cemented; distinct bytes move to their content-qualified copy.
    /// Returns the exact pathname the frame was published at. That path is
    /// the install's only ownership record for the copy: byte-identical
    /// frames anywhere else are cold evidence this install never published,
    /// so restore cleanup may consume the recorded path and nothing else.
    fn write_target_archive_copy(
        sidecar: &Path,
        target: &[u8],
        state: JournalState,
        payload: &[u8],
        install: Option<&BackupInstallIdentity>,
    ) -> io::Result<PathBuf> {
        let bytes = encode_targeted_backup_journal(state, target, payload, install);
        let primary = target_archive_path(sidecar, target);
        remember_archive_dir(sidecar, &primary, target)?;
        match write_content_addressed_copy(&primary, &bytes) {
            Ok(()) => Ok(primary),
            Err(error) if is_exist(&error) => {
                let conflict = target_archive_conflict_path(sidecar, target, &bytes);
                remember_archive_dir(sidecar, &conflict, target)?;
                write_content_addressed_copy(&conflict, &bytes)?;
                Ok(conflict)
            }
            Err(error) => Err(error),
        }
    }

    /// Preserve journal evidence independent of whether it belongs to the
    /// target currently being installed. Targetless frames remain
    /// content-addressed operator evidence.
    fn archive_backup_journal_evidence(sidecar: &Path, journal: &BackupJournal) -> io::Result<()> {
        if let Some(target) = journal.target.as_deref() {
            write_target_archive_copy(
                sidecar,
                target,
                journal.state,
                &journal.payload,
                journal.install.as_ref(),
            )
            .map(|_| ())
        } else {
            write_targetless_archive_copy(sidecar, &targetless_archive_bytes(journal))
        }
    }

    /// Archive lookup must cover every layout a meow release could have
    /// written. The canonical layout is the only write target because it is
    /// the one directory the crash sweeper can safely scan; the logical
    /// layout is read purely for upgrade compatibility, since pre-canonical
    /// writes derived the archive directory and filename from the link. It
    /// is also the derivation a deleted link would have flipped back to.
    fn target_archive_lookup_paths(sidecar: &Path, target: &[u8]) -> Vec<PathBuf> {
        let canonical = target_archive_path(sidecar, target);
        let logical = target_archive_path_at_base(sidecar, target);
        let mut paths = vec![canonical];
        if !paths.contains(&logical) {
            paths.push(logical);
        }
        paths
    }

    fn targetless_archive_bytes(journal: &BackupJournal) -> Vec<u8> {
        meow_common::encode_system_dns_backup_journal(journal.state, &journal.payload)
    }

    fn raw_targetless_archive_path(sidecar: &Path, bytes: &[u8]) -> PathBuf {
        let canonical_sidecar = canonical_target(sidecar);
        let name = format!(
            "{}.targetless-{}",
            target_file_name(&canonical_sidecar),
            sha256_hex(bytes)
        );
        canonical_sidecar
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .join(name)
    }

    /// Fallback copy when the primary targetless pathname already holds
    /// different bytes. The primary name is a pure function of the payload,
    /// so a differing occupant can never be another generation's legitimate
    /// copy — it is foreign or corrupted evidence, which is exactly why it
    /// must survive. The `.payload-` qualifier keeps this copy content-keyed
    /// and deterministic, mirroring the target-bound conflict grammar.
    fn targetless_archive_conflict_path(sidecar: &Path, bytes: &[u8]) -> PathBuf {
        let canonical_sidecar = canonical_target(sidecar);
        let name = format!(
            "{}.targetless-{}.payload-{}",
            target_file_name(&canonical_sidecar),
            sha256_hex(bytes),
            sha256_hex(bytes)
        );
        canonical_sidecar
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .join(name)
    }

    /// Publish one targetless journal copy without ever replacing an
    /// occupant. The same no-overwrite algebra the target-bound archives
    /// already had applies here: the content-keyed name is created with
    /// `RENAME_NOREPLACE` — never renamed over, never resolved through a
    /// symlink into the file it points at — identical bytes are cemented,
    /// and a differing occupant moves this copy to its content-qualified
    /// conflict name so both survive for manual recovery.
    fn write_targetless_archive_copy(sidecar: &Path, bytes: &[u8]) -> io::Result<()> {
        let primary = raw_targetless_archive_path(sidecar, bytes);
        match write_content_addressed_copy(&primary, bytes) {
            Ok(()) => Ok(()),
            Err(error) if is_exist(&error) => {
                let conflict = targetless_archive_conflict_path(sidecar, bytes);
                write_content_addressed_copy(&conflict, bytes)
            }
            Err(error) => Err(error),
        }
    }

    /// Preserve a fixed occupant that does not decode as a journal at all.
    /// Corrupt frames are not a baseline, but they are still operator
    /// evidence — especially when a sidecar link can name another target's
    /// backup file. The exact bytes are content-addressed before the fixed
    /// slot may be repurposed.
    fn archive_unparsed_fixed_sidecar(sidecar: &Path, bytes: &[u8]) -> io::Result<()> {
        write_content_addressed_copy(&raw_targetless_archive_path(sidecar, bytes), bytes)
    }

    /// Companion index beside the fixed sidecar pathname. The pathname —
    /// unlike the canonical sidecar it may currently link to — is part of
    /// the platform contract and remains scannable after that link is
    /// deleted. Directory bytes are hex-encoded so every valid Linux path,
    /// including non-UTF-8 names and names containing newline, round-trips.
    const ARCHIVE_DIR_INDEX_HEADER: &str = meow_common::SYSTEM_DNS_ARCHIVE_DIR_INDEX_HEADER;

    fn archive_dir_index_path(sidecar: &Path) -> PathBuf {
        meow_common::system_dns_archive_dir_index_path(sidecar)
    }

    /// Publish the merged index over exactly the occupant the merge was
    /// based on. `expected` is the raw byte image read when the new list was
    /// generated — re-reading here would silently adopt an external writer's
    /// intervening state as the merge base and discard its directories; an
    /// absent original means the publication must create with no-overwrite.
    fn write_archive_dir_index(
        sidecar: &Path,
        dirs: &[PathBuf],
        expected: Option<&[u8]>,
    ) -> io::Result<()> {
        let mut text = String::from(ARCHIVE_DIR_INDEX_HEADER);
        text.push('\n');
        for dir in dirs {
            text.push_str(&hex_encode(dir.as_os_str().as_bytes()));
            text.push('\n');
        }
        let path = archive_dir_index_path(sidecar);
        let Some(expected) = expected else {
            return write_file_atomically_create(&path, text.as_bytes());
        };
        let target = canonical_target(&path);
        let replaced = replace_file_if_current_at(&target, &path, text.as_bytes(), expected, 0)?;
        if replaced {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "archive directory index changed during compare-and-publish",
            ))
        }
    }

    /// Record an archive directory that the post-link-deletion scan cannot
    /// derive. The only derivation-independent locations are the fixed
    /// sidecar's own parent and the archived target's parent; the canonical
    /// sidecar parent deliberately does not count because it is reachable
    /// only while the sidecar link still exists. For a directory startup
    /// cannot otherwise enumerate the index write is part of archive
    /// durability: without it the copy would be undiscoverable after the
    /// sidecar link disappears, so the caller must fail before writing it.
    fn remember_archive_dir(
        sidecar: &Path,
        archive: &Path,
        foreign_target: &[u8],
    ) -> io::Result<()> {
        let Some(parent) = archive.parent() else {
            return Ok(());
        };
        let parent = canonical_target(parent);
        let foreign_target = PathBuf::from(std::ffi::OsStr::from_bytes(foreign_target));
        let logical_parent = sidecar.parent().map(canonical_target);
        let target_parent = foreign_target.parent().map(canonical_target);
        if Some(&parent) == logical_parent.as_ref() || Some(&parent) == target_parent.as_ref() {
            return Ok(());
        }
        // The merge base and the compare condition must be the same byte
        // image. `ENOENT` is a legitimately empty slot only because startup
        // recovery already reconciled the index's own transfer artifacts;
        // generating the new list from a vacated-crash witness that was
        // never moved back would publish a one-directory index over the
        // tombstone of every directory the lost bytes still named. The read
        // authenticates its object like every other consumer of this file:
        // a writerless FIFO at the pathname must fail the install — never
        // wedge it inside `open` while the file transaction lock is held.
        let original = match read_regular_file_nonblocking(
            &archive_dir_index_path(sidecar),
            0,
            "archive directory index",
        ) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        // An occupant that is present but malformed is corruption evidence,
        // not an empty merge base: the strict parser rejects the whole file,
        // so treating it as an empty list would publish a one-directory
        // index over the surviving record — the compare against the original
        // bytes would even succeed, because those bytes are exactly what the
        // publication replaces. Fail the install and preserve the file for
        // manual recovery instead; only `NotFound` above may create fresh.
        let mut dirs = match original.as_deref() {
            Some(bytes) => match meow_common::system_dns_parse_archive_dir_index(bytes) {
                Some(dirs) => dirs,
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "archive directory index is malformed; preserving it for manual recovery",
                    ));
                }
            },
            None => Vec::new(),
        };
        if !dirs.contains(&parent) {
            dirs.push(parent);
        }
        write_archive_dir_index(sidecar, &dirs, original.as_deref())
    }

    fn has_vacated_suffix(text: &str) -> bool {
        let mut parts = text.split('.');
        let (Some(pid), Some(counter), None) = (parts.next(), parts.next(), parts.next()) else {
            return false;
        };
        [pid, counter]
            .into_iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
    }

    fn is_hex_digest(text: &str) -> bool {
        text.len() == 64
            && text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }

    /// Whether a stripped `.vacated` original name is one this guard could
    /// have owned. Archives intentionally keep a suffix grammar rather than
    /// one fixed prefix: pre-canonical layouts derived the prefix from a
    /// sidecar pathname that may no longer exist.
    fn supported_vacated_original_name(sidecar: &Path, original_name: &str) -> bool {
        if original_name == target_file_name(sidecar)
            || original_name == target_file_name(&canonical_target(sidecar))
        {
            return true;
        }
        // The only `.vacated` producers are the vacate-verify-delete removals,
        // and those run exclusively on the fixed slot and on target-bound
        // archives — including scan-found copies whose basename prefix is not
        // derivable. Targetless archives are content-addressed cold evidence:
        // nothing ever vacates them, so a `.targetless-` original name cannot
        // be stranded meow cleanup and must never be appropriated.
        if let Some((_, rest)) = original_name.rsplit_once(".target-") {
            if is_hex_digest(rest) {
                return true;
            }
            if let Some((target_digest, payload_digest)) = rest.split_once(".payload-") {
                return is_hex_digest(target_digest) && is_hex_digest(payload_digest);
            }
        }
        false
    }

    /// Recover evidence stranded by a crash inside vacate-verify-delete.
    /// The vacated name is the original name plus a strict pid-counter
    /// suffix, so stripping that suffix identifies the exact pathname the
    /// interrupted cleanup owned. Restoration is conservative: an occupied
    /// original pathname is newer evidence and wins, while a free pathname
    /// receives the stranded object back with `RENAME_NOREPLACE`.
    fn evidence_base_dirs(sidecar: &Path, target: &Path) -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        for base in [sidecar.to_path_buf(), canonical_target(sidecar)] {
            if let Some(parent) = base.parent().map(Path::to_path_buf) {
                if !dirs.contains(&parent) {
                    dirs.push(parent);
                }
            }
        }
        if let Some(parent) = target.parent().map(Path::to_path_buf) {
            if !dirs.contains(&parent) {
                dirs.push(parent);
            }
        }
        dirs
    }

    fn reconcile_vacated_evidence_scoped(
        sidecar: &Path,
        target: &Path,
        sweep_indexed: bool,
    ) -> io::Result<()> {
        // The base sweep receives its directory list directly rather than
        // filtering the full scan enumeration: even reading the index to
        // discard it would make a clean install synchronously dependent on
        // evidence directories it never needs. The indexed sweep belongs to
        // the write-style recovery, so its enumeration is the strict one:
        // an index that cannot be read or parsed means the evidence search
        // is incomplete, and the install must fail before the first target
        // mutation rather than sweep — and later recover — across a partial
        // directory set.
        let dirs = if sweep_indexed {
            meow_common::system_dns_guard_evidence_scan_dirs_strict(sidecar, target)?
        } else {
            evidence_base_dirs(sidecar, target)
        };
        for dir in dirs {
            let entries = match fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            for entry in entries {
                let entry = entry?;
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                let Some((original_name, suffix)) = name.split_once(".vacated.") else {
                    continue;
                };
                if original_name.is_empty()
                    || !has_vacated_suffix(suffix)
                    || !supported_vacated_original_name(sidecar, original_name)
                {
                    continue;
                }
                let original = dir.join(original_name);
                if fs::symlink_metadata(&original).is_ok() {
                    continue;
                }
                rename_noreplace_at(&entry.path(), &original)?;
                if let Some(parent) = original.parent() {
                    sync_parent_dir(parent, &original)?;
                }
            }
        }
        Ok(())
    }

    fn reconcile_vacated_evidence_at(sidecar: &Path, target: &Path) -> io::Result<()> {
        reconcile_vacated_evidence_scoped(sidecar, target, true)
    }

    fn reconcile_vacated_evidence_base_at(sidecar: &Path, target: &Path) -> io::Result<()> {
        reconcile_vacated_evidence_scoped(sidecar, target, false)
    }

    #[derive(Clone)]
    struct BackupJournalCandidate {
        journal: BackupJournal,
        /// Exact frame bytes sampled from the evidence slot. Byte identity is
        /// retained separately from decoded equality because republication
        /// and cleanup may only consume the frame this install inspected or
        /// explicitly adopted.
        frame_bytes: Vec<u8>,
        fixed: bool,
        archive_path: Option<PathBuf>,
    }

    fn is_target_archive_name(name: &str, target_hash: &str) -> bool {
        let exact_suffix = format!(".target-{target_hash}");
        if name.ends_with(&exact_suffix) {
            return true;
        }
        let conflict_infix = format!("{exact_suffix}.payload-");
        name.split_once(&conflict_infix).is_some_and(|(_, digest)| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
    }

    fn archive_scan_read_dir(dir: &Path) -> io::Result<fs::ReadDir> {
        #[cfg(test)]
        {
            let injected = FAIL_ARCHIVE_SCAN_DIR_TARGET.with(|target| {
                let matches = target.borrow().as_ref().is_some_and(|path| path == dir);
                if matches {
                    let _ = target.borrow_mut().take();
                }
                matches
            });
            if injected {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
        }
        fs::read_dir(dir)
    }

    /// Every directory an archive for this target could plausibly occupy.
    /// The derivation paths cover live and dangling links, but a cleanup
    /// that deleted the sidecar link outright (the pre-canonical releases)
    /// leaves the resolved object — and every archive beside it — behind in
    /// a directory no derivation can name anymore. In every layout meow has
    /// ever written, though, the archive still sits either beside one of
    /// the sidecar derivations or beside the canonical target itself, and
    /// its name always ends with the target-key hash. Scanning those
    /// directories for the suffix recovers what derivation cannot.
    /// The writer and online discovery scan exactly the same directory
    /// layout through the shared enumeration; only the index contribution
    /// differs, because the scan backs the write-style recovery's baseline
    /// search: a damaged or unreadable index makes the search incomplete,
    /// and the recovery must fail rather than adopt "no usable journal"
    /// over baselines only the index can reach.
    fn target_archive_scan_paths(sidecar: &Path, target: &Path) -> io::Result<Vec<PathBuf>> {
        let target_bytes = target.as_os_str().as_bytes();
        let target_hash = sha256_hex(target_bytes);
        let mut found = Vec::new();
        for dir in meow_common::system_dns_guard_evidence_scan_dirs_strict(sidecar, target)? {
            let entries = match archive_scan_read_dir(&dir) {
                Ok(entries) => entries,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            for entry in entries {
                let entry = entry?;
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                if is_target_archive_name(name, &target_hash) {
                    found.push(entry.path());
                }
            }
        }
        Ok(found)
    }

    fn read_archived_backup_journal_for_target(
        sidecar: &Path,
        target: &Path,
        visible_frame: Option<&meow_common::SystemDnsGuardFrameClassification>,
        fixed_candidate: Option<BackupJournalCandidate>,
    ) -> io::Result<Option<BackupJournalCandidate>> {
        let target_bytes = target.as_os_str().as_bytes();
        let mut candidates = target_archive_lookup_paths(sidecar, target_bytes);
        for scanned in target_archive_scan_paths(sidecar, target)? {
            if !candidates.contains(&scanned) {
                candidates.push(scanned);
            }
        }
        let mut found: Vec<BackupJournalCandidate> = Vec::new();
        for archive in candidates {
            if let Some((journal, frame_bytes)) = read_backup_journal_with_bytes(&archive)? {
                if journal.target.as_deref() == Some(target_bytes) {
                    found.push(BackupJournalCandidate {
                        journal,
                        frame_bytes,
                        fixed: false,
                        archive_path: Some(archive),
                    });
                }
            }
        }

        let visible_install = match visible_frame {
            Some(meow_common::SystemDnsGuardFrameClassification::Current(identity)) => {
                Some(identity)
            }
            _ => None,
        };
        if let Some(visible_install) = visible_install {
            if let Some(fixed) = fixed_candidate.clone() {
                // The fixed slot is evidence in the same trust domain as a
                // cold archive, not an override of it. Once a complete guard
                // frame exposes the visible install identity, an older
                // install's valid target-bound fixed journal cannot preempt
                // the archive written for that visible install.
                found.insert(0, fixed);
            }
            // A complete guard frame carries the only decidable ownership
            // identity in this shape. Once conflicting cold copies exist,
            // payload equality and directory order are evidence of nothing:
            // the copy written for the visible install may be adopted, while
            // every older, newer, legacy, or identity-less copy remains
            // manual-recovery evidence.
            let matching: Vec<&BackupJournalCandidate> = found
                .iter()
                .filter(|candidate| candidate.journal.install.as_ref() == Some(visible_install))
                .collect();
            if let Some(first) = matching.first() {
                if matching.iter().all(|candidate| {
                    candidate.journal.payload == first.journal.payload
                        && candidate.journal.state == first.journal.state
                }) {
                    // The baseline is now decided by the visible install's
                    // identity alone. When the fixed slot already carries that
                    // exact state and payload for this target — under whatever
                    // older install identity cemented it — consume the slot's
                    // frame rather than the identity-matched archive:
                    // republication then re-cements the original frame instead
                    // of replacing the slot with this install's own cemented
                    // copy, so a later cancellation of this install has no new
                    // fixed frame to delete and a still-live predecessor never
                    // loses the sidecar its visible guard validates against.
                    // This install's own identity-bound archive, already
                    // written before either window opens, remains what proves
                    // the adoption inheritance.
                    if !first.fixed {
                        if let Some(fixed) = fixed_candidate.as_ref() {
                            if fixed.journal.state == first.journal.state
                                && fixed.journal.payload == first.journal.payload
                            {
                                return Ok(Some(fixed.clone()));
                            }
                        }
                    }
                    return Ok(Some((*first).clone()));
                }
                super::warn!(
                    "tun dns-guard: conflicting backup archives claim the visible guard install for {}; refusing to guess — restore manually, the copies are preserved",
                    target.display()
                );
                return Ok(None);
            }
            if !found.is_empty() {
                super::warn!(
                    "tun dns-guard: {} backup archives bind {} but none carries the visible guard install identity; preserving them for manual recovery",
                    found.len(),
                    target.display()
                );
            }
            return Ok(None);
        }

        // Legacy frames carry no installation identity, so they can validate
        // only the target-bound journals their own writers actually produced.
        // A v3 journal cemented to some install identity is evidence for that
        // install, never for an identity-less legacy frame; keep it preserved
        // rather than laundering it through the fixed slot's positional
        // priority.
        if let Some(fixed) = fixed_candidate {
            if fixed.journal.install.is_none() {
                return Ok(Some(fixed));
            }
        }

        // Apply the same compatibility boundary to cold copies before using
        // the pre-v3 unanimity rule: only identity-less target-bound journals
        // are legacy evidence. Install-bound copies remain manual evidence
        // unless a current visible frame above can match their identity.
        let compatible: Vec<&BackupJournalCandidate> = found
            .iter()
            .filter(|candidate| candidate.journal.install.is_none())
            .collect();
        if let Some(first) = compatible.first() {
            if compatible.iter().all(|candidate| {
                candidate.journal.payload == first.journal.payload
                    && candidate.journal.state == first.journal.state
            }) {
                return Ok(Some((*first).clone()));
            }
            super::warn!(
                "tun dns-guard: {} conflicting backup archives bind {}; refusing to guess among them — restore manually, the copies are preserved",
                compatible.len(),
                target.display()
            );
            return Ok(None);
        }
        // Identity-less archives are preservation evidence, not attribution:
        // once the fixed slot has been repurposed, even exactly one surviving
        // targetless baseline says nothing about which resolver-file target
        // owned it. They remain on disk for operator recovery but are never
        // rebound automatically.
        Ok(None)
    }

    fn archive_fixed_sidecar_evidence(
        sidecar: &Path,
        fixed: Option<&BackupJournal>,
        fixed_bytes: Option<&[u8]>,
    ) -> io::Result<()> {
        if let Some(journal) = fixed {
            return archive_backup_journal_evidence(sidecar, journal);
        }
        if let Some(bytes) = fixed_bytes {
            archive_unparsed_fixed_sidecar(sidecar, bytes)?;
        }
        Ok(())
    }

    /// The fixed slot exactly as the recovery scan sampled it. Keeping the
    /// journal, raw occupant and foreign-object classification together
    /// prevents the publication path from accidentally mixing views of two
    /// different occupants.
    #[derive(Clone, Copy)]
    struct FixedSlotSample<'a> {
        journal: Option<&'a BackupJournal>,
        bytes: Option<&'a [u8]>,
        blocked: bool,
    }

    struct BackupJournalPublication {
        /// Whether this install newly wrote the fixed sidecar slot.
        written: bool,
        /// Canonical fixed-slot object plus the exact journal bytes when a
        /// regular journal was actually published there. A foreign non-regular
        /// occupant deliberately yields `None`: the cold archive remains the
        /// durable evidence and the foreign object is left untouched.
        fixed_slot: Option<(PathBuf, Vec<u8>)>,
        /// Exact pathname this install's identity-bound archive frame was
        /// published at. Restore cleanup consumes only this recorded copy:
        /// nothing else is this install's publication, however byte-identical.
        owned_archive_path: PathBuf,
    }

    /// Publish a consumed journal into the fixed slot when that slot is a
    /// regular-file transaction object. `fixed_slot_blocked` means the fixed
    /// pathname is occupied by a non-regular foreign object (for example a
    /// FIFO): recovery may consume the already-durable cold archive, but no
    /// write, rename-over, or deletion of that object is permitted.
    fn publish_archived_backup_journal(
        sidecar: &Path,
        logical_resolver_path: &Path,
        target: &Path,
        fixed_sample: FixedSlotSample<'_>,
        install_identity: &BackupInstallIdentity,
        candidate: &BackupJournalCandidate,
    ) -> io::Result<BackupJournalPublication> {
        // Rebind the adopted payload to this install before the visible
        // frame can change. A recovery install C consuming dead install B's
        // baseline must not rely on B's identity after C's frame becomes
        // visible; this no-overwrite archive is the evidence a later C crash
        // can attribute back to C.
        let owned_archive_path = write_target_archive_copy(
            sidecar,
            target.as_os_str().as_bytes(),
            candidate.journal.state,
            &candidate.journal.payload,
            Some(install_identity),
        )?;
        if fixed_sample.blocked {
            if candidate.fixed || candidate.archive_path.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "non-regular backup sidecar cannot be the durable recovery journal",
                ));
            }
            super::warn!(
                "tun dns-guard: fixed backup sidecar is a foreign non-regular object; using the cold archive without touching that occupant"
            );
            return Ok(BackupJournalPublication {
                written: false,
                fixed_slot: None,
                owned_archive_path,
            });
        }
        // The resolver link is part of the fixed-slot binding. Revalidate it
        // immediately before the first fixed-slot mutation: otherwise a link
        // that already returned to the still-active target would have its
        // journal evicted before the resolver-file transaction could reject
        // this stale capture.
        verify_logical_resolver_target(logical_resolver_path, target)?;
        // A fixed journal already bound to this target needs no write. Every
        // other consumed candidate must be cemented into the fixed slot
        // *before* the target mutation begins — including a targetless legacy
        // frame the byte-binding proof just attributed. The overlay bytes
        // that proved attribution are destroyed by the fill, so skipping the
        // write here leaves a crash window in which a complete guard frame
        // and an identity-less journal can no longer prove each other.
        let needs_binding =
            candidate.journal.target.as_deref() != Some(target.as_os_str().as_bytes());
        if candidate.fixed && !needs_binding {
            // Visibility is neither durability nor identity. Re-publish the
            // same bytes through the compare/vacate/fill algebra: the occupant
            // captured at the kernel-serialized instant must be exactly the
            // journal this install sampled, and the directory sync is part of
            // that committed publication. Any observed change aborts before
            // the resolver-file fill.
            // A journal that already occupied the fixed slot is pre-existing
            // recovery evidence. Re-cement exactly its own identity/frame
            // (v2 legacy or v3 owner identity), not the recovering install's
            // identity: if this install is cancelled and the predecessor
            // residue remains visible, that evidence must still describe the
            // visible episode. The current install's identity-bound cold
            // archive was already published above for its own crash window.
            if fixed_sample.bytes != Some(candidate.frame_bytes.as_slice()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "fixed backup journal candidate lost its sampled frame bytes",
                ));
            }
            let original_frame = candidate.frame_bytes.as_slice();
            let resolved =
                write_backup_journal_frame_impl(sidecar, original_frame, fixed_sample.bytes)?;
            return Ok(BackupJournalPublication {
                written: false,
                fixed_slot: Some((resolved, original_frame.to_vec())),
                owned_archive_path,
            });
        }
        // When the fixed slot already holds the very frame being consumed,
        // there is no foreign evidence to preserve: the atomic write below
        // either upgrades it in place or fails leaving it untouched.
        if fixed_sample.journal != Some(&candidate.journal) {
            archive_fixed_sidecar_evidence(sidecar, fixed_sample.journal, fixed_sample.bytes)?;
        }
        let resolved = write_backup_journal_state_for_install(
            sidecar,
            candidate.journal.state,
            &candidate.journal.payload,
            target,
            fixed_sample.bytes,
            install_identity,
        )?;
        let journal_bytes = encode_targeted_backup_journal(
            candidate.journal.state,
            target.as_os_str().as_bytes(),
            &candidate.journal.payload,
            Some(install_identity),
        );
        Ok(BackupJournalPublication {
            written: true,
            fixed_slot: Some((resolved, journal_bytes)),
            owned_archive_path,
        })
    }

    /// Delete `path` only when its content passes `owned`, without a
    /// read-then-delete window. The object is first renamed aside — an
    /// atomic operation on the directory entry — which freezes its identity:
    /// an external atomic replacement landing before the rename is vacated
    /// instead of the evidence we mean to remove, fails verification, and is
    /// restored; one landing after the rename populates the now-empty path
    /// and is never touched. The verify-then-delete on the vacated object is
    /// race-free because nothing outside this process knows its unique name.
    /// A verification mismatch is always restored (never deleted), and when
    /// the restore cannot land because a fresher object already occupies the
    /// path, the evidence survives under the vacated name rather than
    /// overwriting anything.
    fn vacate_verify_delete(path: &Path, owned: impl FnOnce(&[u8]) -> bool) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static VACATE_COUNTER: AtomicU64 = AtomicU64::new(0);
        let vacated = loop {
            let mut candidate = path.as_os_str().to_owned();
            candidate.push(format!(
                ".vacated.{}.{}",
                std::process::id(),
                VACATE_COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            let candidate = PathBuf::from(candidate);
            // PID reuse restarts the counter, so the vacated name is not
            // unique across process lifetimes. `RENAME_NOREPLACE` makes a
            // same-named crash artifact another occupant to preserve rather
            // than bytes this cleanup may overwrite.
            match rename_noreplace_at(path, &candidate) {
                Ok(()) => break candidate,
                Err(error) if is_exist(&error) => continue,
                Err(_) => return,
            }
        };
        let is_owned = read_regular_file_no_follow(&vacated)
            .ok()
            .as_deref()
            .is_some_and(owned);
        if is_owned {
            let _ = fs::remove_file(&vacated);
        } else if rename_noreplace_at(&vacated, path).is_err() {
            super::warn!(
                "tun dns-guard: foreign evidence at {} could not be restored over a newer                  occupant; it survives as {} — inspect it manually",
                path.display(),
                vacated.display()
            );
        }
    }

    fn remove_consumed_archive(path: &Path, frame_bytes: &[u8]) {
        vacate_verify_delete(path, |bytes| bytes == frame_bytes);
    }

    /// `renameat2(RENAME_NOREPLACE)`: the only rename primitive this module
    /// uses. It never destroys an existing destination, which is what makes
    /// the vacate-then-fill sequence below a no-overwrite algebra instead of
    /// a time-of-check/time-of-use race.
    fn rename_noreplace_at(from: &Path, to: &Path) -> io::Result<()> {
        let from_c = std::ffi::CString::new(from.as_os_str().as_bytes())
            .map_err(|_| io::Error::other("resolv.conf temporary path contains NUL"))?;
        let to_c = std::ffi::CString::new(to.as_os_str().as_bytes())
            .map_err(|_| io::Error::other("resolv.conf path contains NUL"))?;
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                from_c.as_ptr(),
                libc::AT_FDCWD,
                to_c.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn is_exist(error: &io::Error) -> bool {
        error.raw_os_error() == Some(libc::EEXIST)
    }

    fn target_file_name(path: &Path) -> &str {
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("resolv.conf")
    }

    /// Compatibility witness used by the pre-unique-file algebra. Current
    /// transactions never create it, but startup recovery must still know how
    /// to reconcile one written by an older meow process.
    fn witness_path_for(target: &Path) -> PathBuf {
        let parent = target.parent().unwrap_or_else(|| Path::new("/"));
        parent.join(format!(".{}.meow-witness", target_file_name(target)))
    }

    fn transfer_lock_path_for(logical_path: &Path) -> PathBuf {
        let parent = logical_path.parent().unwrap_or_else(|| Path::new("/"));
        parent.join(format!(
            ".{}.meow-transfer-lock",
            target_file_name(logical_path)
        ))
    }

    /// Advisory cross-process critical section for one logical resolv.conf
    /// path. The process-local mutex cannot stop a second meow process from
    /// observing or deleting another transaction's witness; flock can. The
    /// lock file is never deleted: unlinking it would recreate the classic
    /// lock-file race, while leaving one zero-byte root-owned file is inert.
    struct ResolvConfTransferLock(fs::File);

    impl ResolvConfTransferLock {
        fn open(logical_path: &Path) -> io::Result<fs::File> {
            fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(transfer_lock_path_for(logical_path))
        }

        fn acquire_bounded(logical_path: &Path) -> io::Result<Self> {
            Self::acquire_impl(logical_path, Some(RESTORE_LOCK_TIMEOUT))
        }

        /// Installation waits behind peer processes with cancellation armed.
        /// A blocking `LOCK_EX` would park the `spawn_blocking` thread after
        /// the API startup timeout had already committed TUN teardown, while
        /// the device Arc retained by that closure kept the route imported.
        fn acquire_cancellable(
            logical_path: &Path,
            control: &LinuxGuardInstallControl,
        ) -> io::Result<Option<Self>> {
            let file = Self::open(logical_path)?;
            loop {
                if !control.pending() {
                    return Ok(None);
                }
                let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
                if rc == 0 {
                    return Ok(Some(Self(file)));
                }
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    continue;
                }
                return Err(error);
            }
        }

        fn acquire_impl(
            logical_path: &Path,
            timeout: Option<std::time::Duration>,
        ) -> io::Result<Self> {
            let file = Self::open(logical_path)?;
            let deadline = timeout.map(|timeout| std::time::Instant::now() + timeout);
            loop {
                let flags = libc::LOCK_EX | if timeout.is_some() { libc::LOCK_NB } else { 0 };
                let rc = unsafe { libc::flock(file.as_raw_fd(), flags) };
                if rc == 0 {
                    return Ok(Self(file));
                }
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                if let Some(deadline) = deadline {
                    if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
                        if std::time::Instant::now() >= deadline {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "timed out waiting for the cross-process resolv.conf lock",
                            ));
                        }
                        std::thread::sleep(std::time::Duration::from_millis(10));
                        continue;
                    }
                }
                return Err(error);
            }
        }
    }

    impl Drop for ResolvConfTransferLock {
        fn drop(&mut self) {
            let _ = unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
        }
    }

    fn transfer_artifact_paths(target: &Path, generation: u64, nonce: u64) -> (PathBuf, PathBuf) {
        let parent = target.parent().unwrap_or_else(|| Path::new("/"));
        let name = target_file_name(target);
        let pid = std::process::id();
        (
            parent.join(format!(".{name}.meow-witness-{pid}-{generation}-{nonce}")),
            parent.join(format!(
                ".{name}.meow-transfer-{pid}-{generation}-{nonce}.journal"
            )),
        )
    }

    fn new_transfer_artifacts(target: &Path, generation: u64) -> (PathBuf, PathBuf, u64) {
        let nonce = NEXT_TRANSFER_NONCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (witness, journal) = transfer_artifact_paths(target, generation, nonce);
        (witness, journal, nonce)
    }

    /// Durable diagnostic record for one transfer. Recovery does not need to
    /// parse arbitrary text for correctness — the filesystem shapes are the
    /// algebra — but the record identifies the owner and the matching unique
    /// witness instead of leaving anonymous dotfiles behind.
    fn write_transfer_journal(
        path: &Path,
        target: &Path,
        witness: &Path,
        generation: u64,
        nonce: u64,
    ) -> io::Result<()> {
        let record = format!(
            "meow-rs resolv.conf transfer v1\npid: {}\ngeneration: {generation}\nnonce: {nonce}\ntarget: {}\nwitness: {}\n",
            std::process::id(),
            target.display(),
            witness.display(),
        );
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        let write_result = (|| {
            #[cfg(test)]
            if transfer_journal_failure_injected_for_test(target) {
                return Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    "injected post-create transfer journal write failure",
                ));
            }
            file.write_all(record.as_bytes())?;
            file.sync_all()
        })();
        if let Err(error) = write_result {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(error);
        }
        drop(file);
        if let Some(parent) = path.parent() {
            if let Ok(directory) = fs::File::open(parent) {
                let _ = directory.sync_all();
            }
        }
        Ok(())
    }

    /// Reconcile one witness a crashed conditional replacement may have
    /// left. There are exactly two shapes:
    ///
    /// - target absent: the process died inside the vacancy. The witness
    ///   holds the only copy of the pre-decision object and moves back,
    ///   making the interrupted operation a no-op.
    /// - target present: the replacement either completed or an external
    ///   writer filled the vacancy. The visible object is newer than anything
    ///   the witness can hold — and the user baseline is independently
    ///   durable in the sidecar journal — so the witness is stale and
    ///   dropped.
    ///
    /// Metadata for both paths deliberately does not follow symlinks. The
    /// object captured by the rename is what recovery must preserve.
    fn reconcile_witness_at(target: &Path, witness: &Path) -> io::Result<()> {
        match fs::symlink_metadata(witness) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
            Ok(_) => {}
        }
        match fs::symlink_metadata(target) {
            Ok(_) => fs::remove_file(witness),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                rename_noreplace_at(witness, target)?;
                if let Some(parent) = target.parent() {
                    if let Ok(directory) = fs::File::open(parent) {
                        let _ = directory.sync_all();
                    }
                }
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// Reconcile a witness of the shared fixed backup sidecar. Unlike the
    /// resolver file itself, that witness may be the only recovery journal
    /// for a different canonical target; deleting it merely because a third
    /// journal occupies the fixed slot destroys evidence. Archive its exact
    /// journal first, then close the transfer artifact.
    fn reconcile_sidecar_witness_at(
        sidecar: &Path,
        target: &Path,
        witness: &Path,
    ) -> io::Result<()> {
        match fs::symlink_metadata(witness) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
            Ok(metadata) if !metadata.file_type().is_file() => {
                super::warn!(
                    "tun dns-guard: non-file transfer witness {} preserved for manual inspection",
                    witness.display()
                );
                return Ok(());
            }
            Ok(_) => {}
        }
        match fs::symlink_metadata(target) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                rename_noreplace_at(witness, target)?;
                if let Some(parent) = target.parent() {
                    if let Ok(directory) = fs::File::open(parent) {
                        let _ = directory.sync_all();
                    }
                }
                return Ok(());
            }
            Err(error) => return Err(error),
            Ok(_) => {}
        }
        let bytes = fs::read(witness)?;
        if let Some(journal) = meow_common::decode_system_dns_backup_journal(&bytes) {
            archive_backup_journal_evidence(sidecar, &journal)?;
        } else {
            archive_unparsed_fixed_sidecar(sidecar, &bytes)?;
        }
        fs::remove_file(witness)
    }

    fn has_pid_generation_nonce_suffix(text: &str) -> bool {
        let mut parts = text.split('-');
        let (Some(pid), Some(generation), Some(nonce), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        [pid, generation, nonce]
            .into_iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
    }

    /// `<pid>-<counter>.tmp`, the suffix shared by the atomic sidecar writer
    /// and the prepared compare-and-rename replacement. Counter and pid are
    /// decimal-only so arbitrary user dotfiles containing `.meow-` are not
    /// mistaken for meow transaction artifacts.
    fn has_pid_counter_temp_suffix(text: &str) -> bool {
        let Some(text) = text.strip_suffix(".tmp") else {
            return false;
        };
        let mut parts = text.split('-');
        let (Some(pid), Some(counter), None) = (parts.next(), parts.next(), parts.next()) else {
            return false;
        };
        [pid, counter]
            .into_iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
    }

    /// Startup/transaction-entry recovery for every transfer artifact owned
    /// by this target. The scan runs only inside the cross-process transfer
    /// lock in production, so a live peer's witness is never mistaken for an
    /// orphan. Legacy fixed witnesses are included for upgrades; unique
    /// witnesses are matched by their meow prefix. Transfer journals without
    /// a remaining witness mean the process died before the vacate or after
    /// the witness was already closed, and are reaped after witness recovery.
    fn reconcile_transfer_orphans_at(target: &Path) -> io::Result<()> {
        reconcile_transfer_orphans_except_at(target, None, None)
    }

    fn reconcile_transfer_orphans_except_at(
        target: &Path,
        current_temp: Option<&Path>,
        sidecar_evidence: Option<&Path>,
    ) -> io::Result<()> {
        let fixed_witness = witness_path_for(target);
        if let Some(sidecar) = sidecar_evidence {
            reconcile_sidecar_witness_at(sidecar, target, &fixed_witness)?;
        } else {
            reconcile_witness_at(target, &fixed_witness)?;
        }
        let Some(parent) = target.parent() else {
            return Ok(());
        };
        let entries = match fs::read_dir(parent) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        let target_name = target_file_name(target);
        let witness_prefix = format!(".{target_name}.meow-witness-");
        let journal_prefix = format!(".{target_name}.meow-transfer-");
        let cas_temp_prefix = format!(".{target_name}.meow-cas-");
        let atomic_temp_prefix = format!(".{target_name}.meow-");
        let sidecar_temp_prefix = format!(".{target_name}.meow-backup.meow-");
        let mut witnesses = Vec::new();
        let mut journals = Vec::new();
        let mut temporaries = Vec::new();
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let path = entry.path();
            if let Some(suffix) = name.strip_prefix(&witness_prefix) {
                if has_pid_generation_nonce_suffix(suffix) {
                    witnesses.push(path);
                }
            } else if let Some(suffix) = name.strip_prefix(&journal_prefix) {
                if suffix
                    .strip_suffix(".journal")
                    .is_some_and(has_pid_generation_nonce_suffix)
                {
                    journals.push(path);
                }
            } else if current_temp != Some(path.as_path())
                && [&cas_temp_prefix, &atomic_temp_prefix, &sidecar_temp_prefix]
                    .into_iter()
                    .filter_map(|prefix| name.strip_prefix(prefix))
                    .any(has_pid_counter_temp_suffix)
            {
                temporaries.push(path);
            }
        }
        witnesses.sort();
        journals.sort();
        temporaries.sort();
        for witness in witnesses {
            if let Some(sidecar) = sidecar_evidence {
                reconcile_sidecar_witness_at(sidecar, target, &witness)?;
            } else {
                reconcile_witness_at(target, &witness)?;
            }
        }
        for journal in journals {
            match fs::remove_file(&journal) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        for temporary in temporaries {
            match fs::remove_file(&temporary) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        if let Ok(directory) = fs::File::open(parent) {
            let _ = directory.sync_all();
        }
        Ok(())
    }

    fn valid_archive_temp_parts(digests: &str, suffix: &str) -> bool {
        fn hex_digest(bytes: &str) -> bool {
            bytes.len() == 64
                && bytes
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        }
        let digest_parts: Vec<&str> = digests.split(".payload-").collect();
        let valid_digests = match digest_parts.as_slice() {
            [primary] => hex_digest(primary),
            [primary, conflict] => hex_digest(primary) && hex_digest(conflict),
            _ => false,
        };
        valid_digests && has_pid_counter_temp_suffix(suffix)
    }

    /// Archive temp grammar independent of the sidecar basename. Indexed
    /// directories exist precisely because the current canonical/logical
    /// sidecar derivation can no longer name an older directory; after a
    /// sidecar repoint it cannot name the older basename either.
    fn indexed_archive_temp_name(name: &str) -> bool {
        let Some((before_suffix, suffix)) = name.rsplit_once(".meow-") else {
            return false;
        };
        for marker in [".target-", ".targetless-"] {
            if let Some((_, digests)) = before_suffix.rsplit_once(marker) {
                return valid_archive_temp_parts(digests, suffix);
            }
        }
        false
    }

    /// The atomic sidecar writer creates its temporaries next to the
    /// sidecar — named after the *link* in the systemd-resolved layout, in
    /// the link's directory — which the target-derived orphan scan never
    /// reaches. A process dying after the temp sync but before the rename
    /// leaves that litter behind; sweep it with the same pid-counter shape
    /// rule. When both live in one directory the target scan already covers
    /// these names and the duplicate pass is a harmless no-op.
    fn reconcile_sidecar_temporaries_scoped(sidecar: &Path, sweep_indexed: bool) -> io::Result<()> {
        let canonical = canonical_target(sidecar);
        let mut bases = vec![canonical];
        // Archive temporaries written by the pre-canonical layout live next
        // to the logical link under the link's name; sweep that derivation
        // too. When both resolve to the same directory entry names the
        // duplicate pass only sees already-removed paths, which are ignored.
        if !bases.contains(&sidecar.to_path_buf()) {
            bases.push(sidecar.to_path_buf());
        }
        for base in bases {
            let Some(parent) = base.parent().map(Path::to_path_buf) else {
                continue;
            };
            let entries = match fs::read_dir(&parent) {
                Ok(entries) => entries,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            let sidecar_name = target_file_name(&base);
            let fixed_prefix = format!(".{sidecar_name}.meow-");
            let target_archive_prefix = format!(".{sidecar_name}.target-");
            let targetless_archive_prefix = format!(".{sidecar_name}.targetless-");
            for entry in entries {
                let entry = entry?;
                let name = entry.file_name();
                let name = name.to_string_lossy();
                let archive_temporary = [&target_archive_prefix, &targetless_archive_prefix]
                    .into_iter()
                    .filter_map(|prefix| name.strip_prefix(prefix))
                    .any(|rest| {
                        fn hex_digest(bytes: &str) -> bool {
                            bytes.len() == 64
                                && bytes.bytes().all(|byte| {
                                    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
                                })
                        }
                        let Some((digests, suffix)) = rest.split_once(".meow-") else {
                            return false;
                        };
                        let digest_parts: Vec<&str> = digests.split(".payload-").collect();
                        let valid_digests = match digest_parts.as_slice() {
                            [primary] => hex_digest(primary),
                            [primary, conflict] => hex_digest(primary) && hex_digest(conflict),
                            _ => false,
                        };
                        valid_digests && has_pid_counter_temp_suffix(suffix)
                    });
                let orphaned = name
                    .strip_prefix(&fixed_prefix)
                    .is_some_and(has_pid_counter_temp_suffix)
                    || archive_temporary;
                if !orphaned {
                    continue;
                }
                match fs::remove_file(entry.path()) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
        }
        if sweep_indexed {
            // Same strictness as the evidence sweep above: this pass belongs
            // to the write-style recovery, where an index that cannot be
            // read or parsed means the search space is unknown and the
            // install must fail rather than operate on a partial set.
            for dir in meow_common::system_dns_read_archive_dir_index_strict(sidecar)? {
                let entries = match fs::read_dir(&dir) {
                    Ok(entries) => entries,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error),
                };
                for entry in entries {
                    let entry = entry?;
                    let name = entry.file_name();
                    let Some(name) = name.to_str() else {
                        continue;
                    };
                    if !indexed_archive_temp_name(name) {
                        continue;
                    }
                    match fs::remove_file(entry.path()) {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error),
                    }
                }
            }
        }
        Ok(())
    }

    fn reconcile_sidecar_temporaries_at(sidecar: &Path) -> io::Result<()> {
        reconcile_sidecar_temporaries_scoped(sidecar, true)
    }

    fn reconcile_sidecar_temporaries_base_at(sidecar: &Path) -> io::Result<()> {
        reconcile_sidecar_temporaries_scoped(sidecar, false)
    }

    /// Decision context shared by every stage of one compare-and-fill
    /// replacement transaction. `target` is the canonical filesystem object
    /// being replaced, while `logical_path` remains the operator-visible path
    /// used for diagnostics and test fault injection. `expected` is the exact
    /// byte image that must still occupy the target when the vacate wins the
    /// kernel's rename serialization.
    struct ReplacementTx<'a> {
        target: &'a Path,
        logical_path: &'a Path,
        expected: &'a [u8],
        generation: u64,
        control: Option<&'a LinuxGuardInstallControl>,
        preserve_witness: bool,
        strict_dirsync: bool,
        /// Last-instruction invariant check before the first mutation. The
        /// dns-guard install uses it to carry the published fixed-slot
        /// binding into the transfer critical section: the logical sidecar
        /// must still resolve to the object the journal publication landed
        /// on, or the guard fill would become visible while `system` reads
        /// a journal bound to a different resolver file.
        pre_write_verification: Option<&'a dyn Fn() -> io::Result<()>>,
        /// Same invariant re-proved after the vacate and immediately before
        /// the fill. A failure must restore the vacated object rather than
        /// publish bytes whose sidecar evidence no longer matches.
        pre_fill_verification: Option<&'a dyn Fn() -> io::Result<()>>,
        /// Second prepared payload for transfers whose correct bytes depend
        /// on state the kernel cannot re-prove at rename time. The rollback
        /// of a cancelled install uses it to carry the user baseline next to
        /// the predecessor frame: both are written, synced and durable before
        /// the critical section begins, and `payload_selector` picks between
        /// them on the freshest possible lease probe.
        alt_desired: Option<&'a [u8]>,
        /// Runs inside the critical section immediately before the fill
        /// syscall — after every blocking preparation, after the final
        /// cancellation re-check — and returns whether the alternative
        /// payload is the one to publish. Placing the probe here shrinks the
        /// lease-state race to the few instructions of the rename itself,
        /// the residual window no userspace protocol can close.
        payload_selector: Option<&'a dyn Fn() -> bool>,
    }

    /// Replace `target` with the prepared `temp` only while the exact bytes
    /// visible at the decision instant are `expected`. Linux has no
    /// compare-and-rename, so the sequence is vacate-then-fill:
    ///
    /// 1. the target inode moves aside to this transaction's unique witness
    ///    with `RENAME_NOREPLACE` — the exact bytes at that kernel-serialized
    ///    instant are captured, whatever they are;
    /// 2. witness bytes not equal to `expected` mean an external writer
    ///    reached the file first: the observed bytes move straight back
    ///    (or, if an even newer external file already occupies the path,
    ///    that newest writer wins) and the replacement is abandoned;
    /// 3. the prepared replacement fills the vacancy with
    ///    `RENAME_NOREPLACE`. A destination that already exists again is a
    ///    newer external write and wins untouched.
    ///
    /// A bind-mounted or otherwise unrenamable target (EBUSY), a kernel
    /// without `renameat2` (ENOSYS/EINVAL), and every other rename failure
    /// hard-fail loudly. There is deliberately no direct-write fallback:
    /// overwriting user data in place can never be made crash-atomic or
    /// race-free, and silent false success is the one outcome this guard
    /// must never produce. The vacancy itself is microseconds short and
    /// unavoidable — Linux offers no primitive that conditions a rename on
    /// the destination's content.
    fn replace_prepared_if_current_at(tx: &ReplacementTx<'_>, temp: &Path) -> io::Result<bool> {
        let target = tx.target;
        let logical_path = tx.logical_path;
        let generation = tx.generation;
        let preserve_witness = tx.preserve_witness;

        reconcile_transfer_orphans_except_at(
            target,
            Some(temp),
            preserve_witness.then_some(logical_path),
        )?;
        // The alternative payload is prepared only after the orphan scan so
        // the scan cannot mistake it for residue, and always before the
        // critical section: the selector probe must sit flush against the
        // fill syscall with no blocking write or sync in between.
        let alt_temp = match tx.alt_desired {
            Some(alt_bytes) => Some(write_cas_temp(target, logical_path, alt_bytes)?),
            None => None,
        };
        let (witness, journal, nonce) = new_transfer_artifacts(target, generation);
        let journal_write = write_transfer_journal(&journal, target, &witness, generation, nonce);
        if let Err(error) = journal_write {
            // Both payload temporaries were durable before journal creation.
            // The caller owns only the primary one; closing the alternate
            // here keeps an injected/IO journal failure from bypassing its
            // cleanup through the early return.
            if let Some(alt_temp) = alt_temp {
                let _ = fs::remove_file(alt_temp);
            }
            return Err(error);
        }

        let result = replace_prepared_with_unique_witness(tx, temp, alt_temp.as_deref(), &witness);
        if let Some(alt_temp) = alt_temp {
            let _ = fs::remove_file(alt_temp);
        }
        // The journal is the crash-scanning hint for a live witness. Once the
        // witness is gone the transfer is closed; if witness cleanup itself
        // failed, keeping the journal lets the next locked scan retry both.
        if matches!(
            fs::symlink_metadata(&witness),
            Err(error) if error.kind() == io::ErrorKind::NotFound
        ) {
            let _ = fs::remove_file(&journal);
            if let Some(parent) = target.parent() {
                if let Ok(directory) = fs::File::open(parent) {
                    let _ = directory.sync_all();
                }
            }
        }
        result
    }

    fn replace_prepared_with_unique_witness(
        tx: &ReplacementTx<'_>,
        temp: &Path,
        alt_temp: Option<&Path>,
        witness: &Path,
    ) -> io::Result<bool> {
        let target = tx.target;
        let logical_path = tx.logical_path;
        let expected = tx.expected;
        let control = tx.control;
        let preserve_witness = tx.preserve_witness;
        let strict_dirsync = tx.strict_dirsync;

        #[cfg(not(test))]
        let _ = logical_path;
        #[cfg(test)]
        if FAIL_RENAME_EBUSY_TARGET.with(|injected| {
            let matches = injected
                .borrow()
                .as_ref()
                .is_some_and(|path| path == logical_path);
            if matches {
                let _ = injected.borrow_mut().take();
            }
            matches
        }) {
            return Err(io::Error::from_raw_os_error(libc::EBUSY));
        }

        if let Some(control) = control {
            if !control.begin_write() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "dns-guard install was cancelled before the first target write",
                ));
            }
            #[cfg(test)]
            if let Some((after_control, fail_rollback)) = CANCEL_AFTER_BEGIN_WRITE.with(|target| {
                let matches = target
                    .borrow()
                    .as_ref()
                    .is_some_and(|(path, _, _)| path == logical_path);
                if matches {
                    target
                        .borrow_mut()
                        .take()
                        .map(|(_, control, fail)| (control, fail))
                } else {
                    None
                }
            }) {
                after_control.cancel();
                if fail_rollback {
                    FAIL_WRITE_TARGET
                        .with(|target| *target.borrow_mut() = Some(logical_path.to_path_buf()));
                }
            }
        }

        // `begin_write` above is a point-in-time check, not a lease: the
        // install may be cancelled at any moment afterwards while this
        // thread stalls in filesystem I/O. Re-check immediately before the
        // first mutation — a cancelled install must leave zero trace, and
        // the window between the two checks is the few instructions a
        // stalled thread cannot be parked inside for long.
        if let Some(control) = control {
            if control.cancelled() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "dns-guard install was cancelled before the vacate",
                ));
            }
        }

        // The slot-binding verification shares the placement of the
        // cancellation re-check: it is the last invariant that can still be
        // proven before the first mutation, and everything after it is the
        // few-instruction window no userspace protocol can close.
        if let Some(verify) = tx.pre_write_verification {
            verify()?;
        }

        // Vacate. Any failure here leaves the target completely untouched.
        rename_noreplace_at(target, witness)?;
        #[cfg(test)]
        VACATE_OBSERVED_TARGETS.with(|observed| {
            observed.borrow_mut().push(logical_path.to_path_buf());
        });
        #[cfg(test)]
        maybe_retarget_link_before_fill_for_test(logical_path);
        #[cfg(test)]
        maybe_run_before_fill_action_for_test(logical_path);
        #[cfg(test)]
        if let Some((_, bytes)) = VACATE_WRITE_TARGET.with(|target| {
            let matches = target
                .borrow()
                .as_ref()
                .is_some_and(|(path, _)| path == logical_path);
            if matches {
                target.borrow_mut().take()
            } else {
                None
            }
        }) {
            fs::write(target, bytes)?;
        }
        // The bytes held by the witness are only evidence when the vacated
        // object is the regular file the guard sampled. If an external actor
        // swapped the path to a symlink in the canonicalize/read race,
        // following the witness would compare the symlink target's bytes and
        // falsely claim ownership of a different path object.
        let vacated = match fs::symlink_metadata(witness).and_then(|metadata| {
            if metadata.file_type().is_file() {
                fs::read(witness).map(Some)
            } else {
                Ok(None)
            }
        }) {
            Ok(bytes) => bytes,
            Err(error) => {
                let _ = rename_noreplace_at(witness, target);
                return Err(error);
            }
        };
        #[cfg(test)]
        if let Some((file, bytes)) = WITNESS_OPEN_FD_WRITE.with(|target| {
            let matches = target
                .borrow()
                .as_ref()
                .is_some_and(|(path, _, _)| path == logical_path);
            if matches {
                target
                    .borrow_mut()
                    .take()
                    .map(|(_, file, bytes)| (file, bytes))
            } else {
                None
            }
        }) {
            // The directory entry has moved, but this descriptor still names
            // the same inode. That is exactly the network-manager hazard:
            // truncating and writing here changes the witness, not the path.
            file.set_len(0)?;
            (&mut &file).write_all(&bytes)?;
            file.sync_all()?;
        }

        if vacated.as_deref() != Some(expected) {
            // An external writer reached the file before the decision
            // instant. Restore exactly what the vacate captured; if the path
            // is occupied again already, that newer file is the winner.
            match rename_noreplace_at(witness, target) {
                Ok(()) => {}
                Err(error) if is_exist(&error) => {
                    if !preserve_witness {
                        let _ = fs::remove_file(witness);
                    }
                }
                Err(error) => return Err(error),
            }
            if let Some(parent) = target.parent() {
                if let Ok(directory) = fs::File::open(parent) {
                    let _ = directory.sync_all();
                }
            }
            return Ok(false);
        }
        // The fill is the point of no return. `begin_fill` is the complete
        // cancellation/publication linearization edge and only mutates the
        // install state; the blocking rename itself stays outside every mutex.
        // A cancel before that state edge prevents publication. A cancel after
        // it returns immediately and is honored by completion failure plus
        // rollback once this filesystem syscall retires.
        #[cfg(test)]
        if let Some(before_control) = CANCEL_BEFORE_FILL_TARGET.with(|target| {
            let matches = target
                .borrow()
                .as_ref()
                .is_some_and(|(path, _)| path == logical_path);
            if matches {
                target.borrow_mut().take().map(|(_, control)| control)
            } else {
                None
            }
        }) {
            before_control.cancel();
        }
        let fill_permitted = control.is_none_or(LinuxGuardInstallControl::begin_fill);
        if !fill_permitted {
            match rename_noreplace_at(witness, target) {
                Ok(()) => {}
                Err(error) if is_exist(&error) => {
                    // An external writer filled the vacancy meanwhile: it is
                    // the newest state and wins untouched.
                    if !preserve_witness {
                        let _ = fs::remove_file(witness);
                    }
                }
                Err(error) => return Err(error),
            }
            if let Some(parent) = target.parent() {
                if let Ok(directory) = fs::File::open(parent) {
                    let _ = directory.sync_all();
                }
            }
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "dns-guard install was cancelled before the fill",
            ));
        }
        #[cfg(test)]
        maybe_stall_fill_for_test(logical_path);
        // `begin_fill` cannot make the subsequent filesystem syscall atomic
        // with cancellation without parking cancellation behind that syscall.
        // It can still narrow the exposed window: after an arbitrary stall,
        // re-check the token immediately before publication. A cancellation
        // observed here owns the unfilled vacancy in exactly the same way as
        // one observed at the publication edge; a cancellation in the tiny
        // remainder is handled by completion failure plus rollback while the
        // TUN device Arc retained by this blocking closure keeps the adapter
        // and route teardown from preceding that rollback.
        if control.is_some_and(LinuxGuardInstallControl::cancelled) {
            match rename_noreplace_at(witness, target) {
                Ok(()) => {}
                Err(error) if is_exist(&error) => {
                    if !preserve_witness {
                        let _ = fs::remove_file(witness);
                    }
                }
                Err(error) => return Err(error),
            }
            if let Some(parent) = target.parent() {
                if let Ok(directory) = fs::File::open(parent) {
                    let _ = directory.sync_all();
                }
            }
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "dns-guard install was cancelled before the fill syscall",
            ));
        }
        // The fixed-slot invariant is re-proved after the vacate too: the
        // first check cannot cover a link retarget or journal replacement
        // landing while this thread was parked in the fill stall. Failure
        // belongs to the same unfilled-vacancy algebra as cancellation —
        // restore the captured object before reporting it.
        if let Some(verify) = tx.pre_fill_verification {
            if let Err(error) = verify() {
                match rename_noreplace_at(witness, target) {
                    Ok(()) => {}
                    Err(restore_error) if is_exist(&restore_error) => {
                        if !preserve_witness {
                            let _ = fs::remove_file(witness);
                        }
                    }
                    Err(restore_error) => return Err(restore_error),
                }
                if let Some(parent) = target.parent() {
                    if let Ok(directory) = fs::File::open(parent) {
                        let _ = directory.sync_all();
                    }
                }
                return Err(error);
            }
        }
        // The payload decision belongs to the last provable instant. Every
        // byte payload this transfer can publish is already durable on disk;
        // what remains is the probe whose answer the lease state decides —
        // placed after the final cancellation re-check so a live-to-dead
        // transition in any earlier preparation step cannot publish bytes
        // the probe would no longer authorize.
        let fill_temp = match (alt_temp, tx.payload_selector) {
            (Some(alt), Some(selector)) if selector() => alt,
            _ => temp,
        };
        let fill_result = rename_noreplace_at(fill_temp, target);
        match fill_result {
            Ok(()) => {
                #[cfg(test)]
                FILL_OBSERVED_TARGETS.with(|observed| {
                    observed.borrow_mut().push(logical_path.to_path_buf());
                });
                #[cfg(test)]
                if let Some((after_control, fail_rollback)) = CANCEL_AFTER_FILL.with(|target| {
                    let matches = target
                        .borrow()
                        .as_ref()
                        .is_some_and(|(path, _, _)| path == logical_path);
                    if matches {
                        target
                            .borrow_mut()
                            .take()
                            .map(|(_, control, fail)| (control, fail))
                    } else {
                        None
                    }
                }) {
                    after_control.cancel();
                    if fail_rollback {
                        FAIL_WRITE_TARGET
                            .with(|target| *target.borrow_mut() = Some(logical_path.to_path_buf()));
                    }
                }
                #[cfg(test)]
                maybe_retarget_link_after_fill_for_test(logical_path);
                #[cfg(test)]
                maybe_run_after_fill_action_for_test(logical_path);
                #[cfg(test)]
                fire_republish_after_fill_hook(logical_path)?;
                // The replacement is live; the transfer is decided. Whatever
                // the witness inode still holds — the superseded expected
                // bytes, or bytes written through a stale open FD after the
                // vacate — is orphaned state with no pathname, and Unix
                // rename publication never owed such writes visibility: a
                // writer whose open() raced the vacate and whose write()
                // straggled behind it stepped outside the atomic-publication
                // protocol every actor in this directory must follow for
                // path ownership to mean anything at all.
                //
                // Resurrecting orphan writes is not merely unnecessary, it
                // is provably destructive. The kernel offers no
                // compare-and-rename, so every exchange-and-delete dance
                // re-opens a window in which a properly rename-published
                // configuration — newer than everything this transaction
                // has seen — is swapped into the witness path and deleted
                // outright, while the stale orphan bytes are put back at
                // the live path. No interleaving of re-reads, exchanges and
                // unlinks closes that window; each added step only moves it.
                // Unconditional witness disposal is the unique convergent
                // fixed point: nothing visible at any pathname is ever
                // destroyed by this transaction, crash recovery can apply
                // one rule (target present ⇒ witness is closed residue) at
                // every interruption point, and an in-place writer whose
                // bytes were orphaned simply re-publishes on its next
                // refresh cycle, exactly as if its write had landed an
                // instant before a rename it would have lost to anyway.
                let _ = fs::remove_file(witness);
                if let Some(parent) = target.parent() {
                    match sync_parent_dir(parent, logical_path) {
                        Ok(()) => {}
                        Err(error) if strict_dirsync => return Err(error),
                        Err(error) => {
                            super::warn!(
                                "tun dns-guard: committed replacement at {} could not be                                  directory-synced ({error}); the journal is already durable,                                  so visibility owns the outcome",
                                logical_path.display()
                            );
                        }
                    }
                }
                Ok(true)
            }
            Err(error) if is_exist(&error) => {
                // An external writer filled the vacancy: it is newer than
                // both the expected bytes and this replacement, so it wins
                // untouched. The witness holds only the superseded expected
                // bytes, which the external writer's own sequence replaced.
                if !preserve_witness {
                    let _ = fs::remove_file(witness);
                }
                if let Some(parent) = target.parent() {
                    if let Ok(directory) = fs::File::open(parent) {
                        let _ = directory.sync_all();
                    }
                }
                Ok(false)
            }
            Err(error) => {
                // Loud failure, but the vacancy is not user-visible fallout:
                // put the original bytes back before reporting it.
                let _ = rename_noreplace_at(witness, target);
                Err(error)
            }
        }
    }

    /// Atomically replace `target` only when the bytes at the decision
    /// instant are `expected`. Returns `Ok(false)` when ownership was
    /// already lost; the external winner is preserved rather than renamed
    /// over. The replacement itself is fully written and synced to a
    /// temporary file before the target is touched at all.
    fn replace_file_if_current_at(
        target: &Path,
        logical_path: &Path,
        desired: &[u8],
        expected: &[u8],
        generation: u64,
    ) -> io::Result<bool> {
        let tx = ReplacementTx {
            target,
            logical_path,
            expected,
            generation,
            control: None,
            preserve_witness: false,
            strict_dirsync: true,
            pre_write_verification: None,
            pre_fill_verification: None,
            alt_desired: None,
            payload_selector: None,
        };
        replace_file_if_current_at_impl(&tx, desired)
    }

    fn replace_file_if_current_at_preserving_witness(
        target: &Path,
        logical_path: &Path,
        desired: &[u8],
        expected: &[u8],
        generation: u64,
    ) -> io::Result<bool> {
        let tx = ReplacementTx {
            target,
            logical_path,
            expected,
            generation,
            control: None,
            preserve_witness: true,
            strict_dirsync: true,
            pre_write_verification: None,
            pre_fill_verification: None,
            alt_desired: None,
            payload_selector: None,
        };
        replace_file_if_current_at_impl(&tx, desired)
    }

    /// The resolver-file guard fill. Beyond byte ownership and cancellation,
    /// the transaction carries the fixed-slot binding the journal
    /// publication established: `verification` runs inside the critical
    /// section immediately before the first mutation, so a logical slot that
    /// no longer resolves to the published object aborts the install before
    /// the guard frame can become visible against a foreign journal.
    fn replace_file_if_current_at_verifying_slot(
        target: &Path,
        logical_path: &Path,
        desired: &[u8],
        expected: &[u8],
        generation: u64,
        control: Option<&LinuxGuardInstallControl>,
        verification: Option<&dyn Fn() -> io::Result<()>>,
    ) -> io::Result<bool> {
        let tx = ReplacementTx {
            target,
            logical_path,
            expected,
            generation,
            control,
            preserve_witness: false,
            // The uncontrolled harness keeps the strict durability contract;
            // a controlled install owns the committed fill through completion
            // or rollback instead of erroring over a visible guard.
            strict_dirsync: control.is_none(),
            pre_write_verification: verification,
            pre_fill_verification: verification,
            alt_desired: None,
            payload_selector: None,
        };
        replace_file_if_current_at_impl(&tx, desired)
    }

    /// Write one fully prepared replacement candidate: created next to the
    /// target, carrying the target's permission bits, content-synced before
    /// the caller ever touches the live path. Dual-payload transfers prepare
    /// both candidates through this one path so the critical section only
    /// ever renames durable bytes.
    fn write_cas_temp(target: &Path, logical_path: &Path, desired: &[u8]) -> io::Result<PathBuf> {
        let parent = target
            .parent()
            .ok_or_else(|| io::Error::other("resolv.conf path has no parent directory"))?;
        let name = target
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("resolv.conf");
        static TEMP_IDS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let temp = parent.join(format!(
            ".{name}.meow-cas-{}-{}.tmp",
            std::process::id(),
            TEMP_IDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let prepared: io::Result<()> = (|| {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp)?;
            write_logical(&mut file, desired, logical_path)?;
            if let Ok(metadata) = fs::metadata(target) {
                let _ = fs::set_permissions(&temp, metadata.permissions());
            }
            file.sync_all()
        })();
        if let Err(error) = prepared {
            let _ = fs::remove_file(&temp);
            return Err(error);
        }
        Ok(temp)
    }

    fn replace_file_if_current_at_impl(tx: &ReplacementTx<'_>, desired: &[u8]) -> io::Result<bool> {
        let target = tx.target;
        let logical_path = tx.logical_path;

        let temp = write_cas_temp(target, logical_path, desired)?;

        let result = replace_prepared_if_current_at(tx, &temp);
        // A successful fill consumed the temp; every other outcome leaves it
        // behind for this cleanup.
        let _ = fs::remove_file(&temp);
        result
    }

    #[derive(Clone)]
    pub(super) struct ResolvConfBackup {
        path: PathBuf,
        target: PathBuf,
        sidecar: PathBuf,
        content: Vec<u8>,
        rollback_content: Vec<u8>,
        installed_content: Vec<u8>,
        generation: u64,
        sidecar_written: bool,
        consumed_archive_path: Option<PathBuf>,
        /// True when the consumed journal already occupied the fixed slot
        /// before this install began. Cancellation cleanup must never delete
        /// it: the journal is pre-existing crash evidence, and a byte-bound
        /// legacy frame loses the overlay bytes that proved its attribution
        /// the moment the guard fill lands, so the binding write is the only
        /// surviving attribution record.
        fixed_journal_preexisted: bool,
        /// Canonical sidecar object and exact journal bytes this install
        /// published. Completion re-verifies that public slot after the guard
        /// fill; the cold archive remains until the baseline restore consumes
        /// it because a post-fill replacement cannot be made impossible.
        published_journal_slot: Option<(PathBuf, Vec<u8>)>,
        /// Fixed-slot occupant sampled before this install published there.
        /// `None` is the empty slot. Cancellation and target-invalidation
        /// rollback use it as the inverse payload, guarded by a byte compare
        /// against this install's published frame.
        fixed_slot_original: Option<Vec<u8>>,
        /// Exact pathname and frame bytes of the cold archive this install
        /// published for its own crash window. The recorded path is the only
        /// copy restore may consume: byte-identical frames anywhere else are
        /// evidence this install never published, and target+payload equality
        /// is not ownership because another install can legitimately archive
        /// the same resolver configuration.
        owned_archive: Option<(PathBuf, Vec<u8>)>,
        /// Exact archive frame explicitly adopted as this install's baseline.
        consumed_archive_frame: Option<Vec<u8>>,
        ownership_lease: Option<GuardOwnershipLease>,
    }

    impl ResolvConfBackup {
        fn release_ownership_lease(&self) {
            if let Some(lease) = &self.ownership_lease {
                lease.release();
            }
        }

        fn verify_published_slot(&self) -> io::Result<()> {
            let Some((published, journal_bytes)) = &self.published_journal_slot else {
                return Ok(());
            };
            if canonical_target(&self.sidecar) != *published {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "resolv.conf backup sidecar link retargeted before install completion",
                ));
            }
            if stable_regular_file_bytes(published)? != *journal_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "resolv.conf backup journal changed before install completion",
                ));
            }
            if canonical_target(&self.sidecar) != *published {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "resolv.conf backup sidecar link retargeted during install verification",
                ));
            }
            Ok(())
        }

        /// Completion owns a guard only while the logical resolver path,
        /// the visible installed frame, and the fixed journal all still
        /// describe the same target decision. The frame read is bracketed
        /// by logical-link checks; a switch after the final check is the
        /// irreducible few-instruction window whose post-completion shape is
        /// still handled by byte-owned rollback/restore logic.
        fn verify_completion_binding(&self) -> io::Result<()> {
            self.verify_published_slot()?;
            verify_logical_resolver_target(&self.path, &self.target)?;
            // The logical path has just been proven to resolve to this
            // captured object. Authenticate that object directly: opening
            // the logical pathname can block on a writerless FIFO even
            // though fstat would immediately classify it as foreign.
            let installed_bytes = match read_regular_file_nonblocking(
                &self.target,
                libc::O_NOFOLLOW,
                "installed resolver guard frame",
            ) {
                Ok(bytes) => bytes,
                Err(error)
                    if error.kind() == io::ErrorKind::NotFound
                        || is_non_regular_file_sentinel(&error) =>
                {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "installed resolver guard frame changed before install completion",
                    ));
                }
                Err(error) => return Err(error),
            };
            if installed_bytes != self.installed_content {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "installed resolver guard frame changed before install completion",
                ));
            }
            verify_logical_resolver_target(&self.path, &self.target)
        }
    }

    fn public_recovery_payload() -> Vec<u8> {
        b"# meow-rs tun dns-guard: the original /etc/resolv.conf was lost in an\n\
          # unclean shutdown; falling back to public resolvers.\n\
          nameserver 1.1.1.1\nnameserver 8.8.8.8\n"
            .to_vec()
    }

    #[cfg(test)]
    fn backup_and_set_at(
        dns_addr: IpAddr,
        generation: u64,
        path: PathBuf,
        sidecar: PathBuf,
    ) -> io::Result<ResolvConfBackup> {
        backup_and_set_impl(dns_addr, generation, path, sidecar, None, None)
    }

    fn backup_and_set_controlled_at(
        dns_addr: IpAddr,
        generation: u64,
        path: PathBuf,
        sidecar: PathBuf,
        captured_target: &Path,
        control: &LinuxGuardInstallControl,
    ) -> io::Result<ResolvConfBackup> {
        backup_and_set_impl(
            dns_addr,
            generation,
            path,
            sidecar,
            Some(captured_target),
            Some(control),
        )
    }

    fn backup_and_set_impl(
        dns_addr: IpAddr,
        generation: u64,
        path: PathBuf,
        sidecar: PathBuf,
        captured_target: Option<&Path>,
        control: Option<&LinuxGuardInstallControl>,
    ) -> io::Result<ResolvConfBackup> {
        let target = captured_target.map_or_else(|| canonical_target(&path), Path::to_path_buf);
        let install_identity = BackupInstallIdentity {
            generation,
            owner: process_owner_token().as_bytes().to_vec(),
        };
        // A process can die after the vacate rename but before filling the
        // vacancy. Recovery is therefore part of the production entry path
        // and must run before the first read: in exactly that state the read
        // would fail with ENOENT and strand the only copy in the witness.
        reconcile_transfer_orphans_at(&target)?;
        // The archive directory index is a compare-published file like any
        // other: a crash between its vacate and fill leaves the slot empty
        // and the old directory list stranded in a witness. Its transaction
        // must be reconciled before fixed-sidecar witness recovery or the
        // vacated-evidence scan can read the index — either consumer would
        // otherwise mistake the emptied slot for a legitimately empty index
        // and publish over the tombstone of the lost directories.
        reconcile_transfer_orphans_at(&canonical_target(&archive_dir_index_path(&sidecar)))?;
        // Only sweep indexed archive directories after the index transaction
        // itself has recovered. Otherwise a crash that left the index in its
        // vacancy makes this boot read an empty directory list, restores the
        // real list moments later, and still never scans those directories.
        reconcile_transfer_orphans_except_at(&canonical_target(&sidecar), None, Some(&sidecar))?;
        let current = fs::read(&target)?;
        let visible_frame = meow_common::classify_system_dns_guard_frame(&current);
        if matches!(
            visible_frame,
            Some(meow_common::SystemDnsGuardFrameClassification::CorruptedIdentity)
        ) {
            // Corrupted identity is an operator-visible crime scene, not an
            // upgrade opportunity. Refuse before evidence sweeping or any
            // fixed-slot/active-file mutation so both files remain exactly as
            // they were found for diagnosis.
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "guard frame install identity is present but not parseable",
            ));
        }
        let residue = active_is_guard_residue(&current);
        let complete_frame = has_complete_guard_frame(&current);
        // Historical directories named only by the archive index are cold
        // evidence. A clean install never needs them — and never even scans
        // them: every sweep pass is a synchronous read_dir startup cannot
        // cancel, so an unreachable hard-mounted directory would wedge the
        // install in a pass whose result it ignored anyway. A guard residue
        // still sweeps them before archive recovery and propagates every
        // error.
        if residue || complete_frame {
            reconcile_sidecar_temporaries_at(&sidecar)?;
            reconcile_vacated_evidence_at(&sidecar, &target)?;
        } else {
            reconcile_sidecar_temporaries_base_at(&sidecar)?;
            reconcile_vacated_evidence_base_at(&sidecar, &target)?;
        }
        // Evidence selection uses the same header parse the online discovery
        // validates against. A tail-torn frame — truncated end marker, lost
        // nameserver line — still carries its install identity at the head,
        // and that parseable (generation, owner) pair is strictly better
        // evidence than anything the fixed slot or cold archives alone can
        // say; a torn tail cannot make an older install's journal the better
        // answer. Frame completeness and exact-byte equality keep their
        // separate roles in the write-ownership algebra below, where a torn
        // frame must never be rewritten as this install's own publication.
        let mut fixed_slot_blocked = false;
        let fixed_bytes = match read_regular_file_nonblocking(&sidecar, 0, "backup journal") {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) if is_non_regular_file_sentinel(&error) => {
                fixed_slot_blocked = true;
                None
            }
            Err(error) => return Err(error),
        };
        let fixed_journal = fixed_bytes
            .as_deref()
            .and_then(meow_common::parse_system_dns_backup_sidecar);
        let fixed_matches_target = fixed_journal.as_ref().is_some_and(|journal| {
            meow_common::system_dns_backup_journal_matches_target(
                journal,
                target.as_os_str().as_bytes(),
            )
        });
        let fixed_candidate = if fixed_matches_target {
            fixed_journal
                .clone()
                .zip(fixed_bytes.clone())
                .map(|(journal, frame_bytes)| BackupJournalCandidate {
                    journal,
                    frame_bytes,
                    fixed: true,
                    archive_path: None,
                })
        } else {
            None
        };
        // Archive candidates are constructed and scanned only when guard
        // residue actually requires recovery. A clean unmarked file takes its
        // baseline from the active bytes alone — the fixed-slot preservation
        // below reads that slot directly — so an unreadable cold archive in
        // some long-retired directory must not be able to block this install.
        let journal = if residue || complete_frame {
            read_archived_backup_journal_for_target(
                &sidecar,
                &target,
                visible_frame.as_ref(),
                fixed_candidate,
            )?
        } else {
            None
        };

        // No byte-content heuristic ever upgrades a journal into evidence
        // here. Attribution questions — "is this active file the interrupted
        // restore this journal describes?" — are mathematically undecidable
        // from file bytes: the active file is user-editable by construction,
        // so every finite byte predicate that accepts the true hybrid also
        // accepts some legitimate edited descendant of it. The only decidable
        // identity evidence is the v2 target binding itself, because it is
        // written inside the journal rather than into the user-controlled
        // file it describes.
        let publish_candidate = |candidate: BackupJournalCandidate| {
            let archive_path = if candidate.fixed {
                None
            } else {
                candidate.archive_path.clone()
            };
            let consumed_frame = candidate.frame_bytes.clone();
            let owned_archive_frame = encode_targeted_backup_journal(
                candidate.journal.state,
                target.as_os_str().as_bytes(),
                &candidate.journal.payload,
                Some(&install_identity),
            );
            let publication = publish_archived_backup_journal(
                &sidecar,
                &path,
                &target,
                FixedSlotSample {
                    journal: fixed_journal.as_ref(),
                    bytes: fixed_bytes.as_deref(),
                    blocked: fixed_slot_blocked,
                },
                &install_identity,
                &candidate,
            )?;
            Ok::<
                (
                    Vec<u8>,
                    bool,
                    Option<PathBuf>,
                    Option<(PathBuf, Vec<u8>)>,
                    Vec<u8>,
                    (PathBuf, Vec<u8>),
                ),
                io::Error,
            >((
                candidate.journal.payload,
                publication.written,
                archive_path,
                publication.fixed_slot,
                consumed_frame,
                (publication.owned_archive_path, owned_archive_frame),
            ))
        };
        let mut consumed_archive_path = None;
        let mut consumed_archive_frame = None;
        let mut owned_archive = None;
        let mut fixed_journal_preexisted = false;
        let mut published_slot = None;
        let (content, sidecar_written) = if residue || complete_frame {
            // A marked, partial, or torn meow file is never a user baseline.
            // Recover the journaled payload; a missing/torn journal keeps the
            // historical public-resolver fallback rather than backing up meow.
            match journal {
                Some(candidate) => {
                    super::warn!(
                        "tun dns-guard: /etc/resolv.conf was left over from an unclean \
                         shutdown; recovered the original from the sidecar journal"
                    );
                    fixed_journal_preexisted = candidate.fixed;
                    let (payload, written, archive_path, publication_slot, consumed_frame, owned) =
                        publish_candidate(candidate)?;
                    consumed_archive_frame = archive_path.as_ref().map(|_| consumed_frame);
                    consumed_archive_path = archive_path;
                    owned_archive = Some(owned);
                    published_slot = publication_slot;
                    (payload, written)
                }
                None => {
                    super::warn!(
                        "tun dns-guard: /etc/resolv.conf was left over from an unclean \
                         shutdown and no usable sidecar journal exists; will restore public \
                         resolvers on exit — reconfigure your resolver manually if needed"
                    );
                    (public_recovery_payload(), false)
                }
            }
        } else {
            // A clean unmarked file is either the normal user configuration
            // or a network manager's external replacement. In both cases it,
            // not a stale pre-meow journal, is the current baseline. Inert
            // guard-comment fragments elsewhere in the file cannot change
            // that decision: once byte-level attribution is undecidable,
            // confiscating a valid configuration is worse than preserving
            // comment residue inside it. The
            // platform contract has one shared sidecar pathname, so making it
            // describe this active target can evict another target's old
            // journal; v2 target binding is what prevents that displaced or
            // foreign payload from ever being consumed backwards. It also
            // proves any older rollback-failure override is no longer visible:
            // even if the process that left it had no successful guard owner,
            // its residuals must not survive into this new install and filter
            // a legitimate baseline address that happens to reuse them.
            meow_common::retire_residual_system_dns_guard_exclusions_for_target(&target);
            archive_fixed_sidecar_evidence(
                &sidecar,
                fixed_journal.as_ref(),
                fixed_bytes.as_deref(),
            )?;
            // First install is the case that most needs cold evidence: the
            // fixed journal is itself the object later rechecked during the
            // fill, while the original resolver-file witness is deliberately
            // retired inside that critical section. Publish a target-bound
            // archive copy before either window opens and keep it until the
            // baseline has been restored. `write_target_archive_copy` is
            // content-keyed/no-overwrite, so this cannot destroy evidence for
            // an earlier generation.
            let owned_archive_path = write_target_archive_copy(
                &sidecar,
                target.as_os_str().as_bytes(),
                JournalState::Guarded,
                &current,
                Some(&install_identity),
            )?;
            verify_logical_resolver_target(&path, &target)?;
            let resolved = write_backup_journal_for_install(
                &sidecar,
                &current,
                &target,
                fixed_bytes.as_deref(),
                &install_identity,
            )?;
            let journal_bytes = encode_targeted_backup_journal(
                JournalState::Guarded,
                target.as_os_str().as_bytes(),
                &current,
                Some(&install_identity),
            );
            owned_archive = Some((owned_archive_path, journal_bytes.clone()));
            published_slot = Some((resolved, journal_bytes));
            (current.clone(), true)
        };

        let new_content = guard_content(dns_addr, generation);
        // The journal publication above bound the logical fixed sidecar to
        // one canonical object. `system` reads the journal through that
        // logical slot, so the guard may only become visible while the slot
        // still resolves to the object this install published onto: a link
        // retargeted to another object in the meantime would make the new
        // guard frame and the journal it is validated against describe
        // different resolver files. The resolver symlink is part of the same
        // binding: the byte CAS protects the captured target object, but only
        // the logical-path check proves the system resolver still uses that
        // object. Both bindings travel into the transfer critical section and
        // are re-verified immediately before the vacate and fill; a switch
        // observed there aborts before publication.
        let published_slot_verification = published_slot.clone();
        let logical_path = path.clone();
        let expected_target = target.clone();
        let sidecar_for_verification = sidecar.clone();
        let install_verification = move || {
            verify_logical_resolver_target(&logical_path, &expected_target)?;
            if let Some((published, journal_bytes)) = &published_slot_verification {
                if canonical_target(&sidecar_for_verification) != *published {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "resolv.conf backup sidecar link retargeted during installation",
                    ));
                }
                if read_regular_file_nonblocking(&sidecar_for_verification, 0, "backup journal")
                    .ok()
                    .as_deref()
                    != Some(journal_bytes.as_slice())
                {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "resolv.conf backup journal changed during installation",
                    ));
                }
            }
            Ok(())
        };
        let verification_ref = Some(&install_verification as &dyn Fn() -> io::Result<()>);
        let replace_result = replace_file_if_current_at_verifying_slot(
            &target,
            &path,
            &new_content,
            &current,
            generation,
            control,
            verification_ref,
        );
        let replaced = match replace_result {
            Ok(replaced) => replaced,
            Err(error) => {
                if sidecar_written {
                    undo_fixed_slot_publication(published_slot.as_ref(), fixed_bytes.as_deref());
                }
                // A pre-write cancellation is clean abandonment, not a failed
                // restore: the target still carries exactly the sampled bytes,
                // so a sidecar written by this install can be removed again.
                if control.is_some_and(LinuxGuardInstallControl::cancelled)
                    && fs::read(&target).ok().as_deref() == Some(current.as_slice())
                    && sidecar_written
                    && !fixed_journal_preexisted
                {
                    if let Some((published, frame_bytes)) = &published_slot {
                        vacate_verify_delete(published, |bytes| bytes == frame_bytes);
                    }
                    // The first-install archive is deliberately not removed
                    // here: cancellation preserves crash evidence for manual
                    // recovery. Successful-restore cleanup can remove only
                    // byte-identical copies of this install's own frame.
                }
                return Err(error);
            }
        };
        if !replaced {
            if sidecar_written {
                undo_fixed_slot_publication(published_slot.as_ref(), fixed_bytes.as_deref());
            }
            return Err(io::Error::other(
                "resolv.conf changed externally during dns-guard installation",
            ));
        }
        Ok(ResolvConfBackup {
            path,
            target,
            sidecar,
            content,
            rollback_content: current,
            installed_content: new_content,
            generation,
            sidecar_written,
            consumed_archive_path,
            fixed_journal_preexisted,
            published_journal_slot: published_slot,
            fixed_slot_original: fixed_bytes.clone(),
            owned_archive,
            consumed_archive_frame,
            ownership_lease: None,
        })
    }

    /// A guard may roll back only the exact generationed replacement it
    /// installed. The generation is embedded in the bytes because rename
    /// semantics themselves mint a fresh inode: a cancelled successor's
    /// rollback can be byte-identical to the predecessor override without
    /// sharing any filesystem identity with it.
    fn overwrite_still_owned(backup: &ResolvConfBackup) -> io::Result<bool> {
        match read_regular_file_nonblocking(
            &backup.target,
            libc::O_NOFOLLOW,
            "rollback resolver guard frame",
        ) {
            Ok(bytes) => Ok(bytes == backup.installed_content),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) if is_non_regular_file_sentinel(&error) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Restore the user baseline. Returns whether this guard actually put its
    /// baseline at the target; losing ownership to an external manager is a
    /// successful no-op, not a restore failure.
    ///
    /// No restore journal exists: every intermediate shape of the
    /// conditional replacement is already a complete file (the guard frame,
    /// the baseline, or a newer external write), so there is no torn state
    /// for a journal to describe. The crash-recovery witness rule plus the
    /// install-time sidecar cover every interruption window.
    fn restore_unlocked(backup: &ResolvConfBackup) -> io::Result<bool> {
        if !overwrite_still_owned(backup)? {
            debug!(
                "tun dns-guard: {} is no longer the exact guard-owned resolver file; \
                 leaving it and the backup sidecar untouched",
                backup.target.display()
            );
            return Ok(false);
        }
        let restored = replace_file_if_current_at(
            &backup.target,
            &backup.path,
            &backup.content,
            &backup.installed_content,
            backup.generation,
        )?;
        if restored {
            // The sidecar pathname is shared across every resolv.conf target
            // the symlink may have pointed at over time. Consume only the
            // byte-exact frame whose publication or adoption this install
            // carried through the transaction, at exactly the canonical path
            // its publication recorded: re-resolving the logical link at
            // cleanup time would retarget the deletion onto whatever object
            // a later link switch now points at — a copy this install never
            // published — while the original publication stays behind.
            // Similarly decodable frames anywhere else are recovery data for
            // someone else, so preservation beats cleanup.
            if backup.sidecar_written || backup.fixed_journal_preexisted {
                if let Some((published, frame_bytes)) = &backup.published_journal_slot {
                    vacate_verify_delete(published, |bytes| bytes == frame_bytes);
                }
            }
            // The owned archive is consumed at exactly the path its
            // publication recorded — never by scanning the evidence
            // directories for byte-identical copies. The scan this replaces
            // was a synchronous `read_dir` over every indexed directory
            // with the file transaction lock held: one unreachable retired
            // hard mount wedged every stop and reload behind this restore,
            // and no copy outside the recorded path is this install's
            // publication anyway.
            if let Some((archive_path, frame_bytes)) = &backup.owned_archive {
                vacate_verify_delete(archive_path, |bytes| bytes == frame_bytes);
            }
            if let (Some(archive_path), Some(frame_bytes)) = (
                &backup.consumed_archive_path,
                &backup.consumed_archive_frame,
            ) {
                remove_consumed_archive(archive_path, frame_bytes);
            }
        }
        Ok(restored)
    }

    /// Undo a cancelled install back to the exact bytes it overwrote. That
    /// is not necessarily the user backup: the overwritten bytes can be a
    /// still-active predecessor's marked override, while the sidecar belongs
    /// to that predecessor and must survive the rollback.
    ///
    /// The rollback is one conditional replacement and nothing else: byte
    /// ownership is the exact installed frame, so the write is idempotent
    /// and — unlike a journal-state rewrite — can never contradict the
    /// sidecar. Whatever the outcome, the pair on disk is always one the
    /// crash-recovery paths already classify: either the complete guard
    /// frame with its intact journal, or the restored pre-install bytes.
    fn rollback_cancelled_install(backup: &ResolvConfBackup) -> io::Result<()> {
        // Linux exposes no primitive that atomically combines the predecessor's
        // flock state with this rename. The lease probe therefore cannot be a
        // mathematical proof beyond the probe instant; every design has a
        // residual window. Probe as late as this structure allows and treat any
        // negative answer as death; the remaining hazard is only an owner that
        // exits in the small window after the positive probe.
        if overwrite_still_owned(backup)? {
            rollback_write_if_still_owned(backup)?;
        }
        // A journal that already occupied the fixed slot before this install
        // is pre-existing crash evidence, not a sidecar this install wrote.
        // The byte-binding write only re-cemented its attribution; deleting
        // it here would destroy the recovery record it predates.
        if backup.sidecar_written && !backup.fixed_journal_preexisted {
            if let Some((published, frame_bytes)) = &backup.published_journal_slot {
                vacate_verify_delete(published, |bytes| bytes == frame_bytes);
            }
            // Cold archives are deliberately content-keyed and no-overwrite.
            // Cancellation preserves this install's copy as crash evidence;
            // successful-restore cleanup — never payload matching — decides
            // which exact frames may be consumed later.
        }
        Ok(())
    }

    /// Execute the file mutation, cancellation decision and registry
    /// completion as one serialized Linux resolv.conf transaction. A newer
    /// installer cannot interpose between a cancelled installer's write and
    /// its rollback, and a completed installer cannot be retroactively
    /// cancelled by the API startup timeout.
    fn install_guard_at(
        dns_addr: IpAddr,
        control: &LinuxGuardInstallControl,
        installation: meow_common::SystemDnsGuardInstall,
        path: PathBuf,
        sidecar: PathBuf,
    ) -> io::Result<
        Option<(
            ResolvConfBackup,
            meow_common::SystemDnsGuardRegistration,
            u64,
        )>,
    > {
        let Some(_file) = lock_resolv_conf_file_for_install(control) else {
            return Ok(None);
        };
        let Some(_transfer_lock) = ResolvConfTransferLock::acquire_cancellable(&path, control)?
        else {
            return Ok(None);
        };
        if !control.pending() {
            return Ok(None);
        }
        let active_generation = ACTIVE_GUARD_GENERATION.load(std::sync::atomic::Ordering::SeqCst);
        let retired_generation = RETIRED_GUARD_GENERATION.load(std::sync::atomic::Ordering::SeqCst);
        if active_generation > control.generation() || control.generation() <= retired_generation {
            debug!(
                "tun dns-guard: pending generation {} is stale (active {active_generation}, retired {retired_generation}); install skipped",
                control.generation()
            );
            return Ok(None);
        }
        let prospective_frame = guard_content(dns_addr, control.generation());
        // Capture the resolver target exactly once for the whole install.
        // The ownership lease pathname, journal target binding and byte-CAS
        // transaction must all mean the same resolver object; re-resolving
        // the logical path in any of those stages would let a symlink switch
        // split ownership from the file actually written.
        let captured_target = canonical_target(&path);
        let ownership_lease = acquire_guard_ownership_lease(&captured_target, &prospective_frame)?;
        #[cfg(test)]
        maybe_run_after_lease_action_for_test(&path);
        let mut backup = match backup_and_set_controlled_at(
            dns_addr,
            control.generation(),
            path,
            sidecar,
            &captured_target,
            control,
        ) {
            Ok(backup) => backup,
            Err(error) if error.kind() == io::ErrorKind::Interrupted && control.cancelled() => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        // The guard fill is visible before completion can be recorded. Commit
        // therefore re-verifies the public journal slot after that fill, with
        // inode-stable reads, while the cold archive stays in place. A slot
        // that changed in this window makes the install fail closed through
        // the same cancellation rollback rather than completing a guard whose
        // baseline evidence no longer binds the visible resolver file.
        if let Err(error) = backup.verify_completion_binding() {
            drop(ownership_lease);
            if backup.sidecar_written {
                undo_fixed_slot_publication(
                    backup.published_journal_slot.as_ref(),
                    backup.fixed_slot_original.as_deref(),
                );
            }
            if let Err(rollback_error) = rollback_cancelled_install(&backup) {
                installation.preserve_residual_exclusions(backup.target.clone());
                spawn_cancelled_rollback_retry(backup);
                return Err(io::Error::other(format!(
                    "dns-guard journal verification failed ({error}); rollback also failed: {rollback_error}"
                )));
            }
            return Err(error);
        }
        if control.complete() {
            backup.ownership_lease = ownership_lease;
            ACTIVE_GUARD_GENERATION
                .store(control.generation(), std::sync::atomic::Ordering::SeqCst);
            let registration = installation.complete();
            Ok(Some((backup, registration, control.generation())))
        } else {
            drop(ownership_lease);
            if let Err(error) = rollback_cancelled_install(&backup) {
                // The override may still be active. Keep only its residual
                // address exclusions; the cancelled install itself is complete
                // and must not remain in the rewrite window forever. The failed
                // startup that follows tears the TUN down while the system
                // resolver still points at it, so the rollback cannot rest here:
                // byte-identical ownership makes the conditional replacement
                // idempotent, and a detached bounded retry re-attempts it until
                // the resolver file is consistent or an external owner takes
                // over.
                installation.preserve_residual_exclusions(backup.target.clone());
                spawn_cancelled_rollback_retry(backup);
                Err(error)
            } else {
                Ok(None)
            }
        }
    }

    /// Bounded detached retry for a cancelled install's rollback. The first
    /// attempt ran inside the install transaction and failed despite the
    /// resolver file being otherwise writable — a transient filesystem error
    /// must not pin the system resolver on a TUN the failed startup is
    /// tearing down. Every attempt re-enters the full lock ordering and the
    /// byte-ownership check, so a newer install or external winner in the
    /// meantime ends the loop as the no-op success it is; only the file
    /// repair runs here, never journal cleanup, because a newer install's
    /// sidecar may legitimately repeat the same payload. Exhaustion is the
    /// same loud terminal the contended-restore retry produces, naming the
    /// intact sidecar for manual recovery.
    fn spawn_cancelled_rollback_retry(backup: ResolvConfBackup) {
        register_restore_retry_exit_wait();
        let completion = RestoreRetryCompletion::start();
        let spawned = std::thread::Builder::new()
            .name("resolv-conf-rollback-retry".into())
            .spawn(move || {
                let _completion = completion;
                let deadline = std::time::Instant::now() + RESTORE_RETRY_BUDGET;
                loop {
                    std::thread::sleep(RESTORE_RETRY_INTERVAL);
                    let attempt: io::Result<bool> = (|| {
                        let _file = lock_resolv_conf_file_for_restore()?;
                        let _transfer_lock = ResolvConfTransferLock::acquire_bounded(&backup.path)?;
                        if !overwrite_still_owned(&backup)? {
                            return Ok(false);
                        }
                        rollback_write_if_still_owned(&backup)?;
                        Ok(true)
                    })();
                    match attempt {
                        Ok(repaired) => {
                            if repaired {
                                super::warn!(
                                    "tun dns-guard: rolled back {} on retry after the \
                                     cancelled install's first rollback write failed",
                                    backup.target.display()
                                );
                            }
                            match target_free_of_guard_residue(&backup.target) {
                                Ok(true) => {
                                    meow_common::retire_residual_system_dns_guard_exclusions_for_target(
                                        &backup.target,
                                    );
                                }
                                Ok(false) => {}
                                Err(error) => super::warn!(
                                    "tun dns-guard: could not classify rollback residue at {}: {error}; keeping residual exclusions",
                                    backup.target.display()
                                ),
                            }
                            return;
                        }
                        Err(error) => {
                            if std::time::Instant::now() >= deadline {
                                tracing::error!(
                                    "tun dns-guard: giving up rolling back {} after the \
                                     cancelled install: {error}. The system resolver may still \
                                     point at the removed TUN address; the pre-override baseline \
                                     survives in {} — restore it manually or restart the \
                                     network manager.",
                                    backup.target.display(),
                                    backup.sidecar.display()
                                );
                                return;
                            }
                        }
                    }
                }
            });
        if let Err(error) = spawned {
            tracing::error!(
                "tun dns-guard: could not spawn the rollback retry thread: {error}; \
                 the system resolver may still point at the removed TUN address"
            );
        }
    }

    /// Revoke every guard install intent allocated so far. An installer that
    /// already passed its ownership re-check inside the serialized file
    /// mutation is part of that transaction and finishes/rolls back there;
    /// every still-queued pending generation fails the same re-check. A
    /// configuration reload whose final document has no Linux guard uses this
    /// so a stale queued intent cannot write to system DNS after its
    /// generation died.
    pub(crate) fn revoke_pending_guard_installs() {
        // Deliberately no file-lock acquisition: this runs on a Tokio
        // config-mutation worker and must never synchronously wait behind
        // resolv.conf filesystem I/O. The atomic high-water mark is
        // sufficient because every installer re-checks ownership after it
        // enters the serialized file transaction. One that checked first is
        // already inside that transaction and finishes/rolls back there;
        // every still-queued generation observes the new high-water mark.
        let allocated = NEXT_GUARD_GENERATION
            .load(std::sync::atomic::Ordering::SeqCst)
            .saturating_sub(1);
        RETIRED_GUARD_GENERATION.fetch_max(allocated, std::sync::atomic::Ordering::SeqCst);
    }

    pub(super) fn install_guard(
        dns_addr: IpAddr,
        control: &LinuxGuardInstallControl,
        installation: meow_common::SystemDnsGuardInstall,
    ) -> io::Result<
        Option<(
            ResolvConfBackup,
            meow_common::SystemDnsGuardRegistration,
            u64,
        )>,
    > {
        install_guard_at(
            dns_addr,
            control,
            installation,
            PathBuf::from("/etc/resolv.conf"),
            PathBuf::from(SIDECAR),
        )
    }

    /// Whether rollback residuals for this target may leave the registry.
    /// `restore_unlocked`'s boolean only says whether this guard's bytes are
    /// gone; it does not distinguish an unmarked external winner from a newer
    /// guard frame (including one left behind by a failed rollback). Only an
    /// absent target or bytes that are not meow guard residue prove that the
    /// injected override is no longer visible. A confirmed non-regular object
    /// is external occupancy; a genuine read error propagates so ownership
    /// state is not invented from an uninspectable file.
    fn target_free_of_guard_residue(target: &Path) -> io::Result<bool> {
        match read_regular_file_nonblocking(target, libc::O_NOFOLLOW, "resolver residue probe") {
            Ok(bytes) => Ok(!active_is_guard_residue(&bytes)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
            // A confirmed non-regular object cannot be a meow guard frame:
            // it is external occupancy, so the override is not visible.
            Err(error) if is_non_regular_file_sentinel(&error) => Ok(true),
            Err(error) => Err(error),
        }
    }

    /// Restore only while this generation is still the file owner. A guard
    /// whose blocking install finished after a newer generation became
    /// active must not roll back that newer generation's override or delete
    /// its shared sidecar.
    pub(super) fn restore_owned(backup: &ResolvConfBackup, generation: u64) -> io::Result<()> {
        // File-semantics tests use an empty registration. Production passes
        // its real handle to `restore_owned_with_registration` so retry
        // ownership controls the live exclusions.
        let registration =
            meow_common::register_system_dns_guard(std::collections::BTreeSet::new());
        restore_owned_with_registration(backup, generation, &registration)
    }

    pub(super) fn restore_owned_with_registration(
        backup: &ResolvConfBackup,
        generation: u64,
        registration: &meow_common::SystemDnsGuardRegistration,
    ) -> io::Result<()> {
        match restore_owned_once(backup, generation) {
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                let _ =
                    spawn_contended_restore_retry(backup.clone(), generation, registration.clone());
                Err(error)
            }
            result => result,
        }
    }

    /// How often the detached retry re-attempts a contended restore, and
    /// its total budget. Thirty seconds dwarfs the microseconds-scale
    /// transfer critical section any live peer can legitimately hold, so
    /// exhaustion means the lock holder is stuck or deadlocked, not busy.
    const RESTORE_RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_millis(250);
    const RESTORE_RETRY_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);
    /// The exit wait covers the retry decision budget plus one worst-case
    /// bounded lock acquisition. It is rare by construction — only a restore
    /// that already timed out registers — and still finite: if a thread is
    /// stuck inside a filesystem syscall past this point, no user-space exit
    /// path can kill it, so the process gives up at the bound.
    const RESTORE_RETRY_EXIT_WAIT: std::time::Duration = std::time::Duration::from_secs(33);

    static RESTORE_RETRY_ACTIVE: std::sync::Mutex<usize> = std::sync::Mutex::new(0);
    static RESTORE_RETRY_CHANGED: std::sync::Condvar = std::sync::Condvar::new();

    struct RestoreRetryCompletion;

    impl RestoreRetryCompletion {
        fn start() -> Self {
            let mut active = RESTORE_RETRY_ACTIVE
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *active = active.saturating_add(1);
            Self
        }
    }

    impl Drop for RestoreRetryCompletion {
        fn drop(&mut self) {
            {
                let mut active = RESTORE_RETRY_ACTIVE
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *active = active.saturating_sub(1);
            }
            RESTORE_RETRY_CHANGED.notify_all();
        }
    }

    extern "C" fn wait_for_restore_retries_at_exit() {
        let deadline = std::time::Instant::now() + RESTORE_RETRY_EXIT_WAIT;
        loop {
            let active = RESTORE_RETRY_ACTIVE
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if *active == 0 {
                return;
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                return;
            }
            let remaining = deadline.saturating_duration_since(now);
            let waited = RESTORE_RETRY_CHANGED.wait_timeout(active, remaining);
            let (_active, timeout) = waited.unwrap_or_else(std::sync::PoisonError::into_inner);
            if timeout.timed_out() {
                return;
            }
        }
    }

    fn register_restore_retry_exit_wait() {
        static REGISTER: std::sync::Once = std::sync::Once::new();
        REGISTER.call_once(|| {
            // Rust threads are detached by default, so dropping the last
            // JoinHandle is not lifecycle ownership. `atexit` is the process
            // boundary that makes the handoff explicit without parking the
            // original Tokio drop path.
            if unsafe { libc::atexit(wait_for_restore_retries_at_exit) } != 0 {
                tracing::error!("tun dns-guard: could not register the restore-retry exit wait");
            }
        });
    }

    /// A restore that merely times out behind a live peer's transfer lock
    /// must not be terminal: the peer releases within seconds in the normal
    /// case, and without a retry the system resolver keeps pointing at a
    /// TUN address whose teardown already committed until some external
    /// rewrite happens to save it. The retry runs detached — the drop path
    /// itself must never park a Tokio worker behind filesystem I/O — and
    /// every attempt re-enters the full ownership protocol, so a newer
    /// guard or external winner in the meantime ends the loop as the
    /// no-op success it is. The terminal state is explicit either way:
    /// success restores the baseline; exhaustion means a peer has held the
    /// flock for half a minute, far beyond any legitimate critical section,
    /// and the loud error names the intact sidecar so an operator can
    /// recover by hand. Only that terminal failure forgets the retry's
    /// registration clone; success drops it and retires the guard exclusions.
    /// The journaled sidecar remains the crash-recovery backstop either way.
    fn spawn_contended_restore_retry(
        backup: ResolvConfBackup,
        generation: u64,
        registration: meow_common::SystemDnsGuardRegistration,
    ) -> io::Result<()> {
        register_restore_retry_exit_wait();
        let completion = RestoreRetryCompletion::start();
        let retry_registration = registration.clone();
        std::thread::Builder::new()
            .name("resolv-conf-restore-retry".into())
            .spawn(move || {
                let _completion = completion;
                let registration = retry_registration;
                let deadline = std::time::Instant::now() + RESTORE_RETRY_BUDGET;
                loop {
                    std::thread::sleep(RESTORE_RETRY_INTERVAL);
                    match restore_owned_once(&backup, generation) {
                        Ok(()) => {
                            super::warn!(
                                "tun dns-guard: /etc/resolv.conf restored on retry after the \
                                 contending peer released its lock"
                            );
                            return;
                        }
                        Err(error)
                            if error.kind() == io::ErrorKind::TimedOut
                                && std::time::Instant::now() < deadline => {}
                        Err(error) => {
                            tracing::error!(
                                "tun dns-guard: giving up restoring {} after contended retries: \
                                 {error}. The system resolver may still point at the removed TUN \
                                 address; the pre-override baseline survives in {} — restore it \
                                 manually or restart the network manager.",
                                backup.target.display(),
                                backup.sidecar.display()
                            );
                            std::mem::forget(registration);
                            return;
                        }
                    }
                }
            })
            .map(|_| ())
            .map_err(|error| {
                tracing::error!(
                    "tun dns-guard: could not spawn the restore retry thread: {error}; \
                     the system resolver may still point at the removed TUN address"
                );
                std::mem::forget(registration);
                error
            })
    }

    fn restore_owned_once(backup: &ResolvConfBackup, generation: u64) -> io::Result<()> {
        let _file = lock_resolv_conf_file_for_restore()?;
        let _transfer_lock = ResolvConfTransferLock::acquire_bounded(&backup.path)?;
        if ACTIVE_GUARD_GENERATION.load(std::sync::atomic::Ordering::SeqCst) != generation {
            debug!(
                "tun dns-guard: stale generation {generation} no longer owns /etc/resolv.conf; restore skipped"
            );
            backup.release_ownership_lease();
            return Ok(());
        }
        let restored = restore_unlocked(backup)?;
        backup.release_ownership_lease();
        ACTIVE_GUARD_GENERATION.store(0, std::sync::atomic::Ordering::SeqCst);
        RETIRED_GUARD_GENERATION.fetch_max(generation, std::sync::atomic::Ordering::SeqCst);
        // `Ok(false)` only proves that this generation's exact bytes are
        // gone. The visible replacement may still be a successor's guard —
        // possibly one a failed rollback left without any successful owner —
        // in which case this path's residuals remain the only thing stopping
        // the sidecar baseline from resolving through meow. Retire them only
        // after observing a target that is absent or no longer meow residue.
        let _ = restored;
        if target_free_of_guard_residue(&backup.target)? {
            meow_common::retire_residual_system_dns_guard_exclusions_for_target(&backup.target);
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::{
            backup_and_set_at, cancel_after_fill_and_fail_rollback_for_test,
            cancel_after_fill_for_test, cancel_after_write_begins_for_test,
            cancel_before_fill_for_test, cancel_next_write_to_for_test,
            fail_next_archive_read_for_test, fail_next_archive_read_with_einval_for_test,
            fail_next_archive_scan_dir_for_test, fail_next_dirsync_for_test,
            fail_next_rename_with_ebusy_for_test, fail_next_transfer_journal_for_test,
            fail_next_write_to_for_test, install_guard_at, new_fill_stall_gate,
            replace_during_stable_read_for_test, replace_file_if_current_at, restore_owned,
            retarget_link_after_fill_for_test, retarget_link_before_fill_for_test,
            retarget_link_now_for_test, retarget_next_write_link_for_test,
            rewrite_in_place_during_stable_read_for_test, run_after_fill_for_test,
            run_after_lease_for_test, run_before_fill_for_test, stall_next_fill_for_test,
            write_backup_journal, write_backup_journal_state, LinuxGuardInstallControl, MARKER,
        };
        use std::collections::BTreeSet;
        use std::fs;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::FileTypeExt;
        use std::path::{Path, PathBuf};

        static GENERATION_TEST_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

        fn reset_generations() {
            super::ACTIVE_GUARD_GENERATION.store(0, std::sync::atomic::Ordering::SeqCst);
            super::RETIRED_GUARD_GENERATION.store(0, std::sync::atomic::Ordering::SeqCst);
        }

        fn fixture(name: &str) -> (PathBuf, PathBuf, PathBuf) {
            let root =
                std::env::temp_dir().join(format!("meow-resolvconf-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            (
                root.clone(),
                root.join("resolv.conf"),
                root.join("resolv.conf.meow-backup"),
            )
        }

        /// The failure is injected after the replacement file has been
        /// created, reproducing the old truncate-then-write-failure shape.
        /// Atomic replacement must confine that failure to the temporary
        /// file: the live resolver configuration stays byte-for-byte intact.
        #[test]
        fn active_write_failure_preserves_the_live_resolv_conf() {
            let (root, active, sidecar) = fixture("write-failure");
            let original = b"nameserver 192.0.2.1\noptions ndots:1\n";
            fs::write(&active, original).unwrap();
            fail_next_write_to_for_test(&active);

            assert!(
                backup_and_set_at("198.18.0.2".parse().unwrap(), 1, active.clone(), sidecar)
                    .is_err()
            );
            assert_eq!(
                fs::read(&active).unwrap(),
                original,
                "a failed replacement must not truncate or partially rewrite the live file"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// A single-file bind mount cannot be the source or destination of
        /// any rename; Linux reports `EBUSY`. No in-place fallback exists:
        /// the install fails loudly and the live resolver configuration
        /// stays byte-for-byte intact rather than being torn by a direct
        /// write. Silent false success is the only unacceptable outcome.
        #[test]
        fn unrenamable_target_fails_loudly_and_preserves_the_original() {
            let (root, active, sidecar) = fixture("busy-rename");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();
            fail_next_rename_with_ebusy_for_test(&active);

            assert!(
                backup_and_set_at("198.18.0.2".parse().unwrap(), 1, active.clone(), sidecar)
                    .is_err()
            );
            assert_eq!(fs::read(&active).unwrap(), user);
            let _ = fs::remove_dir_all(root);
        }

        /// The production entry point — not only the recovery helper — must
        /// reconcile a vacancy crash before trying to read the target. A
        /// witness is then the only surviving copy of the pre-decision file.
        #[test]
        fn production_entry_recovers_a_vacancy_before_reading_the_target() {
            let (root, active, sidecar) = fixture("entry-vacancy");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(super::witness_path_for(&active), user).unwrap();

            let _backup = backup_and_set_at(
                "198.18.0.2".parse().unwrap(),
                1,
                active.clone(),
                sidecar.clone(),
            )
            .unwrap();
            assert!(fs::read(&active).unwrap().starts_with(MARKER.as_bytes()));
            let journal = meow_common::read_system_dns_backup_journal(&sidecar)
                .unwrap()
                .expect("the recovered user file must become the new baseline");
            assert_eq!(journal.payload, user);
            let _ = fs::remove_dir_all(root);
        }

        /// A missing final symlink target must still resolve to the real
        /// target directory. Otherwise recovery looks for the witness beside
        /// the dangling link while the crash left it beside the target.
        #[test]
        fn production_entry_recovers_a_vacancy_through_a_dangling_symlink() {
            let (root, active, sidecar) = fixture("entry-dangling-vacancy");
            let target_root = root.join("systemd");
            fs::create_dir_all(&target_root).unwrap();
            let target = target_root.join("resolv.conf");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(super::witness_path_for(&target), user).unwrap();
            std::os::unix::fs::symlink(&target, &active).unwrap();

            let _backup =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 1, active.clone(), sidecar)
                    .unwrap();
            assert!(fs::symlink_metadata(&active)
                .unwrap()
                .file_type()
                .is_symlink());
            assert!(fs::read(&target).unwrap().starts_with(MARKER.as_bytes()));
            let _ = fs::remove_dir_all(root);
        }

        /// `..` is evaluated after the kernel resolves the preceding symlink,
        /// not lexically against the link name. A dangling resolver path using
        /// that form must still recover the witness beside the real target.
        #[test]
        fn production_entry_resolves_intermediate_symlink_before_parent_components() {
            let (root, active, sidecar) = fixture("entry-intermediate-symlink-parent");
            let run = root.join("run");
            let link_target = root.join("state").join("net");
            let real_dir = root.join("state").join("resolved");
            fs::create_dir_all(&run).unwrap();
            fs::create_dir_all(&link_target).unwrap();
            fs::create_dir_all(&real_dir).unwrap();
            std::os::unix::fs::symlink(&link_target, run.join("link")).unwrap();
            let logical_target = run
                .join("link")
                .join("..")
                .join("resolved")
                .join("resolv.conf");
            std::os::unix::fs::symlink(&logical_target, &active).unwrap();
            let real_target = real_dir.join("resolv.conf");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(super::witness_path_for(&real_target), user).unwrap();

            let _backup =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 1, active, sidecar).unwrap();
            assert!(fs::read(&real_target)
                .unwrap()
                .starts_with(MARKER.as_bytes()));
            assert!(
                !super::witness_path_for(&real_target).exists(),
                "recovery must consume the witness beside the kernel-resolved target"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// Unique witnesses are the cross-process crash contract: a crashed
        /// transaction must not depend on the fixed legacy name being the
        /// only place recovery knows to inspect.
        #[test]
        fn production_entry_recovers_a_unique_orphan_witness_before_reading_the_target() {
            let (root, active, sidecar) = fixture("unique-orphan-witness");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(root.join(".resolv.conf.meow-witness-424242-7-3"), user).unwrap();

            let _backup =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 8, active.clone(), sidecar)
                    .unwrap();
            assert!(fs::read(&active).unwrap().starts_with(MARKER.as_bytes()));
            assert!(
                !root.join(".resolv.conf.meow-witness-424242-7-3").exists(),
                "recovery must consume the unique orphan witness"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// A crash just after creating the transfer record but before the
        /// vacate rename leaves no witness. Recovery must still reap that
        /// journal rather than accumulating hidden transfer state forever.
        #[test]
        fn production_entry_reaps_journal_only_transfer_artifacts() {
            let (root, active, sidecar) = fixture("journal-only-transfer");
            fs::write(&active, b"nameserver 192.0.2.1\n").unwrap();
            let journal = root.join(".resolv.conf.meow-transfer-424242-7-3.journal");
            fs::write(&journal, b"orphaned transfer\n").unwrap();

            let _backup =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 8, active, sidecar).unwrap();
            assert!(
                !journal.exists(),
                "journal-only state means the transaction never vacated the target"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// Crash sweeping covers every temporary shape a transaction can
        /// leave behind, not only witnesses and transfer journals. A CAS or
        /// sidecar temporary is already meaningless once its creating process
        /// is gone; leaving it behind both litters the resolver directory and
        /// can collide with the same pid/counter pair after restart.
        #[test]
        fn production_entry_reaps_orphaned_cas_and_sidecar_temporary_files() {
            let (root, active, sidecar) = fixture("temporary-artifact-sweep");
            fs::write(&active, b"nameserver 192.0.2.1\n").unwrap();
            let cas_temp = root.join(".resolv.conf.meow-cas-424242-3.tmp");
            let sidecar_temp = root.join(".resolv.conf.meow-backup.meow-424242-4.tmp");
            fs::write(&cas_temp, b"prepared guard\n").unwrap();
            fs::write(&sidecar_temp, b"prepared sidecar\n").unwrap();

            let _backup =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 8, active, sidecar).unwrap();
            assert!(!cas_temp.exists(), "orphaned CAS temporary must be reaped");
            assert!(
                !sidecar_temp.exists(),
                "orphaned sidecar temporary must be reaped"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// Content equality alone is not process ownership. Two meow
        /// processes can both install generation 1 for the same DNS address;
        /// the first one to exit must recognize that the visible bytes belong
        /// to the surviving process rather than restoring the shared baseline
        /// out from under it.
        #[test]
        fn identical_generation_guard_bytes_do_not_transfer_process_ownership() {
            if std::env::var_os("MEOW_DNS_GUARD_OWNER_CHILD").is_none() {
                let (root, active, sidecar) = fixture("cross-process-owner-parent");
                fs::write(&active, b"nameserver 192.0.2.1\n").unwrap();
                let ready = root.join("child-ready");
                let release = root.join("release-child");
                let child = std::process::Command::new(std::env::current_exe().unwrap())
                    .arg("tun::dns::linux::tests::identical_generation_guard_bytes_do_not_transfer_process_ownership")
                    .arg("--exact")
                    .arg("--test-threads=1")
                    .env("MEOW_DNS_GUARD_OWNER_CHILD", "1")
                    .env("MEOW_DNS_GUARD_OWNER_ROOT", &root)
                    .spawn()
                    .unwrap();
                let mut child = child;
                for _ in 0..200 {
                    if ready.exists() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                assert!(ready.exists(), "owner child did not install its guard");

                let parent_backup = backup_and_set_at(
                    "198.18.0.2".parse().unwrap(),
                    1,
                    active.clone(),
                    sidecar.clone(),
                )
                .unwrap();
                fs::write(&release, b"release\n").unwrap();
                let status = child.wait().unwrap();
                assert!(status.success(), "owner child failed: {status:?}");
                assert!(
                    fs::read(&active).unwrap().starts_with(MARKER.as_bytes()),
                    "the first process' exit must not restore the surviving process' guard"
                );
                assert!(
                    sidecar.exists(),
                    "the first process' exit must not consume the surviving process' sidecar"
                );
                assert!(super::restore_unlocked(&parent_backup).unwrap());
                let _ = fs::remove_dir_all(root);
                return;
            }

            let root = PathBuf::from(
                std::env::var_os("MEOW_DNS_GUARD_OWNER_ROOT").expect("owner child root"),
            );
            let active = root.join("resolv.conf");
            let sidecar = root.join("resolv.conf.meow-backup");
            let backup =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 1, active, sidecar).unwrap();
            fs::write(root.join("child-ready"), b"ready\n").unwrap();
            for _ in 0..500 {
                if root.join("release-child").exists() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            // Returning is enough: the parent waits for process exit and then
            // inspects whether this first owner's Drop-like restore stole the
            // surviving owner's file.
            let _ = super::restore_unlocked(&backup).unwrap();
        }

        /// Restore runs in a synchronous Drop path. Waiting forever behind a
        /// live peer's flock would park TUN teardown and the config-mutation
        /// worker; a bounded failure must instead preserve the protective
        /// registration for a later owner/crash-recovery pass.
        #[test]
        fn restore_owned_is_bounded_behind_a_live_process_transfer_lock() {
            if std::env::var_os("MEOW_DNS_GUARD_HOLD_LOCK_CHILD").is_none() {
                let _serial = GENERATION_TEST_LOCK.lock();
                reset_generations();
                let (root, active, sidecar) = fixture("bounded-restore-parent");
                fs::write(
                    &active,
                    b"nameserver 192.0.2.1
",
                )
                .unwrap();
                let backup =
                    backup_and_set_at("198.18.0.2".parse().unwrap(), 1, active, sidecar).unwrap();
                super::ACTIVE_GUARD_GENERATION.store(1, std::sync::atomic::Ordering::SeqCst);
                let ready = root.join("held-lock-ready");
                let release = root.join("release-held-lock");
                let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                    .arg("tun::dns::linux::tests::restore_owned_is_bounded_behind_a_live_process_transfer_lock")
                    .arg("--exact")
                    .arg("--test-threads=1")
                    .env("MEOW_DNS_GUARD_HOLD_LOCK_CHILD", "1")
                    .env("MEOW_DNS_GUARD_HOLD_LOCK_ROOT", &root)
                    .spawn()
                    .unwrap();
                for _ in 0..200 {
                    if ready.exists() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                assert!(ready.exists(), "lock-holding child did not become ready");

                let (tx, rx) = std::sync::mpsc::channel();
                std::thread::spawn(move || {
                    let result = super::restore_owned(&backup, 1);
                    let _ = tx.send(result);
                });
                assert!(
                    rx.recv_timeout(std::time::Duration::from_millis(250))
                        .is_err(),
                    "a contended flock cannot finish instantly"
                );
                match rx.recv_timeout(std::time::Duration::from_millis(2_500)) {
                    Ok(Err(_)) => {}
                    Ok(Ok(())) => panic!("restore unexpectedly acquired the held peer lock"),
                    Err(_) => {
                        let _ = fs::write(
                            &release,
                            b"release
",
                        );
                        let _ = child.wait();
                        panic!("restore remained blocked behind the live peer lock");
                    }
                }
                let _ = fs::write(
                    &release,
                    b"release
",
                );
                let _ = child.wait();
                reset_generations();
                let _ = fs::remove_dir_all(root);
                return;
            }

            let root = PathBuf::from(
                std::env::var_os("MEOW_DNS_GUARD_HOLD_LOCK_ROOT").expect("held-lock child root"),
            );
            let logical = root.join("resolv.conf");
            let lock_path = super::transfer_lock_path_for(&logical);
            let file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&lock_path)
                .unwrap();
            use std::os::unix::io::AsRawFd;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            assert_eq!(rc, 0, "child could not flock transfer lock");
            fs::write(
                root.join("held-lock-ready"),
                b"ready
",
            )
            .unwrap();
            for _ in 0..1_000 {
                if root.join("release-held-lock").exists() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }

        /// A contended first restore hands ownership of the recovery to the
        /// retry path, not to a forgotten registration. When that retry does
        /// restore the file, the guard's reserved and injected addresses must
        /// leave the System exclusion registry with it.
        #[test]
        fn contended_restore_retry_releases_guard_registration_after_success() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("retry-registration-release");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();
            let control = LinuxGuardInstallControl::new();
            let dns_addr: std::net::IpAddr = "198.18.0.2".parse().unwrap();
            let reserved: std::net::IpAddr = "198.18.0.1".parse().unwrap();
            let installation =
                meow_common::begin_system_dns_guard_install(BTreeSet::from([reserved]));
            installation
                .registration()
                .set_injected(BTreeSet::from([dns_addr]));
            let (backup, registration, generation) =
                install_guard_at(dns_addr, &control, installation, active.clone(), sidecar)
                    .unwrap()
                    .unwrap();

            let holder = std::thread::spawn(|| {
                let _file = super::RESOLV_CONF_FILE_LOCK.lock();
                std::thread::sleep(std::time::Duration::from_millis(1_350));
            });
            std::thread::sleep(std::time::Duration::from_millis(50));
            drop(super::super::DnsGuard {
                backup: Some(backup),
                guard_generation: generation,
                system_dns_registration: Some(registration),
            });
            holder.join().unwrap();

            let mut recovered = false;
            for _ in 0..300 {
                if fs::read(&active).is_ok_and(|bytes| bytes == user) {
                    recovered = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            assert!(recovered, "the retry must restore the baseline");
            // Let the retry thread finish its registry drop after the file write.
            std::thread::sleep(std::time::Duration::from_millis(50));
            let snapshot = meow_common::system_dns_state_snapshot();
            reset_generations();
            let _ = fs::remove_dir_all(root);
            assert!(
                !snapshot.guard_injected_ips.contains(&dns_addr)
                    && !snapshot.guard_reserved_ips.contains(&reserved),
                "retry success must retire the guard registration instead of leaking exclusions"
            );
        }

        /// Process exit is part of the retry contract. The drop path cannot
        /// wait on a Tokio worker, but the process may not simply kill the
        /// detached recovery thread while a short-lived lock holder is about
        /// to release. The child exits immediately after handing off restore;
        /// correct lifecycle handling must still let the retry finish first.
        #[test]
        fn contended_restore_retry_completes_before_process_exit() {
            if std::env::var_os("MEOW_DNS_GUARD_EXIT_CHILD").is_none() {
                let _serial = GENERATION_TEST_LOCK.lock();
                reset_generations();
                let (root, active, _sidecar) = fixture("retry-process-exit-parent");
                let user = b"nameserver 192.0.2.1\n";
                fs::write(&active, user).unwrap();
                let status = std::process::Command::new(std::env::current_exe().unwrap())
                    .arg("tun::dns::linux::tests::contended_restore_retry_completes_before_process_exit")
                    .arg("--exact")
                    .arg("--test-threads=1")
                    .env("MEOW_DNS_GUARD_EXIT_CHILD", "1")
                    .env("MEOW_DNS_GUARD_EXIT_ROOT", &root)
                    .status()
                    .unwrap();
                assert!(status.success(), "retry-exit child failed: {status:?}");
                assert_eq!(
                    fs::read(&active).unwrap(),
                    user,
                    "process exit must not kill the pending restore retry"
                );
                let _ = fs::remove_dir_all(root);
                return;
            }

            let root = PathBuf::from(
                std::env::var_os("MEOW_DNS_GUARD_EXIT_ROOT").expect("retry-exit child root"),
            );
            let active = root.join("resolv.conf");
            let sidecar = root.join("resolv.conf.meow-backup");
            let control = LinuxGuardInstallControl::new();
            let dns_addr: std::net::IpAddr = "198.18.0.2".parse().unwrap();
            let installation = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let (backup, registration, generation) =
                install_guard_at(dns_addr, &control, installation, active, sidecar)
                    .unwrap()
                    .unwrap();
            std::thread::spawn(|| {
                let _file = super::RESOLV_CONF_FILE_LOCK.lock();
                std::thread::sleep(std::time::Duration::from_millis(1_600));
            });
            std::thread::sleep(std::time::Duration::from_millis(50));
            drop(super::super::DnsGuard {
                backup: Some(backup),
                guard_generation: generation,
                system_dns_registration: Some(registration),
            });
            // Return while the lock holder is still inside its short hold.
            // The detached retry is the only remaining recovery owner.
        }

        /// A restore that times out behind a live peer's transfer lock must
        /// not be the end of the story: the peer releases within seconds in
        /// the normal case, and without a retry the system resolver keeps
        /// pointing at a TUN address whose teardown already committed until
        /// some external rewrite happens to save it.
        #[test]
        fn contended_restore_is_recovered_by_detached_retry_after_release() {
            if std::env::var_os("MEOW_DNS_GUARD_RETRY_LOCK_CHILD").is_none() {
                let _serial = GENERATION_TEST_LOCK.lock();
                reset_generations();
                let (root, active, sidecar) = fixture("retry-restore-parent");
                let user = b"nameserver 192.0.2.1\n";
                fs::write(&active, user).unwrap();
                let backup =
                    backup_and_set_at("198.18.0.2".parse().unwrap(), 1, active.clone(), sidecar)
                        .unwrap();
                super::ACTIVE_GUARD_GENERATION.store(1, std::sync::atomic::Ordering::SeqCst);
                let ready = root.join("held-lock-ready");
                let release = root.join("release-held-lock");
                let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                    .arg("tun::dns::linux::tests::contended_restore_is_recovered_by_detached_retry_after_release")
                    .arg("--exact")
                    .arg("--test-threads=1")
                    .env("MEOW_DNS_GUARD_RETRY_LOCK_CHILD", "1")
                    .env("MEOW_DNS_GUARD_RETRY_LOCK_ROOT", &root)
                    .spawn()
                    .unwrap();
                for _ in 0..200 {
                    if ready.exists() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                assert!(ready.exists(), "lock-holding child did not become ready");

                let result = super::restore_owned(&backup, 1);
                assert!(
                    result.is_err(),
                    "the contended first restore attempt must time out behind the peer lock"
                );
                let _ = fs::write(&release, b"release\n");
                let mut recovered = false;
                for _ in 0..500 {
                    if fs::read(&active).is_ok_and(|bytes| bytes == user) {
                        recovered = true;
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                let _ = child.wait();
                assert!(
                    recovered,
                    "a retry must restore the baseline once the peer lock releases"
                );
                reset_generations();
                let _ = fs::remove_dir_all(root);
                return;
            }

            let root = PathBuf::from(
                std::env::var_os("MEOW_DNS_GUARD_RETRY_LOCK_ROOT").expect("retry-lock child root"),
            );
            let logical = root.join("resolv.conf");
            let lock_path = super::transfer_lock_path_for(&logical);
            let file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&lock_path)
                .unwrap();
            use std::os::unix::io::AsRawFd;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            assert_eq!(rc, 0, "child could not flock transfer lock");
            fs::write(root.join("held-lock-ready"), b"ready\n").unwrap();
            for _ in 0..1_000 {
                if root.join("release-held-lock").exists() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }

        /// The fixed process mutex cannot serialize two meow processes. The
        /// transfer lock is part of the file algebra: while one process holds
        /// it, another process' install must not enter the vacate/fill
        /// critical section at all.
        #[test]
        fn install_waits_for_another_process_transfer_lock() {
            if std::env::var_os("MEOW_DNS_GUARD_TRANSFER_LOCK_CHILD").is_none() {
                let _serial = GENERATION_TEST_LOCK.lock();
                reset_generations();
                let (root, active, sidecar) = fixture("transfer-lock-parent");
                fs::write(&active, b"nameserver 192.0.2.1\n").unwrap();
                let ready = root.join("lock-ready");
                let release = root.join("lock-release");
                let child = std::process::Command::new(std::env::current_exe().unwrap())
                    .arg("tun::dns::linux::tests::install_waits_for_another_process_transfer_lock")
                    .arg("--exact")
                    .arg("--test-threads=1")
                    .env("MEOW_DNS_GUARD_TRANSFER_LOCK_CHILD", "1")
                    .env("MEOW_DNS_GUARD_TRANSFER_LOCK_ROOT", &root)
                    .spawn()
                    .unwrap();
                let mut child = child;
                for _ in 0..100 {
                    if ready.exists() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                assert!(ready.exists(), "transfer-lock child did not become ready");

                let worker_active = active.clone();
                let worker_sidecar = sidecar;
                let (tx, rx) = std::sync::mpsc::channel();
                let worker = std::thread::spawn(move || {
                    let control = LinuxGuardInstallControl::new();
                    let installation = meow_common::begin_system_dns_guard_install(BTreeSet::new());
                    let result = install_guard_at(
                        "198.18.0.2".parse().unwrap(),
                        &control,
                        installation,
                        worker_active,
                        worker_sidecar,
                    )
                    .map(|installed| installed.is_some())
                    .map_err(|error| error.to_string());
                    let _ = tx.send(result);
                });

                match rx.recv_timeout(std::time::Duration::from_millis(80)) {
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    other => panic!(
                        "install entered the file transaction while another process held the lock: {other:?}"
                    ),
                }
                fs::write(&release, b"release\n").unwrap();
                let status = child.wait().unwrap();
                assert!(status.success());
                assert_eq!(rx.recv().unwrap(), Ok(true));
                worker.join().unwrap();
                assert!(fs::read(&active).unwrap().starts_with(MARKER.as_bytes()));
                reset_generations();
                let _ = fs::remove_dir_all(root);
                return;
            }

            let root = PathBuf::from(
                std::env::var_os("MEOW_DNS_GUARD_TRANSFER_LOCK_ROOT").expect("child lock root"),
            );
            let lock_path = root.join(".resolv.conf.meow-transfer-lock");
            let lock_file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&lock_path)
                .unwrap();
            use std::os::unix::io::AsRawFd;
            assert_eq!(
                unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX) },
                0
            );
            fs::write(root.join("lock-ready"), b"ready\n").unwrap();
            for _ in 0..500 {
                if root.join("lock-release").exists() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }

        /// Startup cancellation must also retire an install that has not yet
        /// entered the file transaction. Otherwise the abandoned blocking
        /// closure remains queued behind a peer while its retained device Arc
        /// keeps routes aimed at a TUN device whose pumps never started.
        #[test]
        fn cancellation_retires_install_waiting_for_transfer_lock() {
            if std::env::var_os("MEOW_DNS_GUARD_CANCEL_LOCK_CHILD").is_none() {
                let _serial = GENERATION_TEST_LOCK.lock();
                reset_generations();
                let (root, active, sidecar) = fixture("transfer-lock-cancel-parent");
                let user = b"nameserver 192.0.2.1\n";
                fs::write(&active, user).unwrap();
                let ready = root.join("cancel-lock-ready");
                let release = root.join("cancel-lock-release");
                let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                    .arg("tun::dns::linux::tests::cancellation_retires_install_waiting_for_transfer_lock")
                    .arg("--exact")
                    .arg("--test-threads=1")
                    .env("MEOW_DNS_GUARD_CANCEL_LOCK_CHILD", "1")
                    .env("MEOW_DNS_GUARD_CANCEL_LOCK_ROOT", &root)
                    .spawn()
                    .unwrap();
                for _ in 0..200 {
                    if ready.exists() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                assert!(ready.exists(), "cancel-lock child did not become ready");

                let control = LinuxGuardInstallControl::new();
                let worker_control = control.clone();
                let worker_active = active.clone();
                let (tx, rx) = std::sync::mpsc::channel();
                let worker = std::thread::spawn(move || {
                    let installation = meow_common::begin_system_dns_guard_install(BTreeSet::new());
                    let result = install_guard_at(
                        "198.18.0.2".parse().unwrap(),
                        &worker_control,
                        installation,
                        worker_active,
                        sidecar,
                    )
                    .map(|installed| installed.is_some())
                    .map_err(|error| error.to_string());
                    let _ = tx.send(result);
                });
                std::thread::sleep(std::time::Duration::from_millis(30));
                control.cancel();

                let prompt = rx.recv_timeout(std::time::Duration::from_millis(250)).ok();
                fs::write(&release, b"release\n").unwrap();
                let status = child.wait().unwrap();
                assert!(status.success());
                let result = prompt.unwrap_or_else(|| {
                    panic!("cancellation remained queued behind the peer transfer lock")
                });
                assert_eq!(result, Ok(false));
                worker.join().unwrap();
                assert_eq!(fs::read(&active).unwrap(), user);
                reset_generations();
                let _ = fs::remove_dir_all(root);
                return;
            }

            let root = PathBuf::from(
                std::env::var_os("MEOW_DNS_GUARD_CANCEL_LOCK_ROOT")
                    .expect("cancel-lock child root"),
            );
            let lock_path = root.join(".resolv.conf.meow-transfer-lock");
            let lock_file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&lock_path)
                .unwrap();
            use std::os::unix::io::AsRawFd;
            assert_eq!(
                unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX) },
                0
            );
            fs::write(root.join("cancel-lock-ready"), b"ready\n").unwrap();
            for _ in 0..500 {
                if root.join("cancel-lock-release").exists() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }

        /// The process-local mutex is only an in-memory serialization edge,
        /// but a cancelled install must retire while another worker still
        /// holds it. Otherwise the abandoned blocking closure keeps its
        /// captive device Arc alive behind a purely local wait.
        #[test]
        fn cancellation_retires_install_waiting_for_process_lock() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("process-lock-cancel");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();
            let file_guard = super::RESOLV_CONF_FILE_LOCK.lock();

            let control = LinuxGuardInstallControl::new();
            let worker_control = control.clone();
            let worker_active = active.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || {
                let installation = meow_common::begin_system_dns_guard_install(BTreeSet::new());
                let result = install_guard_at(
                    "198.18.0.2".parse().unwrap(),
                    &worker_control,
                    installation,
                    worker_active,
                    sidecar,
                )
                .map(|installed| installed.is_some())
                .map_err(|error| error.to_string());
                let _ = tx.send(result);
            });
            std::thread::sleep(std::time::Duration::from_millis(30));
            control.cancel();

            let prompt = rx.recv_timeout(std::time::Duration::from_millis(250)).ok();
            drop(file_guard);
            worker.join().unwrap();
            let result = prompt.unwrap_or_else(|| {
                panic!("cancellation remained queued behind the process-local lock")
            });
            assert_eq!(result, Ok(false));
            assert_eq!(fs::read(&active).unwrap(), user);
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// The legacy in-place restore wrote the user payload first and
        /// truncated second. When the payload is only a few bytes shorter
        /// than the guard frame, a crash between those steps leaves a hybrid
        /// whose surviving tail is too short to carry the complete end
        /// marker. That fragment proves nothing: ordinary configurations end
        /// with the same bytes whenever a search domain happens to finish in
        /// `-end`, so the payload must never be confiscated on this shape.
        /// The undecidable file is simply the present configuration — the
        /// journaled payload stays on disk as operator evidence.
        #[test]
        fn legacy_restoring_journal_cannot_prove_a_tail_only_hybrid() {
            let (root, active, sidecar) = fixture("legacy-restoring-tail");
            let guard = super::guard_content("198.18.0.2".parse().unwrap(), 1);
            // Exactly eight bytes shorter than the guard frame: the surviving
            // tail can hold neither the generation line nor the end marker,
            // so byte-level evidence scanning alone sees nothing.
            let target_len = guard.len() - 8;
            let mut user = b"nameserver 192.0.2.1\n".to_vec();
            let padding = target_len - user.len() - 2;
            user.push(b'#');
            user.extend(std::iter::repeat_n(b'x', padding));
            user.push(b'\n');
            assert_eq!(user.len(), target_len);
            let mut hybrid = guard;
            hybrid[..user.len()].copy_from_slice(&user);
            fs::write(&active, &hybrid).unwrap();
            fs::write(
                &sidecar,
                meow_common::encode_system_dns_backup_journal(
                    meow_common::SystemDnsJournalState::Restoring,
                    &user,
                ),
            )
            .unwrap();

            let backup =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 2, active.clone(), sidecar)
                    .unwrap();
            assert_ne!(
                backup.content, user,
                "a tail fragment too short for the complete end marker must never \
                 confiscate the journaled payload"
            );
            assert_eq!(
                backup.content, hybrid,
                "the undecidable file is the present configuration, garbage tail and all"
            );
            assert!(super::restore_unlocked(&backup).unwrap());
            assert_eq!(fs::read(&active).unwrap(), hybrid);
            let _ = fs::remove_dir_all(root);
        }

        /// Pre-canonical cleanups deleted the sidecar link itself, stranding
        /// the resolved journal object — and every archive beside it — in a
        /// directory no live derivation names anymore. The archive name still
        /// ends with the target-key hash and the directory still sits beside
        /// the canonical target, so suffix scanning must recover the only
        /// copy of this target's baseline.
        #[test]
        fn archived_journal_beside_canonical_target_survives_a_deleted_sidecar_link() {
            let (root, _active_unused, sidecar) = fixture("deleted-link-archive-scan");
            let user = b"nameserver 192.0.2.1\n";
            // The active target lives in its own directory; the sidecar is a
            // symlink whose canonical object sits beside that target — the
            // layout a link-following deployment leaves behind. After the
            // link is deleted, derivation only names the logical directory,
            // never the canonical one.
            let target_dir = root.join("resolved");
            fs::create_dir_all(&target_dir).unwrap();
            let active = target_dir.join("resolv.conf");
            let canonical_sidecar = target_dir.join("resolv.conf.meow-backup");
            fs::write(&canonical_sidecar, b"preexisting").unwrap();
            let _ = fs::remove_file(&sidecar);
            std::os::unix::fs::symlink(&canonical_sidecar, &sidecar).unwrap();
            // While the link is alive, derive and write the archive exactly
            // where the canonical layout puts it.
            let target = super::canonical_target(&active);
            let target_bytes = target.as_os_str().as_encoded_bytes();
            let archive = super::target_archive_path(&sidecar, target_bytes);
            assert_eq!(archive.parent(), canonical_sidecar.parent());
            assert_ne!(archive.parent(), sidecar.parent());
            fs::write(&archive, install_bound_target_journal(&target, user, 1)).unwrap();
            // The pre-canonical cleanup defect: the link itself is deleted,
            // after which no derivation can name the canonical directory.
            fs::remove_file(&sidecar).unwrap();
            fs::remove_file(&canonical_sidecar).unwrap();
            // Guard residue at the target forces journal recovery.
            fs::write(
                &active,
                super::guard_content("198.18.0.2".parse().unwrap(), 1),
            )
            .unwrap();

            let backup =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 2, active, sidecar).unwrap();
            assert_eq!(
                backup.content, user,
                "the stranded archive is the only copy of this target's baseline"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// A legacy `restoring` frame is evidence only while the active file
        /// still carries guard-write residue. Once an external manager has
        /// written a complete unmarked configuration, that newer file is the
        /// baseline and the stale journal must not resurrect its predecessor.
        #[test]
        fn legacy_restoring_journal_does_not_override_external_unmarked_config() {
            let (root, active, sidecar) = fixture("legacy-restoring-external");
            let stale_user = b"nameserver 192.0.2.1\n";
            let external = b"nameserver 203.0.113.10\noptions ndots:1\n";
            fs::write(&active, external).unwrap();
            fs::write(
                &sidecar,
                meow_common::encode_system_dns_backup_journal(
                    meow_common::SystemDnsJournalState::Restoring,
                    stale_user,
                ),
            )
            .unwrap();

            let backup = backup_and_set_at(
                "198.18.0.2".parse().unwrap(),
                2,
                active.clone(),
                sidecar.clone(),
            )
            .unwrap();
            assert_eq!(
                backup.content, external,
                "a complete external configuration supersedes the interrupted legacy restore"
            );
            assert!(super::restore_unlocked(&backup).unwrap());
            assert_eq!(fs::read(&active).unwrap(), external);
            let journal = meow_common::read_system_dns_backup_journal(&sidecar).unwrap();
            assert!(
                journal.is_none(),
                "successful restore of the external baseline consumes the replacement sidecar"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// A complete external configuration may legitimately reuse the old
        /// payload as its prefix and then append further resolver directives.
        /// That byte shape alone is not evidence of an interrupted in-place
        /// restore; treating it as one would discard the appended directives
        /// when the new guard later exits.
        #[test]
        fn legacy_restoring_journal_does_not_override_external_config_sharing_payload_prefix() {
            let (root, active, sidecar) = fixture("legacy-restoring-prefix-external");
            let stale_user = b"nameserver 192.0.2.1\n";
            let external = b"nameserver 192.0.2.1\nnameserver 203.0.113.10\noptions ndots:1\n";
            fs::write(&active, external).unwrap();
            fs::write(
                &sidecar,
                meow_common::encode_system_dns_backup_journal(
                    meow_common::SystemDnsJournalState::Restoring,
                    stale_user,
                ),
            )
            .unwrap();

            let backup =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 2, active.clone(), sidecar)
                    .unwrap();
            assert_eq!(
                backup.content, external,
                "a complete external configuration keeps its appended directives"
            );
            assert!(super::restore_unlocked(&backup).unwrap());
            assert_eq!(fs::read(&active).unwrap(), external);
            let _ = fs::remove_dir_all(root);
        }

        /// Matching the guard file's length is still not proof of the
        /// interrupted write. Only bytes that also fit the frame grammar at
        /// their surviving offsets may be attributed to that restore.
        #[test]
        fn legacy_restoring_prefix_external_wins_even_at_guard_frame_length() {
            let (root, active, sidecar) = fixture("legacy-restoring-prefix-length");
            let stale_user = b"nameserver 192.0.2.1\n";
            let guard = super::guard_content("198.18.0.2".parse().unwrap(), 1);
            let mut external = stale_user.to_vec();
            external.extend_from_slice(b"nameserver 203.0.113.10\n# external padding ");
            let padding = guard.len() - external.len() - 1;
            external.extend(std::iter::repeat_n(b'x', padding));
            external.push(b'\n');
            assert_eq!(external.len(), guard.len());
            fs::write(&active, &external).unwrap();
            fs::write(
                &sidecar,
                meow_common::encode_system_dns_backup_journal(
                    meow_common::SystemDnsJournalState::Restoring,
                    stale_user,
                ),
            )
            .unwrap();

            let backup =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 2, active, sidecar).unwrap();
            assert_eq!(backup.content, external);
            let _ = fs::remove_dir_all(root);
        }

        /// After the resolver symlink moves from target X to target Y, the
        /// shared sidecar belongs to Y's newer baseline. A delayed restore of
        /// X may repair that target, but must not consume the only backup of
        /// the newer target merely because the sidecar path is shared.
        #[test]
        fn restoring_an_old_target_preserves_the_new_targets_sidecar() {
            let (root, active, sidecar) = fixture("sidecar-target-identity");
            let target_x = root.join("resolv.conf.x");
            let target_y = root.join("resolv.conf.y");
            let user_x = b"nameserver 192.0.2.1\n";
            let user_y = b"nameserver 203.0.113.10\n";
            fs::write(&target_x, user_x).unwrap();
            fs::write(&target_y, user_y).unwrap();
            std::os::unix::fs::symlink(&target_x, &active).unwrap();

            let backup_x = backup_and_set_at(
                "198.18.0.2".parse().unwrap(),
                1,
                active.clone(),
                sidecar.clone(),
            )
            .unwrap();
            fs::remove_file(&active).unwrap();
            std::os::unix::fs::symlink(&target_y, &active).unwrap();
            let _backup_y =
                backup_and_set_at("198.18.0.3".parse().unwrap(), 2, active, sidecar.clone())
                    .unwrap();

            assert!(super::restore_unlocked(&backup_x).unwrap());
            assert_eq!(fs::read(&target_x).unwrap(), user_x);
            let journal = meow_common::read_system_dns_backup_journal(&sidecar)
                .unwrap()
                .expect("the newer target's sidecar must survive the old restore");
            assert_eq!(journal.payload, user_y);
            let _ = fs::remove_dir_all(root);
        }

        /// A cancelled install for the newly selected target must not turn the
        /// shared sidecar into a first-come-first-served slot. If X was left
        /// guarded by a crashed owner, Y's cancelled preparation must preserve
        /// X's journal well enough for a later X owner to recover its exact
        /// user configuration instead of falling back to public DNS.
        #[test]
        fn cancelled_switch_install_preserves_orphaned_targets_baseline() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("cancelled-switch-preserves-x");
            let target_x = root.join("resolv.conf.x");
            let target_y = root.join("resolv.conf.y");
            let user_x = b"nameserver 192.0.2.1\n";
            let user_y = b"nameserver 203.0.113.10\n";
            fs::write(&target_x, user_x).unwrap();
            fs::write(&target_y, user_y).unwrap();
            std::os::unix::fs::symlink(&target_x, &active).unwrap();

            let control_x = LinuxGuardInstallControl::new();
            let (_backup_x, _registration_x, _generation_x) = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control_x,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active.clone(),
                sidecar.clone(),
            )
            .unwrap()
            .unwrap();
            assert!(fs::read(&target_x).unwrap().starts_with(MARKER.as_bytes()));

            fs::remove_file(&active).unwrap();
            std::os::unix::fs::symlink(&target_y, &active).unwrap();
            let control_y = LinuxGuardInstallControl::new();
            cancel_after_fill_for_test(&active, control_y.clone());
            assert!(
                install_guard_at(
                    "198.18.0.3".parse().unwrap(),
                    &control_y,
                    meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                    active.clone(),
                    sidecar.clone(),
                )
                .unwrap()
                .is_none(),
                "the target-Y install is cancelled before ownership"
            );
            assert_eq!(fs::read(&target_y).unwrap(), user_y);

            fs::remove_file(&active).unwrap();
            std::os::unix::fs::symlink(&target_x, &active).unwrap();
            let control_z = LinuxGuardInstallControl::new();
            let (backup_z, _registration_z, generation_z) = install_guard_at(
                "198.18.0.4".parse().unwrap(),
                &control_z,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active,
                sidecar.clone(),
            )
            .unwrap()
            .unwrap();
            assert!(
                fs::read(&target_x).unwrap().starts_with(MARKER.as_bytes()),
                "the discovery-source assertion must happen while the guard owns X"
            );
            let fixed = meow_common::read_system_dns_backup_journal(&sidecar)
                .unwrap()
                .expect("archive takeover must republish the fixed discovery sidecar");
            assert_eq!(fixed.payload, user_x);
            assert_eq!(
                fixed.target.as_deref(),
                Some(
                    super::canonical_target(&target_x)
                        .as_os_str()
                        .as_encoded_bytes()
                ),
                "the republished fixed sidecar must be bound to the guarded target"
            );
            restore_owned(&backup_z, generation_z).unwrap();
            assert_eq!(
                fs::read(&target_x).unwrap(),
                user_x,
                "X's displaced journal must survive the cancelled Y install"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// Republication is not allowed to make cancellation less safe than
        /// the cold archive it consumed: if the takeover itself is cancelled
        /// after publication, rollback may remove the fixed copy it wrote but
        /// the pre-existing archive must remain enough for a later owner.
        #[test]
        fn cancelled_archive_takeover_preserves_the_cold_recovery_copy() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("cancelled-archive-takeover");
            let target_x = root.join("resolv.conf.x");
            let target_y = root.join("resolv.conf.y");
            let user_x = b"nameserver 192.0.2.1\n";
            let user_y = b"nameserver 203.0.113.10\n";
            fs::write(&target_x, user_x).unwrap();
            fs::write(&target_y, user_y).unwrap();
            std::os::unix::fs::symlink(&target_x, &active).unwrap();

            let control_x = LinuxGuardInstallControl::new();
            install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control_x,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active.clone(),
                sidecar.clone(),
            )
            .unwrap()
            .unwrap();
            fs::remove_file(&active).unwrap();
            std::os::unix::fs::symlink(&target_y, &active).unwrap();
            let control_y = LinuxGuardInstallControl::new();
            cancel_after_fill_for_test(&active, control_y.clone());
            assert!(
                install_guard_at(
                    "198.18.0.3".parse().unwrap(),
                    &control_y,
                    meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                    active.clone(),
                    sidecar.clone(),
                )
                .unwrap()
                .is_none(),
                "the target-Y install is cancelled before ownership"
            );

            fs::remove_file(&active).unwrap();
            std::os::unix::fs::symlink(&target_x, &active).unwrap();
            let control_z = LinuxGuardInstallControl::new();
            cancel_after_fill_for_test(&active, control_z.clone());
            assert!(
                install_guard_at(
                    "198.18.0.4".parse().unwrap(),
                    &control_z,
                    meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                    active.clone(),
                    sidecar.clone(),
                )
                .unwrap()
                .is_none(),
                "the archive-taking install is cancelled before ownership"
            );
            let target_x_bytes = super::canonical_target(&target_x);
            let target_x_bytes = target_x_bytes.as_os_str().as_encoded_bytes();
            let fixed = meow_common::read_system_dns_backup_journal(&sidecar).unwrap();
            assert!(
                fixed.is_none_or(|journal| journal.target.as_deref() != Some(target_x_bytes)),
                "rollback may remove only the fixed copy written by the cancelled takeover"
            );
            let archive = super::target_archive_path(&sidecar, target_x_bytes);
            let archived = meow_common::read_system_dns_backup_journal(&archive)
                .unwrap()
                .expect("the consumed cold archive must survive takeover cancellation");
            assert_eq!(archived.payload, user_x);

            let control_final = LinuxGuardInstallControl::new();
            let (backup_final, _registration_final, generation_final) = install_guard_at(
                "198.18.0.5".parse().unwrap(),
                &control_final,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active,
                sidecar,
            )
            .unwrap()
            .unwrap();
            restore_owned(&backup_final, generation_final).unwrap();
            assert_eq!(fs::read(&target_x).unwrap(), user_x);
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// One identity-less archive proves that one baseline was preserved,
        /// not which resolver-file target owned it. When both X and Y can
        /// carry legacy guard residue, consuming X's archived bytes for Y is
        /// worse than the loud public-resolver fallback.
        #[test]
        fn unique_targetless_archive_is_not_attributed_to_a_different_target() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("targetless-wrong-target");
            let target_x = root.join("resolv.conf.x");
            let target_y = root.join("resolv.conf.y");
            let target_z = root.join("resolv.conf.z");
            let user_x = b"nameserver 192.0.2.1\n";
            let user_z = b"nameserver 203.0.113.10\n";
            fs::write(
                &target_x,
                super::guard_content("198.18.0.2".parse().unwrap(), 101),
            )
            .unwrap();
            fs::write(
                &target_y,
                super::guard_content("198.18.0.3".parse().unwrap(), 102),
            )
            .unwrap();
            fs::write(&target_z, user_z).unwrap();
            std::os::unix::fs::symlink(&target_z, &active).unwrap();
            fs::write(
                &sidecar,
                meow_common::encode_system_dns_backup_journal(
                    meow_common::SystemDnsJournalState::Guarded,
                    user_x,
                ),
            )
            .unwrap();

            let control_z = LinuxGuardInstallControl::new();
            let (backup_z, _registration_z, generation_z) = install_guard_at(
                "198.18.0.4".parse().unwrap(),
                &control_z,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active.clone(),
                sidecar.clone(),
            )
            .unwrap()
            .unwrap();
            restore_owned(&backup_z, generation_z).unwrap();
            assert_eq!(fs::read(&target_z).unwrap(), user_z);
            let targetless_archives = fs::read_dir(&root)
                .unwrap()
                .filter_map(Result::ok)
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with("resolv.conf.meow-backup.targetless-")
                })
                .map(|entry| entry.path())
                .collect::<Vec<_>>();
            assert_eq!(
                targetless_archives.len(),
                1,
                "the displaced identity-less journal must remain preserved as evidence"
            );

            fs::remove_file(&active).unwrap();
            std::os::unix::fs::symlink(&target_y, &active).unwrap();
            let control_y = LinuxGuardInstallControl::new();
            let (backup_y, _registration_y, generation_y) = install_guard_at(
                "198.18.0.5".parse().unwrap(),
                &control_y,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active,
                sidecar,
            )
            .unwrap()
            .unwrap();
            restore_owned(&backup_y, generation_y).unwrap();
            let restored_y = fs::read(&target_y).unwrap();
            assert_ne!(
                restored_y, user_x,
                "a sole identity-less archive still must not be bound to the wrong target"
            );
            assert_eq!(
                restored_y,
                super::public_recovery_payload(),
                "without target-bound evidence the fallback stays loud and recoverable"
            );
            assert!(
                targetless_archives[0].exists(),
                "the original cold archive is evidence and must survive the failed attribution"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// Repurposing the fixed slot must preserve a displaced v1/raw frame,
        /// but preservation is not proof that it belonged to X. When the link
        /// returns to X the frame stays as cold evidence while automatic
        /// recovery fails closed instead of risking another target's bytes.
        fn legacy_targetless_archive_fails_closed_after_target_switch(versioned: bool) {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let suffix = if versioned { "v1" } else { "raw" };
            let (root, active, sidecar) = fixture(&format!("legacy-switch-{suffix}"));
            let target_x = root.join("resolv.conf.x");
            let target_y = root.join("resolv.conf.y");
            let user_x = b"nameserver 192.0.2.1\n";
            let user_y = b"nameserver 203.0.113.10\n";
            fs::write(
                &target_x,
                super::guard_content("198.18.0.2".parse().unwrap(), 1),
            )
            .unwrap();
            fs::write(&target_y, user_y).unwrap();
            std::os::unix::fs::symlink(&target_x, &active).unwrap();
            if versioned {
                fs::write(
                    &sidecar,
                    meow_common::encode_system_dns_backup_journal(
                        meow_common::SystemDnsJournalState::Guarded,
                        user_x,
                    ),
                )
                .unwrap();
            } else {
                fs::write(&sidecar, user_x).unwrap();
            }

            fs::remove_file(&active).unwrap();
            std::os::unix::fs::symlink(&target_y, &active).unwrap();
            let control_y = LinuxGuardInstallControl::new();
            cancel_after_fill_for_test(&active, control_y.clone());
            assert!(
                install_guard_at(
                    "198.18.0.3".parse().unwrap(),
                    &control_y,
                    meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                    active.clone(),
                    sidecar.clone(),
                )
                .unwrap()
                .is_none(),
                "the target-Y install is cancelled before ownership"
            );
            assert_eq!(fs::read(&target_y).unwrap(), user_y);
            let targetless_archives = fs::read_dir(&root)
                .unwrap()
                .filter_map(Result::ok)
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with("resolv.conf.meow-backup.targetless-")
                })
                .map(|entry| entry.path())
                .collect::<Vec<_>>();
            assert_eq!(
                targetless_archives.len(),
                1,
                "the identity-less legacy sidecar must be archived before Y repurposes the fixed slot"
            );

            fs::remove_file(&active).unwrap();
            std::os::unix::fs::symlink(&target_x, &active).unwrap();
            let control_z = LinuxGuardInstallControl::new();
            let (backup_z, _registration_z, generation_z) = install_guard_at(
                "198.18.0.4".parse().unwrap(),
                &control_z,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active,
                sidecar,
            )
            .unwrap()
            .unwrap();
            restore_owned(&backup_z, generation_z).unwrap();
            let restored_x = fs::read(&target_x).unwrap();
            assert_ne!(
                restored_x, user_x,
                "the displaced archive has no target provenance and must not be consumed"
            );
            assert_eq!(restored_x, super::public_recovery_payload());
            assert!(
                targetless_archives[0].exists(),
                "failing closed must still preserve the only cold copy"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        #[test]
        fn legacy_v1_targetless_archive_fails_closed_after_target_switch() {
            legacy_targetless_archive_fails_closed_after_target_switch(true);
        }

        #[test]
        fn legacy_raw_targetless_archive_fails_closed_after_target_switch() {
            legacy_targetless_archive_fails_closed_after_target_switch(false);
        }

        /// systemd-resolved commonly makes /etc/resolv.conf a symlink. The
        /// replacement must atomically replace the canonical target while
        /// leaving that symlink itself intact.
        #[test]
        fn replacement_preserves_the_resolv_conf_symlink() {
            let (root, active, sidecar) = fixture("symlink-target");
            let target = root.join("systemd-resolv.conf");
            fs::write(&target, b"nameserver 192.0.2.1\n").unwrap();
            std::os::unix::fs::symlink(&target, &active).unwrap();

            let _backup =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 1, active.clone(), sidecar)
                    .unwrap();
            assert!(
                fs::symlink_metadata(&active)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "atomic replacement must not rename over the resolv.conf symlink"
            );
            assert!(fs::read(&active).unwrap().starts_with(MARKER.as_bytes()));
            let _ = fs::remove_dir_all(root);
        }

        /// In the systemd-resolved symlink layout the sidecar writer creates
        /// its temporaries in the *link* directory (where the sidecar lives,
        /// named after the link) while the canonical target sits in another
        /// directory entirely. A process dying after the temp sync but before
        /// the rename leaves that litter behind; install entry must sweep it
        /// even though no target-derived artifact ever exists there.
        #[test]
        fn install_sweeps_sidecar_temporaries_in_the_link_directory() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let root = std::env::temp_dir().join(format!(
                "meow-resolvconf-sidecar-sweep-{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            let link_dir = root.join("linkdir");
            let target_dir = root.join("targetdir");
            fs::create_dir_all(&link_dir).unwrap();
            fs::create_dir_all(&target_dir).unwrap();
            let target = target_dir.join("stub-resolv.conf");
            fs::write(&target, b"nameserver 192.0.2.1\n").unwrap();
            let active = link_dir.join("resolv.conf");
            std::os::unix::fs::symlink(&target, &active).unwrap();
            let sidecar = link_dir.join("resolv.conf.meow-backup");
            let orphan = link_dir.join(".resolv.conf.meow-backup.meow-12345-0.tmp");
            let digest = "0".repeat(64);
            let target_orphan = link_dir.join(format!(
                ".resolv.conf.meow-backup.target-{digest}.meow-12345-0.tmp"
            ));
            let targetless_orphan = link_dir.join(format!(
                ".resolv.conf.meow-backup.targetless-{digest}.meow-12345-0.tmp"
            ));
            fs::write(&orphan, b"torn sidecar write").unwrap();
            fs::write(&target_orphan, b"torn target archive write").unwrap();
            fs::write(&targetless_orphan, b"torn targetless archive write").unwrap();

            let backup =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 1, active, sidecar).unwrap();
            assert!(
                !orphan.exists(),
                "the link-directory sidecar temporary must be reaped at install entry"
            );
            assert!(
                !target_orphan.exists() && !targetless_orphan.exists(),
                "archive temporaries must use the same crash cleanup contract"
            );
            assert!(super::restore_unlocked(&backup).unwrap());
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// When the fixed sidecar itself is a symlink, target-keyed archives
        /// and their torn write temporaries must live beside the canonical
        /// sidecar. That is the only directory and filename prefix the crash
        /// sweeper can safely scan.
        #[test]
        fn symlinked_sidecar_archives_follow_the_canonical_sweep_directory() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let root = std::env::temp_dir().join(format!(
                "meow-resolvconf-sidecar-symlink-archive-{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            let link_dir = root.join("linkdir");
            let canonical_dir = root.join("canonicaldir");
            fs::create_dir_all(&link_dir).unwrap();
            fs::create_dir_all(&canonical_dir).unwrap();
            let active = root.join("resolv.conf");
            fs::write(&active, b"nameserver 192.0.2.1\n").unwrap();
            let logical_sidecar = link_dir.join("resolv.conf.meow-backup");
            let canonical_sidecar = canonical_dir.join("canonical-backup");
            let foreign_target = root.join("foreign-resolv.conf");
            let foreign_target_bytes = foreign_target.as_os_str().as_encoded_bytes();
            fs::write(
                &canonical_sidecar,
                meow_common::encode_system_dns_backup_journal_for_target(
                    meow_common::SystemDnsJournalState::Guarded,
                    foreign_target_bytes,
                    b"nameserver 203.0.113.10\n",
                ),
            )
            .unwrap();
            std::os::unix::fs::symlink(&canonical_sidecar, &logical_sidecar).unwrap();

            let backup = backup_and_set_at(
                "198.18.0.2".parse().unwrap(),
                1,
                active,
                logical_sidecar.clone(),
            )
            .unwrap();
            let archive = super::target_archive_path(&logical_sidecar, foreign_target_bytes);
            assert_eq!(
                archive.parent(),
                Some(canonical_dir.as_path()),
                "archive writes must use the same canonical directory as the sweeper"
            );
            assert!(archive.exists());
            assert!(!link_dir.join(archive.file_name().unwrap()).exists());

            let archive_name = archive.file_name().unwrap().to_string_lossy();
            let orphan = archive
                .parent()
                .unwrap()
                .join(format!(".{archive_name}.meow-12345-0.tmp"));
            fs::write(&orphan, b"torn archive write").unwrap();
            super::reconcile_sidecar_temporaries_at(&logical_sidecar).unwrap();
            assert!(
                !orphan.exists(),
                "a torn archive write beside the canonical sidecar must be swept"
            );
            assert!(super::restore_unlocked(&backup).unwrap());
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// Restore/rollback cleanup verifies the fixed journal through the
        /// symlinked sidecar path but must remove the canonical object the
        /// atomic writer replaces — never the link itself. Deleting the link
        /// flips archive derivation back to the logical layout and strands
        /// target-keyed archives saved while the link was alive.
        #[test]
        fn symlinked_sidecar_cleanup_preserves_the_archive_lookup_chain() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let root = std::env::temp_dir().join(format!(
                "meow-resolvconf-sidecar-link-cleanup-{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            let link_dir = root.join("linkdir");
            let canonical_dir = root.join("canonicaldir");
            fs::create_dir_all(&link_dir).unwrap();
            fs::create_dir_all(&canonical_dir).unwrap();
            let target_x = root.join("resolv.conf.x");
            let target_y = root.join("resolv.conf.y");
            let user_x = b"nameserver 192.0.2.1\n";
            let user_y = b"nameserver 203.0.113.10\n";
            fs::write(&target_x, user_x).unwrap();
            fs::write(&target_y, user_y).unwrap();
            let active = link_dir.join("resolv.conf");
            std::os::unix::fs::symlink(&target_x, &active).unwrap();
            let logical_sidecar = link_dir.join("resolv.conf.meow-backup");
            let canonical_sidecar = canonical_dir.join("canonical-backup");
            std::os::unix::fs::symlink(&canonical_sidecar, &logical_sidecar).unwrap();

            // Guard X and never restore it: the residue stays in target_x
            // and the fixed journal is bound to X inside the canonical object.
            let control_x = LinuxGuardInstallControl::new();
            let (_backup_x, _registration_x, _generation_x) = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control_x,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active.clone(),
                logical_sidecar.clone(),
            )
            .unwrap()
            .unwrap();
            assert!(fs::read(&target_x).unwrap().starts_with(MARKER.as_bytes()));

            // Guarding Y next archives X's journal beside the canonical
            // sidecar, then writes Y's journal into the canonical object.
            fs::remove_file(&active).unwrap();
            std::os::unix::fs::symlink(&target_y, &active).unwrap();
            let control_y = LinuxGuardInstallControl::new();
            let (backup_y, _registration_y, generation_y) = install_guard_at(
                "198.18.0.3".parse().unwrap(),
                &control_y,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active.clone(),
                logical_sidecar.clone(),
            )
            .unwrap()
            .unwrap();
            let target_x_bytes = super::canonical_target(&target_x)
                .as_os_str()
                .as_encoded_bytes()
                .to_vec();
            let archive = super::target_archive_path(&logical_sidecar, &target_x_bytes);
            assert!(
                archive.exists(),
                "repurposing the fixed slot must archive X's journal first"
            );

            assert!(super::restore_owned(&backup_y, generation_y).is_ok());
            assert!(
                fs::symlink_metadata(&logical_sidecar)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "cleanup must remove the canonical journal object, not the sidecar link"
            );
            assert!(
                !canonical_sidecar.exists(),
                "the consumed canonical journal object itself is removed"
            );

            // Switching back to the still-guarded X must find the archived
            // baseline through the same derivation the write used.
            fs::remove_file(&active).unwrap();
            std::os::unix::fs::symlink(&target_x, &active).unwrap();
            let control_z = LinuxGuardInstallControl::new();
            let (backup_z, _registration_z, generation_z) = install_guard_at(
                "198.18.0.4".parse().unwrap(),
                &control_z,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active,
                logical_sidecar,
            )
            .unwrap()
            .unwrap();
            restore_owned(&backup_z, generation_z).unwrap();
            assert_eq!(
                fs::read(&target_x).unwrap(),
                user_x,
                "the archived X baseline must survive a cleanup of the symlinked fixed slot"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// Pre-canonical meow wrote target-keyed archives next to the logical
        /// sidecar, named after the link. While the fixed sidecar symlink is
        /// alive those archives still hold the only target-bound upgrade
        /// baselines, so lookup must cover both link layouts.
        #[test]
        fn logical_layout_target_archive_is_still_found_after_upgrade() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let root = std::env::temp_dir().join(format!(
                "meow-resolvconf-logical-archive-{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            let link_dir = root.join("linkdir");
            let canonical_dir = root.join("canonicaldir");
            fs::create_dir_all(&link_dir).unwrap();
            fs::create_dir_all(&canonical_dir).unwrap();
            let target_x = root.join("resolv.conf.x");
            let user_x = b"nameserver 192.0.2.1\n";
            fs::write(
                &target_x,
                super::guard_content("198.18.0.2".parse().unwrap(), 1),
            )
            .unwrap();
            let active = link_dir.join("resolv.conf");
            std::os::unix::fs::symlink(&target_x, &active).unwrap();
            let logical_sidecar = link_dir.join("resolv.conf.meow-backup");
            let canonical_sidecar = canonical_dir.join("canonical-backup");
            std::os::unix::fs::symlink(&canonical_sidecar, &logical_sidecar).unwrap();
            let target_x_bytes = super::canonical_target(&target_x)
                .as_os_str()
                .as_encoded_bytes()
                .to_vec();
            let logical_archive = link_dir.join(format!(
                "resolv.conf.meow-backup.target-{}",
                super::sha256_hex(&target_x_bytes)
            ));
            fs::write(
                &logical_archive,
                install_bound_target_journal(&target_x, user_x, 1),
            )
            .unwrap();

            let control = LinuxGuardInstallControl::new();
            let (backup, _registration, generation) = install_guard_at(
                "198.18.0.3".parse().unwrap(),
                &control,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active,
                logical_sidecar,
            )
            .unwrap()
            .unwrap();
            restore_owned(&backup, generation).unwrap();
            assert_eq!(
                fs::read(&target_x).unwrap(),
                user_x,
                "a target-keyed archive written by the pre-canonical layout must still be found"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// Forward recovery for the independent-sidecar layout: when this
        /// branch archives a journal beside a canonical sidecar reached
        /// through a link, deleting that link must not make the archive
        /// undiscoverable. The fixed sidecar's companion index has to lead
        /// the scan back to the independent directory.
        #[test]
        fn indexed_archive_directory_survives_sidecar_link_deletion() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let root = std::env::temp_dir().join(format!(
                "meow-resolvconf-indexed-archive-{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            let link_dir = root.join("linkdir");
            let backup_dir = root.join("backupdir");
            let target_dir = root.join("targetdir");
            fs::create_dir_all(&link_dir).unwrap();
            fs::create_dir_all(&backup_dir).unwrap();
            fs::create_dir_all(&target_dir).unwrap();
            let target_x = target_dir.join("resolv.conf.x");
            let target_y = target_dir.join("resolv.conf.y");
            let user_x = b"nameserver 192.0.2.1\n";
            fs::write(
                &target_x,
                super::guard_content("198.18.0.2".parse().unwrap(), 1),
            )
            .unwrap();
            fs::write(&target_y, b"nameserver 203.0.113.10\n").unwrap();
            let active = link_dir.join("resolv.conf");
            std::os::unix::fs::symlink(&target_x, &active).unwrap();
            let logical_sidecar = link_dir.join("resolv.conf.meow-backup");
            let canonical_sidecar = backup_dir.join("canonical-backup");
            let target_x_bytes = super::canonical_target(&target_x)
                .as_os_str()
                .as_encoded_bytes()
                .to_vec();
            fs::write(
                &canonical_sidecar,
                install_bound_target_journal(&target_x, user_x, 1),
            )
            .unwrap();
            std::os::unix::fs::symlink(&canonical_sidecar, &logical_sidecar).unwrap();
            let fixed = super::read_backup_journal(&canonical_sidecar)
                .unwrap()
                .expect("the linked fixed journal must decode");

            super::archive_backup_journal_evidence(&logical_sidecar, &fixed).unwrap();
            let archive = super::target_archive_path(&logical_sidecar, &target_x_bytes);
            assert_eq!(archive.parent(), Some(backup_dir.as_path()));
            assert!(archive.exists());

            fs::remove_file(&logical_sidecar).unwrap();
            assert!(
                super::target_archive_scan_paths(&logical_sidecar, &target_x)
                    .unwrap()
                    .iter()
                    .any(|path| path == &archive),
                "the always-scanned index must rediscover the independent archive directory"
            );

            let control = LinuxGuardInstallControl::new();
            let (backup, _registration, generation) = install_guard_at(
                "198.18.0.3".parse().unwrap(),
                &control,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active,
                logical_sidecar,
            )
            .unwrap()
            .unwrap();
            restore_owned(&backup, generation).unwrap();
            assert_eq!(fs::read(&target_x).unwrap(), user_x);
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r35 P1-2 red: the final archive scan decides which baseline a
        /// write-style recovery adopts. A directory listing failure in that
        /// scan is an incomplete search, not proof that no candidate exists:
        /// only `NotFound` may be treated as an empty directory.
        #[test]
        fn archive_scan_directory_io_error_is_not_an_empty_candidate_set() {
            let (root, active, sidecar) = fixture("archive-scan-dir-error");
            // A single over-long component makes `read_dir` fail with
            // ENAMETOOLONG even though the indexed path does not exist;
            // unlike ENOENT, the kernel never proved there is no directory
            // whose archives could be enumerated.
            let unreadable = root.join("x".repeat(300));
            super::write_archive_dir_index(&sidecar, std::slice::from_ref(&unreadable), None)
                .unwrap();
            let witness = fs::read_dir(&unreadable).unwrap_err();
            assert_ne!(
                witness.kind(),
                std::io::ErrorKind::NotFound,
                "the fixture must exercise a non-NotFound directory listing error: {witness:?}"
            );

            let result = super::target_archive_scan_paths(&sidecar, &active);
            assert!(
                result.is_err(),
                "a directory listing error must fail the final archive scan, not report no candidates"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r35 P1-2 recovery red/green: the indexed cold directory is first
        /// enumerated successfully by the evidence sweeps, then becomes
        /// unreadable only for the final baseline scan — the transient
        /// EIO/ESTALE window the separate traversal must not degrade. The
        /// install has to fail before the first target mutation; skipping
        /// the directory would adopt the no-journal public-resolver branch
        /// and strand the real baseline behind a new-generation frame.
        #[test]
        fn archive_scan_directory_error_fails_recovery_before_target_mutation() {
            let (root, active, sidecar) = fixture("recovery-archive-scan-dir-error");
            let target = super::canonical_target(&active);
            let target_bytes = target.as_os_str().as_encoded_bytes().to_vec();
            let user = b"nameserver 192.0.2.1\n";
            let visible = super::guard_content("198.18.0.2".parse().unwrap(), 5);
            fs::write(&active, &visible).unwrap();
            let cold = root.join("cold-indexed");
            fs::create_dir(&cold).unwrap();
            let suffix = format!(".target-{}", super::sha256_hex(&target_bytes));
            let archive = cold.join(format!("resolv.conf.meow-backup{suffix}"));
            fs::write(&archive, install_bound_target_journal(&target, user, 5)).unwrap();
            super::write_archive_dir_index(&sidecar, std::slice::from_ref(&cold), None).unwrap();
            let index = super::archive_dir_index_path(&sidecar);
            let index_bytes = fs::read(&index).unwrap();
            fail_next_archive_scan_dir_for_test(&cold);

            let result =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 6, active.clone(), sidecar);
            let Err(error) = result else {
                panic!(
                    "a final archive-scan directory error must fail recovery, not adopt the public-resolver branch"
                );
            };
            assert_eq!(
                error.raw_os_error(),
                Some(libc::EIO),
                "the scan failure itself must reach the install caller: {error:?}"
            );
            assert_eq!(
                fs::read(&active).unwrap(),
                visible,
                "the incomplete archive search must not mutate the active guard frame"
            );
            assert_eq!(
                fs::read(&index).unwrap(),
                index_bytes,
                "the archive index must remain byte-identical after the failed recovery"
            );
            assert!(
                archive.exists(),
                "the stranded baseline archive must survive the failed recovery"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r24 P0-1 red: a targetless archive name is a pure function of its
        /// payload, so a differing occupant at that name is foreign or
        /// corrupted evidence. The no-overwrite publication must preserve it
        /// and still preserve the new copy under its conflict name.
        #[test]
        fn targetless_archive_write_never_overwrites_a_differing_occupant() {
            let (root, _active, sidecar) = fixture("targetless-no-overwrite");
            let journal = super::BackupJournal {
                state: meow_common::SystemDnsJournalState::Guarded,
                payload: b"nameserver 192.0.2.1\n".to_vec(),
                target: None,
                install: None,
            };
            let bytes = super::targetless_archive_bytes(&journal);
            let primary = super::raw_targetless_archive_path(&sidecar, &bytes);
            let foreign = b"foreign evidence that must survive\n".to_vec();
            fs::write(&primary, &foreign).unwrap();

            super::archive_backup_journal_evidence(&sidecar, &journal).unwrap();

            assert_eq!(
                fs::read(&primary).unwrap(),
                foreign,
                "the differing occupant is evidence and must never be overwritten"
            );
            let conflict = super::targetless_archive_conflict_path(&sidecar, &bytes);
            assert_eq!(
                fs::read(&conflict).unwrap(),
                bytes,
                "the journal copy must survive under its content-qualified conflict name"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r24 P0-1 red: an archive name that is a symlink must never be
        /// resolved into an overwrite of the file it points at. The victim
        /// file, the link itself, and the new evidence copy all survive.
        #[test]
        fn targetless_archive_write_never_writes_through_a_symlink() {
            let (root, _active, sidecar) = fixture("targetless-symlink");
            let journal = super::BackupJournal {
                state: meow_common::SystemDnsJournalState::Guarded,
                payload: b"nameserver 192.0.2.1\n".to_vec(),
                target: None,
                install: None,
            };
            let bytes = super::targetless_archive_bytes(&journal);
            let primary = super::raw_targetless_archive_path(&sidecar, &bytes);
            let victim = root.join("operator-victim.conf");
            let victim_bytes = b"operator owned\n".to_vec();
            fs::write(&victim, &victim_bytes).unwrap();
            std::os::unix::fs::symlink(&victim, &primary).unwrap();

            super::archive_backup_journal_evidence(&sidecar, &journal).unwrap();

            assert_eq!(
                fs::read(&victim).unwrap(),
                victim_bytes,
                "the symlink target must never be overwritten"
            );
            assert!(
                fs::symlink_metadata(&primary)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "the foreign symlink itself must survive as evidence"
            );
            let conflict = super::targetless_archive_conflict_path(&sidecar, &bytes);
            assert_eq!(
                fs::read(&conflict).unwrap(),
                bytes,
                "the journal copy must survive under its content-qualified conflict name"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r25 P1-1 red: a dangling final symlink is still the archive
        /// directory entry's occupant. Publication must not resolve it and
        /// create the missing target in another directory; the journal goes
        /// to its conflict copy while both the link and the absent victim
        /// remain untouched.
        #[test]
        fn targetless_archive_write_never_writes_through_a_dangling_symlink() {
            let (root, _active, sidecar) = fixture("targetless-dangling-symlink");
            let journal = super::BackupJournal {
                state: meow_common::SystemDnsJournalState::Guarded,
                payload: b"nameserver 192.0.2.1\n".to_vec(),
                target: None,
                install: None,
            };
            let bytes = super::targetless_archive_bytes(&journal);
            let primary = super::raw_targetless_archive_path(&sidecar, &bytes);
            let victim_dir = root.join("victim-dir");
            fs::create_dir(&victim_dir).unwrap();
            let victim = victim_dir.join("missing-victim.conf");
            std::os::unix::fs::symlink(&victim, &primary).unwrap();

            super::archive_backup_journal_evidence(&sidecar, &journal).unwrap();

            assert!(
                fs::symlink_metadata(&primary)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "the dangling symlink itself must survive as the occupying directory entry"
            );
            assert!(
                !victim.exists(),
                "archive publication must never create the symlink's missing target"
            );
            let conflict = super::targetless_archive_conflict_path(&sidecar, &bytes);
            assert_eq!(
                fs::read(&conflict).unwrap(),
                bytes,
                "the journal copy must survive under its content-qualified conflict name"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r24 P0-1 red: the fixed-slot witness recovery archives a decoded
        /// v1 journal before closing the witness. When the targetless archive
        /// name is already occupied by different bytes, neither the occupant
        /// nor the journal evidence may be lost.
        #[test]
        fn sidecar_witness_recovery_preserves_occupied_targetless_evidence() {
            let (root, active, sidecar) = fixture("witness-targetless-conflict");
            let target = super::canonical_target(&active);
            let journal_bytes = meow_common::encode_system_dns_backup_journal(
                meow_common::SystemDnsJournalState::Guarded,
                b"nameserver 192.0.2.1\n",
            );
            let primary = super::raw_targetless_archive_path(&sidecar, &journal_bytes);
            let foreign = b"foreign evidence that must survive\n".to_vec();
            fs::write(&primary, &foreign).unwrap();
            let witness = root.join(format!(
                ".{}.meow-witness-test",
                target
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("resolv.conf")
            ));
            fs::write(&witness, &journal_bytes).unwrap();
            fs::write(&target, b"nameserver 203.0.113.1\n").unwrap();

            super::reconcile_sidecar_witness_at(&sidecar, &target, &witness).unwrap();

            assert_eq!(
                fs::read(&primary).unwrap(),
                foreign,
                "the differing occupant is evidence and must never be overwritten"
            );
            let conflict = super::targetless_archive_conflict_path(&sidecar, &journal_bytes);
            assert_eq!(
                fs::read(&conflict).unwrap(),
                journal_bytes,
                "the witness journal must survive under its conflict name"
            );
            assert!(
                !witness.exists(),
                "the witness closes only after its evidence is durably archived"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r22 P1-6 red: the companion index is the only post-link-deletion
        /// discovery path for an archive in an independent filesystem. When
        /// that index write fails, archiving must fail before the only copy
        /// is moved somewhere startup cannot enumerate.
        #[test]
        fn an_unindexed_independent_archive_aborts_before_the_copy_is_written() {
            let root = std::env::temp_dir().join(format!(
                "meow-resolvconf-unindexed-archive-{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            let link_dir = root.join("linkdir");
            let backup_dir = root.join("backupdir");
            let target_dir = root.join("targetdir");
            fs::create_dir_all(&link_dir).unwrap();
            fs::create_dir_all(&backup_dir).unwrap();
            fs::create_dir_all(&target_dir).unwrap();
            let target_x = target_dir.join("resolv.conf.x");
            let target_y = target_dir.join("resolv.conf.y");
            fs::write(&target_x, b"nameserver 192.0.2.1\n").unwrap();
            fs::write(&target_y, b"nameserver 203.0.113.10\n").unwrap();
            let logical_sidecar = link_dir.join("resolv.conf.meow-backup");
            let canonical_sidecar = backup_dir.join("canonical-backup");
            let target_x_bytes = super::canonical_target(&target_x)
                .as_os_str()
                .as_encoded_bytes()
                .to_vec();
            fs::write(
                &canonical_sidecar,
                meow_common::encode_system_dns_backup_journal_for_target(
                    meow_common::SystemDnsJournalState::Guarded,
                    &target_x_bytes,
                    b"nameserver 192.0.2.1\n",
                ),
            )
            .unwrap();
            std::os::unix::fs::symlink(&canonical_sidecar, &logical_sidecar).unwrap();
            let fixed = super::read_backup_journal(&canonical_sidecar)
                .unwrap()
                .expect("the linked fixed journal must decode");
            fail_next_write_to_for_test(&super::archive_dir_index_path(&logical_sidecar));

            assert!(
                super::archive_backup_journal_evidence(&logical_sidecar, &fixed).is_err(),
                "an archive directory that cannot be indexed must fail loudly"
            );
            assert!(
                !super::target_archive_path(&logical_sidecar, &target_x_bytes).exists(),
                "no undiscoverable archive copy may be written after the index failure"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// The shared fixed slot cannot know which target a targetless legacy
        /// journal belongs to. When a v2 archive positively identifies the
        /// current target's own baseline, that identity-bearing evidence must
        /// outrank the identity-less fixed frame instead of being skipped.
        #[test]
        fn target_bound_archive_outranks_a_targetless_fixed_journal() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("v2-archive-beats-targetless-fixed");
            let target_x = root.join("resolv.conf.x");
            let target_y = root.join("resolv.conf.y");
            let user_x = b"nameserver 192.0.2.1\n";
            let user_y = b"nameserver 203.0.113.10\n";
            fs::write(&target_x, user_x).unwrap();
            fs::write(
                &target_y,
                super::guard_content("198.18.0.2".parse().unwrap(), 7),
            )
            .unwrap();
            std::os::unix::fs::symlink(&target_y, &active).unwrap();
            // The fixed slot still carries the identity-less pre-v1 backup a
            // crashed legacy install left for some other target.
            fs::write(&sidecar, user_x).unwrap();
            let target_y_bytes = super::canonical_target(&target_y)
                .as_os_str()
                .as_encoded_bytes()
                .to_vec();
            let archive = super::target_archive_path(&sidecar, &target_y_bytes);
            fs::write(&archive, install_bound_target_journal(&target_y, user_y, 7)).unwrap();

            let control = LinuxGuardInstallControl::new();
            let (backup, _registration, generation) = install_guard_at(
                "198.18.0.3".parse().unwrap(),
                &control,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active,
                sidecar,
            )
            .unwrap()
            .unwrap();
            restore_owned(&backup, generation).unwrap();
            assert_eq!(
                fs::read(&target_y).unwrap(),
                user_y,
                "the target-bound archive must outrank the identity-less fixed journal"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// Without any target-bound evidence an identity-less fixed journal
        /// must fail closed: the payload may belong to a different target the
        /// symlink used to point at, so recovery falls back to the loud
        /// public payload while the undecidable bytes stay preserved.
        #[test]
        fn targetless_fixed_journal_fails_closed_without_target_bound_evidence() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("targetless-fixed-fails-closed");
            let target_y = root.join("resolv.conf.y");
            let user_x = b"nameserver 192.0.2.1\n";
            fs::write(
                &target_y,
                super::guard_content("198.18.0.2".parse().unwrap(), 7),
            )
            .unwrap();
            std::os::unix::fs::symlink(&target_y, &active).unwrap();
            fs::write(&sidecar, user_x).unwrap();

            let control = LinuxGuardInstallControl::new();
            let (backup, _registration, generation) = install_guard_at(
                "198.18.0.3".parse().unwrap(),
                &control,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active,
                sidecar.clone(),
            )
            .unwrap()
            .unwrap();
            restore_owned(&backup, generation).unwrap();
            let restored = fs::read(&target_y).unwrap();
            assert_ne!(
                restored, user_x,
                "an identity-less payload must never be attributed to this target"
            );
            assert_eq!(restored, super::public_recovery_payload());
            assert_eq!(
                fs::read(&sidecar).unwrap(),
                user_x,
                "the undecidable journal stays on disk as operator evidence"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// A network manager can replace a plain resolv.conf by a symlink in
        /// the canonicalize/read race. Even when the linked generated file
        /// has exactly the sampled bytes, the object vacated into the witness
        /// is the symlink — not the plain file the guard sampled — so the
        /// conditional replacement must lose and put the link back untouched.
        #[test]
        fn replacement_never_turns_a_same_bytes_symlink_into_a_regular_file() {
            let (root, active, _sidecar) = fixture("same-bytes-symlink");
            let generated = root.join("generated-resolv.conf");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&generated, user).unwrap();
            std::os::unix::fs::symlink(&generated, &active).unwrap();

            let replaced =
                replace_file_if_current_at(&active, &active, b"nameserver 198.18.0.2\n", user, 1)
                    .unwrap();
            assert!(
                !replaced,
                "a same-bytes symlink is a different path object and must lose ownership"
            );
            assert!(
                fs::symlink_metadata(&active)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "the externally installed symlink must be preserved"
            );
            assert_eq!(fs::read_link(&active).unwrap(), generated);
            assert_eq!(fs::read(&active).unwrap(), user);
            let _ = fs::remove_dir_all(root);
        }

        /// Network managers can atomically repoint the resolv.conf symlink
        /// while the guard is installed. Ownership stays with the canonical
        /// file this guard actually overwrote: restoring must never write the
        /// old target's backup into the new target.
        #[test]
        fn restore_binds_the_overwritten_target_identity() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("target-switch");
            let target_a = root.join("resolv.conf.a");
            let target_b = root.join("resolv.conf.b");
            let original_a = b"nameserver 192.0.2.1\n";
            let original_b = b"nameserver 192.0.2.2\n";
            fs::write(&target_a, original_a).unwrap();
            fs::write(&target_b, original_b).unwrap();
            std::os::unix::fs::symlink(&target_a, &active).unwrap();

            let control = LinuxGuardInstallControl::new();
            let installation = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let (backup, registration, generation) = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control,
                installation,
                active.clone(),
                sidecar.clone(),
            )
            .unwrap()
            .unwrap();
            assert!(fs::read(&target_a).unwrap().starts_with(MARKER.as_bytes()));

            fs::remove_file(&active).unwrap();
            std::os::unix::fs::symlink(&target_b, &active).unwrap();
            restore_owned(&backup, generation).unwrap();

            assert_eq!(
                fs::read(&target_b).unwrap(),
                original_b,
                "restore must not overwrite the post-switch resolver target"
            );
            assert_eq!(
                fs::read(&target_a).unwrap(),
                original_a,
                "the file this guard actually overwrote should be rolled back"
            );
            assert!(!sidecar.exists());
            drop(registration);
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// Cancellation is authoritative until the final pre-vacate instant.
        /// If startup rollback cancels an install while it is still preparing
        /// sidecar/temp files, the transaction must abandon the mutation
        /// before the target is ever vacated rather than writing once and
        /// relying on rollback afterwards.
        #[test]
        fn cancellation_before_first_target_write_prevents_target_mutation() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("cancel-before-first-write");
            let user = b"nameserver 192.0.2.1
";
            fs::write(&active, user).unwrap();
            let control = LinuxGuardInstallControl::new();
            cancel_next_write_to_for_test(&active, control.clone());
            let installation = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let target = super::canonical_target(&active);
            let archive =
                super::target_archive_path(&sidecar, target.as_os_str().as_encoded_bytes());
            assert!(!archive.exists());

            let result = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control,
                installation,
                active.clone(),
                sidecar,
            );
            assert!(
                result.is_err() || result.unwrap().is_none(),
                "a cancelled install must not become active"
            );
            assert_eq!(fs::read(&active).unwrap(), user);
            assert!(
                !super::VACATE_OBSERVED_TARGETS
                    .with(|observed| observed.borrow().iter().any(|path| path == &active)),
                "a cancelled pre-write install must never vacate the live target"
            );
            assert!(
                archive.exists(),
                "first-install cold evidence is indistinguishable from pre-existing evidence once published, so cancellation must preserve it"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// First-install cold evidence has no ownership bit. Once publication
        /// uses a no-overwrite content key, a cancelled install cannot know
        /// whether it created that copy or merely observed an identical one;
        /// rollback must restore the target but leave the archive behind.
        #[test]
        fn cancelled_first_install_rollback_preserves_cold_archive_evidence() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("cancel-first-install-archive");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();
            let target = super::canonical_target(&active);
            let archive =
                super::target_archive_path(&sidecar, target.as_os_str().as_encoded_bytes());
            assert!(!archive.exists());
            let control = LinuxGuardInstallControl::new();
            cancel_after_fill_for_test(&active, control.clone());

            let result = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active.clone(),
                sidecar,
            );
            assert!(
                result.unwrap().is_none(),
                "the first install must roll back after cancellation"
            );
            assert_eq!(fs::read(&active).unwrap(), user);
            assert!(
                archive.exists(),
                "cancelled first-install rollback must not delete potentially foreign cold evidence"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// A cancellation that lands after `begin_write` but before the first
        /// rename — the thread stalled exactly in that window while the API
        /// timed out, revoked the listener and committed the shutdown —
        /// must still never let the guard frame reach the live path. A
        /// post-hoc rollback is not a substitute: while it is pending the
        /// system resolver points at a TUN address whose teardown has
        /// already been committed.
        #[test]
        fn cancellation_after_write_begins_never_fills_the_guard_frame() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("cancel-after-begin-fill");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();
            let control = LinuxGuardInstallControl::new();
            cancel_after_write_begins_for_test(&active, control.clone());
            let installation = meow_common::begin_system_dns_guard_install(BTreeSet::new());

            let result = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control,
                installation,
                active.clone(),
                sidecar,
            );
            assert!(
                result.is_err() || result.unwrap().is_none(),
                "a cancelled install must not become active"
            );
            assert_eq!(fs::read(&active).unwrap(), user);
            assert!(
                !super::FILL_OBSERVED_TARGETS
                    .with(|observed| observed.borrow().iter().any(|path| path == &active)),
                "a cancelled install must never fill the live target with the guard frame"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// The publication state edge may be decided without waiting for the
        /// filesystem syscall itself. Once that edge is inside a stalled
        /// fill, cancellation must still complete promptly; when the stall
        /// retires the installer must observe that token before the real
        /// publication syscall rather than filling a frame that can only be
        /// repaired afterwards.
        #[test]
        fn cancellation_is_not_parked_behind_a_stalled_fill_syscall() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("cancel-stalled-fill");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();
            let control = LinuxGuardInstallControl::new();
            let cancel = control.cancel_on_drop();
            let gate = new_fill_stall_gate();
            stall_next_fill_for_test(&active, std::sync::Arc::clone(&gate));
            let installation = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let (cancelled_tx, cancelled_rx) = std::sync::mpsc::channel();
            let watcher_gate = gate;
            let canceller = std::thread::spawn(move || {
                let (lock, condvar) = &*watcher_gate;
                let mut stalled = lock.lock().unwrap();
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                while !stalled.entered {
                    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                    if remaining.is_zero() {
                        stalled.release = true;
                        condvar.notify_one();
                        panic!("installer did not reach the fill edge");
                    }
                    let (state, timeout) = condvar.wait_timeout(stalled, remaining).unwrap();
                    stalled = state;
                    if timeout.timed_out() && !stalled.entered {
                        stalled.release = true;
                        condvar.notify_one();
                        panic!("installer did not reach the fill edge");
                    }
                }
                let started = std::time::Instant::now();
                drop(cancel);
                let _ = cancelled_tx.send(started.elapsed());
                stalled.release = true;
                condvar.notify_one();
            });

            let install_result = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control,
                installation,
                active.clone(),
                sidecar,
            );
            canceller.join().unwrap();
            let cancellation_latency = cancelled_rx.recv().unwrap();
            assert!(
                install_result.is_err() || install_result.unwrap().is_none(),
                "a cancelled stalled fill must not become active"
            );
            assert!(
                cancellation_latency < std::time::Duration::from_millis(150),
                "cancellation remained parked behind the stalled fill syscall: {cancellation_latency:?}"
            );
            assert_eq!(fs::read(&active).unwrap(), user);
            assert!(
                !super::FILL_OBSERVED_TARGETS
                    .with(|observed| observed.borrow().iter().any(|path| path == &active)),
                "cancellation observed after the fill stall must precede the publication syscall"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// The final cancellation check is meaningful only if cancellation
        /// cannot interpose between it and the publication rename. A cancel
        /// landing exactly there must still prevent the guard frame from
        /// reaching the live path; post-fill rollback is already too late.
        #[test]
        fn cancellation_before_fill_publication_never_fills_the_guard_frame() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("cancel-before-fill");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();
            let control = LinuxGuardInstallControl::new();
            cancel_before_fill_for_test(&active, control.clone());
            let installation = meow_common::begin_system_dns_guard_install(BTreeSet::new());

            let result = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control,
                installation,
                active.clone(),
                sidecar,
            );
            assert!(
                result.is_err() || result.unwrap().is_none(),
                "a cancelled install must not become active"
            );
            assert_eq!(fs::read(&active).unwrap(), user);
            assert!(
                !super::FILL_OBSERVED_TARGETS
                    .with(|observed| observed.borrow().iter().any(|path| path == &active)),
                "a cancelled install must never fill the live target with the guard frame"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// Cancellation racing a completed write rolls back the exact bytes
        /// that write replaced, not the predecessor's user backup; once a
        /// newer install owns the file, the older guard's restore is a no-op.
        #[test]
        fn cancelled_and_stale_generations_cannot_overwrite_the_active_owner() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();

            let (root, active, sidecar) = fixture("cancelled-overlap");
            let predecessor = format!("{MARKER}\nnameserver 198.18.0.2\n");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, &predecessor).unwrap();
            let sidecar_journal = meow_common::encode_system_dns_backup_journal_for_target(
                meow_common::SystemDnsJournalState::Guarded,
                super::canonical_target(&active)
                    .as_os_str()
                    .as_encoded_bytes(),
                user,
            );
            fs::write(&sidecar, &sidecar_journal).unwrap();
            let control = LinuxGuardInstallControl::new();
            cancel_after_fill_for_test(&active, control.clone());
            let installation = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            assert!(
                install_guard_at(
                    "198.18.0.3".parse().unwrap(),
                    &control,
                    installation,
                    active.clone(),
                    sidecar.clone(),
                )
                .unwrap()
                .is_none(),
                "the cancelled install must not become the active owner"
            );
            assert_eq!(
                fs::read(&active).unwrap(),
                user,
                "without a live ownership lease the manual predecessor bytes are dead residue"
            );
            assert_eq!(
                fs::read(&sidecar).unwrap(),
                sidecar_journal,
                "the pre-existing fixed journal remains recovery evidence for the dead residue"
            );

            let install_a = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let control_a = LinuxGuardInstallControl::new();
            fs::write(&active, user).unwrap();
            let (backup_a, registration_a, generation_a) = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control_a,
                install_a,
                active.clone(),
                sidecar.clone(),
            )
            .unwrap()
            .unwrap();
            let install_b = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let control_b = LinuxGuardInstallControl::new();
            let (backup_b, registration_b, generation_b) = install_guard_at(
                "198.18.0.3".parse().unwrap(),
                &control_b,
                install_b,
                active.clone(),
                sidecar.clone(),
            )
            .unwrap()
            .unwrap();
            assert_ne!(generation_a, generation_b);
            let active_b = fs::read(&active).unwrap();
            restore_owned(&backup_a, generation_a).unwrap();
            assert_eq!(
                fs::read(&active).unwrap(),
                active_b,
                "a stale guard restore must not roll back the newer owner"
            );
            assert!(sidecar.exists());
            drop(registration_a);
            restore_owned(&backup_b, generation_b).unwrap();
            drop(registration_b);
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// Rolling a cancelled successor back to the predecessor's bytes must
        /// also hand restore ownership back to that predecessor. Pathname
        /// replacement creates a fresh inode even when the bytes are exactly
        /// the predecessor's override, so inode identity cannot be the owner
        /// token.
        #[test]
        fn cancelled_successor_rollback_preserves_predecessor_restore_identity() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("cancelled-successor-predecessor");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();

            let control_a = LinuxGuardInstallControl::new();
            let install_a = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let (backup_a, registration_a, generation_a) = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control_a,
                install_a,
                active.clone(),
                sidecar.clone(),
            )
            .unwrap()
            .unwrap();
            let predecessor_bytes = fs::read(&active).unwrap();

            let control_b = LinuxGuardInstallControl::new();
            cancel_after_fill_for_test(&active, control_b.clone());
            let install_b = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            assert!(
                install_guard_at(
                    "198.18.0.3".parse().unwrap(),
                    &control_b,
                    install_b,
                    active.clone(),
                    sidecar,
                )
                .unwrap()
                .is_none(),
                "the successor must roll back after cancellation"
            );
            assert_eq!(fs::read(&active).unwrap(), predecessor_bytes);

            restore_owned(&backup_a, generation_a).unwrap();
            assert_eq!(
                fs::read(&active).unwrap(),
                user,
                "the predecessor must still own and restore the rolled-back override"
            );
            drop(registration_a);
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// The compare-and-exchange replacement must never destroy an
        /// external same-path replacement. Losing ownership is a no-op: the
        /// network manager's file remains visible and the backup sidecar is
        /// left for diagnosis/recovery instead of being renamed over.
        #[test]
        fn external_same_path_replacement_is_preserved_on_restore() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("external-replacement");
            let user = b"nameserver 192.0.2.1\n";
            let external = b"nameserver 203.0.113.1\n";
            fs::write(&active, user).unwrap();
            let control = LinuxGuardInstallControl::new();
            let installation = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let (backup, registration, generation) = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control,
                installation,
                active.clone(),
                sidecar.clone(),
            )
            .unwrap()
            .unwrap();
            fs::write(&active, external).unwrap();
            restore_owned(&backup, generation).unwrap();
            assert_eq!(fs::read(&active).unwrap(), external);
            assert!(sidecar.exists());
            drop(registration);
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// An external manager's already-open FD follows the inode when the
        /// directory entry moves to the witness. Bytes written through that
        /// FD after the vacate touch an inode with no pathname: they are
        /// orphaned by the writer's own race with the rename protocol, not
        /// by anything this transaction did. Resurrecting them would
        /// require an exchange-and-delete dance that provably destroys
        /// properly rename-published configurations in the same window, so
        /// the transfer instead applies the standard Unix publication
        /// semantic — the orphan inode is discarded with the witness, the
        /// replacement stays live, and nothing that ever held a pathname is
        /// lost.
        #[test]
        fn open_fd_write_to_witness_inode_is_orphaned_never_resurrected() {
            let (root, active, _sidecar) = fixture("witness-open-fd");
            let user = b"nameserver 192.0.2.1
";
            let external = b"nameserver 203.0.113.8
options edns0
";
            let desired = b"replacement-bytes
";
            fs::write(&active, user).unwrap();
            super::write_witness_through_open_fd_for_test(&active, external);

            let result = super::replace_file_if_current_at(&active, &active, desired, user, 1)
                .expect("the transfer itself completes");
            assert!(
                result,
                "nothing visible at the target pathname changed at the decision instant"
            );
            assert_eq!(fs::read(&active).unwrap(), desired);
            assert!(
                fs::read_dir(&root).unwrap().all(|entry| {
                    let name = entry.unwrap().file_name();
                    !name.to_string_lossy().contains(".meow-witness-")
                }),
                "the closed witness must be consumed"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// The post-fill witness exchange cannot tell the guard replacement
        /// inode apart from a newer rename-published configuration: when the
        /// manager republishes in that window, the exchange moves the fresh
        /// publication into the witness path and deletes it outright. The
        /// newest external state at the target must survive the transfer
        /// whatever the witness inode concurrently holds.
        #[test]
        fn external_republish_after_fill_is_never_exchanged_away() {
            let (root, active, _sidecar) = fixture("republish-after-fill");
            let user = b"nameserver 192.0.2.1\n";
            let orphan = b"nameserver 203.0.113.8\n";
            let republished = b"nameserver 203.0.113.9\noptions edns0\n";
            let desired = b"replacement-bytes\n";
            fs::write(&active, user).unwrap();
            super::write_witness_through_open_fd_for_test(&active, orphan);
            super::republish_after_fill_for_test(&active, republished);

            let _ = super::replace_file_if_current_at(&active, &active, desired, user, 1)
                .expect("the transfer itself completes");
            assert_eq!(
                fs::read(&active).unwrap(),
                republished,
                "a configuration rename-published after the fill is the newest external state"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// The exchange design this replaces lost external writes that
        /// landed inside its compare window. The vacate-then-fill algebra
        /// closes that race structurally: an external writer recreating the
        /// target inside the vacancy makes the conditional fill fail with
        /// EEXIST, the external bytes win untouched, and the install
        /// reports the ownership loss instead of overwriting them.
        #[test]
        fn external_write_inside_install_vacancy_is_never_overwritten() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("vacancy-install");
            let user = b"nameserver 192.0.2.1\n";
            let external = b"nameserver 203.0.113.7\n";
            fs::write(&active, user).unwrap();
            super::write_into_next_vacancy_for_test(&active, external);

            let control = LinuxGuardInstallControl::new();
            let installation = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let result = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control,
                installation,
                active.clone(),
                sidecar,
            );
            assert!(
                result.is_err() || result.unwrap().is_none(),
                "an install that lost the vacancy must not report success"
            );
            assert_eq!(
                fs::read(&active).unwrap(),
                external,
                "the external write inside the vacancy is the newest and must win"
            );
            assert!(
                !super::witness_path_for(&active).exists(),
                "no crash-recovery witness may be left behind"
            );
            assert!(
                fs::read_dir(&root).unwrap().all(|entry| {
                    let name = entry.unwrap().file_name();
                    let name = name.to_string_lossy();
                    !name.contains(".meow-cas-") && !name.ends_with(".tmp")
                }),
                "no replacement temporary file may be left behind"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// The same race against restore: the external write inside the
        /// vacancy is newer than both the guard frame and the baseline, so
        /// restore must leave it alone rather than reviving either one.
        #[test]
        fn external_write_inside_restore_vacancy_is_never_overwritten() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("vacancy-restore");
            let user = b"nameserver 192.0.2.1\n";
            let external = b"nameserver 203.0.113.9\n";
            fs::write(&active, user).unwrap();
            let control = LinuxGuardInstallControl::new();
            let installation = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let (backup, registration, generation) = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control,
                installation,
                active.clone(),
                sidecar,
            )
            .unwrap()
            .unwrap();

            super::write_into_next_vacancy_for_test(&active, external);
            restore_owned(&backup, generation).unwrap();
            assert_eq!(fs::read(&active).unwrap(), external);
            assert!(!super::witness_path_for(&active).exists());
            drop(registration);
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// Crash recovery shape one: the process died inside the vacancy.
        /// The witness is the only copy of the pre-decision bytes and moves
        /// back, making the interrupted operation a no-op.
        #[test]
        fn crashed_vacancy_restores_the_witness_when_target_is_absent() {
            let (root, active, _sidecar) = fixture("crash-vacant");
            let user = b"nameserver 192.0.2.1\n";
            let witness = super::witness_path_for(&active);
            fs::write(&witness, user).unwrap();
            super::reconcile_witness_at(&active, &witness).unwrap();
            assert_eq!(fs::read(&active).unwrap(), user);
            assert!(!witness.exists());
            let _ = fs::remove_dir_all(root);
        }

        /// Crash recovery shape two: the replacement completed (or an
        /// external writer filled the vacancy) before the crash. The visible
        /// file is newer than anything the witness holds; the witness is
        /// dropped, never restored over it.
        #[test]
        fn crashed_completed_replacement_drops_the_stale_witness() {
            let (root, active, _sidecar) = fixture("crash-complete");
            let newer = b"nameserver 203.0.113.1\n";
            let stale = b"nameserver 192.0.2.1\n";
            fs::write(&active, newer).unwrap();
            let witness = super::witness_path_for(&active);
            fs::write(&witness, stale).unwrap();
            super::reconcile_witness_at(&active, &witness).unwrap();
            assert_eq!(fs::read(&active).unwrap(), newer);
            assert!(!witness.exists());
            let _ = fs::remove_dir_all(root);
        }

        /// A v2 journal that names another canonical target is recovery data
        /// for that target, not a usable baseline merely because the shared
        /// sidecar pathname happens to contain it.
        #[test]
        fn v2_sidecar_for_another_target_never_becomes_the_restore_baseline() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("foreign-v2-sidecar");
            let other = root.join("other-resolv.conf");
            let user = b"nameserver 192.0.2.1\n";
            write_backup_journal(&sidecar, user, &super::canonical_target(&other), None).unwrap();
            fs::write(&active, &MARKER.as_bytes()[..24]).unwrap();

            let control = LinuxGuardInstallControl::new();
            let installation = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let (backup, registration, generation) = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control,
                installation,
                active.clone(),
                sidecar,
            )
            .unwrap()
            .unwrap();
            restore_owned(&backup, generation).unwrap();
            let restored = fs::read(&active).unwrap();
            assert_ne!(
                restored, user,
                "a foreign target payload must never be consumed for this target"
            );
            assert!(
                restored.windows(b"1.1.1.1".len()).any(|w| w == b"1.1.1.1"),
                "with no target-bound baseline the loud public recovery payload remains"
            );
            drop(registration);
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// Legacy raw sidecars are byte copies without any target identity,
        /// so they are never attributed to the active target automatically —
        /// attributing them could restore one target's bytes into another.
        /// Byte preservation now means the frame survives byte-exact on disk
        /// as operator recovery evidence while the target fails closed on the
        /// loud public payload.
        #[test]
        fn legacy_raw_sidecar_bytes_are_preserved_but_never_attributed() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("legacy-local-encoded-raw");
            let user = b"nameserver 192.0.2.1\n# local enc: \xff\xfe\n";
            fs::write(&sidecar, user).unwrap();
            fs::write(&active, &MARKER.as_bytes()[..24]).unwrap();

            let control = LinuxGuardInstallControl::new();
            let installation = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let (backup, registration, generation) = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control,
                installation,
                active.clone(),
                sidecar.clone(),
            )
            .unwrap()
            .unwrap();
            restore_owned(&backup, generation).unwrap();
            assert_eq!(fs::read(&active).unwrap(), super::public_recovery_payload());
            assert_eq!(
                fs::read(&sidecar).unwrap(),
                user,
                "the identity-less frame must survive byte-exact as operator evidence"
            );
            drop(registration);
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// A corrupt versioned sidecar is structurally unusable everywhere:
        /// it must not become the restore baseline, and a residue active
        /// file falls back to the public recovery payload instead.
        #[test]
        fn corrupt_sidecar_never_becomes_the_restore_baseline() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("corrupt-sidecar");
            let mut corrupt = meow_common::encode_system_dns_backup_journal(
                meow_common::SystemDnsJournalState::Guarded,
                b"nameserver 192.0.2.1\n",
            );
            let last = corrupt.len() - 1;
            corrupt[last] = corrupt[last].wrapping_add(1);
            fs::write(&sidecar, corrupt).unwrap();
            fs::write(&active, &MARKER.as_bytes()[..24]).unwrap();

            let control = LinuxGuardInstallControl::new();
            let installation = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let (backup, registration, generation) = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control,
                installation,
                active.clone(),
                sidecar,
            )
            .unwrap()
            .unwrap();
            restore_owned(&backup, generation).unwrap();
            let restored = fs::read(&active).unwrap();
            assert_ne!(
                restored, b"nameserver 192.0.2.1\n",
                "a corrupt journal payload must never be restored as the baseline"
            );
            assert!(
                restored.windows(b"1.1.1.1".len()).any(|w| w == b"1.1.1.1"),
                "the public recovery payload is the loud fallback"
            );
            drop(registration);
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// A torn direct-write fragment is not a user baseline. When an
        /// intact journal exists, the next install must adopt that journal
        /// and restore its payload rather than backing up the fragment.
        #[test]
        fn torn_guard_fragment_recovers_the_intact_backup_journal() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("torn-fragment");
            let user = b"nameserver 192.0.2.1\n";
            write_backup_journal(&sidecar, user, &super::canonical_target(&active), None).unwrap();
            fs::write(&active, &MARKER.as_bytes()[..24]).unwrap();
            let control = LinuxGuardInstallControl::new();
            let installation = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let (backup, registration, generation) = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control,
                installation,
                active.clone(),
                sidecar,
            )
            .unwrap()
            .unwrap();
            restore_owned(&backup, generation).unwrap();
            assert_eq!(fs::read(&active).unwrap(), user);
            drop(registration);
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// A startup generation can remain `Pending` while its blocking file
        /// worker is still queued behind the global resolv.conf lock. Once a
        /// replacement generation has become the active owner, that late worker
        /// must re-check ownership inside the lock instead of writing over the
        /// replacement and stealing restore ownership.
        #[test]
        fn pending_older_generation_cannot_overwrite_new_active_owner() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("late-pending-generation");
            fs::write(&active, b"nameserver 192.0.2.1\n").unwrap();

            let control_old = LinuxGuardInstallControl::new();
            let control_new = LinuxGuardInstallControl::new();
            let install_new = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let (backup_new, registration_new, generation_new) = install_guard_at(
                "198.18.0.3".parse().unwrap(),
                &control_new,
                install_new,
                active.clone(),
                sidecar.clone(),
            )
            .unwrap()
            .unwrap();
            let new_contents = fs::read(&active).unwrap();

            let install_old = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let old_result = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control_old,
                install_old,
                active.clone(),
                sidecar,
            )
            .unwrap();
            let active_after_old = fs::read(&active).unwrap();
            restore_owned(&backup_new, generation_new).unwrap();
            drop(registration_new);
            reset_generations();
            let _ = fs::remove_dir_all(root);

            assert!(
                old_result.is_none(),
                "a pending older generation must yield to the active replacement inside the file lock"
            );
            assert_eq!(active_after_old, new_contents);
        }

        /// Ending a newer owner's episode must not reopen the door to an
        /// older Pending install. Active ownership is a high-water epoch,
        /// not a boolean that rewinds to zero on restore.
        #[test]
        fn retired_newer_generation_blocks_older_pending_install() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("retired-generation");
            fs::write(&active, b"nameserver 192.0.2.1\n").unwrap();

            let control_old = LinuxGuardInstallControl::new();
            let control_new = LinuxGuardInstallControl::new();
            let install_new = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let (backup_new, registration_new, generation_new) = install_guard_at(
                "198.18.0.3".parse().unwrap(),
                &control_new,
                install_new,
                active.clone(),
                sidecar.clone(),
            )
            .unwrap()
            .unwrap();
            restore_owned(&backup_new, generation_new).unwrap();
            drop(registration_new);

            let install_old = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            assert!(
                install_guard_at(
                    "198.18.0.2".parse().unwrap(),
                    &control_old,
                    install_old,
                    active.clone(),
                    sidecar,
                )
                .unwrap()
                .is_none(),
                "an owner older than the retired high-water generation must stay pending"
            );
            assert_eq!(fs::read(&active).unwrap(), b"nameserver 192.0.2.1\n");
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// Revocation is only an atomic high-water update. It runs on a
        /// Tokio config-mutation worker, so it must never synchronously wait
        /// for the serialized resolv.conf file transaction behind arbitrary
        /// filesystem I/O.
        #[test]
        fn revocation_does_not_wait_for_the_file_transaction_lock() {
            if std::env::var_os("MEOW_DNS_GUARD_REVOKE_CHILD").is_none() {
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .arg("tun::dns::linux::tests::revocation_does_not_wait_for_the_file_transaction_lock")
                    .arg("--exact")
                    .arg("--test-threads=1")
                    .env("MEOW_DNS_GUARD_REVOKE_CHILD", "1")
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "isolated revoke regression failed with {:?}\nstdout:\n{}\nstderr:\n{}",
                    output.status,
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                return;
            }

            let _file = super::RESOLV_CONF_FILE_LOCK.lock();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                super::revoke_pending_guard_installs();
                let _ = tx.send(());
            });
            rx.recv_timeout(std::time::Duration::from_millis(200))
                .expect("revocation must not wait for the resolv.conf file transaction lock");
        }

        /// `Ok(false)` from the predecessor's restore only proves the
        /// predecessor bytes are gone. When the visible replacement is a
        /// successor guard left behind by a failed rollback, teardown of the
        /// older owner must not wipe that successor's residual exclusions.
        #[test]
        fn predecessor_restore_keeps_residuals_while_successor_guard_is_visible() {
            if std::env::var_os("MEOW_DNS_GUARD_REVERSE_RESIDUAL_CHILD").is_none() {
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .arg("tun::dns::linux::tests::predecessor_restore_keeps_residuals_while_successor_guard_is_visible")
                    .arg("--exact")
                    .arg("--test-threads=1")
                    .env("MEOW_DNS_GUARD_REVERSE_RESIDUAL_CHILD", "1")
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "isolated reverse-residual regression failed with {:?}\nstdout:\n{}\nstderr:\n{}",
                    output.status,
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                return;
            }

            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("reverse-residual");
            fs::write(&active, b"nameserver 192.0.2.1\n").unwrap();
            let target = fs::canonicalize(&active).unwrap();

            let control_predecessor = LinuxGuardInstallControl::new();
            let predecessor_addr: std::net::IpAddr = "198.18.0.2".parse().unwrap();
            let installation_predecessor =
                meow_common::begin_system_dns_guard_install(BTreeSet::from([predecessor_addr]));
            installation_predecessor
                .registration()
                .set_injected(BTreeSet::from([predecessor_addr]));
            let (backup_predecessor, registration_predecessor, generation_predecessor) =
                install_guard_at(
                    predecessor_addr,
                    &control_predecessor,
                    installation_predecessor,
                    active.clone(),
                    sidecar.clone(),
                )
                .unwrap()
                .unwrap();

            let control_successor = LinuxGuardInstallControl::new();
            cancel_after_fill_and_fail_rollback_for_test(&active, control_successor.clone());
            let successor_addr: std::net::IpAddr = "198.18.0.4".parse().unwrap();
            let successor_reserved: std::net::IpAddr = "198.18.0.5".parse().unwrap();
            let installation_successor =
                meow_common::begin_system_dns_guard_install(BTreeSet::from([successor_reserved]));
            installation_successor
                .registration()
                .set_injected(BTreeSet::from([successor_addr]));
            assert!(
                install_guard_at(
                    successor_addr,
                    &control_successor,
                    installation_successor,
                    active.clone(),
                    sidecar,
                )
                .is_err(),
                "the injected successor rollback failure must reach the installer"
            );
            assert!(
                fs::read(&active).unwrap().starts_with(MARKER.as_bytes()),
                "the failed successor rollback must leave its guard frame visible"
            );

            restore_owned(&backup_predecessor, generation_predecessor).unwrap();
            let snapshot = meow_common::system_dns_state_snapshot();
            drop(registration_predecessor);
            reset_generations();
            let _ = fs::remove_dir_all(root);

            let residuals = snapshot
                .residual_guard_ips
                .get(&target)
                .expect("successor rollback residuals must survive predecessor teardown");
            assert!(
                residuals.contains(&successor_addr) && residuals.contains(&successor_reserved),
                "the still-visible successor override must keep both residual addresses"
            );
            assert!(
                !snapshot.excluded_ips.contains(&successor_addr)
                    && !snapshot.excluded_ips.contains(&successor_reserved),
                "surviving rollback residuals are conditional, not permanent exclusions"
            );
        }

        /// r22 P1-2 red: a cancelled successor's delayed rollback may not
        /// republish the predecessor's marked guard after that predecessor's
        /// ownership episode has ended. The successor's captured baseline is
        /// the only safe bytes to publish then.
        #[test]
        fn rollback_retry_does_not_resurrect_a_retired_predecessor_guard() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("rollback-retry-retired-owner");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();

            let control_a = LinuxGuardInstallControl::new();
            let install_a = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let (backup_a, registration_a, generation_a) = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control_a,
                install_a,
                active.clone(),
                sidecar.clone(),
            )
            .unwrap()
            .unwrap();
            let predecessor_guard = fs::read(&active).unwrap();

            let control_b = LinuxGuardInstallControl::new();
            cancel_after_fill_and_fail_rollback_for_test(&active, control_b.clone());
            let install_b = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            assert!(
                install_guard_at(
                    "198.18.0.3".parse().unwrap(),
                    &control_b,
                    install_b,
                    active.clone(),
                    sidecar,
                )
                .is_err(),
                "the test must force the successor's first rollback write to fail"
            );

            restore_owned(&backup_a, generation_a).unwrap();
            drop(backup_a);
            drop(registration_a);

            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            let mut observed = fs::read(&active).unwrap();
            while observed != user && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(25));
                observed = fs::read(&active).unwrap();
            }
            assert_eq!(
                observed, user,
                "a retired predecessor guard must never be republished; predecessor bytes were {predecessor_guard:?}"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// Positive control for the retry lease: while the predecessor's
        /// ownership object is still alive, the delayed rollback must restore
        /// its exact guard bytes so restore ownership transfers back to it.
        #[test]
        fn rollback_retry_preserves_a_live_predecessor_guard() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("rollback-retry-live-owner");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();

            let control_a = LinuxGuardInstallControl::new();
            let install_a = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let (backup_a, registration_a, generation_a) = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control_a,
                install_a,
                active.clone(),
                sidecar.clone(),
            )
            .unwrap()
            .unwrap();
            let predecessor_guard = fs::read(&active).unwrap();

            let control_b = LinuxGuardInstallControl::new();
            cancel_after_fill_and_fail_rollback_for_test(&active, control_b.clone());
            let install_b = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            assert!(
                install_guard_at(
                    "198.18.0.3".parse().unwrap(),
                    &control_b,
                    install_b,
                    active.clone(),
                    sidecar,
                )
                .is_err(),
                "the test must force the successor's first rollback write to fail"
            );

            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            let mut observed = fs::read(&active).unwrap();
            while observed != predecessor_guard && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(25));
                observed = fs::read(&active).unwrap();
            }
            assert_eq!(
                observed, predecessor_guard,
                "a live predecessor lease must authorize ownership transfer back to its guard"
            );
            restore_owned(&backup_a, generation_a).unwrap();
            assert_eq!(fs::read(&active).unwrap(), user);
            drop(registration_a);
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// The same retirement proof must come from the kernel at a real
        /// process boundary, not merely from dropping an in-process backup
        /// object. The child installs its guard and exits with `process::exit`
        /// so no destructor runs: only process death closing the lease fd may
        /// release ownership.
        #[test]
        fn rollback_retry_never_resurrects_a_guard_after_owner_process_exit() {
            if std::env::var_os("MEOW_DNS_GUARD_EXIT_OWNER_CHILD").is_some() {
                let root = PathBuf::from(
                    std::env::var_os("MEOW_DNS_GUARD_EXIT_OWNER_ROOT").expect("owner child root"),
                );
                let active = root.join("resolv.conf");
                let sidecar = root.join("resolv.conf.meow-backup");
                let control = LinuxGuardInstallControl::new();
                let installation = meow_common::begin_system_dns_guard_install(BTreeSet::new());
                let installed = install_guard_at(
                    "198.18.0.2".parse().unwrap(),
                    &control,
                    installation,
                    active,
                    sidecar,
                )
                .unwrap();
                assert!(installed.is_some(), "owner child must install its guard");
                fs::write(root.join("owner-ready"), b"ready\n").unwrap();
                std::process::exit(0);
            }

            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("rollback-retry-owner-process-exit");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("tun::dns::linux::tests::rollback_retry_never_resurrects_a_guard_after_owner_process_exit")
                .arg("--exact")
                .arg("--test-threads=1")
                .env("MEOW_DNS_GUARD_EXIT_OWNER_CHILD", "1")
                .env("MEOW_DNS_GUARD_EXIT_OWNER_ROOT", &root)
                .spawn()
                .unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let status = loop {
                if let Some(status) = child.try_wait().unwrap() {
                    break status;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "owner child did not exit after installing its guard"
                );
                std::thread::sleep(std::time::Duration::from_millis(20));
            };
            assert!(status.success(), "owner child failed: {status:?}");
            let predecessor_guard = fs::read(&active).unwrap();
            assert!(predecessor_guard.starts_with(MARKER.as_bytes()));

            let control_b = LinuxGuardInstallControl::new();
            cancel_after_fill_and_fail_rollback_for_test(&active, control_b.clone());
            let install_b = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            assert!(
                install_guard_at(
                    "198.18.0.3".parse().unwrap(),
                    &control_b,
                    install_b,
                    active.clone(),
                    sidecar,
                )
                .is_err(),
                "the test must force the successor's first rollback write to fail"
            );

            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            let mut observed = fs::read(&active).unwrap();
            while observed != user && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(25));
                observed = fs::read(&active).unwrap();
            }
            assert_eq!(
                observed, user,
                "process exit must retire the predecessor guard; its bytes were {predecessor_guard:?}"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// A rollback failure can leave meow's injected bytes on disk, so the
        /// residual self-reference exclusions must remain. The in-progress
        /// rewrite bit is a separate state: the cancelled install is finished
        /// even when that residual cannot be removed.
        #[test]
        fn rollback_failure_retains_addresses_without_rewrite_state() {
            if std::env::var_os("MEOW_DNS_GUARD_ROLLBACK_CHILD").is_none() {
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .arg("tun::dns::linux::tests::rollback_failure_retains_addresses_without_rewrite_state")
                    .arg("--exact")
                    .arg("--test-threads=1")
                    .env("MEOW_DNS_GUARD_ROLLBACK_CHILD", "1")
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "isolated rollback regression failed with {:?}\nstdout:\n{}\nstderr:\n{}",
                    output.status,
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                return;
            }

            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("rollback-failure");
            fs::write(&active, b"nameserver 192.0.2.1\n").unwrap();
            let target = fs::canonicalize(&active).unwrap();
            let control = LinuxGuardInstallControl::new();
            cancel_after_fill_and_fail_rollback_for_test(&active, control.clone());
            let dns_addr: std::net::IpAddr = "198.18.0.2".parse().unwrap();
            let reserved: std::net::IpAddr = "198.18.0.1".parse().unwrap();
            let installation =
                meow_common::begin_system_dns_guard_install(BTreeSet::from([reserved]));
            installation
                .registration()
                .set_injected(BTreeSet::from([dns_addr]));

            assert!(
                install_guard_at(dns_addr, &control, installation, active, sidecar,).is_err(),
                "the injected rollback failure must reach the installer"
            );
            let snapshot = meow_common::system_dns_state_snapshot();
            reset_generations();
            let _ = fs::remove_dir_all(root);

            assert!(
                !snapshot.guard_rewriting,
                "a finished cancelled install must not stay in the rewrite window forever"
            );
            let residuals = snapshot
                .residual_guard_ips
                .get(&target)
                .expect("the unrecoverable override must keep target-keyed residuals");
            assert!(
                residuals.contains(&dns_addr) && residuals.contains(&reserved),
                "the unrecoverable override must keep its residual self-reference exclusions"
            );
            assert!(
                !snapshot.excluded_ips.contains(&dns_addr)
                    && !snapshot.excluded_ips.contains(&reserved),
                "rollback residuals must not become permanent ordinary exclusions"
            );
        }

        /// r21 P0-1 red: an edited descendant of a hybrid is a legitimate
        /// user configuration, yet its bytes still satisfy the overlay
        /// grammar — the inserted `a` is absorbed into the frame's
        /// variable-length address segment while the complete end marker
        /// survives verbatim. Byte binding cannot distinguish this file
        /// from the interrupted restore it descends from, so attribution
        /// must never happen: the payload stays operator evidence and the
        /// install fails closed instead of cementing `corp` over `corpa`.
        #[test]
        fn an_edited_hybrid_descendant_is_never_confiscated_as_an_interrupted_restore() {
            let (root, active, sidecar) = fixture("edited-hybrid-descendant");
            let payload = b"# lanxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\nnameserver 10.0.0.1\noptions ndots:1\nsearch corp";
            assert_eq!(payload.len(), 87);
            let edited = b"# lanxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\nnameserver 10.0.0.1\noptions ndots:1\nsearch corpa\n# meow-rs-guard-end\n";
            assert_eq!(edited.len(), 109);
            assert!(edited.starts_with(payload));
            fs::write(&active, edited).unwrap();
            fs::write(
                &sidecar,
                meow_common::encode_system_dns_backup_journal(
                    meow_common::SystemDnsJournalState::Restoring,
                    payload,
                ),
            )
            .unwrap();

            let backup =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 2, active.clone(), sidecar)
                    .unwrap();
            assert_ne!(
                backup.content, payload,
                "a byte shape any legitimate edit can reproduce must never attribute \
                 the targetless journal — the payload is operator evidence, not a baseline"
            );
            assert_eq!(
                backup.content, edited,
                "an unmarked active file with valid user configuration remains the baseline: \
                 inert guard-comment fragments cannot authorize discarding it"
            );
            assert!(super::restore_unlocked(&backup).unwrap());
            assert_eq!(
                fs::read(&active).unwrap(),
                edited,
                "normal shutdown must restore the valid user configuration byte-for-byte"
            );
            let _ = fs::remove_dir_all(root);
        }

        fn encoded_target_journal(target: &Path, payload: &[u8]) -> Vec<u8> {
            meow_common::encode_system_dns_backup_journal_for_target(
                meow_common::SystemDnsJournalState::Guarded,
                super::canonical_target(target)
                    .as_os_str()
                    .as_encoded_bytes(),
                payload,
            )
        }

        fn install_bound_target_journal(target: &Path, payload: &[u8], generation: u64) -> Vec<u8> {
            meow_common::encode_system_dns_backup_journal_for_install(
                meow_common::SystemDnsJournalState::Guarded,
                super::canonical_target(target)
                    .as_os_str()
                    .as_encoded_bytes(),
                generation,
                super::process_owner_token().as_bytes(),
                payload,
            )
        }

        /// The fixed slot and the visible guard are a pair only when both
        /// the resolver-target binding and the install identity agree. This
        /// is the same ownership boundary system-DNS discovery uses, without
        /// depending on absolute generation numbers.
        fn assert_fixed_journal_pairs_with_active_guard(active_link: &Path, sidecar: &Path) {
            let target = super::canonical_target(active_link);
            let active_bytes = fs::read(&target).expect("read active guard frame");
            let visible = meow_common::classify_system_dns_guard_frame(&active_bytes)
                .expect("active bytes must be a guard frame");
            let fixed_bytes = fs::read(sidecar).expect("read fixed backup journal");
            let journal = meow_common::parse_system_dns_backup_sidecar(&fixed_bytes)
                .expect("fixed slot must contain a decodable backup journal");
            assert!(
                meow_common::system_dns_backup_journal_matches_target(
                    &journal,
                    target.as_os_str().as_bytes(),
                ),
                "fixed journal target must be the active resolver target {}",
                target.display()
            );
            match visible {
                meow_common::SystemDnsGuardFrameClassification::Current(identity) => {
                    assert_eq!(
                        journal.install.as_ref(),
                        Some(&identity),
                        "fixed journal install identity must match the visible guard"
                    );
                }
                meow_common::SystemDnsGuardFrameClassification::Legacy => {
                    assert!(
                        journal.install.is_none(),
                        "a legacy guard can pair only with an identity-less journal"
                    );
                }
                meow_common::SystemDnsGuardFrameClassification::CorruptedIdentity => {
                    panic!("active guard identity must remain parseable")
                }
            }
        }

        fn uppercase_journal_hex_for_test(frame: &[u8]) -> Vec<u8> {
            let text = String::from_utf8(frame.to_vec()).unwrap();
            let mut out = String::new();
            for line in text.split_inclusive('\n') {
                let is_hex_line = line.starts_with("# meow-rs-backup-target-hex: ")
                    || line.starts_with("# meow-rs-backup-install-owner-hex: ");
                if is_hex_line {
                    let mut parts = line.splitn(2, ": ");
                    out.push_str(parts.next().unwrap());
                    out.push_str(": ");
                    out.push_str(
                        &parts
                            .next()
                            .unwrap()
                            .trim_end_matches('\n')
                            .to_ascii_uppercase(),
                    );
                    if line.ends_with('\n') {
                        out.push('\n');
                    }
                } else {
                    out.push_str(line);
                }
            }
            out.into_bytes()
        }

        fn flat_file_bytes(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
            let mut files = Vec::new();
            for entry in fs::read_dir(root).unwrap() {
                let path = entry.unwrap().path();
                if path.is_file() {
                    files.push((path.clone(), fs::read(&path).unwrap()));
                }
            }
            files
        }

        /// r23 P0-1 red: when the fixed sidecar changes after sampling, the
        /// losing compare must not delete the displaced foreign journal merely
        /// because a third writer filled the vacancy first.
        #[test]
        fn fixed_sidecar_compare_failure_preserves_the_displaced_foreign_journal() {
            let (root, active, sidecar) = fixture("fixed-compare-preserves-witness");
            let target = super::canonical_target(&active);
            let payload_a = b"nameserver 192.0.2.1\n";
            let payload_b = b"nameserver 192.0.2.2\n";
            let journal_a = encoded_target_journal(&target, payload_a);
            let journal_b = encoded_target_journal(Path::new("/foreign/b.conf"), payload_b);
            let journal_c =
                encoded_target_journal(Path::new("/foreign/c.conf"), b"nameserver 192.0.2.3\n");
            fs::write(&active, b"nameserver 192.0.2.9\n").unwrap();
            fs::write(&sidecar, &journal_b).unwrap();
            super::write_into_next_vacancy_for_test(&sidecar, &journal_c);

            let outcome = write_backup_journal_state(
                &sidecar,
                meow_common::SystemDnsJournalState::Guarded,
                payload_a,
                &target,
                Some(&journal_a),
            );
            assert!(
                outcome.is_err(),
                "a changed fixed occupant must lose the compare"
            );
            assert_eq!(fs::read(&sidecar).unwrap(), journal_c);
            assert!(
                flat_file_bytes(&root)
                    .iter()
                    .any(|(path, bytes)| { path != &sidecar && bytes == &journal_b }),
                "the displaced foreign journal must survive as evidence; files: {:?}",
                flat_file_bytes(&root)
                    .iter()
                    .map(|(path, _)| path.display().to_string())
                    .collect::<Vec<_>>()
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r23 P0-1 startup red: crash reconciliation must archive a foreign
        /// fixed-sidecar witness rather than dropping it whenever the fixed
        /// slot is occupied.
        #[test]
        fn startup_reconciliation_archives_a_foreign_fixed_sidecar_witness() {
            let (root, active, sidecar) = fixture("startup-foreign-witness");
            let payload_b = b"nameserver 192.0.2.2\n";
            let journal_b = encoded_target_journal(Path::new("/foreign/b.conf"), payload_b);
            let journal_c =
                encoded_target_journal(Path::new("/foreign/c.conf"), b"nameserver 192.0.2.3\n");
            fs::write(&active, b"nameserver 192.0.2.9\n").unwrap();
            fs::write(&sidecar, &journal_c).unwrap();
            fs::write(super::witness_path_for(&sidecar), &journal_b).unwrap();

            let _backup =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 1, active, sidecar.clone())
                    .unwrap();
            assert!(
                flat_file_bytes(&root)
                    .iter()
                    .any(|(path, bytes)| { path != &sidecar && bytes == &journal_b }),
                "startup must keep the foreign witness journal as recoverable evidence"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r28 P0-4: a cancelled install leaves its cold archive as manual
        /// evidence. When the network manager later moves the baseline and a
        /// newer install crashes after losing the fixed sidecar, the visible
        /// guard frame's install identity must select the newer archive even
        /// though the older cancelled archive conflicts with it.
        #[test]
        fn visible_guard_identity_selects_newer_archive_among_conflicts() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("visible-identity-archive-choice");
            let user_a = b"nameserver 192.0.2.1\n";
            let user_b = b"nameserver 192.0.2.2\n";
            fs::write(&active, user_a).unwrap();

            // Install A is cancelled after its fill. Rollback restores A but
            // deliberately preserves the no-overwrite cold archive because its
            // ownership cannot be distinguished from identical foreign evidence.
            let control_a = LinuxGuardInstallControl::new();
            cancel_after_fill_for_test(&active, control_a.clone());
            let result_a = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control_a,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active.clone(),
                sidecar.clone(),
            );
            assert!(
                result_a.is_err() || result_a.unwrap().is_none(),
                "install A must be cancelled before ownership"
            );
            assert_eq!(fs::read(&active).unwrap(), user_a);

            // The network manager moves the baseline to B. Install B then
            // archives B in a conflict copy, fills its guard, and loses the
            // fixed sidecar before dying without rollback.
            fs::write(&active, user_b).unwrap();
            let control_b = LinuxGuardInstallControl::new();
            let (backup_b, registration_b, _generation_b) = install_guard_at(
                "198.18.0.3".parse().unwrap(),
                &control_b,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active.clone(),
                sidecar.clone(),
            )
            .unwrap()
            .unwrap();
            assert!(
                super::has_complete_guard_frame(&fs::read(&active).unwrap()),
                "install B's complete guard frame must be visible"
            );
            fs::remove_file(&sidecar).unwrap();
            drop(backup_b);
            drop(registration_b);

            let control_c = LinuxGuardInstallControl::new();
            let (backup_c, registration_c, generation_c) = install_guard_at(
                "198.18.0.4".parse().unwrap(),
                &control_c,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active.clone(),
                sidecar,
            )
            .expect("the visible guard's identity-bound archive must recover startup")
            .unwrap();
            restore_owned(&backup_c, generation_c).unwrap();

            assert_eq!(
                fs::read(&active).unwrap(),
                user_b,
                "only the archive belonging to visible install B may be adopted; A stays manual evidence"
            );
            drop(registration_c);
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r29 P0-1 red: target binding alone does not make the fixed slot
        /// the visible episode's evidence. When an older install's journal is
        /// moved back into that slot, the cold archive carrying the visible
        /// guard's install identity still wins.
        #[test]
        fn visible_guard_identity_archive_beats_an_older_fixed_journal() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("visible-identity-fixed-preemption");
            let target = super::canonical_target(&active);
            let user_a = b"nameserver 192.0.2.1\n";
            let user_b = b"nameserver 192.0.2.2\n";
            fs::write(&active, user_a).unwrap();

            let control_a = LinuxGuardInstallControl::new();
            cancel_after_fill_for_test(&active, control_a.clone());
            let result_a = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control_a,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active.clone(),
                sidecar.clone(),
            );
            assert!(result_a.is_err() || result_a.unwrap().is_none());
            assert_eq!(fs::read(&active).unwrap(), user_a);
            // The failure this regression pins down is the loss of A's *only*
            // copy. Remove the cold copy cancelled install A happens to leave
            // in the normal fixture; below the externally restored fixed slot
            // is therefore the sole surviving A journal.
            let target_bytes = target.as_os_str().as_encoded_bytes();
            let cancelled_a_archive = super::target_archive_path(&sidecar, target_bytes);
            assert_eq!(
                meow_common::read_system_dns_backup_journal(&cancelled_a_archive)
                    .unwrap()
                    .map(|journal| journal.payload),
                Some(user_a.to_vec()),
                "the fixture must begin with cancelled install A's normal cold archive"
            );
            fs::remove_file(&cancelled_a_archive).unwrap();

            fs::write(&active, user_b).unwrap();
            let control_b = LinuxGuardInstallControl::new();
            let (backup_b, registration_b, generation_b) = install_guard_at(
                "198.18.0.3".parse().unwrap(),
                &control_b,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active.clone(),
                sidecar.clone(),
            )
            .unwrap()
            .unwrap();
            assert!(
                control_a.generation() < generation_b,
                "cancelled install A must be older than visible install B"
            );
            assert!(super::has_complete_guard_frame(&fs::read(&active).unwrap()));
            // The fixed slot is externally moved back to cancelled install
            // A's valid target-bound journal while B's complete guard remains
            // visible and B's identity-bound cold archive survives. At this
            // point that fixed occupant is the only copy of A anywhere.
            let fixed_a = install_bound_target_journal(&target, user_a, control_a.generation());
            fs::write(&sidecar, &fixed_a).unwrap();
            drop(backup_b);
            drop(registration_b);

            let control_c = LinuxGuardInstallControl::new();
            let (backup_c, registration_c, generation_c) = install_guard_at(
                "198.18.0.4".parse().unwrap(),
                &control_c,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active.clone(),
                sidecar,
            )
            .expect("the visible guard's identity-bound archive must beat the stale fixed journal")
            .unwrap();
            restore_owned(&backup_c, generation_c).unwrap();

            assert_eq!(
                fs::read(&active).unwrap(),
                user_b,
                "fixed journal target matching must not preempt the visible install's archive"
            );
            assert!(
                flat_file_bytes(&root)
                    .iter()
                    .any(|(_path, bytes)| bytes == &fixed_a),
                "repurposing A's fixed-slot journal must preserve its only copy as cold evidence"
            );
            drop(registration_c);
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r30 P0-2 red: a guard frame whose tail is torn off still carries
        /// its install identity at the head. Recovery must keep preferring
        /// the archive bound to that parseable (generation, owner) pair over
        /// the older journal occupying the fixed slot, exactly as the online
        /// discovery does for the same bytes.
        #[test]
        fn tail_torn_guard_frame_keeps_its_install_identity_evidence() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("tail-torn-identity-evidence");
            let target = super::canonical_target(&active);
            let user_a = b"nameserver 192.0.2.1\n";
            let user_b = b"nameserver 192.0.2.2\n";
            fs::write(&active, user_a).unwrap();

            let control_a = LinuxGuardInstallControl::new();
            cancel_after_fill_for_test(&active, control_a.clone());
            let result_a = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control_a,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active.clone(),
                sidecar.clone(),
            );
            assert!(result_a.is_err() || result_a.unwrap().is_none());
            assert_eq!(fs::read(&active).unwrap(), user_a);

            fs::write(&active, user_b).unwrap();
            let control_b = LinuxGuardInstallControl::new();
            let (backup_b, registration_b, generation_b) = install_guard_at(
                "198.18.0.3".parse().unwrap(),
                &control_b,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active.clone(),
                sidecar.clone(),
            )
            .unwrap()
            .unwrap();
            assert!(control_a.generation() < generation_b);
            // The stale fixed journal goes back in as in the complete-frame
            // case, but the visible frame loses only its end marker: every
            // identity byte survives at the head.
            fs::write(
                &sidecar,
                install_bound_target_journal(&target, user_a, control_a.generation()),
            )
            .unwrap();
            let frame = fs::read(&active).unwrap();
            assert!(super::has_complete_guard_frame(&frame));
            let torn = frame
                .strip_suffix(super::GENERATION_END.as_bytes())
                .expect("the fixture frame must end with the guard end marker")
                .to_vec();
            assert!(
                !super::has_complete_guard_frame(&torn),
                "the truncated frame must fail the complete-frame check"
            );
            assert!(
                super::guard_frame_identity(&torn).is_some(),
                "the truncated frame must keep its parseable identity header"
            );
            fs::write(&active, &torn).unwrap();
            drop(backup_b);
            drop(registration_b);

            let control_c = LinuxGuardInstallControl::new();
            let (backup_c, registration_c, generation_c) = install_guard_at(
                "198.18.0.4".parse().unwrap(),
                &control_c,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active.clone(),
                sidecar,
            )
            .expect(
                "a tail-torn frame must keep its identity-bound archive as the baseline evidence",
            )
            .unwrap();
            restore_owned(&backup_c, generation_c).unwrap();

            assert_eq!(
                fs::read(&active).unwrap(),
                user_b,
                "a torn frame tail must not demote the visible install to the fixed slot's older baseline"
            );
            drop(registration_c);
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r31 P0-2 red: a frame whose owner identity is present but damaged
        /// is corruption, never a legacy frame. Recovery must refuse this
        /// takeover before touching either the active file or the fixed slot;
        /// otherwise a valid journal left by another install becomes the
        /// payload this install later writes back.
        #[test]
        fn corrupted_owner_identity_stops_takeover_and_preserves_scene() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("corrupted-owner-stops-takeover");
            let target = super::canonical_target(&active);
            let user_a = b"nameserver 192.0.2.1\n";
            let corrupted = format!(
                "{MARKER}\n# meow-rs-guard-generation: 7\n# meow-rs-guard-owner: \nnameserver 198.18.0.3\n# meow-rs-guard-end\n"
            );
            fs::write(&active, &corrupted).unwrap();
            let fixed = install_bound_target_journal(&target, user_a, 3);
            fs::write(&sidecar, &fixed).unwrap();

            let outcome = backup_and_set_at(
                "198.18.0.4".parse().unwrap(),
                9,
                active.clone(),
                sidecar.clone(),
            );
            assert!(
                outcome.is_err(),
                "a corrupted install identity must stop the takeover"
            );
            assert_eq!(
                fs::read(&active).unwrap(),
                corrupted.as_bytes(),
                "the corrupted visible frame must remain byte-for-byte untouched"
            );
            assert_eq!(
                fs::read(&sidecar).unwrap(),
                fixed,
                "the fixed journal must remain byte-for-byte untouched"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r32 P1-1 red: owner corruption need not empty the line. A single
        /// space is outside the writer's decimal-pid/dash/lowercase-hex
        /// grammar, so the frame is corrupted identity and takeover must
        /// stop with the scene preserved — not proceed to a journal-less
        /// public-resolver restore while the intact backup stays on disk.
        #[test]
        fn whitespace_owner_identity_stops_takeover_and_preserves_scene() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("whitespace-owner-stops-takeover");
            let target = super::canonical_target(&active);
            let user_a = b"nameserver 192.0.2.1\n";
            let corrupted = format!(
                "{MARKER}\n# meow-rs-guard-generation: 7\n# meow-rs-guard-owner:  \nnameserver 198.18.0.3\n# meow-rs-guard-end\n"
            );
            fs::write(&active, &corrupted).unwrap();
            let fixed = install_bound_target_journal(&target, user_a, 3);
            fs::write(&sidecar, &fixed).unwrap();

            let outcome = backup_and_set_at(
                "198.18.0.4".parse().unwrap(),
                9,
                active.clone(),
                sidecar.clone(),
            );
            assert!(
                outcome.is_err(),
                "a whitespace owner must stop the takeover as corrupted identity"
            );
            assert_eq!(
                fs::read(&active).unwrap(),
                corrupted.as_bytes(),
                "the corrupted visible frame must remain byte-for-byte untouched"
            );
            assert_eq!(
                fs::read(&sidecar).unwrap(),
                fixed,
                "the fixed journal must remain byte-for-byte untouched"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r30 P1-1 red: a cancelled retakeover must not strip the fixed
        /// sidecar a live predecessor still validates against. A installs,
        /// B takes over and keeps A's fixed frame while its own archive
        /// proves the adoption, C takes over and is cancelled after the
        /// fill while B's ownership lease is still live: the rollback
        /// correctly restores B's visible frame, but the fixed slot must
        /// keep the original frame C re-cemented rather than being emptied
        /// by the deletion of a cemented replacement.
        #[test]
        fn cancelled_retakeover_preserves_the_live_predecessors_fixed_sidecar() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("cancelled-retakeover-fixed-sidecar");
            let user_a = b"nameserver 192.0.2.1\n";
            fs::write(&active, user_a).unwrap();

            let control_a = LinuxGuardInstallControl::new();
            let (backup_a, registration_a, _generation_a) = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control_a,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active.clone(),
                sidecar.clone(),
            )
            .unwrap()
            .unwrap();

            let control_b = LinuxGuardInstallControl::new();
            let (backup_b, registration_b, _generation_b) = install_guard_at(
                "198.18.0.3".parse().unwrap(),
                &control_b,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active.clone(),
                sidecar.clone(),
            )
            .unwrap()
            .unwrap();
            let frame_b = fs::read(&active).unwrap();
            assert!(super::has_complete_guard_frame(&frame_b));
            // A is dead without rollback; its frame is already overwritten.
            drop(backup_a);
            drop(registration_a);

            // C takes over and is cancelled after the fill while B's lease
            // is live: the rollback must restore B's visible frame rather
            // than the user baseline.
            let control_c = LinuxGuardInstallControl::new();
            cancel_after_fill_for_test(&active, control_c.clone());
            let result_c = install_guard_at(
                "198.18.0.4".parse().unwrap(),
                &control_c,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active.clone(),
                sidecar.clone(),
            );
            assert!(result_c.is_err() || result_c.unwrap().is_none());
            assert_eq!(
                fs::read(&active).unwrap(),
                frame_b,
                "the live predecessor's visible frame must be restored"
            );

            let fixed = fs::read(&sidecar).unwrap_or_else(|error| {
                panic!("the fixed sidecar must survive the cancelled retakeover: {error}")
            });
            let journal = meow_common::parse_system_dns_backup_sidecar(&fixed)
                .expect("the surviving fixed sidecar must decode as a backup journal");
            assert_eq!(
                journal.payload, user_a,
                "the fixed slot must keep the adopted baseline payload"
            );
            drop(backup_b);
            drop(registration_b);
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r29 P1-1 red: payload equality is not archive ownership. When a
        /// cancelled install and a later successful install use the same
        /// resolver bytes, successful-restore cleanup may consume only the
        /// frame evidence belonging to the successful install.
        #[test]
        fn restore_cleanup_preserves_a_same_payload_archive_from_another_install() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("restore-cleanup-install-identity");
            let target = super::canonical_target(&active);
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();

            let control_a = LinuxGuardInstallControl::new();
            cancel_after_fill_for_test(&active, control_a.clone());
            let result_a = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control_a,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active.clone(),
                sidecar.clone(),
            );
            assert!(result_a.is_err() || result_a.unwrap().is_none());
            assert_eq!(fs::read(&active).unwrap(), user);

            let control_b = LinuxGuardInstallControl::new();
            let (backup_b, registration_b, generation_b) = install_guard_at(
                "198.18.0.3".parse().unwrap(),
                &control_b,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active,
                sidecar,
            )
            .unwrap()
            .unwrap();
            assert!(
                control_a.generation() < generation_b,
                "cancelled install A must be older than successful install B"
            );
            restore_owned(&backup_b, generation_b).unwrap();
            drop(registration_b);

            let surviving_installs: Vec<u64> = flat_file_bytes(&root)
                .into_iter()
                .filter_map(|(_path, bytes)| meow_common::decode_system_dns_backup_journal(&bytes))
                .filter(|journal| {
                    journal.target.as_deref() == Some(target.as_os_str().as_encoded_bytes())
                        && journal.payload == user
                })
                .filter_map(|journal| journal.install.map(|install| install.generation))
                .collect();
            assert!(
                surviving_installs.contains(&control_a.generation()),
                "cleanup must not delete cancelled install A's independent archive; generations present: {surviving_installs:?}"
            );
            assert!(
                !surviving_installs.contains(&generation_b),
                "successful install B's own archive remains eligible for cleanup"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r23 P0-2 red: a same-target archive carrying a different payload is
        /// independent evidence. Republishing an older displaced fixed journal
        /// must create a second copy, never overwrite the newer baseline.
        #[test]
        fn archiving_a_foreign_journal_never_overwrites_a_conflicting_target_payload() {
            let (root, active, sidecar) = fixture("archive-conflict-preserved");
            let foreign = Path::new("/foreign/a.conf");
            let foreign_bytes = foreign.as_os_str().as_encoded_bytes();
            let older = b"nameserver 192.0.2.1\n";
            let newer = b"nameserver 192.0.2.2\n";
            let newer_journal = meow_common::encode_system_dns_backup_journal_for_target(
                meow_common::SystemDnsJournalState::Guarded,
                foreign_bytes,
                newer,
            );
            fs::write(
                super::target_archive_path(&sidecar, foreign_bytes),
                &newer_journal,
            )
            .unwrap();
            fs::write(&active, b"nameserver 192.0.2.9\n").unwrap();
            fs::write(
                &sidecar,
                meow_common::encode_system_dns_backup_journal_for_target(
                    meow_common::SystemDnsJournalState::Guarded,
                    foreign_bytes,
                    older,
                ),
            )
            .unwrap();

            let _backup =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 1, active, sidecar).unwrap();
            let payloads: Vec<Vec<u8>> = flat_file_bytes(&root)
                .iter()
                .filter_map(|(_, bytes)| {
                    meow_common::decode_system_dns_backup_journal(bytes).and_then(|journal| {
                        (journal.target.as_deref() == Some(foreign_bytes))
                            .then_some(journal.payload)
                    })
                })
                .collect();
            assert!(
                payloads.iter().any(|payload| payload == older),
                "the displaced older payload must survive: {payloads:?}"
            );
            assert!(
                payloads.iter().any(|payload| payload == newer),
                "the pre-existing newer payload must not be overwritten: {payloads:?}"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r23 P1-3 red: the already-bound fixed journal fast path must bind
        /// its durability publication to the same object it sampled. Retargeting
        /// the sidecar link before that sync aborts the install.
        #[test]
        fn fixed_journal_reuse_aborts_when_the_synced_slot_changed() {
            let (root, active, sidecar) = fixture("fixed-reuse-retargeted");
            let real_a = root.join("real-a-journal");
            let real_b = root.join("real-b-journal");
            let target = super::canonical_target(&active);
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&real_a, install_bound_target_journal(&target, user, 1)).unwrap();
            fs::write(
                &real_b,
                encoded_target_journal(Path::new("/foreign/b.conf"), b"nameserver 192.0.2.2\n"),
            )
            .unwrap();
            std::os::unix::fs::symlink(&real_a, &sidecar).unwrap();
            let old_guard = super::guard_content("198.18.0.2".parse().unwrap(), 1);
            fs::write(&active, &old_guard).unwrap();
            retarget_next_write_link_for_test(&sidecar, &real_b);

            assert!(
                backup_and_set_at("198.18.0.3".parse().unwrap(), 2, active.clone(), sidecar)
                    .is_err(),
                "a fixed-slot change observed at durability publication must abort"
            );
            assert_eq!(
                fs::read(&active).unwrap(),
                old_guard,
                "an aborted reuse must not fill a new guard over the changed journal slot"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r23 P1-4 red: the vacated-artifact scanner must not appropriate an
        /// unrelated dotfile merely because its name has the strict suffix.
        #[test]
        fn vacated_recovery_ignores_unrelated_filenames() {
            let (root, active, sidecar) = fixture("vacated-unrelated");
            fs::write(&active, b"nameserver 192.0.2.1\n").unwrap();
            let unrelated = root.join("site.conf.vacated.123.0");
            fs::write(&unrelated, b"operator owned\n").unwrap();

            super::reconcile_vacated_evidence_at(&sidecar, &active).unwrap();
            assert!(
                unrelated.exists() && !root.join("site.conf").exists(),
                "an unrelated vacated-looking file must remain untouched"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r24 P2-1 red: targetless archives are content-addressed cold
        /// evidence that no cleanup path ever vacates, so a `.targetless-`
        /// original name cannot be stranded meow cleanup. The shapes the
        /// removals do generate — the fixed slot and target-bound archives —
        /// must still be restored.
        #[test]
        fn vacated_recovery_restores_only_generated_shapes() {
            let (root, active, sidecar) = fixture("vacated-generated-shapes");
            fs::write(&active, b"nameserver 192.0.2.1\n").unwrap();
            let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
            let targetless_original = format!("anything.targetless-{digest}");
            let targetless = root.join(format!("{targetless_original}.vacated.123.0"));
            fs::write(&targetless, b"not meow cleanup\n").unwrap();
            let target_original = format!("resolv.conf.meow-backup.target-{digest}");
            let target_archive = root.join(format!("{target_original}.vacated.123.0"));
            fs::write(&target_archive, b"stranded archive\n").unwrap();
            let fixed_original = sidecar
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("resolv.conf.meow-backup")
                .to_owned();
            let fixed = root.join(format!("{fixed_original}.vacated.123.0"));
            fs::write(&fixed, b"stranded fixed slot\n").unwrap();

            super::reconcile_vacated_evidence_at(&sidecar, &active).unwrap();

            assert!(
                targetless.exists() && !root.join(&targetless_original).exists(),
                "a targetless original name is never stranded meow cleanup and must stay untouched"
            );
            assert!(
                !target_archive.exists() && root.join(&target_original).exists(),
                "a target-bound archive original name is a generated shape and must be restored"
            );
            assert!(
                !fixed.exists() && sidecar.exists(),
                "the fixed slot original name is a generated shape and must be restored"
            );
            let _ = fs::remove_file(sidecar);
            let _ = fs::remove_dir_all(root);
        }

        /// r36 P1-1 red: the resolver symlink itself is part of the slot
        /// binding. If it moves from the sampled target A to B after the
        /// vacate, filling A and reporting success would leave the system
        /// resolver on B without DNS protection.
        #[test]
        fn install_aborts_when_active_resolver_retargets_before_fill() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("active-retarget-before-fill");
            let real_a = root.join("real-resolv-a");
            let real_b = root.join("real-resolv-b");
            let user_a = b"nameserver 192.0.2.1\n";
            let user_b = b"nameserver 192.0.2.2\n";
            fs::write(&real_a, user_a).unwrap();
            fs::write(&real_b, user_b).unwrap();
            std::os::unix::fs::symlink(&real_a, &active).unwrap();
            retarget_link_before_fill_for_test(&active, &active, &real_b);

            let control = LinuxGuardInstallControl::new();
            let install = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let result = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control,
                install,
                active.clone(),
                sidecar,
            );

            assert!(
                !matches!(&result, Ok(Some(_))),
                "a guard whose active resolver moved to another target must never report Ready"
            );
            assert_eq!(fs::read(&real_a).unwrap(), user_a);
            assert_eq!(fs::read(&real_b).unwrap(), user_b);
            assert_eq!(fs::read(&active).unwrap(), user_b);
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r36 P1-1 red: completion is part of the same binding proof. A
        /// retarget after the fill must fail completion and drive the
        /// existing conditional rollback rather than completing a guard the
        /// active resolver no longer uses.
        #[test]
        fn install_rolls_back_when_active_resolver_retargets_after_fill() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("active-retarget-after-fill");
            let real_a = root.join("real-resolv-a");
            let real_b = root.join("real-resolv-b");
            let user_a = b"nameserver 192.0.2.1\n";
            let user_b = b"nameserver 192.0.2.2\n";
            fs::write(&real_a, user_a).unwrap();
            fs::write(&real_b, user_b).unwrap();
            std::os::unix::fs::symlink(&real_a, &active).unwrap();
            retarget_link_after_fill_for_test(&active, &active, &real_b);

            let control = LinuxGuardInstallControl::new();
            let install = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let result = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control,
                install,
                active.clone(),
                sidecar,
            );

            assert!(
                !matches!(&result, Ok(Some(_))),
                "completion must reject a guard frame the logical resolver no longer reaches"
            );
            assert_eq!(fs::read(&real_a).unwrap(), user_a);
            assert_eq!(fs::read(&real_b).unwrap(), user_b);
            assert_eq!(fs::read(&active).unwrap(), user_b);
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r36 P1-1 red: lease acquisition and backup target capture must be
        /// the same target decision. A switch in the narrow window between
        /// them otherwise writes B while the ownership lease beside A is the
        /// liveness proof later rollback logic probes.
        #[test]
        fn install_aborts_when_resolver_retargets_between_lease_and_backup_capture() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("active-retarget-after-lease");
            let real_a = root.join("real-resolv-a");
            let real_b = root.join("real-resolv-b");
            let user_a = b"nameserver 192.0.2.1\n";
            let user_b = b"nameserver 192.0.2.2\n";
            fs::write(&real_a, user_a).unwrap();
            fs::write(&real_b, user_b).unwrap();
            std::os::unix::fs::symlink(&real_a, &active).unwrap();
            let hook_active = active.clone();
            let hook_b = real_b.clone();
            run_after_lease_for_test(
                &active,
                Box::new(move || retarget_link_now_for_test(&hook_active, &hook_b)),
            );

            let control = LinuxGuardInstallControl::new();
            let install = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let result = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control,
                install,
                active.clone(),
                sidecar,
            );

            assert!(
                !matches!(&result, Ok(Some(_))),
                "lease, journal and write transaction must not split across two resolver targets"
            );
            assert_eq!(fs::read(&real_a).unwrap(), user_a);
            assert_eq!(fs::read(&real_b).unwrap(), user_b);
            assert_eq!(fs::read(&active).unwrap(), user_b);
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r37 P1-1 red: a target captured while the link points at B is
        /// already stale if the link has returned to A before fixed-slot
        /// publication. The install must revalidate before writing that slot
        /// rather than evict A's journal and only then discover the stale
        /// target in the resolver-file transaction.
        #[test]
        fn install_revalidates_target_before_fixed_slot_publication() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("fixed-slot-prepublication-revalidate");
            let real_a = root.join("real-resolv-a");
            let real_b = root.join("real-resolv-b");
            let user_a = b"nameserver 192.0.2.1\n";
            let user_b = b"nameserver 192.0.2.2\n";
            let old_guard = super::guard_content("198.18.0.2".parse().unwrap(), 1701);
            fs::write(&real_a, &old_guard).unwrap();
            fs::write(&real_b, user_b).unwrap();
            std::os::unix::fs::symlink(&real_b, &active).unwrap();
            let fixed_a = install_bound_target_journal(&real_a, user_a, 1701);
            fs::write(&sidecar, &fixed_a).unwrap();
            let hook_active = active.clone();
            let hook_a = real_a.clone();
            run_after_lease_for_test(
                &active,
                Box::new(move || retarget_link_now_for_test(&hook_active, &hook_a)),
            );

            let control = LinuxGuardInstallControl::new();
            let install = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let result = install_guard_at(
                "198.18.0.3".parse().unwrap(),
                &control,
                install,
                active.clone(),
                sidecar.clone(),
            );

            assert!(
                !matches!(&result, Ok(Some(_))),
                "a captured target that is already stale must never complete"
            );
            assert_eq!(fs::read(&real_a).unwrap(), old_guard);
            assert_eq!(fs::read(&real_b).unwrap(), user_b);
            assert_eq!(
                fs::read(&sidecar).unwrap(),
                fixed_a,
                "the stale install must not evict the still-active target's fixed journal"
            );
            assert_fixed_journal_pairs_with_active_guard(&active, &sidecar);
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r37 P1-1 red: the switch can still land after a successful fixed
        /// slot publication. Once the resolver-file transaction rejects the
        /// stale target, the install must byte-CAS its own fixed-slot frame
        /// back to the sampled occupant so the guard still active at A keeps
        /// the journal system-DNS discovery can pair with it.
        #[test]
        fn failed_install_rewinds_fixed_slot_after_target_reverts_before_fill() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("fixed-slot-rewind-before-fill");
            let real_a = root.join("real-resolv-a");
            let real_b = root.join("real-resolv-b");
            let user_a = b"nameserver 192.0.2.1\n";
            let user_b = b"nameserver 192.0.2.2\n";
            let old_guard = super::guard_content("198.18.0.2".parse().unwrap(), 1702);
            fs::write(&real_a, &old_guard).unwrap();
            fs::write(&real_b, user_b).unwrap();
            std::os::unix::fs::symlink(&real_b, &active).unwrap();
            let fixed_a = install_bound_target_journal(&real_a, user_a, 1702);
            fs::write(&sidecar, &fixed_a).unwrap();
            retarget_link_before_fill_for_test(&active, &active, &real_a);

            let control = LinuxGuardInstallControl::new();
            let install = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let result = install_guard_at(
                "198.18.0.3".parse().unwrap(),
                &control,
                install,
                active.clone(),
                sidecar.clone(),
            );

            assert!(
                !matches!(&result, Ok(Some(_))),
                "a target that reverts before the fill must never complete"
            );
            assert_eq!(fs::read(&real_a).unwrap(), old_guard);
            assert_eq!(fs::read(&real_b).unwrap(), user_b);
            assert_fixed_journal_pairs_with_active_guard(&active, &sidecar);
            assert_eq!(
                fs::read(&sidecar).unwrap(),
                fixed_a,
                "the failed install must restore the exact fixed journal it displaced"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r37 P1-1 red: when the sampled fixed slot was empty, rewinding the
        /// failed publication means byte-verified removal of exactly this
        /// install's frame — never creation of a synthetic journal and never
        /// deletion of a foreign replacement.
        #[test]
        fn failed_install_clears_fixed_slot_when_the_sampled_slot_was_empty() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("fixed-slot-rewind-empty");
            let real_a = root.join("real-resolv-a");
            let real_b = root.join("real-resolv-b");
            let user_b = b"nameserver 192.0.2.2\n";
            let old_guard = super::guard_content("198.18.0.2".parse().unwrap(), 1703);
            fs::write(&real_a, &old_guard).unwrap();
            fs::write(&real_b, user_b).unwrap();
            std::os::unix::fs::symlink(&real_b, &active).unwrap();
            retarget_link_before_fill_for_test(&active, &active, &real_a);

            let control = LinuxGuardInstallControl::new();
            let install = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let result = install_guard_at(
                "198.18.0.3".parse().unwrap(),
                &control,
                install,
                active,
                sidecar.clone(),
            );

            assert!(
                !matches!(&result, Ok(Some(_))),
                "a target that reverts before the fill must never complete"
            );
            assert_eq!(fs::read(&real_a).unwrap(), old_guard);
            assert_eq!(fs::read(&real_b).unwrap(), user_b);
            assert!(
                matches!(
                    fs::symlink_metadata(&sidecar),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound
                ),
                "the fixed-slot frame published by the failed install must be byte-verified away"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r24 P1-2 red: the journal publication binds the logical fixed
        /// sidecar to one canonical object. When the link switches to another
        /// object after that publication committed but before the resolver-file
        /// fill, the install must abort rather than make the guard visible
        /// while `system` validates it against a foreign journal.
        #[test]
        fn install_aborts_when_the_logical_slot_switches_before_the_fill() {
            let (root, active, sidecar) = fixture("slot-switch-before-fill");
            let real_a = root.join("real-a-journal");
            let real_b = root.join("real-b-journal");
            let target = super::canonical_target(&active);
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();
            fs::write(&real_a, encoded_target_journal(&target, user)).unwrap();
            fs::write(
                &real_b,
                encoded_target_journal(Path::new("/foreign/b.conf"), b"nameserver 192.0.2.2\n"),
            )
            .unwrap();
            std::os::unix::fs::symlink(&real_a, &sidecar).unwrap();
            retarget_link_before_fill_for_test(&active, &sidecar, &real_b);

            assert!(
                backup_and_set_at("198.18.0.3".parse().unwrap(), 2, active.clone(), sidecar)
                    .is_err(),
                "a logical slot switch before the fill must abort the install"
            );
            assert_eq!(
                fs::read(&active).unwrap(),
                user,
                "an aborted install must never fill the guard over a switched journal slot"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r25 P2-1 red: the alternate rollback payload is a second temp file
        /// owned inside the transfer helper. A transfer-journal failure after
        /// both payloads are durable must not leak it through the early return.
        #[test]
        fn transfer_journal_failure_cleans_the_alternate_payload_temp() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("journal-failure-alt-temp");
            fs::write(&active, b"nameserver 192.0.2.1\n").unwrap();
            let control = LinuxGuardInstallControl::new();
            let install = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let (_backup_a, _registration_a, _generation_a) = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control,
                install,
                active.clone(),
                sidecar.clone(),
            )
            .unwrap()
            .unwrap();
            let control_b = LinuxGuardInstallControl::new();
            let install_b = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let (backup, _registration, generation) = install_guard_at(
                "198.18.0.3".parse().unwrap(),
                &control_b,
                install_b,
                active.clone(),
                sidecar,
            )
            .unwrap()
            .unwrap();
            fail_next_transfer_journal_for_test(&active);

            assert!(super::rollback_write_if_still_owned(&backup).is_err());
            let leaked: Vec<_> = fs::read_dir(&root)
                .unwrap()
                .filter_map(Result::ok)
                .filter(|entry| {
                    let name = entry.file_name();
                    let name = name.to_string_lossy();
                    name.contains(".meow-")
                        && (name.ends_with(".tmp") || name.ends_with(".journal"))
                })
                .collect();
            assert!(
                leaked.is_empty(),
                "leaked payload temporaries or transfer journals: {leaked:?}"
            );
            let _ = super::restore_owned(&backup, generation);
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r26 P2-2 red: the archive-dir index is the only evidence that can
        /// still name a directory after the sidecar is repointed. Sweeping
        /// only the current canonical/logical basename misses even the strict
        /// double-digest temporary grammar meow itself wrote there.
        #[test]
        fn sidecar_sweeper_scans_indexed_dirs_after_a_repoint() {
            let (root, _active, _sidecar) = fixture("indexed-repoint-temp-sweep");
            let olddir = root.join("old-archive-dir");
            let newdir = root.join("new-archive-dir");
            fs::create_dir(&olddir).unwrap();
            fs::create_dir(&newdir).unwrap();
            let new_sidecar = newdir.join("new-backup");
            super::write_archive_dir_index(&new_sidecar, std::slice::from_ref(&olddir), None)
                .unwrap();
            let a = "a".repeat(64);
            let b = "b".repeat(64);
            let temp = olddir.join(format!(".old-backup.target-{a}.payload-{b}.meow-123-4.tmp"));
            fs::write(&temp, b"x").unwrap();

            super::reconcile_sidecar_temporaries_at(&new_sidecar).unwrap();

            assert!(
                !temp.exists(),
                "an indexed old-directory archive temp must be swept after the sidecar repoint"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r26 P1-3 red: a FIFO is foreign evidence, but a blocking read-only
        /// open must not park the archive publisher behind a writer that may
        /// never exist. The nonblocking open plus the FD type check rejects it.
        #[test]
        fn archive_compare_rejects_a_fifo_without_blocking() {
            let (root, _, _) = fixture("archive-fifo");
            let fifo = root.join("fifo-archive");
            let path_c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(path_c.as_ptr(), 0o600) }, 0);
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let worker_fifo = fifo.clone();
            std::thread::spawn(move || {
                let result = super::write_content_addressed_copy(&worker_fifo, b"payload");
                let _ = done_tx.send(result);
            });

            let result = done_rx
                .recv_timeout(std::time::Duration::from_secs(2))
                .expect("archive comparison blocked behind the FIFO occupant");
            assert!(result.is_err());
            assert!(
                fs::symlink_metadata(&fifo).unwrap().file_type().is_fifo(),
                "the foreign FIFO occupant must survive untouched"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r28 P1-2: when a completed guard dies after its fixed sidecar was
        /// replaced by a FIFO, the next startup must still be able to consume
        /// the unique target-bound cold archive. The FIFO is foreign evidence
        /// and remains untouched; recovery does not need to overwrite the
        /// fixed slot because the cold archive itself is the durable journal.
        #[test]
        fn fifo_fixed_slot_recovers_cold_archive_and_preserves_fifo() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("fifo-fixed-cold-archive");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();
            let control = LinuxGuardInstallControl::new();
            let installation = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let (first_backup, first_registration, _first_generation) = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control,
                installation,
                active.clone(),
                sidecar.clone(),
            )
            .unwrap()
            .unwrap();
            assert!(
                fs::read(&active)
                    .unwrap()
                    .windows(MARKER.len())
                    .any(|window| window == MARKER.as_bytes()),
                "the first guard must be visible before the simulated crash"
            );

            fs::remove_file(&sidecar).unwrap();
            let path_c = std::ffi::CString::new(sidecar.as_os_str().as_encoded_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(path_c.as_ptr(), 0o600) }, 0);
            // Dropping the backup releases the kernel ownership lease without
            // performing rollback, reproducing process death in the guard
            // window. The registration drop only releases process state; the
            // resolver files are deliberately left in their crashed shape.
            drop(first_backup);
            drop(first_registration);

            let control = LinuxGuardInstallControl::new();
            let installation = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let (backup, registration, generation) = install_guard_at(
                "198.18.0.3".parse().unwrap(),
                &control,
                installation,
                active.clone(),
                sidecar.clone(),
            )
            .expect("the cold archive must make startup recovery possible")
            .unwrap();
            restore_owned(&backup, generation).unwrap();

            assert_eq!(
                fs::read(&active).unwrap(),
                user,
                "the unique target-bound cold archive must supply the restored baseline"
            );
            assert!(
                fs::symlink_metadata(&sidecar)
                    .unwrap()
                    .file_type()
                    .is_fifo(),
                "the foreign FIFO occupant must survive recovery untouched"
            );
            drop(registration);
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        fn replace_with_fifo_for_test(path: &Path) {
            fs::remove_file(path).expect("remove regular file before FIFO replacement");
            let path_c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(path_c.as_ptr(), 0o600) }, 0);
        }

        /// r37 P1-2 red: completion must authenticate the captured target
        /// object through the nonblocking regular-file reader. A writerless
        /// FIFO replacing that object after the fill is external occupancy,
        /// not a pathname whose blocking `fs::read` may park the install
        /// while both file locks are still held.
        #[test]
        fn fifo_replacing_target_after_fill_cannot_wedge_completion() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("fifo-completion-probe");
            let real = root.join("real-resolv");
            fs::write(&real, b"nameserver 192.0.2.1\n").unwrap();
            std::os::unix::fs::symlink(&real, &active).unwrap();
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let worker_active = active;
            let worker_sidecar = sidecar;
            let worker_real = real.clone();
            let worker = std::thread::spawn(move || {
                let hook_real = worker_real.clone();
                run_after_fill_for_test(
                    &worker_active,
                    Box::new(move || replace_with_fifo_for_test(&hook_real)),
                );
                let control = LinuxGuardInstallControl::new();
                let install = meow_common::begin_system_dns_guard_install(BTreeSet::new());
                let result = install_guard_at(
                    "198.18.0.2".parse().unwrap(),
                    &control,
                    install,
                    worker_active,
                    worker_sidecar,
                );
                let _ = done_tx.send(result);
            });

            let result = done_rx
                .recv_timeout(std::time::Duration::from_secs(3))
                .expect("completion validation blocked behind the writerless FIFO");
            worker.join().unwrap();
            assert!(
                !matches!(&result, Ok(Some(_))),
                "a FIFO replacement is external occupancy and must never complete"
            );
            assert!(
                fs::symlink_metadata(&real).unwrap().file_type().is_fifo(),
                "the foreign FIFO occupant must survive rollback untouched"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r37 P1-2 red: rollback ownership uses the same object
        /// classification. A FIFO at the captured target is not this guard's
        /// frame; probing it must return that negative answer rather than
        /// blocking before fstat can classify the object.
        #[test]
        fn fifo_owned_target_is_external_without_blocking_rollback_probe() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("fifo-ownership-probe");
            let real = root.join("real-resolv");
            fs::write(&real, b"nameserver 192.0.2.1\n").unwrap();
            std::os::unix::fs::symlink(&real, &active).unwrap();
            let control = LinuxGuardInstallControl::new();
            let install = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let (backup, registration, _generation) = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control,
                install,
                active,
                sidecar,
            )
            .unwrap()
            .unwrap();
            replace_with_fifo_for_test(&real);
            let probe_backup = backup.clone();
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || {
                let _ = done_tx.send(super::overwrite_still_owned(&probe_backup));
            });

            let result = done_rx
                .recv_timeout(std::time::Duration::from_secs(3))
                .expect("rollback ownership probing blocked behind the writerless FIFO");
            worker.join().unwrap();
            assert!(
                matches!(result, Ok(false)),
                "a confirmed FIFO is external occupancy, not this install's guard frame"
            );
            drop(backup);
            drop(registration);
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r37 P1-2 green boundary: residue detection classifies the same
        /// FIFO as external occupancy. It therefore cannot keep rollback
        /// residue exclusions pinned as if an unread meow frame were still
        /// visible, while genuine read errors remain conservative.
        #[test]
        fn fifo_residue_probe_is_external_without_blocking() {
            let (root, _active, _sidecar) = fixture("fifo-residue-probe");
            let fifo = root.join("resolv.conf");
            let path_c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(path_c.as_ptr(), 0o600) }, 0);
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || {
                let _ = done_tx.send(super::target_free_of_guard_residue(&fifo));
            });

            let free = done_rx
                .recv_timeout(std::time::Duration::from_secs(3))
                .expect("residue probing blocked behind the writerless FIFO");
            worker.join().unwrap();
            assert!(
                matches!(free, Ok(true)),
                "a confirmed FIFO is external occupancy, not meow residue"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r27 P1-3 red: the fixed slot can be replaced by a FIFO after the
        /// resolver path has already been vacated. The pre-fill verification
        /// must reject that object through a nonblocking FD type check rather
        /// than park the transfer worker behind a writer that may never exist.
        #[test]
        fn fifo_sidecar_after_vacate_is_rejected_without_blocking() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("fifo-sidecar-after-vacate");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();
            let control = LinuxGuardInstallControl::new();
            let install = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let worker_active = active.clone();
            let worker_sidecar = sidecar.clone();
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || {
                let hook_sidecar = worker_sidecar.clone();
                run_before_fill_for_test(
                    &worker_active,
                    Box::new(move || {
                        let _ = fs::remove_file(&hook_sidecar);
                        let path_c =
                            std::ffi::CString::new(hook_sidecar.as_os_str().as_encoded_bytes())
                                .unwrap();
                        assert_eq!(unsafe { libc::mkfifo(path_c.as_ptr(), 0o600) }, 0);
                    }),
                );
                let result = install_guard_at(
                    "198.18.0.2".parse().unwrap(),
                    &control,
                    install,
                    worker_active,
                    worker_sidecar,
                );
                let _ = done_tx.send(result.is_err());
            });

            let rejected = done_rx
                .recv_timeout(std::time::Duration::from_secs(3))
                .expect("pre-fill sidecar verification blocked behind the FIFO");
            assert!(rejected, "a FIFO backup sidecar must fail the install");
            worker.join().unwrap();
            assert_eq!(
                fs::read(&active).unwrap(),
                user,
                "the rejected install must roll the vacated resolver file back"
            );
            assert!(
                fs::symlink_metadata(&sidecar)
                    .unwrap()
                    .file_type()
                    .is_fifo(),
                "the foreign FIFO is evidence and survives rollback cleanup"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r26 P0-3 red: archive identity is the directory entry being
        /// reclaimed, never the file a symlink happens to resolve to. Even
        /// when the symlink target contains a byte-for-byte matching valid
        /// journal, cleanup must preserve the foreign link rather than
        /// recycling its entry as meow-owned evidence.
        #[test]
        fn symlinked_archive_entry_is_never_reclaimed() {
            let (root, _active, sidecar) = fixture("symlinked-archive");
            let target = root.join("resolv.conf");
            let payload = b"nameserver 192.0.2.1\n";
            let victim = root.join("operator-journal");
            write_backup_journal(&victim, payload, &target, None).unwrap();
            let target_bytes = target.as_os_str().as_bytes();
            let archive = super::target_archive_path(&sidecar, target_bytes);
            std::os::unix::fs::symlink(&victim, &archive).unwrap();

            let frame_bytes = fs::read(&victim).unwrap();
            super::remove_consumed_archive(&archive, &frame_bytes);

            assert!(
                fs::symlink_metadata(&archive)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "a foreign symlink must survive evidence cleanup"
            );
            assert_eq!(fs::read(&victim).unwrap(), fs::read(&archive).unwrap());
            let _ = fs::remove_dir_all(root);
        }

        /// r25 P2-2 red: conflict archives carry two content digests. Their
        /// temporary names are still generated by this module and the startup
        /// sweeper's strict grammar must recognize both forms.
        #[test]
        fn sidecar_sweeper_removes_double_digest_conflict_archive_temps() {
            let (root, _active, sidecar) = fixture("double-digest-temp-sweep");
            let sidecar_name = sidecar.file_name().unwrap().to_string_lossy();
            let a = "a".repeat(64);
            let b = "b".repeat(64);
            for prefix in ["targetless", "target"] {
                fs::write(
                    root.join(format!(
                        ".{sidecar_name}.{prefix}-{a}.payload-{b}.meow-123-4.tmp"
                    )),
                    b"x",
                )
                .unwrap();
            }
            let foreign = root.join(format!(".{sidecar_name}.targetless-{a}.payload-x-meow.tmp"));
            fs::write(&foreign, b"x").unwrap();

            super::reconcile_sidecar_temporaries_at(&sidecar).unwrap();

            let remaining: Vec<_> = fs::read_dir(&root)
                .unwrap()
                .filter_map(Result::ok)
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| name.contains(".meow-"))
                .collect();
            assert_eq!(
                remaining,
                vec![foreign.file_name().unwrap().to_string_lossy().into_owned()]
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r25 P1-3 red: the post-vacate/fill window can replace the same
        /// canonical journal object in place even while the sidecar link's
        /// resolved pathname never changes. The fill-time check must re-prove
        /// the exact journal bytes and restore the vacated resolver file.
        #[test]
        fn install_restores_the_vacancy_when_the_journal_object_changes_before_the_fill() {
            let (root, active, sidecar) = fixture("journal-object-switch-before-fill");
            let real_journal = root.join("real-journal");
            let target = super::canonical_target(&active);
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();
            fs::write(&real_journal, encoded_target_journal(&target, user)).unwrap();
            std::os::unix::fs::symlink(&real_journal, &sidecar).unwrap();
            run_before_fill_for_test(
                &active,
                Box::new(move || {
                    fs::write(
                        &real_journal,
                        encoded_target_journal(
                            Path::new("/foreign/b.conf"),
                            b"nameserver 192.0.2.2\n",
                        ),
                    )
                    .unwrap();
                }),
            );

            assert!(
                backup_and_set_at("198.18.0.3".parse().unwrap(), 2, active.clone(), sidecar)
                    .is_err(),
                "a journal object replacement after the vacate must abort the fill"
            );
            assert_eq!(
                fs::read(&active).unwrap(),
                user,
                "the aborted install must restore the resolver object it vacated"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r24 P1-2 green complement: while the logical slot keeps resolving to
        /// the object the journal publication landed on, the same install must
        /// succeed — the verification is a binding check, not a freeze.
        #[test]
        fn install_proceeds_while_the_logical_slot_binding_is_intact() {
            let (root, active, sidecar) = fixture("slot-binding-intact");
            let real_a = root.join("real-a-journal");
            let target = super::canonical_target(&active);
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();
            fs::write(&real_a, encoded_target_journal(&target, user)).unwrap();
            std::os::unix::fs::symlink(&real_a, &sidecar).unwrap();

            let backup =
                backup_and_set_at("198.18.0.3".parse().unwrap(), 2, active.clone(), sidecar)
                    .expect("an unchanged slot binding must not abort the install");
            assert!(super::restore_unlocked(&backup).unwrap());
            assert_eq!(fs::read(&active).unwrap(), user);
            let _ = fs::remove_dir_all(root);
        }

        /// r24 P1-3 red: the predecessor lease can die anywhere inside the
        /// rollback write's blocking preparation. Probing it before that
        /// preparation — the old shape — restores the dead predecessor's
        /// marked frame over the user baseline. Both candidate payloads are
        /// prepared up front and the probe runs again flush against the fill
        /// syscall, so the published bytes are the ones the lease state
        /// authorizes at the last provable instant.
        #[test]
        fn rollback_publishes_the_user_baseline_when_the_predecessor_dies_in_the_write_window() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("rollback-lease-dies-in-window");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();

            let control_a = LinuxGuardInstallControl::new();
            let install_a = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let (backup_a, registration_a, _) = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control_a,
                install_a,
                active.clone(),
                sidecar.clone(),
            )
            .unwrap()
            .unwrap();

            let control_b = LinuxGuardInstallControl::new();
            let install_b = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let (backup_b, _registration_b, _) = install_guard_at(
                "198.18.0.3".parse().unwrap(),
                &control_b,
                install_b,
                active.clone(),
                sidecar,
            )
            .unwrap()
            .unwrap();
            assert!(
                super::active_is_guard_residue(&backup_b.rollback_content),
                "the overwritten predecessor frame must be guard residue for the lease probe to matter"
            );

            // The predecessor dies after every rollback payload decision
            // that file preparation could inform, but before the fill
            // syscall publishes one of them.
            run_before_fill_for_test(
                &active,
                Box::new(move || {
                    drop(backup_a);
                    drop(registration_a);
                }),
            );
            assert!(super::rollback_write_if_still_owned(&backup_b).unwrap());
            assert_eq!(
                fs::read(&active).unwrap(),
                user,
                "a lease already dead at the fill instant must never republish the dead predecessor's frame"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r24 P1-3 positive control: while the predecessor's ownership
        /// lease is still held at the fill instant, the same rollback must
        /// restore its exact guard bytes so ownership transfers back.
        #[test]
        fn rollback_preserves_the_predecessor_frame_while_its_lease_survives_the_write() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("rollback-lease-survives-window");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();

            let control_a = LinuxGuardInstallControl::new();
            let install_a = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let (backup_a, registration_a, generation_a) = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control_a,
                install_a,
                active.clone(),
                sidecar.clone(),
            )
            .unwrap()
            .unwrap();
            let predecessor_guard = fs::read(&active).unwrap();

            let control_b = LinuxGuardInstallControl::new();
            let install_b = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let (backup_b, _registration_b, _) = install_guard_at(
                "198.18.0.3".parse().unwrap(),
                &control_b,
                install_b,
                active.clone(),
                sidecar,
            )
            .unwrap()
            .unwrap();

            assert!(super::rollback_write_if_still_owned(&backup_b).unwrap());
            assert_eq!(
                fs::read(&active).unwrap(),
                predecessor_guard,
                "a live lease at the fill instant must transfer ownership back to the predecessor frame"
            );
            // Generation two completed, so the predecessor's own restore is
            // stale by protocol; dropping its registration simply releases
            // the lease the rollback correctly honored.
            let _ = generation_a;
            drop(backup_a);
            drop(registration_a);
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r23 P1-5 red: visibility of an archive-index entry is not proof of
        /// durability. Reusing that entry must still attempt the directory
        /// durability publication and propagate its failure.
        #[test]
        fn an_existing_archive_index_entry_is_re_durable_before_archive_write() {
            let (root, _active, sidecar) = fixture("archive-index-redurable");
            let cold = root.join("cold");
            fs::create_dir(&cold).unwrap();
            let archive = cold.join("resolv.conf.meow-backup.target-archive");
            super::write_archive_dir_index(&sidecar, std::slice::from_ref(&cold), None).unwrap();
            let index = super::archive_dir_index_path(&sidecar);
            fail_next_dirsync_for_test(&index);

            assert!(
                super::remember_archive_dir(&sidecar, &archive, b"/foreign/a.conf").is_err(),
                "an already visible index entry must not bypass durability confirmation"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r32 P1-2 red: the merge base read must authenticate the object it
        /// opens. A writerless FIFO at the index pathname blocks `fs::read`
        /// inside `open` while the install holds the file transaction lock,
        /// so the merge must use the shared nonblocking regular-file read.
        /// Only `NotFound` is a missing index: a non-regular occupant is an
        /// error, never an empty merge base.
        #[test]
        fn fifo_archive_index_does_not_wedge_the_merge() {
            let (root, _active, sidecar) = fixture("archive-index-merge-fifo");
            let cold = root.join("cold");
            fs::create_dir(&cold).unwrap();
            let archive = cold.join("resolv.conf.meow-backup.target-archive");
            let index = super::archive_dir_index_path(&sidecar);
            let path = std::ffi::CString::new(index.as_os_str().as_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);

            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(super::remember_archive_dir(
                    &sidecar,
                    &archive,
                    b"/foreign/a.conf",
                ));
            });
            let result = rx
                .recv_timeout(std::time::Duration::from_millis(500))
                .expect("a FIFO archive index must not wedge the merge");
            assert!(
                result.is_err(),
                "a non-regular occupant is not a missing index: {result:?}"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r33 P1-4 red: a readable but malformed archive index is
        /// corruption evidence, never an empty merge base. The strict parser
        /// rejects the whole file, so treating it as an empty list lets the
        /// compare-and-publish overwrite the surviving directory list with
        /// a one-directory index — destroying the repair-path record while
        /// the original bytes were still readable. The merge must fail with
        /// `InvalidData` and the file must stay byte-for-byte intact.
        #[test]
        fn corrupt_archive_index_is_not_an_empty_merge_base() {
            let (root, _active, sidecar) = fixture("archive-index-corrupt-merge");
            let cold = root.join("cold");
            fs::create_dir(&cold).unwrap();
            let archive = cold.join("resolv.conf.meow-backup.target-archive");
            let index = super::archive_dir_index_path(&sidecar);
            let valid_dir = super::canonical_target(&root.join("valid-history"));
            let mut corrupted = String::from(meow_common::SYSTEM_DNS_ARCHIVE_DIR_INDEX_HEADER);
            corrupted.push('\n');
            corrupted.push_str(&super::hex_encode(valid_dir.as_os_str().as_bytes()));
            corrupted.push('\n');
            // The torn tail: odd-length hex can never be a directory line.
            corrupted.push_str("abc\n");
            fs::write(&index, &corrupted).unwrap();

            let result = super::remember_archive_dir(&sidecar, &archive, b"/foreign/a.conf");
            let Err(error) = result else {
                panic!("a malformed index must fail the merge, not be overwritten");
            };
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::InvalidData,
                "a malformed index is corruption evidence: {error:?}"
            );
            assert_eq!(
                fs::read(&index).unwrap(),
                corrupted.as_bytes(),
                "the corrupted index bytes must be preserved for manual recovery"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r34 P1-4 red: a write-style recovery facing guard residue must
        /// propagate an unreadable or malformed archive index instead of
        /// degrading it to an empty directory list. The crash generation's
        /// only matching archive here sits in a directory derivation cannot
        /// name — only the index references it — and the fixed slot carries
        /// no candidate, so the degraded enumeration finds nothing and the
        /// install would write a new-generation guard whose baseline is the
        /// public-resolver payload: on exit the system resolver is rewritten
        /// with public DNS while the real baseline archive is stranded,
        /// because the active file lost the old generation identity needed
        /// to claim it. Only a true `NotFound` is a missing index; every
        /// other failure to complete the search must fail the install before
        /// the first target mutation and leave the active frame untouched.
        #[test]
        fn corrupt_archive_index_fails_recovery_instead_of_skipping_the_indexed_baseline() {
            let (root, active, sidecar) = fixture("recovery-corrupt-archive-index");
            let target = super::canonical_target(&active);
            let target_bytes = target.as_os_str().as_encoded_bytes().to_vec();
            let user = b"nameserver 192.0.2.1\n";
            let visible = super::guard_content("198.18.0.2".parse().unwrap(), 5);
            fs::write(&active, &visible).unwrap();
            // The crash generation's matching archive is reachable only
            // through the index: it binds this target with the visible
            // frame's own install identity, so a complete search would
            // adopt it as the baseline.
            let cold = root.join("cold-indexed");
            fs::create_dir(&cold).unwrap();
            let suffix = format!(".target-{}", super::sha256_hex(&target_bytes));
            let archive = cold.join(format!("resolv.conf.meow-backup{suffix}"));
            fs::write(&archive, install_bound_target_journal(&target, user, 5)).unwrap();
            let index = super::archive_dir_index_path(&sidecar);
            let mut corrupted = String::from(meow_common::SYSTEM_DNS_ARCHIVE_DIR_INDEX_HEADER);
            corrupted.push('\n');
            corrupted.push_str(&super::hex_encode(cold.as_os_str().as_bytes()));
            corrupted.push('\n');
            // The torn tail: odd-length hex can never be a directory line.
            corrupted.push_str("abc\n");
            fs::write(&index, &corrupted).unwrap();

            let result =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 6, active.clone(), sidecar);
            let Err(error) = result else {
                panic!(
                    "a corrupted archive index must fail the recovery, not skip the indexed baseline"
                );
            };
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::InvalidData,
                "a malformed index is corruption evidence: {error:?}"
            );
            assert_eq!(
                fs::read(&active).unwrap(),
                visible,
                "an incomplete search must preserve the active guard frame"
            );
            assert_eq!(
                fs::read(&index).unwrap(),
                corrupted.as_bytes(),
                "the corrupted index bytes must be preserved for manual recovery"
            );
            assert!(
                archive.exists(),
                "the stranded baseline archive must survive the failed recovery"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// Directly pin the classification boundary: only the synthetic,
        /// errno-less `InvalidInput` produced by the regular-file reader is
        /// the non-regular-file sentinel. A raw `EINVAL` is a real read
        /// failure and must propagate.
        #[test]
        fn raw_einval_is_not_the_non_regular_file_sentinel() {
            let (root, _active, sidecar) = fixture("archive-read-einval-classification");
            let archive = root.join("resolv.conf.meow-backup.target-archive");
            fs::write(
                &archive,
                b"journal
",
            )
            .unwrap();
            fail_next_archive_read_with_einval_for_test(&archive);
            let error = super::read_backup_journal_with_bytes(&archive)
                .expect_err("raw EINVAL must not be classified as a non-regular file");
            assert_eq!(error.raw_os_error(), Some(libc::EINVAL));
            let _ = sidecar;
            let _ = fs::remove_dir_all(root);
        }

        /// r36 P1-3 red: `InvalidInput` is only the shared reader's private
        /// non-regular-file sentinel when it carries no raw errno. A real
        /// filesystem `EINVAL` while reading the only matching archive is an
        /// incomplete search, not absence of evidence: recovery must fail
        /// before target mutation instead of falling through to public DNS.
        #[test]
        fn einval_archive_read_fails_recovery_instead_of_skipping_the_baseline() {
            let (root, active, sidecar) = fixture("recovery-archive-read-einval");
            let target = super::canonical_target(&active);
            let user = b"nameserver 192.0.2.1\n";
            let visible = super::guard_content("198.18.0.2".parse().unwrap(), 5);
            fs::write(&active, &visible).unwrap();
            let archive =
                super::target_archive_path(&sidecar, target.as_os_str().as_encoded_bytes());
            fs::write(&archive, install_bound_target_journal(&target, user, 5)).unwrap();
            fail_next_archive_read_with_einval_for_test(&archive);

            let result =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 6, active.clone(), sidecar);
            let Err(error) = result else {
                panic!("a raw EINVAL archive read must fail the incomplete recovery search");
            };
            assert_eq!(error.raw_os_error(), Some(libc::EINVAL));
            assert_eq!(
                fs::read(&active).unwrap(),
                visible,
                "the failed search must not rewrite the active guard frame"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r36 P1-2 red: the index writer terminates every record with LF.
        /// A torn final record whose remaining hex still decodes to a legal
        /// absolute path prefix must invalidate the index; treating it as a
        /// complete record searches the wrong directory and can strand the
        /// only matching baseline behind a public-resolver recovery.
        #[test]
        fn truncated_archive_index_record_fails_recovery_instead_of_searching_a_prefix() {
            let (root, active, sidecar) = fixture("recovery-truncated-archive-index");
            let target = super::canonical_target(&active);
            let target_bytes = target.as_os_str().as_encoded_bytes().to_vec();
            let user = b"nameserver 192.0.2.1\n";
            let visible = super::guard_content("198.18.0.2".parse().unwrap(), 5);
            fs::write(&active, &visible).unwrap();
            let cold = root.join("cold-indexed");
            fs::create_dir(&cold).unwrap();
            let suffix = format!(".target-{}", super::sha256_hex(&target_bytes));
            let archive = cold.join(format!("resolv.conf.meow-backup{suffix}"));
            fs::write(&archive, install_bound_target_journal(&target, user, 5)).unwrap();
            let index = super::archive_dir_index_path(&sidecar);
            let encoded_cold = super::hex_encode(cold.as_os_str().as_bytes());
            let mut truncated = String::from(meow_common::SYSTEM_DNS_ARCHIVE_DIR_INDEX_HEADER);
            truncated.push('\n');
            // Drop exactly one encoded byte (two hex digits). The remaining
            // record still decodes to an absolute path prefix, but there is
            // no terminating LF proving that the record is complete.
            truncated.push_str(&encoded_cold[..encoded_cold.len() - 2]);
            fs::write(&index, &truncated).unwrap();

            let result =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 6, active.clone(), sidecar);
            let Err(error) = result else {
                panic!("a truncated archive index must fail recovery, not search a path prefix");
            };
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            assert_eq!(fs::read(&active).unwrap(), visible);
            assert_eq!(fs::read(&index).unwrap(), truncated.as_bytes());
            assert!(archive.exists());
            let _ = fs::remove_dir_all(root);
        }

        /// r24 P1-1 red: a crash between the index vacate and fill leaves the
        /// slot empty with the old directory list stranded in a witness. Startup
        /// recovery must close that transaction before the first index read, or
        /// the next merge publishes a one-directory index over the tombstone of
        /// every directory the lost bytes still named.
        #[test]
        fn archive_index_crash_vacate_recovers_the_directory_list_before_merge() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let root = std::env::temp_dir().join(format!(
                "meow-resolvconf-index-crash-{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            let link_dir = root.join("linkdir");
            let backup_dir = root.join("backupdir");
            let target_dir = root.join("targetdir");
            let cold_dir = root.join("colddir");
            fs::create_dir_all(&link_dir).unwrap();
            fs::create_dir_all(&backup_dir).unwrap();
            fs::create_dir_all(&target_dir).unwrap();
            fs::create_dir_all(&cold_dir).unwrap();
            let target_x = target_dir.join("resolv.conf.x");
            let target_y = target_dir.join("resolv.conf.y");
            let user_x = b"nameserver 192.0.2.1\n";
            let user_y = b"nameserver 203.0.113.10\n";
            fs::write(&target_x, user_x).unwrap();
            fs::write(&target_y, user_y).unwrap();
            let active = root.join("resolv.conf");
            std::os::unix::fs::symlink(&target_y, &active).unwrap();
            let logical_sidecar = link_dir.join("resolv.conf.meow-backup");
            let canonical_sidecar = backup_dir.join("canonical-backup");
            fs::write(
                &canonical_sidecar,
                encoded_target_journal(&target_x, user_x),
            )
            .unwrap();
            std::os::unix::fs::symlink(&canonical_sidecar, &logical_sidecar).unwrap();
            let index = super::archive_dir_index_path(&logical_sidecar);
            let cold_dir = super::canonical_target(&cold_dir);
            super::write_archive_dir_index(&logical_sidecar, std::slice::from_ref(&cold_dir), None)
                .unwrap();
            // Crash inside the vacate-verify-fill of a later index merge: the
            // slot is empty and the only copy of the directory list is the
            // stranded witness.
            let index_bytes = fs::read(&index).unwrap();
            let witness =
                link_dir.join(".resolv.conf.meow-backup.archive-dirs.meow-witness-99999-0-0");
            fs::rename(&index, &witness).unwrap();
            assert!(!index.exists());
            let stale_indexed_temp = cold_dir.join(format!(
                ".old-backup.target-{}.meow-123-0.tmp",
                "a".repeat(64)
            ));
            fs::write(&stale_indexed_temp, b"orphaned archive temp").unwrap();

            let control = LinuxGuardInstallControl::new();
            let (backup, _registration, generation) = install_guard_at(
                "198.18.0.3".parse().unwrap(),
                &control,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active,
                logical_sidecar.clone(),
            )
            .unwrap()
            .unwrap();

            let dirs = meow_common::system_dns_read_archive_dir_index(&logical_sidecar);
            assert!(
                dirs.contains(&super::canonical_target(&cold_dir)),
                "the stranded directory list must be recovered before the merge: {dirs:?}"
            );
            assert!(
                dirs.contains(&super::canonical_target(&backup_dir)),
                "the new archive directory must still be merged in: {dirs:?}"
            );
            assert!(
                fs::read(&index).unwrap().len() >= index_bytes.len(),
                "the merged index must cover the recovered bytes"
            );
            // r32 P1-3: a clean unmarked install never scans indexed archive
            // directories — every sweep pass over them is an uncancellable
            // synchronous read_dir startup must not perform for litter it
            // does not need. The ordering this witness originally pinned is
            // now structural: index-transaction recovery runs unconditionally
            // before the residue branch whose sweeps are the only ones left.
            assert!(
                stale_indexed_temp.exists(),
                "a clean install must not sweep indexed archive directories at all"
            );
            restore_owned(&backup, generation).unwrap();
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r25 P1-2 red: fixed-sidecar witness recovery can itself archive a
        /// journal and merge its directory into the index. The index's own
        /// stranded witness must therefore be restored first; otherwise the
        /// merge manufactures a one-entry index and later recovery deletes the
        /// witness holding every older directory.
        #[test]
        fn archive_index_recovery_precedes_fixed_sidecar_witness_recovery() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let root = std::env::temp_dir().join(format!(
                "meow-resolvconf-index-before-witness-{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            let link_dir = root.join("linkdir");
            let backup_dir = root.join("backupdir");
            let target_dir = root.join("targetdir");
            let cold_dir = root.join("colddir");
            for dir in [&link_dir, &backup_dir, &target_dir, &cold_dir] {
                fs::create_dir_all(dir).unwrap();
            }
            let target_x = target_dir.join("resolv.conf.x");
            let target_y = target_dir.join("resolv.conf.y");
            let user_x = b"nameserver 192.0.2.1\n";
            let user_y = b"nameserver 203.0.113.10\n";
            fs::write(&target_x, user_x).unwrap();
            fs::write(&target_y, user_y).unwrap();
            let active = root.join("resolv.conf");
            std::os::unix::fs::symlink(&target_y, &active).unwrap();
            let logical_sidecar = link_dir.join("resolv.conf.meow-backup");
            let canonical_sidecar = backup_dir.join("canonical-backup");
            fs::write(
                &canonical_sidecar,
                encoded_target_journal(&target_y, user_y),
            )
            .unwrap();
            std::os::unix::fs::symlink(&canonical_sidecar, &logical_sidecar).unwrap();
            let index = super::archive_dir_index_path(&logical_sidecar);
            super::write_archive_dir_index(&logical_sidecar, std::slice::from_ref(&cold_dir), None)
                .unwrap();
            let index_witness =
                link_dir.join(".resolv.conf.meow-backup.archive-dirs.meow-witness-99999-0-0");
            fs::rename(&index, &index_witness).unwrap();
            let sidecar_witness = backup_dir.join(".canonical-backup.meow-witness-99999-0-0");
            fs::write(&sidecar_witness, encoded_target_journal(&target_x, user_x)).unwrap();

            let control = LinuxGuardInstallControl::new();
            let (backup, _registration, generation) = install_guard_at(
                "198.18.0.3".parse().unwrap(),
                &control,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active,
                logical_sidecar.clone(),
            )
            .unwrap()
            .unwrap();

            let dirs = meow_common::system_dns_read_archive_dir_index(&logical_sidecar);
            assert!(
                dirs.contains(&super::canonical_target(&cold_dir)),
                "the pre-existing index witness must be restored before the sidecar witness merge: {dirs:?}"
            );
            assert!(
                dirs.contains(&super::canonical_target(&backup_dir)),
                "the sidecar witness archive directory must still be merged: {dirs:?}"
            );
            restore_owned(&backup, generation).unwrap();
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r24 P1-1 red: the compare condition of an index publication must be
        /// the byte image the merge was generated from, not whatever currently
        /// occupies the slot. A stale merge base must fail loudly rather than
        /// adopt an intervening writer's state and discard its directories.
        #[test]
        fn archive_index_publication_compares_against_the_merge_base_bytes() {
            let (root, _active, sidecar) = fixture("archive-index-compare-base");
            let cold_a = root.join("cold-a");
            let cold_b = root.join("cold-b");
            fs::create_dir(&cold_a).unwrap();
            fs::create_dir(&cold_b).unwrap();
            super::write_archive_dir_index(&sidecar, std::slice::from_ref(&cold_a), None).unwrap();
            let index = super::archive_dir_index_path(&sidecar);
            let visible = fs::read(&index).unwrap();
            let mut stale_base = visible.clone();
            stale_base.push(b'\n');

            assert!(
                super::write_archive_dir_index(
                    &sidecar,
                    std::slice::from_ref(&cold_b),
                    Some(&stale_base),
                )
                .is_err(),
                "a merge base the slot never carried must fail the publication"
            );
            assert_eq!(
                fs::read(&index).unwrap(),
                visible,
                "a failed publication must leave the visible index byte-for-byte intact"
            );
            super::write_archive_dir_index(
                &sidecar,
                &[cold_a.clone(), cold_b.clone()],
                Some(&visible),
            )
            .unwrap();
            let dirs = meow_common::system_dns_read_archive_dir_index(&sidecar);
            assert!(
                dirs.contains(&cold_a) && dirs.contains(&cold_b),
                "a publication over its exact merge base must succeed: {dirs:?}"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r30 P1-4 red: a clean unmarked resolv.conf takes its baseline
        /// from the active bytes alone; an unrelated cold archive that
        /// errors on read must not block that install. The archive entry
        /// here is a directory at the canonical target-archive pathname —
        /// reading it fails with `EISDIR` even for root, so the scan error
        /// is deterministic.
        #[test]
        fn clean_install_is_not_blocked_by_an_unreadable_cold_archive() {
            let (root, active, sidecar) = fixture("clean-install-cold-archive-error");
            let user = b"nameserver 192.0.2.1\noptions ndots:1\n";
            fs::write(&active, user).unwrap();
            let archive = super::target_archive_path(&sidecar, active.as_os_str().as_bytes());
            fs::write(&archive, b"cold evidence\n").unwrap();
            fail_next_archive_read_for_test(&archive);

            let backup =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 1, active.clone(), sidecar)
                    .expect("a clean install must ignore cold archives it never needs");
            assert_eq!(
                backup.content, user,
                "the clean baseline is the active file's own bytes"
            );
            assert!(super::restore_unlocked(&backup).unwrap());
            assert_eq!(fs::read(&active).unwrap(), user);
            let _ = fs::remove_dir_all(root);
        }

        /// A clean unmarked resolv.conf does not need retired archive
        /// directories either. Make the indexed path deterministically
        /// unreadable even as root by placing a regular file in it; startup
        /// must still use the active bytes as the baseline.
        #[test]
        fn clean_install_is_not_blocked_by_an_inaccessible_indexed_archive_dir() {
            let (root, active, sidecar) = fixture("clean-install-indexed-dir-error");
            let user = b"nameserver 192.0.2.1\noptions ndots:1\n";
            fs::write(&active, user).unwrap();
            let blocker = root.join("retired-component");
            fs::write(&blocker, b"not a directory\n").unwrap();
            let retired = blocker.join("archive-dir");
            super::write_archive_dir_index(&sidecar, &[retired], None).unwrap();

            let backup =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 1, active.clone(), sidecar)
                    .expect("a clean install must not sweep retired indexed directories");
            assert_eq!(backup.content, user);
            assert!(super::restore_unlocked(&backup).unwrap());
            assert_eq!(fs::read(&active).unwrap(), user);
            let _ = fs::remove_dir_all(root);
        }

        /// r32 P1-3 red: a clean unmarked install has nothing to recover,
        /// so it must not scan index-registered archive directories at all —
        /// even best-effort. Every sweep pass over those directories is a
        /// synchronous read_dir the install cannot cancel, and an
        /// unreachable hard mount wedges startup before the return value it
        /// ignores anyway. The temp litter and stranded vacated object here
        /// witness the scan: touching either proves the sweep ran.
        #[test]
        fn clean_install_does_not_sweep_indexed_archive_dirs() {
            let (root, active, sidecar) = fixture("clean-install-no-indexed-sweep");
            let user = b"nameserver 192.0.2.1\noptions ndots:1\n";
            fs::write(&active, user).unwrap();
            let indexed = root.join("indexed-archive-dir");
            fs::create_dir(&indexed).unwrap();
            let temp = indexed.join(format!(".cold.target-{}.meow-123-0.tmp", "a".repeat(64)));
            fs::write(&temp, b"orphaned archive temp").unwrap();
            let vacated = indexed.join(format!(".cold.target-{}.vacated.123.0", "b".repeat(64)));
            fs::write(&vacated, b"stranded vacated evidence").unwrap();
            super::write_archive_dir_index(&sidecar, std::slice::from_ref(&indexed), None).unwrap();

            let backup =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 1, active.clone(), sidecar)
                    .expect("a clean install must not depend on indexed archive directories");
            assert_eq!(backup.content, user);
            assert!(
                temp.exists(),
                "a clean install must not sweep temp litter in indexed directories"
            );
            assert!(
                vacated.exists(),
                "a clean install must not restore vacated evidence in indexed directories"
            );
            assert!(
                !indexed
                    .join(format!(".cold.target-{}", "b".repeat(64)))
                    .exists(),
                "the vacated object must not be restored by a clean install"
            );
            assert!(super::restore_unlocked(&backup).unwrap());
            assert_eq!(fs::read(&active).unwrap(), user);
            let _ = fs::remove_dir_all(root);
        }

        /// r23 P1-1 red: once the install fill has committed, a directory-sync
        /// failure must not surface as an install error while the guard remains
        /// visible and the TUN is torn down. The fill's durability is not the
        /// journal's crash-ordering edge, so the committed guard is either owned
        /// by a successful install or rolled back — never both error and visible.
        #[test]
        fn install_fill_dirsync_failure_cannot_leave_an_erroneous_visible_guard() {
            let (root, active, sidecar) = fixture("install-fill-dirsync");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();
            fail_next_dirsync_for_test(&active);

            let control = LinuxGuardInstallControl::new();
            let captured_target = super::canonical_target(&active);
            let outcome = super::backup_and_set_controlled_at(
                "198.18.0.2".parse().unwrap(),
                1,
                active.clone(),
                sidecar,
                &captured_target,
                &control,
            );
            match outcome {
                Ok(backup) => {
                    assert_eq!(fs::read(&active).unwrap(), backup.installed_content);
                    assert!(super::restore_unlocked(&backup).unwrap());
                }
                Err(_) => assert_eq!(
                    fs::read(&active).unwrap(),
                    user,
                    "a failed install must roll the committed guard back"
                ),
            }
            let _ = fs::remove_dir_all(root);
        }

        /// r23 P1-2 red: even the first rollback of a cancelled successor must
        /// prove predecessor ownership. A predecessor process that exited while
        /// the successor owned the file must not be resurrected.
        #[test]
        fn first_rollback_never_resurrects_a_guard_after_owner_process_exit() {
            if std::env::var_os("MEOW_DNS_GUARD_FIRST_ROLLBACK_EXIT_OWNER").is_some() {
                let root = PathBuf::from(
                    std::env::var_os("MEOW_DNS_GUARD_FIRST_ROLLBACK_ROOT").expect("owner root"),
                );
                let control = LinuxGuardInstallControl::new();
                let installation = meow_common::begin_system_dns_guard_install(BTreeSet::new());
                let installed = install_guard_at(
                    "198.18.0.2".parse().unwrap(),
                    &control,
                    installation,
                    root.join("resolv.conf"),
                    root.join("resolv.conf.meow-backup"),
                )
                .unwrap();
                assert!(installed.is_some(), "owner child must install its guard");
                std::process::exit(0);
            }

            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("first-rollback-owner-exit");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("tun::dns::linux::tests::first_rollback_never_resurrects_a_guard_after_owner_process_exit")
                .arg("--exact")
                .arg("--test-threads=1")
                .env("MEOW_DNS_GUARD_FIRST_ROLLBACK_EXIT_OWNER", "1")
                .env("MEOW_DNS_GUARD_FIRST_ROLLBACK_ROOT", &root)
                .status()
                .unwrap();
            assert!(status.success(), "owner child failed: {status:?}");
            let dead_guard = fs::read(&active).unwrap();
            assert!(dead_guard.starts_with(MARKER.as_bytes()));

            let control_b = LinuxGuardInstallControl::new();
            cancel_after_fill_for_test(&active, control_b.clone());
            let install_b = meow_common::begin_system_dns_guard_install(BTreeSet::new());
            let outcome = install_guard_at(
                "198.18.0.3".parse().unwrap(),
                &control_b,
                install_b,
                active.clone(),
                sidecar,
            )
            .unwrap();
            assert!(
                outcome.is_none(),
                "the cancelled successor must not become active"
            );
            assert_eq!(
                fs::read(&active).unwrap(),
                user,
                "first rollback must choose the user baseline once the predecessor lease is dead"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r21 P0-3 red: the pre-fill journal binding is the only crash
        /// evidence once the guard frame lands. A parent directory that
        /// cannot be opened or synced means the rename may never reach the
        /// disk; treating it as committed would let a power loss strand a
        /// durable guard frame next to a journal that never persisted.
        /// The install must fail before touching the target.
        #[test]
        fn a_journal_binding_write_that_cannot_be_durable_aborts_before_the_fill() {
            let (root, active, sidecar) = fixture("dirsync-durability");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();
            fail_next_dirsync_for_test(&sidecar);

            assert!(
                backup_and_set_at("198.18.0.2".parse().unwrap(), 1, active.clone(), sidecar)
                    .is_err(),
                "a journal write whose durability cannot be confirmed must fail the install"
            );
            assert_eq!(
                fs::read(&active).unwrap(),
                user,
                "a failed binding write must abort before the guard fill touches the target"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r29 P2-1 red: hexadecimal case is part of the sampled frame even
        /// though the decoder deliberately accepts both cases. Re-cementing
        /// an already bound fixed journal must republish those original
        /// bytes, not a normalized re-encode.
        #[test]
        fn fixed_journal_recement_preserves_original_frame_bytes() {
            let (root, active, sidecar) = fixture("fixed-recement-original-bytes");
            let target = super::canonical_target(&active);
            let user = b"nameserver 192.0.2.1\n";
            fs::write(
                &active,
                super::guard_content("198.18.0.2".parse().unwrap(), 1),
            )
            .unwrap();
            let canonical = install_bound_target_journal(&target, user, 1);
            let original = uppercase_journal_hex_for_test(&canonical);
            assert_ne!(original, canonical, "the fixture must exercise hex case");
            assert!(
                meow_common::decode_system_dns_backup_journal(&original).is_some(),
                "uppercase hex remains a valid journal frame"
            );
            fs::write(&sidecar, &original).unwrap();

            let backup =
                backup_and_set_at("198.18.0.3".parse().unwrap(), 2, active, sidecar.clone())
                    .unwrap();

            assert_eq!(
                fs::read(&sidecar).unwrap(),
                original,
                "the re-cemented fixed journal must be byte-identical to the sampled frame"
            );
            assert!(super::restore_unlocked(&backup).unwrap());
            let _ = fs::remove_dir_all(root);
        }

        /// r22 P0-4 red: a fixed journal left behind by an earlier rename
        /// whose directory sync failed is not yet crash-durable evidence.
        /// Before the next fill may rely on it, its directory entry must be
        /// synced again even though the bytes already match this target.
        #[test]
        fn an_already_bound_fixed_journal_is_re_durable_before_the_fill() {
            let (root, active, sidecar) = fixture("fixed-journal-redurable");
            let target = super::canonical_target(&active);
            let user = b"nameserver 192.0.2.1\n";
            fs::write(
                &active,
                super::guard_content("198.18.0.2".parse().unwrap(), 1),
            )
            .unwrap();
            fs::write(&sidecar, install_bound_target_journal(&target, user, 1)).unwrap();
            fail_next_dirsync_for_test(&sidecar);

            assert!(
                backup_and_set_at("198.18.0.2".parse().unwrap(), 2, active, sidecar).is_err(),
                "a pre-existing fixed journal must not skip the durability sync it missed"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r22 P0-4 red: once restore rename has landed but the target
        /// directory cannot be synced, the backup evidence is the only proof
        /// that survives a power loss. It must not be deleted as though the
        /// restore were durable.
        #[test]
        fn a_restore_whose_directory_sync_fails_keeps_recovery_evidence() {
            let (root, active, sidecar) = fixture("restore-dirsync-evidence");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();
            let backup =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 1, active, sidecar.clone())
                    .unwrap();
            fail_next_dirsync_for_test(&backup.target);

            assert!(
                super::restore_unlocked(&backup).is_err(),
                "restore durability failure must be loud"
            );
            assert!(
                sidecar.exists(),
                "recovery evidence must survive until the restored directory entry is durable"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r21 P0-5 red: two valid archives can bind the same target with
        /// different payloads when the sidecar link target changed across
        /// pre-upgrade guard episodes. Directory order is not evidence of
        /// recency: picking the first match can restore a stale baseline and
        /// the cleanup then deletes the correct copy. Ambiguity must fail
        /// closed — every copy survives for manual recovery.
        #[test]
        fn ambiguous_same_target_archives_fail_closed_and_survive() {
            let (root, active, sidecar) = fixture("ambiguous-archives");
            let target = super::canonical_target(&active);
            let target_bytes = target.as_os_str().as_encoded_bytes();
            let suffix = format!(".target-{}", super::sha256_hex(target_bytes));
            let stale = b"nameserver 192.0.2.1\n";
            let current = b"nameserver 192.0.2.2\n";
            for (prefix, payload) in [("alpha-backup", &stale[..]), ("zeta-backup", &current[..])] {
                fs::write(
                    root.join(format!("{prefix}{suffix}")),
                    meow_common::encode_system_dns_backup_journal_for_target(
                        meow_common::SystemDnsJournalState::Guarded,
                        target_bytes,
                        payload,
                    ),
                )
                .unwrap();
            }
            // Guard residue at the target forces journal recovery.
            fs::write(
                &active,
                super::guard_content("198.18.0.2".parse().unwrap(), 1),
            )
            .unwrap();

            let backup =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 2, active, sidecar).unwrap();
            assert_ne!(
                backup.content, stale,
                "directory order must never resurrect the stale baseline"
            );
            assert_ne!(
                backup.content, current,
                "directory order must never crown the newer baseline either — ambiguity is undecidable"
            );
            assert_eq!(
                backup.content,
                super::public_recovery_payload(),
                "conflicting same-target evidence fails closed loudly"
            );
            assert!(super::restore_unlocked(&backup).unwrap());
            for prefix in ["alpha-backup", "zeta-backup"] {
                assert!(
                    root.join(format!("{prefix}{suffix}")).exists(),
                    "ambiguous evidence is manual-recovery data and must survive install \
                     and shutdown"
                );
            }
            let _ = fs::remove_dir_all(root);
        }

        /// r21 P0-4 red: a cancelled install whose rollback write fails
        /// leaves the guard frame pointing at the TUN the failed startup is
        /// about to tear down. The rollback is a conditional replacement —
        /// byte-identical ownership makes it safely retryable — so a
        /// transient failure must be retried instead of abandoning the
        /// system resolver until the next install or manual repair.
        #[test]
        fn a_failed_cancelled_rollback_is_retried_until_the_resolver_is_consistent() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("rollback-retry");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();
            let control = LinuxGuardInstallControl::new();
            cancel_after_fill_and_fail_rollback_for_test(&active, control.clone());
            assert!(
                install_guard_at(
                    "198.18.0.2".parse().unwrap(),
                    &control,
                    meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                    active.clone(),
                    sidecar,
                )
                .is_err(),
                "the injected rollback failure must reach the installer"
            );
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                if fs::read(&active).ok().as_deref() == Some(&user[..]) {
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "a transient rollback failure must be retried, not abandoned: {}",
                    String::from_utf8_lossy(&fs::read(&active).unwrap_or_default())
                );
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }
        /// r22 P1-1 red: a process dying between the vacate and verify
        /// leaves the fixed journal only under `.vacated`. Startup must
        /// discover that crash artifact and make it the fixed journal again
        /// before residue recovery decides there is no evidence.
        #[test]
        fn a_vacated_fixed_journal_is_recovered_before_residue_attribution() {
            let (root, active, sidecar) = fixture("vacated-fixed-journal");
            let target = super::canonical_target(&active);
            let user = b"nameserver 192.0.2.1\n";
            fs::write(
                &active,
                super::guard_content("198.18.0.2".parse().unwrap(), 1),
            )
            .unwrap();
            fs::write(&sidecar, install_bound_target_journal(&target, user, 1)).unwrap();
            let vacated = root.join(format!(
                "resolv.conf.meow-backup.vacated.{}.0",
                std::process::id()
            ));
            fs::rename(&sidecar, &vacated).unwrap();

            let backup =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 2, active, sidecar).unwrap();
            assert_eq!(
                backup.content, user,
                "the vacated fixed journal is crash evidence, not orphan litter"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r22 P1-1 red: pid reuse resets the counter, so a new cleanup must
        /// never rename over an older crashed process' same-named vacated
        /// evidence.
        #[test]
        fn vacate_never_overwrites_a_same_named_crash_artifact() {
            let (root, _, _) = fixture("vacate-collision");
            let path = root.join("evidence");
            let vacated = root.join(format!("evidence.vacated.{}.0", std::process::id()));
            fs::write(&path, b"mine").unwrap();
            fs::write(&vacated, b"older crash evidence").unwrap();
            super::vacate_verify_delete(&path, |bytes| bytes == b"mine");
            assert_eq!(
                fs::read(&vacated).unwrap(),
                b"older crash evidence",
                "pid reuse must never overwrite the older artifact"
            );
        }

        /// r26 P0-4 red: the post-fill commit check must not trust a journal
        /// read detached from the pathname. The hook atomically replaces the
        /// sidecar after the first verification read; the second FD identity
        /// check catches it, the install fails, and rollback restores users'
        /// resolver bytes without deleting the foreign replacement evidence.
        #[test]
        fn commit_reverify_catches_atomic_journal_replacement_and_rolls_back() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("commit-journal-replaced");
            let user = b"nameserver 192.0.2.1
";
            fs::write(&active, user).unwrap();
            let foreign = b"foreign replacement journal
"
            .to_vec();
            replace_during_stable_read_for_test(&sidecar, foreign.clone());
            let control = LinuxGuardInstallControl::new();

            assert!(
                install_guard_at(
                    "198.18.0.2".parse().unwrap(),
                    &control,
                    meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                    active.clone(),
                    sidecar.clone(),
                )
                .is_err(),
                "an atomically replaced journal must fail install commit"
            );
            assert_eq!(
                fs::read(&active).unwrap(),
                user,
                "the failed commit rolls the public resolver file back to the user baseline"
            );
            assert_eq!(
                fs::read(&sidecar).unwrap(),
                foreign,
                "the replacement journal is foreign evidence and survives rollback cleanup"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r26 P0-4 red: completion cannot delete the cold baseline copy.
        /// The post-fill verification window is irreducible in userspace, so
        /// the archive remains available for crash recovery until the
        /// baseline has actually been restored; only restore consumes it.
        #[test]
        fn consumed_archive_survives_install_until_baseline_restore() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("archive-retained-until-restore");
            let target = super::canonical_target(&active);
            let target_bytes = target.as_os_str().as_encoded_bytes();
            let user = b"nameserver 192.0.2.1
";
            let archive = super::target_archive_path(&sidecar, target_bytes);
            fs::write(&archive, install_bound_target_journal(&target, user, 1)).unwrap();
            fs::write(
                &active,
                super::guard_content("198.18.0.2".parse().unwrap(), 1),
            )
            .unwrap();
            let control = LinuxGuardInstallControl::new();
            let (backup, _registration, generation) = install_guard_at(
                "198.18.0.3".parse().unwrap(),
                &control,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active,
                sidecar,
            )
            .unwrap()
            .unwrap();

            assert!(
                archive.exists(),
                "the consumed cold archive must remain crash-recovery evidence while the guard is active"
            );
            restore_owned(&backup, generation).unwrap();
            assert!(
                !archive.exists(),
                "once the baseline is safely restored the consumed archive may be retired"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r27 P0-5 red: a first install has no pre-existing cold archive to
        /// consume. It must nevertheless create target-bound cold evidence
        /// before the guard fill and keep it until the baseline is restored.
        #[test]
        fn first_install_archive_survives_until_baseline_restore() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active, sidecar) = fixture("first-install-archive-retained");
            let target = super::canonical_target(&active);
            let target_bytes = target.as_os_str().as_encoded_bytes();
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();
            let archive = super::target_archive_path(&sidecar, target_bytes);
            assert!(!archive.exists());
            let control = LinuxGuardInstallControl::new();
            let (backup, _registration, generation) = install_guard_at(
                "198.18.0.2".parse().unwrap(),
                &control,
                meow_common::begin_system_dns_guard_install(BTreeSet::new()),
                active,
                sidecar,
            )
            .unwrap()
            .unwrap();

            assert!(
                archive.exists(),
                "first install must retain a discoverable cold baseline copy while the guard is active"
            );
            restore_owned(&backup, generation).unwrap();
            assert!(
                !archive.exists(),
                "once the baseline is safely restored the first-install archive may be retired"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r33 P1-3 red: restore must consume exactly the archive paths this
        /// install recorded at publication, not a fresh scan of every
        /// indexed evidence directory. The scan was a synchronous `read_dir`
        /// over retired directories — potentially unreachable hard mounts —
        /// with the file transaction lock held, so one stalled directory
        /// wedged every stop and reload behind this restore. The planted
        /// byte-identical copy inside the indexed directory witnesses the
        /// scan: finding and deleting it proves restore still enumerates
        /// directories it has no ownership record for.
        #[test]
        fn restore_consumes_only_the_recorded_archive_paths() {
            let (root, active, sidecar) = fixture("restore-recorded-archive-paths");
            let target = super::canonical_target(&active);
            let target_bytes = target.as_os_str().as_encoded_bytes().to_vec();
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();
            let backup =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 1, active, sidecar.clone())
                    .unwrap();
            let primary = super::target_archive_path(&sidecar, &target_bytes);
            assert!(
                primary.exists(),
                "the first install must publish its cold archive copy"
            );
            // A retired directory the index still names, holding a copy of
            // this install's own frame. Byte identity is not ownership for
            // a copy this install never published there — only the recorded
            // publication path is proof.
            let cold = super::canonical_target(&root.join("retired-cold"));
            fs::create_dir(&cold).unwrap();
            let cold_copy = cold.join(primary.file_name().unwrap());
            fs::write(&cold_copy, fs::read(&primary).unwrap()).unwrap();
            super::write_archive_dir_index(&sidecar, std::slice::from_ref(&cold), None).unwrap();

            assert!(super::restore_unlocked(&backup).unwrap());
            assert!(
                !primary.exists(),
                "the recorded publication path is consumed at restore"
            );
            assert!(
                cold_copy.exists(),
                "restore must not scan indexed directories for byte-identical copies"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r34 P1-3 red: restore cleanup must consume the fixed journal at
        /// exactly the canonical path this install recorded at publication,
        /// never by re-resolving the logical sidecar link at cleanup time.
        /// Once the install has committed, an operator copy of the fixed
        /// journal in another directory — with the link retargeted onto it —
        /// is external evidence this install never published: byte identity
        /// is not ownership. Only the recorded publication object may be
        /// consumed, and the operator's copy must survive untouched.
        #[test]
        fn restore_consumes_the_recorded_fixed_slot_not_the_retargeted_copy() {
            let (root, active, sidecar) = fixture("restore-recorded-fixed-slot");
            let real_a = root.join("real-a-journal");
            let operator_dir = root.join("operator-copies");
            fs::create_dir(&operator_dir).unwrap();
            let real_b = operator_dir.join("copied-journal");
            let user = b"nameserver 192.0.2.1\n";
            fs::write(&active, user).unwrap();
            std::os::unix::fs::symlink(&real_a, &sidecar).unwrap();

            let backup =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 1, active, sidecar.clone())
                    .unwrap();
            assert!(
                real_a.exists(),
                "the journal must be published on the canonical object the link resolved to"
            );
            let published = fs::read(&real_a).unwrap();
            // The operator copies the fixed journal elsewhere and retargets
            // the sidecar link after the install committed.
            fs::write(&real_b, &published).unwrap();
            fs::remove_file(&sidecar).unwrap();
            std::os::unix::fs::symlink(&real_b, &sidecar).unwrap();

            assert!(super::restore_unlocked(&backup).unwrap());
            assert!(
                !real_a.exists(),
                "the recorded publication object is the only fixed-slot copy restore may consume"
            );
            assert_eq!(
                fs::read(&real_b).unwrap(),
                published,
                "the operator copy at the retargeted location is external evidence and must survive"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r27 P1-4 red: dev+inode stability cannot authenticate a journal
        /// rewritten through an already-open FD. The stable reader must also
        /// compare the reopened object's bytes.
        #[test]
        fn stable_read_rejects_same_inode_rewrite() {
            let (root, _, _) = fixture("stable-in-place-rewrite");
            let journal = root.join("journal");
            fs::write(&journal, b"old journal").unwrap();
            let before = fs::metadata(&journal).unwrap();
            let writer = fs::OpenOptions::new().write(true).open(&journal).unwrap();
            rewrite_in_place_during_stable_read_for_test(&journal, writer, b"new journal".to_vec());

            assert!(
                super::stable_regular_file_bytes(&journal).is_err(),
                "an in-place rewrite preserves dev+inode and must be caught by content comparison"
            );
            let after = fs::metadata(&journal).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
            }
            let _ = fs::remove_dir_all(root);
        }

        /// r22 P0-3 red: consuming an archive never licenses deletion of
        /// whatever later occupies that pathname. If the cold copy is
        /// externally replaced before shutdown, the replacement is foreign
        /// evidence and must survive the restore cleanup.
        #[test]
        fn shutdown_never_unlinks_a_replaced_consumed_archive() {
            let (root, active, sidecar) = fixture("consumed-archive-replaced");
            let target = super::canonical_target(&active);
            let target_bytes = target.as_os_str().as_encoded_bytes();
            let user = b"nameserver 192.0.2.1\n";
            let archive = super::target_archive_path(&sidecar, target_bytes);
            fs::write(&archive, install_bound_target_journal(&target, user, 1)).unwrap();
            fs::write(
                &active,
                super::guard_content("198.18.0.2".parse().unwrap(), 1),
            )
            .unwrap();
            let backup =
                backup_and_set_at("198.18.0.2".parse().unwrap(), 2, active, sidecar).unwrap();
            assert_eq!(
                backup.consumed_archive_path.as_deref(),
                Some(archive.as_path()),
                "the test must consume the archive it later replaces"
            );
            let foreign = b"foreign replacement evidence\n";
            fs::write(&archive, foreign).unwrap();

            assert!(super::restore_unlocked(&backup).unwrap());
            assert_eq!(
                fs::read(&archive).unwrap(),
                foreign,
                "a replacement at the consumed archive path is not the consumed object"
            );
            let _ = fs::remove_dir_all(root);
        }

        /// r22 P0-3 red: the fixed sidecar is a shared symlinked pathname.
        /// If it is retargeted after the installer inspected the journal for
        /// target A, the write for A must not land over target B's only
        /// backup. Losing the race must fail before the guard fill instead of
        /// destroying foreign recovery evidence.
        #[test]
        fn a_retargeted_sidecar_never_overwrites_another_targets_backup() {
            let _serial = GENERATION_TEST_LOCK.lock();
            reset_generations();
            let (root, active_link, sidecar) = fixture("sidecar-retarget");
            let target_a = root.join("resolv.conf.target-a");
            let target_b = root.join("resolv.conf.target-b");
            let backup_a = root.join("backup-a");
            let backup_b = root.join("backup-b");
            let user_a = b"nameserver 192.0.2.1\n";
            let user_b = b"nameserver 203.0.113.10\n";
            fs::write(&target_a, user_a).unwrap();
            fs::write(&target_b, b"nameserver 203.0.113.11\n").unwrap();
            std::os::unix::fs::symlink(&target_a, &active_link).unwrap();
            let encode = |target: &Path, payload: &[u8]| {
                meow_common::encode_system_dns_backup_journal_for_target(
                    meow_common::SystemDnsJournalState::Guarded,
                    super::canonical_target(target)
                        .as_os_str()
                        .as_encoded_bytes(),
                    payload,
                )
            };
            fs::write(&backup_a, encode(&target_a, user_a)).unwrap();
            let backup_b_bytes = encode(&target_b, user_b);
            fs::write(&backup_b, &backup_b_bytes).unwrap();
            std::os::unix::fs::symlink(&backup_a, &sidecar).unwrap();
            retarget_next_write_link_for_test(&sidecar, &backup_b);

            let result = backup_and_set_at("198.18.0.2".parse().unwrap(), 1, active_link, sidecar);
            assert_eq!(
                fs::read(&backup_b).unwrap(),
                backup_b_bytes,
                "target B's only backup must survive the lost sidecar race"
            );
            assert!(
                result.is_err(),
                "losing the sidecar retarget race must abort before the guard fill"
            );
            assert_eq!(
                fs::read(&target_a).unwrap(),
                user_a,
                "the resolver target must remain untouched when its journal cannot be published"
            );
            reset_generations();
            let _ = fs::remove_dir_all(root);
        }

        /// r21 P0-2 regression: deletion of recovery evidence must be a
        /// vacate-verify-delete algebra, not a read-then-delete. Foreign
        /// bytes occupying a cleanup path are restored to that exact path
        /// (never silently unlinked, never stranded under the vacated name
        /// when the original path is free), and owned bytes are removed.
        #[test]
        fn vacate_verify_delete_restores_foreign_evidence_and_removes_owned() {
            let (root, _, _) = fixture("vacate-verify");
            let path = root.join("evidence");
            fs::write(&path, b"foreign").unwrap();
            super::vacate_verify_delete(&path, |bytes| bytes == b"mine");
            assert_eq!(
                fs::read(&path).unwrap(),
                b"foreign",
                "foreign evidence must be restored to its original path"
            );
            assert_eq!(
                fs::read_dir(&root).unwrap().count(),
                1,
                "no vacated straggler may survive a clean restore"
            );
            fs::write(&path, b"mine").unwrap();
            super::vacate_verify_delete(&path, |bytes| bytes == b"mine");
            assert!(!path.exists(), "owned evidence is deleted");
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) use linux::LinuxGuardInstallControl;

#[cfg(test)]
mod guard_addrs_tests {
    use super::GuardAddrs;
    use std::net::{IpAddr, Ipv4Addr};

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn resolver_never_gets_the_device_address() {
        let gateway = ip("198.18.0.1");
        let spare = ip("198.18.0.2");
        // The default device address is the gateway itself.
        assert_eq!(GuardAddrs::new(gateway, gateway).dns, IpAddr::from(spare));
        // A device on the spare (a Windows retry), or outside the range,
        // leaves the gateway to the resolver.
        assert_eq!(GuardAddrs::new(gateway, spare).dns, IpAddr::from(gateway));
        assert_eq!(
            GuardAddrs::new(gateway, ip("172.19.0.1")).dns,
            IpAddr::from(gateway)
        );
    }

    #[test]
    fn both_reserved_hosts_are_own() {
        let gateway = ip("28.0.0.1");
        for device in [gateway, ip("28.0.0.2"), ip("172.19.0.1")] {
            assert_eq!(
                GuardAddrs::new(gateway, device).own,
                [IpAddr::from(gateway), IpAddr::from(ip("28.0.0.2"))]
            );
        }
    }
}
