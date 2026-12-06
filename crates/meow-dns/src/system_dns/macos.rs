//! macOS primary-service DNS discovery.

use std::net::{IpAddr, Ipv4Addr};
use std::ptr;
use std::sync::Arc;
use std::time::Duration;

use core_foundation::base::TCFType;
use core_foundation::string::CFString;
use core_foundation_sys::array::{CFArrayGetCount, CFArrayGetTypeID, CFArrayGetValueAtIndex};
use core_foundation_sys::base::{CFGetTypeID, CFRelease, CFTypeRef};
use core_foundation_sys::data::{CFDataGetBytePtr, CFDataGetLength, CFDataGetTypeID, CFDataRef};
use core_foundation_sys::date::{CFAbsoluteTimeGetCurrent, CFDateGetTypeID};
use core_foundation_sys::dictionary::{
    CFDictionaryGetTypeID, CFDictionaryGetValue, CFDictionaryRef,
};
use core_foundation_sys::string::{CFStringGetTypeID, CFStringRef};
use system_configuration_sys::dynamic_store::{
    SCDynamicStoreCopyValue, SCDynamicStoreCreate, SCDynamicStoreRef,
};
use system_configuration_sys::network_configuration::{
    SCNetworkServiceCopyAll, SCNetworkServiceGetName, SCNetworkServiceGetServiceID,
};
use system_configuration_sys::preferences::SCPreferencesCreate;
use system_configuration_sys::schema_definitions::{
    kSCDynamicStorePropNetPrimaryService, kSCPropNetDNSServerAddresses,
};

use super::{parse_server_token, SystemDnsBackend, SystemDnsError, SystemDnsRead, SystemDnsServer};

#[allow(non_snake_case)]
#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCDynamicStoreCopyDHCPInfo(
        store: SCDynamicStoreRef,
        service_id: CFStringRef,
    ) -> CFDictionaryRef;
    fn DHCPInfoGetOptionData(info: CFDictionaryRef, code: u8) -> CFDataRef;
    fn DHCPInfoGetLeaseExpirationTime(
        info: CFDictionaryRef,
    ) -> core_foundation_sys::date::CFDateRef;
}

pub(crate) struct MacosBackend;

impl SystemDnsBackend for MacosBackend {
    fn discover(
        &self,
        state: &meow_common::SystemDnsStateSnapshot,
    ) -> Result<SystemDnsRead, SystemDnsError> {
        unsafe { discover_macos(state) }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MacosSourceChoice {
    Backup(Vec<IpAddr>),
    Static(Vec<SystemDnsServer>),
    Dhcp,
}

fn survives_shared_filter(
    servers: &[SystemDnsServer],
    state: &meow_common::SystemDnsStateSnapshot,
) -> bool {
    !servers.is_empty()
        && super::filter_endpoints(
            &SystemDnsRead {
                servers: servers.to_vec(),
                lease_valid_for: None,
            },
            state,
        )
        .is_ok()
}

fn choose_macos_source(
    state: &meow_common::SystemDnsStateSnapshot,
    service_id: &str,
    service_name: Option<&str>,
    display_name_unique: bool,
    manual: Option<Vec<SystemDnsServer>>,
    effective: Option<Vec<SystemDnsServer>>,
) -> MacosSourceChoice {
    // The stable service UUID is not made ambiguous by a duplicate display
    // name. Consume UUID-keyed coverage/backup first; only state that would
    // have to be attributed by name falls under the conservative DHCP branch.
    if state.guard_covered_services.contains(service_id) {
        return match state.guard_backups.get(&Some(service_id.to_string())) {
            Some(servers) if !servers.is_empty() => MacosSourceChoice::Backup(servers.clone()),
            // An empty or absent backup under positive coverage means the
            // service was automatic before the override.
            _ => MacosSourceChoice::Dhcp,
        };
    }

    // Duplicate display names are conservative only when this display name
    // carries state that would have to be attributed by name. A different
    // service's UUID-keyed coverage says nothing about this primary UUID:
    // its Setup/State planes are still service-confirmed and must be read
    // before DHCP. Once the colliding name itself is covered or has a
    // name-keyed backup, either same-named service could own that state, so
    // only the UUID-keyed DHCP lease remains safe.
    let name_keyed_state = service_name.is_some_and(|name| {
        state.guard_covered_services.contains(name)
            || state
                .guard_backups
                .contains_key(&Some(name.to_string()))
    });
    if state.guard_active && !display_name_unique && name_keyed_state {
        return MacosSourceChoice::Dhcp;
    }

    let name_key = if display_name_unique {
        service_name.map(str::to_string)
    } else {
        None
    };
    let covered = name_key
        .as_ref()
        .is_some_and(|name| state.guard_covered_services.contains(name));
    if covered {
        let backup = state
            .guard_backups
            .get(&Some(service_id.to_string()))
            .or_else(|| {
                name_key
                    .as_ref()
                    .and_then(|name| state.guard_backups.get(&Some(name.clone())))
            });
        return match backup {
            Some(servers) if !servers.is_empty() => MacosSourceChoice::Backup(servers.clone()),
            // An empty backup is positive evidence that the service used
            // automatic DNS before the override, not missing data.
            _ => MacosSourceChoice::Dhcp,
        };
    }

    if let Some(manual) = manual.filter(|servers| survives_shared_filter(servers, state)) {
        return MacosSourceChoice::Static(manual);
    }
    if let Some(effective) = effective.filter(|servers| survives_shared_filter(servers, state)) {
        return MacosSourceChoice::Static(effective);
    }
    MacosSourceChoice::Dhcp
}

unsafe fn discover_macos(
    state: &meow_common::SystemDnsStateSnapshot,
) -> Result<SystemDnsRead, SystemDnsError> {
    let store = create_store()?;
    let _store_owner = OwnedStore(store);
    let service_id = unsafe { primary_service_id(store) }.ok_or_else(|| {
        SystemDnsError::Empty(Arc::from(
            "no primary network service in global IPv4/IPv6 state",
        ))
    })?;
    let mapping = unsafe { service_names_by_id() };
    let service_name = mapping
        .iter()
        .find_map(|(id, name)| (id == &service_id).then_some(name.clone()));
    let display_name_unique = service_name
        .as_ref()
        .is_some_and(|selected| mapping.iter().filter(|(_, name)| name == selected).count() == 1);
    // Prefer the stable service UUID published by DnsGuard. A display-name
    // backup is only unambiguous when that display name is unique in the
    // same SystemConfiguration snapshot; otherwise this service is treated
    // as automatic and only its service-ID-keyed DHCP lease may be used.
    let manual = unsafe { service_dns_servers(store, &service_id, "Setup") };
    let effective = unsafe { service_dns_servers(store, &service_id, "State") };
    let choice = choose_macos_source(
        state,
        &service_id,
        service_name.as_deref(),
        display_name_unique,
        manual,
        effective,
    );
    let result = match choice {
        MacosSourceChoice::Backup(backup) => Ok(SystemDnsRead {
            servers: backup.into_iter().map(SystemDnsServer::new).collect(),
            lease_valid_for: None,
        }),
        MacosSourceChoice::Static(servers) => Ok(SystemDnsRead {
            servers,
            lease_valid_for: None,
        }),
        MacosSourceChoice::Dhcp => unsafe { dhcp_option6(store, &service_id) },
    };

    // The service selection and the source read are not one atomic
    // SystemConfiguration transaction. Re-sample the primary service and
    // discard a straddling read rather than mixing two networks.
    if result.is_ok()
        && unsafe { primary_service_id(store) }.as_deref() != Some(service_id.as_str())
    {
        return Err(SystemDnsError::Read(Arc::from(
            "primary network service changed during discovery",
        )));
    }
    result
}

unsafe fn create_store() -> Result<SCDynamicStoreRef, SystemDnsError> {
    let name = CFString::new("meow-system-dns");
    let store = unsafe {
        SCDynamicStoreCreate(
            ptr::null(),
            name.as_concrete_TypeRef(),
            None,
            ptr::null_mut(),
        )
    };
    if store.is_null() {
        Err(SystemDnsError::Read(Arc::from(
            "SCDynamicStoreCreate returned null",
        )))
    } else {
        Ok(store)
    }
}

struct OwnedStore(SCDynamicStoreRef);
impl Drop for OwnedStore {
    fn drop(&mut self) {
        unsafe { CFRelease(self.0 as CFTypeRef) };
    }
}

unsafe fn primary_service_id(store: SCDynamicStoreRef) -> Option<String> {
    for scope in ["IPv4", "IPv6"] {
        let key = CFString::new(&format!("State:/Network/Global/{scope}"));
        let value = unsafe { SCDynamicStoreCopyValue(store, key.as_concrete_TypeRef()) };
        if value.is_null() {
            continue;
        }
        let service = unsafe {
            let dict = value as CFDictionaryRef;
            let out = if CFGetTypeID(value as CFTypeRef) == CFDictionaryGetTypeID() {
                let raw = CFDictionaryGetValue(
                    dict,
                    kSCDynamicStorePropNetPrimaryService as *const core::ffi::c_void,
                );
                cfstring_to_string(raw as CFStringRef)
            } else {
                None
            };
            CFRelease(value as CFTypeRef);
            out
        };
        if service.as_deref().is_some_and(|s| !s.is_empty()) {
            return service;
        }
    }
    None
}

fn cfstring_to_string(raw: CFStringRef) -> Option<String> {
    if raw.is_null() || unsafe { CFGetTypeID(raw as CFTypeRef) } != unsafe { CFStringGetTypeID() } {
        return None;
    }
    let value = unsafe { CFString::wrap_under_get_rule(raw) };
    Some(value.to_string())
}

unsafe fn copy_dictionary(store: SCDynamicStoreRef, key: &str) -> Option<CFDictionaryRef> {
    let key = CFString::new(key);
    let value = unsafe { SCDynamicStoreCopyValue(store, key.as_concrete_TypeRef()) };
    if value.is_null() {
        return None;
    }
    if unsafe { CFGetTypeID(value as CFTypeRef) } != unsafe { CFDictionaryGetTypeID() } {
        unsafe { CFRelease(value as CFTypeRef) };
        return None;
    }
    Some(value as CFDictionaryRef)
}

unsafe fn service_dns_servers(
    store: SCDynamicStoreRef,
    service_id: &str,
    plane: &str,
) -> Option<Vec<SystemDnsServer>> {
    let dict =
        unsafe { copy_dictionary(store, &format!("{plane}:/Network/Service/{service_id}/DNS")) }?;
    let raw = unsafe {
        CFDictionaryGetValue(
            dict,
            kSCPropNetDNSServerAddresses as *const core::ffi::c_void,
        )
    };
    let servers = unsafe { cfstring_array(raw as core_foundation_sys::array::CFArrayRef) }
        .into_iter()
        .filter_map(|token| parse_server_token(&token).flatten())
        .collect();
    unsafe { CFRelease(dict as CFTypeRef) };
    Some(servers)
}

unsafe fn cfstring_array(raw: core_foundation_sys::array::CFArrayRef) -> Vec<String> {
    if raw.is_null() || unsafe { CFGetTypeID(raw as CFTypeRef) } != unsafe { CFArrayGetTypeID() } {
        return Vec::new();
    }
    let count = unsafe { CFArrayGetCount(raw) };
    let mut out = Vec::new();
    for index in 0..count {
        let item = unsafe { CFArrayGetValueAtIndex(raw, index) } as CFStringRef;
        if let Some(value) = cfstring_to_string(item) {
            out.push(value);
        }
    }
    out
}

unsafe fn service_names_by_id() -> Vec<(String, String)> {
    let app = CFString::new("meow-system-dns");
    let prefs = unsafe { SCPreferencesCreate(ptr::null(), app.as_concrete_TypeRef(), ptr::null()) };
    if prefs.is_null() {
        return Vec::new();
    }
    let services = unsafe { SCNetworkServiceCopyAll(prefs) };
    let mut out = Vec::new();
    if !services.is_null() {
        let count = unsafe { CFArrayGetCount(services) };
        for index in 0..count {
            let service = unsafe { CFArrayGetValueAtIndex(services, index) };
            let id = cfstring_to_string(unsafe { SCNetworkServiceGetServiceID(service as _) });
            let name = cfstring_to_string(unsafe { SCNetworkServiceGetName(service as _) });
            if let (Some(id), Some(name)) = (id, name) {
                out.push((id, name));
            }
        }
        unsafe { CFRelease(services as CFTypeRef) };
    }
    unsafe { CFRelease(prefs as CFTypeRef) };
    out
}

pub(crate) fn decode_dhcp_option6(data: &[u8]) -> Result<Vec<SystemDnsServer>, SystemDnsError> {
    if data.is_empty() || !data.len().is_multiple_of(4) {
        return Err(SystemDnsError::Empty(Arc::from(
            "DHCP option 6 is missing, empty, or not a multiple of four bytes",
        )));
    }
    Ok(data
        .as_chunks::<4>()
        .0
        .iter()
        .map(|chunk| {
            SystemDnsServer::new(IpAddr::V4(Ipv4Addr::new(
                chunk[0], chunk[1], chunk[2], chunk[3],
            )))
        })
        .collect())
}

unsafe fn dhcp_option6(
    store: SCDynamicStoreRef,
    service_id: &str,
) -> Result<SystemDnsRead, SystemDnsError> {
    let service = CFString::new(service_id);
    let info = unsafe { SCDynamicStoreCopyDHCPInfo(store, service.as_concrete_TypeRef()) };
    if info.is_null() {
        return Err(SystemDnsError::Empty(Arc::from(
            "primary service has no DHCPv4 information",
        )));
    }
    if unsafe { CFGetTypeID(info as CFTypeRef) } != unsafe { CFDictionaryGetTypeID() } {
        unsafe { CFRelease(info as CFTypeRef) };
        return Err(SystemDnsError::Empty(Arc::from(
            "primary service DHCP information has an unexpected CoreFoundation type",
        )));
    }
    let result = unsafe {
        let expiration = DHCPInfoGetLeaseExpirationTime(info);
        let lease_valid_for =
            if !expiration.is_null() && CFGetTypeID(expiration as CFTypeRef) == CFDateGetTypeID() {
                let expires = core_foundation_sys::date::CFDateGetAbsoluteTime(expiration);
                let remaining = expires - CFAbsoluteTimeGetCurrent();
                if remaining <= 0.0 {
                    None
                } else {
                    Some(Duration::from_secs_f64(remaining))
                }
            } else {
                Some(super::SUCCESS_TTL)
            };
        let result = match lease_valid_for {
            None => Err(SystemDnsError::Empty(Arc::from(
                "primary service DHCP lease is expired",
            ))),
            Some(lease_valid_for) => {
                let data = DHCPInfoGetOptionData(info, 6);
                if data.is_null() {
                    Err(SystemDnsError::Empty(Arc::from(
                        "primary service DHCP lease has no option 6",
                    )))
                } else if CFGetTypeID(data as CFTypeRef) != CFDataGetTypeID() {
                    Err(SystemDnsError::Empty(Arc::from(
                        "primary service DHCP option 6 has an unexpected CoreFoundation type",
                    )))
                } else {
                    let len = CFDataGetLength(data);
                    let bytes = if len > 0 {
                        std::slice::from_raw_parts(CFDataGetBytePtr(data), len as usize)
                    } else {
                        &[]
                    };
                    decode_dhcp_option6(bytes).map(|servers| SystemDnsRead {
                        servers,
                        lease_valid_for: Some(lease_valid_for),
                    })
                }
            }
        };
        CFRelease(info as CFTypeRef);
        result
    };
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(text: &str) -> SystemDnsServer {
        SystemDnsServer::new(text.parse().unwrap())
    }

    #[test]
    fn uncovered_primary_service_uses_manual_dns_even_when_another_guard_exists() {
        let mut state = meow_common::system_dns_state_snapshot();
        state.guard_active = true;
        state
            .guard_covered_services
            .insert("OTHER-SERVICE".to_string());
        let choice = choose_macos_source(
            &state,
            "PRIMARY-ID",
            Some("Wi-Fi"),
            true,
            Some(vec![server("192.0.2.10")]),
            None,
        );
        assert_eq!(
            choice,
            MacosSourceChoice::Static(vec![server("192.0.2.10")])
        );
    }

    #[test]
    fn covered_empty_backup_means_automatic_service_uses_dhcp() {
        let mut state = meow_common::system_dns_state_snapshot();
        state.guard_active = true;
        state
            .guard_covered_services
            .insert("PRIMARY-ID".to_string());
        state
            .guard_backups
            .insert(Some("PRIMARY-ID".to_string()), Vec::new());
        let choice = choose_macos_source(
            &state,
            "PRIMARY-ID",
            Some("Wi-Fi"),
            true,
            Some(vec![server("198.18.0.2")]),
            None,
        );
        assert_eq!(choice, MacosSourceChoice::Dhcp);
    }

    #[test]
    fn filtered_guard_residue_does_not_block_effective_or_dhcp_sources() {
        let mut state = meow_common::system_dns_state_snapshot();
        state
            .guard_injected_ips
            .insert("198.18.0.2".parse().unwrap());
        let choice = choose_macos_source(
            &state,
            "PRIMARY-ID",
            Some("Wi-Fi"),
            true,
            Some(vec![server("198.18.0.2")]),
            Some(vec![server("192.0.2.11")]),
        );
        assert_eq!(
            choice,
            MacosSourceChoice::Static(vec![server("192.0.2.11")])
        );
    }

    #[test]
    fn duplicate_display_names_fall_back_only_to_service_keyed_dhcp() {
        let mut state = meow_common::system_dns_state_snapshot();
        state.guard_active = true;
        state.guard_backups.insert(
            Some("Wi-Fi".to_string()),
            vec!["192.0.2.12".parse().unwrap()],
        );
        state
            .guard_covered_services
            .insert("Wi-Fi".to_string());
        let choice = choose_macos_source(
            &state,
            "PRIMARY-ID",
            Some("Wi-Fi"),
            false,
            Some(vec![server("192.0.2.13")]),
            None,
        );
        assert_eq!(choice, MacosSourceChoice::Dhcp);
    }

    /// A same-named replacement has a fresh stable UUID. Until that UUID is
    /// covered, its Setup-plane manual DNS is attributable directly by the
    /// primary service ID: coverage of some other service must not send this
    /// service into the name-conservative DHCP branch.
    #[test]
    fn duplicate_display_names_keep_uncovered_uuid_manual_dns() {
        let mut state = meow_common::system_dns_state_snapshot();
        state.guard_active = true;
        state
            .guard_covered_services
            .insert("OLD-SERVICE-UUID".to_string());
        state.guard_backups.insert(
            Some("OLD-SERVICE-UUID".to_string()),
            vec!["192.0.2.12".parse().unwrap()],
        );
        let choice = choose_macos_source(
            &state,
            "REPLACEMENT-UUID",
            Some("Wi-Fi"),
            false,
            Some(vec![server("192.0.2.13")]),
            None,
        );
        assert_eq!(
            choice,
            MacosSourceChoice::Static(vec![server("192.0.2.13")]),
            "an uncovered primary UUID's manual DNS must not be discarded merely because another guard exists"
        );
    }

    /// Duplicate display names make only name-keyed state ambiguous. They do
    /// not erase the primary service's stable UUID: when coverage and a
    /// non-empty manual backup were both published for that UUID, the backup
    /// is already service-confirmed and must win before the conservative
    /// DHCP-only branch is considered.
    #[test]
    fn duplicate_display_names_still_use_uuid_confirmed_backup() {
        let mut state = meow_common::system_dns_state_snapshot();
        state.guard_active = true;
        state
            .guard_covered_services
            .insert("PRIMARY-ID".to_string());
        state.guard_backups.insert(
            Some("PRIMARY-ID".to_string()),
            vec!["192.0.2.14".parse().unwrap()],
        );
        let choice = choose_macos_source(
            &state,
            "PRIMARY-ID",
            Some("Wi-Fi"),
            false,
            Some(vec![server("198.18.0.2")]),
            None,
        );
        assert_eq!(
            choice,
            MacosSourceChoice::Backup(vec!["192.0.2.14".parse().unwrap()])
        );
    }

    #[test]
    fn option6_decodes_multiple_addresses_in_order() {
        let servers = decode_dhcp_option6(&[192, 0, 2, 1, 192, 0, 2, 2]).unwrap();
        assert_eq!(
            servers,
            vec![
                SystemDnsServer::new("192.0.2.1".parse().unwrap()),
                SystemDnsServer::new("192.0.2.2".parse().unwrap())
            ]
        );
    }

    /// Exercise the real read-only SystemConfiguration/DHCP path on macOS
    /// CI hosts. Both an endpoint list and a documented unavailable result
    /// are acceptable — the host may have no primary DHCP lease — but the
    /// FFI boundary must complete without panicking or crashing.
    #[test]
    fn real_backend_discovery_is_read_only_and_bounded() {
        let result = MacosBackend.discover(&meow_common::SystemDnsStateSnapshot::default());
        if let Ok(read) = &result {
            assert!(!read.servers.is_empty());
        }
    }

    #[test]
    fn option6_rejects_non_multiple_of_four() {
        for data in [&[][..], &[192][..], &[192, 0, 2, 1, 8][..]] {
            assert!(decode_dhcp_option6(data).is_err());
        }
    }
}
