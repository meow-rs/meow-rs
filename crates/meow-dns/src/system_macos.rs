//! macOS primary-service DNS discovery (SystemConfiguration + DHCP Option 6).
//!
//! Reading `/etc/resolv.conf` alone fails on macOS when TUN `dns-hijack` has
//! overwritten the active network service's DNS servers (for example on
//! captive-portal Wi-Fi before authentication, issue #1071). Querying the
//! primary service's Setup/State DNS planes and falling back to its DHCPv4
//! Option 6 lease returns the pre-hijack resolver directly.

#[cfg(any(target_os = "macos", test))]
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(target_os = "macos")]
use std::time::Duration;

#[cfg(target_os = "macos")]
pub(crate) const MACOS_CACHE_TTL: Duration = Duration::from_secs(30);

/// Decode DHCPv4 Option 6 (Domain Name Server) wire bytes into port-53
/// socket addresses. Option 6 carries a non-empty sequence of 4-byte IPv4
/// addresses; malformed or empty payloads return an empty list.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn decode_dhcp_option6(data: &[u8]) -> Vec<SocketAddr> {
    if data.is_empty() || !data.len().is_multiple_of(4) {
        return Vec::new();
    }
    let mut servers = Vec::with_capacity(data.len() / 4);
    for chunk in data.as_chunks::<4>().0 {
        let ip = IpAddr::V4(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]));
        if !ip.is_unspecified() {
            let addr = SocketAddr::new(ip, 53);
            if !servers.contains(&addr) {
                servers.push(addr);
            }
        }
    }
    servers
}

/// Filter out unspecified addresses and any addresses currently owned by
/// meow's TUN DNS guard, preserving order and deduplicating.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn filter_macos_servers(
    candidates: Vec<SocketAddr>,
    excluded_ips: &[IpAddr],
) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for addr in candidates {
        let ip = addr.ip();
        if ip.is_unspecified() || excluded_ips.contains(&ip) {
            continue;
        }
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    out
}

/// Select macOS primary-service DNS servers in priority order:
/// 1. Explicit manual (`Setup:`) DNS if it survives exclusion filtering.
/// 2. Active (`State:`) DNS if it survives exclusion filtering.
/// 3. DHCPv4 Option 6 servers (captive-portal / TUN dns-guard fallback).
#[cfg(any(target_os = "macos", test))]
pub(crate) fn choose_macos_servers(
    setup: Vec<SocketAddr>,
    state: Vec<SocketAddr>,
    dhcp: Vec<SocketAddr>,
    excluded_ips: &[IpAddr],
) -> (Vec<SocketAddr>, bool) {
    let setup = filter_macos_servers(setup, excluded_ips);
    if !setup.is_empty() {
        return (setup, false);
    }
    let state = filter_macos_servers(state, excluded_ips);
    if !state.is_empty() {
        return (state, false);
    }
    let dhcp = filter_macos_servers(dhcp, excluded_ips);
    let from_dhcp = !dhcp.is_empty();
    (dhcp, from_dhcp)
}

#[cfg(target_os = "macos")]
pub(crate) enum MacosDiscovery {
    Found(crate::system::PlatformScan),
    /// Primary service changed mid-scan; fail closed without caching.
    Transient,
    /// No primary-service DNS found; caller may fall back to `/etc/resolv.conf`.
    Empty,
}

#[cfg(target_os = "macos")]
mod native {
    use std::ptr;
    use std::time::Duration;

    use core_foundation::base::TCFType;
    use core_foundation::string::CFString;
    use core_foundation_sys::array::{
        CFArrayGetCount, CFArrayGetTypeID, CFArrayGetValueAtIndex, CFArrayRef,
    };
    use core_foundation_sys::base::{CFGetTypeID, CFRelease, CFTypeRef};
    use core_foundation_sys::data::{
        CFDataGetBytePtr, CFDataGetLength, CFDataGetTypeID, CFDataRef,
    };
    use core_foundation_sys::date::{
        CFAbsoluteTimeGetCurrent, CFDateGetAbsoluteTime, CFDateGetTypeID, CFDateRef,
    };
    use core_foundation_sys::dictionary::{
        CFDictionaryGetTypeID, CFDictionaryGetValue, CFDictionaryRef,
    };
    use core_foundation_sys::string::{CFStringGetTypeID, CFStringRef};
    use system_configuration_sys::dynamic_store::{
        SCDynamicStoreCopyValue, SCDynamicStoreCreate, SCDynamicStoreRef,
    };
    use system_configuration_sys::schema_definitions::{
        kSCDynamicStorePropNetPrimaryService, kSCPropNetDNSServerAddresses,
    };

    use super::{choose_macos_servers, decode_dhcp_option6, MacosDiscovery, MACOS_CACHE_TTL};
    use crate::system::{parse_nameserver_token, PlatformScan};

    #[allow(non_snake_case)]
    #[link(name = "SystemConfiguration", kind = "framework")]
    unsafe extern "C" {
        fn SCDynamicStoreCopyDHCPInfo(
            store: SCDynamicStoreRef,
            service_id: CFStringRef,
        ) -> CFDictionaryRef;
        fn DHCPInfoGetOptionData(info: CFDictionaryRef, code: u8) -> CFDataRef;
        fn DHCPInfoGetLeaseExpirationTime(info: CFDictionaryRef) -> CFDateRef;
    }

    struct OwnedStore(SCDynamicStoreRef);

    impl Drop for OwnedStore {
        fn drop(&mut self) {
            unsafe { CFRelease(self.0 as CFTypeRef) };
        }
    }

    pub(crate) fn discover(excluded_ips: &[std::net::IpAddr]) -> MacosDiscovery {
        // SAFETY: CoreFoundation / SystemConfiguration objects are checked for
        // null and runtime type ID before dereferencing, and released before
        // returning.
        unsafe { discover_inner(excluded_ips) }
    }

    unsafe fn discover_inner(excluded_ips: &[std::net::IpAddr]) -> MacosDiscovery {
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
            return MacosDiscovery::Empty;
        }
        let _owner = OwnedStore(store);

        let Some(service_id) = (unsafe { primary_service_id(store) }) else {
            return MacosDiscovery::Empty;
        };
        let setup = unsafe { service_dns_servers(store, &service_id, "Setup") };
        let state = unsafe { service_dns_servers(store, &service_id, "State") };
        let (dhcp, lease_ttl) = unsafe { dhcp_option6(store, &service_id) };

        // Re-check primary service to avoid mixing two networks across a
        // handoff mid-discovery.
        if unsafe { primary_service_id(store) }.as_deref() != Some(service_id.as_str()) {
            return MacosDiscovery::Transient;
        }

        let (servers, from_dhcp) = choose_macos_servers(setup, state, dhcp, excluded_ips);
        if servers.is_empty() {
            return MacosDiscovery::Empty;
        }
        let ttl = if from_dhcp {
            lease_ttl.map_or(MACOS_CACHE_TTL, |rem| rem.min(MACOS_CACHE_TTL))
        } else {
            MACOS_CACHE_TTL
        };
        MacosDiscovery::Found(PlatformScan {
            servers,
            fail_closed: false,
            ttl,
        })
    }

    unsafe fn primary_service_id(store: SCDynamicStoreRef) -> Option<String> {
        for scope in ["IPv4", "IPv6"] {
            let key = CFString::new(&format!("State:/Network/Global/{scope}"));
            let value = unsafe { SCDynamicStoreCopyValue(store, key.as_concrete_TypeRef()) };
            if value.is_null() {
                continue;
            }
            let service = unsafe {
                let out = if CFGetTypeID(value as CFTypeRef) == CFDictionaryGetTypeID() {
                    let raw = CFDictionaryGetValue(
                        value as CFDictionaryRef,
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
        if raw.is_null()
            || unsafe { CFGetTypeID(raw as CFTypeRef) } != unsafe { CFStringGetTypeID() }
        {
            return None;
        }
        Some(unsafe { CFString::wrap_under_get_rule(raw) }.to_string())
    }

    unsafe fn service_dns_servers(
        store: SCDynamicStoreRef,
        service_id: &str,
        plane: &str,
    ) -> Vec<std::net::SocketAddr> {
        let key = CFString::new(&format!("{plane}:/Network/Service/{service_id}/DNS"));
        let value = unsafe { SCDynamicStoreCopyValue(store, key.as_concrete_TypeRef()) };
        if value.is_null() {
            return Vec::new();
        }
        if unsafe { CFGetTypeID(value as CFTypeRef) } != unsafe { CFDictionaryGetTypeID() } {
            unsafe { CFRelease(value as CFTypeRef) };
            return Vec::new();
        }
        let raw = unsafe {
            CFDictionaryGetValue(
                value as CFDictionaryRef,
                kSCPropNetDNSServerAddresses as *const core::ffi::c_void,
            )
        };
        let servers = unsafe { cfstring_array(raw as CFArrayRef) }
            .into_iter()
            .filter_map(|token| parse_nameserver_token(&token))
            .collect();
        unsafe { CFRelease(value as CFTypeRef) };
        servers
    }

    unsafe fn cfstring_array(raw: CFArrayRef) -> Vec<String> {
        if raw.is_null()
            || unsafe { CFGetTypeID(raw as CFTypeRef) } != unsafe { CFArrayGetTypeID() }
        {
            return Vec::new();
        }
        let count = unsafe { CFArrayGetCount(raw) };
        let mut out = Vec::with_capacity(count.max(0) as usize);
        for index in 0..count {
            let item = unsafe { CFArrayGetValueAtIndex(raw, index) } as CFStringRef;
            if let Some(value) = cfstring_to_string(item) {
                out.push(value);
            }
        }
        out
    }

    unsafe fn dhcp_option6(
        store: SCDynamicStoreRef,
        service_id: &str,
    ) -> (Vec<std::net::SocketAddr>, Option<Duration>) {
        let service = CFString::new(service_id);
        let info = unsafe { SCDynamicStoreCopyDHCPInfo(store, service.as_concrete_TypeRef()) };
        if info.is_null() {
            return (Vec::new(), None);
        }
        if unsafe { CFGetTypeID(info as CFTypeRef) } != unsafe { CFDictionaryGetTypeID() } {
            unsafe { CFRelease(info as CFTypeRef) };
            return (Vec::new(), None);
        }
        let out = unsafe {
            let expiration = DHCPInfoGetLeaseExpirationTime(info);
            let remaining = if !expiration.is_null()
                && CFGetTypeID(expiration as CFTypeRef) == CFDateGetTypeID()
            {
                let secs = CFDateGetAbsoluteTime(expiration) - CFAbsoluteTimeGetCurrent();
                if secs <= 0.0 {
                    None
                } else {
                    Some(Duration::from_secs_f64(secs))
                }
            } else {
                Some(MACOS_CACHE_TTL)
            };
            match remaining {
                None => (Vec::new(), None),
                Some(ttl) => {
                    let data = DHCPInfoGetOptionData(info, 6);
                    if data.is_null() || CFGetTypeID(data as CFTypeRef) != CFDataGetTypeID() {
                        (Vec::new(), None)
                    } else {
                        let len = CFDataGetLength(data);
                        let bytes = if len > 0 {
                            std::slice::from_raw_parts(CFDataGetBytePtr(data), len as usize)
                        } else {
                            &[]
                        };
                        (decode_dhcp_option6(bytes), Some(ttl))
                    }
                }
            }
        };
        unsafe { CFRelease(info as CFTypeRef) };
        out
    }
}

#[cfg(target_os = "macos")]
pub(crate) use native::discover;

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        SocketAddr::new(s.parse().unwrap(), 53)
    }

    #[test]
    fn decode_dhcp_option6_parses_multiple_ipv4_and_skips_unspecified() {
        let raw = [192, 168, 1, 1, 0, 0, 0, 0, 8, 8, 8, 8, 192, 168, 1, 1];
        assert_eq!(
            decode_dhcp_option6(&raw),
            vec![addr("192.168.1.1"), addr("8.8.8.8")]
        );
    }

    #[test]
    fn decode_dhcp_option6_rejects_empty_or_unaligned() {
        assert!(decode_dhcp_option6(&[]).is_empty());
        assert!(decode_dhcp_option6(&[1, 1, 1]).is_empty());
    }

    #[test]
    fn choose_macos_servers_falls_back_to_dhcp_when_setup_and_state_are_hijacked() {
        let hijack: IpAddr = "165.119.0.2".parse().unwrap();
        let (servers, from_dhcp) = choose_macos_servers(
            vec![addr("165.119.0.2")],
            vec![addr("165.119.0.2")],
            vec![addr("172.20.10.1")],
            &[hijack],
        );
        assert_eq!(servers, vec![addr("172.20.10.1")]);
        assert!(from_dhcp);
    }

    #[test]
    fn choose_macos_servers_prefers_unfiltered_setup_over_state_and_dhcp() {
        let (servers, from_dhcp) = choose_macos_servers(
            vec![addr("1.1.1.1")],
            vec![addr("8.8.8.8")],
            vec![addr("192.168.1.1")],
            &[],
        );
        assert_eq!(servers, vec![addr("1.1.1.1")]);
        assert!(!from_dhcp);
    }
}
