//! Windows native system DNS discovery via `GetAdaptersAddresses`.
//!
//! Enumerates active (`IfOperStatusUp`) non-loopback network adapters,
//! skips Microsoft's deprecated IPv6 site-local placeholder resolvers
//! (`fec0:0:0:ffff::1`..`3`) and any addresses owned by meow's TUN DNS guard,
//! and returns unique port-53 servers ordered by adapter metric.

#[cfg(any(windows, test))]
use std::net::{IpAddr, SocketAddr};
#[cfg(windows)]
use std::time::Duration;

#[cfg(windows)]
pub(crate) const WINDOWS_CACHE_TTL: Duration = Duration::from_secs(30);

/// One active adapter's DNS candidate list for pure sorting/filtering.
#[cfg(any(windows, test))]
#[derive(Debug, Clone)]
pub(crate) struct WindowsAdapterDns {
    pub(crate) is_tunnel: bool,
    pub(crate) metric: u32,
    pub(crate) servers: Vec<SocketAddr>,
}

/// Microsoft's built-in stateless IPv6 site-local placeholder DNS addresses
/// (`fec0:0:0:ffff::1`, `::2`, `::3`), which Windows attaches to interfaces
/// without real IPv6 DNS.
#[cfg(any(windows, test))]
pub(crate) fn is_windows_site_local_placeholder(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V6(v6) => {
            let [a, b, c, d, e, f, g, h] = v6.segments();
            a == 0xfec0 && b == 0 && c == 0 && d == 0xffff && e == 0 && f == 0 && g == 0 && h <= 3
        }
        IpAddr::V4(_) => false,
    }
}

/// Compute an adapter's effective routing metric from its IPv4 and IPv6
/// metrics, ignoring `0` (which Windows reports when a family is absent or
/// unassigned) so a disabled family does not sort ahead of active interfaces.
#[cfg(any(windows, test))]
pub(crate) fn effective_adapter_metric(ipv4_metric: u32, ipv6_metric: u32) -> u32 {
    match (ipv4_metric, ipv6_metric) {
        (0, 0) => u32::MAX,
        (0, v6) => v6,
        (v4, 0) => v4,
        (v4, v6) => v4.min(v6),
    }
}

/// Sort adapters (physical/non-tunnel first, then ascending metric) and
/// collect unique usable DNS servers while filtering out unspecified,
/// Windows site-local placeholders, and TUN DNS guard addresses.
#[cfg(any(windows, test))]
pub(crate) fn select_windows_dns_servers(
    mut adapters: Vec<WindowsAdapterDns>,
    excluded_ips: &[IpAddr],
) -> Vec<SocketAddr> {
    adapters.sort_by_key(|a| (a.is_tunnel, a.metric));
    let mut out = Vec::new();
    for adapter in adapters {
        for addr in adapter.servers {
            let ip = addr.ip();
            if ip.is_unspecified()
                || is_windows_site_local_placeholder(ip)
                || excluded_ips.contains(&ip)
            {
                continue;
            }
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
    out
}

#[cfg(windows)]
mod native {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME,
        GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };

    use super::{
        effective_adapter_metric, select_windows_dns_servers, WindowsAdapterDns, WINDOWS_CACHE_TTL,
    };
    use crate::system::PlatformScan;

    pub(crate) fn discover(excluded_ips: &[IpAddr]) -> PlatformScan {
        let Some(adapters) = enumerate_adapters() else {
            return PlatformScan {
                servers: Vec::new(),
                fail_closed: true,
                ttl: WINDOWS_CACHE_TTL,
            };
        };
        let servers = select_windows_dns_servers(adapters, excluded_ips);
        PlatformScan {
            servers,
            fail_closed: false,
            ttl: WINDOWS_CACHE_TTL,
        }
    }

    fn enumerate_adapters() -> Option<Vec<WindowsAdapterDns>> {
        let flags = GAA_FLAG_SKIP_UNICAST
            | GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_FRIENDLY_NAME;

        let mut buf_len: u32 = 16 * 1024;
        let mut buf = vec![0u64; (buf_len as usize).div_ceil(8)];

        for _ in 0..4 {
            let ret = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC as u32,
                    flags,
                    std::ptr::null_mut(),
                    buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                    &mut buf_len,
                )
            };
            if ret == ERROR_BUFFER_OVERFLOW {
                buf.resize((buf_len as usize).div_ceil(8), 0);
                continue;
            }
            if ret != ERROR_SUCCESS {
                tracing::debug!(error = ret, "GetAdaptersAddresses failed");
                return None;
            }
            return Some(parse_adapter_list(
                buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
            ));
        }
        None
    }

    fn parse_adapter_list(mut ptr: *const IP_ADAPTER_ADDRESSES_LH) -> Vec<WindowsAdapterDns> {
        let mut adapters = Vec::new();
        while !ptr.is_null() {
            // SAFETY: `ptr` walks the linked list returned by
            // `GetAdaptersAddresses` inside the live `buf` allocation.
            let adapter = unsafe { &*ptr };
            if adapter.OperStatus == IfOperStatusUp && adapter.IfType != IF_TYPE_SOFTWARE_LOOPBACK {
                let mut servers = Vec::new();
                let mut dns_ptr = adapter.FirstDnsServerAddress;
                while !dns_ptr.is_null() {
                    let dns = unsafe { &*dns_ptr };
                    if let Some(addr) = sockaddr_to_dns_addr(dns.Address.lpSockaddr) {
                        servers.push(addr);
                    }
                    dns_ptr = dns.Next;
                }
                if !servers.is_empty() {
                    let metric = effective_adapter_metric(adapter.Ipv4Metric, adapter.Ipv6Metric);
                    adapters.push(WindowsAdapterDns {
                        is_tunnel: adapter.IfType == IF_TYPE_TUNNEL,
                        metric,
                        servers,
                    });
                }
            }
            ptr = adapter.Next;
        }
        adapters
    }

    fn sockaddr_to_dns_addr(
        sockaddr: *const windows_sys::Win32::Networking::WinSock::SOCKADDR,
    ) -> Option<SocketAddr> {
        if sockaddr.is_null() {
            return None;
        }
        let family = unsafe { std::ptr::read_unaligned(sockaddr).sa_family };
        match family {
            AF_INET => {
                let sin = unsafe { std::ptr::read_unaligned(sockaddr.cast::<SOCKADDR_IN>()) };
                let octets = unsafe { sin.sin_addr.S_un.S_addr }.to_ne_bytes();
                Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), 53))
            }
            AF_INET6 => {
                let sin6 = unsafe { std::ptr::read_unaligned(sockaddr.cast::<SOCKADDR_IN6>()) };
                let octets = unsafe { sin6.sin6_addr.u.Byte };
                let scope = unsafe { sin6.Anonymous.sin6_scope_id };
                Some(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(octets),
                    53,
                    0,
                    scope,
                )))
            }
            _ => None,
        }
    }
}

#[cfg(windows)]
pub(crate) use native::discover;

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        SocketAddr::new(s.parse().unwrap(), 53)
    }

    #[test]
    fn filters_windows_site_local_placeholders_and_exclusions() {
        let excluded: IpAddr = "198.18.0.2".parse().unwrap();
        let adapters = vec![
            WindowsAdapterDns {
                is_tunnel: true,
                metric: 1,
                servers: vec![addr("198.18.0.2"), addr("10.0.0.1")],
            },
            WindowsAdapterDns {
                is_tunnel: false,
                metric: 25,
                servers: vec![
                    addr("fec0:0:0:ffff::1"),
                    addr("fec0:0:0:ffff::2"),
                    addr("192.168.1.1"),
                ],
            },
            WindowsAdapterDns {
                is_tunnel: false,
                metric: 10,
                servers: vec![addr("8.8.8.8"), addr("0.0.0.0"), addr("192.168.1.1")],
            },
        ];
        assert_eq!(
            select_windows_dns_servers(adapters, &[excluded]),
            vec![addr("8.8.8.8"), addr("192.168.1.1"), addr("10.0.0.1")]
        );
    }

    #[test]
    fn placeholder_check_only_matches_fec0_ffff_1_to_3() {
        assert!(is_windows_site_local_placeholder(
            "fec0:0:0:ffff::1".parse().unwrap()
        ));
        assert!(is_windows_site_local_placeholder(
            "fec0:0:0:ffff::3".parse().unwrap()
        ));
        assert!(!is_windows_site_local_placeholder(
            "fec0:0:0:ffff::4".parse().unwrap()
        ));
        assert!(!is_windows_site_local_placeholder(
            "2001:4860:4860::8888".parse().unwrap()
        ));
        assert!(!is_windows_site_local_placeholder(
            "1.1.1.1".parse().unwrap()
        ));
    }

    #[test]
    fn effective_adapter_metric_ignores_zero_for_absent_family() {
        assert_eq!(effective_adapter_metric(25, 0), 25);
        assert_eq!(effective_adapter_metric(0, 15), 15);
        assert_eq!(effective_adapter_metric(25, 10), 10);
        assert_eq!(effective_adapter_metric(0, 0), u32::MAX);
    }

    #[cfg(windows)]
    #[test]
    fn native_windows_discovery_runs_and_returns_valid_servers() {
        let scan = discover(&[]);
        assert!(!scan.fail_closed);
        for addr in &scan.servers {
            assert_eq!(addr.port(), 53);
            assert!(!addr.ip().is_unspecified());
            assert!(!is_windows_site_local_placeholder(addr.ip()));
        }
    }
}
