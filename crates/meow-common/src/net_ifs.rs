use crate::atomic::{AtomicU, Uint};
use parking_lot::{Mutex, RwLock};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

const HOST_ADDR_TTL_MS: Uint = 30_000;
const HOST_ADDR_RETRY_MS: Uint = 5_000;

const BIT_ALLOW_INBOUND_LOOPBACK: u8 = 0x01;
const BIT_DISALLOW_INBOUND_PRIVATE: u8 = 0x02;

fn monotonic_ms() -> Uint {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as Uint
}

pub fn local_interface_addrs() -> Option<Vec<IpAddr>> {
    let mut raw = platform_interface_addrs()?;
    for ip in &mut raw {
        *ip = ip.to_canonical();
    }
    raw.sort_unstable();
    raw.dedup();
    (!raw.is_empty()).then_some(raw)
}

#[cfg(unix)]
fn platform_interface_addrs() -> Option<Vec<IpAddr>> {
    use std::net::{Ipv4Addr, Ipv6Addr};

    let mut addrs = Vec::new();
    // SAFETY: `getifaddrs` initializes `ifaddrs` on 0 return; list nodes are
    // read before `freeifaddrs` releases the allocation.
    unsafe {
        let mut ifaddrs: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifaddrs) != 0 {
            return None;
        }
        let mut cur = ifaddrs;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null() {
                match (*ifa.ifa_addr).sa_family as i32 {
                    libc::AF_INET => {
                        let sa = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                        addrs.push(IpAddr::V4(Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr))));
                    }
                    libc::AF_INET6 => {
                        let sa = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                        addrs.push(IpAddr::V6(Ipv6Addr::from(sa.sin6_addr.s6_addr)));
                    }
                    _ => {}
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifaddrs);
    }
    (!addrs.is_empty()).then_some(addrs)
}

#[cfg(windows)]
fn platform_interface_addrs() -> Option<Vec<IpAddr>> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_ALL_INTERFACES, GAA_FLAG_SKIP_ANYCAST,
        GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };

    const FLAGS: u32 = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 15000;
    let mut buf = vec![0u64; size as usize / 8 + 1];
    let mut addrs = Vec::new();
    for _ in 0..4 {
        // SAFETY: `buf` is 8-byte aligned and holds at least `size` bytes.
        let result = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                FLAGS | GAA_FLAG_INCLUDE_ALL_INTERFACES,
                std::ptr::null(),
                buf.as_mut_ptr().cast(),
                &raw mut size,
            )
        };
        if result == ERROR_BUFFER_OVERFLOW {
            buf.resize(size as usize / 8 + 1, 0);
            continue;
        }
        if result != 0 {
            return None;
        }
        let mut adapter = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !adapter.is_null() {
            let mut unicast = unsafe { (*adapter).FirstUnicastAddress };
            while !unicast.is_null() {
                let addr = unsafe { &*unicast };
                let sockaddr = addr.Address.lpSockaddr;
                let len = addr.Address.iSockaddrLength;
                if !sockaddr.is_null() {
                    // SAFETY: family and struct length are checked before cast.
                    unsafe {
                        let family = (*sockaddr).sa_family;
                        if family == AF_INET && len as usize >= std::mem::size_of::<SOCKADDR_IN>() {
                            let sa = &*(sockaddr as *const SOCKADDR_IN);
                            addrs.push(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                                sa.sin_addr.S_un.S_addr,
                            ))));
                        } else if family == AF_INET6
                            && len as usize >= std::mem::size_of::<SOCKADDR_IN6>()
                        {
                            let sa = &*(sockaddr as *const SOCKADDR_IN6);
                            addrs.push(IpAddr::V6(Ipv6Addr::from(sa.sin6_addr.u.Byte)));
                        }
                    }
                }
                unicast = addr.Next;
            }
            adapter = unsafe { (*adapter).Next };
        }
        return (!addrs.is_empty()).then_some(addrs);
    }
    None
}

#[cfg(not(any(unix, windows)))]
fn platform_interface_addrs() -> Option<Vec<IpAddr>> {
    None
}

pub struct HostAddrCache {
    initialized: AtomicBool,
    last_ok: AtomicBool,
    refreshed_at_ms: AtomicU,
    addrs: RwLock<Arc<[IpAddr]>>,
    refresh_lock: Mutex<()>,
    fixed: bool,
}

impl std::fmt::Debug for HostAddrCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostAddrCache")
            .field("fixed", &self.fixed)
            .field("count", &self.addrs.read().len())
            .finish()
    }
}

impl Default for HostAddrCache {
    fn default() -> Self {
        Self::new()
    }
}

impl HostAddrCache {
    pub fn new() -> Self {
        Self {
            initialized: AtomicBool::new(false),
            last_ok: AtomicBool::new(false),
            refreshed_at_ms: AtomicU::new(0),
            addrs: RwLock::new(Arc::from(&[][..])),
            refresh_lock: Mutex::new(()),
            fixed: false,
        }
    }

    pub fn fixed_for_tests(ips: impl IntoIterator<Item = IpAddr>) -> Self {
        let mut sorted: Vec<IpAddr> = ips.into_iter().map(|ip| ip.to_canonical()).collect();
        sorted.sort_unstable();
        sorted.dedup();
        Self {
            initialized: AtomicBool::new(true),
            last_ok: AtomicBool::new(true),
            refreshed_at_ms: AtomicU::new(0),
            addrs: RwLock::new(Arc::from(sorted)),
            refresh_lock: Mutex::new(()),
            fixed: true,
        }
    }

    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        if !self.fixed {
            self.ensure_fresh();
        }
        let canonical = ip.to_canonical();
        self.addrs.read().binary_search(&canonical).is_ok()
    }

    pub fn snapshot(&self) -> Arc<[IpAddr]> {
        if !self.fixed {
            self.ensure_fresh();
        }
        Arc::clone(&self.addrs.read())
    }

    fn ensure_fresh(&self) {
        if !self.initialized.load(Ordering::Acquire) {
            let _guard = self.refresh_lock.lock();
            if !self.initialized.load(Ordering::Relaxed) {
                self.refresh_locked(monotonic_ms());
                self.initialized.store(true, Ordering::Release);
            }
            return;
        }
        let now = monotonic_ms();
        let ttl = if self.last_ok.load(Ordering::Relaxed) {
            HOST_ADDR_TTL_MS
        } else {
            HOST_ADDR_RETRY_MS
        };
        if now.wrapping_sub(self.refreshed_at_ms.load(Ordering::Acquire)) < ttl {
            return;
        }
        let Some(_guard) = self.refresh_lock.try_lock() else {
            return;
        };
        let now = monotonic_ms();
        if now.wrapping_sub(self.refreshed_at_ms.load(Ordering::Relaxed)) >= ttl {
            self.refresh_locked(now);
        }
    }

    fn refresh_locked(&self, now: Uint) {
        match local_interface_addrs() {
            Some(addrs) => {
                *self.addrs.write() = Arc::from(addrs);
                self.last_ok.store(true, Ordering::Relaxed);
            }
            None => {
                self.last_ok.store(false, Ordering::Relaxed);
            }
        }
        self.refreshed_at_ms.store(now, Ordering::Release);
    }
}

pub fn global_host_addr_cache() -> &'static HostAddrCache {
    static CACHE: OnceLock<HostAddrCache> = OnceLock::new();
    CACHE.get_or_init(HostAddrCache::new)
}

#[derive(Debug)]
enum HostAddrSource {
    Global,
    Custom(Arc<HostAddrCache>),
}

#[derive(Debug)]
struct DirectPolicyState {
    bits: AtomicU8,
    host_addrs: HostAddrSource,
}

#[derive(Clone, Debug)]
pub struct DirectPolicyCell(Arc<DirectPolicyState>);

impl Default for DirectPolicyCell {
    fn default() -> Self {
        Self::new(false, false)
    }
}

impl DirectPolicyCell {
    pub fn new(allow_inbound_loopback: bool, disallow_inbound_private: bool) -> Self {
        Self(Arc::new(DirectPolicyState {
            bits: AtomicU8::new(Self::pack_bits(
                allow_inbound_loopback,
                disallow_inbound_private,
            )),
            host_addrs: HostAddrSource::Global,
        }))
    }

    pub fn with_fixed_host_addrs(
        allow_inbound_loopback: bool,
        disallow_inbound_private: bool,
        host_ips: impl IntoIterator<Item = IpAddr>,
    ) -> Self {
        Self(Arc::new(DirectPolicyState {
            bits: AtomicU8::new(Self::pack_bits(
                allow_inbound_loopback,
                disallow_inbound_private,
            )),
            host_addrs: HostAddrSource::Custom(Arc::new(HostAddrCache::fixed_for_tests(host_ips))),
        }))
    }

    #[inline]
    const fn pack_bits(allow_inbound_loopback: bool, disallow_inbound_private: bool) -> u8 {
        let mut b = 0;
        if allow_inbound_loopback {
            b |= BIT_ALLOW_INBOUND_LOOPBACK;
        }
        if disallow_inbound_private {
            b |= BIT_DISALLOW_INBOUND_PRIVATE;
        }
        b
    }

    #[inline]
    pub fn allow_inbound_loopback(&self) -> bool {
        (self.0.bits.load(Ordering::Relaxed) & BIT_ALLOW_INBOUND_LOOPBACK) != 0
    }

    pub fn set_allow_inbound_loopback(&self, allow: bool) {
        if allow {
            self.0
                .bits
                .fetch_or(BIT_ALLOW_INBOUND_LOOPBACK, Ordering::Relaxed);
        } else {
            self.0
                .bits
                .fetch_and(!BIT_ALLOW_INBOUND_LOOPBACK, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn disallow_inbound_private(&self) -> bool {
        (self.0.bits.load(Ordering::Relaxed) & BIT_DISALLOW_INBOUND_PRIVATE) != 0
    }

    pub fn set_disallow_inbound_private(&self, disallow: bool) {
        if disallow {
            self.0
                .bits
                .fetch_or(BIT_DISALLOW_INBOUND_PRIVATE, Ordering::Relaxed);
        } else {
            self.0
                .bits
                .fetch_and(!BIT_DISALLOW_INBOUND_PRIVATE, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn is_host_interface_ip(&self, ip: IpAddr) -> bool {
        match &self.0.host_addrs {
            HostAddrSource::Global => global_host_addr_cache().contains(ip),
            HostAddrSource::Custom(cache) => cache.contains(ip),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_addr_cache_enumerates_canonical_sorted_addrs_and_caches_within_ttl() {
        let addrs = local_interface_addrs().expect("host must expose at least loopback interface");
        assert!(addrs.windows(2).all(|w| w[0] < w[1]));
        assert!(addrs.iter().all(|ip| *ip == ip.to_canonical()));
        assert!(addrs.contains(&"127.0.0.1".parse().unwrap()));

        let cache = HostAddrCache::new();
        let first = cache.snapshot();
        let second = cache.snapshot();
        assert!(
            Arc::ptr_eq(&first, &second),
            "cached snapshot must be reused within TTL without reallocating"
        );
        assert!(cache.contains("127.0.0.1".parse().unwrap()));
        assert!(cache.contains("::ffff:127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn direct_policy_cell_packs_and_toggles_bits_independently() {
        let policy = DirectPolicyCell::with_fixed_host_addrs(
            false,
            false,
            [
                "203.0.113.50".parse().unwrap(),
                "2001:db8::50".parse().unwrap(),
            ],
        );
        assert!(!policy.allow_inbound_loopback());
        assert!(!policy.disallow_inbound_private());
        assert!(policy.is_host_interface_ip("203.0.113.50".parse().unwrap()));
        assert!(policy.is_host_interface_ip("::ffff:203.0.113.50".parse().unwrap()));
        assert!(policy.is_host_interface_ip("2001:db8::50".parse().unwrap()));
        assert!(!policy.is_host_interface_ip("203.0.113.51".parse().unwrap()));

        policy.set_allow_inbound_loopback(true);
        assert!(policy.allow_inbound_loopback());
        assert!(!policy.disallow_inbound_private());

        policy.set_disallow_inbound_private(true);
        assert!(policy.allow_inbound_loopback());
        assert!(policy.disallow_inbound_private());

        policy.set_allow_inbound_loopback(false);
        assert!(!policy.allow_inbound_loopback());
        assert!(policy.disallow_inbound_private());
    }
}
