use crate::atomic::{AtomicU, Uint};
use parking_lot::{Mutex, RwLock};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LocalTcpListenerEntry {
    id: u64,
    addr: SocketAddr,
    v6_wildcard_accepts_v4: bool,
}

#[derive(Debug, Default)]
struct LocalTcpListeners {
    next_id: u64,
    entries: Vec<LocalTcpListenerEntry>,
}

#[derive(Debug)]
struct DirectPolicyState {
    bits: AtomicU8,
    host_addrs: HostAddrSource,
    local_tcp_listeners_len: AtomicUsize,
    local_tcp_listeners: RwLock<LocalTcpListeners>,
}

/// RAII registration of an active inbound TCP listener bound by a tunnel.
/// Dropping the guard removes only this registration so port reuse or
/// overlapping listener lifetimes never leave stale entries or erase a newer
/// socket on the same address.
#[must_use = "dropping LocalTcpListenerGuard immediately unregisters the listener"]
#[derive(Debug)]
pub struct LocalTcpListenerGuard {
    state: Arc<DirectPolicyState>,
    id: u64,
}

impl Drop for LocalTcpListenerGuard {
    fn drop(&mut self) {
        let mut listeners = self.state.local_tcp_listeners.write();
        listeners.entries.retain(|entry| entry.id != self.id);
        self.state
            .local_tcp_listeners_len
            .store(listeners.entries.len(), Ordering::Release);
    }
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
            local_tcp_listeners_len: AtomicUsize::new(0),
            local_tcp_listeners: RwLock::new(LocalTcpListeners::default()),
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
            local_tcp_listeners_len: AtomicUsize::new(0),
            local_tcp_listeners: RwLock::new(LocalTcpListeners::default()),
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

    /// Record an active inbound TCP listener bound on `addr` so direct
    /// outbound dials belonging to the same tunnel refuse to self-dial it.
    /// `v6_wildcard_accepts_v4` must reflect the socket's actual `IPV6_V6ONLY`
    /// state for `[::]` binds; it is ignored for non-v6-wildcard addresses.
    pub fn register_local_tcp_listener(
        &self,
        addr: SocketAddr,
        v6_wildcard_accepts_v4: bool,
    ) -> LocalTcpListenerGuard {
        let canonical = SocketAddr::new(addr.ip().to_canonical(), addr.port());
        let is_v6_wildcard = matches!(canonical.ip(), IpAddr::V6(ip) if ip.is_unspecified());
        let id = {
            let mut listeners = self.0.local_tcp_listeners.write();
            let id = listeners.next_id;
            listeners.next_id = listeners.next_id.wrapping_add(1);
            listeners.entries.push(LocalTcpListenerEntry {
                id,
                addr: canonical,
                v6_wildcard_accepts_v4: is_v6_wildcard && v6_wildcard_accepts_v4,
            });
            self.0
                .local_tcp_listeners_len
                .store(listeners.entries.len(), Ordering::Release);
            id
        };
        LocalTcpListenerGuard {
            state: Arc::clone(&self.0),
            id,
        }
    }

    /// True when dialing `target` over TCP would connect back into one of this
    /// tunnel's own active TCP listeners.
    pub fn is_local_tcp_listener(&self, target: SocketAddr) -> bool {
        if self.0.local_tcp_listeners_len.load(Ordering::Acquire) == 0 {
            return false;
        }
        let target_ip = target.ip().to_canonical();
        let target_port = target.port();
        let mut needs_host_ip_check = false;
        {
            let listeners = self.0.local_tcp_listeners.read();
            for entry in &listeners.entries {
                if entry.addr.port() != target_port {
                    continue;
                }
                let bind_ip = entry.addr.ip();
                if target_ip == bind_ip {
                    return true;
                }
                if !bind_ip.is_unspecified() {
                    // On Unix, connecting to `0.0.0.0:P` / `[::]:P` targets
                    // `127.0.0.1:P` / `[::1]:P` specifically (not `127.0.0.2`).
                    if target_ip.is_unspecified()
                        && ((bind_ip == IpAddr::V4(Ipv4Addr::LOCALHOST) && target_ip.is_ipv4())
                            || (bind_ip == IpAddr::V6(Ipv6Addr::LOCALHOST) && target_ip.is_ipv6()))
                    {
                        return true;
                    }
                    continue;
                }
                let wildcard_covers_family = match bind_ip {
                    IpAddr::V4(_) => target_ip.is_ipv4(),
                    IpAddr::V6(_) => target_ip.is_ipv6() || entry.v6_wildcard_accepts_v4,
                };
                if !wildcard_covers_family {
                    continue;
                }
                if target_ip.is_unspecified() || target_ip.is_loopback() {
                    return true;
                }
                needs_host_ip_check = true;
            }
        }
        // Check local interface IPs outside the listeners lock so a cold
        // HostAddrCache refresh cannot nest locks.
        needs_host_ip_check && self.is_host_interface_ip(target_ip)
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

    #[test]
    fn local_tcp_listener_matching_covers_specific_wildcard_dual_stack_and_raii() {
        let policy = DirectPolicyCell::with_fixed_host_addrs(
            false,
            false,
            [
                "192.168.1.1".parse().unwrap(),
                "2001:db8::1".parse().unwrap(),
            ],
        );
        assert!(!policy.is_local_tcp_listener("127.0.0.1:7890".parse().unwrap()));

        // Specific `127.0.0.1:7890` matches itself, its v4-mapped form, and
        // `0.0.0.0:7890`, but NOT other loopback addresses (`127.0.0.2`, `::1`)
        // or other ports.
        let g1 = policy.register_local_tcp_listener("127.0.0.1:7890".parse().unwrap(), false);
        assert!(policy.is_local_tcp_listener("127.0.0.1:7890".parse().unwrap()));
        assert!(policy.is_local_tcp_listener("[::ffff:127.0.0.1]:7890".parse().unwrap()));
        assert!(policy.is_local_tcp_listener("0.0.0.0:7890".parse().unwrap()));
        assert!(!policy.is_local_tcp_listener("127.0.0.2:7890".parse().unwrap()));
        assert!(!policy.is_local_tcp_listener("[::1]:7890".parse().unwrap()));
        assert!(!policy.is_local_tcp_listener("[::]:7890".parse().unwrap()));
        assert!(!policy.is_local_tcp_listener("127.0.0.1:7891".parse().unwrap()));

        // Overlapping registration on the same address: dropping the first guard
        // must not erase the second.
        let g2 = policy.register_local_tcp_listener("127.0.0.1:7890".parse().unwrap(), false);
        drop(g1);
        assert!(policy.is_local_tcp_listener("127.0.0.1:7890".parse().unwrap()));
        drop(g2);
        assert!(!policy.is_local_tcp_listener("127.0.0.1:7890".parse().unwrap()));

        // Specific `127.0.0.2:7890` leaves `127.0.0.1:7890` and `0.0.0.0:7890`
        // reachable so another service on the same port stays accessible.
        let g_alt = policy.register_local_tcp_listener("127.0.0.2:7890".parse().unwrap(), false);
        assert!(policy.is_local_tcp_listener("127.0.0.2:7890".parse().unwrap()));
        assert!(!policy.is_local_tcp_listener("127.0.0.1:7890".parse().unwrap()));
        assert!(!policy.is_local_tcp_listener("0.0.0.0:7890".parse().unwrap()));
        drop(g_alt);

        // Specific `[::1]:7890` matches `[::1]` and `[::]`, not `127.0.0.1`.
        let g_v6 = policy.register_local_tcp_listener("[::1]:7890".parse().unwrap(), false);
        assert!(policy.is_local_tcp_listener("[::1]:7890".parse().unwrap()));
        assert!(policy.is_local_tcp_listener("[::]:7890".parse().unwrap()));
        assert!(!policy.is_local_tcp_listener("127.0.0.1:7890".parse().unwrap()));
        drop(g_v6);

        // IPv4 wildcard `0.0.0.0:7890` covers v4 loopback, `0.0.0.0`, and v4 host
        // interface IPs, but NOT remote IPv4s or IPv6 addresses.
        let g_w4 = policy.register_local_tcp_listener("0.0.0.0:7890".parse().unwrap(), false);
        assert!(policy.is_local_tcp_listener("127.0.0.1:7890".parse().unwrap()));
        assert!(policy.is_local_tcp_listener("127.0.0.2:7890".parse().unwrap()));
        assert!(policy.is_local_tcp_listener("0.0.0.0:7890".parse().unwrap()));
        assert!(policy.is_local_tcp_listener("192.168.1.1:7890".parse().unwrap()));
        assert!(policy.is_local_tcp_listener("[::ffff:192.168.1.1]:7890".parse().unwrap()));
        assert!(!policy.is_local_tcp_listener("192.168.1.2:7890".parse().unwrap()));
        assert!(!policy.is_local_tcp_listener("[::1]:7890".parse().unwrap()));
        assert!(!policy.is_local_tcp_listener("[2001:db8::1]:7890".parse().unwrap()));
        drop(g_w4);

        // IPv6-only wildcard `[::]:7890` (`v6_wildcard_accepts_v4 = false`) covers
        // IPv6 loopback/host IPs only, leaving IPv4 on the same port untouched.
        let g_w6_only = policy.register_local_tcp_listener("[::]:7890".parse().unwrap(), false);
        assert!(policy.is_local_tcp_listener("[::1]:7890".parse().unwrap()));
        assert!(policy.is_local_tcp_listener("[::]:7890".parse().unwrap()));
        assert!(policy.is_local_tcp_listener("[2001:db8::1]:7890".parse().unwrap()));
        assert!(!policy.is_local_tcp_listener("[2001:db8::2]:7890".parse().unwrap()));
        assert!(!policy.is_local_tcp_listener("127.0.0.1:7890".parse().unwrap()));
        assert!(!policy.is_local_tcp_listener("192.168.1.1:7890".parse().unwrap()));
        drop(g_w6_only);

        // Dual-stack wildcard `[::]:7890` (`v6_wildcard_accepts_v4 = true`) covers
        // both IPv6 and IPv4 loopback/host interface IPs.
        let g_w6_dual = policy.register_local_tcp_listener("[::]:7890".parse().unwrap(), true);
        assert!(policy.is_local_tcp_listener("[::1]:7890".parse().unwrap()));
        assert!(policy.is_local_tcp_listener("[2001:db8::1]:7890".parse().unwrap()));
        assert!(policy.is_local_tcp_listener("127.0.0.1:7890".parse().unwrap()));
        assert!(policy.is_local_tcp_listener("192.168.1.1:7890".parse().unwrap()));
        assert!(!policy.is_local_tcp_listener("192.168.1.2:7890".parse().unwrap()));
        drop(g_w6_dual);
        assert!(!policy.is_local_tcp_listener("192.168.1.1:7890".parse().unwrap()));
    }
}
