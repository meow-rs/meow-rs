//! Simple async DNS cache to reduce repeated lookups for popular domains.

use crate::util::{AnyTlsError, Result};
use std::collections::HashMap;
use std::io::Error;
use std::net::{IpAddr, SocketAddr};
use std::sync::LazyLock;
use std::time::{Duration, Instant};
use tokio::net::lookup_host;
use tokio::sync::RwLock;
use tracing::{debug, trace};

/// TTL for cached DNS entries.
const DEFAULT_TTL: Duration = Duration::from_secs(60);
/// Timeout for DNS lookup operations.
const DNS_TIMEOUT: Duration = Duration::from_secs(10);

static DNS_CACHE: LazyLock<DnsCache> = LazyLock::new(DnsCache::new);

struct CacheEntry {
    addresses: Vec<SocketAddr>,
    expires_at: Instant,
    next_index: usize,
}

pub struct DnsCache {
    inner: RwLock<HashMap<String, CacheEntry>>,
}

impl DnsCache {
    fn new() -> Self {
        Self {
            inner: RwLock::new(HashMap::new()),
        }
    }

    async fn get(&self, host: &str) -> Option<SocketAddr> {
        let cache = self.inner.read().await;
        if let Some(entry) = cache.get(host)
            && Instant::now() <= entry.expires_at
            && !entry.addresses.is_empty()
        {
            let index = entry.next_index % entry.addresses.len();
            return Some(entry.addresses[index]);
        }
        None
    }

    async fn insert(&self, host: String, addresses: Vec<SocketAddr>) {
        let mut cache = self.inner.write().await;
        cache.insert(
            host,
            CacheEntry {
                addresses,
                expires_at: Instant::now() + DEFAULT_TTL,
                next_index: 0,
            },
        );
    }

    async fn advance(&self, host: &str) {
        let mut cache = self.inner.write().await;
        if let Some(entry) = cache.get_mut(host) {
            entry.next_index = entry.next_index.wrapping_add(1);
        }
    }
}

/// Resolve a hostname with caching and timeout.
pub async fn resolve_host_with_cache(host: &str, port: u16) -> Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }

    if let Some(mut addr) = DNS_CACHE.get(host).await {
        DNS_CACHE.advance(host).await;
        // (meow-rs PR #1058) The hostname is shared across requests. Set
        // only the port so the resolved address keeps its IPv6 scope ID.
        addr.set_port(port);
        trace!("[DNS] Cache hit for {} -> {}", host, addr);
        return Ok(addr);
    }

    let lookup_future = lookup_host((host, port));
    let mut addresses: Vec<SocketAddr> = tokio::time::timeout(DNS_TIMEOUT, lookup_future)
        .await
        .map_err(|_| {
            AnyTlsError::Protocol(format!(
                "DNS resolution timeout ({}s) for {}",
                DNS_TIMEOUT.as_secs(),
                host
            ))
        })?
        .map_err(|err| {
            AnyTlsError::Io(Error::other(format!(
                "DNS resolution failed for {}: {}",
                host, err
            )))
        })?
        .collect();

    if addresses.is_empty() {
        return Err(AnyTlsError::Protocol(format!(
            "No address found for {}",
            host
        )));
    }

    // Sort to keep stability across runs (helps caching)
    addresses.sort_unstable_by_key(|addr| match addr.ip() {
        IpAddr::V4(ip) => (0, ip.octets().to_vec()),
        IpAddr::V6(ip) => (1, ip.octets().to_vec()),
    });

    debug!(
        "[DNS] Resolved {} -> {} entries (ttl={}s)",
        host,
        addresses.len(),
        DEFAULT_TTL.as_secs()
    );

    DNS_CACHE.insert(host.to_string(), addresses.clone()).await;
    DNS_CACHE.advance(host).await;
    Ok(addresses[0])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv6Addr, SocketAddrV6};

    #[tokio::test]
    async fn cached_address_uses_each_requests_port_and_preserves_scope() {
        let host = "cached-port.test";
        let ip: Ipv6Addr = "fe80::1".parse().unwrap();
        let cached = SocketAddr::V6(SocketAddrV6::new(ip, 10053, 0, 7));
        DNS_CACHE.insert(host.into(), vec![cached]).await;

        for port in [10053, 20053, 30053] {
            let address = resolve_host_with_cache(host, port).await.unwrap();
            assert_eq!(address, SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 7)));
        }
    }
}
