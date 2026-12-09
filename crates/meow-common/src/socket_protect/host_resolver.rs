use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use parking_lot::RwLock;

use super::*;

// ─── Host-resolver hook (cross-platform) ──────────────────────────────────
//
// Unlike the `SocketProtector` (which protects raw fds and is meaningful only
// inside Android's `VpnService` model — see the `android` module below), the
// hostname→IP hook is useful on every VPN platform. Routing a hostname dial
// through meow-rs's own `meow_dns::Resolver` (whose upstream sockets either
// bypass the tunnel or are protected) instead of libc's `getaddrinfo` gives
// us three things the system resolver can't: it never loops a lookup back
// through our own tunnel, it runs fully async (no blocking-pool thread per
// `getaddrinfo`, so a wake-time burst of dials can't exhaust the pool), and
// it coalesces + caches concurrent lookups for the same host. The registry
// itself carries no platform dependency, so it is compiled unconditionally;
// only the *installation* is platform-specific (Android JNI bridge / iOS FFI
// engine start).

/// Hostname → IP resolution hook consulted by [`connect_tcp_host`],
/// [`resolve_host`] and [`resolve_host_all`] whenever one is installed.
/// Typically backed by `meow_dns::ResolverHostHook`.
#[async_trait]
pub trait HostResolver: Send + Sync {
    /// Resolve `host` to one `IpAddr`. Returning `Err` aborts the dial.
    async fn resolve(&self, host: &str) -> io::Result<IpAddr>;

    /// Resolve `host` to all candidate addresses, in resolver order.
    ///
    /// Implementations that only support single-address lookup may rely on
    /// this default. Multi-address resolvers should override it so callers can
    /// fall back across families or stale endpoints before failing the dial.
    async fn resolve_all(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        self.resolve(host).await.map(|ip| vec![ip])
    }

    /// Resolve `host` using only answers the implementation already holds —
    /// static mappings, warm cache — without any lookup that could itself
    /// need an outbound dial.
    ///
    /// This is the synchronous seed for [`Self::resolve_all_bootstrap`].
    /// `None` means "nothing known". The default answers nothing, which is
    /// always safe.
    fn resolve_all_local(&self, host: &str) -> Option<Vec<IpAddr>> {
        let _ = host;
        None
    }

    /// Resolve `host` through sources that cannot re-enter this hook —
    /// statically known answers and, for implementations backed by a DNS
    /// resolver, its unproxied bootstrap upstreams. Implementations must not
    /// call [`Self::resolve_all`] here: this method is consulted precisely
    /// when an unrestricted lookup could wait on itself.
    ///
    /// `None` means the bootstrap-safe sources know nothing usable, and the
    /// caller falls through to the system resolver. The default uses only
    /// [`Self::resolve_all_local`], preserving the pre-bootstrap behavior for
    /// hooks that have no safe upstream view.
    async fn resolve_all_bootstrap(&self, host: &str) -> Option<Vec<IpAddr>> {
        self.resolve_all_local(host)
    }

    /// [`Self::resolve_all_bootstrap`] constrained by the dialing node's
    /// `ip-version`. Exact-family modes make a wrong-family-only upstream
    /// answer a bootstrap miss, so the caller still falls through to the
    /// system resolver; prefer modes admit both families by design.
    async fn resolve_all_bootstrap_for(
        &self,
        host: &str,
        ip_version: IpVersion,
    ) -> Option<Vec<IpAddr>> {
        self.resolve_all_bootstrap(host).await.map(|ips| {
            ips.into_iter()
                .filter(|ip| match ip_version {
                    IpVersion::Ipv4 => ip.to_canonical().is_ipv4(),
                    IpVersion::Ipv6 => ip.to_canonical().is_ipv6(),
                    IpVersion::Dual | IpVersion::Ipv4Prefer | IpVersion::Ipv6Prefer => true,
                })
                .collect()
        })
    }
}

static RESOLVER: RwLock<Option<Arc<dyn HostResolver>>> = RwLock::new(None);

/// OpenHarmony's stand-in for the system resolver (see
/// [`set_bootstrap_host_resolver`]).
#[cfg(target_env = "ohos")]
pub(super) static BOOTSTRAP_RESOLVER: RwLock<Option<Arc<dyn HostResolver>>> = RwLock::new(None);

/// Install the OpenHarmony bootstrap resolver: a lookup that runs on the
/// physical network (e.g. the embedder's `connection.getAddressesByName`
/// bound to the default net), not through the VPN.
///
/// On OpenHarmony [`connect_tcp_host`] never falls back to libc's
/// `getaddrinfo` — its DNS sockets cannot be protected and would loop through
/// the tunnel — so every lookup the [`HostResolver`] hook does not answer
/// (none installed yet, or a re-entrant lookup from inside the hook) goes
/// here instead, and fails with `NotConnected` while none is installed.
/// Only compiled for `target_env = "ohos"`.
#[cfg(target_env = "ohos")]
pub fn set_bootstrap_host_resolver(resolver: Arc<dyn HostResolver>) {
    *BOOTSTRAP_RESOLVER.write() = Some(resolver);
}

/// Remove the OpenHarmony bootstrap resolver, if any.
#[cfg(target_env = "ohos")]
pub fn clear_bootstrap_host_resolver() {
    *BOOTSTRAP_RESOLVER.write() = None;
}

/// Install the global host resolver. Call once at startup, right after the
/// meow-rs `Resolver` is built. Safe to re-install (e.g. config reload) — the
/// new resolver takes effect on the next hostname dial.
pub fn set_host_resolver(resolver: Arc<dyn HostResolver>) {
    *RESOLVER.write() = Some(resolver);
}

/// Remove the currently installed host resolver, if any. Subsequent
/// hostname dials fall back to the system resolver.
pub fn clear_host_resolver() {
    *RESOLVER.write() = None;
}

/// Snapshot of the currently-installed host resolver.
pub fn host_resolver() -> Option<Arc<dyn HostResolver>> {
    RESOLVER.read().clone()
}

tokio::task_local! {
    /// Set for the duration of a [`HostResolver`] call made from
    /// [`resolve_addrs`]. See [`in_host_resolver`] for why.
    pub(super) static IN_HOST_RESOLVER: ();
}

/// True when the current task is already inside a [`HostResolver`] call.
///
/// The hook is backed by meow-rs's own `meow_dns::Resolver`, and a nameserver
/// may be tagged `#PROXY` — i.e. answering the query means dialing a proxy,
/// which means resolving *that* proxy's server hostname, which re-enters the
/// hook. If the two hostnames coincide (the usual case: the proxy carrying
/// DNS is the one being dialed) the resolver's single-flight `inflight` map
/// would make the inner lookup wait on the outer one, deadlocking the dial
/// until it times out. Detecting the re-entry and falling back to the system
/// resolver for the inner lookup breaks the cycle. The whole chain — hook →
/// resolver → DNS client → proxy dial → hook — runs on one task, so a
/// task-local is a precise fence: unrelated concurrent dials keep using the
/// configured DNS.
pub(super) fn in_host_resolver() -> bool {
    IN_HOST_RESOLVER.try_with(|()| ()).is_ok()
}

tokio::task_local! {
    /// Set for the duration of a `proxy.dial_tcp` call made by a
    /// DNS-via-proxy exchange (`meow_dns::client::DnsClient`). See
    /// [`in_dns_via_proxy_dial`] for why.
    static IN_DNS_VIA_PROXY_DIAL: ();
}

/// True when the current task is inside a proxy dial issued by a
/// DNS-via-proxy exchange.
///
/// `IN_HOST_RESOLVER` only covers the `resolve_addrs` hook path: a
/// `#PROXY`-tagged nameserver whose adapter resolves its target through
/// `Resolver::resolve_ips` directly (e.g. `DirectAdapter`'s injected
/// resolver) is not inside a hook call, so the fence above cannot see the
/// re-entry. The DNS exchange therefore marks the whole `proxy.dial_tcp`
/// with this task-local. `Resolver::resolve_ips` checks hosts and cache
/// first, then queries unproxied nameservers without joining the outer
/// query's single-flight entry. The system resolver is the last resort.
pub fn in_dns_via_proxy_dial() -> bool {
    IN_DNS_VIA_PROXY_DIAL.try_with(|()| ()).is_ok()
}

/// Run `fut` with the [`in_dns_via_proxy_dial`] task-local set — the DNS
/// client's counterpart of `resolve_via_hook`'s `IN_HOST_RESOLVER` scope.
pub async fn dns_via_proxy_dial_scope<F: std::future::Future>(fut: F) -> F::Output {
    IN_DNS_VIA_PROXY_DIAL.scope((), fut).await
}

tokio::task_local! {
    /// Set while a proxy-server hostname is being resolved through the
    /// fence-exempt path below.
    static IN_PROXY_SERVER_RESOLUTION: ();
}

/// True when the current task is already resolving a proxy server hostname
/// through [`proxy_server_resolution_scope`].
///
/// The DNS-via-proxy fence exists to stop a resolver from re-entering its own
/// in-flight lookup (`in_dns_via_proxy_dial`). It is deliberately coarse: it
/// also degrades the *proxy server* lookup a rule-routed nameserver dial
/// needs, which is exactly what `dns.proxy-server-nameserver` is for. The
/// resolution path therefore re-enters the pipeline once for that lookup, and
/// this flag bounds it to one level: a proxy-server resolver that itself dials
/// a proxied node degrades the second level instead of recursing.
pub fn in_proxy_server_resolution() -> bool {
    IN_PROXY_SERVER_RESOLUTION.try_with(|()| ()).is_ok()
}

/// Run `fut` with [`in_proxy_server_resolution`] set — the fencing the
/// fence-exempt proxy-server lookup is allowed to take.
pub async fn proxy_server_resolution_scope<F: std::future::Future>(fut: F) -> F::Output {
    IN_PROXY_SERVER_RESOLUTION.scope((), fut).await
}

tokio::task_local! {
    /// The requesting dial's family constraint, carried as resolution
    /// metadata while a host-resolver hook runs. This is deliberately not
    /// part of the DNS plumbing [`DialerOpts`] scope: node socket options
    /// must not steer shared resolver traffic, but an exact `ip-version`
    /// still decides whether a bootstrap answer is usable by the dial that
    /// requested the lookup.
    static RESOLUTION_FAMILY: IpVersion;
}

/// The family constraint carried by the enclosing host-resolution operation,
/// if one is active.
pub fn resolution_family() -> Option<IpVersion> {
    RESOLUTION_FAMILY.try_with(|family| *family).ok()
}

/// Run `fut` with `family` visible as resolution metadata.
pub async fn resolution_family_scope<F: std::future::Future>(
    family: IpVersion,
    fut: F,
) -> F::Output {
    RESOLUTION_FAMILY.scope(family, fut).await
}

/// The family constraint a bootstrap lookup should use. An exact constraint
/// in the nearest dial scope wins — a chained proxy hop may have its own
/// requirement — while the hook metadata fills the exact family that
/// [`DialerOpts::global_only`] cannot represent for the requesting dial.
pub fn requested_ip_version() -> IpVersion {
    let scoped = dialer_opts().ip_version;
    if matches!(scoped, IpVersion::Ipv4 | IpVersion::Ipv6) {
        scoped
    } else {
        resolution_family().unwrap_or(scoped)
    }
}

/// Family used to filter a completed resolution. Re-entered hook lookups
/// still run inside the plumbing `global_only` scope, so they must use the
/// same carried metadata as their bootstrap probe; a primary hook result is
/// filtered only after that scope has ended and therefore uses the caller's
/// own dial scope.
pub(super) fn result_filter_ip_version() -> IpVersion {
    if in_host_resolver() {
        requested_ip_version()
    } else {
        dialer_opts().ip_version
    }
}

/// Snapshot of the resolver re-entry fences that a spawned driver task cannot
/// inherit. The DNS-via-proxy marker is deliberately absent: the driver
/// installs that itself around the adapter dial it performs.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ResolutionFence {
    /// Already inside a host-resolver hook call.
    pub in_host_resolver: bool,
    /// The one proxy-server pipeline exemption has already been used.
    pub in_proxy_server_resolution: bool,
}

impl ResolutionFence {
    /// Conservative union across queries sharing one connection generation:
    /// if any live query arrived under a fence, establishment must honor it.
    pub fn union(self, other: Self) -> Self {
        Self {
            in_host_resolver: self.in_host_resolver || other.in_host_resolver,
            in_proxy_server_resolution: self.in_proxy_server_resolution
                || other.in_proxy_server_resolution,
        }
    }
}

/// Capture the current resolver re-entry fence state.
pub fn resolution_fence() -> ResolutionFence {
    ResolutionFence {
        in_host_resolver: in_host_resolver(),
        in_proxy_server_resolution: in_proxy_server_resolution(),
    }
}

/// Run `fut` with a previously captured [`ResolutionFence`] restored.
pub async fn resolution_fence_scope<F: std::future::Future>(
    fence: ResolutionFence,
    fut: F,
) -> F::Output {
    match (fence.in_host_resolver, fence.in_proxy_server_resolution) {
        (true, true) => {
            IN_HOST_RESOLVER
                .scope((), IN_PROXY_SERVER_RESOLUTION.scope((), fut))
                .await
        }
        (true, false) => IN_HOST_RESOLVER.scope((), fut).await,
        (false, true) => IN_PROXY_SERVER_RESOLUTION.scope((), fut).await,
        (false, false) => fut.await,
    }
}
