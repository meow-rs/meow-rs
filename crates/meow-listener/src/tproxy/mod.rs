mod firewall;
mod orig_dest;
mod udp;

use crate::sniffer::SnifferRuntime;
use firewall::FirewallGuard;
use meow_common::{
    with_dial_timeout, ConnType, InboundRouteOverride, Metadata, Network, TcpKeepaliveConfig,
};
use meow_tunnel::{
    no_write_bytes_view, proxy_conn_tcp_view, proxy_conn_write_bytes_view, tcp_view, DialVia,
    MatchedRule, RelayOptions, ResolvedTarget, Tunnel, UsingProxy, RELAY_BUF_SIZE,
};
use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tracing::{debug, error, info, warn};

/// Default cap on in-flight inbound connections per listener when the
/// listener config doesn't set `max-connections` (mirrors
/// `mixed::DEFAULT_MAX_CONNECTIONS` — kept as a separate constant rather than
/// an import so `listener-tproxy` stays usable without `listener-mixed`
/// enabled). `0` explicitly disables the cap.
pub const DEFAULT_MAX_CONNECTIONS: usize = 256;

pub struct TProxyListener {
    tunnel: Tunnel,
    listen_addr: SocketAddr,
    sniffer: Option<Arc<SnifferRuntime>>,
    routing_mark: Option<u32>,
    name: String,
    max_connections: usize,
    /// Whether meow installs and owns the platform firewall rules
    /// (nftables/pf) for this listener. `false` leaves rule management to
    /// an external system — no `nft`/`pfctl` invocation, no upstream
    /// bypass-IP collection, no rule cleanup on exit (issue #563).
    firewall: bool,
    /// Opt-in Linux UDP TPROXY datagram path on the same port (issue
    /// #564). Requires `firewall: false` — the deployer owns the
    /// PREROUTING TPROXY rules, fwmark, and policy routing.
    udp: bool,
    /// Per-flow UDP idle timeout (both directions refresh it).
    udp_timeout: std::time::Duration,
    /// Keepalive knobs applied to every accepted socket (see
    /// [`crate::tcp_posture`]); `enabled: false` writes no keepalive
    /// sockopts. `TCP_NODELAY` is unconditional.
    tcp_keepalive: TcpKeepaliveConfig,
    /// TCP arrives by real TPROXY (mihomo `tproxy-port`), not REDIRECT: the
    /// accepted socket's local address is the original destination. The
    /// listening socket must be bound by [`bind_tcp`] with `transparent`.
    transparent: bool,
    /// Fallible setup performed by [`Self::prepare`] — carried so `run_on`
    /// spawns nothing that can fail inside a detached task (issue #641).
    prepared: Option<Prepared>,
    /// `listeners[].proxy`/`rule` — the named-listener route override
    /// stamped onto every flow's `Metadata` (TCP and UDP TPROXY).
    route_override: Option<InboundRouteOverride>,
    client_acl: Option<Arc<meow_common::LanAcl>>,
}

/// Abort the UDP multiplexer if the TCP listener frame exits or is
/// cancelled; otherwise the detached spawn would outlive its listener.
#[cfg(target_os = "linux")]
struct AbortUdpTaskOnDrop(tokio::task::AbortHandle);

#[cfg(target_os = "linux")]
impl Drop for AbortUdpTaskOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Fallible setup artifacts held on the listener between
/// [`TProxyListener::prepare`] and [`TProxyListener::run_on`]. `Drop` on
/// the firewall guard tears the rules down.
struct Prepared {
    /// Address the setup was performed against — `run_on` rejects the
    /// served socket if it resolves to a different address, so firewall
    /// rules and the transparent UDP socket(s) can't silently land on a
    /// different port than the TCP listener.
    bound_addr: SocketAddr,
    firewall: Option<FirewallGuard>,
    /// Host interface addresses snapshotted at `prepare` for the
    /// self-target half of [`is_safe_orig_dst`]; `None` keeps the
    /// conservative same-port rule (interface enumeration unavailable).
    local_addrs: Option<Arc<HashSet<IpAddr>>>,
    /// Bound transparent UDP ingress socket(s) (Linux `udp: true` only).
    /// The family fan-out is atomic at prepare time.
    #[cfg(target_os = "linux")]
    udp_ingresses: Option<udp::UdpIngresses>,
}

impl TProxyListener {
    pub fn new(
        tunnel: Tunnel,
        listen_addr: SocketAddr,
        enable_sni: bool,
        routing_mark: Option<u32>,
        name: String,
    ) -> Self {
        // Deprecated `enable_sni` knob: synthesise a minimal sniffer config.
        let sniffer = if enable_sni {
            warn!(
                "`enable_sni` is deprecated; migrate to the top-level `sniffer:` block. \
                Accepting as `sniffer.enable: true, sniff.TLS.ports: [443]` for this release; \
                an explicit `sniffer:` block — even `enable: false` — wins when present. \
                Will be removed in a future version."
            );
            let cfg = meow_common::SnifferConfig {
                enable: true,
                tls_ports: vec![443],
                http_ports: Vec::new(),
                ..Default::default()
            };
            Some(Arc::new(SnifferRuntime::new(cfg)))
        } else {
            None
        };
        Self {
            tunnel,
            listen_addr,
            sniffer,
            routing_mark,
            name,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            firewall: true,
            udp: false,
            udp_timeout: std::time::Duration::from_secs(60),
            tcp_keepalive: TcpKeepaliveConfig::default(),
            transparent: false,
            prepared: None,
            route_override: None,
            client_acl: None,
        }
    }

    pub fn with_sniffer(mut self, sniffer: Arc<SnifferRuntime>) -> Self {
        self.sniffer = sniffer.is_enabled().then_some(sniffer);
        self
    }

    /// Override the cap on in-flight inbound connections (default
    /// [`DEFAULT_MAX_CONNECTIONS`]). `0` disables the cap.
    pub fn with_max_connections(mut self, max: usize) -> Self {
        self.max_connections = max;
        self
    }

    /// Set `false` to delegate firewall rule management to an external
    /// system (issue #563): the listener only accepts TCP REDIRECT'd
    /// connections and recovers the original destination; no nftables/pf
    /// rules are installed, probed, or cleaned up. Default `true`.
    /// Call before [`Self::prepare`] — mutating after prepare discards
    /// the prepared firewall artifacts (guard dropped → rules removed).
    pub fn with_firewall(mut self, enabled: bool) -> Self {
        self.firewall = enabled;
        self.prepared = None;
        self
    }

    /// Take TCP by real TPROXY (mihomo `type: tproxy`) instead of
    /// REDIRECT: the accepted socket's local address IS the original
    /// destination, so no `SO_ORIGINAL_DST`/conntrack recovery runs.
    /// Requires `firewall: false` (meow's managed rules are REDIRECT) and
    /// a socket bound by [`bind_tcp`] with `transparent` — enforced at
    /// config-parse and again at [`Self::prepare`]. Call before `prepare`
    /// — mutating after prepare discards the prepared artifacts.
    #[must_use]
    pub fn with_transparent(mut self, enabled: bool) -> Self {
        self.transparent = enabled;
        self.prepared = None;
        self
    }

    /// Enable the Linux UDP TPROXY datagram path on the listener's port
    /// (issue #564). `udp_timeout` is the per-flow idle timeout. Linux-only
    /// and external-firewall-only in this release — both are enforced at
    /// config-parse and again at [`Self::prepare`]. Call before `prepare`
    /// — mutating after prepare discards the prepared artifacts.
    pub fn with_udp(mut self, enabled: bool, udp_timeout: std::time::Duration) -> Self {
        self.udp = enabled;
        self.udp_timeout = udp_timeout;
        self.prepared = None;
        self
    }

    /// Override the TCP keepalive posture applied to every accepted socket
    /// (default [`TcpKeepaliveConfig::default`]). `enabled: false` performs
    /// no keepalive `setsockopt` at all.
    pub fn with_tcp_keepalive(mut self, cfg: TcpKeepaliveConfig) -> Self {
        self.tcp_keepalive = cfg;
        self
    }

    /// Install the named listener's `proxy:`/`rule:` route override —
    /// stamped onto every flow's `Metadata` before routing (TCP and the
    /// UDP TPROXY path alike).
    pub fn with_route_override(mut self, ov: Option<InboundRouteOverride>) -> Self {
        self.route_override = ov;
        self
    }

    pub fn with_client_acl(mut self, acl: Option<Arc<meow_common::LanAcl>>) -> Self {
        self.client_acl = acl;
        self
    }

    /// Bind on `listen_addr` and serve — performs the fallible firewall/
    /// UDP setup internally via [`Self::prepare`]. Callers that spawn
    /// this in a detached task should instead bind the socket, call
    /// `prepare`, and spawn [`Self::run_on`] so setup failures surface
    /// at spawn time (issue #641).
    pub async fn run(self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        // Bind first so a port-0 listen can resolve to the OS-assigned port
        // before firewall rules are installed against it.
        let listener = bind_tcp(self.listen_addr, self.transparent)?;
        self.run_on(listener).await
    }

    /// Perform the fallible setup — platform/udp gate checks, managed
    /// firewall rules, and the UDP `IP_TRANSPARENT` socket — eagerly, so a
    /// caller spawning [`Self::run_on`] in a detached task can fail the
    /// listener before the bound TCP socket is handed over (issue #641).
    /// `bound_addr` is the resolved listen addr (post port-0 resolution)
    /// — it must be the `local_addr()` of the socket later passed to
    /// [`Self::run_on`], or the prepared firewall/UDP artifacts would
    /// target a different port than the one accepting TCP (`run_on`
    /// returns a hard error on mismatch).
    pub async fn prepare(
        mut self,
        bound_addr: SocketAddr,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        // Set up firewall redirect rules (tears down on drop) — skipped
        // entirely under external firewall management: no bypass-IP
        // collection, no nft/pfctl invocation, no cleanup ownership
        // (issue #563). An externally-managed listener without rules in
        // place accepts nothing; that is the deployer's contract.
        //
        // `FirewallGuard::setup` doubles as the unsupported-platform gate —
        // `firewall: false` must not smuggle a dead listener onto a platform
        // where orig-dest recovery cannot work, so keep the gate explicit.
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        if !self.firewall {
            return Err("transparent proxy is not supported on this platform".into());
        }

        // Validate the UDP opt-in BEFORE any firewall work — an invalid
        // combination must not install-then-remove rules on the way out.
        if self.transparent && self.firewall {
            return Err(
                "tproxy transparent (TPROXY) tcp requires `firewall: false` — \
                 meow's managed rules are REDIRECT"
                    .into(),
            );
        }
        if self.udp && self.firewall {
            return Err(
                "tproxy `udp: true` requires `firewall: false` — meow does not \
                 manage UDP TPROXY rules/policy routing"
                    .into(),
            );
        }

        let firewall = if self.firewall {
            // `collect_proxy_server_ips` does blocking `getaddrinfo` per
            // domain-shaped upstream and `FirewallGuard::setup` shells out
            // to nft/pfctl — keep both off the async startup path's worker
            // so a slow resolver doesn't serialize the listener loop.
            let tunnel = self.tunnel.clone();
            let port = bound_addr.port();
            let routing_mark = self.routing_mark;
            let guard = tokio::task::spawn_blocking(move || {
                let bypass_ips = collect_proxy_server_ips(&tunnel);
                FirewallGuard::setup(port, routing_mark, &bypass_ips)
            })
            .await
            .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> {
                format!("firewall setup task: {e}").into()
            })?
            .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> {
                // `firewall: false` is only a remedy where orig-dest
                // recovery can work — on other platforms the external
                // gate above refuses too, so don't send users down a
                // dead end.
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                let e = format!(
                    "{e} — to manage firewall rules externally (no nft/pfctl \
                     required), declare this listener under `listeners:` \
                     with `firewall: false`"
                );
                e.into()
            })?;
            Some(guard)
        } else {
            None
        };

        // #564/#1017: opt-in Linux UDP TPROXY datagram path on the same
        // bound port. Both invariants are re-enforced here even though
        // config parsing already rejects `udp` + managed firewall and the
        // unsupported IPv6 listen shapes — programmatic constructors get
        // the same contract. Binding is atomic: when `[::]` needs both
        // families and one fails, the other socket is dropped with the
        // error return rather than publishing a half-dual-stack listener.
        #[cfg(target_os = "linux")]
        let udp_ingresses = if self.udp {
            let sockets = udp::bind_transparent(bound_addr).map_err(
                |e| -> Box<dyn std::error::Error + Send + Sync> {
                    format!(
                        "tproxy `udp` transparent socket on {bound_addr} failed \
                             (needs CAP_NET_ADMIN/CAP_NET_RAW): {e}"
                    )
                    .into()
                },
            )?;
            Some(sockets)
        } else {
            None
        };
        #[cfg(not(target_os = "linux"))]
        if self.udp {
            return Err("tproxy `udp: true` is Linux-only in this release".into());
        }
        #[cfg(not(target_os = "linux"))]
        if self.transparent {
            return Err("tproxy `transparent: true` (TPROXY) is Linux-only".into());
        }

        // Snapshot the host's interface addresses for the self-target
        // half of `is_safe_orig_dst` — on a wildcard bind, "self" is a
        // destination at the listener's port on one of OUR addresses,
        // not merely any same-port destination. One `getifaddrs` walk
        // per prepare, not per connection.
        let local_addrs = local_addr_snapshot(bound_addr).map(Arc::new);

        self.prepared = Some(Prepared {
            bound_addr,
            firewall,
            local_addrs,
            #[cfg(target_os = "linux")]
            udp_ingresses,
        });
        Ok(self)
    }

    /// Serve on an already-bound socket, letting the caller resolve a
    /// `port: 0` ephemeral listener to its OS-assigned port first. Firewall
    /// redirect rules are installed against the socket's actual local port,
    /// so ephemeral listeners redirect correctly. Runs [`Self::prepare`]
    /// internally when the caller didn't — embedders that spawn this in a
    /// detached task should `prepare` first so setup failures surface at
    /// spawn time. Errors when a caller-`prepare`d listener is served a
    /// socket whose `local_addr()` differs from the prepared address.
    pub async fn run_on(
        mut self,
        listener: TcpListener,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let bound_addr = listener.local_addr().unwrap_or(self.listen_addr);
        if self.prepared.is_none() {
            self = self.prepare(bound_addr).await?;
        }
        let prepared = self.prepared.take().expect("prepare fills the slot");
        if prepared.bound_addr != bound_addr {
            return Err(format!(
                "TProxyListener::prepare ran against {} but run_on serves {} — \
                 firewall rules/UDP socket(s) would bind the wrong port",
                prepared.bound_addr, bound_addr
            )
            .into());
        }
        // The guard keeps the managed ruleset alive for the loop's lifetime.
        let _firewall = prepared.firewall;
        let local_addrs = prepared.local_addrs;

        #[cfg(target_os = "linux")]
        let mut _udp_task = None;
        #[cfg(target_os = "linux")]
        if let Some(udp_ingresses) = prepared.udp_ingresses {
            let udp_tunnel = self.tunnel.clone();
            let udp_timeout = self.udp_timeout;
            let udp_max = self.max_connections;
            let udp_name = self.name.clone();
            let udp_port = bound_addr.port();
            let udp_addrs = local_addrs.clone();
            let udp_override = self.route_override.clone();
            let udp_client_acl = self.client_acl.clone();
            // `run_udp` retries socket errors internally and only ends via
            // abort. Keep an abort handle scoped to this frame so both
            // ingress sockets and their reply dispatcher die with the TCP
            // listener instead of becoming a detached task.
            let task = tokio::spawn(async move {
                udp::run_udp(
                    udp_tunnel,
                    udp_ingresses,
                    udp_timeout,
                    udp_max,
                    udp_name,
                    udp_port,
                    udp_addrs,
                    udp_override,
                    udp_client_acl,
                )
                .await;
            });
            _udp_task = Some(AbortUdpTaskOnDrop(task.abort_handle()));
            info!(
                "TProxy listener '{}': UDP TPROXY active on {} (external rules \
                 must steer LAN datagrams here — see docs/tproxy-gateway.md)",
                self.name, bound_addr
            );
        }

        if self.max_connections == 0 {
            info!(
                "TProxy listener '{}' started on {} (max_connections=unlimited)",
                self.name, bound_addr
            );
        } else {
            info!(
                "TProxy listener '{}' started on {} (max_connections={})",
                self.name, bound_addr, self.max_connections
            );
        }

        if !self.firewall {
            info!(
                "TProxy listener '{}': external firewall management — no rules \
                 installed or cleaned up; TCP {} (and loop-prevention \
                 bypass) is the deployer's responsibility",
                self.name,
                if self.transparent {
                    "TPROXY"
                } else {
                    "REDIRECT"
                }
            );
        }

        // Scope decision for the pf path (#248): the managed ruleset
        // intercepts loopback-traversing IPv4 TCP only; steering real
        // outbound (en0) traffic stays a manual, documented pf detour rather
        // than something meow rewrites the host's pf config for. Surface that
        // at startup so "tproxy is on but my browser isn't proxied" is
        // explained by the log, not a silent surprise. Under external
        // management meow's ruleset isn't installed — the deployer's rules
        // decide the scope, so the note would be misleading.
        #[cfg(target_os = "macos")]
        if self.firewall {
            info!(
                "TProxy on macOS intercepts loopback IPv4 TCP only; real outbound \
                 traffic needs the manual route-to detour (docs/tproxy-macos.md) — \
                 for full transparent proxying use the TUN inbound (docs/tun.md)"
            );
        }

        let tunnel = self.tunnel;
        let sniffer = self.sniffer;
        let name = self.name;
        let max_connections = self.max_connections;
        let tcp_keepalive = self.tcp_keepalive;
        let transparent = self.transparent;
        let route_override = self.route_override;
        let client_acl = self.client_acl;
        bounded_accept_loop(listener, max_connections, name.clone(), client_acl, {
            move |stream, src_addr| {
                let tunnel = tunnel.clone();
                let sniffer = sniffer.clone();
                let name = name.clone();
                let local_addrs = local_addrs.clone();
                let route_override = route_override.clone();
                // First thing on the accepted socket — before orig-dest
                // recovery, sniffer peek, or relay, and in the accept loop
                // itself rather than the spawned task (matching mixed and
                // shadowsocks) — so nodelay covers the first bytes and a dead
                // peer is reaped even before its task is ever polled.
                crate::tcp_posture::apply(&stream, tcp_keepalive, &name);
                async move {
                    if let Err(e) = handle_tproxy_conn(
                        tunnel,
                        stream,
                        src_addr,
                        bound_addr,
                        transparent,
                        local_addrs,
                        sniffer,
                        name,
                        route_override,
                    )
                    .await
                    {
                        debug!("TProxy connection error from {src_addr}: {e}");
                    }
                }
            }
        })
        .await
    }
}

/// Accept loop bounded by an optional `max_connections` semaphore: a permit
/// is acquired *before* `accept()` (back-pressuring the TCP listen queue
/// instead of spawning unboundedly and bloating RSS — issue #435) and
/// released once `handle`'s future completes. `max_connections == 0`
/// disables the cap.
///
/// Extracted as a free function generic over the per-connection handler so
/// the concurrency-cap invariant can be pinned by a unit test (see `tests`
/// below) without needing a live firewall/redirect setup, which
/// [`TProxyListener::run_on`] requires before reaching this loop.
async fn bounded_accept_loop<F, Fut>(
    listener: TcpListener,
    max_connections: usize,
    name: String,
    client_acl: Option<Arc<meow_common::LanAcl>>,
    mut handle: F,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    F: FnMut(TcpStream, SocketAddr) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let conn_limit: Option<Arc<Semaphore>> = if max_connections > 0 {
        Some(Arc::new(Semaphore::new(max_connections)))
    } else {
        None
    };
    let mut warned_saturated = false;
    // A persistent accept failure (fd exhaustion) must not spin the loop
    // or flood the log; a transient one must not be delayed meaningfully.
    let mut accept_backoff = meow_common::ErrorBackoff::new();

    loop {
        // Log, back off, and continue on accept errors (matching mixed.rs)
        // rather than propagating: a transient EMFILE/ECONNABORTED must not
        // tear down `run_on`'s `_firewall` guard and take the redirect rules
        // with it. Loud only when the backoff engaged (socket-level failure,
        // error! so fd-exhaustion events are visible at default log levels);
        // per-connection errors are queue progress and stay at debug!.
        let (stream, src_addr) = match listener.accept().await {
            Ok(v) => {
                accept_backoff.succeeded();
                v
            }
            Err(e) => {
                if accept_backoff.failed(&e).await {
                    error!("TProxy listener '{}' accept error: {e}", name);
                } else {
                    debug!("TProxy listener '{}' accept error: {e}", name);
                }
                continue;
            }
        };

        if let Some(acl) = &client_acl {
            if !acl.allows(src_addr.ip()) {
                debug!(
                    "TProxy listener '{}' dropped {src_addr}: rejected by client ACL",
                    name
                );
                continue;
            }
        }

        let permit = if let Some(sem) = &conn_limit {
            let sem = Arc::clone(sem);
            if sem.available_permits() == 0 && !warned_saturated {
                warn!(
                    "TProxy listener '{}' saturated at {} concurrent connections; new clients will queue",
                    name, max_connections
                );
                warned_saturated = true;
            }
            match sem.acquire_owned().await {
                Ok(p) => {
                    if warned_saturated {
                        debug!("TProxy listener '{}' has free capacity again", name);
                        warned_saturated = false;
                    }
                    Some(p)
                }
                Err(_) => return Ok(()), // semaphore closed → shutdown
            }
        } else {
            None
        };

        let fut = handle(stream, src_addr);
        tokio::spawn(async move {
            fut.await;
            drop(permit);
        });
    }
}

/// Collect all upstream proxy server IPs from the tunnel's proxy map.
/// These IPs must be excluded from firewall redirection to prevent loops.
fn collect_proxy_server_ips(tunnel: &Tunnel) -> Vec<IpAddr> {
    let route = tunnel.route_snapshot();
    let proxies = &route.proxies;
    let mut ips = HashSet::new();

    for proxy in proxies.values() {
        let addr_str = proxy.addr();
        if addr_str.is_empty() {
            continue;
        }

        // Try parsing as ip:port directly
        if let Ok(sock) = addr_str.parse::<SocketAddr>() {
            ips.insert(sock.ip());
            continue;
        }

        // Try parsing as just an IP
        if let Ok(ip) = addr_str.parse::<IpAddr>() {
            ips.insert(ip);
            continue;
        }

        // Try DNS resolution for host:port
        if let Ok(resolved) = addr_str.to_socket_addrs() {
            for sock in resolved {
                ips.insert(sock.ip());
            }
        }
    }

    let result: Vec<IpAddr> = ips.into_iter().collect();
    info!(
        "Collected {} upstream proxy IPs for firewall bypass: {:?}",
        result.len(),
        result
    );
    result
}

pub fn bind_tcp(addr: SocketAddr, transparent: bool) -> std::io::Result<TcpListener> {
    let socket = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    socket.set_reuseaddr(true)?;
    if transparent {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::io::AsRawFd;
            let set_transparent = |level: libc::c_int, name: libc::c_int, label: &str| {
                let one: libc::c_int = 1;
                let ret = unsafe {
                    libc::setsockopt(
                        socket.as_raw_fd(),
                        level,
                        name,
                        std::ptr::from_ref(&one).cast(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    )
                };
                if ret != 0 {
                    let e = std::io::Error::last_os_error();
                    if e.raw_os_error() == Some(libc::EPERM) {
                        return Err(std::io::Error::new(
                            e.kind(),
                            format!("{label}: {e} (needs CAP_NET_ADMIN)"),
                        ));
                    }
                    return Err(e);
                }
                Ok(())
            };
            set_transparent(libc::SOL_IP, libc::IP_TRANSPARENT, "IP_TRANSPARENT")?;
            if !addr.is_ipv4() {
                set_transparent(libc::SOL_IPV6, libc::IPV6_TRANSPARENT, "IPV6_TRANSPARENT")?;
            }
        }
        #[cfg(not(target_os = "linux"))]
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "transparent (TPROXY) tcp is Linux-only",
        ));
    }
    socket.bind(addr)?;
    socket.listen(1024)
}

/// Snapshot the host's interface addresses for [`is_safe_orig_dst`]'s
/// self-target check: the `getifaddrs` table on unix; `{bound addr,
/// loopbacks}` elsewhere. `None` means enumeration failed — the caller
/// then keeps the conservative same-port rule.
#[allow(
    clippy::unnecessary_wraps,
    reason = "the Option is load-bearing on unix (enumeration can fail); \
              the non-unix arm is infallible but must match the signature"
)]
fn local_addr_snapshot(bound: SocketAddr) -> Option<HashSet<IpAddr>> {
    #[cfg(any(unix, windows))]
    {
        if let Some(addrs) = meow_common::local_interface_addrs() {
            return Some(addrs.into_iter().collect());
        }
        warn!(
            "tproxy: could not enumerate local interface addresses — a same-port \
             destination on a wildcard bind is treated as self (conservative)"
        );
        let _ = bound;
        None
    }
    #[cfg(not(any(unix, windows)))]
    {
        let mut addrs = HashSet::new();
        if !bound.ip().is_unspecified() {
            addrs.insert(bound.ip());
        }
        addrs.insert(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        addrs.insert(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));
        Some(addrs)
    }
}

/// Whether a kernel-recovered `orig_dst` is a plausible client
/// destination. Self-targeting: a connection or datagram aimed at the
/// listener's own endpoint (stray direct traffic, or a deployer who also
/// steers OUTPUT) would otherwise self-reinject — the outbound dial
/// lands back in this socket and each round spawns a fresh flow until
/// the cap. On a wildcard bind "self" means the listener's port on one
/// of the host's own addresses (`local_addrs`, snapshotted at
/// `prepare`): a remote service that merely shares the port number is
/// NOT self and now passes — the remaining over-block is a remote
/// service on a LOCAL address at the listener port, which genuinely is
/// this listener. `local_addrs: None` (enumeration unavailable) keeps
/// the conservative rule: any same-port destination on a wildcard bind
/// is self. Port 0, unspecified, loopback, multicast, and broadcast can
/// never be a real LAN-client destination either.
pub(super) fn is_safe_orig_dst(
    orig_dst: SocketAddr,
    local_addr: SocketAddr,
    local_addrs: Option<&HashSet<IpAddr>>,
) -> bool {
    // Canonicalize so an IPv4-mapped `::ffff:a.b.c.d` — a `[::]`-bound
    // listener's view of a v4 endpoint — hits the same checks as its v4
    // spelling: the loopback/multicast/broadcast arms are
    // family-specific, and `local_addrs` stores native-family addresses.
    let dst_ip = orig_dst.ip().to_canonical();
    let local_ip = local_addr.ip().to_canonical();
    let self_target = orig_dst.port() == local_addr.port()
        && (dst_ip == local_ip
            || (local_ip.is_unspecified() && local_addrs.is_none_or(|set| set.contains(&dst_ip))));
    !(orig_dst.port() == 0
        || self_target
        || dst_ip.is_unspecified()
        || dst_ip.is_loopback()
        || dst_ip.is_multicast()
        || dst_ip == IpAddr::V4(std::net::Ipv4Addr::BROADCAST))
}

/// Whether a tproxy flow originated on this host rather than a routed
/// LAN/external peer. Checked against the host's local interface address
/// snapshot (`local_addrs`) instead of trusting `self.firewall`: a
/// wildcard-bound managed listener can still receive redirected LAN/VM
/// traffic, while an externally managed local OUTPUT listener (`firewall:
/// false`, including `transparent: true` / `udp: true`) legitimately carries
/// host-local flows.
pub(super) fn is_local_tproxy_source(
    src_ip: IpAddr,
    local_addrs: Option<&HashSet<IpAddr>>,
) -> bool {
    let src_ip = src_ip.to_canonical();
    src_ip.is_loopback() || local_addrs.is_some_and(|set| set.contains(&src_ip))
}

#[allow(
    clippy::too_many_arguments,
    reason = "each argument is per-listener state the accept loop snapshots \
              once; a struct would only rename the list it already threads"
)]
async fn handle_tproxy_conn(
    tunnel: Tunnel,
    stream: tokio::net::TcpStream,
    src_addr: SocketAddr,
    listen_addr: SocketAddr,
    transparent: bool,
    local_addrs: Option<Arc<HashSet<IpAddr>>>,
    sniffer: Option<Arc<SnifferRuntime>>,
    name: String,
    route_override: Option<InboundRouteOverride>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Recover the original destination address: under TPROXY the kernel
    // hands over the connection with its original destination as the local
    // address; under REDIRECT conntrack keeps it.
    let orig_dst = if transparent {
        stream.local_addr()?
    } else {
        orig_dest::get_original_dst(&stream, listen_addr)?
    };
    // A `[::]`-bound listener reports v4 endpoints IPv4-mapped
    // (`::ffff:a.b.c.d`) — canonicalize both addrs so the safety check's
    // family-specific arms and the downstream rule matching see the real
    // family.
    let orig_dst = SocketAddr::new(orig_dst.ip().to_canonical(), orig_dst.port());
    let src_addr = SocketAddr::new(src_addr.ip().to_canonical(), src_addr.port());

    // Self-connection and junk destinations, as on the UDP path: a
    // stray connect to the listener's own endpoint would otherwise dial
    // back in and loop until the connection cap.
    if !is_safe_orig_dst(orig_dst, listen_addr, local_addrs.as_deref()) {
        return Err(format!("original destination {orig_dst} is not routable (loop guard)").into());
    }

    let local_origin = is_local_tproxy_source(src_addr.ip(), local_addrs.as_deref());
    handle_tproxy_flow(
        tunnel,
        stream,
        src_addr,
        orig_dst,
        listen_addr,
        local_origin,
        sniffer,
        name,
        route_override,
    )
    .await
}

/// Everything after original-destination recovery, split out so tests can
/// drive the flow with a plain loopback socket (`SO_ORIGINAL_DST` /
/// `DIOCNATLOOK` only succeed on genuinely redirected connections).
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is an independent inbound-scoped value the \
              handler forwards; bundling them only renames the list"
)]
async fn handle_tproxy_flow(
    tunnel: Tunnel,
    mut stream: tokio::net::TcpStream,
    src_addr: SocketAddr,
    orig_dst: SocketAddr,
    listen_addr: SocketAddr,
    local_origin: bool,
    sniffer: Option<Arc<SnifferRuntime>>,
    name: String,
    route_override: Option<InboundRouteOverride>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Build initial metadata with IP-literal host for sniffer / DNS-snoop.
    let mut metadata = Metadata {
        network: Network::Tcp,
        conn_type: ConnType::TProxy,
        src_ip: Some(src_addr.ip()),
        src_port: src_addr.port(),
        dst_ip: Some(orig_dst.ip()),
        dst_port: orig_dst.port(),
        in_name: name.into(),
        in_port: listen_addr.port(),
        local_origin,
        ..Default::default()
    };
    // The named listener's `proxy:`/`rule:` override stamps before the
    // sniff and the route scan (upstream Additions order).
    if let Some(ov) = &route_override {
        ov.apply(&mut metadata);
    }

    // Recover hostname:
    // 1. Pre-fill active Fake-IP or mapping-mode DNS snooping reverse lookup
    // 2. SnifferRuntime (TLS SNI or HTTP Host) — respects `override-destination`
    //    without unconditionally clobbering the snooped/FakeIP domain.
    tunnel.inner().prefill_inbound_host(&mut metadata);
    if let Some(rt) = sniffer.as_deref() {
        rt.sniff(&stream, &mut metadata).await;
    }

    debug!(
        "TProxy {} -> {} (host: {})",
        src_addr,
        orig_dst,
        if metadata.host.is_empty() {
            "<none>"
        } else {
            &metadata.host
        }
    );

    let inner = tunnel.inner();
    // Fake-IP → host rewrite / unmapped-fake-IP drop (issue #618). Runs
    // after the sniffer + snoop recovery above so a still-known host
    // rescues the flow instead of dropping it.
    if matches!(
        inner.pre_handle_metadata(&mut metadata),
        meow_tunnel::PreHandleVerdict::Drop
    ) {
        return Err("unmapped fake-ip destination".into());
    }
    // Lazy resolution, the same contract plain TCP flows get: fake-IP
    // rescue above may have cleared `dst_ip` after recovering the
    // hostname, and a staged conditional SUB-RULE reports its IP demand
    // to the demand gate — the lazy path resolves then re-scans. A flow
    // matched by a domain rule never pays the resolution (issue #974
    // review — the eager `pre_resolve` could not answer a staged demand
    // at all).
    let admission = inner.tcp_admission();
    let Some(ResolvedTarget {
        adapter: proxy,
        rule_name,
        rule_payload,
        route,
    }) = inner.resolve_proxy_lazy(&mut metadata).await
    else {
        return Err("no matching rule".into());
    };
    // The registry pin is needed only until the dial resolves its chained
    // front hops — a long-lived relay must not pin the generation.
    let mut route = Some(route);

    info!(
        "{} --> {} match {} using {}",
        metadata.source_address(),
        metadata.remote_address(),
        MatchedRule::new(&rule_name, &rule_payload, proxy.name()),
        UsingProxy::new(proxy.as_ref(), &metadata)
    );

    let Some(_guard) = admission.track_named(&metadata, rule_name, rule_payload, proxy.as_ref())
    else {
        return Ok(());
    };

    // Relay buffers on the future's stack — zero per-relay heap allocation (ADR-0011 T6).
    let mut relay_buf_up = [0u8; RELAY_BUF_SIZE];
    let mut relay_buf_dn = [0u8; RELAY_BUF_SIZE];

    _guard
        .run_until_closed(async {
            let (dial, pick) = meow_proxy::group::watch_dial_pick(with_dial_timeout(
                proxy.name(),
                proxy.dial_tcp(&metadata),
            ))
            .await;
            drop(route.take());
            match dial {
                Ok(mut remote) => {
                    drop(pick);
                    let up = Arc::clone(_guard.counters());
                    let dn = Arc::clone(_guard.counters());
                    match RelayOptions::new()
                        .with_tcp_views(tcp_view, proxy_conn_tcp_view)
                        .with_write_bytes_views(no_write_bytes_view, proxy_conn_write_bytes_view)
                        .with_callbacks(
                            |n| {
                                inner
                                    .stats
                                    .record_upload(&up, n as meow_common::atomic::Int);
                            },
                            |n| {
                                inner
                                    .stats
                                    .record_download(&dn, n as meow_common::atomic::Int);
                            },
                        )
                        .with_idle_timeout(inner.tcp_idle_timeout())
                        .run(
                            &mut stream,
                            &mut *remote,
                            &mut relay_buf_up,
                            &mut relay_buf_dn,
                        )
                        .await
                    {
                        Ok((up, down)) => {
                            debug!("TProxy relay closed: up={up} down={down}");
                        }
                        Err(e) => debug!("TProxy relay error: {e}"),
                    }
                }
                Err(e) => warn!(
                    "{} {} dial error using {}: {}",
                    metadata.conn_type,
                    metadata.remote_address(),
                    DialVia::new(proxy.as_ref(), pick, &metadata),
                    e
                ),
            }
        })
        .await;
    // _guard drops here, removing the entry from Statistics.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::sync::{mpsc, Notify};

    /// Regression test for issue #435: a `max_connections: N` cap must never
    /// let more than `N` handler futures run concurrently, even when far more
    /// than `N` clients connect at once.
    ///
    /// The handler blocks on a shared `Notify` until told to proceed, so the
    /// test can deterministically observe the in-flight count saturate at
    /// exactly `N` (rather than racing against real work durations).
    #[tokio::test]
    async fn accept_loop_never_exceeds_max_connections() {
        const CAP: usize = 3;
        const CLIENTS: usize = 10;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_observed = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Notify::new());
        // Signalled once `CAP` handlers are simultaneously in flight, so the
        // driver knows saturation was actually reached before releasing them.
        let saturated = Arc::new(Notify::new());

        let in_flight_h = Arc::clone(&in_flight);
        let max_observed_h = Arc::clone(&max_observed);
        let release_h = Arc::clone(&release);
        let saturated_h = Arc::clone(&saturated);

        let loop_task = tokio::spawn(async move {
            bounded_accept_loop(
                listener,
                CAP,
                "test-tproxy".to_string(),
                None,
                move |stream, _src| {
                    let in_flight = Arc::clone(&in_flight_h);
                    let max_observed = Arc::clone(&max_observed_h);
                    let release = Arc::clone(&release_h);
                    let saturated = Arc::clone(&saturated_h);
                    async move {
                        drop(stream);
                        let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                        max_observed.fetch_max(now, Ordering::SeqCst);
                        if now == CAP {
                            saturated.notify_one();
                        }
                        release.notified().await;
                        in_flight.fetch_sub(1, Ordering::SeqCst);
                    }
                },
            )
            .await
        });

        // Dial all clients up front; only CAP permits exist, so at most CAP
        // handlers can be in flight no matter how many connections arrive.
        let (done_tx, mut done_rx) = mpsc::channel::<()>(CLIENTS);
        for _ in 0..CLIENTS {
            let done_tx = done_tx.clone();
            tokio::spawn(async move {
                let _ = TcpStream::connect(addr).await;
                let _ = done_tx.send(()).await;
            });
        }
        drop(done_tx);

        // Wait until the cap is actually saturated before asserting on it.
        tokio::time::timeout(Duration::from_secs(5), saturated.notified())
            .await
            .expect("cap was never saturated");
        assert_eq!(
            in_flight.load(Ordering::SeqCst),
            CAP,
            "in-flight count should sit exactly at the cap once saturated"
        );

        // Release handlers one at a time; the in-flight count must never
        // exceed CAP as the remaining queued clients get admitted.
        for _ in 0..CLIENTS {
            release.notify_one();
            tokio::time::sleep(Duration::from_millis(5)).await;
            assert!(
                in_flight.load(Ordering::SeqCst) <= CAP,
                "in-flight count exceeded the configured cap"
            );
        }

        // Drain remaining client-side completions (best-effort; some may
        // have failed to dial if the OS backlog was briefly full).
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            for _ in 0..CLIENTS {
                done_rx.recv().await;
            }
        })
        .await;

        loop_task.abort();
        assert_eq!(
            max_observed.load(Ordering::SeqCst),
            CAP,
            "cap should have been reached but never exceeded"
        );
    }

    /// Regression test for the `max_connections == 0` sentinel: it must
    /// disable the cap entirely (no semaphore), letting far more handler
    /// futures run concurrently than any small numeric cap would allow.
    #[tokio::test]
    async fn accept_loop_unbounded_when_max_connections_is_zero() {
        // Deliberately larger than any small cap (e.g. the CAP=3 used by
        // `accept_loop_never_exceeds_max_connections`) so saturating this
        // many concurrent handlers proves `0` truly means unbounded rather
        // than merely "a bigger-than-3 limit".
        const CLIENTS: usize = 20;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_observed = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Notify::new());
        // Signalled once all CLIENTS handlers are simultaneously in flight,
        // proving no cap ever throttled admission below that count.
        let all_in_flight = Arc::new(Notify::new());

        let in_flight_h = Arc::clone(&in_flight);
        let max_observed_h = Arc::clone(&max_observed);
        let release_h = Arc::clone(&release);
        let all_in_flight_h = Arc::clone(&all_in_flight);

        let loop_task = tokio::spawn(async move {
            bounded_accept_loop(
                listener,
                0, // unlimited sentinel
                "test-tproxy-unbounded".to_string(),
                None,
                move |stream, _src| {
                    let in_flight = Arc::clone(&in_flight_h);
                    let max_observed = Arc::clone(&max_observed_h);
                    let release = Arc::clone(&release_h);
                    let all_in_flight = Arc::clone(&all_in_flight_h);
                    async move {
                        drop(stream);
                        let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                        max_observed.fetch_max(now, Ordering::SeqCst);
                        if now == CLIENTS {
                            all_in_flight.notify_one();
                        }
                        release.notified().await;
                        in_flight.fetch_sub(1, Ordering::SeqCst);
                    }
                },
            )
            .await
        });

        let (done_tx, mut done_rx) = mpsc::channel::<()>(CLIENTS);
        for _ in 0..CLIENTS {
            let done_tx = done_tx.clone();
            tokio::spawn(async move {
                let _ = TcpStream::connect(addr).await;
                let _ = done_tx.send(()).await;
            });
        }
        drop(done_tx);

        // With no cap, all CLIENTS handlers must be able to run at once —
        // none should be blocked waiting for a permit.
        tokio::time::timeout(Duration::from_secs(5), all_in_flight.notified())
            .await
            .expect("all handlers should have been admitted concurrently with max_connections=0");
        assert_eq!(
            in_flight.load(Ordering::SeqCst),
            CLIENTS,
            "unbounded accept loop should admit every connection without queuing"
        );

        release.notify_waiters();
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            for _ in 0..CLIENTS {
                done_rx.recv().await;
            }
        })
        .await;

        loop_task.abort();
        assert_eq!(
            max_observed.load(Ordering::SeqCst),
            CLIENTS,
            "max_connections=0 must allow more concurrent handlers than any small cap"
        );
    }

    #[tokio::test]
    async fn accept_loop_client_acl_drops_disallowed_peer_before_handler() {
        use tokio::io::AsyncReadExt;

        let deny_loopback = Arc::new(meow_common::LanAcl::new(
            vec!["0.0.0.0/0".parse().unwrap()],
            vec!["127.0.0.0/8".parse().unwrap()],
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handled = Arc::new(AtomicUsize::new(0));
        let handled_h = Arc::clone(&handled);

        let loop_task = tokio::spawn(async move {
            bounded_accept_loop(
                listener,
                1,
                "tproxy-acl-deny".to_string(),
                Some(deny_loopback),
                move |_stream, _src| {
                    let handled = Arc::clone(&handled_h);
                    async move {
                        handled.fetch_add(1, Ordering::SeqCst);
                    }
                },
            )
            .await
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("denied peer socket must be closed immediately")
            .unwrap_or(0);
        assert_eq!(n, 0);
        assert_eq!(handled.load(Ordering::SeqCst), 0);
        loop_task.abort();

        let allow_loopback = Arc::new(meow_common::LanAcl::new(
            vec!["127.0.0.0/8".parse().unwrap()],
            vec![],
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let admitted = Arc::new(Notify::new());
        let admitted_h = Arc::clone(&admitted);

        let loop_task = tokio::spawn(async move {
            bounded_accept_loop(
                listener,
                1,
                "tproxy-acl-allow".to_string(),
                Some(allow_loopback),
                move |_stream, _src| {
                    let admitted = Arc::clone(&admitted_h);
                    async move {
                        admitted.notify_one();
                    }
                },
            )
            .await
        });

        let _client = TcpStream::connect(addr).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), admitted.notified())
            .await
            .expect("allowed peer must reach handler");
        loop_task.abort();
    }

    /// Issue #563: `firewall: false` delegates rule management to an
    /// external system — `run_on` must bind, accept, and stay up without
    /// invoking nftables/pfctl. The managed path needs privileges a test
    /// environment does not have, so this test pins the externally-managed
    /// contract: no early error return from `FirewallGuard::setup`, and
    /// client connects still reach the accept loop.
    ///
    /// Also pins the startup-log disclosure ("external firewall management")
    /// that the Docker harness greps for (`tests/tproxy-docker/guest-init.sh`).
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn run_on_external_firewall_accepts_without_setup() {
        #[derive(Clone)]
        struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
            type Writer = Sink;
            fn make_writer(&'a self) -> Sink {
                self.clone()
            }
        }
        crate::install_capture_fallback();
        let sink = Sink(std::sync::Arc::new(std::sync::Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(sink.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let resolver = std::sync::Arc::new(meow_dns::Resolver::new(
                        vec![],
                        vec![],
                        meow_common::DnsMode::Normal,
                        meow_trie::DomainTrie::new(),
                        false,
                        true,
                    ));
                    let tunnel = meow_tunnel::Tunnel::new(resolver);

                    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let addr = socket.local_addr().unwrap();

                    let listener =
                        TProxyListener::new(tunnel, addr, false, None, "ext-fw".to_string())
                            .with_firewall(false);
                    let mut task = tokio::spawn(listener.run_on(socket));

                    // A client connect must be accepted — the accept loop runs
                    // without any firewall tooling being invoked. The
                    // connection itself is then closed by the handler (no
                    // REDIRECT metadata to recover), which is irrelevant here.
                    tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr))
                        .await
                        .expect("connect timed out")
                        .expect("connect failed");

                    // The listener must still be running — if firewall setup
                    // had been attempted it would have returned an error on
                    // this unprivileged host before the accept loop started.
                    // Waiting out the timeout means the task stayed alive;
                    // finishing means an early error return.
                    match tokio::time::timeout(Duration::from_secs(1), &mut task).await {
                        Err(_) => {}
                        Ok(res) => panic!("firewall: false listener exited early: {res:?}"),
                    }
                    task.abort();
                });
        });

        let logs = String::from_utf8_lossy(&sink.0.lock().unwrap()).into_owned();
        assert!(
            logs.contains("external firewall management"),
            "external mode must disclose itself in the startup log, got: {logs}"
        );
    }

    /// `prepare(A)` then `run_on(socket bound to B)` must hard-error —
    /// the prepared firewall/UDP artifacts would otherwise silently
    /// target a port nothing accepts on (#641 review follow-up).
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn run_on_rejects_prepared_addr_mismatch() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let resolver = std::sync::Arc::new(meow_dns::Resolver::new(
                    vec![],
                    vec![],
                    meow_common::DnsMode::Normal,
                    meow_trie::DomainTrie::new(),
                    false,
                    true,
                ));
                let tunnel = meow_tunnel::Tunnel::new(resolver);

                let socket_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr_a = socket_a.local_addr().unwrap();
                let socket_b = TcpListener::bind("127.0.0.1:0").await.unwrap();

                let listener =
                    TProxyListener::new(tunnel, addr_a, false, None, "mismatch".to_string())
                        .with_firewall(false)
                        .prepare(addr_a)
                        .await
                        .expect("prepare with firewall:false cannot fail");
                let err = listener
                    .run_on(socket_b)
                    .await
                    .expect_err("a mismatched socket must be rejected");
                assert!(
                    err.to_string().contains("wrong port"),
                    "unexpected error: {err}"
                );
            });
    }

    /// The inverse contract on platforms without orig-dest recovery:
    /// `firewall: false` must not smuggle a dead listener up — `run_on`
    /// refuses before accepting (issue #563).
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    #[tokio::test]
    async fn run_on_external_firewall_errors_on_unsupported_platform() {
        let resolver = std::sync::Arc::new(meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
        ));
        let tunnel = meow_tunnel::Tunnel::new(resolver);

        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();

        let listener = TProxyListener::new(tunnel, addr, false, None, "ext-fw".to_string())
            .with_firewall(false);
        let err = listener
            .run_on(socket)
            .await
            .expect_err("external management must refuse on this platform");
        // "is not supported" pins the early gate — the managed-mode setup
        // path would instead fail with "firewall not supported", which
        // lacks the "is" and would mean `firewall: false` was ignored.
        assert!(
            err.to_string().contains("is not supported"),
            "unexpected error: {err}"
        );
    }

    /// Issue #564: `udp: true` is Linux-only — on any other platform the
    /// listener must fail at startup, never silently degrade to TCP-only.
    /// The positive path (transparent socket + flow dispatch) is exercised
    /// by the Docker suite, which requires a Linux container.
    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn run_on_udp_rejected_off_linux() {
        let resolver = std::sync::Arc::new(meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
        ));
        let tunnel = meow_tunnel::Tunnel::new(resolver);

        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();

        let listener = TProxyListener::new(tunnel, addr, false, None, "udp".to_string())
            .with_firewall(false)
            .with_udp(true, std::time::Duration::from_secs(60));
        let err = listener
            .run_on(socket)
            .await
            .expect_err("udp: true must fail off Linux");
        // macOS reaches the `udp` gate ("Linux-only"); Windows hits the
        // earlier platform gate for `firewall: false`. Either way the
        // listener must never silently degrade to TCP-only.
        let msg = err.to_string();
        assert!(
            msg.contains("Linux") || msg.contains("not supported on this platform"),
            "unexpected error: {err}"
        );
    }

    /// Issue #625 review: `resolve_proxy_lazy` must satisfy a fake-IP-rescued
    /// flow's IP demand — it arrives with `dst_ip=None` and a recovered host,
    /// so the lazy resolver must resolve it or the IP-CIDR slot can never
    /// match and the flow silently falls through to `MATCH`. Without it this
    /// test would observe `MATCH/DIRECT`.
    #[tokio::test]
    async fn tcp_flow_pre_resolves_dst_ip_for_ip_rules() {
        use meow_dns::fakeip::{MemoryStore, Pool};

        let mut resolver = meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::FakeIp,
            meow_trie::DomainTrie::new(),
            true,
            true,
        );
        let net = "198.18.0.0/16".parse::<ipnet::IpNet>().unwrap();
        resolver.set_fakeip_v4(Arc::new(
            Pool::new(net, Arc::new(MemoryStore::new(1024))).unwrap(),
        ));
        let resolver = Arc::new(resolver);
        let fake = resolver.lookup_ipv4("example.test").await.unwrap();
        assert!(resolver.is_fake_ip(fake), "expected a fake IP, got {fake}");
        let real = IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1));
        resolver.preload_cache("example.test", &[real], Duration::from_secs(300));

        let tunnel = Tunnel::new(resolver);
        let res = meow_config::rebuild_from_raw(&Default::default()).unwrap();
        tunnel.update_proxies(res.proxies, res.dialer_registry);
        tunnel.update_rules(vec![
            meow_rules::parse_rule("IP-CIDR,127.0.0.1/32,REJECT", &Default::default()).unwrap(),
            Box::new(meow_rules::final_rule::FinalRule::new("DIRECT")),
        ]);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(listen_addr).await.unwrap();
        let (server, peer) = listener.accept().await.unwrap();
        let orig_dst = SocketAddr::new(fake, 443);
        let stats = Arc::clone(tunnel.statistics());

        tokio::time::timeout(Duration::from_secs(5), async {
            let task = tokio::spawn(handle_tproxy_flow(
                tunnel,
                server,
                peer,
                orig_dst,
                listen_addr,
                true,
                None,
                "tproxy".into(),
                None,
            ));
            // The relay waits for client EOF — close our end so the flow
            // completes after the REJECT adapter yields its eof stream.
            drop(client);
            let _ = task.await.unwrap();
            let snap = stats.rule_match.snapshot();
            assert!(
                snap.contains(&(("IP-CIDR", "REJECT"), 1)),
                "pre_resolve must let the IP-CIDR rule match — got {snap:?}"
            );
        })
        .await
        .expect("pre_resolve must let the IP-CIDR rule match the rescued host");
    }

    /// The orig-dst safety filter shared by the TCP and UDP paths: the
    /// self-target arm must distinguish "a local address at the listener
    /// port" (self — a stray direct connect that would loop) from "a
    /// remote service that merely shares the port number" (a legitimate
    /// destination on a wildcard-bound gateway, e.g. `0.0.0.0:80`
    /// serving all of HTTP). Without an interface snapshot the
    /// conservative rule blocks every same-port destination on wildcard.
    #[test]
    fn is_safe_orig_dst_self_target_needs_a_local_address() {
        let wild = "0.0.0.0:7893".parse::<SocketAddr>().unwrap();
        let none: Option<&HashSet<IpAddr>> = None;
        // No snapshot → conservative: any same-port dst on wildcard is self.
        assert!(!is_safe_orig_dst(
            "198.51.100.7:7893".parse().unwrap(),
            wild,
            none
        ));
        // With the snapshot {192.0.2.1}, self is the listener port on a
        // LOCAL address only — the remote same-port service passes.
        let addrs: HashSet<IpAddr> = ["192.0.2.1".parse::<IpAddr>().unwrap()]
            .into_iter()
            .collect();
        let set = Some(&addrs);
        assert!(!is_safe_orig_dst(
            "192.0.2.1:7893".parse().unwrap(),
            wild,
            set
        ));
        assert!(is_safe_orig_dst(
            "198.51.100.7:7893".parse().unwrap(),
            wild,
            set
        ));
        // …and on any other port the same remote address passes too.
        assert!(is_safe_orig_dst(
            "198.51.100.7:443".parse().unwrap(),
            wild,
            set
        ));
        // An IPv4-mapped spelling of a local address is still self —
        // canonicalization happens inside the check.
        let mapped = SocketAddr::new(IpAddr::V6("::ffff:192.0.2.1".parse().unwrap()), 7893);
        assert!(!is_safe_orig_dst(mapped, wild, set));
    }

    #[test]
    fn default_max_connections_matches_mixed_listener_default() {
        // Kept as separate constants (see DEFAULT_MAX_CONNECTIONS doc comment)
        // but they must stay numerically in sync with the config default of
        // 256 (`meow_config`'s `raw.max_connections.unwrap_or(256)`).
        assert_eq!(DEFAULT_MAX_CONNECTIONS, 256);
    }

    #[test]
    fn with_sniffer_disabled_overrides_deprecated_enable_sni() {
        let resolver = Arc::new(meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
        ));
        let tunnel = Tunnel::new(resolver);
        let listener = TProxyListener::new(
            tunnel,
            "127.0.0.1:0".parse().unwrap(),
            true,
            None,
            "tp".to_string(),
        );
        assert!(listener.sniffer.is_some());
        let disabled = Arc::new(SnifferRuntime::new(meow_common::SnifferConfig::default()));
        let listener = listener.with_sniffer(disabled);
        assert!(listener.sniffer.is_none());
    }

    #[tokio::test]
    async fn with_sniffer_disabled_skips_real_tls_client_hello_on_port_443() {
        use tokio::io::AsyncWriteExt;

        async fn run_case(disable_override: bool) -> Vec<((&'static str, String), u64)> {
            let resolver = Arc::new(meow_dns::Resolver::new(
                vec![],
                vec![],
                meow_common::DnsMode::Normal,
                meow_trie::DomainTrie::new(),
                false,
                true,
            ));
            let tunnel = Tunnel::new(resolver);
            let res = meow_config::rebuild_from_raw(&Default::default()).unwrap();
            tunnel.update_proxies(res.proxies, res.dialer_registry);
            tunnel.update_rules(vec![
                meow_rules::parse_rule("DOMAIN,sniffed.example,REJECT", &Default::default())
                    .unwrap(),
                meow_rules::parse_rule("IP-CIDR,198.51.100.7/32,REJECT", &Default::default())
                    .unwrap(),
                Box::new(meow_rules::final_rule::FinalRule::new("DIRECT")),
            ]);

            let listener_sock = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let listen_addr = listener_sock.local_addr().unwrap();
            let mut tproxy = TProxyListener::new(
                tunnel.clone(),
                listen_addr,
                true,
                None,
                "tp-sniff".to_string(),
            );
            if disable_override {
                let disabled = Arc::new(SnifferRuntime::new(meow_common::SnifferConfig::default()));
                tproxy = tproxy.with_sniffer(disabled);
            }

            let mut client = TcpStream::connect(listen_addr).await.unwrap();
            let (server, peer) = listener_sock.accept().await.unwrap();
            let orig_dst: SocketAddr = "198.51.100.7:443".parse().unwrap();
            let stats = Arc::clone(tunnel.statistics());
            let hello = crate::sniffer::tests::build_client_hello("sniffed.example");

            tokio::time::timeout(Duration::from_secs(5), async {
                let task = tokio::spawn(handle_tproxy_flow(
                    tunnel,
                    server,
                    peer,
                    orig_dst,
                    listen_addr,
                    true,
                    tproxy.sniffer.clone(),
                    tproxy.name.clone(),
                    None,
                ));
                client.write_all(&hello).await.unwrap();
                let _ = client.shutdown().await;
                drop(client);
                let _ = task.await.unwrap();
            })
            .await
            .expect("tproxy flow timed out");

            stats
                .rule_match
                .snapshot()
                .into_iter()
                .map(|((rt, px), n)| ((rt, px.to_string()), n))
                .collect()
        }

        let legacy = run_case(false).await;
        assert!(
            legacy.contains(&(("DOMAIN", "REJECT".to_string()), 1)),
            "legacy enable_sni=true must sniff TLS ClientHello SNI, got {legacy:?}"
        );

        let overridden = run_case(true).await;
        assert!(
            overridden.contains(&(("IP-CIDR", "REJECT".to_string()), 1))
                && !overridden.iter().any(|((rt, _), _)| *rt == "DOMAIN"),
            "with_sniffer(disabled) must not sniff TLS ClientHello SNI, got {overridden:?}"
        );
    }

    #[test]
    fn is_local_tproxy_source_distinguishes_host_addrs_from_remote_peers() {
        let mut local_addrs = HashSet::new();
        local_addrs.insert("192.168.1.10".parse().unwrap());
        local_addrs.insert("fd00::10".parse().unwrap());

        assert!(is_local_tproxy_source(
            "127.0.0.1".parse().unwrap(),
            Some(&local_addrs)
        ));
        assert!(is_local_tproxy_source(
            "::1".parse().unwrap(),
            Some(&local_addrs)
        ));
        assert!(is_local_tproxy_source(
            "::ffff:127.0.0.1".parse().unwrap(),
            Some(&local_addrs)
        ));
        assert!(is_local_tproxy_source(
            "192.168.1.10".parse().unwrap(),
            Some(&local_addrs)
        ));
        assert!(is_local_tproxy_source(
            "::ffff:192.168.1.10".parse().unwrap(),
            Some(&local_addrs)
        ));
        assert!(is_local_tproxy_source(
            "fd00::10".parse().unwrap(),
            Some(&local_addrs)
        ));
        assert!(!is_local_tproxy_source(
            "192.168.1.50".parse().unwrap(),
            Some(&local_addrs)
        ));
        assert!(!is_local_tproxy_source(
            "::ffff:192.168.1.50".parse().unwrap(),
            Some(&local_addrs)
        ));
        assert!(!is_local_tproxy_source(
            "fd00::50".parse().unwrap(),
            Some(&local_addrs)
        ));
        // Enumeration unavailable fails closed for non-loopback sources.
        assert!(is_local_tproxy_source("127.0.0.1".parse().unwrap(), None));
        assert!(!is_local_tproxy_source(
            "192.168.1.10".parse().unwrap(),
            None
        ));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn bind_tcp_transparent_v6_sets_both_ip_and_ipv6_transparent() {
        use std::os::unix::io::AsRawFd;

        let listener = match bind_tcp("[::1]:0".parse().unwrap(), true) {
            Ok(listener) => listener,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return,
            Err(e) => panic!("unexpected bind_tcp error: {e}"),
        };
        let get_opt = |level: libc::c_int, name: libc::c_int| -> libc::c_int {
            let mut val: libc::c_int = 0;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            let ret = unsafe {
                libc::getsockopt(
                    listener.as_raw_fd(),
                    level,
                    name,
                    std::ptr::from_mut(&mut val).cast(),
                    &mut len,
                )
            };
            assert_eq!(ret, 0, "getsockopt({level}, {name}) failed");
            val
        };
        assert_ne!(get_opt(libc::SOL_IP, libc::IP_TRANSPARENT), 0);
        assert_ne!(get_opt(libc::SOL_IPV6, libc::IPV6_TRANSPARENT), 0);
    }

    /// Issue #1208: in `DnsMode::Normal`, `handle_tproxy_flow` must neither
    /// adopt a `DnsCache::reverse` entry onto a bare-IP flow nor let that
    /// cached domain short-circuit `sniffer.parse-pure-ip: true` TLS SNI
    /// extraction; in `DnsMode::Mapping`, `prefill_inbound_host` recovers the
    /// snooped domain and stamps `DnsMode::Mapping`.
    #[tokio::test]
    async fn tproxy_snooping_honors_dns_mode_and_preserves_pure_ip_sniffing() {
        use tokio::io::AsyncWriteExt;

        async fn run_flow(
            dns_mode: meow_common::DnsMode,
            dns_enabled: bool,
            send_tls_hello: bool,
        ) -> Vec<((&'static str, String), u64)> {
            let resolver = Arc::new(meow_dns::Resolver::new(
                vec![],
                vec![],
                dns_mode,
                meow_trie::DomainTrie::new(),
                false,
                true,
            ));
            let dst_ip: IpAddr = "198.51.100.7".parse().unwrap();
            resolver.preload_cache("cached.example", &[dst_ip], Duration::from_secs(300));

            let tunnel = Tunnel::new(Arc::clone(&resolver));
            tunnel.set_resolver(resolver, dns_enabled);
            let res = meow_config::rebuild_from_raw(&Default::default()).unwrap();
            tunnel.update_proxies(res.proxies, res.dialer_registry);
            tunnel.update_rules(vec![
                meow_rules::parse_rule("DOMAIN,sniffed.example,REJECT", &Default::default())
                    .unwrap(),
                meow_rules::parse_rule("DOMAIN,cached.example,REJECT", &Default::default())
                    .unwrap(),
                meow_rules::parse_rule("IP-CIDR,198.51.100.7/32,REJECT", &Default::default())
                    .unwrap(),
                Box::new(meow_rules::final_rule::FinalRule::new("DIRECT")),
            ]);

            let sniffer = Arc::new(SnifferRuntime::new(meow_common::SnifferConfig {
                enable: true,
                parse_pure_ip: true,
                tls_ports: vec![443],
                timeout: Duration::from_millis(80),
                ..Default::default()
            }));

            let listener_sock = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let listen_addr = listener_sock.local_addr().unwrap();
            let mut client = TcpStream::connect(listen_addr).await.unwrap();
            let (server, peer) = listener_sock.accept().await.unwrap();
            let orig_dst = SocketAddr::new(dst_ip, 443);
            let stats = Arc::clone(tunnel.statistics());

            tokio::time::timeout(Duration::from_secs(5), async {
                let task = tokio::spawn(handle_tproxy_flow(
                    tunnel,
                    server,
                    peer,
                    orig_dst,
                    listen_addr,
                    true,
                    Some(sniffer),
                    "tp-1208".into(),
                    None,
                ));
                if send_tls_hello {
                    let hello = crate::sniffer::tests::build_client_hello("sniffed.example");
                    client.write_all(&hello).await.unwrap();
                }
                let _ = client.shutdown().await;
                drop(client);
                let _ = task.await.unwrap();
            })
            .await
            .expect("tproxy flow timed out");

            stats
                .rule_match
                .snapshot()
                .into_iter()
                .map(|((rt, px), n)| ((rt, px.to_string()), n))
                .collect()
        }

        // DnsMode::Normal + bare IP + no TLS SNI -> must match IP-CIDR, NOT cached.example.
        let normal_bare = run_flow(meow_common::DnsMode::Normal, true, false).await;
        assert!(
            normal_bare.contains(&(("IP-CIDR", "REJECT".to_string()), 1))
                && !normal_bare.iter().any(|((rt, _), _)| *rt == "DOMAIN"),
            "DnsMode::Normal must not snoop reverse DNS cache onto bare IP, got {normal_bare:?}"
        );

        // DnsMode::Normal + TLS ClientHello -> parse-pure-ip must NOT be short-circuited
        // by cached.example; sniffed.example must be extracted and matched.
        let normal_tls = run_flow(meow_common::DnsMode::Normal, true, true).await;
        assert!(
            normal_tls.contains(&(("DOMAIN", "REJECT".to_string()), 1)),
            "DnsMode::Normal must still allow parse-pure-ip TLS SNI extraction, got {normal_tls:?}"
        );

        // DnsMode::Mapping + dns.enable=false -> must not snoop cached.example.
        let disabled_bare = run_flow(meow_common::DnsMode::Mapping, false, false).await;
        assert!(
            disabled_bare.contains(&(("IP-CIDR", "REJECT".to_string()), 1))
                && !disabled_bare.iter().any(|((rt, _), _)| *rt == "DOMAIN"),
            "dns.enable=false must disable reverse-cache snooping, got {disabled_bare:?}"
        );

        // DnsMode::Mapping + dns.enable=true -> snoops cached.example even with no SNI.
        let mapping_bare = run_flow(meow_common::DnsMode::Mapping, true, false).await;
        assert!(
            mapping_bare.contains(&(("DOMAIN", "REJECT".to_string()), 1)),
            "DnsMode::Mapping on TProxy must snoop cached.example, got {mapping_bare:?}"
        );
    }

    #[test]
    fn tproxy_dial_error_logs_target_and_committed_group_member() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpStream;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let ((), logs) = crate::capture_warns(|| {
            rt.block_on(async {
                let pool = Arc::new(
                    meow_dns::Pool::new(
                        "198.18.0.0/16".parse().unwrap(),
                        Arc::new(meow_dns::MemoryStore::new(64)),
                    )
                    .unwrap(),
                );
                let fake_ip = pool.lookup("group.invalid").unwrap();
                let mut resolver = meow_dns::Resolver::new(
                    vec![],
                    vec![],
                    meow_common::DnsMode::FakeIp,
                    meow_trie::DomainTrie::new(),
                    false,
                    false,
                );
                resolver.set_fakeip_v4(pool);
                let resolver = Arc::new(resolver);
                let tunnel = Tunnel::new(Arc::clone(&resolver));
                tunnel.set_resolver(resolver, true);

                let hk = crate::FailingTestProxy::arc("HK-01");
                let jp = crate::FailingTestProxy::arc("JP-01");
                let auto: Arc<dyn meow_common::Proxy> = Arc::new(meow_proxy::FallbackGroup::new(
                    "Auto",
                    vec![Arc::clone(&hk), Arc::clone(&jp)],
                ));
                let proxy_group: Arc<dyn meow_common::Proxy> =
                    Arc::new(meow_proxy::SelectorGroup::new(
                        "Proxy",
                        vec![Arc::clone(&auto), Arc::clone(&jp)],
                    ));
                let rr: Arc<dyn meow_common::Proxy> = Arc::new(meow_proxy::LoadBalanceGroup::new(
                    "RR",
                    vec![Arc::clone(&hk), Arc::clone(&jp)],
                    meow_proxy::LbStrategy::RoundRobin,
                ));
                let empty_lb: Arc<dyn meow_common::Proxy> =
                    Arc::new(meow_proxy::LoadBalanceGroup::new(
                        "EmptyLB",
                        vec![],
                        meow_proxy::LbStrategy::RoundRobin,
                    ));

                let mut proxies = std::collections::HashMap::new();
                proxies.insert("HK-01".into(), hk);
                proxies.insert("JP-01".into(), jp);
                proxies.insert("Auto".into(), auto);
                proxies.insert("Proxy".into(), proxy_group);
                proxies.insert("RR".into(), rr);
                proxies.insert("EmptyLB".into(), empty_lb);
                tunnel.update_proxies(proxies, Default::default());
                tunnel.update_rules(vec![
                    meow_rules::parse_rule("DOMAIN,rr.invalid,RR", &Default::default()).unwrap(),
                    meow_rules::parse_rule("DOMAIN,empty.invalid,EmptyLB", &Default::default())
                        .unwrap(),
                    meow_rules::parse_rule(
                        "IP-CIDR,198.51.100.7/32,JP-01,no-resolve",
                        &Default::default(),
                    )
                    .unwrap(),
                    Box::new(meow_rules::final_rule::FinalRule::new("Proxy")),
                ]);

                let sniffer = Arc::new(SnifferRuntime::new(meow_common::SnifferConfig {
                    enable: true,
                    parse_pure_ip: true,
                    override_destination: true,
                    tls_ports: vec![443],
                    timeout: Duration::from_millis(80),
                    ..Default::default()
                }));

                let listener_sock = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let listen_addr = listener_sock.local_addr().unwrap();

                let drive = |orig_dst: SocketAddr, sni: Option<&'static str>| {
                    let tunnel = tunnel.clone();
                    let sniffer = Arc::clone(&sniffer);
                    let listener_sock = &listener_sock;
                    async move {
                        let mut client = TcpStream::connect(listen_addr).await.unwrap();
                        let (server, peer) = listener_sock.accept().await.unwrap();
                        let task = tokio::spawn(handle_tproxy_flow(
                            tunnel,
                            server,
                            peer,
                            orig_dst,
                            listen_addr,
                            true,
                            Some(sniffer),
                            "tp-dial-err".into(),
                            None,
                        ));
                        if let Some(host) = sni {
                            let hello = crate::sniffer::tests::build_client_hello(host);
                            client.write_all(&hello).await.unwrap();
                        }
                        let _ = client.shutdown().await;
                        drop(client);
                        let _ = task.await.unwrap();
                    }
                };

                // 1. Fake-IP reversed host -> nested group.
                drive(SocketAddr::new(fake_ip, 443), None).await;
                // 2. Bare IP -> direct leaf.
                drive("198.51.100.7:443".parse().unwrap(), None).await;
                // 3. TLS SNI override -> round-robin group (two consecutive picks).
                drive("198.51.100.8:443".parse().unwrap(), Some("rr.invalid")).await;
                drive("198.51.100.8:443".parse().unwrap(), Some("rr.invalid")).await;
                // 4. Empty load-balance group (no member picked).
                drive("198.51.100.9:443".parse().unwrap(), Some("empty.invalid")).await;
            });
        });

        assert!(
            logs.contains(
                "TProxy group.invalid:443 dial error using Proxy → HK-01: Proxy error: dial refused"
            ),
            "expected Fake-IP reversed host + nested group pick, got: {logs}"
        );
        assert!(
            logs.contains(
                "TProxy 198.51.100.7:443 dial error using JP-01: Proxy error: dial refused"
            ),
            "expected bare IP + leaf name, got: {logs}"
        );
        assert!(
            logs.contains(
                "TProxy rr.invalid:443 dial error using RR → HK-01: Proxy error: dial refused"
            ),
            "expected first round-robin pick HK-01, got: {logs}"
        );
        assert!(
            logs.contains(
                "TProxy rr.invalid:443 dial error using RR → JP-01: Proxy error: dial refused"
            ),
            "expected second round-robin pick JP-01, got: {logs}"
        );
        assert!(
            logs.contains("TProxy empty.invalid:443 dial error using EmptyLB: no proxy available"),
            "expected bare group name when no member was picked, got: {logs}"
        );
    }
}
