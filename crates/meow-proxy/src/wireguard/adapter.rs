use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use meow_common::{
    AdapterType, DelayHistory, DnsMode, HostResolver, MeowError, Metadata, Network, Proxy,
    ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn, Result,
};
use meow_wgstack::{BridgedEndpoint, Endpoint, ProxyEndpoint};
use tokio::sync::{mpsc, oneshot};
use tracing::warn;

use crate::dialer::{TcpDialer, UdpTarget};

use super::config::WireGuardConfig;
use super::pump::{self, ActorMsg};

const DIAL_TIMEOUT: Duration = Duration::from_secs(30);

struct PumpHandle {
    tx: mpsc::Sender<ActorMsg>,
    shutdown: Arc<AtomicBool>,
    wake: Arc<tokio::sync::Notify>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl PumpHandle {
    fn is_dead(&self) -> bool {
        self.task
            .as_ref()
            .is_some_and(tokio::task::JoinHandle::is_finished)
    }

    fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = self.tx.try_send(ActorMsg::Shutdown);
        self.wake.notify_one();
    }
}

impl Drop for PumpHandle {
    fn drop(&mut self) {
        self.shutdown();
        drop(self.task.take());
    }
}

struct WireGuardCore {
    config: WireGuardConfig,
    addr: String,
    allowed: Arc<Vec<ipnet::IpNet>>,
    resolver: parking_lot::RwLock<Option<Arc<dyn HostResolver>>>,
    dialer: parking_lot::RwLock<Option<Arc<dyn TcpDialer>>>,
    pump: Mutex<Option<Arc<PumpHandle>>>,
    spawn_lock: tokio::sync::Mutex<()>,
    pump_gen: AtomicU64,
    endpoint_cursor: AtomicUsize,
    health: ProxyHealth,
}

impl WireGuardCore {
    fn can_carry_ip(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.allowed.iter().any(|net| net.contains(&ip))
            && self.config.tunnel_addr_for(ip).is_some()
    }

    fn check_tunnel_target(&self, addr: SocketAddr) -> Result<()> {
        let ip = addr.ip().to_canonical();
        if !self.allowed.iter().any(|net| net.contains(&ip)) {
            return Err(MeowError::Proxy(format!(
                "wireguard {}: {ip} outside allowed-ips",
                self.config.name
            )));
        }
        if self.config.tunnel_addr_for(ip).is_none() {
            return Err(MeowError::NotSupported(format!(
                "wireguard {}: no {} tunnel address configured",
                self.config.name,
                if ip.is_ipv4() { "IPv4" } else { "IPv6" }
            )));
        }
        Ok(())
    }

    fn filter_candidates(&self, host: &str, port: u16, ips: &[IpAddr]) -> Result<Vec<SocketAddr>> {
        if ips.is_empty() {
            return Err(MeowError::Dns(format!(
                "wireguard {}: {host} resolved to no addresses",
                self.config.name
            )));
        }
        let eligible: Vec<SocketAddr> = ips
            .iter()
            .map(IpAddr::to_canonical)
            .filter(|&ip| self.can_carry_ip(ip))
            .map(|ip| SocketAddr::new(ip, port))
            .collect();
        if !eligible.is_empty() {
            return Ok(eligible);
        }
        if let Some(ip) = ips
            .iter()
            .map(IpAddr::to_canonical)
            .find(|ip| self.allowed.iter().any(|net| net.contains(ip)))
        {
            return Err(MeowError::NotSupported(format!(
                "wireguard {}: no {} tunnel address configured",
                self.config.name,
                if ip.is_ipv4() { "IPv4" } else { "IPv6" }
            )));
        }
        Err(MeowError::Proxy(format!(
            "wireguard {}: {host} resolved outside allowed-ips",
            self.config.name
        )))
    }

    async fn resolve_all(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        let resolver = self.resolver.read().as_ref().map(Arc::clone);
        if let Some(resolver) = resolver {
            return meow_common::resolve_host_all_via(resolver.as_ref(), host, port).await;
        }
        meow_common::resolve_host_all(host, port).await
    }

    async fn resolve_checked(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        self.resolve_all(host, port).await.map_err(|e| {
            if meow_common::MeowError::io_errno_backed(&e) {
                MeowError::Io(e)
            } else {
                MeowError::Dns(format!("{host}:{port}: {e}"))
            }
        })
    }

    async fn bind_endpoint(&self, addr: SocketAddr) -> std::io::Result<Endpoint> {
        let peer = meow_common::canonical_socket_addr(addr);
        let socket = meow_common::bind_udp_for_peer(peer.ip()).await?;
        meow_wgstack::enlarge_recv_buffer(&socket);
        meow_wgstack::enlarge_send_buffer(&socket);
        let std_sock = socket.into_std()?;
        std_sock.connect(peer)?;
        std_sock.set_nonblocking(true)?;
        // Size wire RX slots for configured jumbo MTUs (>4096) so the kernel
        // never truncates the trailing Poly1305 tag.
        let slot_size = usize::from(self.config.mtu).max(4096) + 64;
        Ok(Endpoint::Batch(BridgedEndpoint::connected_with_slot(
            tokio::net::UdpSocket::from_std(std_sock)?,
            peer,
            slot_size,
        )))
    }

    async fn bind_via_dialer(&self, dialer: &Arc<dyn TcpDialer>) -> Result<(Endpoint, SocketAddr)> {
        let target = UdpTarget::named(&self.config.server, self.config.port);
        let label = format!("wireguard {}", self.config.name);
        // `resolve_cosmetic_peer = false`: when the front proxy accepts
        // `UdpTarget::Name`, do not leak the outer server domain to local DNS.
        let (conn, endpoint_addr) = match crate::dialer::dial_udp_with_name_fallback(
            dialer.as_ref(),
            target,
            false,
            false,
            &label,
            || self.resolve_checked(&self.config.server, self.config.port),
        )
        .await
        {
            Ok((conn, _, peer)) => (conn, peer),
            Err(crate::dialer::UdpNameFallbackError::Resolve(e)) => return Err(e),
            Err(crate::dialer::UdpNameFallbackError::Dial { error, .. }) => {
                return Err(MeowError::Io(error));
            }
            Err(crate::dialer::UdpNameFallbackError::NoCandidates) => {
                return Err(MeowError::Proxy(format!(
                    "wireguard {}: no usable endpoint address",
                    self.config.name
                )));
            }
        };
        let local_addr = conn.local_addr().unwrap_or_else(|_| {
            warn!(
                "wireguard {}: front conn reports no local_addr — using unspecified",
                self.config.name
            );
            SocketAddr::new(
                IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                endpoint_addr.port(),
            )
        });
        Ok((
            Endpoint::Proxy(ProxyEndpoint::new(conn, endpoint_addr, local_addr)),
            endpoint_addr,
        ))
    }

    fn install_pump(
        &self,
        gen: u64,
        ctrl: pump::PumpControl,
        task: tokio::task::JoinHandle<()>,
    ) -> Result<Arc<PumpHandle>> {
        let handle = Arc::new(PumpHandle {
            tx: ctrl.tx,
            shutdown: ctrl.shutdown,
            wake: ctrl.wake,
            task: Some(task),
        });
        let mut guard = self
            .pump
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.pump_gen.load(Ordering::Acquire) != gen {
            handle.shutdown();
            return Err(MeowError::Proxy(format!(
                "wireguard {}: sessions reset during startup",
                self.config.name
            )));
        }
        debug_assert!(guard.is_none(), "spawn_lock serializes install_pump");
        *guard = Some(Arc::clone(&handle));
        Ok(handle)
    }

    fn evict_pump_if_same(&self, stale: &Arc<PumpHandle>) {
        let mut guard = self
            .pump
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, stale)) {
            guard.take();
        }
    }

    #[cfg(test)]
    async fn ensure_pump(&self) -> Result<Arc<PumpHandle>> {
        self.ensure_pump_state().await.map(|(h, _)| h)
    }

    async fn ensure_pump_state(&self) -> Result<(Arc<PumpHandle>, bool)> {
        {
            let guard = self
                .pump
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(h) = guard.as_ref() {
                if !h.is_dead() {
                    return Ok((Arc::clone(h), true));
                }
            }
        }
        let _spawn_guard = self.spawn_lock.lock().await;
        {
            let mut guard = self
                .pump
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match guard.take() {
                Some(h) if !h.is_dead() => {
                    *guard = Some(Arc::clone(&h));
                    return Ok((h, true));
                }
                _ => {}
            }
        }
        let gen = self.pump_gen.load(Ordering::Acquire);

        let dialer = self.dialer.read().as_ref().map(Arc::clone);
        if let Some(dialer) = &dialer {
            let (endpoint, addr) = self.bind_via_dialer(dialer).await?;
            let addr = meow_common::canonical_socket_addr(addr);
            let (ctrl, task) = pump::spawn_pump(&self.config, endpoint, addr);
            return self.install_pump(gen, ctrl, task).map(|h| (h, false));
        }

        let endpoints = self
            .resolve_checked(&self.config.server, self.config.port)
            .await?;
        let count = endpoints.len();
        let start = if count > 1 {
            self.endpoint_cursor.fetch_add(1, Ordering::Relaxed) % count
        } else {
            0
        };
        let mut last_err: Option<std::io::Error> = None;
        for &raw_addr in endpoints.iter().cycle().skip(start).take(count) {
            let addr = meow_common::canonical_socket_addr(raw_addr);
            match self.bind_endpoint(addr).await {
                Ok(endpoint) => {
                    let (ctrl, task) = pump::spawn_pump(&self.config, endpoint, addr);
                    return self.install_pump(gen, ctrl, task).map(|h| (h, false));
                }
                Err(e) => last_err = MeowError::prefer_errno_io(last_err, e),
            }
        }
        Err(match last_err {
            Some(e) => MeowError::Io(e),
            None => MeowError::Proxy(format!(
                "wireguard {}: no usable endpoint address",
                self.config.name
            )),
        })
    }

    async fn request_pump<T>(
        &self,
        op: &str,
        mut make_msg: impl FnMut(oneshot::Sender<Result<T>>) -> ActorMsg,
    ) -> Result<T> {
        let start_gen = self.pump_gen.load(Ordering::Acquire);
        let deadline = tokio::time::Instant::now() + DIAL_TIMEOUT;
        for _ in 0..2 {
            if self.pump_gen.load(Ordering::Acquire) != start_gen {
                return Err(MeowError::Proxy(format!(
                    "wireguard {}: sessions reset during {op}",
                    self.config.name
                )));
            }
            let (handle, reused) = tokio::time::timeout_at(deadline, self.ensure_pump_state())
                .await
                .map_err(|_| {
                    MeowError::Proxy(format!(
                        "wireguard {}: {op} timed out after {DIAL_TIMEOUT:?}",
                        self.config.name
                    ))
                })??;
            let (reply_tx, reply_rx) = oneshot::channel();
            let send_res =
                tokio::time::timeout_at(deadline, handle.tx.send(make_msg(reply_tx))).await;
            match send_res {
                Ok(Ok(())) => {}
                Ok(Err(_)) => {
                    self.evict_pump_if_same(&handle);
                    if self.pump_gen.load(Ordering::Acquire) != start_gen {
                        return Err(MeowError::Proxy(format!(
                            "wireguard {}: sessions reset during {op}",
                            self.config.name
                        )));
                    }
                    if reused {
                        continue;
                    }
                    return Err(Self::dead_pump());
                }
                Err(_) => {
                    return Err(MeowError::Proxy(format!(
                        "wireguard {}: {op} timed out after {DIAL_TIMEOUT:?}",
                        self.config.name
                    )));
                }
            }
            return match tokio::time::timeout_at(deadline, reply_rx).await {
                Ok(Ok(res)) => {
                    if self.pump_gen.load(Ordering::Acquire) != start_gen {
                        return Err(MeowError::Proxy(format!(
                            "wireguard {}: sessions reset during {op}",
                            self.config.name
                        )));
                    }
                    res
                }
                Ok(Err(_)) => {
                    self.evict_pump_if_same(&handle);
                    if self.pump_gen.load(Ordering::Acquire) != start_gen {
                        return Err(MeowError::Proxy(format!(
                            "wireguard {}: sessions reset during {op}",
                            self.config.name
                        )));
                    }
                    if reused {
                        continue;
                    }
                    Err(Self::dead_pump())
                }
                Err(_) => Err(MeowError::Proxy(format!(
                    "wireguard {}: {op} timed out after {DIAL_TIMEOUT:?}",
                    self.config.name
                ))),
            };
        }
        Err(Self::dead_pump())
    }

    async fn dial_tcp_addr(&self, remote: SocketAddr, display: &str) -> Result<Box<dyn ProxyConn>> {
        let remote = meow_common::canonical_socket_addr(remote);
        self.check_tunnel_target(remote)?;
        self.request_pump("dial", |reply| ActorMsg::DialTcp {
            remote,
            display: display.to_string(),
            reply,
        })
        .await
    }

    async fn dial_tcp_candidates(
        &self,
        candidates: &[SocketAddr],
        display: &str,
    ) -> Result<Box<dyn ProxyConn>> {
        let start_gen = self.pump_gen.load(Ordering::Acquire);
        let mut last_err: Option<MeowError> = None;
        for &remote in candidates {
            match self.dial_tcp_addr(remote, display).await {
                Ok(conn) => return Ok(conn),
                Err(err) => {
                    // If the session was reset or the pump itself is down
                    // (handshake never established), trying further destination
                    // IPs cannot succeed and would multiply handshake timeouts.
                    let pump_dead = self.pump_gen.load(Ordering::Acquire) != start_gen
                        || self
                            .pump
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .as_ref()
                            .is_none_or(|h| h.is_dead());
                    if pump_dead {
                        return Err(err);
                    }
                    last_err = Some(match (last_err, err) {
                        (Some(MeowError::Io(prev)), MeowError::Io(curr)) => MeowError::Io(
                            MeowError::prefer_errno_io(Some(prev), curr).expect("some"),
                        ),
                        (_, curr) => curr,
                    });
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            MeowError::Dns(format!(
                "wireguard {}: {display} resolved to no addresses",
                self.config.name
            ))
        }))
    }

    async fn bind_udp_raw(&self) -> Result<Box<dyn ProxyPacketConn>> {
        self.request_pump("udp bind", |reply| ActorMsg::UdpBind {
            allowed: Arc::clone(&self.allowed),
            has_v4: self.config.ip.is_some(),
            has_v6: self.config.ipv6.is_some(),
            reply,
        })
        .await
    }

    fn reset_pump(&self) {
        self.pump_gen.fetch_add(1, Ordering::Release);
        let handle = self
            .pump
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        // Explicitly signal shutdown even if an in-flight `request_pump` still
        // holds a cloned `Arc<PumpHandle>`, preventing dual competing pumps.
        if let Some(h) = handle {
            h.shutdown();
        }
    }

    fn dead_pump() -> MeowError {
        MeowError::Proxy("wireguard: pump actor stopped".into())
    }
}

struct PinnedWgPacketConn {
    inner: Box<dyn ProxyPacketConn>,
    peer: SocketAddr,
    local_ip: Option<IpAddr>,
}

#[async_trait::async_trait]
impl ProxyPacketConn for PinnedWgPacketConn {
    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        loop {
            let (n, src) = self.inner.read_packet(buf).await?;
            if meow_common::canonical_socket_addr(src) == self.peer {
                return Ok((n, self.peer));
            }
        }
    }

    async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> Result<usize> {
        self.inner.write_packet(buf, &self.peer).await
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        let inner_local = self.inner.local_addr()?;
        Ok(match self.local_ip {
            Some(ip) => SocketAddr::new(ip, inner_local.port()),
            None => inner_local,
        })
    }

    fn close(&self) -> Result<()> {
        self.inner.close()
    }

    async fn writes_quiesced(&self) {
        self.inner.writes_quiesced().await;
    }

    fn local_udp_destination(&self, _requested: SocketAddr) -> Option<SocketAddr> {
        Some(self.peer)
    }
}

struct WgTunnelTransport {
    core: Arc<WireGuardCore>,
    bootstrap_dns: Option<Arc<meow_dns::Resolver>>,
}

impl WgTunnelTransport {
    async fn resolve_targets(&self, metadata: &Metadata) -> Result<Vec<SocketAddr>> {
        if let Some(ip) = metadata.dst_ip {
            let addr = SocketAddr::new(ip, metadata.dst_port);
            self.core.check_tunnel_target(addr)?;
            return Ok(vec![addr]);
        }
        if let Some(ip) = meow_common::metadata_ip_literal(metadata.host.as_str()) {
            let addr = SocketAddr::new(ip, metadata.dst_port);
            self.core.check_tunnel_target(addr)?;
            return Ok(vec![addr]);
        }
        let host = metadata.host.as_str();
        if host.is_empty() {
            return Err(MeowError::Dns(format!(
                "wireguard {}: empty dns upstream target",
                self.core.config.name
            )));
        }
        let Some(bootstrap) = &self.bootstrap_dns else {
            return Err(MeowError::Dns(format!(
                "wireguard {}: no bootstrap dns for {host}",
                self.core.config.name
            )));
        };
        let ips = bootstrap
            .resolve_ips_direct(host)
            .await
            .map_err(MeowError::Io)?
            .unwrap_or_default();
        self.core.filter_candidates(host, metadata.dst_port, &ips)
    }
}

#[async_trait::async_trait]
impl ProxyAdapter for WgTunnelTransport {
    fn name(&self) -> &str {
        &self.core.config.name
    }

    fn adapter_type(&self) -> AdapterType {
        AdapterType::WireGuard
    }

    fn addr(&self) -> &str {
        &self.core.addr
    }

    fn support_udp(&self) -> bool {
        true
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let targets = self.resolve_targets(metadata).await?;
        self.core
            .dial_tcp_candidates(&targets, metadata.host.as_str())
            .await
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        let targets = self.resolve_targets(metadata).await?;
        let peer = meow_common::canonical_socket_addr(targets[0]);
        let local_ip = self.core.config.tunnel_addr_for(peer.ip());
        let inner = self.core.bind_udp_raw().await?;
        Ok(Box::new(PinnedWgPacketConn {
            inner,
            peer,
            local_ip,
        }))
    }

    fn health(&self) -> &ProxyHealth {
        &self.core.health
    }
}

impl Proxy for WgTunnelTransport {
    fn alive(&self) -> bool {
        self.core.health.alive()
    }

    fn alive_for_url(&self, _url: &str) -> bool {
        self.core.health.alive()
    }

    fn last_delay(&self) -> u16 {
        self.core.health.last_delay()
    }

    fn last_delay_for_url(&self, _url: &str) -> u16 {
        self.core.health.last_delay()
    }

    fn delay_history(&self) -> Vec<DelayHistory> {
        self.core.health.delay_history()
    }
}

fn url_is_hostname(url: &meow_dns::NameServerUrl) -> bool {
    matches!(
        url,
        meow_dns::NameServerUrl::Udp {
            addr: meow_dns::HostOrIp::Host(_),
            ..
        } | meow_dns::NameServerUrl::Tcp {
            addr: meow_dns::HostOrIp::Host(_),
            ..
        } | meow_dns::NameServerUrl::Tls {
            addr: meow_dns::HostOrIp::Host(_),
            ..
        } | meow_dns::NameServerUrl::Https {
            addr: meow_dns::HostOrIp::Host(_),
            ..
        } | meow_dns::NameServerUrl::Quic {
            addr: meow_dns::HostOrIp::Host(_),
            ..
        }
    )
}

fn build_wg_dns_client(
    url: &meow_dns::NameServerUrl,
    transport: &Arc<dyn Proxy>,
    extra_roots: &[Vec<u8>],
) -> std::result::Result<Arc<meow_dns::DnsClient>, String> {
    let client = meow_dns::Resolver::try_build_resolver_client(
        url,
        &HashMap::new(),
        Some(Arc::clone(transport)),
    )?
    .with_domain_udp(true);
    #[cfg(any(test, debug_assertions))]
    let client = {
        let mut c = client;
        for root in extra_roots {
            c = c.with_tls_additional_roots(root.clone());
        }
        c
    };
    #[cfg(not(any(test, debug_assertions)))]
    let _ = extra_roots;
    Ok(Arc::new(client))
}

fn parse_tunnel_dns_entries(
    core: &WireGuardCore,
    raw_entries: &[String],
) -> std::result::Result<Vec<meow_dns::NameServerEntry>, String> {
    let mut entries = Vec::with_capacity(raw_entries.len());
    for raw in raw_entries {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("wireguard: dns entry must not be empty".into());
        }
        let entry = meow_dns::NameServerEntry::parse(trimmed)
            .map_err(|e| format!("wireguard: invalid dns '{raw}': {e}"))?;
        if entry.proxy.is_some() {
            return Err(format!(
                "wireguard: dns '{raw}' must not specify #PROXY or ?proxy="
            ));
        }
        match &entry.url {
            meow_dns::NameServerUrl::System => {
                return Err(format!(
                    "wireguard: dns '{raw}' cannot use 'system' inside the tunnel"
                ));
            }
            meow_dns::NameServerUrl::RCode { .. } => {
                return Err(format!(
                    "wireguard: dns '{raw}' cannot use 'rcode://' as an upstream"
                ));
            }
            meow_dns::NameServerUrl::Udp { addr, port }
            | meow_dns::NameServerUrl::Tcp { addr, port }
            | meow_dns::NameServerUrl::Tls { addr, port, .. }
            | meow_dns::NameServerUrl::Https { addr, port, .. }
            | meow_dns::NameServerUrl::Quic { addr, port, .. } => {
                meow_dns::Resolver::validate_nameserver_features(&entry.url)
                    .map_err(|e| format!("wireguard: invalid dns '{raw}': {e}"))?;
                if let meow_dns::HostOrIp::Ip(ip) = addr {
                    core.check_tunnel_target(SocketAddr::new(*ip, *port))
                        .map_err(|e| {
                            format!("wireguard: dns '{raw}' unreachable through tunnel: {e}")
                        })?;
                }
            }
            _ => {
                return Err(format!("wireguard: unsupported dns '{raw}'"));
            }
        }
        entries.push(entry);
    }
    let has_host = entries.iter().any(|e| url_is_hostname(&e.url));
    let has_ip = entries.iter().any(|e| !url_is_hostname(&e.url));
    if has_host && !has_ip {
        return Err(
            "wireguard: hostname dns upstream requires at least one IP-literal dns entry for in-tunnel bootstrap"
                .into(),
        );
    }
    Ok(entries)
}

struct TunnelResolvers {
    bootstrap: Option<Arc<meow_dns::Resolver>>,
    tunnel: Option<Arc<meow_dns::Resolver>>,
}

fn build_tunnel_resolvers(
    core: &Arc<WireGuardCore>,
    entries: &[meow_dns::NameServerEntry],
    extra_roots: &[Vec<u8>],
) -> std::result::Result<TunnelResolvers, String> {
    if !core.config.remote_dns_resolve || entries.is_empty() {
        return Ok(TunnelResolvers {
            bootstrap: None,
            tunnel: None,
        });
    }
    let ipv6 = core.config.ipv6.is_some();
    let has_host = entries.iter().any(|e| url_is_hostname(&e.url));
    let bootstrap = if has_host {
        let tier1_transport: Arc<dyn Proxy> = Arc::new(WgTunnelTransport {
            core: Arc::clone(core),
            bootstrap_dns: None,
        });
        let mut tier1_clients = Vec::new();
        for entry in entries {
            if !url_is_hostname(&entry.url) {
                tier1_clients.push(build_wg_dns_client(
                    &entry.url,
                    &tier1_transport,
                    extra_roots,
                )?);
            }
        }
        Some(Arc::new(meow_dns::Resolver::from_clients(
            tier1_clients,
            ipv6,
        )))
    } else {
        None
    };

    let main_transport: Arc<dyn Proxy> = Arc::new(WgTunnelTransport {
        core: Arc::clone(core),
        bootstrap_dns: bootstrap.as_ref().map(Arc::clone),
    });
    let mut main_clients = Vec::with_capacity(entries.len());
    for entry in entries {
        main_clients.push(build_wg_dns_client(
            &entry.url,
            &main_transport,
            extra_roots,
        )?);
    }
    let tunnel = Some(Arc::new(meow_dns::Resolver::from_clients(
        main_clients,
        ipv6,
    )));
    Ok(TunnelResolvers { bootstrap, tunnel })
}

pub struct WireGuardAdapter {
    core: Arc<WireGuardCore>,
    tunnel_dns: Option<Arc<meow_dns::Resolver>>,
    bootstrap_dns: Option<Arc<meow_dns::Resolver>>,
    destination_dns: Option<meow_dns::DnsOutboundCell>,
    #[cfg(any(test, debug_assertions))]
    dns_entries: Vec<meow_dns::NameServerEntry>,
    #[cfg(any(test, debug_assertions))]
    dns_extra_roots: Vec<Vec<u8>>,
}

impl WireGuardAdapter {
    pub fn new(mut config: WireGuardConfig) -> std::result::Result<Self, String> {
        if config.server.trim().is_empty() {
            return Err("wireguard: server must not be empty".into());
        }
        if config.port == 0 {
            return Err("wireguard: port must be non-zero".into());
        }
        if config.private_key == [0u8; 32] {
            return Err("wireguard: private_key must not be all-zero".into());
        }
        if config.public_key == [0u8; 32] {
            return Err("wireguard: public_key must not be all-zero".into());
        }
        if let Some(ip) = config.ip {
            if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() || ip.is_loopback() {
                return Err("wireguard: ip must be a unicast tunnel address".into());
            }
        }
        if let Some(ip) = config.ipv6 {
            if ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_loopback()
                || ip.to_ipv4_mapped().is_some()
            {
                return Err("wireguard: ipv6 must be a unicast tunnel address".into());
            }
        }
        if config.ip.is_none() && config.ipv6.is_none() {
            warn!(
                "wireguard {}: no ip/ipv6 tunnel address configured — all TCP and UDP dials \
                 will fail (no tunnel source address)",
                config.name
            );
        }
        if config.inner_mtu() < 576 {
            return Err(format!(
                "wireguard: mtu {} leaves inner MTU {} (< 576)",
                config.mtu,
                config.inner_mtu()
            ));
        }
        if config.allowed_ips.is_empty() {
            config.allowed_ips = vec![
                "0.0.0.0/0".parse().expect("static cidr"),
                "::/0".parse().expect("static cidr"),
            ];
        }
        let addr = match config.server.parse::<IpAddr>() {
            Ok(ip) => SocketAddr::new(ip, config.port).to_string(),
            Err(_) => format!("{}:{}", config.server, config.port),
        };
        let allowed = Arc::new(config.allowed_ips.clone());
        let core = Arc::new(WireGuardCore {
            config,
            addr,
            allowed,
            resolver: parking_lot::RwLock::new(None),
            dialer: parking_lot::RwLock::new(None),
            pump: Mutex::new(None),
            spawn_lock: tokio::sync::Mutex::new(()),
            pump_gen: AtomicU64::new(0),
            endpoint_cursor: AtomicUsize::new(0),
            health: ProxyHealth::new(),
        });
        let entries = parse_tunnel_dns_entries(&core, &core.config.dns)?;
        let resolvers = build_tunnel_resolvers(&core, &entries, &[])?;
        Ok(Self {
            core,
            tunnel_dns: resolvers.tunnel,
            bootstrap_dns: resolvers.bootstrap,
            destination_dns: None,
            #[cfg(any(test, debug_assertions))]
            dns_entries: entries,
            #[cfg(any(test, debug_assertions))]
            dns_extra_roots: Vec::new(),
        })
    }

    pub fn with_resolver(self, resolver: Arc<dyn HostResolver>) -> Self {
        *self.core.resolver.write() = Some(resolver);
        self
    }

    pub fn with_dialer(self, dialer: Arc<dyn TcpDialer>) -> Self {
        *self.core.dialer.write() = Some(dialer);
        self
    }

    pub fn with_destination_dns_cell(mut self, cell: meow_dns::DnsOutboundCell) -> Self {
        self.destination_dns = Some(cell);
        self
    }

    #[doc(hidden)]
    pub fn shares_destination_dns_cell(&self, cell: &meow_dns::DnsOutboundCell) -> bool {
        self.destination_dns
            .as_ref()
            .is_some_and(|held| Arc::ptr_eq(held, cell))
    }

    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn with_tunnel_dns_extra_root(mut self, der: Vec<u8>) -> Self {
        self.dns_extra_roots.push(der);
        let resolvers =
            build_tunnel_resolvers(&self.core, &self.dns_entries, &self.dns_extra_roots)
                .expect("entries validated at construction");
        self.bootstrap_dns = resolvers.bootstrap;
        self.tunnel_dns = resolvers.tunnel;
        self
    }

    fn destination_resolver(&self) -> Option<(Arc<meow_dns::Resolver>, bool)> {
        let slot = self.destination_dns.as_ref()?.read().clone()?;
        let gen = slot.read();
        Some((Arc::clone(&gen.resolver), gen.enabled))
    }

    fn domain_host(metadata: &Metadata) -> Option<&str> {
        let host = metadata.host.as_str();
        (!host.is_empty() && meow_common::metadata_ip_literal(host).is_none()).then_some(host)
    }

    fn should_resolve_in_tunnel(&self, metadata: &Metadata) -> bool {
        self.tunnel_dns.is_some()
            && Self::domain_host(metadata).is_some()
            && !(metadata.dns_mode == DnsMode::Mapping && metadata.dst_ip.is_some())
    }

    async fn resolve_in_tunnel(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        // Ensure the pump exists on the caller's task BEFORE invoking
        // `tunnel_dns` so outer endpoint resolution and UDP socket binding
        // inherit task-local `DialerOpts` (critical for DoQ/DoH3 spawned
        // tasks) and never execute inside `dns_via_proxy_dial_scope`.
        self.core.ensure_pump_state().await?;
        let tunnel_dns = self.tunnel_dns.as_ref().expect("checked");
        let ips = tunnel_dns
            .resolve_ips_direct(host)
            .await
            .map_err(MeowError::Io)?
            .unwrap_or_default();
        self.core.filter_candidates(host, port, &ips)
    }

    async fn resolve_candidates(&self, metadata: &Metadata) -> Result<Vec<SocketAddr>> {
        if self.should_resolve_in_tunnel(metadata) {
            return self
                .resolve_in_tunnel(metadata.host.as_str(), metadata.dst_port)
                .await;
        }
        if let Some(ip) = metadata.dst_ip {
            let addr = SocketAddr::new(ip, metadata.dst_port);
            self.core.check_tunnel_target(addr)?;
            return Ok(vec![addr]);
        }
        let host = metadata.host.as_str();
        if let Some(ip) = meow_common::metadata_ip_literal(host) {
            let addr = SocketAddr::new(ip, metadata.dst_port);
            self.core.check_tunnel_target(addr)?;
            return Ok(vec![addr]);
        }
        if !self.core.config.remote_dns_resolve {
            return Err(MeowError::Dns(format!(
                "wireguard {}: domain target {host} but remote-dns-resolve is off",
                self.core.config.name
            )));
        }
        if host.is_empty() {
            return Err(MeowError::Dns(format!(
                "wireguard {}: empty dial destination",
                self.core.config.name
            )));
        }
        let unfiltered = meow_common::DialerOpts {
            ip_version: meow_common::IpVersion::Dual,
            ..meow_common::dialer_opts()
        };
        if let Some((resolver, enabled)) = self.destination_resolver() {
            let ips = meow_common::dialer_opts_scope(unfiltered, async {
                if enabled {
                    resolver.resolve_ips(host).await
                } else {
                    resolver.resolve_ips_system(host).await
                }
            })
            .await
            .map_err(MeowError::Io)?
            .unwrap_or_default();
            return self.core.filter_candidates(host, metadata.dst_port, &ips);
        }
        let addrs = meow_common::dialer_opts_scope(
            unfiltered,
            self.core.resolve_checked(host, metadata.dst_port),
        )
        .await?;
        let ips: Vec<IpAddr> = addrs.into_iter().map(|a| a.ip()).collect();
        self.core.filter_candidates(host, metadata.dst_port, &ips)
    }

    #[cfg(test)]
    async fn ensure_pump(&self) -> Result<Arc<PumpHandle>> {
        self.core.ensure_pump().await
    }

    #[cfg(test)]
    async fn bind_via_dialer(&self, dialer: &Arc<dyn TcpDialer>) -> Result<(Endpoint, SocketAddr)> {
        self.core.bind_via_dialer(dialer).await
    }

    #[cfg(test)]
    async fn resolve_checked(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        self.core.resolve_checked(host, port).await
    }
}

#[async_trait::async_trait]
impl ProxyAdapter for WireGuardAdapter {
    fn name(&self) -> &str {
        &self.core.config.name
    }

    fn adapter_type(&self) -> AdapterType {
        AdapterType::WireGuard
    }

    fn addr(&self) -> &str {
        &self.core.addr
    }

    fn support_udp(&self) -> bool {
        self.core.config.udp
    }

    fn dialer_hop_network(&self, _flow: Network) -> Network {
        Network::Udp
    }

    fn terminal_is_local_resolution(&self, _metadata: &Metadata) -> bool {
        self.tunnel_dns.is_none()
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let candidates = self.resolve_candidates(metadata).await?;
        self.core
            .dial_tcp_candidates(&candidates, metadata.host.as_str())
            .await
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        if !self.core.config.udp {
            return Err(MeowError::UdpNotSupported);
        }
        if self.should_resolve_in_tunnel(metadata) {
            let candidates = self
                .resolve_in_tunnel(metadata.host.as_str(), metadata.dst_port)
                .await?;
            let peer = meow_common::canonical_socket_addr(candidates[0]);
            let local_ip = self.core.config.tunnel_addr_for(peer.ip());
            let inner = self.core.bind_udp_raw().await?;
            return Ok(Box::new(PinnedWgPacketConn {
                inner,
                peer,
                local_ip,
            }));
        }
        if let Some((host, _)) = metadata.domain_udp_target() {
            if !self.core.config.remote_dns_resolve {
                return Err(MeowError::Dns(format!(
                    "wireguard {}: domain target {host} but remote-dns-resolve is off",
                    self.core.config.name
                )));
            }
            // Resolve locally with `filter_candidates` so dual-stack, IPv6-only,
            // and restricted `allowed-ips` tunnels pick a tunnel-compatible IP
            // instead of bouncing to a single-IP tunnel-level retry.
            let candidates = self.resolve_candidates(metadata).await?;
            let peer = meow_common::canonical_socket_addr(candidates[0]);
            let local_ip = self.core.config.tunnel_addr_for(peer.ip());
            let inner = self.core.bind_udp_raw().await?;
            return Ok(Box::new(PinnedWgPacketConn {
                inner,
                peer,
                local_ip,
            }));
        }
        if let Some(ip) = metadata
            .dst_ip
            .or_else(|| meow_common::metadata_ip_literal(metadata.host.as_str()))
        {
            self.core
                .check_tunnel_target(SocketAddr::new(ip.to_canonical(), metadata.dst_port))?;
        }
        self.core.bind_udp_raw().await
    }

    fn reset_sessions(&self) {
        self.core.reset_pump();
        if let Some(dns) = &self.tunnel_dns {
            dns.reset_connections();
        }
        if let Some(dns) = &self.bootstrap_dns {
            dns.reset_connections();
        }
    }

    fn health(&self) -> &ProxyHealth {
        &self.core.health
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::VecDeque;
    use std::io;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use bytes::Bytes;
    use meow_transport::Stream;
    use tokio::sync::mpsc;

    use crate::dialer::UdpTarget;

    const INITIATOR_PRIVATE: [u8; 32] = [0x11u8; 32];
    const RESPONDER_PUBLIC: [u8; 32] = [0x22u8; 32];

    const TEST_ENDPOINT: SocketAddr =
        SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), 51820);

    static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    static PROXY_DEAD_WARNS: AtomicUsize = AtomicUsize::new(0);
    static SUBSCRIBER_OK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

    fn install_warn_counter() -> bool {
        struct Count;
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Count {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _ctx: tracing_subscriber::layer::Context<'_, S>,
            ) {
                if *event.metadata().level() != tracing::Level::WARN {
                    return;
                }
                struct Contains(bool);
                impl tracing::field::Visit for Contains {
                    fn record_debug(
                        &mut self,
                        _f: &tracing::field::Field,
                        v: &dyn std::fmt::Debug,
                    ) {
                        if format!("{v:?}").contains("endpoint dead") {
                            self.0 = true;
                        }
                    }
                    fn record_str(&mut self, _f: &tracing::field::Field, v: &str) {
                        if v.contains("endpoint dead") {
                            self.0 = true;
                        }
                    }
                }
                let mut c = Contains(false);
                event.record(&mut c);
                if c.0 {
                    PROXY_DEAD_WARNS.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        use tracing_subscriber::layer::SubscriberExt as _;
        use tracing_subscriber::util::SubscriberInitExt as _;
        *SUBSCRIBER_OK.get_or_init(|| {
            tracing_subscriber::registry()
                .with(Count)
                .try_init()
                .is_ok()
        })
    }

    struct FakeConn {
        killed: AtomicBool,
        closed: AtomicBool,
        inbound: tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
        outbound: mpsc::Sender<(Bytes, SocketAddr)>,
        local: SocketAddr,
        remote: SocketAddr,
    }

    #[async_trait::async_trait]
    impl ProxyPacketConn for FakeConn {
        async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
            match self.inbound.lock().await.recv().await {
                Some(pkt) if !self.killed.load(Ordering::Relaxed) => {
                    let n = pkt.len().min(buf.len());
                    buf[..n].copy_from_slice(&pkt[..n]);
                    Ok((n, self.remote))
                }
                _ => Err(MeowError::Proxy("fake conn: dead".into())),
            }
        }

        async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> Result<usize> {
            if self.closed.load(Ordering::Relaxed) {
                return Err(MeowError::Proxy("fake conn: closed".into()));
            }
            self.outbound
                .send((Bytes::copy_from_slice(buf), *addr))
                .await
                .map_err(|_| MeowError::Proxy("fake conn: outbox gone".into()))?;
            Ok(buf.len())
        }

        fn local_addr(&self) -> Result<SocketAddr> {
            Ok(self.local)
        }

        fn close(&self) -> Result<()> {
            self.closed.store(true, Ordering::Relaxed);
            Ok(())
        }
    }

    struct FakeWire {
        conn: Arc<FakeConn>,
        in_tx: Option<mpsc::Sender<Bytes>>,
        out_rx: mpsc::Receiver<(Bytes, SocketAddr)>,
    }

    fn fake_wire() -> FakeWire {
        let (in_tx, in_rx) = mpsc::channel::<Bytes>(8);
        let (out_tx, out_rx) = mpsc::channel::<(Bytes, SocketAddr)>(64);
        FakeWire {
            conn: Arc::new(FakeConn {
                killed: AtomicBool::new(false),
                closed: AtomicBool::new(false),
                inbound: tokio::sync::Mutex::new(in_rx),
                outbound: out_tx,
                local: "192.0.2.4:41000".parse().unwrap(),
                remote: TEST_ENDPOINT,
            }),
            in_tx: Some(in_tx),
            out_rx,
        }
    }

    impl FakeWire {
        #[allow(
            clippy::clone_on_ref_ptr,
            reason = "the Arc<FakeConn> -> Arc<dyn ProxyPacketConn> unsize cannot ride Arc::clone(&_) — its generic T is pinned by the argument's concrete type"
        )]
        fn proxy_conn(&self) -> Arc<dyn ProxyPacketConn> {
            self.conn.clone()
        }

        fn kill(&mut self) {
            self.conn.killed.store(true, Ordering::Relaxed);
            drop(self.in_tx.take());
        }

        fn close_called(&self) -> bool {
            self.conn.closed.load(Ordering::Relaxed)
        }
    }

    struct FakeDialer {
        conns: Mutex<VecDeque<Arc<dyn ProxyPacketConn>>>,
        dial_count: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl TcpDialer for FakeDialer {
        async fn dial(
            &self,
            _host: &str,
            _port: u16,
            _internal: bool,
        ) -> io::Result<Box<dyn Stream>> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "fake dialer: no TCP",
            ))
        }

        async fn dial_udp_conn(
            &self,
            _remote: UdpTarget,
            _internal: bool,
        ) -> io::Result<Arc<dyn ProxyPacketConn>> {
            self.dial_count.fetch_add(1, Ordering::Relaxed);
            self.conns
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pop_front()
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "fake dialer: no conns left",
                    )
                })
        }

        fn is_proxy(&self) -> bool {
            true
        }
    }

    fn test_config() -> WireGuardConfig {
        WireGuardConfig {
            name: "wg-test".into(),
            server: TEST_ENDPOINT.ip().to_string(),
            port: TEST_ENDPOINT.port(),
            private_key: INITIATOR_PRIVATE,
            public_key: RESPONDER_PUBLIC,
            pre_shared_key: None,
            ip: Some(Ipv4Addr::new(10, 0, 0, 2)),
            ipv6: None,
            allowed_ips: vec![],
            reserved: None,
            mtu: 1420,
            udp: true,
            remote_dns_resolve: true,
            persistent_keepalive: 0,
            dns: vec![],
        }
    }

    async fn wait_until(cond: impl Fn() -> bool, what: &str) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !cond() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dead_proxy_endpoint_redials_front() {
        let _serial = TEST_LOCK.lock().await;
        let mut wire_a = fake_wire();
        let mut wire_b = fake_wire();
        let dialer = Arc::new(FakeDialer {
            conns: Mutex::new(VecDeque::from([wire_a.proxy_conn(), wire_b.proxy_conn()])),
            dial_count: AtomicUsize::new(0),
        });
        #[allow(
            clippy::clone_on_ref_ptr,
            reason = "the Arc<FakeDialer> -> Arc<dyn TcpDialer> unsize cannot ride Arc::clone(&_) — its generic T is pinned by the argument's concrete type"
        )]
        let dialer_dyn: Arc<dyn TcpDialer> = dialer.clone();
        let adapter = WireGuardAdapter::new(test_config())
            .expect("valid config")
            .with_dialer(dialer_dyn);

        let h1 = adapter.ensure_pump().await.expect("first pump");
        assert_eq!(dialer.dial_count.load(Ordering::Relaxed), 1);
        assert!(!h1.is_dead());

        wire_a.kill();
        wait_until(|| h1.is_dead(), "pump exit on conn death").await;

        let h2 = adapter.ensure_pump().await.expect("respawned pump");
        assert_eq!(
            dialer.dial_count.load(Ordering::Relaxed),
            2,
            "a dead proxy pump must redial the front"
        );
        assert!(!Arc::ptr_eq(&h1, &h2), "fresh handle, not the stale one");
        assert!(!h2.is_dead(), "the respawned pump is running");

        wait_until(|| wire_a.close_called(), "TX bridge conn.close").await;

        let (pkt, addr) = tokio::time::timeout(Duration::from_secs(5), wire_b.out_rx.recv())
            .await
            .expect("new pump must emit its handshake within 5s")
            .expect("conn_b outbox open");
        assert_eq!(addr, TEST_ENDPOINT, "write_packet stamps the endpoint addr");
        assert!(pkt.len() >= 4, "a WG datagram has a type+reserved word");

        adapter.reset_sessions();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dead_proxy_endpoint_warns_once_then_exits() {
        let _serial = TEST_LOCK.lock().await;
        let counting = install_warn_counter();
        let before = PROXY_DEAD_WARNS.load(Ordering::Relaxed);

        let mut wire = fake_wire();
        let dialer = Arc::new(FakeDialer {
            conns: Mutex::new(VecDeque::from([wire.proxy_conn()])),
            dial_count: AtomicUsize::new(0),
        });
        #[allow(
            clippy::clone_on_ref_ptr,
            reason = "the Arc<FakeDialer> -> Arc<dyn TcpDialer> unsize cannot ride Arc::clone(&_) — its generic T is pinned by the argument's concrete type"
        )]
        let dialer_dyn: Arc<dyn TcpDialer> = dialer.clone();
        let adapter = WireGuardAdapter::new(test_config())
            .expect("valid config")
            .with_dialer(dialer_dyn);

        let h = adapter.ensure_pump().await.expect("pump");
        wire.kill();
        wait_until(|| h.is_dead(), "pump exit on conn death").await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        if counting {
            assert_eq!(
                PROXY_DEAD_WARNS.load(Ordering::Relaxed) - before,
                1,
                "the terminal arm warns exactly once before break"
            );
        }
        adapter.reset_sessions();
    }

    struct FixedResolver(Vec<IpAddr>);

    #[async_trait::async_trait]
    impl meow_common::HostResolver for FixedResolver {
        async fn resolve(&self, _host: &str) -> io::Result<IpAddr> {
            self.0
                .first()
                .copied()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address"))
        }
        async fn resolve_all(&self, _host: &str) -> io::Result<Vec<IpAddr>> {
            Ok(self.0.clone())
        }
    }

    struct CapturingDialer {
        conns: Mutex<VecDeque<Arc<dyn ProxyPacketConn>>>,
        targets: Mutex<Vec<UdpTarget>>,
    }

    #[async_trait::async_trait]
    impl TcpDialer for CapturingDialer {
        async fn dial(
            &self,
            _host: &str,
            _port: u16,
            _internal: bool,
        ) -> io::Result<Box<dyn Stream>> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "capturing dialer: no TCP",
            ))
        }

        async fn dial_udp_conn(
            &self,
            remote: UdpTarget,
            _internal: bool,
        ) -> io::Result<Arc<dyn ProxyPacketConn>> {
            self.targets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(remote);
            self.conns
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pop_front()
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "capturing dialer: no conns left",
                    )
                })
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn name_bound_endpoint_addr_uses_local_resolution() {
        let wire = fake_wire();
        let dialer = Arc::new(CapturingDialer {
            conns: Mutex::new(VecDeque::from([wire.proxy_conn()])),
            targets: Mutex::new(Vec::new()),
        });
        #[allow(
            clippy::clone_on_ref_ptr,
            reason = "the Arc<CapturingDialer> -> Arc<dyn TcpDialer> unsize cannot ride Arc::clone(&_) — its generic T is pinned by the argument's concrete type"
        )]
        let dialer_dyn: Arc<dyn TcpDialer> = dialer.clone();
        let resolver = Arc::new(RotatingResolver {
            addrs: Mutex::new(vec![IpAddr::V4("198.51.100.5".parse().unwrap())]),
            calls: AtomicUsize::new(0),
        });
        #[allow(
            clippy::clone_on_ref_ptr,
            reason = "Arc<RotatingResolver> -> Arc<dyn HostResolver> unsize coercion"
        )]
        let resolver_dyn: Arc<dyn meow_common::HostResolver> = resolver.clone();
        let adapter = WireGuardAdapter::new(WireGuardConfig {
            server: "wg.example".into(),
            ..test_config()
        })
        .expect("valid config")
        .with_resolver(resolver_dyn);

        let (endpoint, endpoint_addr) = adapter
            .bind_via_dialer(&dialer_dyn)
            .await
            .expect("a name-bound front conn must bind");

        assert!(
            matches!(
                dialer
                    .targets
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .as_slice(),
                [UdpTarget::Name { .. }]
            ),
            "the endpoint dial delegates the name before any literal fallback"
        );
        assert_eq!(
            resolver.calls.load(Ordering::Relaxed),
            0,
            "name-bound front conn must not leak outer server domain to local DNS"
        );
        assert_eq!(endpoint_addr.port(), TEST_ENDPOINT.port());
        drop(endpoint);
    }

    #[tokio::test]
    async fn resolve_destination_ignores_scope_ip_version() {
        let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9));
        let adapter = WireGuardAdapter::new(WireGuardConfig {
            server: "wg.example".into(),
            ipv6: Some("2001:db8::2".parse().unwrap()),
            ..test_config()
        })
        .expect("valid config")
        .with_resolver(Arc::new(FixedResolver(vec![v6])));

        let metadata = Metadata {
            host: "dest.example".into(),
            dst_port: 443,
            ..Default::default()
        };
        let scoped = meow_common::DialerOpts {
            ip_version: meow_common::IpVersion::Ipv4,
            ..Default::default()
        };
        let got =
            meow_common::dialer_opts_scope(scoped.clone(), adapter.resolve_candidates(&metadata))
                .await
                .expect("a v6 target resolves under an ipv4 scope");
        assert_eq!(got, vec![SocketAddr::new(v6, 443)]);
        assert!(
            meow_common::dialer_opts_scope(scoped, adapter.resolve_checked("wg.example", 51820))
                .await
                .is_err(),
            "endpoint lookup keeps the scope's ip-version filter"
        );
    }

    #[tokio::test]
    async fn candidate_filtering_selects_configured_family_and_allowed_ips() {
        let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9));
        let v4_blocked = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));
        let v4_allowed = IpAddr::V4(Ipv4Addr::new(10, 99, 0, 5));
        let adapter = WireGuardAdapter::new(WireGuardConfig {
            allowed_ips: vec!["10.99.0.0/16".parse().unwrap(), "::/0".parse().unwrap()],
            ..test_config()
        })
        .expect("valid config")
        .with_resolver(Arc::new(FixedResolver(vec![v6, v4_blocked, v4_allowed])));

        let metadata = Metadata {
            host: "app.internal.example".into(),
            dst_port: 443,
            ..Default::default()
        };
        let got = adapter
            .resolve_candidates(&metadata)
            .await
            .expect("filtered");
        assert_eq!(got, vec![SocketAddr::new(v4_allowed, 443)]);

        let v6_only_adapter = WireGuardAdapter::new(test_config())
            .expect("valid config")
            .with_resolver(Arc::new(FixedResolver(vec![v6])));
        let err = v6_only_adapter
            .resolve_candidates(&metadata)
            .await
            .unwrap_err();
        assert!(matches!(err, MeowError::NotSupported(_)), "{err:?}");

        let outside_adapter = WireGuardAdapter::new(WireGuardConfig {
            allowed_ips: vec!["10.99.0.0/16".parse().unwrap()],
            ..test_config()
        })
        .expect("valid config")
        .with_resolver(Arc::new(FixedResolver(vec![v4_blocked])));
        let err = outside_adapter
            .resolve_candidates(&metadata)
            .await
            .unwrap_err();
        assert!(matches!(err, MeowError::Proxy(_)), "{err:?}");
    }

    #[tokio::test]
    async fn destination_dns_cell_observes_hot_swap_independently_of_endpoint_resolver() {
        let mut trie = meow_trie::DomainTrie::new();
        trie.insert(
            "app.example.com",
            meow_dns::HostEntry::Addresses(vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 7))]),
        );
        trie.seal();
        let r1 = meow_dns::Resolver::new(vec![], vec![], DnsMode::Normal, trie, true, false);

        let cell = meow_dns::new_dns_outbound_cell();
        *cell.write() = Some(meow_dns::new_resolver_slot(Arc::new(r1)));

        let endpoint_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let adapter = WireGuardAdapter::new(test_config())
            .expect("valid config")
            .with_resolver(Arc::new(FixedResolver(vec![endpoint_ip])))
            .with_destination_dns_cell(Arc::clone(&cell));

        let meta = Metadata {
            host: "app.example.com".into(),
            dst_port: 80,
            ..Default::default()
        };
        let first = adapter.resolve_candidates(&meta).await.expect("first gen");
        assert_eq!(
            first,
            vec![SocketAddr::new("10.99.0.7".parse().unwrap(), 80)]
        );

        let mut trie2 = meow_trie::DomainTrie::new();
        trie2.insert(
            "app.example.com",
            meow_dns::HostEntry::Addresses(vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 8))]),
        );
        trie2.seal();
        let r2 = meow_dns::Resolver::new(vec![], vec![], DnsMode::Normal, trie2, true, false);
        *cell.write() = Some(meow_dns::new_resolver_slot(Arc::new(r2)));

        let second = adapter.resolve_candidates(&meta).await.expect("second gen");
        assert_eq!(
            second,
            vec![SocketAddr::new("10.99.0.8".parse().unwrap(), 80)]
        );
    }

    #[test]
    fn tunnel_dns_validation_enforces_reachability_and_bootstrap_rules() {
        for bad in [
            vec!["".into()],
            vec!["   ".into()],
            vec!["system".into()],
            vec!["rcode://refused".into()],
            vec!["10.99.0.1#other".into()],
            vec!["tls://10.99.0.1:853?proxy=other".into()],
            vec!["2001:db8::53".into()],
            vec!["tls://dns.internal.example:853".into()],
        ] {
            let err = WireGuardAdapter::new(WireGuardConfig {
                dns: bad.clone(),
                ..test_config()
            })
            .err()
            .unwrap_or_else(|| panic!("{bad:?} must be rejected"));
            assert!(err.contains("wireguard:"), "{bad:?}: {err}");
        }

        let err = WireGuardAdapter::new(WireGuardConfig {
            allowed_ips: vec!["10.99.0.0/16".parse().unwrap()],
            dns: vec!["192.0.2.53".into()],
            ..test_config()
        })
        .err()
        .expect("dns outside allowed-ips must fail");
        assert!(err.contains("outside allowed-ips"), "{err}");

        let with_dns = WireGuardAdapter::new(WireGuardConfig {
            dns: vec!["10.99.0.1".into(), "udp://dns.internal.example:53".into()],
            ..test_config()
        })
        .expect("valid two-tier tunnel dns");
        assert!(!with_dns.terminal_is_local_resolution(&Metadata::default()));

        let without_dns = WireGuardAdapter::new(test_config()).expect("no tunnel dns");
        assert!(without_dns.terminal_is_local_resolution(&Metadata::default()));

        let disabled_remote = WireGuardAdapter::new(WireGuardConfig {
            remote_dns_resolve: false,
            dns: vec!["10.99.0.1".into()],
            ..test_config()
        })
        .expect("validates dns even when remote_dns_resolve is false");
        assert!(disabled_remote.terminal_is_local_resolution(&Metadata::default()));
    }

    #[tokio::test]
    async fn destination_dns_cell_ignores_outer_ip_version_under_proxy_fence() {
        let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x77));
        let mut trie = meow_trie::DomainTrie::new();
        trie.insert("v6.example.com", meow_dns::HostEntry::Addresses(vec![v6]));
        trie.seal();
        let resolver = meow_dns::Resolver::new(vec![], vec![], DnsMode::Normal, trie, true, true);
        let cell = meow_dns::new_dns_outbound_cell();
        *cell.write() = Some(meow_dns::new_resolver_slot(Arc::new(resolver)));

        let adapter = WireGuardAdapter::new(WireGuardConfig {
            ipv6: Some("2001:db8::2".parse().unwrap()),
            ..test_config()
        })
        .expect("valid config")
        .with_destination_dns_cell(cell);

        let scoped = meow_common::DialerOpts {
            ip_version: meow_common::IpVersion::Ipv4,
            ..Default::default()
        };
        let meta = Metadata {
            host: "v6.example.com".into(),
            dst_port: 443,
            ..Default::default()
        };
        let got = meow_common::dialer_opts_scope(
            scoped,
            meow_common::socket_protect::dns_via_proxy_dial_scope(
                adapter.resolve_candidates(&meta),
            ),
        )
        .await
        .expect("inner v6 destination resolves under outer ipv4 scope and proxy fence");
        assert_eq!(got, vec![SocketAddr::new(v6, 443)]);
    }

    #[tokio::test]
    async fn disabled_destination_dns_slot_uses_system_dns_without_querying_slot_upstream() {
        let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let blackhole_addr = blackhole.local_addr().unwrap();

        let mut trie = meow_trie::DomainTrie::new();
        trie.insert(
            "pinned.test",
            meow_dns::HostEntry::Addresses(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77))]),
        );
        let resolver = meow_dns::Resolver::new(
            vec![blackhole_addr],
            vec![],
            DnsMode::Normal,
            trie,
            true,
            false,
        );
        let cell = meow_dns::new_dns_outbound_cell();
        *cell.write() = Some(meow_dns::new_resolver_slot_state(Arc::new(resolver), false));

        let adapter = WireGuardAdapter::new(test_config())
            .expect("valid config")
            .with_destination_dns_cell(cell);

        let pinned = adapter
            .resolve_candidates(&Metadata {
                host: "pinned.test".into(),
                dst_port: 8443,
                ..Default::default()
            })
            .await
            .expect("hosts entry must resolve when destination_dns slot is disabled");
        assert_eq!(
            pinned,
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77)),
                8443
            )]
        );

        let loopback = adapter
            .resolve_candidates(&Metadata {
                host: "localhost".into(),
                dst_port: 8443,
                ..Default::default()
            })
            .await
            .expect("localhost must resolve via OS DNS when destination_dns slot is disabled");
        assert_eq!(
            loopback,
            vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8443)]
        );

        let mut buf = [0u8; 64];
        assert!(
            blackhole.try_recv_from(&mut buf).is_err(),
            "disabled destination_dns slot must not contact custom main upstream"
        );
    }

    struct RotatingResolver {
        addrs: Mutex<Vec<IpAddr>>,
        calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl meow_common::HostResolver for RotatingResolver {
        async fn resolve(&self, _host: &str) -> io::Result<IpAddr> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(self.addrs.lock().unwrap()[0])
        }

        async fn resolve_all(&self, _host: &str) -> io::Result<Vec<IpAddr>> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(self.addrs.lock().unwrap().clone())
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stopping_preexisting_pump_respawns_once_and_reresolves_endpoint() {
        let wire_a = fake_wire();
        let mut wire_b = fake_wire();
        let dialer = Arc::new(FakeDialer {
            conns: Mutex::new(VecDeque::from([wire_a.proxy_conn(), wire_b.proxy_conn()])),
            dial_count: AtomicUsize::new(0),
        });
        #[allow(
            clippy::clone_on_ref_ptr,
            reason = "Arc<FakeDialer> -> Arc<dyn TcpDialer> unsize coercion"
        )]
        let dialer_dyn: Arc<dyn TcpDialer> = dialer.clone();
        let adapter = WireGuardAdapter::new(test_config())
            .expect("valid config")
            .with_dialer(dialer_dyn);

        let h1 = adapter.ensure_pump().await.expect("initial pump");
        assert_eq!(dialer.dial_count.load(Ordering::Relaxed), 1);

        let _ = h1.tx.try_send(ActorMsg::Shutdown);
        let udp = adapter
            .core
            .bind_udp_raw()
            .await
            .expect("reused stopping pump must respawn transparently on first bind");
        assert_eq!(dialer.dial_count.load(Ordering::Relaxed), 2);

        let (pkt, addr) = tokio::time::timeout(Duration::from_secs(5), wire_b.out_rx.recv())
            .await
            .expect("fresh pump emits handshake")
            .expect("wire_b open");
        assert_eq!(addr, TEST_ENDPOINT);
        assert_eq!(pkt.first(), Some(&1));
        let _ = udp.close();
        adapter.reset_sessions();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_pump_re_resolves_endpoint_when_recreated_after_pump_exit() {
        let peer_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind peer");
        let port = peer_sock.local_addr().expect("addr").port();
        let resolver = Arc::new(RotatingResolver {
            addrs: Mutex::new(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]),
            calls: AtomicUsize::new(0),
        });
        let mut cfg = test_config();
        cfg.server = "wg.example.com".into();
        cfg.port = port;
        #[allow(
            clippy::clone_on_ref_ptr,
            reason = "Arc<RotatingResolver> -> Arc<dyn HostResolver> unsize coercion"
        )]
        let resolver_dyn: Arc<dyn meow_common::HostResolver> = resolver.clone();
        let adapter = WireGuardAdapter::new(cfg)
            .expect("valid config")
            .with_resolver(resolver_dyn);

        let h1 = adapter.ensure_pump().await.expect("first pump");
        assert_eq!(resolver.calls.load(Ordering::Relaxed), 1);

        let _ = h1.tx.try_send(ActorMsg::Shutdown);
        wait_until(|| h1.is_dead(), "first pump stops").await;

        let h2 = adapter.ensure_pump().await.expect("second pump");
        assert!(!Arc::ptr_eq(&h1, &h2));
        assert_eq!(
            resolver.calls.load(Ordering::Relaxed),
            2,
            "pump rebuild must re-query HostResolver for DDNS updates"
        );
        adapter.reset_sessions();
    }

    #[test]
    fn non_unicast_tunnel_addresses_are_rejected() {
        for bad_v4 in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::BROADCAST,
            Ipv4Addr::new(224, 0, 0, 1),
        ] {
            let Err(err) = WireGuardAdapter::new(WireGuardConfig {
                ip: Some(bad_v4),
                ..test_config()
            }) else {
                panic!("non-unicast v4 {bad_v4} must be rejected");
            };
            assert!(err.contains("unicast"), "{bad_v4}: {err}");
        }
        for bad_v6 in [
            Ipv6Addr::UNSPECIFIED,
            Ipv6Addr::LOCALHOST,
            "ff02::1".parse::<Ipv6Addr>().unwrap(),
            "::ffff:10.0.0.2".parse::<Ipv6Addr>().unwrap(),
        ] {
            let Err(err) = WireGuardAdapter::new(WireGuardConfig {
                ipv6: Some(bad_v6),
                ..test_config()
            }) else {
                panic!("non-unicast v6 {bad_v6} must be rejected");
            };
            assert!(err.contains("unicast"), "{bad_v6}: {err}");
        }
    }

    #[test]
    fn ipv4_mapped_ipv6_canonicalizes_in_target_and_candidate_checks() {
        let adapter = WireGuardAdapter::new(WireGuardConfig {
            ip: Some(Ipv4Addr::new(10, 0, 0, 2)),
            ipv6: None,
            allowed_ips: vec!["10.0.0.0/8".parse().unwrap()],
            ..test_config()
        })
        .expect("valid v4-only config");
        let mapped: IpAddr = "::ffff:10.1.2.3".parse().unwrap();
        assert!(adapter.core.can_carry_ip(mapped));
        adapter
            .core
            .check_tunnel_target(SocketAddr::new(mapped, 443))
            .expect("mapped v4 inside allowed-ips must pass on v4-only tunnel");
        let cands = adapter
            .core
            .filter_candidates("mapped.example", 443, &[mapped])
            .expect("mapped v4 candidate must filter to canonical v4");
        assert_eq!(cands, vec!["10.1.2.3:443".parse().unwrap()]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reset_sessions_stops_pump_immediately_even_with_inflight_request() {
        let peer_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind peer");
        let port = peer_sock.local_addr().expect("addr").port();
        let mut cfg = test_config();
        cfg.server = "127.0.0.1".into();
        cfg.port = port;
        let adapter = Arc::new(WireGuardAdapter::new(cfg).expect("valid config"));

        let h1 = adapter.ensure_pump().await.expect("initial pump");
        // Start an in-flight dial that holds a cloned Arc<PumpHandle> while
        // waiting for the silent peer.
        let dial_adapter = Arc::clone(&adapter);
        let dial = tokio::spawn(async move {
            dial_adapter
                .core
                .dial_tcp_addr("10.0.0.1:443".parse().unwrap(), "peer")
                .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;

        // `reset_sessions()` must immediately stop `h1` via explicit shutdown
        // even though `dial` holds a live `Arc<PumpHandle>`, AND `dial` must
        // fail without respawning a replacement pump.
        adapter.reset_sessions();
        wait_until(|| h1.is_dead(), "old pump exits immediately on reset").await;
        let err = tokio::time::timeout(Duration::from_secs(2), dial)
            .await
            .expect("in-flight dial must abort promptly on reset")
            .expect("task joins");
        assert!(err.is_err(), "reset-interrupted dial must return Err");
        assert!(
            adapter
                .core
                .pump
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_none(),
            "reset-interrupted dial must not respawn a new pump"
        );
    }
}
