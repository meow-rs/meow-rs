//! Outbound `ProxyAdapter` implementation for a shared [`TailscaleNode`],
//! supporting MagicDNS / Split-DNS resolution and FakeIP destination override.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use meow_common::{
    AdapterType, DnsMode, HostResolver, MeowError, Metadata, Network, ProxyAdapter, ProxyConn,
    ProxyHealth, ProxyPacketConn, Result,
};

use super::node::TailscaleNode;

pub struct TailscaleAdapter {
    node: Arc<TailscaleNode>,
    addr_label: String,
    udp_enabled: bool,
    ipv6_enabled: bool,
    resolver: parking_lot::RwLock<Option<Arc<dyn HostResolver>>>,
    destination_dns: Option<meow_dns::DnsOutboundCell>,
}

impl TailscaleAdapter {
    #[must_use]
    pub fn new(node: Arc<TailscaleNode>) -> Self {
        let cfg = node.config();
        let ep = node.control_endpoint();
        let addr_label = if ep.host.contains(':') {
            format!("[{}]:{}", ep.host, ep.port)
        } else {
            format!("{}:{}", ep.host, ep.port)
        };
        Self {
            addr_label,
            udp_enabled: cfg.udp,
            ipv6_enabled: cfg.ipv6,
            node,
            resolver: parking_lot::RwLock::new(None),
            destination_dns: None,
        }
    }

    #[must_use]
    pub fn node(&self) -> &Arc<TailscaleNode> {
        &self.node
    }

    #[must_use]
    pub fn with_resolver(self, resolver: Arc<dyn HostResolver>) -> Self {
        *self.resolver.write() = Some(resolver);
        self
    }

    #[must_use]
    pub fn with_destination_dns_cell(mut self, cell: meow_dns::DnsOutboundCell) -> Self {
        self.destination_dns = Some(cell);
        self
    }

    fn domain_host(metadata: &Metadata) -> Option<&str> {
        let host = metadata.host.as_str();
        (!host.is_empty() && meow_common::metadata_ip_literal(host).is_none()).then_some(host)
    }

    fn should_resolve_via_tailnet(&self, metadata: &Metadata) -> bool {
        let Some(host) = Self::domain_host(metadata) else {
            return false;
        };
        if self.node.route_handle().matches_domain(host) {
            return true;
        }
        // If FakeIP stamped a synthetic 198.18.x.y IP onto a non-MagicDNS host
        // routed through an exit node, we must still resolve the real domain!
        metadata.dns_mode == DnsMode::FakeIp
    }

    async fn resolve_external_host(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        let unfiltered = meow_common::DialerOpts {
            ip_version: if self.ipv6_enabled {
                meow_common::IpVersion::Dual
            } else {
                meow_common::IpVersion::Ipv4
            },
            ..meow_common::dialer_opts()
        };

        if let Some(cell) = &self.destination_dns {
            let slot_opt = cell.read().as_ref().map(Arc::clone);
            if let Some(slot) = slot_opt {
                let (resolver, enabled) = {
                    let gen = slot.read();
                    (Arc::clone(&gen.resolver), gen.enabled)
                };
                let ips = meow_common::dialer_opts_scope(unfiltered.clone(), async {
                    if enabled {
                        resolver.resolve_ips(host).await
                    } else {
                        resolver.resolve_ips_system(host).await
                    }
                })
                .await
                .map_err(MeowError::Io)?
                .unwrap_or_default();
                if !ips.is_empty() {
                    return Ok(ips
                        .into_iter()
                        .filter(|ip| self.ipv6_enabled || ip.is_ipv4())
                        .map(|ip| SocketAddr::new(ip, port))
                        .collect());
                }
            }
        }

        let resolver_opt = self.resolver.read().as_ref().map(Arc::clone);
        let addrs = meow_common::dialer_opts_scope(unfiltered, async {
            if let Some(res) = resolver_opt {
                meow_common::resolve_host_all_via(res.as_ref(), host, port).await
            } else {
                meow_common::resolve_host_all(host, port).await
            }
        })
        .await
        .map_err(|e| {
            if MeowError::io_errno_backed(&e) {
                MeowError::Io(e)
            } else {
                MeowError::Dns(format!("{host}:{port}: {e}"))
            }
        })?;
        Ok(addrs)
    }

    async fn resolve_candidates(&self, metadata: &Metadata) -> Result<Vec<SocketAddr>> {
        self.node.ensure_started().await?;

        if let Some(host) = Self::domain_host(metadata) {
            if self.node.route_handle().matches_domain(host) {
                let ips = self
                    .node
                    .resolve_tailnet_host(host, self.ipv6_enabled)
                    .await
                    .map_err(MeowError::Dns)?;
                if ips.is_empty() {
                    return Err(MeowError::Dns(format!(
                        "tailscale {}: tailnet host '{host}' resolved to no addresses",
                        self.node.name_str()
                    )));
                }
                return Ok(ips
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, metadata.dst_port))
                    .collect());
            }

            if metadata.dns_mode == DnsMode::FakeIp || metadata.dst_ip.is_none() {
                let ext = self.resolve_external_host(host, metadata.dst_port).await?;
                if !ext.is_empty() {
                    return Ok(ext);
                }
                return Err(MeowError::Dns(format!(
                    "tailscale {}: {host} resolved to no addresses",
                    self.node.name_str()
                )));
            }
        }

        if let Some(ip) = metadata
            .dst_ip
            .or_else(|| meow_common::metadata_ip_literal(metadata.host.as_str()))
        {
            return Ok(vec![SocketAddr::new(ip.to_canonical(), metadata.dst_port)]);
        }

        Err(MeowError::Dns(format!(
            "tailscale {}: missing target destination",
            self.node.name_str()
        )))
    }
}

struct PinnedTsPacketConn {
    inner: Box<dyn ProxyPacketConn>,
    peer: SocketAddr,
    local_ip: Option<IpAddr>,
}

#[async_trait]
impl ProxyPacketConn for PinnedTsPacketConn {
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
        let base = self.inner.local_addr()?;
        Ok(match self.local_ip {
            Some(ip) => SocketAddr::new(ip, base.port()),
            None => base,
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

#[async_trait]
impl ProxyAdapter for TailscaleAdapter {
    fn name(&self) -> &str {
        self.node.name_str()
    }

    fn adapter_type(&self) -> AdapterType {
        AdapterType::Tailscale
    }

    fn addr(&self) -> &str {
        &self.addr_label
    }

    fn support_udp(&self) -> bool {
        self.udp_enabled
    }

    fn dialer_hop_network(&self, _flow: Network) -> Network {
        Network::Udp
    }

    fn terminal_is_local_resolution(&self, metadata: &Metadata) -> bool {
        !self.should_resolve_via_tailnet(metadata)
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let candidates = self.resolve_candidates(metadata).await?;
        let display = if metadata.host.is_empty() {
            candidates[0].to_string()
        } else {
            format!("{}:{}", metadata.host, metadata.dst_port)
        };
        let mut last_err: Option<MeowError> = None;
        for addr in candidates {
            match self.node.dial_tcp_addr(addr, display.clone()).await {
                Ok(conn) => return Ok(conn),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            MeowError::Proxy(format!(
                "tailscale {}: no reachable candidate for {display}",
                self.node.name_str()
            ))
        }))
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        if !self.udp_enabled {
            return Err(MeowError::UdpNotSupported);
        }
        self.node.ensure_started().await?;

        if self.should_resolve_via_tailnet(metadata) || metadata.domain_udp_target().is_some() {
            let candidates = self.resolve_candidates(metadata).await?;
            let peer = meow_common::canonical_socket_addr(candidates[0]);
            let local_ip = self.node.local_tunnel_ip_for(peer.ip());
            let inner = self.node.bind_udp_conn().await?;
            return Ok(Box::new(PinnedTsPacketConn {
                inner,
                peer,
                local_ip,
            }));
        }

        self.node.bind_udp_conn().await
    }

    fn reset_sessions(&self) {
        self.node.trigger_interface_handoff();
    }

    fn health(&self) -> &ProxyHealth {
        self.node.health()
    }
}
