//! Configuration surface for the WireGuard outbound (issues #899, #1195).

use std::net::{Ipv4Addr, Ipv6Addr};

/// WireGuard framing + transport overhead subtracted from the configured
/// (outer) MTU to get the IP MTU the smoltcp stack advertises:
/// DATA framing is 32 B (4 type+reserved + 4 receiver_idx + 8 counter + 16 tag),
/// plus 20 B IPv4 + 8 B UDP = 60 B (rounded up to 64 B for alignment/headroom;
/// IPv6 outer adds 20 B more).
pub(crate) const WG_OVERHEAD: usize = 64;

/// One `type: wireguard` proxy block, validated at parse time.
///
/// [`Debug`] is hand-rolled: the struct carries the client's private key,
/// which must never land in a log line.
#[derive(Clone)]
pub struct WireGuardConfig {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub private_key: [u8; 32],
    pub public_key: [u8; 32],
    pub pre_shared_key: Option<[u8; 32]>,
    pub ip: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub allowed_ips: Vec<ipnet::IpNet>,
    pub reserved: Option<[u8; 3]>,
    pub mtu: u16,
    pub udp: bool,
    pub remote_dns_resolve: bool,
    pub persistent_keepalive: u16,
    pub dns: Vec<String>,
}

impl std::fmt::Debug for WireGuardConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireGuardConfig")
            .field("name", &self.name)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("private_key", &"<redacted>")
            .field("public_key", &"<redacted>")
            .field("pre_shared_key", &self.pre_shared_key.map(|_| "<redacted>"))
            .field("ip", &self.ip)
            .field("ipv6", &self.ipv6)
            .field("allowed_ips", &self.allowed_ips)
            .field("reserved", &self.reserved)
            .field("mtu", &self.mtu)
            .field("udp", &self.udp)
            .field("remote_dns_resolve", &self.remote_dns_resolve)
            .field("persistent_keepalive", &self.persistent_keepalive)
            .field("dns", &self.dns)
            .finish()
    }
}

impl WireGuardConfig {
    /// Inner IP MTU exported by the smoltcp device (`mtu - WG_OVERHEAD`).
    /// Parser-side validation (640–9000) guarantees this stays ≥ 576.
    pub(crate) fn inner_mtu(&self) -> usize {
        usize::from(self.mtu).saturating_sub(WG_OVERHEAD)
    }

    /// The tunnel source address smoltcp stamps on outbound packets of the
    /// destination's family, if one is configured.
    pub(crate) fn tunnel_addr_for(&self, dst: std::net::IpAddr) -> Option<std::net::IpAddr> {
        match dst {
            std::net::IpAddr::V4(_) => self.ip.map(std::net::IpAddr::V4),
            std::net::IpAddr::V6(_) => self.ipv6.map(std::net::IpAddr::V6),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_config() -> WireGuardConfig {
        WireGuardConfig {
            name: "wg".into(),
            server: "wg.example.com".into(),
            port: 51820,
            private_key: [1u8; 32],
            public_key: [2u8; 32],
            pre_shared_key: None,
            ip: Some(Ipv4Addr::new(10, 0, 0, 2)),
            ipv6: None,
            allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
            reserved: None,
            mtu: 1420,
            udp: true,
            remote_dns_resolve: true,
            persistent_keepalive: 0,
            dns: vec![],
        }
    }

    #[test]
    fn inner_mtu_subtracts_wg_overhead() {
        assert_eq!(base_config().inner_mtu(), 1420 - 64);
    }

    #[test]
    fn inner_mtu_saturates_on_tiny_mtu() {
        let cfg = WireGuardConfig {
            mtu: 10,
            ..base_config()
        };
        assert_eq!(cfg.inner_mtu(), 0);
    }

    #[test]
    fn tunnel_addr_picks_matching_family() {
        let cfg = base_config();
        assert_eq!(
            cfg.tunnel_addr_for("8.8.8.8".parse().unwrap()),
            Some(std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
        );
        assert_eq!(cfg.tunnel_addr_for("::1".parse().unwrap()), None);
    }
}
