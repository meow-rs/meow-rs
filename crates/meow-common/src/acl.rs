//! `lan-allowed-ips` / `lan-disallowed-ips` — the top-level inbound CIDR
//! ACL the mixed/HTTP/SOCKS TCP accept loops apply to every accepted
//! connection (mihomo's `adapter/inbound/ipfilter` —
//! `IsRemoteAddrDisAllowed`).
//!
//! The ACL is a startup snapshot: listeners hold a shared immutable copy
//! resolved once at config load. A remote is admitted when it matches at
//! least one allow CIDR and no deny CIDR; there are no implicit
//! exceptions — loopback and RFC 1918 are denied whenever the resolved
//! lists do not cover them.

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

pub type LanAclSlot = Arc<parking_lot::RwLock<Arc<LanAcl>>>;

pub fn new_lan_acl_slot(acl: Arc<LanAcl>) -> LanAclSlot {
    Arc::new(parking_lot::RwLock::new(acl))
}

/// Immutable allow/deny CIDR pair resolved at config load or reload.
///
/// `None`-equivalent defaults are produced by the config resolver
/// (`meow_config::resolve_lan_acl`): an omitted allow list becomes
/// `0.0.0.0/0` + `::/0`, so an *explicit* `lan-allowed-ips: []` stays
/// distinguishable and admits nobody.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LanAcl {
    /// CIDRs a remote must match at least one of.
    allowed: Vec<IpNet>,
    /// CIDRs a remote must not match.
    denied: Vec<IpNet>,
}

impl serde::Serialize for LanAcl {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct as _;
        let allowed: Vec<String> = self.allowed.iter().map(ToString::to_string).collect();
        let denied: Vec<String> = self.denied.iter().map(ToString::to_string).collect();
        let mut s = serializer.serialize_struct("LanAcl", 2)?;
        s.serialize_field("allowed", &allowed)?;
        s.serialize_field("denied", &denied)?;
        s.end()
    }
}

impl<'de> serde::Deserialize<'de> for LanAcl {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        struct Repr {
            allowed: Vec<String>,
            denied: Vec<String>,
        }
        let repr = Repr::deserialize(deserializer)?;
        let parse_vec = |v: Vec<String>| -> Result<Vec<IpNet>, D::Error> {
            v.into_iter()
                .map(|s| s.parse::<IpNet>().map_err(serde::de::Error::custom))
                .collect()
        };
        Ok(Self {
            allowed: parse_vec(repr.allowed)?,
            denied: parse_vec(repr.denied)?,
        })
    }
}

impl LanAcl {
    pub fn new(allowed: Vec<IpNet>, denied: Vec<IpNet>) -> Self {
        Self { allowed, denied }
    }

    pub fn allow_all() -> Self {
        Self {
            allowed: vec![
                IpNet::V4(Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0).expect("prefix 0 valid")),
                IpNet::V6(Ipv6Net::new(Ipv6Addr::UNSPECIFIED, 0).expect("prefix 0 valid")),
            ],
            denied: Vec::new(),
        }
    }

    /// The accept-loop admission check: require an allow match AND no
    /// deny match. IPv4-mapped IPv6 peers (`::ffff:a.b.c.d`) are unmapped
    /// before lookup so a v4 CIDR covers them, mirroring upstream's
    /// `Unmap` in `IsRemoteAddrDisAllowed`.
    pub fn allows(&self, src_ip: IpAddr) -> bool {
        let ip = src_ip.to_canonical();
        self.allowed.iter().any(|n| n.contains(&ip)) && !self.denied.iter().any(|n| n.contains(&ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acl(allowed: &[&str], denied: &[&str]) -> LanAcl {
        LanAcl::new(
            allowed.iter().map(|s| s.parse().unwrap()).collect(),
            denied.iter().map(|s| s.parse().unwrap()).collect(),
        )
    }

    #[test]
    fn omitted_allow_defaults_admit_everything() {
        let a = acl(&["0.0.0.0/0", "::/0"], &[]);
        assert!(a.allows("127.0.0.1".parse().unwrap()));
        assert!(a.allows("10.0.0.5".parse().unwrap()));
        assert!(a.allows("::1".parse().unwrap()));
        assert!(a.allows("fe80::1".parse().unwrap()));
    }

    #[test]
    fn empty_allow_list_admits_nobody() {
        let a = acl(&[], &[]);
        assert!(!a.allows("127.0.0.1".parse().unwrap()));
        assert!(!a.allows("::1".parse().unwrap()));
    }

    #[test]
    fn deny_wins_over_allow_overlap() {
        let a = acl(&["10.0.0.0/8"], &["10.1.2.0/24"]);
        assert!(a.allows("10.2.0.1".parse().unwrap()));
        assert!(!a.allows("10.1.2.3".parse().unwrap()));
    }

    #[test]
    fn explicit_lists_have_no_loopback_exception() {
        let a = acl(&["192.168.0.0/16"], &[]);
        assert!(!a.allows("127.0.0.1".parse().unwrap()));
        assert!(a.allows("192.168.1.9".parse().unwrap()));
    }

    #[test]
    fn mapped_v4_peer_uses_v4_lists() {
        let a = acl(&["10.0.0.0/8"], &[]);
        let mapped: IpAddr = "::ffff:10.2.3.4".parse().unwrap();
        assert!(a.allows(mapped));
        let mapped_denied: IpAddr = "::ffff:172.16.0.9".parse().unwrap();
        assert!(!a.allows(mapped_denied));
    }

    #[test]
    fn deny_only_blocks_matching_source() {
        let a = acl(&["0.0.0.0/0", "::/0"], &["169.254.0.0/16"]);
        assert!(a.allows("192.0.2.1".parse().unwrap()));
        assert!(!a.allows("169.254.1.1".parse().unwrap()));
    }
}
