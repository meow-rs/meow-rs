//! TS2021 control-plane wire DTOs (`RegisterRequest`, `MapRequest`,
//! `MapResponse`, `DERPMap`, `DNSConfig`, `FilterRule`) and incremental
//! [`NetmapState`] delta merger.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// TS2021 capability version spoken by `meow-rs` (compatible with Tailscale
/// `v1.106+` and Headscale `v0.26+` where `MinSupportedCapabilityVersion = 123`).
pub const CAPABILITY_VERSION: u16 = 154;

pub const KEY_PREFIX_MACHINE: &str = "mkey:";
pub const KEY_PREFIX_NODE: &str = "nodekey:";
pub const KEY_PREFIX_DISCO: &str = "discokey:";

#[must_use]
pub fn format_prefixed_key(prefix: &str, key: &[u8; 32]) -> String {
    let mut out = String::with_capacity(prefix.len() + 64);
    out.push_str(prefix);
    out.push_str(&hex::encode(key));
    out
}

pub fn parse_prefixed_key(raw: &str, expected_prefix: &str) -> Result<Option<[u8; 32]>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let hex_part = trimmed.strip_prefix(expected_prefix).unwrap_or(trimmed);
    let bytes = hex::decode(hex_part)
        .map_err(|e| format!("invalid hex in key '{expected_prefix}...': {e}"))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        format!("invalid key length for '{expected_prefix}...' (expected 32 bytes)")
    })?;
    if arr == [0u8; 32] {
        return Ok(None);
    }
    Ok(Some(arr))
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PublicKeyResponse {
    #[serde(rename = "publicKey")]
    pub public_key: String,
    #[serde(rename = "legacyPublicKey", default)]
    pub legacy_public_key: String,
}

/// Scrubbed `tailcfg.Hostinfo` payload (zero `FrontendLogID` / `BackendLogID`
/// telemetry and zero host environment variable leakage).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostinfoWire {
    #[serde(rename = "IPNVersion", skip_serializing_if = "Option::is_none")]
    pub ipn_version: Option<String>,
    #[serde(rename = "OS", skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(rename = "Hostname", skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(rename = "App", skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(rename = "RoutableIPs", default, skip_serializing_if = "Vec::is_empty")]
    pub routable_ips: Vec<IpNet>,
    #[serde(rename = "RequestTags", default, skip_serializing_if = "Vec::is_empty")]
    pub request_tags: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegisterAuthWire {
    #[serde(rename = "AuthKey", skip_serializing_if = "Option::is_none")]
    pub auth_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterRequestWire {
    #[serde(rename = "Version")]
    pub version: u16,
    #[serde(rename = "NodeKey")]
    pub node_key: String,
    #[serde(rename = "OldNodeKey", skip_serializing_if = "Option::is_none")]
    pub old_node_key: Option<String>,
    #[serde(rename = "Auth", skip_serializing_if = "Option::is_none")]
    pub auth: Option<RegisterAuthWire>,
    #[serde(rename = "Expiry", skip_serializing_if = "Option::is_none")]
    pub expiry: Option<String>,
    #[serde(rename = "Followup", skip_serializing_if = "Option::is_none")]
    pub followup: Option<String>,
    #[serde(rename = "Hostinfo", skip_serializing_if = "Option::is_none")]
    pub hostinfo: Option<HostinfoWire>,
    #[serde(
        rename = "Ephemeral",
        skip_serializing_if = "std::ops::Not::not",
        default
    )]
    pub ephemeral: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegisterResponseWire {
    #[serde(rename = "NodeKeyExpired", default)]
    pub node_key_expired: bool,
    #[serde(rename = "MachineAuthorized", default)]
    pub machine_authorized: bool,
    #[serde(rename = "AuthURL", default)]
    pub auth_url: String,
    #[serde(rename = "Error", default)]
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MapRequestWire {
    #[serde(rename = "Version")]
    pub version: u16,
    #[serde(rename = "Compress", skip_serializing_if = "String::is_empty", default)]
    pub compress: String,
    #[serde(rename = "KeepAlive", default)]
    pub keep_alive: bool,
    #[serde(rename = "NodeKey")]
    pub node_key: String,
    #[serde(rename = "DiscoKey", skip_serializing_if = "String::is_empty", default)]
    pub disco_key: String,
    #[serde(rename = "Stream", default)]
    pub stream: bool,
    #[serde(rename = "ReadOnly", skip_serializing_if = "Option::is_none")]
    pub read_only: Option<bool>,
    #[serde(rename = "Endpoints", default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<SocketAddr>,
    #[serde(
        rename = "EndpointTypes",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub endpoint_types: Vec<i32>,
    #[serde(rename = "Hostinfo", skip_serializing_if = "Option::is_none")]
    pub hostinfo: Option<HostinfoWire>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DerpNodeWire {
    #[serde(rename = "Name", default)]
    pub name: String,
    #[serde(rename = "RegionID", default)]
    pub region_id: u16,
    #[serde(rename = "HostName", default)]
    pub host_name: String,
    #[serde(rename = "CertName", default)]
    pub cert_name: String,
    #[serde(rename = "IPv4", default)]
    pub ipv4: String,
    #[serde(rename = "IPv6", default)]
    pub ipv6: String,
    #[serde(rename = "STUNPort", default)]
    pub stun_port: u16,
    #[serde(rename = "STUNOnly", default)]
    pub stun_only: bool,
    #[serde(rename = "DERPPort", default)]
    pub derp_port: u16,
    #[serde(rename = "InsecureForTests", default)]
    pub insecure_for_tests: bool,
    #[serde(rename = "CanPort80", default)]
    pub can_port_80: bool,
}

impl DerpNodeWire {
    #[must_use]
    pub const fn effective_derp_port(&self) -> u16 {
        if self.derp_port == 0 {
            443
        } else {
            self.derp_port
        }
    }

    #[must_use]
    pub const fn effective_stun_port(&self) -> u16 {
        if self.stun_port == 0 {
            3478
        } else {
            self.stun_port
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DerpRegionWire {
    #[serde(rename = "RegionID")]
    pub region_id: u16,
    #[serde(rename = "RegionCode", default)]
    pub region_code: String,
    #[serde(rename = "RegionName", default)]
    pub region_name: String,
    #[serde(rename = "Avoid", default)]
    pub avoid: bool,
    #[serde(rename = "NoMeasureNoHome", default)]
    pub no_measure_no_home: bool,
    #[serde(rename = "Nodes", default)]
    pub nodes: Vec<DerpNodeWire>,
}

impl DerpRegionWire {
    #[must_use]
    pub fn can_serve_home(&self) -> bool {
        !self.avoid && !self.no_measure_no_home && self.nodes.iter().any(|n| !n.stun_only)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DerpHomeParamsWire {
    #[serde(rename = "RegionScore", default)]
    pub region_score: BTreeMap<u16, f64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DerpMapWire {
    #[serde(rename = "Regions", default)]
    pub regions: BTreeMap<u16, DerpRegionWire>,
    #[serde(rename = "HomeParams", default)]
    pub home_params: Option<DerpHomeParamsWire>,
    #[serde(rename = "omitDefaultRegions", default)]
    pub omit_default_regions: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRangeWire {
    #[serde(rename = "First")]
    pub first: u16,
    #[serde(rename = "Last")]
    pub last: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetPortRangeWire {
    #[serde(rename = "IP", default)]
    pub ip: String,
    #[serde(rename = "Bits", default)]
    pub bits: Option<u8>,
    #[serde(rename = "Ports", default)]
    pub ports: PortRangeWire,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterRuleWire {
    #[serde(rename = "SrcIPs", default)]
    pub src_ips: Vec<String>,
    #[serde(rename = "SrcBits", default)]
    pub src_bits: Vec<u8>,
    #[serde(rename = "DstPorts", default)]
    pub dst_ports: Vec<NetPortRangeWire>,
    #[serde(rename = "IPProto", default)]
    pub ip_proto: Vec<i32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsResolverWire {
    #[serde(rename = "Addr", default)]
    pub addr: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecordWire {
    #[serde(rename = "Name", default)]
    pub name: String,
    #[serde(rename = "Type", default)]
    pub record_type: String,
    #[serde(rename = "Value", default)]
    pub value: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsConfigWire {
    #[serde(rename = "Resolvers", default)]
    pub resolvers: Vec<DnsResolverWire>,
    #[serde(rename = "Routes", default)]
    pub routes: BTreeMap<String, Vec<DnsResolverWire>>,
    #[serde(rename = "FallbackResolvers", default)]
    pub fallback_resolvers: Vec<DnsResolverWire>,
    #[serde(rename = "Domains", default)]
    pub domains: Vec<String>,
    #[serde(rename = "Proxied", default)]
    pub proxied: bool,
    #[serde(rename = "Nameservers", default)]
    pub nameservers: Vec<IpAddr>,
    #[serde(rename = "ExtraRecords", default)]
    pub extra_records: Vec<DnsRecordWire>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeWire {
    #[serde(rename = "ID", default)]
    pub id: i64,
    #[serde(rename = "Name", default)]
    pub name: String,
    #[serde(rename = "Key", default)]
    pub key: String,
    #[serde(rename = "KeyExpiry", default)]
    pub key_expiry: Option<String>,
    #[serde(rename = "DiscoKey", default)]
    pub disco_key: Option<String>,
    #[serde(rename = "Addresses", default)]
    pub addresses: Vec<IpNet>,
    #[serde(rename = "AllowedIPs", default)]
    pub allowed_ips: Option<Vec<IpNet>>,
    #[serde(rename = "Endpoints", default)]
    pub endpoints: Vec<SocketAddr>,
    #[serde(rename = "DERP", default)]
    pub legacy_derp: Option<String>,
    #[serde(rename = "HomeDERP", default)]
    pub home_derp: Option<u16>,
    #[serde(rename = "Hostinfo", default)]
    pub hostinfo: Option<NodeHostinfoView>,
    #[serde(rename = "Tags", default)]
    pub tags: Vec<String>,
    #[serde(rename = "PrimaryRoutes", default)]
    pub primary_routes: Vec<IpNet>,
    #[serde(rename = "Online", default)]
    pub online: Option<bool>,
    #[serde(rename = "LastSeen", default)]
    pub last_seen: Option<String>,
    #[serde(rename = "Expired", default)]
    pub expired: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeHostinfoView {
    #[serde(rename = "Hostname", default)]
    pub hostname: String,
    #[serde(rename = "OS", default)]
    pub os: String,
}

impl NodeWire {
    #[must_use]
    pub fn effective_home_derp(&self) -> Option<u16> {
        if let Some(region) = self.home_derp.filter(|&r| r > 0) {
            return Some(region);
        }
        let legacy = self.legacy_derp.as_deref()?;
        let port_str = legacy.strip_prefix("127.3.3.40:")?;
        port_str.parse::<u16>().ok().filter(|&r| r > 0)
    }

    #[must_use]
    pub fn effective_allowed_ips(&self) -> Vec<IpNet> {
        self.allowed_ips
            .clone()
            .unwrap_or_else(|| self.addresses.clone())
    }

    #[must_use]
    pub fn hostname_label(&self) -> String {
        if let Some(hi) = &self.hostinfo {
            let trimmed = hi.hostname.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
        self.name
            .trim_end_matches('.')
            .split('.')
            .next()
            .unwrap_or_default()
            .to_owned()
    }

    #[must_use]
    pub fn is_exit_node_option(&self) -> bool {
        self.effective_allowed_ips()
            .iter()
            .any(|net| net.prefix_len() == 0)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerChangeWire {
    #[serde(rename = "NodeID")]
    pub node_id: i64,
    #[serde(rename = "DERPRegion", default)]
    pub derp_region: Option<u16>,
    #[serde(rename = "Endpoints", default)]
    pub endpoints: Option<Vec<SocketAddr>>,
    #[serde(rename = "Key", default)]
    pub key: Option<String>,
    #[serde(rename = "DiscoKey", default)]
    pub disco_key: Option<String>,
    #[serde(rename = "Online", default)]
    pub online: Option<bool>,
    #[serde(rename = "LastSeen", default)]
    pub last_seen: Option<String>,
    #[serde(rename = "KeyExpiry", default)]
    pub key_expiry: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PingRequestWire {
    #[serde(rename = "URL", default)]
    pub url: String,
    #[serde(rename = "Log", default)]
    pub log: bool,
    #[serde(rename = "Types", default)]
    pub types: String,
    #[serde(rename = "IP", default)]
    pub ip: Option<IpAddr>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MapResponseWire {
    #[serde(rename = "KeepAlive", default)]
    pub keep_alive: bool,
    #[serde(rename = "PingRequest", default)]
    pub ping_request: Option<PingRequestWire>,
    #[serde(rename = "Node", default)]
    pub node: Option<Box<NodeWire>>,
    #[serde(rename = "DERPMap", default)]
    pub derp_map: Option<DerpMapWire>,
    #[serde(rename = "Peers", default)]
    pub peers: Option<Vec<NodeWire>>,
    #[serde(rename = "PeersChanged", default)]
    pub peers_changed: Option<Vec<NodeWire>>,
    #[serde(rename = "PeersRemoved", default)]
    pub peers_removed: Option<Vec<i64>>,
    #[serde(rename = "PeersChangedPatch", default)]
    pub peers_changed_patch: Option<Vec<PeerChangeWire>>,
    #[serde(rename = "OnlineChange", default)]
    pub online_change: Option<BTreeMap<i64, bool>>,
    #[serde(rename = "DNSConfig", default)]
    pub dns_config: Option<Box<DnsConfigWire>>,
    #[serde(rename = "Domain", default)]
    pub domain: Option<String>,
    /// `None` = omitted (`PacketFilter` unchanged); `Some(vec![])` = deny-all.
    #[serde(rename = "PacketFilter", default)]
    pub packet_filter: Option<Vec<FilterRuleWire>>,
}

/// Accumulated control-plane network map state maintained across incremental
/// streaming `MapResponse` frames.
#[derive(Debug, Clone, Default)]
pub struct NetmapState {
    pub self_node: Option<NodeWire>,
    pub domain: Option<String>,
    pub derp_map: DerpMapWire,
    pub peers: BTreeMap<i64, NodeWire>,
    pub dns_config: Option<DnsConfigWire>,
    pub packet_filter: Vec<FilterRuleWire>,
    pub has_received_map: bool,
}

impl NetmapState {
    /// Merge an incoming `MapResponse` delta into `self`.
    /// Returns `true` when any routing, peer, DERP, DNS, or ACL field changed.
    pub fn apply_delta(&mut self, resp: MapResponseWire) -> bool {
        if resp.keep_alive {
            return false;
        }
        let mut changed = !self.has_received_map;
        self.has_received_map = true;

        if let Some(node) = resp.node {
            self.self_node = Some(*node);
            changed = true;
        }
        if let Some(domain) = resp.domain.filter(|d| !d.is_empty()) {
            if self.domain.as_deref() != Some(domain.as_str()) {
                self.domain = Some(domain);
                changed = true;
            }
        }
        if let Some(dm) = resp.derp_map {
            if !dm.regions.is_empty() {
                self.derp_map.regions = dm.regions;
                self.derp_map.omit_default_regions = dm.omit_default_regions;
                changed = true;
            }
            if dm.home_params.is_some() {
                self.derp_map.home_params = dm.home_params;
                changed = true;
            }
        }

        if let Some(full_peers) = resp.peers.filter(|p| !p.is_empty()) {
            let mut next = BTreeMap::new();
            for peer in full_peers {
                next.insert(peer.id, peer);
            }
            self.peers = next;
            changed = true;
        } else {
            if let Some(removed) = resp.peers_removed {
                for id in removed {
                    if self.peers.remove(&id).is_some() {
                        changed = true;
                    }
                }
            }
            if let Some(upserts) = resp.peers_changed {
                for peer in upserts {
                    self.peers.insert(peer.id, peer);
                    changed = true;
                }
            }
        }

        if let Some(patches) = resp.peers_changed_patch {
            for patch in patches {
                if let Some(peer) = self.peers.get_mut(&patch.node_id) {
                    if let Some(region) = patch.derp_region.filter(|&r| r > 0) {
                        peer.home_derp = Some(region);
                        changed = true;
                    }
                    if let Some(eps) = patch.endpoints {
                        peer.endpoints = eps;
                        changed = true;
                    }
                    if let Some(key) = patch.key {
                        peer.key = key;
                        changed = true;
                    }
                    if let Some(disco) = patch.disco_key {
                        peer.disco_key = Some(disco);
                        changed = true;
                    }
                    if let Some(online) = patch.online {
                        peer.online = Some(online);
                        changed = true;
                    }
                    if let Some(last_seen) = patch.last_seen {
                        peer.last_seen = Some(last_seen);
                        changed = true;
                    }
                    if let Some(expiry) = patch.key_expiry {
                        peer.key_expiry = Some(expiry);
                        changed = true;
                    }
                }
            }
        }

        if let Some(online_map) = resp.online_change {
            for (id, is_online) in online_map {
                if let Some(peer) = self.peers.get_mut(&id) {
                    peer.online = Some(is_online);
                    changed = true;
                }
            }
        }

        if let Some(dns) = resp.dns_config {
            self.dns_config = Some(*dns);
            changed = true;
        }

        if let Some(filter) = resp.packet_filter {
            self.packet_filter = filter;
            changed = true;
        }

        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incremental_netmap_merger_preserves_omitted_packet_filter_and_applies_patches() {
        let mut state = NetmapState::default();

        let initial: MapResponseWire = serde_json::from_str(
            r#"{
                "Domain": "tailnet.example",
                "Node": {
                    "ID": 1,
                    "Name": "gw.tailnet.example.",
                    "Key": "nodekey:1111111111111111111111111111111111111111111111111111111111111111",
                    "Addresses": ["100.64.0.1/32"],
                    "DERP": "127.3.3.40:9"
                },
                "Peers": [
                    {
                        "ID": 2,
                        "Name": "nas.tailnet.example.",
                        "Key": "nodekey:2222222222222222222222222222222222222222222222222222222222222222",
                        "Addresses": ["100.64.0.2/32"],
                        "HomeDERP": 1
                    },
                    {
                        "ID": 3,
                        "Name": "old.tailnet.example.",
                        "Key": "nodekey:3333333333333333333333333333333333333333333333333333333333333333",
                        "Addresses": ["100.64.0.3/32"]
                    }
                ],
                "PacketFilter": [
                    {
                        "SrcIPs": ["*"],
                        "DstPorts": [{"IP": "*", "Ports": {"First": 0, "Last": 65535}}]
                    }
                ]
            }"#,
        )
        .unwrap();

        assert!(state.apply_delta(initial));
        assert_eq!(
            state.self_node.as_ref().unwrap().effective_home_derp(),
            Some(9)
        );
        assert_eq!(
            state.peers[&2].effective_allowed_ips(),
            vec!["100.64.0.2/32".parse::<IpNet>().unwrap()]
        );
        assert_eq!(state.packet_filter.len(), 1);

        // KeepAlive touches nothing.
        let keepalive: MapResponseWire = serde_json::from_str(r#"{"KeepAlive":true}"#).unwrap();
        assert!(!state.apply_delta(keepalive));
        assert_eq!(state.peers.len(), 2);
        assert_eq!(state.packet_filter.len(), 1);

        // Omitted PacketFilter preserves previous ACL; PeersRemoved + PeersChangedPatch apply.
        let patch: MapResponseWire = serde_json::from_str(
            r#"{
                "PeersRemoved": [3],
                "PeersChangedPatch": [
                    {
                        "NodeID": 2,
                        "DERPRegion": 4,
                        "Endpoints": ["203.0.113.10:41641"],
                        "Online": true
                    }
                ]
            }"#,
        )
        .unwrap();
        assert!(state.apply_delta(patch));
        assert_eq!(state.peers.len(), 1);
        assert_eq!(state.peers[&2].effective_home_derp(), Some(4));
        assert_eq!(state.peers[&2].online, Some(true));
        assert_eq!(
            state.peers[&2].endpoints,
            vec!["203.0.113.10:41641".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            state.packet_filter.len(),
            1,
            "omitted PacketFilter must preserve prior filter"
        );

        // Explicit empty PacketFilter: [] clears ACL to deny-all.
        let clear_acl: MapResponseWire = serde_json::from_str(r#"{"PacketFilter":[]}"#).unwrap();
        assert!(state.apply_delta(clear_acl));
        assert!(state.packet_filter.is_empty());
    }
}
