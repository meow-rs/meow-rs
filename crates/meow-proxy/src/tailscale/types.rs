//! TS2021 control-plane wire DTOs (`RegisterRequest`, `MapRequest`,
//! `MapResponse`, `DERPMap`, `DNSConfig`, `FilterRule`) and incremental
//! [`NetmapState`] delta merger.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// TS2021 capability version spoken by `meow-rs`.
///
/// Pinned to `151` — immediately below `CapabilityVersion = 152` (where
/// `tailscale.com/tailcfg` switches peers to post-quantum hybrid WireGuard
/// handshakes) while well above Headscale's `MinSupportedCapabilityVersion = 113`,
/// so official `tailscaled v1.106+` and Headscale `v0.25–v0.29+` negotiate
/// classic WireGuard v1 (`Noise_IKpsk2`) handshakes cleanly.
pub const CAPABILITY_VERSION: u16 = 151;

fn null_to_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Option::unwrap_or_default)
}

fn null_map_of_null_vecs<'de, D, T>(deserializer: D) -> Result<BTreeMap<String, Vec<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    let opt = Option::<BTreeMap<String, Option<Vec<T>>>>::deserialize(deserializer)?;
    Ok(opt
        .unwrap_or_default()
        .into_iter()
        .map(|(k, v)| (k, v.unwrap_or_default()))
        .collect())
}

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

/// Minimal `tailcfg.NetInfo` announcing our active home DERP relay region so
/// coordination servers populate `Node.HomeDERP` / `PeersChangedPatch.DERPRegion`
/// for peers reaching us via DERP.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetInfoWire {
    #[serde(
        rename = "PreferredDERP",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub preferred_derp: Option<u16>,
    #[serde(
        rename = "WorkingUDP",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub working_udp: Option<bool>,
    #[serde(
        rename = "WorkingIPv6",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub working_ipv6: Option<bool>,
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
    #[serde(
        rename = "RoutableIPs",
        default,
        deserialize_with = "null_to_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub routable_ips: Vec<IpNet>,
    #[serde(
        rename = "RequestTags",
        default,
        deserialize_with = "null_to_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub request_tags: Vec<String>,
    #[serde(rename = "NetInfo", default, skip_serializing_if = "Option::is_none")]
    pub net_info: Option<NetInfoWire>,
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
    #[serde(rename = "OmitPeers", skip_serializing_if = "Option::is_none")]
    pub omit_peers: Option<bool>,
    #[serde(
        rename = "Endpoints",
        default,
        deserialize_with = "null_to_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub endpoints: Vec<SocketAddr>,
    #[serde(
        rename = "EndpointTypes",
        default,
        deserialize_with = "null_to_default",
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
    #[serde(rename = "Nodes", default, deserialize_with = "null_to_default")]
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
    #[serde(rename = "RegionScore", default, deserialize_with = "null_to_default")]
    pub region_score: BTreeMap<u16, f64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DerpMapWire {
    #[serde(rename = "Regions", default, deserialize_with = "null_to_default")]
    pub regions: BTreeMap<u16, DerpRegionWire>,
    #[serde(rename = "HomeParams", default)]
    pub home_params: Option<DerpHomeParamsWire>,
    #[serde(rename = "omitDefaultRegions", default)]
    pub omit_default_regions: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRangeWire {
    #[serde(rename = "First", default)]
    pub first: u16,
    #[serde(rename = "Last", default)]
    pub last: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetPortRangeWire {
    #[serde(rename = "IP", default)]
    pub ip: String,
    #[serde(rename = "Bits", default)]
    pub bits: Option<usize>,
    #[serde(rename = "Ports", default)]
    pub ports: PortRangeWire,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterRuleWire {
    #[serde(rename = "SrcIPs", default, deserialize_with = "null_to_default")]
    pub src_ips: Vec<String>,
    #[serde(rename = "SrcBits", default, deserialize_with = "null_to_default")]
    pub src_bits: Vec<usize>,
    #[serde(rename = "DstPorts", default, deserialize_with = "null_to_default")]
    pub dst_ports: Vec<NetPortRangeWire>,
    #[serde(rename = "IPProto", default, deserialize_with = "null_to_default")]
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
    #[serde(rename = "Resolvers", default, deserialize_with = "null_to_default")]
    pub resolvers: Vec<DnsResolverWire>,
    #[serde(rename = "Routes", default, deserialize_with = "null_map_of_null_vecs")]
    pub routes: BTreeMap<String, Vec<DnsResolverWire>>,
    #[serde(
        rename = "FallbackResolvers",
        default,
        deserialize_with = "null_to_default"
    )]
    pub fallback_resolvers: Vec<DnsResolverWire>,
    #[serde(rename = "Domains", default, deserialize_with = "null_to_default")]
    pub domains: Vec<String>,
    #[serde(rename = "Proxied", default)]
    pub proxied: bool,
    #[serde(rename = "Nameservers", default, deserialize_with = "null_to_default")]
    pub nameservers: Vec<IpAddr>,
    #[serde(rename = "ExtraRecords", default, deserialize_with = "null_to_default")]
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
    #[serde(rename = "Addresses", default, deserialize_with = "null_to_default")]
    pub addresses: Vec<IpNet>,
    #[serde(rename = "AllowedIPs", default)]
    pub allowed_ips: Option<Vec<IpNet>>,
    #[serde(rename = "Endpoints", default, deserialize_with = "null_to_default")]
    pub endpoints: Vec<SocketAddr>,
    #[serde(rename = "DERP", default)]
    pub legacy_derp: Option<String>,
    #[serde(rename = "HomeDERP", default)]
    pub home_derp: Option<u16>,
    #[serde(rename = "Hostinfo", default)]
    pub hostinfo: Option<NodeHostinfoView>,
    #[serde(rename = "Tags", default, deserialize_with = "null_to_default")]
    pub tags: Vec<String>,
    #[serde(
        rename = "PrimaryRoutes",
        default,
        deserialize_with = "null_to_default"
    )]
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

    /// Whether the coordination server has marked this node key expired
    /// (`Expired: true` or a non-zero `KeyExpiry` timestamp at or before
    /// `now_unix_secs`).
    #[must_use]
    pub fn is_expired_at(&self, now_unix_secs: i64) -> bool {
        if self.expired == Some(true) {
            return true;
        }
        let Some(raw) = self
            .key_expiry
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return false;
        };
        let Some((year, expiry_unix_secs)) = parse_rfc3339_unix_secs(raw) else {
            return false;
        };
        // Go's zero `time.Time` (`0001-01-01T00:00:00Z`) means key expiry is disabled.
        if year <= 1 {
            return false;
        }
        expiry_unix_secs <= now_unix_secs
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
    /// Incremental named packet-filter chunks (`CapVer >= 81`, used by Headscale
    /// v0.29+ and Tailscale control). `"*"` clears all previously stored chunks;
    /// `None` or empty slice removes that named chunk.
    #[serde(rename = "PacketFilters", default)]
    pub packet_filters: Option<BTreeMap<String, Option<Vec<FilterRuleWire>>>>,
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
    pub packet_filter_chunks: BTreeMap<String, Vec<FilterRuleWire>>,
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

        let mut filter_dirty = false;
        if let Some(filter) = resp.packet_filter {
            if filter.is_empty() && resp.packet_filters.is_none() {
                self.packet_filter_chunks.clear();
            } else if filter.is_empty() {
                self.packet_filter_chunks.remove("base");
            } else {
                self.packet_filter_chunks
                    .insert(String::from("base"), filter);
            }
            filter_dirty = true;
        }
        if let Some(chunks) = resp.packet_filters {
            if chunks.contains_key("*") {
                self.packet_filter_chunks.clear();
            }
            for (name, rules_opt) in chunks {
                if name == "*" {
                    continue;
                }
                match rules_opt {
                    Some(rules) if !rules.is_empty() => {
                        self.packet_filter_chunks.insert(name, rules);
                    }
                    _ => {
                        self.packet_filter_chunks.remove(&name);
                    }
                }
            }
            filter_dirty = true;
        }
        if filter_dirty {
            let mut merged = Vec::new();
            for chunk in self.packet_filter_chunks.values() {
                merged.extend(chunk.iter().cloned());
            }
            self.packet_filter = merged;
            changed = true;
        }

        changed
    }

    /// Resolve the authoritative Tailnet MagicDNS suffix.
    ///
    /// Headscale sets `MapResponse.Domain` to the control server's host/IP
    /// (e.g. `"10.77.0.1"`) while placing the actual Tailnet MagicDNS suffix in
    /// `DNSConfig.Domains[0]` (and `Node.Name`). Prefer `DNSConfig.Domains[0]`,
    /// then the parent domain of `self_node.name`, and fall back to `domain`
    /// only when it is not an IP literal.
    #[must_use]
    pub fn effective_magic_dns_suffix(&self) -> Option<String> {
        let is_valid_domain = |s: &str| !s.is_empty() && s.parse::<IpAddr>().is_err();

        if let Some(dns_cfg) = &self.dns_config {
            for dom in &dns_cfg.domains {
                let clean = meow_common::normalize_dns_name(dom);
                if is_valid_domain(&clean) {
                    return Some(clean);
                }
            }
        }
        if let Some(me) = &self.self_node {
            let fqdn = meow_common::normalize_dns_name(&me.name);
            if let Some((_, parent)) = fqdn.split_once('.') {
                if parent.contains('.') && is_valid_domain(parent) {
                    return Some(parent.to_owned());
                }
            }
        }
        if let Some(dom) = &self.domain {
            let clean = meow_common::normalize_dns_name(dom);
            if is_valid_domain(&clean) {
                return Some(clean);
            }
        }
        None
    }
}

/// Current UTC wall-clock timestamp in Unix epoch seconds.
#[must_use]
pub fn current_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Zero-dependency RFC 3339 timestamp parser returning `(year, unix_epoch_secs)`.
#[must_use]
pub fn parse_rfc3339_unix_secs(raw: &str) -> Option<(i32, i64)> {
    let b = raw.trim().as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') {
        return None;
    }
    if b[13] != b':' || b[16] != b':' {
        return None;
    }
    let year: i32 = raw.get(0..4)?.parse().ok()?;
    let month: u32 = raw.get(5..7)?.parse().ok()?;
    let day: u32 = raw.get(8..10)?.parse().ok()?;
    let hour: u32 = raw.get(11..13)?.parse().ok()?;
    let minute: u32 = raw.get(14..16)?.parse().ok()?;
    let second: u32 = raw.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return None,
    };
    if day == 0 || day > max_day {
        return None;
    }
    let mut idx = 19;
    if idx < b.len() && b[idx] == b'.' {
        idx += 1;
        let frac_start = idx;
        while idx < b.len() && b[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == frac_start {
            return None;
        }
    }
    let tz_offset_secs: i64 = match b.get(idx)? {
        b'Z' | b'z' if idx + 1 == b.len() => 0,
        sign @ (b'+' | b'-') if idx + 6 == b.len() && b[idx + 3] == b':' => {
            let tz_h: i64 = raw.get(idx + 1..idx + 3)?.parse().ok()?;
            let tz_m: i64 = raw.get(idx + 4..idx + 6)?.parse().ok()?;
            if tz_h > 23 || tz_m > 59 {
                return None;
            }
            let mag = tz_h * 3600 + tz_m * 60;
            if *sign == b'+' {
                mag
            } else {
                -mag
            }
        }
        _ => return None,
    };

    // Howard Hinnant's civil-to-days algorithm relative to 1970-01-01.
    let y = i64::from(year) - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days
        .saturating_mul(86_400)
        .saturating_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second.min(59)))
        .saturating_sub(tz_offset_secs);
    Some((year, secs))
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

    #[test]
    fn capability_version_stays_below_pq_hybrid_wg_threshold() {
        assert_eq!(CAPABILITY_VERSION, 151);
    }

    #[test]
    fn headscale_packet_filters_chunks_omitted_port_first_and_ip_domain_fallback() {
        let mut state = NetmapState::default();
        let initial: MapResponseWire = serde_json::from_str(
            r#"{
                "Domain": "10.77.0.1",
                "Node": {
                    "ID": 1,
                    "Name": "meow1.tailnet.example.",
                    "Addresses": ["100.64.0.1/32"],
                    "KeyExpiry": "0001-01-01T00:00:00Z"
                },
                "DNSConfig": {
                    "Domains": ["tailnet.example"],
                    "Nameservers": ["100.100.100.100"]
                },
                "PacketFilters": {
                    "*": null,
                    "headscale": [
                        {
                            "SrcIPs": ["*"],
                            "SrcBits": null,
                            "DstPorts": [
                                {
                                    "IP": "*",
                                    "Ports": {"Last": 65535}
                                }
                            ],
                            "IPProto": [0]
                        }
                    ]
                }
            }"#,
        )
        .unwrap();
        assert!(state.apply_delta(initial));
        assert_eq!(
            state.effective_magic_dns_suffix().as_deref(),
            Some("tailnet.example"),
            "IP-literal MapResponse.Domain must not overwrite DNSConfig.Domains[0]"
        );
        assert_eq!(state.packet_filter.len(), 1);
        assert_eq!(state.packet_filter[0].dst_ports[0].ports.first, 0);
        assert_eq!(state.packet_filter[0].dst_ports[0].ports.last, 65535);
        assert_eq!(state.packet_filter[0].ip_proto, vec![0]);

        // Go zero time.Time must NOT be treated as expired.
        let me = state.self_node.as_ref().unwrap();
        assert!(!me.is_expired_at(1_800_000_000));

        // Named chunk addition + removal without "*" reset preserves sibling chunks.
        let add_chunk: MapResponseWire = serde_json::from_str(
            r#"{
                "PacketFilters": {
                    "extra": [
                        {
                            "SrcIPs": ["100.64.0.9"],
                            "DstPorts": [{"IP": "100.64.0.1", "Ports": {"First": 22, "Last": 22}}]
                        }
                    ]
                }
            }"#,
        )
        .unwrap();
        assert!(state.apply_delta(add_chunk));
        assert_eq!(state.packet_filter.len(), 2);

        let drop_chunk: MapResponseWire =
            serde_json::from_str(r#"{"PacketFilters": {"extra": []}}"#).unwrap();
        assert!(state.apply_delta(drop_chunk));
        assert_eq!(state.packet_filter.len(), 1);
    }

    #[test]
    fn rfc3339_key_expiry_handles_zero_time_offsets_and_past_timestamps() {
        let mut node = NodeWire {
            key_expiry: Some(String::from("0001-01-01T00:00:00Z")),
            ..NodeWire::default()
        };
        let now = 1_798_368_000; // 2026-12-28T10:40:00Z
        assert!(!node.is_expired_at(now));

        node.key_expiry = Some(String::from("2026-12-29T00:00:00.123456Z"));
        assert!(!node.is_expired_at(now));

        node.key_expiry = Some(String::from("2026-12-26T18:00:00+08:00"));
        assert!(node.is_expired_at(now));

        node.key_expiry = None;
        node.expired = Some(true);
        assert!(node.is_expired_at(now));
    }

    #[test]
    fn go_nil_slices_and_maps_in_dns_config_node_and_derp_map_deserialize_cleanly() {
        let resp: MapResponseWire = serde_json::from_str(
            r#"{
                "Node": {
                    "ID": 1,
                    "Name": "meow1.tailnet.example.",
                    "Addresses": null,
                    "Endpoints": null,
                    "Tags": null,
                    "PrimaryRoutes": null
                },
                "DERPMap": {
                    "Regions": {
                        "999": {
                            "RegionID": 999,
                            "Nodes": null
                        }
                    },
                    "HomeParams": {
                        "RegionScore": null
                    }
                },
                "DNSConfig": {
                    "Resolvers": null,
                    "Routes": {
                        "corp.internal": null,
                        "svc.internal": [{"Addr": "100.64.0.2:53"}]
                    },
                    "FallbackResolvers": null,
                    "Domains": ["tailnet.example"],
                    "Nameservers": null,
                    "ExtraRecords": null
                }
            }"#,
        )
        .expect("Go nil slices/maps in MapResponse must deserialize cleanly");

        let dns = resp.dns_config.as_ref().unwrap();
        assert!(dns.resolvers.is_empty());
        assert!(dns.routes["corp.internal"].is_empty());
        assert_eq!(dns.routes["svc.internal"].len(), 1);

        let dns_null_routes: DnsConfigWire =
            serde_json::from_str(r#"{"Routes": null}"#).expect("Routes: null must succeed");
        assert!(dns_null_routes.routes.is_empty());
    }
}
