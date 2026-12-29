//! Multi-peer longest-prefix-match L3 router (`AllowedIpsTable`), compiled
//! `PacketFilter` inbound ACL evaluator, and zero-latency MagicDNS / Split-DNS
//! wire responder.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, PTR};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable as _, BinEncodable as _};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use meow_common::{normalize_dns_name, TailnetRouteSnapshot, QUAD100_V4, QUAD100_V6};
use smol_str::SmolStr;

use super::types::{current_unix_secs, FilterRuleWire, NetmapState, NodeWire, PortRangeWire};

const MAGIC_DNS_TTL: u32 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteDecision {
    Peer { node_id: i64 },
    LocalSelf,
    Unreachable,
}

#[derive(Debug, Clone)]
struct PrefixEntry {
    net: IpNet,
    node_id: i64,
}

/// Longest-prefix-match routing table mapping destination inner IP addresses to
/// owning Tailnet peer `node_id`s.
#[derive(Debug, Clone, Default)]
pub struct AllowedIpsTable {
    self_v4: Option<Ipv4Addr>,
    self_v6: Option<Ipv6Addr>,
    extra_self_ips: Vec<IpAddr>,
    v4_hosts: HashMap<Ipv4Addr, i64>,
    v6_hosts: HashMap<Ipv6Addr, i64>,
    v4_routes: Vec<PrefixEntry>,
    v6_routes: Vec<PrefixEntry>,
    bypass_lan_for_exit: bool,
    exit_node_configured: bool,
    pub active_exit_node_id: Option<i64>,
    pub active_exit_node_label: Option<String>,
    allowed_nets_cache: Arc<Vec<IpNet>>,
}

impl AllowedIpsTable {
    #[must_use]
    pub fn build(
        netmap: &NetmapState,
        accept_routes: bool,
        exit_node_pref: &str,
        exit_node_allow_lan_access: bool,
    ) -> Self {
        let mut self_v4 = None;
        let mut self_v6 = None;
        let mut extra_self_ips = Vec::new();
        if let Some(me) = &netmap.self_node {
            for prefix in &me.addresses {
                match prefix.addr().to_canonical() {
                    IpAddr::V4(v4) => {
                        if self_v4.is_none() {
                            self_v4 = Some(v4);
                        } else if self_v4 != Some(v4) && !extra_self_ips.contains(&IpAddr::V4(v4)) {
                            extra_self_ips.push(IpAddr::V4(v4));
                        }
                    }
                    IpAddr::V6(v6) => {
                        if self_v6.is_none() {
                            self_v6 = Some(v6);
                        } else if self_v6 != Some(v6) && !extra_self_ips.contains(&IpAddr::V6(v6)) {
                            extra_self_ips.push(IpAddr::V6(v6));
                        }
                    }
                }
            }
        }

        let trimmed_exit = exit_node_pref.trim();
        let resolved_exit = resolve_exit_node_peer(netmap, trimmed_exit);

        let mut v4_hosts = HashMap::with_capacity(netmap.peers.len());
        let mut v6_hosts = HashMap::with_capacity(netmap.peers.len());
        let mut v4_routes = Vec::new();
        let mut v6_routes = Vec::new();
        let mut all_nets = Vec::new();

        let now_utc = current_unix_secs();
        for (&node_id, peer) in &netmap.peers {
            if peer.is_expired_at(now_utc) {
                continue;
            }
            for addr_net in &peer.addresses {
                let canon = addr_net.addr().to_canonical();
                all_nets.push(host_ipnet(canon));
                match canon {
                    IpAddr::V4(v4) => {
                        v4_hosts.entry(v4).or_insert(node_id);
                    }
                    IpAddr::V6(v6) => {
                        v6_hosts.entry(v6).or_insert(node_id);
                    }
                }
            }
            if accept_routes {
                for route in &peer.primary_routes {
                    if route.prefix_len() == 0 {
                        continue;
                    }
                    if resolved_exit.is_some()
                        && exit_node_allow_lan_access
                        && is_rfc1918_or_local_lan(route.addr())
                    {
                        continue;
                    }
                    match *route {
                        IpNet::V4(n4) if n4.prefix_len() == 32 => {
                            all_nets.push(*route);
                            v4_hosts.entry(n4.addr()).or_insert(node_id);
                        }
                        IpNet::V6(n6) if n6.prefix_len() == 128 => {
                            all_nets.push(*route);
                            v6_hosts.entry(n6.addr()).or_insert(node_id);
                        }
                        _ => push_route(
                            &mut v4_routes,
                            &mut v6_routes,
                            &mut all_nets,
                            *route,
                            node_id,
                        ),
                    }
                }
            }
        }

        let mut active_exit_node_id = None;
        let mut active_exit_node_label = None;
        if let Some(exit_peer) = resolved_exit {
            active_exit_node_id = Some(exit_peer.id);
            active_exit_node_label = Some(exit_peer.hostname_label());
            let v4_def = IpNet::V4(Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0).expect("0.0.0.0/0"));
            let v6_def = IpNet::V6(Ipv6Net::new(Ipv6Addr::UNSPECIFIED, 0).expect("::/0"));
            push_route(
                &mut v4_routes,
                &mut v6_routes,
                &mut all_nets,
                v4_def,
                exit_peer.id,
            );
            push_route(
                &mut v4_routes,
                &mut v6_routes,
                &mut all_nets,
                v6_def,
                exit_peer.id,
            );
        }

        // Sort descending by prefix length so the first hit is strictly LPM.
        v4_routes.sort_by_key(|r| std::cmp::Reverse(r.net.prefix_len()));
        v6_routes.sort_by_key(|r| std::cmp::Reverse(r.net.prefix_len()));

        Self {
            self_v4,
            self_v6,
            extra_self_ips,
            v4_hosts,
            v6_hosts,
            v4_routes,
            v6_routes,
            bypass_lan_for_exit: resolved_exit.is_some() && exit_node_allow_lan_access,
            exit_node_configured: !trimmed_exit.is_empty(),
            active_exit_node_id,
            active_exit_node_label,
            allowed_nets_cache: Arc::new(all_nets),
        }
    }

    #[inline]
    #[must_use]
    pub fn lookup(&self, dst: IpAddr) -> RouteDecision {
        let canonical = dst.to_canonical();
        match canonical {
            IpAddr::V4(v4) => {
                if self.self_v4 == Some(v4)
                    || (!self.extra_self_ips.is_empty() && self.extra_self_ips.contains(&canonical))
                {
                    return RouteDecision::LocalSelf;
                }
                if let Some(&node_id) = self.v4_hosts.get(&v4) {
                    return RouteDecision::Peer { node_id };
                }
                for entry in &self.v4_routes {
                    if entry.net.prefix_len() == 0
                        && self.bypass_lan_for_exit
                        && is_rfc1918_or_local_lan(canonical)
                    {
                        return RouteDecision::Unreachable;
                    }
                    if entry.net.contains(&canonical) {
                        return RouteDecision::Peer {
                            node_id: entry.node_id,
                        };
                    }
                }
            }
            IpAddr::V6(v6) => {
                if self.self_v6 == Some(v6)
                    || (!self.extra_self_ips.is_empty() && self.extra_self_ips.contains(&canonical))
                {
                    return RouteDecision::LocalSelf;
                }
                if let Some(&node_id) = self.v6_hosts.get(&v6) {
                    return RouteDecision::Peer { node_id };
                }
                for entry in &self.v6_routes {
                    if entry.net.prefix_len() == 0
                        && self.bypass_lan_for_exit
                        && is_rfc1918_or_local_lan(canonical)
                    {
                        return RouteDecision::Unreachable;
                    }
                    if entry.net.contains(&canonical) {
                        return RouteDecision::Peer {
                            node_id: entry.node_id,
                        };
                    }
                }
            }
        }
        RouteDecision::Unreachable
    }

    #[must_use]
    pub fn allowed_nets(&self) -> Arc<Vec<IpNet>> {
        Arc::clone(&self.allowed_nets_cache)
    }

    #[must_use]
    pub const fn exit_node_unresolved(&self) -> bool {
        self.exit_node_configured && self.active_exit_node_id.is_none()
    }
}

fn push_route(
    v4: &mut Vec<PrefixEntry>,
    v6: &mut Vec<PrefixEntry>,
    all: &mut Vec<IpNet>,
    net: IpNet,
    node_id: i64,
) {
    all.push(net);
    match net {
        IpNet::V4(_) => v4.push(PrefixEntry { net, node_id }),
        IpNet::V6(_) => v6.push(PrefixEntry { net, node_id }),
    }
}

fn host_ipnet(ip: IpAddr) -> IpNet {
    match ip {
        IpAddr::V4(v4) => IpNet::V4(Ipv4Net::new(v4, 32).expect("/32")),
        IpAddr::V6(v6) => IpNet::V6(Ipv6Net::new(v6, 128).expect("/128")),
    }
}

fn is_rfc1918_or_local_lan(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

/// Resolve `exit-node` against live peers by Tailnet IP, short hostname, FQDN,
/// or `"auto:any"`.
#[must_use]
pub fn resolve_exit_node_peer<'a>(netmap: &'a NetmapState, spec: &str) -> Option<&'a NodeWire> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return None;
    }
    let now_utc = current_unix_secs();
    if trimmed.eq_ignore_ascii_case("auto:any") {
        return netmap
            .peers
            .values()
            .find(|p| {
                !p.is_expired_at(now_utc) && p.is_exit_node_option() && p.online == Some(true)
            })
            .or_else(|| {
                netmap.peers.values().find(|p| {
                    !p.is_expired_at(now_utc) && p.is_exit_node_option() && p.online != Some(false)
                })
            });
    }

    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        let canonical = ip.to_canonical();
        return netmap.peers.values().find(|p| {
            !p.is_expired_at(now_utc)
                && p.addresses
                    .iter()
                    .any(|net| net.addr().to_canonical() == canonical)
        });
    }

    let norm = normalize_dns_name(trimmed);
    netmap.peers.values().find(|p| {
        if p.is_expired_at(now_utc) {
            return false;
        }
        let fqdn = normalize_dns_name(&p.name);
        let short = p.hostname_label().to_ascii_lowercase();
        fqdn == norm || short == norm
    })
}

#[derive(Debug, Clone)]
enum IpSelector {
    Any,
    Net(IpNet),
    RangeV4(u32, u32),
    RangeV6(u128, u128),
}

impl IpSelector {
    fn parse(raw: &str, legacy_bits: Option<usize>) -> Option<Self> {
        let s = raw.trim();
        if s == "*" {
            return Some(Self::Any);
        }
        if s.starts_with("cap:") {
            return None;
        }
        if let Some((lo_s, hi_s)) = s.split_once('-') {
            if let (Ok(lo), Ok(hi)) = (lo_s.trim().parse::<IpAddr>(), hi_s.trim().parse::<IpAddr>())
            {
                return match (lo.to_canonical(), hi.to_canonical()) {
                    (IpAddr::V4(a), IpAddr::V4(b)) => {
                        Some(Self::RangeV4(u32::from(a), u32::from(b)))
                    }
                    (IpAddr::V6(a), IpAddr::V6(b)) => {
                        Some(Self::RangeV6(u128::from(a), u128::from(b)))
                    }
                    _ => None,
                };
            }
        }
        if let Ok(net) = s.parse::<IpNet>() {
            return Some(Self::Net(net));
        }
        if let Ok(ip) = s.parse::<IpAddr>() {
            let ip = ip.to_canonical();
            let prefix = match (ip, legacy_bits) {
                (IpAddr::V4(v4), Some(bits)) if bits <= 32 => {
                    IpNet::V4(Ipv4Net::new_assert(v4, bits as u8).trunc())
                }
                (IpAddr::V6(v6), Some(bits)) if bits <= 128 => {
                    IpNet::V6(Ipv6Net::new_assert(v6, bits as u8).trunc())
                }
                _ => host_ipnet(ip),
            };
            return Some(Self::Net(prefix));
        }
        None
    }

    fn matches(&self, ip: IpAddr) -> bool {
        let canonical = ip.to_canonical();
        match self {
            Self::Any => true,
            Self::Net(net) => net.contains(&canonical),
            Self::RangeV4(lo, hi) => match canonical {
                IpAddr::V4(v4) => {
                    let v = u32::from(v4);
                    v >= *lo && v <= *hi
                }
                IpAddr::V6(_) => false,
            },
            Self::RangeV6(lo, hi) => match canonical {
                IpAddr::V6(v6) => {
                    let v = u128::from(v6);
                    v >= *lo && v <= *hi
                }
                IpAddr::V4(_) => false,
            },
        }
    }
}

#[derive(Debug, Clone)]
struct CompiledDstPort {
    dst: IpSelector,
    ports: PortRangeWire,
}

#[derive(Debug, Clone)]
struct CompiledRule {
    srcs: Vec<IpSelector>,
    protos: Option<Vec<u8>>,
    dsts: Vec<CompiledDstPort>,
}

/// Compiled `MapResponse.PacketFilter` evaluator enforced on inbound peer traffic.
#[derive(Debug, Clone, Default)]
pub struct CompiledPacketFilter {
    rules: Vec<CompiledRule>,
}

impl CompiledPacketFilter {
    #[must_use]
    pub fn compile(wire_rules: &[FilterRuleWire]) -> Self {
        let mut rules = Vec::with_capacity(wire_rules.len());
        for wr in wire_rules {
            if wr.dst_ports.is_empty() {
                continue;
            }
            let mut srcs = Vec::new();
            for (idx, raw_src) in wr.src_ips.iter().enumerate() {
                let bits = wr.src_bits.get(idx).copied();
                if let Some(sel) = IpSelector::parse(raw_src, bits) {
                    srcs.push(sel);
                }
            }
            if srcs.is_empty() {
                continue;
            }

            // `IPProto` empty or containing `0` (`ipproto.Unknown`) means wildcard protocol match.
            let protos = if wr.ip_proto.is_empty() || wr.ip_proto.contains(&0) {
                None
            } else {
                let valid: Vec<u8> = wr
                    .ip_proto
                    .iter()
                    .filter_map(|&p| u8::try_from(p).ok())
                    .collect();
                if valid.is_empty() {
                    continue;
                }
                Some(valid)
            };

            let mut dsts = Vec::new();
            for dp in &wr.dst_ports {
                if let Some(sel) = IpSelector::parse(&dp.ip, dp.bits) {
                    dsts.push(CompiledDstPort {
                        dst: sel,
                        ports: dp.ports,
                    });
                }
            }
            if dsts.is_empty() {
                continue;
            }
            rules.push(CompiledRule { srcs, protos, dsts });
        }
        Self { rules }
    }

    #[must_use]
    pub fn allows_tuple(&self, src_ip: IpAddr, dst_ip: IpAddr, proto: u8, dst_port: u16) -> bool {
        let default_proto_ok = matches!(proto, 1 | 6 | 17 | 58);
        let is_portless_icmp = matches!(proto, 1 | 58);

        for rule in &self.rules {
            let proto_ok = match &rule.protos {
                None => default_proto_ok,
                Some(list) => list.contains(&proto),
            };
            if !proto_ok {
                continue;
            }
            if !rule.srcs.iter().any(|s| s.matches(src_ip)) {
                continue;
            }
            let dst_ok = rule.dsts.iter().any(|d| {
                d.dst.matches(dst_ip)
                    && (is_portless_icmp || (dst_port >= d.ports.first && dst_port <= d.ports.last))
            });
            if dst_ok {
                return true;
            }
        }
        false
    }

    /// Parse inner IPv4/IPv6 headers and evaluate `PacketFilter` admission.
    #[must_use]
    pub fn allows_packet(&self, pkt: &[u8]) -> bool {
        let Some((src_ip, dst_ip, proto, dst_port)) = parse_inner_ip_tuple(pkt) else {
            return false;
        };
        self.allows_tuple(src_ip, dst_ip, proto, dst_port)
    }
}

/// Extract `(src_ip, dst_ip, proto, dst_port)` from a raw inner IPv4 or IPv6 packet.
#[must_use]
pub fn parse_inner_ip_tuple(pkt: &[u8]) -> Option<(IpAddr, IpAddr, u8, u16)> {
    let ver = *pkt.first()? >> 4;
    match ver {
        4 => {
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return None;
            }
            let frag_offset = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1fff;
            let proto = pkt[9];
            let src = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
            let dst_port = match proto {
                6 | 17 => {
                    if frag_offset != 0 || pkt.len() < ihl + 4 {
                        return None;
                    }
                    u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]])
                }
                _ => 0,
            };
            Some((src, dst, proto, dst_port))
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let proto = pkt[6];
            let mut src_b = [0u8; 16];
            src_b.copy_from_slice(&pkt[8..24]);
            let mut dst_b = [0u8; 16];
            dst_b.copy_from_slice(&pkt[24..40]);
            let src = IpAddr::V6(Ipv6Addr::from(src_b));
            let dst = IpAddr::V6(Ipv6Addr::from(dst_b));
            let dst_port = match proto {
                6 | 17 => {
                    if pkt.len() < 44 {
                        return None;
                    }
                    u16::from_be_bytes([pkt[42], pkt[43]])
                }
                _ => 0,
            };
            Some((src, dst, proto, dst_port))
        }
        _ => None,
    }
}

/// Extract destination `IpAddr` from a raw inner IPv4 or IPv6 packet.
#[must_use]
pub fn extract_dst_ip(pkt: &[u8]) -> Option<IpAddr> {
    match *pkt.first()? >> 4 {
        4 if pkt.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            pkt[16], pkt[17], pkt[18], pkt[19],
        ))),
        6 if pkt.len() >= 40 => {
            let mut dst = [0u8; 16];
            dst.copy_from_slice(&pkt[24..40]);
            Some(IpAddr::V6(Ipv6Addr::from(dst)))
        }
        _ => None,
    }
}

/// Extract source `IpAddr` from a raw inner IPv4 or IPv6 packet.
#[must_use]
pub fn extract_src_ip(pkt: &[u8]) -> Option<IpAddr> {
    match *pkt.first()? >> 4 {
        4 if pkt.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            pkt[12], pkt[13], pkt[14], pkt[15],
        ))),
        6 if pkt.len() >= 40 => {
            let mut src = [0u8; 16];
            src.copy_from_slice(&pkt[8..24]);
            Some(IpAddr::V6(Ipv6Addr::from(src)))
        }
        _ => None,
    }
}

#[derive(Debug, Clone, Default)]
struct DnsHostRecords {
    v4: Vec<Ipv4Addr>,
    v6: Vec<Ipv6Addr>,
}

impl DnsHostRecords {
    fn add_ip(&mut self, ip: IpAddr) {
        match ip.to_canonical() {
            IpAddr::V4(v4) => {
                if !self.v4.contains(&v4) {
                    self.v4.push(v4);
                }
            }
            IpAddr::V6(v6) => {
                if !self.v6.contains(&v6) {
                    self.v6.push(v6);
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
pub enum MagicDnsLookup {
    LocalAnswer(Vec<u8>),
    ForwardTo(Vec<SocketAddr>),
}

/// Atomic MagicDNS + Split-DNS table built alongside [`TailnetRouteSnapshot`].
#[derive(Debug, Clone, Default)]
pub struct MagicDnsTable {
    enabled: bool,
    magic_suffixes: Vec<String>,
    records: HashMap<String, DnsHostRecords>,
    ptr_records: HashMap<String, String>,
    split_routes: Vec<(String, Vec<SocketAddr>)>,
    global_resolvers: Vec<SocketAddr>,
}

impl MagicDnsTable {
    #[must_use]
    pub fn build_with_route_snapshot(
        netmap: &NetmapState,
        magic_dns_enabled: bool,
        accept_search_domain: bool,
        accept_routes: bool,
    ) -> (Self, TailnetRouteSnapshot) {
        let mut records: HashMap<String, DnsHostRecords> = HashMap::new();
        let mut ptr_records: HashMap<String, String> = HashMap::new();
        let mut exact_domains: HashSet<SmolStr> = HashSet::new();
        let mut domain_suffixes: Vec<SmolStr> = Vec::new();
        let mut magic_suffixes: Vec<String> = Vec::new();
        let mut routed_nets: Vec<IpNet> = Vec::new();
        let mut self_ips: Vec<IpAddr> = Vec::new();

        if let Some(primary_suffix) = netmap.effective_magic_dns_suffix() {
            magic_suffixes.push(primary_suffix.clone());
            domain_suffixes.push(SmolStr::new(&primary_suffix));
        }

        if let Some(dns_cfg) = &netmap.dns_config {
            for dom in &dns_cfg.domains {
                let clean = normalize_dns_name(dom);
                if !clean.is_empty()
                    && clean.parse::<IpAddr>().is_err()
                    && !magic_suffixes.contains(&clean)
                {
                    magic_suffixes.push(clean.clone());
                    domain_suffixes.push(SmolStr::new(&clean));
                }
            }
        }

        let mut register_node = |node: &NodeWire, is_self: bool, routed_nets: &mut Vec<IpNet>| {
            let fqdn = normalize_dns_name(&node.name);
            let short = node.hostname_label().to_ascii_lowercase();
            let mut ips = Vec::new();
            for prefix in &node.addresses {
                let ip = prefix.addr().to_canonical();
                ips.push(ip);
                if is_self {
                    self_ips.push(ip);
                } else {
                    routed_nets.push(host_ipnet(ip));
                }
            }

            if !fqdn.is_empty() {
                let entry = records.entry(fqdn.clone()).or_default();
                for &ip in &ips {
                    entry.add_ip(ip);
                    if let Some(arpa) = reverse_ptr_name(ip) {
                        exact_domains.insert(SmolStr::new(&arpa));
                        ptr_records
                            .entry(arpa)
                            .or_insert_with(|| format!("{fqdn}."));
                    }
                }
                exact_domains.insert(SmolStr::new(&fqdn));
            }
            if accept_search_domain && !short.is_empty() {
                let entry = records.entry(short.clone()).or_default();
                for &ip in &ips {
                    entry.add_ip(ip);
                }
                exact_domains.insert(SmolStr::new(&short));
            }
        };

        if let Some(me) = &netmap.self_node {
            register_node(me, true, &mut routed_nets);
        }
        let now_utc = current_unix_secs();
        for peer in netmap.peers.values() {
            if peer.is_expired_at(now_utc) {
                continue;
            }
            register_node(peer, false, &mut routed_nets);
            if accept_routes {
                for route in &peer.primary_routes {
                    if route.prefix_len() > 0 {
                        routed_nets.push(*route);
                    }
                }
            }
        }

        let mut split_routes = Vec::new();
        let mut global_resolvers = Vec::new();

        if let Some(dns_cfg) = &netmap.dns_config {
            for extra in &dns_cfg.extra_records {
                let name = normalize_dns_name(&extra.name);
                if name.is_empty() {
                    continue;
                }
                if let Ok(ip) = extra.value.trim().parse::<IpAddr>() {
                    let type_ok = extra.record_type.is_empty()
                        || (extra.record_type.eq_ignore_ascii_case("A") && ip.is_ipv4())
                        || (extra.record_type.eq_ignore_ascii_case("AAAA") && ip.is_ipv6());
                    if type_ok {
                        records.entry(name.clone()).or_default().add_ip(ip);
                        exact_domains.insert(SmolStr::new(&name));
                    }
                }
            }

            for (suffix, resolvers) in &dns_cfg.routes {
                let clean_suffix = normalize_dns_name(suffix);
                if clean_suffix.is_empty() {
                    continue;
                }
                if !domain_suffixes.iter().any(|s| s.as_str() == clean_suffix) {
                    domain_suffixes.push(SmolStr::new(&clean_suffix));
                }
                let addrs = parse_resolver_addrs(resolvers);
                if !addrs.is_empty() {
                    split_routes.push((clean_suffix, addrs));
                } else if !magic_suffixes.contains(&clean_suffix) {
                    magic_suffixes.push(clean_suffix);
                }
            }

            global_resolvers = parse_resolver_addrs(&dns_cfg.resolvers);
            if global_resolvers.is_empty() {
                global_resolvers = parse_resolver_addrs(&dns_cfg.fallback_resolvers);
            }
            if global_resolvers.is_empty() {
                for &ns in &dns_cfg.nameservers {
                    if !meow_common::is_quad100(ns) {
                        global_resolvers.push(SocketAddr::new(ns, 53));
                    }
                }
            }
        }

        // Longest suffix wins on Split-DNS route matching.
        split_routes.sort_by_key(|r| std::cmp::Reverse(r.0.len()));

        if magic_dns_enabled {
            routed_nets.push(host_ipnet(IpAddr::V4(QUAD100_V4)));
            routed_nets.push(host_ipnet(IpAddr::V6(QUAD100_V6)));
        }

        let snapshot = TailnetRouteSnapshot {
            ready: netmap.has_received_map,
            magic_dns: magic_dns_enabled,
            self_ips,
            routed_nets,
            exact_domains,
            domain_suffixes,
        };

        let table = Self {
            enabled: magic_dns_enabled,
            magic_suffixes,
            records,
            ptr_records,
            split_routes,
            global_resolvers,
        };

        (table, snapshot)
    }

    #[must_use]
    pub fn resolve_local_ips(&self, host: &str, include_ipv6: bool) -> Option<Vec<IpAddr>> {
        if !self.enabled {
            return None;
        }
        let norm = normalize_dns_name(host);
        let rec = self.records.get(&norm)?;
        let mut out = Vec::with_capacity(rec.v4.len() + rec.v6.len());
        for &v4 in &rec.v4 {
            out.push(IpAddr::V4(v4));
        }
        if include_ipv6 {
            for &v6 in &rec.v6 {
                out.push(IpAddr::V6(v6));
            }
        }
        Some(out)
    }

    #[must_use]
    pub fn split_upstreams_for(&self, host: &str) -> Option<&[SocketAddr]> {
        let norm = normalize_dns_name(host);
        for (suffix, upstreams) in &self.split_routes {
            if norm == *suffix
                || (norm.len() > suffix.len()
                    && norm.ends_with(suffix.as_str())
                    && norm.as_bytes()[norm.len() - suffix.len() - 1] == b'.')
            {
                return Some(upstreams.as_slice());
            }
        }
        if !self.global_resolvers.is_empty() {
            return Some(self.global_resolvers.as_slice());
        }
        None
    }

    /// Answer a DNS wire query locally from MagicDNS or return Split-DNS
    /// upstream addresses to forward through the Tailscale tunnel.
    pub fn handle_wire_query(&self, wire_query: &[u8]) -> Result<MagicDnsLookup, String> {
        let req = Message::from_bytes(wire_query)
            .map_err(|e| format!("magicdns: invalid DNS query wire bytes: {e}"))?;
        let Some(query) = req.queries.first() else {
            return Ok(MagicDnsLookup::LocalAnswer(encode_dns_reply(
                &req,
                ResponseCode::FormErr,
                Vec::new(),
            )?));
        };

        let qname_str = normalize_dns_name(&query.name.to_ascii());
        let qtype = query.query_type;

        if self.enabled {
            if qtype == RecordType::PTR {
                if let Some(target_fqdn) = self.ptr_records.get(&qname_str) {
                    let ptr_name = Name::from_ascii(target_fqdn).map_err(|e| {
                        format!("magicdns: invalid PTR target '{target_fqdn}': {e}")
                    })?;
                    let rec = Record::from_rdata(
                        query.name.clone(),
                        MAGIC_DNS_TTL,
                        RData::PTR(PTR(ptr_name)),
                    );
                    return Ok(MagicDnsLookup::LocalAnswer(encode_dns_reply(
                        &req,
                        ResponseCode::NoError,
                        vec![rec],
                    )?));
                }
            }

            if let Some(host_rec) = self.records.get(&qname_str) {
                let mut answers = Vec::new();
                if matches!(qtype, RecordType::A | RecordType::ANY) {
                    for &v4 in &host_rec.v4 {
                        answers.push(Record::from_rdata(
                            query.name.clone(),
                            MAGIC_DNS_TTL,
                            RData::A(A(v4)),
                        ));
                    }
                }
                if matches!(qtype, RecordType::AAAA | RecordType::ANY) {
                    for &v6 in &host_rec.v6 {
                        answers.push(Record::from_rdata(
                            query.name.clone(),
                            MAGIC_DNS_TTL,
                            RData::AAAA(AAAA(v6)),
                        ));
                    }
                }
                // Return NOERROR even when `answers` is empty (NODATA for the
                // requested family when the name exists in the other family).
                return Ok(MagicDnsLookup::LocalAnswer(encode_dns_reply(
                    &req,
                    ResponseCode::NoError,
                    answers,
                )?));
            }
        }

        // 1. Explicit per-domain Split-DNS routes take precedence over the
        //    authoritative MagicDNS suffix (e.g. delegated sub-zones).
        for (suffix, upstreams) in &self.split_routes {
            if qname_str == *suffix
                || (qname_str.len() > suffix.len()
                    && qname_str.ends_with(suffix.as_str())
                    && qname_str.as_bytes()[qname_str.len() - suffix.len() - 1] == b'.')
            {
                return Ok(MagicDnsLookup::ForwardTo(upstreams.clone()));
            }
        }

        // 2. Authoritative MagicDNS suffixes and Tailscale CGNAT/ULA reverse-PTR
        //    zones fail closed with NXDOMAIN before global fallback resolvers so
        //    unknown internal Tailnet names never leak upstream.
        let in_magic_zone = self.enabled
            && (self.magic_suffixes.iter().any(|suffix| {
                qname_str == *suffix
                    || (qname_str.len() > suffix.len()
                        && qname_str.ends_with(suffix.as_str())
                        && qname_str.as_bytes()[qname_str.len() - suffix.len() - 1] == b'.')
            }) || (qtype == RecordType::PTR
                && meow_common::is_tailscale_reverse_ptr_domain(&qname_str)));
        if in_magic_zone {
            return Ok(MagicDnsLookup::LocalAnswer(encode_dns_reply(
                &req,
                ResponseCode::NXDomain,
                Vec::new(),
            )?));
        }

        // 3. Global tailnet resolvers (when configured via DNSConfig) handle
        //    non-MagicDNS names if no local or split-route match applied.
        if !self.global_resolvers.is_empty() {
            return Ok(MagicDnsLookup::ForwardTo(self.global_resolvers.clone()));
        }

        let rcode = ResponseCode::Refused;
        Ok(MagicDnsLookup::LocalAnswer(encode_dns_reply(
            &req,
            rcode,
            Vec::new(),
        )?))
    }
}

fn parse_resolver_addrs(list: &[super::types::DnsResolverWire]) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for item in list {
        let raw = item.addr.trim();
        if raw.is_empty() {
            continue;
        }
        if let Ok(sa) = raw.parse::<SocketAddr>() {
            if !(sa.port() == 53 && meow_common::is_quad100(sa.ip())) {
                out.push(sa);
            }
        } else if let Ok(ip) = raw.parse::<IpAddr>() {
            if !meow_common::is_quad100(ip) {
                out.push(SocketAddr::new(ip, 53));
            }
        }
    }
    out
}

fn encode_dns_reply(
    req: &Message,
    rcode: ResponseCode,
    mut answers: Vec<Record>,
) -> Result<Vec<u8>, String> {
    let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
    resp.metadata.recursion_desired = req.metadata.recursion_desired;
    resp.metadata.authoritative = true;
    resp.metadata.recursion_available = true;
    resp.metadata.response_code = rcode;
    for q in &req.queries {
        resp.add_query(q.clone());
    }
    for mut rec in answers.drain(..) {
        rec.dns_class = DNSClass::IN;
        resp.add_answer(rec);
    }
    resp.to_bytes()
        .map_err(|e| format!("magicdns: failed to encode DNS reply: {e}"))
}

#[must_use]
pub fn reverse_ptr_name(ip: IpAddr) -> Option<String> {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            Some(format!("{d}.{c}.{b}.{a}.in-addr.arpa"))
        }
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            let mut out = String::with_capacity(72);
            for byte in octets.into_iter().rev() {
                use std::fmt::Write as _;
                let _ = write!(out, "{:x}.{:x}.", byte & 0x0f, byte >> 4);
            }
            out.push_str("ip6.arpa");
            Some(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tailscale::types::MapResponseWire;

    fn sample_netmap() -> NetmapState {
        let mut nm = NetmapState::default();
        let resp: MapResponseWire = serde_json::from_str(
            r#"{
                "Domain": "tailnet.example",
                "Node": {
                    "ID": 1,
                    "Name": "router.tailnet.example.",
                    "Addresses": ["100.64.0.1/32", "fd7a:115c:a1e0::1/128"]
                },
                "Peers": [
                    {
                        "ID": 2,
                        "Name": "nas.tailnet.example.",
                        "Addresses": ["100.64.0.2/32", "fd7a:115c:a1e0::2/128"],
                        "PrimaryRoutes": ["192.168.50.0/24"],
                        "Online": true
                    },
                    {
                        "ID": 3,
                        "Name": "tokyo-exit.tailnet.example.",
                        "Addresses": ["100.64.0.9/32"],
                        "AllowedIPs": ["100.64.0.9/32", "0.0.0.0/0", "::/0"],
                        "Online": true
                    }
                ],
                "DNSConfig": {
                    "Domains": ["tailnet.example"],
                    "Proxied": true,
                    "ExtraRecords": [
                        {"Name": "grafana.corp.example", "Value": "100.64.0.2"}
                    ],
                    "Routes": {
                        "internal.example": [{"Addr": "100.64.0.2:53"}]
                    }
                },
                "PacketFilter": [
                    {
                        "SrcIPs": ["100.64.0.2"],
                        "IPProto": [6],
                        "DstPorts": [{"IP": "100.64.0.1", "Ports": {"First": 80, "Last": 443}}]
                    }
                ]
            }"#,
        )
        .unwrap();
        nm.apply_delta(resp);
        nm
    }

    #[test]
    fn lpm_router_handles_peers_subnets_exit_node_and_lan_bypass() {
        let nm = sample_netmap();

        let no_exit = AllowedIpsTable::build(&nm, true, "", false);
        assert_eq!(
            no_exit.lookup("100.64.0.2".parse().unwrap()),
            RouteDecision::Peer { node_id: 2 }
        );
        assert_eq!(
            no_exit.lookup("192.168.50.88".parse().unwrap()),
            RouteDecision::Peer { node_id: 2 }
        );
        assert_eq!(
            no_exit.lookup("8.8.8.8".parse().unwrap()),
            RouteDecision::Unreachable
        );
        assert_eq!(
            no_exit.lookup("100.64.0.1".parse().unwrap()),
            RouteDecision::LocalSelf
        );

        let with_exit = AllowedIpsTable::build(&nm, true, "tokyo-exit", true);
        assert_eq!(with_exit.active_exit_node_id, Some(3));
        assert_eq!(
            with_exit.lookup("8.8.8.8".parse().unwrap()),
            RouteDecision::Peer { node_id: 3 }
        );
        // Peer /32 still beats exit-node 0.0.0.0/0 via LPM.
        assert_eq!(
            with_exit.lookup("100.64.0.2".parse().unwrap()),
            RouteDecision::Peer { node_id: 2 }
        );
        // `exit_node_allow_lan_access: true` bypasses local RFC1918 LAN IPs.
        assert_eq!(
            with_exit.lookup("192.168.1.1".parse().unwrap()),
            RouteDecision::Unreachable
        );
    }

    #[test]
    fn packet_filter_enforces_src_proto_and_port_ranges() {
        let nm = sample_netmap();
        let filter = CompiledPacketFilter::compile(&nm.packet_filter);
        assert!(filter.allows_tuple(
            "100.64.0.2".parse().unwrap(),
            "100.64.0.1".parse().unwrap(),
            6,
            443
        ));
        assert!(!filter.allows_tuple(
            "100.64.0.2".parse().unwrap(),
            "100.64.0.1".parse().unwrap(),
            17,
            443
        ));
        assert!(!filter.allows_tuple(
            "100.64.0.9".parse().unwrap(),
            "100.64.0.1".parse().unwrap(),
            6,
            443
        ));
    }

    #[test]
    fn magic_dns_answers_a_aaaa_ptr_nodata_and_split_routes() {
        let nm = sample_netmap();
        let (dns, snap) = MagicDnsTable::build_with_route_snapshot(&nm, true, true, true);
        assert!(snap.matches_domain("nas.tailnet.example"));
        assert!(snap.matches_domain("nas"));
        assert!(snap.matches_domain("api.internal.example"));
        assert!(snap.matches_ip("100.100.100.100".parse().unwrap()));
        assert!(!snap.matches_ip("100.64.99.99".parse().unwrap()));

        let build_q = |name: &str, qtype: RecordType| -> Vec<u8> {
            let mut m = Message::new(0x1234, MessageType::Query, OpCode::Query);
            m.add_query(hickory_proto::op::Query::query(
                Name::from_ascii(name).unwrap(),
                qtype,
            ));
            m.to_bytes().unwrap()
        };

        // A query on MagicDNS FQDN
        let MagicDnsLookup::LocalAnswer(ans_a) = dns
            .handle_wire_query(&build_q("nas.tailnet.example.", RecordType::A))
            .unwrap()
        else {
            panic!("expected local answer");
        };
        let msg_a = Message::from_bytes(&ans_a).unwrap();
        assert_eq!(msg_a.metadata.response_code, ResponseCode::NoError);
        assert_eq!(msg_a.answers.len(), 1);

        // AAAA query on v4-only ExtraRecord returns NOERROR NODATA (0 answers).
        let MagicDnsLookup::LocalAnswer(ans_nodata) = dns
            .handle_wire_query(&build_q("grafana.corp.example.", RecordType::AAAA))
            .unwrap()
        else {
            panic!("expected local NODATA answer");
        };
        let msg_nodata = Message::from_bytes(&ans_nodata).unwrap();
        assert_eq!(msg_nodata.metadata.response_code, ResponseCode::NoError);
        assert!(msg_nodata.answers.is_empty());

        // PTR query
        let MagicDnsLookup::LocalAnswer(ans_ptr) = dns
            .handle_wire_query(&build_q("2.0.64.100.in-addr.arpa.", RecordType::PTR))
            .unwrap()
        else {
            panic!("expected PTR answer");
        };
        let msg_ptr = Message::from_bytes(&ans_ptr).unwrap();
        assert_eq!(msg_ptr.answers.len(), 1);

        // Split-DNS route forwards to 100.64.0.2:53
        let MagicDnsLookup::ForwardTo(targets) = dns
            .handle_wire_query(&build_q("db.internal.example.", RecordType::A))
            .unwrap()
        else {
            panic!("expected split-dns forward");
        };
        assert_eq!(
            targets,
            vec!["100.64.0.2:53".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn packet_filter_proto_zero_wildcard_and_headscale_magic_dns_nxdomain_isolation() {
        let mut nm = NetmapState::default();
        let resp: MapResponseWire = serde_json::from_str(
            r#"{
                "Domain": "10.77.0.1",
                "Node": {
                    "ID": 1,
                    "Name": "meow1.tailnet.example.",
                    "Addresses": ["100.64.0.1/32", "fd7a:115c:a1e0::1/128"]
                },
                "Peers": [
                    {
                        "ID": 2,
                        "Name": "expired-peer.tailnet.example.",
                        "Addresses": ["100.64.0.99/32"],
                        "KeyExpiry": "2020-01-01T00:00:00Z",
                        "Online": true
                    }
                ],
                "DNSConfig": {
                    "Domains": ["tailnet.example"],
                    "Nameservers": ["100.100.100.100", "198.51.100.53"]
                },
                "PacketFilters": {
                    "*": null,
                    "headscale": [
                        {
                            "SrcIPs": ["100.64.0.2"],
                            "DstPorts": [{"IP": "100.64.0.1", "Ports": {"Last": 65535}}],
                            "IPProto": [0]
                        }
                    ]
                }
            }"#,
        )
        .unwrap();
        nm.apply_delta(resp);

        let acl = CompiledPacketFilter::compile(&nm.packet_filter);
        let src: IpAddr = "100.64.0.2".parse().unwrap();
        let dst: IpAddr = "100.64.0.1".parse().unwrap();
        assert!(
            acl.allows_tuple(src, dst, 6, 443),
            "IPProto 0 must admit TCP"
        );
        assert!(
            acl.allows_tuple(src, dst, 17, 9000),
            "IPProto 0 must admit UDP"
        );
        assert!(
            acl.allows_tuple(src, dst, 1, 0),
            "IPProto 0 must admit ICMP"
        );
        assert!(!acl.allows_tuple("100.64.0.3".parse().unwrap(), dst, 6, 443));

        // Expired peer must be omitted from both L3 routes and MagicDNS records.
        let routes = AllowedIpsTable::build(&nm, true, "", false);
        assert_eq!(
            routes.lookup("100.64.0.99".parse().unwrap()),
            RouteDecision::Unreachable
        );

        let (dns, snap) = MagicDnsTable::build_with_route_snapshot(&nm, true, true, true);
        assert!(!snap.matches_domain("10.77.0.1"));
        assert!(snap.matches_domain("ghost.tailnet.example"));
        assert!(dns
            .resolve_local_ips("expired-peer.tailnet.example", true)
            .is_none());

        let build_q = |name: &str, qtype: RecordType| -> Vec<u8> {
            let mut m = Message::new(0x2222, MessageType::Query, OpCode::Query);
            m.add_query(hickory_proto::op::Query::query(
                Name::from_ascii(name).unwrap(),
                qtype,
            ));
            m.to_bytes().unwrap()
        };

        // Unknown host inside authoritative MagicDNS suffix MUST return NXDOMAIN locally
        // even when global_resolvers (198.51.100.53) is present (Quad100 excluded).
        let MagicDnsLookup::LocalAnswer(nx_wire) = dns
            .handle_wire_query(&build_q("ghost.tailnet.example.", RecordType::A))
            .unwrap()
        else {
            panic!("authoritative MagicDNS unknown host must not forward to global_resolvers");
        };
        let nx_msg = Message::from_bytes(&nx_wire).unwrap();
        assert_eq!(nx_msg.metadata.response_code, ResponseCode::NXDomain);

        // Non-tailnet domain forwards to global_resolvers (with Quad100 filtered out!).
        let MagicDnsLookup::ForwardTo(global_upstreams) = dns
            .handle_wire_query(&build_q("public.example.", RecordType::A))
            .unwrap()
        else {
            panic!("expected ForwardTo for non-tailnet domain");
        };
        assert_eq!(
            global_upstreams,
            vec!["198.51.100.53:53".parse::<SocketAddr>().unwrap()]
        );
    }
}
