//! `Magicsock` single-socket O(1) demultiplexer (STUN -> DISCO `"TS💬"` ->
//! multi-peer `meow-wireguard`), DISCO hole-punching state machine, and
//! local endpoint hygiene filter.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use ipnet::IpNet;
use meow_common::{is_tailscale_virtual_ip, TailscalePeerStatus, TailscalePingResult};
use meow_wireguard::noise::handshake::parse_handshake_anon;
use meow_wireguard::noise::rate_limiter::RateLimiter;
use meow_wireguard::noise::{Packet, Tunn, TunnResult};
use meow_wireguard::x25519::{PublicKey, StaticSecret};
use smol_str::SmolStr;
use tokio::sync::oneshot;

use super::crypto::nacl_box::{PrecomputedBox, NONCE_LEN};
use super::types::{parse_prefixed_key, NetmapState, NodeWire, KEY_PREFIX_DISCO, KEY_PREFIX_NODE};

pub const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_SUCCESS: u16 = 0x0101;
const STUN_ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// 6-byte `"TS💬"` prefix identifying DISCO packets.
pub const DISCO_MAGIC: &[u8; 6] = b"TS\xf0\x9f\x92\xac";
const DISCO_HEADER_LEN: usize = 6 + 32 + NONCE_LEN;
const DISCO_TYPE_PING: u8 = 0x01;
const DISCO_TYPE_PONG: u8 = 0x02;
const DISCO_TYPE_CALL_ME_MAYBE: u8 = 0x03;
const DISCO_VERSION_V0: u8 = 0x00;

pub const ENDPOINT_TYPE_LOCAL: i32 = 1;
pub const ENDPOINT_TYPE_STUN: i32 = 2;

/// Matches official Tailscale `magicsock`'s `trustUDPAddrDuration = 6.5s`
/// (`1.5s` grace past the `5s` DISCO heartbeat).
const DIRECT_PATH_TRUST_DURATION: Duration = Duration::from_millis(6500);
const DISCO_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
/// When packets are actively transmitted over direct UDP without any inbound
/// UDP packet arriving for this window, fire an immediate verification DISCO
/// Ping to `best_addr` and mirror low-rate retries over DERP.
const BLACKHOLE_TX_SILENCE_PROBE_AFTER: Duration = Duration::from_millis(1000);
/// If the verification DISCO Ping receives neither a Pong nor any verified WG
/// UDP packet within this grace window (`1.0s + 1.0s = 2.0s` total silence
/// under active TX), revoke direct trust immediately and fail over to DERP.
const BLACKHOLE_PROBE_GRACE: Duration = Duration::from_millis(1000);
/// Maximum wire packets mirrored over DERP while a verification DISCO probe is
/// in flight (`1.0s..2.0s` suspect window). Lets TCP SYN / request retries
/// reach DERP within ~1s of a sudden UDP blackhole without sustained bulk
/// duplication on healthy one-way UDP flows.
const SUSPECT_DERP_MIRROR_CAP: u8 = 16;
const DISCO_IDLE_SLEEP_AFTER: Duration = Duration::from_secs(120);
const CALL_ME_MAYBE_MIN_INTERVAL: Duration = Duration::from_secs(5);
const HANDSHAKE_RATE_LIMIT: u64 = 32;
const MAX_PEER_SLOTS: usize = (1 << 24) - 1;

/// Filter host interface addresses to safe underlay UDP candidates, stripping
/// loopback, link-local, FakeIP (`198.18.0.0/15`), and Tailscale CGNAT/ULA
/// (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) addresses (`sing-box#4477` guard).
#[must_use]
pub fn is_clean_underlay_ip(ip: IpAddr, allow_loopback: bool, extra_excluded: &[IpNet]) -> bool {
    let canonical = ip.to_canonical();
    if canonical.is_unspecified() || canonical.is_multicast() {
        return false;
    }
    if canonical.is_loopback() {
        return allow_loopback;
    }
    if is_tailscale_virtual_ip(canonical) {
        return false;
    }
    if extra_excluded.iter().any(|net| net.contains(&canonical)) {
        return false;
    }
    match canonical {
        IpAddr::V4(v4) => {
            if v4.is_broadcast() || v4.is_link_local() {
                return false;
            }
            let octets = v4.octets();
            // RFC 2544 / default FakeIP range `198.18.0.0/15`.
            !(octets[0] == 198 && (octets[1] & 0xfe) == 18)
        }
        IpAddr::V6(v6) => !v6.is_unicast_link_local(),
    }
}

#[must_use]
pub fn collect_clean_local_endpoints(
    port_v4: Option<u16>,
    port_v6: Option<u16>,
    allow_loopback: bool,
    extra_excluded: &[IpNet],
) -> Vec<(SocketAddr, i32)> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for ip in meow_common::local_interface_addrs().into_iter().flatten() {
        let canonical = ip.to_canonical();
        if !is_clean_underlay_ip(canonical, allow_loopback, extra_excluded) {
            continue;
        }
        let port = match canonical {
            IpAddr::V4(_) => port_v4,
            IpAddr::V6(_) => port_v6,
        };
        if let Some(p) = port.filter(|&p| p > 0) {
            let sa = SocketAddr::new(canonical, p);
            if seen.insert(sa) {
                out.push((sa, ENDPOINT_TYPE_LOCAL));
            }
        }
    }
    if allow_loopback {
        if let Some(p4) = port_v4.filter(|&p| p > 0) {
            let sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p4);
            if seen.insert(sa) {
                out.push((sa, ENDPOINT_TYPE_LOCAL));
            }
        }
    }
    out
}

#[must_use]
pub fn is_stun_packet(pkt: &[u8]) -> bool {
    pkt.len() >= 20 && (pkt[0] & 0b1100_0000) == 0 && pkt[4..8] == STUN_MAGIC_COOKIE
}

#[must_use]
pub fn build_stun_binding_request(tx_id: [u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE);
    pkt[8..20].copy_from_slice(&tx_id);
    pkt
}

#[must_use]
pub fn parse_stun_binding_response(pkt: &[u8]) -> Option<([u8; 12], SocketAddr)> {
    if !is_stun_packet(pkt) {
        return None;
    }
    let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
    if msg_type != STUN_BINDING_SUCCESS {
        return None;
    }
    let attr_total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if pkt.len() < 20 + attr_total_len {
        return None;
    }
    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&pkt[8..20]);

    let mut pos = 20usize;
    let end = 20 + attr_total_len;
    let mut fallback_mapped: Option<SocketAddr> = None;

    while pos + 4 <= end {
        let attr_type = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let attr_len = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]) as usize;
        pos += 4;
        if pos + attr_len > end {
            break;
        }
        let val = &pkt[pos..pos + attr_len];
        if attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS && val.len() >= 8 {
            let family = val[1];
            let xport = u16::from_be_bytes([val[2], val[3]]);
            let port = xport ^ 0x2112;
            if family == 0x01 {
                let ip = Ipv4Addr::new(
                    val[4] ^ STUN_MAGIC_COOKIE[0],
                    val[5] ^ STUN_MAGIC_COOKIE[1],
                    val[6] ^ STUN_MAGIC_COOKIE[2],
                    val[7] ^ STUN_MAGIC_COOKIE[3],
                );
                return Some((tx_id, SocketAddr::new(IpAddr::V4(ip), port)));
            } else if family == 0x02 && val.len() >= 20 {
                let mut raw = [0u8; 16];
                for i in 0..4 {
                    raw[i] = val[4 + i] ^ STUN_MAGIC_COOKIE[i];
                }
                for i in 0..12 {
                    raw[4 + i] = val[8 + i] ^ tx_id[i];
                }
                return Some((
                    tx_id,
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::from(raw)), port),
                ));
            }
        } else if attr_type == STUN_ATTR_MAPPED_ADDRESS && val.len() >= 8 {
            let family = val[1];
            let port = u16::from_be_bytes([val[2], val[3]]);
            if family == 0x01 {
                let ip = Ipv4Addr::new(val[4], val[5], val[6], val[7]);
                fallback_mapped = Some(SocketAddr::new(IpAddr::V4(ip), port));
            } else if family == 0x02 && val.len() >= 20 {
                let mut raw = [0u8; 16];
                raw.copy_from_slice(&val[4..20]);
                fallback_mapped = Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(raw)), port));
            }
        }
        // STUN attributes pad to 4-byte boundaries.
        let padded = (attr_len + 3) & !3;
        pos += padded;
    }

    fallback_mapped.map(|addr| (tx_id, addr))
}

#[must_use]
pub fn is_disco_packet(pkt: &[u8]) -> bool {
    pkt.len() >= DISCO_HEADER_LEN + 16 && &pkt[0..6] == DISCO_MAGIC
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoMessage {
    Ping { tx_id: [u8; 12], node_key: [u8; 32] },
    Pong { tx_id: [u8; 12], src: SocketAddr },
    CallMeMaybe { my_number: Vec<SocketAddr> },
}

fn encode_addr_port_18(addr: SocketAddr, out: &mut [u8; 18]) {
    let ip16 = match addr.ip().to_canonical() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    };
    out[0..16].copy_from_slice(&ip16);
    out[16..18].copy_from_slice(&addr.port().to_be_bytes());
}

fn decode_addr_port_18(raw: &[u8]) -> Option<SocketAddr> {
    if raw.len() < 18 {
        return None;
    }
    let mut ip16 = [0u8; 16];
    ip16.copy_from_slice(&raw[0..16]);
    let v6 = Ipv6Addr::from(ip16);
    let ip = IpAddr::V6(v6).to_canonical();
    let port = u16::from_be_bytes([raw[16], raw[17]]);
    Some(SocketAddr::new(ip, port))
}

#[must_use]
pub fn encode_disco_packet(
    my_disco_pub: &[u8; 32],
    box_key: &PrecomputedBox,
    msg: &DiscoMessage,
) -> Vec<u8> {
    let mut plain = Vec::with_capacity(64);
    match msg {
        DiscoMessage::Ping { tx_id, node_key } => {
            plain.push(DISCO_TYPE_PING);
            plain.push(DISCO_VERSION_V0);
            plain.extend_from_slice(tx_id);
            plain.extend_from_slice(node_key);
        }
        DiscoMessage::Pong { tx_id, src } => {
            plain.push(DISCO_TYPE_PONG);
            plain.push(DISCO_VERSION_V0);
            plain.extend_from_slice(tx_id);
            let mut ep = [0u8; 18];
            encode_addr_port_18(*src, &mut ep);
            plain.extend_from_slice(&ep);
        }
        DiscoMessage::CallMeMaybe { my_number } => {
            plain.push(DISCO_TYPE_CALL_ME_MAYBE);
            plain.push(DISCO_VERSION_V0);
            let mut ep = [0u8; 18];
            for addr in my_number {
                encode_addr_port_18(*addr, &mut ep);
                plain.extend_from_slice(&ep);
            }
        }
    }

    let nonce: [u8; NONCE_LEN] = rand::random();
    let boxed = box_key.seal(&nonce, &plain);
    let mut out = Vec::with_capacity(DISCO_HEADER_LEN + boxed.len());
    out.extend_from_slice(DISCO_MAGIC);
    out.extend_from_slice(my_disco_pub);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&boxed);
    out
}

#[must_use]
pub fn decode_disco_packet(pkt: &[u8], box_key: &PrecomputedBox) -> Option<DiscoMessage> {
    if !is_disco_packet(pkt) {
        return None;
    }
    let nonce: &[u8; NONCE_LEN] = pkt[38..62].try_into().ok()?;
    let plain = box_key.open(nonce, &pkt[62..]).ok()?;
    if plain.len() < 2 {
        return None;
    }
    let msg_type = plain[0];
    let _ver = plain[1];
    let body = &plain[2..];

    match msg_type {
        DISCO_TYPE_PING if body.len() >= 12 => {
            let mut tx_id = [0u8; 12];
            tx_id.copy_from_slice(&body[0..12]);
            let mut node_key = [0u8; 32];
            if body.len() >= 44 {
                node_key.copy_from_slice(&body[12..44]);
            }
            Some(DiscoMessage::Ping { tx_id, node_key })
        }
        DISCO_TYPE_PONG if body.len() >= 30 => {
            let mut tx_id = [0u8; 12];
            tx_id.copy_from_slice(&body[0..12]);
            let src = decode_addr_port_18(&body[12..30])?;
            Some(DiscoMessage::Pong { tx_id, src })
        }
        DISCO_TYPE_CALL_ME_MAYBE if body.len() % 18 == 0 => {
            let mut my_number = Vec::with_capacity(body.len() / 18);
            for chunk in body.as_chunks::<18>().0 {
                if let Some(sa) = decode_addr_port_18(chunk) {
                    my_number.push(sa);
                }
            }
            Some(DiscoMessage::CallMeMaybe { my_number })
        }
        _ => None,
    }
}

#[derive(Debug)]
pub enum MagicsockAction {
    SendUdp {
        dst: SocketAddr,
        data: Bytes,
    },
    SendDerp {
        region_id: u16,
        dst_key: [u8; 32],
        data: Bytes,
    },
    DeliverInner {
        node_id: i64,
        peer_identity: SmolStr,
        src_ip: IpAddr,
        packet: Bytes,
    },
    StunEndpointDiscovered {
        server: SocketAddr,
        reflexive: SocketAddr,
        rtt: Duration,
    },
}

type SharedPingWaiter = Arc<parking_lot::Mutex<Option<oneshot::Sender<TailscalePingResult>>>>;

struct PendingPing {
    slot: usize,
    sent_at: Instant,
    via_derp: bool,
    target_label: String,
    waiter: Option<SharedPingWaiter>,
}

struct PeerSlot {
    slot: usize,
    node_id: i64,
    hostname: String,
    dns_name: String,
    identity: SmolStr,
    ips: Vec<IpAddr>,
    allowed_src_nets: Vec<IpNet>,
    primary_routes: Vec<String>,
    exit_node_option: bool,
    online: Option<bool>,

    node_pub: [u8; 32],
    disco_pub: Option<[u8; 32]>,
    disco_box: Option<PrecomputedBox>,
    derp_region: u16,

    candidates: HashSet<SocketAddr>,
    best_addr: Option<SocketAddr>,
    trust_best_addr_until: Option<Instant>,
    unacked_direct_tx_since: Option<Instant>,
    blackhole_probe_sent_at: Option<Instant>,
    suspect_derp_mirrored: u8,
    last_rtt: Option<Duration>,
    last_call_me_maybe: Option<Instant>,
    last_disco_ping: Option<Instant>,
    last_data_activity: Option<Instant>,

    tunn: Option<Box<Tunn>>,
    rx_bytes: u64,
    tx_bytes: u64,
}

impl PeerSlot {
    fn has_trusted_direct_path(&self, now: Instant) -> Option<SocketAddr> {
        let addr = self.best_addr?;
        let until = self.trust_best_addr_until?;
        (now < until).then_some(addr)
    }

    fn note_direct_rx_alive(&mut self, now: Instant) {
        self.trust_best_addr_until = Some(now + DIRECT_PATH_TRUST_DURATION);
        self.unacked_direct_tx_since = None;
        self.blackhole_probe_sent_at = None;
        self.suspect_derp_mirrored = 0;
    }

    fn allows_src_ip(&self, src_ip: IpAddr) -> bool {
        let canonical = src_ip.to_canonical();
        self.allowed_src_nets
            .iter()
            .any(|net| net.contains(&canonical))
    }
}

/// Core sans-IO `Magicsock` engine coordinating STUN, DISCO direct-path
/// upgrades/fallbacks, and lazy multi-peer `meow-wireguard` sessions.
pub struct MagicsockEngine {
    node_secret: StaticSecret,
    node_pub: PublicKey,
    node_pub_bytes: [u8; 32],
    disco_secret: StaticSecret,
    disco_pub_bytes: [u8; 32],
    limiter: Arc<RateLimiter>,
    allow_loopback_endpoints: bool,

    slots: Vec<Option<PeerSlot>>,
    free_slots: Vec<usize>,
    by_node_id: HashMap<i64, usize>,
    by_node_pub: HashMap<[u8; 32], usize>,
    by_disco_pub: HashMap<[u8; 32], usize>,

    pending_pings: HashMap<[u8; 12], PendingPing>,
    pending_stuns: HashMap<[u8; 12], (SocketAddr, Instant)>,
    crypto_scratch: Vec<u8>,
}

impl MagicsockEngine {
    pub fn new(
        node_secret: StaticSecret,
        disco_secret: StaticSecret,
        allow_loopback_endpoints: bool,
    ) -> Self {
        let node_pub = PublicKey::from(&node_secret);
        let node_pub_bytes = node_pub.to_bytes();
        let disco_pub_bytes = PublicKey::from(&disco_secret).to_bytes();
        let limiter = Arc::new(RateLimiter::new(&node_pub, HANDSHAKE_RATE_LIMIT));

        Self {
            node_secret,
            node_pub,
            node_pub_bytes,
            disco_secret,
            disco_pub_bytes,
            limiter,
            allow_loopback_endpoints,
            slots: Vec::new(),
            free_slots: Vec::new(),
            by_node_id: HashMap::new(),
            by_node_pub: HashMap::new(),
            by_disco_pub: HashMap::new(),
            pending_pings: HashMap::new(),
            pending_stuns: HashMap::new(),
            crypto_scratch: vec![0u8; 65536 + 64],
        }
    }

    #[must_use]
    pub const fn disco_public_bytes(&self) -> &[u8; 32] {
        &self.disco_pub_bytes
    }

    #[must_use]
    pub const fn node_public_bytes(&self) -> &[u8; 32] {
        &self.node_pub_bytes
    }

    /// Update the live peer table from an updated [`NetmapState`], preserving
    /// established WireGuard sessions and direct DISCO paths for unchanged keys.
    pub fn sync_netmap(&mut self, netmap: &NetmapState) {
        let live_ids: HashSet<i64> = netmap
            .peers
            .iter()
            .filter(|(_, p)| p.expired != Some(true))
            .map(|(&id, _)| id)
            .collect();

        let removed_ids: Vec<i64> = self
            .by_node_id
            .keys()
            .copied()
            .filter(|id| !live_ids.contains(id))
            .collect();
        for id in removed_ids {
            self.remove_peer_by_id(id);
        }

        for (&node_id, wire) in &netmap.peers {
            if wire.expired == Some(true) {
                continue;
            }
            let Ok(Some(node_pub)) = parse_prefixed_key(&wire.key, KEY_PREFIX_NODE) else {
                continue;
            };
            if node_pub == self.node_pub_bytes {
                continue;
            }
            let disco_pub = wire
                .disco_key
                .as_deref()
                .and_then(|s| parse_prefixed_key(s, KEY_PREFIX_DISCO).ok().flatten());

            if let Some(&slot) = self.by_node_id.get(&node_id) {
                if let Some(peer) = self.slots[slot].as_mut() {
                    if peer.node_pub != node_pub {
                        self.by_node_pub.remove(&peer.node_pub);
                        peer.node_pub = node_pub;
                        peer.tunn = None;
                        self.by_node_pub.insert(node_pub, slot);
                    }
                    if peer.disco_pub != disco_pub {
                        if let Some(old_d) = peer.disco_pub {
                            self.by_disco_pub.remove(&old_d);
                        }
                        peer.disco_pub = disco_pub;
                        peer.disco_box =
                            disco_pub.map(|dp| PrecomputedBox::new(&dp, &self.disco_secret));
                        if let Some(dp) = disco_pub {
                            self.by_disco_pub.insert(dp, slot);
                        }
                    }
                    update_peer_metadata(peer, wire, self.allow_loopback_endpoints);
                }
            } else {
                let Some(slot) = self.alloc_slot() else {
                    continue;
                };
                let disco_box = disco_pub.map(|dp| PrecomputedBox::new(&dp, &self.disco_secret));
                let mut peer = PeerSlot {
                    slot,
                    node_id,
                    hostname: String::new(),
                    dns_name: String::new(),
                    identity: SmolStr::default(),
                    ips: Vec::new(),
                    allowed_src_nets: Vec::new(),
                    primary_routes: Vec::new(),
                    exit_node_option: false,
                    online: None,
                    node_pub,
                    disco_pub,
                    disco_box,
                    derp_region: 0,
                    candidates: HashSet::new(),
                    best_addr: None,
                    trust_best_addr_until: None,
                    unacked_direct_tx_since: None,
                    blackhole_probe_sent_at: None,
                    suspect_derp_mirrored: 0,
                    last_rtt: None,
                    last_call_me_maybe: None,
                    last_disco_ping: None,
                    last_data_activity: None,
                    tunn: None,
                    rx_bytes: 0,
                    tx_bytes: 0,
                };
                update_peer_metadata(&mut peer, wire, self.allow_loopback_endpoints);
                self.by_node_id.insert(node_id, slot);
                self.by_node_pub.insert(node_pub, slot);
                if let Some(dp) = disco_pub {
                    self.by_disco_pub.insert(dp, slot);
                }
                self.slots[slot] = Some(peer);
            }
        }
    }

    /// Immediately invalidate direct UDP path trust on outbound interface
    /// transitions so in-flight TCP/UDP flows fall back to DERP without stalling
    /// while fresh STUN + DISCO probes run.
    pub fn on_interface_handoff(&mut self) {
        for peer in self.slots.iter_mut().flatten() {
            peer.trust_best_addr_until = None;
            peer.unacked_direct_tx_since = None;
            peer.blackhole_probe_sent_at = None;
            peer.suspect_derp_mirrored = 0;
            peer.last_call_me_maybe = None;
            peer.last_disco_ping = None;
        }
        self.pending_stuns.clear();
    }

    /// Returns `true` when at least one peer has an active direct-UDP silence
    /// timer or an in-flight blackhole verification probe that needs sub-250ms
    /// deadline servicing.
    #[must_use]
    pub fn has_pending_blackhole_check(&self, now: Instant) -> bool {
        self.slots.iter().flatten().any(|p| {
            p.has_trusted_direct_path(now).is_some()
                && (p.unacked_direct_tx_since.is_some() || p.blackhole_probe_sent_at.is_some())
        })
    }

    /// Fast-path blackhole probe and grace-expiry check invoked between full
    /// 250ms WireGuard maintenance ticks while unacknowledged direct-UDP TX is
    /// pending.
    pub fn tick_blackhole_checks(&mut self, now: Instant, actions: &mut Vec<MagicsockAction>) {
        let slot_count = self.slots.len();
        for slot in 0..slot_count {
            self.check_active_direct_blackhole(slot, now, actions);
        }
    }

    pub fn start_stun_probe(&mut self, server: SocketAddr, now: Instant) -> [u8; 20] {
        let tx_id: [u8; 12] = rand::random();
        self.pending_stuns.insert(tx_id, (server, now));
        build_stun_binding_request(tx_id)
    }

    pub fn encapsulate_to_peer(
        &mut self,
        node_id: i64,
        inner_pkt: &[u8],
        local_endpoints: &[SocketAddr],
        now: Instant,
        actions: &mut Vec<MagicsockAction>,
    ) {
        let Some(&slot) = self.by_node_id.get(&node_id) else {
            return;
        };
        let need_tunn = self.slots[slot].as_ref().is_some_and(|p| p.tunn.is_none());
        if need_tunn {
            self.ensure_tunn(slot);
        }

        let mut wire_pkt: Option<Bytes> = None;
        {
            let Some(peer) = self.slots[slot].as_mut() else {
                return;
            };
            peer.last_data_activity = Some(now);
            let Some(tunn) = peer.tunn.as_mut() else {
                return;
            };
            if let TunnResult::WriteToNetwork(out) =
                tunn.encapsulate(inner_pkt, &mut self.crypto_scratch)
            {
                peer.tx_bytes = peer.tx_bytes.saturating_add(inner_pkt.len() as u64);
                wire_pkt = Some(Bytes::copy_from_slice(out));
            }
        }

        self.check_active_direct_blackhole(slot, now, actions);
        if let Some(pkt) = wire_pkt {
            self.emit_peer_wire(slot, pkt, now, actions);
        }
        self.maybe_trigger_disco(slot, local_endpoints, now, actions);
    }

    /// 3-way O(1) incoming UDP datagram demultiplexer: STUN -> DISCO -> WireGuard.
    pub fn handle_udp_datagram(
        &mut self,
        src: SocketAddr,
        datagram: &[u8],
        now: Instant,
        actions: &mut Vec<MagicsockAction>,
    ) {
        let canonical_src = meow_common::canonical_socket_addr(src);

        if is_stun_packet(datagram) {
            if let Some((tx_id, reflexive)) = parse_stun_binding_response(datagram) {
                if let Some((server, sent_at)) = self.pending_stuns.remove(&tx_id) {
                    actions.push(MagicsockAction::StunEndpointDiscovered {
                        server,
                        reflexive: meow_common::canonical_socket_addr(reflexive),
                        rtt: now.saturating_duration_since(sent_at),
                    });
                }
            }
            return;
        }

        if is_disco_packet(datagram) {
            let mut sender_disco = [0u8; 32];
            sender_disco.copy_from_slice(&datagram[6..38]);
            let Some(&slot) = self.by_disco_pub.get(&sender_disco) else {
                return;
            };
            let decoded = self.slots[slot]
                .as_ref()
                .and_then(|p| p.disco_box.as_ref())
                .and_then(|b| decode_disco_packet(datagram, b));
            let Some(msg) = decoded else {
                return;
            };
            match msg {
                DiscoMessage::Ping { tx_id, .. } => {
                    if let Some(peer) = self.slots[slot].as_mut() {
                        if is_clean_underlay_ip(
                            canonical_src.ip(),
                            self.allow_loopback_endpoints,
                            &[],
                        ) {
                            peer.candidates.insert(canonical_src);
                        }
                        if let Some(b) = &peer.disco_box {
                            let pong = encode_disco_packet(
                                &self.disco_pub_bytes,
                                b,
                                &DiscoMessage::Pong {
                                    tx_id,
                                    src: canonical_src,
                                },
                            );
                            actions.push(MagicsockAction::SendUdp {
                                dst: canonical_src,
                                data: Bytes::from(pong),
                            });
                        }
                    }
                }
                DiscoMessage::Pong { tx_id, .. } => {
                    if let Some(pending) = self.pending_pings.remove(&tx_id) {
                        if pending.slot == slot && !pending.via_derp {
                            let rtt = now.saturating_duration_since(pending.sent_at);
                            if let Some(peer) = self.slots[slot].as_mut() {
                                let promote = match (peer.best_addr, peer.last_rtt) {
                                    (None, _) => true,
                                    (Some(cur), _) if cur == canonical_src => true,
                                    (_, Some(prev_rtt)) => {
                                        peer.has_trusted_direct_path(now).is_none()
                                            || rtt < prev_rtt
                                    }
                                    _ => true,
                                };
                                if promote {
                                    peer.best_addr = Some(canonical_src);
                                    peer.last_rtt = Some(rtt);
                                }
                                if peer.best_addr == Some(canonical_src) {
                                    peer.note_direct_rx_alive(now);
                                }
                                if let Some(waiter) = pending.waiter {
                                    if let Some(tx) = waiter.lock().take() {
                                        let _ = tx.send(TailscalePingResult {
                                            peer: pending.target_label,
                                            ip: peer.ips.first().copied(),
                                            path: "direct".into(),
                                            endpoint: canonical_src.to_string(),
                                            rtt_ms: rtt.as_secs_f64() * 1000.0,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                // Per spec §5.4: `CallMeMaybe` is accepted strictly over DERP.
                DiscoMessage::CallMeMaybe { .. } => {}
            }
            return;
        }

        self.handle_wireguard_packet(Some(canonical_src), None, datagram, now, actions);
    }

    /// Process a `FrameRecvPacket (0x05)` payload arriving from `region_id`.
    pub fn handle_derp_packet(
        &mut self,
        region_id: u16,
        src_node_key: [u8; 32],
        payload: &[u8],
        now: Instant,
        actions: &mut Vec<MagicsockAction>,
    ) {
        if is_disco_packet(payload) {
            let mut sender_disco = [0u8; 32];
            sender_disco.copy_from_slice(&payload[6..38]);
            let Some(&slot) = self.by_disco_pub.get(&sender_disco) else {
                return;
            };
            let decoded = self.slots[slot]
                .as_ref()
                .and_then(|p| p.disco_box.as_ref())
                .and_then(|b| decode_disco_packet(payload, b));
            let Some(msg) = decoded else {
                return;
            };
            match msg {
                DiscoMessage::Ping { tx_id, .. } => {
                    if let Some(peer) = self.slots[slot].as_ref() {
                        if let Some(b) = &peer.disco_box {
                            let derp_pseudo = SocketAddr::new(
                                IpAddr::V4(Ipv4Addr::new(127, 3, 3, 40)),
                                region_id,
                            );
                            let pong = encode_disco_packet(
                                &self.disco_pub_bytes,
                                b,
                                &DiscoMessage::Pong {
                                    tx_id,
                                    src: derp_pseudo,
                                },
                            );
                            actions.push(MagicsockAction::SendDerp {
                                region_id: if peer.derp_region > 0 {
                                    peer.derp_region
                                } else {
                                    region_id
                                },
                                dst_key: peer.node_pub,
                                data: Bytes::from(pong),
                            });
                        }
                    }
                }
                DiscoMessage::Pong { tx_id, .. } => {
                    if let Some(pending) = self.pending_pings.remove(&tx_id) {
                        if pending.slot == slot {
                            let rtt = now.saturating_duration_since(pending.sent_at);
                            if let Some(peer) = self.slots[slot].as_mut() {
                                if peer.last_rtt.is_none() {
                                    peer.last_rtt = Some(rtt);
                                }
                                if let Some(waiter) = pending.waiter {
                                    if let Some(tx) = waiter.lock().take() {
                                        let _ = tx.send(TailscalePingResult {
                                            peer: pending.target_label,
                                            ip: peer.ips.first().copied(),
                                            path: "derp".into(),
                                            endpoint: format!("derp-{region_id}"),
                                            rtt_ms: rtt.as_secs_f64() * 1000.0,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                DiscoMessage::CallMeMaybe { my_number } => {
                    let mut to_ping = Vec::new();
                    let mut box_clone = None;
                    if let Some(peer) = self.slots[slot].as_mut() {
                        if peer.derp_region == 0 {
                            peer.derp_region = region_id;
                        }
                        for ep in my_number {
                            let clean = meow_common::canonical_socket_addr(ep);
                            if clean.port() > 0
                                && is_clean_underlay_ip(
                                    clean.ip(),
                                    self.allow_loopback_endpoints,
                                    &[],
                                )
                            {
                                peer.candidates.insert(clean);
                                to_ping.push(clean);
                            }
                        }
                        peer.last_disco_ping = Some(now);
                        box_clone.clone_from(&peer.disco_box);
                    }
                    if let Some(b) = box_clone {
                        for addr in to_ping {
                            let tx_id: [u8; 12] = rand::random();
                            self.pending_pings.insert(
                                tx_id,
                                PendingPing {
                                    slot,
                                    sent_at: now,
                                    via_derp: false,
                                    target_label: String::new(),
                                    waiter: None,
                                },
                            );
                            let pkt = encode_disco_packet(
                                &self.disco_pub_bytes,
                                &b,
                                &DiscoMessage::Ping {
                                    tx_id,
                                    node_key: self.node_pub_bytes,
                                },
                            );
                            actions.push(MagicsockAction::SendUdp {
                                dst: addr,
                                data: Bytes::from(pkt),
                            });
                        }
                    }
                }
            }
            return;
        }

        self.handle_wireguard_packet(None, Some((region_id, src_node_key)), payload, now, actions);
    }

    pub fn initiate_diagnostic_ping(
        &mut self,
        target: &str,
        local_endpoints: &[SocketAddr],
        now: Instant,
        actions: &mut Vec<MagicsockAction>,
    ) -> Result<oneshot::Receiver<TailscalePingResult>, String> {
        let trimmed = target.trim();
        let norm = meow_common::normalize_dns_name(trimmed);
        let target_ip = trimmed.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());

        let found_slot = self
            .slots
            .iter()
            .flatten()
            .find(|p| {
                if let Some(ip) = target_ip {
                    p.ips.contains(&ip)
                } else {
                    p.hostname.eq_ignore_ascii_case(&norm)
                        || meow_common::normalize_dns_name(&p.dns_name) == norm
                }
            })
            .map(|p| p.slot)
            .ok_or_else(|| format!("peer '{trimmed}' not found in tailnet map"))?;

        let (tx, rx) = oneshot::channel();
        let Some(peer) = self.slots[found_slot].as_ref() else {
            return Err(format!("peer '{trimmed}' unavailable"));
        };
        let Some(box_key) = peer.disco_box.clone() else {
            return Err(format!(
                "peer '{}' does not advertise a DISCO key",
                peer.hostname
            ));
        };
        let label = peer.hostname.clone();
        let region_id = peer.derp_region;
        let peer_pub = peer.node_pub;
        let candidates: Vec<SocketAddr> = peer.candidates.iter().copied().collect();

        if candidates.is_empty() && region_id == 0 {
            return Err(format!(
                "peer '{}' has no reachable endpoints or DERP region",
                peer.hostname
            ));
        }

        if !local_endpoints.is_empty() && region_id > 0 {
            let cmm = encode_disco_packet(
                &self.disco_pub_bytes,
                &box_key,
                &DiscoMessage::CallMeMaybe {
                    my_number: local_endpoints.to_vec(),
                },
            );
            actions.push(MagicsockAction::SendDerp {
                region_id,
                dst_key: peer_pub,
                data: Bytes::from(cmm),
            });
        }

        // Share one completion channel across every UDP candidate and the DERP
        // fallback probe so the first valid Pong wins without stranding multi-NIC
        // peers whose first advertised candidate is unreachable.
        let shared_waiter: SharedPingWaiter = Arc::new(parking_lot::Mutex::new(Some(tx)));

        for addr in candidates {
            let tx_id: [u8; 12] = rand::random();
            self.pending_pings.insert(
                tx_id,
                PendingPing {
                    slot: found_slot,
                    sent_at: now,
                    via_derp: false,
                    target_label: label.clone(),
                    waiter: Some(Arc::clone(&shared_waiter)),
                },
            );
            let ping = encode_disco_packet(
                &self.disco_pub_bytes,
                &box_key,
                &DiscoMessage::Ping {
                    tx_id,
                    node_key: self.node_pub_bytes,
                },
            );
            actions.push(MagicsockAction::SendUdp {
                dst: addr,
                data: Bytes::from(ping),
            });
        }

        if region_id > 0 {
            let tx_id: [u8; 12] = rand::random();
            self.pending_pings.insert(
                tx_id,
                PendingPing {
                    slot: found_slot,
                    sent_at: now,
                    via_derp: true,
                    target_label: label,
                    waiter: Some(shared_waiter),
                },
            );
            let ping = encode_disco_packet(
                &self.disco_pub_bytes,
                &box_key,
                &DiscoMessage::Ping {
                    tx_id,
                    node_key: self.node_pub_bytes,
                },
            );
            actions.push(MagicsockAction::SendDerp {
                region_id,
                dst_key: peer_pub,
                data: Bytes::from(ping),
            });
        }

        Ok(rx)
    }

    pub fn tick(
        &mut self,
        local_endpoints: &[SocketAddr],
        now: Instant,
        actions: &mut Vec<MagicsockAction>,
    ) {
        self.limiter.reset_count();
        self.pending_pings
            .retain(|_, p| now.saturating_duration_since(p.sent_at) < Duration::from_secs(10));
        self.pending_stuns
            .retain(|_, (_, t)| now.saturating_duration_since(*t) < Duration::from_secs(10));

        let slot_count = self.slots.len();
        for slot in 0..slot_count {
            let mut timer_wire: Option<Bytes> = None;
            let mut should_heartbeat_addr: Option<(SocketAddr, PrecomputedBox)> = None;
            let mut needs_reprobe = false;

            self.check_active_direct_blackhole(slot, now, actions);

            if let Some(peer) = self.slots[slot].as_mut() {
                if let Some(tunn) = peer.tunn.as_mut() {
                    if let TunnResult::WriteToNetwork(b) =
                        tunn.update_timers(&mut self.crypto_scratch)
                    {
                        timer_wire = Some(Bytes::copy_from_slice(b));
                    }
                }

                let recently_active = peer
                    .last_data_activity
                    .is_some_and(|t| now.saturating_duration_since(t) < DISCO_IDLE_SLEEP_AFTER);
                if recently_active {
                    if let Some(best) = peer.has_trusted_direct_path(now) {
                        let due = peer.last_disco_ping.is_none_or(|t| {
                            now.saturating_duration_since(t) >= DISCO_HEARTBEAT_INTERVAL
                        });
                        if due {
                            peer.last_disco_ping = Some(now);
                            if let Some(b) = &peer.disco_box {
                                should_heartbeat_addr = Some((best, b.clone()));
                            }
                        }
                    } else {
                        needs_reprobe = true;
                    }
                }
            }

            if let Some(pkt) = timer_wire {
                self.emit_peer_wire(slot, pkt, now, actions);
            }
            if let Some((addr, box_key)) = should_heartbeat_addr {
                let tx_id: [u8; 12] = rand::random();
                self.pending_pings.insert(
                    tx_id,
                    PendingPing {
                        slot,
                        sent_at: now,
                        via_derp: false,
                        target_label: String::new(),
                        waiter: None,
                    },
                );
                let ping = encode_disco_packet(
                    &self.disco_pub_bytes,
                    &box_key,
                    &DiscoMessage::Ping {
                        tx_id,
                        node_key: self.node_pub_bytes,
                    },
                );
                actions.push(MagicsockAction::SendUdp {
                    dst: addr,
                    data: Bytes::from(ping),
                });
            }
            if needs_reprobe {
                self.maybe_trigger_disco(slot, local_endpoints, now, actions);
            }
        }
    }

    #[must_use]
    pub fn peer_statuses(
        &self,
        active_exit_id: Option<i64>,
        now: Instant,
    ) -> Vec<TailscalePeerStatus> {
        let mut list: Vec<TailscalePeerStatus> = self
            .slots
            .iter()
            .flatten()
            .map(|p| {
                let (active_path, endpoint) = if let Some(addr) = p.has_trusted_direct_path(now) {
                    ("direct".to_owned(), Some(addr.to_string()))
                } else if p.tunn.is_some() {
                    (
                        "derp".to_owned(),
                        (p.derp_region > 0).then(|| format!("derp-{}", p.derp_region)),
                    )
                } else {
                    ("idle".to_owned(), None)
                };
                TailscalePeerStatus {
                    node_id: p.node_id,
                    hostname: p.hostname.clone(),
                    dns_name: p.dns_name.clone(),
                    ips: p.ips.clone(),
                    online: p.online,
                    active_path,
                    endpoint,
                    derp_region: (p.derp_region > 0).then_some(p.derp_region),
                    rtt_ms: p.last_rtt.map(|d| d.as_secs_f64() * 1000.0),
                    rx_bytes: p.rx_bytes,
                    tx_bytes: p.tx_bytes,
                    exit_node_option: p.exit_node_option,
                    exit_node_active: active_exit_id == Some(p.node_id),
                    primary_routes: p.primary_routes.clone(),
                }
            })
            .collect();
        list.sort_by_key(|p| p.node_id);
        list
    }

    fn handle_wireguard_packet(
        &mut self,
        udp_src: Option<SocketAddr>,
        derp_src: Option<(u16, [u8; 32])>,
        raw_pkt: &[u8],
        now: Instant,
        actions: &mut Vec<MagicsockAction>,
    ) {
        if raw_pkt.len() < 4 {
            return;
        }
        let scrubbed: Vec<u8>;
        let datagram: &[u8] = if raw_pkt[1..4] == [0, 0, 0] {
            raw_pkt
        } else {
            let mut copy = raw_pkt.to_vec();
            copy[1..4].fill(0);
            scrubbed = copy;
            &scrubbed
        };

        let mut cookie = [0u8; 64];
        let packet =
            match self
                .limiter
                .verify_packet(udp_src.map(|s| s.ip()), datagram, &mut cookie)
            {
                Ok(p) => p,
                Err(TunnResult::WriteToNetwork(reply)) => {
                    let bytes = Bytes::copy_from_slice(reply);
                    if let Some(dst) = udp_src {
                        actions.push(MagicsockAction::SendUdp { dst, data: bytes });
                    } else if let Some((rid, key)) = derp_src {
                        actions.push(MagicsockAction::SendDerp {
                            region_id: rid,
                            dst_key: key,
                            data: bytes,
                        });
                    }
                    return;
                }
                Err(_) => return,
            };

        let slot = match packet {
            Packet::HandshakeInit(init) => {
                let Ok(half) = parse_handshake_anon(&self.node_secret, &self.node_pub, &init)
                else {
                    return;
                };
                let Some(&slot) = self.by_node_pub.get(&half.peer_static_public) else {
                    return;
                };
                slot
            }
            Packet::HandshakeResponse(p) => match self.slot_of(p.receiver_idx) {
                Some(s) => s,
                None => return,
            },
            Packet::PacketCookieReply(p) => match self.slot_of(p.receiver_idx) {
                Some(s) => s,
                None => return,
            },
            Packet::PacketData(p) => match self.slot_of(p.receiver_idx) {
                Some(s) => s,
                None => return,
            },
        };

        if let Some((_, src_key)) = derp_src {
            if self.slots[slot]
                .as_ref()
                .is_some_and(|p| p.node_pub != src_key)
            {
                return;
            }
        }

        self.ensure_tunn(slot);

        let mut replies: Vec<Bytes> = Vec::new();
        let mut delivered: Option<(i64, SmolStr, IpAddr, Bytes)> = None;

        if let Some(peer) = self.slots[slot].as_mut() {
            if let Some((rid, _)) = derp_src {
                if peer.derp_region == 0 {
                    peer.derp_region = rid;
                }
            }
            let Some(tunn) = peer.tunn.as_mut() else {
                return;
            };
            let res = tunn.handle_verified_packet(packet, &mut self.crypto_scratch);
            match res {
                TunnResult::WriteToNetwork(b) => {
                    replies.push(Bytes::copy_from_slice(b));
                    while let TunnResult::WriteToNetwork(queued) =
                        tunn.decapsulate(None, &[], &mut self.crypto_scratch)
                    {
                        replies.push(Bytes::copy_from_slice(queued));
                    }
                    if let Some(addr) = udp_src {
                        if peer.best_addr == Some(addr) {
                            peer.note_direct_rx_alive(now);
                        }
                    }
                }
                TunnResult::WriteToTunnelV4(inner, src_v4) => {
                    let src_ip = IpAddr::V4(src_v4);
                    if peer.allows_src_ip(src_ip) {
                        peer.rx_bytes = peer.rx_bytes.saturating_add(inner.len() as u64);
                        peer.last_data_activity = Some(now);
                        if let Some(addr) = udp_src {
                            if peer.best_addr == Some(addr) || peer.best_addr.is_none() {
                                peer.best_addr = Some(addr);
                                peer.note_direct_rx_alive(now);
                            }
                        }
                        delivered = Some((
                            peer.node_id,
                            peer.identity.clone(),
                            src_ip,
                            Bytes::copy_from_slice(inner),
                        ));
                    }
                }
                TunnResult::WriteToTunnelV6(inner, src_v6) => {
                    let src_ip = IpAddr::V6(src_v6);
                    if peer.allows_src_ip(src_ip) {
                        peer.rx_bytes = peer.rx_bytes.saturating_add(inner.len() as u64);
                        peer.last_data_activity = Some(now);
                        if let Some(addr) = udp_src {
                            if peer.best_addr == Some(addr) || peer.best_addr.is_none() {
                                peer.best_addr = Some(addr);
                                peer.note_direct_rx_alive(now);
                            }
                        }
                        delivered = Some((
                            peer.node_id,
                            peer.identity.clone(),
                            src_ip,
                            Bytes::copy_from_slice(inner),
                        ));
                    }
                }
                _ => {}
            }
        }

        for pkt in replies {
            if let Some(dst) = udp_src {
                actions.push(MagicsockAction::SendUdp { dst, data: pkt });
            } else {
                self.emit_peer_wire(slot, pkt, now, actions);
            }
        }

        if let Some((node_id, peer_identity, src_ip, packet)) = delivered {
            actions.push(MagicsockAction::DeliverInner {
                node_id,
                peer_identity,
                src_ip,
                packet,
            });
        }
    }

    fn check_active_direct_blackhole(
        &mut self,
        slot: usize,
        now: Instant,
        actions: &mut Vec<MagicsockAction>,
    ) {
        let mut probe_target: Option<(SocketAddr, PrecomputedBox)> = None;
        if let Some(peer) = self.slots.get_mut(slot).and_then(Option::as_mut) {
            let Some(best) = peer.has_trusted_direct_path(now) else {
                return;
            };
            if let Some(probe_at) = peer.blackhole_probe_sent_at {
                if now.saturating_duration_since(probe_at) >= BLACKHOLE_PROBE_GRACE {
                    // Direct UDP remained completely silent past both the 1.0s
                    // active-TX silence window and the 1.0s verification DISCO
                    // Ping grace period — fail over to DERP immediately.
                    peer.trust_best_addr_until = None;
                    peer.unacked_direct_tx_since = None;
                    peer.blackhole_probe_sent_at = None;
                    peer.suspect_derp_mirrored = 0;
                }
                return;
            }
            if peer.unacked_direct_tx_since.is_some_and(|tx| {
                now.saturating_duration_since(tx) >= BLACKHOLE_TX_SILENCE_PROBE_AFTER
            }) {
                peer.blackhole_probe_sent_at = Some(now);
                peer.suspect_derp_mirrored = 0;
                peer.last_disco_ping = Some(now);
                if let Some(b) = &peer.disco_box {
                    probe_target = Some((best, b.clone()));
                } else {
                    // Peer lacks DISCO support; cannot probe, wait out normal 6.5s trust.
                    peer.blackhole_probe_sent_at = None;
                }
            }
        }
        if let Some((addr, box_key)) = probe_target {
            let tx_id: [u8; 12] = rand::random();
            self.pending_pings.insert(
                tx_id,
                PendingPing {
                    slot,
                    sent_at: now,
                    via_derp: false,
                    target_label: String::new(),
                    waiter: None,
                },
            );
            let ping = encode_disco_packet(
                &self.disco_pub_bytes,
                &box_key,
                &DiscoMessage::Ping {
                    tx_id,
                    node_key: self.node_pub_bytes,
                },
            );
            actions.push(MagicsockAction::SendUdp {
                dst: addr,
                data: Bytes::from(ping),
            });
        }
    }

    fn emit_peer_wire(
        &mut self,
        slot: usize,
        data: Bytes,
        now: Instant,
        actions: &mut Vec<MagicsockAction>,
    ) {
        let Some(peer) = self.slots.get_mut(slot).and_then(Option::as_mut) else {
            return;
        };
        if let Some(dst) = peer.has_trusted_direct_path(now) {
            if peer.unacked_direct_tx_since.is_none() {
                peer.unacked_direct_tx_since = Some(now);
            }
            let mirror_derp = if peer.blackhole_probe_sent_at.is_some()
                && peer.derp_region > 0
                && peer.suspect_derp_mirrored < SUSPECT_DERP_MIRROR_CAP
            {
                peer.suspect_derp_mirrored += 1;
                Some((peer.derp_region, peer.node_pub, data.clone()))
            } else {
                None
            };
            actions.push(MagicsockAction::SendUdp { dst, data });
            if let Some((region_id, dst_key, copy)) = mirror_derp {
                actions.push(MagicsockAction::SendDerp {
                    region_id,
                    dst_key,
                    data: copy,
                });
            }
        } else {
            actions.push(MagicsockAction::SendDerp {
                region_id: peer.derp_region,
                dst_key: peer.node_pub,
                data,
            });
        }
    }

    fn maybe_trigger_disco(
        &mut self,
        slot: usize,
        local_endpoints: &[SocketAddr],
        now: Instant,
        actions: &mut Vec<MagicsockAction>,
    ) {
        let Some(peer) = self.slots.get_mut(slot).and_then(Option::as_mut) else {
            return;
        };
        if peer.has_trusted_direct_path(now).is_some() {
            return;
        }
        let Some(box_key) = peer.disco_box.clone() else {
            return;
        };
        let due = peer
            .last_call_me_maybe
            .is_none_or(|t| now.saturating_duration_since(t) >= CALL_ME_MAYBE_MIN_INTERVAL);
        if !due {
            return;
        }
        peer.last_call_me_maybe = Some(now);
        peer.last_disco_ping = Some(now);
        let region_id = peer.derp_region;
        let peer_pub = peer.node_pub;
        let candidates: Vec<SocketAddr> = peer.candidates.iter().copied().collect();

        if !local_endpoints.is_empty() {
            let cmm = encode_disco_packet(
                &self.disco_pub_bytes,
                &box_key,
                &DiscoMessage::CallMeMaybe {
                    my_number: local_endpoints.to_vec(),
                },
            );
            actions.push(MagicsockAction::SendDerp {
                region_id,
                dst_key: peer_pub,
                data: Bytes::from(cmm),
            });
        }

        for addr in candidates {
            let tx_id: [u8; 12] = rand::random();
            self.pending_pings.insert(
                tx_id,
                PendingPing {
                    slot,
                    sent_at: now,
                    via_derp: false,
                    target_label: String::new(),
                    waiter: None,
                },
            );
            let ping = encode_disco_packet(
                &self.disco_pub_bytes,
                &box_key,
                &DiscoMessage::Ping {
                    tx_id,
                    node_key: self.node_pub_bytes,
                },
            );
            actions.push(MagicsockAction::SendUdp {
                dst: addr,
                data: Bytes::from(ping),
            });
        }
    }

    fn ensure_tunn(&mut self, slot: usize) {
        let Some(peer) = self.slots.get_mut(slot).and_then(Option::as_mut) else {
            return;
        };
        if peer.tunn.is_none() {
            let tunn = Tunn::new(
                self.node_secret.clone(),
                PublicKey::from(peer.node_pub),
                None,
                None,
                slot as u32,
                Some(Arc::clone(&self.limiter)),
            );
            peer.tunn = Some(Box::new(tunn));
        }
    }

    fn slot_of(&self, receiver_idx: u32) -> Option<usize> {
        let slot = (receiver_idx >> 8) as usize;
        self.slots.get(slot).and_then(Option::as_ref).map(|_| slot)
    }

    fn alloc_slot(&mut self) -> Option<usize> {
        if let Some(reused) = self.free_slots.pop() {
            return Some(reused);
        }
        if self.slots.len() >= MAX_PEER_SLOTS {
            return None;
        }
        let idx = self.slots.len();
        self.slots.push(None);
        Some(idx)
    }

    fn remove_peer_by_id(&mut self, node_id: i64) {
        let Some(slot) = self.by_node_id.remove(&node_id) else {
            return;
        };
        if let Some(peer) = self.slots[slot].take() {
            self.by_node_pub.remove(&peer.node_pub);
            if let Some(dp) = peer.disco_pub {
                self.by_disco_pub.remove(&dp);
            }
            self.free_slots.push(slot);
        }
    }
}

fn update_peer_metadata(peer: &mut PeerSlot, wire: &NodeWire, allow_loopback: bool) {
    peer.hostname = wire.hostname_label();
    peer.dns_name = wire.name.trim_end_matches('.').to_owned();
    peer.identity = if peer.dns_name.is_empty() {
        SmolStr::new(&peer.hostname)
    } else {
        SmolStr::new(&peer.dns_name)
    };
    peer.ips = wire
        .addresses
        .iter()
        .map(|n| n.addr().to_canonical())
        .collect();
    peer.allowed_src_nets = wire.effective_allowed_ips();
    peer.primary_routes = wire
        .primary_routes
        .iter()
        .map(ToString::to_string)
        .collect();
    peer.exit_node_option = wire.is_exit_node_option();
    peer.online = wire.online;
    if let Some(region) = wire.effective_home_derp() {
        peer.derp_region = region;
    }
    for &ep in &wire.endpoints {
        let clean = meow_common::canonical_socket_addr(ep);
        if clean.port() > 0 && is_clean_underlay_ip(clean.ip(), allow_loopback, &[]) {
            peer.candidates.insert(clean);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tailscale::types::{format_prefixed_key, MapResponseWire};

    #[test]
    fn stun_xor_mapped_v4_and_v6_roundtrip() {
        let tx_id = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let req = build_stun_binding_request(tx_id);
        assert!(is_stun_packet(&req));

        // Craft RFC 5389 Binding Success with XOR-MAPPED-ADDRESS for 203.0.113.5:41641.
        let mut resp = Vec::new();
        resp.extend_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
        resp.extend_from_slice(&12u16.to_be_bytes());
        resp.extend_from_slice(&STUN_MAGIC_COOKIE);
        resp.extend_from_slice(&tx_id);
        resp.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        resp.extend_from_slice(&8u16.to_be_bytes());
        resp.push(0);
        resp.push(0x01);
        let xport = 41641u16 ^ 0x2112;
        resp.extend_from_slice(&xport.to_be_bytes());
        let ip = [203, 0, 113, 5];
        for i in 0..4 {
            resp.push(ip[i] ^ STUN_MAGIC_COOKIE[i]);
        }

        let (got_tx, got_addr) = parse_stun_binding_response(&resp).unwrap();
        assert_eq!(got_tx, tx_id);
        assert_eq!(got_addr, "203.0.113.5:41641".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn disco_ping_pong_and_call_me_maybe_roundtrip() {
        let sk_a = StaticSecret::random();
        let pk_a = PublicKey::from(&sk_a).to_bytes();
        let sk_b = StaticSecret::random();
        let pk_b = PublicKey::from(&sk_b).to_bytes();

        let box_ab = PrecomputedBox::new(&pk_b, &sk_a);
        let box_ba = PrecomputedBox::new(&pk_a, &sk_b);

        let cmm = DiscoMessage::CallMeMaybe {
            my_number: vec![
                "203.0.113.8:41641".parse().unwrap(),
                "[2001:db8::9]:41641".parse().unwrap(),
            ],
        };
        let pkt = encode_disco_packet(&pk_a, &box_ab, &cmm);
        assert!(is_disco_packet(&pkt));
        assert_eq!(decode_disco_packet(&pkt, &box_ba), Some(cmm));
    }

    #[test]
    fn endpoint_hygiene_filters_fakeip_cgnat_loopback_and_link_local() {
        assert!(!is_clean_underlay_ip(
            "127.0.0.1".parse().unwrap(),
            false,
            &[]
        ));
        assert!(is_clean_underlay_ip(
            "127.0.0.1".parse().unwrap(),
            true,
            &[]
        ));
        assert!(!is_clean_underlay_ip(
            "169.254.1.2".parse().unwrap(),
            false,
            &[]
        ));
        assert!(!is_clean_underlay_ip(
            "fe80::1".parse().unwrap(),
            false,
            &[]
        ));
        assert!(!is_clean_underlay_ip(
            "198.18.0.42".parse().unwrap(),
            false,
            &[]
        ));
        assert!(!is_clean_underlay_ip(
            "198.19.255.1".parse().unwrap(),
            false,
            &[]
        ));
        assert!(!is_clean_underlay_ip(
            "100.64.0.2".parse().unwrap(),
            false,
            &[]
        ));
        assert!(!is_clean_underlay_ip(
            "100.100.100.100".parse().unwrap(),
            false,
            &[]
        ));
        assert!(!is_clean_underlay_ip(
            "fd7a:115c:a1e0::1".parse().unwrap(),
            false,
            &[]
        ));
        assert!(is_clean_underlay_ip(
            "192.168.1.50".parse().unwrap(),
            false,
            &[]
        ));
        assert!(is_clean_underlay_ip(
            "203.0.113.10".parse().unwrap(),
            false,
            &[]
        ));
    }

    #[test]
    fn magicsock_upgrades_derp_to_direct_udp_and_falls_back_on_handoff() {
        let sk1 = StaticSecret::random();
        let pk1 = PublicKey::from(&sk1).to_bytes();
        let dsk1 = StaticSecret::random();
        let dpk1 = PublicKey::from(&dsk1).to_bytes();

        let sk2 = StaticSecret::random();
        let pk2 = PublicKey::from(&sk2).to_bytes();
        let dsk2 = StaticSecret::random();
        let dpk2 = PublicKey::from(&dsk2).to_bytes();

        let mut eng1 = MagicsockEngine::new(sk1, dsk1, true);
        let mut eng2 = MagicsockEngine::new(sk2, dsk2, true);

        let mut nm1 = NetmapState::default();
        nm1.apply_delta(
            serde_json::from_value(serde_json::json!({
                "Peers": [{
                    "ID": 2,
                    "Name": "peer2.tailnet.example.",
                    "Key": format_prefixed_key(KEY_PREFIX_NODE, &pk2),
                    "DiscoKey": format_prefixed_key(KEY_PREFIX_DISCO, &dpk2),
                    "Addresses": ["100.64.0.2/32"],
                    "HomeDERP": 1
                }]
            }))
            .unwrap(),
        );
        eng1.sync_netmap(&nm1);

        let mut nm2 = NetmapState::default();
        nm2.apply_delta(
            serde_json::from_value(serde_json::json!({
                "Peers": [{
                    "ID": 1,
                    "Name": "peer1.tailnet.example.",
                    "Key": format_prefixed_key(KEY_PREFIX_NODE, &pk1),
                    "DiscoKey": format_prefixed_key(KEY_PREFIX_DISCO, &dpk1),
                    "Addresses": ["100.64.0.1/32"],
                    "HomeDERP": 1
                }]
            }))
            .unwrap(),
        );
        eng2.sync_netmap(&nm2);

        let addr1: SocketAddr = "127.0.0.1:41001".parse().unwrap();
        let addr2: SocketAddr = "127.0.0.1:41002".parse().unwrap();
        let now = Instant::now();

        // Initial packet from eng1 -> eng2 has no direct path yet, so it uses DERP + emits CallMeMaybe!
        let inner = [
            0x45, 0x00, 0x00, 0x1c, 0, 0, 0, 0, 64, 17, 0, 0, 100, 64, 0, 1, 100, 64, 0, 2, 0x10,
            0x00, 0x20, 0x00, 0x00, 0x08, 0, 0,
        ];
        let mut acts1 = Vec::new();
        eng1.encapsulate_to_peer(2, &inner, &[addr1], now, &mut acts1);
        assert!(acts1
            .iter()
            .any(|a| matches!(a, MagicsockAction::SendDerp { .. })));

        // Relay DERP packets to eng2, UDP Ping/Pong back to eng1 -> upgrades to direct UDP!
        let mut acts2 = Vec::new();
        for act in acts1 {
            if let MagicsockAction::SendDerp {
                region_id, data, ..
            } = act
            {
                eng2.handle_derp_packet(region_id, pk1, &data, now, &mut acts2);
            }
        }
        // eng2 received CallMeMaybe(addr1) over DERP -> fires UDP DISCO Ping to addr1 + WG HandshakeResp!
        let mut acts1_step2 = Vec::new();
        for act in acts2 {
            match act {
                MagicsockAction::SendUdp { dst, data } if dst == addr1 => {
                    eng1.handle_udp_datagram(addr2, &data, now, &mut acts1_step2);
                }
                MagicsockAction::SendDerp {
                    region_id, data, ..
                } => {
                    eng1.handle_derp_packet(region_id, pk2, &data, now, &mut acts1_step2);
                }
                _ => {}
            }
        }
        // eng1 replied UDP DISCO Pong to addr2 -> deliver to eng2!
        let mut acts2_step2 = Vec::new();
        for act in acts1_step2 {
            if let MagicsockAction::SendUdp { dst, data } = act {
                if dst == addr2 {
                    eng2.handle_udp_datagram(addr1, &data, now, &mut acts2_step2);
                }
            }
        }

        assert_eq!(eng2.peer_statuses(None, now)[0].active_path, "direct");

        // Interface handoff immediately drops direct trust back to DERP!
        eng2.on_interface_handoff();
        assert_eq!(eng2.peer_statuses(None, now)[0].active_path, "derp");
        let _ = MapResponseWire::default();
    }

    #[tokio::test]
    async fn diagnostic_ping_shares_waiter_across_multiple_candidates_and_derp_fallback() {
        let sk1 = StaticSecret::from([0x31; 32]);
        let pk1 = PublicKey::from(&sk1).to_bytes();
        let dsk1 = StaticSecret::from([0x32; 32]);
        let dpk1 = PublicKey::from(&dsk1).to_bytes();

        let sk2 = StaticSecret::from([0x41; 32]);
        let pk2 = PublicKey::from(&sk2).to_bytes();
        let dsk2 = StaticSecret::from([0x42; 32]);
        let dpk2 = PublicKey::from(&dsk2).to_bytes();

        let dead_ep: SocketAddr = "198.51.100.10:41641".parse().unwrap();
        let live_ep: SocketAddr = "127.0.0.1:41642".parse().unwrap();
        let addr1: SocketAddr = "127.0.0.1:41640".parse().unwrap();
        let now = Instant::now();

        let peer_wire =
            |id: i64, name: &str, v4: &str, pk: [u8; 32], dpk: [u8; 32], eps: Vec<SocketAddr>| {
                NodeWire {
                    id,
                    name: format!("{name}.tailnet.example."),
                    key: format_prefixed_key(KEY_PREFIX_NODE, &pk),
                    disco_key: Some(format_prefixed_key(KEY_PREFIX_DISCO, &dpk)),
                    addresses: vec![format!("{v4}/32").parse().unwrap()],
                    endpoints: eps,
                    home_derp: Some(7),
                    online: Some(true),
                    ..NodeWire::default()
                }
            };

        let mut nm1 = NetmapState {
            self_node: Some(peer_wire(1, "n1", "100.64.0.1", pk1, dpk1, vec![addr1])),
            ..NetmapState::default()
        };
        nm1.peers.insert(
            2,
            peer_wire(2, "n2", "100.64.0.2", pk2, dpk2, vec![dead_ep, live_ep]),
        );

        let mut nm2 = NetmapState {
            self_node: Some(peer_wire(
                2,
                "n2",
                "100.64.0.2",
                pk2,
                dpk2,
                vec![dead_ep, live_ep],
            )),
            ..NetmapState::default()
        };
        nm2.peers
            .insert(1, peer_wire(1, "n1", "100.64.0.1", pk1, dpk1, vec![addr1]));

        let mut eng1 = MagicsockEngine::new(sk1, dsk1, true);
        let mut eng2 = MagicsockEngine::new(sk2, dsk2, true);
        eng1.sync_netmap(&nm1);
        eng2.sync_netmap(&nm2);

        // Case 1: Candidate #1 (dead_ep) drops packet, Candidate #2 (live_ep) answers Pong.
        let mut acts = Vec::new();
        let rx = eng1
            .initiate_diagnostic_ping("n2", &[addr1], now, &mut acts)
            .unwrap();
        // Expect 2 direct UDP pings + 2 DERP frames (CallMeMaybe + DERP fallback Ping).
        assert_eq!(
            acts.iter()
                .filter(|a| matches!(a, MagicsockAction::SendUdp { .. }))
                .count(),
            2
        );
        assert_eq!(
            acts.iter()
                .filter(|a| matches!(a, MagicsockAction::SendDerp { .. }))
                .count(),
            2
        );

        let mut acts2 = Vec::new();
        for act in acts {
            if let MagicsockAction::SendUdp { dst, data } = act {
                if dst == live_ep {
                    // Drop `dead_ep`, deliver only `live_ep`!
                    eng2.handle_udp_datagram(addr1, &data, now, &mut acts2);
                }
            }
        }
        let mut acts1_reply = Vec::new();
        for act in acts2 {
            if let MagicsockAction::SendUdp { dst, data } = act {
                if dst == addr1 {
                    eng1.handle_udp_datagram(
                        live_ep,
                        &data,
                        now + Duration::from_millis(2),
                        &mut acts1_reply,
                    );
                }
            }
        }
        let res = rx
            .await
            .expect("second UDP candidate Pong must resolve shared waiter");
        assert_eq!(res.path, "direct");
        assert_eq!(res.endpoint, live_ep.to_string());

        // Case 2: Both direct UDP candidates drop packets, DERP fallback answers Pong!
        let mut acts_d = Vec::new();
        let rx_derp = eng1
            .initiate_diagnostic_ping("n2", &[addr1], now, &mut acts_d)
            .unwrap();
        let mut acts2_d = Vec::new();
        for act in acts_d {
            if let MagicsockAction::SendDerp {
                region_id, data, ..
            } = act
            {
                eng2.handle_derp_packet(region_id, pk1, &data, now, &mut acts2_d);
            }
        }
        let mut acts1_d_reply = Vec::new();
        for act in acts2_d {
            if let MagicsockAction::SendDerp {
                region_id, data, ..
            } = act
            {
                eng1.handle_derp_packet(
                    region_id,
                    pk2,
                    &data,
                    now + Duration::from_millis(4),
                    &mut acts1_d_reply,
                );
            }
        }
        let res_derp = rx_derp
            .await
            .expect("DERP fallback Pong must resolve shared waiter");
        assert_eq!(res_derp.path, "derp");
        assert_eq!(res_derp.endpoint, "derp-7");
    }

    #[test]
    fn active_tx_blackhole_mirrors_during_1s_probe_and_fails_over_in_2s_without_false_positive() {
        let sk1 = StaticSecret::from([0x51; 32]);
        let pk1 = PublicKey::from(&sk1).to_bytes();
        let dsk1 = StaticSecret::from([0x52; 32]);
        let dpk1 = PublicKey::from(&dsk1).to_bytes();

        let sk2 = StaticSecret::from([0x61; 32]);
        let pk2 = PublicKey::from(&sk2).to_bytes();
        let dsk2 = StaticSecret::from([0x62; 32]);
        let dpk2 = PublicKey::from(&dsk2).to_bytes();

        let addr1: SocketAddr = "127.0.0.1:42641".parse().unwrap();
        let addr2: SocketAddr = "127.0.0.1:42642".parse().unwrap();
        let t0 = Instant::now();

        let make_node =
            |id: i64, name: &str, v4: &str, pk: [u8; 32], dpk: [u8; 32], ep: SocketAddr| NodeWire {
                id,
                name: format!("{name}.tailnet.example."),
                key: format_prefixed_key(KEY_PREFIX_NODE, &pk),
                disco_key: Some(format_prefixed_key(KEY_PREFIX_DISCO, &dpk)),
                addresses: vec![format!("{v4}/32").parse().unwrap()],
                endpoints: vec![ep],
                home_derp: Some(9),
                online: Some(true),
                ..NodeWire::default()
            };

        let mut nm1 = NetmapState {
            self_node: Some(make_node(1, "n1", "100.64.0.1", pk1, dpk1, addr1)),
            ..NetmapState::default()
        };
        nm1.peers
            .insert(2, make_node(2, "n2", "100.64.0.2", pk2, dpk2, addr2));

        let mut nm2 = NetmapState {
            self_node: Some(make_node(2, "n2", "100.64.0.2", pk2, dpk2, addr2)),
            ..NetmapState::default()
        };
        nm2.peers
            .insert(1, make_node(1, "n1", "100.64.0.1", pk1, dpk1, addr1));

        let mut eng1 = MagicsockEngine::new(sk1, dsk1, true);
        let mut eng2 = MagicsockEngine::new(sk2, dsk2, true);
        eng1.sync_netmap(&nm1);
        eng2.sync_netmap(&nm2);

        // Upgrade eng1 -> eng2 to direct UDP first.
        let inner = [
            0x45, 0x00, 0x00, 0x1c, 0, 0, 0, 0, 64, 17, 0, 0, 100, 64, 0, 1, 100, 64, 0, 2, 0x10,
            0x00, 0x20, 0x00, 0x00, 0x08, 0, 0,
        ];
        let mut acts1 = Vec::new();
        eng1.encapsulate_to_peer(2, &inner, &[addr1], t0, &mut acts1);
        let mut acts2 = Vec::new();
        for act in acts1 {
            if let MagicsockAction::SendDerp {
                region_id, data, ..
            } = act
            {
                eng2.handle_derp_packet(region_id, pk1, &data, t0, &mut acts2);
            }
        }
        let mut acts1_b = Vec::new();
        for act in acts2 {
            match act {
                MagicsockAction::SendUdp { dst, data } if dst == addr1 => {
                    eng1.handle_udp_datagram(addr2, &data, t0, &mut acts1_b);
                }
                MagicsockAction::SendDerp {
                    region_id, data, ..
                } => {
                    eng1.handle_derp_packet(region_id, pk2, &data, t0, &mut acts1_b);
                }
                _ => {}
            }
        }
        let mut acts2_b = Vec::new();
        for act in acts1_b {
            if let MagicsockAction::SendUdp { dst, data } = act {
                if dst == addr2 {
                    eng2.handle_udp_datagram(addr1, &data, t0, &mut acts2_b);
                }
            }
        }
        // Complete initial DISCO Ping from eng1 -> eng2 so eng1 has trusted direct path.
        let mut ping_acts = Vec::new();
        let _ = eng1.initiate_diagnostic_ping("n2", &[addr1], t0, &mut ping_acts);
        let mut pong_acts = Vec::new();
        for act in ping_acts {
            if let MagicsockAction::SendUdp { dst, data } = act {
                if dst == addr2 {
                    eng2.handle_udp_datagram(addr1, &data, t0, &mut pong_acts);
                }
            }
        }
        let mut ignore = Vec::new();
        for act in pong_acts {
            if let MagicsockAction::SendUdp { dst, data } = act {
                if dst == addr1 {
                    eng1.handle_udp_datagram(addr2, &data, t0, &mut ignore);
                }
            }
        }
        assert_eq!(eng1.peer_statuses(None, t0)[0].active_path, "direct");

        // Subcase A: One-way UDP stream where peer sends zero WG packets back,
        // but answers the t+1.1s verification DISCO Ping -> stays on "direct"!
        let mut tx_acts = Vec::new();
        eng1.encapsulate_to_peer(
            2,
            &inner,
            &[addr1],
            t0 + Duration::from_millis(100),
            &mut tx_acts,
        );
        assert!(eng1.has_pending_blackhole_check(t0 + Duration::from_millis(200)));
        tx_acts.clear();
        let t_probe = t0 + Duration::from_millis(1150);
        eng1.tick_blackhole_checks(t_probe, &mut tx_acts);
        // Verification DISCO Ping emitted to addr2; deliver & return Pong!
        let mut pongs = Vec::new();
        for act in tx_acts {
            if let MagicsockAction::SendUdp { dst, data } = act {
                if dst == addr2 && is_disco_packet(&data) {
                    eng2.handle_udp_datagram(addr1, &data, t_probe, &mut pongs);
                }
            }
        }
        assert!(
            !pongs.is_empty(),
            "expected active-silence DISCO probe at ~1.05s"
        );
        for act in pongs {
            if let MagicsockAction::SendUdp { dst, data } = act {
                if dst == addr1 {
                    eng1.handle_udp_datagram(
                        addr2,
                        &data,
                        t_probe + Duration::from_millis(5),
                        &mut ignore,
                    );
                }
            }
        }
        assert!(!eng1.has_pending_blackhole_check(t_probe + Duration::from_millis(10)));
        assert_eq!(
            eng1.peer_statuses(None, t_probe + Duration::from_millis(1100))[0].active_path,
            "direct",
            "one-way UDP stream with live DISCO Pong must not falsely fail over"
        );

        // Subcase B: Firewall drops ALL UDP starting at t_bh:
        // - At t_bh + 1.05s, verification DISCO Ping fires AND in-flight retries
        //   dual-mirror onto DERP immediately (recovering ~1s).
        // - At t_bh + 2.10s (1.05s after unanswered probe), direct trust is
        //   revoked completely -> pure DERP!
        let t_bh = t0 + Duration::from_secs(3);
        let mut bh_acts = Vec::new();
        eng1.encapsulate_to_peer(2, &inner, &[addr1], t_bh, &mut bh_acts);
        assert!(bh_acts
            .iter()
            .any(|a| matches!(a, MagicsockAction::SendUdp { .. })));
        bh_acts.clear();

        let t_suspect = t_bh + Duration::from_millis(1050);
        eng1.encapsulate_to_peer(2, &inner, &[addr1], t_suspect, &mut bh_acts);
        assert!(
            bh_acts
                .iter()
                .any(|a| matches!(a, MagicsockAction::SendUdp { .. })),
            "suspect window keeps probing direct UDP"
        );
        assert!(
            bh_acts
                .iter()
                .any(|a| matches!(a, MagicsockAction::SendDerp { .. })),
            "suspect window mirrors retry packet onto DERP at ~1.0s"
        );
        bh_acts.clear();

        // At t_bh + 2.1s (1.05s after unanswered probe), direct trust is revoked -> DERP!
        let t_revoked = t_bh + Duration::from_millis(2100);
        eng1.tick_blackhole_checks(t_revoked, &mut bh_acts);
        assert_eq!(
            eng1.peer_statuses(None, t_revoked)[0].active_path,
            "derp",
            "blackholed direct UDP must fail over to DERP in ~2.0s"
        );
        eng1.encapsulate_to_peer(
            2,
            &inner,
            &[addr1],
            t_bh + Duration::from_millis(2150),
            &mut bh_acts,
        );
        assert!(
            bh_acts.iter().all(|a| {
                !matches!(a, MagicsockAction::SendUdp { data, .. } if !is_disco_packet(data))
            }),
            "post-failover WireGuard data must route exclusively over DERP"
        );
        assert!(
            bh_acts
                .iter()
                .any(|a| matches!(a, MagicsockAction::SendDerp { .. })),
            "post-failover data must route over DERP immediately"
        );
    }
}
