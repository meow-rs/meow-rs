//! `Magicsock` single-socket O(1) demultiplexer (STUN -> DISCO `"TS💬"` ->
//! multi-peer `meow-wireguard`), DISCO hole-punching state machine, in-band
//! TSMP `DiscoKeyAdvertisement` fast blackhole signaling, and local endpoint
//! hygiene filter.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use ipnet::IpNet;
use meow_common::{is_tailscale_virtual_ip, TailscalePeerStatus, TailscalePingResult};
use meow_wireguard::noise::handshake::parse_handshake_anon;
use meow_wireguard::noise::rate_limiter::RateLimiter;
use meow_wireguard::noise::{Packet, Tunn, TunnResult, DATA_OVERHEAD_SZ, DATA_PAYLOAD_OFF};
use meow_wireguard::x25519::{PublicKey, StaticSecret};
use meow_wireguard::{CryptoJob, CryptoPool, TxCryptoJob};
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

/// Tailscale Message Protocol (`ipproto.TSMP = 99`) carried inside WireGuard
/// tunnels for low-latency peer signaling (`CapVer >= 145`).
pub const IPPROTO_TSMP: u8 = 99;
/// TSMP `DiscoKeyAdvertisement` type byte (`'a'`, followed by 32 raw `DiscoKey`
/// bytes), instructing the remote peer's `magicsock` to rotate our active
/// `DiscoKey` and immediately clear its `6.5s` `trustUDPAddrDuration` timer.
pub const TSMP_TYPE_DISCO_ADVERTISEMENT: u8 = b'a';
const TSMP_DISCO_ADV_PAYLOAD_LEN: usize = 1 + 32;

pub const ENDPOINT_TYPE_LOCAL: i32 = 1;
pub const ENDPOINT_TYPE_STUN: i32 = 2;

/// Matches official Tailscale `magicsock`'s `trustUDPAddrDuration = 6.5s`
/// (`1.5s` grace past the `5s` DISCO heartbeat).
const DIRECT_PATH_TRUST_DURATION: Duration = Duration::from_millis(6500);
const DISCO_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
/// When packets are actively transmitted over direct UDP without any inbound
/// UDP packet arriving for this window, fire an immediate verification DISCO
/// Ping to `best_addr`.
const BLACKHOLE_TX_SILENCE_PROBE_AFTER: Duration = Duration::from_millis(500);
/// If the verification DISCO Ping receives neither a Pong nor any verified WG
/// UDP packet within this grace window (`0.5s + 0.6s = 1.1s` total silence
/// under active TX; `600ms` > 2x trans-oceanic RTT to avoid false positives on
/// one-way UDP streams), revoke direct trust, rotate our `DiscoKey`, and signal
/// the peer over DERP via TSMP + control-plane `MapRequest`.
const BLACKHOLE_PROBE_GRACE: Duration = Duration::from_millis(600);
/// Brief settle window after transmitting `TSMPDiscoKeyAdvertisement` over DERP
/// before replaying the last unseen WireGuard frame (`counter = M - 1`), so an
/// unmodified `tailscaled` peer finishes clearing `trustBestAddrUntil` on its
/// async eventbus before generating its reply packet.
const DERP_TSMP_SETTLE_DELAY: Duration = Duration::from_millis(30);
/// Minimum interval between local `DiscoKey` rotations so simultaneous
/// multi-peer blackholes on a dead local interface coalesce into one rotation.
const DISCO_ROTATE_MIN_INTERVAL: Duration = Duration::from_millis(500);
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
    if extra_excluded.iter().any(|net| net.contains(&canonical)) {
        return false;
    }
    if canonical.is_loopback() {
        return allow_loopback;
    }
    if is_tailscale_virtual_ip(canonical) {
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
    // When same-host loopback endpoints are enabled, advertise `lo0` first so
    // peers prefer true kernel loopback over host-local NIC/bridge aliases
    // (on macOS XNU, sending to a local `en0`/`bridge` IP routes back through
    // interface policy hooks at ~4x lower throughput than `127.0.0.1`).
    if allow_loopback {
        if let Some(p4) = port_v4.filter(|&p| p > 0) {
            let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
            if is_clean_underlay_ip(ip, true, extra_excluded) {
                let sa = SocketAddr::new(ip, p4);
                if seen.insert(sa) {
                    out.push((sa, ENDPOINT_TYPE_LOCAL));
                }
            }
        }
        if let Some(p6) = port_v6.filter(|&p| p > 0) {
            let ip = IpAddr::V6(Ipv6Addr::LOCALHOST);
            if is_clean_underlay_ip(ip, true, extra_excluded) {
                let sa = SocketAddr::new(ip, p6);
                if seen.insert(sa) {
                    out.push((sa, ENDPOINT_TYPE_LOCAL));
                }
            }
        }
    }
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

fn ipv4_header_checksum(hdr: &[u8; 20]) -> u16 {
    let mut sum = 0u32;
    for chunk in hdr.as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build an IPv4 TSMP `DiscoKeyAdvertisement` inner WireGuard packet (`53` B).
#[must_use]
pub fn build_tsmp_disco_advertisement_v4(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    disco_pub: &[u8; 32],
) -> [u8; 20 + TSMP_DISCO_ADV_PAYLOAD_LEN] {
    let total_len = (20 + TSMP_DISCO_ADV_PAYLOAD_LEN) as u16;
    let mut hdr = [0u8; 20];
    hdr[0] = 0x45;
    hdr[2..4].copy_from_slice(&total_len.to_be_bytes());
    hdr[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    hdr[8] = 64;
    hdr[9] = IPPROTO_TSMP;
    hdr[12..16].copy_from_slice(&src.octets());
    hdr[16..20].copy_from_slice(&dst.octets());
    let csum = ipv4_header_checksum(&hdr);
    hdr[10..12].copy_from_slice(&csum.to_be_bytes());

    let mut pkt = [0u8; 20 + TSMP_DISCO_ADV_PAYLOAD_LEN];
    pkt[0..20].copy_from_slice(&hdr);
    pkt[20] = TSMP_TYPE_DISCO_ADVERTISEMENT;
    pkt[21..53].copy_from_slice(disco_pub);
    pkt
}

/// Build an IPv6 TSMP `DiscoKeyAdvertisement` inner WireGuard packet (`73` B).
#[must_use]
pub fn build_tsmp_disco_advertisement_v6(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    disco_pub: &[u8; 32],
) -> [u8; 40 + TSMP_DISCO_ADV_PAYLOAD_LEN] {
    let payload_len = TSMP_DISCO_ADV_PAYLOAD_LEN as u16;
    let mut pkt = [0u8; 40 + TSMP_DISCO_ADV_PAYLOAD_LEN];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&payload_len.to_be_bytes());
    pkt[6] = IPPROTO_TSMP;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    pkt[40] = TSMP_TYPE_DISCO_ADVERTISEMENT;
    pkt[41..73].copy_from_slice(disco_pub);
    pkt
}

fn extract_tsmp_payload(inner: &[u8]) -> Option<&[u8]> {
    let first = *inner.first()?;
    match first >> 4 {
        4 => {
            if inner.len() < 20 {
                return None;
            }
            let ihl = usize::from(first & 0x0f) * 4;
            if ihl < 20 || inner.len() < ihl {
                return None;
            }
            let frag = u16::from_be_bytes([inner[6], inner[7]]);
            if (frag & 0x3fff) != 0 {
                return None;
            }
            let total_len = usize::from(u16::from_be_bytes([inner[2], inner[3]]));
            if total_len < ihl || total_len > inner.len() || inner[9] != IPPROTO_TSMP {
                return None;
            }
            Some(&inner[ihl..total_len])
        }
        6 => {
            if inner.len() < 40 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([inner[4], inner[5]]));
            if 40 + payload_len > inner.len() || inner[6] != IPPROTO_TSMP {
                return None;
            }
            Some(&inner[40..40 + payload_len])
        }
        _ => None,
    }
}

/// Returns `true` when `inner` is an unfragmented IPv4/IPv6 TSMP packet
/// (`IPProto == 99`) that must be terminated by `MagicsockEngine` rather than
/// delivered to the userspace L3/L4 TCP/UDP stack.
#[must_use]
pub fn is_tsmp_packet(inner: &[u8]) -> bool {
    extract_tsmp_payload(inner).is_some()
}

/// Parse a 32-byte non-zero `DiscoKey` from an inner IPv4/IPv6 TSMP
/// `DiscoKeyAdvertisement` packet (`'a'` + 32-byte public key).
#[must_use]
pub fn parse_tsmp_disco_advertisement(inner: &[u8]) -> Option<[u8; 32]> {
    let payload = extract_tsmp_payload(inner)?;
    if payload.len() < TSMP_DISCO_ADV_PAYLOAD_LEN || payload[0] != TSMP_TYPE_DISCO_ADVERTISEMENT {
        return None;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&payload[1..33]);
    (key != [0u8; 32]).then_some(key)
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
    DiscoKeyRotated {
        disco_pub: [u8; 32],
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

const WIRE_SCRATCH_LEN: usize = 2048;
const WIRE_POOL_CAP: usize = 128;
/// Total batch byte threshold below which AEAD runs inline on the actor thread
/// (e.g. pure TCP ACK trains of 84–96 B frames) to skip cross-thread `futex`
/// wakeups and per-worker chunk allocations.
const INLINE_CRYPTO_MAX_BYTES: usize = 12 * 1024;

#[derive(Clone, Copy)]
struct RxBatchCtx {
    slot: usize,
    udp_src: Option<SocketAddr>,
    derp_src: Option<(u16, [u8; 32])>,
}

struct PeerSlot {
    slot: usize,
    node_id: i64,
    hostname: String,
    dns_name: String,
    identity: SmolStr,
    ips: Vec<IpAddr>,
    primary_v4: Option<Ipv4Addr>,
    primary_v6: Option<Ipv6Addr>,
    allowed_src_nets: Vec<IpNet>,
    primary_routes: Vec<String>,
    exit_node_option: bool,
    online: Option<bool>,

    node_pub: [u8; 32],
    control_disco_pub: Option<[u8; 32]>,
    tsmp_disco_pub: Option<[u8; 32]>,
    disco_pub: Option<[u8; 32]>,
    disco_box: Option<PrecomputedBox>,
    prev_disco_box: Option<PrecomputedBox>,
    derp_region: u16,

    candidates: HashSet<SocketAddr>,
    best_addr: Option<SocketAddr>,
    trust_best_addr_until: Option<Instant>,
    unacked_direct_tx_since: Option<Instant>,
    blackhole_probe_sent_at: Option<Instant>,
    last_unacked_wire: Option<Bytes>,
    pending_derp_replay: Option<(Instant, Bytes)>,
    last_rtt: Option<Duration>,
    last_call_me_maybe: Option<Instant>,
    last_disco_ping: Option<Instant>,
    last_data_activity: Option<Instant>,
    last_tx_check_gen: u64,
    last_tx_disco_gen: u64,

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
        self.last_unacked_wire = None;
        self.pending_derp_replay = None;
    }

    fn note_direct_udp_rx(&mut self, addr: SocketAddr, allow_loopback: bool, now: Instant) {
        let adopt = match self.best_addr {
            None => true,
            Some(cur) if cur == addr => true,
            Some(cur) => allow_loopback && !cur.ip().is_loopback() && addr.ip().is_loopback(),
        };
        if adopt {
            if self.best_addr != Some(addr) {
                self.best_addr = Some(addr);
                self.last_rtt = None;
            }
            self.note_direct_rx_alive(now);
        }
    }

    fn clear_direct_trust(&mut self) {
        self.trust_best_addr_until = None;
        self.unacked_direct_tx_since = None;
        self.blackhole_probe_sent_at = None;
        self.last_unacked_wire = None;
        self.pending_derp_replay = None;
    }

    #[inline]
    fn allows_src_ip(&self, src_ip: IpAddr) -> bool {
        let canonical = src_ip.to_canonical();
        match canonical {
            IpAddr::V4(v4) if self.primary_v4 == Some(v4) => return true,
            IpAddr::V6(v6) if self.primary_v6 == Some(v6) => return true,
            _ => {}
        }
        self.allowed_src_nets
            .iter()
            .any(|net| net.contains(&canonical))
    }
}

/// Core sans-IO `Magicsock` engine coordinating STUN, DISCO direct-path
/// upgrades/fallbacks, TSMP blackhole key-rotation signaling, and lazy
/// multi-peer `meow-wireguard` sessions.
pub struct MagicsockEngine {
    node_secret: StaticSecret,
    node_pub: PublicKey,
    node_pub_bytes: [u8; 32],
    disco_secret: StaticSecret,
    disco_pub_bytes: [u8; 32],
    prev_disco_secret: Option<StaticSecret>,
    last_disco_rotation: Option<Instant>,
    self_v4: Option<Ipv4Addr>,
    self_v6: Option<Ipv6Addr>,
    limiter: Arc<RateLimiter>,
    allow_loopback_endpoints: bool,

    slots: Vec<Option<PeerSlot>>,
    free_slots: Vec<usize>,
    by_node_id: HashMap<i64, usize>,
    by_node_pub: HashMap<[u8; 32], usize>,
    by_disco_pub: HashMap<[u8; 32], usize>,
    last_tx_node_slot: Option<(i64, usize)>,

    pending_pings: HashMap<[u8; 12], PendingPing>,
    pending_stuns: HashMap<[u8; 12], (SocketAddr, Instant)>,
    crypto_scratch: Vec<u8>,
    rx_buf_pool: Vec<Vec<u8>>,
    wire_scratch_pool: Vec<Vec<u8>>,
    rx_jobs: Vec<CryptoJob>,
    rx_ctxs: Vec<RxBatchCtx>,
    tx_jobs: Vec<TxCryptoJob>,
    tx_batch_gen: u64,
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
            prev_disco_secret: None,
            last_disco_rotation: None,
            self_v4: None,
            self_v6: None,
            limiter,
            allow_loopback_endpoints,
            slots: Vec::new(),
            free_slots: Vec::new(),
            by_node_id: HashMap::new(),
            by_node_pub: HashMap::new(),
            by_disco_pub: HashMap::new(),
            last_tx_node_slot: None,
            pending_pings: HashMap::new(),
            pending_stuns: HashMap::new(),
            crypto_scratch: vec![0u8; 65536 + 64],
            rx_buf_pool: Vec::new(),
            wire_scratch_pool: Vec::new(),
            rx_jobs: Vec::new(),
            rx_ctxs: Vec::new(),
            tx_jobs: Vec::new(),
            tx_batch_gen: 0,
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
    /// established WireGuard sessions, TSMP-advertised `DiscoKey`s, and direct
    /// DISCO paths for unchanged keys.
    pub fn sync_netmap(&mut self, netmap: &NetmapState) {
        self.last_tx_node_slot = None;
        self.self_v4 = None;
        self.self_v6 = None;
        if let Some(me) = &netmap.self_node {
            for prefix in &me.addresses {
                match prefix.addr().to_canonical() {
                    IpAddr::V4(v4) if self.self_v4.is_none() => self.self_v4 = Some(v4),
                    IpAddr::V6(v6) if self.self_v6.is_none() => self.self_v6 = Some(v6),
                    _ => {}
                }
            }
        }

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
            let wire_disco = wire
                .disco_key
                .as_deref()
                .and_then(|s| parse_prefixed_key(s, KEY_PREFIX_DISCO).ok().flatten());

            if let Some(&slot) = self.by_node_id.get(&node_id) {
                let mut control_disco_changed = false;
                if let Some(peer) = self.slots[slot].as_mut() {
                    if peer.node_pub != node_pub {
                        self.by_node_pub.remove(&peer.node_pub);
                        peer.node_pub = node_pub;
                        peer.tunn = None;
                        peer.clear_direct_trust();
                        self.by_node_pub.insert(node_pub, slot);
                    }
                    if peer.control_disco_pub != wire_disco {
                        peer.control_disco_pub = wire_disco;
                        peer.tsmp_disco_pub = None;
                        control_disco_changed = true;
                    }
                    update_peer_metadata(peer, wire, self.allow_loopback_endpoints);
                }
                // Only update the active `disco_pub` when the control-plane key
                // itself changed (`wire_disco != control_disco_pub`), so a stale
                // netmap rebuild never reverts a newer TSMP key, and a delayed
                // `PeersChangedPatch` matching the already-active TSMP key is a
                // no-op that does not double-clear direct trust.
                if control_disco_changed {
                    self.set_peer_active_disco_key(slot, wire_disco, true);
                }
            } else {
                let Some(slot) = self.alloc_slot() else {
                    continue;
                };
                let disco_box = wire_disco.map(|dp| PrecomputedBox::new(&dp, &self.disco_secret));
                let prev_disco_box = wire_disco.and_then(|dp| {
                    self.prev_disco_secret
                        .as_ref()
                        .map(|prev| PrecomputedBox::new(&dp, prev))
                });
                let mut peer = PeerSlot {
                    slot,
                    node_id,
                    hostname: String::new(),
                    dns_name: String::new(),
                    identity: SmolStr::default(),
                    ips: Vec::new(),
                    primary_v4: None,
                    primary_v6: None,
                    allowed_src_nets: Vec::new(),
                    primary_routes: Vec::new(),
                    exit_node_option: false,
                    online: None,
                    node_pub,
                    control_disco_pub: wire_disco,
                    tsmp_disco_pub: None,
                    disco_pub: wire_disco,
                    disco_box,
                    prev_disco_box,
                    derp_region: 0,
                    candidates: HashSet::new(),
                    best_addr: None,
                    trust_best_addr_until: None,
                    unacked_direct_tx_since: None,
                    blackhole_probe_sent_at: None,
                    last_unacked_wire: None,
                    pending_derp_replay: None,
                    last_rtt: None,
                    last_call_me_maybe: None,
                    last_disco_ping: None,
                    last_data_activity: None,
                    last_tx_check_gen: 0,
                    last_tx_disco_gen: 0,
                    tunn: None,
                    rx_bytes: 0,
                    tx_bytes: 0,
                };
                update_peer_metadata(&mut peer, wire, self.allow_loopback_endpoints);
                self.by_node_id.insert(node_id, slot);
                self.by_node_pub.insert(node_pub, slot);
                if let Some(dp) = wire_disco {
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
            peer.clear_direct_trust();
            peer.last_call_me_maybe = None;
            peer.last_disco_ping = None;
        }
        self.pending_stuns.clear();
    }

    /// Returns the earliest [`Instant`] at which an active direct-UDP blackhole
    /// probe, failover grace expiry, or post-TSMP DERP packet replay requires
    /// servicing.
    #[must_use]
    pub fn next_blackhole_deadline(&self, now: Instant) -> Option<Instant> {
        let mut earliest: Option<Instant> = None;
        let mut consider = |t: Instant| {
            earliest = Some(earliest.map_or(t, |cur| cur.min(t)));
        };
        for p in self.slots.iter().flatten() {
            if let Some((due_at, _)) = &p.pending_derp_replay {
                consider(*due_at);
            }
            if p.has_trusted_direct_path(now).is_some() {
                if let Some(probe_at) = p.blackhole_probe_sent_at {
                    consider(probe_at + BLACKHOLE_PROBE_GRACE);
                } else if let Some(tx_since) = p.unacked_direct_tx_since {
                    consider(tx_since + BLACKHOLE_TX_SILENCE_PROBE_AFTER);
                }
            }
        }
        earliest
    }

    /// Returns `true` when at least one peer has an active direct-UDP silence
    /// timer, in-flight blackhole verification probe, or queued post-TSMP DERP
    /// replay packet.
    #[must_use]
    pub fn has_pending_blackhole_check(&self, now: Instant) -> bool {
        self.next_blackhole_deadline(now).is_some()
    }

    /// Fast-path blackhole probe, TSMP key-rotation failover, and post-TSMP DERP
    /// replay check invoked when [`Self::next_blackhole_deadline`] comes due.
    pub fn tick_blackhole_checks(
        &mut self,
        local_endpoints: &[SocketAddr],
        now: Instant,
        actions: &mut Vec<MagicsockAction>,
    ) {
        let slot_count = self.slots.len();
        for slot in 0..slot_count {
            self.check_active_direct_blackhole(slot, local_endpoints, now, actions);
        }
    }

    pub fn start_stun_probe(&mut self, server: SocketAddr, now: Instant) -> [u8; 20] {
        let tx_id: [u8; 12] = rand::random();
        self.pending_stuns.insert(tx_id, (server, now));
        build_stun_binding_request(tx_id)
    }

    #[inline]
    fn resolve_peer_slot(&mut self, node_id: i64) -> Option<usize> {
        if let Some((cached_id, cached_slot)) = self.last_tx_node_slot {
            if cached_id == node_id {
                return Some(cached_slot);
            }
        }
        let &slot = self.by_node_id.get(&node_id)?;
        self.last_tx_node_slot = Some((node_id, slot));
        Some(slot)
    }

    fn take_wire_scratch(&mut self, min_len: usize) -> Vec<u8> {
        let target_len = min_len.max(WIRE_SCRATCH_LEN);
        if target_len <= WIRE_SCRATCH_LEN {
            if let Some(mut buf) = self.wire_scratch_pool.pop() {
                buf.resize(WIRE_SCRATCH_LEN, 0);
                return buf;
            }
        }
        vec![0u8; target_len]
    }

    fn return_wire_scratch(&mut self, mut buf: Vec<u8>) {
        if self.wire_scratch_pool.len() < WIRE_POOL_CAP
            && (WIRE_SCRATCH_LEN..=4096).contains(&buf.capacity())
        {
            buf.clear();
            self.wire_scratch_pool.push(buf);
        }
    }

    fn take_rx_wire_buf(&mut self, pkt: Bytes) -> Vec<u8> {
        let len = pkt.len();
        if len >= 4 && pkt[1..4] == [0, 0, 0] {
            match pkt.try_into_mut() {
                Ok(bm) => return Vec::<u8>::from(bm),
                Err(shared) => {
                    let mut buf = self
                        .rx_buf_pool
                        .pop()
                        .unwrap_or_else(|| Vec::with_capacity(len.max(WIRE_SCRATCH_LEN)));
                    buf.clear();
                    buf.extend_from_slice(&shared);
                    return buf;
                }
            }
        }
        let mut buf = self
            .rx_buf_pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(len.max(WIRE_SCRATCH_LEN)));
        buf.clear();
        buf.extend_from_slice(&pkt);
        if buf.len() >= 4 {
            buf[1..4].fill(0);
        }
        buf
    }

    fn return_rx_wire_buf(&mut self, mut buf: Vec<u8>) {
        if self.rx_buf_pool.len() < WIRE_POOL_CAP && buf.capacity() <= 4096 {
            buf.clear();
            self.rx_buf_pool.push(buf);
        }
    }

    /// Start a new vectorized TX batch generation so per-peer blackhole and
    /// DISCO triggers run at most once per peer across the batch.
    #[inline]
    pub fn begin_tx_batch(&mut self) {
        self.tx_batch_gen = self.tx_batch_gen.wrapping_add(1);
        if self.tx_batch_gen == 0 {
            self.tx_batch_gen = 1;
        }
    }

    /// Stage an owned inner IP packet for parallel multi-core AEAD sealing
    /// through [`CryptoPool`], falling back seamlessly to serial
    /// [`Self::encapsulate_to_peer`] when the peer session is not yet up.
    pub fn stage_tx_to_peer(
        &mut self,
        node_id: i64,
        inner_pkt: Vec<u8>,
        local_endpoints: &[SocketAddr],
        now: Instant,
        actions: &mut Vec<MagicsockAction>,
        mut return_inner: impl FnMut(Vec<u8>),
    ) {
        let Some(slot) = self.resolve_peer_slot(node_id) else {
            return_inner(inner_pkt);
            return;
        };
        let batch_gen = self.tx_batch_gen;
        if batch_gen == 0
            || self.slots[slot]
                .as_ref()
                .is_some_and(|p| p.last_tx_check_gen != batch_gen)
        {
            if let Some(peer) = self.slots[slot].as_mut() {
                peer.last_tx_check_gen = batch_gen;
            }
            self.check_active_direct_blackhole(slot, local_endpoints, now, actions);
        }

        if self.slots[slot].as_ref().is_some_and(|p| p.tunn.is_none()) {
            self.ensure_tunn(slot);
        }

        let reserved = self.slots[slot]
            .as_ref()
            .and_then(|p| p.tunn.as_deref())
            .and_then(Tunn::current_session_handle)
            .and_then(|handle| {
                handle
                    .reserve_tx_counters(1)
                    .map(|counter| (handle, counter))
            });

        if let Some((handle, counter)) = reserved {
            let wire = self.take_wire_scratch(inner_pkt.len() + DATA_OVERHEAD_SZ);
            self.tx_jobs
                .push(TxCryptoJob::new(inner_pkt, wire, counter, handle, slot));
            return;
        }

        // Cold session or counter limit: flush any already-staged jobs first
        // so per-peer packet ordering stays strictly FIFO.
        self.flush_tx_crypto_jobs(local_endpoints, now, actions, &mut return_inner);
        self.encapsulate_to_peer(node_id, &inner_pkt, local_endpoints, now, actions);
        return_inner(inner_pkt);
    }

    /// Seal all staged [`TxCryptoJob`]s in parallel via [`CryptoPool`] and emit
    /// wire actions in exact arrival order.
    pub fn flush_tx_crypto_jobs(
        &mut self,
        local_endpoints: &[SocketAddr],
        now: Instant,
        actions: &mut Vec<MagicsockAction>,
        mut return_inner: impl FnMut(Vec<u8>),
    ) {
        if self.tx_jobs.is_empty() {
            return;
        }
        let mut jobs = std::mem::take(&mut self.tx_jobs);
        let total_bytes: usize = jobs.iter().map(|j| j.inner.len()).sum();
        if jobs.len() < CryptoPool::MIN_PARALLEL_JOBS || total_bytes < INLINE_CRYPTO_MAX_BYTES {
            CryptoPool::run_tx_serial(&mut jobs);
        } else {
            CryptoPool::run_tx_shared(&mut jobs);
        }
        let batch_gen = self.tx_batch_gen;

        for mut job in jobs.drain(..) {
            let slot = job.tag;
            let inner_len = job.inner.len();
            return_inner(std::mem::take(&mut job.inner));
            let wire_buf = std::mem::take(&mut job.wire);

            match job.result {
                Some(Ok(wire_len)) => {
                    let mut wire_buf = wire_buf;
                    wire_buf.truncate(wire_len);
                    let mut check_disco = batch_gen == 0;
                    if let Some(peer) = self.slots.get_mut(slot).and_then(Option::as_mut) {
                        peer.last_data_activity = Some(now);
                        peer.tx_bytes = peer.tx_bytes.saturating_add(inner_len as u64);
                        if let Some(tunn) = peer.tunn.as_mut() {
                            tunn.handle_sent_data(inner_len);
                        }
                        if batch_gen != 0 && peer.last_tx_disco_gen != batch_gen {
                            peer.last_tx_disco_gen = batch_gen;
                            check_disco = true;
                        }
                    }
                    self.emit_peer_wire(slot, Bytes::from(wire_buf), now, actions);
                    if check_disco {
                        self.maybe_trigger_disco(slot, local_endpoints, now, actions);
                    }
                }
                _ => {
                    self.return_wire_scratch(wire_buf);
                }
            }
        }
        self.tx_jobs = jobs;
    }

    pub fn encapsulate_to_peer(
        &mut self,
        node_id: i64,
        inner_pkt: &[u8],
        local_endpoints: &[SocketAddr],
        now: Instant,
        actions: &mut Vec<MagicsockAction>,
    ) {
        let Some(slot) = self.resolve_peer_slot(node_id) else {
            return;
        };
        self.check_active_direct_blackhole(slot, local_endpoints, now, actions);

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

        if let Some(pkt) = wire_pkt {
            self.emit_peer_wire(slot, pkt, now, actions);
        }
        self.maybe_trigger_disco(slot, local_endpoints, now, actions);
    }

    /// Owned-buffer counterpart of [`Self::handle_udp_datagram`]: handles STUN,
    /// DISCO, and WireGuard control packets inline while staging WireGuard
    /// `PacketData` frames for parallel in-place decryption via
    /// [`Self::flush_rx_crypto_jobs`].
    pub fn stage_udp_datagram_owned(
        &mut self,
        src: SocketAddr,
        datagram: Bytes,
        now: Instant,
        actions: &mut Vec<MagicsockAction>,
    ) {
        if is_stun_packet(&datagram) || is_disco_packet(&datagram) {
            self.handle_udp_datagram(src, &datagram, now, actions);
            return;
        }
        let canonical_src = meow_common::canonical_socket_addr(src);
        self.stage_wireguard_packet_owned(Some(canonical_src), None, datagram, now, actions);
    }

    /// Owned-buffer counterpart of [`Self::handle_derp_packet`]: handles DISCO
    /// inline and stages WireGuard `PacketData` frames for parallel decryption.
    pub fn stage_derp_packet_owned(
        &mut self,
        region_id: u16,
        src_node_key: [u8; 32],
        payload: Bytes,
        now: Instant,
        actions: &mut Vec<MagicsockAction>,
    ) {
        if is_disco_packet(&payload) {
            self.handle_derp_packet(region_id, src_node_key, &payload, now, actions);
            return;
        }
        self.stage_wireguard_packet_owned(
            None,
            Some((region_id, src_node_key)),
            payload,
            now,
            actions,
        );
    }

    fn stage_wireguard_packet_owned(
        &mut self,
        udp_src: Option<SocketAddr>,
        derp_src: Option<(u16, [u8; 32])>,
        raw_pkt: Bytes,
        now: Instant,
        actions: &mut Vec<MagicsockAction>,
    ) {
        let wire_len = raw_pkt.len();
        if wire_len < 4 {
            return;
        }
        // Fast-peek WireGuard message type (`u32::from_le_bytes` type 4 = Data).
        // Non-data control packets flush any prior staged data jobs first and
        // take the serial control arm to preserve strict wire causality.
        if raw_pkt[0] != 4 || wire_len < DATA_OVERHEAD_SZ {
            self.flush_rx_crypto_jobs(now, actions);
            self.handle_wireguard_packet(udp_src, derp_src, &raw_pkt, now, actions);
            return;
        }

        let buf = self.take_rx_wire_buf(raw_pkt);
        let mut cookie = [0u8; 64];
        let packet =
            match self
                .limiter
                .verify_packet(udp_src.map(|s| s.ip()), &buf[..wire_len], &mut cookie)
            {
                Ok(p) => p,
                Err(TunnResult::WriteToNetwork(reply)) => {
                    self.flush_rx_crypto_jobs(now, actions);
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
                    self.return_rx_wire_buf(buf);
                    return;
                }
                Err(_) => {
                    self.return_rx_wire_buf(buf);
                    return;
                }
            };

        let Packet::PacketData(p) = packet else {
            self.flush_rx_crypto_jobs(now, actions);
            self.handle_wireguard_packet(udp_src, derp_src, &buf[..wire_len], now, actions);
            self.return_rx_wire_buf(buf);
            return;
        };

        let Some(slot) = self.slot_of(p.receiver_idx) else {
            self.return_rx_wire_buf(buf);
            return;
        };
        if let Some((_, src_key)) = derp_src {
            if self.slots[slot]
                .as_ref()
                .is_some_and(|peer| peer.node_pub != src_key)
            {
                self.return_rx_wire_buf(buf);
                return;
            }
        }
        self.ensure_tunn(slot);

        let receiver_idx = p.receiver_idx;
        let counter = p.counter();
        let crypto = self.slots[slot]
            .as_ref()
            .and_then(|peer| peer.tunn.as_deref())
            .and_then(|tunn| tunn.session_handle_for(receiver_idx));

        let tag = self.rx_ctxs.len();
        self.rx_ctxs.push(RxBatchCtx {
            slot,
            udp_src,
            derp_src,
        });
        self.rx_jobs.push(CryptoJob::new(
            buf,
            wire_len,
            receiver_idx,
            counter,
            crypto,
            tag,
        ));
    }

    /// Decrypt all staged inbound [`CryptoJob`]s in parallel via [`CryptoPool`]
    /// and deliver inner IP slices zero-copy in arrival order.
    pub fn flush_rx_crypto_jobs(&mut self, now: Instant, actions: &mut Vec<MagicsockAction>) {
        if self.rx_jobs.is_empty() {
            return;
        }
        let mut jobs = std::mem::take(&mut self.rx_jobs);
        let mut ctxs = std::mem::take(&mut self.rx_ctxs);
        let total_bytes: usize = jobs.iter().map(|j| j.wire_len).sum();
        if jobs.len() < CryptoPool::MIN_PARALLEL_JOBS || total_bytes < INLINE_CRYPTO_MAX_BYTES {
            CryptoPool::run_serial(&mut jobs);
        } else {
            CryptoPool::run_shared(&mut jobs);
        }

        for mut job in jobs.drain(..) {
            let ctx = ctxs[job.tag];
            let slot = ctx.slot;
            let mut delivered_meta: Option<(i64, SmolStr, IpAddr, usize)> = None;
            let mut tsmp_disco_adv: Option<[u8; 32]> = None;

            if let Some(peer) = self.slots.get_mut(slot).and_then(Option::as_mut) {
                if let Some((rid, _)) = ctx.derp_src {
                    if peer.derp_region == 0 {
                        peer.derp_region = rid;
                    }
                }
                if let Some(tunn) = peer.tunn.as_mut() {
                    match tunn.finish_decrypted_job(&mut job) {
                        TunnResult::WriteToTunnelV4(inner, src_v4) => {
                            let src_ip = IpAddr::V4(src_v4);
                            if peer.allows_src_ip(src_ip) {
                                let inner_len = inner.len();
                                peer.rx_bytes = peer.rx_bytes.saturating_add(inner_len as u64);
                                peer.last_data_activity = Some(now);
                                if let Some(addr) = ctx.udp_src {
                                    peer.note_direct_udp_rx(
                                        addr,
                                        self.allow_loopback_endpoints,
                                        now,
                                    );
                                }
                                if is_tsmp_packet(inner) {
                                    tsmp_disco_adv = parse_tsmp_disco_advertisement(inner);
                                } else {
                                    delivered_meta = Some((
                                        peer.node_id,
                                        peer.identity.clone(),
                                        src_ip,
                                        inner_len,
                                    ));
                                }
                            }
                        }
                        TunnResult::WriteToTunnelV6(inner, src_v6) => {
                            let src_ip = IpAddr::V6(src_v6);
                            if peer.allows_src_ip(src_ip) {
                                let inner_len = inner.len();
                                peer.rx_bytes = peer.rx_bytes.saturating_add(inner_len as u64);
                                peer.last_data_activity = Some(now);
                                if let Some(addr) = ctx.udp_src {
                                    peer.note_direct_udp_rx(
                                        addr,
                                        self.allow_loopback_endpoints,
                                        now,
                                    );
                                }
                                if is_tsmp_packet(inner) {
                                    tsmp_disco_adv = parse_tsmp_disco_advertisement(inner);
                                } else {
                                    delivered_meta = Some((
                                        peer.node_id,
                                        peer.identity.clone(),
                                        src_ip,
                                        inner_len,
                                    ));
                                }
                            }
                        }
                        TunnResult::Done => {
                            // Authenticated empty WireGuard keepalive refreshes direct-path trust.
                            if let Some(addr) = ctx.udp_src {
                                if peer.best_addr == Some(addr) {
                                    peer.note_direct_rx_alive(now);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }

            if let Some(new_peer_disco) = tsmp_disco_adv {
                if let Some(peer) = self.slots[slot].as_mut() {
                    peer.tsmp_disco_pub = Some(new_peer_disco);
                }
                self.set_peer_active_disco_key(slot, Some(new_peer_disco), true);
            }

            let owned_buf = std::mem::take(&mut job.buf);
            if let Some((node_id, peer_identity, src_ip, inner_len)) = delivered_meta {
                let packet =
                    Bytes::from(owned_buf).slice(DATA_PAYLOAD_OFF..DATA_PAYLOAD_OFF + inner_len);
                actions.push(MagicsockAction::DeliverInner {
                    node_id,
                    peer_identity,
                    src_ip,
                    packet,
                });
            } else {
                self.return_rx_wire_buf(owned_buf);
            }
        }

        ctxs.clear();
        self.rx_jobs = jobs;
        self.rx_ctxs = ctxs;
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
            let Some(msg) = self.decode_peer_disco(slot, datagram) else {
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
                                    // When loopback endpoints are explicitly
                                    // enabled for same-host peers, prefer a
                                    // verified loopback path over host-local
                                    // NIC/bridge aliases (which incur ~4x XNU
                                    // loopback overhead on macOS) and keep it
                                    // until trust expires.
                                    (Some(cur), _)
                                        if self.allow_loopback_endpoints
                                            && !cur.ip().is_loopback()
                                            && canonical_src.ip().is_loopback() =>
                                    {
                                        true
                                    }
                                    (Some(cur), _)
                                        if self.allow_loopback_endpoints
                                            && cur.ip().is_loopback()
                                            && !canonical_src.ip().is_loopback() =>
                                    {
                                        peer.has_trusted_direct_path(now).is_none()
                                    }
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
            let Some(msg) = self.decode_peer_disco(slot, payload) else {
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

            self.check_active_direct_blackhole(slot, local_endpoints, now, actions);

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

    fn decode_peer_disco(&self, slot: usize, pkt: &[u8]) -> Option<DiscoMessage> {
        let peer = self.slots.get(slot)?.as_ref()?;
        if let Some(msg) = peer
            .disco_box
            .as_ref()
            .and_then(|b| decode_disco_packet(pkt, b))
        {
            return Some(msg);
        }
        peer.prev_disco_box
            .as_ref()
            .and_then(|prev| decode_disco_packet(pkt, prev))
    }

    fn set_peer_active_disco_key(
        &mut self,
        slot: usize,
        new_key: Option<[u8; 32]>,
        revoke_direct_trust: bool,
    ) {
        let Some(peer) = self.slots.get_mut(slot).and_then(Option::as_mut) else {
            return;
        };
        if peer.disco_pub == new_key {
            return;
        }
        if let Some(old_d) = peer.disco_pub {
            self.by_disco_pub.remove(&old_d);
        }
        peer.disco_pub = new_key;
        peer.disco_box = new_key.map(|dp| PrecomputedBox::new(&dp, &self.disco_secret));
        peer.prev_disco_box = new_key.and_then(|dp| {
            self.prev_disco_secret
                .as_ref()
                .map(|prev| PrecomputedBox::new(&dp, prev))
        });
        if let Some(dp) = new_key {
            self.by_disco_pub.insert(dp, slot);
        }
        if revoke_direct_trust {
            peer.clear_direct_trust();
        }
    }

    fn rotate_local_disco_key(&mut self, now: Instant, actions: &mut Vec<MagicsockAction>) {
        if self
            .last_disco_rotation
            .is_some_and(|t| now.saturating_duration_since(t) < DISCO_ROTATE_MIN_INTERVAL)
        {
            return;
        }
        let (new_secret, new_pub) = loop {
            let candidate = StaticSecret::random();
            let pub_bytes = PublicKey::from(&candidate).to_bytes();
            if pub_bytes != [0u8; 32] && pub_bytes != self.disco_pub_bytes {
                break (candidate, pub_bytes);
            }
        };
        let old_secret = std::mem::replace(&mut self.disco_secret, new_secret);
        self.disco_pub_bytes = new_pub;
        self.prev_disco_secret = Some(old_secret);
        self.last_disco_rotation = Some(now);

        for peer in self.slots.iter_mut().flatten() {
            if let Some(dp) = peer.disco_pub {
                peer.prev_disco_box = self
                    .prev_disco_secret
                    .as_ref()
                    .map(|prev| PrecomputedBox::new(&dp, prev));
                peer.disco_box = Some(PrecomputedBox::new(&dp, &self.disco_secret));
            } else {
                peer.prev_disco_box = None;
                peer.disco_box = None;
            }
        }

        actions.push(MagicsockAction::DiscoKeyRotated { disco_pub: new_pub });
    }

    fn send_tsmp_disco_advertisement_to_peer(
        &mut self,
        slot: usize,
        actions: &mut Vec<MagicsockAction>,
    ) {
        let self_v4 = self.self_v4;
        let self_v6 = self.self_v6;
        let disco_pub = self.disco_pub_bytes;

        let Some(peer) = self.slots.get_mut(slot).and_then(Option::as_mut) else {
            return;
        };
        if peer.derp_region == 0 {
            return;
        }
        let Some(tunn) = peer.tunn.as_mut() else {
            return;
        };
        // Only emit in-band TSMP when an established, non-expired WireGuard data
        // session is active so we never overwrite boringtun's pre-handshake slot.
        if tunn.time_since_last_handshake().is_none() || tunn.is_expired() {
            return;
        }

        let peer_v4 = peer.ips.iter().find_map(|ip| match ip {
            IpAddr::V4(v4) => Some(*v4),
            IpAddr::V6(_) => None,
        });
        let peer_v6 = peer.ips.iter().find_map(|ip| match ip {
            IpAddr::V6(v6) => Some(*v6),
            IpAddr::V4(_) => None,
        });

        let mut wire_frame: Option<Bytes> = None;
        if let (Some(src4), Some(dst4)) = (self_v4, peer_v4) {
            let inner = build_tsmp_disco_advertisement_v4(src4, dst4, &disco_pub);
            if let TunnResult::WriteToNetwork(out) =
                tunn.encapsulate(&inner, &mut self.crypto_scratch)
            {
                wire_frame = Some(Bytes::copy_from_slice(out));
            }
        } else if let (Some(src6), Some(dst6)) = (self_v6, peer_v6) {
            let inner = build_tsmp_disco_advertisement_v6(src6, dst6, &disco_pub);
            if let TunnResult::WriteToNetwork(out) =
                tunn.encapsulate(&inner, &mut self.crypto_scratch)
            {
                wire_frame = Some(Bytes::copy_from_slice(out));
            }
        }

        if let Some(data) = wire_frame {
            actions.push(MagicsockAction::SendDerp {
                region_id: peer.derp_region,
                dst_key: peer.node_pub,
                data,
            });
        }
    }

    fn flush_due_derp_replay(
        &mut self,
        slot: usize,
        now: Instant,
        actions: &mut Vec<MagicsockAction>,
    ) {
        let Some(peer) = self.slots.get_mut(slot).and_then(Option::as_mut) else {
            return;
        };
        if peer
            .pending_derp_replay
            .as_ref()
            .is_some_and(|(due, _)| now >= *due)
        {
            if let Some((_, pkt)) = peer.pending_derp_replay.take() {
                if peer.has_trusted_direct_path(now).is_none() && peer.derp_region > 0 {
                    actions.push(MagicsockAction::SendDerp {
                        region_id: peer.derp_region,
                        dst_key: peer.node_pub,
                        data: pkt,
                    });
                }
            }
        }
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
        let mut tsmp_disco_adv: Option<[u8; 32]> = None;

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
                            peer.note_direct_udp_rx(addr, self.allow_loopback_endpoints, now);
                        }
                        if is_tsmp_packet(inner) {
                            tsmp_disco_adv = parse_tsmp_disco_advertisement(inner);
                        } else {
                            delivered = Some((
                                peer.node_id,
                                peer.identity.clone(),
                                src_ip,
                                Bytes::copy_from_slice(inner),
                            ));
                        }
                    }
                }
                TunnResult::WriteToTunnelV6(inner, src_v6) => {
                    let src_ip = IpAddr::V6(src_v6);
                    if peer.allows_src_ip(src_ip) {
                        peer.rx_bytes = peer.rx_bytes.saturating_add(inner.len() as u64);
                        peer.last_data_activity = Some(now);
                        if let Some(addr) = udp_src {
                            peer.note_direct_udp_rx(addr, self.allow_loopback_endpoints, now);
                        }
                        if is_tsmp_packet(inner) {
                            tsmp_disco_adv = parse_tsmp_disco_advertisement(inner);
                        } else {
                            delivered = Some((
                                peer.node_id,
                                peer.identity.clone(),
                                src_ip,
                                Bytes::copy_from_slice(inner),
                            ));
                        }
                    }
                }
                _ => {}
            }
        }

        if let Some(new_peer_disco) = tsmp_disco_adv {
            if let Some(peer) = self.slots[slot].as_mut() {
                peer.tsmp_disco_pub = Some(new_peer_disco);
            }
            self.set_peer_active_disco_key(slot, Some(new_peer_disco), true);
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
        local_endpoints: &[SocketAddr],
        now: Instant,
        actions: &mut Vec<MagicsockAction>,
    ) {
        self.flush_due_derp_replay(slot, now, actions);

        let mut probe_target: Option<(SocketAddr, PrecomputedBox)> = None;
        let mut confirmed_blackhole = false;
        let mut unacked_for_replay: Option<Bytes> = None;

        if let Some(peer) = self.slots.get_mut(slot).and_then(Option::as_mut) {
            let Some(best) = peer.has_trusted_direct_path(now) else {
                return;
            };
            if let Some(probe_at) = peer.blackhole_probe_sent_at {
                if now.saturating_duration_since(probe_at) >= BLACKHOLE_PROBE_GRACE {
                    // Direct UDP remained completely silent past both the 500ms
                    // active-TX silence window and the 600ms verification DISCO
                    // Ping grace period — fail over to DERP and immediately break
                    // the peer's 6.5s direct-UDP trust window via TSMP + rotated
                    // DiscoKey.
                    unacked_for_replay = peer.last_unacked_wire.take();
                    peer.clear_direct_trust();
                    peer.last_call_me_maybe = None;
                    confirmed_blackhole = true;
                }
            } else if peer.unacked_direct_tx_since.is_some_and(|tx| {
                now.saturating_duration_since(tx) >= BLACKHOLE_TX_SILENCE_PROBE_AFTER
            }) {
                peer.blackhole_probe_sent_at = Some(now);
                peer.last_disco_ping = Some(now);
                if let Some(b) = &peer.disco_box {
                    probe_target = Some((best, b.clone()));
                } else {
                    // Peer lacks DISCO support; cannot probe, wait out normal 6.5s trust.
                    peer.blackhole_probe_sent_at = None;
                }
            }
        }

        if confirmed_blackhole {
            self.rotate_local_disco_key(now, actions);
            self.send_tsmp_disco_advertisement_to_peer(slot, actions);
            self.maybe_trigger_disco(slot, local_endpoints, now, actions);
            if let Some(pkt) = unacked_for_replay {
                if let Some(peer) = self.slots.get_mut(slot).and_then(Option::as_mut) {
                    if peer.derp_region > 0 {
                        peer.pending_derp_replay = Some((now + DERP_TSMP_SETTLE_DELAY, pkt));
                    }
                }
            }
            return;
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
            peer.last_unacked_wire = Some(data.clone());
            actions.push(MagicsockAction::SendUdp { dst, data });
        } else if let Some((due_at, queued)) = &mut peer.pending_derp_replay {
            if now < *due_at {
                // Keep the freshest WG packet staged until the 30ms post-TSMP
                // settle deadline so its WireGuard counter is not consumed by
                // the peer before `trustBestAddrUntil` clears.
                *queued = data;
            } else {
                peer.pending_derp_replay = None;
                actions.push(MagicsockAction::SendDerp {
                    region_id: peer.derp_region,
                    dst_key: peer.node_pub,
                    data,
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
        if self.last_tx_node_slot.is_some_and(|(id, _)| id == node_id) {
            self.last_tx_node_slot = None;
        }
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
    peer.primary_v4 = peer
        .ips
        .iter()
        .copied()
        .filter(|ip| peer.allowed_src_nets.iter().any(|net| net.contains(ip)))
        .find_map(|ip| match ip {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        });
    peer.primary_v6 = peer
        .ips
        .iter()
        .copied()
        .filter(|ip| peer.allowed_src_nets.iter().any(|net| net.contains(ip)))
        .find_map(|ip| match ip {
            IpAddr::V6(v6) => Some(v6),
            IpAddr::V4(_) => None,
        });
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
    fn tsmp_disco_key_advertisement_v4_and_v6_roundtrip_and_rejects_zero_key() {
        let key = [0x7au8; 32];
        let v4 = build_tsmp_disco_advertisement_v4(
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(100, 64, 0, 2),
            &key,
        );
        assert!(is_tsmp_packet(&v4));
        assert_eq!(parse_tsmp_disco_advertisement(&v4), Some(key));
        // Verify RFC 1071 IPv4 header checksum sums to 0 over all 20 header bytes.
        let mut hdr = [0u8; 20];
        hdr.copy_from_slice(&v4[0..20]);
        assert_eq!(ipv4_header_checksum(&hdr), 0);

        let v6 = build_tsmp_disco_advertisement_v6(
            "fd7a:115c:a1e0::1".parse().unwrap(),
            "fd7a:115c:a1e0::2".parse().unwrap(),
            &key,
        );
        assert!(is_tsmp_packet(&v6));
        assert_eq!(parse_tsmp_disco_advertisement(&v6), Some(key));

        let zero = build_tsmp_disco_advertisement_v4(
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(100, 64, 0, 2),
            &[0u8; 32],
        );
        assert!(is_tsmp_packet(&zero));
        assert_eq!(parse_tsmp_disco_advertisement(&zero), None);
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
    fn bidirectional_blackhole_rotates_disco_key_advertises_tsmp_and_recovers_in_1_13s() {
        let sk1 = StaticSecret::from([0x51; 32]);
        let pk1 = PublicKey::from(&sk1).to_bytes();
        let dsk1 = StaticSecret::from([0x52; 32]);
        let dpk1 = PublicKey::from(&dsk1).to_bytes();

        let sk2 = StaticSecret::from([0x61; 32]);
        let pk2 = PublicKey::from(&sk2).to_bytes();
        let dsk2 = StaticSecret::from([0x62; 32]);
        let dpk2 = PublicKey::from(&dsk2).to_bytes();

        // Healthy 3rd peer used to verify in-flight DISCO packets sealed to
        // eng1's previous DiscoKey still open cleanly via `prev_disco_box`.
        let sk3 = StaticSecret::from([0x71; 32]);
        let pk3 = PublicKey::from(&sk3).to_bytes();
        let dsk3 = StaticSecret::from([0x72; 32]);
        let dpk3 = PublicKey::from(&dsk3).to_bytes();

        let addr1: SocketAddr = "127.0.0.1:42641".parse().unwrap();
        let addr2: SocketAddr = "127.0.0.1:42642".parse().unwrap();
        let addr3: SocketAddr = "127.0.0.1:42643".parse().unwrap();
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
        nm1.peers
            .insert(3, make_node(3, "n3", "100.64.0.3", pk3, dpk3, addr3));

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

        let inner_1_to_2 = [
            0x45, 0x00, 0x00, 0x1c, 0, 0, 0, 0, 64, 17, 0, 0, 100, 64, 0, 1, 100, 64, 0, 2, 0x10,
            0x00, 0x20, 0x00, 0x00, 0x08, 0, 0,
        ];
        let inner_2_to_1 = [
            0x45, 0x00, 0x00, 0x1c, 0, 0, 0, 0, 64, 17, 0, 0, 100, 64, 0, 2, 100, 64, 0, 1, 0x20,
            0x00, 0x10, 0x00, 0x00, 0x08, 0, 0,
        ];

        // Establish full WireGuard session AND bidirectional direct UDP trust
        // (both eng1 and eng2 hold a fresh 6.5s `trust_best_addr_until`).
        let mut acts1 = Vec::new();
        eng1.encapsulate_to_peer(2, &inner_1_to_2, &[addr1], t0, &mut acts1);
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
            match act {
                MagicsockAction::SendUdp { dst, data } if dst == addr2 => {
                    eng2.handle_udp_datagram(addr1, &data, t0, &mut acts2_b);
                }
                MagicsockAction::SendDerp {
                    region_id, data, ..
                } => {
                    eng2.handle_derp_packet(region_id, pk1, &data, t0, &mut acts2_b);
                }
                _ => {}
            }
        }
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
        // Send one packet over direct UDP in each direction so both WireGuard
        // sessions are live and both sides trust direct UDP for 6.5s.
        let mut warm1 = Vec::new();
        eng1.encapsulate_to_peer(2, &inner_1_to_2, &[addr1], t0, &mut warm1);
        for act in warm1 {
            if let MagicsockAction::SendUdp { dst, data } = act {
                if dst == addr2 {
                    eng2.handle_udp_datagram(addr1, &data, t0, &mut ignore);
                }
            }
        }
        let mut warm2 = Vec::new();
        eng2.encapsulate_to_peer(1, &inner_2_to_1, &[addr2], t0, &mut warm2);
        for act in warm2 {
            if let MagicsockAction::SendUdp { dst, data } = act {
                if dst == addr1 {
                    eng1.handle_udp_datagram(addr2, &data, t0, &mut ignore);
                }
            }
        }
        assert_eq!(eng1.peer_statuses(None, t0)[0].active_path, "direct");
        assert_eq!(eng2.peer_statuses(None, t0)[0].active_path, "direct");

        // Subcase A: One-way UDP stream where peer sends zero WG packets back,
        // but answers the t+500ms verification DISCO Ping -> stays on "direct"
        // with zero DiscoKey rotation!
        let mut tx_acts = Vec::new();
        eng1.encapsulate_to_peer(
            2,
            &inner_1_to_2,
            &[addr1],
            t0 + Duration::from_millis(100),
            &mut tx_acts,
        );
        assert!(eng1.has_pending_blackhole_check(t0 + Duration::from_millis(200)));
        tx_acts.clear();
        let t_probe = t0 + Duration::from_millis(610);
        eng1.tick_blackhole_checks(&[addr1], t_probe, &mut tx_acts);
        assert!(
            !tx_acts
                .iter()
                .any(|a| matches!(a, MagicsockAction::DiscoKeyRotated { .. })),
            "probe window must not rotate DiscoKey prematurely"
        );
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
            "expected active-silence DISCO probe at ~500ms"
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
        assert_eq!(*eng1.disco_public_bytes(), dpk1);
        assert_eq!(
            eng1.peer_statuses(None, t_probe + Duration::from_millis(700))[0].active_path,
            "direct",
            "one-way UDP stream with live DISCO Pong must not falsely fail over"
        );

        // Subcase B: Bidirectional nftables UDP blackhole starting at t_bh!
        // Refresh eng2's 6.5s direct trust right before t_bh so eng2 would
        // normally send return packets into the UDP blackhole for 6.5s.
        let t_bh = t0 + Duration::from_secs(2);
        let mut refresh2 = Vec::new();
        eng1.encapsulate_to_peer(
            2,
            &inner_1_to_2,
            &[addr1],
            t_bh - Duration::from_millis(10),
            &mut refresh2,
        );
        for act in refresh2 {
            if let MagicsockAction::SendUdp { dst, data } = act {
                if dst == addr2 {
                    eng2.handle_udp_datagram(
                        addr1,
                        &data,
                        t_bh - Duration::from_millis(10),
                        &mut ignore,
                    );
                }
            }
        }
        let mut reply_refresh = Vec::new();
        eng2.encapsulate_to_peer(
            1,
            &inner_2_to_1,
            &[addr2],
            t_bh - Duration::from_millis(5),
            &mut reply_refresh,
        );
        for act in reply_refresh {
            if let MagicsockAction::SendUdp { dst, data } = act {
                if dst == addr1 {
                    eng1.handle_udp_datagram(
                        addr2,
                        &data,
                        t_bh - Duration::from_millis(5),
                        &mut ignore,
                    );
                }
            }
        }

        // Now ALL UDP between addr1 <-> addr2 is dropped!
        // 1. t_bh + 0ms: eng1 sends request packet (dropped on direct UDP).
        let mut bh_acts = Vec::new();
        eng1.encapsulate_to_peer(2, &inner_1_to_2, &[addr1], t_bh, &mut bh_acts);
        assert!(bh_acts
            .iter()
            .all(|a| matches!(a, MagicsockAction::SendUdp { .. })));
        bh_acts.clear();

        // 2. t_bh + 500ms: eng1 fires verification DISCO Ping (dropped on direct UDP),
        //    WITHOUT pre-mirroring WG data onto DERP (preserving WG anti-replay nonce!).
        let t_500 = t_bh + Duration::from_millis(500);
        eng1.tick_blackhole_checks(&[addr1], t_500, &mut bh_acts);
        assert!(
            bh_acts.iter().any(
                |a| matches!(a, MagicsockAction::SendUdp { data, .. } if is_disco_packet(data))
            ),
            "verification DISCO Ping must fire at +500ms"
        );
        assert!(
            !bh_acts
                .iter()
                .any(|a| matches!(a, MagicsockAction::SendDerp { .. })),
            "probe window must not burn WG replay counters on DERP before peer resets trust"
        );
        bh_acts.clear();

        // 3. t_bh + 1100ms (500ms + 600ms grace): blackhole confirmed!
        //    eng1 rotates DiscoKey, emits TSMPDiscoKeyAdvertisement over DERP,
        //    and schedules the unseen WG packet for +30ms (t_bh + 1130ms).
        let t_1100 = t_bh + Duration::from_millis(1100);
        eng1.tick_blackhole_checks(&[addr1], t_1100, &mut bh_acts);
        let rotated_key = bh_acts
            .iter()
            .find_map(|a| match a {
                MagicsockAction::DiscoKeyRotated { disco_pub } => Some(*disco_pub),
                _ => None,
            })
            .expect("blackhole failover must rotate local DiscoKey");
        assert_ne!(rotated_key, dpk1);
        assert_eq!(eng1.peer_statuses(None, t_1100)[0].active_path, "derp");

        // Verify healthy peer 3's in-flight DISCO Ping sealed to eng1's OLD dpk1
        // still decrypts and receives a Pong via `prev_disco_box`!
        let old_box_3_to_1 = PrecomputedBox::new(&dpk1, &dsk3);
        let inflight_ping3 = encode_disco_packet(
            &dpk3,
            &old_box_3_to_1,
            &DiscoMessage::Ping {
                tx_id: [0x99; 12],
                node_key: pk3,
            },
        );
        let mut peer3_replies = Vec::new();
        eng1.handle_udp_datagram(addr3, &inflight_ping3, t_1100, &mut peer3_replies);
        assert_eq!(
            peer3_replies.len(),
            1,
            "prev_disco_box must decrypt in-flight DISCO Ping from healthy peer 3"
        );

        // Deliver eng1's DERP packets at t_1100 (TSMPDiscoKeyAdvertisement + CallMeMaybe)
        // to eng2: eng2 MUST immediately clear its 6.5s direct trust -> "derp",
        // without leaking protocol-99 TSMP to DeliverInner!
        let mut eng2_derp_acts = Vec::new();
        for act in bh_acts.drain(..) {
            if let MagicsockAction::SendDerp {
                region_id, data, ..
            } = act
            {
                eng2.handle_derp_packet(region_id, pk1, &data, t_1100, &mut eng2_derp_acts);
            }
        }
        assert!(
            !eng2_derp_acts
                .iter()
                .any(|a| matches!(a, MagicsockAction::DeliverInner { .. })),
            "in-band TSMP advertisement must be consumed by magicsock, never delivered to L3/L4"
        );
        assert_eq!(
            eng2.peer_statuses(None, t_1100)[0].active_path,
            "derp",
            "TSMPDiscoKeyAdvertisement must break peer's 6.5s trustUDPAddrDuration immediately at 1.1s"
        );

        // A stale netmap rebuild on eng2 still carrying eng1's old `dpk1` must NOT
        // revert eng2's TSMP-learned `rotated_key`!
        eng2.sync_netmap(&nm2);

        // 4. t_bh + 1130ms (+30ms settle): eng1 replays the unseen WG packet over DERP!
        let t_1130 = t_bh + Duration::from_millis(1130);
        assert_eq!(eng1.next_blackhole_deadline(t_1100), Some(t_1130));
        eng1.tick_blackhole_checks(&[addr1], t_1130, &mut bh_acts);
        let mut eng2_rx_acts = Vec::new();
        for act in bh_acts.drain(..) {
            if let MagicsockAction::SendDerp {
                region_id, data, ..
            } = act
            {
                eng2.handle_derp_packet(region_id, pk1, &data, t_1130, &mut eng2_rx_acts);
            }
        }
        assert!(
            eng2_rx_acts
                .iter()
                .any(|a| matches!(a, MagicsockAction::DeliverInner { .. })),
            "replayed unseen WG packet at 1.13s must pass WireGuard anti-replay and deliver on peer"
        );

        // And when eng2 immediately sends its return packet (e.g. TCP SYN-ACK) at 1.13s,
        // eng2 routes it OVER DERP (not into the blocked direct UDP path!), completing
        // the full roundtrip at 1.13s!
        let mut eng2_reply_acts = Vec::new();
        eng2.encapsulate_to_peer(1, &inner_2_to_1, &[addr2], t_1130, &mut eng2_reply_acts);
        assert!(
            eng2_reply_acts.iter().all(
                |a| !matches!(a, MagicsockAction::SendUdp { data, .. } if !is_disco_packet(data))
            ),
            "peer return WG packet must NOT be sent to blackholed direct UDP"
        );
        let mut eng1_rx_acts = Vec::new();
        for act in eng2_reply_acts {
            if let MagicsockAction::SendDerp {
                region_id, data, ..
            } = act
            {
                eng1.handle_derp_packet(region_id, pk2, &data, t_1130, &mut eng1_rx_acts);
            }
        }
        assert!(
            eng1_rx_acts
                .iter()
                .any(|a| matches!(a, MagicsockAction::DeliverInner { .. })),
            "initiator must receive peer's return packet over DERP at ~1.13s"
        );

        // 5. Once UDP unblocks and direct path recovers with `rotated_key`, a delayed
        //    control-plane `PeersChangedPatch` carrying the same `rotated_key` must NOT
        //    clear direct trust a second time.
        let t_unblock = t_bh + Duration::from_secs(3);
        let mut rec_pings = Vec::new();
        let _ = eng2.initiate_diagnostic_ping("n1", &[addr2], t_unblock, &mut rec_pings);
        let mut rec_pongs = Vec::new();
        for act in rec_pings {
            if let MagicsockAction::SendUdp { dst, data } = act {
                if dst == addr1 {
                    eng1.handle_udp_datagram(addr2, &data, t_unblock, &mut rec_pongs);
                }
            }
        }
        for act in rec_pongs {
            if let MagicsockAction::SendUdp { dst, data } = act {
                if dst == addr2 {
                    eng2.handle_udp_datagram(addr1, &data, t_unblock, &mut ignore);
                }
            }
        }
        assert_eq!(eng2.peer_statuses(None, t_unblock)[0].active_path, "direct");

        nm2.peers
            .insert(1, make_node(1, "n1", "100.64.0.1", pk1, rotated_key, addr1));
        eng2.sync_netmap(&nm2);
        assert_eq!(
            eng2.peer_statuses(None, t_unblock)[0].active_path,
            "direct",
            "matching control-plane DiscoKey patch must not revoke recovered direct path"
        );
    }

    #[test]
    fn three_phase_cryptopool_batch_rx_tx_preserves_multi_peer_order_and_control_causality() {
        let sk1 = StaticSecret::from([0x11; 32]);
        let pk1 = PublicKey::from(&sk1).to_bytes();
        let dsk1 = StaticSecret::from([0x12; 32]);
        let dpk1 = PublicKey::from(&dsk1).to_bytes();

        let sk2 = StaticSecret::from([0x21; 32]);
        let pk2 = PublicKey::from(&sk2).to_bytes();
        let dsk2 = StaticSecret::from([0x22; 32]);
        let dpk2 = PublicKey::from(&dsk2).to_bytes();

        let sk3 = StaticSecret::from([0x31; 32]);
        let pk3 = PublicKey::from(&sk3).to_bytes();
        let dsk3 = StaticSecret::from([0x32; 32]);
        let dpk3 = PublicKey::from(&dsk3).to_bytes();

        let addr1: SocketAddr = "127.0.0.1:43001".parse().unwrap();
        let addr2: SocketAddr = "127.0.0.1:43002".parse().unwrap();
        let addr3: SocketAddr = "127.0.0.1:43003".parse().unwrap();
        let now = Instant::now();

        let make_node =
            |id: i64, name: &str, v4: &str, pk: [u8; 32], dpk: [u8; 32], ep: SocketAddr| NodeWire {
                id,
                name: format!("{name}.tailnet.example."),
                key: format_prefixed_key(KEY_PREFIX_NODE, &pk),
                disco_key: Some(format_prefixed_key(KEY_PREFIX_DISCO, &dpk)),
                addresses: vec![format!("{v4}/32").parse().unwrap()],
                endpoints: vec![ep],
                home_derp: Some(1),
                online: Some(true),
                ..NodeWire::default()
            };

        let mut nm1 = NetmapState {
            self_node: Some(make_node(1, "n1", "100.64.0.1", pk1, dpk1, addr1)),
            ..NetmapState::default()
        };
        nm1.peers
            .insert(2, make_node(2, "n2", "100.64.0.2", pk2, dpk2, addr2));
        nm1.peers
            .insert(3, make_node(3, "n3", "100.64.0.3", pk3, dpk3, addr3));

        let mut nm2 = NetmapState {
            self_node: Some(make_node(2, "n2", "100.64.0.2", pk2, dpk2, addr2)),
            ..NetmapState::default()
        };
        nm2.peers
            .insert(1, make_node(1, "n1", "100.64.0.1", pk1, dpk1, addr1));

        let mut nm3 = NetmapState {
            self_node: Some(make_node(3, "n3", "100.64.0.3", pk3, dpk3, addr3)),
            ..NetmapState::default()
        };
        nm3.peers
            .insert(1, make_node(1, "n1", "100.64.0.1", pk1, dpk1, addr1));

        let mut eng1 = MagicsockEngine::new(sk1, dsk1, true);
        let mut eng2 = MagicsockEngine::new(sk2, dsk2, true);
        let mut eng3 = MagicsockEngine::new(sk3, dsk3, true);
        eng1.sync_netmap(&nm1);
        eng2.sync_netmap(&nm2);
        eng3.sync_netmap(&nm3);

        let build_v4_pkt = |src_last: u8, dst_last: u8, seq: u16| -> Vec<u8> {
            let total: u16 = 30;
            let mut pkt = vec![0u8; usize::from(total)];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&total.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&[100, 64, 0, src_last]);
            pkt[16..20].copy_from_slice(&[100, 64, 0, dst_last]);
            pkt[20..22].copy_from_slice(&1000u16.to_be_bytes());
            pkt[22..24].copy_from_slice(&2000u16.to_be_bytes());
            pkt[24..26].copy_from_slice(&10u16.to_be_bytes());
            pkt[28..30].copy_from_slice(&seq.to_be_bytes());
            pkt
        };

        for (peer_id, peer_pk, peer_eng) in [(2i64, pk2, &mut eng2), (3i64, pk3, &mut eng3)] {
            let mut a1 = Vec::new();
            eng1.encapsulate_to_peer(
                peer_id,
                &build_v4_pkt(1, peer_id as u8, 0),
                &[addr1],
                now,
                &mut a1,
            );
            let mut a_peer = Vec::new();
            for act in a1 {
                if let MagicsockAction::SendDerp {
                    region_id, data, ..
                } = act
                {
                    peer_eng.handle_derp_packet(region_id, pk1, &data, now, &mut a_peer);
                }
            }
            let mut a1_resp = Vec::new();
            for act in a_peer {
                if let MagicsockAction::SendDerp {
                    region_id, data, ..
                } = act
                {
                    eng1.handle_derp_packet(region_id, peer_pk, &data, now, &mut a1_resp);
                }
            }
            let mut sink = Vec::new();
            for act in a1_resp {
                if let MagicsockAction::SendDerp {
                    region_id, data, ..
                } = act
                {
                    peer_eng.handle_derp_packet(region_id, pk1, &data, now, &mut sink);
                }
            }
        }

        let mut returned_inners = 0usize;
        let mut tx_acts = Vec::new();
        eng1.begin_tx_batch();
        for seq in 1..=16u16 {
            let peer_id = if seq % 2 == 1 { 2 } else { 3 };
            eng1.stage_tx_to_peer(
                peer_id,
                build_v4_pkt(1, peer_id as u8, seq),
                &[addr1],
                now,
                &mut tx_acts,
                |_| returned_inners += 1,
            );
        }
        eng1.flush_tx_crypto_jobs(&[addr1], now, &mut tx_acts, |_| returned_inners += 1);
        assert_eq!(
            returned_inners, 16,
            "every inner Vec<u8> must return to pool"
        );

        let mut rx_batch: Vec<(SocketAddr, Bytes)> = Vec::new();
        for seq in 1..=8u16 {
            let mut a2 = Vec::new();
            eng2.begin_tx_batch();
            eng2.stage_tx_to_peer(1, build_v4_pkt(2, 1, seq), &[addr2], now, &mut a2, |_| {});
            eng2.flush_tx_crypto_jobs(&[addr2], now, &mut a2, |_| {});
            for act in a2 {
                if let MagicsockAction::SendDerp { data, .. }
                | MagicsockAction::SendUdp { data, .. } = act
                {
                    if data.len() >= DATA_OVERHEAD_SZ && data[0] == 4 {
                        rx_batch.push((addr2, data));
                    }
                }
            }
            let mut a3 = Vec::new();
            eng3.begin_tx_batch();
            eng3.stage_tx_to_peer(
                1,
                build_v4_pkt(3, 1, 100 + seq),
                &[addr3],
                now,
                &mut a3,
                |_| {},
            );
            eng3.flush_tx_crypto_jobs(&[addr3], now, &mut a3, |_| {});
            for act in a3 {
                if let MagicsockAction::SendDerp { data, .. }
                | MagicsockAction::SendUdp { data, .. } = act
                {
                    if data.len() >= DATA_OVERHEAD_SZ && data[0] == 4 {
                        let _shared_clone = data.clone();
                        rx_batch.push((addr3, data));
                        drop(_shared_clone);
                    }
                }
            }
        }
        assert_eq!(rx_batch.len(), 16);

        let mut rx_acts = Vec::new();
        for (src, wire_pkt) in rx_batch {
            eng1.stage_udp_datagram_owned(src, wire_pkt, now, &mut rx_acts);
        }
        eng1.flush_rx_crypto_jobs(now, &mut rx_acts);

        let delivered_seqs: Vec<u16> = rx_acts
            .into_iter()
            .filter_map(|a| match a {
                MagicsockAction::DeliverInner { packet, .. } => {
                    Some(u16::from_be_bytes([packet[28], packet[29]]))
                }
                _ => None,
            })
            .collect();
        let want_seqs: Vec<u16> = (1..=8u16).flat_map(|s| [s, 100 + s]).collect();
        assert_eq!(delivered_seqs, want_seqs);
    }

    #[test]
    fn explicit_allowed_ips_filters_primary_fast_path_across_empty_and_single_family_refreshes() {
        let sk1 = StaticSecret::from([0x81; 32]);
        let pk1 = PublicKey::from(&sk1).to_bytes();
        let dsk1 = StaticSecret::from([0x82; 32]);
        let dpk1 = PublicKey::from(&dsk1).to_bytes();

        let sk2 = StaticSecret::from([0x91; 32]);
        let pk2 = PublicKey::from(&sk2).to_bytes();
        let dsk2 = StaticSecret::from([0x92; 32]);
        let dpk2 = PublicKey::from(&dsk2).to_bytes();

        let addr1: SocketAddr = "127.0.0.1:44001".parse().unwrap();
        let addr2: SocketAddr = "127.0.0.1:44002".parse().unwrap();
        let now = Instant::now();

        let peer1_wire = NodeWire {
            id: 1,
            name: String::from("n1.tailnet.example."),
            key: format_prefixed_key(KEY_PREFIX_NODE, &pk1),
            disco_key: Some(format_prefixed_key(KEY_PREFIX_DISCO, &dpk1)),
            addresses: vec![
                "100.64.0.1/32".parse().unwrap(),
                "fd7a:115c:a1e0::1/128".parse().unwrap(),
            ],
            endpoints: vec![addr1],
            home_derp: Some(1),
            online: Some(true),
            ..NodeWire::default()
        };
        let make_peer2_wire = |allowed_ips: Option<Vec<IpNet>>| NodeWire {
            id: 2,
            name: String::from("n2.tailnet.example."),
            key: format_prefixed_key(KEY_PREFIX_NODE, &pk2),
            disco_key: Some(format_prefixed_key(KEY_PREFIX_DISCO, &dpk2)),
            addresses: vec![
                "100.64.0.2/32".parse().unwrap(),
                "fd7a:115c:a1e0::2/128".parse().unwrap(),
            ],
            allowed_ips,
            endpoints: vec![addr2],
            home_derp: Some(1),
            online: Some(true),
            ..NodeWire::default()
        };

        let mut nm1 = NetmapState {
            self_node: Some(peer1_wire.clone()),
            ..NetmapState::default()
        };
        nm1.peers.insert(2, make_peer2_wire(None));

        let mut nm2 = NetmapState {
            self_node: Some(make_peer2_wire(None)),
            ..NetmapState::default()
        };
        nm2.peers.insert(1, peer1_wire);

        let mut eng1 = MagicsockEngine::new(sk1, dsk1, true);
        let mut eng2 = MagicsockEngine::new(sk2, dsk2, true);
        eng1.sync_netmap(&nm1);
        eng2.sync_netmap(&nm2);

        let build_v4_pkt = |seq: u16| -> Vec<u8> {
            let total: u16 = 30;
            let mut pkt = vec![0u8; usize::from(total)];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&total.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&[100, 64, 0, 2]);
            pkt[16..20].copy_from_slice(&[100, 64, 0, 1]);
            pkt[20..22].copy_from_slice(&1234u16.to_be_bytes());
            pkt[22..24].copy_from_slice(&5678u16.to_be_bytes());
            pkt[24..26].copy_from_slice(&10u16.to_be_bytes());
            pkt[28..30].copy_from_slice(&seq.to_be_bytes());
            pkt
        };
        let build_v6_pkt = |seq: u16| -> Vec<u8> {
            let payload_len: u16 = 10;
            let mut pkt = vec![0u8; 40 + usize::from(payload_len)];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&payload_len.to_be_bytes());
            pkt[6] = 17;
            pkt[7] = 64;
            let src_v6: Ipv6Addr = "fd7a:115c:a1e0::2".parse().unwrap();
            let dst_v6: Ipv6Addr = "fd7a:115c:a1e0::1".parse().unwrap();
            pkt[8..24].copy_from_slice(&src_v6.octets());
            pkt[24..40].copy_from_slice(&dst_v6.octets());
            pkt[40..42].copy_from_slice(&1234u16.to_be_bytes());
            pkt[42..44].copy_from_slice(&5678u16.to_be_bytes());
            pkt[44..46].copy_from_slice(&payload_len.to_be_bytes());
            pkt[48..50].copy_from_slice(&seq.to_be_bytes());
            pkt
        };

        // Complete WireGuard handshake from eng2 -> eng1.
        let mut hs_acts = Vec::new();
        eng2.encapsulate_to_peer(1, &build_v4_pkt(0), &[addr2], now, &mut hs_acts);
        let mut hs_resp = Vec::new();
        for act in hs_acts {
            if let MagicsockAction::SendDerp {
                region_id, data, ..
            } = act
            {
                eng1.handle_derp_packet(region_id, pk2, &data, now, &mut hs_resp);
            }
        }
        let mut sink = Vec::new();
        for act in hs_resp {
            if let MagicsockAction::SendDerp {
                region_id, data, ..
            } = act
            {
                eng2.handle_derp_packet(region_id, pk1, &data, now, &mut sink);
            }
        }

        let seal_and_check = |eng2: &mut MagicsockEngine,
                              eng1: &mut MagicsockEngine,
                              inner: &[u8],
                              via_batch: bool|
         -> bool {
            let mut out = Vec::new();
            eng2.encapsulate_to_peer(1, inner, &[addr2], now, &mut out);
            let wire = out
                .into_iter()
                .find_map(|a| match a {
                    MagicsockAction::SendDerp { data, .. }
                    | MagicsockAction::SendUdp { data, .. }
                        if data.len() >= DATA_OVERHEAD_SZ && data[0] == 4 =>
                    {
                        Some(data)
                    }
                    _ => None,
                })
                .expect("encrypted WireGuard data packet");
            let mut rx_acts = Vec::new();
            if via_batch {
                eng1.stage_udp_datagram_owned(addr2, wire, now, &mut rx_acts);
                eng1.flush_rx_crypto_jobs(now, &mut rx_acts);
            } else {
                eng1.handle_udp_datagram(addr2, &wire, now, &mut rx_acts);
            }
            rx_acts
                .iter()
                .any(|a| matches!(a, MagicsockAction::DeliverInner { .. }))
        };

        // 1. Default `AllowedIPs: None` falls back to `Addresses`, admitting both v4 & v6.
        assert!(seal_and_check(&mut eng2, &mut eng1, &build_v4_pkt(1), true));
        assert!(seal_and_check(&mut eng2, &mut eng1, &build_v6_pkt(2), true));

        // 2. Explicit empty `AllowedIPs: Some(vec![])` must clear cached primary_v4/v6
        //    and drop both v4 & v6 across both batch and serial RX paths.
        nm1.peers.insert(2, make_peer2_wire(Some(Vec::new())));
        eng1.sync_netmap(&nm1);
        assert!(!seal_and_check(
            &mut eng2,
            &mut eng1,
            &build_v4_pkt(3),
            true
        ));
        assert!(!seal_and_check(
            &mut eng2,
            &mut eng1,
            &build_v6_pkt(4),
            true
        ));
        assert!(!seal_and_check(
            &mut eng2,
            &mut eng1,
            &build_v4_pkt(5),
            false
        ));
        assert!(!seal_and_check(
            &mut eng2,
            &mut eng1,
            &build_v6_pkt(6),
            false
        ));

        // 3. Refresh allowing IPv4 only on a dual-stack peer: IPv4 admitted, IPv6 dropped.
        nm1.peers.insert(
            2,
            make_peer2_wire(Some(vec!["100.64.0.2/32".parse().unwrap()])),
        );
        eng1.sync_netmap(&nm1);
        assert!(seal_and_check(&mut eng2, &mut eng1, &build_v4_pkt(7), true));
        assert!(!seal_and_check(
            &mut eng2,
            &mut eng1,
            &build_v6_pkt(8),
            true
        ));

        // 4. Subsequent refresh removing IPv4 and allowing IPv6 only: IPv4 immediately
        //    revoked from fast path, IPv6 admitted.
        nm1.peers.insert(
            2,
            make_peer2_wire(Some(vec!["fd7a:115c:a1e0::2/128".parse().unwrap()])),
        );
        eng1.sync_netmap(&nm1);
        assert!(!seal_and_check(
            &mut eng2,
            &mut eng1,
            &build_v4_pkt(9),
            true
        ));
        assert!(!seal_and_check(
            &mut eng2,
            &mut eng1,
            &build_v4_pkt(10),
            false
        ));
        assert!(seal_and_check(
            &mut eng2,
            &mut eng1,
            &build_v6_pkt(11),
            true
        ));
    }

    #[test]
    fn loopback_endpoints_are_prioritized_over_lan_aliases_when_allowed() {
        // 1. `collect_clean_local_endpoints` advertises `127.0.0.1` and `[::1]`
        //    first when loopback endpoints are enabled, and omits them otherwise.
        let with_lo = collect_clean_local_endpoints(Some(41641), Some(41642), true, &[]);
        assert_eq!(
            with_lo[0].0,
            "127.0.0.1:41641".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(with_lo[1].0, "[::1]:41642".parse::<SocketAddr>().unwrap());
        let without_lo = collect_clean_local_endpoints(Some(41641), Some(41642), false, &[]);
        assert!(without_lo.iter().all(|(sa, _)| !sa.ip().is_loopback()));
        let excluded_lo = collect_clean_local_endpoints(
            Some(41641),
            Some(41642),
            true,
            &["127.0.0.0/8".parse().unwrap(), "::1/128".parse().unwrap()],
        );
        assert!(excluded_lo.iter().all(|(sa, _)| !sa.ip().is_loopback()));

        let sk1 = StaticSecret::from([0x41; 32]);
        let pk1 = PublicKey::from(&sk1).to_bytes();
        let dsk1 = StaticSecret::from([0x42; 32]);
        let dpk1 = PublicKey::from(&dsk1).to_bytes();

        let sk2 = StaticSecret::from([0x51; 32]);
        let pk2 = PublicKey::from(&sk2).to_bytes();
        let dsk2 = StaticSecret::from([0x52; 32]);
        let dpk2 = PublicKey::from(&dsk2).to_bytes();

        let lan1: SocketAddr = "192.168.31.95:45001".parse().unwrap();
        let lo1: SocketAddr = "127.0.0.1:45001".parse().unwrap();
        let lan2: SocketAddr = "192.168.31.95:45002".parse().unwrap();
        let lo2: SocketAddr = "127.0.0.1:45002".parse().unwrap();

        let make_node =
            |id: i64, name: &str, v4: &str, pk: [u8; 32], dpk: [u8; 32], eps: Vec<SocketAddr>| {
                NodeWire {
                    id,
                    name: format!("{name}.tailnet.example."),
                    key: format_prefixed_key(KEY_PREFIX_NODE, &pk),
                    disco_key: Some(format_prefixed_key(KEY_PREFIX_DISCO, &dpk)),
                    addresses: vec![format!("{v4}/32").parse().unwrap()],
                    endpoints: eps,
                    home_derp: Some(1),
                    online: Some(true),
                    ..NodeWire::default()
                }
            };

        let mut nm1 = NetmapState {
            self_node: Some(make_node(1, "n1", "100.64.0.1", pk1, dpk1, vec![lo1, lan1])),
            ..NetmapState::default()
        };
        nm1.peers.insert(
            2,
            make_node(2, "n2", "100.64.0.2", pk2, dpk2, vec![lan2, lo2]),
        );

        let mut nm2 = NetmapState {
            self_node: Some(make_node(2, "n2", "100.64.0.2", pk2, dpk2, vec![lo2, lan2])),
            ..NetmapState::default()
        };
        nm2.peers.insert(
            1,
            make_node(1, "n1", "100.64.0.1", pk1, dpk1, vec![lan1, lo1]),
        );

        let mut eng1 = MagicsockEngine::new(sk1.clone(), dsk1.clone(), true);
        let mut eng2 = MagicsockEngine::new(sk2, dsk2, true);
        eng1.sync_netmap(&nm1);
        eng2.sync_netmap(&nm2);

        let t0 = Instant::now();
        let mut ping_acts = Vec::new();
        let _ = eng1.initiate_diagnostic_ping("n2", &[lo1, lan1], t0, &mut ping_acts);

        let ping_to = |acts: &[MagicsockAction], target: SocketAddr| -> Bytes {
            acts.iter()
                .find_map(|a| match a {
                    MagicsockAction::SendUdp { dst, data } if *dst == target => Some(data.clone()),
                    _ => None,
                })
                .expect("DISCO ping to target")
        };

        let mut pong_lan_acts = Vec::new();
        eng2.handle_udp_datagram(lan1, &ping_to(&ping_acts, lan2), t0, &mut pong_lan_acts);
        let pong_lan = pong_lan_acts
            .into_iter()
            .find_map(|a| match a {
                MagicsockAction::SendUdp { data, .. } => Some(data),
                _ => None,
            })
            .expect("LAN Pong");

        let mut pong_lo_acts = Vec::new();
        eng2.handle_udp_datagram(lo1, &ping_to(&ping_acts, lo2), t0, &mut pong_lo_acts);
        let pong_lo = pong_lo_acts
            .into_iter()
            .find_map(|a| match a {
                MagicsockAction::SendUdp { data, .. } => Some(data),
                _ => None,
            })
            .expect("loopback Pong");

        // 2. LAN Pong arrives first at +200µs, loopback Pong arrives later at +800µs:
        //    loopback still overrides LAN when allow_loopback_endpoints is true.
        let mut sink = Vec::new();
        eng1.handle_udp_datagram(lan2, &pong_lan, t0 + Duration::from_micros(200), &mut sink);
        assert_eq!(
            eng1.peer_statuses(None, t0 + Duration::from_micros(200))[0]
                .endpoint
                .as_deref(),
            Some("192.168.31.95:45002")
        );
        eng1.handle_udp_datagram(lo2, &pong_lo, t0 + Duration::from_micros(800), &mut sink);
        assert_eq!(
            eng1.peer_statuses(None, t0 + Duration::from_micros(800))[0]
                .endpoint
                .as_deref(),
            Some("127.0.0.1:45002"),
            "loopback Pong must promote best_addr over LAN alias even with higher RTT"
        );

        // 3. A subsequent faster LAN Pong while loopback is trusted must NOT demote it.
        let t1 = t0 + Duration::from_millis(50);
        let mut ping_acts2 = Vec::new();
        let _ = eng1.initiate_diagnostic_ping("n2", &[lo1, lan1], t1, &mut ping_acts2);
        let mut pong_lan2 = Vec::new();
        eng2.handle_udp_datagram(lan1, &ping_to(&ping_acts2, lan2), t1, &mut pong_lan2);
        let pong_lan2 = pong_lan2
            .into_iter()
            .find_map(|a| match a {
                MagicsockAction::SendUdp { data, .. } => Some(data),
                _ => None,
            })
            .expect("second LAN Pong");
        eng1.handle_udp_datagram(lan2, &pong_lan2, t1 + Duration::from_micros(50), &mut sink);
        assert_eq!(
            eng1.peer_statuses(None, t1 + Duration::from_micros(50))[0]
                .endpoint
                .as_deref(),
            Some("127.0.0.1:45002"),
            "trusted loopback path must not be demoted by a faster LAN Pong"
        );

        // 4. Once loopback trust expires, a LAN Pong fails over cleanly.
        let t_exp = t1 + DIRECT_PATH_TRUST_DURATION + Duration::from_secs(1);
        let mut ping_acts3 = Vec::new();
        let _ = eng1.initiate_diagnostic_ping("n2", &[lo1, lan1], t_exp, &mut ping_acts3);
        let mut pong_lan3 = Vec::new();
        eng2.handle_udp_datagram(lan1, &ping_to(&ping_acts3, lan2), t_exp, &mut pong_lan3);
        let pong_lan3 = pong_lan3
            .into_iter()
            .find_map(|a| match a {
                MagicsockAction::SendUdp { data, .. } => Some(data),
                _ => None,
            })
            .expect("failover LAN Pong");
        eng1.handle_udp_datagram(
            lan2,
            &pong_lan3,
            t_exp + Duration::from_micros(100),
            &mut sink,
        );
        assert_eq!(
            eng1.peer_statuses(None, t_exp + Duration::from_micros(100))[0]
                .endpoint
                .as_deref(),
            Some("192.168.31.95:45002"),
            "LAN Pong must take over after loopback trust expires"
        );

        // 5. Authenticated WireGuard RX from loopback upgrades a LAN best_addr immediately
        //    (avoiding asymmetric lo0/en0 routing) on both batch and serial RX paths.
        let build_v4_pkt = |src_last: u8, dst_last: u8, seq: u16| -> Vec<u8> {
            let total: u16 = 30;
            let mut pkt = vec![0u8; usize::from(total)];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&total.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&[100, 64, 0, src_last]);
            pkt[16..20].copy_from_slice(&[100, 64, 0, dst_last]);
            pkt[20..22].copy_from_slice(&1234u16.to_be_bytes());
            pkt[22..24].copy_from_slice(&5678u16.to_be_bytes());
            pkt[24..26].copy_from_slice(&10u16.to_be_bytes());
            pkt[28..30].copy_from_slice(&seq.to_be_bytes());
            pkt
        };
        let t_wg = t_exp + Duration::from_millis(10);
        let mut hs = Vec::new();
        eng2.encapsulate_to_peer(1, &build_v4_pkt(2, 1, 0), &[lo2], t_wg, &mut hs);
        let mut hs_resp = Vec::new();
        for act in hs {
            if let MagicsockAction::SendDerp {
                region_id, data, ..
            } = act
            {
                eng1.handle_derp_packet(region_id, pk2, &data, t_wg, &mut hs_resp);
            }
        }
        for act in hs_resp {
            match act {
                MagicsockAction::SendDerp {
                    region_id, data, ..
                } => {
                    eng2.handle_derp_packet(region_id, pk1, &data, t_wg, &mut sink);
                }
                MagicsockAction::SendUdp { data, .. } => {
                    eng2.handle_udp_datagram(lan1, &data, t_wg, &mut sink);
                }
                _ => {}
            }
        }
        let mut data_out = Vec::new();
        eng2.encapsulate_to_peer(1, &build_v4_pkt(2, 1, 1), &[lo2], t_wg, &mut data_out);
        let wire = data_out
            .into_iter()
            .find_map(|a| match a {
                MagicsockAction::SendDerp { data, .. } | MagicsockAction::SendUdp { data, .. }
                    if data.len() >= DATA_OVERHEAD_SZ && data[0] == 4 =>
                {
                    Some(data)
                }
                _ => None,
            })
            .expect("WG data frame");
        let mut rx_acts = Vec::new();
        eng1.stage_udp_datagram_owned(lo2, wire, t_wg, &mut rx_acts);
        eng1.flush_rx_crypto_jobs(t_wg, &mut rx_acts);
        assert_eq!(
            eng1.peer_statuses(None, t_wg)[0].endpoint.as_deref(),
            Some("127.0.0.1:45002"),
            "authenticated WG RX from loopback must promote LAN best_addr on batch path"
        );

        // Verify the serial `handle_udp_datagram` WG RX path also promotes loopback
        // over a LAN `best_addr` after trust expires and fails over to LAN.
        let t_ser = t_wg + DIRECT_PATH_TRUST_DURATION + Duration::from_secs(1);
        let mut ping_ser = Vec::new();
        let _ = eng1.initiate_diagnostic_ping("n2", &[lo1, lan1], t_ser, &mut ping_ser);
        let mut pong_ser_acts = Vec::new();
        eng2.handle_udp_datagram(lan1, &ping_to(&ping_ser, lan2), t_ser, &mut pong_ser_acts);
        let pong_ser = pong_ser_acts
            .into_iter()
            .find_map(|a| match a {
                MagicsockAction::SendUdp { data, .. } => Some(data),
                _ => None,
            })
            .expect("serial-check LAN Pong");
        eng1.handle_udp_datagram(
            lan2,
            &pong_ser,
            t_ser + Duration::from_micros(100),
            &mut sink,
        );
        assert_eq!(
            eng1.peer_statuses(None, t_ser + Duration::from_micros(100))[0]
                .endpoint
                .as_deref(),
            Some("192.168.31.95:45002")
        );
        let mut data_out2 = Vec::new();
        eng2.encapsulate_to_peer(1, &build_v4_pkt(2, 1, 2), &[lo2], t_ser, &mut data_out2);
        let wire2 = data_out2
            .into_iter()
            .find_map(|a| match a {
                MagicsockAction::SendDerp { data, .. } | MagicsockAction::SendUdp { data, .. }
                    if data.len() >= DATA_OVERHEAD_SZ && data[0] == 4 =>
                {
                    Some(data)
                }
                _ => None,
            })
            .expect("second WG data frame");
        let mut rx_ser = Vec::new();
        eng1.handle_udp_datagram(lo2, &wire2, t_ser + Duration::from_millis(1), &mut rx_ser);
        assert_eq!(
            eng1.peer_statuses(None, t_ser + Duration::from_millis(1))[0]
                .endpoint
                .as_deref(),
            Some("127.0.0.1:45002"),
            "authenticated WG RX from loopback must promote LAN best_addr on serial path"
        );

        // 6. When allow_loopback_endpoints is false, loopback endpoints are filtered
        //    and never promoted over a LAN path.
        let mut eng_prod = MagicsockEngine::new(sk1, dsk1, false);
        eng_prod.sync_netmap(&nm1);
        let mut prod_pings = Vec::new();
        let _ = eng_prod.initiate_diagnostic_ping("n2", &[lan1], t0, &mut prod_pings);
        assert!(
            prod_pings.iter().all(
                |a| !matches!(a, MagicsockAction::SendUdp { dst, .. } if dst.ip().is_loopback())
            ),
            "production mode must never probe loopback endpoints"
        );
    }
}
