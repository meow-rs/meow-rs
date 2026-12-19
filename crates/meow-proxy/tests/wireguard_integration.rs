#![cfg(feature = "wireguard")]
//! WireGuard adapter integration (issue #899 Phase-1, spec §7.3).
//!
//! Two layers are exercised here over **real loopback UDP** — no external
//! binaries, no TUN device:
//!
//! - `adapter_handshake_and_udp_datagram_decapsulates_at_peer`: a real
//!   `WireGuardAdapter` → pump actor → endpoint UDP socket ↔ a responder
//!   `meow_wireguard::Tunn` playing the WG peer. The test performs a real
//!   Noise handshake, sends one UDP flow datagram through
//!   `dial_udp`/`write_packet`, and asserts the decapsulated inner packet
//!   is the expected IPv4+UDP datagram byte-for-byte (tunnel source
//!   address, destination, payload). This is the honest MVP gate: the
//!   adapter → smoltcp → boringtun → wire → peer path is proven end to
//!   end in-process. (The pure `Tunn`↔`Tunn` crypto/transport roundtrip
//!   without the adapter lives in `meow-wireguard/tests/wg_vectors.rs`.)
//!
//! - `reserved_bytes_mutate_outbound_wire_datagrams`: the same real wire,
//!   asserting the post-encapsulation `reserved` mutation (bytes 1–4 of
//!   the WG header) leaves the pump — the Cloudflare WARP client
//!   identifier. A standard peer treats non-zero reserved bytes as an
//!   invalid packet (boringtun reads the first 4 bytes as one LE type
//!   word), so the assertion happens on the *raw datagram* at the socket,
//!   and the test only proves mutation on the wire, not interop with a
//!   WARP-unaware responder.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use meow_common::{AdapterType, MeowError, Metadata, Network, ProxyAdapter};
use meow_proxy::dialer::DirectDialer;
use meow_proxy::{WireGuardAdapter, WireGuardConfig};
use meow_wireguard::x25519::{PublicKey, StaticSecret};
use meow_wireguard::{Tunn, TunnResult};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The initiator's fixed secret (any 32 bytes are a valid unclamped
/// secret); the responder peer is [0x22; 32].
const INITIATOR_PRIVATE: [u8; 32] = [0x11u8; 32];
const RESPONDER_PRIVATE: [u8; 32] = [0x22u8; 32];

fn wg_config(endpoint: SocketAddr, reserved: Option<[u8; 3]>) -> WireGuardConfig {
    let responder_public = PublicKey::from(&StaticSecret::from(RESPONDER_PRIVATE));
    WireGuardConfig {
        name: "wg-test".into(),
        server: endpoint.ip().to_string(),
        port: endpoint.port(),
        private_key: INITIATOR_PRIVATE,
        public_key: *responder_public.as_bytes(),
        pre_shared_key: None,
        ip: Some(Ipv4Addr::new(10, 0, 0, 2)),
        ipv6: None,
        // Empty → the adapter applies the catch-all 0.0.0.0/0 + ::/0.
        allowed_ips: vec![],
        reserved,
        mtu: 1420,
        udp: true,
        remote_dns_resolve: true,
        persistent_keepalive: 0,
        dns: vec![],
    }
}

#[test]
fn adapter_surface_reports_type_addr_and_udp_support() {
    let adapter = WireGuardAdapter::new(wg_config("127.0.0.1:51820".parse().unwrap(), None))
        .expect("valid config constructs");
    assert_eq!(adapter.name(), "wg-test");
    assert_eq!(adapter.adapter_type(), AdapterType::WireGuard);
    // IPv4-literal endpoints normalize to host:port display form.
    assert_eq!(adapter.addr(), "127.0.0.1:51820");
    assert!(adapter.support_udp());

    let no_udp = WireGuardAdapter::new(WireGuardConfig {
        udp: false,
        ..wg_config("127.0.0.1:51820".parse().unwrap(), None)
    })
    .unwrap();
    assert!(!no_udp.support_udp());
}

#[test]
fn adapter_new_rejects_bad_material() {
    let mut cfg = wg_config("127.0.0.1:51820".parse().unwrap(), None);
    cfg.private_key = [0u8; 32];
    assert!(WireGuardAdapter::new(cfg).is_err(), "all-zero private key");

    let mut cfg = wg_config("127.0.0.1:51820".parse().unwrap(), None);
    cfg.server.clear();
    assert!(WireGuardAdapter::new(cfg).is_err(), "empty server");

    let mut cfg = wg_config("127.0.0.1:51820".parse().unwrap(), None);
    cfg.port = 0;
    assert!(WireGuardAdapter::new(cfg).is_err(), "zero port");

    // inner_mtu = 600 - 64 = 536 < 576 → the adapter's own floor.
    let mut cfg = wg_config("127.0.0.1:51820".parse().unwrap(), None);
    cfg.mtu = 600;
    assert!(WireGuardAdapter::new(cfg).is_err(), "mtu too small");
}

/// IPv4+UDP datagram assertion: `pkt` is a raw inner tunnel packet —
/// version 4, protocol 17, `src` → `dst`, destination port and payload.
fn assert_ipv4_udp(pkt: &[u8], src: Ipv4Addr, dst: Ipv4Addr, dst_port: u16, payload: &[u8]) {
    assert!(pkt.len() >= 28, "IPv4+UDP packet is at least 28B: {pkt:?}");
    assert_eq!(pkt[0] >> 4, 4, "IPv4 version nibble: {pkt:?}");
    assert_eq!(pkt[9], 17, "IPv4 protocol must be UDP (17): {pkt:?}");
    assert_eq!(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]), src);
    assert_eq!(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]), dst);
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    let udp = &pkt[ihl..];
    assert_eq!(u16::from_be_bytes([udp[2], udp[3]]), dst_port);
    assert_eq!(
        &udp[8..8 + payload.len()],
        payload,
        "UDP payload must survive the tunnel byte-for-byte"
    );
}

/// The responder half of the loopback wire: a real UDP socket driven by
/// a responder `Tunn` answering the initiator's handshake and forwarding
/// each decapsulated inner packet into `seen_rx`. Returns the bound
/// endpoint address, the packet channel, and the task handle.
fn spawn_wg_responder() -> (
    SocketAddr,
    tokio::sync::mpsc::Receiver<Vec<u8>>,
    tokio::task::JoinHandle<()>,
) {
    let responder_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind responder");
    responder_sock.set_nonblocking(true).expect("nonblocking");
    let responder_sock = tokio::net::UdpSocket::from_std(responder_sock).expect("tokio socket");
    let endpoint = responder_sock.local_addr().unwrap();
    let initiator_public = PublicKey::from(&StaticSecret::from(INITIATOR_PRIVATE));
    let mut responder_tunn = Tunn::new(
        StaticSecret::from(RESPONDER_PRIVATE),
        initiator_public,
        None,
        None,
        7,
        None,
    );
    let (seen_tx, seen_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
    let responder_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut dst = vec![0u8; 2048];
        loop {
            let (n, peer) = responder_sock.recv_from(&mut buf).await.expect("recv_from");
            let mut datagram: &[u8] = &buf[..n];
            // boringtun contract: a `WriteToNetwork` result means "call
            // again with an empty datagram" until it stops producing
            // output — that is how packets queued behind the handshake
            // flush onto the wire.
            loop {
                match responder_tunn.decapsulate(None, datagram, &mut dst) {
                    TunnResult::WriteToNetwork(pkt) => {
                        let out = pkt.to_vec();
                        responder_sock.send_to(&out, peer).await.expect("send_to");
                        datagram = &[];
                    }
                    TunnResult::WriteToTunnelV4(plain, _) => {
                        let _ = seen_tx.send(plain.to_vec()).await;
                        break;
                    }
                    TunnResult::WriteToTunnelV6(..) | TunnResult::Done | TunnResult::Err(_) => {
                        break
                    }
                }
            }
        }
    });
    (endpoint, seen_rx, responder_task)
}

/// One UDP flow end to end: adapter → smoltcp → Noise session → real UDP
/// → responder `Tunn` → decapsulated inner packet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adapter_handshake_and_udp_datagram_decapsulates_at_peer() {
    // ── Responder side: a real UDP socket driven by a responder Tunn ──
    let (endpoint, mut seen_rx, responder_task) = spawn_wg_responder();

    // ── Initiator side: the real adapter + pump ───────────────────────
    let adapter = WireGuardAdapter::new(wg_config(endpoint, None)).expect("construct adapter");
    let dst_addr: SocketAddr = "10.9.9.9:53".parse().unwrap();
    let meta = Metadata {
        network: Network::Udp,
        dst_ip: Some(dst_addr.ip()),
        dst_port: dst_addr.port(),
        ..Metadata::default()
    };
    let conn = adapter.dial_udp(&meta).await.expect("udp bind");
    conn.write_packet(b"meow-ping", &dst_addr)
        .await
        .expect("write_packet");

    // ── The peer must see the decapsulated datagram ───────────────────
    let inner = tokio::time::timeout(Duration::from_secs(15), seen_rx.recv())
        .await
        .expect("handshake + datagram must decapsulate within 15s")
        .expect("responder stays up");
    assert_ipv4_udp(
        &inner,
        Ipv4Addr::new(10, 0, 0, 2),
        Ipv4Addr::new(10, 9, 9, 9),
        53,
        b"meow-ping",
    );

    adapter.reset_sessions();
    responder_task.abort();
}

/// The `dialer-proxy` endpoint path (issue #899): the adapter's UDP
/// endpoint transport opens via `dial_udp_conn` + the `ProxyEndpoint`
/// channel bridge instead of a raw socket. `DirectDialer` returns a
/// `ConnectedUdpConn` (a connected raw socket), so this leg proves the
/// full bridge path — handshake + UDP datagram — is byte-for-byte
/// equivalent to the direct `bind_endpoint` path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adapter_udp_datagram_via_udp_dialer_decapsulates_at_peer() {
    let (endpoint, mut seen_rx, responder_task) = spawn_wg_responder();

    let adapter = WireGuardAdapter::new(wg_config(endpoint, None))
        .expect("construct adapter")
        .with_dialer(Arc::new(DirectDialer));
    let dst_addr: SocketAddr = "10.9.9.9:53".parse().unwrap();
    let meta = Metadata {
        network: Network::Udp,
        dst_ip: Some(dst_addr.ip()),
        dst_port: dst_addr.port(),
        ..Metadata::default()
    };
    let conn = adapter.dial_udp(&meta).await.expect("udp bind via dialer");
    conn.write_packet(b"meow-ping-dialer", &dst_addr)
        .await
        .expect("write_packet");

    let inner = tokio::time::timeout(Duration::from_secs(15), seen_rx.recv())
        .await
        .expect("handshake + datagram via dialer endpoint within 15s")
        .expect("responder stays up");
    assert_ipv4_udp(
        &inner,
        Ipv4Addr::new(10, 0, 0, 2),
        Ipv4Addr::new(10, 9, 9, 9),
        53,
        b"meow-ping-dialer",
    );

    adapter.reset_sessions();
    responder_task.abort();
}

/// `remote-dns-resolve: false` must refuse a domain dial at resolve time —
/// before any pump work happens (spec §4.4).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_dns_resolve_false_rejects_domain_dial() {
    let adapter = WireGuardAdapter::new(WireGuardConfig {
        remote_dns_resolve: false,
        ..wg_config("127.0.0.1:51820".parse().unwrap(), None)
    })
    .expect("construct adapter");
    // `localhost` is deliberately resolvable: an `example.invalid` dial
    // would fail in DNS anyway, so the assertion could not tell the flag
    // check from a lookup failure. `remote-dns-resolve: false` must fire
    // *before* resolution — the message names the flag.
    let meta = Metadata {
        network: Network::Tcp,
        host: "localhost".into(),
        dst_port: 443,
        ..Metadata::default()
    };
    match adapter.dial_tcp(&meta).await {
        Err(MeowError::Dns(e)) => {
            assert!(
                e.contains("remote-dns-resolve"),
                "flag error must name remote-dns-resolve, got: {e}"
            );
        }
        Err(e) => panic!("expected Dns error for a domain dial, got {e:?}"),
        Ok(_) => panic!("expected Dns error for a domain dial, got a live conn"),
    }
}

/// The `reserved` WARP identifier is a post-encapsulation mutation of
/// bytes 1–4 of every outbound WG datagram (boringtun has no reserved-byte
/// API). Asserted on the raw wire datagram — a standard responder rejects
/// mutated packets, so this leg only watches the wire for a few sends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reserved_bytes_mutate_outbound_wire_datagrams() {
    const RESERVED: [u8; 3] = [13, 53, 133];

    let responder_sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind responder");
    let endpoint = responder_sock.local_addr().unwrap();
    let adapter =
        WireGuardAdapter::new(wg_config(endpoint, Some(RESERVED))).expect("construct adapter");

    // Any dial spawns the pump, which kicks the WG handshake immediately.
    let meta = Metadata {
        network: Network::Udp,
        dst_ip: Some(Ipv4Addr::new(10, 9, 9, 9).into()),
        dst_port: 53,
        ..Metadata::default()
    };
    let _conn = adapter.dial_udp(&meta).await.expect("udp bind");

    // Watch the raw wire: every datagram the pump emits (handshake
    // initiation and its retransmissions) must carry the reserved bytes —
    // byte 0 is the message type, bytes 1..4 are the field WARP reads.
    let mut checked = 0;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut buf = [0u8; 2048];
    while checked < 2 {
        let (n, _peer) = tokio::time::timeout_at(deadline, responder_sock.recv_from(&mut buf))
            .await
            .expect("the pump must emit WG datagrams")
            .expect("recv_from");
        assert!(n >= 4, "WG datagram has a 4-byte type+reserved word");
        assert_eq!(&buf[1..4], &RESERVED, "reserved bytes must be written");
        checked += 1;
    }

    adapter.reset_sessions();
}

// ── raw inner-packet crafting ───────────────────────────────────────────

/// RFC 1071 one's-complement checksum.
fn inet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, rem) = data.as_chunks::<2>();
    for &w in chunks {
        sum += u32::from(u16::from_be_bytes(w));
    }
    if let Some(&b) = rem.first() {
        sum += u32::from(b) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;

/// A decapsulated inner IPv4+TCP segment, fields the responder needs.
struct TcpSeg<'a> {
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    sport: u16,
    dport: u16,
    seq: u32,
    flags: u8,
    options: &'a [u8],
    payload: &'a [u8],
}

fn parse_ipv4_tcp(pkt: &[u8]) -> Option<TcpSeg<'_>> {
    if pkt.len() < 40 || pkt[0] >> 4 != 4 || pkt[9] != 6 {
        return None;
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if pkt.len() < ihl + 20 {
        return None;
    }
    // The device advertises `Checksum::Tx` — software-compute on send —
    // so the responder plays the role of the peer's kernel stack and
    // verifies both checksums: a zero or wrong TCP checksum means the
    // TX path forgot to fill it, and the packet is refused exactly the
    // way a real peer's stack would refuse it.
    if inet_checksum(&pkt[..ihl]) != 0 {
        return None; // IPv4 header checksum (field included) must fold to 0
    }
    let t = &pkt[ihl..];
    let off = usize::from(t[12] >> 4) * 4;
    if t.len() < off || off < 20 {
        return None;
    }
    if u16::from_be_bytes([t[16], t[17]]) == 0 {
        return None; // TCP checksum was never computed
    }
    let mut pseudo = Vec::with_capacity(12 + t.len());
    pseudo.extend_from_slice(&pkt[12..16]);
    pseudo.extend_from_slice(&pkt[16..20]);
    pseudo.extend_from_slice(&[0, 6]);
    pseudo.extend_from_slice(&(t.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(t);
    if inet_checksum(&pseudo) != 0 {
        return None; // pseudo-header + segment must fold to 0
    }
    Some(TcpSeg {
        src_ip: Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
        dst_ip: Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
        sport: u16::from_be_bytes([t[0], t[1]]),
        dport: u16::from_be_bytes([t[2], t[3]]),
        seq: u32::from_be_bytes(t[4..8].try_into().ok()?),
        flags: t[13],
        options: &t[20..off],
        payload: &t[off..],
    })
}

/// Both halves of a TCP 4-tuple for packet crafting.
struct TcpEnds {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
}

/// A checksummed IPv4+TCP segment — `ChannelDevice` advertises
/// `Checksum::Tx` (compute on send, skip RX verification), so nothing
/// on our side drops a bad checksum; the responder's own
/// `parse_ipv4_tcp` does the rejecting instead, which is exactly what
/// makes a real pseudo-header checksum mandatory here. `options` must
/// be 4-byte aligned already (NOP-padded); pass `&[]` for a bare header.
fn build_ipv4_tcp(
    ends: &TcpEnds,
    seq: u32,
    ack: u32,
    flags: u8,
    options: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    debug_assert_eq!(options.len() % 4, 0, "TCP options must be 4-aligned");
    let tcp_len = 20 + options.len() + payload.len();
    let total_len = 20 + tcp_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&ends.src.octets());
    pkt[16..20].copy_from_slice(&ends.dst.octets());
    let ip_sum = inet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    {
        let t = &mut pkt[20..];
        t[0..2].copy_from_slice(&ends.sport.to_be_bytes());
        t[2..4].copy_from_slice(&ends.dport.to_be_bytes());
        t[4..8].copy_from_slice(&seq.to_be_bytes());
        t[8..12].copy_from_slice(&ack.to_be_bytes());
        t[12] = (((20 + options.len()) / 4) as u8) << 4;
        t[13] = flags;
        t[14..16].copy_from_slice(&64240u16.to_be_bytes());
        t[20..20 + options.len()].copy_from_slice(options);
        t[20 + options.len()..].copy_from_slice(payload);
    }
    let mut pseudo = Vec::with_capacity(12 + tcp_len);
    pseudo.extend_from_slice(&ends.src.octets());
    pseudo.extend_from_slice(&ends.dst.octets());
    pseudo.extend_from_slice(&[0, 6]);
    pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&pkt[20..]);
    let c = inet_checksum(&pseudo);
    pkt[36..38].copy_from_slice(&c.to_be_bytes());
    pkt
}

/// IPv4+UDP datagram with checksum 0 (legal for IPv4 per RFC 768).
fn build_ipv4_udp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let ip_sum = inet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    let u = &mut pkt[20..];
    u[0..2].copy_from_slice(&sport.to_be_bytes());
    u[2..4].copy_from_slice(&dport.to_be_bytes());
    u[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    // u[6..8] checksum stays 0.
    u[8..].copy_from_slice(payload);
    pkt
}

/// The responder side of every real-wire test: a UDP socket + a responder
/// `Tunn`. `on_inner` is called with each decapsulated inner packet and
/// may return an inner packet to encapsulate back to the initiator.
async fn spawn_responder<F>(
    mut on_inner: F,
) -> (
    SocketAddr,
    tokio::task::JoinHandle<()>,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
)
where
    F: FnMut(&[u8]) -> Option<Vec<u8>> + Send + 'static,
{
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind responder");
    let endpoint = sock.local_addr().unwrap();
    let initiator_public = PublicKey::from(&StaticSecret::from(INITIATOR_PRIVATE));
    let mut tunn = Tunn::new(
        StaticSecret::from(RESPONDER_PRIVATE),
        initiator_public,
        None,
        None,
        7,
        None,
    );
    let initiations = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let inits = std::sync::Arc::clone(&initiations);
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut dst = vec![0u8; 2048];
        loop {
            let (n, peer) = sock.recv_from(&mut buf).await.expect("recv_from");
            if n >= 4 && buf[0] == 1 {
                inits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            let mut datagram: &[u8] = &buf[..n];
            loop {
                match tunn.decapsulate(None, datagram, &mut dst) {
                    TunnResult::WriteToNetwork(pkt) => {
                        let out = pkt.to_vec();
                        sock.send_to(&out, peer).await.expect("send_to");
                        datagram = &[];
                    }
                    TunnResult::WriteToTunnelV4(plain, _)
                    | TunnResult::WriteToTunnelV6(plain, _) => {
                        if let Some(inner) = on_inner(plain) {
                            let mut out = vec![0u8; 2048];
                            match tunn.encapsulate(&inner, &mut out) {
                                TunnResult::WriteToNetwork(w) => {
                                    let w = w.to_vec();
                                    sock.send_to(&w, peer).await.expect("reply");
                                }
                                other => panic!("encapsulate: {other:?}"),
                            }
                        }
                        break;
                    }
                    TunnResult::Done | TunnResult::Err(_) => break,
                }
            }
        }
    });
    (endpoint, task, initiations)
}

/// TCP through the whole path end to end: smoltcp SYN → responder's
/// crafted SYN-ACK → Established → payload echoed back byte-for-byte.
/// This is the test that pins the pre-Established EOF race: a `Closed`
/// event queued while the socket sat in SynSent would make the very first
/// `poll_read` on the delivered stream return EOF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_stream_echoes_through_full_tunnel() {
    // The responder speaks just enough TCP to be an echo server: server
    // sequence space starts at 5000 and advances per byte (SYN/FIN count
    // as one).
    let mut srv_next = 5001u32;
    let (endpoint, responder_task, _inits) = spawn_responder(move |pkt| {
        let seg = parse_ipv4_tcp(pkt)?;
        let (seq, ack, flags, payload): (u32, u32, u8, Vec<u8>) =
            if seg.flags & TCP_SYN != 0 && seg.flags & TCP_ACK == 0 {
                (5000, seg.seq.wrapping_add(1), TCP_SYN | TCP_ACK, Vec::new())
            } else if seg.flags & TCP_FIN != 0 {
                let reply = (
                    srv_next,
                    seg.seq
                        .wrapping_add(u32::try_from(seg.payload.len()).unwrap())
                        .wrapping_add(1),
                    TCP_FIN | TCP_ACK,
                    Vec::new(),
                );
                srv_next = srv_next.wrapping_add(1);
                reply
            } else if !seg.payload.is_empty() {
                let len = u32::try_from(seg.payload.len()).unwrap();
                let reply = (
                    srv_next,
                    seg.seq.wrapping_add(len),
                    TCP_PSH | TCP_ACK,
                    seg.payload.to_vec(),
                );
                srv_next = srv_next.wrapping_add(len);
                reply
            } else {
                return None; // pure ACK / keepalive — nothing to answer
            };
        Some(build_ipv4_tcp(
            &TcpEnds {
                src: seg.dst_ip,
                dst: seg.src_ip,
                sport: seg.dport,
                dport: seg.sport,
            },
            seq,
            ack,
            flags,
            &[],
            &payload,
        ))
    })
    .await;
    let adapter = WireGuardAdapter::new(wg_config(endpoint, None)).expect("construct adapter");
    let meta = Metadata {
        network: Network::Tcp,
        dst_ip: Some(Ipv4Addr::new(10, 9, 9, 9).into()),
        dst_port: 443,
        host: "10.9.9.9".into(),
        ..Metadata::default()
    };
    let mut conn = tokio::time::timeout(Duration::from_secs(15), adapter.dial_tcp(&meta))
        .await
        .expect("dial must finish within the WG handshake window")
        .expect("dial_tcp");
    conn.write_all(b"meow-tcp-echo")
        .await
        .expect("stream write");
    let mut buf = vec![0u8; b"meow-tcp-echo".len()];
    tokio::time::timeout(Duration::from_secs(10), conn.read_exact(&mut buf))
        .await
        .expect("echo must return within 10s")
        .expect("stream read");
    assert_eq!(&buf, b"meow-tcp-echo", "echo must round-trip byte-for-byte");

    adapter.reset_sessions();
    responder_task.abort();
}

/// UDP ingress: the responder encapsulates an inner IPv4+UDP reply back
/// to the flow's socket — proves `decapsulate` → device rx → smoltcp →
/// `read_packet` delivery, not just egress.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_ingress_reaches_read_packet() {
    let (endpoint, responder_task, _inits) = spawn_responder(|pkt| {
        if pkt.len() < 28 || pkt[0] >> 4 != 4 || pkt[9] != 17 {
            return None;
        }
        let ihl = usize::from(pkt[0] & 0x0f) * 4;
        let u = &pkt[ihl..];
        // Same `Checksum::Tx` gate as `parse_ipv4_tcp`: the IP header
        // checksum must fold to 0 and the UDP checksum must exist and
        // verify — a zero field is RFC-legal for senders that don't
        // checksum, but ours must compute it.
        if inet_checksum(&pkt[..ihl]) != 0 || u16::from_be_bytes([u[6], u[7]]) == 0 {
            return None;
        }
        let mut pseudo = Vec::with_capacity(12 + u.len());
        pseudo.extend_from_slice(&pkt[12..16]);
        pseudo.extend_from_slice(&pkt[16..20]);
        pseudo.extend_from_slice(&[0, 17]);
        pseudo.extend_from_slice(&(u.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(u);
        if inet_checksum(&pseudo) != 0 {
            return None;
        }
        let sport = u16::from_be_bytes([u[0], u[1]]);
        let dport = u16::from_be_bytes([u[2], u[3]]);
        let payload = &u[8..];
        if payload != b"meow-ping" {
            return None;
        }
        Some(build_ipv4_udp(
            Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
            Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
            dport,
            sport,
            b"meow-pong",
        ))
    })
    .await;
    let adapter = WireGuardAdapter::new(wg_config(endpoint, None)).expect("construct adapter");
    let dst_addr: SocketAddr = "10.9.9.9:53".parse().unwrap();
    let meta = Metadata {
        network: Network::Udp,
        dst_ip: Some(dst_addr.ip()),
        dst_port: dst_addr.port(),
        ..Metadata::default()
    };
    let conn = adapter.dial_udp(&meta).await.expect("udp bind");
    conn.write_packet(b"meow-ping", &dst_addr)
        .await
        .expect("write_packet");

    let mut buf = [0u8; 512];
    let (n, src) = tokio::time::timeout(Duration::from_secs(15), conn.read_packet(&mut buf))
        .await
        .expect("reply must arrive within 15s")
        .expect("read_packet");
    assert_eq!(&buf[..n], b"meow-pong", "ingress payload byte-for-byte");
    assert_eq!(src, dst_addr, "reply source is the inner destination");

    adapter.reset_sessions();
    responder_task.abort();
}

/// `allowed-ips` and tunnel-family policy reject at the adapter — before
/// any handshake work — at both dial_tcp and dial_udp (spec §3.5).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adapter_rejects_outside_allowed_ips_and_family() {
    let adapter = WireGuardAdapter::new(WireGuardConfig {
        // v4 target inside the declared range; v6 covered by ::/0 so the
        // family check (not the allowed-ips check) is what fires for v6.
        allowed_ips: vec!["10.0.0.0/8".parse().unwrap(), "::/0".parse().unwrap()],
        ..wg_config("127.0.0.1:51820".parse().unwrap(), None)
    })
    .expect("construct adapter");

    let meta = Metadata {
        network: Network::Udp,
        dst_ip: Some(Ipv4Addr::new(8, 8, 8, 8).into()),
        dst_port: 53,
        ..Metadata::default()
    };
    let err = adapter
        .dial_udp(&meta)
        .await
        .err()
        .expect("udp dial outside allowed-ips must fail");
    assert!(
        err.to_string().contains("outside allowed-ips"),
        "udp dial outside allowed-ips must name the policy: {err}"
    );

    let meta = Metadata {
        network: Network::Tcp,
        dst_ip: Some("fd00::1".parse().unwrap()),
        dst_port: 443,
        ..Metadata::default()
    };
    let err = adapter
        .dial_tcp(&meta)
        .await
        .err()
        .expect("v6 dial without a v6 tunnel address must fail");
    assert!(
        matches!(err, MeowError::NotSupported(_)),
        "v6 dial without a v6 tunnel address must be NotSupported: {err:?}"
    );
}

/// A burst of concurrent first dials must open exactly one pump and emit
/// exactly one WG handshake initiation — `spawn_lock` exists because a
/// duplicate initiation both wastes an endpoint socket and trips peer
/// rate limits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_first_dials_share_one_handshake() {
    let (endpoint, responder_task, initiations) = spawn_responder(|_| None).await;
    let adapter = std::sync::Arc::new(WireGuardAdapter::new(wg_config(endpoint, None)).unwrap());
    let dst_addr: SocketAddr = "10.9.9.9:53".parse().unwrap();
    let meta = Metadata {
        network: Network::Udp,
        dst_ip: Some(dst_addr.ip()),
        dst_port: dst_addr.port(),
        ..Metadata::default()
    };

    let mut joins = Vec::new();
    for _ in 0..4 {
        let a = std::sync::Arc::clone(&adapter);
        let m = meta.clone();
        joins.push(tokio::spawn(async move { a.dial_udp(&m).await }));
    }
    for j in joins {
        j.await
            .expect("dial task")
            .expect("each concurrent dial_udp must succeed");
    }
    // Let the handshake finish, then look at the wire: exactly one
    // initiation (type byte 1) — a second pump would have sent its own.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        initiations.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "concurrent first dials must share one handshake"
    );

    adapter.reset_sessions();
    responder_task.abort();
}

/// Scan a TCP options block for the Window Scale option (kind 3, len 3).
fn tcp_window_scale(options: &[u8]) -> Option<u8> {
    let mut rest = options;
    while let Some((&kind, tail)) = rest.split_first() {
        match kind {
            0 => return None, // EOL
            1 => rest = tail, // NOP
            3 if tail.len() >= 2 && tail[0] == 3 => return Some(tail[1]),
            _ => {
                let len = usize::from(*tail.first()?);
                if len < 2 || rest.len() <= len {
                    return None;
                }
                rest = &rest[len..];
            }
        }
    }
    None
}

/// Window-scale negotiation is the path the throughput fix relies on:
/// smoltcp derives `remote_win_shift = bit_width(buffer) - 16` = 7 for
/// the 4 MiB socket buffer and must emit it as a WS option in SYN, and
/// a WS-bearing SYN-ACK must still drive the socket to Established with
/// a working data path. Without this test every crafted SYN-ACK is bare
/// (no options) and only the non-WS fallback path is ever exercised.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_window_scale_negotiates_scaled_window() {
    let ws_seen = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(u8::MAX));
    let ws_seen_cl = std::sync::Arc::clone(&ws_seen);
    let mut srv_next = 5001u32;
    let (endpoint, responder_task, _inits) = spawn_responder(move |pkt| {
        let seg = parse_ipv4_tcp(pkt)?;
        let (seq, ack, flags, payload): (u32, u32, u8, Vec<u8>) =
            if seg.flags & TCP_SYN != 0 && seg.flags & TCP_ACK == 0 {
                if let Some(shift) = tcp_window_scale(seg.options) {
                    ws_seen_cl.store(shift, std::sync::atomic::Ordering::Relaxed);
                }
                (5000, seg.seq.wrapping_add(1), TCP_SYN | TCP_ACK, Vec::new())
            } else if seg.flags & TCP_FIN != 0 {
                let reply = (
                    srv_next,
                    seg.seq
                        .wrapping_add(u32::try_from(seg.payload.len()).unwrap())
                        .wrapping_add(1),
                    TCP_FIN | TCP_ACK,
                    Vec::new(),
                );
                srv_next = srv_next.wrapping_add(1);
                reply
            } else if !seg.payload.is_empty() {
                let len = u32::try_from(seg.payload.len()).unwrap();
                let reply = (
                    srv_next,
                    seg.seq.wrapping_add(len),
                    TCP_PSH | TCP_ACK,
                    seg.payload.to_vec(),
                );
                srv_next = srv_next.wrapping_add(len);
                reply
            } else {
                return None;
            };
        // Answer SYNs with our own WS offer (shift 3, NOP-padded to 4B);
        // data/FIN segments go out bare like the echo responder's.
        let options: &[u8] = if flags & TCP_SYN != 0 {
            &[3, 3, 3, 1]
        } else {
            &[]
        };
        Some(build_ipv4_tcp(
            &TcpEnds {
                src: seg.dst_ip,
                dst: seg.src_ip,
                sport: seg.dport,
                dport: seg.sport,
            },
            seq,
            ack,
            flags,
            options,
            &payload,
        ))
    })
    .await;
    let adapter = WireGuardAdapter::new(wg_config(endpoint, None)).expect("construct adapter");
    let meta = Metadata {
        network: Network::Tcp,
        dst_ip: Some(Ipv4Addr::new(10, 9, 9, 9).into()),
        dst_port: 443,
        host: "10.9.9.9".into(),
        ..Metadata::default()
    };
    let mut conn = tokio::time::timeout(Duration::from_secs(15), adapter.dial_tcp(&meta))
        .await
        .expect("dial must finish within the WG handshake window")
        .expect("dial_tcp");
    conn.write_all(b"meow-ws-echo").await.expect("stream write");
    let mut buf = vec![0u8; b"meow-ws-echo".len()];
    tokio::time::timeout(Duration::from_secs(10), conn.read_exact(&mut buf))
        .await
        .expect("echo must return within 10s")
        .expect("stream read");
    assert_eq!(&buf, b"meow-ws-echo", "scaled path echoes byte-for-byte");
    assert_eq!(
        ws_seen.load(std::sync::atomic::Ordering::Relaxed),
        7,
        "smoltcp SYN must offer window-scale 7 (bit_width(4MiB) - 16)"
    );

    adapter.reset_sessions();
    responder_task.abort();
}

/// `parse_ipv4_tcp` is the responder's kernel-stack stand-in for the
/// `Checksum::Tx` contract: a segment whose IP or TCP checksum is zero
/// or wrong must be refused, exactly as a real peer's stack would. A
/// good `build_ipv4_tcp` output parses (sanity that the gate isn't
/// unconditionally rejecting).
#[test]
fn parse_ipv4_tcp_rejects_bad_or_missing_checksums() {
    let ends = TcpEnds {
        src: Ipv4Addr::new(10, 0, 0, 2),
        dst: Ipv4Addr::new(10, 9, 9, 9),
        sport: 50000,
        dport: 443,
    };
    let good = build_ipv4_tcp(&ends, 100, 1, TCP_SYN, &[], &[]);
    assert!(
        parse_ipv4_tcp(&good).is_some(),
        "a correctly checksummed segment parses"
    );

    // Zeroed TCP checksum — a TX path that forgot to compute it.
    let mut zero_tcp = good.clone();
    zero_tcp[36] = 0;
    zero_tcp[37] = 0;
    assert!(
        parse_ipv4_tcp(&zero_tcp).is_none(),
        "zero TCP checksum must be refused"
    );

    // Corrupted TCP checksum — valid-looking nonzero garbage.
    let mut bad_tcp = good.clone();
    bad_tcp[36] ^= 0x5A;
    assert!(
        parse_ipv4_tcp(&bad_tcp).is_none(),
        "wrong TCP checksum must be refused"
    );

    // Corrupted IPv4 header checksum.
    let mut bad_ip = good;
    bad_ip[10] ^= 0x5A;
    assert!(
        parse_ipv4_tcp(&bad_ip).is_none(),
        "wrong IPv4 header checksum must be refused"
    );
}

mod in_tunnel_dns {
    use super::*;
    use bytes::Bytes;
    use meow_common::{DnsMode, HostResolver};
    use meow_wgstack::ChannelDevice;
    use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
    use smoltcp::socket::tcp::{
        Socket as SmolTcpSocket, SocketBuffer as SmolTcpBuffer, State as SmolTcpState,
    };
    use smoltcp::time::Instant as SmolInstant;
    use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
    use std::collections::{HashMap, HashSet, VecDeque};
    use std::io;
    use std::net::{IpAddr, Ipv6Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::DuplexStream;
    use tokio::sync::{mpsc, Notify};

    #[derive(Default)]
    struct DnsZone {
        records: HashMap<(Ipv4Addr, String), Vec<IpAddr>>,
        truncate_udp: HashSet<String>,
    }

    impl DnsZone {
        fn insert(&mut self, server: Ipv4Addr, name: &str, ips: Vec<IpAddr>) {
            self.records
                .insert((server, name.to_ascii_lowercase()), ips);
        }

        fn insert_any(&mut self, name: &str, ips: Vec<IpAddr>) {
            self.insert(Ipv4Addr::UNSPECIFIED, name, ips);
        }

        fn lookup(&self, server: Ipv4Addr, name: &str) -> Option<&[IpAddr]> {
            self.records
                .get(&(server, name.to_owned()))
                .or_else(|| self.records.get(&(Ipv4Addr::UNSPECIFIED, name.to_owned())))
                .map(Vec::as_slice)
        }
    }

    #[derive(Default)]
    struct PeerCounters {
        udp_dns_queries: AtomicUsize,
        tcp_dns_accepts: AtomicUsize,
        tcp_dns_queries: AtomicUsize,
        dot_handshakes: AtomicUsize,
        dot_queries: AtomicUsize,
        doh_queries: AtomicUsize,
        udp_app_packets: AtomicUsize,
    }

    fn answer_dns_wire(
        zone: &DnsZone,
        server_ip: Ipv4Addr,
        via_tcp: bool,
        query: &[u8],
    ) -> Option<Vec<u8>> {
        if query.len() < 12 {
            return None;
        }
        let id = [query[0], query[1]];
        let qdcount = u16::from_be_bytes([query[4], query[5]]);
        if qdcount != 1 {
            return None;
        }
        let mut pos = 12usize;
        let mut labels = Vec::new();
        loop {
            let len = usize::from(*query.get(pos)?);
            pos += 1;
            if len == 0 {
                break;
            }
            if len >= 64 || pos + len > query.len() {
                return None;
            }
            labels.push(
                std::str::from_utf8(&query[pos..pos + len])
                    .ok()?
                    .to_ascii_lowercase(),
            );
            pos += len;
        }
        if pos + 4 > query.len() {
            return None;
        }
        let qtype = u16::from_be_bytes([query[pos], query[pos + 1]]);
        let question_end = pos + 4;
        let qname = labels.join(".");

        if !via_tcp && zone.truncate_udp.contains(&qname) {
            let mut out = Vec::with_capacity(question_end);
            out.extend_from_slice(&id);
            out.extend_from_slice(&0x8380u16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&query[12..question_end]);
            return Some(out);
        }

        let Some(ips) = zone.lookup(server_ip, &qname) else {
            let mut out = Vec::with_capacity(question_end);
            out.extend_from_slice(&id);
            out.extend_from_slice(&0x8183u16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&query[12..question_end]);
            return Some(out);
        };

        let mut answers = Vec::new();
        let mut ancount = 0u16;
        for ip in ips {
            match (qtype, ip) {
                (1, IpAddr::V4(v4)) => {
                    ancount += 1;
                    answers.extend_from_slice(&0xc00cu16.to_be_bytes());
                    answers.extend_from_slice(&1u16.to_be_bytes());
                    answers.extend_from_slice(&1u16.to_be_bytes());
                    answers.extend_from_slice(&60u32.to_be_bytes());
                    answers.extend_from_slice(&4u16.to_be_bytes());
                    answers.extend_from_slice(&v4.octets());
                }
                (28, IpAddr::V6(v6)) => {
                    ancount += 1;
                    answers.extend_from_slice(&0xc00cu16.to_be_bytes());
                    answers.extend_from_slice(&28u16.to_be_bytes());
                    answers.extend_from_slice(&1u16.to_be_bytes());
                    answers.extend_from_slice(&60u32.to_be_bytes());
                    answers.extend_from_slice(&16u16.to_be_bytes());
                    answers.extend_from_slice(&v6.octets());
                }
                _ => {}
            }
        }

        let mut out = Vec::with_capacity(question_end + answers.len());
        out.extend_from_slice(&id);
        out.extend_from_slice(&0x8180u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&ancount.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&query[12..question_end]);
        out.extend_from_slice(&answers);
        Some(out)
    }

    async fn serve_dns_frames<S>(
        mut stream: S,
        zone: Arc<DnsZone>,
        server_ip: Ipv4Addr,
        counter: &AtomicUsize,
    ) where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        loop {
            let mut len_buf = [0u8; 2];
            if stream.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            let frame_len = usize::from(u16::from_be_bytes(len_buf));
            let mut query = vec![0u8; frame_len];
            if stream.read_exact(&mut query).await.is_err() {
                break;
            }
            counter.fetch_add(1, Ordering::Relaxed);
            let Some(resp) = answer_dns_wire(&zone, server_ip, true, &query) else {
                break;
            };
            let Ok(resp_len) = u16::try_from(resp.len()) else {
                break;
            };
            if stream.write_all(&resp_len.to_be_bytes()).await.is_err() {
                break;
            }
            if stream.write_all(&resp).await.is_err() {
                break;
            }
            let _ = stream.flush().await;
        }
    }

    async fn serve_doh_http1<S>(
        mut stream: S,
        zone: Arc<DnsZone>,
        server_ip: Ipv4Addr,
        counters: Arc<PeerCounters>,
    ) where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let mut buf = Vec::with_capacity(2048);
        let mut tmp = [0u8; 1024];
        loop {
            let header_end = loop {
                if let Some(idx) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(idx + 4);
                }
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => break None,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            };
            let Some(header_end) = header_end else {
                break;
            };
            let headers = String::from_utf8_lossy(&buf[..header_end]);
            let mut content_len = 0usize;
            for line in headers.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            while buf.len() < header_end + content_len {
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            }
            let body = buf[header_end..header_end + content_len].to_vec();
            buf.drain(..header_end + content_len);
            counters.doh_queries.fetch_add(1, Ordering::Relaxed);
            let Some(resp) = answer_dns_wire(&zone, server_ip, true, &body) else {
                return;
            };
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                resp.len()
            );
            if stream.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            if stream.write_all(&resp).await.is_err() {
                return;
            }
            let _ = stream.flush().await;
        }
    }

    async fn serve_app_tcp(mut stream: DuplexStream, local_ip: Ipv4Addr) {
        let mut req = [0u8; 64];
        let Ok(n) = stream.read(&mut req).await else {
            return;
        };
        let mut out = Vec::with_capacity(5 + n);
        out.extend_from_slice(&local_ip.octets());
        out.push(b':');
        out.extend_from_slice(&req[..n]);
        let _ = stream.write_all(&out).await;
        let _ = stream.shutdown().await;
    }

    struct BridgedConn {
        in_tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
        out_rx: mpsc::UnboundedReceiver<Vec<u8>>,
        pending_tx: VecDeque<u8>,
        handler_eof: bool,
        close_sent: bool,
    }

    fn new_listening_socket(port: u16) -> SmolTcpSocket<'static> {
        let mut sock = SmolTcpSocket::new(
            SmolTcpBuffer::new(vec![0u8; 65536]),
            SmolTcpBuffer::new(vec![0u8; 65536]),
        );
        sock.listen(port).expect("listen");
        sock
    }

    fn spawn_stream_handler(
        port: u16,
        local_ip: Ipv4Addr,
        zone: Arc<DnsZone>,
        counters: Arc<PeerCounters>,
        tls: Option<tokio_rustls::TlsAcceptor>,
        wake: Arc<Notify>,
    ) -> BridgedConn {
        let (bridge_io, handler_io) = tokio::io::duplex(65536);
        let (mut bridge_rd, mut bridge_wr) = tokio::io::split(bridge_io);
        let (in_tx, mut in_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (out_tx, out_rx) = mpsc::unbounded_channel::<Vec<u8>>();

        tokio::spawn(async move {
            while let Some(chunk) = in_rx.recv().await {
                if bridge_wr.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            let _ = bridge_wr.shutdown().await;
        });

        tokio::spawn(async move {
            let mut buf = [0u8; 8192];
            loop {
                match bridge_rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if out_tx.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                        wake.notify_one();
                    }
                }
            }
            drop(out_tx);
            wake.notify_one();
        });

        tokio::spawn(async move {
            match port {
                53 => {
                    counters.tcp_dns_accepts.fetch_add(1, Ordering::Relaxed);
                    serve_dns_frames(handler_io, zone, local_ip, &counters.tcp_dns_queries).await;
                }
                853 => {
                    let Some(acceptor) = tls else {
                        return;
                    };
                    let Ok(tls_stream) = acceptor.accept(handler_io).await else {
                        return;
                    };
                    counters.dot_handshakes.fetch_add(1, Ordering::Relaxed);
                    serve_dns_frames(tls_stream, zone, local_ip, &counters.dot_queries).await;
                }
                443 => {
                    let Some(acceptor) = tls else {
                        return;
                    };
                    let Ok(tls_stream) = acceptor.accept(handler_io).await else {
                        return;
                    };
                    serve_doh_http1(tls_stream, zone, local_ip, counters).await;
                }
                80 => {
                    serve_app_tcp(handler_io, local_ip).await;
                }
                _ => {}
            }
        });

        BridgedConn {
            in_tx: Some(in_tx),
            out_rx,
            pending_tx: VecDeque::new(),
            handler_eof: false,
            close_sent: false,
        }
    }

    async fn spawn_dns_tunnel_peer(
        zone: Arc<DnsZone>,
        tls: Option<tokio_rustls::TlsAcceptor>,
    ) -> (SocketAddr, Arc<PeerCounters>, tokio::task::JoinHandle<()>) {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind responder");
        let endpoint = sock.local_addr().unwrap();
        let counters = Arc::new(PeerCounters::default());
        let counters_task = Arc::clone(&counters);

        let task = tokio::spawn(async move {
            let initiator_public = PublicKey::from(&StaticSecret::from(INITIATOR_PRIVATE));
            let mut tunn = Tunn::new(
                StaticSecret::from(RESPONDER_PRIVATE),
                initiator_public,
                None,
                None,
                7,
                None,
            );

            let mut device = ChannelDevice::new(1356);
            let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
            iface_cfg.random_seed = 0x1195;
            let mut iface = Interface::new(iface_cfg, &mut device, SmolInstant::now());
            let any_v4 = Ipv4Address::new(0, 0, 0, 1);
            iface.update_ip_addrs(|addrs| {
                let _ = addrs.push(IpCidr::new(any_v4.into(), 32));
            });
            iface
                .routes_mut()
                .add_default_ipv4_route(any_v4)
                .expect("default v4 route");
            iface.set_any_ip(true);

            let mut sockets = SocketSet::new(vec![]);
            let mut listeners: HashMap<u16, SocketHandle> = HashMap::new();
            for port in [53u16, 853, 443, 80] {
                listeners.insert(port, sockets.add(new_listening_socket(port)));
            }
            let mut bridged: HashMap<SocketHandle, BridgedConn> = HashMap::new();
            let wake = Arc::new(Notify::new());

            let mut recv_buf = [0u8; 4096];
            let mut dst = vec![0u8; 4096];
            let mut last_peer: Option<SocketAddr> = None;
            let mut ticker = tokio::time::interval(Duration::from_millis(20));

            loop {
                tokio::select! {
                    res = sock.recv_from(&mut recv_buf) => {
                        let Ok((n, peer)) = res else {
                            break;
                        };
                        last_peer = Some(peer);
                        let mut datagram: &[u8] = &recv_buf[..n];
                        loop {
                            match tunn.decapsulate(None, datagram, &mut dst) {
                                TunnResult::WriteToNetwork(pkt) => {
                                    let out = pkt.to_vec();
                                    let _ = sock.send_to(&out, peer).await;
                                    datagram = &[];
                                }
                                TunnResult::WriteToTunnelV4(plain, _) => {
                                    let pkt = plain.to_vec();
                                    if pkt.len() >= 28 && (pkt[0] >> 4) == 4 && pkt[9] == 17 {
                                        let ihl = usize::from(pkt[0] & 0x0f) * 4;
                                        if pkt.len() >= ihl + 8 {
                                            let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
                                            let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
                                            let u = &pkt[ihl..];
                                            let sport = u16::from_be_bytes([u[0], u[1]]);
                                            let dport = u16::from_be_bytes([u[2], u[3]]);
                                            let payload = &u[8..];
                                            let reply_payload = if dport == 53 {
                                                counters_task.udp_dns_queries.fetch_add(1, Ordering::Relaxed);
                                                answer_dns_wire(&zone, dst_ip, false, payload)
                                            } else if dport == 9000 {
                                                counters_task.udp_app_packets.fetch_add(1, Ordering::Relaxed);
                                                let mut echo = Vec::with_capacity(5 + payload.len());
                                                echo.extend_from_slice(&dst_ip.octets());
                                                echo.push(b':');
                                                echo.extend_from_slice(payload);
                                                Some(echo)
                                            } else {
                                                None
                                            };
                                            if let Some(body) = reply_payload {
                                                let inner_reply = build_ipv4_udp(dst_ip, src_ip, dport, sport, &body);
                                                if let TunnResult::WriteToNetwork(enc) = tunn.encapsulate(&inner_reply, &mut dst) {
                                                    let out = enc.to_vec();
                                                    let _ = sock.send_to(&out, peer).await;
                                                }
                                            }
                                        }
                                    } else {
                                        device.push_rx(Bytes::from(pkt));
                                    }
                                    break;
                                }
                                TunnResult::WriteToTunnelV6(..) | TunnResult::Done | TunnResult::Err(_) => {
                                    break;
                                }
                            }
                        }
                    }
                    () = wake.notified() => {}
                    _ = ticker.tick() => {
                        if let Some(peer) = last_peer {
                            if let TunnResult::WriteToNetwork(pkt) = tunn.update_timers(&mut dst) {
                                let out = pkt.to_vec();
                                let _ = sock.send_to(&out, peer).await;
                            }
                        }
                    }
                }

                device.fill_rx_queue();
                let _ = iface.poll(SmolInstant::now(), &mut device, &mut sockets);

                let mut to_replenish = Vec::new();
                for (&port, &handle) in &listeners {
                    let s = sockets.get_mut::<SmolTcpSocket>(handle);
                    if s.state() != SmolTcpState::Listen {
                        let local_ip = match s.local_endpoint().map(|ep| ep.addr) {
                            Some(IpAddress::Ipv4(v4)) => v4,
                            _ => Ipv4Addr::new(10, 99, 0, 1),
                        };
                        let conn = spawn_stream_handler(
                            port,
                            local_ip,
                            Arc::clone(&zone),
                            Arc::clone(&counters_task),
                            tls.clone(),
                            Arc::clone(&wake),
                        );
                        bridged.insert(handle, conn);
                        to_replenish.push(port);
                    }
                }
                for port in to_replenish {
                    listeners.insert(port, sockets.add(new_listening_socket(port)));
                }

                let mut closed_handles = Vec::new();
                for (&handle, conn) in &mut bridged {
                    let s = sockets.get_mut::<SmolTcpSocket>(handle);
                    while s.can_recv() {
                        let chunk = s
                            .recv(|data| (data.len(), data.to_vec()))
                            .unwrap_or_default();
                        if !chunk.is_empty() {
                            if let Some(tx) = &conn.in_tx {
                                let _ = tx.send(chunk);
                            }
                        }
                    }
                    if !s.may_recv()
                        && !matches!(
                            s.state(),
                            SmolTcpState::Listen
                                | SmolTcpState::SynSent
                                | SmolTcpState::SynReceived
                        )
                    {
                        conn.in_tx = None;
                    }
                    if !conn.handler_eof {
                        loop {
                            match conn.out_rx.try_recv() {
                                Ok(bytes) => conn.pending_tx.extend(bytes),
                                Err(mpsc::error::TryRecvError::Empty) => break,
                                Err(mpsc::error::TryRecvError::Disconnected) => {
                                    conn.handler_eof = true;
                                    break;
                                }
                            }
                        }
                    }
                    while !conn.pending_tx.is_empty() && s.can_send() {
                        let (front, _) = conn.pending_tx.as_slices();
                        let sent = s.send_slice(front).unwrap_or(0);
                        if sent == 0 {
                            break;
                        }
                        conn.pending_tx.drain(..sent);
                    }
                    if conn.handler_eof && conn.pending_tx.is_empty() && !conn.close_sent {
                        s.close();
                        conn.close_sent = true;
                    }
                    if s.state() == SmolTcpState::Closed {
                        closed_handles.push(handle);
                    }
                }
                for handle in closed_handles {
                    bridged.remove(&handle);
                    sockets.remove(handle);
                }

                device.fill_rx_queue();
                let _ = iface.poll(SmolInstant::now(), &mut device, &mut sockets);

                if let Some(peer) = last_peer {
                    while let Some(plain) = device.tx_queue.pop_front() {
                        if let TunnResult::WriteToNetwork(enc) = tunn.encapsulate(&plain, &mut dst)
                        {
                            let out = enc.to_vec();
                            let _ = sock.send_to(&out, peer).await;
                        }
                        device.return_tx_buf(plain);
                    }
                }
            }
        });

        (endpoint, counters, task)
    }

    #[cfg(debug_assertions)]
    fn make_tls_identity(sans: &[&str]) -> (tokio_rustls::TlsAcceptor, Vec<u8>) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let ck = rcgen::generate_simple_self_signed(
            sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
        )
        .expect("rcgen");
        let root_der = ck.cert.der().to_vec();
        let cert = rustls::pki_types::CertificateDer::from(root_der.clone());
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()),
        );
        let mut server_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("rustls server config");
        server_cfg.alpn_protocols = vec![b"dot".to_vec(), b"http/1.1".to_vec()];
        (
            tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg)),
            root_der,
        )
    }

    async fn dial_and_probe_ip(adapter: &WireGuardAdapter, meta: &Metadata) -> Ipv4Addr {
        let mut conn = tokio::time::timeout(Duration::from_secs(15), adapter.dial_tcp(meta))
            .await
            .expect("dial_tcp timeout")
            .expect("dial_tcp succeed");
        conn.write_all(b"ping").await.expect("write_all");
        let mut reply = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), conn.read_to_end(&mut reply))
            .await
            .expect("read timeout")
            .expect("read_to_end");
        assert_eq!(&reply[4..], b":ping");
        Ipv4Addr::new(reply[0], reply[1], reply[2], reply[3])
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn in_tunnel_udp_tcp_and_truncated_retry_dns_resolve_and_connect() {
        let mut zone = DnsZone::default();
        zone.insert_any(
            "udp.internal.example",
            vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 42))],
        );
        zone.insert_any(
            "tcp.internal.example",
            vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 43))],
        );
        zone.insert_any(
            "truncated.internal.example",
            vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 44))],
        );
        zone.truncate_udp
            .insert("truncated.internal.example".into());

        let (endpoint, counters, peer_task) = spawn_dns_tunnel_peer(Arc::new(zone), None).await;

        let udp_adapter = WireGuardAdapter::new(WireGuardConfig {
            dns: vec!["10.99.0.1".into()],
            ..wg_config(endpoint, None)
        })
        .expect("udp dns adapter");

        let reached = dial_and_probe_ip(
            &udp_adapter,
            &Metadata {
                network: Network::Tcp,
                host: "udp.internal.example".into(),
                dst_port: 80,
                ..Metadata::default()
            },
        )
        .await;
        assert_eq!(reached, Ipv4Addr::new(10, 99, 0, 42));
        assert!(counters.udp_dns_queries.load(Ordering::Relaxed) >= 1);
        assert_eq!(counters.tcp_dns_queries.load(Ordering::Relaxed), 0);

        let reached_trunc = dial_and_probe_ip(
            &udp_adapter,
            &Metadata {
                network: Network::Tcp,
                host: "truncated.internal.example".into(),
                dst_port: 80,
                ..Metadata::default()
            },
        )
        .await;
        assert_eq!(reached_trunc, Ipv4Addr::new(10, 99, 0, 44));
        assert!(
            counters.tcp_dns_queries.load(Ordering::Relaxed) >= 1,
            "TC=1 response must trigger in-tunnel TCP retry"
        );
        udp_adapter.reset_sessions();

        let before_udp = counters.udp_dns_queries.load(Ordering::Relaxed);
        let before_tcp = counters.tcp_dns_queries.load(Ordering::Relaxed);
        let tcp_adapter = WireGuardAdapter::new(WireGuardConfig {
            dns: vec!["tcp://10.99.0.1:53".into()],
            ..wg_config(endpoint, None)
        })
        .expect("tcp dns adapter");
        let reached_tcp = dial_and_probe_ip(
            &tcp_adapter,
            &Metadata {
                network: Network::Tcp,
                host: "tcp.internal.example".into(),
                dst_port: 80,
                ..Metadata::default()
            },
        )
        .await;
        assert_eq!(reached_tcp, Ipv4Addr::new(10, 99, 0, 43));
        assert_eq!(counters.udp_dns_queries.load(Ordering::Relaxed), before_udp);
        assert!(counters.tcp_dns_queries.load(Ordering::Relaxed) > before_tcp);

        tcp_adapter.reset_sessions();
        peer_task.abort();
    }

    #[cfg(debug_assertions)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn in_tunnel_dot_and_doh_resolve_over_boringssl() {
        let mut zone = DnsZone::default();
        zone.insert_any(
            "dot.internal.example",
            vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 51))],
        );
        zone.insert_any(
            "doh.internal.example",
            vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 52))],
        );

        let (acceptor, root_der) = make_tls_identity(&["dns.internal.example", "10.99.0.1"]);
        let (endpoint, counters, peer_task) =
            spawn_dns_tunnel_peer(Arc::new(zone), Some(acceptor)).await;

        let dot_adapter = WireGuardAdapter::new(WireGuardConfig {
            dns: vec!["tls://10.99.0.1:853#dns.internal.example".into()],
            ..wg_config(endpoint, None)
        })
        .expect("dot adapter")
        .with_tunnel_dns_extra_root(root_der.clone());

        let reached_dot = dial_and_probe_ip(
            &dot_adapter,
            &Metadata {
                network: Network::Tcp,
                host: "dot.internal.example".into(),
                dst_port: 80,
                ..Metadata::default()
            },
        )
        .await;
        assert_eq!(reached_dot, Ipv4Addr::new(10, 99, 0, 51));
        assert_eq!(counters.dot_handshakes.load(Ordering::Relaxed), 1);
        assert!(counters.dot_queries.load(Ordering::Relaxed) >= 1);
        dot_adapter.reset_sessions();

        let doh_url = format!(
            "{scheme}://10.99.0.1:443/dns-query#dns.internal.example",
            scheme = "https"
        );
        let doh_adapter = WireGuardAdapter::new(WireGuardConfig {
            dns: vec![doh_url],
            ..wg_config(endpoint, None)
        })
        .expect("doh adapter")
        .with_tunnel_dns_extra_root(root_der);

        let reached_doh = dial_and_probe_ip(
            &doh_adapter,
            &Metadata {
                network: Network::Tcp,
                host: "doh.internal.example".into(),
                dst_port: 80,
                ..Metadata::default()
            },
        )
        .await;
        assert_eq!(reached_doh, Ipv4Addr::new(10, 99, 0, 52));
        assert!(counters.doh_queries.load(Ordering::Relaxed) >= 1);

        doh_adapter.reset_sessions();
        peer_task.abort();
    }

    struct FailHostResolver(Arc<AtomicUsize>);

    #[async_trait::async_trait]
    impl HostResolver for FailHostResolver {
        async fn resolve(&self, host: &str) -> io::Result<IpAddr> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("unexpected outer host lookup for {host}"),
            ))
        }
    }

    #[cfg(debug_assertions)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_tier_hostname_dns_bootstraps_strictly_inside_tunnel_and_resets_pools() {
        let mut zone = DnsZone::default();
        zone.insert(
            Ipv4Addr::new(10, 99, 0, 1),
            "dns.internal.example",
            vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 2))],
        );
        zone.insert(
            Ipv4Addr::new(10, 99, 0, 2),
            "secret1.internal.example",
            vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 60))],
        );
        zone.insert(
            Ipv4Addr::new(10, 99, 0, 2),
            "secret2.internal.example",
            vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 61))],
        );
        zone.insert(
            Ipv4Addr::new(10, 99, 0, 2),
            "secret3.internal.example",
            vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 62))],
        );

        let (acceptor, root_der) = make_tls_identity(&["dns.internal.example", "10.99.0.2"]);
        let (endpoint, counters, peer_task) =
            spawn_dns_tunnel_peer(Arc::new(zone), Some(acceptor)).await;

        let host_lookups = Arc::new(AtomicUsize::new(0));
        let adapter = WireGuardAdapter::new(WireGuardConfig {
            dns: vec!["tls://dns.internal.example:853".into(), "10.99.0.1".into()],
            ..wg_config(endpoint, None)
        })
        .expect("two-tier adapter")
        .with_resolver(Arc::new(FailHostResolver(Arc::clone(&host_lookups))))
        .with_tunnel_dns_extra_root(root_der);

        let first = dial_and_probe_ip(
            &adapter,
            &Metadata {
                network: Network::Tcp,
                host: "secret1.internal.example".into(),
                dst_port: 80,
                ..Metadata::default()
            },
        )
        .await;
        assert_eq!(first, Ipv4Addr::new(10, 99, 0, 60));
        assert_eq!(
            host_lookups.load(Ordering::Relaxed),
            0,
            "hostname dns upstream must bootstrap inside the tunnel with zero host lookups"
        );
        assert_eq!(counters.dot_handshakes.load(Ordering::Relaxed), 1);

        let second = dial_and_probe_ip(
            &adapter,
            &Metadata {
                network: Network::Tcp,
                host: "secret2.internal.example".into(),
                dst_port: 80,
                ..Metadata::default()
            },
        )
        .await;
        assert_eq!(second, Ipv4Addr::new(10, 99, 0, 61));
        assert_eq!(
            counters.dot_handshakes.load(Ordering::Relaxed),
            1,
            "pooled in-tunnel DoT session reused before reset_sessions"
        );

        adapter.reset_sessions();

        let third = dial_and_probe_ip(
            &adapter,
            &Metadata {
                network: Network::Tcp,
                host: "secret3.internal.example".into(),
                dst_port: 80,
                ..Metadata::default()
            },
        )
        .await;
        assert_eq!(third, Ipv4Addr::new(10, 99, 0, 62));
        assert_eq!(
            counters.dot_handshakes.load(Ordering::Relaxed),
            2,
            "reset_sessions must retire pooled DoT connections alongside the old pump"
        );

        adapter.reset_sessions();
        peer_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn split_horizon_dst_ip_override_mapping_preservation_and_fence_immunity() {
        let mut zone = DnsZone::default();
        zone.insert_any(
            "split.internal.example",
            vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 42))],
        );
        zone.insert_any(
            "fenced.internal.example",
            vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 45))],
        );

        let (endpoint, _counters, peer_task) = spawn_dns_tunnel_peer(Arc::new(zone), None).await;
        let adapter = WireGuardAdapter::new(WireGuardConfig {
            dns: vec!["10.99.0.1".into()],
            ..wg_config(endpoint, None)
        })
        .expect("adapter");

        let normal_override = dial_and_probe_ip(
            &adapter,
            &Metadata {
                network: Network::Tcp,
                host: "split.internal.example".into(),
                dst_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 99))),
                dst_port: 80,
                dns_mode: DnsMode::Normal,
                ..Metadata::default()
            },
        )
        .await;
        assert_eq!(normal_override, Ipv4Addr::new(10, 99, 0, 42));

        let fakeip_override = dial_and_probe_ip(
            &adapter,
            &Metadata {
                network: Network::Tcp,
                host: "split.internal.example".into(),
                dst_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 5))),
                dst_port: 80,
                dns_mode: DnsMode::FakeIp,
                ..Metadata::default()
            },
        )
        .await;
        assert_eq!(fakeip_override, Ipv4Addr::new(10, 99, 0, 42));

        let mapping_preserved = dial_and_probe_ip(
            &adapter,
            &Metadata {
                network: Network::Tcp,
                host: "split.internal.example".into(),
                dst_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 99))),
                dst_port: 80,
                dns_mode: DnsMode::Mapping,
                ..Metadata::default()
            },
        )
        .await;
        assert_eq!(mapping_preserved, Ipv4Addr::new(10, 99, 0, 99));

        let fenced_ip = meow_common::socket_protect::dns_via_proxy_dial_scope(dial_and_probe_ip(
            &adapter,
            &Metadata {
                network: Network::Tcp,
                host: "fenced.internal.example".into(),
                dst_port: 80,
                ..Metadata::default()
            },
        ))
        .await;
        assert_eq!(fenced_ip, Ipv4Addr::new(10, 99, 0, 45));

        adapter.reset_sessions();
        peer_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn udp_false_still_runs_in_tunnel_udp_dns_and_single_stack_filters_aaaa() {
        let mut zone = DnsZone::default();
        zone.insert_any(
            "dual.internal.example",
            vec![
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x42)),
                IpAddr::V4(Ipv4Addr::new(10, 99, 0, 42)),
            ],
        );

        let (endpoint, counters, peer_task) = spawn_dns_tunnel_peer(Arc::new(zone), None).await;
        let adapter = WireGuardAdapter::new(WireGuardConfig {
            udp: false,
            ipv6: None,
            dns: vec!["10.99.0.1".into()],
            ..wg_config(endpoint, None)
        })
        .expect("udp:false adapter");

        let udp_err = adapter
            .dial_udp(&Metadata {
                network: Network::Udp,
                dst_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 42))),
                dst_port: 9000,
                ..Metadata::default()
            })
            .await
            .err()
            .expect("user dial_udp must be rejected when udp: false");
        assert!(matches!(udp_err, MeowError::UdpNotSupported));

        let reached = dial_and_probe_ip(
            &adapter,
            &Metadata {
                network: Network::Tcp,
                host: "dual.internal.example".into(),
                dst_port: 80,
                ..Metadata::default()
            },
        )
        .await;
        assert_eq!(reached, Ipv4Addr::new(10, 99, 0, 42));
        assert!(counters.udp_dns_queries.load(Ordering::Relaxed) >= 1);

        adapter.reset_sessions();
        peer_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn udp_domain_flow_pins_in_tunnel_peer_and_remote_dns_false_fails_closed() {
        let mut zone = DnsZone::default();
        zone.insert_any(
            "udp-svc.internal.example",
            vec![IpAddr::V4(Ipv4Addr::new(10, 99, 0, 77))],
        );

        let (endpoint, counters, peer_task) = spawn_dns_tunnel_peer(Arc::new(zone), None).await;
        let adapter = WireGuardAdapter::new(WireGuardConfig {
            dns: vec!["10.99.0.1".into()],
            ..wg_config(endpoint, None)
        })
        .expect("adapter");

        let conn = tokio::time::timeout(
            Duration::from_secs(15),
            adapter.dial_udp(&Metadata {
                network: Network::Udp,
                host: "udp-svc.internal.example".into(),
                dst_port: 9000,
                ..Metadata::default()
            }),
        )
        .await
        .expect("dial_udp timeout")
        .expect("dial_udp succeed");

        let expected_peer: SocketAddr = "10.99.0.77:9000".parse().unwrap();
        let advisory: SocketAddr = "0.0.0.0:9000".parse().unwrap();
        assert_eq!(conn.local_udp_destination(advisory), Some(expected_peer));

        conn.write_packet(b"hello-udp", &advisory)
            .await
            .expect("write_packet");
        let mut buf = [0u8; 128];
        let (n, src) = tokio::time::timeout(Duration::from_secs(10), conn.read_packet(&mut buf))
            .await
            .expect("read_packet timeout")
            .expect("read_packet");
        assert_eq!(src, expected_peer);
        assert_eq!(&buf[..4], &[10, 99, 0, 77]);
        assert_eq!(&buf[4..n], b":hello-udp");
        assert_eq!(counters.udp_app_packets.load(Ordering::Relaxed), 1);
        adapter.reset_sessions();

        let no_remote_dns = WireGuardAdapter::new(WireGuardConfig {
            remote_dns_resolve: false,
            ..wg_config(endpoint, None)
        })
        .expect("remote_dns_resolve:false adapter");
        let err = no_remote_dns
            .dial_udp(&Metadata {
                network: Network::Udp,
                host: "udp-svc.internal.example".into(),
                dst_port: 9000,
                ..Metadata::default()
            })
            .await
            .err()
            .expect("remote-dns-resolve: false must reject domain UDP target");
        assert!(
            matches!(err, MeowError::Dns(_)),
            "expected MeowError::Dns (not NotSupported fallback), got {err:?}"
        );

        peer_task.abort();
    }
}
