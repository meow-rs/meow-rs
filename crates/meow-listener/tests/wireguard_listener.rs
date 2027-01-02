//! WireGuard inbound integration tests (`tests/wireguard_listener.rs`).
//!
//! Two in-process clients drive the listener over loopback UDP:
//!
//! - `meow_proxy::WireGuardAdapter` — the real userspace WG outbound —
//!   for the end-to-end TCP/UDP legs (spec §11.2's first rows);
//! - a raw `meow_wireguard::Tunn` + UDP socket for the legs the adapter
//!   cannot reach from its bound endpoint: endpoint roaming, unknown-
//!   peer silence, and forged inner sources for the ACL leg.
//!
//! The upstream side is always a loopback echo server behind a DIRECT
//! tunnel — no real network, no external binary.

#![cfg(feature = "listener-wireguard")]

mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use common::spawn_echo_server;
use meow_common::{ConnType, Metadata, Network, ProxyAdapter, ProxyPacketConn};
use meow_listener::{
    SnifferRuntime, WgListenerSpec, WgPeerSpec, WireGuardListener, WireGuardListenerGuard,
};
use meow_proxy::{WireGuardAdapter, WireGuardConfig};
use meow_wireguard::{x25519, Tunn, TunnResult};
use smol_str::SmolStr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::{timeout, timeout_at};

const LISTENER_MTU: u16 = 1420;

/// One-shot tracing init so `cargo test -- --nocapture` shows the
/// actor's debug!/trace! lines on demand.
fn init_logs() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_test_writer()
        .try_init();
}

fn direct_tunnel() -> meow_tunnel::Tunnel {
    let tunnel = common::direct_tunnel();
    tunnel.set_allow_inbound_loopback(true);
    tunnel
}

const CLIENT_V4: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const CLIENT_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
/// Any wait that is not the actual assertion — generous so a loaded CI
/// box never decides a leg.
const OP_TIMEOUT: Duration = Duration::from_secs(10);
/// Negative-assertion window: long enough that a reply that *would*
/// come arrives in unit-test-scale time, short enough to keep the
/// suite fast. Roaming replies traverse a real flow task + echo RTT,
/// so they are well under a second.
const SILENT_WINDOW: Duration = Duration::from_millis(800);

fn keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
    let secret = x25519::StaticSecret::from([seed; 32]);
    let public = x25519::PublicKey::from(&secret);
    (secret.to_bytes(), public.to_bytes())
}

/// The server's static pair is fixed per test via seeds; helpers take
/// the material rather than reaching for globals.
fn server_keypair() -> ([u8; 32], [u8; 32]) {
    keypair(0x5E)
}

fn peer_spec(public: [u8; 32], allowed: &[&str]) -> WgPeerSpec {
    WgPeerSpec {
        public_key: public,
        preshared_key: None,
        allowed_ips: allowed.iter().map(|s| s.parse().unwrap()).collect(),
        name: SmolStr::new(""),
        reserved: None,
    }
}

/// Spawn a listener bound on an ephemeral loopback port; returns the
/// guard and the bound port (mirrors the app's bind-before-spawn).
fn spawn_listener(
    tunnel: meow_tunnel::Tunnel,
    private_key: [u8; 32],
    peers: Vec<WgPeerSpec>,
    max_connections: usize,
    sniffer: Option<Arc<SnifferRuntime>>,
) -> (WireGuardListenerGuard, SocketAddr) {
    let sock = WireGuardListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let bound = sock.local_addr().unwrap();
    let spec = WgListenerSpec {
        private_key,
        peers,
        mtu: LISTENER_MTU,
        udp: true,
        udp_timeout: Duration::from_secs(30),
    };
    let mut listener = WireGuardListener::new(tunnel, spec, "wg-itest".into())
        .with_max_connections(max_connections);
    if let Some(rt) = sniffer {
        listener = listener.with_sniffer(rt);
    }
    let guard = listener.spawn(sock).expect("actor spawns");
    (guard, bound)
}

/// A `WireGuardAdapter` pointed at the test listener — the in-process
/// client the spec's §11.3 calls for.
fn client_adapter(
    name: &str,
    private_key: [u8; 32],
    server_public: [u8; 32],
    listen: SocketAddr,
    ip: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
) -> WireGuardAdapter {
    WireGuardAdapter::new(WireGuardConfig {
        name: name.into(),
        server: listen.ip().to_string(),
        port: listen.port(),
        private_key,
        public_key: server_public,
        pre_shared_key: None,
        ip,
        ipv6,
        allowed_ips: vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
        reserved: None,
        mtu: LISTENER_MTU,
        udp: true,
        remote_dns_resolve: false,
        persistent_keepalive: 0,
        dns: vec![],
    })
    .expect("adapter config valid")
}

fn tcp_meta(dst: SocketAddr) -> Metadata {
    Metadata {
        network: Network::Tcp,
        conn_type: ConnType::Inner,
        host: dst.ip().to_string().into(),
        dst_ip: Some(dst.ip()),
        dst_port: dst.port(),
        ..Default::default()
    }
}

fn udp_meta(dst: SocketAddr) -> Metadata {
    Metadata {
        network: Network::Udp,
        conn_type: ConnType::Inner,
        dst_ip: Some(dst.ip()),
        dst_port: dst.port(),
        ..Default::default()
    }
}

/// Loopback TCP echo that accepts every conn — unlike
/// `common::spawn_echo_server` (a one-shot single conn), needed when a
/// test opens several flows to the same target.
async fn spawn_tcp_echo_multi() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

/// Loopback UDP echo: replies every datagram byte-for-byte.
async fn spawn_udp_echo() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            if sock.send_to(&buf[..n], from).await.is_err() {
                break;
            }
        }
    });
    addr
}

// ── raw-Tunn client ─────────────────────────────────────────────────

/// Minimal IPv4 packet `src`→`dst` carrying `l4` — the listener's inner
/// parser needs version/IHL/no-fragment/proto only (the UDP checksum is
/// zero: legal on v4, and the inner UDP path does not verify it).
fn inner_udp_v4(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let total = 20 + 8 + payload.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    p[20..22].copy_from_slice(&sport.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    // checksum stays 0 (v4 "no checksum")
    p[28..].copy_from_slice(payload);
    p
}

/// A bare client `Tunn` — the hand-driven leg for roaming/forged-source
/// tests the boxed adapter cannot express.
struct RawClient {
    tunn: Tunn,
    work: Vec<u8>,
}

impl RawClient {
    fn new(private_key: [u8; 32], server_public: [u8; 32], slot: usize) -> Self {
        Self {
            tunn: Tunn::new(
                x25519::StaticSecret::from(private_key),
                x25519::PublicKey::from(server_public),
                None,
                None,
                slot as u32,
                None,
            ),
            work: vec![0u8; 4096],
        }
    }

    /// One full handshake over `sock`: init → response → keepalive.
    /// Panics on any silence (the negative tests use [`Self::send_init`]
    /// directly instead).
    async fn handshake(&mut self, sock: &UdpSocket, listen: SocketAddr) {
        let init = self.init_datagram();
        sock.send_to(&init, listen).await.unwrap();
        let mut buf = vec![0u8; 2048];
        let n = timeout(OP_TIMEOUT, async {
            sock.recv_from(&mut buf).await.unwrap().0
        })
        .await
        .expect("handshake response within timeout");
        let keepalive = {
            let TunnResult::WriteToNetwork(b) =
                self.tunn
                    .decapsulate(Some(listen.ip()), &buf[..n], &mut self.work)
            else {
                panic!("response decapsulates to keepalive")
            };
            b.to_vec()
        };
        sock.send_to(&keepalive, listen).await.unwrap();
    }

    fn init_datagram(&mut self) -> Vec<u8> {
        let TunnResult::WriteToNetwork(b) =
            self.tunn.format_handshake_initiation(&mut self.work, false)
        else {
            panic!("initiation formats")
        };
        b.to_vec()
    }

    /// Encapsulate an inner IP packet and send it from `sock`.
    async fn send_inner(&mut self, sock: &UdpSocket, listen: SocketAddr, inner: &[u8]) {
        let datagram = {
            let TunnResult::WriteToNetwork(b) = self.tunn.encapsulate(inner, &mut self.work) else {
                panic!("encapsulate yields wire data")
            };
            b.to_vec()
        };
        sock.send_to(&datagram, listen).await.unwrap();
    }

    /// Receive one datagram on `sock` and decapsulate it; returns the
    /// recovered inner packet. Any `WriteToNetwork` result (e.g. a
    /// keepalive reply) is answered and the loop retries.
    async fn recv_inner(
        &mut self,
        sock: &UdpSocket,
        listen: SocketAddr,
        within: Duration,
    ) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; 2048];
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let Ok(n) = timeout_at(deadline, async {
                sock.recv_from(&mut buf).await.unwrap().0
            })
            .await
            else {
                return None;
            };
            match self.tunn.decapsulate(None, &buf[..n], &mut self.work) {
                TunnResult::WriteToTunnelV4(pkt, _) | TunnResult::WriteToTunnelV6(pkt, _) => {
                    return Some(pkt.to_vec());
                }
                TunnResult::WriteToNetwork(b) => {
                    let reply = b.to_vec();
                    let _ = sock.send_to(&reply, listen).await;
                }
                _ => {}
            }
        }
    }
}

/// Read `pkt`'s UDP payload (v4, no options).
fn udp_payload_v4(pkt: &[u8]) -> &[u8] {
    assert_eq!(pkt[0] >> 4, 4, "inner reply is IPv4");
    &pkt[28..]
}

// ── §11.2 legs ──────────────────────────────────────────────────────

/// `listener_tcp_echo_end_to_end`: adapter `dial_tcp` to an arbitrary
/// inner dst → listener smoltcp accept → `route_inbound_tcp` → DIRECT
/// to the loopback echo — byte-exact both ways.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listener_tcp_echo_end_to_end() {
    init_logs();
    let (srv_priv, srv_pub) = server_keypair();
    let (client_priv, client_pub) = keypair(0xA0);
    let echo = spawn_echo_server().await;
    let tunnel = direct_tunnel();
    let (_guard, listen) = spawn_listener(
        tunnel,
        srv_priv,
        vec![peer_spec(client_pub, &["10.0.0.0/8"])],
        0,
        None,
    );
    let client = client_adapter("wg-a", client_priv, srv_pub, listen, Some(CLIENT_V4), None);

    let mut conn = timeout(OP_TIMEOUT, client.dial_tcp(&tcp_meta(echo)))
        .await
        .expect("dial resolves")
        .expect("dial_tcp through listener");
    let payload = b"wg-inbound echo across the tunnel";
    conn.write_all(payload).await.unwrap();
    let mut buf = vec![0u8; payload.len()];
    timeout(OP_TIMEOUT, conn.read_exact(&mut buf))
        .await
        .expect("echo within timeout")
        .unwrap();
    assert_eq!(&buf, payload);
}

/// P4-1/P4-2's bulk leg: 100 KiB through the full path — adapter pump
/// (in-place decapsulation, 64 KiB read chunks) → wire → listener
/// actor → DIRECT → loopback echo and back — enough segments and WG
/// datagram batches to prove data integrity through the resized
/// window/scratch plumbing, not just a one-packet round-trip.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listener_tcp_bulk_100k() {
    init_logs();
    let (srv_priv, srv_pub) = server_keypair();
    let (client_priv, client_pub) = keypair(0xA0);
    let echo = spawn_echo_server().await;
    let tunnel = direct_tunnel();
    let (_guard, listen) = spawn_listener(
        tunnel,
        srv_priv,
        vec![peer_spec(client_pub, &["10.0.0.0/8"])],
        0,
        None,
    );
    let client = client_adapter("wg-a", client_priv, srv_pub, listen, Some(CLIENT_V4), None);

    let mut conn = timeout(OP_TIMEOUT, client.dial_tcp(&tcp_meta(echo)))
        .await
        .expect("dial resolves")
        .expect("dial_tcp through listener");
    // 100 KiB of a deterministic nonzero pattern — ~70 inner segments,
    // several datagram batches through each direction.
    const BULK: usize = 100 * 1024;
    let payload: Vec<u8> = (0..BULK).map(|i| (i % 251) as u8).collect();
    timeout(OP_TIMEOUT, conn.write_all(&payload))
        .await
        .expect("bulk write within timeout")
        .expect("bulk write");
    let mut echoed = vec![0u8; BULK];
    timeout(OP_TIMEOUT, conn.read_exact(&mut echoed))
        .await
        .expect("bulk echo within timeout")
        .expect("bulk read");
    assert_eq!(echoed, payload, "100 KiB echoes byte-exact");
}

/// `listener_udp_echo_end_to_end`: `dial_udp` → listener flow table →
/// DIRECT `dial_udp` → loopback echo → reply packet byte-exact.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listener_udp_echo_end_to_end() {
    init_logs();
    let (srv_priv, srv_pub) = server_keypair();
    let (client_priv, client_pub) = keypair(0xA0);
    let echo = spawn_udp_echo().await;
    let tunnel = direct_tunnel();
    let (_guard, listen) = spawn_listener(
        tunnel,
        srv_priv,
        vec![peer_spec(client_pub, &["10.0.0.0/8"])],
        0,
        None,
    );
    let client = client_adapter("wg-a", client_priv, srv_pub, listen, Some(CLIENT_V4), None);

    let conn: Box<dyn ProxyPacketConn> = timeout(OP_TIMEOUT, client.dial_udp(&udp_meta(echo)))
        .await
        .expect("bind resolves")
        .expect("dial_udp through listener");
    let payload = b"wg-udp-inner";
    let mut buf = vec![0u8; 256];
    // First datagram may race the flow's upstream dial — retry like a
    // real UDP client (mirrors the SS listener tests' retransmit note).
    let deadline = tokio::time::Instant::now() + OP_TIMEOUT;
    let n = loop {
        conn.write_packet(payload, &echo).await.unwrap();
        match timeout(Duration::from_millis(500), conn.read_packet(&mut buf)).await {
            Ok(Ok((n, from))) => {
                assert_eq!(from, echo);
                break n;
            }
            Ok(Err(e)) => panic!("udp read: {e}"),
            Err(_) if tokio::time::Instant::now() < deadline => continue,
            Err(_) => panic!("udp echo did not arrive within {OP_TIMEOUT:?}"),
        }
    };
    assert_eq!(&buf[..n], payload);
}

/// `listener_tcp_echo_v6` (§13.7's v4/v6 split): a `fd00::` client dials
/// `[::1]` — the v6 AnyIP listener path mirrors v4's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listener_tcp_echo_v6() {
    // Skip on v6-less hosts rather than fail — CI has ::1 everywhere.
    let Ok(v6_probe) = tokio::net::TcpListener::bind("[::1]:0").await else {
        return;
    };
    drop(v6_probe);

    let (srv_priv, srv_pub) = server_keypair();
    let (client_priv, client_pub) = keypair(0xA0);
    // Bind the echo on ::1 — the client's inner dst is the real address.
    let echo_listener = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
    let echo = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    let tunnel = direct_tunnel();
    // The inner source for a ::1 dial is ::1 itself (the client's stack
    // picks the destination-affine address), so the peer ACL must admit
    // it alongside the client's own tunnel address.
    let (_guard, listen) = spawn_listener(
        tunnel,
        srv_priv,
        vec![peer_spec(client_pub, &["fd00::/8", "::1/128"])],
        0,
        None,
    );
    let client = client_adapter("wg-v6", client_priv, srv_pub, listen, None, Some(CLIENT_V6));

    let mut conn = timeout(OP_TIMEOUT, client.dial_tcp(&tcp_meta(echo)))
        .await
        .expect("dial resolves")
        .expect("v6 dial_tcp through listener");
    let payload = b"wg-inbound v6 echo";
    conn.write_all(payload).await.unwrap();
    let mut buf = vec![0u8; payload.len()];
    timeout(OP_TIMEOUT, conn.read_exact(&mut buf))
        .await
        .expect("echo within timeout")
        .unwrap();
    assert_eq!(&buf, payload);
}

/// `listener_multi_peer_isolation`: two registered peers hold
/// independent sessions and flow tables; a forged inner source (peer
/// B's `allowed_ips` is a single /32 — the crafted packet claims a
/// different one) is silently dropped while peer A's flows stay up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listener_multi_peer_isolation() {
    let (srv_priv, srv_pub) = server_keypair();
    let (priv_a, pub_a) = keypair(0xA0);
    let (priv_b, pub_b) = keypair(0xB0);
    let echo = spawn_echo_server().await;
    let udp_echo = spawn_udp_echo().await;
    let tunnel = direct_tunnel();
    let (_guard, listen) = spawn_listener(
        tunnel,
        srv_priv,
        vec![
            // Peer B's ACL admits exactly one inner source; the forged
            // packet below claims another and must drop.
            peer_spec(pub_a, &["10.0.0.0/8"]),
            peer_spec(pub_b, &["10.0.0.2/32"]),
        ],
        0,
        None,
    );

    // Peer A: adapter TCP echo.
    let client_a = client_adapter("wg-a", priv_a, srv_pub, listen, Some(CLIENT_V4), None);
    let mut conn_a = timeout(OP_TIMEOUT, client_a.dial_tcp(&tcp_meta(echo)))
        .await
        .expect("dial resolves")
        .expect("peer A dial_tcp");
    conn_a.write_all(b"peer-a").await.unwrap();
    let mut buf = vec![0u8; 6];
    timeout(OP_TIMEOUT, conn_a.read_exact(&mut buf))
        .await
        .expect("peer A echo")
        .unwrap();
    assert_eq!(&buf, b"peer-a");

    // Peer B: raw client — first a legit inner source (10.0.0.2 ∈
    // 10.0.0.2/32) gets a reply, then the same session sending from a
    // forged source (10.0.0.9 ∉ ACL) gets silence.
    let mut raw_b = RawClient::new(priv_b, srv_pub, 1);
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    raw_b.handshake(&sock_b, listen).await;

    let legit = inner_udp_v4(
        CLIENT_V4,
        Ipv4Addr::LOCALHOST,
        5555,
        udp_echo.port(),
        b"b-legit",
    );
    raw_b.send_inner(&sock_b, listen, &legit).await;
    let reply = raw_b
        .recv_inner(&sock_b, listen, OP_TIMEOUT)
        .await
        .expect("legit source gets a UDP reply");
    assert_eq!(udp_payload_v4(&reply), b"b-legit");

    let forged = inner_udp_v4(
        "10.0.0.9".parse().unwrap(),
        Ipv4Addr::LOCALHOST,
        5556,
        udp_echo.port(),
        b"b-forged",
    );
    raw_b.send_inner(&sock_b, listen, &forged).await;
    assert!(
        raw_b
            .recv_inner(&sock_b, listen, SILENT_WINDOW)
            .await
            .is_none(),
        "forged inner source outside allowed_ips must be silently dropped"
    );

    // Peer A's established flow is unaffected by B's noise.
    conn_a.write_all(b"still-a").await.unwrap();
    let mut buf2 = vec![0u8; 7];
    timeout(OP_TIMEOUT, conn_a.read_exact(&mut buf2))
        .await
        .expect("peer A still echoes")
        .unwrap();
    assert_eq!(&buf2, b"still-a");
}

/// `listener_roaming_relearns_endpoint`: an authenticated datagram from
/// a *new* UDP source port moves the peer's endpoint — the next reply
/// lands on the new socket and the old one stays silent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listener_roaming_relearns_endpoint() {
    let (srv_priv, srv_pub) = server_keypair();
    let (client_priv, client_pub) = keypair(0xA0);
    let udp_echo = spawn_udp_echo().await;
    let tunnel = direct_tunnel();
    let (_guard, listen) = spawn_listener(
        tunnel,
        srv_priv,
        vec![peer_spec(client_pub, &["10.0.0.0/8"])],
        0,
        None,
    );

    let mut raw = RawClient::new(client_priv, srv_pub, 0);
    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    raw.handshake(&sock_a, listen).await;

    // Session lives on endpoint A; an authenticated datagram from B
    // re-learns the endpoint (WG roaming semantics).
    let pkt = inner_udp_v4(
        CLIENT_V4,
        "127.0.0.1".parse().unwrap(),
        7777,
        udp_echo.port(),
        b"roam",
    );
    raw.send_inner(&sock_b, listen, &pkt).await;

    let reply = raw
        .recv_inner(&sock_b, listen, OP_TIMEOUT)
        .await
        .expect("reply follows the roamed endpoint to socket B");
    assert_eq!(udp_payload_v4(&reply), b"roam");

    // The stale endpoint gets nothing more.
    assert!(
        raw.recv_inner(&sock_a, listen, SILENT_WINDOW)
            .await
            .is_none(),
        "roamed-away endpoint must not receive the reply"
    );
}

/// `listener_unknown_peer_quiet`: a handshake initiation from an
/// unregistered static key gets no response and creates no session —
/// verified by socket-level silence (the demux already pins the table
/// side).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listener_unknown_peer_quiet() {
    let (srv_priv, srv_pub) = server_keypair();
    let (_known_priv, known_pub) = keypair(0xA0);
    let (rogue_priv, _rogue_pub) = keypair(0x77);
    let tunnel = direct_tunnel();
    let (_guard, listen) = spawn_listener(
        tunnel,
        srv_priv,
        vec![peer_spec(known_pub, &["10.0.0.0/8"])],
        0,
        None,
    );

    let mut rogue = RawClient::new(rogue_priv, srv_pub, 0);
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let init = rogue.init_datagram();
    sock.send_to(&init, listen).await.unwrap();
    let mut buf = vec![0u8; 2048];
    assert!(
        timeout(SILENT_WINDOW, sock.recv_from(&mut buf))
            .await
            .is_err(),
        "unregistered peer initiation must be silently dropped"
    );
}

/// `listener_tcp_backpressure`: `max_connections = 1` — conn #1 succeeds
/// and conn #2 to the same inner port is refused while conn #1 keeps
/// flowing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listener_tcp_backpressure() {
    let (srv_priv, srv_pub) = server_keypair();
    let (client_priv, client_pub) = keypair(0xA0);
    let echo = spawn_echo_server().await;
    let tunnel = direct_tunnel();
    let (_guard, listen) = spawn_listener(
        tunnel,
        srv_priv,
        vec![peer_spec(client_pub, &["10.0.0.0/8"])],
        1,
        None,
    );
    let client = client_adapter("wg-a", client_priv, srv_pub, listen, Some(CLIENT_V4), None);

    let mut first = timeout(OP_TIMEOUT, client.dial_tcp(&tcp_meta(echo)))
        .await
        .expect("dial resolves")
        .expect("first conn");
    first.write_all(b"cap-1").await.unwrap();
    let mut buf = vec![0u8; 5];
    timeout(OP_TIMEOUT, first.read_exact(&mut buf))
        .await
        .expect("first echo")
        .unwrap();

    // The second conn to the *same* port finds no cap headroom for
    // new listener demand — smoltcp answers its SYN with an RST.
    let refused = timeout(OP_TIMEOUT, client.dial_tcp(&tcp_meta(echo)))
        .await
        .expect("dial resolves");
    assert!(refused.is_err(), "second conn must be refused at cap");

    // The survivor is untouched.
    first.write_all(b"cap-ok").await.unwrap();
    let mut buf = vec![0u8; 6];
    timeout(OP_TIMEOUT, first.read_exact(&mut buf))
        .await
        .expect("first conn still echoes")
        .unwrap();
    assert_eq!(&buf, b"cap-ok");
}

/// `listener_concurrent_syn_same_dport` (wgsrv-fix-1 §I-3): three
/// zero-gap `dial_tcp`s to one inner target must all connect — a
/// smoltcp listener has no accept queue, so the actor allocates one
/// `Listen` placeholder per in-flight same-dport SYN instead of
/// letting a shared placeholder accept the first and RST the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listener_concurrent_syn_same_dport() {
    init_logs();
    let (srv_priv, srv_pub) = server_keypair();
    let (client_priv, client_pub) = keypair(0xA0);
    let echo = spawn_tcp_echo_multi().await;
    let tunnel = direct_tunnel();
    let (_guard, listen) = spawn_listener(
        tunnel,
        srv_priv,
        vec![peer_spec(client_pub, &["10.0.0.0/8"])],
        0,
        None,
    );
    let client = client_adapter("wg-a", client_priv, srv_pub, listen, Some(CLIENT_V4), None);

    let meta = tcp_meta(echo);
    let (c1, c2, c3) = tokio::join!(
        timeout(OP_TIMEOUT, client.dial_tcp(&meta)),
        timeout(OP_TIMEOUT, client.dial_tcp(&meta)),
        timeout(OP_TIMEOUT, client.dial_tcp(&meta)),
    );
    let mut conns = [
        c1.expect("dial 1 resolves").expect("conn 1 connects"),
        c2.expect("dial 2 resolves").expect("conn 2 connects"),
        c3.expect("dial 3 resolves").expect("conn 3 connects"),
    ];
    for (i, conn) in conns.iter_mut().enumerate() {
        let payload = [b'a' + i as u8];
        conn.write_all(&payload).await.unwrap();
        let mut buf = [0u8; 1];
        timeout(OP_TIMEOUT, conn.read_exact(&mut buf))
            .await
            .expect("echo within timeout")
            .unwrap();
        assert_eq!(buf, payload, "conn {i} echoes its own byte");
    }
}

/// `listener_tcp_sniff_host`: an inner ClientHello's SNI lands in
/// `metadata.sniff_host` → the DOMAIN rule sees it — `blocked.example`
/// is REJECTed while another SNI reaches DIRECT's echo.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listener_tcp_sniff_host() {
    let (srv_priv, srv_pub) = server_keypair();
    let (client_priv, client_pub) = keypair(0xA0);
    let echo = spawn_echo_server().await;

    // DOMAIN rule on the sniffed name → REJECT; MATCH → DIRECT.
    let yaml =
        "allow-inbound-loopback: true\nrules:\n  - DOMAIN,blocked.example,REJECT\n  - MATCH,DIRECT\n";
    let raw = meow_config::parse_raw_yaml(yaml).unwrap();
    let res = meow_config::rebuild_from_raw(&raw).unwrap();
    let tunnel = direct_tunnel();
    tunnel.set_mode(meow_common::TunnelMode::Rule);
    tunnel.update_proxies(res.proxies, res.dialer_registry);
    tunnel.update_rules(res.rules);

    let sniffer = Arc::new(SnifferRuntime::new(meow_common::SnifferConfig {
        enable: true,
        tls_ports: vec![echo.port()],
        timeout: Duration::from_secs(2),
        ..Default::default()
    }));
    let (_guard, listen) = spawn_listener(
        tunnel,
        srv_priv,
        vec![peer_spec(client_pub, &["10.0.0.0/8"])],
        0,
        Some(sniffer),
    );
    let client = client_adapter("wg-a", client_priv, srv_pub, listen, Some(CLIENT_V4), None);

    // Blocked SNI → REJECTed flow (the conn closes; read sees EOF).
    let mut blocked = timeout(OP_TIMEOUT, client.dial_tcp(&tcp_meta(echo)))
        .await
        .expect("dial resolves")
        .expect("blocked-SNI conn establishes at WG level");
    blocked
        .write_all(&build_client_hello("blocked.example"))
        .await
        .unwrap();
    let mut byte = [0u8; 1];
    let seen = timeout(OP_TIMEOUT, blocked.read(&mut byte))
        .await
        .expect("read resolves");
    match seen {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!("rejected flow must not relay {n} bytes"),
    }

    // Any other SNI → MATCH,DIRECT → the hello bytes echo back (the
    // sniff prefix is replayed upstream, not consumed).
    let mut open = timeout(OP_TIMEOUT, client.dial_tcp(&tcp_meta(echo)))
        .await
        .expect("dial resolves")
        .expect("open-SNI conn");
    let hello = build_client_hello("allowed.example");
    open.write_all(&hello).await.unwrap();
    let mut buf = vec![0u8; hello.len()];
    timeout(OP_TIMEOUT, open.read_exact(&mut buf))
        .await
        .expect("echo within timeout")
        .unwrap();
    assert_eq!(buf, hello, "sniff prefix must reach the upstream");
}

/// `listener_shutdown_drain`: `shutdown()` stops the actor, `wait`
/// reaps the thread, and the endpoint socket is released.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listener_shutdown_drain() {
    let (srv_priv, srv_pub) = server_keypair();
    let (client_priv, client_pub) = keypair(0xA0);
    let tunnel = direct_tunnel();
    let (guard, listen) = spawn_listener(
        tunnel,
        srv_priv,
        vec![peer_spec(client_pub, &["10.0.0.0/8"])],
        0,
        None,
    );
    // Prove the actor was actually up before asking it to stop.
    let client = client_adapter("wg-a", client_priv, srv_pub, listen, Some(CLIENT_V4), None);
    let _echo = spawn_echo_server().await;
    let conn = timeout(OP_TIMEOUT, client.dial_tcp(&tcp_meta(_echo)))
        .await
        .expect("dial resolves")
        .expect("pre-shutdown conn");
    drop(conn);
    drop(client);

    guard.shutdown();
    timeout(OP_TIMEOUT, guard.wait())
        .await
        .expect("actor joins within timeout")
        .expect("clean shutdown");

    // The endpoint socket went with the actor — the port is free.
    UdpSocket::bind(listen)
        .await
        .expect("listener port released after shutdown");
}

/// Minimal TLS ClientHello carrying `hostname` in the SNI extension —
/// the sniffer.rs unit-test fixture, duplicated here because the test
/// needs the bytes on the *client* side.
fn build_client_hello(hostname: &str) -> Vec<u8> {
    let name_bytes = hostname.as_bytes();
    let sni_entry_len = 3 + name_bytes.len();
    let sni_list_len = sni_entry_len;
    let sni_ext_data_len = 2 + sni_list_len;

    let mut sni_ext = Vec::new();
    sni_ext.extend_from_slice(&[0x00, 0x00]);
    sni_ext.extend_from_slice(&(sni_ext_data_len as u16).to_be_bytes());
    sni_ext.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    sni_ext.push(0x00);
    sni_ext.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(name_bytes);

    let extensions_len = sni_ext.len();
    let mut hello = Vec::new();
    hello.extend_from_slice(&[0x03, 0x03]);
    hello.extend_from_slice(&[0u8; 32]);
    hello.push(0x00);
    hello.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]);
    hello.extend_from_slice(&[0x01, 0x00]);
    hello.extend_from_slice(&(extensions_len as u16).to_be_bytes());
    hello.extend_from_slice(&sni_ext);

    let handshake_len = hello.len();
    let mut handshake = vec![
        0x01,
        ((handshake_len >> 16) & 0xff) as u8,
        ((handshake_len >> 8) & 0xff) as u8,
        (handshake_len & 0xff) as u8,
    ];
    handshake.extend_from_slice(&hello);

    let record_len = handshake.len();
    let mut record = Vec::new();
    record.push(0x16);
    record.extend_from_slice(&[0x03, 0x01]);
    record.extend_from_slice(&(record_len as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listener_blocks_loopback_target_by_default() {
    let (srv_priv, srv_pub) = server_keypair();
    let (client_priv, client_pub) = keypair(0xA1);
    let echo = spawn_echo_server().await;
    let udp_echo = spawn_udp_echo().await;
    let tunnel = common::direct_tunnel();
    let (_guard, listen) = spawn_listener(
        tunnel,
        srv_priv,
        vec![peer_spec(client_pub, &["10.0.0.0/8"])],
        0,
        None,
    );
    let client = client_adapter(
        "wg-default-guard",
        client_priv,
        srv_pub,
        listen,
        Some(CLIENT_V4),
        None,
    );

    if let Ok(mut stream) = timeout(OP_TIMEOUT, client.dial_tcp(&tcp_meta(echo)))
        .await
        .unwrap()
    {
        let _ = stream.write_all(b"probe").await;
        let mut buf = [0u8; 32];
        match timeout(OP_TIMEOUT, stream.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {}
            Ok(Ok(n)) => panic!("default guard must not relay {n} bytes to loopback"),
            Err(_) => panic!("blocked loopback dial must close promptly"),
        }
    }

    let pkt_conn = timeout(OP_TIMEOUT, client.dial_udp(&udp_meta(udp_echo)))
        .await
        .unwrap()
        .unwrap();
    let _ = pkt_conn.write_packet(b"probe", &udp_echo).await;
    let mut ubuf = [0u8; 64];
    assert!(
        timeout(SILENT_WINDOW, pkt_conn.read_packet(&mut ubuf))
            .await
            .is_err(),
        "default guard must block inner UDP to host loopback"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wireguard_listener_client_acl_blocks_outer_handshake_and_roam() {
    let (srv_priv, srv_pub) = server_keypair();
    let (client_priv, client_pub) = keypair(0xB2);
    let echo = spawn_echo_server().await;

    let dual = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .unwrap();
    dual.set_only_v6(false).unwrap();
    dual.set_nonblocking(true).unwrap();
    dual.bind(&"[::]:0".parse::<SocketAddr>().unwrap().into())
        .unwrap();
    let std_sock: std::net::UdpSocket = dual.into();
    let port = std_sock.local_addr().unwrap().port();

    let acl = Arc::new(meow_common::LanAcl::new(
        vec!["127.0.0.1/32".parse().unwrap()],
        vec!["::1/128".parse().unwrap()],
    ));
    let spec = WgListenerSpec {
        private_key: srv_priv,
        peers: vec![peer_spec(client_pub, &["10.0.0.0/8"])],
        mtu: LISTENER_MTU,
        udp: true,
        udp_timeout: Duration::from_secs(30),
    };
    let listener =
        WireGuardListener::new(direct_tunnel(), spec, "wg-cacl".into()).with_client_acl(Some(acl));
    let _guard = listener.spawn(std_sock).expect("wg actor spawns");

    let denied_listen: SocketAddr = format!("[::1]:{port}").parse().unwrap();
    let denied_sock = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
    let mut denied_tunn = Tunn::new(
        x25519_dalek::StaticSecret::from(client_priv),
        x25519_dalek::PublicKey::from(srv_pub),
        None,
        None,
        1,
        None,
    );
    let mut init_buf = [0u8; 256];
    let TunnResult::WriteToNetwork(init_pkt) =
        denied_tunn.format_handshake_initiation(&mut init_buf, false)
    else {
        panic!("expected handshake initiation packet");
    };
    denied_sock.send_to(init_pkt, denied_listen).await.unwrap();
    let mut rbuf = [0u8; 256];
    assert!(
        timeout(SILENT_WINDOW, denied_sock.recv_from(&mut rbuf))
            .await
            .is_err(),
        "disallowed [::1] outer endpoint must receive no WireGuard handshake response"
    );

    let allowed_listen: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let allowed_client = client_adapter(
        "wg-allowed-v4",
        client_priv,
        srv_pub,
        allowed_listen,
        Some(CLIENT_V4),
        None,
    );
    let mut stream = timeout(OP_TIMEOUT, allowed_client.dial_tcp(&tcp_meta(echo)))
        .await
        .unwrap()
        .expect("allowed 127.0.0.1 outer endpoint must establish session");
    stream.write_all(b"wg-acl-ok").await.unwrap();
    let mut ebuf = [0u8; 32];
    let n = timeout(OP_TIMEOUT, stream.read(&mut ebuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&ebuf[..n], b"wg-acl-ok");

    // Attempt handshake/roam from disallowed [::1] using the same peer key while live:
    // the live 127.0.0.1 session must remain unbroken and un-roamed.
    denied_sock.send_to(init_pkt, denied_listen).await.unwrap();
    assert!(timeout(SILENT_WINDOW, denied_sock.recv_from(&mut rbuf))
        .await
        .is_err());
    stream.write_all(b"still-v4").await.unwrap();
    let n2 = timeout(OP_TIMEOUT, stream.read(&mut ebuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&ebuf[..n2], b"still-v4");
}

/// Regression gate for `WireGuardAdapter` TX pacing over peers with bounded
/// UDP receive queues (such as `sing-box` userspace `wireguard-go` or stock
/// unprivileged Linux `net.core.rmem_max = 212_992`). Inserts a `208 KiB`
/// byte-policed UDP forwarder between `WireGuardAdapter` and
/// `WireGuardListener` and asserts a `4 MiB` upload completes with zero wire
/// drops, exact byte integrity, and no `smoltcp` `1,000 ms` RTO progress gap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wireguard_adapter_over_208_kib_udp_bottleneck_uploads_without_drops_or_rto_stalls() {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Condvar, Mutex};
    use std::time::Instant;

    const STOCK_LINUX_RMEM_MAX: usize = 212_992;
    const STREAM_BYTES: usize = 4 * 1024 * 1024;
    const CHUNK_SIZE: usize = 64 * 1024;

    let (srv_priv, srv_pub) = server_keypair();
    let (client_priv, client_pub) = keypair(0xC3);

    // TCP sink server behind WireGuardListener that validates every uploaded
    // byte and records the maximum inter-chunk progress gap.
    let sink_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink_listener.local_addr().unwrap();
    let sink_task = tokio::spawn(async move {
        let (mut sock, _) = sink_listener.accept().await.unwrap();
        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut total = 0usize;
        let mut last = Instant::now();
        let mut max_gap = Duration::ZERO;
        while total < STREAM_BYTES {
            let n = sock.read(&mut buf).await.unwrap();
            assert!(n > 0, "unexpected EOF at {total}/{STREAM_BYTES}");
            let now = Instant::now();
            max_gap = max_gap.max(now.saturating_duration_since(last));
            last = now;
            for (i, &b) in buf[..n].iter().enumerate() {
                let idx = total + i;
                let expected = ((idx.wrapping_mul(131)).wrapping_add(17) & 0xff) as u8;
                assert_eq!(b, expected, "payload corruption at byte offset {idx}");
            }
            total += n;
        }
        sock.write_all(b"OK").await.unwrap();
        max_gap
    });

    let (guard, srv_wg_addr) = spawn_listener(
        direct_tunnel(),
        srv_priv,
        vec![peer_spec(client_pub, &["10.0.0.0/8"])],
        64,
        None,
    );

    // Byte-policed UDP forwarder between client and server (`212,992 B` cap
    // in the client->server upload direction, mirroring stock unprivileged
    // Linux `net.core.rmem_max` and bounded userspace `wireguard-go` queues).
    let cli_facing = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let srv_facing = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    cli_facing
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    srv_facing
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let proxy_addr = cli_facing.local_addr().unwrap();
    let client_peer: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let stop = Arc::new(AtomicBool::new(false));
    let fwd_c2s = Arc::new(AtomicU64::new(0));
    let drop_c2s = Arc::new(AtomicU64::new(0));
    let peak_c2s = Arc::new(AtomicUsize::new(0));

    struct Queue {
        pkts: VecDeque<Vec<u8>>,
        bytes: usize,
        closed: bool,
    }
    let qp = Arc::new((
        Mutex::new(Queue {
            pkts: VecDeque::with_capacity(256),
            bytes: 0,
            closed: false,
        }),
        Condvar::new(),
    ));

    let t_c2s_rx = {
        let rx = cli_facing.try_clone().unwrap();
        let peer_slot = Arc::clone(&client_peer);
        let stop = Arc::clone(&stop);
        let fwd = Arc::clone(&fwd_c2s);
        let dropped = Arc::clone(&drop_c2s);
        let peak = Arc::clone(&peak_c2s);
        let qp = Arc::clone(&qp);
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !stop.load(Ordering::Relaxed) {
                let (n, src) = match rx.recv_from(&mut buf) {
                    Ok(v) => v,
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => break,
                };
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                *peer_slot.lock().unwrap() = Some(src);
                fwd.fetch_add(1, Ordering::Relaxed);
                let (lock, cvar) = &*qp;
                let mut g = lock.lock().unwrap();
                if g.bytes + n > STOCK_LINUX_RMEM_MAX {
                    dropped.fetch_add(1, Ordering::Relaxed);
                } else {
                    g.bytes += n;
                    peak.fetch_max(g.bytes, Ordering::Relaxed);
                    g.pkts.push_back(buf[..n].to_vec());
                    cvar.notify_one();
                }
            }
            let (lock, cvar) = &*qp;
            lock.lock().unwrap().closed = true;
            cvar.notify_all();
        })
    };

    let t_c2s_tx = {
        let tx = srv_facing.try_clone().unwrap();
        let qp = Arc::clone(&qp);
        std::thread::spawn(move || {
            let (lock, cvar) = &*qp;
            let mut batch = VecDeque::with_capacity(256);
            loop {
                {
                    let mut g = lock.lock().unwrap();
                    while g.pkts.is_empty() && !g.closed {
                        g = cvar.wait(g).unwrap();
                    }
                    if g.pkts.is_empty() {
                        break;
                    }
                    std::mem::swap(&mut batch, &mut g.pkts);
                    g.bytes = 0;
                }
                while let Some(pkt) = batch.pop_front() {
                    let _ = tx.send_to(&pkt, srv_wg_addr);
                }
            }
        })
    };

    let t_s2c = {
        let rx = srv_facing.try_clone().unwrap();
        let tx = cli_facing.try_clone().unwrap();
        let peer_slot = Arc::clone(&client_peer);
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !stop.load(Ordering::Relaxed) {
                let (n, _) = match rx.recv_from(&mut buf) {
                    Ok(v) => v,
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => break,
                };
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                if let Some(dst) = *peer_slot.lock().unwrap() {
                    let _ = tx.send_to(&buf[..n], dst);
                }
            }
        })
    };

    let client = client_adapter(
        "wg-208k-cli",
        client_priv,
        srv_pub,
        proxy_addr,
        Some(CLIENT_V4),
        None,
    );
    let mut stream = timeout(OP_TIMEOUT, client.dial_tcp(&tcp_meta(sink_addr)))
        .await
        .unwrap()
        .expect("dial over 208 KiB policed UDP pipe");

    let mut chunk = vec![0u8; CHUNK_SIZE];
    let mut sent = 0usize;
    while sent < STREAM_BYTES {
        let take = (STREAM_BYTES - sent).min(CHUNK_SIZE);
        for (i, b) in chunk[..take].iter_mut().enumerate() {
            let idx = sent + i;
            *b = ((idx.wrapping_mul(131)).wrapping_add(17) & 0xff) as u8;
        }
        timeout(OP_TIMEOUT, stream.write_all(&chunk[..take]))
            .await
            .unwrap()
            .unwrap();
        sent += take;
    }
    let mut ack = [0u8; 2];
    timeout(OP_TIMEOUT, stream.read_exact(&mut ack))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&ack, b"OK");

    let max_gap = timeout(OP_TIMEOUT, sink_task).await.unwrap().unwrap();
    let got_drops = drop_c2s.load(Ordering::Relaxed);
    let got_peak = peak_c2s.load(Ordering::Relaxed);
    let got_fwd = fwd_c2s.load(Ordering::Relaxed);

    assert!(got_fwd > 1000, "expected >1000 WireGuard packets forwarded");
    assert_eq!(
        got_drops, 0,
        "WireGuardAdapter overflowed 208 KiB UDP bottleneck ({got_drops} drops, peak={got_peak} B)"
    );
    assert!(
        max_gap < Duration::from_millis(750),
        "upload hit RTO-like progress stall gap {max_gap:?} >= 750ms"
    );

    drop(stream);
    client.reset_sessions();
    stop.store(true, Ordering::Relaxed);
    if let Ok(waker) = std::net::UdpSocket::bind("127.0.0.1:0") {
        let _ = waker.send_to(&[0], proxy_addr);
        let _ = waker.send_to(&[0], srv_facing.local_addr().unwrap());
    }
    let _ = t_c2s_rx.join();
    let _ = t_c2s_tx.join();
    let _ = t_s2c.join();
    guard.shutdown();
    let _ = timeout(OP_TIMEOUT, guard.wait()).await;
}

/// Symmetric download-direction regression pin: `WireGuardListener` (`WgActor`)
/// streaming `4 MiB` across a `208 KiB` (`212,992 B` — stock unprivileged
/// Linux `net.core.rmem_max`) byte-policed server->client UDP bottleneck must
/// pace outbound bursts via `TcpTxPacerConfig::direct_udp`, completing with
/// zero tail drops, exact byte integrity, and no `smoltcp` `1,000 ms` RTO
/// progress stall.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wireguard_listener_over_208_kib_udp_bottleneck_downloads_without_drops_or_rto_stalls() {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Condvar, Mutex};
    use std::time::Instant;

    const STOCK_LINUX_RMEM_MAX: usize = 212_992;
    const STREAM_BYTES: usize = 4 * 1024 * 1024;
    const CHUNK_SIZE: usize = 64 * 1024;

    let (srv_priv, srv_pub) = server_keypair();
    let (client_priv, client_pub) = keypair(0xC4);

    // TCP source server behind WireGuardListener that blasts `STREAM_BYTES` as
    // fast as the kernel accepts once the client sends `"GO"`.
    let src_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let src_addr = src_listener.local_addr().unwrap();
    let src_task = tokio::spawn(async move {
        let (mut sock, _) = src_listener.accept().await.unwrap();
        let mut go = [0u8; 2];
        sock.read_exact(&mut go).await.unwrap();
        assert_eq!(&go, b"GO");
        let mut chunk = vec![0u8; CHUNK_SIZE];
        let mut sent = 0usize;
        while sent < STREAM_BYTES {
            let take = (STREAM_BYTES - sent).min(CHUNK_SIZE);
            for (i, b) in chunk[..take].iter_mut().enumerate() {
                let idx = sent + i;
                *b = ((idx.wrapping_mul(137)).wrapping_add(29) & 0xff) as u8;
            }
            sock.write_all(&chunk[..take]).await.unwrap();
            sent += take;
        }
        let mut done = [0u8; 2];
        sock.read_exact(&mut done).await.unwrap();
        assert_eq!(&done, b"OK");
    });

    let (guard, srv_wg_addr) = spawn_listener(
        direct_tunnel(),
        srv_priv,
        vec![peer_spec(client_pub, &["10.0.0.0/8"])],
        64,
        None,
    );

    // Byte-policed UDP forwarder between server and client (`212,992 B` cap
    // in the server->client download direction, mirroring stock unprivileged
    // Linux `net.core.rmem_max`).
    let cli_facing = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let srv_facing = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    cli_facing
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    srv_facing
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let proxy_addr = cli_facing.local_addr().unwrap();
    let client_peer: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let stop = Arc::new(AtomicBool::new(false));
    let fwd_s2c = Arc::new(AtomicU64::new(0));
    let drop_s2c = Arc::new(AtomicU64::new(0));
    let peak_s2c = Arc::new(AtomicUsize::new(0));

    struct Queue {
        pkts: VecDeque<Vec<u8>>,
        bytes: usize,
        closed: bool,
    }
    let qp = Arc::new((
        Mutex::new(Queue {
            pkts: VecDeque::with_capacity(256),
            bytes: 0,
            closed: false,
        }),
        Condvar::new(),
    ));

    let t_c2s = {
        let rx = cli_facing.try_clone().unwrap();
        let tx = srv_facing.try_clone().unwrap();
        let peer_slot = Arc::clone(&client_peer);
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !stop.load(Ordering::Relaxed) {
                let (n, src) = match rx.recv_from(&mut buf) {
                    Ok(v) => v,
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => break,
                };
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                *peer_slot.lock().unwrap() = Some(src);
                let _ = tx.send_to(&buf[..n], srv_wg_addr);
            }
        })
    };

    let t_s2c_rx = {
        let rx = srv_facing.try_clone().unwrap();
        let stop = Arc::clone(&stop);
        let fwd = Arc::clone(&fwd_s2c);
        let dropped = Arc::clone(&drop_s2c);
        let peak = Arc::clone(&peak_s2c);
        let qp = Arc::clone(&qp);
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !stop.load(Ordering::Relaxed) {
                let (n, _) = match rx.recv_from(&mut buf) {
                    Ok(v) => v,
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => break,
                };
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                fwd.fetch_add(1, Ordering::Relaxed);
                let (lock, cvar) = &*qp;
                let mut g = lock.lock().unwrap();
                if g.bytes + n > STOCK_LINUX_RMEM_MAX {
                    dropped.fetch_add(1, Ordering::Relaxed);
                } else {
                    g.bytes += n;
                    peak.fetch_max(g.bytes, Ordering::Relaxed);
                    g.pkts.push_back(buf[..n].to_vec());
                    cvar.notify_one();
                }
            }
            let (lock, cvar) = &*qp;
            lock.lock().unwrap().closed = true;
            cvar.notify_all();
        })
    };

    let t_s2c_tx = {
        let tx = cli_facing.try_clone().unwrap();
        let peer_slot = Arc::clone(&client_peer);
        let qp = Arc::clone(&qp);
        std::thread::spawn(move || {
            let (lock, cvar) = &*qp;
            let mut batch = VecDeque::with_capacity(256);
            loop {
                {
                    let mut g = lock.lock().unwrap();
                    while g.pkts.is_empty() && !g.closed {
                        g = cvar.wait(g).unwrap();
                    }
                    if g.pkts.is_empty() {
                        break;
                    }
                    std::mem::swap(&mut batch, &mut g.pkts);
                    g.bytes = 0;
                }
                let dst = *peer_slot.lock().unwrap();
                while let Some(pkt) = batch.pop_front() {
                    if let Some(dst) = dst {
                        let _ = tx.send_to(&pkt, dst);
                    }
                }
            }
        })
    };

    let client = client_adapter(
        "wg-208k-dl-cli",
        client_priv,
        srv_pub,
        proxy_addr,
        Some(CLIENT_V4),
        None,
    );
    let mut stream = timeout(OP_TIMEOUT, client.dial_tcp(&tcp_meta(src_addr)))
        .await
        .unwrap()
        .expect("dial over 208 KiB download-policed UDP pipe");

    timeout(OP_TIMEOUT, stream.write_all(b"GO"))
        .await
        .unwrap()
        .unwrap();

    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut total = 0usize;
    let mut last = Instant::now();
    let mut max_gap = Duration::ZERO;
    while total < STREAM_BYTES {
        let n = timeout(OP_TIMEOUT, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0, "unexpected EOF at {total}/{STREAM_BYTES}");
        let now = Instant::now();
        max_gap = max_gap.max(now.saturating_duration_since(last));
        last = now;
        for (i, &b) in buf[..n].iter().enumerate() {
            let idx = total + i;
            let expected = ((idx.wrapping_mul(137)).wrapping_add(29) & 0xff) as u8;
            assert_eq!(b, expected, "payload corruption at byte offset {idx}");
        }
        total += n;
    }
    timeout(OP_TIMEOUT, stream.write_all(b"OK"))
        .await
        .unwrap()
        .unwrap();

    timeout(OP_TIMEOUT, src_task).await.unwrap().unwrap();
    let got_drops = drop_s2c.load(Ordering::Relaxed);
    let got_peak = peak_s2c.load(Ordering::Relaxed);
    let got_fwd = fwd_s2c.load(Ordering::Relaxed);

    assert!(got_fwd > 1000, "expected >1000 WireGuard packets forwarded");
    assert_eq!(
        got_drops, 0,
        "WireGuardListener overflowed 208 KiB UDP bottleneck ({got_drops} drops, peak={got_peak} B)"
    );
    assert!(
        max_gap < Duration::from_millis(750),
        "download hit RTO-like progress stall gap {max_gap:?} >= 750ms"
    );

    drop(stream);
    client.reset_sessions();
    stop.store(true, Ordering::Relaxed);
    if let Ok(waker) = std::net::UdpSocket::bind("127.0.0.1:0") {
        let _ = waker.send_to(&[0], proxy_addr);
        let _ = waker.send_to(&[0], srv_facing.local_addr().unwrap());
    }
    let _ = t_c2s.join();
    let _ = t_s2c_rx.join();
    let _ = t_s2c_tx.join();
    guard.shutdown();
    let _ = timeout(OP_TIMEOUT, guard.wait()).await;
}

/// Multi-flow same-peer regression pin: 16 concurrent TCP downloads sharing one
/// WireGuard peer over a `208 KiB` (`212,992 B` wire-byte + `425,984 B` Linux
/// `sk_rcvbuf` at `2,304 B` `skb->truesize`/datagram) UDP bottleneck must be
/// bounded by `PeerState.tx_pacer` and round-robin scheduled across flows
/// without stacking 16 independent bursts into tail drops or `>= 1,000 ms`
/// `smoltcp` RTO stalls.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wireguard_listener_concurrent_16_flows_over_208_kib_udp_bottleneck_download_without_drops_or_rto_stalls(
) {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Condvar, Mutex};
    use std::time::Instant;

    const STOCK_LINUX_RMEM_MAX: usize = 212_992;
    const STOCK_LINUX_SK_RCVBUF: usize = 2 * STOCK_LINUX_RMEM_MAX;
    const LINUX_SKB_TRUESIZE: usize = 2_304;
    const CONCURRENCY: usize = 16;
    const STREAM_BYTES: usize = 512 * 1024;
    const CHUNK_SIZE: usize = 64 * 1024;

    let (srv_priv, srv_pub) = server_keypair();
    let (client_priv, client_pub) = keypair(0xC5);

    let src_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let src_addr = src_listener.local_addr().unwrap();
    let src_task = tokio::spawn(async move {
        let mut workers = Vec::with_capacity(CONCURRENCY);
        for _ in 0..CONCURRENCY {
            let (mut sock, _) = src_listener.accept().await.unwrap();
            workers.push(tokio::spawn(async move {
                let mut go = [0u8; 3];
                sock.read_exact(&mut go).await.unwrap();
                assert_eq!(&go[..2], b"GO");
                let seed = usize::from(go[2]);
                let mut chunk = vec![0u8; CHUNK_SIZE];
                let mut sent = 0usize;
                while sent < STREAM_BYTES {
                    let take = (STREAM_BYTES - sent).min(CHUNK_SIZE);
                    for (i, b) in chunk[..take].iter_mut().enumerate() {
                        let idx = sent + i;
                        *b = ((idx.wrapping_mul(137)).wrapping_add(29 + seed) & 0xff) as u8;
                    }
                    sock.write_all(&chunk[..take]).await.unwrap();
                    sent += take;
                }
                let mut done = [0u8; 2];
                sock.read_exact(&mut done).await.unwrap();
                assert_eq!(&done, b"OK");
            }));
        }
        for w in workers {
            w.await.unwrap();
        }
    });

    let (guard, srv_wg_addr) = spawn_listener(
        direct_tunnel(),
        srv_priv,
        vec![peer_spec(client_pub, &["10.0.0.0/8"])],
        64,
        None,
    );

    let cli_facing = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let srv_facing = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    cli_facing
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    srv_facing
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let proxy_addr = cli_facing.local_addr().unwrap();
    let client_peer: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let stop = Arc::new(AtomicBool::new(false));
    let fwd_s2c = Arc::new(AtomicU64::new(0));
    let drop_s2c = Arc::new(AtomicU64::new(0));
    let peak_bytes_s2c = Arc::new(AtomicUsize::new(0));
    let peak_truesize_s2c = Arc::new(AtomicUsize::new(0));

    struct Queue {
        pkts: VecDeque<Vec<u8>>,
        bytes: usize,
        truesize: usize,
        closed: bool,
    }
    let qp = Arc::new((
        Mutex::new(Queue {
            pkts: VecDeque::with_capacity(256),
            bytes: 0,
            truesize: 0,
            closed: false,
        }),
        Condvar::new(),
    ));

    let t_c2s = {
        let rx = cli_facing.try_clone().unwrap();
        let tx = srv_facing.try_clone().unwrap();
        let peer_slot = Arc::clone(&client_peer);
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !stop.load(Ordering::Relaxed) {
                let (n, src) = match rx.recv_from(&mut buf) {
                    Ok(v) => v,
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => break,
                };
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                *peer_slot.lock().unwrap() = Some(src);
                let _ = tx.send_to(&buf[..n], srv_wg_addr);
            }
        })
    };

    let t_s2c_rx = {
        let rx = srv_facing.try_clone().unwrap();
        let stop = Arc::clone(&stop);
        let fwd = Arc::clone(&fwd_s2c);
        let dropped = Arc::clone(&drop_s2c);
        let peak_b = Arc::clone(&peak_bytes_s2c);
        let peak_ts = Arc::clone(&peak_truesize_s2c);
        let qp = Arc::clone(&qp);
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !stop.load(Ordering::Relaxed) {
                let (n, _) = match rx.recv_from(&mut buf) {
                    Ok(v) => v,
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => break,
                };
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                fwd.fetch_add(1, Ordering::Relaxed);
                let pkt_truesize = LINUX_SKB_TRUESIZE.max(n + 512);
                let (lock, cvar) = &*qp;
                let mut g = lock.lock().unwrap();
                if g.bytes + n > STOCK_LINUX_RMEM_MAX
                    || g.truesize + pkt_truesize > STOCK_LINUX_SK_RCVBUF
                {
                    dropped.fetch_add(1, Ordering::Relaxed);
                } else {
                    g.bytes += n;
                    g.truesize += pkt_truesize;
                    peak_b.fetch_max(g.bytes, Ordering::Relaxed);
                    peak_ts.fetch_max(g.truesize, Ordering::Relaxed);
                    g.pkts.push_back(buf[..n].to_vec());
                    cvar.notify_one();
                }
            }
            let (lock, cvar) = &*qp;
            lock.lock().unwrap().closed = true;
            cvar.notify_all();
        })
    };

    let t_s2c_tx = {
        let tx = cli_facing.try_clone().unwrap();
        let peer_slot = Arc::clone(&client_peer);
        let qp = Arc::clone(&qp);
        std::thread::spawn(move || {
            let (lock, cvar) = &*qp;
            let mut batch = VecDeque::with_capacity(256);
            loop {
                {
                    let mut g = lock.lock().unwrap();
                    while g.pkts.is_empty() && !g.closed {
                        g = cvar.wait(g).unwrap();
                    }
                    if g.pkts.is_empty() {
                        break;
                    }
                    std::mem::swap(&mut batch, &mut g.pkts);
                    g.bytes = 0;
                    g.truesize = 0;
                }
                let dst = *peer_slot.lock().unwrap();
                while let Some(pkt) = batch.pop_front() {
                    if let Some(dst) = dst {
                        let _ = tx.send_to(&pkt, dst);
                    }
                }
            }
        })
    };

    let client = Arc::new(client_adapter(
        "wg-208k-16flow-cli",
        client_priv,
        srv_pub,
        proxy_addr,
        Some(CLIENT_V4),
        None,
    ));

    let barrier = Arc::new(tokio::sync::Barrier::new(CONCURRENCY));
    let t0 = Instant::now();
    let last_any_progress_ns = Arc::new(AtomicU64::new(0));
    let max_agg_gap_ns = Arc::new(AtomicU64::new(0));

    let mut readers = Vec::with_capacity(CONCURRENCY);
    for flow_id in 0..CONCURRENCY {
        let client = Arc::clone(&client);
        let barrier = Arc::clone(&barrier);
        let last_any = Arc::clone(&last_any_progress_ns);
        let max_gap = Arc::clone(&max_agg_gap_ns);
        readers.push(tokio::spawn(async move {
            let mut stream = timeout(OP_TIMEOUT, client.dial_tcp(&tcp_meta(src_addr)))
                .await
                .unwrap()
                .expect("dial concurrent flow over 208 KiB download-policed UDP pipe");
            barrier.wait().await;
            let go = [b'G', b'O', u8::try_from(flow_id).unwrap()];
            timeout(OP_TIMEOUT, stream.write_all(&go))
                .await
                .unwrap()
                .unwrap();

            let mut buf = vec![0u8; CHUNK_SIZE];
            let mut total = 0usize;
            while total < STREAM_BYTES {
                let n = timeout(OP_TIMEOUT, stream.read(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert!(
                    n > 0,
                    "flow {flow_id} unexpected EOF at {total}/{STREAM_BYTES}"
                );
                let now_ns = u64::try_from(t0.elapsed().as_nanos()).unwrap();
                let prev_ns = last_any.swap(now_ns, Ordering::AcqRel);
                if prev_ns > 0 && now_ns > prev_ns {
                    max_gap.fetch_max(now_ns - prev_ns, Ordering::Relaxed);
                }
                for (i, &b) in buf[..n].iter().enumerate() {
                    let idx = total + i;
                    let expected =
                        ((idx.wrapping_mul(137)).wrapping_add(29 + flow_id) & 0xff) as u8;
                    assert_eq!(b, expected, "flow {flow_id} payload corruption at {idx}");
                }
                total += n;
            }
            timeout(OP_TIMEOUT, stream.write_all(b"OK"))
                .await
                .unwrap()
                .unwrap();
            stream
        }));
    }

    let mut live_streams = Vec::with_capacity(CONCURRENCY);
    for r in readers {
        live_streams.push(timeout(OP_TIMEOUT * 2, r).await.unwrap().unwrap());
    }
    timeout(OP_TIMEOUT, src_task).await.unwrap().unwrap();
    drop(live_streams);

    let got_drops = drop_s2c.load(Ordering::Relaxed);
    let got_peak_b = peak_bytes_s2c.load(Ordering::Relaxed);
    let got_peak_ts = peak_truesize_s2c.load(Ordering::Relaxed);
    let got_fwd = fwd_s2c.load(Ordering::Relaxed);
    let max_gap = Duration::from_nanos(max_agg_gap_ns.load(Ordering::Relaxed));

    assert!(
        got_fwd > 5000,
        "expected >5000 WireGuard packets forwarded, got {got_fwd}"
    );
    assert_eq!(
        got_drops, 0,
        "16 concurrent flows overflowed 208 KiB UDP bottleneck ({got_drops} drops, peak_bytes={got_peak_b} B, peak_truesize={got_peak_ts} B)"
    );
    assert!(
        max_gap < Duration::from_millis(750),
        "16-flow download hit RTO-like progress stall gap {max_gap:?} >= 750ms"
    );

    client.reset_sessions();
    stop.store(true, Ordering::Relaxed);
    if let Ok(waker) = std::net::UdpSocket::bind("127.0.0.1:0") {
        let _ = waker.send_to(&[0], proxy_addr);
        let _ = waker.send_to(&[0], srv_facing.local_addr().unwrap());
    }
    let _ = t_c2s.join();
    let _ = t_s2c_rx.join();
    let _ = t_s2c_tx.join();
    guard.shutdown();
    let _ = timeout(OP_TIMEOUT, guard.wait()).await;
}

/// Keep `IpAddr`/`TunnResult` referenced on rust-analyzer-only paths —
/// the types above use them through the fully qualified form already.
#[allow(dead_code)]
const _: () = {
    fn _refs(_: IpAddr, _: TunnResult<'static>) {}
};
