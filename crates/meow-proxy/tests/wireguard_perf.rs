#![cfg(all(feature = "wireguard", unix))]
// CPU-time accounting is POSIX `getrusage`-based; the harness is
// comparative infrastructure run on unix developers' machines.
//! Opt-in WireGuard loopback performance harness.
//!
//! The peer is a real responder `Tunn` on loopback UDP. Inner TCP is a
//! sink that acknowledges in-order payload; inner UDP is an echo. The
//! harness is comparative infrastructure, not a correctness test: the
//! byte-for-byte checksum and ordering contracts stay pinned by
//! `wireguard_integration.rs`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use meow_common::{Metadata, Network, ProxyAdapter, ProxyPacketConn};
use meow_proxy::{WireGuardAdapter, WireGuardConfig};
use meow_wireguard::x25519::{PublicKey, StaticSecret};
use meow_wireguard::{Tunn, TunnResult};
use tokio::io::AsyncWriteExt;

const INITIATOR_PRIVATE: [u8; 32] = [0x11u8; 32];
const RESPONDER_PRIVATE: [u8; 32] = [0x22u8; 32];
const TARGET_IP: Ipv4Addr = Ipv4Addr::new(10, 9, 9, 9);
const TCP_TARGET_PORT: u16 = 443;
const UDP_TARGET_PORT: u16 = 53;

static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);

struct CountingAllocator;

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn env_duration(name: &str, default_ms: u64) -> Duration {
    let ms = std::env::var(name)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(default_ms);
    Duration::from_millis(ms)
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn wg_config(endpoint: SocketAddr) -> WireGuardConfig {
    let responder_public = PublicKey::from(&StaticSecret::from(RESPONDER_PRIVATE));
    WireGuardConfig {
        name: "wg-perf".into(),
        server: endpoint.ip().to_string(),
        port: endpoint.port(),
        private_key: INITIATOR_PRIVATE,
        public_key: *responder_public.as_bytes(),
        pre_shared_key: None,
        ip: Some(Ipv4Addr::new(10, 0, 0, 2)),
        ipv6: None,
        allowed_ips: vec![],
        reserved: None,
        mtu: 1420,
        udp: true,
        remote_dns_resolve: true,
        persistent_keepalive: 0,
        dns: vec![],
    }
}

fn metadata(network: Network, port: u16) -> Metadata {
    Metadata {
        network,
        dst_ip: Some(TARGET_IP.into()),
        dst_port: port,
        host: TARGET_IP.to_string().into(),
        ..Metadata::default()
    }
}

fn checksum_add(mut sum: u32, data: &[u8]) -> u32 {
    let (chunks, rem) = data.as_chunks::<2>();
    for &w in chunks {
        sum += u32::from(u16::from_be_bytes(w));
    }
    if let Some(&b) = rem.first() {
        sum += u32::from(b) << 8;
    }
    sum
}

fn checksum_finish(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn transport_checksum(src: &Ipv4Addr, dst: &Ipv4Addr, proto: u8, segment: &[u8]) -> u16 {
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src.octets());
    pseudo[4..8].copy_from_slice(&dst.octets());
    pseudo[9] = proto;
    pseudo[10..12].copy_from_slice(&(segment.len() as u16).to_be_bytes());
    checksum_finish(checksum_add(checksum_add(0, &pseudo), segment))
}

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_ACK: u8 = 0x10;

#[derive(Clone, Copy)]
struct TcpSeg<'a> {
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    sport: u16,
    dport: u16,
    seq: u32,
    flags: u8,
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
    let t = &pkt[ihl..];
    let off = usize::from(t[12] >> 4) * 4;
    if t.len() < off || off < 20 {
        return None;
    }
    Some(TcpSeg {
        src_ip: Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
        dst_ip: Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
        sport: u16::from_be_bytes([t[0], t[1]]),
        dport: u16::from_be_bytes([t[2], t[3]]),
        seq: u32::from_be_bytes(t[4..8].try_into().ok()?),
        flags: t[13],
        payload: &t[off..],
    })
}

struct TcpEnds {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
}

fn build_ipv4_tcp_into(
    ends: &TcpEnds,
    seq: u32,
    ack: u32,
    flags: u8,
    options: &[u8],
    out: &mut Vec<u8>,
) {
    debug_assert_eq!(options.len() % 4, 0, "TCP options must be 4-aligned");
    let tcp_len = 20 + options.len();
    let total_len = 20 + tcp_len;
    out.clear();
    out.resize(total_len, 0);
    out[0] = 0x45;
    out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    out[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    out[8] = 64;
    out[9] = 6;
    out[12..16].copy_from_slice(&ends.src.octets());
    out[16..20].copy_from_slice(&ends.dst.octets());
    let ip_sum = checksum_finish(checksum_add(0, &out[..20]));
    out[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    {
        let t = &mut out[20..];
        t[0..2].copy_from_slice(&ends.sport.to_be_bytes());
        t[2..4].copy_from_slice(&ends.dport.to_be_bytes());
        t[4..8].copy_from_slice(&seq.to_be_bytes());
        t[8..12].copy_from_slice(&ack.to_be_bytes());
        t[12] = (((20 + options.len()) / 4) as u8) << 4;
        t[13] = flags;
        t[14..16].copy_from_slice(&64240u16.to_be_bytes());
        t[20..20 + options.len()].copy_from_slice(options);
    }
    let c = transport_checksum(&ends.src, &ends.dst, 6, &out[20..]);
    out[36..38].copy_from_slice(&c.to_be_bytes());
}

fn parse_ipv4_udp(pkt: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr, u16, u16, &[u8])> {
    if pkt.len() < 28 || pkt[0] >> 4 != 4 || pkt[9] != 17 {
        return None;
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if pkt.len() < ihl + 8 {
        return None;
    }
    let u = &pkt[ihl..];
    Some((
        Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
        Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
        u16::from_be_bytes([u[0], u[1]]),
        u16::from_be_bytes([u[2], u[3]]),
        &u[8..],
    ))
}

fn build_ipv4_udp_into(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    payload: &[u8],
    out: &mut Vec<u8>,
) {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    out.clear();
    out.resize(total_len, 0);
    out[0] = 0x45;
    out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    out[8] = 64;
    out[9] = 17;
    out[12..16].copy_from_slice(&src.octets());
    out[16..20].copy_from_slice(&dst.octets());
    let ip_sum = checksum_finish(checksum_add(0, &out[..20]));
    out[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    let u = &mut out[20..];
    u[0..2].copy_from_slice(&sport.to_be_bytes());
    u[2..4].copy_from_slice(&dport.to_be_bytes());
    u[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    // A zero UDP checksum is legal for IPv4 (RFC 768).
    u[8..].copy_from_slice(payload);
}

fn seq_after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

#[derive(Clone, Default)]
struct ResponderCounters {
    tcp_acked_bytes: Arc<AtomicU64>,
    tcp_payload_segments: Arc<AtomicU64>,
    udp_echoed: Arc<AtomicU64>,
}

struct TcpSink {
    client_next: Option<u32>,
    server_next: u32,
}

impl TcpSink {
    fn new() -> Self {
        Self {
            client_next: None,
            server_next: 5001,
        }
    }

    fn handle(&mut self, seg: TcpSeg<'_>, counters: &ResponderCounters, out: &mut Vec<u8>) -> bool {
        let ends = TcpEnds {
            src: seg.dst_ip,
            dst: seg.src_ip,
            sport: seg.dport,
            dport: seg.sport,
        };
        if seg.flags & TCP_SYN != 0 && seg.flags & TCP_ACK == 0 {
            self.client_next = Some(seg.seq.wrapping_add(1));
            // WS shift 3, NOP-padded — the integration-tested scale; large enough
            // for the loopback sink while staying inside smoltcp's exercised path.
            build_ipv4_tcp_into(
                &ends,
                self.server_next - 1,
                seg.seq.wrapping_add(1),
                TCP_SYN | TCP_ACK,
                &[3, 3, 3, 1],
                out,
            );
            return true;
        }
        let Some(mut client_next) = self.client_next else {
            return false;
        };
        let payload_len = u32::try_from(seg.payload.len()).unwrap_or(0);
        let fin_len = u32::from(seg.flags & TCP_FIN != 0);
        let seg_end = seg.seq.wrapping_add(payload_len).wrapping_add(fin_len);
        if payload_len > 0 {
            if !seq_after(seg.seq, client_next) && seq_after(seg_end, client_next) {
                let newly_acked = u64::from(seg_end.wrapping_sub(client_next));
                counters
                    .tcp_acked_bytes
                    .fetch_add(newly_acked, Ordering::Relaxed);
                counters
                    .tcp_payload_segments
                    .fetch_add(1, Ordering::Relaxed);
                client_next = seg_end;
                self.client_next = Some(client_next);
            }
            build_ipv4_tcp_into(&ends, self.server_next, client_next, TCP_ACK, &[], out);
            return true;
        }
        if fin_len > 0 {
            if seq_after(seg_end, client_next) {
                client_next = seg_end;
                self.client_next = Some(client_next);
            }
            build_ipv4_tcp_into(
                &ends,
                self.server_next,
                client_next,
                TCP_FIN | TCP_ACK,
                &[],
                out,
            );
            self.server_next = self.server_next.wrapping_add(1);
            return true;
        }
        false
    }
}

fn handle_inner_packet(
    pkt: &[u8],
    sink: &mut TcpSink,
    counters: &ResponderCounters,
    out: &mut Vec<u8>,
) -> bool {
    if pkt.len() < 20 || pkt[0] >> 4 != 4 {
        return false;
    }
    match pkt[9] {
        6 => parse_ipv4_tcp(pkt).is_some_and(|seg| sink.handle(seg, counters, out)),
        17 => {
            let Some((src, dst, sport, dport, payload)) = parse_ipv4_udp(pkt) else {
                return false;
            };
            build_ipv4_udp_into(dst, src, dport, sport, payload, out);
            counters.udp_echoed.fetch_add(1, Ordering::Relaxed);
            true
        }
        _ => false,
    }
}

async fn spawn_perf_responder() -> (SocketAddr, tokio::task::JoinHandle<()>, ResponderCounters) {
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
    let counters = ResponderCounters::default();
    let task_counters = counters.clone();
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        let mut dst = vec![0u8; 2048];
        let mut inner_reply = Vec::with_capacity(2048);
        let mut out = vec![0u8; 2048];
        let mut sink = TcpSink::new();
        loop {
            let (n, peer) = sock.recv_from(&mut buf).await.expect("recv_from");
            let mut datagram: &[u8] = &buf[..n];
            loop {
                match tunn.decapsulate(None, datagram, &mut dst) {
                    TunnResult::WriteToNetwork(pkt) => {
                        sock.send_to(pkt, peer).await.expect("handshake reply");
                        datagram = &[];
                    }
                    TunnResult::WriteToTunnelV4(plain, _)
                    | TunnResult::WriteToTunnelV6(plain, _) => {
                        if handle_inner_packet(plain, &mut sink, &task_counters, &mut inner_reply) {
                            match tunn.encapsulate(&inner_reply, &mut out) {
                                TunnResult::WriteToNetwork(w) => {
                                    sock.send_to(w, peer).await.expect("inner reply");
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
    (endpoint, task, counters)
}

fn process_cpu_time() -> Duration {
    // SAFETY: `rusage` is a plain out struct initialized before the call.
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    let ok = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) };
    assert_eq!(ok, 0, "getrusage");
    // SAFETY: getrusage returned success, so the out struct is initialized.
    let usage = unsafe { usage.assume_init() };
    fn tv(tv: libc::timeval) -> Duration {
        Duration::new(tv.tv_sec as u64, (tv.tv_usec as u32) * 1000)
    }
    tv(usage.ru_utime) + tv(usage.ru_stime)
}

struct TcpWindowMetrics {
    duration: Duration,
    acked_bytes: u64,
    cpu: Duration,
    rtts_us: Vec<f64>,
    udp_lost: u64,
}

async fn measure_tcp_window(
    conn: &dyn ProxyPacketConn,
    counters: &ResponderCounters,
    duration: Duration,
) -> Result<TcpWindowMetrics, String> {
    let target = SocketAddr::new(TARGET_IP.into(), UDP_TARGET_PORT);
    let start = Instant::now();
    let cpu_start = process_cpu_time();
    let acked_start = counters.tcp_acked_bytes.load(Ordering::Relaxed);
    let mut rtts_us = Vec::new();
    let mut udp_lost = 0u64;
    let mut seq = 0u64;

    while start.elapsed() < duration {
        seq += 1;
        let payload = seq.to_be_bytes();
        conn.write_packet(&payload, &target)
            .await
            .map_err(|e| format!("latency udp write: {e}"))?;
        let sent_at = Instant::now();
        let mut buf = [0u8; 64];
        let read = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match conn.read_packet(&mut buf).await {
                    Ok((n, _))
                        if n >= 8 && u64::from_be_bytes(buf[..8].try_into().unwrap()) == seq =>
                    {
                        return Ok::<(), String>(());
                    }
                    Ok(_) => continue,
                    Err(e) => return Err(format!("latency udp read: {e}")),
                }
            }
        })
        .await;
        match read {
            Ok(Ok(())) => rtts_us.push(sent_at.elapsed().as_secs_f64() * 1e6),
            Ok(Err(e)) => return Err(e),
            Err(_) => udp_lost += 1,
        }
    }

    let elapsed = start.elapsed();
    let acked_end = counters.tcp_acked_bytes.load(Ordering::Relaxed);
    let cpu = process_cpu_time() - cpu_start;
    Ok(TcpWindowMetrics {
        duration: elapsed,
        acked_bytes: acked_end.saturating_sub(acked_start),
        cpu,
        rtts_us,
        udp_lost,
    })
}

struct UdpPpsMetrics {
    duration: Duration,
    payload_bytes: usize,
    concurrency: usize,
    sent: u64,
    echoed: u64,
    timeouts: u64,
    allocations: u64,
    cpu: Duration,
}

/// Closed-loop UDP echo: every association carries at most one
/// outstanding datagram, so the measurement reports completed round
/// trips instead of counting wire drops as throughput. Associations
/// are independent smoltcp sockets — the table shape under test.
async fn measure_udp_pps(
    adapter: &WireGuardAdapter,
    duration: Duration,
    payload_bytes: usize,
    concurrency: usize,
) -> Result<UdpPpsMetrics, String> {
    let payload_bytes = payload_bytes.max(8);
    let target = SocketAddr::new(TARGET_IP.into(), UDP_TARGET_PORT);
    let mut conns = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let meta = metadata(Network::Udp, UDP_TARGET_PORT);
        let conn = tokio::time::timeout(Duration::from_secs(10), adapter.dial_udp(&meta))
            .await
            .map_err(|_| "pps udp bind timed out".to_string())?
            .map_err(|e| format!("pps udp bind: {e}"))?;
        conns.push(Arc::new(conn));
    }

    let stop = Arc::new(AtomicBool::new(false));
    let sent = Arc::new(AtomicU64::new(0));
    let echoed = Arc::new(AtomicU64::new(0));
    let timeouts = Arc::new(AtomicU64::new(0));
    let mut tasks = Vec::with_capacity(conns.len());
    for conn in &conns {
        let conn = Arc::clone(conn);
        let stop = Arc::clone(&stop);
        let sent = Arc::clone(&sent);
        let echoed = Arc::clone(&echoed);
        let timeouts = Arc::clone(&timeouts);
        tasks.push(tokio::spawn(async move {
            let mut payload = vec![0u8; payload_bytes];
            let mut buf = vec![0u8; 2048];
            let mut seq = 0u64;
            while !stop.load(Ordering::Relaxed) {
                seq = seq.wrapping_add(1);
                payload[..8].copy_from_slice(&seq.to_be_bytes());
                match conn.write_packet(&payload, &target).await {
                    Ok(_) => {
                        sent.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_) if stop.load(Ordering::Relaxed) => break,
                    Err(e) => return Err(format!("pps udp write: {e}")),
                }
                let read = tokio::time::timeout(Duration::from_millis(500), async {
                    loop {
                        match conn.read_packet(&mut buf).await {
                            Ok((n, _))
                                if n >= 8
                                    && u64::from_be_bytes(buf[..8].try_into().unwrap()) == seq =>
                            {
                                return Ok::<(), String>(());
                            }
                            Ok(_) => continue,
                            Err(e) => return Err(format!("pps udp read: {e}")),
                        }
                    }
                })
                .await;
                match read {
                    Ok(Ok(())) => {
                        echoed.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(Err(_)) if stop.load(Ordering::Relaxed) => break,
                    Ok(Err(e)) => return Err(e),
                    Err(_) => {
                        timeouts.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            Ok::<(), String>(())
        }));
    }

    tokio::time::sleep(Duration::from_millis(200)).await;
    let wall_start = Instant::now();
    let cpu_start = process_cpu_time();
    let alloc_start = ALLOC_COUNT.load(Ordering::Relaxed);
    let sent_start = sent.load(Ordering::Relaxed);
    let echoed_start = echoed.load(Ordering::Relaxed);
    let timeouts_start = timeouts.load(Ordering::Relaxed);

    tokio::time::sleep(duration).await;
    let elapsed = wall_start.elapsed();
    let cpu = process_cpu_time() - cpu_start;
    let allocations = (ALLOC_COUNT.load(Ordering::Relaxed) - alloc_start) as u64;
    let sent_delta = sent.load(Ordering::Relaxed) - sent_start;
    let echoed_delta = echoed.load(Ordering::Relaxed) - echoed_start;
    let timeout_delta = timeouts.load(Ordering::Relaxed) - timeouts_start;

    stop.store(true, Ordering::Relaxed);
    for conn in &conns {
        conn.close().map_err(|e| format!("pps udp close: {e}"))?;
    }
    let results = tokio::time::timeout(Duration::from_secs(5), futures::future::join_all(tasks))
        .await
        .map_err(|_| "pps workers did not stop".to_string())?;
    for result in results {
        result.map_err(|e| format!("pps worker join: {e}"))??;
    }

    Ok(UdpPpsMetrics {
        duration: elapsed,
        payload_bytes,
        concurrency,
        sent: sent_delta,
        echoed: echoed_delta,
        timeouts: timeout_delta,
        allocations,
        cpu,
    })
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).ceil() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn median(values: &mut [f64]) -> f64 {
    values.sort_by(f64::total_cmp);
    percentile(values, 0.5)
}

async fn run_round(round: usize) -> Result<serde_json::Value, String> {
    let (endpoint, responder_task, counters) = spawn_perf_responder().await;
    let adapter =
        WireGuardAdapter::new(wg_config(endpoint)).map_err(|e| format!("adapter: {e}"))?;
    let tcp_meta = metadata(Network::Tcp, TCP_TARGET_PORT);
    let udp_meta = metadata(Network::Udp, UDP_TARGET_PORT);

    let udp_window = env_duration("WG_PERF_UDP_MEASURE_MS", 1_500);
    let udp_payload = env_usize("WG_PERF_UDP_PAYLOAD", 256);
    let udp_concurrency = env_usize("WG_PERF_UDP_CONCURRENCY", 64);
    let udp_metrics = measure_udp_pps(&adapter, udp_window, udp_payload, udp_concurrency).await?;

    let tcp_conn = tokio::time::timeout(Duration::from_secs(15), adapter.dial_tcp(&tcp_meta))
        .await
        .map_err(|_| "tcp dial timed out".to_string())?
        .map_err(|e| format!("tcp dial: {e}"))?;
    let udp_conn = tokio::time::timeout(Duration::from_secs(15), adapter.dial_udp(&udp_meta))
        .await
        .map_err(|_| "udp bind timed out".to_string())?
        .map_err(|e| format!("udp bind: {e}"))?;

    let stop_tcp = Arc::new(AtomicBool::new(false));
    let writer = {
        let stop = Arc::clone(&stop_tcp);
        let mut conn = tcp_conn;
        tokio::spawn(async move {
            let chunk = vec![0x5au8; 32 * 1024];
            let mut written = 0u64;
            while !stop.load(Ordering::Relaxed) {
                conn.write_all(&chunk)
                    .await
                    .map_err(|e| format!("tcp bulk write: {e}"))?;
                written += chunk.len() as u64;
            }
            Ok::<u64, String>(written)
        })
    };

    let warmup = env_duration("WG_PERF_TCP_WARMUP_MS", 300);
    let tcp_window = env_duration("WG_PERF_TCP_MEASURE_MS", 2_000);
    tokio::time::sleep(warmup).await;
    let tcp_metrics = measure_tcp_window(&*udp_conn, &counters, tcp_window).await?;
    stop_tcp.store(true, Ordering::Relaxed);
    let written = tokio::time::timeout(Duration::from_secs(5), writer)
        .await
        .map_err(|_| "tcp writer did not stop".to_string())?
        .map_err(|e| format!("tcp writer join: {e}"))??;

    adapter.reset_sessions();
    responder_task.abort();

    let mut rtts = tcp_metrics.rtts_us.clone();
    rtts.sort_by(f64::total_cmp);
    let tcp_bps = tcp_metrics.acked_bytes as f64 * 8.0 / tcp_metrics.duration.as_secs_f64();
    let udp_pps = udp_metrics.echoed as f64 / udp_metrics.duration.as_secs_f64();
    let udp_completion = if udp_metrics.sent == 0 {
        0.0
    } else {
        udp_metrics.echoed as f64 / udp_metrics.sent as f64
    };
    let allocs_per_echo = if udp_metrics.echoed == 0 {
        0.0
    } else {
        udp_metrics.allocations as f64 / udp_metrics.echoed as f64
    };
    let udp_cpu_us_per_echo = if udp_metrics.echoed == 0 {
        0.0
    } else {
        udp_metrics.cpu.as_secs_f64() * 1e6 / udp_metrics.echoed as f64
    };

    Ok(serde_json::json!({
        "round": round,
        "tcp": {
            "duration_secs": tcp_metrics.duration.as_secs_f64(),
            "acked_bytes": tcp_metrics.acked_bytes,
            "goodput_gbps": tcp_bps / 1e9,
            "cpu_secs": tcp_metrics.cpu.as_secs_f64(),
            "cpu_util": tcp_metrics.cpu.as_secs_f64() / tcp_metrics.duration.as_secs_f64(),
            "written_bytes_before_stop": written,
            "latency_samples": rtts.len(),
            "latency_lost": tcp_metrics.udp_lost,
            "latency_p50_us": percentile(&rtts, 0.50),
            "latency_p95_us": percentile(&rtts, 0.95),
            "latency_p99_us": percentile(&rtts, 0.99),
            "latency_max_us": rtts.last().copied().unwrap_or(0.0),
        },
        "udp": {
            "duration_secs": udp_metrics.duration.as_secs_f64(),
            "payload_bytes": udp_metrics.payload_bytes,
            "concurrency": udp_metrics.concurrency,
            "sent": udp_metrics.sent,
            "echoed": udp_metrics.echoed,
            "timeouts": udp_metrics.timeouts,
            "echo_pps": udp_pps,
            "completion_ratio": udp_completion,
            "allocations": udp_metrics.allocations,
            "allocs_per_echo": allocs_per_echo,
            "cpu_secs": udp_metrics.cpu.as_secs_f64(),
            "cpu_us_per_echo": udp_cpu_us_per_echo,
        }
    }))
}

/// Run with:
///
/// ```text
/// cargo test -p meow-proxy --no-default-features --features wireguard \
///   --release --test wireguard_perf -- --ignored --nocapture
/// ```
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "opt-in comparative performance harness"]
async fn wireguard_perf_report() {
    let rounds = env_usize("WG_PERF_ROUNDS", 3);
    let mut goodputs = Vec::new();
    let mut p99s = Vec::new();
    let mut pps = Vec::new();
    let mut allocs = Vec::new();
    let mut udp_cpu = Vec::new();

    for round in 1..=rounds {
        let report = run_round(round).await.expect("perf round");
        goodputs.push(report["tcp"]["goodput_gbps"].as_f64().unwrap());
        p99s.push(report["tcp"]["latency_p99_us"].as_f64().unwrap());
        pps.push(report["udp"]["echo_pps"].as_f64().unwrap());
        allocs.push(report["udp"]["allocs_per_echo"].as_f64().unwrap());
        udp_cpu.push(report["udp"]["cpu_us_per_echo"].as_f64().unwrap());
        println!("WG_PERF_JSON {report}");
    }

    println!(
        "WG_PERF_SUMMARY {}",
        serde_json::json!({
            "rounds": rounds,
            "tcp_goodput_gbps_median": median(&mut goodputs),
            "udp_latency_p99_us_median": median(&mut p99s),
            "udp_echo_pps_median": median(&mut pps),
            "udp_allocs_per_echo_median": median(&mut allocs),
            "udp_cpu_us_per_echo_median": median(&mut udp_cpu),
        })
    );
}
