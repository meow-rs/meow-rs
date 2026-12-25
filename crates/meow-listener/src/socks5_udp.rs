//! SOCKS5 inbound `CMD UDP ASSOCIATE` (RFC 1928 §7) — relays client UDP
//! (incl. QUIC / HTTP/3) through the tunnel's routing engine.
//!
//! Lifecycle: the association is bound to the TCP control connection. We bind a
//! UDP relay socket on the same local IP the client reached us on, return its
//! address in the reply, then relay until the control connection closes (at
//! which point this future returns and every per-destination outbound conn +
//! reply task is dropped).
//!
//! Routing applies FakeIP and static hosts mappings before the lazy rule
//! scan and outbound dial. A bounded per-association
//! NAT (`SessionKey -> session`, keying on address or hostname) dedups outbound
//! conns; each session task performs its own dial then writes queued datagrams
//! in order while a nested reply task pumps server→client traffic back.

use bytes::Bytes;
use meow_common::atomic::AtomicU;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use meow_common::{metadata_ip_literal, ConnType, Metadata, Network};
use meow_tunnel::{MatchedRule, Tunnel, TunnelInner, UsingProxy};
use smallvec::SmallVec;
use smol_str::SmolStr;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::monotonic_ms;
use crate::udp_guard::{AbortOnDrop, ConnGuard, MeterCharge, QueuedPacket};

const SOCKS5_VERSION: u8 = 0x05;
const REP_SUCCESS: u8 = 0x00;
const RESERVED: u8 = 0x00;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;
const NAT_SWEEP_INTERVAL: Duration = Duration::from_secs(30);
/// Per-session client→upstream queue. Datagrams arriving while a session is
/// still establishing (resolve + route + `dial_udp`) queue here; overflow is
/// dropped (UDP semantics — the client retries).
const SESSION_QUEUE: usize = 512;
const MAX_SESSIONS: usize = 1024;
/// Listener-wide ceiling on active SOCKS5 UDP sessions so concurrent
/// associations cannot multiply per-session 64 KiB reply buffers without bound.
const MAX_GLOBAL_SESSIONS: usize = 2048;
static GLOBAL_SESSIONS: AtomicUsize = AtomicUsize::new(0);
const MAX_UDP_HEADER: usize = 262;
const REPLY_BUF_SIZE: usize = 65_536;

struct GlobalSessionGuard;

impl GlobalSessionGuard {
    fn try_acquire() -> Option<Self> {
        let mut cur = GLOBAL_SESSIONS.load(Ordering::Relaxed);
        loop {
            if cur >= MAX_GLOBAL_SESSIONS {
                return None;
            }
            match GLOBAL_SESSIONS.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(Self),
                Err(next) => cur = next,
            }
        }
    }
}

impl Drop for GlobalSessionGuard {
    fn drop(&mut self) {
        GLOBAL_SESSIONS.fetch_sub(1, Ordering::Release);
    }
}
#[cfg(test)]
const UDP_FRAME_INLINE_CAP: usize = 1762;
#[cfg(test)]
type UdpFrame = SmallVec<[u8; UDP_FRAME_INLINE_CAP]>;

/// NAT key for a per-destination session. Literal-IP destinations key by
/// socket address (zero allocation on the per-datagram path); domain-form
/// destinations key by the already-lowercased `SmolStr` host plus port —
/// cloning it is an inline copy or refcount bump, not a `format!` alloc.
/// Resolution happens inside the session task, so a slow lookup can no
/// longer stall the read loop. A fake-IP destination rewritten to its host
/// keys by the fake IP too: its replies carry that fake IP as their source,
/// so it must not share a session with a domain-form request for the same
/// host, whose replies carry the real sender.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum SessionKey {
    Addr(SocketAddr),
    Host(SmolStr, u16),
    FakeIpHost(SmolStr, u16, IpAddr),
    /// In-fake-range literal recovered from the ordinary DNS reverse cache
    /// (not a live fake-IP pool allocation). Keyed separately from `Host` so
    /// two literals or a literal + domain form sharing one host do not collide
    /// on `type: dns` reply-source attribution (`claimed`), and separately from
    /// `FakeIpHost` so ordinary replies keep the real sender (issue #1074).
    CacheHitHost(SmolStr, u16, IpAddr),
}

/// Per-destination outbound session within one association. The read loop
/// never awaits a dial or an upstream write: payloads are queued onto `tx`
/// and the session task performs resolution, routing, `dial_udp`, and the
/// ordered write loop off-loop (issue #515 — a slow destination must not
/// head-of-line block the whole association).
struct Session {
    tx: mpsc::Sender<QueuedPacket>,
    last_activity_ms: Arc<AtomicU>,
    /// Set when the session task exits for any reason: the session can no
    /// longer deliver traffic either way, so it must be re-dialed rather
    /// than kept (issue #514).
    dead: Arc<AtomicBool>,
    /// Session task (establish → writer loop; owns the reply reader).
    task: tokio::task::AbortHandle,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Handle a SOCKS5 UDP ASSOCIATE request. `control` is the TCP control
/// connection (request already consumed by the caller). An advertised source
/// endpoint is honored when compatible with the authenticated TCP peer;
/// otherwise the first valid UDP datagram locks the association endpoint.
/// `inbound` carries the listener identity and authenticated username for the
/// association. Cloning its SmolStr fields never allocates per datagram.
pub async fn handle_udp_associate(
    tunnel: &Tunnel,
    mut control: TcpStream,
    src_addr: SocketAddr,
    requested_ip: Option<IpAddr>,
    requested_port: u16,
    inbound: &Metadata,
    routing_mark: Option<u32>,
) -> io::Result<()> {
    // Bind the relay on the same local IP the client reached us on, so the
    // address we hand back is reachable by the client.
    let local_ip = control.local_addr()?.ip();
    let relay = Arc::new(UdpSocket::bind(SocketAddr::new(local_ip, 0)).await?);
    meow_common::enlarge_udp_recv_buffer(&relay);
    // `listeners[].routing-mark` — the relay binds per association, so the
    // listen socket's mark cannot reach it; apply before the reply goes
    // out so every relayed datagram carries it. Same failure contract as
    // the listen-socket mark: an association that would silently evade
    // the declared policy routing must not run.
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    if let Some(mark) = routing_mark {
        use std::os::fd::AsRawFd;
        meow_common::set_listener_socket_mark(relay.as_raw_fd(), mark).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("routing-mark {mark}: {e} (SO_MARK needs CAP_NET_ADMIN)"),
            )
        })?;
    }
    #[cfg(not(all(target_os = "linux", not(target_env = "ohos"))))]
    let _ = routing_mark;
    let bnd = relay.local_addr()?;

    write_associate_reply(&mut control, bnd).await?;
    debug!("SOCKS5 UDP ASSOCIATE from {src_addr}: relay bound on {bnd}");

    let inner = Arc::clone(tunnel.inner());
    let mut nat: HashMap<SessionKey, Session> = HashMap::new();
    let queued_bytes = Arc::new(AtomicUsize::new(0));
    let mut buf = vec![0u8; 65535];
    let mut ctrl_buf = [0u8; 16];
    let requested_ip = requested_ip.filter(|ip| !ip.is_unspecified());
    let mut client_endpoint = match (requested_ip, requested_port) {
        (Some(ip), port) if ip == src_addr.ip() && port != 0 => Some(SocketAddr::new(ip, port)),
        (None, port) if port != 0 => Some(SocketAddr::new(src_addr.ip(), port)),
        _ => None,
    };
    let mut sweeper = tokio::time::interval(NAT_SWEEP_INTERVAL);
    sweeper.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // A persistent recv failure must not spin the select; the in-arm sleep
    // stalls the sibling arms at most ~1s while a persistently-erroring
    // socket can do no useful work anyway. Per-packet errors (ICMP async
    // delivery) skip the delay inside `failed`.
    let mut recv_backoff = meow_common::ErrorBackoff::new();

    loop {
        tokio::select! {
            // The association ends when the control connection closes.
            r = control.read(&mut ctrl_buf) => {
                match r {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {} // ignore unexpected control-channel bytes
                }
            }
            r = relay.recv_from(&mut buf) => {
                let (n, client) = match r {
                    Ok(v) => {
                        recv_backoff.succeeded();
                        v
                    }
                    Err(e) => {
                        // Loud only when the backoff engaged — per-packet
                        // async-ICMP errors stay at debug!.
                        if recv_backoff.failed(&e).await {
                            warn!("SOCKS5 UDP recv error: {e}");
                        } else {
                            debug!("SOCKS5 UDP recv error: {e}");
                        }
                        continue;
                    }
                };
                if client.ip() != src_addr.ip() {
                    debug!("SOCKS5 UDP ignoring source {client}: TCP peer is {src_addr}");
                    continue;
                }
                match client_endpoint {
                    Some(expected) if client != expected => {
                        debug!("SOCKS5 UDP ignoring source {client}: association is bound to {expected}");
                        continue;
                    }
                    None => {
                        // Do not let a malformed packet claim the association.
                        if let Err(e) = parse_udp_request(&buf[..n]) {
                            debug!("SOCKS5 UDP datagram from {client}: {e}");
                            continue;
                        }
                        client_endpoint = Some(client);
                    }
                    Some(_) => {}
                }
                // Never `.await` here: session establishment (resolve → route
                // → `dial_udp`) runs inside the per-destination session task,
                // so one slow or black-holed destination cannot head-of-line
                // block the rest of the association (issue #515).
                if let Err(e) = handle_client_datagram_metered(
                    &inner,
                    &relay,
                    &mut nat,
                    &queued_bytes,
                    &buf[..n],
                    client,
                    inbound,
                ) {
                    debug!("SOCKS5 UDP datagram from {client}: {e}");
                }
            }
            _ = sweeper.tick() => {
                let idle_ms = meow_tunnel::udp::DEFAULT_UDP_IDLE.as_millis() as u64;
                nat.retain(|_, session| {
                    // A dead session (task exited — dial failure, write
                    // error, or reply-reader death) is evicted promptly
                    // instead of waiting for its next datagram.
                    if session.dead.load(Ordering::Relaxed) {
                        return false;
                    }
                    let now = monotonic_ms() as meow_common::atomic::Uint;
                    let last = session.last_activity_ms.load(Ordering::Relaxed);
                    #[allow(
                        clippy::useless_conversion,
                        reason = "identity on 64-bit; u32→u64 widening on mips32"
                    )]
                    let elapsed = u64::from(now.wrapping_sub(last));
                    elapsed < idle_ms
                });
            }
        }
    }

    debug!(
        "SOCKS5 UDP ASSOCIATE from {src_addr} closed; tearing down {} sessions",
        nat.len()
    );
    Ok(())
}

/// Parse one inbound datagram and hand its payload to the per-destination
/// session — creating that session's task on first use. Runs synchronously
/// on the read loop: it never awaits resolution, routing, or `dial_udp`
/// (issue #515). Per-destination ordering is preserved because every
/// payload for a destination travels the same FIFO queue.
#[cfg(test)]
fn handle_client_datagram(
    inner: &Arc<TunnelInner>,
    relay: &Arc<UdpSocket>,
    nat: &mut HashMap<SessionKey, Session>,
    datagram: &[u8],
    client: SocketAddr,
    inbound: &Metadata,
) -> Result<(), String> {
    let meter = Arc::new(AtomicUsize::new(0));
    handle_client_datagram_metered(inner, relay, nat, &meter, datagram, client, inbound)
}

fn handle_client_datagram_metered(
    inner: &Arc<TunnelInner>,
    relay: &Arc<UdpSocket>,
    nat: &mut HashMap<SessionKey, Session>,
    queued_bytes: &Arc<AtomicUsize>,
    datagram: &[u8],
    client: SocketAddr,
    inbound: &Metadata,
) -> Result<(), String> {
    let (dst_ip, host, dst_port, data_off) = parse_udp_request(datagram)?;
    if dst_ip.is_none() && host.is_empty() {
        return Err("UDP request with neither IP nor domain".into());
    }
    let host = Metadata::lower_host(host);
    let payload = &datagram[data_off..];
    // The destination the client claimed, captured before
    // `pre_handle_metadata` can clear `dst_ip` on a fake-IP rewrite: a
    // flow committed to a `type: dns` leaf echoes this address as the
    // reply source, never a resolved replacement (issue #974).
    let claimed = dst_ip
        .or_else(|| metadata_ip_literal(&host))
        .map(|ip| SocketAddr::new(ip.to_canonical(), dst_port));

    // Provisional session key — identical to the post-pipeline key for
    // every input that survives `pre_handle_metadata` unchanged: `dst_ip`
    // canonicalized, a domain-typed IP literal folded in
    // (`metadata_ip_literal`, the same fold the pipeline runs), else the
    // lowercased host. A fake-IP input necessarily misses the lookup:
    // stored keys are built post-rewrite, where `dst_ip` is cleared to
    // `None` — `Addr(fake-ip)` can never exist in the table. Only a miss
    // pays the probe (issue #648).
    //
    // The equivalence holds within one resolver generation: a live
    // `Addr(ip)` session whose `ip` only enters the fake-IP range after a
    // config reload that swaps the pool keeps delivering (it was
    // legitimately established) — the shape tproxy's dispatch has always
    // had.
    let provisional = match dst_ip
        .or_else(|| metadata_ip_literal(&host))
        .map(|ip| ip.to_canonical())
    {
        Some(ip) => SessionKey::Addr(SocketAddr::new(ip, dst_port)),
        None => SessionKey::Host(host.clone(), dst_port),
    };
    match deliver_to_existing(nat, queued_bytes, &provisional, payload) {
        Deliver::Done => return Ok(()),
        Deliver::Miss => {}
    }

    let mut metadata = Metadata {
        network: Network::Udp,
        conn_type: ConnType::Socks5,
        src_ip: Some(client.ip()),
        src_port: client.port(),
        dst_ip,
        dst_port,
        host,
        in_name: inbound.in_name.clone(),
        in_port: inbound.in_port,
        in_user: inbound.in_user.clone(),
        // The named listener's `proxy:`/`rule:` override — stamped onto
        // the handshake's inbound tag by the caller, carried here so the
        // association's flows route through it too.
        special_route: inbound.special_route.clone(),
        disallow_private: inbound.disallow_private,
        ..Default::default()
    };

    // Drop an unmapped fake-IP destination before it spawns a session —
    // a stale-datagram flood would otherwise churn a spawn+evict per
    // packet (issue #618). The call also folds a domain-typed literal
    // (`ATYP_DOMAIN "198.18.0.9"`) into `dst_ip` and rescues via a
    // surviving name; it is idempotent, and the session task re-checks.
    let outcome = inner.pre_handle_metadata_with_provenance(&mut metadata);
    if matches!(outcome, meow_tunnel::PreHandleOutcome::Drop) {
        debug!("socks5 udp: drop datagram to unmapped fake-ip {dst_ip:?}:{dst_port}");
        return Ok(());
    }

    // Domain-form destinations key the session by `host:port`: resolution
    // happens inside the session task, so a slow lookup cannot stall the
    // read loop, and the session pins the resolved address for its life
    // (the old per-datagram resolution could churn connections on DNS
    // round-robin — pinning is what QUIC wants). Two names resolving to
    // one address now get independent sessions — same routing semantics,
    // slightly finer dedup granularity. The key is built from the
    // lowercased `metadata.host` so `EXAMPLE.com` and `example.com` share
    // one session.
    // Provenance comes atomically from the same reverse lookup that rewrote
    // `metadata` (issue #1074): only a live pool allocation keys `FakeIpHost`
    // (restoring the fake IP on replies), while an ordinary reverse-cache hit
    // keys `CacheHitHost` (keeping each literal's `claimed` isolated for
    // `type: dns` without restoring a fake IP).
    let key = match (metadata.dst_ip, outcome) {
        (Some(ip), _) => SessionKey::Addr(SocketAddr::new(ip, dst_port)),
        (None, meow_tunnel::PreHandleOutcome::FakeIpPool(fake)) => {
            SessionKey::FakeIpHost(metadata.host.clone(), dst_port, fake)
        }
        (None, meow_tunnel::PreHandleOutcome::FakeRangeCacheHit(ip)) => {
            SessionKey::CacheHitHost(metadata.host.clone(), dst_port, ip)
        }
        (None, _) => SessionKey::Host(metadata.host.clone(), dst_port),
    };

    // The post-pipeline key differs from the provisional one only when
    // the probe rewrote a fake-IP destination — try the rewritten key
    // once more before paying for a session (a stale datagram to a still-
    // allocated mapping rejoins the existing fake-IP session).
    if key != provisional {
        match deliver_to_existing(nat, queued_bytes, &key, payload) {
            Deliver::Done => return Ok(()),
            Deliver::Miss => {}
        }
    }

    let Some(charge) = MeterCharge::acquire(queued_bytes, payload.len()) else {
        debug!("SOCKS5 UDP queued byte budget exhausted: dropping new session datagram");
        return Ok(());
    };
    start_session(
        inner,
        relay,
        nat,
        key,
        client,
        metadata,
        claimed,
        QueuedPacket {
            bytes: Bytes::copy_from_slice(payload),
            _charge: charge,
        },
    )
}

/// Outcome of offering one datagram to the session under a key.
enum Deliver {
    /// Queued, or deliberately dropped on a full queue (UDP semantics —
    /// the client retries).
    Done,
    /// No live session under the key — plain absent, or evicted
    /// dead/closed here: the caller starts a fresh one and re-copies the
    /// datagram, a one-off cost only a recreate pays.
    Miss,
}

/// Offer `payload` to the live session under `key`, evicting a dead one
/// (issue #514). Centralizes the hit-path so `handle_client_datagram`
/// can run it for both the provisional and the post-pipeline key.
fn deliver_to_existing(
    nat: &mut HashMap<SessionKey, Session>,
    queued_bytes: &Arc<AtomicUsize>,
    key: &SessionKey,
    payload: &[u8],
) -> Deliver {
    // A dead session (task exited — dial failure, write error, or
    // upstream close) is evicted so this datagram starts a fresh one
    // (issue #514).
    let Some(session) = nat.get(key) else {
        return Deliver::Miss;
    };
    if session.dead.load(Ordering::Relaxed) {
        nat.remove(key);
        return Deliver::Miss;
    }
    // Check capacity before copying the payload onto the queue —
    // a flooded session drops the datagram without paying the copy.
    // (The shadowsocks sibling drops this pre-check deliberately: a
    // closed channel with a *full* queue would read capacity 0 and
    // skip the evict — here the `dead` flag is set during teardown
    // before the rx drop, so the window is ~1 datagram and the
    // periodic sweeper backstops the corner either way.)
    if session.tx.capacity() == 0 {
        debug!("SOCKS5 UDP session queue full: dropping datagram");
        return Deliver::Done;
    }
    let Some(charge) = MeterCharge::acquire(queued_bytes, payload.len()) else {
        debug!("SOCKS5 UDP queued byte budget exhausted: dropping datagram");
        return Deliver::Done;
    };
    match session.tx.try_send(QueuedPacket {
        bytes: Bytes::copy_from_slice(payload),
        _charge: charge,
    }) {
        Ok(()) => {
            session.last_activity_ms.store(
                monotonic_ms() as meow_common::atomic::Uint,
                Ordering::Relaxed,
            );
            Deliver::Done
        }
        // Queue filled between the capacity check and the send:
        // drop the datagram (UDP semantics — the client retries; a
        // flooded session must not grow memory unboundedly).
        Err(mpsc::error::TrySendError::Full(_)) => {
            debug!("SOCKS5 UDP session queue full: dropping datagram");
            Deliver::Done
        }
        // The task exited between the dead check and the send:
        // evict and start a fresh session with this datagram.
        Err(mpsc::error::TrySendError::Closed(_)) => {
            nat.remove(key);
            Deliver::Miss
        }
    }
}

/// Insert a new session for `key` whose task performs resolution, routing,
/// `dial_udp`, and the ordered client→upstream write loop off the read loop.
/// `first` is the payload that triggered the session (already copied).
#[allow(
    clippy::too_many_arguments,
    reason = "moved state: session identity, the client endpoint and the claimed destination are all computed on the loop where the NAT table lives"
)]
fn start_session(
    inner: &Arc<TunnelInner>,
    relay: &Arc<UdpSocket>,
    nat: &mut HashMap<SessionKey, Session>,
    key: SessionKey,
    client: SocketAddr,
    metadata: Metadata,
    claimed: Option<SocketAddr>,
    first: QueuedPacket,
) -> Result<(), String> {
    // Capacity bound: a unique-destination flood must not grow the table
    // without bound.
    if nat.len() >= MAX_SESSIONS {
        evict_for_admission(nat);
    }
    let global_guard = match GlobalSessionGuard::try_acquire() {
        Some(g) => g,
        None => {
            nat.retain(|_, s| !s.dead.load(Ordering::Relaxed));
            GlobalSessionGuard::try_acquire()
                .ok_or_else(|| "global SOCKS5 UDP session limit reached".to_string())?
        }
    };

    let (tx, rx) = mpsc::channel(SESSION_QUEUE);
    tx.try_send(first)
        .map_err(|_| "fresh session queue rejected payload".to_string())?;

    let last_activity_ms = Arc::new(AtomicU::new(monotonic_ms() as meow_common::atomic::Uint));
    let dead = Arc::new(AtomicBool::new(false));
    let fake_ip = match &key {
        SessionKey::FakeIpHost(_, _, ip) => Some(*ip),
        _ => None,
    };
    let task = tokio::spawn(run_session(
        Arc::clone(inner),
        Arc::clone(relay),
        metadata,
        claimed,
        fake_ip,
        inner.udp_flush_watch(),
        client,
        rx,
        Arc::clone(&last_activity_ms),
        Arc::clone(&dead),
        global_guard,
    ))
    .abort_handle();

    nat.insert(
        key,
        Session {
            tx,
            last_activity_ms,
            dead,
            task,
        },
    );
    Ok(())
}

/// Make room for one new session (issue #515): dead entries are reclaimed
/// first — a dead session can no longer deliver traffic either way — then,
/// if the table is still at `MAX_SESSIONS`, the least-recently-active live
/// session is evicted (the same LRU-idle policy the sweeper applies on a
/// timer). Dropping the evicted `Session` aborts its task, which tears
/// down the reply reader and the outbound conn.
fn evict_for_admission(nat: &mut HashMap<SessionKey, Session>) {
    nat.retain(|_, s| !s.dead.load(Ordering::Relaxed));
    if nat.len() >= MAX_SESSIONS {
        if let Some(oldest) = nat
            .iter()
            .min_by_key(|(_, s)| s.last_activity_ms.load(Ordering::Relaxed))
            .map(|(k, _)| k.clone())
        {
            nat.remove(&oldest);
        }
    }
}

/// One destination's outbound session: route, then `dial_udp` and
/// write queued client datagrams in order while a reply task pumps
/// server→client traffic back. Exiting for any reason marks `dead` so the
/// next datagram re-establishes (issue #514). `claimed` is the pre-resolution
/// socket form of the request — a `type: dns`-committed flow echoes it as
/// the reply source verbatim (issue #974). `fake_ip` is the fake-IP verdict
/// captured when the read loop's probe rewrote the flow; the reply reader
/// uses it without re-consulting a resolver generation a reload may have
/// swapped since admission.
#[allow(
    clippy::too_many_arguments,
    reason = "session state: the tunnel, relay socket, metadata, claimed destination, client endpoint and the NAT bookkeeping are all moved in, not computed here"
)]
async fn run_session(
    inner: Arc<TunnelInner>,
    relay: Arc<UdpSocket>,
    mut metadata: Metadata,
    claimed: Option<SocketAddr>,
    fake_ip: Option<IpAddr>,
    mut flush: meow_tunnel::udp::UdpFlushWatch,
    client: SocketAddr,
    mut rx: mpsc::Receiver<QueuedPacket>,
    last_activity_ms: Arc<AtomicU>,
    dead: Arc<AtomicBool>,
    _global_guard: GlobalSessionGuard,
) {
    // Guard: whatever happens below, mark the session dead on exit so the
    // read loop evicts it instead of queueing into a closed channel.
    struct DeadOnExit(Arc<AtomicBool>);
    impl Drop for DeadOnExit {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let _dead_guard = DeadOnExit(Arc::clone(&dead));
    // This watch was taken at admission, so queued work is covered even
    // when an outbound-interface change precedes the task's first poll.
    let establish = async {
        if matches!(
            inner.pre_handle_metadata(&mut metadata),
            meow_tunnel::PreHandleVerdict::Drop
        ) {
            return Err("unmapped fake-ip destination".into());
        }
        // A static hosts override is authoritative even if no rule asks
        // for an IP. Keep the original name available to the rule scan.
        let hosts_override = crate::udp_route::resolve_hosts_override(&inner, &mut metadata)
            .await
            .map_err(|e| e.to_string())?;
        // Route by name until a reached IP rule or the selected outbound
        // needs a literal. Keep the route generation alive across the dial.
        let Some(target) = inner.resolve_proxy_lazy(&mut metadata).await else {
            return Err(format!(
                "no matching rule for {}",
                metadata.remote_address()
            ));
        };
        let proxy = &target.adapter;
        info!(
            "UDP {} --> {} match {} using {}",
            client,
            metadata.remote_address(),
            MatchedRule::new(&target.rule_name, &target.rule_payload, proxy.name()),
            UsingProxy::new(proxy.as_ref(), &metadata)
        );

        let (conn, dst_addr) =
            crate::udp_route::dial(&inner, &target, &mut metadata, claimed, hosts_override)
                .await
                .map_err(|e| format!("dial_udp via {}: {e}", proxy.name()))?;
        Ok::<_, String>((
            Arc::<dyn meow_common::ProxyPacketConn>::from(conn),
            dst_addr,
        ))
    };
    let outcome = tokio::select! {
        biased;
        () = flush.flushed() => return,
        outcome = establish => outcome,
    };

    let (conn, dst_addr) = match outcome {
        Ok(v) => v,
        Err(e) => {
            // Computed after enrichment so a fake-IP destination logs its
            // recovered hostname rather than the 198.18.x.x literal.
            debug!("SOCKS5 UDP session to {}: {e}", metadata.remote_address());
            return;
        }
    };

    // Close the conn on any exit path (normal return or task abort).
    let _conn_guard = ConnGuard(Arc::clone(&conn));

    // The dial may return concurrently with a flush. Do not publish a
    // reader or start writing queued payload to that connection.
    if flush.is_flushed() {
        return;
    }

    // Reply reader: server→client. Wraps each datagram in the SOCKS5 UDP
    // header and sends it back to the client's UDP source address. The
    // `select!` below treats its exit as session death (a conn that cannot
    // deliver replies must be re-dialed, issue #514); the AbortOnDrop guard
    // kills it if the session task is aborted first.
    // A live FakeIP allocation was captured at admission. Prefer the
    // outbound's actual peer, since DIRECT can re-resolve at dial time.
    // Otherwise keep the requested IP as the match. A name-bound
    // association with no peer evidence has only a write placeholder;
    // the association itself supplies the reply source attribution.
    // Peer evidence is read when each reply is attributed, not once at
    // admission: DIRECT may advance an unproven first-write candidate before
    // the first response arrives. Only the delegated/literal classification
    // is stable association state.
    let target_delegated = conn.udp_target_is_delegated();
    let reply_host = metadata
        .domain_udp_target()
        .filter(|_| claimed.is_none())
        .map(|(host, _)| host.clone());
    let fast_conn = Arc::clone(&conn).poll_packet_conn();
    let mut reply_task = tokio::spawn({
        let conn = Arc::clone(&conn);
        let fast_rd = fast_conn.as_ref().map(Arc::clone);
        let last_activity_ms = Arc::clone(&last_activity_ms);
        async move {
            let mut rbuf = vec![0u8; REPLY_BUF_SIZE];
            loop {
                let read_res = if let Some(fast) = &fast_rd {
                    std::future::poll_fn(|cx| {
                        fast.poll_read_packet(cx, &mut rbuf[MAX_UDP_HEADER..])
                    })
                    .await
                } else {
                    conn.read_packet(&mut rbuf[MAX_UDP_HEADER..]).await
                };
                let Ok((m, src)) = read_res else {
                    break;
                };
                let src_ip = src.ip().to_canonical();
                let reply_match_ip = if target_delegated {
                    conn.local_udp_destination(dst_addr)
                        .map(|peer| peer.ip().to_canonical())
                } else {
                    match conn.local_udp_destination(dst_addr) {
                        Some(peer) => Some(peer.ip().to_canonical()),
                        None if dst_addr.ip().is_unspecified()
                            && metadata.domain_udp_target().is_some() =>
                        {
                            None
                        }
                        None => Some(dst_addr.ip().to_canonical()),
                    }
                };
                let hdr_len = match (fake_ip, &reply_host) {
                    (Some(fake), _) if reply_match_ip.is_none_or(|ip| src_ip == ip) => {
                        prepend_udp_header(
                            &mut rbuf[..MAX_UDP_HEADER],
                            &SocketAddr::new(fake, src.port()),
                        )
                    }
                    (_, Some(host)) if src_ip.is_unspecified() => {
                        prepend_udp_domain_header(&mut rbuf[..MAX_UDP_HEADER], host, src.port())
                    }
                    (Some(fake), _) if src_ip.is_unspecified() => prepend_udp_header(
                        &mut rbuf[..MAX_UDP_HEADER],
                        &SocketAddr::new(fake, src.port()),
                    ),
                    _ => prepend_udp_header(&mut rbuf[..MAX_UDP_HEADER], &src),
                };
                if let Err(e) = relay
                    .send_to(&rbuf[MAX_UDP_HEADER - hdr_len..MAX_UDP_HEADER + m], client)
                    .await
                {
                    if is_transient_reply_send_error(&e) {
                        debug!("SOCKS5 UDP reply datagram dropped ({} B): {e}", hdr_len + m);
                        continue;
                    }
                    break;
                }
                last_activity_ms.store(
                    monotonic_ms() as meow_common::atomic::Uint,
                    Ordering::Relaxed,
                );
            }
        }
    });
    let _reply_guard = AbortOnDrop(reply_task.abort_handle());

    let writer = async {
        loop {
            match rx.recv().await {
                None => {
                    debug!(
                        "SOCKS5 UDP session to {dst_addr}: sender queue closed; session evicted"
                    );
                    break;
                }
                Some(queued) => {
                    let write_res = if let Some(fast) = &fast_conn {
                        std::future::poll_fn(|cx| {
                            fast.poll_write_packet(cx, &queued.bytes, &dst_addr)
                        })
                        .await
                    } else {
                        conn.write_packet(&queued.bytes, &dst_addr).await
                    };
                    match write_res {
                        Ok(n) if n == queued.bytes.len() => {
                            last_activity_ms.store(
                                monotonic_ms() as meow_common::atomic::Uint,
                                Ordering::Relaxed,
                            );
                        }
                        Ok(n) => {
                            debug!(
                                "SOCKS5 UDP session to {dst_addr}: short upstream write {n}/{}; next datagram re-dials",
                                queued.bytes.len()
                            );
                            break;
                        }
                        Err(e) => {
                            debug!("SOCKS5 UDP session to {dst_addr}: upstream write: {e}; next datagram re-dials");
                            break;
                        }
                    }
                }
            }
        }
    };
    // No `biased;`: flush and reply_task failures are equally urgent and
    // neither should starve the other. The writer arm completes naturally
    // once the queue drains or a write error/short-write retires it.
    tokio::select! {
        () = conn.controller_closed() => {}
        () = flush.flushed() => {
            debug!("SOCKS5 UDP session to {dst_addr}: outbound sessions flushed; next datagram re-dials");
        }
        done = &mut reply_task => {
            let reason = match done {
                Ok(()) => "reply reader exited".to_string(),
                Err(e) => format!("reply reader task: {e}"),
            };
            debug!("SOCKS5 UDP session to {dst_addr}: {reason}; next datagram re-dials");
        }
        () = writer => {}
    }
    // `_reply_guard` aborts the reply reader and `_conn_guard` closes `conn`
    // on both normal exit and task cancellation.
    drop(_reply_guard);
}

/// Write the `CMD UDP ASSOCIATE` success reply carrying the relay endpoint.
async fn write_associate_reply(control: &mut TcpStream, bnd: SocketAddr) -> io::Result<()> {
    let mut reply: SmallVec<[u8; 22]> = SmallVec::new();
    reply.extend_from_slice(&[SOCKS5_VERSION, REP_SUCCESS, RESERVED]);
    match bnd.ip() {
        IpAddr::V4(v4) => {
            reply.push(ATYP_IPV4);
            reply.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            reply.push(ATYP_IPV6);
            reply.extend_from_slice(&v6.octets());
        }
    }
    reply.extend_from_slice(&bnd.port().to_be_bytes());
    control.write_all(&reply).await?;
    Ok(())
}

/// Parse a SOCKS5 UDP request header (RFC 1928 §7):
/// `RSV(2) FRAG(1) ATYP DST.ADDR DST.PORT DATA`. Returns
/// `(dst_ip, host, port, data_offset)` — exactly one of `dst_ip`/`host` is set.
fn parse_udp_request(buf: &[u8]) -> Result<(Option<IpAddr>, &str, u16, usize), String> {
    if buf.len() < 4 {
        return Err("short UDP request".into());
    }
    if buf[2] != 0 {
        return Err("fragmented UDP datagram not supported".into());
    }
    let atyp = buf[3];
    let mut pos = 4;
    let (dst_ip, host) = match atyp {
        ATYP_IPV4 => {
            if buf.len() < pos + 4 + 2 {
                return Err("truncated v4 UDP request".into());
            }
            let ip = IpAddr::from([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]);
            pos += 4;
            (Some(ip), "")
        }
        ATYP_IPV6 => {
            if buf.len() < pos + 16 + 2 {
                return Err("truncated v6 UDP request".into());
            }
            let mut o = [0u8; 16];
            o.copy_from_slice(&buf[pos..pos + 16]);
            pos += 16;
            (Some(IpAddr::from(o)), "")
        }
        ATYP_DOMAIN => {
            let dlen = *buf.get(4).ok_or("missing domain length")? as usize;
            pos = 5;
            if buf.len() < pos + dlen + 2 {
                return Err("truncated domain UDP request".into());
            }
            let host = std::str::from_utf8(&buf[pos..pos + dlen])
                .map_err(|_| "non-utf8 domain".to_string())?;
            if !meow_common::is_valid_host(host) {
                return Err(format!("domain {host:?} is not a hostname"));
            }
            pos += dlen;
            (None, host)
        }
        other => return Err(format!("unknown atyp {other:#04x}")),
    };
    let port = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    pos += 2;
    Ok((dst_ip, host, port, pos))
}

fn prepend_udp_header(headroom: &mut [u8], addr: &SocketAddr) -> usize {
    match addr.ip() {
        IpAddr::V4(v4) => {
            let start = headroom.len() - 10;
            let slot = &mut headroom[start..];
            slot[0] = 0;
            slot[1] = 0;
            slot[2] = 0;
            slot[3] = ATYP_IPV4;
            slot[4..8].copy_from_slice(&v4.octets());
            slot[8..10].copy_from_slice(&addr.port().to_be_bytes());
            10
        }
        IpAddr::V6(v6) => {
            let start = headroom.len() - 22;
            let slot = &mut headroom[start..];
            slot[0] = 0;
            slot[1] = 0;
            slot[2] = 0;
            slot[3] = ATYP_IPV6;
            slot[4..20].copy_from_slice(&v6.octets());
            slot[20..22].copy_from_slice(&addr.port().to_be_bytes());
            22
        }
    }
}

fn prepend_udp_domain_header(headroom: &mut [u8], host: &str, port: u16) -> usize {
    let hb = host.as_bytes();
    let len = 7 + hb.len();
    let start = headroom.len() - len;
    let slot = &mut headroom[start..];
    slot[0] = 0;
    slot[1] = 0;
    slot[2] = 0;
    slot[3] = ATYP_DOMAIN;
    slot[4] = hb.len() as u8;
    slot[5..5 + hb.len()].copy_from_slice(hb);
    slot[5 + hb.len()..7 + hb.len()].copy_from_slice(&port.to_be_bytes());
    len
}

fn is_transient_reply_send_error(e: &io::Error) -> bool {
    #[cfg(unix)]
    if matches!(e.raw_os_error(), Some(libc::EMSGSIZE | libc::ENOBUFS)) {
        return true;
    }
    #[cfg(windows)]
    if e.raw_os_error() == Some(10040) {
        return true;
    }
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionRefused | io::ErrorKind::Interrupted
    )
}

#[cfg(test)]
fn encode_udp_header<const N: usize>(out: &mut SmallVec<[u8; N]>, addr: &SocketAddr) {
    out.extend_from_slice(&[0, 0, 0]);
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
}

#[cfg(test)]
fn encode_udp_domain_header(out: &mut UdpFrame, host: &str, port: u16) {
    out.extend_from_slice(&[0, 0, 0, ATYP_DOMAIN, host.len() as u8]);
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(&port.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mock `Proxy` counting `dial_udp` calls; each dial yields a conn whose
    /// reads fail immediately so its reply task exits right away.
    struct FlakyUdpProxy {
        dials: std::sync::atomic::AtomicUsize,
        health: meow_common::ProxyHealth,
    }

    struct DeadReadConn;

    /// Control the two halves of a mock packet connection independently.
    #[derive(Default)]
    struct PacketGates {
        reading: tokio::sync::Notify,
        complete_reply: tokio::sync::Notify,
        reads: std::sync::atomic::AtomicUsize,
        writing: tokio::sync::Notify,
        complete_write: tokio::sync::Notify,
        reader_exit: tokio::sync::Notify,
        short_write: tokio::sync::Notify,
        writes: std::sync::atomic::AtomicUsize,
    }

    struct ParkedReadConn(Arc<PacketGates>);

    #[async_trait::async_trait]
    impl meow_common::ProxyPacketConn for ParkedReadConn {
        async fn read_packet(&self, buf: &mut [u8]) -> meow_common::Result<(usize, SocketAddr)> {
            // Stand in for a stream-framed reader that has consumed one byte.
            self.0.reads.fetch_add(1, Ordering::Relaxed);
            buf[0] = b'a';
            self.0.reading.notify_one();
            tokio::select! {
                () = self.0.reader_exit.notified() => Err(meow_common::MeowError::Proxy("reader stopped".into())),
                () = self.0.complete_reply.notified() => {
                    buf[1] = b'b';
                    Ok((2, "127.0.0.1:81".parse().unwrap()))
                }
            }
        }
        async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> meow_common::Result<usize> {
            self.0.writes.fetch_add(1, Ordering::Relaxed);
            self.0.writing.notify_one();
            tokio::select! {
                () = self.0.short_write.notified() => Ok(1),
                () = self.0.complete_write.notified() => Ok(buf.len()),
            }
        }
        fn local_addr(&self) -> meow_common::Result<SocketAddr> {
            Ok("127.0.0.1:0".parse().unwrap())
        }
        fn close(&self) -> meow_common::Result<()> {
            Ok(())
        }
    }

    /// Proxy whose sessions stay alive — dial once, park the read.
    struct ParkedUdpProxy {
        gates: Arc<PacketGates>,
        dials: std::sync::atomic::AtomicUsize,
        health: meow_common::ProxyHealth,
    }

    #[async_trait::async_trait]
    impl meow_common::ProxyAdapter for ParkedUdpProxy {
        fn name(&self) -> &str {
            "parked-udp"
        }
        fn adapter_type(&self) -> meow_common::AdapterType {
            meow_common::AdapterType::Direct
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(
            &self,
            _metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
            Err(meow_common::MeowError::NotSupported("no tcp".into()))
        }
        async fn dial_udp(
            &self,
            _metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
            self.dials.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(ParkedReadConn(Arc::clone(&self.gates))))
        }
        fn health(&self) -> &meow_common::ProxyHealth {
            &self.health
        }
    }

    impl meow_common::Proxy for ParkedUdpProxy {
        fn alive(&self) -> bool {
            true
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            true
        }
        fn last_delay(&self) -> u16 {
            0
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            0
        }
        fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
            Vec::new()
        }
    }

    #[async_trait::async_trait]
    impl meow_common::ProxyPacketConn for DeadReadConn {
        async fn read_packet(&self, _buf: &mut [u8]) -> meow_common::Result<(usize, SocketAddr)> {
            Err(meow_common::MeowError::Proxy("upstream closed".into()))
        }
        async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> meow_common::Result<usize> {
            Ok(buf.len())
        }
        fn local_addr(&self) -> meow_common::Result<SocketAddr> {
            Ok("127.0.0.1:0".parse().unwrap())
        }
        fn close(&self) -> meow_common::Result<()> {
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl meow_common::ProxyAdapter for FlakyUdpProxy {
        fn name(&self) -> &str {
            "flaky-udp"
        }
        fn adapter_type(&self) -> meow_common::AdapterType {
            meow_common::AdapterType::Direct
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(
            &self,
            _metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
            Err(meow_common::MeowError::NotSupported("no tcp".into()))
        }
        async fn dial_udp(
            &self,
            _metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
            self.dials.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(DeadReadConn))
        }
        fn health(&self) -> &meow_common::ProxyHealth {
            &self.health
        }
    }

    impl meow_common::Proxy for FlakyUdpProxy {
        fn alive(&self) -> bool {
            true
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            true
        }
        fn last_delay(&self) -> u16 {
            0
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            0
        }
        fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
            Vec::new()
        }
    }

    /// Spin until `cond` holds or `dur` elapses (for assertions on state
    /// mutated by the spawned session tasks).
    async fn eventually(dur: Duration, mut cond: impl FnMut() -> bool) -> bool {
        let deadline = tokio::time::Instant::now() + dur;
        while tokio::time::Instant::now() < deadline {
            if cond() {
                return true;
            }
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        cond()
    }

    /// Issue #514: when the session task dies (upstream read failure) the
    /// next datagram to that destination must evict it and re-dial rather
    /// than queue into a conn that can never answer.
    #[tokio::test]
    async fn dead_reply_task_session_is_evicted_and_redialed() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let proxy = Arc::new(FlakyUdpProxy {
                dials: std::sync::atomic::AtomicUsize::new(0),
                health: meow_common::ProxyHealth::new(),
            });
            let resolver = std::sync::Arc::new(meow_dns::Resolver::new(
                vec![],
                vec![],
                meow_common::DnsMode::Normal,
                meow_trie::DomainTrie::new(),
                false,
                true,
            ));
            let tunnel = meow_tunnel::Tunnel::new(resolver);
            let res = meow_config::rebuild_from_raw(&Default::default()).unwrap();
            let mut proxies = res.proxies;
            proxies.insert(
                "flaky-udp".into(),
                Arc::clone(&proxy) as Arc<dyn meow_common::Proxy>,
            );
            tunnel.update_proxies(proxies, res.dialer_registry);
            tunnel.update_rules(vec![Box::new(meow_rules::final_rule::FinalRule::new(
                "flaky-udp",
            ))]);

            let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let inner = Arc::clone(tunnel.inner());
            let mut nat: HashMap<SessionKey, Session> = HashMap::new();
            let client: SocketAddr = "127.0.0.1:40000".parse().unwrap();
            let inbound = Metadata::default();
            let dst: SocketAddr = "1.2.3.4:443".parse().unwrap();
            let key = SessionKey::Addr(dst);
            let mut packet: SmallVec<[u8; 1500]> = SmallVec::new();
            encode_udp_header(&mut packet, &dst);
            packet.extend_from_slice(b"payload");

            handle_client_datagram(&inner, &relay, &mut nat, &packet, client, &inbound).unwrap();
            assert!(nat.contains_key(&key));
            // The dial runs inside the session task now — wait for it.
            assert!(
                eventually(Duration::from_secs(2), || {
                    proxy.dials.load(Ordering::Relaxed) == 1
                })
                .await,
                "session task never dialed"
            );

            // The reply reader observes the upstream read error and exits;
            // the session task treats that as session death.
            assert!(
                eventually(Duration::from_secs(2), || {
                    nat.get(&key).is_none_or(|s| s.dead.load(Ordering::Relaxed))
                })
                .await,
                "dead flag never set"
            );

            // The next datagram to the same destination must re-dial rather
            // than queue into the dead session.
            handle_client_datagram(&inner, &relay, &mut nat, &packet, client, &inbound).unwrap();
            assert!(
                eventually(Duration::from_secs(2), || {
                    proxy.dials.load(Ordering::Relaxed) == 2
                })
                .await,
                "datagram to a dead session must re-dial"
            );
            assert!(nat.contains_key(&key));
        })
        .await
        .expect("session re-dial timed out");
    }

    /// Mock `Proxy` whose `dial_udp` for port 4443 blocks on a gate while
    /// every other destination dials instantly — reproduces the issue #515
    /// repro where one slow destination stalled the whole association.
    struct GatedDialProxy {
        gate: tokio::sync::Notify,
        dialed_ports: std::sync::Mutex<Vec<u16>>,
        health: meow_common::ProxyHealth,
    }

    #[async_trait::async_trait]
    impl meow_common::ProxyAdapter for GatedDialProxy {
        fn name(&self) -> &str {
            "gated-udp"
        }
        fn adapter_type(&self) -> meow_common::AdapterType {
            meow_common::AdapterType::Direct
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(
            &self,
            _metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
            Err(meow_common::MeowError::NotSupported("no tcp".into()))
        }
        async fn dial_udp(
            &self,
            metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
            if metadata.dst_port == 4443 {
                self.gate.notified().await; // slow destination: parks until released
            }
            self.dialed_ports.lock().unwrap().push(metadata.dst_port);
            Ok(Box::new(DeadReadConn))
        }
        fn health(&self) -> &meow_common::ProxyHealth {
            &self.health
        }
    }

    impl meow_common::Proxy for GatedDialProxy {
        fn alive(&self) -> bool {
            true
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            true
        }
        fn last_delay(&self) -> u16 {
            0
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            0
        }
        fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
            Vec::new()
        }
    }

    /// Issue #515: with session establishment off the read loop, a datagram
    /// to a fast destination must complete its dial while a slow
    /// destination's dial is still in flight. Previously
    /// `handle_client_datagram` was awaited inline and dst2 blocked behind
    /// dst1's 2 s `dial_udp`.
    #[tokio::test]
    async fn slow_destination_does_not_block_other_destinations() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let proxy = Arc::new(GatedDialProxy {
                gate: tokio::sync::Notify::new(),
                dialed_ports: std::sync::Mutex::new(Vec::new()),
                health: meow_common::ProxyHealth::new(),
            });
            let resolver = std::sync::Arc::new(meow_dns::Resolver::new(
                vec![],
                vec![],
                meow_common::DnsMode::Normal,
                meow_trie::DomainTrie::new(),
                false,
                true,
            ));
            let tunnel = meow_tunnel::Tunnel::new(resolver);
            let rebuilt = meow_config::rebuild_from_raw(&Default::default()).unwrap();
            let mut proxies = rebuilt.proxies;
            proxies.insert(
                "gated-udp".into(),
                Arc::clone(&proxy) as Arc<dyn meow_common::Proxy>,
            );
            tunnel.update_proxies(proxies, rebuilt.dialer_registry);
            tunnel.update_rules(vec![Box::new(meow_rules::final_rule::FinalRule::new(
                "gated-udp",
            ))]);

            let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let inner = Arc::clone(tunnel.inner());
            let mut nat: HashMap<SessionKey, Session> = HashMap::new();
            let client: SocketAddr = "127.0.0.1:40000".parse().unwrap();
            let inbound = Metadata::default();

            let slow: SocketAddr = "1.2.3.4:4443".parse().unwrap();
            let fast: SocketAddr = "5.6.7.8:443".parse().unwrap();
            for dst in [slow, fast] {
                let mut packet: SmallVec<[u8; 1500]> = SmallVec::new();
                encode_udp_header(&mut packet, &dst);
                packet.extend_from_slice(b"payload");
                // Synchronous dispatch — must return immediately even while
                // the slow session's dial is parked on the gate.
                handle_client_datagram(&inner, &relay, &mut nat, &packet, client, &inbound)
                    .unwrap();
            }

            // The fast destination's session task dials promptly even though
            // the slow one's dial is still gated.
            assert!(
                eventually(Duration::from_secs(2), || {
                    proxy.dialed_ports.lock().unwrap().contains(&443)
                })
                .await,
                "fast destination's dial blocked behind the slow one"
            );

            proxy.gate.notify_waiters();
            assert!(
                eventually(Duration::from_secs(2), || {
                    proxy.dialed_ports.lock().unwrap().contains(&4443)
                })
                .await,
                "slow destination never dialed after the gate opened"
            );
        })
        .await
        .expect("HOL-blocking regression test timed out");
    }

    #[tokio::test]
    async fn udp_port_53_obeys_reject_rule() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        tokio::time::timeout(Duration::from_secs(2), async {
            let tunnel = crate::test_rule_tunnel();
            let stats = Arc::clone(tunnel.statistics());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let mut control = TcpStream::connect(addr).await.unwrap();
            let (server, peer) = listener.accept().await.unwrap();
            let task = tokio::spawn(async move {
                crate::socks5::handle_socks5(
                    &tunnel,
                    server,
                    peer,
                    None,
                    None,
                    "socks",
                    addr.port(),
                    None,
                    None,
                )
                .await;
            });
            control.write_all(&[5, 1, 0]).await.unwrap();
            let mut greeting = [0; 2];
            control.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 0]);
            control
                .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut bound = [0; 10];
            control.read_exact(&mut bound).await.unwrap();
            assert_eq!(&bound[..4], &[5, 0, 0, 1]);
            let relay = SocketAddr::from((
                [bound[4], bound[5], bound[6], bound[7]],
                u16::from_be_bytes([bound[8], bound[9]]),
            ));
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            for port in [53, 5353] {
                let mut packet: SmallVec<[u8; 1500]> = SmallVec::new();
                encode_udp_header(&mut packet, &SocketAddr::from(([127, 0, 0, 1], port)));
                packet.extend_from_slice(b"not a DNS query");
                client.send_to(&packet, relay).await.unwrap();
            }
            while stats.rule_match.snapshot() != vec![(("MATCH", "REJECT"), 2)] {
                tokio::task::yield_now().await;
            }
            drop(control);
            task.await.unwrap();
        })
        .await
        .expect("both destinations must reach MATCH,REJECT");
    }

    /// (label, datagram, expected ip, expected host, expected port, expected payload)
    type ParseUdpRequestCase = (
        &'static str,
        &'static [u8],
        Option<IpAddr>,
        &'static str,
        u16,
        &'static [u8],
    );

    #[test]
    fn parse_udp_request_cases() {
        let cases: &[ParseUdpRequestCase] = &[
            (
                "ipv4",
                // RSV FRAG ATYP=1 1.2.3.4 :443 "hi"
                &[0, 0, 0, ATYP_IPV4, 1, 2, 3, 4, 0x01, 0xBB, b'h', b'i'],
                Some(IpAddr::from([1, 2, 3, 4])),
                "",
                443,
                b"hi",
            ),
            (
                "domain",
                // RSV FRAG ATYP=3 len=3 "a.b" :53 "q"
                &[0, 0, 0, ATYP_DOMAIN, 3, b'a', b'.', b'b', 0x00, 0x35, b'q'],
                None,
                "a.b",
                53,
                b"q",
            ),
        ];
        for (label, dg, want_ip, want_host, want_port, want_payload) in cases {
            let (ip, host, port, off) =
                parse_udp_request(dg).unwrap_or_else(|e| panic!("{label}: parse failed: {e}"));
            assert_eq!(ip, *want_ip, "{label}: ip");
            assert_eq!(host, *want_host, "{label}: host");
            assert_eq!(port, *want_port, "{label}: port");
            assert_eq!(&dg[off..], *want_payload, "{label}: payload");
        }
    }

    #[test]
    fn parse_udp_request_rejects_fragment_and_short() {
        assert!(parse_udp_request(&[0, 0, 1, ATYP_IPV4, 1, 2, 3, 4, 0, 80]).is_err());
        assert!(parse_udp_request(&[0, 0]).is_err());
        // Issue #734: a domain that is not a hostname is refused.
        for bad in [
            &b"a@evil.com"[..],
            b"evil.com/x",
            b"evil.com:1",
            b"ev il",
            b"",
        ] {
            let mut dg = vec![0, 0, 0, ATYP_DOMAIN, bad.len() as u8];
            dg.extend_from_slice(bad);
            dg.extend_from_slice(&[0x01, 0xBB, b'x']);
            assert!(
                parse_udp_request(&dg).is_err(),
                "{:?} must be refused",
                String::from_utf8_lossy(bad)
            );
        }
    }

    use crate::udp_route::test_support::{
        assert_no_dns_query, dns_answer, dns_nxdomain, route_fixture, route_fixture_with,
        udp_reply, EchoMode, HOST, PORT, TIMEOUT,
    };
    use meow_proxy::dialer::UdpTarget;
    use meow_rules::{domain::DomainRule, final_rule::FinalRule, ipcidr::IpCidrRule};

    struct Association {
        tunnel: Tunnel,
        relay: Arc<UdpSocket>,
        client: UdpSocket,
        nat: HashMap<SessionKey, Session>,
    }

    impl Association {
        async fn new(tunnel: Tunnel) -> Self {
            Self {
                tunnel,
                relay: Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
                client: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
                nat: HashMap::new(),
            }
        }

        fn send(&mut self, target: &UdpTarget, payload: &[u8]) {
            let mut packet = SmallVec::new();
            match target {
                UdpTarget::Addr(addr) => encode_udp_header(&mut packet, addr),
                UdpTarget::Name { host, port } => {
                    encode_udp_domain_header(&mut packet, host, *port);
                }
            }
            packet.extend_from_slice(payload);
            handle_client_datagram(
                self.tunnel.inner(),
                &self.relay,
                &mut self.nat,
                &packet,
                self.client.local_addr().unwrap(),
                &Metadata::default(),
            )
            .unwrap();
        }

        async fn reply(&self, source: SocketAddr, payload: &[u8]) {
            let (packet, relay) = udp_reply(&self.client).await;
            assert_eq!(relay, self.relay.local_addr().unwrap());
            let (ip, host, port, offset) = parse_udp_request(&packet).unwrap();
            assert!(host.is_empty());
            assert_eq!((ip, port), (Some(source.ip()), source.port()));
            assert_eq!(&packet[offset..], payload);
        }
    }

    #[tokio::test]
    async fn domain_udp_uses_hostname_without_local_dns() {
        let target = UdpTarget::named(HOST, PORT);
        let real = SocketAddr::from(([203, 0, 113, 12], PORT));
        let mut observed = Vec::new();
        for fake_ip in [false, true] {
            let (tunnel, dns, mut writes) = route_fixture(false, true).await;
            tunnel.update_rules(vec![
                Box::new(DomainRule::new(HOST, "first")),
                Box::new(IpCidrRule::new("203.0.113.0/24", "REJECT", false, false).unwrap()),
                Box::new(FinalRule::new("REJECT")),
            ]);
            let (requested, reply) = if fake_ip {
                let alias =
                    SocketAddr::new(tunnel.resolver().lookup_ipv4(HOST).await.unwrap(), PORT);
                // The conn reports a concrete real sender, but the lazy
                // name binding has no resolved-peer evidence: the fake-IP
                // flow restores the claimed fake source rather than
                // blackholing the client on an address it never used.
                (UdpTarget::Addr(alias), alias)
            } else {
                (target.clone(), real)
            };
            let mut assoc = Association::new(tunnel).await;
            assoc.send(&requested, b"domain");

            // Answer and count an eager lookup so this test shows the
            // actual write and reply on both sides of the change.
            let (queries, write) = tokio::time::timeout(TIMEOUT, async {
                tokio::select! {
                _ = dns_answer(&dns, [203, 0, 113, 12]) => {
                    (1, tokio::time::timeout(TIMEOUT, writes.recv()).await.unwrap())
                }
                    write = writes.recv() => (0, write),
                }
            })
            .await
            .unwrap();
            let (source, payload) = recv_via(&assoc.relay, &assoc.client).await;
            eprintln!(
                "{requested:?}: local DNS queries={queries}, write={write:?}, reply={source}"
            );
            assert_eq!((source, payload.as_slice()), (reply, b"domain".as_slice()));
            assert_no_dns_query(&dns);
            observed.push((queries, write));
        }
        assert_eq!(observed, vec![(0, Some(("first", target))); 2]);
    }

    #[tokio::test]
    async fn ip_rule_resolves_udp_destination() {
        let (tunnel, dns, mut writes) = route_fixture(false, true).await;
        tunnel.update_rules(vec![
            Box::new(IpCidrRule::new("203.0.113.0/24", "first", false, false).unwrap()),
            Box::new(FinalRule::new("REJECT")),
        ]);
        let mut assoc = Association::new(tunnel).await;
        assoc.send(&UdpTarget::named(HOST, PORT), b"ip rule");
        let ip = [203, 0, 113, 12];
        dns_answer(&dns, ip).await;
        let target = SocketAddr::from((ip, PORT));
        assert_eq!(
            tokio::time::timeout(TIMEOUT, writes.recv()).await.unwrap(),
            Some(("first", UdpTarget::named(HOST, PORT)))
        );
        assoc.reply(target, b"ip rule").await;
        assert_no_dns_query(&dns);
    }

    #[tokio::test]
    async fn direct_udp_resolves_through_direct_nameserver_at_dial() {
        let main_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let direct_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let raw = meow_config::parse_raw_yaml(&format!(
            "ipv6: false\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: ['{}']\n  direct-nameserver: ['{}']\n",
            main_dns.local_addr().unwrap(),
            direct_dns.local_addr().unwrap()
        ))
        .unwrap();
        let dns =
            meow_config::parse_dns_from_raw(&raw, None, &HashMap::new(), None, None, None, None)
                .await
                .unwrap();
        let fake = dns.resolver.lookup_ipv4(HOST).await.unwrap();
        let tunnel = Tunnel::new(dns.resolver);
        tunnel.update_rules(vec![Box::new(DomainRule::new(HOST, "DIRECT"))]);
        let mut assoc = Association::new(tunnel).await;
        let requested = SocketAddr::new(fake, target.local_addr().unwrap().port());
        assoc.send(&UdpTarget::Addr(requested), b"direct");
        dns_answer(&direct_dns, [127, 0, 0, 1]).await;

        let (payload, source) = udp_reply(&target).await;
        assert_eq!(payload, b"direct");
        target.send_to(&payload, source).await.unwrap();
        assoc.reply(requested, b"direct").await;
        assert_no_dns_query(&main_dns);
        assert_no_dns_query(&direct_dns);
    }

    /// A hosts override is authoritative even when DIRECT has a divergent
    /// `direct-nameserver` view. The original name remains the rule-match
    /// identity, but the terminal must write to the hosts-derived answer;
    /// retaining the name here would re-resolve it to blackhole TEST-NET.
    #[tokio::test]
    async fn hosts_override_wins_over_divergent_direct_nameserver() {
        let main_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let direct_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let raw = meow_config::parse_raw_yaml(&format!(
            "ipv6: false
hosts:
  {}: backend.example
dns:
  enable: true
  enhanced-mode: fake-ip
  use-system-hosts: false
  nameserver: ['{}']
  direct-nameserver: ['{}']
",
            HOST,
            main_dns.local_addr().unwrap(),
            direct_dns.local_addr().unwrap()
        ))
        .unwrap();
        let dns =
            meow_config::parse_dns_from_raw(&raw, None, &HashMap::new(), None, None, None, None)
                .await
                .unwrap();
        let tunnel = Tunnel::new(dns.resolver);
        tunnel.update_rules(vec![Box::new(DomainRule::new(HOST, "DIRECT"))]);
        let mut assoc = Association::new(tunnel).await;
        assoc.send(
            &UdpTarget::named(HOST, target.local_addr().unwrap().port()),
            b"hosts-direct",
        );

        // The alias terminal resolves through the main resolver to the live
        // loopback target. DIRECT's own resolver view is deliberately
        // divergent (TEST-NET blackhole) and must never be consulted.
        assert_eq!(
            dns_answer(&main_dns, [127, 0, 0, 1]).await,
            "backend.example"
        );
        let (payload, source) = udp_reply(&target).await;
        assert_eq!(payload, b"hosts-direct");
        target.send_to(&payload, source).await.unwrap();
        assoc
            .reply(
                SocketAddr::new(
                    std::net::Ipv4Addr::LOCALHOST.into(),
                    target.local_addr().unwrap().port(),
                ),
                b"hosts-direct",
            )
            .await;
        assert_no_dns_query(&direct_dns);
    }

    #[tokio::test]
    async fn literal_only_udp_retries_without_rerouting() {
        let (tunnel, dns, mut writes) = route_fixture(false, false).await;
        tunnel.update_rules(vec![
            // This rule would reject if the route were evaluated again
            // after the literal-only adapter triggered DNS.
            Box::new(IpCidrRule::new("203.0.113.0/24", "REJECT", false, true).unwrap()),
            Box::new(DomainRule::new(HOST, "first")),
        ]);
        let mut assoc = Association::new(tunnel).await;
        assoc.send(&UdpTarget::named(HOST, PORT), b"literal retry");
        let ip = [203, 0, 113, 12];
        dns_answer(&dns, ip).await;
        let target = SocketAddr::from((ip, PORT));
        assert_eq!(
            tokio::time::timeout(TIMEOUT, writes.recv()).await.unwrap(),
            Some(("first", UdpTarget::Addr(target)))
        );
        assoc.reply(target, b"literal retry").await;
        // Only the successful literal retry gets a row, with the name-based
        // rule already committed before DNS supplied the address.
        let rows = assoc.tunnel.statistics().active_connections();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].rule.as_str(), "Domain");
        assert_eq!(rows[0].rule_payload.as_str(), HOST);
        assert_eq!(rows[0].chains[0].as_ref(), "first");
        assert_no_dns_query(&dns);
    }

    #[tokio::test]
    async fn review_wrapped_udp_refusal_retries_with_a_literal() {
        use meow_config::proxy_parser::WrappedProxy;
        use meow_proxy::dialer::{DialerTarget, ProxyRegistry};
        use meow_proxy::group::dialer_proxy::DialerProxyAdapter;

        let (tunnel, dns, mut writes) = route_fixture(false, false).await;
        let registry = ProxyRegistry::default();
        let chain = DialerProxyAdapter::new(
            tunnel.proxy("DIRECT").unwrap(),
            DialerTarget::new("first", &registry),
        );
        let proxies = HashMap::from([
            (
                "DIRECT".into(),
                Arc::new(WrappedProxy::new(Box::new(chain))) as _,
            ),
            ("first".into(), tunnel.proxy("first").unwrap()),
        ]);
        registry.publish(Arc::new(proxies.clone()));
        tunnel.update_proxies(proxies, registry);
        tunnel.update_rules(vec![Box::new(DomainRule::new(HOST, "DIRECT"))]);

        let meta = Metadata {
            network: Network::Udp,
            host: HOST.into(),
            dst_port: PORT,
            ..Metadata::default()
        };
        let proxy = tunnel.proxy("DIRECT").unwrap();
        let err = match tunnel.inner().dial_udp(proxy.as_ref(), &meta).await {
            Ok(_) => panic!("name-only dial should be refused"),
            Err(meow_common::MeowError::Io(err)) => err,
            Err(err) => panic!("expected a wrapped refusal, got {err}"),
        };
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
        eprintln!("direct + dialer-proxy name refusal: {:?}", err.kind());

        let mut assoc = Association::new(tunnel).await;
        assoc.send(&UdpTarget::named(HOST, PORT), b"chained");
        let ip = [203, 0, 113, 12];
        tokio::time::timeout(TIMEOUT, dns_answer(&dns, ip))
            .await
            .expect("the SOCKS5 session did not query DNS after the wrapped refusal");
        let dst = SocketAddr::from((ip, PORT));
        let write = tokio::time::timeout(TIMEOUT, writes.recv()).await.unwrap();
        eprintln!("chained UDP write after one A query: {write:?}");
        assert_eq!(write, Some(("first", UdpTarget::Addr(dst))));
        assoc.reply(dst, b"chained").await;
        assert_no_dns_query(&dns);
    }

    #[tokio::test]
    async fn review_literal_retry_keeps_round_robin_member() {
        use meow_proxy::group::load_balance::{LbStrategy, LoadBalanceGroup};

        let (tunnel, dns, mut writes) = route_fixture(false, false).await;
        let members = ["first", "second"]
            .map(|name| tunnel.proxy(name).unwrap())
            .to_vec();
        let group = LoadBalanceGroup::new("balance", members, LbStrategy::RoundRobin);
        tunnel.update_proxies(
            HashMap::from([("balance".into(), Arc::new(group) as _)]),
            Default::default(),
        );
        tunnel.update_rules(vec![Box::new(DomainRule::new(HOST, "balance"))]);

        let mut assoc = Association::new(tunnel).await;
        let ip = [203, 0, 113, 12];
        let mut picked = Vec::new();
        for port in PORT..PORT + 2 {
            assoc.send(&UdpTarget::named(HOST, port), b"balance");
            if port == PORT {
                dns_answer(&dns, ip).await;
            }
            let (member, target) = tokio::time::timeout(TIMEOUT, writes.recv())
                .await
                .unwrap()
                .unwrap();
            let dst = SocketAddr::from((ip, port));
            assert_eq!(target, UdpTarget::Addr(dst));
            assoc.reply(dst, b"balance").await;
            picked.push(member);
        }
        assert_no_dns_query(&dns);
        eprintln!("round-robin writes across two sessions: {picked:?}");
        assert_eq!(picked, ["first", "second"]);
    }

    #[tokio::test]
    async fn review_domain_udp_honors_static_hosts_without_dns() {
        let (tunnel, dns, mut writes) = route_fixture_with(
            false,
            EchoMode::Named,
            "hosts:\n  lazy.example: pinned.example\n  pinned.example: ['2001:db8::1', '127.0.0.2']\n",
        )
        .await;
        let mut assoc = Association::new(tunnel).await;
        assoc.send(&UdpTarget::named(HOST, PORT), b"hosts");
        let dst = SocketAddr::from(([127, 0, 0, 2], PORT));
        let write = tokio::time::timeout(TIMEOUT, writes.recv()).await.unwrap();
        assert_no_dns_query(&dns);
        eprintln!("static alias write with zero DNS queries: {write:?}");
        assert_eq!(write, Some(("first", UdpTarget::Addr(dst))));
        assoc.reply(dst, b"hosts").await;
        // The terminal only sees the override IP, but the controller still
        // identifies this flow by the name the SOCKS5 client requested.
        let rows = assoc.tunnel.statistics().active_connections();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].metadata.dst_ip, Some(dst.ip()));
        assert_eq!(rows[0].metadata.host.as_str(), HOST);
    }

    /// A hosts alias that leaves the static table uses the ordinary resolver
    /// for its terminal name, as the eager UDP path did. The original alias
    /// remains the rule-match identity while the resolved terminal address
    /// becomes the outbound wire target.
    #[tokio::test]
    async fn review_domain_udp_hosts_alias_resolves_terminal_name() {
        let (tunnel, dns, mut writes) = route_fixture_with(
            false,
            EchoMode::Named,
            "hosts:\n  lazy.example: backend.example\n",
        )
        .await;
        tunnel.update_rules(vec![
            Box::new(DomainRule::new(HOST, "first")),
            Box::new(DomainRule::new("backend.example", "second")),
        ]);
        let mut assoc = Association::new(tunnel).await;
        assoc.send(&UdpTarget::named(HOST, PORT), b"alias");
        let ip = [203, 0, 113, 44];
        dns_answer(&dns, ip).await;
        let dst = SocketAddr::from((ip, PORT));
        assert_eq!(
            tokio::time::timeout(TIMEOUT, writes.recv()).await.unwrap(),
            Some(("first", UdpTarget::Addr(dst)))
        );
        assoc.reply(dst, b"alias").await;
        assert_no_dns_query(&dns);
    }

    /// The negative counterpart of the terminal-alias case: once the flow
    /// commits to a hosts override, an empty terminal answer must fail the
    /// flow rather than fall back to dialing the overridden alias name.
    #[tokio::test]
    async fn review_domain_udp_hosts_alias_nxdomain_fails_closed() {
        let (tunnel, dns, mut writes) = route_fixture_with(
            false,
            EchoMode::Named,
            "hosts:
  lazy.example: missing.example
",
        )
        .await;
        let mut assoc = Association::new(tunnel).await;
        assoc.send(&UdpTarget::named(HOST, PORT), b"missing");
        assert_eq!(dns_nxdomain(&dns).await, "missing.example");
        assert!(
            tokio::time::timeout(Duration::from_millis(200), writes.recv())
                .await
                .is_err(),
            "failed hosts override must not fall back to an outbound write"
        );
        let mut packet = [0; 512];
        assert!(
            tokio::time::timeout(
                Duration::from_millis(200),
                assoc.client.recv_from(&mut packet)
            )
            .await
            .is_err(),
            "failed hosts override must not produce a client reply"
        );
    }

    #[tokio::test]
    async fn review_bound_domain_udp_reply_has_a_usable_source() {
        let (tunnel, dns, mut writes) = route_fixture_with(false, EchoMode::Bound, "").await;
        let mut assoc = Association::new(tunnel).await;
        assoc.send(&UdpTarget::named(HOST, PORT), b"bound");

        // A name-capable bound association must be lazy deterministically:
        // the first observable event is the upstream write itself, with no
        // resolver query at all. The pre-change test's `queries == 1` arm
        // was dead forgiveness for a race the fixture never had.
        let write = tokio::time::timeout(TIMEOUT, writes.recv()).await.unwrap();
        assert_eq!(write, Some(("first", UdpTarget::named(HOST, PORT))));

        let (packet, relay) = udp_reply(&assoc.client).await;
        assert_eq!(relay, assoc.relay.local_addr().unwrap());
        let (source, host, port, offset) = parse_udp_request(&packet).unwrap();
        eprintln!("bound UDP write={write:?}, reply=({source:?}, {host:?}, {port})");
        assert_eq!((source, host, port), (None, HOST, PORT));
        assert_eq!(&packet[offset..], b"bound");
        assert_no_dns_query(&dns);
    }

    #[tokio::test]
    async fn fake_ip_aliases_keep_separate_sessions_and_reply_sources() {
        let (tunnel, dns, mut writes) = route_fixture(true, true).await;
        let resolver = tunnel.resolver();
        // A and AAAA for the same name are separate fake destinations.
        // The test outbound reports a concrete real sender for both
        // name-bound associations. Without local evidence that this is the
        // resolved peer, each fake-IP flow still restores the address the
        // client originally sent to; exposing the concrete wire source would
        // blackhole clients that match the SOCKS5 reply source.
        let v4 = SocketAddr::new(resolver.lookup_ipv4(HOST).await.unwrap(), PORT);
        let v6 = SocketAddr::new(resolver.lookup_ipv6(HOST).await.unwrap(), PORT);
        let mut assoc = Association::new(tunnel).await;
        for (addr, payload) in [(v4, b"v4"), (v6, b"v6"), (v4, b"v4")] {
            assoc.send(&UdpTarget::Addr(addr), payload);
            assert_eq!(
                tokio::time::timeout(TIMEOUT, writes.recv()).await.unwrap(),
                Some(("first", UdpTarget::named(HOST, PORT)))
            );
            assoc.reply(addr, payload).await;
        }
        assert_eq!(assoc.nat.len(), 2);
        assert!(assoc
            .nat
            .contains_key(&SessionKey::FakeIpHost(HOST.into(), PORT, v4.ip())));
        assert!(assoc
            .nat
            .contains_key(&SessionKey::FakeIpHost(HOST.into(), PORT, v6.ip())));
        let stale = "198.18.7.7:443".parse().unwrap();
        assoc.send(&UdpTarget::Addr(stale), b"unmapped");
        assert_eq!(
            assoc.nat.len(),
            2,
            "unmapped FakeIP must not create a session"
        );
        assert_no_dns_query(&dns);
    }

    /// The no-source-information case is different from a concrete foreign
    /// source: a bound conn that reports only the wildcard write address is
    /// known to mean the single association peer, so FakeIP restoration still
    /// applies.
    #[tokio::test]
    async fn fake_ip_unsourced_bound_reply_keeps_fake_source() {
        let (tunnel, dns, mut writes) = route_fixture_with(false, EchoMode::Bound, "").await;
        let fake = SocketAddr::new(tunnel.resolver().lookup_ipv4(HOST).await.unwrap(), PORT);
        let mut assoc = Association::new(tunnel).await;
        assoc.send(&UdpTarget::Addr(fake), b"unsourced");
        assert_eq!(
            tokio::time::timeout(TIMEOUT, writes.recv()).await.unwrap(),
            Some(("first", UdpTarget::named(HOST, PORT)))
        );
        assoc.reply(fake, b"unsourced").await;
        assert_no_dns_query(&dns);
    }

    #[tokio::test]
    async fn established_udp_session_keeps_its_first_route() {
        let (tunnel, dns, mut writes) = route_fixture(false, true).await;
        let mut assoc = Association::new(tunnel).await;
        let target = UdpTarget::named(HOST, PORT);
        assoc.send(&target, b"before");
        assert_eq!(
            tokio::time::timeout(TIMEOUT, writes.recv()).await.unwrap(),
            Some(("first", target.clone()))
        );

        assoc
            .tunnel
            .update_rules(vec![Box::new(FinalRule::new("second"))]);
        assoc.send(&target, b"after");
        assert_eq!(
            tokio::time::timeout(TIMEOUT, writes.recv()).await.unwrap(),
            Some(("first", target))
        );
        let new = UdpTarget::named(HOST, PORT + 1);
        assoc.send(&new, b"new");
        assert_eq!(
            tokio::time::timeout(TIMEOUT, writes.recv()).await.unwrap(),
            Some(("second", new))
        );
        assert_no_dns_query(&dns);
    }

    /// Fake-IP datagrams must rejoin the single `Host`-keyed session via the
    /// post-probe second lookup — the provisional `Addr(fake-ip)` key can
    /// never exist in the table, so a missing second lookup would spawn a
    /// replacement session per datagram (issue #648 review). `Arc::ptr_eq`
    /// on the session's `dead` flag distinguishes "rejoined the same
    /// session" from "evicted and respawned an identical-looking one".
    #[tokio::test]
    async fn fake_ip_datagrams_rejoin_single_session() {
        // Parked conn keeps the session alive — a FlakyUdpProxy-style conn
        // that dies instantly would let a respawn masquerade as a rejoin.
        let proxy = Arc::new(ParkedUdpProxy {
            gates: Arc::default(),
            dials: std::sync::atomic::AtomicUsize::new(0),
            health: meow_common::ProxyHealth::new(),
        });
        // `in_fake_ip_range`/`reverse_lookup` consult pools, not the DNS
        // mode — a v4 pool alone drives the rewrite path. The session task
        // re-resolves the recovered host for `dst_ip` before `dial_udp`;
        // pin it via `hosts:` (the only upstream-free resolution source).
        let mut hosts: meow_trie::DomainTrie<meow_dns::HostEntry> = meow_trie::DomainTrie::new();
        hosts.insert(
            "example.com",
            meow_dns::HostEntry::Addresses(vec!["93.184.216.34".parse().unwrap()]),
        );
        let mut resolver = meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::FakeIp,
            hosts,
            true,
            true,
        );
        let pool = std::sync::Arc::new(
            meow_dns::fakeip::Pool::new(
                "198.18.0.0/16".parse().unwrap(),
                std::sync::Arc::new(meow_dns::fakeip::MemoryStore::new(1024)),
            )
            .unwrap(),
        );
        let fake_ip = pool.lookup("example.com").unwrap();
        resolver.set_fakeip_v4(pool);
        let resolver = std::sync::Arc::new(resolver);
        let tunnel = meow_tunnel::Tunnel::new(resolver);
        let res = meow_config::rebuild_from_raw(&Default::default()).unwrap();
        let mut proxies = res.proxies;
        proxies.insert(
            "parked-udp".into(),
            Arc::clone(&proxy) as Arc<dyn meow_common::Proxy>,
        );
        tunnel.update_proxies(proxies, res.dialer_registry);
        tunnel.update_rules(vec![Box::new(meow_rules::final_rule::FinalRule::new(
            "parked-udp",
        ))]);

        let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let inner = Arc::clone(tunnel.inner());
        let mut nat: HashMap<SessionKey, Session> = HashMap::new();
        let client: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let inbound = Metadata::default();
        let dst = SocketAddr::new(fake_ip, 443);
        let mut packet: SmallVec<[u8; 1500]> = SmallVec::new();
        encode_udp_header(&mut packet, &dst);
        packet.extend_from_slice(b"first");

        // Datagram 1: provisional `Addr(fake-ip)` provably misses; the probe
        // rewrites to the host and spawns one session keyed by both.
        handle_client_datagram(&inner, &relay, &mut nat, &packet, client, &inbound).unwrap();
        assert_eq!(nat.len(), 1);
        let host_key = SessionKey::FakeIpHost("example.com".into(), 443, fake_ip);
        assert!(
            nat.contains_key(&host_key),
            "fake-ip datagram must key the session by rewritten host and fake IP, got keys: {:?}",
            nat.keys().collect::<Vec<_>>()
        );

        // Wait for the session to finish establishing so the entry is
        // stable, then pin its identity.
        assert!(
            eventually(Duration::from_secs(2), || {
                proxy.dials.load(Ordering::Relaxed) == 1
            })
            .await,
            "session never dialed"
        );
        let dead_flag = Arc::clone(&nat.get(&host_key).unwrap().dead);

        // Datagram 2 (same fake ip): provisional misses, probe rewrites,
        // second lookup hits the SAME session — ptr_eq fails if the code
        // spawned a replacement instead.
        handle_client_datagram(&inner, &relay, &mut nat, &packet, client, &inbound).unwrap();
        assert_eq!(nat.len(), 1, "rejoin must not spawn a second session");
        assert!(
            Arc::ptr_eq(&dead_flag, &nat.get(&host_key).unwrap().dead),
            "datagram 2 must rejoin session 1, not evict-and-respawn it"
        );
        assert_eq!(
            proxy.dials.load(Ordering::Relaxed),
            1,
            "rejoin must not re-dial"
        );

        // An UNMAPPED in-range ip (stale row / never allocated) drops before
        // any session is created — the #618 flood guard still runs pre-spawn.
        let stale = SocketAddr::new("198.18.7.7".parse().unwrap(), 443);
        let mut stale_pkt: SmallVec<[u8; 1500]> = SmallVec::new();
        encode_udp_header(&mut stale_pkt, &stale);
        stale_pkt.extend_from_slice(b"stale");
        handle_client_datagram(&inner, &relay, &mut nat, &stale_pkt, client, &inbound).unwrap();
        assert_eq!(nat.len(), 1, "unmapped fake-ip datagram must not spawn");
    }

    fn install_direct_echo_route(tunnel: &Tunnel) {
        // Lazy UDP lets DIRECT resolve the name at dial time. Share the
        // fixture's resolver slot as the configured runtime does.
        let res = meow_config::rebuild_from_raw_with_resolver(
            &Default::default(),
            Some(&tunnel.resolver_slot()),
            None,
            &HashMap::new(),
            None,
            &tunnel.selection_backing(),
        )
        .unwrap();
        tunnel.update_proxies(res.proxies, res.dialer_registry);
        tunnel.update_rules(vec![Box::new(meow_rules::final_rule::FinalRule::new(
            "DIRECT",
        ))]);
    }

    /// A DIRECT tunnel whose fake-IP pool maps `echo.test` to a loopback
    /// echo server; returns the tunnel, the fake IP and the echo address.
    async fn fake_ip_echo_tunnel() -> (meow_tunnel::Tunnel, IpAddr, SocketAddr) {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            while let Ok((n, from)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], from).await;
            }
        });
        let mut hosts: meow_trie::DomainTrie<meow_dns::HostEntry> = meow_trie::DomainTrie::new();
        hosts.insert(
            "echo.test",
            meow_dns::HostEntry::Addresses(vec![echo_addr.ip()]),
        );
        let mut resolver = meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::FakeIp,
            hosts,
            true,
            true,
        );
        let pool = std::sync::Arc::new(
            meow_dns::fakeip::Pool::new(
                "198.18.0.0/16".parse().unwrap(),
                std::sync::Arc::new(meow_dns::fakeip::MemoryStore::new(1024)),
            )
            .unwrap(),
        );
        let fake_ip = pool.lookup("echo.test").unwrap();
        resolver.set_fakeip_v4(pool);
        let tunnel = meow_tunnel::Tunnel::new(std::sync::Arc::new(resolver));
        install_direct_echo_route(&tunnel);
        (tunnel, fake_ip, echo_addr)
    }

    /// Receive one reply through the relay and decode its SOCKS5 source
    /// address and payload.
    async fn recv_via(relay: &Arc<UdpSocket>, app: &UdpSocket) -> (SocketAddr, Vec<u8>) {
        let mut buf = [0u8; 128];
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), app.recv_from(&mut buf))
            .await
            .expect("reply within 2s")
            .unwrap();
        assert_eq!(from, relay.local_addr().unwrap());
        let (ip, _host, port, off) = parse_udp_request(&buf[..n]).unwrap();
        (SocketAddr::new(ip.unwrap(), port), buf[off..n].to_vec())
    }

    /// Sends one datagram through the association and returns the reply's
    /// SOCKS5 source address and payload.
    async fn exchange_via(
        tunnel: &meow_tunnel::Tunnel,
        relay: &Arc<UdpSocket>,
        app: &UdpSocket,
        nat: &mut HashMap<SessionKey, Session>,
        packet: &[u8],
    ) -> (SocketAddr, Vec<u8>) {
        handle_client_datagram(
            tunnel.inner(),
            relay,
            nat,
            packet,
            app.local_addr().unwrap(),
            &Metadata::default(),
        )
        .unwrap();
        recv_via(relay, app).await
    }

    /// A DIRECT outbound whose `dns.direct-nameserver` view re-resolves the
    /// fake-IP flow's recovered name to loopback while the tunnel resolver's
    /// pre-dial answer is TEST-NET. The real socket therefore connects to a
    /// different peer than `dst_addr`; the reply must still recover the fake
    /// IP or a client connected to it drops the datagram.
    #[tokio::test]
    async fn fake_ip_replies_match_the_direct_nameserver_dial_peer() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            while let Ok((n, from)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], from).await;
            }
        });

        let main_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let direct_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // The pre-dial answer must NOT be a hosts override: hosts answers
        // are authoritative at the terminal dial and deliberately never reach
        // the direct resolver. Ordinary upstream evidence preserves the
        // divergent direct-nameserver shape this test exercises.
        let raw = meow_config::parse_raw_yaml(&format!(
            "ipv6: false
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver: ['{}']
  direct-nameserver: ['{}']
",
            main_dns.local_addr().unwrap(),
            direct_dns.local_addr().unwrap()
        ))
        .unwrap();
        let dns =
            meow_config::parse_dns_from_raw(&raw, None, &HashMap::new(), None, None, None, None)
                .await
                .unwrap();
        let resolver = dns.resolver;
        let fake_ip = resolver.lookup_ipv4("echo.test").await.unwrap();
        let tunnel = meow_tunnel::Tunnel::new(std::sync::Arc::clone(&resolver));
        let res = meow_config::rebuild_from_raw(&Default::default()).unwrap();
        let mut proxies = res.proxies;
        let direct = meow_proxy::DirectAdapter::new().with_resolver(resolver);
        proxies.insert(
            "direct-ns".into(),
            std::sync::Arc::new(meow_config::proxy_parser::WrappedProxy::new(Box::new(
                direct,
            ))) as std::sync::Arc<dyn meow_common::Proxy>,
        );
        tunnel.update_proxies(proxies, res.dialer_registry);
        // Force local resolution before dial so requested and dialed peers diverge.
        tunnel.update_rules(vec![
            Box::new(
                meow_rules::ipcidr::IpCidrRule::new("192.0.2.1/32", "direct-ns", false, false)
                    .unwrap(),
            ),
            Box::new(meow_rules::final_rule::FinalRule::new("REJECT")),
        ]);

        let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let app = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut nat: HashMap<SessionKey, Session> = HashMap::new();
        let dst = SocketAddr::new(fake_ip, echo_addr.port());
        let mut packet: SmallVec<[u8; 1500]> = SmallVec::new();
        encode_udp_header(&mut packet, &dst);
        packet.extend_from_slice(b"direct-ns");
        handle_client_datagram(
            tunnel.inner(),
            &relay,
            &mut nat,
            &packet,
            app.local_addr().unwrap(),
            &Metadata::default(),
        )
        .unwrap();
        dns_answer(&main_dns, [192, 0, 2, 1]).await;
        dns_answer(&direct_dns, [127, 0, 0, 1]).await;
        let (from, payload) = recv_via(&relay, &app).await;
        assert_eq!(from, dst);
        assert_eq!(payload, b"direct-ns");
    }

    /// Probe conn whose write destination and local dial evidence diverge,
    /// with a broadcast injection point for replies. This mirrors the
    /// `vless_xudp` harness closely enough to control both sides of the
    /// strict comparison: the peer the conn says it dialed and the pre-dial
    /// address the session requested.
    struct DialedPeerProbe {
        writes: std::sync::Mutex<Vec<(Vec<u8>, SocketAddr)>>,
        inject: tokio::sync::broadcast::Sender<(Vec<u8>, SocketAddr)>,
        local_dest: std::sync::Mutex<SocketAddr>,
        delegated: bool,
    }

    struct DialedPeerConn {
        probe: Arc<DialedPeerProbe>,
        replies: tokio::sync::Mutex<tokio::sync::broadcast::Receiver<(Vec<u8>, SocketAddr)>>,
    }

    #[async_trait::async_trait]
    impl meow_common::ProxyPacketConn for DialedPeerConn {
        async fn read_packet(&self, buf: &mut [u8]) -> meow_common::Result<(usize, SocketAddr)> {
            let mut replies = self.replies.lock().await;
            loop {
                match replies.recv().await {
                    Ok((bytes, src)) => {
                        if bytes.len() <= buf.len() {
                            buf[..bytes.len()].copy_from_slice(&bytes);
                            return Ok((bytes.len(), src));
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        return std::future::pending().await;
                    }
                }
            }
        }
        async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> meow_common::Result<usize> {
            self.probe
                .writes
                .lock()
                .unwrap()
                .push((buf.to_vec(), *addr));
            Ok(buf.len())
        }
        fn local_addr(&self) -> meow_common::Result<SocketAddr> {
            Ok("127.0.0.1:0".parse().unwrap())
        }
        fn close(&self) -> meow_common::Result<()> {
            Ok(())
        }
        fn local_udp_destination(&self, requested: SocketAddr) -> Option<SocketAddr> {
            let _ = requested;
            (!self.probe.delegated).then_some(*self.probe.local_dest.lock().unwrap())
        }

        fn udp_target_is_delegated(&self) -> bool {
            self.probe.delegated
        }
    }

    struct DialedPeerProxy {
        probe: Arc<DialedPeerProbe>,
        dial_gate: Option<tokio::sync::watch::Receiver<bool>>,
        health: meow_common::ProxyHealth,
    }

    #[async_trait::async_trait]
    impl meow_common::ProxyAdapter for DialedPeerProxy {
        fn name(&self) -> &str {
            "dialed-peer"
        }
        fn adapter_type(&self) -> meow_common::AdapterType {
            meow_common::AdapterType::Direct
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(
            &self,
            _metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
            Err(meow_common::MeowError::NotSupported("no tcp".into()))
        }
        async fn dial_udp(
            &self,
            _metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
            if let Some(gate) = &self.dial_gate {
                let mut gate = gate.clone();
                while !*gate.borrow_and_update() {
                    if gate.changed().await.is_err() {
                        break;
                    }
                }
            }
            Ok(Box::new(DialedPeerConn {
                probe: Arc::clone(&self.probe),
                replies: tokio::sync::Mutex::new(self.probe.inject.subscribe()),
            }))
        }
        fn health(&self) -> &meow_common::ProxyHealth {
            &self.health
        }
    }

    impl meow_common::Proxy for DialedPeerProxy {
        fn alive(&self) -> bool {
            true
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            true
        }
        fn last_delay(&self) -> u16 {
            0
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            0
        }
        fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
            Vec::new()
        }
    }

    /// Conn evidence is strict once it exists: a reply from the evidence
    /// peer rewrites (even when the evidence is the IPv4-mapped spelling and
    /// the wire source is plain IPv4), while a reply from the pre-dial
    /// resolution does not — nothing was sent there. The rewritten source
    /// keeps the reply's own port rather than the requested port.
    #[tokio::test]
    async fn fake_ip_reply_matching_uses_conn_evidence_strictly() {
        let pre_resolved: IpAddr = "10.99.0.1".parse().unwrap();
        let dialed: SocketAddr = "[::ffff:10.99.0.2]:15353".parse().unwrap();
        let probe = Arc::new(DialedPeerProbe {
            writes: std::sync::Mutex::new(Vec::new()),
            inject: tokio::sync::broadcast::channel(8).0,
            local_dest: std::sync::Mutex::new(dialed),
            delegated: false,
        });
        let proxy = Arc::new(DialedPeerProxy {
            probe: Arc::clone(&probe),
            dial_gate: None,
            health: meow_common::ProxyHealth::new(),
        });
        let mut hosts: meow_trie::DomainTrie<meow_dns::HostEntry> = meow_trie::DomainTrie::new();
        hosts.insert(
            "echo.test",
            meow_dns::HostEntry::Addresses(vec![pre_resolved]),
        );
        let mut resolver = meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::FakeIp,
            hosts,
            true,
            true,
        );
        let pool = std::sync::Arc::new(
            meow_dns::fakeip::Pool::new(
                "198.18.0.0/16".parse().unwrap(),
                std::sync::Arc::new(meow_dns::fakeip::MemoryStore::new(1024)),
            )
            .unwrap(),
        );
        let fake_ip = pool.lookup("echo.test").unwrap();
        resolver.set_fakeip_v4(pool);
        let tunnel = meow_tunnel::Tunnel::new(std::sync::Arc::new(resolver));
        let res = meow_config::rebuild_from_raw(&Default::default()).unwrap();
        let mut proxies = res.proxies;
        proxies.insert(
            "dialed-peer".into(),
            Arc::clone(&proxy) as Arc<dyn meow_common::Proxy>,
        );
        tunnel.update_proxies(proxies, res.dialer_registry);
        // Force local resolution before dial so requested and dialed peers diverge.
        tunnel.update_rules(vec![
            Box::new(
                meow_rules::ipcidr::IpCidrRule::new("10.99.0.1/32", "dialed-peer", false, false)
                    .unwrap(),
            ),
            Box::new(meow_rules::final_rule::FinalRule::new("REJECT")),
        ]);

        let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let app = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut nat: HashMap<SessionKey, Session> = HashMap::new();
        let client = app.local_addr().unwrap();
        let dst = SocketAddr::new(fake_ip, 15353);
        let mut packet: SmallVec<[u8; 1500]> = SmallVec::new();
        encode_udp_header(&mut packet, &dst);
        packet.extend_from_slice(b"probe");
        handle_client_datagram(
            tunnel.inner(),
            &relay,
            &mut nat,
            &packet,
            client,
            &Metadata::default(),
        )
        .unwrap();
        assert!(
            eventually(Duration::from_secs(2), || {
                !probe.writes.lock().unwrap().is_empty()
            })
            .await,
            "session never wrote upstream"
        );
        assert_eq!(
            probe.writes.lock().unwrap()[0].1,
            SocketAddr::new(pre_resolved, 15353),
            "the write address is the pre-dial resolution this test diverges from"
        );

        // The conn evidence is the mapped-v6 spelling of 10.99.0.2 while
        // the wire reply is plain v4; canonicalization must still match.
        probe
            .inject
            .send((b"dialed".to_vec(), "10.99.0.2:15354".parse().unwrap()))
            .unwrap();
        let (from, payload) = recv_via(&relay, &app).await;
        assert_eq!(from, SocketAddr::new(fake_ip, 15354));
        assert_eq!(payload, b"dialed");

        // Once evidence exists, the pre-dial address is just another source:
        // it passes through unchanged rather than taking the fake IP.
        probe
            .inject
            .send((b"pre-dial".to_vec(), "10.99.0.1:15355".parse().unwrap()))
            .unwrap();
        let (from, payload) = recv_via(&relay, &app).await;
        assert_eq!(from, "10.99.0.1:15355".parse().unwrap());
        assert_eq!(payload, b"pre-dial");

        // First-write fallback can move the real peer after admission. The
        // attribution path must re-read evidence per reply: the replacement
        // peer is the one entitled to fake-IP restoration.
        *probe.local_dest.lock().unwrap() = "10.99.0.4:15353".parse().unwrap();
        probe
            .inject
            .send((b"fallback".to_vec(), "10.99.0.4:15356".parse().unwrap()))
            .unwrap();
        let (from, payload) = recv_via(&relay, &app).await;
        assert_eq!(from, SocketAddr::new(fake_ip, 15356));
        assert_eq!(payload, b"fallback");
    }

    /// A rule-scan IP is not peer evidence when the successful association
    /// delegated the name. The remote resolver's divergent answer is still
    /// the association peer, so fake-IP restoration must not compare replies
    /// against the scan artifact.
    #[tokio::test]
    async fn fake_ip_delegated_reply_ignores_rule_scan_peer() {
        let scan_ip: IpAddr = "10.99.0.1".parse().unwrap();
        let probe = Arc::new(DialedPeerProbe {
            writes: std::sync::Mutex::new(Vec::new()),
            inject: tokio::sync::broadcast::channel(8).0,
            local_dest: std::sync::Mutex::new("10.99.0.2:15353".parse().unwrap()),
            delegated: true,
        });
        let proxy = Arc::new(DialedPeerProxy {
            probe: Arc::clone(&probe),
            dial_gate: None,
            health: meow_common::ProxyHealth::new(),
        });
        let mut hosts: meow_trie::DomainTrie<meow_dns::HostEntry> = meow_trie::DomainTrie::new();
        hosts.insert("echo.test", meow_dns::HostEntry::Addresses(vec![scan_ip]));
        let mut resolver = meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::FakeIp,
            hosts,
            true,
            true,
        );
        let pool = std::sync::Arc::new(
            meow_dns::fakeip::Pool::new(
                "198.18.0.0/16".parse().unwrap(),
                std::sync::Arc::new(meow_dns::fakeip::MemoryStore::new(1024)),
            )
            .unwrap(),
        );
        let fake_ip = pool.lookup("echo.test").unwrap();
        resolver.set_fakeip_v4(pool);
        let tunnel = meow_tunnel::Tunnel::new(std::sync::Arc::new(resolver));
        let res = meow_config::rebuild_from_raw(&Default::default()).unwrap();
        let mut proxies = res.proxies;
        proxies.insert(
            "delegated".into(),
            Arc::clone(&proxy) as Arc<dyn meow_common::Proxy>,
        );
        tunnel.update_proxies(proxies, res.dialer_registry);
        tunnel.update_rules(vec![
            Box::new(
                meow_rules::ipcidr::IpCidrRule::new("10.99.0.1/32", "delegated", false, false)
                    .unwrap(),
            ),
            Box::new(meow_rules::final_rule::FinalRule::new("REJECT")),
        ]);

        let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let app = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut nat: HashMap<SessionKey, Session> = HashMap::new();
        let client = app.local_addr().unwrap();
        let dst = SocketAddr::new(fake_ip, 15353);
        let mut packet: SmallVec<[u8; 1500]> = SmallVec::new();
        encode_udp_header(&mut packet, &dst);
        packet.extend_from_slice(b"probe");
        handle_client_datagram(
            tunnel.inner(),
            &relay,
            &mut nat,
            &packet,
            client,
            &Metadata::default(),
        )
        .unwrap();
        assert!(
            eventually(Duration::from_secs(2), || {
                !probe.writes.lock().unwrap().is_empty()
            })
            .await,
            "session never wrote upstream"
        );
        assert_eq!(
            probe.writes.lock().unwrap()[0].1,
            SocketAddr::new(scan_ip, 15353)
        );

        probe
            .inject
            .send((b"remote".to_vec(), "203.0.113.12:15354".parse().unwrap()))
            .unwrap();
        let (from, payload) = recv_via(&relay, &app).await;
        assert_eq!(from, SocketAddr::new(fake_ip, 15354));
        assert_eq!(payload, b"remote");
    }

    /// The fake-IP verdict is admission state. Swapping the resolver to a
    /// generation with no fake-IP pool while the session is still dialing
    /// must not strip restoration from a flow the original generation had
    /// already rewritten to its host.
    #[tokio::test]
    async fn fake_ip_verdict_survives_resolver_swap_mid_establishment() {
        let pre_resolved: IpAddr = "10.99.0.1".parse().unwrap();
        let make_hosts = || {
            let mut hosts: meow_trie::DomainTrie<meow_dns::HostEntry> =
                meow_trie::DomainTrie::new();
            hosts.insert(
                "echo.test",
                meow_dns::HostEntry::Addresses(vec![pre_resolved]),
            );
            hosts
        };
        let mut resolver = meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::FakeIp,
            make_hosts(),
            true,
            true,
        );
        let pool = std::sync::Arc::new(
            meow_dns::fakeip::Pool::new(
                "198.18.0.0/16".parse().unwrap(),
                std::sync::Arc::new(meow_dns::fakeip::MemoryStore::new(1024)),
            )
            .unwrap(),
        );
        let fake_ip = pool.lookup("echo.test").unwrap();
        resolver.set_fakeip_v4(pool);
        let slot = meow_dns::new_resolver_slot(std::sync::Arc::new(resolver));
        let tunnel = meow_tunnel::Tunnel::new_with_slot(std::sync::Arc::clone(&slot));

        let (dial_open, dial_gate) = tokio::sync::watch::channel(false);
        let probe = Arc::new(DialedPeerProbe {
            writes: std::sync::Mutex::new(Vec::new()),
            inject: tokio::sync::broadcast::channel(8).0,
            local_dest: std::sync::Mutex::new(SocketAddr::new(pre_resolved, 15353)),
            delegated: false,
        });
        let proxy = Arc::new(DialedPeerProxy {
            probe: Arc::clone(&probe),
            dial_gate: Some(dial_gate),
            health: meow_common::ProxyHealth::new(),
        });
        let res = meow_config::rebuild_from_raw(&Default::default()).unwrap();
        let mut proxies = res.proxies;
        proxies.insert(
            "dialed-peer".into(),
            Arc::clone(&proxy) as Arc<dyn meow_common::Proxy>,
        );
        tunnel.update_proxies(proxies, res.dialer_registry);
        tunnel.update_rules(vec![Box::new(meow_rules::final_rule::FinalRule::new(
            "dialed-peer",
        ))]);

        let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let app = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut nat: HashMap<SessionKey, Session> = HashMap::new();
        let client = app.local_addr().unwrap();
        let dst = SocketAddr::new(fake_ip, 15353);
        let mut packet: SmallVec<[u8; 1500]> = SmallVec::new();
        encode_udp_header(&mut packet, &dst);
        packet.extend_from_slice(b"probe");
        handle_client_datagram(
            tunnel.inner(),
            &relay,
            &mut nat,
            &packet,
            client,
            &Metadata::default(),
        )
        .unwrap();

        // The session may be parked anywhere up to the gated dial, but its
        // reply reader cannot exist yet. Replace the generation before
        // establishment completes: the new resolver knows the host but has
        // no fake-IP pool at all.
        let replacement = meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::FakeIp,
            make_hosts(),
            true,
            true,
        );
        *slot.write() = meow_dns::ResolverGen {
            resolver: std::sync::Arc::new(replacement),
            enabled: true,
        };
        dial_open.send(true).unwrap();

        assert!(
            eventually(Duration::from_secs(2), || {
                !probe.writes.lock().unwrap().is_empty()
            })
            .await,
            "session never wrote upstream"
        );
        probe
            .inject
            .send((b"reply".to_vec(), "10.99.0.1:15354".parse().unwrap()))
            .unwrap();
        let (from, payload) = recv_via(&relay, &app).await;
        assert_eq!(from, SocketAddr::new(fake_ip, 15354));
        assert_eq!(payload, b"reply");
    }

    /// A reply from the address a fake IP resolved to carries the fake IP
    /// the client sent to, not the real address: a connected client socket
    /// drops datagrams from any other source (mihomo `handleUDPToLocal`).
    #[tokio::test]
    async fn fake_ip_replies_keep_the_claimed_source() {
        let (tunnel, fake_ip, echo_addr) = fake_ip_echo_tunnel().await;
        let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let app = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut nat: HashMap<SessionKey, Session> = HashMap::new();
        let dst = SocketAddr::new(fake_ip, echo_addr.port());
        let mut packet: SmallVec<[u8; 1500]> = SmallVec::new();
        encode_udp_header(&mut packet, &dst);
        packet.extend_from_slice(b"ping");
        let (from, payload) = exchange_via(&tunnel, &relay, &app, &mut nat, &packet).await;
        assert_eq!(from, dst);
        assert_eq!(payload, b"ping");
    }

    /// An in-range address recovered only through the ordinary reverse cache
    /// is a cache-hit rescue, not a fake-IP allocation: the session keys by
    /// the recovered host and its replies keep the real sender rather than
    /// being re-stamped with the in-range literal.
    #[tokio::test]
    async fn reverse_cache_hit_in_fake_range_is_not_a_fake_ip_session() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            while let Ok((n, from)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], from).await;
            }
        });
        let mut hosts: meow_trie::DomainTrie<meow_dns::HostEntry> = meow_trie::DomainTrie::new();
        hosts.insert(
            "cached.test",
            meow_dns::HostEntry::Addresses(vec![echo_addr.ip()]),
        );
        let mut resolver = meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::FakeIp,
            hosts,
            true,
            true,
        );
        let pool = std::sync::Arc::new(
            meow_dns::fakeip::Pool::new(
                "198.18.0.0/16".parse().unwrap(),
                std::sync::Arc::new(meow_dns::fakeip::MemoryStore::new(1024)),
            )
            .unwrap(),
        );
        resolver.set_fakeip_v4(pool);
        // In range, but never allocated by the pool: the only reverse mapping
        // is the ordinary DNS reverse cache.
        let cached_ip: IpAddr = "198.18.7.7".parse().unwrap();
        resolver.restore_reverse_cache([meow_dns::ReverseSnapshotEntry {
            ip: cached_ip,
            domain: "cached.test".into(),
            remaining: Duration::from_secs(60),
        }]);
        let tunnel = meow_tunnel::Tunnel::new(std::sync::Arc::new(resolver));
        install_direct_echo_route(&tunnel);

        let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let app = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut nat: HashMap<SessionKey, Session> = HashMap::new();
        let dst = SocketAddr::new(cached_ip, echo_addr.port());
        let mut packet: SmallVec<[u8; 1500]> = SmallVec::new();
        encode_udp_header(&mut packet, &dst);
        packet.extend_from_slice(b"cached");
        let (from, payload) = exchange_via(&tunnel, &relay, &app, &mut nat, &packet).await;
        assert_eq!(
            from, echo_addr,
            "cache-hit replies must not take the in-range literal"
        );
        assert_eq!(payload, b"cached");

        let cache_key = SessionKey::CacheHitHost("cached.test".into(), echo_addr.port(), cached_ip);
        assert!(
            nat.contains_key(&cache_key),
            "cache-hit rescue must key as CacheHitHost, got keys: {:?}",
            nat.keys().collect::<Vec<_>>()
        );
        assert!(
            !nat.keys()
                .any(|key| matches!(key, SessionKey::FakeIpHost(..))),
            "cache-hit rescue must not become a fake-IP session"
        );
    }

    /// Issue #1074: two distinct in-fake-range reverse-cache literals (and a
    /// domain-form request for the same host) must keep separate NAT entries so
    /// `type: dns` reply-source attribution (`claimed`) cannot cross-stamp
    /// replies between callers.
    #[tokio::test]
    async fn cache_hit_in_fake_range_isolates_distinct_literals_and_domain_sessions() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            while let Ok((n, from)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], from).await;
            }
        });
        let mut hosts = meow_trie::DomainTrie::new();
        hosts.insert(
            "cached.test",
            meow_dns::HostEntry::Addresses(vec![echo_addr.ip()]),
        );
        let mut resolver = meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::FakeIp,
            hosts,
            true,
            true,
        );
        let pool = std::sync::Arc::new(
            meow_dns::fakeip::Pool::new(
                "198.18.0.0/16".parse().unwrap(),
                std::sync::Arc::new(meow_dns::fakeip::MemoryStore::new(1024)),
            )
            .unwrap(),
        );
        resolver.set_fakeip_v4(pool);
        let ip_a: IpAddr = "198.18.7.7".parse().unwrap();
        let ip_b: IpAddr = "198.18.7.8".parse().unwrap();
        resolver.restore_reverse_cache([
            meow_dns::ReverseSnapshotEntry {
                ip: ip_a,
                domain: "cached.test".into(),
                remaining: Duration::from_secs(60),
            },
            meow_dns::ReverseSnapshotEntry {
                ip: ip_b,
                domain: "cached.test".into(),
                remaining: Duration::from_secs(60),
            },
        ]);
        let tunnel = meow_tunnel::Tunnel::new(std::sync::Arc::new(resolver));
        install_direct_echo_route(&tunnel);

        let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let app = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut nat: HashMap<SessionKey, Session> = HashMap::new();

        for (ip, payload) in [(ip_a, b"lit-a".as_slice()), (ip_b, b"lit-b".as_slice())] {
            let dst = SocketAddr::new(ip, echo_addr.port());
            let mut pkt: SmallVec<[u8; 1500]> = SmallVec::new();
            encode_udp_header(&mut pkt, &dst);
            pkt.extend_from_slice(payload);
            let (from, got) = exchange_via(&tunnel, &relay, &app, &mut nat, &pkt).await;
            assert_eq!(from, echo_addr);
            assert_eq!(got, payload);
        }
        let mut domain_pkt: UdpFrame = SmallVec::new();
        encode_udp_domain_header(&mut domain_pkt, "cached.test", echo_addr.port());
        domain_pkt.extend_from_slice(b"dom");
        let (from, got) = exchange_via(&tunnel, &relay, &app, &mut nat, &domain_pkt).await;
        assert_eq!(from, echo_addr);
        assert_eq!(got, b"dom");

        assert_eq!(nat.len(), 3, "keys: {:?}", nat.keys().collect::<Vec<_>>());
        assert!(nat.contains_key(&SessionKey::CacheHitHost(
            "cached.test".into(),
            echo_addr.port(),
            ip_a
        )));
        assert!(nat.contains_key(&SessionKey::CacheHitHost(
            "cached.test".into(),
            echo_addr.port(),
            ip_b
        )));
        assert!(nat.contains_key(&SessionKey::Host("cached.test".into(), echo_addr.port())));
    }

    /// One association that reaches a host first through its fake IP and
    /// then by name keeps two sessions: the domain-form request's replies
    /// carry the real sender, not the other request's fake IP.
    #[tokio::test]
    async fn fake_ip_and_domain_requests_keep_their_own_reply_source() {
        let (tunnel, fake_ip, echo_addr) = fake_ip_echo_tunnel().await;
        let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let app = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut nat: HashMap<SessionKey, Session> = HashMap::new();

        let fake_dst = SocketAddr::new(fake_ip, echo_addr.port());
        let mut by_fake: SmallVec<[u8; 1500]> = SmallVec::new();
        encode_udp_header(&mut by_fake, &fake_dst);
        by_fake.extend_from_slice(b"fake");
        let (from, payload) = exchange_via(&tunnel, &relay, &app, &mut nat, &by_fake).await;
        assert_eq!((from, payload.as_slice()), (fake_dst, &b"fake"[..]));

        let mut by_name = vec![0, 0, 0, ATYP_DOMAIN, b"echo.test".len() as u8];
        by_name.extend_from_slice(b"echo.test");
        by_name.extend_from_slice(&echo_addr.port().to_be_bytes());
        by_name.extend_from_slice(b"name");
        let (from, payload) = exchange_via(&tunnel, &relay, &app, &mut nat, &by_name).await;
        assert_eq!((from, payload.as_slice()), (echo_addr, &b"name"[..]));
        assert_eq!(
            nat.len(),
            2,
            "fake-IP and domain-form requests share a session"
        );
    }

    #[test]
    fn domain_reply_frames_stay_inline() {
        // Worst-case ATYP_DOMAIN: a 255-byte name makes the header 262
        // bytes, leaving exactly 1500 payload bytes inline.
        let host = "a".repeat(255);
        let payload = vec![0xab; 1500];
        let mut out: UdpFrame = SmallVec::new();
        encode_udp_domain_header(&mut out, &host, PORT);
        out.extend_from_slice(&payload);
        assert_eq!(out.len(), payload.len() + host.len() + 7);
        assert!(!out.spilled(), "maximum QUIC-shaped domain reply spilled");
        out.push(0);
        assert!(out.spilled(), "one byte past the boundary must spill");
    }

    #[test]
    fn encode_udp_header_roundtrips_with_request_parser() {
        let mut out: SmallVec<[u8; 1500]> = SmallVec::new();
        let src: SocketAddr = "9.9.9.9:53".parse().unwrap();
        encode_udp_header(&mut out, &src);
        out.extend_from_slice(b"data");
        let (ip, _host, port, off) = parse_udp_request(&out).unwrap();
        assert_eq!(ip, Some(src.ip()));
        assert_eq!(port, src.port());
        assert_eq!(&out[off..], b"data");
    }

    /// Insert `n` stub sessions into `nat`; `dead` marks the last `dead`
    /// entries dead. Activity stamps are `index + 1` (index 0 is the least
    /// recently active) so tests can insert a strictly-older stamp-0 entry.
    fn stub_nat(n: usize, dead: usize) -> HashMap<SessionKey, Session> {
        let mut nat = HashMap::new();
        for i in 0..n {
            let (tx, _rx) = mpsc::channel(1);
            nat.insert(
                SessionKey::Addr(SocketAddr::from(([10, 0, 0, 1], 20000 + i as u16))),
                Session {
                    tx,
                    last_activity_ms: Arc::new(AtomicU::new((i + 1) as meow_common::atomic::Uint)),
                    dead: Arc::new(AtomicBool::new(i >= n - dead)),
                    task: tokio::spawn(std::future::pending::<()>()).abort_handle(),
                },
            );
        }
        nat
    }

    /// Capacity bound (issue #515): admission at `MAX_SESSIONS` reclaims
    /// dead entries before touching live ones.
    #[tokio::test]
    async fn evict_for_admission_reclaims_dead_sessions_first() {
        let mut nat = stub_nat(MAX_SESSIONS, 5);
        evict_for_admission(&mut nat);
        assert_eq!(nat.len(), MAX_SESSIONS - 5, "only dead entries removed");
        assert!(nat.values().all(|s| !s.dead.load(Ordering::Relaxed)));
    }

    /// With no dead entries to reclaim, the least-recently-active live
    /// session is the eviction victim.
    #[tokio::test]
    async fn evict_for_admission_evicts_lru_session() {
        let mut nat = stub_nat(MAX_SESSIONS, 0);
        let oldest = SessionKey::Addr(SocketAddr::from(([10, 0, 0, 1], 20000)));
        evict_for_admission(&mut nat);
        assert_eq!(nat.len(), MAX_SESSIONS - 1);
        assert!(
            !nat.contains_key(&oldest),
            "the least-recently-active session must be the victim"
        );
    }

    /// Dropping the evicted `Session` aborts its task — verify via the
    /// JoinHandle resolving as cancelled.
    #[tokio::test]
    async fn evicted_session_aborts_its_task() {
        let task = tokio::spawn(std::future::pending::<()>());
        let mut nat = stub_nat(MAX_SESSIONS - 1, 0);
        let (tx, _rx) = mpsc::channel(1);
        let key = SessionKey::Addr(SocketAddr::from(([10, 9, 9, 9], 53)));
        nat.insert(
            key.clone(),
            Session {
                tx,
                last_activity_ms: Arc::new(AtomicU::new(0)), // oldest → victim
                dead: Arc::new(AtomicBool::new(false)),
                task: task.abort_handle(),
            },
        );
        evict_for_admission(&mut nat);
        assert!(!nat.contains_key(&key));
        let outcome = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("evicted session's task never finished")
            .expect_err("evicted session's task must be cancelled");
        assert!(outcome.is_cancelled());
    }

    /// Issue #515: the `nat.len() >= MAX_SESSIONS` admission guard inside
    /// `start_session` itself — remove it and this fails even though the
    /// `evict_for_admission` unit tests still pass.
    #[tokio::test]
    async fn start_session_admission_holds_the_table_cap() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let resolver = std::sync::Arc::new(meow_dns::Resolver::new(
                vec![],
                vec![],
                meow_common::DnsMode::Normal,
                meow_trie::DomainTrie::new(),
                false,
                true,
            ));
            let tunnel = meow_tunnel::Tunnel::new(resolver);
            let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let inner = Arc::clone(tunnel.inner());

            let mut nat = stub_nat(MAX_SESSIONS, 0);
            let key = SessionKey::Addr(SocketAddr::from(([192, 0, 2, 1], 443)));
            let client: SocketAddr = "127.0.0.1:40000".parse().unwrap();
            let meter = Arc::new(AtomicUsize::new(0));
            start_session(
                &inner,
                &relay,
                &mut nat,
                key.clone(),
                client,
                Metadata::default(),
                None,
                QueuedPacket {
                    bytes: Bytes::from_static(b"payload"),
                    _charge: MeterCharge::acquire(&meter, b"payload".len()).unwrap(),
                },
            )
            .unwrap();

            assert!(
                nat.len() <= MAX_SESSIONS,
                "admission must not grow the table past MAX_SESSIONS"
            );
            assert!(nat.contains_key(&key), "the new session was admitted");
        })
        .await
        .expect("admission test timed out");
    }

    /// Mock conn whose `read_packet` pends forever (keeping the session
    /// alive) and whose `write_packet` records payloads once `write_gate`
    /// opens — the session's FIFO drain and queue bound are observable
    /// through `writes`.
    struct RecordingConn {
        writes: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        write_gate: tokio::sync::watch::Receiver<bool>,
    }

    #[async_trait::async_trait]
    impl meow_common::ProxyPacketConn for RecordingConn {
        async fn read_packet(&self, _buf: &mut [u8]) -> meow_common::Result<(usize, SocketAddr)> {
            std::future::pending().await
        }
        async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> meow_common::Result<usize> {
            let mut gate = self.write_gate.clone();
            while !*gate.borrow_and_update() {
                if gate.changed().await.is_err() {
                    break;
                }
            }
            self.writes.lock().unwrap().push(buf.to_vec());
            Ok(buf.len())
        }
        fn local_addr(&self) -> meow_common::Result<SocketAddr> {
            Ok("127.0.0.1:0".parse().unwrap())
        }
        fn close(&self) -> meow_common::Result<()> {
            Ok(())
        }
    }

    /// `dial_udp` parks until `dial_gate` opens, then yields a
    /// [`RecordingConn`] — letting a test queue datagrams deterministically
    /// before any write can run.
    struct GatedRecordingProxy {
        dial_gate: tokio::sync::watch::Receiver<bool>,
        write_gate: tokio::sync::watch::Receiver<bool>,
        writes: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        health: meow_common::ProxyHealth,
    }

    #[async_trait::async_trait]
    impl meow_common::ProxyAdapter for GatedRecordingProxy {
        fn name(&self) -> &str {
            "gated-recording"
        }
        fn adapter_type(&self) -> meow_common::AdapterType {
            meow_common::AdapterType::Direct
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(
            &self,
            _metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
            Err(meow_common::MeowError::NotSupported("no tcp".into()))
        }
        async fn dial_udp(
            &self,
            _metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
            let mut gate = self.dial_gate.clone();
            while !*gate.borrow_and_update() {
                if gate.changed().await.is_err() {
                    break;
                }
            }
            Ok(Box::new(RecordingConn {
                writes: Arc::clone(&self.writes),
                write_gate: self.write_gate.clone(),
            }))
        }
        fn health(&self) -> &meow_common::ProxyHealth {
            &self.health
        }
    }

    impl meow_common::Proxy for GatedRecordingProxy {
        fn alive(&self) -> bool {
            true
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            true
        }
        fn last_delay(&self) -> u16 {
            0
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            0
        }
        fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
            Vec::new()
        }
    }

    /// Issue #515's core claims made observable: datagrams queued while the
    /// session dials are written in FIFO order, and a full 64-deep queue
    /// drops extras without killing the session.
    #[tokio::test]
    async fn session_queue_preserves_order_and_bounds() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (dial_open, dial_gate) = tokio::sync::watch::channel(false);
            let (write_open, write_gate) = tokio::sync::watch::channel(true);
            let writes = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
            let proxy = Arc::new(GatedRecordingProxy {
                dial_gate,
                write_gate,
                writes: Arc::clone(&writes),
                health: meow_common::ProxyHealth::new(),
            });
            let resolver = std::sync::Arc::new(meow_dns::Resolver::new(
                vec![],
                vec![],
                meow_common::DnsMode::Normal,
                meow_trie::DomainTrie::new(),
                false,
                true,
            ));
            let tunnel = meow_tunnel::Tunnel::new(resolver);
            let res = meow_config::rebuild_from_raw(&Default::default()).unwrap();
            let mut proxies = res.proxies;
            proxies.insert(
                "gated-recording".into(),
                Arc::clone(&proxy) as Arc<dyn meow_common::Proxy>,
            );
            tunnel.update_proxies(proxies, res.dialer_registry);
            tunnel.update_rules(vec![Box::new(meow_rules::final_rule::FinalRule::new(
                "gated-recording",
            ))]);

            let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let inner = Arc::clone(tunnel.inner());
            let mut nat: HashMap<SessionKey, Session> = HashMap::new();
            let client: SocketAddr = "127.0.0.1:40000".parse().unwrap();
            let inbound = Metadata::default();
            let dst: SocketAddr = "1.2.3.4:443".parse().unwrap();
            let key = SessionKey::Addr(dst);
            let packet = |payload: &[u8]| {
                let mut p: SmallVec<[u8; 1500]> = SmallVec::new();
                encode_udp_header(&mut p, &dst);
                p.extend_from_slice(payload);
                p
            };

            // Phase 1 — ordering: the dial is parked, so every datagram
            // queues; once released they must reach the conn in FIFO order.
            for payload in [b"p1".as_slice(), b"p2", b"p3"] {
                handle_client_datagram(
                    &inner,
                    &relay,
                    &mut nat,
                    &packet(payload),
                    client,
                    &inbound,
                )
                .unwrap();
            }
            assert!(nat.contains_key(&key));
            dial_open.send(true).unwrap();
            assert!(
                eventually(Duration::from_secs(2), || {
                    writes.lock().unwrap().len() == 3
                })
                .await,
                "queued datagrams never reached the conn"
            );
            assert_eq!(
                writes.lock().unwrap().as_slice(),
                &[b"p1".as_slice(), b"p2", b"p3"],
                "per-destination ordering must be preserved through establishment"
            );

            // Phase 2 — the bound: park the write path, refill the queue to
            // its full 64-datagram depth, then send extras that must drop.
            write_open.send(false).unwrap();
            handle_client_datagram(
                &inner,
                &relay,
                &mut nat,
                &packet(b"parked"),
                client,
                &inbound,
            )
            .unwrap();
            // Wait until the writer consumed "parked" into write_packet —
            // the queue is empty again at that point (capacity back to 64).
            assert!(
                eventually(Duration::from_secs(2), || {
                    nat.get(&key).unwrap().tx.capacity() == SESSION_QUEUE
                })
                .await,
                "writer never consumed the parked datagram"
            );
            for i in 0..SESSION_QUEUE {
                let idx = (i as u16).to_be_bytes();
                let payload = [b'q', idx[0], idx[1]];
                handle_client_datagram(
                    &inner,
                    &relay,
                    &mut nat,
                    &packet(&payload),
                    client,
                    &inbound,
                )
                .unwrap();
            }
            assert_eq!(
                nat.get(&key).unwrap().tx.capacity(),
                0,
                "queue must be full"
            );
            for _ in 0..5 {
                handle_client_datagram(&inner, &relay, &mut nat, &packet(b"x"), client, &inbound)
                    .unwrap();
            }
            write_open.send(true).unwrap();
            let want_total = 3 + 1 + SESSION_QUEUE;
            assert!(
                eventually(Duration::from_secs(2), || {
                    writes.lock().unwrap().len() == want_total
                })
                .await,
                "queue must drain exactly its capacity, extras dropped"
            );
            let recorded = writes.lock().unwrap();
            let last_idx = ((SESSION_QUEUE - 1) as u16).to_be_bytes();
            assert_eq!(recorded[3].as_slice(), b"parked");
            assert_eq!(recorded[4].as_slice(), b"q\x00\x00".as_slice());
            assert_eq!(
                recorded[4 + SESSION_QUEUE - 1].as_slice(),
                &[b'q', last_idx[0], last_idx[1]]
            );
            assert!(
                nat.contains_key(&key),
                "a full queue must not kill the session"
            );
        })
        .await
        .expect("queue ordering/bounds test timed out");
    }

    /// Issue #514/#515: evicting a session while its task is parked inside
    /// `dial_udp` must abort the task, not let the establishment complete
    /// and leak a detached conn.
    #[tokio::test]
    async fn evict_during_dial_aborts_the_task() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (dial_open, dial_gate) = tokio::sync::watch::channel(false);
            let (_write_open, write_gate) = tokio::sync::watch::channel(true);
            let proxy = Arc::new(GatedRecordingProxy {
                dial_gate,
                write_gate,
                writes: Arc::new(std::sync::Mutex::new(Vec::new())),
                health: meow_common::ProxyHealth::new(),
            });
            let resolver = std::sync::Arc::new(meow_dns::Resolver::new(
                vec![],
                vec![],
                meow_common::DnsMode::Normal,
                meow_trie::DomainTrie::new(),
                false,
                true,
            ));
            let tunnel = meow_tunnel::Tunnel::new(resolver);
            let res = meow_config::rebuild_from_raw(&Default::default()).unwrap();
            let mut proxies = res.proxies;
            proxies.insert(
                "gated-recording".into(),
                Arc::clone(&proxy) as Arc<dyn meow_common::Proxy>,
            );
            tunnel.update_proxies(proxies, res.dialer_registry);
            tunnel.update_rules(vec![Box::new(meow_rules::final_rule::FinalRule::new(
                "gated-recording",
            ))]);

            let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let inner = Arc::clone(tunnel.inner());
            let mut nat: HashMap<SessionKey, Session> = HashMap::new();
            let client: SocketAddr = "127.0.0.1:40000".parse().unwrap();
            let dst: SocketAddr = "1.2.3.4:443".parse().unwrap();
            let key = SessionKey::Addr(dst);
            let mut packet: SmallVec<[u8; 1500]> = SmallVec::new();
            encode_udp_header(&mut packet, &dst);
            packet.extend_from_slice(b"payload");

            handle_client_datagram(
                &inner,
                &relay,
                &mut nat,
                &packet,
                client,
                &Metadata::default(),
            )
            .unwrap();
            // Give the task a scheduling slot to reach the parked dial.
            tokio::task::yield_now().await;
            let session = nat.remove(&key).expect("session must exist");
            let handle = session.task.clone();
            drop(session);
            assert!(
                eventually(Duration::from_secs(2), || handle.is_finished()).await,
                "evicting mid-dial must abort the session task"
            );
            // Releasing the dial gate afterwards must not resurrect anything.
            dial_open.send(true).unwrap();
        })
        .await
        .expect("mid-dial eviction test timed out");
    }

    /// Issue #695: an outbound-session flush ends a live SOCKS5 UDP session
    /// — its socket may predate the new outbound binding — and the client's
    /// next datagram to the same destination redials.
    #[tokio::test]
    async fn outbound_flush_ends_the_session_and_the_next_datagram_redials() {
        pending_write_ends_and_redials(Stop::Flush).await;
    }

    #[tokio::test]
    async fn flush_cancels_socks_udp_during_dns_resolution() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let resolver = Arc::new(meow_dns::Resolver::new(
                vec![dns.local_addr().unwrap()],
                vec![],
                meow_common::DnsMode::Normal,
                meow_trie::DomainTrie::new(),
                false,
                true,
            ));
            let tunnel = Tunnel::new(resolver);
            // A reached IP rule keeps DNS pending inside establishment.
            tunnel.update_rules(vec![
                Box::new(IpCidrRule::new("203.0.113.0/24", "DIRECT", false, false).unwrap()),
                Box::new(FinalRule::new("DIRECT")),
            ]);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut control = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (accepted, peer) = listener.accept().await.unwrap();
            let worker = tunnel.clone();
            let association = tokio::spawn(async move {
                handle_udp_associate(&worker, accepted, peer, None, 0, &Metadata::default(), None)
                    .await
                    .unwrap();
            });
            let mut reply = [0; 10];
            control.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply[..4], &[5, 0, 0, 1]);
            let relay = SocketAddr::from((
                [reply[4], reply[5], reply[6], reply[7]],
                u16::from_be_bytes([reply[8], reply[9]]),
            ));
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let name = b"pending.fixture.test";
            let mut packet = vec![0, 0, 0, ATYP_DOMAIN, name.len() as u8];
            packet.extend_from_slice(name);
            packet.extend_from_slice(&[0x1f, 0x90, 7]);
            client.send_to(&packet, relay).await.unwrap();
            dns.recv_from(&mut [0; 512]).await.unwrap();

            assert_eq!(tunnel.close_all_udp_sessions(), 1);
            assert!(
                eventually(Duration::from_millis(200), || tunnel
                    .close_all_udp_sessions()
                    == 0)
                .await,
                "the session retained its flush watch while DNS stayed blocked"
            );
            drop(control);
            association.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn reply_reader_exit_during_pending_write_redials() {
        pending_write_ends_and_redials(Stop::ReaderExit).await;
    }

    #[tokio::test]
    async fn short_udp_write_ends_session_without_retry() {
        pending_write_ends_and_redials(Stop::ShortWrite).await;
    }

    enum Stop {
        Flush,
        ReaderExit,
        ShortWrite,
    }

    async fn pending_write_ends_and_redials(stop: Stop) {
        tokio::time::timeout(Duration::from_secs(5), async {
            let proxy = Arc::new(ParkedUdpProxy {
                gates: Arc::default(),
                dials: std::sync::atomic::AtomicUsize::new(0),
                health: meow_common::ProxyHealth::new(),
            });
            let resolver = std::sync::Arc::new(meow_dns::Resolver::new(
                vec![],
                vec![],
                meow_common::DnsMode::Normal,
                meow_trie::DomainTrie::new(),
                false,
                true,
            ));
            let tunnel = meow_tunnel::Tunnel::new(resolver);
            let res = meow_config::rebuild_from_raw(&Default::default()).unwrap();
            let mut proxies = res.proxies;
            proxies.insert(
                "parked-udp".into(),
                Arc::clone(&proxy) as Arc<dyn meow_common::Proxy>,
            );
            tunnel.update_proxies(proxies, res.dialer_registry);
            tunnel.update_rules(vec![Box::new(meow_rules::final_rule::FinalRule::new(
                "parked-udp",
            ))]);

            let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let inner = Arc::clone(tunnel.inner());
            let mut nat: HashMap<SessionKey, Session> = HashMap::new();
            let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let client = client_socket.local_addr().unwrap();
            let inbound = Metadata::default();
            let dst: SocketAddr = "203.0.113.10:5353".parse().unwrap();
            let key = SessionKey::Addr(dst);
            let mut packet: SmallVec<[u8; 1500]> = SmallVec::new();
            encode_udp_header(&mut packet, &dst);
            packet.extend_from_slice(b"payload");

            handle_client_datagram(&inner, &relay, &mut nat, &packet, client, &inbound).unwrap();
            assert!(
                eventually(Duration::from_secs(2), || {
                    proxy.dials.load(Ordering::Relaxed) == 1
                })
                .await,
                "session task never dialed"
            );
            let dead = Arc::clone(&nat[&key].dead);
            assert!(!dead.load(Ordering::Relaxed), "a parked session stays up");

            proxy.gates.reading.notified().await;
            proxy.gates.writing.notified().await;
            proxy.gates.complete_write.notify_one();
            handle_client_datagram(&inner, &relay, &mut nat, &packet, client, &inbound).unwrap();
            proxy.gates.writing.notified().await;
            assert_eq!(
                proxy.gates.reads.load(Ordering::Relaxed),
                1,
                "a write must not restart the partial read"
            );
            proxy.gates.complete_reply.notify_one();
            let mut reply = [0; 32];
            let n = client_socket.recv(&mut reply).await.unwrap();
            assert_eq!(&reply[10..n], b"ab");
            proxy.gates.reading.notified().await;
            match stop {
                Stop::Flush => assert_eq!(tunnel.close_all_udp_sessions(), 1, "the session's flow"),
                Stop::ReaderExit => proxy.gates.reader_exit.notify_one(),
                Stop::ShortWrite => proxy.gates.short_write.notify_one(),
            }
            assert!(
                eventually(Duration::from_secs(2), || dead.load(Ordering::Relaxed)).await,
                "the pending write must not keep the session alive"
            );
            assert_eq!(proxy.gates.writes.load(Ordering::Relaxed), 2);

            handle_client_datagram(&inner, &relay, &mut nat, &packet, client, &inbound).unwrap();
            assert!(
                eventually(Duration::from_secs(2), || {
                    proxy.dials.load(Ordering::Relaxed) == 2
                })
                .await,
                "the next datagram must redial"
            );
            assert!(!Arc::ptr_eq(&nat[&key].dead, &dead));
        })
        .await
        .expect("session termination test timed out");
    }

    #[test]
    fn prepend_udp_headers_match_wire_layout() {
        let mut headroom = [0xAAu8; MAX_UDP_HEADER];
        let v4: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let n4 = prepend_udp_header(&mut headroom, &v4);
        assert_eq!(n4, 10);
        let (ip, host, port, off) = parse_udp_request(&headroom[MAX_UDP_HEADER - n4..]).unwrap();
        assert_eq!((ip, host, port, off), (Some(v4.ip()), "", 5353, 10));

        let v6: SocketAddr = "[::1]:8443".parse().unwrap();
        let n6 = prepend_udp_header(&mut headroom, &v6);
        assert_eq!(n6, 22);
        let (ip, host, port, off) = parse_udp_request(&headroom[MAX_UDP_HEADER - n6..]).unwrap();
        assert_eq!((ip, host, port, off), (Some(v6.ip()), "", 8443, 22));

        let nd = prepend_udp_domain_header(&mut headroom, "example.com", 443);
        assert_eq!(nd, 7 + "example.com".len());
        let (ip, host, port, off) = parse_udp_request(&headroom[MAX_UDP_HEADER - nd..]).unwrap();
        assert_eq!((ip, host, port, off), (None, "example.com", 443, nd));
    }
}
