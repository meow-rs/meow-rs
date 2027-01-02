//! The single-threaded actor: endpoint socket, peer table, smoltcp
//! interface, lazy listen pool, inner-UDP flow table — all owned by one
//! current-thread runtime so no lock ever crosses a smoltcp or `Tunn`
//! boundary.
//!
//! Loop order mirrors the outbound pump (`meow-proxy/src/wireguard/
//! pump.rs`) with the directions reversed:
//!
//! 1. `drain_wire` — pull up to [`WIRE_DRAIN_BUDGET`] datagrams off the
//!    endpoint, run them through the [`PeerTable`] (verify → dispatch →
//!    authenticate → roam), and sink `Action::Inner` packets: TCP feeds
//!    `device.rx_queue`, UDP feeds the flow table.
//! 2. `service_tcp` — conn↔socket plumbing for established flows (the
//!    pump's `service_sockets` shape, minus dial-pending, plus the
//!    Established→route-task handoff).
//! 3. `iface.poll` — smoltcp consumes the rx queue (SYNs accept,
//!    segments deliver, emits go to `device.tx_queue`), looped via
//!    [`poll_burst`] as the bounded-budget backstop (smoltcp 0.13
//!    drains socket egress inside one poll already; the burst bounds
//!    a permanently-progressing pass).
//! 4. `post_poll` — sweep listen-pool entries whose socket left
//!    `State::Listen` (errata E5: only `Listen` sockets are pool
//!    occupants) and register fresh flow sockets, resolving each
//!    socket's owning peer from the `pending_syn` tuple its SYN
//!    recorded at feed time; then reap ownerless `Closed` sockets.
//! 5. `drain_device_tx` — every emitted packet's 4-tuple maps back to
//!    the flow it belongs to, hence to the peer that owns the session
//!    it encrypts under (a stray RST the demux never matched takes the
//!    `rst_hint` its trigger recorded).
//! 6. timer pass — [`RateLimiter::reset_count`] every tick (errata E1:
//!    the limiter's own debounce decides), per-peer `update_timers`,
//!    UDP-flow liveness sweep.
//! 7. `flush_outbox` — nonblocking sends; a full socket backs off to
//!    the next pass rather than stalling the loop.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use meow_common::{ConnType, Metadata, Network};
use meow_tunnel::TunnelInner;
use meow_wgstack::{
    alloc_tcp_buffers, enlarge_recv_buffer, enlarge_send_buffer, reset_scratch, BridgedEndpoint,
    ChannelDevice, HighResTimer, SparseSocketBuf, StreamEvent, TcpBufBudget, TcpIo, TcpTxPacer,
    TcpTxPacerConfig, WgStream, POLL_BURST, POLL_TX_BYTES_BUDGET, TCP_READ_QUEUE, TCP_SOCKET_BUF,
    TCP_WRITE_QUEUE, TX_DRAIN_BUDGET, WG_TIMER_INTERVAL, WIRE_DRAIN_BUDGET,
};
use meow_wireguard::{
    CryptoJob, CryptoPool, SessionHandle, TunnResult, TxCryptoJob, DATA_OVERHEAD_SZ,
    DATA_PAYLOAD_OFF,
};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketSet};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpCidr, IpEndpoint, IpListenEndpoint};
use tokio::sync::mpsc;
use tracing::{debug, info, trace, warn};

use super::demux::{Action, PeerTable, Verdict};
use super::inner_udp::{self, UdpFlow, UdpFlowKey};
use crate::sniffer::SnifferRuntime;
use crate::stream_sniff::sniff_first_payload;
use crate::wireguard::WireGuardListener;

/// The lazy listen pool's bound: one placeholder socket per
/// (peer, dport) pair in demand, at most this many. Eviction only ever
/// removes sockets still in `State::Listen` (errata E5 — a socket that
/// already transitioned is a flow, not a pool member).
const LISTEN_POOL_CAP: usize = 64;

/// Upper bound on peer-attribution entries retained in `rst_hint` while
/// multi-pass bursts keep `rx_hold` or `tx_queue` non-empty — prevents an
/// authenticated peer spraying random stray 4-tuples during a sustained
/// download from growing `rst_hint` without bound.
const RST_HINT_CAP: usize = 4096;

/// Bytes drained per `socket.recv` call — the pump's 64 KiB chunk: a
/// hot flow costs a quarter of the `recv`/`try_send` rounds 16 KiB
/// items needed, and a `TCP_READ_QUEUE` of them covers the 4 MiB rx
/// window without one socket monopolising a service pass.
const TCP_READ_CHUNK: usize = 65536;

/// Bounded `st.out` staging depth under `TcpTxPacer` (`4 * 64 KiB = 256 KiB`),
/// keeping `write_rx` channel backpressure coupled to the relay task instead
/// of hoarding `TCP_WRITE_QUEUE` slabs inside the actor.
const TCP_PACED_OUT_PREFETCH: usize = 4;

/// Per-flow round-robin turn quantum (`32 KiB`, ~24 inner TCP segments = one
/// `<= 32`-segment Linux `UDP_SEGMENT` GSO super-datagram) when multiple flows
/// on the same WireGuard peer compete for its shared TX pacing budget.
const PEER_RR_QUANTUM: usize = 32 * 1024;
/// Minimum leftover peer budget required before splitting a pass across an
/// additional flow (`8 KiB`), avoiding 1-2 segment tail crumbs.
const PEER_RR_MIN_REMAINDER: usize = 8 * 1024;
/// Per-flow `SO_RCVBUF` headroom reserved on a shared peer pacer when `>= 2`
/// flows are concurrently active on that peer (`2 KiB/flow`, capped at `32 KiB`),
/// bounding `< 2.5 ms` multi-flow standing flight to `160 KiB` (`5 * 32 KiB`
/// GSO trains) so concurrent ACKs and tail segments stay well inside stock
/// `208 KiB` (`sk_rcvbuf = 425,984 B`) peer UDP receive queues.
const PEER_MULTI_FLOW_RESERVE_STEP: usize = 2048;
const PEER_MULTI_FLOW_RESERVE_MAX: usize = 32 * 1024;

#[inline]
const fn peer_multi_flow_reserve(active_flows: usize) -> usize {
    if active_flows <= 1 {
        0
    } else {
        let raw = active_flows.saturating_mul(PEER_MULTI_FLOW_RESERVE_STEP);
        if raw > PEER_MULTI_FLOW_RESERVE_MAX {
            PEER_MULTI_FLOW_RESERVE_MAX
        } else {
            raw
        }
    }
}

#[derive(Clone, Copy, Default)]
struct PeerTxScratch {
    send_queue: usize,
    active_flows: usize,
    wants_tx: usize,
    budget: usize,
    injected: usize,
    aborted_mid_pass: usize,
    has_demoted: bool,
}

#[inline]
fn flow_wants_tx_data(st: &TcpFlow, sock: &tcp::Socket<'_>) -> bool {
    (matches!(st.out.front(), Some(TcpIo::Data(b)) if !b.is_empty()) || !st.write_rx.is_empty())
        && (!st.spawned || sock.may_send())
        && sock.can_send()
}

/// Once a socket's owning route task is gone on both channel halves the
/// flow has no consumer left. `conn_gone` can never enqueue `Close`
/// once `graceful_close` holds — the FIN is already out and
/// `TcpIo::Close` is deliberately suppressed so the peer's tail bytes
/// survive — and a peer that never closes back pins the socket forever:
/// smoltcp has no FinWait-2 timeout and `discard_socket_rx` keeps the
/// receive window open, so the peer's stream keeps arriving to
/// /dev/null. The grace covers the real teardown (FIN handshake, `out`
/// flush at socket pace); a peer still open past it was never going to
/// close.
const TCP_ORPHAN_GRACE: Duration = Duration::from_secs(2);

/// Per-pass livelock bound on `service`'s RX-flood `drain_wire` loop —
/// the pump's `RX_PASS_CAP` twin: the drain's everyday exit is a short
/// batch reporting the endpoint quiet; the cap only guarantees the pass
/// eventually reaches the TCP-service/poll/TX halves.
const RX_PASS_CAP: usize = 8 * WIRE_DRAIN_BUDGET;

/// D3 — the longest any synchronous stretch may run without servicing
/// the wire-RX bridge channel. Once the channel is full the bridge
/// parks and arrivals pile into `SO_RCVBUF`: ~8 MiB (macOS) ÷ ~1.5 GB/s
/// loopback wire rate ≈ 5 ms of slack; half a millisecond keeps ~10×
/// margin. Every long loop — socket service, inject, poll burst,
/// outbox flush — calls [`WgActor::rx_heartbeat`] between iterations;
/// the check itself is one `Instant::now`.
const RX_SERVICE_INTERVAL: Duration = Duration::from_micros(500);

/// Idle `select!` sleep when smoltcp reports no `poll_delay` — the
/// pump's own fallback (its comment in `sleep_duration` explains why
/// nothing else needs to wake us).
const IDLE_SLEEP: Duration = Duration::from_millis(50);

/// Bounded inject queue (UDP reply packets built by flow tasks back to
/// the actor). Full → the flow drops its reply (UDP drop semantics).
const INJECT_QUEUE: usize = 256;

/// Wire outbox bound — on sustained `WouldBlock` (endpoint send buffer
/// full) the queue drops the *oldest* pending datagram rather than
/// growing without limit: the same lossy-tail semantics UDP tolerates,
/// bounded per §10.2's "no unbounded queue" posture.
///
/// Sizing must cover one service pass's worst-case production, not just
/// a send-side backlog: `drain_device_tx` encapsulates every inner
/// packet smoltcp egressed this pass *before* `flush_outbox` runs, and a
/// single saturated TCP flow egresses up to its whole advertised window
/// — `TCP_SOCKET_BUF / ~1400` datagrams (~3 000 at 4 MiB). `1024` dropped
/// the tail of every two-flow 768 KiB+ burst onto the inner TCP as a
/// hole, which smoltcp's ≥1 s RTO floor turned into multi-second stalls
/// (measured: macOS loopback two-flow collapse to ~0–30 KB/s). 4× the
/// full-window burst covers a handful of saturated flows per pass while
/// staying a hard bound (~18 MB of staged datagrams at 4 MiB).
const OUTBOX_CAP: usize = 4 * TCP_SOCKET_BUF / 1400;

/// Data-path outbox admission bound — [`OUTBOX_CAP`] minus the inject
/// queue's headroom, so handshake/cookie/RST traffic always fits and
/// the drop-oldest bound never engages. `drain_device_tx` stops pulling
/// `tx_queue` here instead: the residue stays FIFO-queued inside the
/// device, `transmit` reports `EgressError::Exhausted`, and the inner
/// socket's own window does the pacing — backpressure, not a
/// manufactured hole (a dropped wire datagram is an unrecoverable
/// inner-TCP hole for ≥1 RTO; drop-oldest re-drops hole-filling
/// retransmits too, which is how a seeded loss turned permanent).
/// Inject traffic deliberately bypasses this gate: handshakes, cookies
/// and RST hints are peer-initiated crypto state — nothing upstream
/// paces them, so backpressure cannot substitute for the [`INJECT_QUEUE`]
/// headroom reserved out of `OUTBOX_CAP` for exactly that burst.
const OUTBOX_DATA_CAP: usize = OUTBOX_CAP - INJECT_QUEUE;

/// Retained crypto-scratch buffers. Demand is a handful of live dsts
/// between `flush_outbox` passes, so the cap only bounds the memory a
/// send-side burst leaves behind — past it the Vecs free, exactly what
/// happened to them pre-pool.
const SCRATCH_POOL_CAP: usize = 128;

/// Cap on `ChannelDevice::rx_hold` packets and bytes so a peer flooding small
/// packets cannot grow `rx_hold` without bound.
const RX_HOLD_CAP_PACKETS: usize = 8192;
const RX_HOLD_CAP_BYTES: usize = 32 * 1024 * 1024;

/// Maximum entries in `pending_syn` so a peer spraying distinct SYNs while
/// `rx_hold` is non-empty cannot grow `pending_syn` unboundedly.
const PENDING_SYN_CAP: usize = 4096;

/// Maximum time an accepted `SynReceived` socket may wait for the client's
/// final `ACK` before being aborted and reclaimed.
const TCP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Idle TTL for unused `State::Listen` placeholders in `listen_pool`, so a
/// peer spraying malformed or unanswered SYNs cannot pin `tcp_buf_budget`
/// permanently.
const LISTEN_POOL_IDLE_TTL: Duration = Duration::from_secs(30);

/// Original-direction inner TCP tuple — `(client_ip, client_port,
/// target_ip, target_port)` as the peer wrote it. Reply packets reverse
/// it back to this key, so one map serves both directions.
type InnerTuple = (IpAddr, u16, IpAddr, u16);

/// One pool entry: the `State::Listen` placeholders parked on a
/// `(peer_slot, dport)` key. A smoltcp listener has no accept queue —
/// it takes exactly one SYN and leaves `Listen` — so a same-batch
/// burst of N same-dport SYNs needs N sockets or the tail draws RSTs.
/// The requesting peer is part of the key so bursts from different
/// peers each get their own placeholders (flow ownership itself comes
/// from `pending_syn`, not from the socket that happened to accept).
struct ListenEntry {
    handles: Vec<smoltcp::iface::SocketHandle>,
    /// The first placeholder's creation time — the eviction ordering
    /// key; handles added to the same entry later ride its age.
    created: Instant,
}

/// Actor-side state of one inner TCP connection — the pump's `TcpState`
/// minus dial-pending, plus the pre-Established channel parking.
struct TcpFlow {
    slot: usize,
    /// The flow's tuple key (client→target direction) — removed from
    /// `tcp_by_tuple` when the socket dies.
    key: InnerTuple,
    read_tx: mpsc::Sender<StreamEvent>,
    /// Held until the route task spawns at `Established` — a
    /// SYN-flood'd socket that never completes costs two dead channels,
    /// never a routed task.
    read_rx: Option<mpsc::Receiver<StreamEvent>>,
    write_tx: Option<mpsc::Sender<TcpIo>>,
    write_rx: mpsc::Receiver<TcpIo>,
    out: VecDeque<TcpIo>,
    pending_read: VecDeque<StreamEvent>,
    tx_pacer: TcpTxPacer,
    /// Bytes of `socket.send_queue()` currently accounted in the owning peer's
    /// shared `PeerState.tx_pacer` (discounted if the socket aborts/resets).
    peer_accounted_sq: usize,
    eof_sent: bool,
    graceful_close: bool,
    spawned: bool,
    rr_demote: bool,
    /// When this accepted `SynReceived` flow was registered — bounds how long
    /// an incomplete 3-way handshake may occupy `max_connections` and buffer
    /// budget (`TCP_HANDSHAKE_TIMEOUT`).
    created: Instant,
    /// Armed when both conn channel halves report the route task gone;
    /// the [`TCP_ORPHAN_GRACE`] deadline after which the socket is
    /// aborted regardless of `graceful_close` — the bound that keeps a
    /// peer that never closes back from pinning the socket forever.
    dead_since: Option<Instant>,
}

/// Parsed inner-packet view used by the demux→stack bridge.
struct InnerView<'a> {
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
    l4: &'a [u8],
}

struct TcpView {
    sport: u16,
    dport: u16,
    syn: bool,
    ack: bool,
    rst: bool,
}

pub(super) struct WgActor {
    name: String,
    /// The unconnected listen socket behind a [`BridgedEndpoint`]'s
    /// dedicated RX/TX tasks: kernel I/O runs on socket readiness, off
    /// the service pass. Every channel datagram carries its real
    /// source — the demux's peer key.
    endpoint: BridgedEndpoint,
    bound_port: u16,
    table: PeerTable,
    device: ChannelDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    /// Recycled dst buffers for the `Tunn` calls — replaces the single
    /// fixed `work` scratch: a produced wire datagram keeps its buffer
    /// for `outbox` (`truncate` + move, no copy) and `flush_outbox`
    /// returns spent buffers here. Bounded by [`SCRATCH_POOL_CAP`]
    /// (plus whatever the outbox holds in flight).
    scratch_pool: VecDeque<Vec<u8>>,
    /// The size a checked-out scratch is reset to (`mtu + 256`, the old
    /// fixed `work` buffer's size).
    scratch_len: usize,
    recv_buf: Vec<u8>,
    /// PATCH(18): the batch drain's receive slots — the pump's
    /// `rx_slots` shape: [`WIRE_DRAIN_BUDGET`] independent
    /// `mtu + 256`-byte buffers so a DATA packet's datagram can move
    /// into the crypto pool (and onward into `rx_queue` as `Bytes`)
    /// without ever copying the payload. Unlike the pump's
    /// capacity-only slots these stay fully sized — the listener's
    /// unconnected socket reads each datagram with
    /// `try_recv_from(&mut [u8])`, which needs the whole slice.
    rx_slots: Vec<Vec<u8>>,
    outbox: VecDeque<(SocketAddr, Vec<u8>)>,
    /// Reusable batch staging queue for `flush_outbox` (eliminates per-pass alloc).
    staged: VecDeque<(SocketAddr, Vec<u8>)>,
    /// Reusable handle iteration scratch for `service_tcp` / `drain_tcp_rx`.
    tcp_order: Vec<smoltcp::iface::SocketHandle>,
    /// Persistent round-robin ring of live TCP handles so concurrent flows on
    /// the same peer share `PeerState.tx_pacer` budget without starvation.
    tcp_rr: VecDeque<smoltcp::iface::SocketHandle>,
    /// Reusable per-peer TX pacing tally scratch (indexed by peer slot).
    peer_tx_scratch: Vec<PeerTxScratch>,

    tcp: HashMap<smoltcp::iface::SocketHandle, TcpFlow>,
    tcp_buf_budget: TcpBufBudget,
    /// Demand-paged OS VM backings for live TCP sockets (including listen-pool
    /// placeholders).
    ///
    /// SAFETY: MUST stay declared after `sockets` so Rust drops every
    /// `smoltcp::socket::tcp::Socket<'static>` before unmapping its slices.
    tcp_bufs: HashMap<smoltcp::iface::SocketHandle, SparseSocketBuf>,
    tcp_by_tuple: HashMap<InnerTuple, smoltcp::iface::SocketHandle>,
    /// ≥ one `State::Listen` placeholder per demanded `(peer_slot,
    /// dport)` — an entry holds one handle per in-flight same-dport
    /// SYN in the batch (smoltcp listeners have no accept queue). A
    /// listener carries no per-peer state — `accepts()` matches port
    /// only — so the flow's real owner is recovered from
    /// `pending_syn`, never from which placeholder took the SYN.
    listen_pool: HashMap<(usize, u16), ListenEntry>,
    /// Mirror of `listen_pool`'s socket handles, kept in lockstep at
    /// every pool insert/remove — the orphan reaper's ownership check
    /// is O(1) instead of a values() scan.
    listen_pool_handles: HashSet<smoltcp::iface::SocketHandle>,
    /// First-fed-wins `tuple → peer slot` for every unclaimed SYN
    /// pushed to smoltcp this pass: `post_poll` looks the accepted
    /// socket's tuple up here to learn the real owning peer (same-dport
    /// SYNs from two peers in one batch can't be told apart by which
    /// listener accepted them). Cleared at the end of `post_poll` —
    /// smoltcp accepts queued SYNs in receive order, so the earliest
    /// recorded SYN is the one a listener took.
    pending_syn: HashMap<InnerTuple, usize>,
    /// Reversed-tuple → peer slot for emitted RSTs the demux didn't
    /// match (refused SYNs, strays). Populated at feed time, drained
    /// with `tx_queue`, cleared each pass — the emission is same-poll.
    rst_hint: HashMap<InnerTuple, usize>,
    /// `Closed` sockets awaiting removal — deferred one pass so a
    /// queued RST (a cap-gate abort's refusal, or a conn-dead
    /// `TcpIo::Close` abort) dispatches before the socket leaves the
    /// set (removing it at abort time would silently eat the reset).
    pending_close: Vec<smoltcp::iface::SocketHandle>,
    /// Flows torn down but whose socket is still deferred in
    /// `pending_close` — `handle → (slot, tuple)` so the abort's RST
    /// emitted on the deferred pass still routes to the owning peer
    /// (`route_tx_packet` consults this once `self.tcp` no longer
    /// holds the flow) and the tuple entry dies with the socket.
    tcp_dying: HashMap<smoltcp::iface::SocketHandle, (usize, InnerTuple)>,
    /// Handles whose `tcp_dying`/`tcp_by_tuple` entries die on the
    /// *next* reap pass — a conn aborted in this pass has its RST
    /// emitted by this pass's `iface.poll`, but `drain_device_tx` only
    /// routes it after `reap_orphaned_sockets` has run; erasing the
    /// tables at removal time would strand that RST unroutable. One
    /// deferred pass covers the drain window.
    dead_dying: Vec<smoltcp::iface::SocketHandle>,
    /// Tuples whose SYN demanded (and got) a listener since the last
    /// `post_poll` — the in-flight half of the connection cap so a
    /// same-batch burst can't overshoot; deduped by tuple so a
    /// retransmitted SYN can't double-count.
    in_flight_syns: HashSet<InnerTuple>,

    udp_flows: HashMap<UdpFlowKey, UdpFlow>,
    udp_enabled: bool,
    udp_timeout: Duration,
    /// Stamp of the last `drain_wire_flood` — the RX-service heartbeat
    /// ([`RX_SERVICE_INTERVAL`]): every long synchronous loop checks it
    /// so the bridge channel is serviced at a bounded interval no
    /// matter how expensive one pass's socket/stack work becomes.
    rx_last_service: Instant,
    inner_mtu: usize,
    max_connections: usize,
    last_timer: Instant,
    last_stats: Instant,
    shutdown_rx: mpsc::Receiver<()>,
    /// Flow → actor work-available signal, shared by every routed
    /// stream. `Notify` pulse-merges: nudges while the actor is mid-pass
    /// collapse to one stored permit — the same "one pending wake" the
    /// capacity-1 mpsc approximated.
    wake: Arc<tokio::sync::Notify>,
    inject_rx: mpsc::Receiver<(usize, Bytes)>,
    inject_tx: mpsc::Sender<(usize, Bytes)>,

    inner: Arc<TunnelInner>,
    sniffer: Option<Arc<SnifferRuntime>>,
    /// Shared `proxy:`/`rule:` override stamped onto inner TCP/UDP
    /// metadata (Arc bump per flow/task).
    route_override: Option<Arc<meow_common::InboundRouteOverride>>,
    client_acl: Option<Arc<meow_common::LanAcl>>,
    main_rt: tokio::runtime::Handle,
}

impl WgActor {
    /// Build the actor inside its thread: the smoltcp `Interface` is
    /// AnyIP (arbitrary inner destinations reach our lazy listeners —
    /// errata E2 requires both `set_any_ip(true)` *and* a route whose
    /// gateway is an interface-owned address, or ingress packets are
    /// dropped as unroutable before socket demux).
    pub fn new(
        listener: WireGuardListener,
        std_sock: std::net::UdpSocket,
        shutdown_rx: mpsc::Receiver<()>,
        main_rt: tokio::runtime::Handle,
    ) -> io::Result<Self> {
        let WireGuardListener {
            tunnel,
            cfg,
            name,
            max_connections,
            sniffer,
            route_override,
            client_acl,
        } = listener;

        let table = PeerTable::new(&cfg).map_err(io::Error::other)?;

        // MTU math per the spec's MTU contract: the configured value
        // is the *outer* wire MTU; the inner stack gets `mtu - 64`
        // (WireGuard + UDP + IP overhead), floor 576.
        let mtu = usize::from(cfg.mtu);
        let inner_mtu = mtu.saturating_sub(64).max(576);

        let endpoint = tokio::net::UdpSocket::from_std(std_sock)?;
        enlarge_recv_buffer(&endpoint);
        // Symmetric: a `poll_burst` pass can stage MiBs of wire-bound
        // datagrams, flushed to the kernel as `WIRE_DRAIN_BUDGET`-sized
        // batches back to back — the platform default `SO_SNDBUF`
        // (9 KiB on macOS) drops the tail of every burst on ENOBUFS.
        enlarge_send_buffer(&endpoint);
        let bound_port = endpoint.local_addr()?.port();
        // Ensure `scratch_len` and `BridgedEndpoint` RX slots cover both
        // `inner_mtu` and jumbo `mtu` (up to 9000 + headroom).
        let scratch_len = inner_mtu.max(mtu) + 256;
        let endpoint = BridgedEndpoint::unconnected_with_slot(endpoint, scratch_len);

        // AnyIP needs a route resolving to an interface-owned address —
        // both the v4 and v6 defaults point at the interface's own IPs,
        // which is what makes "gateway owned by the interface" hold.
        let mut device =
            ChannelDevice::new_capped(inner_mtu, RX_HOLD_CAP_PACKETS, RX_HOLD_CAP_BYTES);
        let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
        iface_cfg.random_seed = rand::random();
        let mut iface = Interface::new(iface_cfg, &mut device, SmolInstant::now());
        let any_v4 = smoltcp::wire::Ipv4Address::new(0, 0, 0, 1);
        let any_v6 = smoltcp::wire::Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(any_v4.into(), 32));
            let _ = addrs.push(IpCidr::new(any_v6.into(), 128));
        });
        iface
            .routes_mut()
            .add_default_ipv4_route(any_v4)
            .map_err(|e| io::Error::other(format!("smoltcp v4 route: {e}")))?;
        iface
            .routes_mut()
            .add_default_ipv6_route(any_v6)
            .map_err(|e| io::Error::other(format!("smoltcp v6 route: {e}")))?;
        iface.set_any_ip(true);

        let wake = Arc::new(tokio::sync::Notify::new());
        let (inject_tx, inject_rx) = mpsc::channel(INJECT_QUEUE);

        let num_peers = table.peers().len();
        Ok(Self {
            bound_port,
            table,
            device,
            iface,
            sockets: SocketSet::new(vec![]),
            scratch_pool: VecDeque::new(),
            scratch_len,
            recv_buf: vec![0u8; scratch_len],
            rx_slots: (0..WIRE_DRAIN_BUDGET)
                .map(|_| vec![0u8; scratch_len])
                .collect(),
            outbox: VecDeque::new(),
            staged: VecDeque::new(),
            tcp_order: Vec::new(),
            tcp_rr: VecDeque::new(),
            peer_tx_scratch: vec![PeerTxScratch::default(); num_peers],
            tcp: HashMap::new(),
            tcp_buf_budget: TcpBufBudget::new(TCP_SOCKET_BUF),
            tcp_bufs: HashMap::new(),
            tcp_by_tuple: HashMap::new(),
            listen_pool: HashMap::new(),
            listen_pool_handles: HashSet::new(),
            pending_syn: HashMap::new(),
            rst_hint: HashMap::new(),
            pending_close: Vec::new(),
            tcp_dying: HashMap::new(),
            dead_dying: Vec::new(),
            in_flight_syns: HashSet::new(),
            udp_flows: HashMap::new(),
            udp_enabled: cfg.udp,
            udp_timeout: cfg.udp_timeout,
            rx_last_service: Instant::now(),
            inner_mtu,
            max_connections,
            last_timer: Instant::now(),
            last_stats: Instant::now(),
            shutdown_rx,
            wake,
            inject_rx,
            inject_tx,
            inner: Arc::clone(tunnel.inner()),
            sniffer,
            route_override,
            client_acl,
            main_rt,
            name,
            endpoint,
        })
    }

    // ── main loop ────────────────────────────────────────────────────

    pub async fn run(mut self) {
        info!(
            "wireguard listener '{}': bound :{} ({} peers, inner mtu {})",
            self.name,
            self.bound_port,
            self.table.peers().len(),
            self.inner_mtu
        );
        let mut timer = HighResTimer::new();
        loop {
            self.service();

            let (delay, use_high_res) = self.next_delay_with_mode();
            tokio::select! {
                biased;
                _ = self.shutdown_rx.recv() => break,
                r = self.endpoint.recv_from(&mut self.recv_buf) => {
                    match r {
                        Ok((n, src)) => {
                            self.demux_one(src, n);
                            // Opportunistic batch drain: a burst usually
                            // arrives together — squeeze what's already
                            // queued through the demux before the next
                            // service pass instead of paying one select
                            // cycle per datagram. Same `try_recv_from`
                            // loop `service()` opens with, same budget.
                            self.drain_wire();
                        }
                        Err(e) => {
                            // `recv_from` now reads the RX bridge's
                            // channel — an error is a closed channel,
                            // which happens only when the RX task has
                            // exited (dead socket): terminal, and
                            // retrying would just spin at 10 Hz forever
                            // on a wire that cannot revive.
                            warn!("wireguard {}: endpoint dead ({e}), actor stopped", self.name);
                            break;
                        }
                    }
                }
                item = self.inject_rx.recv() => {
                    if let Some((slot, pkt)) = item {
                        self.handle_inject(slot, &pkt);
                    }
                    // None ⇒ all flow tasks gone — keep looping.
                }
                _ = self.wake.notified() => {}
                _ = async {
                    if delay.is_zero() {
                        tokio::task::yield_now().await;
                    } else if use_high_res {
                        timer.sleep(delay).await;
                    } else {
                        tokio::time::sleep(delay).await;
                    }
                } => {}
            }
        }
        debug!("wireguard listener '{}': actor stopped", self.name);
    }

    /// Periodic socket/queue state dump mirroring the pump's C1 gate —
    /// the responder-side observability surface: device queue depths,
    /// outbox backlog, `poll_delay`, and each TCP socket's buffers.
    fn dump_stats(&mut self) {
        if self.last_stats.elapsed() < Duration::from_secs(2) {
            return;
        }
        self.last_stats = Instant::now();
        let poll_delay = self.iface.poll_delay(SmolInstant::now(), &self.sockets);
        debug!(
            "wireguard {}: C1 gate outbox={} txq_len={} rx_hold={} rx_queue={} \
             poll_delay={:?}",
            self.name,
            self.outbox.len(),
            self.device.tx_queue.len(),
            self.device.rx_hold.len(),
            self.device.rx_queue.len(),
            poll_delay,
        );
        for (handle, st) in &self.tcp {
            let socket = self.sockets.get::<tcp::Socket>(*handle);
            debug!(
                "wireguard {}: TCP {handle:?} {:?} peer={:?} \
                 txq={}B/{}B rxq={}B/{}B can_send={} may_send={} \
                 can_recv={} timeout={:?} out_items={} write_rx_len={} \
                 read_backlog={}",
                self.name,
                socket.state(),
                socket.remote_endpoint(),
                socket.send_queue(),
                socket.send_capacity(),
                socket.recv_queue(),
                socket.recv_capacity(),
                socket.can_send(),
                socket.may_send(),
                socket.can_recv(),
                socket.timeout(),
                st.out.len(),
                st.write_rx.len(),
                st.pending_read.len(),
            );
        }
    }

    /// One service pass: pre-poll RX drain → wire drain → poll (applying
    /// cumulative ACKs & accepting SYNs) → paced TCP service → follow-up poll
    /// (packetizing newly injected TX in the same pass) → seal → timers → flush.
    fn service(&mut self) {
        self.dump_stats();
        // Reclaim dead UDP flows BEFORE wire drain so expired flows never
        // falsely trip `at_capacity()` on incoming SYNs or new UDP flows.
        self.sweep_udp_flows();
        self.drain_tcp_rx();
        self.drain_wire_flood();
        self.drain_inject();
        self.poll_stack();
        let smoltcp_dirty = self.service_tcp();
        self.drain_wire_flood();
        if smoltcp_dirty
            || !self.device.rx_queue.is_empty()
            || !self.device.rx_hold.is_empty()
            || self.iface.poll_delay(SmolInstant::now(), &self.sockets)
                == Some(smoltcp::time::Duration::ZERO)
        {
            self.poll_stack();
        }
        self.drain_device_tx();
        if self.last_timer.elapsed() >= WG_TIMER_INTERVAL {
            self.last_timer = Instant::now();
            self.sweep_idle_listen_pool();
            // Errata E1: reset_count is called every tick; the
            // limiter's own ~1s debounce decides whether the window
            // actually rolled.
            self.table.reset_rate_limit();
            let mut dst = self.take_scratch();
            let mut recharge = || {
                reset_scratch(
                    self.scratch_pool.pop_back().unwrap_or_default(),
                    self.scratch_len,
                )
            };
            for action in self.table.tick(&mut dst, &mut recharge) {
                self.apply_action(action);
            }
            self.return_scratch(dst);
            for peer in self.table.peers_mut() {
                if !peer.session_logged && peer.tunn.time_since_last_handshake().is_some() {
                    info!(
                        "wireguard {}: peer '{}' session established",
                        self.name, peer.label
                    );
                    peer.session_logged = true;
                }
            }
        }
        self.flush_outbox();
    }

    /// The smoltcp half of a service pass: burst-poll the interface,
    /// then `post_poll`'s registration/cleanup when the pass could
    /// have moved anything it tracks. Its own method so `service`'s
    /// poll step and the T1 burst pin drive the exact same code —
    /// under smoltcp 0.13 one `poll` drains egress internally, so the
    /// burst loop is the bounded-budget backstop rather than the
    /// throughput path; the pin still wants the production entry.
    fn poll_stack(&mut self) {
        let now = SmolInstant::now();
        // `post_poll`'s bookkeeping only has work when the poll could
        // have changed anything it tracks — fresh inner packets fed to
        // smoltcp, packets emitted (an accept's SYN-ACK), or same-pass
        // bookkeeping outstanding. A quiet pass skips its O(sockets)
        // sweeps entirely: no accept, no abort, no orphan can appear
        // out of nothing (timer-driven deaths of owned flows are
        // already caught by `service_tcp`'s own iteration).
        let had_rx = !self.device.rx_queue.is_empty() || !self.device.rx_hold.is_empty();
        // Burst, not a single poll — see `poll_burst`'s doc for the
        // smoltcp 0.13 rationale. The loop lives caller-side (D3) so two
        // things the shared helper can't reach still happen between
        // iterations: `fill_rx_queue` promotes held packets into the
        // bounded [`RX_INGRESS_CAP`] window each poll drains, and
        // `rx_heartbeat` keeps the wire-RX channel serviced while a
        // deep burst runs. An ingress-only poll reports
        // `PollResult::None`, so the quiet exit must also check
        // `rx_hold` — leftover holds resume next iteration instead of
        // waiting a pass.
        let mut tx_bytes = 0usize;
        let mut tx_len_before = self.device.tx_queue.len();
        for _ in 0..POLL_BURST {
            self.device.fill_rx_queue();
            match self.iface.poll(now, &mut self.device, &mut self.sockets) {
                smoltcp::iface::PollResult::SocketStateChanged => {
                    for pkt in self.device.tx_queue.iter().skip(tx_len_before) {
                        tx_bytes += pkt.len();
                    }
                    tx_len_before = self.device.tx_queue.len();
                    if tx_bytes > POLL_TX_BYTES_BUDGET {
                        break;
                    }
                }
                smoltcp::iface::PollResult::None
                    if self.device.rx_hold.is_empty()
                        || self.device.rx_queue.len() >= meow_wgstack::RX_INGRESS_CAP =>
                {
                    break;
                }
                smoltcp::iface::PollResult::None => {}
            }
            self.rx_heartbeat();
        }
        if had_rx
            || !self.device.tx_queue.is_empty()
            || !self.pending_syn.is_empty()
            || !self.in_flight_syns.is_empty()
            || !self.pending_close.is_empty()
            || !self.dead_dying.is_empty()
        {
            self.post_poll();
        }
    }

    /// A crypto dst buffer for the next `Tunn` call: a pooled one reset
    /// to `scratch_len`, or a fresh allocation when the pool is empty.
    /// [`reset_scratch`] carries the safety contract — *length*, not
    /// capacity, is what `Tunn` sees.
    fn take_scratch(&mut self) -> Vec<u8> {
        reset_scratch(
            self.scratch_pool.pop_back().unwrap_or_default(),
            self.scratch_len,
        )
    }

    /// Return a spent buffer to the pool. Only full-size buffers are
    /// kept — an undersized one (e.g. a demux-produced `to_vec`
    /// datagram) would force a realloc at the next checkout anyway, so
    /// it frees as it did pre-pool. Anything past [`SCRATCH_POOL_CAP`]
    /// frees too.
    fn return_scratch(&mut self, buf: Vec<u8>) {
        if buf.capacity() >= self.scratch_len && self.scratch_pool.len() < SCRATCH_POOL_CAP {
            self.scratch_pool.push_back(buf);
        }
    }

    /// The next sleep bound — the pump's `sleep_duration` shape:
    /// smoltcp's own poll delay, `TcpTxPacer`'s next microburst refill
    /// deadline, and the WG tick combine into `(delay, use_high_res)`.
    /// `use_high_res` is `true` only when `TcpTxPacer` has an active sub-`2 ms`
    /// pacing wait so idle/request-response flows avoid extra timer syscalls.
    fn next_delay_with_mode(&mut self) -> (Duration, bool) {
        // Wake immediately only for work that can advance locally without
        // waiting on a `WouldBlock`-stalled `outbox`:
        // - `rx_queue` / `rx_hold`, while `tx_queue` stays below `ChannelDevice`'s
        //   `paired_tx_cap` (`TX_QUEUE_CAP + RX_INGRESS_CAP`) so `receive()` admits;
        // - `tx_queue`, while `outbox` is empty (avoiding 0-delay sealing into a
        //   stalled `outbox` up to `OUTBOX_DATA_CAP`);
        // - deferred `dead_dying` / `pending_close` cleanup or ready inbound TCP RX.
        let can_drain_rx = (!self.device.rx_queue.is_empty() || !self.device.rx_hold.is_empty())
            && self.device.tx_queue.len()
                < meow_wgstack::TX_QUEUE_CAP + meow_wgstack::RX_INGRESS_CAP;
        let can_drain_tx = !self.device.tx_queue.is_empty() && self.outbox.is_empty();
        if can_drain_rx
            || can_drain_tx
            || !self.dead_dying.is_empty()
            || !self.pending_close.is_empty()
            || self.has_ready_tcp_rx()
        {
            return (Duration::ZERO, false);
        }
        if !self.outbox.is_empty() {
            return (Duration::from_millis(1), false);
        }
        let smol_delay = self
            .iface
            .poll_delay(SmolInstant::now(), &self.sockets)
            .map_or(IDLE_SLEEP, Duration::from);
        let base = smol_delay.min(WG_TIMER_INTERVAL.saturating_sub(self.last_timer.elapsed()));
        if let Some(pd) = self.paced_tx_delay(Instant::now()) {
            let delay = base.min(pd);
            let use_high_res = !delay.is_zero() && pd < Duration::from_millis(2);
            return (delay, use_high_res);
        }
        (base, false)
    }

    #[cfg(test)]
    fn next_delay(&mut self) -> Duration {
        self.next_delay_with_mode().0
    }

    fn paced_tx_delay(&mut self, now: Instant) -> Option<Duration> {
        if self.tcp.is_empty() {
            return None;
        }
        let num_peers = self.table.peers().len();
        self.peer_tx_scratch.clear();
        self.peer_tx_scratch
            .resize(num_peers, PeerTxScratch::default());
        for (&handle, st) in &self.tcp {
            let sock = self.sockets.get::<tcp::Socket>(handle);
            if sock.state() == tcp::State::Closed {
                continue;
            }
            let sq = sock.send_queue();
            let wants = flow_wants_tx_data(st, sock);
            if let Some(ps) = self.peer_tx_scratch.get_mut(st.slot) {
                ps.send_queue += sq;
                if sq > 0 || wants {
                    ps.active_flows += 1;
                }
            }
        }
        let peers = self.table.peers();
        let mut earliest: Option<Duration> = None;
        for (&handle, st) in &self.tcp {
            let sock = self.sockets.get::<tcp::Socket>(handle);
            if !flow_wants_tx_data(st, sock) {
                continue;
            }
            let Some(flow_d) = st.tx_pacer.next_inject_delay(sock.send_queue(), now) else {
                continue;
            };
            let ps = &self.peer_tx_scratch[st.slot];
            let reserve = peer_multi_flow_reserve(ps.active_flows);
            let Some(peer_d) =
                peers[st.slot]
                    .tx_pacer
                    .next_inject_delay_with_reserve(ps.send_queue, reserve, now)
            else {
                continue;
            };
            let d = flow_d.max(peer_d);
            if d.is_zero() {
                return Some(Duration::ZERO);
            }
            earliest = Some(earliest.map_or(d, |cur| cur.min(d)));
        }
        earliest
    }

    fn has_ready_tcp_rx(&self) -> bool {
        for (&handle, st) in &self.tcp {
            if !st.spawned {
                continue;
            }
            let sock = self.sockets.get::<tcp::Socket>(handle);
            if st.read_tx.is_closed() {
                if !st.pending_read.is_empty() || sock.can_recv() {
                    return true;
                }
                continue;
            }
            if st.read_tx.capacity() > 0
                && (!st.pending_read.is_empty()
                    || sock.can_recv()
                    || (!st.eof_sent && !sock.may_recv()))
            {
                return true;
            }
        }
        false
    }

    // ── wire ingress ─────────────────────────────────────────────────

    /// `service`'s RX flood loop, factored so the mid-pass drain shares
    /// the identical bounded shape: repeat [`drain_wire`](Self::drain_wire)
    /// until the endpoint goes quiet — a dropped wire datagram is an
    /// unrecoverable inner-TCP hole (≥1 s RTO), while every TX backlog
    /// form waits safely. `RX_PASS_CAP` only bounds the loop against
    /// livelock.
    fn drain_wire_flood(&mut self) -> usize {
        let mut spent = 0usize;
        loop {
            let got = self.drain_wire();
            spent += got;
            if got < WIRE_DRAIN_BUDGET || spent >= RX_PASS_CAP {
                self.rx_last_service = Instant::now();
                return spent;
            }
        }
    }

    /// D3 — re-service the wire-RX channel when the last drain is
    /// [`RX_SERVICE_INTERVAL`] stale. Long synchronous loops
    /// (`service_tcp`, `drain_inject`, the poll burst, `flush_outbox`)
    /// call this between iterations so the bridge channel is drained at
    /// a bounded interval regardless of how expensive one pass's socket
    /// or stack work becomes: a wire datagram lost to a full kernel
    /// buffer is an inner-TCP hole, every other backlog form waits
    /// losslessly — RX service frequency is the invariant.
    fn rx_heartbeat(&mut self) {
        if self.rx_last_service.elapsed() >= RX_SERVICE_INTERVAL {
            self.drain_wire_flood();
        }
    }

    /// Nonblocking drain of everything the endpoint already has, up to
    /// [`WIRE_DRAIN_BUDGET`], as the PATCH(18) three-phase pass:
    ///
    ///   A. **Serial demux** — `try_recv_from` into `rx_slots`, then
    ///      reserved-scrub + `classify_datagram` per slot in wire order
    ///      (the shared limiter/mac1 verify and peer dispatch the fused
    ///      `process_datagram` ran — ordering contract unchanged). DATA
    ///      packets become `CryptoJob`s flattened across peers: the slot
    ///      Vec itself travels into the job, so the worker opens it in
    ///      place and the same buffer becomes the `Bytes` the stack
    ///      consumes — zero-copy end to end. Non-DATA packets —
    ///      handshakes, cookie replies, drops — finish inline through
    ///      `finish_verified` in arrival order.
    ///   B. **Worker pass** — `CryptoPool::run_shared(&mut jobs)` on
    ///      the process-wide pool (resolved lazily — `jobs <= 2` stays
    ///      inline and never spawns it): a multi-peer burst
    ///      parallelises across all the peers it spans, not just
    ///      per-peer.
    ///   C. **Serial post-pass** — in wire order:
    ///      `handle_decrypted_data` replays the session/timer/validate
    ///      bookkeeping, `admit_data` runs the ACL + roam gate, and the
    ///      slot's `Bytes` view moves into `handle_inner`.
    ///
    /// Reordering vs the serial drain is confined to disjoint sinks: an
    /// interleaved non-DATA datagram's `ToWire` actions land before a
    /// DATA packet's `Inner`, and each sink — the wire socket and the
    /// smoltcp feed — still sees its own inputs in order (the pump's
    /// drain_wire carries the same contract).
    ///
    /// Two bounded divergences inside a batch remain, both confined to
    /// ordering-sensitive state: (a) a DATA packet's `timer_tick`/
    /// `set_current_session` lands in Phase C, *after* a same-batch
    /// non-DATA packet's output — the `want_keepalive`/`want_handshake`
    /// liveness pair's last writer can differ (the numeric timestamps a
    /// tick writes are order-free), and one flushed queued packet may
    /// seal under the pre-batch `current` session; (b)
    /// `finish_verified`'s chained flush resolves the peer's `endpoint`
    /// in Phase A, before Phase C's `admit_data` can roam it — a batch
    /// that both roams a peer and triggers its flush can send that
    /// flush to the previous address; the roam still lands and the
    /// next batch's output already uses it.
    /// Pulls up to [`WIRE_DRAIN_BUDGET`] datagrams and returns how many
    /// arrived — `service`'s RX-flood loop repeats the call while full
    /// batches come back (a returned-short batch means the endpoint went
    /// quiet mid-drain).
    fn drain_wire(&mut self) -> usize {
        self.drain_wire_with(BridgedEndpoint::try_recv_from)
    }

    fn drain_wire_with(
        &mut self,
        mut recv_from: impl FnMut(&mut BridgedEndpoint, &mut [u8]) -> io::Result<(usize, SocketAddr)>,
    ) -> usize {
        let mut slots = std::mem::take(&mut self.rx_slots);
        let mut got = 0usize;
        let mut jobs: Vec<CryptoJob> = Vec::new();
        // (rx-slot index, datagram source, peer slot) per job — the
        // post-pass replays them back in the same wire order.
        let mut ctxs: Vec<(usize, SocketAddr, usize)> = Vec::new();
        // Phase-A actions — `finish_verified` can only emit `ToWire`
        // for a non-DATA packet (handshake response, its chained
        // flush, or the under-load cookie reply): inner packets can
        // only come out of the DATA arm, which phase C owns.
        let mut actions: Vec<Action> = Vec::new();
        let mut dst = self.take_scratch();
        // `recharge` refills `dst` from the pool each time a produced
        // wire datagram consumes it — the `demux_one` field-precise
        // capture trick: `self.table` stays borrowable while the
        // closure owns `scratch_pool`/`scratch_len`. The scope ends its
        // borrow before the `&mut self` calls below it.
        {
            let mut recharge = || {
                reset_scratch(
                    self.scratch_pool.pop_back().unwrap_or_default(),
                    self.scratch_len,
                )
            };
            for (i, slot) in slots.iter_mut().enumerate() {
                // `slots` stays `WIRE_DRAIN_BUDGET` long — the recv loop
                // just stops early on WouldBlock/error.
                let (n, src) = match recv_from(&mut self.endpoint, slot) {
                    Ok(x) => x,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        debug!("wireguard {}: endpoint recv error: {e}", self.name);
                        break;
                    }
                };
                got += 1;
                if let Some(acl) = &self.client_acl {
                    if !acl.allows(src.ip()) {
                        continue;
                    }
                }
                let mut pkt = std::mem::take(slot);
                // Inbound reserved bytes 1..4 zero before parse — the same
                // scrub `demux_one` documents (WARP peers stamp the field;
                // the vendored parser checks it as part of the LE type).
                if n >= 4 {
                    pkt[1..4].fill(0);
                }
                match self.table.classify_datagram(src, &pkt[..n]) {
                    Verdict::Data {
                        slot: peer_slot,
                        packet,
                    } => {
                        let (receiver_idx, counter) = (packet.receiver_idx, packet.counter());
                        // `Arc` the session crypto while `&mut self.table`
                        // is free — the job carries it to the worker; a
                        // mid-batch re-handshake replacing the ring slot
                        // can't strand the open.
                        let crypto = self.table.peers()[peer_slot]
                            .tunn
                            .session_handle_for(receiver_idx);
                        // The job's own context tag — the post-pass
                        // lands each result on its (slot, source, peer)
                        // exactly, even if a lost chunk ever shifted
                        // the return positions.
                        jobs.push(CryptoJob::new(
                            pkt,
                            n,
                            receiver_idx,
                            counter,
                            crypto,
                            ctxs.len(),
                        ));
                        ctxs.push((i, src, peer_slot));
                    }
                    Verdict::Other {
                        slot: peer_slot,
                        packet,
                    } => {
                        self.table.finish_verified(
                            peer_slot,
                            src,
                            packet,
                            &mut actions,
                            &mut dst,
                            &mut recharge,
                        );
                        *slot = pkt;
                    }
                    Verdict::CookieReply(bytes) => {
                        actions.push(Action::ToWire { addr: src, bytes });
                        *slot = pkt;
                    }
                    Verdict::Drop => *slot = pkt,
                }
            }
        }
        // Phase-A wire output first — socket sends land before the
        // crypto results rejoin, exactly as the serial drain emitted
        // them.
        for action in actions {
            self.apply_action(action);
        }
        self.return_scratch(dst);

        // Phase B — the batch's AEAD opens, in place inside the job
        // bufs. `run_shared` fills every `job.result`, preserving job
        // order — and its `n <= 2` shortcut runs *before* the shared
        // pool is resolved, so a small batch never spawns the workers.
        CryptoPool::run_shared(&mut jobs);

        // Phase C — serial post-pass in wire order. The demux's serial
        // contract drops DATA decrypt/auth errors silently; the fused
        // path's `handle_result` `_` arm did the same, so no log.
        for mut job in jobs {
            let (i, src, peer_slot) = ctxs[job.tag];
            let produced = match self.table.peers_mut()[peer_slot]
                .tunn
                .finish_decrypted_job(&mut job)
            {
                TunnResult::WriteToTunnelV4(b, ip) => Some((b.len(), IpAddr::V4(ip))),
                TunnResult::WriteToTunnelV6(b, ip) => Some((b.len(), IpAddr::V6(ip))),
                // Keepalive (Done) / auth/replay error / malformed-inner — all silent.
                _ => None,
            };
            let mut pkt = job.buf;
            slots[i] = match produced {
                Some((len, src_ip)) => {
                    // Check ACL BEFORE consuming the slot Vec into `Bytes`
                    // so rejected-source floods never churn heap allocations.
                    if self.table.peers()[peer_slot].allows_src(src_ip) {
                        pkt.truncate(job.wire_len);
                        let bytes =
                            Bytes::from(pkt).slice(DATA_PAYLOAD_OFF..DATA_PAYLOAD_OFF + len);
                        if let Some(action) = self.table.admit_data(peer_slot, src, src_ip, bytes) {
                            self.apply_action(action);
                        }
                        vec![0u8; self.scratch_len]
                    } else {
                        trace!(
                            "wireguard: peer '{}' inner src {src_ip} outside allowed_ips",
                            self.table.peers()[peer_slot].label
                        );
                        pkt
                    }
                }
                None => pkt,
            };
        }
        // A worker-lost chunk leaves its slots `mem::take`n — capacity-0
        // husks whose `try_recv_from` would read zero bytes forever.
        // Back-fill them at full size; a loss-free pass heals nothing.
        let mut healed = 0usize;
        for slot in &mut slots {
            if slot.capacity() == 0 {
                *slot = vec![0u8; self.scratch_len];
                healed += 1;
            }
        }
        debug_assert_eq!(healed, 0, "crypto pool lost a chunk's buffers");
        self.rx_slots = slots;
        got
    }

    /// One wire datagram through the peer table. The recv buffer is
    /// `mem::take`n so the demux borrows plain values, and **inbound
    /// reserved bytes 1..4 are cleared before parsing** — peers that
    /// stamp a WARP-style field must not corrupt the type/index check.
    ///
    /// The buffer keeps its full length — only `&pkt[..n]` goes to the
    /// demux. Truncating the Vec instead would shrink the slice the next
    /// `recv_from` writes into, silently dropping every datagram larger
    /// than the last one received (a 32-byte keepalive would cap the
    /// whole session at 32 bytes).
    fn demux_one(&mut self, src: SocketAddr, n: usize) {
        if let Some(acl) = &self.client_acl {
            if !acl.allows(src.ip()) {
                return;
            }
        }
        let mut pkt = std::mem::take(&mut self.recv_buf);
        if n >= 4 {
            pkt[1..4].fill(0);
        }
        let mut dst = self.take_scratch();
        // `recharge` refills `dst` from the pool each time a produced
        // wire datagram consumes it — field-precise captures keep
        // `self.table` (call) and `self` (apply_action) borrowable.
        let mut recharge = || {
            reset_scratch(
                self.scratch_pool.pop_back().unwrap_or_default(),
                self.scratch_len,
            )
        };
        for action in self
            .table
            .process_datagram(src, &pkt[..n], &mut dst, &mut recharge)
        {
            self.apply_action(action);
        }
        self.return_scratch(dst);
        self.recv_buf = pkt;
    }

    /// Fold a demux action into socket/flow work.
    fn apply_action(&mut self, action: Action) {
        match action {
            Action::ToWire { addr, bytes, .. } => self.enqueue_outbox(addr, bytes),
            Action::Inner { slot, v6, bytes } => self.handle_inner(slot, &bytes, v6),
        }
    }

    // ── inner packet → stack ─────────────────────────────────────────

    /// The inner-packet entry point: parse the L3/L4 headers and route
    /// to TCP (smoltcp) or UDP (flow table). Fragments drop — the inner
    /// MTU guarantee means a whole datagram always arrives; a fragment
    /// signals a peer violating its own MTU. The packet arrives as
    /// `Bytes` so the TCP path feeds `rx_queue` with a refcount clone.
    fn handle_inner(&mut self, slot: usize, pkt: &Bytes, v6: bool) {
        let Some(view) = parse_inner(pkt, v6) else {
            trace!("wireguard {}: malformed/fragmented inner packet", self.name);
            return;
        };
        match view.proto {
            6 => self.inner_tcp(slot, pkt, &view),
            17 if self.udp_enabled => self.inner_udp(slot, &view),
            _ => {}
        }
    }

    /// Feed a TCP segment to smoltcp. A fresh `SYN` (no ACK) is the only
    /// packet that can demand a listener — an existing flow socket's
    /// retransmitted SYN demuxes to it directly, and anything else
    /// either hits a tuple or draws an RST we route back via
    /// `rst_hint`.
    fn inner_tcp(&mut self, slot: usize, pkt: &Bytes, view: &InnerView) {
        let Some(tcpv) = parse_tcp(view.l4) else {
            return;
        };
        let key: InnerTuple = (view.src, tcpv.sport, view.dst, tcpv.dport);
        if let Some(&handle) = self.tcp_by_tuple.get(&key) {
            // The tuple's owning flow pins the peer: a segment for it
            // arriving over a *different* peer's session is an
            // injection — overlapping allowed_ips legitimately lets
            // two peers claim the same inner addresses, so the demux
            // alone can't tell them apart. Drop before smoltcp's own
            // tuple demux feeds it into the victim's socket.
            if self.tcp.get(&handle).is_none_or(|f| f.slot != slot) {
                trace!(
                    "wireguard {}: cross-peer TCP segment on owned tuple {key:?} dropped",
                    self.name
                );
                return;
            }
        }
        let claimed = self.tcp_by_tuple.contains_key(&key);
        if tcpv.syn && !tcpv.ack && !tcpv.rst && !claimed {
            // Bound `pending_syn` so a peer spraying distinct SYNs while
            // `rx_hold` is non-empty cannot grow the table without limit.
            if self.pending_syn.len() < PENDING_SYN_CAP || self.pending_syn.contains_key(&key) {
                self.pending_syn.entry(key).or_insert(slot);
            }
            if self.in_flight_syns.contains(&key) || !self.at_capacity() {
                let already = self.in_flight_syns.contains(&key);
                let needed = self
                    .in_flight_syns
                    .iter()
                    .filter(|t| {
                        t.3 == tcpv.dport && self.pending_syn.get(t).is_some_and(|&s| s == slot)
                    })
                    .count()
                    + usize::from(!already);
                if self.ensure_listener_n(slot, tcpv.dport, needed) {
                    self.in_flight_syns.insert(key);
                }
            }
        }
        if !claimed {
            // No flow claims this packet — if smoltcp answers with an
            // RST it carries the reversed tuple, which maps back via
            // this hint to the peer that must encrypt it. Bounded by
            // `RST_HINT_CAP` so sustained traffic plus stray-tuple spray
            // cannot grow the map without limit while queues stay busy.
            if self.rst_hint.len() < RST_HINT_CAP || self.rst_hint.contains_key(&key) {
                self.rst_hint.insert(key, slot);
            }
        }
        // `push_rx`, not `rx_queue.push_back`: the D3 per-poll ingress
        // bound — overflow stages in `rx_hold`, `poll_stack`'s burst
        // promotes it between polls.
        self.device.push_rx(pkt.clone());
    }

    /// Hand a UDP datagram's payload to its flow, creating the flow on
    /// first use. The flow key carries the peer slot, so two peers with
    /// identical inner tuples keep separate sessions and replies.
    fn inner_udp(&mut self, slot: usize, view: &InnerView) {
        let Some((sport, dport, payload)) = parse_udp(view.l4) else {
            return;
        };
        let client = SocketAddr::new(view.src, sport);
        let target = SocketAddr::new(view.dst, dport);
        let key = UdpFlowKey {
            slot,
            src: client,
            dst: target,
        };
        if let Some(flow) = self.udp_flows.get_mut(&key) {
            // Full → UDP drop semantics (bounded queue, same as TProxy).
            // Closed → the flow task already exited; evict immediately and
            // respawn below instead of blackholing until the next sweep.
            match flow.tx.try_send(Bytes::copy_from_slice(payload)) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => return,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.udp_flows.remove(&key);
                }
            }
        }
        if self.at_capacity() {
            return; // conn cap counts TCP conns + UDP flows together
        }
        let (tx, rx) = mpsc::channel(inner_udp::UDP_FLOW_QUEUE);
        let args = inner_udp::FlowArgs {
            inner: Arc::clone(&self.inner),
            in_name: self.name.clone().into(),
            in_port: self.bound_port,
            slot,
            client,
            orig_dst: target,
            udp_timeout: self.udp_timeout,
            inner_mtu: self.inner_mtu,
            inject_tx: self.inject_tx.clone(),
            route_override: self.route_override.clone(),
        };
        // Routing tasks run on the main runtime — the actor's
        // current-thread rt only ever polls the wire loop. `spawn`
        // panics if `main_rt` is already mid-shutdown (tokio Handle
        // semantics): that window only exists during listener teardown
        // racing an in-flight SYN, and the fallout is a loud "actor
        // panicked" line at `wait()`, not corrupt state — a deliberate
        // trade-off over silently dropping a routed flow.
        self.main_rt.spawn(async move {
            if let Err(e) = inner_udp::run_flow(args, rx).await {
                debug!("wireguard UDP flow {client} -> {target}: {e}");
            }
        });
        let _ = tx.try_send(Bytes::copy_from_slice(payload));
        self.udp_flows.insert(key, UdpFlow { tx });
    }

    /// Nonblocking batch drain of flow-task replies — mirrors
    /// `drain_wire`: under a sustained wire flood the `select!` arm
    /// only ever consumed one inject item per iteration, so a backed-up
    /// queue starved behind wire datagrams. Bounded by the inject
    /// channel's own capacity.
    ///
    /// PATCH(19): the same three-phase shape `drain_device_tx` carries —
    /// items whose peer holds a current session flatten into one
    /// `TxCryptoJob` batch across all peers (each `Bytes` item is
    /// copied into the job's `inner` Vec — flow replies are small and
    /// the AEAD seal dominates); items whose peer has no session keep
    /// the serial [`handle_inject`](Self::handle_inject) arm, which is
    /// where `queue_packet` + the handshake chain live. Counter
    /// reservation is per item (`reserve_tx_counters(1)`) — unlike
    /// `drain_device_tx`'s contiguous block this queue keys counters
    /// per packet, which stays correct because counters need
    /// uniqueness, not contiguity.
    fn drain_inject(&mut self) {
        let mut jobs: Vec<TxCryptoJob> = Vec::new();
        let mut ctxs: Vec<usize> = Vec::new();
        let mut handles: HashMap<usize, Option<SessionHandle>> = HashMap::new();
        while let Ok((slot, pkt)) = self.inject_rx.try_recv() {
            self.rx_heartbeat();
            // Gate UDP replies on `OUTBOX_DATA_CAP` (drop-on-full) so a UDP
            // burst cannot push `outbox` past `OUTBOX_CAP` and evict another
            // peer's TCP or handshake datagrams.
            if self.outbox.len() + jobs.len() >= OUTBOX_DATA_CAP {
                trace!(
                    "wireguard {}: outbox at data cap — dropping UDP reply for peer slot {slot}",
                    self.name
                );
                continue;
            }
            let crypto = handles
                .entry(slot)
                .or_insert_with(|| {
                    self.table
                        .peers()
                        .get(slot)
                        .and_then(|p| p.tunn.current_session_handle())
                })
                .clone();
            // Responder-only: drop replies for peers without an active
            // session instead of queueing packets or initiating a handshake.
            if let Some(handle) = crypto {
                if pkt.len() + DATA_OVERHEAD_SZ > self.scratch_len {
                    debug_assert!(
                        pkt.len() + DATA_OVERHEAD_SZ <= self.scratch_len,
                        "inject packet {}B + {DATA_OVERHEAD_SZ}B overhead exceeds \
                         MTU-sized scratch buffer {}B",
                        pkt.len(),
                        self.scratch_len
                    );
                    debug!(
                        "wireguard {}: dropping {}B inject packet (scratch {}B)",
                        self.name,
                        pkt.len(),
                        self.scratch_len
                    );
                    continue;
                }
                let Some(counter) = handle.reserve_tx_counters(1) else {
                    continue;
                };
                jobs.push(TxCryptoJob::new(
                    pkt.to_vec(),
                    self.take_scratch(),
                    counter,
                    handle,
                    ctxs.len(),
                ));
                ctxs.push(slot);
            }
        }

        CryptoPool::run_tx_shared(&mut jobs);
        // Inner copies aren't `tx_queue` buffers — `pool_inner: false`
        // drops them with the job, exactly as the serial arm dropped
        // the `Bytes`.
        self.finish_tx_jobs(jobs, &ctxs, false);
    }

    /// A flow task's finished inner packet — encrypt under the owning
    /// peer's session and send to its endpoint. Responder-only: peers with
    /// no active session drop the packet rather than queueing/initiating,
    /// and replies drop when `outbox` is at `OUTBOX_DATA_CAP`.
    fn handle_inject(&mut self, slot: usize, pkt: &[u8]) {
        if self.outbox.len() >= OUTBOX_DATA_CAP {
            trace!(
                "wireguard {}: outbox at data cap — dropping UDP reply for peer slot {slot}",
                self.name
            );
            return;
        }
        let mut dst = self.take_scratch();
        if pkt.len() + DATA_OVERHEAD_SZ <= dst.len() {
            if let Some(peer) = self.table.peers_mut().get_mut(slot) {
                if peer.tunn.current_session_handle().is_some() {
                    if let TunnResult::WriteToNetwork(b) = peer.tunn.encapsulate(pkt, &mut dst) {
                        if let Some(addr) = peer.endpoint {
                            let len = b.len();
                            dst.truncate(len);
                            peer.stamp_reserved(&mut dst);
                            self.enqueue_outbox(addr, dst);
                            return;
                        }
                    }
                }
            }
        } else {
            // Unreachable while `dst` is MTU-sized — `build_reply`
            // caps the inner packet at inner_mtu = mtu - 64, and
            // `dst` is mtu + 256, so headroom always covers the WG
            // overhead. The debug_assert pins that contract; the
            // drop+log stays as the release-mode guard the spec's
            // oversize-drop posture calls for, rather than a silent
            // oversize swallow.
            debug_assert!(
                pkt.len() + DATA_OVERHEAD_SZ <= dst.len(),
                "inject packet {}B + {DATA_OVERHEAD_SZ}B overhead exceeds \
                 MTU-sized scratch buffer {}B",
                pkt.len(),
                dst.len()
            );
            debug!(
                "wireguard {}: dropping {}B inject packet (scratch {}B)",
                self.name,
                pkt.len(),
                dst.len()
            );
        }
        self.return_scratch(dst);
    }

    // ── listen pool + flow registration ──────────────────────────────

    /// Combined TCP+UDP cap (`max-connections`; `0` = unlimited).
    fn at_capacity(&self) -> bool {
        self.max_connections > 0
            && self.tcp.len() + self.in_flight_syns.len() + self.udp_flows.len()
                >= self.max_connections
    }

    /// Live-flow capacity check (excluding `in_flight_syns`), used when
    /// admitting already-accepted flows in `post_poll` so remaining queued
    /// SYNs in a burst cannot falsely refuse legitimate accepts.
    fn at_live_capacity(&self) -> bool {
        self.max_connections > 0 && self.tcp.len() + self.udp_flows.len() >= self.max_connections
    }

    /// Single-demand form of [`Self::ensure_listener_n`] — kept for
    /// tests that assert a placeholder's presence rather than a batch
    /// count (`inner_tcp` always calls the counted form).
    #[cfg(test)]
    fn ensure_listener(&mut self, slot: usize, dport: u16) -> bool {
        self.ensure_listener_n(slot, dport, 1)
    }

    /// Ensure `(slot, dport)` holds at least `needed` `State::Listen`
    /// placeholders. Returns false when demand can't be met: the pool
    /// is full *and* no `Listen`-state socket is evictable (errata E5),
    /// or smoltcp refused the listen. The placeholder itself is
    /// peer-blind beyond the key's slot — `pending_syn` carries
    /// ownership — so one entry serves a peer's whole same-dport burst
    /// while a different peer's SYNs get their own key.
    fn ensure_listener_n(&mut self, slot: usize, dport: u16, needed: usize) -> bool {
        // Drop handles whose socket already left `Listen` — it is a
        // flow (or a reaped orphan) owned elsewhere now, so only the
        // pool bookkeeping is ours to clear. The socket itself is
        // *not* removed here: mid-flight it may be registered this
        // very pass, and terminating it would kill a live conn.
        if let Some(entry) = self.listen_pool.get_mut(&(slot, dport)) {
            let mut stale = Vec::new();
            entry.handles.retain(|&h| {
                let keep = self.sockets.get::<tcp::Socket>(h).state() == tcp::State::Listen;
                if !keep {
                    stale.push(h);
                }
                keep
            });
            for h in stale {
                self.listen_pool_handles.remove(&h);
            }
            if entry.handles.is_empty() {
                self.listen_pool.remove(&(slot, dport));
            }
        }
        let mut have = self
            .listen_pool
            .get(&(slot, dport))
            .map_or(0, |e| e.handles.len());
        while have < needed {
            // `protect` keeps the filling key out of the candidate set:
            // evicting it would drop placeholders `have` still counts
            // (the entry would resurface under `or_insert` with a single
            // handle while the count kept climbing — returning true on
            // fewer than `needed` sockets).
            if self.listen_pool_handles.len() >= LISTEN_POOL_CAP
                && !self.evict_oldest_listener((slot, dport))
            {
                // Errata E5: nothing Listen-state to evict — the new
                // SYN is dropped, silently (it will still be fed;
                // smoltcp may RST, which is the §4.2 pool-exhausted
                // answer).
                return false;
            }
            let sock_buf = self.tcp_buf_budget.next_buf_size();
            // SAFETY: `self.sockets` is declared before `self.tcp_bufs`
            // (dropped first on Drop/unwind), and `remove_tcp_socket` drops the
            // removed `Socket` before releasing its `SparseSocketBuf`.
            let (rx_buf, tx_buf, backing) = unsafe { alloc_tcp_buffers(sock_buf) };
            let mut socket = tcp::Socket::new(rx_buf, tx_buf);
            // TCP_NODELAY — the placeholder is itself the socket a SYN
            // transitions into a conn (smoltcp listeners have no accept
            // queue to swap identities), so the flag carries onto the
            // accepted flow. A proxy stream wants latency over tinygram
            // batching; the pump's `dial_tcp` sets the same.
            socket.set_nagle_enabled(false);
            // Delayed-ACK at 1 ms — the server-side twin of `dial_tcp`'s
            // `set_ack_delay`: smoltcp's 10 ms default holds each ACK for
            // a full pass cadence, so an accepted request/response flow
            // would eat it twice — first segment and FIN — on every
            // connection.
            socket.set_ack_delay(Some(smoltcp::time::Duration::from_millis(1)));
            if socket
                .listen(IpListenEndpoint {
                    addr: None,
                    port: dport,
                })
                .is_err()
            {
                drop(socket);
                drop(backing);
                return false;
            }
            if backing.is_some() {
                // Pre-allocate map capacity before inserting into `self.sockets`
                // so `tcp_bufs.insert` below cannot OOM-panic after add.
                self.tcp_bufs.reserve(1);
            }
            let handle = self.sockets.add(socket);
            if let Some(backing) = backing {
                let prev = self.tcp_bufs.insert(handle, backing);
                debug_assert!(prev.is_none(), "recycled SocketHandle leaked prior backing");
            }
            self.tcp_buf_budget.account_add(sock_buf, sock_buf);
            self.listen_pool_handles.insert(handle);
            self.listen_pool
                .entry((slot, dport))
                .or_insert_with(|| ListenEntry {
                    handles: Vec::new(),
                    created: Instant::now(),
                })
                .handles
                .push(handle);
            have += 1;
        }
        true
    }

    /// Evict ONE oldest `State::Listen` placeholder handle (instead of
    /// wiping an entire `(slot, dport)` key). `protect` exempts the key
    /// currently being filled. Returns `false` when no other occupant
    /// holds a `State::Listen` socket (E5 pool-exhausted case).
    fn evict_oldest_listener(&mut self, protect: (usize, u16)) -> bool {
        let oldest = self
            .listen_pool
            .iter()
            .filter(|(k, e)| {
                **k != protect
                    && e.handles
                        .iter()
                        .any(|&h| self.sockets.get::<tcp::Socket>(h).state() == tcp::State::Listen)
            })
            .min_by_key(|(_, e)| e.created)
            .map(|(k, _)| *k);
        let Some(key) = oldest else {
            return false;
        };
        let mut evicted_handle = None;
        let mut remove_key = false;
        if let Some(entry) = self.listen_pool.get_mut(&key) {
            if let Some(pos) = entry
                .handles
                .iter()
                .position(|&h| self.sockets.get::<tcp::Socket>(h).state() == tcp::State::Listen)
            {
                evicted_handle = Some(entry.handles.swap_remove(pos));
            }
            remove_key = entry.handles.is_empty();
        }
        if remove_key {
            self.listen_pool.remove(&key);
        }
        if let Some(h) = evicted_handle {
            self.remove_tcp_socket(h);
            self.listen_pool_handles.remove(&h);
            true
        } else {
            false
        }
    }

    /// Reclaim `State::Listen` placeholders idle past `LISTEN_POOL_IDLE_TTL`
    /// so unused placeholders never permanently pin `tcp_buf_budget`.
    fn sweep_idle_listen_pool(&mut self) {
        let mut expired_handles = Vec::new();
        let mut empty_keys = Vec::new();
        for (key, entry) in &mut self.listen_pool {
            if entry.created.elapsed() < LISTEN_POOL_IDLE_TTL {
                continue;
            }
            entry.handles.retain(|&h| {
                let is_listen = self.sockets.get::<tcp::Socket>(h).state() == tcp::State::Listen;
                if is_listen {
                    expired_handles.push(h);
                    false
                } else {
                    true
                }
            });
            if entry.handles.is_empty() {
                empty_keys.push(*key);
            }
        }
        for h in expired_handles {
            self.remove_tcp_socket(h);
            self.listen_pool_handles.remove(&h);
        }
        for key in empty_keys {
            self.listen_pool.remove(&key);
        }
    }

    /// After `iface.poll`: listeners that accepted a SYN left the pool
    /// (their socket is now a flow in `SynReceived`+); register fresh
    /// flow sockets with the owning peer recovered from `pending_syn`,
    /// then bury any socket that died with no owner.
    fn post_poll(&mut self) {
        // Erase deferred `dead_dying` table entries from the previous pass
        // BEFORE accepting/refusing `new_flows`: their RSTs already drained on
        // the previous `drain_device_tx`, and smoltcp may have recycled the
        // freed socket handle for a new connection in this pass.
        self.drain_dead_dying();
        // Pool sweep, per handle: a placeholder that took a SYN left
        // `Listen` and is a flow now — drop just that handle; the key
        // itself goes once no socket still listens on it. Removed
        // handles collect in `stale_handles` so `listen_pool_handles`
        // isn't borrowed while the map iterates.
        let mut stale_handles = Vec::new();
        let mut empty_keys = Vec::new();
        for (key, entry) in &mut self.listen_pool {
            entry.handles.retain(|&h| {
                let keep = self.sockets.get::<tcp::Socket>(h).state() == tcp::State::Listen;
                if !keep {
                    stale_handles.push(h);
                }
                keep
            });
            if entry.handles.is_empty() {
                empty_keys.push(*key);
            }
        }
        for h in stale_handles {
            self.listen_pool_handles.remove(&h);
        }
        for key in empty_keys {
            self.listen_pool.remove(&key);
        }

        let mut new_flows = Vec::new();
        for (handle, socket) in self.sockets.iter_mut() {
            let smoltcp::socket::Socket::Tcp(t) = socket else {
                continue;
            };
            match t.state() {
                tcp::State::Listen | tcp::State::Closed => {}
                _ => {
                    if self.tcp.contains_key(&handle) {
                        continue;
                    }
                    if let (Some(local), Some(remote)) = (t.local_endpoint(), t.remote_endpoint()) {
                        new_flows.push((handle, local, remote));
                    }
                }
            }
        }
        for (handle, local, remote) in new_flows {
            // The flow's real peer is the one whose SYN the socket
            // accepted — recorded at feed time, since a placeholder
            // listener carries no per-peer state and can accept another
            // peer's same-dport SYN.
            let key: InnerTuple = (
                remote.addr.into(),
                remote.port,
                local.addr.into(),
                local.port,
            );
            let Some(slot) = self.pending_syn.remove(&key) else {
                // A flow with no recorded owner can't be routed back —
                // refuse it rather than guess.
                self.sockets.get_mut::<tcp::Socket>(handle).abort();
                continue;
            };
            self.in_flight_syns.remove(&key);
            // Second capacity gate: `inner_tcp`'s `in_flight_syns`
            // only stops *new listener demand* — a SYN to a port whose
            // listener already exists is accepted by smoltcp no matter
            // how full we are. Refuse it here so `max_connections`
            // holds across the whole accept surface (the abort is the
            // RST refusal §11.2's backpressure test expects). Register
            // in `tcp_by_tuple`/`tcp_dying` so the next-pass RST routes
            // back to the peer instead of being dropped once `rst_hint`
            // clears.
            if self.at_live_capacity() {
                self.tcp_by_tuple.insert(key, handle);
                self.tcp_dying.insert(handle, (slot, key));
                self.sockets.get_mut::<tcp::Socket>(handle).abort();
                continue;
            }
            self.register_tcp_flow(handle, slot, local, remote);
        }
        // Only clear unaccepted SYN ownership once `rx_queue` and `rx_hold`
        // are completely drained: if `poll_stack` exited early on TX budget
        // or `POLL_BURST`, queued SYNs in `rx_hold` still need their owner
        // on the next poll pass.
        if self.device.rx_queue.is_empty() && self.device.rx_hold.is_empty() {
            self.pending_syn.clear();
            self.in_flight_syns.clear();
        }
        self.reap_orphaned_sockets();
    }

    /// Bury sockets that died with no owner — a `!is_open()` socket is
    /// terminal (`Closed`, or `TimeWait` with nothing left to send
    /// that could still route), and one that is neither a registered
    /// flow nor a pool member has nothing left to do once its final
    /// packets dispatch. Each candidate defers one pass so a queued
    /// RST (the cap-gate abort's refusal) emits on the intervening
    /// poll; without this step every refused accept and every same-poll
    /// teardown orphaned ~512KiB of socket buffers forever.
    /// Erase `tcp_dying` / `tcp_by_tuple` entries whose sockets were removed
    /// on the previous pass (their final RST has already drained).
    fn drain_dead_dying(&mut self) {
        for handle in std::mem::take(&mut self.dead_dying) {
            if let Some((_, key)) = self.tcp_dying.remove(&handle) {
                // Erase only the mapping this dead entry owned: the
                // key may already point at a rebuilt same-tuple claim
                // (smoltcp recycles handles, so an unconditional
                // remove could take the new mapping down with the
                // old).
                if self.tcp_by_tuple.get(&key) == Some(&handle) {
                    self.tcp_by_tuple.remove(&key);
                }
            }
        }
    }

    fn reap_orphaned_sockets(&mut self) {
        // Idempotent when called from `post_poll` (which already drained
        // `dead_dying` at entry), and keeps direct callers/tests working.
        self.drain_dead_dying();
        let pending = std::mem::take(&mut self.pending_close);
        for handle in pending {
            if self.is_orphan_dead(handle) {
                self.remove_tcp_socket(handle);
                // The socket dies now but its RST is queued in
                // `device.tx_queue` and routes via `tcp_dying` in the
                // `drain_device_tx` that runs right after this pass's
                // `post_poll` — defer the table erase one pass.
                if self.tcp_dying.contains_key(&handle) {
                    self.dead_dying.push(handle);
                }
            }
        }
        for (handle, socket) in self.sockets.iter() {
            let smoltcp::socket::Socket::Tcp(t) = socket else {
                continue;
            };
            if t.is_open() {
                continue;
            }
            if self.tcp.contains_key(&handle) || self.listen_pool_handles.contains(&handle) {
                continue;
            }
            self.pending_close.push(handle);
        }
    }

    /// The handle still refers to a dead socket nobody owns — checked
    /// at removal time, not when it was deferred (see the note on
    /// handle recycling in [`Self::reap_orphaned_sockets`]).
    fn is_orphan_dead(&self, handle: smoltcp::iface::SocketHandle) -> bool {
        if self.tcp.contains_key(&handle) || self.listen_pool_handles.contains(&handle) {
            return false;
        }
        self.sockets.iter().any(|(h, s)| {
            h == handle && matches!(s, smoltcp::socket::Socket::Tcp(t) if !t.is_open())
        })
    }

    /// Channels + table entries for a newly accepted socket. The route
    /// task itself waits for `Established` — a socket that never
    /// completes the handshake never spawns one.
    fn register_tcp_flow(
        &mut self,
        handle: smoltcp::iface::SocketHandle,
        slot: usize,
        local: IpEndpoint,
        remote: IpEndpoint,
    ) {
        let tx_cap = self
            .sockets
            .get::<tcp::Socket>(handle)
            .send_capacity()
            .max(1280);
        let write_q = (tx_cap / TCP_READ_CHUNK).clamp(16, TCP_WRITE_QUEUE);
        let (read_tx, read_rx) = mpsc::channel(TCP_READ_QUEUE);
        let (write_tx, write_rx) = mpsc::channel(write_q);
        let client = SocketAddr::new(remote.addr.into(), remote.port);
        let target = SocketAddr::new(local.addr.into(), local.port);
        let now = Instant::now();
        debug!(
            "wireguard {}: TCP flow {client} -> {target} accepted (peer '{}')",
            self.name,
            self.table.peers()[slot].label
        );
        self.tcp_by_tuple.insert(
            (client.ip(), client.port(), target.ip(), target.port()),
            handle,
        );
        self.tcp.insert(
            handle,
            TcpFlow {
                slot,
                key: (client.ip(), client.port(), target.ip(), target.port()),
                read_tx,
                read_rx: Some(read_rx),
                write_tx: Some(write_tx),
                write_rx,
                out: VecDeque::new(),
                pending_read: VecDeque::new(),
                tx_pacer: TcpTxPacer::new(TcpTxPacerConfig::direct_udp(tx_cap), now),
                peer_accounted_sq: 0,
                eof_sent: false,
                graceful_close: false,
                spawned: false,
                rr_demote: false,
                created: now,
                dead_since: None,
            },
        );
        self.tcp_rr.push_back(handle);
    }

    // ── TCP plumbing (the pump's service_sockets, inbound shape) ──────

    /// Pre-poll RX drain on established TCP sockets so `poll_stack` advertises
    /// an up-to-date receive window when processing newly arrived segments.
    fn drain_tcp_rx(&mut self) {
        if self.tcp.is_empty() {
            return;
        }
        let mut order = std::mem::take(&mut self.tcp_order);
        order.clear();
        order.extend(self.tcp_rr.iter().copied());
        for &handle in &order {
            self.rx_heartbeat();
            let Some(st) = self.tcp.get_mut(&handle) else {
                continue;
            };
            if !st.spawned {
                continue;
            }
            let socket = self.sockets.get_mut::<tcp::Socket>(handle);
            let _ = pump_inbound_tcp_rx(st, socket);
        }
        self.tcp_order = order;
    }

    fn service_tcp(&mut self) -> bool {
        let mut smoltcp_dirty = false;
        let mut dead: Vec<smoltcp::iface::SocketHandle> = Vec::new();
        // Spawns are collected, not run inline: `spawn_route_task`
        // borrows `&self`, which can't happen while the socket borrow
        // below is live.
        let mut to_spawn: Vec<(WgStream, IpEndpoint, IpEndpoint)> = Vec::new();
        let wake = Arc::clone(&self.wake);
        let now = Instant::now();

        // Reuse `self.tcp_order` and `self.peer_tx_scratch` without per-pass heap churn.
        let mut order = std::mem::take(&mut self.tcp_order);
        order.clear();
        order.extend(self.tcp_rr.iter().copied());

        let num_peers = self.table.peers().len();
        self.peer_tx_scratch.clear();
        self.peer_tx_scratch
            .resize(num_peers, PeerTxScratch::default());
        for &handle in &order {
            let Some(st) = self.tcp.get_mut(&handle) else {
                continue;
            };
            st.rr_demote = false;
            let sock = self.sockets.get::<tcp::Socket>(handle);
            if sock.state() == tcp::State::Closed {
                if st.peer_accounted_sq > 0 {
                    if let Some(peer) = self.table.peers_mut().get_mut(st.slot) {
                        peer.tx_pacer.discount_aborted(st.peer_accounted_sq);
                    }
                    st.peer_accounted_sq = 0;
                }
                continue;
            }
            let sq = sock.send_queue();
            st.peer_accounted_sq = sq;
            let wants = flow_wants_tx_data(st, sock);
            if let Some(ps) = self.peer_tx_scratch.get_mut(st.slot) {
                ps.send_queue += sq;
                if sq > 0 || wants {
                    ps.active_flows += 1;
                }
                if wants {
                    ps.wants_tx += 1;
                }
            }
        }
        for (slot, ps) in self.peer_tx_scratch.iter_mut().enumerate() {
            let reserve = peer_multi_flow_reserve(ps.active_flows);
            ps.budget = self.table.peers_mut()[slot]
                .tx_pacer
                .begin_pass_with_reserve(ps.send_queue, reserve, now);
        }

        let mut any_demoted = false;
        for &handle in &order {
            self.rx_heartbeat();
            let Some(st) = self.tcp.get_mut(&handle) else {
                continue;
            };
            let socket = self.sockets.get_mut::<tcp::Socket>(handle);

            // Abort incomplete `SynReceived` handshakes past
            // `TCP_HANDSHAKE_TIMEOUT` so a peer sending bare SYNs cannot
            // permanently exhaust `max_connections` or `tcp_buf_budget`.
            if !st.spawned
                && socket.state() == tcp::State::SynReceived
                && st.created.elapsed() >= TCP_HANDSHAKE_TIMEOUT
            {
                debug!(
                    "wireguard {}: TCP {handle:?} SynReceived handshake timed out → abort",
                    self.name
                );
                if st.peer_accounted_sq > 0 {
                    self.peer_tx_scratch[st.slot].aborted_mid_pass += st.peer_accounted_sq;
                    st.peer_accounted_sq = 0;
                }
                socket.abort();
                smoltcp_dirty = true;
                dead.push(handle);
                continue;
            }

            // Established OR CloseWait → hand the conn to a route task, once.
            // A short-lived client sending ACK+PSH+FIN in one batch transitions
            // SynReceived → Established → CloseWait inside a single poll.
            if !st.spawned
                && matches!(
                    socket.state(),
                    tcp::State::Established | tcp::State::CloseWait
                )
            {
                st.spawned = true;
                let (Some(read_rx), Some(write_tx)) = (st.read_rx.take(), st.write_tx.take())
                else {
                    dead.push(handle);
                    continue;
                };
                let stream = WgStream::new(
                    format!("{:?}", socket.remote_endpoint()),
                    read_rx,
                    write_tx,
                    Arc::clone(&wake),
                );
                let (Some(local), Some(remote)) =
                    (socket.local_endpoint(), socket.remote_endpoint())
                else {
                    dead.push(handle);
                    continue;
                };
                to_spawn.push((stream, local, remote));
            }

            let slot = st.slot;
            let sq_before = st.peer_accounted_sq;
            let was_wanting = flow_wants_tx_data(st, socket);
            let flow_budget = st.tx_pacer.begin_pass(socket.send_queue(), now);
            let peer_rem_budget = self.peer_tx_scratch[slot].budget;
            let peer_rem_wants = self.peer_tx_scratch[slot].wants_tx;
            if was_wanting {
                self.peer_tx_scratch[slot].wants_tx = peer_rem_wants.saturating_sub(1);
            }
            let peer_turn_budget = if peer_rem_wants > 1
                && peer_rem_budget > PEER_RR_QUANTUM + PEER_RR_MIN_REMAINDER
            {
                PEER_RR_QUANTUM
            } else {
                peer_rem_budget
            };
            let mut pacer_budget = flow_budget.min(peer_turn_budget);
            let mut flow_rem_budget = flow_budget;
            let mut injected = 0usize;
            let mut close_handled = !socket.is_open();

            // Ordered writes into the socket under per-flow + shared per-peer pacing.
            loop {
                while st.out.len() < TCP_PACED_OUT_PREFETCH {
                    match st.write_rx.try_recv() {
                        Ok(io) => st.out.push_back(io),
                        Err(_) => break,
                    }
                }
                if !close_handled
                    && st.write_rx.is_closed()
                    && st.write_rx.is_empty()
                    && !st.graceful_close
                    && !matches!(st.out.back(), Some(TcpIo::Close | TcpIo::Shutdown))
                {
                    st.out.push_back(TcpIo::Close);
                    close_handled = true;
                }
                let Some(front) = st.out.front_mut() else {
                    break;
                };
                match front {
                    TcpIo::Data(b) => {
                        if b.is_empty() {
                            st.out.pop_front();
                            continue;
                        }
                        if st.spawned && !socket.may_send() {
                            st.out.pop_front();
                            continue;
                        }
                        if !socket.can_send() || pacer_budget == 0 {
                            break;
                        }
                        let cap = b.len().min(pacer_budget);
                        match socket.send_slice(&b[..cap]) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                injected += n;
                                pacer_budget -= n;
                                flow_rem_budget -= n;
                                smoltcp_dirty = true;
                                b.advance(n);
                                if b.is_empty() {
                                    st.out.pop_front();
                                } else {
                                    break;
                                }
                            }
                        }
                    }
                    TcpIo::Shutdown => {
                        socket.close();
                        st.graceful_close = true;
                        smoltcp_dirty = true;
                        st.out.pop_front();
                    }
                    TcpIo::Close => {
                        if !st.graceful_close {
                            socket.abort();
                            smoltcp_dirty = true;
                        }
                        close_handled = true;
                        st.out.pop_front();
                    }
                }
            }
            st.tx_pacer.finish_pass(socket.send_queue(), injected, now);
            self.peer_tx_scratch[slot].budget = peer_rem_budget.saturating_sub(injected);
            self.peer_tx_scratch[slot].injected += injected;
            if injected > 0 {
                let cut_short_after_peer_turn = injected < PEER_RR_QUANTUM
                    && self.peer_tx_scratch[slot].has_demoted
                    && self.peer_tx_scratch[slot].budget == 0
                    && flow_rem_budget > 0
                    && flow_wants_tx_data(st, socket);
                if !cut_short_after_peer_turn {
                    st.rr_demote = true;
                    self.peer_tx_scratch[slot].has_demoted = true;
                    any_demoted = true;
                }
            }

            if pump_inbound_tcp_rx(st, socket) {
                smoltcp_dirty = true;
            }

            if st.write_rx.is_closed() && st.read_tx.is_closed() {
                match st.dead_since {
                    None => st.dead_since = Some(Instant::now()),
                    Some(t) if t.elapsed() >= TCP_ORPHAN_GRACE => {
                        debug!(
                            "wireguard {}: TCP {handle:?} conn dead past grace (state {:?}) → abort",
                            self.name,
                            socket.state()
                        );
                        socket.abort();
                        smoltcp_dirty = true;
                    }
                    _ => {}
                }
            }
            if socket.state() == tcp::State::Closed {
                if injected > 0 {
                    self.peer_tx_scratch[slot].injected -= injected;
                }
                if sq_before > 0 {
                    self.peer_tx_scratch[slot].aborted_mid_pass += sq_before;
                }
                st.peer_accounted_sq = 0;
            } else {
                st.peer_accounted_sq = socket.send_queue();
            }
            // Do not drop undelivered `pending_read` on `TimeWait` while the
            // reader is still alive (bounded by `TCP_ORPHAN_GRACE`).
            if !socket.is_open() {
                let keep_draining = !st.pending_read.is_empty()
                    && !st.read_tx.is_closed()
                    && st.dead_since.is_none_or(|t| t.elapsed() < TCP_ORPHAN_GRACE);
                if keep_draining {
                    st.dead_since.get_or_insert_with(Instant::now);
                } else {
                    dead.push(handle);
                }
            }
        }
        for (slot, ps) in self.peer_tx_scratch.iter().enumerate() {
            let peer = &mut self.table.peers_mut()[slot];
            if ps.aborted_mid_pass > 0 {
                peer.tx_pacer.discount_aborted(ps.aborted_mid_pass);
            }
            let new_peer_sq = ps
                .send_queue
                .saturating_sub(ps.aborted_mid_pass)
                .saturating_add(ps.injected);
            peer.tx_pacer.finish_pass(new_peer_sq, ps.injected, now);
        }
        for handle in dead {
            self.remove_tcp_flow(handle);
        }
        if any_demoted && self.tcp.len() > 1 {
            self.tcp_rr.clear();
            for &h in &order {
                if self.tcp.get(&h).is_some_and(|st| !st.rr_demote) {
                    self.tcp_rr.push_back(h);
                }
            }
            for &h in &order {
                if self.tcp.get(&h).is_some_and(|st| st.rr_demote) {
                    self.tcp_rr.push_back(h);
                }
            }
        }
        debug_assert_eq!(self.tcp_rr.len(), self.tcp.len());
        self.tcp_order = order;
        #[cfg(debug_assertions)]
        for (slot, peer) in self.table.peers().iter().enumerate() {
            let live_sum: usize = self
                .tcp
                .values()
                .filter(|st| st.slot == slot)
                .map(|st| st.peer_accounted_sq)
                .sum();
            debug_assert_eq!(
                peer.tx_pacer.accounted_send_queue(),
                live_sum,
                "peer {slot} accounted_send_queue drifted from live flow sum"
            );
        }
        for (stream, local, remote) in to_spawn {
            self.spawn_route_task(stream, local, remote);
        }
        smoltcp_dirty
    }

    /// Spawn the routing task on the main runtime: the TUN path's
    /// sniff-window → gather → `sniff_bytes` → `route_inbound_tcp`
    /// shape, with `ConnType::WireGuard` metadata and the listener's
    /// bound port as `in_port`.
    fn spawn_route_task(&self, mut stream: WgStream, local: IpEndpoint, remote: IpEndpoint) {
        let client = SocketAddr::new(remote.addr.into(), remote.port);
        let target = SocketAddr::new(local.addr.into(), local.port);
        let inner = Arc::clone(&self.inner);
        let sniffer = self.sniffer.clone();
        let in_name: Arc<str> = self.name.clone().into();
        let in_port = self.bound_port;
        let route_override = self.route_override.clone();
        // Same `spawn`-on-shutdown note as `inner_udp`: a mid-teardown
        // `main_rt` panics the actor thread — teardown noise, not a
        // correctness hole.
        self.main_rt.spawn(async move {
            let prefix = match sniff_first_payload(&mut stream).await {
                Ok(p) => {
                    if p.is_empty() {
                        debug!("wireguard {in_name}: TCP {client} -> {target} silent in window");
                    }
                    p
                }
                Err(e) => {
                    debug!(
                        "wireguard {in_name}: dropping TCP {client} -> {target} \
                         before payload: {e}"
                    );
                    return;
                }
            };
            let mut metadata = Metadata {
                network: Network::Tcp,
                conn_type: ConnType::WireGuard,
                src_ip: Some(client.ip()),
                src_port: client.port(),
                dst_ip: Some(target.ip()),
                dst_port: target.port(),
                in_name: in_name.as_ref().into(),
                in_port,
                ..Default::default()
            };
            meow_common::InboundRouteOverride::apply_owned_arc(route_override, &mut metadata);
            let mut prefix = prefix;
            if let Some(rt) = &sniffer {
                inner.prefill_inbound_host(&mut metadata);
                rt.sniff_stream(&mut stream, &mut prefix, &mut metadata)
                    .await;
            }
            // Box as `dyn ProxyConn` so the tunnel's inbound
            // `WriteBytesView` probe (an `Any` downcast) finds the
            // `WgStream` underneath and bulk-relays into it with owned
            // `Bytes`, not a per-fill `copy_from_slice` (perf-7 P7-1).
            let mut stream: Box<dyn meow_common::ProxyConn> = Box::new(stream);
            meow_tunnel::tcp::route_inbound_tcp(&inner, &mut stream, metadata, &prefix).await;
        });
    }

    /// Remove a dead socket's flow bookkeeping — and defer the socket
    /// itself one pass. A conn-dead `TcpIo::Close` abort queues an RST
    /// that only dispatches on the *next* `iface.poll`; dropping the
    /// socket immediately ate it (the cap-gate abort already defers
    /// through `pending_close` — this aligns the conn-dead path). The
    /// tuple entry survives in `tcp_dying` so the emitted RST still
    /// routes to the owning peer, then both die with the socket.
    fn remove_tcp_flow(&mut self, handle: smoltcp::iface::SocketHandle) {
        self.tcp_rr.retain(|&h| h != handle);
        if let Some(st) = self.tcp.remove(&handle) {
            if st.peer_accounted_sq > 0 {
                if let Some(peer) = self.table.peers_mut().get_mut(st.slot) {
                    peer.tx_pacer.discount_aborted(st.peer_accounted_sq);
                }
            }
            self.tcp_dying.insert(handle, (st.slot, st.key));
            drop(st); // Dropping `write_rx` closes the writer's channel.
            self.pending_close.push(handle);
        } else if self.sockets.iter().any(|(h, _)| h == handle) {
            self.remove_tcp_socket(handle);
        }
    }

    /// Remove a TCP socket from `sockets`, credit its capacity back to
    /// `tcp_buf_budget`, and drop the `Socket` before releasing any
    /// demand-paged `SparseSocketBuf` backing it.
    fn remove_tcp_socket(&mut self, handle: smoltcp::iface::SocketHandle) {
        let removed = self.sockets.remove(handle);
        self.tcp_buf_budget.account_removed(&removed);
        drop(removed);
        self.tcp_bufs.remove(&handle);
    }

    // ── device tx → wire ─────────────────────────────────────────────

    /// Encrypt each emitted packet under its owning peer's session —
    /// the PATCH(19) three-phase shape `drain_wire` carries on the RX
    /// side:
    ///
    ///   A. **Serial setup** — the packet's reversed tuple locates the
    ///      flow (hence peer slot); an unmatched packet — an RST for a
    ///      refused SYN or stray — consults the `rst_hint` its ingress
    ///      recorded. Each peer's `current_session_handle` is captured
    ///      once into a slot cache, so the batch's per-peer `Arc` clone
    ///      happens while `&mut Tunn` is reachable; jobs flatten across
    ///      peers into one vector, each keyed to its peer's slot through
    ///      the `ctxs` side-table (`job.tag` indexes it — the same
    ///      opaque-tag pattern `drain_wire`'s `CryptoJob`s use). A peer
    ///      with no established session takes the serial
    ///      [`encapsulate_tx_packet`](Self::encapsulate_tx_packet) arm
    ///      inline — that is where `queue_packet` + the
    ///      handshake-initiation chain live — so the only reordering is
    ///      onto disjoint sinks (different peers' sockets, or a
    ///      handshake landing ahead of a same-peer DATA, which is the
    ///      order WireGuard wants anyway). Counters reserve per packet
    ///      in queue order — per-peer counters stay monotone in that
    ///      peer's emit order.
    ///   B. **Worker pass** — `CryptoPool::run_tx_shared(&mut jobs)`:
    ///      the batch's AEAD seals off-thread (inline when
    ///      `jobs <= 2`, lazily resolved like the RX entry point).
    ///   C. **Serial post-pass** —
    ///      [`finish_tx_jobs`](Self::finish_tx_jobs) walks jobs in
    ///      order: per-peer `handle_sent_data`, `stamp_reserved`,
    ///      endpoint lookup, outbox enqueue — job order = each peer's
    ///      counter order = the emit order the serial loop produced.
    ///      Every `inner` Vec returns to `device.tx_pool` regardless
    ///      of outcome; failed `wire` bufs return to `scratch_pool`.
    ///
    /// A peer with no endpoint still runs `handle_sent_data` — the
    /// serial path's accounting lived inside `encapsulate`, before the
    /// endpoint check dropped the produced datagram — and its sealed
    /// `wire` buf returns to `scratch_pool` rather than the outbox.
    fn drain_device_tx(&mut self) {
        let mut jobs: Vec<TxCryptoJob> = Vec::new();
        let mut ctxs: Vec<usize> = Vec::new();
        let mut handles: HashMap<usize, Option<SessionHandle>> = HashMap::new();
        // `take` caps the pass's wire admission at [`TX_DRAIN_BUDGET`]:
        // an uncapped drain let one pass stage every saturated socket's
        // full window onto the wire — a burst no downstream UDP receive
        // buffer can absorb, so the kernel dropped the tail into
        // inner-TCP RTOs. The excess rides the next pass in `tx_queue`,
        // FIFO-ordered and window-bounded, back-pressuring the inner
        // sockets instead of dropping.
        for _ in 0..TX_DRAIN_BUDGET {
            // Gate on outbox headroom including this pass's not-yet-
            // enqueued pool jobs: past [`OUTBOX_DATA_CAP`] a pull would
            // only stage work `enqueue_outbox` tail-drops — leave the
            // packet in `tx_queue` where `next_delay` re-runs us as
            // soon as `flush_outbox` makes room.
            if self.outbox.len() + jobs.len() >= OUTBOX_DATA_CAP {
                break;
            }
            let Some(pkt) = self.device.tx_queue.pop_front() else {
                break;
            };
            let Some(slot) = self.route_tx_packet(&pkt) else {
                trace!("wireguard {}: unroutable inner tx packet", self.name);
                self.device.return_tx_buf(pkt);
                continue;
            };
            let crypto = handles
                .entry(slot)
                .or_insert_with(|| {
                    self.table
                        .peers()
                        .get(slot)
                        .and_then(|p| p.tunn.current_session_handle())
                })
                .clone();
            match crypto {
                Some(handle) => {
                    if pkt.len() + DATA_OVERHEAD_SZ > self.scratch_len {
                        warn!(
                            "wireguard {}: dropping {}B inner tx packet (scratch {}B)",
                            self.name,
                            pkt.len(),
                            self.scratch_len
                        );
                        self.device.return_tx_buf(pkt);
                        continue;
                    }
                    let Some(counter) = handle.reserve_tx_counters(1) else {
                        self.device.return_tx_buf(pkt);
                        continue;
                    };
                    jobs.push(TxCryptoJob::new(
                        pkt,
                        self.take_scratch(),
                        counter,
                        handle,
                        ctxs.len(),
                    ));
                    ctxs.push(slot);
                }
                // Responder-only: drop packets for peers with no active session
                // rather than calling `encapsulate` (which would queue/initiate).
                None => {
                    self.device.return_tx_buf(pkt);
                }
            }
        }

        // Phase B — the batch's AEAD seals inside the job `wire` bufs.
        CryptoPool::run_tx_shared(&mut jobs);

        // Phase C — serial post-pass in job order.
        self.finish_tx_jobs(jobs, &ctxs, true);

        // Clear RST hints only once all queued ingress/egress has drained:
        // if an unmatched SYN is still staged in `rx_hold` or its emitted RST
        // remained in `tx_queue` behind `TX_DRAIN_BUDGET` / `OUTBOX_DATA_CAP`,
        // the next pass still needs the peer slot to encrypt and route it.
        if self.device.rx_queue.is_empty()
            && self.device.rx_hold.is_empty()
            && self.device.tx_queue.is_empty()
        {
            self.rst_hint.clear();
        }
    }

    /// The Phase-C post-pass both TX drains share: walk each job's
    /// result in order, replay the peer's bookkeeping on its own
    /// `Tunn`, stamp its reserved bytes, and enqueue to its endpoint.
    /// `ctxs[job.tag]` is the job's peer slot. `pool_inner` routes the
    /// inner Vec: `true` returns it to `device.tx_pool` (a drained
    /// `tx_queue` buffer); `false` drops it (an inject copy that was
    /// never pool-owned). A job the pool failed or never resolved
    /// returns its `wire` buf to `scratch_pool` unmodified — still
    /// full-size, so the pool accepts it.
    fn finish_tx_jobs(&mut self, jobs: Vec<TxCryptoJob>, ctxs: &[usize], pool_inner: bool) {
        for job in jobs {
            let slot = ctxs[job.tag];
            let inner_len = job.inner.len();
            if pool_inner {
                self.device.return_tx_buf(job.inner);
            }
            let mut wire = job.wire;
            match job.result {
                Some(Ok(_)) => match self.table.peers_mut().get_mut(slot) {
                    Some(peer) => {
                        // The serial path's accounting lived inside
                        // `encapsulate` — it ran on every produced
                        // datagram, including one the endpoint check
                        // then dropped — so it replays before the
                        // endpoint gate here too.
                        peer.tunn.handle_sent_data(inner_len);
                        match peer.endpoint {
                            Some(addr) => {
                                peer.stamp_reserved(&mut wire);
                                self.enqueue_outbox(addr, wire);
                            }
                            None => self.return_scratch(wire),
                        }
                    }
                    // A peer slot the table no longer holds can't
                    // happen (the table is static) — drop like the
                    // serial arm's `get_mut` miss.
                    None => self.return_scratch(wire),
                },
                Some(Err(e)) => {
                    debug!("wireguard {}: encapsulate error: {e:?}", self.name);
                    self.return_scratch(wire);
                }
                None => {
                    debug_assert!(false, "crypto pool resolves every job");
                    self.return_scratch(wire);
                }
            }
        }
    }

    /// Map an emitted inner TCP packet back to its peer slot.
    fn route_tx_packet(&self, pkt: &[u8]) -> Option<usize> {
        let v6 = pkt.first().is_some_and(|b| b >> 4 == 6);
        let view = parse_inner(pkt, v6)?;
        if view.proto != 6 {
            return None;
        }
        let t = parse_tcp(view.l4)?;
        // The reply's (src:port → dst:port) reverses the flow key.
        let key = (view.dst, t.dport, view.src, t.sport);
        self.tcp_by_tuple
            .get(&key)
            .and_then(|h| {
                self.tcp
                    .get(h)
                    .map(|f| f.slot)
                    .or_else(|| self.tcp_dying.get(h).map(|(slot, _)| *slot))
            })
            .or_else(|| self.rst_hint.get(&key).copied())
    }

    /// Queue a wire datagram, bounded: past [`OUTBOX_CAP`] the oldest
    /// pending datagram is dropped (newest-wins lossy tail — a stale
    /// queued packet is worth less than the one that just arrived).
    /// The evicted buffer still goes back to the scratch pool.
    fn enqueue_outbox(&mut self, addr: SocketAddr, pkt: Vec<u8>) {
        if self.outbox.len() >= OUTBOX_CAP {
            if let Some((_, dropped)) = self.outbox.pop_front() {
                self.return_scratch(dropped);
            }
            trace!(
                "wireguard {}: outbox full — dropped oldest datagram",
                self.name
            );
        }
        self.outbox.push_back((addr, pkt));
    }

    /// Nonblocking sends, a [`WIRE_DRAIN_BUDGET`]-bounded batch at a
    /// time — one `sendmmsg` (a destination per `mmsghdr`, so roaming
    /// peers keep per-packet addressing) on Linux, one `sendmsg_x`
    /// (same, per `msghdr_x`) on macOS, a `try_send_to`
    /// loop elsewhere. A batch that stops short leaves the boundary
    /// datagram at the head of `staged`: replaying it surfaces the
    /// errno the mmsg call folded into the short count — `WouldBlock`
    /// requeues the remainder verbatim (a full socket defers the tail
    /// to the next pass), any other error logs and drops that one
    /// datagram while the rest of the batch continues — the same
    /// semantics as the per-packet loop. Sent and failed buffers both
    /// go back to the scratch pool.
    fn flush_outbox(&mut self) {
        if self.outbox.is_empty() {
            return;
        }
        let mut staged = std::mem::take(&mut self.staged);
        staged.clear();
        'drain: while !self.outbox.is_empty() {
            self.rx_heartbeat();
            for _ in 0..self.outbox.len().min(WIRE_DRAIN_BUDGET) {
                staged.push_back(self.outbox.pop_front().expect("bounded by len"));
            }
            loop {
                let sent = {
                    let count = staged.len().min(WIRE_DRAIN_BUDGET);
                    let mut refs: [(SocketAddr, &[u8]); WIRE_DRAIN_BUDGET] = [(
                        SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0),
                        &[],
                    );
                        WIRE_DRAIN_BUDGET];
                    for (slot, (a, p)) in refs[..count].iter_mut().zip(staged.iter()) {
                        *slot = (*a, p.as_slice());
                    }
                    self.endpoint.send_batch_to(&refs[..count])
                };
                for (_, pkt) in staged.drain(..sent) {
                    self.return_scratch(pkt);
                }
                if staged.is_empty() {
                    break;
                }
                let (addr, pkt) = staged.pop_front().expect("non-empty after partial batch");
                match self.endpoint.try_send_to(&pkt, addr) {
                    Ok(_) => self.return_scratch(pkt),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        while let Some(tail) = staged.pop_back() {
                            self.outbox.push_front(tail);
                        }
                        self.outbox.push_front((addr, pkt));
                        break 'drain;
                    }
                    Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {
                        self.return_scratch(pkt);
                        self.outbox.clear();
                        staged.clear();
                        break 'drain;
                    }
                    Err(e) => {
                        debug!(
                            "wireguard {}: endpoint send to {addr} failed: {e}",
                            self.name
                        );
                        self.return_scratch(pkt);
                    }
                }
            }
        }
        self.staged = staged;
    }

    // ── UDP flow liveness ────────────────────────────────────────────

    /// Prune dead UDP flows: a task that evicted itself drops its `rx`,
    /// making `tx` report closed. Idle timing is owned entirely by the
    /// flow task — it resets on client→remote writes *and* relayed
    /// replies, so a one-direction-idle flow is still legitimately
    /// alive and must not be actor-swept (the TProxy precedent —
    /// `tproxy/udp.rs` prunes dead tasks only).
    fn sweep_udp_flows(&mut self) {
        self.udp_flows.retain(|_, flow| !flow.tx.is_closed());
    }
}

/// Conn dead → drain the socket's rx to /dev/null instead of leaving
/// it full. An undrained rx keeps the advertised window pinned at 0:
/// the peer's smoltcp then holds `remote_win_len == 0`, its tx buffer
/// never flushes, the queued `TcpIo::Close` sits behind undrainable
/// `Data`, and both ends zombify (measured: `CloseWait`/`FinWait2`
/// pairs accumulating one per killed download, each pinning ~2 MiB).
/// With the buffer emptied the next ACK advertises a live window, the
/// peer flushes its backlog, its queued abort runs, and both sockets
/// reach `Closed` — a memmove-free drain since `recv` only consumes.
fn discard_socket_rx(st: &mut TcpFlow, socket: &mut tcp::Socket<'_>) -> bool {
    let mut drained = false;
    st.pending_read.clear();
    while socket.can_recv() {
        match socket.recv(|data| (data.len(), !data.is_empty())) {
            Ok(did_read) => drained |= did_read,
            Err(_) => break,
        }
    }
    drained
}

/// Forward buffered inbound TCP payload and EOF from `socket` into `st.read_tx`,
/// returning `true` if `socket`'s receive ring advanced.
fn pump_inbound_tcp_rx(st: &mut TcpFlow, socket: &mut tcp::Socket<'_>) -> bool {
    let mut smoltcp_dirty = false;
    while let Some(ev) = st.pending_read.pop_front() {
        match st.read_tx.try_send(ev) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(ev)) => {
                st.pending_read.push_front(ev);
                break;
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                smoltcp_dirty |= discard_socket_rx(st, socket);
                break;
            }
        }
    }
    if st.read_tx.is_closed() {
        smoltcp_dirty |= discard_socket_rx(st, socket);
    }
    while socket.can_recv() && st.pending_read.is_empty() {
        let chunk = socket.recv(|data| {
            let n = data.len().min(TCP_READ_CHUNK);
            (n, StreamEvent::Data(Bytes::copy_from_slice(&data[..n])))
        });
        match chunk {
            Ok(ev) => {
                smoltcp_dirty = true;
                match st.read_tx.try_send(ev) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(ev)) => {
                        st.pending_read.push_back(ev);
                        break;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        let _ = discard_socket_rx(st, socket);
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }
    if !st.eof_sent
        && st.spawned
        && st.pending_read.is_empty()
        && !socket.can_recv()
        && !socket.may_recv()
    {
        match st.read_tx.try_send(StreamEvent::Closed) {
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => st.eof_sent = true,
            Err(mpsc::error::TrySendError::Full(_)) => {}
        }
    }
    smoltcp_dirty
}

// ── inner packet parsing ──────────────────────────────────────────────

/// Parse just enough of an inner IP packet to demux and key flows:
/// addresses, protocol, L4 start. Returns `None` for malformed packets
/// and — deliberately — for fragments: the inner-MTU contract means a
/// legal inner datagram always arrives whole.
fn parse_inner(pkt: &[u8], v6: bool) -> Option<InnerView<'_>> {
    if v6 {
        if pkt.len() < 40 || pkt[0] >> 4 != 6 {
            return None;
        }
        let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
        let end = 40usize.checked_add(payload_len)?;
        if end > pkt.len() {
            return None;
        }
        let src = IpAddr::from(<[u8; 16]>::try_from(&pkt[8..24]).ok()?);
        let dst = IpAddr::from(<[u8; 16]>::try_from(&pkt[24..40]).ok()?);
        // Walk extension headers: hop-by-hop (0), routing (43), dest
        // options (60) use the (len+1)*8 form; fragment (44) drops.
        let mut nh = pkt[6];
        let mut off = 40usize;
        for _ in 0..8 {
            match nh {
                0 | 43 | 60 => {
                    if off + 2 > end {
                        return None;
                    }
                    let ext = pkt.get(off..off + 2)?;
                    nh = ext[0];
                    let len = (usize::from(ext[1]) + 1) * 8;
                    off = off.checked_add(len)?;
                    if off > end {
                        return None;
                    }
                }
                44 => return None, // fragment header
                _ => break,
            }
        }
        Some(InnerView {
            src,
            dst,
            proto: nh,
            l4: pkt.get(off..end)?,
        })
    } else {
        if pkt.len() < 20 || pkt[0] >> 4 != 4 {
            return None;
        }
        let ihl = usize::from(pkt[0] & 0x0f) * 4;
        if ihl < 20 || pkt.len() < ihl {
            return None;
        }
        // MF flag or nonzero fragment offset → drop (spec §6).
        if u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff != 0 {
            return None;
        }
        // `total_length` bounds the datagram — bytes the buffer carries
        // past it are padding, not payload, and must not reach the L4
        // checksum/demux (the WG decapsulator already clips, but this
        // parser must not rely on that upstream contract).
        let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
        if total_len > pkt.len() || ihl >= total_len {
            return None;
        }
        let end = total_len;
        let src = IpAddr::from(<[u8; 4]>::try_from(&pkt[12..16]).ok()?);
        let dst = IpAddr::from(<[u8; 4]>::try_from(&pkt[16..20]).ok()?);
        Some(InnerView {
            src,
            dst,
            proto: pkt[9],
            l4: pkt.get(ihl..end)?,
        })
    }
}

/// The TCP fields the demux needs — ports, validated data offset, and SYN/ACK/RST flags.
fn parse_tcp(l4: &[u8]) -> Option<TcpView> {
    if l4.len() < 20 {
        return None;
    }
    let sport = u16::from_be_bytes([l4[0], l4[1]]);
    let dport = u16::from_be_bytes([l4[2], l4[3]]);
    let data_off = usize::from(l4[12] >> 4) * 4;
    if sport == 0 || dport == 0 || data_off < 20 || data_off > l4.len() {
        return None;
    }
    let flags = l4[13];
    Some(TcpView {
        sport,
        dport,
        syn: flags & 0x02 != 0,
        ack: flags & 0x10 != 0,
        rst: flags & 0x04 != 0,
    })
}

/// Parse UDP header ports and clip payload to the declared UDP length field
/// (rejecting packets whose header length is `< 8` or exceeds `l4.len()`).
fn parse_udp(l4: &[u8]) -> Option<(u16, u16, &[u8])> {
    if l4.len() < 8 {
        return None;
    }
    let udp_len = usize::from(u16::from_be_bytes([l4[4], l4[5]]));
    if udp_len < 8 || udp_len > l4.len() {
        return None;
    }
    Some((
        u16::from_be_bytes([l4[0], l4[1]]),
        u16::from_be_bytes([l4[2], l4[3]]),
        &l4[8..udp_len],
    ))
}

#[cfg(test)]
mod tests {
    //! §11.1 actor rows — the listen pool, UDP flow liveness and queue
    //! bounds that have no demux-level equivalent.
    use super::*;
    use crate::wireguard::{WgListenerSpec, WgPeerSpec};
    use meow_dns::Resolver;
    use meow_trie::DomainTrie;
    use meow_tunnel::Tunnel;
    use smol_str::SmolStr;
    use std::net::Ipv4Addr;

    fn test_actor() -> WgActor {
        test_actor_peers(1)
    }

    /// An actor whose table has `n` peers — `inner_tcp` takes the slot
    /// directly, so the peers need only occupy table positions.
    fn test_actor_peers(n: usize) -> WgActor {
        let spec = WgListenerSpec {
            private_key: [0x5E; 32],
            peers: (0..n)
                .map(|i| WgPeerSpec {
                    public_key: [0xA0 + i as u8; 32],
                    preshared_key: None,
                    allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                    name: SmolStr::new(""),
                    reserved: None,
                })
                .collect(),
            mtu: 1420,
            udp: true,
            udp_timeout: Duration::from_secs(60),
        };
        actor_with_spec(spec)
    }

    /// An actor with `endpoints.len()` real-key peers; each peer given
    /// `Some(ep)` completes a full WireGuard handshake from `ep` so its
    /// responder session is active and ready to seal egress packets.
    fn test_actor_established_peers(endpoints: &[Option<SocketAddr>]) -> WgActor {
        use meow_wireguard::x25519;
        let server_secret = x25519::StaticSecret::from([0x5E; 32]);
        let server_public = x25519::PublicKey::from(&server_secret);
        let client_secrets: Vec<x25519::StaticSecret> = (0..endpoints.len())
            .map(|i| x25519::StaticSecret::from([0xA0 + i as u8; 32]))
            .collect();
        let spec = WgListenerSpec {
            private_key: server_secret.to_bytes(),
            peers: client_secrets
                .iter()
                .map(|s| WgPeerSpec {
                    public_key: x25519::PublicKey::from(s).to_bytes(),
                    preshared_key: None,
                    allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                    name: SmolStr::new(""),
                    reserved: None,
                })
                .collect(),
            mtu: 1420,
            udp: true,
            udp_timeout: Duration::from_secs(60),
        };
        let mut actor = actor_with_spec(spec);
        let mut work = vec![0u8; 4096];
        for (slot, (secret, ep_opt)) in client_secrets
            .into_iter()
            .zip(endpoints.iter().copied())
            .enumerate()
        {
            let Some(ep) = ep_opt else {
                continue;
            };
            let mut client = meow_wireguard::Tunn::new(secret, server_public, None, None, 0, None);
            let TunnResult::WriteToNetwork(init) =
                client.format_handshake_initiation(&mut work, false)
            else {
                panic!("init formats");
            };
            let n = init.len();
            actor.recv_buf[..n].copy_from_slice(init);
            actor.demux_one(ep, n);
            let (_, resp) = actor.outbox.pop_front().expect("handshake response");
            let TunnResult::WriteToNetwork(ka) =
                client.decapsulate(Some(ep.ip()), &resp, &mut work)
            else {
                panic!("keepalive formats");
            };
            let n = ka.len();
            actor.recv_buf[..n].copy_from_slice(ka);
            actor.demux_one(ep, n);
            actor.outbox.clear();
            actor.table.peers_mut()[slot].endpoint = Some(ep);
        }
        actor
    }

    /// An actor built on a caller-supplied spec — needed when a test
    /// must run real `Tunn` clients (the peer `public_key` has to be a
    /// derived key, not a byte pattern) or toggle `udp`.
    fn actor_with_spec(spec: WgListenerSpec) -> WgActor {
        let resolver = Arc::new(Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::Normal,
            DomainTrie::new(),
            false,
            true,
        ));
        let tunnel = Tunnel::new(resolver);
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        let (_tx, rx) = mpsc::channel(1);
        WgActor::new(
            WireGuardListener::new(tunnel, spec, "wg-test".into()),
            sock,
            rx,
            tokio::runtime::Handle::current(),
        )
        .expect("actor builds")
    }

    /// A checksummed inner IPv4 TCP segment `src:sport` → `dst:dport`
    /// with arbitrary flags — smoltcp only accepts a packet whose
    /// checksums verify, so the test builds them for real.
    fn seg_v4(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
    ) -> Vec<u8> {
        seg_v4_data(src, dst, sport, dport, seq, ack, flags, &[])
    }

    /// `seg_v4` carrying `payload` after the 20-octet TCP header — the
    /// wire form of bytes a peer's TCP delivered to the inner socket.
    #[allow(
        clippy::too_many_arguments,
        reason = "one parameter per wire field; a struct would only rename the list"
    )]
    fn seg_v4_data(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut p = vec![0u8; 40 + payload.len()];
        let total_len = p.len() as u16;
        p[0] = 0x45;
        p[2..4].copy_from_slice(&total_len.to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        let ip_sum = !inner_udp::checksum_fold(&p[..20]);
        p[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[28..32].copy_from_slice(&ack.to_be_bytes());
        p[32] = 0x50; // data offset 5
        p[33] = flags;
        p[34..36].copy_from_slice(&0xffffu16.to_be_bytes()); // window
        p[40..].copy_from_slice(payload);
        let mut pseudo = Vec::with_capacity(32 + payload.len());
        pseudo.extend_from_slice(&src.octets());
        pseudo.extend_from_slice(&dst.octets());
        pseudo.push(0);
        pseudo.push(6);
        pseudo.extend_from_slice(&(20u16 + payload.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(&p[20..]);
        let tcp_sum = !inner_udp::checksum_fold(&pseudo);
        p[36..38].copy_from_slice(&tcp_sum.to_be_bytes());
        p
    }

    /// A checksummed inner IPv4 SYN `src:sport` → `dst:dport`.
    fn syn_v4(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16) -> Vec<u8> {
        seg_v4(src, dst, sport, dport, 100, 0, 0x02)
    }

    /// Feed `pkt` through `inner_tcp` as peer `slot` — the feed half of
    /// a service pass, without wire framing.
    fn feed_tcp(actor: &mut WgActor, slot: usize, pkt: &[u8]) {
        let view = parse_inner(pkt, false).expect("test packet parses");
        actor.inner_tcp(slot, &Bytes::copy_from_slice(pkt), &view);
    }

    /// The poll half of a service pass, driven through the same
    /// `poll_stack` `service` itself runs: smoltcp consumes the rx
    /// queue under the burst loop, then the gated `post_poll` does
    /// registration/cleanup. Tests never re-spell a `poll_burst` call
    /// of their own — the binding under test is the production poll
    /// path, not the helper.
    fn poll_once(actor: &mut WgActor) {
        actor.poll_stack();
    }

    /// `tcp_listen_pool_lazy_alloc`: listeners are created per new
    /// dport, reused for the same dport, and the pool's cap evicts the
    /// oldest still-`Listen` occupant.
    #[tokio::test]
    async fn tcp_listen_pool_lazy_alloc() {
        let mut actor = test_actor();
        assert!(actor.ensure_listener(0, 80));
        assert!(actor.ensure_listener(0, 443));
        assert_eq!(actor.listen_pool.len(), 2);
        // Same (peer, dport) → the existing listener serves.
        assert!(actor.ensure_listener(0, 80));
        assert_eq!(actor.listen_pool.len(), 2);

        // Fill the pool to its cap, then one more dport must evict the
        // oldest entry (port 80 was created first).
        for port in 1000..1000 + (LISTEN_POOL_CAP - 2) as u16 {
            assert!(actor.ensure_listener(0, port), "dport {port} listens");
        }
        assert_eq!(actor.listen_pool.len(), LISTEN_POOL_CAP);
        assert!(actor.ensure_listener(0, 65000));
        assert_eq!(actor.listen_pool.len(), LISTEN_POOL_CAP);
        assert!(actor.listen_pool.contains_key(&(0, 65000)));
        assert!(
            !actor.listen_pool.contains_key(&(0, 80)),
            "oldest Listen entry evicted first"
        );
    }

    /// Errata E5: the LRU eviction only ever removes sockets still in
    /// `State::Listen` — a pool whose every entry already transitioned
    /// (SYN accepted → `SynReceived`) has nothing evictable, so the
    /// next dport's `ensure_listener` refuses instead of stealing a
    /// live flow socket.
    #[tokio::test]
    async fn listen_pool_evicts_only_listen_state() {
        let mut actor = test_actor();
        let ports: Vec<u16> = (2000..2000 + LISTEN_POOL_CAP as u16).collect();
        for &port in &ports {
            assert!(actor.ensure_listener(0, port));
        }
        // SYN into every listener → sockets leave `Listen` for
        // `SynReceived`; they are flows now, not pool placeholders.
        for (i, &port) in ports.iter().enumerate() {
            let pkt = syn_v4(
                "10.0.0.2".parse().unwrap(),
                "203.0.113.9".parse().unwrap(),
                40000 + i as u16,
                port,
            );
            actor.device.push_rx(pkt.into());
        }
        let now = SmolInstant::now();
        actor.iface.poll(now, &mut actor.device, &mut actor.sockets);
        for entry in actor.listen_pool.values() {
            for &h in &entry.handles {
                assert_ne!(
                    actor.sockets.get::<tcp::Socket>(h).state(),
                    tcp::State::Listen
                );
            }
        }
        assert!(
            !actor.evict_oldest_listener((0, 65000)),
            "a fully-transitioned pool has no Listen socket to evict"
        );
        assert!(
            !actor.ensure_listener(0, 65000),
            "no evictable socket → the new dport's SYN is refused"
        );
    }

    /// Self-eviction regression: when the key being filled is itself the
    /// oldest evictable occupant, the fill loop must not evict it out
    /// from under `have` — the pre-fix loop dropped the entry, recreated
    /// it via `or_insert` with a single handle, and still counted the
    /// snapshot upward, returning true on fewer placeholders than
    /// demanded. The fix exempts the filling key from candidacy, so the
    /// demand is met against other victims (or refused, E5-style).
    #[tokio::test]
    async fn ensure_listener_n_never_evicts_its_own_key() {
        let mut actor = test_actor();
        // The filling key parks one placeholder first, then the rest of
        // the pool fills behind newer entries.
        assert!(actor.ensure_listener(0, 80));
        for port in 1000..1000 + (LISTEN_POOL_CAP - 1) as u16 {
            assert!(actor.ensure_listener(0, port), "dport {port} listens");
        }
        assert_eq!(actor.listen_pool_handles.len(), LISTEN_POOL_CAP);
        // Pin (0, 80) as the unique LRU front — `Instant` resolution can
        // tie entries created in one burst, and `min_by_key` breaks ties
        // on HashMap order.
        actor
            .listen_pool
            .get_mut(&(0, 80))
            .expect("filling key parked")
            .created = Instant::now() - Duration::from_secs(60);

        assert!(
            actor.ensure_listener_n(0, 80, 3),
            "other occupants are evictable — the demand must be met"
        );
        let entry = actor
            .listen_pool
            .get(&(0, 80))
            .expect("filling key survives its own fill");
        assert_eq!(
            entry.handles.len(),
            3,
            "every demanded placeholder really parked"
        );
        for &h in &entry.handles {
            assert_eq!(
                actor.sockets.get::<tcp::Socket>(h).state(),
                tcp::State::Listen
            );
        }
    }

    /// M2 — `inner_udp_flow_dead_task_evict`: idle timing belongs to
    /// the flow task (it resets on client→remote writes *and* relayed
    /// replies), so the actor sweep must only reap flows whose channel
    /// died with the task — never a one-direction-idle but live flow.
    #[tokio::test]
    async fn inner_udp_flow_dead_task_evict() {
        let mut actor = test_actor();
        let live = UdpFlowKey {
            slot: 0,
            src: "10.0.0.2:1111".parse().unwrap(),
            dst: "8.8.8.8:53".parse().unwrap(),
        };
        let dead = UdpFlowKey {
            slot: 0,
            src: "10.0.0.2:2222".parse().unwrap(),
            dst: "1.1.1.1:53".parse().unwrap(),
        };
        let (tx_live, _rx_live) = mpsc::channel(1);
        let (tx_dead, rx_dead) = mpsc::channel::<Bytes>(1);
        drop(rx_dead); // the task exited — its send half reports closed
        actor.udp_flows.insert(live, UdpFlow { tx: tx_live });
        actor.udp_flows.insert(dead, UdpFlow { tx: tx_dead });
        actor.sweep_udp_flows();
        assert!(
            actor.udp_flows.contains_key(&live),
            "live one-direction-idle flow must not be actor-swept"
        );
        assert!(
            !actor.udp_flows.contains_key(&dead),
            "dead task's flow is reaped"
        );
    }

    /// `inner_udp_queue_full_drop`: the per-flow payload queue is
    /// bounded — a datagram arriving with a full queue drops silently
    /// (UDP semantics), never grows the queue, never panics.
    #[tokio::test]
    async fn inner_udp_queue_full_drop() {
        let mut actor = test_actor();
        let key = UdpFlowKey {
            slot: 0,
            src: "10.0.0.2:1111".parse().unwrap(),
            dst: "8.8.8.8:53".parse().unwrap(),
        };
        let (tx, _rx) = mpsc::channel(inner_udp::UDP_FLOW_QUEUE);
        actor.udp_flows.insert(key, UdpFlow { tx });
        // UDP header src=1111 dst=53 len=8+payload, cksum 0.
        let l4 = {
            let mut b = Vec::with_capacity(8);
            b.extend_from_slice(&1111u16.to_be_bytes());
            b.extend_from_slice(&53u16.to_be_bytes());
            b.extend_from_slice(&8u16.to_be_bytes());
            b.extend_from_slice(&0u16.to_be_bytes());
            b
        };
        let view = InnerView {
            src: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            dst: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            proto: 17,
            l4: &l4,
        };
        // Overflow the queue well past its bound; the excess drops.
        for _ in 0..inner_udp::UDP_FLOW_QUEUE + 20 {
            actor.inner_udp(0, &view);
        }
        let flow = actor.udp_flows.get(&key).expect("flow survives");
        assert_eq!(
            flow.tx.capacity(),
            0,
            "queue stays bounded — overflow datagrams dropped"
        );
        assert_eq!(actor.udp_flows.len(), 1);
    }

    // ── u3-review regressions ────────────────────────────────────────

    /// S2 — two peers racing SYNs to the same inner dport inside one
    /// poll: each accepted flow must be owned by the peer that fed its
    /// SYN, never by whichever placeholder socket accepted it.
    #[tokio::test]
    async fn tcp_same_dport_cross_peer_attribution() {
        let mut actor = test_actor_peers(2);
        let target: Ipv4Addr = "203.0.113.9".parse().unwrap();
        let a: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let b: Ipv4Addr = "10.0.0.3".parse().unwrap();
        let syn_a = syn_v4(a, target, 40000, 443);
        let syn_b = syn_v4(b, target, 40001, 443);
        feed_tcp(&mut actor, 0, &syn_a);
        feed_tcp(&mut actor, 1, &syn_b);
        poll_once(&mut actor);

        let h_a = actor.tcp_by_tuple[&(a.into(), 40000, target.into(), 443)];
        assert_eq!(actor.tcp[&h_a].slot, 0, "A's flow must be owned by peer A");
        let h_b = actor.tcp_by_tuple[&(b.into(), 40001, target.into(), 443)];
        assert_eq!(actor.tcp[&h_b].slot, 1, "B's flow must be owned by peer B");
    }

    /// S3 — an accepted tuple belongs to the peer that opened it: a
    /// segment for that exact 4-tuple arriving over a *different*
    /// peer's session is an injection and must never reach smoltcp
    /// (overlapping `allowed_ips` legitimately shares inner addresses).
    #[tokio::test]
    async fn tcp_cross_peer_tuple_injection_dropped() {
        let mut actor = test_actor_peers(2);
        let target: Ipv4Addr = "203.0.113.9".parse().unwrap();
        let a: Ipv4Addr = "10.0.0.2".parse().unwrap();
        // Peer A opens a flow.
        let syn = syn_v4(a, target, 40000, 443);
        feed_tcp(&mut actor, 0, &syn);
        poll_once(&mut actor);
        assert_eq!(actor.tcp.len(), 1);

        // Peer B replays A's exact tuple — silently refused.
        let queued = actor.device.rx_queue.len();
        let forged = seg_v4(a, target, 40000, 443, 101, 1, 0x10); // ACK
        feed_tcp(&mut actor, 1, &forged);
        assert_eq!(
            actor.device.rx_queue.len(),
            queued,
            "cross-peer segment on an owned tuple must not be fed"
        );
    }

    /// S1 — a socket closed with no flow/pool ownership must be reaped:
    /// each cap-gate abort used to orphan ~512KiB of socket buffers
    /// forever. The refusal RST still gets its dispatch first.
    #[tokio::test]
    async fn closed_orphan_sockets_reaped() {
        let mut actor = test_actor();
        // Cap 2 while connections set up: the in-flight set counts the
        // *current* SYN before the gate, so a fully-used cap would
        // never allow fresh listener demand — the refused leg below
        // tightens the cap *after* setup instead.
        actor.max_connections = 2;
        let client: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let target: Ipv4Addr = "203.0.113.9".parse().unwrap();

        for round in 0..4u16 {
            // Pre-allocate a `Listen` placeholder on port 443 that stays
            // unclaimed while a legit connection fills the cap elsewhere.
            assert!(actor.ensure_listener(0, 443));

            // A legit conn on another dport takes one cap slot.
            let good = syn_v4(client, target, 42000 + round, 80);
            feed_tcp(&mut actor, 0, &good);
            poll_once(&mut actor);
            assert_eq!(actor.tcp.len(), 1);

            // Tighten the cap under the established conn: a valid SYN
            // to the held dport accepts on the stale listener and is
            // aborted at the second gate — an orphaned `Closed`
            // socket the reaper must bury.
            actor.max_connections = 1;
            let refused = syn_v4(client, target, 43000 + round, 443);
            feed_tcp(&mut actor, 0, &refused);
            poll_once(&mut actor);
            actor.drain_device_tx();
            actor.max_connections = 2;

            // Conn churn: the next round starts under the cap again.
            let h = *actor.tcp.keys().next().expect("one flow live");
            actor.remove_tcp_flow(h);
            // One more pass so a deferred removal can land.
            poll_once(&mut actor);
        }

        let closed = actor
            .sockets
            .iter()
            .filter(|(_, s)| {
                matches!(s, smoltcp::socket::Socket::Tcp(t) if t.state() == tcp::State::Closed)
            })
            .count();
        assert!(
            closed <= 1,
            "orphaned Closed sockets must be reaped — {closed} still in the set"
        );
        assert!(
            actor.sockets.iter().count() <= 3,
            "socket set stays bounded — {}",
            actor.sockets.iter().count()
        );
    }

    /// wgsrv-fix-1 §I-1 — a killed flow parks its tuple in `tcp_dying`
    /// for one extra pass so the final RST still routes; the deferred
    /// erase in `dead_dying` must then dirty the post-poll gate on its
    /// own — a quiet pass that skips `post_poll` would strand the stale
    /// tuple mapping (and its `tcp_dying` entry) forever, dropping
    /// every same-tuple reconnect at the ownership check. The erase
    /// itself is also scoped to the handle the dead entry owned, so a
    /// rebuilt claim on the tuple can never be taken down with it.
    #[tokio::test]
    async fn dead_flow_tuple_rebuild_survives_deferred_erase() {
        let mut actor = test_actor();
        actor.max_connections = 4;
        let client: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let target: Ipv4Addr = "203.0.113.9".parse().unwrap();
        let key: InnerTuple = (client.into(), 44000, target.into(), 443);

        // A live conn on the tuple.
        let syn = syn_v4(client, target, 44000, 443);
        feed_tcp(&mut actor, 0, &syn);
        poll_once(&mut actor);
        let h1 = actor.tcp_by_tuple[&key];

        // Conn death: `service_tcp` moves it to `tcp_dying` +
        // `pending_close`; the abort's RST emits on the next poll.
        actor.sockets.get_mut::<tcp::Socket>(h1).abort();
        actor.service_tcp();
        assert!(!actor.tcp.contains_key(&h1));
        assert!(actor.tcp_dying.contains_key(&h1));

        // The reap pass buries the socket and defers the table erase
        // one pass via `dead_dying`; drain the emitted RST here.
        poll_once(&mut actor);
        actor.drain_device_tx();
        assert_eq!(actor.dead_dying, vec![h1]);
        assert_eq!(actor.tcp_by_tuple.get(&key), Some(&h1));

        // The quiet pass: nothing fed, nothing queued to emit — the
        // deferred erase alone must still pull `post_poll` (the §I-1
        // dirty-gate bug left these entries stranded forever).
        assert!(actor.device.rx_queue.is_empty());
        assert!(actor.device.tx_queue.is_empty());
        actor.service();
        assert!(
            actor.dead_dying.is_empty() && actor.tcp_dying.is_empty(),
            "deferred erase drains on a pass with no other dirty signal"
        );
        assert!(!actor.tcp_by_tuple.contains_key(&key));

        // Same-tuple rebuild: a fresh SYN claims the tuple cleanly and
        // the already-run erase can't reach the new mapping.
        let syn2 = syn_v4(client, target, 44000, 443);
        feed_tcp(&mut actor, 0, &syn2);
        poll_once(&mut actor);
        let h2 = actor.tcp_by_tuple[&key];
        assert_eq!(actor.tcp[&h2].slot, 0);

        // If a rebuilt claim ever lands while a deferred erase is
        // still queued, the drain must skip it: the erase only removes
        // a mapping that still points at the dead entry's own handle.
        // (A fresh listener handle stands in for the dead flow's —
        // socket handles are unique, so `hx` can't equal `h2`.)
        assert!(actor.ensure_listener(0, 65000));
        let hx = *actor
            .listen_pool_handles
            .iter()
            .next()
            .expect("the 65000 listener's handle");
        actor.tcp_dying.insert(hx, (0, key));
        actor.dead_dying.push(hx);
        actor.reap_orphaned_sockets();
        assert_eq!(
            actor.tcp_by_tuple.get(&key),
            Some(&h2),
            "a queued erase must not take a rebuilt mapping down"
        );
        assert!(actor.tcp.contains_key(&h2));
    }

    /// `discard_socket_rx` — the dead-conn drain, inbound shape: the
    /// route task half-closed the flow (FIN flowing → `graceful_close`),
    /// then died while the peer still had tail bytes in flight — the
    /// `FinWait` zombie pair the fn's doc names. The pinned observables,
    /// all through the real `service_tcp` pass: the `Closed` channel arm
    /// calls the discard, the socket's rx residue empties (the advertised
    /// window un-pins on the next ACK), and the events parked in
    /// `pending_read` go with it. The socket itself survives — a
    /// graceful close never aborts — so the drain, not teardown, is
    /// what the assertions see.
    #[tokio::test]
    async fn discard_socket_rx_drains_residue_on_dead_conn() {
        let mut actor = test_actor();
        let client: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let target: Ipv4Addr = "203.0.113.9".parse().unwrap();
        let key: InnerTuple = (client.into(), 40000, target.into(), 443);

        feed_tcp(&mut actor, 0, &syn_v4(client, target, 40000, 443));
        poll_once(&mut actor);
        let handle = actor.tcp_by_tuple[&key];
        let syn_ack = actor
            .device
            .tx_queue
            .back()
            .expect("the accept emitted a SYN-ACK");
        let server_isn = u32::from_be_bytes(syn_ack[24..28].try_into().unwrap());

        // Handshake ACK → Established.
        let ack = seg_v4(
            client,
            target,
            40000,
            443,
            101,
            server_isn.wrapping_add(1),
            0x10,
        );
        feed_tcp(&mut actor, 0, &ack);
        poll_once(&mut actor);
        assert_eq!(
            actor.sockets.get::<tcp::Socket>(handle).state(),
            tcp::State::Established
        );

        // The route task already spawned (`spawned`), sends its FIN —
        // a real `TcpIo::Shutdown` down the conn channel — then dies:
        // both ends it was handed close (`read_rx`/`write_tx` are the
        // stream's own ends pre-spawn, so dropping them is the conn
        // death, not bookkeeping noise).
        {
            let st = actor.tcp.get_mut(&handle).expect("flow state");
            st.spawned = true;
            st.write_tx
                .as_ref()
                .expect("pre-spawn flow still holds write_tx")
                .try_send(TcpIo::Shutdown)
                .expect("channel has room");
        }
        actor.service_tcp(); // consumes Shutdown → close() + graceful_close
        assert_eq!(
            actor.sockets.get::<tcp::Socket>(handle).state(),
            tcp::State::FinWait1
        );
        {
            let st = actor.tcp.get_mut(&handle).expect("flow state");
            drop(st.read_rx.take());
            drop(st.write_tx.take());
            // Two events parked behind the dead channel — `clear()`'s
            // half of the drain.
            st.pending_read
                .push_back(StreamEvent::Data(Bytes::from_static(b"x")));
            st.pending_read
                .push_back(StreamEvent::Data(Bytes::from_static(b"y")));
        }

        // Residue: tail data lands after the conn is gone.
        let data = seg_v4_data(
            client,
            target,
            40000,
            443,
            101,
            server_isn.wrapping_add(1),
            0x18,
            b"dead-conn residue",
        );
        feed_tcp(&mut actor, 0, &data);
        poll_once(&mut actor);
        assert!(
            actor.sockets.get::<tcp::Socket>(handle).recv_queue() > 0,
            "rx residue must be present for the drain to matter"
        );

        actor.service_tcp();

        let socket = actor.sockets.get::<tcp::Socket>(handle);
        assert_eq!(
            socket.recv_queue(),
            0,
            "the discard must empty the rx buffer so the window un-pins"
        );
        assert!(!socket.can_recv());
        assert!(actor.tcp[&handle].pending_read.is_empty());
        assert!(
            actor.tcp.contains_key(&handle),
            "a graceful close never aborts — the drain emptied rx, not teardown"
        );
    }

    /// The other half of the zombie: the route task died *after* its
    /// FIN went out (`graceful_close`), and the peer never closes back
    /// — it keeps streaming into the discard drain. `conn_gone` can
    /// never enqueue `Close` while `graceful_close` holds, and
    /// smoltcp's FinWait has no timeout of its own, so without
    /// [`TCP_ORPHAN_GRACE`] the socket outlives the whole session. The
    /// bound pins both sides of it: the socket must survive inside the
    /// grace (a real close may still complete) and must be aborted
    /// past it.
    #[tokio::test]
    async fn orphan_grace_aborts_socket_past_deadline() {
        let mut actor = test_actor();
        let client: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let target: Ipv4Addr = "203.0.113.9".parse().unwrap();
        let key: InnerTuple = (client.into(), 40000, target.into(), 443);

        feed_tcp(&mut actor, 0, &syn_v4(client, target, 40000, 443));
        poll_once(&mut actor);
        let handle = actor.tcp_by_tuple[&key];
        let syn_ack = actor
            .device
            .tx_queue
            .back()
            .expect("the accept emitted a SYN-ACK");
        let server_isn = u32::from_be_bytes(syn_ack[24..28].try_into().unwrap());

        // Handshake ACK → Established.
        let ack = seg_v4(
            client,
            target,
            40000,
            443,
            101,
            server_isn.wrapping_add(1),
            0x10,
        );
        feed_tcp(&mut actor, 0, &ack);
        poll_once(&mut actor);
        assert_eq!(
            actor.sockets.get::<tcp::Socket>(handle).state(),
            tcp::State::Established
        );

        // Graceful half-close (FIN out), then the route task dies —
        // both ends it was handed close.
        {
            let st = actor.tcp.get_mut(&handle).expect("flow state");
            st.spawned = true;
            st.write_tx
                .as_ref()
                .expect("pre-spawn flow still holds write_tx")
                .try_send(TcpIo::Shutdown)
                .expect("channel has room");
        }
        actor.service_tcp(); // consumes Shutdown → close() + graceful_close
        assert_eq!(
            actor.sockets.get::<tcp::Socket>(handle).state(),
            tcp::State::FinWait1
        );
        {
            let st = actor.tcp.get_mut(&handle).expect("flow state");
            drop(st.read_rx.take());
            drop(st.write_tx.take());
        }

        // The first pass only arms the deadline: inside the grace the
        // socket must survive — a real close may still be completing.
        actor.service_tcp();
        assert!(actor.tcp.contains_key(&handle));
        assert!(actor.tcp[&handle].dead_since.is_some());

        // The peer keeps streaming instead of closing: the discard
        // drain eats its segment — the zombie window-stays-open case —
        // and the socket still survives while grace has not elapsed.
        let data = seg_v4_data(
            client,
            target,
            40000,
            443,
            101,
            server_isn.wrapping_add(1),
            0x18,
            b"peer that never closes",
        );
        feed_tcp(&mut actor, 0, &data);
        poll_once(&mut actor);
        actor.service_tcp();
        assert_eq!(actor.sockets.get::<tcp::Socket>(handle).recv_queue(), 0);
        assert!(
            actor.tcp.contains_key(&handle),
            "inside the grace the socket must not be torn down"
        );

        // Grace expiry → abort: the flow is reaped and the abort's RST
        // goes out on the next dispatch so the peer's stream stops.
        actor.tcp.get_mut(&handle).expect("flow state").dead_since =
            Some(Instant::now() - TCP_ORPHAN_GRACE);
        actor.service_tcp();
        assert!(
            !actor.tcp.contains_key(&handle),
            "the orphaned socket must be reaped once grace expires"
        );

        // The reap machinery finishes what the abort started — the
        // `pending_close` → `dead_dying` deferred-erase chain
        // `dead_flow_tuple_rebuild_survives_deferred_erase` pins: the
        // RST dispatches on this poll while the socket is buried, the
        // drain routes it through `tcp_dying`, and the next pass
        // erases the dying/tuple entries together.
        actor.poll_stack();
        actor.drain_device_tx();
        actor.poll_stack();
        assert!(
            !actor.tcp_dying.contains_key(&handle),
            "the reaped flow's dying entry must be erased"
        );
        assert!(
            !actor.tcp_by_tuple.contains_key(&key),
            "the reaped flow's tuple mapping must be erased"
        );
        assert!(
            actor.pending_close.is_empty() && actor.dead_dying.is_empty(),
            "the deferred close bookkeeping must drain with the socket"
        );
    }

    /// F3 — the IPv4 `total_length` field bounds the L4 slice: bytes a
    /// buffer carries past it are link padding, not payload, and must
    /// not reach the demux/checksum path.
    #[test]
    fn parse_inner_v4_total_length_clips_l4() {
        let mut pkt = vec![0u8; 48];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes()); // 20B hdr + 8B UDP
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        // The 20-byte padding tail must not leak into `l4`.
        let view = parse_inner(&pkt, false).expect("parses");
        assert_eq!(view.proto, 17);
        assert_eq!(view.l4.len(), 8);

        // A total_length shorter than the header itself is malformed.
        pkt[2..4].copy_from_slice(&16u16.to_be_bytes());
        assert!(parse_inner(&pkt, false).is_none());
    }

    /// mac-perf regression (T1) — one service pass must emit more than a
    /// single TCP segment per flow. Before smoltcp 0.13, `Interface::
    /// poll` egressed at most one segment per socket per call, so the
    /// old single-poll pass capped a bulk flow at ~1 segment per
    /// inner-RTT wake (~285 KB/s measured on a real peer); 0.13's poll
    /// drains socket egress internally, which makes this the smoke pin
    /// that a queued multi-segment write lands in `tx_queue` as one
    /// burst inside a pass. The count is asserted mid-service —
    /// `drain_device_tx` always empties `tx_queue`, so between the
    /// poll and the drain is the only place it is visible. The
    /// poll-count budget itself is pinned in `meow-wgstack`'s
    /// `poll_burst_budgeted` tests.
    #[tokio::test]
    async fn service_pass_egresses_a_segment_burst() {
        let mut actor = test_actor();
        let client: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let target: Ipv4Addr = "203.0.113.9".parse().unwrap();
        let key: InnerTuple = (client.into(), 40000, target.into(), 443);

        // SYN → SYN-ACK: learn the accepted socket's ISN off the wire
        // (it is chosen from the interface's random seed).
        feed_tcp(&mut actor, 0, &syn_v4(client, target, 40000, 443));
        poll_once(&mut actor);
        let handle = actor.tcp_by_tuple[&key];
        let syn_ack = actor
            .device
            .tx_queue
            .back()
            .expect("the accept emitted a SYN-ACK");
        let server_isn = u32::from_be_bytes(syn_ack[24..28].try_into().unwrap());

        // The listener placeholder carries TCP_NODELAY and the 1 ms
        // ACK delay onto the accepted socket — same object, no accept
        // queue — the server-side twin of the pump's dial-time
        // `set_nagle_enabled` / `set_ack_delay`.
        let sock = actor.sockets.get::<tcp::Socket>(handle);
        assert!(
            !sock.nagle_enabled(),
            "accepted flow must inherit the listener's TCP_NODELAY"
        );
        assert_eq!(
            sock.ack_delay(),
            Some(smoltcp::time::Duration::from_millis(1)),
            "accepted flow must inherit the listener's 1 ms ACK delay"
        );

        // The handshake ACK (client's SYN was seq 100) → Established.
        let ack = seg_v4(
            client,
            target,
            40000,
            443,
            101,
            server_isn.wrapping_add(1),
            0x10,
        );
        feed_tcp(&mut actor, 0, &ack);
        poll_once(&mut actor);
        assert_eq!(
            actor.sockets.get::<tcp::Socket>(handle).state(),
            tcp::State::Established
        );
        actor.device.tx_queue.clear(); // count data segments only

        // 32 KiB ≈ 61 segments at the 536-octet DEFAULT_MSS the
        // optionless test SYN negotiates — far past one segment and
        // inside the peer's 65535-octet window.
        actor
            .tcp
            .get_mut(&handle)
            .expect("flow registered")
            .out
            .push_back(TcpIo::Data(Bytes::from(vec![0xAB; 32 * 1024])));
        actor.service_tcp(); // the conn→socket drain fills the tx buffer
                             // The same poll step `service()` runs — the pin is on the
                             // service-pass poll loop, not on `poll_burst` the helper.
        actor.poll_stack();
        assert!(
            actor.device.tx_queue.len() >= 10,
            "one pass must burst a multi-segment write, got {}",
            actor.device.tx_queue.len()
        );
    }

    /// wgsrv-fix-1 §I-3 — a same-batch burst of same-dport SYNs each
    /// needs its own `Listen` placeholder: a smoltcp listener has no
    /// accept queue (one SYN leaves `Listen`), so a single shared
    /// placeholder RST'd every tail SYN of the burst.
    #[tokio::test]
    async fn concurrent_syns_same_dport_all_get_placeholder() {
        let mut actor = test_actor();
        actor.max_connections = 10;
        let client: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let target: Ipv4Addr = "203.0.113.9".parse().unwrap();
        for sport in 40001..=40003 {
            let syn = syn_v4(client, target, sport, 443);
            feed_tcp(&mut actor, 0, &syn);
        }
        assert_eq!(actor.in_flight_syns.len(), 3);
        assert_eq!(
            actor.listen_pool_handles.len(),
            3,
            "one placeholder per same-batch in-flight SYN"
        );

        poll_once(&mut actor);
        assert_eq!(actor.tcp.len(), 3, "every SYN in the batch accepts");
        for sport in 40001..=40003 {
            let key: InnerTuple = (client.into(), sport, target.into(), 443);
            let h = actor.tcp_by_tuple[&key];
            assert_eq!(actor.tcp[&h].slot, 0);
        }
    }

    /// wgsrv-fix-1 §I-3 — a retransmitted SYN dedups in
    /// `in_flight_syns`, so the batch count asks for no second
    /// placeholder; a genuinely different sport does ask.
    #[tokio::test]
    async fn concurrent_syns_retransmit_no_extra_placeholder() {
        let mut actor = test_actor();
        actor.max_connections = 10;
        let client: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let target: Ipv4Addr = "203.0.113.9".parse().unwrap();

        let syn = syn_v4(client, target, 40001, 443);
        feed_tcp(&mut actor, 0, &syn);
        feed_tcp(&mut actor, 0, &syn);
        assert_eq!(
            actor.in_flight_syns.len(),
            1,
            "a retransmitted SYN dedups by tuple"
        );
        assert_eq!(actor.listen_pool_handles.len(), 1);

        let other = syn_v4(client, target, 40002, 443);
        feed_tcp(&mut actor, 0, &other);
        assert_eq!(actor.in_flight_syns.len(), 2);
        assert_eq!(actor.listen_pool_handles.len(), 2);
    }

    /// M4 — a retransmitted SYN counts once toward the cap: the
    /// in-flight half of `max_connections` dedups by tuple.
    #[tokio::test]
    async fn in_flight_syn_retransmit_dedup() {
        let mut actor = test_actor();
        // Cap 3: the in-flight set counts the *current* SYN before
        // the gate, so each distinct tuple needs its own slot of
        // headroom to demand a listener.
        actor.max_connections = 3;
        let client: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let target: Ipv4Addr = "203.0.113.9".parse().unwrap();

        // The same SYN fed twice (a retransmit) must not double-count.
        let syn = syn_v4(client, target, 40000, 443);
        feed_tcp(&mut actor, 0, &syn);
        feed_tcp(&mut actor, 0, &syn);
        assert_eq!(actor.listen_pool.len(), 1);

        // A second dport still gets its placeholder — the cap was not
        // spent on the duplicate.
        let other = syn_v4(client, target, 40001, 444);
        feed_tcp(&mut actor, 0, &other);
        assert_eq!(
            actor.listen_pool.len(),
            2,
            "a retransmitted SYN must not consume the in-flight cap"
        );
    }

    // ── prfix2 coverage pins ─────────────────────────────────────────

    /// `parse_inner`'s silent-drop matrix — fragments, truncations and
    /// version mismatches all return `None`. A first fragment reaching
    /// the demux would be misread as a UDP/TCP header into a flow.
    #[test]
    fn parse_inner_drops_malformed_and_fragments() {
        // Baseline: a plain v4 UDP datagram parses.
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        assert!(parse_inner(&pkt, false).is_some());

        // v4 MF flag and nonzero fragment offset both drop.
        let mut frag = pkt.clone();
        frag[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        assert!(parse_inner(&frag, false).is_none(), "v4 MF fragment");
        frag[6..8].copy_from_slice(&0x0040u16.to_be_bytes());
        assert!(parse_inner(&frag, false).is_none(), "v4 offset fragment");

        // IHL < 20, header truncated below IHL, wrong version nibble.
        let mut ihl = pkt.clone();
        ihl[0] = 0x44;
        assert!(parse_inner(&ihl, false).is_none(), "ihl < 20");
        assert!(parse_inner(&pkt[..10], false).is_none(), "short v4 header");
        let mut ver = pkt.clone();
        ver[0] = 0x65;
        assert!(parse_inner(&ver, false).is_none(), "v6 nibble in v4 path");

        // v6 with a fragment header (nexthdr 44) drops; a short packet
        // or a v4 nibble in the v6 path drops too.
        let mut v6 = vec![0u8; 48];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&8u16.to_be_bytes());
        v6[6] = 17;
        v6[8] = 0xfd;
        v6[24] = 0xfd;
        assert!(parse_inner(&v6, true).is_some());
        v6[6] = 44;
        assert!(parse_inner(&v6, true).is_none(), "v6 fragment header");
        assert!(parse_inner(&v6[..30], true).is_none(), "short v6 header");
        let mut v6v = v6.clone();
        v6v[0] = 0x45;
        assert!(parse_inner(&v6v, true).is_none(), "v4 nibble in v6 path");

        // A hop-by-hop chain deeper than the 8-header walk bound stops
        // walking — it must not surface as TCP/UDP to the demux.
        let mut deep = vec![0u8; 40 + 9 * 8];
        deep[0] = 0x60;
        deep[4..6].copy_from_slice(&((9 * 8) as u16).to_be_bytes());
        deep[6] = 0; // hop-by-hop, each 8B header pointing at the next
        for i in 0..9 {
            deep[40 + i * 8] = 0;
            deep[40 + i * 8 + 1] = 0;
        }
        let deep_view = parse_inner(&deep, true);
        assert!(
            deep_view.is_none_or(|v| v.proto != 6 && v.proto != 17),
            "an over-deep ext chain must not demux as TCP/UDP"
        );
    }

    /// `udp: false` must drop inner UDP datagrams before any flow
    /// spawns — the `udp_enabled` switch semantics (spawn_listener
    /// e2e only ever runs `udp: true`).
    #[tokio::test]
    async fn udp_disabled_drops_inner_udp() {
        let mut actor = test_actor();
        actor.udp_enabled = false;
        // v4 UDP 10.0.0.2:1111 → 8.8.8.8:53.
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 2]);
        pkt[16..20].copy_from_slice(&[8, 8, 8, 8]);
        pkt[20..22].copy_from_slice(&1111u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&53u16.to_be_bytes());
        pkt[24..26].copy_from_slice(&8u16.to_be_bytes());
        actor.handle_inner(0, &pkt.clone().into(), false);
        assert!(actor.udp_flows.is_empty(), "udp:false must not open a flow");

        // Same packet with udp:true opens the flow — polarity pin.
        actor.udp_enabled = true;
        actor.handle_inner(0, &pkt.into(), false);
        assert_eq!(actor.udp_flows.len(), 1, "udp:true opens the flow");
    }

    /// `demux_one` scrubs inbound reserved bytes 1..4 *before* the
    /// demux sees them (a WARP-style stamped init must still process)
    /// and restores `recv_buf` to full length — a truncated buffer
    /// would silently cap every later datagram at the last size.
    #[tokio::test]
    async fn demux_one_scrubs_reserved_and_restores_buffer() {
        use meow_wireguard::x25519;
        let server_secret = x25519::StaticSecret::from([0x5E; 32]);
        let server_public = x25519::PublicKey::from(&server_secret);
        let client_secret = x25519::StaticSecret::from([0xA0; 32]);
        let client_public = x25519::PublicKey::from(&client_secret);
        let spec = WgListenerSpec {
            private_key: server_secret.to_bytes(),
            peers: vec![WgPeerSpec {
                public_key: client_public.to_bytes(),
                preshared_key: None,
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                name: SmolStr::new(""),
                reserved: None,
            }],
            mtu: 1420,
            udp: true,
            udp_timeout: Duration::from_secs(60),
        };
        let mut actor = actor_with_spec(spec);
        let mut client =
            meow_wireguard::Tunn::new(client_secret, server_public, None, None, 0, None);
        let mut work = vec![0u8; 4096];
        let TunnResult::WriteToNetwork(init) = client.format_handshake_initiation(&mut work, false)
        else {
            panic!("init formats");
        };
        // WARP-style stamp over bytes 1..4 — the actor must erase it
        // before the demux's type/index check.
        init[1..4].copy_from_slice(&[0xAA, 0xBB, 0xCC]);
        let n = init.len();
        actor.recv_buf[..n].copy_from_slice(init);
        let src: SocketAddr = "127.0.0.1:51001".parse().unwrap();
        actor.demux_one(src, n);
        assert!(
            matches!(actor.outbox.front(), Some((addr, _)) if *addr == src),
            "the scrubbed init must produce a handshake response: {:?}",
            actor.outbox.front()
        );
        assert_eq!(
            actor.recv_buf.len(),
            1420 + 256,
            "recv_buf keeps its full length for the next datagram"
        );
    }

    /// `OUTBOX_CAP` drop-oldest: past the cap the *oldest* queued
    /// datagram is evicted, the queue stays bounded, and nothing
    /// panics — the m4 bounded-outbox pin.
    #[tokio::test]
    async fn outbox_cap_drops_oldest() {
        let mut actor = test_actor();
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        for i in 0..OUTBOX_CAP + 5 {
            actor.enqueue_outbox(addr, vec![i as u8]);
        }
        assert_eq!(actor.outbox.len(), OUTBOX_CAP, "outbox stays bounded");
        assert_eq!(
            actor.outbox.front().expect("nonempty").1,
            vec![5u8],
            "the oldest entries were evicted"
        );
    }

    /// `OUTBOX_DATA_CAP` admission gate: with the outbox at the data
    /// bound, `drain_device_tx` must not pull — the `tx_queue` residue
    /// waits for flush-made room instead of staging into the
    /// drop-oldest zone.
    #[tokio::test]
    async fn drain_device_tx_gates_on_outbox_data_cap() {
        let mut actor = test_actor();
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        for _ in 0..OUTBOX_DATA_CAP {
            actor.outbox.push_back((addr, vec![0u8]));
        }
        actor.device.tx_queue.push_back(vec![1u8; 64]);
        actor.drain_device_tx();
        assert_eq!(
            actor.device.tx_queue.len(),
            1,
            "gated drain leaves the tx_queue residue for the next pass"
        );
        assert_eq!(actor.outbox.len(), OUTBOX_DATA_CAP);
    }

    /// `rst_hint` peer attribution: an unmatched TCP segment triggers
    /// smoltcp's rst_reply, which must be encrypted under the peer
    /// whose session fed the segment — a two-peer table makes a
    /// misroute observable via the outbox destination.
    #[tokio::test]
    async fn rst_hint_routes_stray_rst_to_feeding_peer() {
        let ep_b: SocketAddr = "192.0.2.1:51002".parse().unwrap();
        // Peer 1 is the only one with an established session & endpoint —
        // a reply routed to it proves the hint, not the tuple, picked slot 1.
        let mut actor = test_actor_established_peers(&[None, Some(ep_b)]);
        // An ACK to a tuple nothing claims — smoltcp answers RST.
        let seg = seg_v4(
            "10.0.0.3".parse().unwrap(),
            "203.0.113.9".parse().unwrap(),
            41000,
            9999,
            1,
            1,
            0x10,
        );
        feed_tcp(&mut actor, 1, &seg);
        let now = SmolInstant::now();
        actor.iface.poll(now, &mut actor.device, &mut actor.sockets);
        actor.drain_device_tx();
        assert_eq!(
            actor.outbox.len(),
            1,
            "the stray segment produced one RST: {:?}",
            actor.outbox
        );
        assert_eq!(
            actor.outbox[0].0, ep_b,
            "the RST must encrypt under peer 1's session toward its endpoint"
        );
        assert_eq!(
            actor.outbox[0].1[0], 4,
            "the outbox packet must be an encrypted WG data packet, not a handshake init"
        );
    }

    // ── flush_outbox / scratch-pool pins ─────────────────────────

    /// Yield the test task so the endpoint's bridge tasks get executor
    /// time — under `current_thread` they run only at await points,
    /// and the parked `recv_from` poll gives them one.
    async fn arm_writable(endpoint: &mut BridgedEndpoint) {
        let mut buf = [0u8; 16];
        let _ =
            tokio::time::timeout(Duration::from_millis(250), endpoint.recv_from(&mut buf)).await;
    }

    /// Drain `expected` datagrams off a receiver, in wire order.
    /// Loopback delivery is not synchronous with the sender's `send` —
    /// on Linux each datagram crosses a softirq backlog first, so keep
    /// polling until the count is met or the deadline passes.
    async fn drain_received(receiver: &tokio::net::UdpSocket, expected: usize) -> Vec<Vec<u8>> {
        let mut got: Vec<Vec<u8>> = Vec::new();
        let mut buf = vec![0u8; 65536];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while got.len() < expected {
            match tokio::time::timeout_at(deadline, receiver.readable()).await {
                Ok(r) => r.expect("receiver readable"),
                Err(_) => break,
            }
            while let Ok(n) = receiver.try_recv(&mut buf) {
                got.push(buf[..n].to_vec());
            }
        }
        got
    }

    /// A short batch must requeue the boundary and its successors
    /// ahead of the old tail, with each destination intact.
    #[tokio::test(flavor = "current_thread")]
    async fn flush_outbox_wouldblock_requeue_preserves_order() {
        const QUEUE: usize = 4 * WIRE_DRAIN_BUDGET;
        const PRIMED: usize = 16;
        const TOTAL: usize = QUEUE + WIRE_DRAIN_BUDGET + 2;
        const RECEIVERS: usize = 32;

        // Spread the burst so each peer buffers at most 32 datagrams
        // before the next flush. Receivers can drain after the bridge
        // sends without racing the kernel receive buffer.
        let mut peers = Vec::with_capacity(RECEIVERS);
        for _ in 0..RECEIVERS {
            let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("bind receiver");
            socket2::SockRef::from(&receiver)
                .set_recv_buffer_size(128 * 1024)
                .expect("size receive buffer");
            let addr = receiver.local_addr().expect("receiver addr");
            peers.push((receiver, addr));
        }

        let expected: Vec<_> = (0..TOTAL)
            .map(|i| (peers[i % RECEIVERS].1, (i as u16).to_be_bytes().to_vec()))
            .collect();
        let mut actor = test_actor();

        // Prime part of the channel so it fills mid-batch. The bridge
        // cannot consume anything until this task yields.
        for (addr, pkt) in &expected[..PRIMED] {
            actor
                .endpoint
                .try_send_to(pkt, *addr)
                .expect("prime channel");
        }
        for (addr, pkt) in &expected[PRIMED..] {
            let mut scratch = Vec::with_capacity(actor.scratch_len);
            scratch.extend_from_slice(pkt);
            actor.outbox.push_back((*addr, scratch));
        }

        actor.flush_outbox();
        assert!(
            actor.outbox.iter().eq(&expected[QUEUE..]),
            "outbox preserves the boundary, its successors, and the old tail with their destinations"
        );

        // Confirm delivery of the first queue-full before retrying.
        // Check ordering and addressing separately at each peer.
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut buf = [0; 16];
            for (i, (_, want)) in expected.iter().enumerate() {
                if i == QUEUE {
                    actor.flush_outbox();
                    assert!(actor.outbox.is_empty(), "drained channel takes the requeue");
                }
                let n = peers[i % RECEIVERS]
                    .0
                    .recv(&mut buf)
                    .await
                    .expect("receive datagram");
                assert_eq!(&buf[..n], want.as_slice(), "datagram {i}");
            }
        })
        .await
        .expect("TX bridge must deliver both flushes");
    }

    /// A datagram the kernel refuses (oversized → `EMSGSIZE` on every
    /// platform) is dropped — exactly that one — while its successors
    /// continue in order. Under the `BridgedEndpoint` the verdict now
    /// lands inside the TX bridge's boundary retry: the channel accepts
    /// every datagram (so the whole outbox drains and every buffer
    /// pools), and the wire observes the same outcome — only the
    /// failing datagram missing.
    #[tokio::test]
    async fn flush_outbox_boundary_error_drops_only_that_datagram() {
        let receiver_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
        receiver_std
            .set_nonblocking(true)
            .expect("receiver nonblocking");
        let peer = receiver_std.local_addr().expect("receiver addr");
        let mut actor = test_actor();

        // Arm the reactor readiness: `try_send_to` must reach the
        // kernel for EMSGSIZE rather than WouldBlock-ing on a cold
        // gate.
        arm_writable(&mut actor.endpoint).await;

        let oversized = vec![0xEE; 70_000]; // > 65 507 max UDP payload
        let scratch_len = actor.scratch_len;
        let tag = move |t: u8| {
            let mut v = Vec::with_capacity(scratch_len);
            v.push(t);
            v
        };
        actor.outbox.push_back((peer, tag(0)));
        actor.outbox.push_back((peer, tag(1)));
        actor.outbox.push_back((peer, oversized));
        actor.outbox.push_back((peer, tag(3)));

        let pool_before = actor.scratch_pool.len();
        actor.flush_outbox();

        assert!(actor.outbox.is_empty(), "batch completes past the error");
        assert!(
            actor.scratch_pool.len() >= pool_before + 4,
            "sent and dropped buffers all return to the scratch pool"
        );
        let receiver = tokio::net::UdpSocket::from_std(receiver_std).expect("tokio receiver");
        let got = drain_received(&receiver, 3).await;
        assert_eq!(
            got,
            vec![vec![0u8], vec![1], vec![3]],
            "exactly the failing datagram is dropped; successors continue in order"
        );
    }

    /// `return_scratch` is a bounded, full-size-only recycler: an
    /// undersized buffer (capacity below `scratch_len`) frees instead
    /// of pooling, and residency never passes `SCRATCH_POOL_CAP`.
    #[tokio::test]
    async fn return_scratch_rejects_undersize_and_caps_pool() {
        let mut actor = test_actor();

        let undersized = Vec::with_capacity(actor.scratch_len - 1);
        actor.return_scratch(undersized);
        assert!(
            actor.scratch_pool.is_empty(),
            "capacity < scratch_len must not pool — a checkout would realloc anyway"
        );

        actor.return_scratch(Vec::with_capacity(actor.scratch_len));
        assert_eq!(actor.scratch_pool.len(), 1, "full-size buffer pools");

        for _ in 0..SCRATCH_POOL_CAP + 1 {
            actor.return_scratch(Vec::with_capacity(actor.scratch_len));
        }
        assert_eq!(
            actor.scratch_pool.len(),
            SCRATCH_POOL_CAP,
            "pool residency is capped — past it the Vec frees"
        );
    }

    /// PATCH(18): `drain_wire`'s parallel path end to end — a real
    /// handshake over the actor's own socket, then a DATA burst run
    /// through `classify_datagram` → `CryptoPool` → `handle_decrypted_data`
    /// + `admit_data`. Each burst's first datagram rides `recv_from` →
    /// `demux_one` — the production select arm's shape, which also arms
    /// the reactor readiness the `try_*` calls gate on — and the rest
    /// batch through the crypto pool. Order is asserted off `rx_queue`:
    /// every admitted inner TCP segment lands there in wire order.
    #[tokio::test(flavor = "current_thread")]
    async fn drain_wire_parallel_decrypts_in_wire_order() {
        use meow_wireguard::x25519;

        let server_secret = x25519::StaticSecret::from([0x5E; 32]);
        let server_public = x25519::PublicKey::from(&server_secret);
        let client_secret = x25519::StaticSecret::from([0xA0; 32]);
        let client_public = x25519::PublicKey::from(&client_secret);
        let spec = WgListenerSpec {
            private_key: server_secret.to_bytes(),
            peers: vec![WgPeerSpec {
                public_key: client_public.to_bytes(),
                preshared_key: None,
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                name: SmolStr::new(""),
                reserved: None,
            }],
            mtu: 1420,
            udp: true,
            udp_timeout: Duration::from_secs(60),
        };
        let mut actor = actor_with_spec(spec);
        let mut client =
            meow_wireguard::Tunn::new(client_secret, server_public, None, None, 0, None);
        let actor_addr: SocketAddr = format!("127.0.0.1:{}", actor.bound_port).parse().unwrap();
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").expect("client socket");
        let client_addr = sender.local_addr().unwrap();
        let mut work = vec![0u8; 4096];

        /// The production receive arm: async `recv_from` for the
        /// datagram that woke the reactor (feeds `demux_one` serially
        /// and arms the `try_*` readiness), then `drain_wire` for
        /// whatever else is already queued.
        async fn feed_pending(actor: &mut WgActor) {
            let (n, src) = actor
                .endpoint
                .recv_from(&mut actor.recv_buf)
                .await
                .expect("datagram ready");
            actor.demux_one(src, n);
            actor.drain_wire();
        }

        // A real handshake across the socket: init → response → the
        // client's keepalive → established.
        let init = {
            let TunnResult::WriteToNetwork(b) =
                client.format_handshake_initiation(&mut work, false)
            else {
                panic!("initiation formats");
            };
            b.to_vec()
        };
        sender.send_to(&init, actor_addr).expect("send init");
        feed_pending(&mut actor).await;
        let (resp_addr, resp) = actor
            .outbox
            .pop_front()
            .expect("init produces a handshake response");
        assert_eq!(resp_addr, client_addr);
        let keepalive = {
            let TunnResult::WriteToNetwork(b) =
                client.decapsulate(Some(client_addr.ip()), &resp, &mut work)
            else {
                panic!("client consumes the response");
            };
            b.to_vec()
        };
        sender
            .send_to(&keepalive, actor_addr)
            .expect("send keepalive");
        feed_pending(&mut actor).await;
        assert!(actor.outbox.is_empty(), "the keepalive answers nothing");

        // Eight DATA datagrams — inner TCP segments whose seq and last
        // payload byte mark wire order (`seg_v4_data` checksums for
        // real, which smoltcp requires).
        const N: usize = 8;
        let client_ip: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let target_ip: Ipv4Addr = "203.0.113.9".parse().unwrap();
        for i in 0..N {
            let inner = seg_v4_data(
                client_ip,
                target_ip,
                40000,
                443,
                1000 + i as u32,
                0,
                0x18,
                &[i as u8],
            );
            let wire = {
                let TunnResult::WriteToNetwork(b) = client.encapsulate(&inner, &mut work) else {
                    panic!("encapsulate yields wire data");
                };
                b.to_vec()
            };
            sender.send_to(&wire, actor_addr).expect("send data");
        }
        // Collect the full burst from the UDP bridge before draining.
        // Even on loopback, receiving the first datagram cannot prove
        // the bridge has already enqueued the rest.
        let mut pending = tokio::time::timeout(Duration::from_secs(5), async {
            let (n, src) = actor
                .endpoint
                .recv_from(&mut actor.recv_buf)
                .await
                .expect("first datagram ready");
            actor.demux_one(src, n);

            let mut pending = VecDeque::with_capacity(N - 1);
            for _ in 1..N {
                let (n, src) = actor
                    .endpoint
                    .recv_from(&mut actor.recv_buf)
                    .await
                    .expect("batch datagram ready");
                pending.push_back((src, actor.recv_buf[..n].to_vec()));
            }
            pending
        })
        .await
        .expect("RX bridge must deliver the burst");

        let drained = actor.drain_wire_with(|_, slot| {
            let (src, pkt) = pending
                .pop_front()
                .ok_or_else(|| io::Error::from(io::ErrorKind::WouldBlock))?;
            slot[..pkt.len()].copy_from_slice(&pkt);
            Ok((pkt.len(), src))
        });
        assert_eq!(drained, N - 1, "batch exceeds the pool's inline cutoff");

        // Every admitted segment reached smoltcp in wire order — the
        // first through `demux_one`'s serial path, the rest through the
        // pool pass.
        assert_eq!(
            actor.device.rx_queue.len(),
            N,
            "every DATA datagram produced an inner packet"
        );
        for (i, pkt) in actor.device.rx_queue.iter().enumerate() {
            assert_eq!(
                u32::from_be_bytes(pkt[24..28].try_into().unwrap()),
                1000 + i as u32,
                "rx_queue order must match wire order"
            );
            assert_eq!(pkt.last(), Some(&(i as u8)));
        }
        // An ACL-admitted inner moved the peer's endpoint to the
        // datagram source — the roam gate still runs post-decrypt.
        assert_eq!(actor.table.peers()[0].endpoint, Some(client_addr));
        // Consumed slots were back-filled at full size — the next
        // drain's `try_recv_from` still sees the whole window.
        let full = actor.scratch_len;
        assert!(
            actor.rx_slots.iter().all(|s| s.len() == full),
            "every rx_slot returns at full size"
        );
    }

    /// PATCH(19): `drain_device_tx`'s parallel arm end to end — the
    /// listener-side twin of the pump test. A real handshake over the
    /// actor's own socket gives the peer a session (the endpoint is
    /// armed directly, the slot roaming would teach it); eight inner
    /// TCP replies routed through `rst_hint` flatten into one
    /// `TxCryptoJob` batch past the `n <= 2` inline cutoff. Every
    /// outbox datagram must decrypt at the client back to its inner
    /// *in emit order* — job order = counter order = wire order — and
    /// every drained `tx_queue` buffer returns to `tx_pool`.
    #[tokio::test(flavor = "current_thread")]
    async fn drain_device_tx_parallel_seals_in_job_order() {
        use meow_wireguard::x25519;

        let server_secret = x25519::StaticSecret::from([0x6E; 32]);
        let server_public = x25519::PublicKey::from(&server_secret);
        let client_secret = x25519::StaticSecret::from([0xA1; 32]);
        let client_public = x25519::PublicKey::from(&client_secret);
        let spec = WgListenerSpec {
            private_key: server_secret.to_bytes(),
            peers: vec![WgPeerSpec {
                public_key: client_public.to_bytes(),
                preshared_key: None,
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                name: SmolStr::new(""),
                reserved: None,
            }],
            mtu: 1420,
            udp: true,
            udp_timeout: Duration::from_secs(60),
        };
        let mut actor = actor_with_spec(spec);
        let mut client =
            meow_wireguard::Tunn::new(client_secret, server_public, None, None, 0, None);
        let actor_addr: SocketAddr = format!("127.0.0.1:{}", actor.bound_port).parse().unwrap();
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").expect("client socket");
        let client_addr = sender.local_addr().unwrap();
        let mut work = vec![0u8; 4096];

        /// The production receive arm — same shape as the RX test's:
        /// async `recv_from` for the datagram that woke the reactor,
        /// then `drain_wire` for whatever else is queued.
        async fn feed_pending(actor: &mut WgActor) {
            let (n, src) = actor
                .endpoint
                .recv_from(&mut actor.recv_buf)
                .await
                .expect("datagram ready");
            actor.demux_one(src, n);
            actor.drain_wire();
        }

        // The real handshake — init → response → keepalive —
        // establishes the peer's responder session on the actor.
        let init = {
            let TunnResult::WriteToNetwork(b) =
                client.format_handshake_initiation(&mut work, false)
            else {
                panic!("initiation formats");
            };
            b.to_vec()
        };
        sender.send_to(&init, actor_addr).expect("send init");
        feed_pending(&mut actor).await;
        let (resp_addr, resp) = actor
            .outbox
            .pop_front()
            .expect("init produces a handshake response");
        assert_eq!(resp_addr, client_addr);
        let keepalive = {
            let TunnResult::WriteToNetwork(b) =
                client.decapsulate(Some(client_addr.ip()), &resp, &mut work)
            else {
                panic!("client consumes the response");
            };
            b.to_vec()
        };
        sender
            .send_to(&keepalive, actor_addr)
            .expect("send keepalive");
        feed_pending(&mut actor).await;
        assert!(actor.outbox.is_empty(), "the keepalive answers nothing");

        // The peer's endpoint — armed the way an ACL-admitted roam
        // would leave it (the drain's post-pass must resolve it
        // per job).
        actor.table.peers_mut()[0].endpoint = Some(client_addr);

        // Eight inner replies `443 → 40000` routed to peer 0 through
        // `rst_hint` — the drain's unmatched-tuple fallback. The last
        // payload byte marks queue position.
        let client_ip: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let target_ip: Ipv4Addr = "203.0.113.9".parse().unwrap();
        actor
            .rst_hint
            .insert((client_ip.into(), 40000, target_ip.into(), 443), 0);
        const N: usize = 8;
        let mut inners = Vec::new();
        for i in 0..N {
            let inner = seg_v4_data(
                target_ip,
                client_ip,
                443,
                40000,
                7000 + i as u32,
                1000,
                0x18,
                &[i as u8],
            );
            inners.push(inner.clone());
            actor.device.tx_queue.push_back(inner);
        }
        actor.drain_device_tx();

        assert_eq!(actor.outbox.len(), N, "every sealed job emitted a datagram");
        assert_eq!(
            actor.device.tx_pool.len(),
            N,
            "every drained inner returned to tx_pool"
        );

        let mut prev: Option<u64> = None;
        for (i, (addr, datagram)) in actor.outbox.iter().enumerate() {
            assert_eq!(*addr, client_addr);
            assert_eq!(
                u32::from_le_bytes(datagram[0..4].try_into().unwrap()),
                4,
                "datagram {i} is WG data"
            );
            let counter = u64::from_le_bytes(datagram[8..16].try_into().unwrap());
            if let Some(p) = prev {
                assert_eq!(counter, p + 1, "counters stay consecutive in emit order");
            }
            prev = Some(counter);
            match client.decapsulate(Some(client_addr.ip()), datagram, &mut work) {
                TunnResult::WriteToTunnelV4(b, _) | TunnResult::WriteToTunnelV6(b, _) => {
                    assert_eq!(&b[..], &inners[i][..], "datagram {i} decrypts to inner {i}");
                }
                other => panic!("client must decrypt datagram {i}, got {other:?}"),
            }
        }
    }

    /// PATCH(19): `drain_inject`'s parallel arm end to end — the
    /// flow-reply twin of the `tx_queue` drain test above. A real
    /// handshake gives peer 0 a session; eight `(slot, Bytes)` inject
    /// items past the `n <= 2` inline cutoff flatten into one
    /// `TxCryptoJob` batch whose per-item `reserve_tx_counters(1)`
    /// keeps counters consecutive in queue order. Every outbox
    /// datagram must decrypt at the client back to its reply *in emit
    /// order*, and nothing returns to `tx_pool` — inject inners are
    /// `Bytes` copies that drop with their job (`pool_inner: false`).
    #[tokio::test(flavor = "current_thread")]
    async fn drain_inject_parallel_seals_in_job_order() {
        use meow_wireguard::x25519;

        let server_secret = x25519::StaticSecret::from([0x7E; 32]);
        let server_public = x25519::PublicKey::from(&server_secret);
        let client_secret = x25519::StaticSecret::from([0xB1; 32]);
        let client_public = x25519::PublicKey::from(&client_secret);
        let spec = WgListenerSpec {
            private_key: server_secret.to_bytes(),
            peers: vec![WgPeerSpec {
                public_key: client_public.to_bytes(),
                preshared_key: None,
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                name: SmolStr::new(""),
                reserved: None,
            }],
            mtu: 1420,
            udp: true,
            udp_timeout: Duration::from_secs(60),
        };
        let mut actor = actor_with_spec(spec);
        let mut client =
            meow_wireguard::Tunn::new(client_secret, server_public, None, None, 0, None);
        let actor_addr: SocketAddr = format!("127.0.0.1:{}", actor.bound_port).parse().unwrap();
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").expect("client socket");
        let client_addr = sender.local_addr().unwrap();
        let mut work = vec![0u8; 4096];

        /// The production receive arm — same shape as the sibling
        /// test's: async `recv_from` for the datagram that woke the
        /// reactor, then `drain_wire` for whatever else is queued.
        async fn feed_pending(actor: &mut WgActor) {
            let (n, src) = actor
                .endpoint
                .recv_from(&mut actor.recv_buf)
                .await
                .expect("datagram ready");
            actor.demux_one(src, n);
            actor.drain_wire();
        }

        // The real handshake — init → response → keepalive — arms peer
        // 0's responder session, which `drain_inject`'s Phase-A handle
        // cache then resolves per slot.
        let init = {
            let TunnResult::WriteToNetwork(b) =
                client.format_handshake_initiation(&mut work, false)
            else {
                panic!("initiation formats");
            };
            b.to_vec()
        };
        sender.send_to(&init, actor_addr).expect("send init");
        feed_pending(&mut actor).await;
        let (resp_addr, resp) = actor
            .outbox
            .pop_front()
            .expect("init produces a handshake response");
        assert_eq!(resp_addr, client_addr);
        let keepalive = {
            let TunnResult::WriteToNetwork(b) =
                client.decapsulate(Some(client_addr.ip()), &resp, &mut work)
            else {
                panic!("client consumes the response");
            };
            b.to_vec()
        };
        sender
            .send_to(&keepalive, actor_addr)
            .expect("send keepalive");
        feed_pending(&mut actor).await;
        assert!(actor.outbox.is_empty(), "the keepalive answers nothing");

        // The peer's endpoint — the post-pass resolves it per job.
        actor.table.peers_mut()[0].endpoint = Some(client_addr);

        // Eight flow-task replies queue on the inject channel — past
        // the pool's inline cutoff, so the seals ride real workers.
        // The last payload byte marks queue position.
        const N: usize = 8;
        let client_ip: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let target_ip: Ipv4Addr = "203.0.113.9".parse().unwrap();
        let mut inners = Vec::new();
        for i in 0..N {
            let inner = seg_v4_data(
                target_ip,
                client_ip,
                443,
                40000,
                9000 + i as u32,
                1000,
                0x18,
                &[i as u8],
            );
            inners.push(inner.clone());
            actor
                .inject_tx
                .try_send((0, Bytes::from(inner)))
                .expect("inject queue has room");
        }
        actor.drain_inject();

        assert_eq!(
            actor.outbox.len(),
            N,
            "every sealed inject job emitted a datagram"
        );
        assert!(
            actor.device.tx_pool.is_empty(),
            "inject inners are copies — they drop with the job, never pool"
        );

        let mut prev: Option<u64> = None;
        for (i, (addr, datagram)) in actor.outbox.iter().enumerate() {
            assert_eq!(*addr, client_addr);
            assert_eq!(
                u32::from_le_bytes(datagram[0..4].try_into().unwrap()),
                4,
                "datagram {i} is WG data"
            );
            let counter = u64::from_le_bytes(datagram[8..16].try_into().unwrap());
            if let Some(p) = prev {
                assert_eq!(counter, p + 1, "counters stay consecutive in emit order");
            }
            prev = Some(counter);
            match client.decapsulate(Some(client_addr.ip()), datagram, &mut work) {
                TunnResult::WriteToTunnelV4(b, _) | TunnResult::WriteToTunnelV6(b, _) => {
                    assert_eq!(&b[..], &inners[i][..], "datagram {i} decrypts to inner {i}");
                }
                other => panic!("client must decrypt datagram {i}, got {other:?}"),
            }
        }
    }

    #[test]
    fn parse_inner_v6_and_parse_udp_enforce_declared_lengths() {
        // IPv6 packet with trailing padding beyond payload_len must clip l4.
        let mut v6 = vec![0u8; 40 + 12 + 4];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&12u16.to_be_bytes());
        v6[6] = 17; // UDP
        v6[40..42].copy_from_slice(&1000u16.to_be_bytes());
        v6[42..44].copy_from_slice(&53u16.to_be_bytes());
        v6[44..46].copy_from_slice(&10u16.to_be_bytes()); // UDP len = 10 (2B payload)
        v6[48..52].copy_from_slice(b"hiXX");
        let view = parse_inner(&v6, true).expect("valid v6 packet");
        assert_eq!(view.l4.len(), 12);
        let (sp, dp, payload) = parse_udp(view.l4).expect("valid udp");
        assert_eq!((sp, dp, payload), (1000, 53, b"hi".as_slice()));

        // IPv6 payload_len exceeding packet length must be rejected.
        let mut trunc_v6 = v6.clone();
        trunc_v6[4..6].copy_from_slice(&999u16.to_be_bytes());
        assert!(parse_inner(&trunc_v6, true).is_none());

        // UDP length < 8 or > l4.len() must be rejected.
        let mut short_udp = [0u8; 10];
        short_udp[4..6].copy_from_slice(&7u16.to_be_bytes());
        assert!(parse_udp(&short_udp).is_none());
        short_udp[4..6].copy_from_slice(&11u16.to_be_bytes());
        assert!(parse_udp(&short_udp).is_none());
    }

    #[tokio::test]
    async fn post_poll_retains_pending_syn_while_rx_hold_is_non_empty() {
        let mut actor = test_actor();
        let key: InnerTuple = (
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            50000,
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            443,
        );
        actor.pending_syn.insert(key, 0);
        actor.in_flight_syns.insert(key);
        // Simulate a SYN staged in `rx_hold` when `poll_stack` broke early.
        actor.device.rx_hold.push_back(vec![0x45; 40].into());

        actor.post_poll();
        assert_eq!(
            actor.pending_syn.get(&key),
            Some(&0),
            "pending_syn must survive post_poll while rx_hold still holds packets"
        );
        assert!(actor.in_flight_syns.contains(&key));

        // Once rx_queue and rx_hold are drained, unaccepted entries clear.
        actor.device.rx_hold.clear();
        actor.post_poll();
        assert!(actor.pending_syn.is_empty());
        assert!(actor.in_flight_syns.is_empty());
    }

    #[tokio::test]
    async fn syn_burst_over_cap_admits_up_to_max_connections() {
        let mut actor = test_actor();
        actor.max_connections = 3;
        let client: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let target: Ipv4Addr = "203.0.113.9".parse().unwrap();

        // Feed 2*max_connections SYNs in one burst: the first 3 must get
        // listeners and be admitted, never falsely aborted by over-cap SYNs
        // inflating `in_flight_syns`.
        for sport in 41000..41006 {
            let syn = syn_v4(client, target, sport, 443);
            feed_tcp(&mut actor, 0, &syn);
        }
        assert_eq!(actor.in_flight_syns.len(), 3);
        poll_once(&mut actor);
        assert_eq!(
            actor.tcp.len(),
            3,
            "first max_connections SYNs in a burst must be admitted"
        );
    }

    #[tokio::test]
    async fn dead_dying_drains_before_recycled_handle_cap_abort() {
        let mut actor = test_actor();
        actor.max_connections = 1;
        let client: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let target: Ipv4Addr = "203.0.113.9".parse().unwrap();
        let k1: InnerTuple = (client.into(), 42001, target.into(), 443);
        let k2: InnerTuple = (client.into(), 42002, target.into(), 443);

        // Pass 1: admit k1, then abort so it enters `dead_dying` on reap.
        feed_tcp(&mut actor, 0, &syn_v4(client, target, 42001, 443));
        poll_once(&mut actor);
        let h1 = actor.tcp_by_tuple[&k1];
        actor.sockets.get_mut::<tcp::Socket>(h1).abort();
        actor.service_tcp();
        poll_once(&mut actor);
        actor.drain_device_tx();
        assert_eq!(actor.dead_dying, vec![h1]);

        // Pass 2: occupy the 1 live slot with k_live, and allocate a listener
        // that recycles slot `h1` for k2, then hit the cap gate in `post_poll`.
        let k_live: InnerTuple = (client.into(), 42000, target.into(), 444);
        feed_tcp(&mut actor, 0, &syn_v4(client, target, 42000, 444));
        poll_once(&mut actor);
        assert_eq!(actor.tcp.len(), 1);
        assert!(actor.tcp_by_tuple.contains_key(&k_live));
        assert!(
            !actor.tcp_by_tuple.contains_key(&k1),
            "k1 must be erased at the top of post_poll, never leaked"
        );

        // Feed k2 while at live capacity: even if its listener reuses a handle
        // previously in `dead_dying`, `post_poll` must keep `k2` in `tcp_dying`
        // for the next-pass RST rather than deleting it immediately.
        actor.ensure_listener(0, 443);
        feed_tcp(&mut actor, 0, &syn_v4(client, target, 42002, 443));
        poll_once(&mut actor);
        assert_eq!(actor.tcp.len(), 1);
        assert!(
            actor.tcp_dying.values().any(|&(_, k)| k == k2),
            "cap-refused k2 must remain in tcp_dying until its RST drains"
        );
    }

    #[tokio::test]
    async fn tcp_buf_budget_caps_inbound_burst_and_reclaims() {
        let mut actor = test_actor();
        actor.tcp_buf_budget = TcpBufBudget::with_budget(
            meow_wgstack::DEFAULT_TCP_BUF_BUDGET,
            TCP_SOCKET_BUF,
            meow_wgstack::TCP_SOCKET_BUF_MIN,
        );
        actor.max_connections = 64;
        let client: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let target: Ipv4Addr = "203.0.113.9".parse().unwrap();

        for i in 0..32u16 {
            feed_tcp(&mut actor, 0, &syn_v4(client, target, 43000 + i, 443));
        }
        poll_once(&mut actor);
        assert_eq!(actor.tcp.len(), 32);
        let peak = actor.tcp_buf_budget.live_bytes();
        assert!(
            peak < 32 * 2 * TCP_SOCKET_BUF,
            "32 inbound flows should taper below naive 256 MiB, got {peak}"
        );
        for (&h, st) in &actor.tcp {
            let tx_cap = actor.sockets.get::<tcp::Socket>(h).send_capacity();
            let expected_q = (tx_cap / TCP_READ_CHUNK).clamp(16, TCP_WRITE_QUEUE);
            assert_eq!(
                st.write_tx.as_ref().unwrap().max_capacity(),
                expected_q,
                "write_tx capacity must taper alongside tx_cap ({tx_cap})"
            );
        }
        assert!(actor
            .tcp
            .values()
            .any(|st| st.write_tx.as_ref().unwrap().max_capacity() == TCP_WRITE_QUEUE));
        assert!(actor
            .tcp
            .values()
            .any(|st| st.write_tx.as_ref().unwrap().max_capacity() == 16));

        let handles: Vec<_> = actor.tcp.keys().copied().collect();
        for h in handles {
            actor.sockets.get_mut::<tcp::Socket>(h).abort();
        }
        actor.service_tcp();
        poll_once(&mut actor);
        poll_once(&mut actor);
        assert!(actor.tcp.is_empty());
        assert_eq!(actor.tcp_buf_budget.live_bytes(), 0);
        assert!(actor.tcp_bufs.is_empty());
    }

    #[tokio::test]
    async fn rst_hint_survives_cross_pass_rx_hold_and_tx_queue_residue() {
        let ep_b: SocketAddr = "192.0.2.1:51002".parse().unwrap();
        let mut actor = test_actor_established_peers(&[None, Some(ep_b)]);
        actor.max_connections = 1;

        let client: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let target: Ipv4Addr = "203.0.113.9".parse().unwrap();
        // Occupy the single live slot on peer 0.
        feed_tcp(&mut actor, 0, &syn_v4(client, target, 44000, 443));
        poll_once(&mut actor);
        actor.drain_device_tx();
        assert_eq!(actor.tcp.len(), 1);

        // Feed an over-cap SYN from peer 1, plus keep a synthetic residue in
        // `rx_hold` so the first `drain_device_tx` runs while ingress is still
        // pending (modeling a burst that crossed `POLL_BURST` / `TX_DRAIN_BUDGET`).
        let refused_key: InnerTuple = (client.into(), 44001, target.into(), 8443);
        let refused_syn = syn_v4(client, target, 44001, 8443);
        feed_tcp(&mut actor, 1, &refused_syn);
        assert_eq!(actor.rst_hint.get(&refused_key), Some(&1));

        // Simulate `drain_device_tx` running before `rx_queue` was drained:
        // `rst_hint` must survive for the subsequent poll that actually emits
        // the RST.
        actor.drain_device_tx();
        assert_eq!(
            actor.rst_hint.get(&refused_key),
            Some(&1),
            "rst_hint must not clear while rx_queue/rx_hold still hold packets"
        );

        // Now poll so smoltcp emits the RST into `tx_queue`. Saturate the
        // outbox so the first `drain_device_tx` leaves the RST in `tx_queue`.
        poll_once(&mut actor);
        assert!(!actor.device.tx_queue.is_empty());
        while actor.outbox.len() < OUTBOX_DATA_CAP {
            actor.outbox.push_back((ep_b, vec![0u8; 4]));
        }
        actor.drain_device_tx();
        assert!(!actor.device.tx_queue.is_empty());
        assert_eq!(
            actor.rst_hint.get(&refused_key),
            Some(&1),
            "rst_hint must not clear while tx_queue still holds undrained packets"
        );

        // Free outbox room: the next pass routes the RST to peer 1 and then
        // clears `rst_hint` once all queues are empty.
        actor.outbox.clear();
        actor.drain_device_tx();
        assert!(actor.device.tx_queue.is_empty());
        assert!(actor.rst_hint.is_empty());
        assert!(
            actor.outbox.iter().any(|(addr, _)| *addr == ep_b),
            "deferred RST must still route to peer 1"
        );
    }

    #[tokio::test]
    async fn rst_hint_is_bounded_under_stray_spray() {
        let mut actor = test_actor();
        actor.max_connections = 1;
        let client: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let target: Ipv4Addr = "203.0.113.9".parse().unwrap();
        feed_tcp(&mut actor, 0, &syn_v4(client, target, 45000, 443));
        poll_once(&mut actor);

        // Spray more than RST_HINT_CAP distinct unclaimed 4-tuples without
        // draining queues: map length must stay capped at RST_HINT_CAP.
        for i in 0..(RST_HINT_CAP + 128) {
            let sport = 1024 + (i % 60000) as u16;
            let dport = 1000 + (i / 60000) as u16;
            feed_tcp(&mut actor, 0, &syn_v4(client, target, sport, dport));
        }
        assert_eq!(actor.rst_hint.len(), RST_HINT_CAP);
    }

    #[tokio::test]
    async fn syn_received_handshake_times_out_and_reclaims_slot() {
        let mut actor = test_actor();
        let client: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let target: Ipv4Addr = "203.0.113.9".parse().unwrap();
        feed_tcp(&mut actor, 0, &syn_v4(client, target, 46000, 443));
        poll_once(&mut actor);
        assert_eq!(actor.tcp.len(), 1);
        let handle = *actor.tcp.keys().next().unwrap();
        assert!(!actor.tcp[&handle].spawned);

        // Age the uncompleted SynReceived flow past TCP_HANDSHAKE_TIMEOUT.
        actor.tcp.get_mut(&handle).unwrap().created =
            Instant::now() - TCP_HANDSHAKE_TIMEOUT - Duration::from_secs(1);
        actor.service_tcp();
        assert!(
            actor.tcp.is_empty(),
            "stuck SynReceived flow must be aborted and reclaimed past TCP_HANDSHAKE_TIMEOUT"
        );
    }

    #[tokio::test]
    async fn malformed_syn_rst_and_bad_doff_do_not_poison_pending_syn() {
        let mut actor = test_actor();
        let client: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let target: Ipv4Addr = "203.0.113.9".parse().unwrap();

        // SYN|RST packet must not enter pending_syn or allocate a listener.
        let mut syn_rst = syn_v4(client, target, 47000, 443);
        syn_rst[20 + 13] |= 0x04; // set RST flag
        feed_tcp(&mut actor, 0, &syn_rst);
        assert!(actor.pending_syn.is_empty());
        assert!(actor.listen_pool.is_empty());

        // SYN with invalid TCP data offset (< 5) must be rejected by parse_tcp.
        let mut bad_doff = syn_v4(client, target, 47001, 443);
        bad_doff[20 + 12] = 0x00;
        feed_tcp(&mut actor, 0, &bad_doff);
        assert!(actor.pending_syn.is_empty());
        assert!(actor.listen_pool.is_empty());
    }

    #[tokio::test]
    async fn next_delay_is_zero_when_rx_queue_is_non_empty() {
        let mut actor = test_actor();
        let client: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let target: Ipv4Addr = "203.0.113.9".parse().unwrap();
        actor
            .device
            .rx_queue
            .push_back(Bytes::from(syn_v4(client, target, 48000, 443)));
        assert_eq!(
            actor.next_delay(),
            Duration::ZERO,
            "queued rx packets must wake immediately instead of sleeping IDLE_SLEEP"
        );
    }

    fn syn_v4_wscale(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, shift: u8) -> Vec<u8> {
        // TCP options: MSS 1360 (02 04 05 50) + NOP (01) + Window Scale (03 03 <shift>) = 8 B
        let opts = [0x02, 0x04, 0x05, 0x50, 0x01, 0x03, 0x03, shift];
        let mut p = vec![0u8; 40 + opts.len()];
        let total_len = p.len() as u16;
        p[0] = 0x45;
        p[2..4].copy_from_slice(&total_len.to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        let ip_sum = !inner_udp::checksum_fold(&p[..20]);
        p[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..28].copy_from_slice(&100u32.to_be_bytes());
        p[32] = 0x70; // data offset 7 (28-byte TCP header)
        p[33] = 0x02; // SYN
        p[34..36].copy_from_slice(&0xffffu16.to_be_bytes());
        p[40..].copy_from_slice(&opts);
        let mut pseudo = Vec::with_capacity(32 + opts.len());
        pseudo.extend_from_slice(&src.octets());
        pseudo.extend_from_slice(&dst.octets());
        pseudo.push(0);
        pseudo.push(6);
        pseudo.extend_from_slice(&(28u16).to_be_bytes());
        pseudo.extend_from_slice(&p[20..]);
        let tcp_sum = !inner_udp::checksum_fold(&pseudo);
        p[36..38].copy_from_slice(&tcp_sum.to_be_bytes());
        p
    }

    #[tokio::test]
    async fn inbound_tcp_tx_pacer_bounds_burst_selects_high_res_timer_and_refills_same_pass() {
        let peer_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer_sock.set_nonblocking(true).unwrap();
        let peer_ep = peer_sock.local_addr().unwrap();
        let mut actor = test_actor_established_peers(&[Some(peer_ep)]);

        let client: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let target: Ipv4Addr = "203.0.113.9".parse().unwrap();
        let key: InnerTuple = (client.into(), 48100, target.into(), 443);

        feed_tcp(&mut actor, 0, &syn_v4_wscale(client, target, 48100, 443, 7));
        poll_once(&mut actor);
        let handle = actor.tcp_by_tuple[&key];
        let syn_ack = actor
            .device
            .tx_queue
            .back()
            .expect("the accept emitted a SYN-ACK");
        let server_isn = u32::from_be_bytes(syn_ack[24..28].try_into().unwrap());
        actor.device.tx_queue.clear();

        let ack = seg_v4(
            client,
            target,
            48100,
            443,
            101,
            server_isn.wrapping_add(1),
            0x10,
        );
        feed_tcp(&mut actor, 0, &ack);
        poll_once(&mut actor);
        assert_eq!(
            actor.sockets.get::<tcp::Socket>(handle).state(),
            tcp::State::Established
        );

        // Claim the channel halves directly so `service_tcp` drives the paced
        // TX path without spawning an external tunnel route task.
        let (_read_rx, write_tx) = {
            let st = actor.tcp.get_mut(&handle).unwrap();
            st.spawned = true;
            (st.read_rx.take().unwrap(), st.write_tx.take().unwrap())
        };
        for _ in 0..8 {
            write_tx
                .try_send(TcpIo::Data(Bytes::from(vec![0xCD; 64 * 1024])))
                .unwrap();
        }

        // Pass 1: single pass caps injection at `max_pass_inject` (64 KiB) and
        // bounds `st.out` staging to `TCP_PACED_OUT_PREFETCH` (4).
        assert!(actor.service_tcp());
        assert_eq!(
            actor.sockets.get::<tcp::Socket>(handle).send_queue(),
            64 * 1024,
            "first paced pass must cap injection at max_pass_inject (64 KiB)"
        );
        assert!(
            actor.tcp[&handle].out.len() <= TCP_PACED_OUT_PREFETCH,
            "st.out staging must stay bounded by TCP_PACED_OUT_PREFETCH"
        );
        actor.poll_stack();
        let last_seg = actor
            .device
            .tx_queue
            .back()
            .expect("first paced pass emitted TCP segments");
        let seg_seq = u32::from_be_bytes(last_seg[24..28].try_into().unwrap());
        let tcp_hdr_len = usize::from(last_seg[32] >> 4) * 4;
        let payload_len = u32::try_from(last_seg.len() - 20 - tcp_hdr_len).unwrap();
        let first_burst_end_seq = seg_seq.wrapping_add(payload_len);
        actor.device.tx_queue.clear();

        // Pass 2: pacer bounds flight within 96..=128 KiB without an ACK.
        assert!(actor.service_tcp());
        let sq = actor.sockets.get::<tcp::Socket>(handle).send_queue();
        assert!(
            (96 * 1024..=128 * 1024).contains(&sq),
            "second paced pass must bound flight within 96..=128 KiB, got {sq}"
        );
        actor.poll_stack();
        actor.device.tx_queue.clear();

        if sq < 128 * 1024 {
            let paced = actor
                .paced_tx_delay(Instant::now())
                .expect("initial_cwnd (128 KiB) still open below 128 KiB");
            assert!(
                paced < Duration::from_millis(1),
                "paced_tx_delay must schedule a sub-millisecond refill, got {paced:?}"
            );
            let (sleep_dur, use_high_res) = actor.next_delay_with_mode();
            assert!(
                sleep_dur <= paced,
                "next_delay_with_mode must honor TcpTxPacer's sub-millisecond deadline"
            );
            if !sleep_dur.is_zero() {
                assert!(
                    use_high_res,
                    "sub-2ms TcpTxPacer deadline ({sleep_dur:?}) must select HighResTimer"
                );
            }
            actor.last_timer = Instant::now()
                - WG_TIMER_INTERVAL
                    .checked_sub(Duration::from_micros(20))
                    .unwrap();
            let (clamped_dur, clamped_hr) = actor.next_delay_with_mode();
            if !clamped_dur.is_zero() {
                assert!(
                    clamped_dur <= paced && clamped_hr,
                    "earlier base timer ({clamped_dur:?}) under active pacer ({paced:?}) must still use HighResTimer"
                );
            }
            actor.last_timer = Instant::now();
        }

        // Fill up to `initial_cwnd` (128 KiB) without ACKs; once filled, the
        // actor must park (`paced_tx_delay == None`) until wire ACKs arrive.
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_micros(100)).await;
            let _ = actor.service_tcp();
            actor.poll_stack();
            actor.device.tx_queue.clear();
            if actor.sockets.get::<tcp::Socket>(handle).send_queue() >= 128 * 1024 {
                break;
            }
        }
        assert_eq!(
            actor.sockets.get::<tcp::Socket>(handle).send_queue(),
            128 * 1024,
            "unacked flight must stop at initial_cwnd (128 KiB)"
        );
        assert!(
            actor.paced_tx_delay(Instant::now()).is_none(),
            "filled initial_cwnd must park until cumulative ACKs arrive"
        );

        // Drain any prior packets on `peer_sock`, then feed a cumulative ACK
        // for the first wire burst and run `actor.service()` once: the single
        // pass must apply the ACK (`poll_stack`), inject the ACK-clocked refill
        // (`service_tcp`), and packetize + seal those segments onto the wire.
        let peer_sock = tokio::net::UdpSocket::from_std(peer_sock).unwrap();
        let mut wire_buf = [0u8; 2048];
        while peer_sock.try_recv_from(&mut wire_buf).is_ok() {}

        let cum_ack = seg_v4(client, target, 48100, 443, 101, first_burst_end_seq, 0x10);
        feed_tcp(&mut actor, 0, &cum_ack);
        actor.service();

        tokio::time::timeout(
            Duration::from_millis(200),
            peer_sock.recv_from(&mut wire_buf),
        )
        .await
        .expect("timed out waiting for same-pass sealed refill datagram")
        .expect("recv sealed refill datagram");
        let mut sealed_pkts = 1usize;
        while peer_sock.try_recv_from(&mut wire_buf).is_ok() {
            sealed_pkts += 1;
        }
        let post_ack_sq = actor.sockets.get::<tcp::Socket>(handle).send_queue();
        assert!(
            sealed_pkts >= 20,
            "single service() pass must apply ACK and emit sealed refill packets, got {sealed_pkts}"
        );
        assert!(
            (128 * 1024..=192 * 1024).contains(&post_ack_sq),
            "post-ACK send_queue must refill cleanly within local flight cap, got {post_ack_sq}"
        );
    }

    #[tokio::test]
    async fn next_delay_preserves_sub_millisecond_ack_delay_and_pacer_high_res() {
        let mut actor = test_actor();
        let client: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let target: Ipv4Addr = "203.0.113.9".parse().unwrap();

        // Flow 1: establish an inbound TCP connection inheriting the production
        // 1 ms delayed-ACK timer configured by `ensure_listener_n`.
        let key1: InnerTuple = (client.into(), 48200, target.into(), 443);
        feed_tcp(&mut actor, 0, &syn_v4_wscale(client, target, 48200, 443, 7));
        poll_once(&mut actor);
        let h1 = actor.tcp_by_tuple[&key1];
        let syn_ack1 = actor.device.tx_queue.back().unwrap();
        let isn1 = u32::from_be_bytes(syn_ack1[24..28].try_into().unwrap());
        actor.device.tx_queue.clear();
        feed_tcp(
            &mut actor,
            0,
            &seg_v4(client, target, 48200, 443, 101, isn1.wrapping_add(1), 0x10),
        );
        poll_once(&mut actor);
        actor.device.tx_queue.clear();
        let (mut read_rx1, _write_tx1) = {
            let st = actor.tcp.get_mut(&h1).unwrap();
            st.spawned = true;
            (st.read_rx.take().unwrap(), st.write_tx.take().unwrap())
        };

        // Feed a single payload segment backdated by 300 us so smoltcp's 1 ms
        // delayed-ACK timer has ~700 us (< 1 ms) remaining without sleeping.
        let mut next_client_seq = 101u32;
        let mut verified_ack_only = false;
        for _ in 0..8 {
            let t0 = SmolInstant::now() - smoltcp::time::Duration::from_micros(300);
            let data = seg_v4_data(
                client,
                target,
                48200,
                443,
                next_client_seq,
                isn1.wrapping_add(1),
                0x18,
                b"x",
            );
            next_client_seq = next_client_seq.wrapping_add(1);
            feed_tcp(&mut actor, 0, &data);
            actor.device.fill_rx_queue();
            let _ = actor.iface.poll(t0, &mut actor.device, &mut actor.sockets);
            let _ = actor.service_tcp();
            while read_rx1.try_recv().is_ok() {}
            actor.drain_tcp_rx();
            while read_rx1.try_recv().is_ok() {}
            actor.device.tx_queue.clear();

            actor.last_timer = Instant::now();
            let (delay, use_high_res) = actor.next_delay_with_mode();
            if SmolInstant::now() < t0 + smoltcp::time::Duration::from_millis(1) {
                assert!(
                    delay > Duration::ZERO && delay < Duration::from_millis(1),
                    "sub-ms smoltcp poll_delay must not truncate to zero, got {delay:?}"
                );
                assert!(
                    !use_high_res,
                    "smoltcp delayed-ACK alone must use standard sleep without HighResTimer"
                );
                verified_ack_only = true;
                break;
            }
            // Host preempted past 1 ms; flush the expired ACK and retry.
            let _ = actor
                .iface
                .poll(SmolInstant::now(), &mut actor.device, &mut actor.sockets);
            actor.device.tx_queue.clear();
        }
        assert!(
            verified_ack_only,
            "failed to sample unpreempted sub-ms delayed-ACK window across 8 attempts"
        );
        let _ = actor.iface.poll(
            SmolInstant::now() + smoltcp::time::Duration::from_millis(2),
            &mut actor.device,
            &mut actor.sockets,
        );
        actor.device.tx_queue.clear();

        // Flow 2: add a concurrent paced TX flow whose sub-2ms refill deadline
        // `pd` (~1.2 ms) exceeds Flow 1's ~700 us delayed-ACK remainder; the
        // clamped non-zero sub-ms `delay` must keep `use_high_res == true`.
        let key2: InnerTuple = (client.into(), 48201, target.into(), 443);
        feed_tcp(&mut actor, 0, &syn_v4_wscale(client, target, 48201, 443, 7));
        poll_once(&mut actor);
        let h2 = actor.tcp_by_tuple[&key2];
        let syn_ack2 = actor.device.tx_queue.back().unwrap();
        let isn2 = u32::from_be_bytes(syn_ack2[24..28].try_into().unwrap());
        actor.device.tx_queue.clear();
        feed_tcp(
            &mut actor,
            0,
            &seg_v4(client, target, 48201, 443, 101, isn2.wrapping_add(1), 0x10),
        );
        poll_once(&mut actor);
        actor.device.tx_queue.clear();
        let (_read_rx2, write_tx2) = {
            let st = actor.tcp.get_mut(&h2).unwrap();
            st.spawned = true;
            (st.read_rx.take().unwrap(), st.write_tx.take().unwrap())
        };
        for _ in 0..4 {
            write_tx2
                .try_send(TcpIo::Data(Bytes::from(vec![0xEF; 64 * 1024])))
                .unwrap();
        }
        assert!(actor.service_tcp());
        actor.poll_stack();
        actor.device.tx_queue.clear();

        let mut verified_duplex = false;
        for _ in 0..8 {
            // Calibrate Flow 2's pacer to ~36 ns/byte (~1.18 ms refill < 2 ms)
            // with 64 KiB in flight and 64 KiB open below 128 KiB cwnd.
            let base_now = Instant::now();
            let sq2 = actor.sockets.get::<tcp::Socket>(h2).send_queue();
            assert_eq!(sq2, 64 * 1024);
            {
                let pacer = &mut actor.tcp.get_mut(&h2).unwrap().tx_pacer;
                let t_start = base_now - Duration::from_micros(1200);
                let mut calibrated = TcpTxPacer::new(
                    TcpTxPacerConfig {
                        initial_cwnd: 128 * 1024,
                        max_cwnd: 128 * 1024,
                        max_pass_inject: 64 * 1024,
                        max_unpaced_burst: 64 * 1024,
                    },
                    t_start,
                );
                let _ = calibrated.begin_pass(0, t_start);
                calibrated.finish_pass(64 * 1024, 64 * 1024, t_start);
                let _ = calibrated.begin_pass(32 * 1024, base_now);
                calibrated.finish_pass(64 * 1024, 64 * 1024, base_now);
                *pacer = calibrated;
            }

            let t0 = SmolInstant::now() - smoltcp::time::Duration::from_micros(400);
            let data = seg_v4_data(
                client,
                target,
                48200,
                443,
                next_client_seq,
                isn1.wrapping_add(1),
                0x18,
                b"y",
            );
            next_client_seq = next_client_seq.wrapping_add(1);
            feed_tcp(&mut actor, 0, &data);
            actor.device.fill_rx_queue();
            let _ = actor.iface.poll(t0, &mut actor.device, &mut actor.sockets);
            while let Ok(n) = actor
                .sockets
                .get_mut::<tcp::Socket>(h1)
                .recv(|buf| (buf.len(), buf.len()))
            {
                if n == 0 {
                    break;
                }
            }
            actor.device.tx_queue.clear();

            actor.last_timer = Instant::now();
            let pd = actor
                .paced_tx_delay(Instant::now())
                .expect("Flow 2 pacer must have active sub-2ms refill deadline");
            let (delay, use_high_res) = actor.next_delay_with_mode();
            if SmolInstant::now() < t0 + smoltcp::time::Duration::from_millis(1)
                && pd > Duration::from_micros(700)
                && pd < Duration::from_millis(2)
            {
                assert!(
                    delay > Duration::ZERO && delay < pd,
                    "duplex sub-ms delayed-ACK ({delay:?}) must stay non-zero below pd ({pd:?})"
                );
                assert!(
                    use_high_res,
                    "clamped non-zero delay ({delay:?}) under sub-2ms pacer ({pd:?}) must keep HighResTimer"
                );
                verified_duplex = true;
                break;
            }
            let _ = actor
                .iface
                .poll(SmolInstant::now(), &mut actor.device, &mut actor.sockets);
            actor.device.tx_queue.clear();
        }
        assert!(
            verified_duplex,
            "failed to sample unpreempted duplex sub-ms window across 8 attempts"
        );
    }

    #[tokio::test]
    async fn next_delay_backs_off_when_outbox_stalls_tx_and_paired_rx() {
        let mut actor = test_actor();
        let ep: SocketAddr = "127.0.0.1:51999".parse().unwrap();
        let client: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let target: Ipv4Addr = "203.0.113.9".parse().unwrap();

        // Establish a flow and queue unsent TCP payload so `iface.poll_delay`
        // becomes `Some(ZERO)` whenever `tx_queue` hits `TX_QUEUE_CAP`.
        let key: InnerTuple = (client.into(), 48300, target.into(), 443);
        feed_tcp(&mut actor, 0, &syn_v4_wscale(client, target, 48300, 443, 7));
        poll_once(&mut actor);
        let handle = actor.tcp_by_tuple[&key];
        let syn_ack = actor.device.tx_queue.back().unwrap();
        let isn = u32::from_be_bytes(syn_ack[24..28].try_into().unwrap());
        actor.device.tx_queue.clear();
        feed_tcp(
            &mut actor,
            0,
            &seg_v4(client, target, 48300, 443, 101, isn.wrapping_add(1), 0x10),
        );
        poll_once(&mut actor);
        actor.device.tx_queue.clear();

        // (a) Non-empty `outbox` (WouldBlock residue) + non-empty `tx_queue`:
        // must back off 1 ms instead of spinning at 0 delay to seal into a
        // blocked outbox.
        actor.outbox.push_back((ep, vec![0u8; 64]));
        actor.device.tx_queue.push_back(vec![0u8; 40]);
        assert_eq!(
            actor.next_delay_with_mode(),
            (Duration::from_millis(1), false),
            "stalled outbox must suppress 0-delay tx_queue sealing spin"
        );

        // (b) `tx_queue` saturated at `TX_QUEUE_CAP` with unsent socket TX
        // (`iface.poll_delay() == Some(ZERO)` from `EgressError::Exhausted`):
        // stalled outbox must still back off 1 ms.
        actor.device.tx_queue.clear();
        for _ in 0..meow_wgstack::TX_QUEUE_CAP {
            actor.device.tx_queue.push_back(vec![0u8; 40]);
        }
        actor
            .sockets
            .get_mut::<tcp::Socket>(handle)
            .send_slice(&[0xAB; 4096])
            .unwrap();
        let _ = actor
            .iface
            .poll(SmolInstant::now(), &mut actor.device, &mut actor.sockets);
        assert_eq!(
            actor.iface.poll_delay(SmolInstant::now(), &actor.sockets),
            Some(smoltcp::time::Duration::ZERO)
        );
        assert_eq!(
            actor.next_delay_with_mode(),
            (Duration::from_millis(1), false),
            "stalled outbox with saturated tx_queue must back off 1 ms instead of spinning on poll_delay==0"
        );

        // Below `paired_tx_cap` (`TX_QUEUE_CAP + RX_INGRESS_CAP`), queued RX
        // can still be admitted by `ChannelDevice::receive()` (e.g. ACKs),
        // so `next_delay_with_mode` wakes immediately.
        actor
            .device
            .rx_queue
            .push_back(Bytes::from(syn_v4(client, target, 48301, 443)));
        assert_eq!(
            actor.next_delay_with_mode(),
            (Duration::ZERO, false),
            "rx_queue below paired_tx_cap must still wake immediately"
        );

        // (c) Once `tx_queue` reaches `paired_tx_cap`, `ChannelDevice::receive()`
        // refuses ingress too, so stalled `outbox` must back off 1 ms even with
        // `rx_queue` / `rx_hold` non-empty.
        for _ in 0..meow_wgstack::RX_INGRESS_CAP {
            actor.device.tx_queue.push_back(vec![0u8; 40]);
        }
        actor
            .device
            .rx_hold
            .push_back(Bytes::from(syn_v4(client, target, 48302, 443)));
        assert_eq!(
            actor.next_delay_with_mode(),
            (Duration::from_millis(1), false),
            "paired_tx_cap saturation + stalled outbox must back off 1 ms"
        );

        // Deferred `pending_close` cleanup can advance locally without wire TX
        // and must wake immediately; once `outbox` clears, `tx_queue` wakes too.
        actor.pending_close.push(handle);
        assert_eq!(actor.next_delay_with_mode(), (Duration::ZERO, false));
        actor.pending_close.clear();

        actor.outbox.clear();
        assert_eq!(
            actor.next_delay_with_mode(),
            (Duration::ZERO, false),
            "clearing outbox must immediately re-enable 0-delay tx_queue drain"
        );
    }

    #[tokio::test]
    async fn concurrent_same_peer_flows_share_burst_budget_rotate_fairly_and_discount_aborts() {
        let ep0: SocketAddr = "127.0.0.1:52000".parse().unwrap();
        let ep1: SocketAddr = "127.0.0.1:52001".parse().unwrap();
        let mut actor = test_actor_established_peers(&[Some(ep0), Some(ep1)]);
        actor.max_connections = 64;

        let client0: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let client1: Ipv4Addr = "10.0.0.3".parse().unwrap();
        let target: Ipv4Addr = "203.0.113.9".parse().unwrap();

        // Establish 16 concurrent flows on Peer 0 plus 1 independent flow on Peer 1.
        let mut handles0 = Vec::with_capacity(16);
        let mut isns0 = Vec::with_capacity(16);
        let mut writers0 = Vec::with_capacity(16);
        for i in 0..16u16 {
            let sport = 49000 + i;
            let key: InnerTuple = (client0.into(), sport, target.into(), 443);
            feed_tcp(
                &mut actor,
                0,
                &syn_v4_wscale(client0, target, sport, 443, 7),
            );
            poll_once(&mut actor);
            let h = actor.tcp_by_tuple[&key];
            let syn_ack = actor.device.tx_queue.back().unwrap();
            let isn = u32::from_be_bytes(syn_ack[24..28].try_into().unwrap());
            actor.device.tx_queue.clear();
            feed_tcp(
                &mut actor,
                0,
                &seg_v4(client0, target, sport, 443, 101, isn.wrapping_add(1), 0x10),
            );
            poll_once(&mut actor);
            actor.device.tx_queue.clear();
            let write_tx = {
                let st = actor.tcp.get_mut(&h).unwrap();
                st.spawned = true;
                let _ = st.read_rx.take().unwrap();
                st.write_tx.take().unwrap()
            };
            for _ in 0..4 {
                write_tx
                    .try_send(TcpIo::Data(Bytes::from(vec![0xAA; 64 * 1024])))
                    .unwrap();
            }
            handles0.push(h);
            isns0.push((sport, isn));
            writers0.push(write_tx);
        }

        let key_p1: InnerTuple = (client1.into(), 49500, target.into(), 443);
        feed_tcp(
            &mut actor,
            1,
            &syn_v4_wscale(client1, target, 49500, 443, 7),
        );
        poll_once(&mut actor);
        let h_p1 = actor.tcp_by_tuple[&key_p1];
        let syn_ack_p1 = actor.device.tx_queue.back().unwrap();
        let isn_p1 = u32::from_be_bytes(syn_ack_p1[24..28].try_into().unwrap());
        actor.device.tx_queue.clear();
        feed_tcp(
            &mut actor,
            1,
            &seg_v4(
                client1,
                target,
                49500,
                443,
                101,
                isn_p1.wrapping_add(1),
                0x10,
            ),
        );
        poll_once(&mut actor);
        actor.device.tx_queue.clear();
        let _write_p1 = {
            let st = actor.tcp.get_mut(&h_p1).unwrap();
            st.spawned = true;
            let _ = st.read_rx.take().unwrap();
            let w = st.write_tx.take().unwrap();
            w.try_send(TcpIo::Data(Bytes::from(vec![0xBB; 64 * 1024])))
                .unwrap();
            w
        };

        // Pass 1: Peer 0's 16 flows share a single 64 KiB pass budget (split in
        // 32 KiB turns across 2 flows instead of stacking 16 * 64 KiB = 1 MiB),
        // while Peer 1 independently receives its full 64 KiB.
        assert!(actor.service_tcp());
        let sq_peer0_p1: usize = handles0
            .iter()
            .map(|&h| actor.sockets.get::<tcp::Socket>(h).send_queue())
            .sum();
        let non_zero_p1 = handles0
            .iter()
            .filter(|&&h| actor.sockets.get::<tcp::Socket>(h).send_queue() > 0)
            .count();
        assert_eq!(
            sq_peer0_p1,
            64 * 1024,
            "16 concurrent same-peer flows must cap aggregate pass-1 injection at 64 KiB"
        );
        assert_eq!(
            non_zero_p1, 2,
            "64 KiB pass budget must serve two 32 KiB GSO-sized flow turns"
        );
        assert_eq!(
            actor.sockets.get::<tcp::Socket>(h_p1).send_queue(),
            64 * 1024,
            "Peer 1's independent pacer must not be throttled by Peer 0"
        );
        actor.poll_stack();
        actor.device.tx_queue.clear();

        // Pass 2 without ACKs: Peer 0 rotates to the next unserved flow and
        // stops at `initial_cwnd - 32 KiB reserve = 96 KiB`, then parks (`None`)
        // even though each individual flow holds `<= 32 KiB << 128 KiB`.
        assert!(actor.service_tcp());
        let sq_peer0_p2: usize = handles0
            .iter()
            .map(|&h| actor.sockets.get::<tcp::Socket>(h).send_queue())
            .sum();
        let non_zero_p2 = handles0
            .iter()
            .filter(|&&h| actor.sockets.get::<tcp::Socket>(h).send_queue() > 0)
            .count();
        assert_eq!(sq_peer0_p2, 96 * 1024);
        assert_eq!(
            non_zero_p2, 3,
            "round-robin must advance to a 3rd distinct flow"
        );
        actor.poll_stack();
        actor.device.tx_queue.clear();
        assert_eq!(
            actor.paced_tx_delay(Instant::now()),
            None,
            "Peer 0 shared window (96 KiB + 32 KiB reserve) must park until wire ACKs arrive"
        );

        // Aborting one of the 3 in-flight flows via an incoming peer RST must
        // discount its 32 KiB from Peer 0's shared pacer without crediting cwnd,
        // opening room for the 4th flow in round-robin order.
        let aborted_idx = handles0
            .iter()
            .position(|&h| actor.sockets.get::<tcp::Socket>(h).send_queue() == 32 * 1024)
            .unwrap();
        let (aborted_sport, aborted_isn) = isns0[aborted_idx];
        let rst = seg_v4(
            client0,
            target,
            aborted_sport,
            443,
            101,
            aborted_isn.wrapping_add(1),
            0x04,
        );
        feed_tcp(&mut actor, 0, &rst);
        poll_once(&mut actor);
        actor.device.tx_queue.clear();

        assert!(actor.service_tcp());
        assert_eq!(
            actor.table.peers()[0].tx_pacer.cwnd(),
            128 * 1024,
            "peer RST abort must not inflate shared peer cwnd as a phantom ACK"
        );
        assert_eq!(
            actor.table.peers()[0].tx_pacer.accounted_send_queue(),
            128 * 1024 - peer_multi_flow_reserve(15),
            "replacement 4th flow must refill up to 15-flow reserved ceiling (98 KiB)"
        );

        // As cumulative ACKs drain each active burst, round-robin rotation must
        // serve every single remaining live flow without starvation.
        let mut ever_served = std::collections::HashSet::new();
        let mut acked_so_far = [0usize; 16];
        for (i, &h) in handles0.iter().enumerate() {
            if i != aborted_idx && actor.sockets.get::<tcp::Socket>(h).send_queue() > 0 {
                ever_served.insert(i);
            }
        }
        for _ in 0..16 {
            for (i, &h) in handles0.iter().enumerate() {
                if i == aborted_idx {
                    continue;
                }
                let sq = actor.sockets.get::<tcp::Socket>(h).send_queue();
                if sq > 0 {
                    ever_served.insert(i);
                    acked_so_far[i] += sq;
                    let (sport, isn) = isns0[i];
                    let ack_no = isn
                        .wrapping_add(1)
                        .wrapping_add(u32::try_from(acked_so_far[i]).unwrap());
                    feed_tcp(
                        &mut actor,
                        0,
                        &seg_v4(client0, target, sport, 443, 101, ack_no, 0x10),
                    );
                }
            }
            poll_once(&mut actor);
            actor.device.tx_queue.clear();
            let _ = actor.service_tcp();
            actor.poll_stack();
            actor.device.tx_queue.clear();
            for (i, &h) in handles0.iter().enumerate() {
                if i != aborted_idx && actor.sockets.get::<tcp::Socket>(h).send_queue() > 0 {
                    ever_served.insert(i);
                }
            }
        }
        assert_eq!(
            ever_served.len(),
            15,
            "all 15 surviving flows on Peer 0 must receive round-robin TX service"
        );
        drop(writers0);
    }
}
