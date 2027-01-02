//! `meow-wgstack` — the smoltcp/tokio plumbing shared by the WireGuard
//! outbound pump (`meow-proxy::wireguard`) and the WireGuard inbound
//! listener (`meow-listener::wireguard`).
//!
//! Everything here is direction-agnostic: a channel-backed smoltcp
//! [`Device`] the owning actor drives, the per-conn [`WgStream`]
//! AsyncRead/AsyncWrite shim with its backpressure machinery, the queue
//! and buffer constants both sides must agree on, the endpoint
//! `SO_RCVBUF` enlarger, and the [`BatchEndpoint`] batch-syscall
//! socket wrapper. The boringtun `Tunn` is deliberately *not* here —
//! each actor owns its own session(s).

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant as StdInstant};

use bytes::{Buf, Bytes, BytesMut};
use meow_common::{ConnWriteHalf, ProxyConn, SplitConn, WriteBytes};
use smoltcp::iface::{Interface, PollResult, SocketSet};
use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant as SmolInstant;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc::{self, error::SendError, OwnedPermit};

mod endpoint;
pub use endpoint::{BatchEndpoint, BridgedEndpoint, Endpoint, ProxyEndpoint};

mod sparse_buf;
pub use sparse_buf::{
    alloc_tcp_buffers, alloc_tcp_buffers_pair, SparseSocketBuf, SPARSE_THRESHOLD,
};

mod timer;
pub use timer::HighResTimer;

pub mod outbound;

/// actor→conn stream events per TCP flow (≈64 × 64 KiB = 4 MiB of read
/// backpressure per flow — covers the 4 MiB smoltcp socket window so the
/// relay read side, not the channel, is the stall point; the two layers
/// together bound a saturated flow at ~8 MiB).
pub const TCP_READ_QUEUE: usize = 64;
/// conn→actor write items per TCP flow.
pub const TCP_WRITE_QUEUE: usize = 64;

/// Per-socket smoltcp buffers (rx and tx). The rx half doubles as the
/// advertised TCP window — smoltcp negotiates RFC 7323 window scaling in
/// SYN (`remote_win_shift = bit_width(capacity) - 16` = 23 - 16 = 7, so
/// the wire window can grow past the 16-bit field up to the full 4 MiB
/// buffer), and per-flow *inbound* throughput caps at
/// `TCP_SOCKET_BUF / RTT`: 64 KiB held a 140 ms-RTT path to ~0.5 MB/s
/// and 256 KiB to ~1.8 MB/s (measured on a real KR↔US peer); 1 MiB
/// lifted the cap to ~7.5 MB/s, 4 MiB lifts it to ~30 MB/s. Peers that
/// don't answer with `window_scale` fall back to the 16-bit wire window
/// (~64 KiB cap) silently. Cost: 2 × 4 MiB eagerly allocated per WG TCP
/// connection — a high-conn-count deployment should weigh that against
/// its configured connection bound.
///
/// Note the window only bounds the *download* direction — the C1-gate
/// measurement (instrumented `dropped_*`/`txq` counters on a sub-ms LAN
/// rig) showed zero drops anywhere and `txq` saturated by the *peer's*
/// advertised window: the far end's own receive window ÷ effective RTT
/// is the upload bound (sing-box's userspace stack ~8 MB/s vs a kernel
/// TCP peer ~44 MB/s on the same smoltcp path), which this constant
/// cannot move.
///
/// `pub`: the endpoint socket's kernel receive buffer is sized from this
/// — a full-window burst arrives as ~this many WG datagrams (see
/// [`enlarge_recv_buffer`]).
pub const TCP_SOCKET_BUF: usize = 4 * 1024 * 1024;

/// Inner-TCP socket buffers (both directions) when the WG transport
/// rides a front-proxy packet conn (`Endpoint::Proxy`) instead of a
/// kernel socket. A chained WG datagram crosses the front's UDP relay
/// association, which caps absorption at ~64 *datagrams* (measured on
/// sing-box ss-UDP and ssserver) — far under the ~4 MiB burst a
/// `TCP_SOCKET_BUF` socket permits in either direction:
///
/// - **rx**: the advertised window is the peer's burst bound; an
///   oversized burst is kernel-dropped inside the relay's target-facing
///   socket before it reaches the front conn. smoltcp's bounded
///   assembler then turns a few interior holes into a permanent stall
///   (every later out-of-order segment is refused).
/// - **tx**: smoltcp has no congestion control — the send buffer bounds
///   in-flight bytes, so an oversized tx lets it blast ~2800 datagrams
///   per window into the relay's *ingress* listen socket / the WG
///   peer's socket, the same overflow mirrored.
///
/// 64 KiB bounds either direction to ~47 wire datagrams (vs ~93 at
/// 128 KiB — measured still unstable through the sing-box front) and
/// fixed both legs on the rig: down 0.0008 → ~126 MB/s and up ~0.2–13
/// → ~110 MB/s through ss-UDP, with no regression on QUIC or large-
/// buffer fronts. The throughput cost stays theoretical: `buf / RTT`
/// permits ~0.45 MB/s per flow at a 140 ms WAN RTT where the pre-fix
/// behaviour was collapse anyway.
pub const CHAINED_TCP_SOCK_BUF: usize = 64 * 1024;

/// Lower bound for adaptive per-direction TCP socket buffers under high
/// concurrency (still a full 16-bit TCP window per direction).
pub const TCP_SOCKET_BUF_MIN: usize = 64 * 1024;

/// Default aggregate TCP socket buffer budget per stack (RX + TX across all
/// live smoltcp TCP sockets). Keeps the first 5 concurrent direct WireGuard
/// flows at the full [`TCP_SOCKET_BUF`] (4 MiB RX + 4 MiB TX) while preventing
/// 100–256 connection bursts from eagerly allocating 800 MiB–2 GiB.
pub const DEFAULT_TCP_BUF_BUDGET: usize = 64 * 1024 * 1024;

/// Floor of the RAM-scaled TCP socket buffer budget on memory-constrained
/// Linux devices (e.g. 64 MiB routers).
pub const MIN_TCP_BUF_BUDGET: usize = 8 * 1024 * 1024;

/// Derive the aggregate TCP socket buffer budget from host `MemTotal` bytes
/// (`MemTotal / 8`, clamped to `[MIN_TCP_BUF_BUDGET, DEFAULT_TCP_BUF_BUDGET]`).
pub fn resolve_tcp_buf_budget(mem_total_bytes: Option<u64>) -> usize {
    mem_total_bytes.map_or(DEFAULT_TCP_BUF_BUDGET, |m| {
        usize::try_from(m / 8)
            .unwrap_or(usize::MAX)
            .clamp(MIN_TCP_BUF_BUDGET, DEFAULT_TCP_BUF_BUDGET)
    })
}

/// Host physical RAM in bytes (Linux `/proc/meminfo`, read once; `None`
/// elsewhere).
fn host_mem_total() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        static MEM: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
        *MEM.get_or_init(|| {
            let s = std::fs::read_to_string("/proc/meminfo").ok()?;
            let kb: u64 = s
                .lines()
                .find_map(|l| l.strip_prefix("MemTotal:"))?
                .trim()
                .trim_end_matches("kB")
                .trim()
                .parse()
                .ok()?;
            Some(kb.saturating_mul(1024))
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Aggregate TCP socket buffer budget shared by [`outbound::OutboundStack`]
/// and the WireGuard inbound actor.
///
/// Tracks total bytes currently allocated across live smoltcp TCP sockets
/// (RX + TX) and picks a power-of-two per-direction capacity in
/// `[min_buf, max_buf]` for each new socket so single- and low-concurrency
/// flows keep the full RFC 7323 window while bursts stay memory-bounded.
#[derive(Debug, Clone)]
pub struct TcpBufBudget {
    budget_bytes: usize,
    max_buf: usize,
    min_buf: usize,
    live_bytes: usize,
}

impl TcpBufBudget {
    /// Construct a budget sized for this host with per-direction ceiling
    /// `max_buf`. When `max_buf <= TCP_SOCKET_BUF_MIN` (e.g. chained WG or
    /// unit tests with small fixed buffers), every socket receives `max_buf`.
    pub fn new(max_buf: usize) -> Self {
        Self::with_budget(
            resolve_tcp_buf_budget(host_mem_total()),
            max_buf,
            TCP_SOCKET_BUF_MIN.min(max_buf),
        )
    }

    /// Deterministic constructor for explicit budgets and unit tests.
    pub fn with_budget(budget_bytes: usize, max_buf: usize, min_buf: usize) -> Self {
        Self {
            budget_bytes,
            max_buf,
            min_buf: min_buf.min(max_buf),
            live_bytes: 0,
        }
    }

    /// Per-direction buffer size (bytes) for the next TCP socket to allocate.
    pub fn next_buf_size(&self) -> usize {
        if self.max_buf <= self.min_buf {
            return self.max_buf;
        }
        let rem = self.budget_bytes.saturating_sub(self.live_bytes);
        // Each socket allocates RX + TX (= 2 * per_dir). Spending up to 25% of
        // remaining budget (rem / 8 per direction) keeps the first 5 concurrent
        // flows at full 4 MiB RX + 4 MiB TX on a 64 MiB budget, then halves
        // smoothly down to `min_buf` (64 KiB) under burst concurrency.
        let raw = rem / 8;
        if raw <= self.min_buf {
            return self.min_buf;
        }
        let pow2 = 1usize << (usize::BITS - 1 - raw.leading_zeros());
        pow2.clamp(self.min_buf, self.max_buf)
    }

    /// Record a newly added TCP socket's RX and TX capacities.
    pub fn account_add(&mut self, rx_cap: usize, tx_cap: usize) {
        self.live_bytes = self
            .live_bytes
            .saturating_add(rx_cap.saturating_add(tx_cap));
    }

    /// Credit back a socket removed from `SocketSet`.
    pub fn account_removed(&mut self, socket: &smoltcp::socket::Socket<'_>) {
        if let smoltcp::socket::Socket::Tcp(t) = socket {
            self.live_bytes = self
                .live_bytes
                .saturating_sub(t.recv_capacity().saturating_add(t.send_capacity()));
        }
    }

    /// Total TCP socket buffer bytes currently accounted as live.
    pub fn live_bytes(&self) -> usize {
        self.live_bytes
    }

    /// Configured aggregate budget ceiling (bytes).
    pub fn budget_bytes(&self) -> usize {
        self.budget_bytes
    }
}

/// Endpoint→Tunn drain bound per loop iteration; excess waits for the next
/// wake-up rather than starving the rest of the service pass. Raised
/// 64 → 256 (wg-perf): 64 × ~1.4 KB wire datagrams capped a saturated
/// flow at ~86 KB/pass (~42 MB/s at the measured ~490 pass/s cadence);
/// 256 lifts the per-pass ceiling to ~345 KB. The macOS `sendmsg_x`/
/// `recvmsg_x` per-call chunk stays under XNU's 100-datagram clip via
/// `endpoint`'s `MSGX_CHUNK`, not this constant.
pub const WIRE_DRAIN_BUDGET: usize = 256;

/// Inner-TX admission bound per service pass — how many `tx_queue`
/// packets `drain_device_tx` may seal into wire datagrams before the
/// rest of the pass runs. The unbounded drain it replaces let one pass
/// stage every saturated socket's full window (≈2 800 datagrams each at
/// [`POLL_TX_BYTES_BUDGET`]) straight into the outbox and on to the
/// kernel: a burst that large cannot be absorbed by *any* downstream
/// UDP receive buffer (macOS caps `SO_RCVBUF` at 8 MiB ≈ 5 800
/// datagrams), so the peer's kernel silently dropped the tail and the
/// inner TCP paid a ≥1 s RTO per lost segment — under 16 concurrent
/// flows the aggregate burst turned ~30 % of the wire into
/// retransmissions (measured: +124k kernel-buffer drops per 16×4 MiB
/// run vs +2k for a same-path mihomo run).
///
/// Leaving the excess in `tx_queue` is not just the cheap option, it is
/// the correct one: the queue is FIFO so no per-conn starvation is
/// possible, its worst-case depth is bounded by the sum of the sockets'
/// send windows — the same data has to live *somewhere* before the wire
/// carries it — and the back-pressure then reaches the inner TCP
/// through the socket's own send-buffer/window machinery instead of a
/// packet drop. 1 024 datagrams ≈ 1.4 MB per pass stays far below any
/// conforming `SO_RCVBUF` while keeping emission at `pass_rate × 1024`,
/// far above the inner flows' ACK-clocked demand.
pub const TX_DRAIN_BUDGET: usize = 4 * WIRE_DRAIN_BUDGET;

/// Bound on [`Interface::poll`] iterations per service pass — see
/// [`poll_burst`]. A permanently-progressing pass (a saturated bulk flow
/// emits a segment every poll) must not livelock the owning actor out of
/// its drain/flush halves; a capped burst simply resumes next pass —
/// `poll_delay` reports `Now` while segments remain queued.
///
/// Raised 64 → 256 (perf-7): a full [`WIRE_DRAIN_BUDGET`] batch fills
/// `rx_queue` with 64 packets, and the burst also has to absorb residual
/// queue depth left by a back-pressured previous pass; 256 gives 4×
/// headroom over one wire batch without letting a stacked burst dominate.
/// smoltcp 0.13's `poll` already drains ingress and egress *internally*,
/// so the burst usually exits on the first `PollResult::None` — the cap
/// and [`POLL_TX_BYTES_BUDGET`] stay as the bounded-budget safety net.
pub const POLL_BURST: usize = 256;

/// Per-pass TX-bytes budget inside [`poll_burst`] (perf-7): break out of
/// the burst early once this many bytes of inner segments have been
/// emitted into `ChannelDevice::tx_queue`, so a saturated socket cannot
/// monopolize a service pass. 256 polls × ~1500 B/segment ≈ 384 KB of
/// uncapped headroom; 2 MiB leaves comfortable room for several saturated
/// flows while still bounding the pass.
///
/// The bound is *soft/advisory*, not hard: it is only consulted between
/// `Interface::poll` calls, and smoltcp 0.13's `poll` drains socket
/// egress internally — one call may exceed the budget before the check
/// runs (worst case `budget + one poll's internal drain`).
/// Hard-enforcing at the device — a per-pass counter on
/// [`ChannelDevice`] with `transmit()` returning `None` past it
/// (smoltcp 0.13 maps that to `EgressError::Exhausted`, cleanly
/// breaking the egress loop) — was rejected: `socket_egress` walks the
/// `SocketSet` in insertion order, so a mid-poll refusal would always
/// land at the same point and let the earliest sockets eat the whole
/// budget every pass while tail sockets starve. The soft bound lets an
/// in-flight poll finish draining and only skips *additional* polls.
///
/// Under normal WG flow the budget rarely trips at all — `PollResult::
/// None` exits the burst first (the quiet poll after the stack drains).
/// The budget is the degenerate-load bound, not the everyday exit.
///
/// 4 MiB covers one [`TCP_SOCKET_BUF`]-sized full-window drain in a
/// single pass so a saturated flow's egress isn't sliced across passes.
pub const POLL_TX_BYTES_BUDGET: usize = 4 * 1024 * 1024;
// One pass must stage a whole full-window drain — see the doc above.
const _: () = assert!(POLL_TX_BYTES_BUDGET >= TCP_SOCKET_BUF);

/// boringtun's own device loop ticks its timers at 250 ms (rekey timeout is
/// 5 s, jitter ≤ 333 ms — this is well inside slack). Spec §3.4 sketched
/// 100 ms without naming a constant; the upstream cadence is the better
/// choice for idle CPU.
pub const WG_TIMER_INTERVAL: Duration = Duration::from_millis(250);

/// Per-poll ingress bound on `ChannelDevice::rx_queue` (D3): admitted
/// packets past it stage in `rx_hold` and [`ChannelDevice::fill_rx_queue`]
/// promotes them between `Interface::poll` iterations. One poll's
/// socket-service cost is proportional to the ingress it drains —
/// smoltcp 0.13's `poll` consumes the device queue *completely* — so the
/// cap is what bounds the pass's largest atomic unit (~1 ms) to keep the
/// wire-RX heartbeat inside the interval kernel buffering tolerates.
pub const RX_INGRESS_CAP: usize = 2 * WIRE_DRAIN_BUDGET;

/// Depth cap on `ChannelDevice::tx_queue` (D3): `transmit` reports the
/// device exhausted past it — smoltcp's `EgressError::Exhausted`, a clean
/// break out of `socket_egress` — bounding one poll's egress burst the
/// way [`RX_INGRESS_CAP`] bounds its ingress. Without it a fresh
/// full-window burst (N flows × [`TCP_SOCKET_BUF`]) can stage ~64 MiB of
/// segments into one `Interface::poll` call, an atomic stall far past
/// the ~5 ms kernel-buffer slack. Deferred segments stay in the socket's
/// tx window losslessly and re-dispatch next poll.
///
/// The earlier rejection of a transmit cap (see [`POLL_TX_BYTES_BUDGET`])
/// argued insertion-order starvation: sockets before the break eat the
/// whole budget every pass. That was a *per-pass allowance* — here the
/// cap is queue *depth*, and the unfairness self-limits: a hogging
/// socket's send window closes after ~[`TCP_SOCKET_BUF`] emitted, it goes
/// quiet, and the tail sockets dispatch within milliseconds.
pub const TX_QUEUE_CAP: usize = 2 * TX_DRAIN_BUDGET;

/// Upper bound on `ChannelDevice::tx_pool` residency; buffers returned
/// past the cap free instead of pooling.
const TX_POOL_CAP: usize = 128;

/// A channel-backed smoltcp [`Device`]: packets `Tunn::decapsulate` yields
/// are pushed into `rx_queue` for `Interface` ingress; everything
/// `Interface` egresses lands in `tx_queue` for `Tunn::encapsulate`.
/// `rx_queue` entries are [`Bytes`] (refcounted, `Deref<[u8]>`) so an
/// owning producer can hand a packet over without a second copy.
/// `tx_pool` recycles the egress buffers — the owner returns each drained
/// `tx_queue` Vec to it instead of dropping it, so `SmolTxToken::consume`
/// reuses the allocation rather than paying a `vec![]` per packet.
pub struct ChannelDevice {
    pub rx_queue: VecDeque<Bytes>,
    /// Inner packets admitted past [`RX_INGRESS_CAP`]: the per-poll
    /// staging area `fill_rx_queue` drains into `rx_queue` between
    /// `Interface::poll` iterations. FIFO-global with `rx_queue` —
    /// `push_rx` is the only writer, so ordering is one logical queue.
    pub rx_hold: VecDeque<Bytes>,
    pub tx_queue: VecDeque<Vec<u8>>,
    pub tx_pool: VecDeque<Vec<u8>>,
    caps: DeviceCapabilities,
    /// Hard ingress caps (packet count and bytes across both queues) —
    /// `None` on the WG shape, where the hold is deliberately unbounded;
    /// MASQUE's single-task netstack must never copy that. Overflow
    /// drops the arriving packet: tunnel datagrams are unreliable by
    /// contract, so loss here is the correct backpressure.
    rx_cap_packets: Option<usize>,
    rx_cap_bytes: Option<usize>,
    /// Bytes currently resident across `rx_queue` + `rx_hold`; credited
    /// back in `receive`, the only pop.
    rx_bytes_held: usize,
    /// Hard bound on `tx_queue` depth for the RX-paired token path,
    /// covering the packets ingress processing can append (ACKs,
    /// replies). `None` keeps the WG shape (paired tokens unbounded).
    paired_tx_cap: Option<usize>,
    /// Packets dropped at the ingress caps — the receiver-side
    /// saturation counter the spec asks the netstack to keep.
    pub rx_cap_dropped: u64,
}

impl ChannelDevice {
    /// Admit one inner packet to the ingress path (D3): straight into
    /// `rx_queue` while it stays under [`RX_INGRESS_CAP`], else `rx_hold`
    /// — so a flood's `rx_queue` depth at poll entry, and with it one
    /// `Interface::poll`'s atomic socket-service cost, is always bounded.
    /// Once `rx_hold` is nonempty every admit goes there: FIFO order is
    /// `rx_queue` then `rx_hold`, never interleaved.
    pub fn push_rx(&mut self, pkt: Bytes) {
        if self.rx_cap_packets.is_some() || self.rx_cap_bytes.is_some() {
            let over_packets = self
                .rx_cap_packets
                .is_some_and(|cap| self.rx_queue.len() + self.rx_hold.len() >= cap);
            let over_bytes = self
                .rx_cap_bytes
                .is_some_and(|cap| self.rx_bytes_held + pkt.len() > cap);
            if over_packets || over_bytes {
                self.rx_cap_dropped += 1;
                return;
            }
        }
        self.rx_bytes_held += pkt.len();
        if self.rx_hold.is_empty() && self.rx_queue.len() < RX_INGRESS_CAP {
            self.rx_queue.push_back(pkt);
        } else {
            self.rx_hold.push_back(pkt);
        }
    }

    /// Promote held packets into `rx_queue` up to [`RX_INGRESS_CAP`].
    /// `Interface::poll` drains the queue completely each call, so the
    /// caller invokes this *between* polls of one burst — each poll's
    /// ingress stays bounded while the burst's total stays unlimited.
    pub fn fill_rx_queue(&mut self) {
        while self.rx_queue.len() < RX_INGRESS_CAP {
            match self.rx_hold.pop_front() {
                Some(p) => self.rx_queue.push_back(p),
                None => break,
            }
        }
    }

    /// Return a drained `tx_queue` buffer to `tx_pool`. The pool is a
    /// peak-water recycler, so cap it — a one-off burst must not pin
    /// MTU-sized allocations for the process lifetime.
    pub fn return_tx_buf(&mut self, buf: Vec<u8>) {
        if self.tx_pool.len() < TX_POOL_CAP {
            self.tx_pool.push_back(buf);
        }
    }

    pub fn new(mtu: usize) -> Self {
        // `DeviceCapabilities` is #[non_exhaustive] — mutate from default.
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        // The "wire" is the WG tunnel; an IP packet up to inner MTU
        // always fits one WG data message.
        caps.max_transmission_unit = mtu;
        caps.max_burst_size = None;
        // `Checksum::Tx` — software-compute on send only, skip receive
        // verification. RX verification is redundant here: inner packets
        // arrive in `rx_queue` only after ChaCha20-Poly1305 AEAD open, so
        // their integrity is cryptographically proven already. TX stays
        // on — the plaintext inner packet leaves this stack for a peer
        // kernel/gVisor stack that does validate the checksums.
        caps.checksum.ipv4 = Checksum::Tx;
        caps.checksum.udp = Checksum::Tx;
        caps.checksum.tcp = Checksum::Tx;
        caps.checksum.icmpv4 = Checksum::Tx;
        caps.checksum.icmpv6 = Checksum::Tx;
        Self {
            rx_queue: VecDeque::new(),
            rx_hold: VecDeque::new(),
            tx_queue: VecDeque::new(),
            tx_pool: VecDeque::new(),
            caps,
            rx_cap_packets: None,
            rx_cap_bytes: None,
            rx_bytes_held: 0,
            paired_tx_cap: None,
            rx_cap_dropped: 0,
        }
    }

    /// The MASQUE bounded-ingress variant (spec §3): hard caps on
    /// ingress packets and bytes — the receiver direction drops and
    /// counts overflow rather than copying WG's unbounded hold — and a
    /// hard bound on the RX-paired token's egress, set at
    /// [`TX_QUEUE_CAP`] + [`RX_INGRESS_CAP`]. The margin over the plain
    /// `transmit` cap is the TX headroom: data segments throttle first,
    /// so ACKs generated during ingress still move while the queue
    /// drains, and only a wire stalled past the whole margin hard-stops
    /// ingress processing itself.
    pub fn new_capped(mtu: usize, rx_max_packets: usize, rx_max_bytes: usize) -> Self {
        let mut dev = Self::new(mtu);
        dev.rx_cap_packets = Some(rx_max_packets);
        dev.rx_cap_bytes = Some(rx_max_bytes);
        dev.paired_tx_cap = Some(TX_QUEUE_CAP + RX_INGRESS_CAP);
        dev
    }
}

pub struct SmolRxToken {
    packet: Bytes,
}

impl RxToken for SmolRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.packet)
    }
}

pub struct SmolTxToken<'a> {
    queue: &'a mut VecDeque<Vec<u8>>,
    pool: &'a mut VecDeque<Vec<u8>>,
}

impl TxToken for SmolTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        // Recycle a drained tx buffer when one is pooled; the full
        // clear+resize keeps stale bytes out of the emitted packet.
        let mut buf = self.pool.pop_back().unwrap_or_default();
        buf.clear();
        buf.resize(len, 0);
        let out = f(&mut buf);
        self.queue.push_back(buf);
        out
    }
}

impl Device for ChannelDevice {
    type RxToken<'a> = SmolRxToken;
    type TxToken<'a> = SmolTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        // The paired token carries a hard bound on capped devices: past
        // it the device reports no ingress rather than letting ACK/reply
        // appends grow `tx_queue` without limit behind a stalled wire.
        // The packet stays queued — ingress resumes as the queue drains.
        if self
            .paired_tx_cap
            .is_some_and(|cap| self.tx_queue.len() >= cap)
        {
            return None;
        }
        self.rx_queue.pop_front().map(|packet| {
            self.rx_bytes_held = self.rx_bytes_held.saturating_sub(packet.len());
            (
                SmolRxToken { packet },
                SmolTxToken {
                    queue: &mut self.tx_queue,
                    pool: &mut self.tx_pool,
                },
            )
        })
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        // [`TX_QUEUE_CAP`]: report the device exhausted rather than stage
        // an unbounded egress burst — smoltcp maps `None` to
        // `EgressError::Exhausted` and cleanly defers the socket's
        // remaining dispatch to the next poll. The paired-token path in
        // `receive` bypasses the cap: ACK replies to admitted ingress
        // must not be throttled.
        if self.tx_queue.len() >= TX_QUEUE_CAP {
            return None;
        }
        Some(SmolTxToken {
            queue: &mut self.tx_queue,
            pool: &mut self.tx_pool,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        self.caps.clone()
    }
}

/// Drive `Interface::poll` until it reports no progress or [`POLL_BURST`]
/// iterations have run. smoltcp 0.12's socket egress dispatched at most
/// one TCP segment per socket per `poll` call, so a single poll per
/// service pass capped a bulk flow at ~1 segment per inner-RTT wake — the
/// WG listener measured ~285 KB/s that way. smoltcp 0.13's `poll` now
/// exhausts socket egress internally (upstream #1059), which makes the
/// second iteration here the usual exit; the loop stays anyway as *our*
/// bounded-budget driver — `SocketStateChanged` is the only progress
/// signal the interface reports (a packet ingressed *or* egressed) and
/// `None` means every socket went quiet — send window full, Nagle-held
/// tail, timers idle — so the loop breaks there. The whole burst shares
/// one timestamp: it is one logical service pass.
///
/// One more 0.12→0.13 delta worth knowing while reading latency
/// profiles: `RTTE_MIN_RTO` went 10 ms → 1000 ms (the RFC 6298 floor),
/// so on a sub-millisecond inner link a retransmit tail now sits ~1 s
/// where it used to fire ~100× sooner — expected upstream behavior, not
/// a wedge.
pub fn poll_burst(
    iface: &mut Interface,
    now: SmolInstant,
    device: &mut ChannelDevice,
    sockets: &mut SocketSet<'_>,
) {
    poll_burst_budgeted(iface, now, device, sockets, POLL_TX_BYTES_BUDGET);
}

/// [`poll_burst`] with the TX-bytes budget explicit — the public entry
/// uses [`POLL_TX_BYTES_BUDGET`]; tests pass a smaller budget to exercise
/// the early break without producing MiBs of traffic. Returns the number
/// of `Interface::poll` iterations executed (always ≥ 1).
fn poll_burst_budgeted(
    iface: &mut Interface,
    now: SmolInstant,
    device: &mut ChannelDevice,
    sockets: &mut SocketSet<'_>,
    tx_bytes_budget: usize,
) -> usize {
    let mut tx_bytes: usize = 0;
    // `tx_queue` only grows inside `poll` (egress appends): entries that
    // existed before each poll were already accounted, so re-checkpoint
    // the length per iteration and sum only the newly emitted tail.
    let mut tx_len_before = device.tx_queue.len();
    for i in 0..POLL_BURST {
        device.fill_rx_queue();
        match iface.poll(now, device, sockets) {
            PollResult::SocketStateChanged => {
                for pkt in device.tx_queue.iter().skip(tx_len_before) {
                    tx_bytes += pkt.len();
                }
                tx_len_before = device.tx_queue.len();
                if tx_bytes > tx_bytes_budget {
                    return i + 1;
                }
            }
            PollResult::None
                if device.rx_hold.is_empty() || device.rx_queue.len() >= RX_INGRESS_CAP =>
            {
                return i + 1;
            }
            PollResult::None => {}
        }
    }
    POLL_BURST
}

// ── ITEM C1 measurement-gate instrumentation ────────────────────
//
// Drop/saturation counters for the inner-UDP-socket hypothesis (WG
// over a chained UDP hop): observability only — no behavior changes.
// The two headline counters are [`AtomicU64`]s (the only hot-path
// atomics added); everything finer is an actor-local `u64` the
// owning actor folds into its periodic DEBUG snapshot.

/// The first-hit / power-of-two log gate behind [`note_drop`] and
/// [`note_count`]: the first event always reports; thereafter a bump
/// reports iff `new` set a bit higher than `prev`'s top bit — i.e.
/// the total crossed 2, 4, 8, 16, … One bump crossing several powers
/// reports once, never floods.
fn log_crossed(prev: u64, new: u64) -> bool {
    prev == 0 || new.leading_zeros() < prev.leading_zeros()
}

/// Bump `counter` by `n` and log at the first hit and every
/// power-of-two crossing — the `note_drop` convention from
/// meow-proxy's `dialer.rs`/`hysteria2`: a saturated flow stays
/// observable without flooding the log. Returns the new total.
pub fn note_drop(counter: &AtomicU64, n: u64, msg: impl std::fmt::Display) -> u64 {
    let prev = counter.fetch_add(n, Ordering::Relaxed);
    let new = prev + n;
    if log_crossed(prev, new) {
        tracing::debug!(dropped = new, "{msg}");
    }
    new
}

/// [`note_drop`] for an actor-local `u64` — same first-hit /
/// powers-of-two cadence, no atomic needed off the wire.
pub fn note_count(counter: &mut u64, n: u64, msg: impl std::fmt::Display) -> u64 {
    let prev = *counter;
    *counter += n;
    let new = *counter;
    if log_crossed(prev, new) {
        tracing::debug!(total = new, "{msg}");
    }
    new
}

/// Drop/saturation counters for a WG actor's smoltcp UDP path —
/// ITEM C1's measurement gate. `dropped_rx`/`dropped_tx` are the two
/// hot-path atomics; the detail fields are plain `u64`s bumped by
/// the single-threaded actor and read out via its snapshot/logs.
///
/// Directions are the UDP association's, not the wire's:
/// * **inner→outer (`rx`)** — wire datagrams decrypted into
///   `ChannelDevice::rx_queue` → `Interface::poll` → smoltcp UDP rx
///   buffer → conn channel. Loss points: the rx `PacketBuffer` full
///   inside `udp::Socket::process` (counted by the owning actor's
///   offered-vs-dequeued diff — smoltcp exposes no drop counter) and
///   a full conn channel at drain time.
/// * **outer→inner (`tx`)** — conn datagrams → `send_slice` → smoltcp
///   UDP tx buffer → `tx_queue`. No-socket-space surfaces as
///   `BufferFull`/`!can_send` refusals (backpressure, not loss — the
///   datagram waits in `out`) and rare terminal `Err` drops.
#[derive(Debug, Default)]
pub struct DropStats {
    /// Inner→outer datagrams dropped: `rx_sockbuf_dropped` +
    /// `rx_chan_dropped` (the two subsets are bumped at their own
    /// points, then summed here).
    pub dropped_rx: AtomicU64,
    /// Outer→inner no-socket-space *events*: `tx_buf_full` +
    /// `tx_err_dropped`. Stall refusals dominate — they are not lost
    /// datagrams but are the saturation signal this gate measures.
    pub dropped_tx: AtomicU64,

    /// Datagrams dropped on a full conn read channel at drain time —
    /// subset of `dropped_rx`.
    pub rx_chan_dropped: u64,
    /// Datagrams `udp::Socket::process` dropped on a full rx buffer —
    /// the hypothesis-B drop point; subset of `dropped_rx`.
    pub rx_sockbuf_dropped: u64,
    /// Times a drain observed the socket rx buffer within ~2 KiB (one
    /// max-size datagram) of capacity — the always-on saturation
    /// corroboration for `rx_sockbuf_dropped`.
    pub rx_buf_full_obs: u64,
    /// Peak socket rx payload occupancy in bytes (`recv_queue()`)
    /// sampled at a drain; per-snapshot window, reset by
    /// `log_socket_stats`.
    pub rx_occ_max: usize,
    /// Peak `ChannelDevice::rx_queue` depth in datagrams at the offer
    /// scan; per-snapshot window, reset by `log_socket_stats`.
    pub rx_queue_max: usize,
    /// Send-side refusal events — `send_slice` `BufferFull`, or
    /// `!can_send()` with queued datagrams (same condition); backpressure,
    /// not lost datagrams. Subset of `dropped_tx`.
    pub tx_buf_full: u64,
    /// Datagrams dropped on `send_slice` terminal errors — subset of
    /// `dropped_tx`.
    pub tx_err_dropped: u64,
    /// `rx_queue` UDP datagrams offered to no bound socket — sanity
    /// check on the offer scan's port attribution.
    pub rx_udp_unclaimed: u64,
    /// Times a service pass found a TCP socket holding queued `Data`
    /// while `!can_send()` — the send-side stall signature
    /// (tx-buffer-full or remote-window-0).
    pub tcp_tx_stall: u64,
    /// Wire datagrams dropped at endpoint egress — `flush_outbox`'s
    /// non-`WouldBlock` errno arm (one each) plus the dead-conn
    /// `outbox.clear()` (the whole queue + the current datagram).
    pub outbox_dropped: u64,
}

/// The destination port an inner packet's UDP header carries — `pkt`
/// is a bare IPv4/IPv6 datagram (the `ChannelDevice` queue shape).
/// `None` for non-UDP, truncated, non-first-fragment, or v6
/// extension-header packets (ext-header traversal is deliberately not
/// done — tunnel UDP flows never carry them, and a miss only
/// under-counts the scan, never miscounts it).
pub fn udp_dst_port(pkt: &[u8]) -> Option<u16> {
    match *pkt.first()? >> 4 {
        4 => {
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            // Require the full 8-byte UDP header so truncated L4 headers are
            // never attributed to a socket.
            if ihl < 20 || pkt.len() < ihl + 8 || pkt[9] != 17 {
                return None;
            }
            // Non-first fragments carry no port fields.
            if u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1fff != 0 {
                return None;
            }
            Some(u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]))
        }
        6 => {
            // Fixed 40-byte header + full 8-byte UDP header; `next_header` at [6].
            if pkt.len() < 48 || pkt[6] != 17 {
                return None;
            }
            Some(u16::from_be_bytes([pkt[42], pkt[43]]))
        }
        _ => None,
    }
}

/// conn→actor TCP items.
#[derive(Debug)]
pub enum TcpIo {
    Data(Bytes),
    /// `poll_shutdown`: FIN after everything queued ahead of it.
    Shutdown,
    /// Conn dropped without shutdown: abort the socket.
    Close,
}

/// actor→conn TCP events. `Closed` is queued strictly after every `Data`
/// already delivered, preserving read order.
pub enum StreamEvent {
    Data(Bytes),
    /// Orderly EOF (peer FIN'd, or the conn vanished). Abrupt socket death
    /// surfaces instead as the channel dropping → same `Ok(0)` shape a
    /// torn-down stream gets everywhere else in the adapter surface.
    Closed,
}

/// Boxed `Sender::reserve_owned` future — the storable capacity wait
/// whose in-semaphore waker survives `Pending` polls (see
/// [`WgWriteHalf::write_reserve`]).
type ReserveFut =
    Pin<Box<dyn Future<Output = Result<OwnedPermit<TcpIo>, SendError<()>>> + Send + Sync>>;

fn stream_broken() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::BrokenPipe, "wireguard stream closed")
}

/// Lock-free read half of a [`WgStream`].
pub struct WgReadHalf {
    pub rx: mpsc::Receiver<StreamEvent>,
    pub wake: Arc<tokio::sync::Notify>,
    pub pending_read: Option<Bytes>,
    /// Terminal read state: the actor sent `Closed` (or the channel died).
    pub read_eof: bool,
}

impl WgReadHalf {
    fn nudge(&self) {
        self.wake.notify_one();
    }
}

impl Drop for WgReadHalf {
    fn drop(&mut self) {
        self.rx.close();
        self.nudge();
    }
}

impl AsyncRead for WgReadHalf {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.read_eof {
            return Poll::Ready(Ok(()));
        }
        if let Some(b) = &mut self.pending_read {
            let n = b.len().min(buf.remaining());
            buf.put_slice(&b[..n]);
            b.advance(n);
            if b.is_empty() {
                self.pending_read = None;
            }
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(StreamEvent::Data(mut b))) => {
                self.nudge();
                let n = b.len().min(buf.remaining());
                buf.put_slice(&b[..n]);
                b.advance(n);
                if !b.is_empty() {
                    self.pending_read = Some(b);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(StreamEvent::Closed)) | Poll::Ready(None) => {
                self.read_eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Lock-free write half of a [`WgStream`], supporting zero-copy [`WriteBytes`]
/// slab transfers straight into the actor's `TcpIo` queue.
pub struct WgWriteHalf {
    pub tx: mpsc::Sender<TcpIo>,
    /// Conn → actor work-available signal. `Notify` pulse-merges
    /// identical to the bounded mpsc it replaced: a nudge that finds
    /// no waiter stores a single permit, so a busy actor still wakes
    /// promptly on its next select — while N nudges collapse to one
    /// instead of queuing N unit items.
    pub wake: Arc<tokio::sync::Notify>,
    /// In-flight channel-capacity reservation while the conn→actor queue
    /// is full. The future is *stored*, not dropped on `Pending`, so its
    /// waker stays registered in the mpsc semaphore — the wake arrives.
    pub write_reserve: Option<ReserveFut>,
    /// A capacity slot already won by [`WgWriteHalf::write_reserve`],
    /// consumed by the next send instead of competing for a fresh one.
    pub write_permit: Option<OwnedPermit<TcpIo>>,
    pub write_done: bool,
}

impl WgWriteHalf {
    fn nudge(&self) {
        self.wake.notify_one();
    }

    /// Wait for channel capacity — an mpsc semaphore reservation, not a
    /// `Notify`. `reserve_owned` kept in a field survives `Pending`, so its
    /// waker stays inside the channel's semaphore where the actor's drain
    /// finds it, and resolves `Err` on a closed channel.
    ///
    /// `Ready(true)` = retry the send (a slot is held in `write_permit`);
    /// `Ready(false)` = channel gone.
    fn poll_write_wait(&mut self, cx: &mut Context<'_>) -> Poll<bool> {
        if self.write_permit.is_some() {
            return Poll::Ready(true);
        }
        let fut = self
            .write_reserve
            .get_or_insert_with(|| Box::pin(self.tx.clone().reserve_owned()));
        match fut.as_mut().poll(cx) {
            Poll::Ready(Ok(permit)) => {
                self.write_reserve = None;
                self.write_permit = Some(permit);
                Poll::Ready(true)
            }
            Poll::Ready(Err(_)) => {
                self.write_reserve = None;
                Poll::Ready(false)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    /// Send `item`, consuming the reservation first if one is held —
    /// the slot a parked poll waited for, not a second one.
    fn send_item(&mut self, item: TcpIo) -> Result<(), mpsc::error::TrySendError<TcpIo>> {
        if let Some(permit) = self.write_permit.take() {
            permit.send(item);
            return Ok(());
        }
        let res = self.tx.try_send(item);
        if res.is_ok() {
            self.write_reserve = None;
        }
        res
    }
}

impl Drop for WgWriteHalf {
    fn drop(&mut self) {
        // Release any held permit/reservation first so `try_send(Close)`
        // does not starve on a permit owned by this very writer.
        self.write_permit = None;
        self.write_reserve = None;
        if !self.write_done {
            let _ = self.tx.try_send(TcpIo::Close);
            self.nudge();
        }
    }
}

impl AsyncWrite for WgWriteHalf {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.write_done {
            return Poll::Ready(Err(stream_broken()));
        }
        // Never enqueue a 0-byte `TcpIo::Data`: `socket.send_slice(&[])`
        // returns `Ok(0)` and would stall `pump_tcp_tx` if left on the queue.
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            if self.write_permit.is_none() && self.tx.capacity() == 0 {
                match self.poll_write_wait(cx) {
                    Poll::Ready(true) => continue,
                    Poll::Ready(false) => {
                        self.write_done = true;
                        return Poll::Ready(Err(stream_broken()));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            let n = buf.len();
            match self.send_item(TcpIo::Data(Bytes::copy_from_slice(buf))) {
                Ok(()) => {
                    self.nudge();
                    return Poll::Ready(Ok(n));
                }
                Err(mpsc::error::TrySendError::Full(_)) => match self.poll_write_wait(cx) {
                    Poll::Ready(true) => continue,
                    Poll::Ready(false) => {
                        self.write_done = true;
                        return Poll::Ready(Err(stream_broken()));
                    }
                    Poll::Pending => return Poll::Pending,
                },
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.write_done = true;
                    return Poll::Ready(Err(stream_broken()));
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.write_done {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.write_permit.is_none() && self.tx.capacity() == 0 {
                match self.poll_write_wait(cx) {
                    Poll::Ready(true) => continue,
                    Poll::Ready(false) => {
                        self.write_done = true;
                        return Poll::Ready(Err(stream_broken()));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            match self.send_item(TcpIo::Shutdown) {
                Ok(()) => {
                    self.nudge();
                    self.write_done = true;
                    return Poll::Ready(Ok(()));
                }
                Err(mpsc::error::TrySendError::Full(_)) => match self.poll_write_wait(cx) {
                    Poll::Ready(true) => continue,
                    Poll::Ready(false) => {
                        self.write_done = true;
                        return Poll::Ready(Err(stream_broken()));
                    }
                    Poll::Pending => return Poll::Pending,
                },
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.write_done = true;
                    return Poll::Ready(Err(stream_broken()));
                }
            }
        }
    }
}

impl WriteBytes for WgWriteHalf {
    fn want_write_headroom(&self) -> usize {
        0
    }

    fn poll_write_bytes(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<std::io::Result<()>> {
        if self.write_done {
            return Poll::Ready(Err(stream_broken()));
        }
        loop {
            match bytes.as_ref() {
                None => return Poll::Ready(Ok(())),
                Some(b) if b.is_empty() => {
                    *bytes = None;
                    return Poll::Ready(Ok(()));
                }
                Some(_) => {}
            }
            if self.write_permit.is_none() && self.tx.capacity() == 0 {
                match self.poll_write_wait(cx) {
                    Poll::Ready(true) => continue,
                    Poll::Ready(false) => {
                        self.write_done = true;
                        return Poll::Ready(Err(stream_broken()));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            let Some(b) = bytes.take() else {
                unreachable!("checked is_some above");
            };
            match self.send_item(TcpIo::Data(b.freeze())) {
                Ok(()) => {
                    self.nudge();
                    return Poll::Ready(Ok(()));
                }
                Err(mpsc::error::TrySendError::Full(item)) => {
                    let TcpIo::Data(b) = item else {
                        unreachable!("the item was built from Data above");
                    };
                    *bytes = Some(BytesMut::from(&b[..]));
                    match self.poll_write_wait(cx) {
                        Poll::Ready(true) => continue,
                        Poll::Ready(false) => {
                            self.write_done = true;
                            return Poll::Ready(Err(stream_broken()));
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.write_done = true;
                    return Poll::Ready(Err(stream_broken()));
                }
            }
        }
    }
}

impl ConnWriteHalf for WgWriteHalf {
    fn write_bytes(&mut self) -> Option<&mut dyn WriteBytes> {
        Some(self)
    }
}

/// Async stream shim for a smoltcp TCP socket. Writes go to the owning
/// actor on a per-conn channel (disconnect = conn dropped = abort); reads
/// arrive as ordered [`StreamEvent`]s.
///
/// Composes [`WgReadHalf`] and [`WgWriteHalf`] inline with zero extra heap
/// allocations at dial time (`ADR-0008`), allowing `meow-tunnel` to upgrade
/// bulk transfers past 32 KiB into dual-task Phase-2 split relays.
pub struct WgStream {
    pub remote: String,
    pub read: WgReadHalf,
    pub write: WgWriteHalf,
}

impl WgStream {
    /// Construct a new stream bound to a smoltcp TCP socket's channel halves.
    pub fn new(
        remote: String,
        rx: mpsc::Receiver<StreamEvent>,
        tx: mpsc::Sender<TcpIo>,
        wake: Arc<tokio::sync::Notify>,
    ) -> Self {
        Self {
            remote,
            read: WgReadHalf {
                rx,
                wake: Arc::clone(&wake),
                pending_read: None,
                read_eof: false,
            },
            write: WgWriteHalf {
                tx,
                wake,
                write_reserve: None,
                write_permit: None,
                write_done: false,
            },
        }
    }

    /// Split into independent lock-free read and write halves.
    pub fn into_split_halves(self) -> (WgReadHalf, WgWriteHalf) {
        (self.read, self.write)
    }
}

impl AsyncRead for WgStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().read).poll_read(cx, buf)
    }
}

impl AsyncWrite for WgStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().write).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_shutdown(cx)
    }
}

impl WriteBytes for WgStream {
    fn want_write_headroom(&self) -> usize {
        0
    }

    fn poll_write_bytes(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_write_bytes(cx, bytes)
    }
}

impl ProxyConn for WgStream {
    fn remote_destination(&self) -> String {
        self.remote.clone()
    }

    fn write_bytes(&mut self) -> Option<&mut dyn WriteBytes> {
        Some(&mut self.write)
    }

    fn can_split(&self) -> bool {
        true
    }

    fn into_split(self: Box<Self>) -> Option<SplitConn> {
        let (rd, wr) = (*self).into_split_halves();
        Some((Box::new(rd), Box::new(wr)))
    }
}

/// Configuration for [`TcpTxPacer`], governing ACK-clocked flight window
/// growth, per-pass sub-burst sizing, and leaky-bucket microburst pacing above
/// `smoltcp`'s `CongestionControl::None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpTxPacerConfig {
    /// Initial flight window in bytes (must fit inside unprivileged Linux
    /// `net.core.rmem_max = 212992` / `208 KiB` without overflowing a cold
    /// peer's `SO_RCVBUF`).
    pub initial_cwnd: usize,
    /// Maximum flight window in bytes (typically equal to `tcp_tx_cap`).
    pub max_cwnd: usize,
    /// Maximum newly injected bytes fed into `socket.send_slice` in a single
    /// pass so wire emission stays interleaved with RX drains.
    pub max_pass_inject: usize,
    /// Maximum instantaneous burst bytes injected without an intervening
    /// cumulative ACK or sub-millisecond time-pacing interval (must stay below
    /// stock unprivileged Linux `sk_rcvbuf = 425,984 B`, including `UDP_GRO`
    /// compound-page `skb->truesize` overhead).
    pub max_unpaced_burst: usize,
}

impl TcpTxPacerConfig {
    /// Default Tailscale direct-UDP pacing parameters: `128 KiB` initial
    /// window, `96 KiB` unpaced microburst ceiling (~`102 KiB` WireGuard wire
    /// bytes, leaving `>100 KiB` jitter margin inside stock `212,992 B` Linux
    /// `rmem_max`), and `64 KiB` per-pass GSO sub-burst, scaling up to `tx_cap`
    /// (`1 MiB`) as cumulative ACKs arrive.
    #[must_use]
    pub const fn tailscale_direct(tx_cap: usize) -> Self {
        Self::direct_udp(tx_cap)
    }

    /// Direct-UDP pacing parameters shared by WireGuard and Tailscale
    /// outbounds: `128 KiB` initial window, `96 KiB` unpaced microburst
    /// ceiling (~`102 KiB` WireGuard wire bytes, fitting inside stock
    /// `212,992 B` Linux `rmem_max` and userspace `wireguard-go` receive
    /// queues without multi-packet tail drops), and `64 KiB` per-pass
    /// sub-burst, scaling up to `tx_cap` as cumulative ACKs arrive.
    #[must_use]
    pub const fn direct_udp(tx_cap: usize) -> Self {
        let init = if tx_cap < 128 * 1024 {
            tx_cap
        } else {
            128 * 1024
        };
        let burst = if tx_cap < 96 * 1024 {
            tx_cap
        } else {
            96 * 1024
        };
        let inject = if tx_cap < 64 * 1024 {
            tx_cap
        } else {
            64 * 1024
        };
        Self {
            initial_cwnd: init,
            max_cwnd: tx_cap,
            max_pass_inject: inject,
            max_unpaced_burst: burst,
        }
    }
}

/// Per-flow ACK-clocked flight window and leaky-bucket microburst pacer for
/// `smoltcp` TCP sockets.
///
/// `smoltcp` 0.13 does not parse TCP SACK ranges on transmit (`RTTE_MIN_RTO =
/// 1,000 ms` Go-Back-N on any multi-segment loss), while unprivileged Linux
/// peers (`net.core.rmem_max = 212992`, `sk_rcvbuf = 425,984 B`) hold only
/// `~6` `64 KiB`-truesize `UDP_GRO` super-skbs (`~252 KiB` of payload) before
/// tail-dropping an entire GSO train. `TcpTxPacer` scales `cwnd` up to
/// `max_cwnd` on cumulative ACKs (with RFC 3465 ABC slow-start bounding) while
/// clamping effective unpaced burst occupancy to
/// `min(current_send_queue, time_paced_debt)`: bytes already ACKed by the peer
/// have causally exited `SO_RCVBUF` (`0 µs` ACK-clocked refill whenever
/// `current_send_queue < max_unpaced_burst`), whereas delayed ACKs for older
/// flights cannot double-credit newer time-paced bursts still in flight.
#[derive(Debug, Clone, Copy)]
pub struct TcpTxPacer {
    cwnd: usize,
    ssthresh: usize,
    initial_cwnd: usize,
    max_cwnd: usize,
    max_pass_inject: usize,
    max_unpaced_burst: usize,
    unacked_burst_bytes: usize,
    sent_since_ack: usize,
    pace_ns_per_byte: u64,
    best_pace_ns_per_byte: u64,
    min_rtt_ns: u64,
    rtt_probe_at: StdInstant,
    rtt_probe_target: usize,
    rtt_probe_remaining: usize,
    has_rate_sample: bool,
    rate_window_start: StdInstant,
    rate_window_acked: usize,
    prev_send_queue: usize,
    last_replenish_at: StdInstant,
    last_progress_at: StdInstant,
}

impl TcpTxPacer {
    const PACER_MSS: usize = 1280;
    /// Fastest time-based microburst replenishment cadence: `2 ns/byte`
    /// (`500 MB/s` = `4.0 Gbps`), refilling a `32 KiB` GSO super-packet every
    /// `~65.5 µs` on multi-gigabit links.
    const MIN_PACE_NS_PER_BYTE: u64 = 2;
    /// Slowest adaptive pacing cadence (`250 ns/byte` = `32 Mbps`), preventing
    /// transient receiver CPU stalls from starving recovery while matching
    /// slower peers (such as unoptimized debug receivers or constrained CPUs)
    /// without overflowing stock `208 KiB` UDP `SO_RCVBUF`.
    const MAX_PACE_NS_PER_BYTE: u64 = 250;
    const RATE_SAMPLE_MIN_BYTES: usize = 32 * 1024;
    const STALL_BACKOFF_AFTER: Duration = Duration::from_millis(250);
    const IDLE_DECAY_AFTER: Duration = Duration::from_secs(1);

    #[must_use]
    pub fn new(cfg: TcpTxPacerConfig, now: StdInstant) -> Self {
        let initial = cfg.initial_cwnd.max(Self::PACER_MSS);
        let max = cfg.max_cwnd.max(initial);
        let inject = cfg.max_pass_inject.max(Self::PACER_MSS).min(max);
        let burst = cfg.max_unpaced_burst.max(inject).min(max);
        Self {
            cwnd: initial,
            ssthresh: max,
            initial_cwnd: initial,
            max_cwnd: max,
            max_pass_inject: inject,
            max_unpaced_burst: burst,
            unacked_burst_bytes: 0,
            sent_since_ack: 0,
            pace_ns_per_byte: Self::MIN_PACE_NS_PER_BYTE,
            best_pace_ns_per_byte: u64::MAX,
            min_rtt_ns: u64::MAX,
            rtt_probe_at: now,
            rtt_probe_target: 0,
            rtt_probe_remaining: 0,
            has_rate_sample: false,
            rate_window_start: now,
            rate_window_acked: 0,
            prev_send_queue: 0,
            last_replenish_at: now,
            last_progress_at: now,
        }
    }

    #[inline]
    fn max_unacked_without_ack(&self) -> usize {
        self.max_unpaced_burst.saturating_mul(2).min(self.max_cwnd)
    }

    /// Bound effective in-flight window to `2 * max_unpaced_burst + propagation_bdp`
    /// (`192 KiB` = `< 208.5 KiB` WireGuard wire bytes on `< 2.5 ms` local/LAN
    /// paths; scaling seamlessly up to `max_cwnd` on higher-RTT WAN links) so
    /// sub-millisecond links never inflate `send_queue` into `1 MiB` of standing
    /// UDP socket queue.
    #[inline]
    fn effective_cwnd(&self) -> usize {
        const LOCAL_QUEUE_RTT_FLOOR_NS: u64 = 2_500_000;
        if self.min_rtt_ns == u64::MAX {
            return self.cwnd;
        }
        let prop_rtt_ns = self.min_rtt_ns.saturating_sub(LOCAL_QUEUE_RTT_FLOOR_NS);
        let base_cap = self.max_unpaced_burst.saturating_mul(2).min(self.max_cwnd);
        if prop_rtt_ns == 0 {
            return self.cwnd.min(base_cap);
        }
        let best_pace = if self.best_pace_ns_per_byte == u64::MAX {
            self.pace_ns_per_byte.max(Self::MIN_PACE_NS_PER_BYTE)
        } else {
            self.best_pace_ns_per_byte.max(Self::MIN_PACE_NS_PER_BYTE)
        };
        let prop_bdp = usize::try_from(prop_rtt_ns / best_pace).unwrap_or(self.max_cwnd);
        self.cwnd
            .min(base_cap.saturating_add(prop_bdp).min(self.max_cwnd))
    }

    #[inline]
    fn replenish_time(&mut self, now: StdInstant) {
        if self.unacked_burst_bytes == 0 {
            self.last_replenish_at = now;
            return;
        }
        let pace_ns = self.pace_ns_per_byte.max(Self::MIN_PACE_NS_PER_BYTE);
        let elapsed_ns = now
            .saturating_duration_since(self.last_replenish_at)
            .as_nanos();
        let drain = usize::try_from(elapsed_ns / u128::from(pace_ns)).unwrap_or(usize::MAX);
        if drain > 0 {
            self.unacked_burst_bytes = self.unacked_burst_bytes.saturating_sub(drain);
            if self.unacked_burst_bytes == 0 {
                self.last_replenish_at = now;
            } else {
                let consumed_ns = u64::try_from(drain)
                    .unwrap_or(u64::MAX / pace_ns)
                    .saturating_mul(pace_ns);
                self.last_replenish_at += Duration::from_nanos(consumed_ns);
            }
        }
    }

    /// Observe cumulative ACK progress since the previous pass and return the
    /// maximum number of new bytes `pump_tcp_tx` may inject in this pass.
    #[inline]
    pub fn begin_pass(&mut self, current_send_queue: usize, now: StdInstant) -> usize {
        self.begin_pass_with_reserve(current_send_queue, 0, now)
    }

    /// Like [`Self::begin_pass`], reserving `window_reserve` bytes of effective
    /// flight headroom (used by shared per-peer pacing to leave `SO_RCVBUF`
    /// room for concurrent per-flow control/tail packets without distorting
    /// `prev_send_queue` ACK accounting).
    pub fn begin_pass_with_reserve(
        &mut self,
        current_send_queue: usize,
        window_reserve: usize,
        now: StdInstant,
    ) -> usize {
        self.replenish_time(now);
        if current_send_queue < self.unacked_burst_bytes {
            self.unacked_burst_bytes = current_send_queue;
            if self.unacked_burst_bytes == 0 {
                self.last_replenish_at = now;
            }
        }
        let prev_sq = self.prev_send_queue;
        let acked = prev_sq.saturating_sub(current_send_queue);
        if acked > 0 {
            if self.rtt_probe_remaining > 0 {
                if acked >= self.rtt_probe_remaining {
                    let rtt_ns =
                        u64::try_from(now.saturating_duration_since(self.rtt_probe_at).as_nanos())
                            .unwrap_or(u64::MAX)
                            .max(1);
                    self.min_rtt_ns = self.min_rtt_ns.min(rtt_ns);
                    let probe_bytes = self.rtt_probe_target.max(1) as u128;
                    let rtt_pace_ns = u64::try_from((u128::from(rtt_ns)) / probe_bytes)
                        .unwrap_or(Self::MAX_PACE_NS_PER_BYTE)
                        .clamp(Self::MIN_PACE_NS_PER_BYTE, Self::MAX_PACE_NS_PER_BYTE);
                    self.best_pace_ns_per_byte = self.best_pace_ns_per_byte.min(rtt_pace_ns);
                    self.rtt_probe_remaining = 0;
                } else {
                    self.rtt_probe_remaining -= acked;
                }
            }
            self.sent_since_ack = self.sent_since_ack.saturating_sub(acked.saturating_mul(2));
            self.last_progress_at = now;
            self.rate_window_acked = self.rate_window_acked.saturating_add(acked);
            let win_ns = now
                .saturating_duration_since(self.rate_window_start)
                .as_nanos();
            if self.rate_window_acked >= Self::RATE_SAMPLE_MIN_BYTES && win_ns > 0 {
                let raw_ns = u64::try_from(win_ns / (self.rate_window_acked as u128))
                    .unwrap_or(Self::MAX_PACE_NS_PER_BYTE);
                // Three-band BBR-style pacing control:
                // - `< max_unpaced_burst` (96 KiB): 1.25x upward probe gain
                // - `96..192 KiB`: 1.0x delivery-rate match
                // - `>= 2 * max_unpaced_burst` (192 KiB): ~0.94x gentle queue
                //   drain so standing queue inside a 208 KiB peer UDP buffer
                //   never accumulates across rounds under CPU contention.
                let gained_ns = if current_send_queue < self.max_unpaced_burst {
                    (raw_ns.saturating_mul(4)) / 5
                } else if current_send_queue < self.max_unpaced_burst.saturating_mul(2) {
                    raw_ns
                } else {
                    ((raw_ns.saturating_mul(17)) / 16).max(raw_ns.saturating_add(1))
                };
                let sample_ns =
                    gained_ns.clamp(Self::MIN_PACE_NS_PER_BYTE, Self::MAX_PACE_NS_PER_BYTE);
                self.pace_ns_per_byte = if !self.has_rate_sample {
                    self.has_rate_sample = true;
                    sample_ns
                } else if sample_ns > self.pace_ns_per_byte {
                    (self.pace_ns_per_byte + sample_ns.saturating_mul(3)) / 4
                } else {
                    (self.pace_ns_per_byte + sample_ns) / 2
                };
                self.rate_window_start = now;
                self.rate_window_acked = 0;
            }
            if current_send_queue == 0 {
                self.rate_window_acked = 0;
            }
            if prev_sq >= self.cwnd / 2 {
                if self.cwnd < self.ssthresh {
                    // RFC 3465 ABC cap: bound slow-start window jump on a single
                    // compressed cumulative ACK to `2 * initial_cwnd`.
                    let abc_cap = self.initial_cwnd.saturating_mul(2);
                    self.cwnd = self
                        .cwnd
                        .saturating_add(acked.min(abc_cap))
                        .min(self.max_cwnd);
                } else {
                    let inc = ((Self::PACER_MSS.saturating_mul(acked))
                        / self.cwnd.max(Self::PACER_MSS))
                    .max(Self::PACER_MSS);
                    self.cwnd = self.cwnd.saturating_add(inc).min(self.max_cwnd);
                }
            }
        } else if current_send_queue > 0 {
            if now.saturating_duration_since(self.last_progress_at) >= Self::STALL_BACKOFF_AFTER {
                self.ssthresh = (self.cwnd / 2).max(self.initial_cwnd);
                self.cwnd = self.initial_cwnd;
                self.unacked_burst_bytes = 0;
                self.sent_since_ack = 0;
                self.last_progress_at = now;
                self.last_replenish_at = now;
            }
        } else {
            self.rtt_probe_remaining = 0;
            self.sent_since_ack = 0;
            if now.saturating_duration_since(self.last_progress_at) >= Self::IDLE_DECAY_AFTER {
                self.cwnd = self.cwnd.min(self.initial_cwnd.saturating_mul(2));
                self.pace_ns_per_byte = Self::MIN_PACE_NS_PER_BYTE;
                self.best_pace_ns_per_byte = u64::MAX;
                self.min_rtt_ns = u64::MAX;
                self.has_rate_sample = false;
                self.last_progress_at = now;
            }
        }
        self.prev_send_queue = current_send_queue;
        let win_avail = self
            .effective_cwnd()
            .saturating_sub(current_send_queue.saturating_add(window_reserve));
        let ack_guard_avail = self
            .max_unacked_without_ack()
            .saturating_sub(self.sent_since_ack);
        let burst_avail = self
            .max_unpaced_burst
            .saturating_sub(self.unacked_burst_bytes);
        if win_avail == 0
            || ack_guard_avail == 0
            || (burst_avail < Self::PACER_MSS && self.unacked_burst_bytes > 0)
        {
            return 0;
        }
        win_avail
            .min(burst_avail)
            .min(ack_guard_avail)
            .min(self.max_pass_inject)
    }

    /// Record the socket's `send_queue()` after injecting bytes in this pass.
    #[inline]
    pub fn finish_pass(&mut self, new_send_queue: usize, injected_bytes: usize, now: StdInstant) {
        if injected_bytes > 0 {
            if self.unacked_burst_bytes == 0 {
                self.last_replenish_at = now;
            }
            if self.prev_send_queue == 0 {
                self.last_progress_at = now;
                self.rate_window_start = now;
                self.rate_window_acked = 0;
            }
            if self.rtt_probe_remaining == 0 && new_send_queue > 0 {
                self.rtt_probe_at = now;
                self.rtt_probe_target = new_send_queue;
                self.rtt_probe_remaining = new_send_queue;
            }
            self.unacked_burst_bytes = self.unacked_burst_bytes.saturating_add(injected_bytes);
            self.sent_since_ack = self.sent_since_ack.saturating_add(injected_bytes);
        }
        self.prev_send_queue = new_send_queue;
    }

    /// Remove `aborted_bytes` that left an aggregate send queue due to socket
    /// reset/abort rather than a peer ACK so the next [`Self::begin_pass`] does
    /// not misinterpret aborted TX buffer bytes as delivered wire ACKs.
    #[inline]
    pub fn discount_aborted(&mut self, aborted_bytes: usize) {
        if aborted_bytes == 0 {
            return;
        }
        self.prev_send_queue = self.prev_send_queue.saturating_sub(aborted_bytes);
        self.unacked_burst_bytes = self.unacked_burst_bytes.saturating_sub(aborted_bytes);
        self.rtt_probe_remaining = self.rtt_probe_remaining.saturating_sub(aborted_bytes);
    }

    /// Bytes of `send_queue` recorded at the latest [`Self::begin_pass`] /
    /// [`Self::finish_pass`] (after any [`Self::discount_aborted`] adjustments).
    #[inline]
    #[must_use]
    pub const fn accounted_send_queue(&self) -> usize {
        self.prev_send_queue
    }

    /// When queued application data is ready to send, returns:
    /// - `None` if `current_send_queue >= effective_cwnd` or `2 * max_unpaced_burst`
    ///   has already been injected without an incoming ACK (park at 0% CPU until
    ///   wire ACKs arrive),
    /// - `Some(Duration::ZERO)` if both `cwnd` and microburst tokens allow
    ///   immediate injection right now,
    /// - `Some(delay)` if `cwnd` has open room and microburst tokens require a
    ///   sub-millisecond pacing pause.
    #[inline]
    #[must_use]
    pub fn next_inject_delay(
        &self,
        current_send_queue: usize,
        now: StdInstant,
    ) -> Option<Duration> {
        self.next_inject_delay_with_reserve(current_send_queue, 0, now)
    }

    /// Like [`Self::next_inject_delay`], reserving `window_reserve` bytes of
    /// effective flight headroom.
    #[must_use]
    pub fn next_inject_delay_with_reserve(
        &self,
        current_send_queue: usize,
        window_reserve: usize,
        now: StdInstant,
    ) -> Option<Duration> {
        let win_avail = self
            .effective_cwnd()
            .saturating_sub(current_send_queue.saturating_add(window_reserve));
        let pending_acked = self.prev_send_queue.saturating_sub(current_send_queue);
        let effective_sent = self
            .sent_since_ack
            .saturating_sub(pending_acked.saturating_mul(2));
        let ack_guard_avail = self
            .max_unacked_without_ack()
            .saturating_sub(effective_sent);
        if win_avail == 0 || ack_guard_avail == 0 {
            return None;
        }
        let pace_ns = self.pace_ns_per_byte.max(Self::MIN_PACE_NS_PER_BYTE);
        let elapsed_ns = now
            .saturating_duration_since(self.last_replenish_at)
            .as_nanos();
        let drain = usize::try_from(elapsed_ns / u128::from(pace_ns)).unwrap_or(usize::MAX);
        let unacked = self
            .unacked_burst_bytes
            .saturating_sub(drain)
            .min(current_send_queue);
        let burst_avail = self.max_unpaced_burst.saturating_sub(unacked);
        if unacked == 0 || burst_avail >= Self::PACER_MSS {
            return Some(Duration::ZERO);
        }
        let target = (self.max_pass_inject / 2)
            .max(Self::PACER_MSS)
            .min(self.max_unpaced_burst)
            .min(win_avail)
            .min(ack_guard_avail);
        let needed_bytes = target.saturating_sub(burst_avail).max(1);
        let wait_ns = u64::try_from(needed_bytes)
            .unwrap_or(u64::MAX / pace_ns)
            .saturating_mul(pace_ns);
        let sub_tick_ns = u64::try_from(elapsed_ns % u128::from(pace_ns)).unwrap_or(0);
        Some(Duration::from_nanos(
            wait_ns.saturating_sub(sub_tick_ns).max(1_000),
        ))
    }

    /// `true` when open `cwnd` credit AND unpaced burst tokens permit an
    /// immediate (`0 µs`) follow-up pass right now.
    #[inline]
    #[must_use]
    pub fn can_inject_now(&self, current_send_queue: usize, now: StdInstant) -> bool {
        self.next_inject_delay(current_send_queue, now) == Some(Duration::ZERO)
    }

    #[inline]
    #[must_use]
    pub const fn cwnd(&self) -> usize {
        self.cwnd
    }
}

/// One full-window inner-TCP burst lands on this socket as ~`TCP_SOCKET_BUF`
/// bytes of back-to-back WG datagrams (~4.4 MB on the wire at the current
/// window — far over the 208 KiB Linux default, which would drop the tail
/// of every saturated burst and cost an inner-TCP retransmit round). 4×
/// absorbs bursts from a few saturated flows at once; the kernel commits
/// pages only on use, so asking is cheap.
const ENDPOINT_RECV_BUFFER: usize = 4 * TCP_SOCKET_BUF;

/// Floor for the socket buffer halving ladder — low enough to succeed on
/// constrained macOS/BSD hosts whose `kern.ipc.maxsockbuf` is <= 4 MiB so
/// `SO_SNDBUF` never falls all the way back to Darwin's 9 KiB default.
const ENDPOINT_BUFFER_FLOOR: usize = 256 * 1024;

/// Grow the endpoint socket's `SO_RCVBUF`, best effort — the same
/// contract as the hysteria2 enlarger: never fatal, halve until the OS
/// accepts one, floor at `ENDPOINT_BUFFER_FLOOR`. Anything the OS grants
/// above the unconfigured default is a win.
pub fn enlarge_recv_buffer(socket: &tokio::net::UdpSocket) {
    let sock = socket2::SockRef::from(socket);
    let mut size = ENDPOINT_RECV_BUFFER;
    while size >= ENDPOINT_BUFFER_FLOOR && sock.set_recv_buffer_size(size).is_err() {
        size /= 2;
    }
    // getsockopt reports twice the size taken on Linux.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if sock
        .recv_buffer_size()
        .is_ok_and(|got| got < 2 * ENDPOINT_RECV_BUFFER)
    {
        force_recv_buffer(socket);
    }
    tracing::debug!(size = ?sock.recv_buffer_size(), "wireguard endpoint receive buffer");
}

/// Grow the endpoint socket's `SO_SNDBUF`, best effort.
pub fn enlarge_send_buffer(socket: &tokio::net::UdpSocket) {
    let sock = socket2::SockRef::from(socket);
    let mut size = ENDPOINT_RECV_BUFFER;
    while size >= ENDPOINT_BUFFER_FLOOR && sock.set_send_buffer_size(size).is_err() {
        size /= 2;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if sock
        .send_buffer_size()
        .is_ok_and(|got| got < 2 * ENDPOINT_RECV_BUFFER)
    {
        force_send_buffer(socket);
    }
    if size < ENDPOINT_BUFFER_FLOOR {
        tracing::warn!(
            "wireguard endpoint send buffer: SO_SNDBUF raise rejected at \
             every size down to {ENDPOINT_BUFFER_FLOOR} — burst egress may lose \
             tail datagrams to ENOBUFS"
        );
    }
    tracing::debug!(size = ?sock.send_buffer_size(), "wireguard endpoint send buffer");
}

/// Reset `buf` (a pooled crypto-scratch Vec, or a fresh `Vec::new()`)
/// into an initialized `scratch_len`-byte crypto dst for the next `Tunn` call.
///
/// Uses safe `resize`/`truncate` (never `unsafe set_len` over uninitialized
/// spare capacity), preserving existing allocation capacity while keeping
/// every byte in `0..scratch_len` initialized.
#[inline]
pub fn reset_scratch(mut buf: Vec<u8>, scratch_len: usize) -> Vec<u8> {
    if buf.len() < scratch_len {
        buf.resize(scratch_len, 0);
    } else {
        buf.truncate(scratch_len);
    }
    buf
}

/// `SO_SNDBUFFORCE` needs `CAP_NET_ADMIN`, so it fails harmlessly (EPERM)
/// for an unprivileged meow.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn force_send_buffer(socket: &tokio::net::UdpSocket) {
    use std::os::fd::AsRawFd;
    let size = ENDPOINT_RECV_BUFFER as libc::c_int;
    // SAFETY: the socket stays open for the call, and the option value is
    // a c_int of the size passed.
    unsafe {
        let _ = libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDBUFFORCE,
            (&size as *const libc::c_int).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

/// `SO_RCVBUFFORCE` needs `CAP_NET_ADMIN`, so it fails harmlessly (EPERM)
/// for an unprivileged meow.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn force_recv_buffer(socket: &tokio::net::UdpSocket) {
    use std::os::fd::AsRawFd;
    let size = ENDPOINT_RECV_BUFFER as libc::c_int;
    // SAFETY: the socket stays open for the call, and the option value is
    // a c_int of the size passed.
    unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUFFORCE,
            std::ptr::addr_of!(size).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The device computes checksums on TX (the peer's kernel/gVisor
    /// stack validates them on the plaintext inner packet) but skips RX
    /// verification — every inner packet reached `rx_queue` through a
    /// ChaCha20-Poly1305 AEAD open, so its integrity is already proven
    /// and the software check is dead work.
    #[test]
    fn channel_device_caps_checksum_tx_only() {
        let d = ChannelDevice::new(1420);
        let caps = d.capabilities();
        for (name, cap) in [
            ("ipv4", caps.checksum.ipv4),
            ("udp", caps.checksum.udp),
            ("tcp", caps.checksum.tcp),
            ("icmpv4", caps.checksum.icmpv4),
            ("icmpv6", caps.checksum.icmpv6),
        ] {
            assert!(!cap.rx(), "{name} rx checksum verification must be off");
            assert!(cap.tx(), "{name} tx checksum computation must stay on");
        }
    }

    /// A drained `tx_queue` Vec returned to `tx_pool` is the buffer the
    /// next `consume` hands out — pointer identity proves the reuse and
    /// with it the skipped allocation.
    #[test]
    fn tx_pool_reuse_after_warmup() {
        let mut d = ChannelDevice::new(1420);
        let token = d.transmit(SmolInstant::ZERO).expect("transmit token");
        token.consume(100, |buf| buf[0] = 0xAB);
        let vec = d.tx_queue.pop_front().expect("emitted packet");
        let ptr = vec.as_ptr();
        d.tx_pool.push_back(vec);

        let token = d.transmit(SmolInstant::ZERO).expect("transmit token");
        token.consume(50, |buf| {
            assert_eq!(buf.as_ptr(), ptr, "pooled buffer must be reused");
        });
        assert_eq!(
            d.tx_queue.back().expect("emitted packet").len(),
            50,
            "reused buffer is resized to the new packet"
        );
    }

    /// A pooled buffer is fully zeroed on reuse — bytes from the
    /// previous packet must never leak into the next emission.
    #[test]
    fn tx_pool_buf_zeroed_on_reuse() {
        let mut d = ChannelDevice::new(1420);
        let token = d.transmit(SmolInstant::ZERO).expect("transmit token");
        token.consume(100, |buf| buf.iter_mut().for_each(|b| *b = 0xFF));
        let vec = d.tx_queue.pop_front().expect("emitted packet");
        d.tx_pool.push_back(vec);

        let token = d.transmit(SmolInstant::ZERO).expect("transmit token");
        token.consume(50, |buf| {
            assert!(
                buf.iter().all(|&b| b == 0),
                "reused buffer must be fully zeroed"
            );
        });
    }

    /// `tx_pool` residency is capped: past `TX_POOL_CAP` a returned
    /// buffer frees instead of pooling — a one-off burst must not pin
    /// MTU-sized allocations for the process lifetime.
    #[test]
    fn tx_pool_cap_evicts_past_bound() {
        let mut d = ChannelDevice::new(1420);
        for _ in 0..TX_POOL_CAP + 1 {
            d.return_tx_buf(Vec::with_capacity(1420));
        }
        assert_eq!(
            d.tx_pool.len(),
            TX_POOL_CAP,
            "the (cap + 1)-th return must not pool"
        );
    }

    /// C1a: `TCP_SOCKET_BUF` is 4 MiB — the rx half's window-scale
    /// negotiation needs `bit_width(capacity) - 16` = 7 to advertise past
    /// the 16-bit field up to the full buffer, and `ENDPOINT_RECV_BUFFER`
    /// tracks it at 4× automatically. Both halves of the socket buffer
    /// pair are this size, so a WG TCP connection allocates 2 × 4 MiB —
    /// pinned here in lieu of heap profiling.
    #[test]
    fn tcp_socket_buf_is_four_mib() {
        assert_eq!(TCP_SOCKET_BUF, 4 * 1024 * 1024);
        assert_eq!(ENDPOINT_RECV_BUFFER, 16 * 1024 * 1024);
        // The allocation shape every WG TCP socket pays (pump `dial_tcp`
        // and the listener's accept path share this constructor).
        use smoltcp::socket::tcp;
        let rx = tcp::SocketBuffer::new(vec![0; TCP_SOCKET_BUF]);
        let tx = tcp::SocketBuffer::new(vec![0; TCP_SOCKET_BUF]);
        assert_eq!(
            rx.capacity() + tx.capacity(),
            8 * 1024 * 1024,
            "one WG TCP connection holds 2 × 4 MiB of socket buffers"
        );
        // smoltcp's `remote_win_shift = bit_width(capacity) - 16`; at
        // 4 MiB that is 23 - 16 = 7 — enough shift to advertise the
        // whole buffer on the wire.
        let shift = usize::BITS as usize - TCP_SOCKET_BUF.leading_zeros() as usize - 16;
        assert_eq!(shift, 7);
    }

    /// `reset_scratch` contract: a pooled-capacity Vec comes back at
    /// `scratch_len` without a realloc, an undersized/fresh one grows
    /// zeroed — and either way the reported *length* is the Tunn
    /// contract.
    #[test]
    fn reset_scratch_len_contract() {
        let pooled = reset_scratch(Vec::with_capacity(4096), 2048);
        assert_eq!(pooled.len(), 2048);
        assert!(pooled.capacity() >= 4096);

        let fresh = reset_scratch(Vec::new(), 2048);
        assert_eq!(fresh.len(), 2048);
        assert!(
            fresh.iter().all(|&b| b == 0),
            "the fresh-allocation path stays zeroed"
        );

        let undersized = reset_scratch(Vec::with_capacity(1024), 2048);
        assert!(undersized.capacity() >= 2048);
        assert!(undersized.iter().all(|&b| b == 0));
    }

    // ── perf-7 P7-3a: burst cap + TX-byte budget ─────────────────

    /// The minimum interface a `poll_burst` can ingress through: one v4
    /// tunnel address, `Medium::Ip` device, empty socket set.
    fn burst_iface() -> (Interface, ChannelDevice, SocketSet<'static>) {
        let mut device = ChannelDevice::new(1420);
        let mut cfg = smoltcp::iface::Config::new(smoltcp::wire::HardwareAddress::Ip);
        cfg.random_seed = 0;
        let mut iface = Interface::new(cfg, &mut device, SmolInstant::now());
        iface.update_ip_addrs(|a| {
            a.push(smoltcp::wire::IpCidr::new(
                smoltcp::wire::IpAddress::v4(10, 0, 0, 2),
                32,
            ))
            .unwrap();
        });
        (iface, device, SocketSet::new(vec![]))
    }

    /// A parseable IPv4+UDP datagram 10.0.0.1 → 10.0.0.2. RX checksum
    /// verification is off on [`ChannelDevice`] (`Checksum::Tx`), so only
    /// the header layout must be right; the IPv4 checksum is still
    /// computed for realism.
    fn udp_datagram_v4(payload_len: usize, tag: u8) -> Bytes {
        let total = 20 + 8 + payload_len;
        let mut p = vec![0u8; total];
        p[0] = 0x45; // IPv4, IHL 5
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[4..6].copy_from_slice(&(u16::from(tag) + 1).to_be_bytes()); // ident
        p[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
        p[8] = 64; // TTL
        p[9] = 17; // UDP
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[10, 0, 0, 2]);
        let mut cks: u32 = 0;
        for w in p[..20].as_chunks::<2>().0 {
            cks += u32::from(u16::from_be_bytes(*w));
        }
        while cks >> 16 != 0 {
            cks = (cks & 0xFFFF) + (cks >> 16);
        }
        p[10..12].copy_from_slice(&(!(cks as u16)).to_be_bytes());
        p[20..22].copy_from_slice(&12345u16.to_be_bytes());
        p[22..24].copy_from_slice(&9u16.to_be_bytes());
        p[24..26].copy_from_slice(&((8 + payload_len) as u16).to_be_bytes());
        // UDP checksum stays 0 — legal on IPv4, and RX verify is off anyway.
        p[28..].fill(tag);
        Bytes::from(p)
    }

    /// P7-3a: 200 queued rx packets — deeper than the old 64-poll cap and
    /// three `WIRE_DRAIN_BUDGET` wire batches — drain inside ONE
    /// `poll_burst` call instead of waiting for the next wake. Under
    /// smoltcp 0.13 that means the *first* `Interface::poll` drains the
    /// whole queue internally (upstream #1059): asserting the poll count
    /// — one working poll plus the quiet poll the burst exits on — is
    /// what pins "within one pass"; an emptied-queue-only assert would
    /// also pass under the old one-packet-per-poll world.
    #[test]
    fn poll_burst_drains_deep_rx_queue() {
        const DEPTH: usize = 200;
        let (mut iface, mut device, mut sockets) = burst_iface();
        for i in 0..DEPTH {
            device
                .rx_queue
                .push_back(udp_datagram_v4(40, (i % 251) as u8));
        }
        assert_eq!(device.rx_queue.len(), DEPTH);
        let polls = poll_burst_budgeted(
            &mut iface,
            SmolInstant::now(),
            &mut device,
            &mut sockets,
            usize::MAX,
        );
        assert!(
            device.rx_queue.is_empty(),
            "a burst must drain the whole injected depth"
        );
        assert_eq!(
            polls, 2,
            "the first poll drains every queued packet internally; \
             the second is the quiet exit"
        );
    }

    /// P7-3a: with an emitting socket and a sub-segment budget the burst
    /// exits right after the first producing poll; without a budget it
    /// keeps polling until the stack reports `PollResult::None`.
    #[test]
    fn poll_burst_tx_budget_breaks_early() {
        let (mut iface, mut device, mut sockets) = burst_iface();
        let mut sock = smoltcp::socket::tcp::Socket::new(
            smoltcp::socket::tcp::SocketBuffer::new(vec![0; 2048]),
            smoltcp::socket::tcp::SocketBuffer::new(vec![0; 2048]),
        );
        sock.connect(
            iface.context(),
            (smoltcp::wire::IpAddress::v4(10, 0, 0, 1), 80),
            49500,
        )
        .unwrap();
        sockets.add(sock);

        let polls = poll_burst_budgeted(
            &mut iface,
            SmolInstant::now(),
            &mut device,
            &mut sockets,
            1, // budget far below the ~60-byte SYN
        );
        assert!(
            !device.tx_queue.is_empty(),
            "the connect must have emitted a SYN before the break"
        );
        assert_eq!(
            polls, 1,
            "the TX-byte budget must break right after the producing poll"
        );

        // Control: the same emission under an effectively unbounded
        // budget exits on `PollResult::None` — the poll after the SYN's.
        let (mut iface, mut device, mut sockets) = burst_iface();
        let mut sock = smoltcp::socket::tcp::Socket::new(
            smoltcp::socket::tcp::SocketBuffer::new(vec![0; 2048]),
            smoltcp::socket::tcp::SocketBuffer::new(vec![0; 2048]),
        );
        sock.connect(
            iface.context(),
            (smoltcp::wire::IpAddress::v4(10, 0, 0, 1), 80),
            49500,
        )
        .unwrap();
        sockets.add(sock);
        let polls = poll_burst_budgeted(
            &mut iface,
            SmolInstant::now(),
            &mut device,
            &mut sockets,
            usize::MAX,
        );
        assert_eq!(polls, 2, "no budget: exit on the quiet poll");
    }

    /// The public constant stays at its perf-7 value — the deep-drain
    /// and budget tests above only pass by it being ≫ `WIRE_DRAIN_BUDGET`.
    #[test]
    fn poll_burst_cap_is_256() {
        assert_eq!(POLL_BURST, 256);
    }

    // ── D3: bounded atomic units (RX_INGRESS_CAP / TX_QUEUE_CAP) ───

    /// `push_rx` is the only ingress writer and owns one logical FIFO:
    /// the first `RX_INGRESS_CAP` packets land in `rx_queue`, the rest
    /// stage in `rx_hold`, and `fill_rx_queue` promotes them in order —
    /// the per-poll bound the burst loop relies on.
    #[test]
    fn push_rx_caps_poll_ingress_in_fifo_order() {
        let mut device = ChannelDevice::new(1400);
        let total = RX_INGRESS_CAP + 10;
        for i in 0..total {
            device.push_rx(Bytes::from(vec![(i % 251) as u8; 60]));
        }
        assert_eq!(device.rx_queue.len(), RX_INGRESS_CAP);
        assert_eq!(device.rx_hold.len(), 10);

        // Drain the queue the way `Interface::poll` would, then fill:
        // the held tail promotes in FIFO order up to the same cap.
        device.rx_queue.clear();
        device.fill_rx_queue();
        assert_eq!(device.rx_queue.len(), 10);
        assert!(device.rx_hold.is_empty());
        for (i, pkt) in device.rx_queue.iter().enumerate() {
            assert_eq!(
                pkt[0],
                ((RX_INGRESS_CAP + i) % 251) as u8,
                "hold must promote in admit order"
            );
        }
    }

    /// Once `rx_hold` is nonempty, fresh admits go to the hold even
    /// while `rx_queue` is shallow — FIFO order must never interleave
    /// a newer packet ahead of a held one.
    #[test]
    fn push_rx_never_reorders_ahead_of_hold() {
        let mut device = ChannelDevice::new(1400);
        for _ in 0..RX_INGRESS_CAP {
            device.push_rx(Bytes::from(vec![0xAA; 60]));
        }
        // Queue full: next admit stages.
        device.push_rx(Bytes::from(vec![0xBB; 60]));
        assert_eq!(device.rx_hold.len(), 1);
        // Pop one from the queue — a new admit must still join the
        // hold, not jump ahead of the staged packet.
        device.rx_queue.pop_front();
        device.push_rx(Bytes::from(vec![0xCC; 60]));
        assert_eq!(device.rx_hold.len(), 2);
        assert_eq!(device.rx_hold[1][0], 0xCC);
    }

    /// `transmit` reports the device exhausted at `TX_QUEUE_CAP` — the
    /// `EgressError::Exhausted` smoltcp maps to a clean egress break —
    /// and serves again below it. This is what bounds one poll's
    /// egress burst the way `RX_INGRESS_CAP` bounds its ingress.
    #[test]
    fn transmit_reports_exhausted_at_tx_queue_cap() {
        let mut device = ChannelDevice::new(1400);
        for _ in 0..TX_QUEUE_CAP {
            device.tx_queue.push_back(vec![0u8; 60]);
        }
        assert!(
            device.transmit(SmolInstant::ZERO).is_none(),
            "a full tx_queue must report exhaustion"
        );
        device.tx_queue.pop_front();
        assert!(
            device.transmit(SmolInstant::ZERO).is_some(),
            "one slot below the cap must serve again"
        );
    }

    /// The paired-token path (`receive`'s bundled TxToken) bypasses
    /// the cap — ACK replies to admitted ingress must not be
    /// throttled — and consumes into `tx_queue` as usual.
    #[test]
    fn receive_pair_token_bypasses_tx_cap() {
        let mut device = ChannelDevice::new(1400);
        for _ in 0..TX_QUEUE_CAP {
            device.tx_queue.push_back(vec![0u8; 60]);
        }
        device.push_rx(Bytes::from(vec![0x11; 60]));
        let (rx, tx) = device
            .receive(SmolInstant::ZERO)
            .expect("an admitted packet must yield a token pair");
        let sent = tx.consume(60, |buf| {
            buf[..60].fill(0x22);
            60
        });
        assert_eq!(sent, 60);
        assert_eq!(device.tx_queue.len(), TX_QUEUE_CAP + 1);
        assert_eq!(device.tx_queue.back().unwrap()[0], 0x22);
        drop(rx);
    }

    // ── perf-7 P7-1: owned-Bytes writes ──────────────────────────

    fn test_stream(tx: mpsc::Sender<TcpIo>) -> WgStream {
        let (_evt_tx, evt_rx) = mpsc::channel::<StreamEvent>(1);
        WgStream::new(
            "test".into(),
            evt_rx,
            tx,
            Arc::new(tokio::sync::Notify::new()),
        )
    }

    /// P7-1/B3: `poll_write_bytes` moves the caller's `BytesMut` into the
    /// channel slot as one `freeze` — the `TcpIo::Data` the actor
    /// receives is the SAME allocation, no `copy_from_slice`.
    #[tokio::test]
    async fn wg_stream_write_bytes_zero_copy() {
        let (tx, mut rx) = mpsc::channel::<TcpIo>(1);
        let mut stream = test_stream(tx);

        let bytes = BytesMut::from(&vec![7u8; 4096][..]);
        let original_ptr = bytes.as_ptr();
        let mut slot = Some(bytes);
        std::future::poll_fn(|cx| Pin::new(&mut stream).poll_write_bytes(cx, &mut slot))
            .await
            .unwrap();
        assert!(slot.is_none(), "a successful write consumes the slot");

        match rx.recv().await {
            Some(TcpIo::Data(b)) => {
                assert_eq!(
                    b.as_ptr(),
                    original_ptr,
                    "channel item is the caller's allocation"
                );
            }
            other => panic!("expected TcpIo::Data, got {other:?}"),
        }
    }

    /// P7-1: a full channel reports `Pending` and the caller KEEPS its
    /// bytes (the relay's `pos` never advanced); after a drain the same
    /// slot is re-presented and every message lands in FIFO order.
    #[tokio::test]
    async fn write_bytes_pending_preserves_ordering() {
        let (tx, mut rx) = mpsc::channel::<TcpIo>(2);
        let mut stream = test_stream(tx);
        let msgs: Vec<BytesMut> = (0..4u8).map(|i| BytesMut::from(&vec![i; 16][..])).collect();

        // Fill the channel to capacity.
        for m in &msgs[..2] {
            let mut slot = Some(m.clone());
            std::future::poll_fn(|cx| Pin::new(&mut stream).poll_write_bytes(cx, &mut slot))
                .await
                .unwrap();
            assert!(slot.is_none());
        }

        // The next write parks: the slot must retain the bytes.
        let mut slot3 = Some(msgs[2].clone());
        std::future::poll_fn(
            |cx| match Pin::new(&mut stream).poll_write_bytes(cx, &mut slot3) {
                Poll::Pending => Poll::Ready(()),
                Poll::Ready(r) => panic!("full channel must report Pending, got {r:?}"),
            },
        )
        .await;
        assert!(
            slot3.is_some(),
            "the caller retains its bytes across a Pending write"
        );

        // Free one slot, then re-present — the parked bytes send.
        match rx.recv().await {
            Some(TcpIo::Data(b)) => assert_eq!(&b[..], &msgs[0][..]),
            other => panic!("expected TcpIo::Data, got {other:?}"),
        }
        std::future::poll_fn(|cx| Pin::new(&mut stream).poll_write_bytes(cx, &mut slot3))
            .await
            .unwrap();
        assert!(slot3.is_none());

        // Free one more slot (m2 leaves, channel = [m3]), then the last
        // message goes through and the drain asserts FIFO: m3 before m4.
        match rx.recv().await {
            Some(TcpIo::Data(b)) => assert_eq!(&b[..], &msgs[1][..]),
            other => panic!("expected TcpIo::Data, got {other:?}"),
        }
        let mut slot4 = Some(msgs[3].clone());
        std::future::poll_fn(|cx| Pin::new(&mut stream).poll_write_bytes(cx, &mut slot4))
            .await
            .unwrap();
        for (i, m) in msgs[2..].iter().enumerate() {
            match rx.recv().await {
                Some(TcpIo::Data(b)) => assert_eq!(&b[..], &m[..], "message {}", i + 2),
                other => panic!("expected TcpIo::Data, got {other:?}"),
            }
        }
    }

    // ── ITEM C1 instrumentation ─────────────────────────────────

    /// `udp_dst_port` reads the port out of the same datagram shape
    /// the offer scan sees on `rx_queue`: IPv4 with arbitrary IHL and
    /// payload, IPv6 with a direct UDP next-header; everything else —
    /// TCP, fragments, extension headers — parses as `None` (the
    /// scan's "not for us" bucket, never a miscount).
    #[test]
    fn udp_dst_port_reads_v4_and_v6() {
        // v4, IHL 5 — the `udp_datagram_v4` shape (dport 9).
        assert_eq!(udp_dst_port(&udp_datagram_v4(40, 7)), Some(9));

        // v4 with options (IHL 6) and a different port.
        let mut p = vec![0u8; 24 + 8 + 4];
        p[0] = 0x46; // IPv4, IHL 6
        p[2..4].copy_from_slice(&(36u16).to_be_bytes());
        p[9] = 17;
        p[24..26].copy_from_slice(&1111u16.to_be_bytes());
        p[26..28].copy_from_slice(&2222u16.to_be_bytes());
        assert_eq!(udp_dst_port(&p), Some(2222));

        // v4 non-UDP → None.
        let mut tcp = udp_datagram_v4(40, 1).to_vec();
        tcp[9] = 6;
        assert_eq!(udp_dst_port(&tcp), None);

        // v4 non-first fragment → None (ports live in fragment 0 only).
        let mut frag = udp_datagram_v4(40, 1).to_vec();
        frag[7] = 8; // fragment offset 64
        assert_eq!(udp_dst_port(&frag), None);

        // v6 direct UDP → port at the fixed offset.
        let mut v6 = vec![0u8; 40 + 8 + 4];
        v6[0] = 0x60;
        v6[6] = 17;
        v6[40..42].copy_from_slice(&53u16.to_be_bytes());
        v6[42..44].copy_from_slice(&5353u16.to_be_bytes());
        assert_eq!(udp_dst_port(&v6), Some(5353));

        // v6 with an extension header → None (no ext traversal).
        v6[6] = 0; // hop-by-hop
        assert_eq!(udp_dst_port(&v6), None);

        // Truncated/garbage → None.
        assert_eq!(udp_dst_port(&[]), None);
        assert_eq!(udp_dst_port(&[0x45, 0x00]), None);
    }

    /// The powers-of-two cadence itself: first hit always reports,
    /// then only doublings — a counter crossing several powers in one
    /// bump reports once, never skips.
    #[test]
    fn log_crossed_gates_first_hit_and_doublings() {
        // First hit.
        assert!(log_crossed(0, 1));
        assert!(log_crossed(0, 5));
        // Doublings.
        assert!(log_crossed(1, 2));
        assert!(log_crossed(3, 4));
        assert!(log_crossed(7, 8));
        // Non-crossings stay quiet.
        assert!(!log_crossed(2, 3));
        assert!(!log_crossed(8, 9));
        assert!(!log_crossed(9, 15));
        // One bump across several powers reports once.
        assert!(log_crossed(15, 17));
        assert!(log_crossed(1, 100));
    }

    // ── MASQUE bounded-ingress caps (spec §3, single-task backpressure) ──

    /// A capped device drops ingress past the packet hard cap instead of
    /// growing `rx_hold` without bound — the WG uncapped shape must stay
    /// exactly as it was, so the cap is opt-in at construction.
    #[test]
    fn capped_device_rx_hold_hard_cap_drops_overflow() {
        let mut d = ChannelDevice::new_capped(1280, 8, 1 << 20);
        for i in 0..8 {
            d.push_rx(udp_datagram_v4(10, i as u8));
        }
        assert_eq!(d.rx_queue.len() + d.rx_hold.len(), 8);
        d.push_rx(udp_datagram_v4(10, 0xff));
        assert_eq!(
            d.rx_queue.len() + d.rx_hold.len(),
            8,
            "the ninth packet must drop at the hard cap"
        );
        assert_eq!(d.rx_cap_dropped, 1);
    }

    /// The byte half of the ingress cap: admissions past the byte budget
    /// drop even while packet count is below the cap, and bytes are
    /// credited back when packets leave the device — otherwise every
    /// long session ratchets into permanent drops.
    #[test]
    fn capped_device_rx_byte_cap_drops_and_credits() {
        let mut d = ChannelDevice::new_capped(1280, 1000, 100);
        d.push_rx(udp_datagram_v4(60, 1)); // 88 bytes on the wire
        assert_eq!(d.rx_queue.len() + d.rx_hold.len(), 1);
        d.push_rx(udp_datagram_v4(60, 2));
        assert_eq!(d.rx_queue.len() + d.rx_hold.len(), 1);
        assert_eq!(d.rx_cap_dropped, 1);

        let (rx, _tx) = d.receive(SmolInstant::ZERO).expect("rx token");
        rx.consume(|_| {});
        d.push_rx(udp_datagram_v4(60, 3));
        assert_eq!(
            d.rx_cap_dropped, 1,
            "the credited bytes must admit one more packet"
        );
        assert_eq!(d.rx_queue.len() + d.rx_hold.len(), 1);
    }

    /// The RX-paired TxToken — ACKs and replies generated during ingress
    /// — must stay admissible past the plain `transmit` cap (the TX
    /// headroom), yet still carry a hard bound of its own so a stalled
    /// wire cannot wedge unlimited egress behind one flooded pass.
    #[test]
    fn capped_device_paired_token_headroom_then_hard_bound() {
        let mut d = ChannelDevice::new_capped(1280, 1000, 1 << 20);
        // Fill tx_queue to exactly TX_QUEUE_CAP through the transmit path.
        while d.tx_queue.len() < TX_QUEUE_CAP {
            let t = d.transmit(SmolInstant::ZERO).expect("transmit below cap");
            t.consume(1, |_| {});
        }
        assert!(d.transmit(SmolInstant::ZERO).is_none());
        // The paired token still admits — ACK headroom.
        d.rx_queue.push_back(udp_datagram_v4(10, 1));
        let pair = d.receive(SmolInstant::ZERO);
        assert!(
            pair.is_some(),
            "paired token must admit past TX_QUEUE_CAP (ACK headroom)"
        );
        drop(pair);
        // Fill the margin completely, then the paired token hard-stops.
        while d.tx_queue.len() < TX_QUEUE_CAP + RX_INGRESS_CAP {
            d.tx_queue.push_back(vec![0u8; 4]);
        }
        d.rx_queue.push_back(udp_datagram_v4(10, 2));
        assert!(
            d.receive(SmolInstant::ZERO).is_none(),
            "the paired token must hard-stop at cap + ingress margin"
        );
    }

    /// The WG shape is unchanged: an uncapped device neither drops
    /// ingress nor bounds the paired token.
    #[test]
    fn uncapped_device_keeps_wg_shape() {
        let mut d = ChannelDevice::new(1420);
        for _ in 0..RX_INGRESS_CAP + 20 {
            d.push_rx(udp_datagram_v4(10, 0));
        }
        assert_eq!(d.rx_cap_dropped, 0);
        assert_eq!(d.rx_queue.len() + d.rx_hold.len(), RX_INGRESS_CAP + 20);
        while d.tx_queue.len() < TX_QUEUE_CAP + RX_INGRESS_CAP + 5 {
            d.tx_queue.push_back(vec![0u8; 4]);
        }
        d.rx_queue.push_back(udp_datagram_v4(10, 1));
        assert!(
            d.receive(SmolInstant::ZERO).is_some(),
            "uncapped (WG) devices never bound the paired token"
        );
    }

    #[test]
    fn tcp_buf_budget_scales_with_ram_and_caps_bursts() {
        const MIB: u64 = 1024 * 1024;
        assert_eq!(resolve_tcp_buf_budget(Some(64 * MIB)), MIN_TCP_BUF_BUDGET);
        assert_eq!(resolve_tcp_buf_budget(Some(256 * MIB)), 32 * 1024 * 1024);
        assert_eq!(
            resolve_tcp_buf_budget(Some(4096 * MIB)),
            DEFAULT_TCP_BUF_BUDGET
        );
        assert_eq!(resolve_tcp_buf_budget(None), DEFAULT_TCP_BUF_BUDGET);

        let mut budget =
            TcpBufBudget::with_budget(DEFAULT_TCP_BUF_BUDGET, TCP_SOCKET_BUF, TCP_SOCKET_BUF_MIN);
        let mut sizes = Vec::new();
        for _ in 0..256 {
            let sz = budget.next_buf_size();
            assert!(
                sz.is_power_of_two(),
                "window scale needs power-of-two: {sz}"
            );
            assert!((TCP_SOCKET_BUF_MIN..=TCP_SOCKET_BUF).contains(&sz));
            budget.account_add(sz, sz);
            sizes.push(sz);
        }
        // First 5 concurrent flows keep full 4 MiB RX + 4 MiB TX.
        assert_eq!(&sizes[..5], &[TCP_SOCKET_BUF; 5]);
        // 100 concurrent sockets stay far below the naive 800 MiB allocation.
        let first_100: usize = sizes[..100].iter().map(|s| s * 2).sum();
        assert!(
            first_100 <= 80 * 1024 * 1024,
            "100 sockets allocated {} MiB",
            first_100 / (1024 * 1024)
        );
        // 256 concurrent sockets stay under 100 MiB (vs 2048 MiB naive).
        assert!(
            budget.live_bytes() <= 100 * 1024 * 1024,
            "256 sockets allocated {} MiB",
            budget.live_bytes() / (1024 * 1024)
        );
        // Removing all sockets restores full 4 MiB sizing immediately.
        for sz in sizes {
            let sock = smoltcp::socket::Socket::Tcp(smoltcp::socket::tcp::Socket::new(
                smoltcp::socket::tcp::SocketBuffer::new(vec![0; sz]),
                smoltcp::socket::tcp::SocketBuffer::new(vec![0; sz]),
            ));
            budget.account_removed(&sock);
        }
        assert_eq!(budget.live_bytes(), 0);
        assert_eq!(budget.next_buf_size(), TCP_SOCKET_BUF);
    }

    #[test]
    fn tcp_buf_budget_preserves_small_fixed_caps() {
        let chained = TcpBufBudget::new(CHAINED_TCP_SOCK_BUF);
        assert_eq!(chained.next_buf_size(), CHAINED_TCP_SOCK_BUF);
        let tiny = TcpBufBudget::new(4096);
        assert_eq!(tiny.next_buf_size(), 4096);
    }

    #[tokio::test]
    async fn wg_stream_zero_len_write_and_changed_buffer_after_pending() {
        use std::task::{Context, Poll};
        use tokio::io::AsyncWrite;

        let (_read_tx, read_rx) = mpsc::channel(4);
        let (write_tx, mut write_rx) = mpsc::channel(1);
        let wake = Arc::new(tokio::sync::Notify::new());
        let mut stream = WgStream::new("peer".into(), read_rx, write_tx, wake);

        let mut cx = Context::from_waker(std::task::Waker::noop());

        // Zero-length write returns Ready(Ok(0)) without enqueuing empty Data.
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, &[]),
            Poll::Ready(Ok(0))
        ));
        assert!(write_rx.try_recv().is_err());

        // Fill the 1-slot channel, then attempt a write that parks Pending.
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"first"),
            Poll::Ready(Ok(5))
        ));
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"cancelled-buf"),
            Poll::Pending
        ));

        // Drain the channel; retry with a DIFFERENT, larger buffer — must send
        // the new buffer verbatim (not the cancelled bytes with wrong count).
        let _ = write_rx.recv().await.unwrap();
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"new-larger-payload"),
            Poll::Ready(Ok(18))
        ));
        match write_rx.recv().await.unwrap() {
            TcpIo::Data(b) => assert_eq!(&b[..], b"new-larger-payload"),
            other => panic!("expected Data, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn wg_stream_split_supports_zero_copy_write_bytes_and_graceful_half_close() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (read_tx, read_rx) = mpsc::channel(4);
        let (write_tx, mut write_rx) = mpsc::channel(4);
        let wake = Arc::new(tokio::sync::Notify::new());
        let stream: Box<dyn ProxyConn> = Box::new(WgStream::new(
            "peer.ts.example:443".into(),
            read_rx,
            write_tx,
            wake,
        ));
        assert!(stream.can_split());
        let (mut rd, mut wr) = stream.into_split().expect("WgStream splits");

        // Zero-copy WriteBytes works across the split ConnWriteHalf.
        let slab = BytesMut::from(&vec![0x42u8; 8192][..]);
        let ptr = slab.as_ptr();
        let mut slot = Some(slab);
        let wb = wr.write_bytes().expect("WgWriteHalf exposes WriteBytes");
        std::future::poll_fn(|cx| Pin::new(&mut *wb).poll_write_bytes(cx, &mut slot))
            .await
            .unwrap();
        assert!(slot.is_none());
        match write_rx.recv().await.unwrap() {
            TcpIo::Data(b) => {
                assert_eq!(b.len(), 8192);
                assert_eq!(
                    b.as_ptr(),
                    ptr,
                    "split WriteBytes preserves zero-copy allocation"
                );
            }
            other => panic!("expected Data, got {other:?}"),
        }

        // Graceful shutdown + dropping writer does NOT enqueue a trailing Close (abort),
        // while the read half continues receiving data to EOF.
        wr.shutdown().await.unwrap();
        drop(wr);
        assert!(matches!(write_rx.recv().await, Some(TcpIo::Shutdown)));
        assert!(write_rx.recv().await.is_none());

        read_tx
            .send(StreamEvent::Data(Bytes::from_static(
                b"reply-after-half-close",
            )))
            .await
            .unwrap();
        read_tx.send(StreamEvent::Closed).await.unwrap();
        let mut out = Vec::new();
        rd.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"reply-after-half-close");
    }

    #[tokio::test]
    async fn wg_stream_split_abrupt_writer_drop_emits_close() {
        let (read_tx, read_rx) = mpsc::channel(4);
        let (write_tx, mut write_rx) = mpsc::channel(4);
        let wake = Arc::new(tokio::sync::Notify::new());
        let stream: Box<dyn ProxyConn> = Box::new(WgStream::new(
            "peer.ts.example:80".into(),
            read_rx,
            write_tx,
            wake,
        ));
        let (rd, wr) = stream.into_split().expect("WgStream splits");
        drop(wr);
        assert!(matches!(write_rx.recv().await, Some(TcpIo::Close)));
        drop(rd);
        assert!(read_tx.is_closed());
    }

    #[test]
    fn tcp_tx_pacer_scales_on_acks_paces_sub_bursts_and_backs_off_on_stall() {
        let t0 = StdInstant::now();
        let cfg = TcpTxPacerConfig::tailscale_direct(1024 * 1024);
        let mut pacer = TcpTxPacer::new(cfg, t0);
        assert_eq!(pacer.cwnd(), 128 * 1024);

        // Cold pass 1 grants 64 KiB (`max_pass_inject`), pass 2 at t0 grants
        // the remaining 32 KiB up to `max_unpaced_burst = 96 KiB` (< 208 KiB rmem_max).
        let b1 = pacer.begin_pass(0, t0);
        assert_eq!(b1, 64 * 1024);
        pacer.finish_pass(64 * 1024, 64 * 1024, t0);
        assert_eq!(pacer.next_inject_delay(64 * 1024, t0), Some(Duration::ZERO));

        let b2 = pacer.begin_pass(64 * 1024, t0);
        assert_eq!(b2, 32 * 1024);
        pacer.finish_pass(96 * 1024, 32 * 1024, t0);
        assert!(pacer
            .next_inject_delay(96 * 1024, t0)
            .is_some_and(|d| !d.is_zero()));

        // Fast loopback ACK draining `send_queue` to 0 after 10 µs proves all
        // 96 KiB already exited peer `SO_RCVBUF`: immediate `0 µs` refill up
        // to 96 KiB without hitting Tokio's 1 ms timer wheel.
        let t1 = t0 + Duration::from_micros(10);
        assert_eq!(pacer.next_inject_delay(0, t1), Some(Duration::ZERO));
        let b3 = pacer.begin_pass(0, t1);
        assert_eq!(pacer.cwnd(), 224 * 1024);
        assert_eq!(b3, 64 * 1024);
        pacer.finish_pass(64 * 1024, 64 * 1024, t1);
        let b4 = pacer.begin_pass(64 * 1024, t1);
        assert_eq!(b4, 32 * 1024);
        pacer.finish_pass(96 * 1024, 32 * 1024, t1);

        // If a second 96 KiB flight `B_2` is time-paced onto the wire before
        // `B_1` is ACKed (`send_queue = 192 KiB`), a delayed ACK for `B_1`
        // arriving 10 µs after `B_2` (`send_queue` stays `96 KiB`) MUST NOT
        // double-credit `B_2`'s burst debt.
        let t_b2 = t1 + Duration::from_micros(220);
        let b2_p1 = pacer.begin_pass(96 * 1024, t_b2);
        assert_eq!(b2_p1, 64 * 1024);
        pacer.finish_pass(160 * 1024, 64 * 1024, t_b2);
        let b2_p2 = pacer.begin_pass(160 * 1024, t_b2);
        assert_eq!(b2_p2, 32 * 1024);
        pacer.finish_pass(192 * 1024, 32 * 1024, t_b2);

        let t_late_ack = t_b2 + Duration::from_micros(10);
        let b_no_double = pacer.begin_pass(96 * 1024, t_late_ack);
        assert_eq!(pacer.cwnd(), 320 * 1024);
        assert_eq!(b_no_double, 5_000);

        // Sub-ms pacing wait check when `send_queue = 96 KiB < cwnd`:
        let mut pacer = TcpTxPacer::new(cfg, t1);
        let _ = pacer.begin_pass(0, t1);
        pacer.finish_pass(96 * 1024, 96 * 1024, t1);
        let t1 = t1 + Duration::from_micros(10);
        let _ = pacer.begin_pass(0, t1);
        pacer.finish_pass(96 * 1024, 96 * 1024, t1);

        assert_eq!(pacer.begin_pass(96 * 1024, t1), 0);
        let pace_wait = pacer
            .next_inject_delay(96 * 1024, t1)
            .expect("open cwnd credit must schedule a sub-ms pacing wakeup");
        assert!(
            pace_wait >= Duration::from_micros(50) && pace_wait <= Duration::from_micros(150),
            "unexpected pacing delay: {pace_wait:?}"
        );

        // Advancing past the pacing delay replenishes tokens without needing an ACK.
        let t_paced = t1 + pace_wait;
        assert_eq!(
            pacer.next_inject_delay(96 * 1024, t_paced),
            Some(Duration::ZERO)
        );
        let b5 = pacer.begin_pass(96 * 1024, t_paced);
        assert!(b5 >= 32 * 1024);
        pacer.finish_pass(96 * 1024 + b5, b5, t_paced);

        // Unacked stall >= 250 ms backs cwnd down to 128 KiB initial_cwnd.
        let t_stall = t_paced + Duration::from_millis(260);
        let b_stall = pacer.begin_pass(96 * 1024 + b5, t_stall);
        assert_eq!(pacer.cwnd(), 128 * 1024);
        assert_eq!(b_stall, 0);
    }

    #[test]
    fn tcp_tx_pacer_reserve_discount_aborted_and_post_pass_ack_wakeup() {
        let t0 = StdInstant::now();
        let cfg = TcpTxPacerConfig::direct_udp(32 * 1024 * 1024);
        let mut pacer = TcpTxPacer::new(cfg, t0);

        // With a 32 KiB multi-flow reserve, cold initial_cwnd (128 KiB) admits
        // 64 KiB on pass 1 and 32 KiB on pass 2 (96 KiB total), then parks.
        assert_eq!(pacer.begin_pass_with_reserve(0, 32 * 1024, t0), 64 * 1024);
        pacer.finish_pass(64 * 1024, 64 * 1024, t0);
        assert_eq!(
            pacer.begin_pass_with_reserve(64 * 1024, 32 * 1024, t0),
            32 * 1024
        );
        pacer.finish_pass(96 * 1024, 32 * 1024, t0);
        assert_eq!(
            pacer.next_inject_delay_with_reserve(96 * 1024, 32 * 1024, t0),
            None,
            "96 KiB flight + 32 KiB reserve fills 128 KiB initial_cwnd and must park"
        );

        // Aborting a flow holding 32 KiB of unacked bytes must shrink
        // `accounted_send_queue` without crediting `cwnd` as an ACK.
        pacer.discount_aborted(32 * 1024);
        assert_eq!(pacer.accounted_send_queue(), 64 * 1024);
        let post_abort_budget =
            pacer.begin_pass_with_reserve(64 * 1024, 32 * 1024, t0 + Duration::from_micros(5));
        assert_eq!(
            pacer.cwnd(),
            128 * 1024,
            "aborted bytes must not inflate cwnd as phantom ACKs"
        );
        assert_eq!(post_abort_budget, 32 * 1024);
        pacer.finish_pass(96 * 1024, 32 * 1024, t0 + Duration::from_micros(5));

        // Fill `sent_since_ack` to `2 * max_unpaced_burst` (192 KiB) so the
        // unacked guard parks when `current_send_queue` stays un-ACKed, then
        // verify a post-pass ACK (`current_send_queue` shrinking before the
        // next `begin_pass`) immediately unblocks `next_inject_delay`.
        let t1 = t0 + Duration::from_micros(250);
        let _ = pacer.begin_pass(0, t1);
        assert!(pacer.cwnd() >= 224 * 1024);
        pacer.finish_pass(96 * 1024, 96 * 1024, t1);
        let t2 = t1 + Duration::from_micros(250);
        let _ = pacer.begin_pass(96 * 1024, t2);
        pacer.finish_pass(192 * 1024, 96 * 1024, t2);
        assert_eq!(pacer.next_inject_delay(192 * 1024, t2), None);
        assert_eq!(
            pacer.next_inject_delay(128 * 1024, t2 + Duration::from_micros(250)),
            Some(Duration::ZERO),
            "post-finish_pass cumulative ACK must unblock next_inject_delay immediately"
        );
    }
}
