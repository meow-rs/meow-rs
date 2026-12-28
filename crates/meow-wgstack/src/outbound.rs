//! Transport-agnostic outbound smoltcp socket table: the per-socket TCP/UDP
//! state machines, ephemeral port pool, dial/bind entry points, in-pass
//! socket service and the ITEM C1 accounting the WireGuard pump built up.
//!
//! The module owns the `Interface`/`SocketSet`/socket tables; the caller
//! (a transport actor — WG pump, MASQUE netstack) owns the [`ChannelDevice`]
//! and the pass scheduling, and lends both the device and a statically
//! dispatched heartbeat closure into the long synchronous scans so its
//! wire-side ingress stays serviced at a bounded interval. Nothing here
//! knows what encrypts or carries the inner IP packets.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant as StdInstant};

use bytes::{Buf, Bytes, BytesMut};
use meow_common::{MeowError, ProxyConn, ProxyPacketConn, Result};
use smoltcp::iface::{Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{IpAddress, IpEndpoint, IpListenEndpoint};
use tokio::sync::{mpsc, oneshot};
use tracing::debug;

use crate::{
    alloc_tcp_buffers_pair, note_count, note_drop, udp_dst_port, ChannelDevice, DropStats,
    SparseSocketBuf, StreamEvent, TcpBufBudget, TcpIo, TcpTxPacer, TcpTxPacerConfig, WgStream,
    TCP_READ_QUEUE, TCP_WRITE_QUEUE,
};

/// UDP conn-channel depths — the WG-measured values every transport
/// shares unless its spec says otherwise.
pub const UDP_READ_QUEUE: usize = 256;
pub const UDP_WRITE_QUEUE: usize = 128;

/// Per-socket UDP packet buffer shape (256 datagrams / 256 KiB each way).
pub const UDP_SOCKET_PACKETS: usize = 256;
pub const UDP_SOCKET_BYTES: usize = 262144;

/// Socket→conn copy granularity. Paired with [`TCP_READ_QUEUE`], a full
/// channel must cover the largest socket buffer the stack serves, or a
/// bulk receiver with a full channel loses window it already had.
pub const TCP_READ_CHUNK: usize = 65536;

/// Per-socket byte cap on coalesced `pending_read` + `pending_read_buf` slabs
/// parked while `read_tx` is temporarily full (`1 MiB`, bounded by `rx_cap`).
/// Draining `smoltcp`'s ring into full `64 KiB` slabs prevents sub-chunk slot
/// starvation on `read_tx` and avoids `smoltcp` 0.13's RFC 7323 scaled-window
/// right-edge truncation when `rx_buffer` hits 100% capacity.
pub const TCP_PENDING_READ_MAX_BYTES: usize = 1024 * 1024;

/// Dead-conn teardown grace: both conn channel halves closed starts the
/// clock; past it the socket is aborted regardless of close state.
pub const TCP_ORPHAN_GRACE: Duration = Duration::from_secs(2);

/// Shared ephemeral port pool — the same range every transport draws
/// inner source ports from.
pub const EPHEMERAL_PORT_BASE: u16 = 49152;
pub const EPHEMERAL_PORT_SPAN: u16 = 16384;

/// ITEM C1 periodic DEBUG snapshot cadence.
pub const STATS_SNAPSHOT_INTERVAL: Duration = Duration::from_secs(2);

pub type TcpDialReply = oneshot::Sender<Result<Box<dyn ProxyConn>>>;

/// conn→pump UDP items.
#[derive(Debug)]
pub enum UdpIo {
    SendTo {
        data: Bytes,
        addr: SocketAddr,
    },
    /// Conn dropped or `close()`d: remove the socket.
    Close,
}

/// A TCP flow still waiting on `Established` — or on the session to come
/// up so the SYN can leave at all.
pub struct PendingTcp {
    pub reply: TcpDialReply,
    pub read_rx: mpsc::Receiver<StreamEvent>,
    pub write_tx: mpsc::Sender<TcpIo>,
    pub display: String,
    pub created: StdInstant,
}

pub struct TcpState {
    pub pending: Option<PendingTcp>,
    /// The ephemeral port `dial_tcp` bound this socket to. Kept in state
    /// because smoltcp clears a socket's `tuple` when its terminal RST is
    /// processed (peer RST in, or our own abort's RST out): past that
    /// point `local_endpoint()` is `None` — exactly when dead-socket
    /// cleanup needs the port back — and reading it there would leak the
    /// port for good.
    pub local_port: u16,
    pub read_tx: mpsc::Sender<StreamEvent>,
    pub write_rx: mpsc::Receiver<TcpIo>,
    /// Ordered conn→socket items not yet accepted by `send_slice`
    /// (shutdown/close markers ride the same queue to stay ordered).
    pub out: VecDeque<TcpIo>,
    /// Socket→conn chunks the conn channel had no room for; flushed ahead
    /// of `pending_read_buf` and new `recv` pulls so ordering survives.
    pub pending_read: VecDeque<StreamEvent>,
    /// Coalescing buffer for `< TCP_READ_CHUNK` socket reads accumulated while
    /// `read_tx` is full; promoted to `pending_read` at [`TCP_READ_CHUNK`] and
    /// reset to zero capacity once flushed.
    pub pending_read_buf: BytesMut,
    /// Total payload bytes currently queued in `pending_read`.
    pub pending_read_queued_bytes: usize,
    /// Maximum bytes buffered across `pending_read` + `pending_read_buf`.
    pub pending_read_cap: usize,
    pub eof_sent: bool,
    /// A `Shutdown` was already consumed: the FIN is flowing, so a later
    /// conn-drop must not downgrade the close to `abort()` and RST the
    /// peer mid-drain.
    pub graceful_close: bool,
    /// Armed when both conn channel halves report the flow task gone;
    /// the [`TCP_ORPHAN_GRACE`] deadline after which the socket is
    /// aborted regardless of `graceful_close` — the bound that keeps a
    /// peer that never closes back from pinning the socket forever.
    pub dead_since: Option<StdInstant>,
    /// ITEM C1 stall detector: `send_queue()` at the last snapshot and
    /// when it last moved. smoltcp 0.13 exposes no retransmit/RTO
    /// counter, so an unmoved nonzero `send_queue` across snapshot
    /// intervals is the observable 1 s min-RTO signature.
    pub snap_txq: usize,
    pub snap_txq_at: StdInstant,
    pub tx_pacer: Option<TcpTxPacer>,
}

impl TcpState {
    /// `true` when buffered RX data or events remain in `pending_read` or
    /// `pending_read_buf` ahead of the `smoltcp` socket ring.
    #[inline]
    #[must_use]
    pub fn has_pending_read(&self) -> bool {
        !self.pending_read.is_empty() || !self.pending_read_buf.is_empty()
    }
}

pub struct UdpState {
    pub read_tx: mpsc::Sender<(Bytes, SocketAddr)>,
    pub write_rx: mpsc::Receiver<UdpIo>,
    /// Datagrams stalled on `SendError::BufferFull`; UDP items are atomic,
    /// so each entry is a whole datagram.
    pub out: VecDeque<(Bytes, SocketAddr)>,
    pub local: SocketAddr,
    /// ITEM C1 offered-vs-dequeued bookkeeping — smoltcp's
    /// `udp::Socket::process` drops on a full rx buffer silently (no
    /// error upstack), so `account_udp_drops` derives the count:
    /// `rx_offered` (pre-poll scan) − `rx_dequeued` (drain) −
    /// `rx_sockbuf_dropped` (confirmed) = datagrams in flight or lost.
    pub rx_offered: u64,
    pub rx_dequeued: u64,
    /// The `rx_sockbuf_dropped` subset confirmed for this socket.
    pub rx_sockbuf_dropped: u64,
    /// Shared with the conn's close bit only for transports that opt
    /// into actor-visible close (MASQUE/WireGuard).
    pub closed: Option<Arc<AtomicBool>>,
    /// Set once `UdpIo::Close` / channel disconnect / `closed` bit was observed;
    /// keeps the socket alive across one `poll_stack()` if `socket.send_queue() > 0`
    /// so final datagrams flush onto the wire before removal.
    closing: bool,
}

/// Construction contract for one transport's outbound stack. Buffer
/// capacities are explicit per transport: the WG pump measures direct vs
/// chained apart, MASQUE carries its own spec-mandated sizes.
pub struct OutboundConfig {
    /// Diagnostic label — the transport protocol word in user-facing
    /// errors and log lines (`wireguard`, `masque`).
    pub label: &'static str,
    /// Node name, for the same diagnostics.
    pub name: String,
    /// Per-socket TCP RX buffer ceiling (and default TX ceiling when
    /// `tcp_tx_socket_buf` is `None`).
    pub tcp_socket_buf: usize,
    /// Optional per-socket TCP TX buffer ceiling. When set, caps the send
    /// buffer independently of the advertised RX window.
    pub tcp_tx_socket_buf: Option<usize>,
    /// Inner MTU the conn-facing copies size their scratch against.
    pub inner_mtu: usize,
    /// Tunnel source addresses per family (smoltcp `IpAddress`).
    pub src_v4: Option<IpAddress>,
    pub src_v6: Option<IpAddress>,
    /// Hard cap on simultaneously open TCP sockets, if the transport
    /// bounds it (MASQUE does; WG relies on the port pool).
    pub max_tcp: Option<usize>,
    /// Hard cap on simultaneously open UDP sockets.
    pub max_udp: Option<usize>,
    /// Per-packet UDP payload ceilings by family (spec §6 for MASQUE:
    /// `effective_mtu - 28` / `- 48`). `None` — the WG shape — skips the
    /// check entirely. Oversize writes fail pre-enqueue with a
    /// single-packet `InvalidInput` io error instead of copying the
    /// datagram into the queue and reporting success for a packet the
    /// wire drain would later drop.
    pub udp_max_payload_v4: Option<usize>,
    pub udp_max_payload_v6: Option<usize>,
    /// Whether `close()`'s shared bit is actor-visible and reaps the UDP
    /// socket even when the write queue is full. MASQUE requires that
    /// reclamation; WireGuard keeps its original best-effort close, where
    /// only the queued marker or the conn drop retires the socket.
    pub udp_close_reaps: bool,
}

/// The shared outbound socket table. See the module docs for the
/// ownership split; the pass-level orchestration (when this runs
/// relative to wire drains) stays with the transport actor.
pub struct OutboundStack {
    pub iface: Interface,
    /// Private to preserve the `SparseSocketBuf` lifetime invariant: external
    /// callers cannot remove/swap a `tcp::Socket<'static>` out of the set
    /// while `tcp_bufs` owns its demand-paged slices.
    sockets: SocketSet<'static>,
    pub tcp: HashMap<SocketHandle, TcpState>,
    pub udp: HashMap<SocketHandle, UdpState>,
    pub used_ports: HashSet<u16>,
    pub next_port: u16,
    pub src_v4: Option<IpAddress>,
    pub src_v6: Option<IpAddress>,
    wake: Arc<tokio::sync::Notify>,
    pub stats: DropStats,
    /// `rx_queue` head entries already attributed by
    /// [`scan_udp_offered`](Self::scan_udp_offered) — poll may stop
    /// mid-queue on the egress budget, and a re-scan must not
    /// double-offer the carry-over prefix.
    pub rx_scan_pending: usize,
    /// Reusable per-pass handle iteration scratch (avoids per-pass Vec allocs).
    tcp_order: Vec<SocketHandle>,
    udp_order: Vec<SocketHandle>,
    /// When the last [`STATS_SNAPSHOT_INTERVAL`] snapshot ran.
    pub last_stats: StdInstant,
    label: &'static str,
    name: String,
    tcp_buf_budget: TcpBufBudget,
    tcp_tx_cap: Option<usize>,
    tcp_tx_pacer_cfg: Option<TcpTxPacerConfig>,
    /// Demand-paged OS VM backings for live TCP sockets.
    ///
    /// SAFETY: MUST stay declared after `sockets` so Rust drops every
    /// `smoltcp::socket::tcp::Socket<'static>` before unmapping its slices.
    tcp_bufs: HashMap<SocketHandle, SparseSocketBuf>,
    max_tcp: Option<usize>,
    max_udp: Option<usize>,
    udp_max_payload_v4: Option<usize>,
    udp_max_payload_v6: Option<usize>,
    udp_close_reaps: bool,
}

impl OutboundStack {
    /// `iface` is built by the caller because its address programming is
    /// transport-specific (WG programs `/32`/`/128` from config, MASQUE
    /// freezes its families at Ready); everything socket-side is ours.
    pub fn new(iface: Interface, config: OutboundConfig) -> Self {
        Self {
            iface,
            sockets: SocketSet::new(vec![]),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            used_ports: HashSet::new(),
            next_port: EPHEMERAL_PORT_BASE + rand::random::<u16>() % EPHEMERAL_PORT_SPAN,
            src_v4: config.src_v4,
            src_v6: config.src_v6,
            wake: Arc::new(tokio::sync::Notify::new()),
            stats: DropStats::default(),
            rx_scan_pending: 0,
            tcp_order: Vec::new(),
            udp_order: Vec::new(),
            last_stats: StdInstant::now(),
            label: config.label,
            name: config.name,
            tcp_buf_budget: TcpBufBudget::new(config.tcp_socket_buf),
            tcp_tx_cap: config.tcp_tx_socket_buf,
            tcp_tx_pacer_cfg: None,
            tcp_bufs: HashMap::new(),
            max_tcp: config.max_tcp,
            max_udp: config.max_udp,
            udp_max_payload_v4: config.udp_max_payload_v4,
            udp_max_payload_v6: config.udp_max_payload_v6,
            udp_close_reaps: config.udp_close_reaps,
        }
    }

    /// Opt into ACK-clocked flight window and per-pass sub-burst pacing on
    /// newly dialed TCP sockets.
    pub fn set_tcp_tx_pacer(&mut self, cfg: Option<TcpTxPacerConfig>) {
        self.tcp_tx_pacer_cfg = cfg;
    }

    /// Earliest sub-millisecond wakeup (`Some(Duration::ZERO)` for immediate
    /// emission, `Some(delay)` for microburst pacing, or `None` when every
    /// socket is either drained or window-limited awaiting wire ACKs) across
    /// established paced TCP flows.
    #[must_use]
    pub fn paced_tx_delay(&self, now: StdInstant) -> Option<Duration> {
        let mut earliest: Option<Duration> = None;
        for (&handle, st) in &self.tcp {
            if st.pending.is_none()
                && (matches!(st.out.front(), Some(TcpIo::Data(b)) if !b.is_empty())
                    || !st.write_rx.is_empty())
            {
                if let Some(pacer) = st.tx_pacer.as_ref() {
                    let sock = self.sockets.get::<tcp::Socket>(handle);
                    if sock.can_send() {
                        if let Some(d) = pacer.next_inject_delay(sock.send_queue(), now) {
                            if d.is_zero() {
                                return Some(Duration::ZERO);
                            }
                            earliest = Some(earliest.map_or(d, |cur| cur.min(d)));
                        }
                    }
                }
            }
        }
        earliest
    }

    /// `true` when at least one established paced TCP flow can inject
    /// additional bytes immediately (`0 µs` pacing wait).
    #[must_use]
    pub fn has_paced_tx_backlog(&self) -> bool {
        self.paced_tx_delay(StdInstant::now()) == Some(Duration::ZERO)
    }

    /// `true` when at least one established TCP flow can immediately forward
    /// buffered RX bytes/EOF into `read_tx` (or discard RX on a closed reader)
    /// without waiting for wire packets or timers.
    #[must_use]
    pub fn has_ready_tcp_rx(&self) -> bool {
        for (&handle, st) in &self.tcp {
            if st.pending.is_some() {
                continue;
            }
            let sock = self.sockets.get::<tcp::Socket>(handle);
            if st.read_tx.is_closed() {
                if st.has_pending_read() || sock.can_recv() {
                    return true;
                }
                continue;
            }
            if st.read_tx.capacity() > 0 {
                if st.has_pending_read() || sock.can_recv() || (!st.eof_sent && !sock.may_recv()) {
                    return true;
                }
            } else if st.pending_read_queued_bytes + st.pending_read_buf.len() < st.pending_read_cap
                && sock.can_recv()
            {
                return true;
            }
        }
        false
    }

    /// Drain buffered RX data from established TCP sockets into `read_tx` /
    /// `pending_read_buf` ahead of `poll_stack` so `smoltcp` processes newly
    /// arrived wire segments against an up-to-date receive window.
    pub fn drain_tcp_rx(&mut self) -> usize {
        if self.tcp.is_empty() {
            return 0;
        }
        let mut drained = 0usize;
        let mut tcp_order = std::mem::take(&mut self.tcp_order);
        tcp_order.clear();
        tcp_order.extend(self.tcp.keys().copied());
        for &handle in &tcp_order {
            let Some(st) = self.tcp.get_mut(&handle) else {
                continue;
            };
            if st.pending.is_some() {
                continue;
            }
            let socket = self.sockets.get_mut::<tcp::Socket>(handle);
            Self::pump_tcp_rx(self.label, &self.name, handle, st, socket, &mut drained);
        }
        self.tcp_order = tcp_order;
        drained
    }

    /// The conn → actor work-available signal, shared by every stream
    /// and packet conn this stack hands out. `Notify` pulse-merges:
    /// nudges while the actor is mid-pass collapse to one stored permit.
    pub fn wake(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.wake)
    }

    /// Borrow a live TCP socket immutably (safe: cannot move or swap the
    /// `Socket<'static>` out of `OutboundStack`).
    pub fn tcp_socket(&self, handle: SocketHandle) -> &tcp::Socket<'static> {
        self.sockets.get::<tcp::Socket>(handle)
    }

    /// Abort a live TCP socket in place.
    pub fn abort_tcp(&mut self, handle: SocketHandle) {
        self.sockets.get_mut::<tcp::Socket>(handle).abort();
    }

    /// Borrow a live UDP socket mutably (UDP sockets are heap-backed, not
    /// backed by `SparseSocketBuf`).
    pub fn udp_socket_mut(&mut self, handle: SocketHandle) -> &mut udp::Socket<'static> {
        self.sockets.get_mut::<udp::Socket>(handle)
    }

    /// Run a single `Interface::poll` against this stack's `SocketSet`.
    pub fn poll_once(&mut self, now: SmolInstant, device: &mut ChannelDevice) -> PollResult {
        self.iface.poll(now, device, &mut self.sockets)
    }

    pub fn alloc_port(&mut self) -> Option<u16> {
        for _ in 0..EPHEMERAL_PORT_SPAN {
            let port = self.next_port;
            // Range is [49152, 65535]: `checked_add` wraps the u16 top back
            // to the base; the filter re-enters the range if a corrupt
            // `next_port` ever slipped below it.
            self.next_port = self
                .next_port
                .checked_add(1)
                .filter(|p| *p >= EPHEMERAL_PORT_BASE)
                .unwrap_or(EPHEMERAL_PORT_BASE);
            if self.used_ports.insert(port) {
                return Some(port);
            }
        }
        None
    }

    pub fn dial_tcp(&mut self, remote: SocketAddr, display: String, reply: TcpDialReply) {
        // A tunnel iface carries exactly one address per family, so the
        // same-family tunnel address is the only local endpoint this
        // dial could ever use — pin it instead of letting smoltcp's
        // RFC 6724 source selection run: for an IPv6 *loopback*
        // destination that selection returns `::1`, which smoltcp 0.13
        // (#1113) then closes on the first dispatch because `::1` is not
        // in `ip_addrs`. A family the tunnel has no address for can never
        // carry the flow at all — fail it here, the same contract the
        // UDP conn's `has_v4`/`has_v6` pre-check gives, rather than let
        // a dead-end auto-selection surface a bare "refused" after the
        // socket's first dispatch (or the full connect limit).
        let local_addr = match remote.ip() {
            IpAddr::V4(_) => self.src_v4,
            IpAddr::V6(_) => self.src_v6,
        };
        let Some(local_addr) = local_addr else {
            let _ = reply.send(Err(MeowError::NotSupported(format!(
                "{} {}: no {} tunnel address configured for {remote}",
                self.label,
                self.name,
                if remote.is_ipv4() { "IPv4" } else { "IPv6" },
            ))));
            return;
        };
        // Capacity refusal is a *local* admission limit, never member
        // health: the typed io error keeps group dead-marking from
        // blackholing a healthy node under load (spec §8).
        if self.max_tcp.is_some_and(|max| self.tcp.len() >= max) {
            let _ = reply.send(Err(MeowError::Io(meow_common::local_resource_limit(
                "tcp socket capacity exhausted",
            ))));
            return;
        }
        let Some(port) = self.alloc_port() else {
            let _ = reply.send(Err(MeowError::Io(meow_common::local_resource_limit(
                "ephemeral ports exhausted",
            ))));
            return;
        };
        let rx_cap = self.tcp_buf_budget.next_buf_size();
        let tx_cap = self.tcp_tx_cap.map_or(rx_cap, |cap| cap.min(rx_cap));
        // SAFETY: `self.sockets` is declared before `self.tcp_bufs` (dropped
        // first on Drop/unwind), and `remove_tcp_socket` drops the removed
        // `Socket` before releasing its `SparseSocketBuf`.
        let (rx_buf, tx_buf, backing) = unsafe { alloc_tcp_buffers_pair(rx_cap, tx_cap) };
        let mut socket = tcp::Socket::new(rx_buf, tx_buf);
        // TCP_NODELAY: a proxy stream wants latency over tinygram batching.
        socket.set_nagle_enabled(false);
        // Delayed-ACK at 1 ms (wg-perf): smoltcp's 10 ms default holds
        // each ACK for a full pass cadence, so a request/response flow
        // ate it twice — first segment and FIN — on every connection.
        socket.set_ack_delay(Some(smoltcp::time::Duration::from_millis(1)));
        let connect = socket.connect(
            self.iface.context(),
            IpEndpoint::from(remote),
            IpListenEndpoint {
                addr: Some(local_addr),
                port,
            },
        );
        if let Err(e) = connect {
            drop(socket);
            drop(backing);
            self.used_ports.remove(&port);
            let _ = reply.send(Err(MeowError::Proxy(format!(
                "{} {}: tcp connect {remote}: {e}",
                self.label, self.name
            ))));
            return;
        }
        let read_q = TCP_READ_QUEUE;
        let write_q = if self.tcp_tx_pacer_cfg.is_some() {
            (tx_cap / TCP_READ_CHUNK).clamp(16, TCP_WRITE_QUEUE)
        } else {
            TCP_WRITE_QUEUE
        };
        let (read_tx, read_rx) = mpsc::channel(read_q);
        let (write_tx, write_rx) = mpsc::channel(write_q);
        if backing.is_some() {
            // Pre-allocate map capacity before inserting into `self.sockets` so
            // `tcp_bufs.insert` below cannot OOM-panic after the socket is added.
            self.tcp_bufs.reserve(1);
        }
        let handle = self.sockets.add(socket);
        if let Some(backing) = backing {
            let prev = self.tcp_bufs.insert(handle, backing);
            debug_assert!(prev.is_none(), "recycled SocketHandle leaked prior backing");
        }
        self.tcp_buf_budget.account_add(rx_cap, tx_cap);
        self.tcp.insert(
            handle,
            TcpState {
                local_port: port,
                pending: Some(PendingTcp {
                    reply,
                    read_rx,
                    write_tx,
                    display,
                    created: StdInstant::now(),
                }),
                read_tx,
                write_rx,
                out: VecDeque::new(),
                pending_read: VecDeque::new(),
                pending_read_buf: BytesMut::new(),
                pending_read_queued_bytes: 0,
                pending_read_cap: rx_cap.min(TCP_PENDING_READ_MAX_BYTES),
                eof_sent: false,
                graceful_close: false,
                dead_since: None,
                snap_txq: 0,
                snap_txq_at: StdInstant::now(),
                tx_pacer: self
                    .tcp_tx_pacer_cfg
                    .map(|cfg| TcpTxPacer::new(cfg, StdInstant::now())),
            },
        );
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "bind-time policy and reply are independent inputs"
    )]
    pub fn udp_bind(
        &mut self,
        allowed: Arc<Vec<ipnet::IpNet>>,
        has_v4: bool,
        has_v6: bool,
        reply: oneshot::Sender<Result<Box<dyn ProxyPacketConn>>>,
    ) {
        if self.max_udp.is_some_and(|max| self.udp.len() >= max) {
            let _ = reply.send(Err(MeowError::Io(meow_common::local_resource_limit(
                "udp socket capacity exhausted",
            ))));
            return;
        }
        let Some(port) = self.alloc_port() else {
            let _ = reply.send(Err(MeowError::Io(meow_common::local_resource_limit(
                "ephemeral ports exhausted",
            ))));
            return;
        };
        let mut socket = udp::Socket::new(
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; UDP_SOCKET_PACKETS],
                vec![0; UDP_SOCKET_BYTES],
            ),
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; UDP_SOCKET_PACKETS],
                vec![0; UDP_SOCKET_BYTES],
            ),
        );
        // Wildcard bind: a flow's packets may leave on either tunnel
        // family; per-datagram `local_address` pins the source instead.
        if let Err(e) = socket.bind(IpListenEndpoint::from(port)) {
            self.used_ports.remove(&port);
            let _ = reply.send(Err(MeowError::Proxy(format!(
                "{} {}: udp bind :{port}: {e}",
                self.label, self.name
            ))));
            return;
        }
        let (read_tx, read_rx) = mpsc::channel(UDP_READ_QUEUE);
        let (write_tx, write_rx) = mpsc::channel(UDP_WRITE_QUEUE);
        let handle = self.sockets.add(socket);
        let local = SocketAddr::new(
            self.src_v4
                .or(self.src_v6)
                .map_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), IpAddr::from),
            port,
        );
        // MASQUE opts into actor-visible close. Transports keeping the
        // WG best-effort contract carry no actor bit at all: their close
        // still fails subsequent writes locally, but only the queued
        // marker or the conn drop retires the socket.
        let closed = Arc::new(AtomicBool::new(false));
        let state_closed = self.udp_close_reaps.then(|| Arc::clone(&closed));
        self.udp.insert(
            handle,
            UdpState {
                read_tx,
                write_rx,
                out: VecDeque::new(),
                local,
                rx_offered: 0,
                rx_dequeued: 0,
                rx_sockbuf_dropped: 0,
                closed: state_closed,
                closing: false,
            },
        );
        let conn = UdpPacketConn {
            label: self.label,
            local,
            rx: tokio::sync::Mutex::new(read_rx),
            tx: write_tx,
            wake: Arc::clone(&self.wake),
            closed,
            allowed,
            has_v4,
            has_v6,
            max_payload_v4: self.udp_max_payload_v4,
            max_payload_v6: self.udp_max_payload_v6,
            close_reaps: self.udp_close_reaps,
        };
        let _ = reply.send(Ok(Box::new(conn) as Box<dyn ProxyPacketConn>));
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
    pub fn discard_socket_rx(st: &mut TcpState, socket: &mut tcp::Socket<'_>) {
        st.pending_read.clear();
        st.pending_read_buf = BytesMut::new();
        st.pending_read_queued_bytes = 0;
        while socket.can_recv() {
            if socket.recv(|data| (data.len(), ())).is_err() {
                break;
            }
        }
    }

    /// Per-socket service pass: conn→socket writes, socket→conn reads, and
    /// lifecycle (connect completion, EOF, teardown).
    ///
    /// `connect_limit` is the caller's current pending-dial deadline —
    /// the WG pump derives it from session state at the same snapshot
    /// points it always did. `service_bytes` is the transport's shared
    /// pass-yield payload counter. `heartbeat` re-services the caller's
    /// wire ingress between sockets; it receives the device because the
    /// wire drain is what feeds `rx_queue`, while the socket scan itself
    /// never touches the device.
    pub fn service_sockets(
        &mut self,
        device: &mut ChannelDevice,
        connect_limit: Duration,
        service_bytes: &mut usize,
        heartbeat: &mut impl FnMut(&mut ChannelDevice),
    ) {
        self.service_tcp_sockets(device, connect_limit, service_bytes, heartbeat);
        self.service_udp_sockets(device, service_bytes, heartbeat);
    }

    fn service_tcp_sockets(
        &mut self,
        device: &mut ChannelDevice,
        connect_limit: Duration,
        service_bytes: &mut usize,
        heartbeat: &mut impl FnMut(&mut ChannelDevice),
    ) {
        let wake = Arc::clone(&self.wake);
        let mut dead_tcp: Vec<SocketHandle> = Vec::new();

        // Collected-handle iteration (D3): `heartbeat` needs `&mut`
        // access between sockets, which a live `&mut self.tcp` borrow
        // forbids. Reuse `self.tcp_order` to avoid per-pass heap churn.
        let mut tcp_order = std::mem::take(&mut self.tcp_order);
        tcp_order.clear();
        tcp_order.extend(self.tcp.keys().copied());
        for &handle in &tcp_order {
            heartbeat(device);
            let Some(st) = self.tcp.get_mut(&handle) else {
                continue;
            };
            let socket = self.sockets.get_mut::<tcp::Socket>(handle);

            if !Self::resolve_pending_tcp(
                self.label,
                &self.name,
                &wake,
                handle,
                st,
                socket,
                connect_limit,
            ) {
                // Only reap immediately once `local_endpoint()` is cleared;
                // a freshly `abort()`ed socket keeps its tuple for one poll
                // so smoltcp can emit its RST first.
                if socket.local_endpoint().is_none() {
                    dead_tcp.push(handle);
                }
                continue;
            }
            Self::pump_tcp_tx(
                self.label,
                &self.name,
                &mut self.stats,
                handle,
                st,
                socket,
                service_bytes,
            );
            Self::pump_tcp_rx(self.label, &self.name, handle, st, socket, service_bytes);
            // Reap `Closed` only after `local_endpoint()` clears (so locally
            // aborted sockets emit their RST on the next poll), and reap
            // `TimeWait` immediately once `pending_read` is drained (never
            // pinning ports/slots/buffers for smoltcp's 60s TimeWait window).
            let state = socket.state();
            let ready_to_reap = match state {
                tcp::State::Closed => socket.local_endpoint().is_none(),
                tcp::State::TimeWait => {
                    !st.has_pending_read()
                        || st.read_tx.is_closed()
                        || st
                            .dead_since
                            .is_some_and(|t| t.elapsed() >= TCP_ORPHAN_GRACE)
                }
                _ => !socket.is_open(),
            };
            if state == tcp::State::TimeWait && !ready_to_reap {
                st.dead_since.get_or_insert_with(StdInstant::now);
            }
            if ready_to_reap {
                debug!(
                    "{} {}: TCP {handle:?} dead (state {:?})",
                    self.label, self.name, state
                );
                dead_tcp.push(handle);
            }
        }
        self.tcp_order = tcp_order;

        for handle in dead_tcp {
            if let Some(mut st) = self.tcp.remove(&handle) {
                // The port comes from `TcpState`, not the socket: smoltcp
                // cleared the socket's `tuple` the moment its terminal RST
                // was processed, so `local_endpoint()` is `None` on the
                // peer-RST path — the one place the port must not leak.
                self.used_ports.remove(&st.local_port);
                self.remove_tcp_socket(handle);
                if let Some(p) = st.pending.take() {
                    let _ = p.reply.send(Err(MeowError::Proxy(format!(
                        "{} {}: connect aborted",
                        self.label, self.name
                    ))));
                }
            }
        }
    }

    /// Remove a TCP socket from `sockets`, credit its capacity back to
    /// `tcp_buf_budget`, and drop the `Socket` before releasing any
    /// demand-paged `SparseSocketBuf` backing it.
    fn remove_tcp_socket(&mut self, handle: SocketHandle) {
        let removed = self.sockets.remove(handle);
        self.tcp_buf_budget.account_removed(&removed);
        drop(removed);
        self.tcp_bufs.remove(&handle);
    }

    /// Resolve a pending TCP dial (established or refused/timed out).
    /// Returns `false` if the socket was aborted and should be reaped.
    fn resolve_pending_tcp(
        label: &str,
        name: &str,
        wake: &Arc<tokio::sync::Notify>,
        handle: SocketHandle,
        st: &mut TcpState,
        socket: &mut tcp::Socket<'_>,
        connect_limit: Duration,
    ) -> bool {
        let Some(p) = st.pending.as_ref() else {
            return true;
        };
        // Cancelled dialer (timeout, Happy Eyeballs loser, dropped future):
        // release port/slot/buffer budget immediately instead of waiting out
        // `connect_limit`.
        if p.reply.is_closed() {
            let _ = st.pending.take();
            socket.abort();
            return false;
        }
        let state = socket.state();
        let established = matches!(state, tcp::State::Established | tcp::State::CloseWait);
        let failed = match state {
            tcp::State::Established | tcp::State::CloseWait => false,
            tcp::State::Closed => true,
            _ => p.created.elapsed() >= connect_limit,
        };
        if failed {
            let reason = if state == tcp::State::Closed {
                "connection refused/reset"
            } else {
                "timed out"
            };
            let p = st.pending.take().expect("pending checked is_some above");
            let _ = p.reply.send(Err(MeowError::Proxy(format!(
                "{label} {name}: connect {reason}"
            ))));
            socket.abort();
            return false;
        }
        if established {
            debug!("{label} {name}: TCP {handle:?} established ({state:?})");
            let p = st.pending.take().expect("pending checked is_some above");
            let stream = WgStream::new(p.display, p.read_rx, p.write_tx, Arc::clone(wake));
            let _ = p.reply.send(Ok(Box::new(stream) as Box<dyn ProxyConn>));
        }
        true
    }

    /// Drain conn→pump TCP commands into `st.out` (bounded by `TCP_WRITE_QUEUE`)
    /// and flush ordered writes/shutdown/abort into the smoltcp socket.
    fn pump_tcp_tx(
        label: &str,
        name: &str,
        stats: &mut DropStats,
        handle: SocketHandle,
        st: &mut TcpState,
        socket: &mut tcp::Socket<'_>,
        service_bytes: &mut usize,
    ) {
        const TCP_PACED_OUT_PREFETCH: usize = 4;
        let out_cap = if st.tx_pacer.is_some() {
            TCP_PACED_OUT_PREFETCH
        } else {
            TCP_WRITE_QUEUE
        };

        let now = StdInstant::now();
        let mut pacer_budget = st
            .tx_pacer
            .as_mut()
            .map_or(usize::MAX, |p| p.begin_pass(socket.send_queue(), now));
        let mut injected = 0usize;
        let mut close_handled = !socket.is_open();

        loop {
            while st.out.len() < out_cap {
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
                debug!("{label} {name}: TCP {handle:?} conn_gone → Close");
                st.out.push_back(TcpIo::Close);
                close_handled = true;
            }
            let Some(front) = st.out.front_mut() else {
                break;
            };
            match front {
                TcpIo::Data(b) => {
                    // Never feed an empty slice to `send_slice`: smoltcp
                    // returns `Ok(0)` and would wedge the queue forever.
                    if b.is_empty() {
                        st.out.pop_front();
                        continue;
                    }
                    // If the socket can no longer send (e.g. FinWait1/Closing/
                    // TimeWait) after establishment, drop unreachable queued
                    // Data so a trailing Close/Shutdown can execute promptly.
                    if st.pending.is_none() && !socket.may_send() {
                        st.out.pop_front();
                        continue;
                    }
                    if !socket.can_send() {
                        note_count(
                            &mut stats.tcp_tx_stall,
                            1,
                            format_args!(
                                "{label} {name}: TCP {handle:?} send stalled (txq={}/{})",
                                socket.send_queue(),
                                socket.send_capacity()
                            ),
                        );
                        break;
                    }
                    if pacer_budget == 0 {
                        break;
                    }
                    let cap = b.len().min(pacer_budget);
                    match socket.send_slice(&b[..cap]) {
                        Ok(0) | Err(_) => {
                            debug!(
                                "{label} {name}: TCP {handle:?} send_slice failed (state {:?})",
                                socket.state()
                            );
                            break;
                        }
                        Ok(n) => {
                            *service_bytes += n;
                            injected += n;
                            pacer_budget -= n;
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
                    st.out.pop_front();
                }
                TcpIo::Close => {
                    if !st.graceful_close {
                        socket.abort();
                    }
                    close_handled = true;
                    st.out.pop_front();
                }
            }
        }

        if let Some(p) = st.tx_pacer.as_mut() {
            p.finish_pass(socket.send_queue(), injected, now);
        }
    }

    /// Forward socket→conn TCP reads, deliver EOF, and abort orphaned streams
    /// past `TCP_ORPHAN_GRACE`.
    fn pump_tcp_rx(
        label: &str,
        name: &str,
        handle: SocketHandle,
        st: &mut TcpState,
        socket: &mut tcp::Socket<'_>,
        service_bytes: &mut usize,
    ) {
        if st.read_tx.is_closed() {
            Self::discard_socket_rx(st, socket);
        } else {
            while let Some(ev) = st.pending_read.pop_front() {
                let ev_len = stream_event_len(&ev);
                match st.read_tx.try_send(ev) {
                    Ok(()) => {
                        st.pending_read_queued_bytes =
                            st.pending_read_queued_bytes.saturating_sub(ev_len);
                    }
                    Err(mpsc::error::TrySendError::Full(ev)) => {
                        st.pending_read.push_front(ev);
                        break;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        Self::discard_socket_rx(st, socket);
                        break;
                    }
                }
            }

            if st.pending_read.is_empty()
                && !st.pending_read_buf.is_empty()
                && !st.read_tx.is_closed()
                && st.read_tx.capacity() > 0
            {
                while st.pending_read_buf.len() < TCP_READ_CHUNK && socket.can_recv() {
                    let want = TCP_READ_CHUNK - st.pending_read_buf.len();
                    let pulled = socket
                        .recv(|data| {
                            let n = data.len().min(want);
                            st.pending_read_buf.extend_from_slice(&data[..n]);
                            (n, n)
                        })
                        .unwrap_or(0);
                    if pulled == 0 {
                        break;
                    }
                    *service_bytes += pulled;
                }
                if st.read_tx.capacity() > 0 {
                    let chunk = st.pending_read_buf.split().freeze();
                    st.pending_read_buf = BytesMut::new();
                    match st.read_tx.try_send(StreamEvent::Data(chunk)) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(ev)) => {
                            st.pending_read_queued_bytes += stream_event_len(&ev);
                            st.pending_read.push_back(ev);
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            Self::discard_socket_rx(st, socket);
                        }
                    }
                }
            }

            while !st.has_pending_read()
                && !st.read_tx.is_closed()
                && st.read_tx.capacity() > 0
                && socket.can_recv()
            {
                let Some(chunk) = recv_coalesced_tcp_chunk(socket) else {
                    break;
                };
                *service_bytes += chunk.len();
                match st.read_tx.try_send(StreamEvent::Data(chunk)) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(StreamEvent::Data(b))) => {
                        if b.len() >= TCP_READ_CHUNK {
                            st.pending_read_queued_bytes += b.len();
                            st.pending_read.push_back(StreamEvent::Data(b));
                        } else {
                            st.pending_read_buf.extend_from_slice(&b);
                        }
                        break;
                    }
                    Err(mpsc::error::TrySendError::Full(ev)) => {
                        st.pending_read.push_back(ev);
                        break;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        Self::discard_socket_rx(st, socket);
                        break;
                    }
                }
            }

            while !st.read_tx.is_closed()
                && socket.can_recv()
                && st.pending_read_queued_bytes + st.pending_read_buf.len() < st.pending_read_cap
            {
                let budget = st.pending_read_cap
                    - (st.pending_read_queued_bytes + st.pending_read_buf.len());
                let want = (TCP_READ_CHUNK - st.pending_read_buf.len()).min(budget);
                if want == 0 {
                    break;
                }
                if st.pending_read_buf.capacity() == 0 {
                    st.pending_read_buf
                        .reserve(TCP_READ_CHUNK.min(st.pending_read_cap));
                }
                let pulled = socket
                    .recv(|data| {
                        let n = data.len().min(want);
                        st.pending_read_buf.extend_from_slice(&data[..n]);
                        (n, n)
                    })
                    .unwrap_or(0);
                if pulled == 0 {
                    break;
                }
                *service_bytes += pulled;
                if st.pending_read_buf.len() >= TCP_READ_CHUNK {
                    let chunk = st.pending_read_buf.split_to(TCP_READ_CHUNK).freeze();
                    st.pending_read_queued_bytes += chunk.len();
                    st.pending_read.push_back(StreamEvent::Data(chunk));
                }
            }
        }

        // Only emit `StreamEvent::Closed` once both `pending_read` and
        // `pending_read_buf` are completely drained — otherwise a concurrent
        // reader popping one slot on multi-thread Tokio would receive `Closed`
        // ahead of buffered tail data.
        if !st.eof_sent
            && st.pending.is_none()
            && !st.has_pending_read()
            && !socket.can_recv()
            && !socket.may_recv()
        {
            debug!(
                "{label} {name}: TCP {handle:?} eof (state {:?})",
                socket.state()
            );
            match st.read_tx.try_send(StreamEvent::Closed) {
                Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => st.eof_sent = true,
                Err(mpsc::error::TrySendError::Full(_)) => {}
            }
        }
        if st.write_rx.is_closed() && st.read_tx.is_closed() {
            match st.dead_since {
                None => st.dead_since = Some(StdInstant::now()),
                Some(t) if t.elapsed() >= TCP_ORPHAN_GRACE => {
                    debug!(
                        "{label} {name}: TCP {handle:?} conn dead past grace (state {:?}) → abort",
                        socket.state()
                    );
                    socket.abort();
                }
                _ => {}
            }
        }
    }

    fn service_udp_sockets(
        &mut self,
        device: &mut ChannelDevice,
        service_bytes: &mut usize,
        heartbeat: &mut impl FnMut(&mut ChannelDevice),
    ) {
        let src_v4 = self.src_v4;
        let src_v6 = self.src_v6;
        let mut dead_udp: Vec<SocketHandle> = Vec::new();

        let mut udp_order = std::mem::take(&mut self.udp_order);
        udp_order.clear();
        udp_order.extend(self.udp.keys().copied());
        for &handle in &udp_order {
            heartbeat(device);
            let Some(st) = self.udp.get_mut(&handle) else {
                continue;
            };
            let socket = self.sockets.get_mut::<udp::Socket>(handle);
            let mut conn_gone = Self::pump_udp_tx(
                self.label,
                &self.name,
                src_v4,
                src_v6,
                &mut self.stats,
                handle,
                st,
                socket,
                service_bytes,
            );
            Self::pump_udp_rx(
                self.label,
                &self.name,
                &mut self.stats,
                handle,
                st,
                socket,
                service_bytes,
            );
            conn_gone |= st.write_rx.is_closed();
            conn_gone |= st
                .closed
                .as_ref()
                .is_some_and(|bit| bit.load(Ordering::Relaxed));
            if conn_gone || st.closing {
                let already_closing = st.closing;
                st.closing = true;
                st.write_rx.close();
                // Keep the socket alive across at most one `poll_stack()` if
                // final datagrams are still queued in smoltcp's TX buffer so
                // `write_packet` + immediate `close()`/`Drop` never drops
                // the trailing datagram (e.g. QUIC CONNECTION_CLOSE), while
                // unroutable datagrams cannot pin the socket forever.
                if already_closing || socket.send_queue() == 0 {
                    dead_udp.push(handle);
                }
            }
        }
        self.udp_order = udp_order;

        for handle in dead_udp {
            if let Some(st) = self.udp.remove(&handle) {
                self.sockets.remove(handle);
                self.used_ports.remove(&st.local.port());
            }
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "disjoint field borrows of OutboundStack alongside smoltcp socket"
    )]
    fn pump_udp_tx(
        label: &str,
        name: &str,
        src_v4: Option<IpAddress>,
        src_v6: Option<IpAddress>,
        stats: &mut DropStats,
        handle: SocketHandle,
        st: &mut UdpState,
        socket: &mut udp::Socket<'_>,
        service_bytes: &mut usize,
    ) -> bool {
        let mut conn_gone = st.closing;
        if st
            .closed
            .as_ref()
            .is_some_and(|bit| bit.load(Ordering::Relaxed))
        {
            // Explicit `close()` on a `udp_close_reaps` transport is an
            // immediate abort/reclaim: close `write_rx` ahead of draining so
            // parked writers fail immediately instead of enqueueing more data.
            st.write_rx.close();
            conn_gone = true;
        }
        while !conn_gone && st.out.len() < UDP_WRITE_QUEUE {
            match st.write_rx.try_recv() {
                Ok(UdpIo::SendTo { data, addr }) => st.out.push_back((data, addr)),
                Ok(UdpIo::Close) | Err(mpsc::error::TryRecvError::Disconnected) => {
                    conn_gone = true;
                    break;
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
            }
        }
        if !st.out.is_empty() && !socket.can_send() {
            stats.tx_buf_full += 1;
            note_drop(
                &stats.dropped_tx,
                1,
                format_args!(
                    "{label} {name}: UDP {handle:?} tx socket buffer full ({}B/{}B queued)",
                    socket.send_queue(),
                    socket.payload_send_capacity()
                ),
            );
        }
        while socket.can_send() {
            let Some((data, addr)) = st.out.front() else {
                break;
            };
            let local_address = match addr.ip() {
                IpAddr::V4(_) => src_v4,
                IpAddr::V6(_) => src_v6,
            };
            let meta = udp::UdpMetadata {
                endpoint: (*addr).into(),
                local_address,
                meta: Default::default(),
            };
            match socket.send_slice(data, meta) {
                Ok(()) => {
                    *service_bytes += data.len();
                    st.out.pop_front();
                }
                Err(udp::SendError::BufferFull) => {
                    stats.tx_buf_full += 1;
                    note_drop(
                        &stats.dropped_tx,
                        1,
                        format_args!("{label} {name}: UDP {handle:?} send_slice BufferFull"),
                    );
                    break;
                }
                Err(e) => {
                    stats.tx_err_dropped += 1;
                    note_drop(
                        &stats.dropped_tx,
                        1,
                        format_args!(
                            "{label} {name}: UDP {handle:?} send_slice error {e} — datagram dropped"
                        ),
                    );
                    *service_bytes += data.len();
                    st.out.pop_front();
                }
            }
        }
        conn_gone
    }

    fn pump_udp_rx(
        label: &str,
        name: &str,
        stats: &mut DropStats,
        handle: SocketHandle,
        st: &mut UdpState,
        socket: &mut udp::Socket<'_>,
        service_bytes: &mut usize,
    ) {
        let occ = socket.recv_queue();
        stats.rx_occ_max = stats.rx_occ_max.max(occ);
        if occ >= socket.payload_recv_capacity().saturating_sub(2048) {
            note_count(
                &mut stats.rx_buf_full_obs,
                1,
                format_args!(
                    "{label} {name}: UDP {handle:?} rx socket buffer at capacity ({}B/{}B) — in-poll drops probable",
                    occ,
                    socket.payload_recv_capacity()
                ),
            );
        }
        while socket.can_recv() {
            // Zero-copy `socket.recv()` avoids both an intermediate
            // `udp_scratch` copy and silent `RecvError::Truncated` drops
            // when a peer sends an inner UDP payload larger than `inner_mtu`.
            match socket.recv() {
                Ok((payload, meta)) => {
                    let n = payload.len();
                    st.rx_dequeued += 1;
                    *service_bytes += n;
                    let src = SocketAddr::new(meta.endpoint.addr.into(), meta.endpoint.port);
                    // STRUCTURAL COPY (perf-7 memcpy #6): smoltcp's `recv()`
                    // yields a borrowed slice into the socket ring buffer.
                    let data = Bytes::copy_from_slice(payload);
                    match st.read_tx.try_send((data, src)) {
                        Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            stats.rx_chan_dropped += 1;
                            note_drop(
                                &stats.dropped_rx,
                                1,
                                format_args!(
                                    "{label} {name}: UDP {handle:?} conn channel full — datagram dropped"
                                ),
                            );
                        }
                    }
                }
                Err(_) => break,
            }
        }
    }

    /// The interface-poll step of a service pass. Under smoltcp 0.13 one
    /// `poll` drains socket egress internally, so the burst's extra
    /// iterations are the bounded-budget backstop rather than the
    /// throughput path. The loop lives stack-side so two things still
    /// happen between iterations: `fill_rx_queue` promotes held packets
    /// into the bounded ingress window each poll drains, and the
    /// caller's heartbeat keeps the wire serviced while a deep burst
    /// runs. An ingress-only poll reports `PollResult::None`, so the
    /// quiet exit must also check `rx_hold` — leftover holds resume
    /// next iteration instead of waiting a pass (unless `rx_queue` is
    /// already full because `paired_tx_cap` stalled ingress).
    pub fn poll_stack(
        &mut self,
        device: &mut ChannelDevice,
        now: SmolInstant,
        heartbeat: &mut impl FnMut(&mut ChannelDevice),
    ) {
        let mut tx_bytes = 0usize;
        let mut tx_len_before = device.tx_queue.len();
        for _ in 0..crate::POLL_BURST {
            device.fill_rx_queue();
            match self.iface.poll(now, device, &mut self.sockets) {
                smoltcp::iface::PollResult::SocketStateChanged => {
                    for pkt in device.tx_queue.iter().skip(tx_len_before) {
                        tx_bytes += pkt.len();
                    }
                    tx_len_before = device.tx_queue.len();
                    if tx_bytes > crate::POLL_TX_BYTES_BUDGET {
                        break;
                    }
                }
                smoltcp::iface::PollResult::None
                    if device.rx_hold.is_empty()
                        || device.rx_queue.len() >= crate::RX_INGRESS_CAP =>
                {
                    break;
                }
                smoltcp::iface::PollResult::None => {}
            }
            heartbeat(device);
        }
    }

    /// ITEM C1 pre-poll offer scan: attribute every newly arrived UDP
    /// datagram in `device.rx_queue` to a bound socket by destination
    /// port — the same `dst_port` demux smoltcp's `accepts` applies
    /// (the dst-addr check it also does is skipped: every inner packet
    /// is addressed to this iface, and `rx_udp_unclaimed` would expose
    /// a misattribution).
    ///
    /// The accounting contract the scan/poll/tally trio maintains:
    /// `offered = dequeued + dropped + (in_flight | still_queued |
    /// in_socket)` — every datagram offered here resolves to a conn
    /// drain, a confirmed drop inside poll, or a live residency
    /// `account_udp_drops` can exclude. `rx_scan_pending`'s `skip()`
    /// is what keeps the offered count honest: poll may stop
    /// mid-queue on the egress budget, and a re-scan must not
    /// double-offer the carry-over prefix (poll consumes
    /// front-to-back, so carry-over is always a prefix).
    pub fn scan_udp_offered(&mut self, device: &ChannelDevice) {
        self.stats.rx_queue_max = self.stats.rx_queue_max.max(device.rx_queue.len());
        for pkt in device.rx_queue.iter().skip(self.rx_scan_pending) {
            let Some(port) = udp_dst_port(pkt) else {
                continue;
            };
            match self.udp.values_mut().find(|st| st.local.port() == port) {
                Some(st) => st.rx_offered += 1,
                None => {
                    note_count(
                        &mut self.stats.rx_udp_unclaimed,
                        1,
                        format_args!(
                            "{} {}: inner UDP datagram for :{port} \
                             has no bound socket",
                            self.label, self.name
                        ),
                    );
                }
            }
        }
    }

    /// ITEM C1 post-service drop tally — the exact in-poll loss count
    /// smoltcp's `udp::Socket::process` performs silently (its rx
    /// `PacketBuffer::enqueue` failure returns no error upstack). Per
    /// socket, `offered − dequeued − confirmed` is in flight or lost;
    /// datagrams still waiting in `rx_queue` or bounded inside the
    /// socket's rx buffer are excluded, so only real drops confirm.
    pub fn account_udp_drops(&mut self, device: &ChannelDevice) {
        for (handle, st) in &mut self.udp {
            let unaccounted = st
                .rx_offered
                .saturating_sub(st.rx_dequeued)
                .saturating_sub(st.rx_sockbuf_dropped);
            if unaccounted == 0 {
                continue;
            }
            let still_queued = device
                .rx_queue
                .iter()
                .filter(|pkt| udp_dst_port(pkt) == Some(st.local.port()))
                .count() as u64;
            let socket = self.sockets.get::<udp::Socket>(*handle);
            // An upper bound on datagrams alive inside the rx buffer:
            // slot count (at least 1 when `can_recv()`, even for 0-byte
            // UDP datagrams whose `recv_queue()` payload byte count is 0).
            let in_socket = if socket.can_recv() {
                socket
                    .packet_recv_capacity()
                    .min(socket.recv_queue().max(1)) as u64
            } else {
                0
            };
            let confirmed = unaccounted
                .saturating_sub(still_queued)
                .saturating_sub(in_socket);
            if confirmed > 0 {
                st.rx_sockbuf_dropped += confirmed;
                self.stats.rx_sockbuf_dropped += confirmed;
                note_drop(
                    &self.stats.dropped_rx,
                    confirmed,
                    format_args!(
                        "{} {}: UDP {handle:?} rx socket buffer full — \
                         {confirmed} datagram(s) dropped inside poll",
                        self.label, self.name
                    ),
                );
            }
        }
        // Everything left in `rx_queue` was offered already.
        self.rx_scan_pending = device.rx_queue.len();
    }

    /// ITEM C1 periodic DEBUG snapshot. smoltcp 0.13 exposes no TCP
    /// retransmit/RTO counter, so the RTO proxy is public state: a
    /// nonzero `send_queue` unmoved across snapshots (`snap_txq_at`)
    /// is the ~1 s min-RTO stall signature, next to `timeout()` and
    /// the window/occupancy surfaces the spec asks for.
    pub fn log_socket_stats(&mut self) {
        if self.last_stats.elapsed() < STATS_SNAPSHOT_INTERVAL {
            return;
        }
        self.last_stats = StdInstant::now();
        debug!(
            "{} {}: C1 gate dropped_rx={} dropped_tx={} \
             (rx_sockbuf={} rx_chan={} rx_buf_full_obs={} rx_occ_max={}B \
             rxq_max={} | tx_buf_full={} tx_err={}) unclaimed={} \
             tcp_tx_stall={} outbox_dropped={}",
            self.label,
            self.name,
            self.stats.dropped_rx.load(Ordering::Relaxed),
            self.stats.dropped_tx.load(Ordering::Relaxed),
            self.stats.rx_sockbuf_dropped,
            self.stats.rx_chan_dropped,
            self.stats.rx_buf_full_obs,
            self.stats.rx_occ_max,
            self.stats.rx_queue_max,
            self.stats.tx_buf_full,
            self.stats.tx_err_dropped,
            self.stats.rx_udp_unclaimed,
            self.stats.tcp_tx_stall,
            self.stats.outbox_dropped,
        );
        for (handle, st) in &mut self.tcp {
            let socket = self.sockets.get::<tcp::Socket>(*handle);
            let txq = socket.send_queue();
            if txq != st.snap_txq {
                st.snap_txq = txq;
                st.snap_txq_at = StdInstant::now();
            }
            debug!(
                "{} {}: TCP {handle:?} {:?} peer={:?} \
                 txq={}B/{}B rxq={}B/{}B can_send={} may_send={} \
                 can_recv={} txq_unmoved={:?} timeout={:?} \
                 out_items={} read_backlog={}",
                self.label,
                self.name,
                socket.state(),
                socket.remote_endpoint(),
                txq,
                socket.send_capacity(),
                socket.recv_queue(),
                socket.recv_capacity(),
                socket.can_send(),
                socket.may_send(),
                socket.can_recv(),
                (txq > 0).then(|| st.snap_txq_at.elapsed()),
                socket.timeout(),
                st.out.len(),
                st.pending_read.len(),
            );
        }
        for (handle, st) in &self.udp {
            let socket = self.sockets.get::<udp::Socket>(*handle);
            debug!(
                "{} {}: UDP {handle:?} local={} \
                 rxq={}B/{}B txq={}B/{}B offered={} dequeued={} \
                 out_backlog={}",
                self.label,
                self.name,
                st.local,
                socket.recv_queue(),
                socket.payload_recv_capacity(),
                socket.send_queue(),
                socket.payload_send_capacity(),
                st.rx_offered,
                st.rx_dequeued,
                st.out.len(),
            );
        }
        // The occupancy peaks are per-window maxima — reset so each
        // snapshot reports this interval's worst case, not the
        // historical one.
        self.stats.rx_occ_max = 0;
        self.stats.rx_queue_max = 0;
    }

    /// smoltcp's next timer deadline, preserving microsecond precision so
    /// sub-millisecond delayed-ACK windows (`1..999 µs`) park cleanly instead
    /// of truncating to `Duration::ZERO` and busy-spinning the actor loop.
    pub fn poll_delay(&mut self, now: SmolInstant) -> Option<Duration> {
        self.iface
            .poll_delay(now, &self.sockets)
            .map(Duration::from)
    }

    /// Test/diagnostic accessor for the gate counters.
    pub fn stats(&self) -> &DropStats {
        &self.stats
    }

    /// Mutable statistics access for the wire side's own drop
    /// accounting (`outbox_dropped` is written by the transport's
    /// egress path, not the socket scan).
    pub fn stats_mut(&mut self) -> &mut DropStats {
        &mut self.stats
    }
}

/// `ProxyPacketConn` shim for a smoltcp UDP socket. `write_packet` enqueues
/// a datagram for the actor after policy / family pre-checks;
/// `read_packet` drains the actor's recv channel.
pub struct UdpPacketConn {
    pub label: &'static str,
    pub local: SocketAddr,
    pub rx: tokio::sync::Mutex<mpsc::Receiver<(Bytes, SocketAddr)>>,
    pub tx: mpsc::Sender<UdpIo>,
    pub wake: Arc<tokio::sync::Notify>,
    pub closed: Arc<AtomicBool>,
    pub allowed: Arc<Vec<ipnet::IpNet>>,
    pub has_v4: bool,
    pub has_v6: bool,
    /// Per-packet payload ceilings by family (MASQUE spec §6); `None`
    /// skips the check — the WG shape.
    pub max_payload_v4: Option<usize>,
    pub max_payload_v6: Option<usize>,
    /// MASQUE-only close semantics: a writer released from a full queue
    /// after actor-visible close must not report success for a datagram
    /// the same reap can drop. WG's best-effort close keeps the queued
    /// admission result instead.
    pub close_reaps: bool,
}

#[async_trait::async_trait]
impl ProxyPacketConn for UdpPacketConn {
    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let mut rx = self.rx.lock().await;
        match rx.recv().await {
            Some((data, addr)) => {
                // Nudge the actor: popping frees channel room it may have a
                // stalled write drain waiting on.
                self.wake.notify_one();
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok((n, addr))
            }
            None => Err(MeowError::Proxy(format!(
                "{} udp: session closed",
                self.label
            ))),
        }
    }

    async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> Result<usize> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(MeowError::Proxy(format!(
                "{} udp: session closed",
                self.label
            )));
        }
        let ip = addr.ip().to_canonical();
        let canonical_addr = SocketAddr::new(ip, addr.port());
        let family_ok = match ip {
            IpAddr::V4(_) => self.has_v4,
            IpAddr::V6(_) => self.has_v6,
        };
        if !family_ok {
            return Err(MeowError::NotSupported(format!(
                "{} udp: no {} tunnel address configured",
                self.label,
                if ip.is_ipv4() { "IPv4" } else { "IPv6" }
            )));
        }
        if !self.allowed.iter().any(|net| net.contains(&ip)) {
            return Err(MeowError::Proxy(format!(
                "{} udp: {ip} outside allowed-ips",
                self.label
            )));
        }
        // Oversize for this family's frozen path budget: fail the single
        // datagram before it copies into the queue. `InvalidInput` is
        // per-packet — the tunnel relay keeps the NAT entry, so legal
        // packets behind it still use this healthy association.
        let cap = match ip {
            IpAddr::V4(_) => self.max_payload_v4,
            IpAddr::V6(_) => self.max_payload_v6,
        };
        if cap.is_some_and(|cap| buf.len() > cap) {
            return Err(MeowError::Io(meow_common::per_packet_payload_budget_error(
                self.label,
            )));
        }
        let len = buf.len();
        self.tx
            .send(UdpIo::SendTo {
                data: Bytes::copy_from_slice(buf),
                addr: canonical_addr,
            })
            .await
            .map_err(|_| MeowError::Proxy(format!("{} udp: session closed", self.label)))?;
        // A writer that passed the first check and then parked on a full
        // channel can be released by the drain that precedes the close
        // reap. Re-check after the wait: that admitted writer reports the
        // close instead of success for a datagram the reap may drop.
        if self.close_reaps && self.closed.load(Ordering::Relaxed) {
            return Err(MeowError::Proxy(format!(
                "{} udp: session closed",
                self.label
            )));
        }
        self.wake.notify_one();
        Ok(len)
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.local)
    }

    fn close(&self) -> Result<()> {
        if !self.closed.swap(true, Ordering::Relaxed) {
            let _ = self.tx.try_send(UdpIo::Close);
            self.wake.notify_one();
        }
        Ok(())
    }
}

impl Drop for UdpPacketConn {
    fn drop(&mut self) {
        // Do NOT set `self.closed` here: dropping `self.tx` signals orderly
        // `Disconnected` AFTER already-queued `SendTo` datagrams drain and
        // flush through `poll_stack()`. Only explicit `close()` sets
        // `self.closed` for immediate full-queue abort/reclaim.
        self.wake.notify_one();
    }
}

/// Payload byte length of a [`StreamEvent`] (`0` for `Closed`).
#[inline]
#[must_use]
pub fn stream_event_len(ev: &StreamEvent) -> usize {
    match ev {
        StreamEvent::Data(b) => b.len(),
        StreamEvent::Closed => 0,
    }
}

/// Pull up to [`TCP_READ_CHUNK`] contiguous in-order bytes from `socket`,
/// coalescing across a `smoltcp` ring-buffer wrap in one allocation so a single
/// `read_tx` slot carries the full available slab instead of splitting into a
/// short tail slice plus wrapped head slice.
pub fn recv_coalesced_tcp_chunk(socket: &mut tcp::Socket<'_>) -> Option<Bytes> {
    let target = socket.recv_queue().min(TCP_READ_CHUNK);
    if target == 0 {
        return None;
    }
    let first = socket
        .recv(|data| {
            let n = data.len().min(target);
            if n == target {
                // STRUCTURAL COPY (perf-7 memcpy #6): smoltcp's `recv` closure
                // yields a borrowed slice into the socket ring buffer.
                (n, Ok(Bytes::copy_from_slice(&data[..n])))
            } else {
                let mut buf = BytesMut::with_capacity(target);
                buf.extend_from_slice(&data[..n]);
                (n, Err(buf))
            }
        })
        .ok()?;
    match first {
        Ok(bytes) => Some(bytes),
        Err(mut buf) => {
            while buf.len() < target && socket.can_recv() {
                let rem = target - buf.len();
                let pulled = socket
                    .recv(|data| {
                        let n = data.len().min(rem);
                        buf.extend_from_slice(&data[..n]);
                        (n, n)
                    })
                    .unwrap_or(0);
                if pulled == 0 {
                    break;
                }
            }
            if buf.is_empty() {
                None
            } else {
                Some(buf.freeze())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ChannelDevice, TCP_SOCKET_BUF};
    use smoltcp::iface::{Config as IfaceConfig, Interface};
    use smoltcp::time::Instant as SmolInstant;
    use smoltcp::wire::HardwareAddress;
    use std::net::{Ipv4Addr, SocketAddr};

    fn test_stack(max_tcp: Option<usize>, max_udp: Option<usize>) -> OutboundStack {
        let mut device = ChannelDevice::new(1280);
        let mut cfg = IfaceConfig::new(HardwareAddress::Ip);
        cfg.random_seed = 0;
        let mut iface = Interface::new(cfg, &mut device, SmolInstant::now());
        iface.update_ip_addrs(|a| {
            a.push(smoltcp::wire::IpCidr::new(
                smoltcp::wire::IpAddress::v4(10, 0, 0, 2),
                32,
            ))
            .unwrap();
        });
        OutboundStack::new(
            iface,
            OutboundConfig {
                label: "test",
                name: "t".into(),
                tcp_socket_buf: 4096,
                tcp_tx_socket_buf: None,
                inner_mtu: 1280,
                src_v4: Some(smoltcp::wire::IpAddress::v4(10, 0, 0, 2)),
                src_v6: None,
                max_tcp,
                max_udp,
                udp_max_payload_v4: None,
                udp_max_payload_v6: None,
                udp_close_reaps: true,
            },
        )
    }

    fn noop_heartbeat() -> impl FnMut(&mut ChannelDevice) {
        |_| {}
    }

    /// TCP socket capacity exhaustion is a *local* resource error, not a
    /// member-health failure — a group must not dead-mark a healthy node
    /// whose in-flight load simply hit the session bound.
    #[test]
    fn tcp_capacity_exhaustion_is_local_resource_error() {
        let mut stack = test_stack(Some(1), None);
        let remote: SocketAddr = "203.0.113.7:443".parse().unwrap();
        for i in 0..2 {
            let (reply, rx) = oneshot::channel();
            stack.dial_tcp(remote, format!("t{i}"), reply);
            if i == 0 {
                // The first dial occupies the single slot.
                assert_eq!(stack.tcp.len(), 1);
                drop(rx);
            } else {
                let Err(err) = rx.blocking_recv().expect("reply") else {
                    panic!("second dial must fail at capacity")
                };
                assert!(
                    err.is_local_resource_error(),
                    "capacity error must classify local-resource, got {err:?}"
                );
            }
        }
    }

    /// UDP socket capacity exhaustion classifies the same way.
    #[test]
    fn udp_capacity_exhaustion_is_local_resource_error() {
        let mut stack = test_stack(None, Some(0));
        let allowed: Arc<Vec<ipnet::IpNet>> = Arc::new(vec!["0.0.0.0/0".parse().unwrap()]);
        let (reply, rx) = oneshot::channel();
        stack.udp_bind(allowed, true, false, reply);
        let Err(err) = rx.blocking_recv().expect("reply") else {
            panic!("bind must fail at capacity")
        };
        assert!(
            err.is_local_resource_error(),
            "capacity error must classify local-resource, got {err:?}"
        );
    }

    /// A full write queue must not swallow `close()`: the close bit is
    /// actor-visible independent of the queue, so the socket is reaped,
    /// its port freed, and the reader/writer unblock even though the
    /// conn object is still held.
    #[tokio::test(flavor = "current_thread")]
    async fn udp_close_reaps_with_full_write_queue() {
        let mut stack = test_stack(None, None);
        let mut device = ChannelDevice::new(1280);
        let allowed: Arc<Vec<ipnet::IpNet>> = Arc::new(vec!["0.0.0.0/0".parse().unwrap()]);
        let (reply, rx) = oneshot::channel();
        stack.udp_bind(allowed, true, false, reply);
        let conn = Arc::new(rx.await.expect("reply").expect("bind succeeds"));
        let local = conn.local_addr().unwrap();
        let target: SocketAddr = "203.0.113.7:53".parse().unwrap();

        // Saturate the conn→actor write channel: the smoltcp socket
        // never drains it here, so UDP_WRITE_QUEUE items pile up and a
        // queued Close marker would never even enqueue.
        for _ in 0..UDP_WRITE_QUEUE {
            conn.write_packet(b"ab", &target).await.expect("write");
        }
        let writer_conn = Arc::clone(&conn);
        let writer = tokio::spawn(async move { writer_conn.write_packet(b"ab", &target).await });
        tokio::task::yield_now().await;
        assert!(!writer.is_finished(), "the extra writer must be parked");

        // Close with the conn still held — reads and writes must
        // unblock, and the service pass must reap the socket.
        conn.close().expect("close");
        let err = conn
            .write_packet(b"ab", &target)
            .await
            .expect_err("write after close");
        assert!(
            matches!(err, MeowError::Proxy(_)),
            "write after close errors, got {err:?}"
        );

        let mut hb = noop_heartbeat();
        stack.service_sockets(&mut device, Duration::from_secs(30), &mut 0usize, &mut hb);
        assert!(stack.udp.is_empty(), "closed socket must be reaped");
        assert!(
            !stack.used_ports.contains(&local.port()),
            "the port must return to the pool"
        );

        // The reader unblocks with a closed error rather than hanging.
        let mut buf = [0u8; 16];
        let err = conn
            .read_packet(&mut buf)
            .await
            .expect_err("read after reap");
        assert!(
            matches!(err, MeowError::Proxy(_)),
            "read after reap errors, got {err:?}"
        );
        let parked_write = tokio::time::timeout(Duration::from_secs(2), writer)
            .await
            .expect("parked writer must unblock")
            .expect("writer task joins");
        assert!(
            parked_write.is_err(),
            "a writer suspended across close must report closure, not success"
        );
    }

    /// Without close the same saturated queue keeps the socket alive —
    /// pinning that the bit, not the drain, drove the reclamation above.
    #[tokio::test(flavor = "current_thread")]
    async fn udp_socket_survives_saturated_queue_without_close() {
        let mut stack = test_stack(None, None);
        let mut device = ChannelDevice::new(1280);
        let allowed: Arc<Vec<ipnet::IpNet>> = Arc::new(vec!["0.0.0.0/0".parse().unwrap()]);
        let (reply, rx) = oneshot::channel();
        stack.udp_bind(allowed, true, false, reply);
        let conn = rx.await.expect("reply").expect("bind succeeds");
        let target: SocketAddr = "203.0.113.7:53".parse().unwrap();
        for _ in 0..UDP_WRITE_QUEUE {
            conn.write_packet(b"ab", &target).await.expect("write");
        }
        let mut hb = noop_heartbeat();
        stack.service_sockets(&mut device, Duration::from_secs(30), &mut 0usize, &mut hb);
        assert_eq!(stack.udp.len(), 1, "live conn must keep its socket");
        conn.close().ok();
    }

    /// The per-family UDP payload caps reject oversize datagrams before
    /// they enqueue — a single-packet `InvalidInput` that must not cost
    /// the association — while legal datagrams still pass.
    #[tokio::test(flavor = "current_thread")]
    async fn udp_write_payload_cap_is_per_packet_invalid_input() {
        let mut device = ChannelDevice::new(1280);
        let mut cfg = IfaceConfig::new(HardwareAddress::Ip);
        cfg.random_seed = 0;
        let mut iface = Interface::new(cfg, &mut device, SmolInstant::now());
        iface.update_ip_addrs(|a| {
            a.push(smoltcp::wire::IpCidr::new(
                smoltcp::wire::IpAddress::v4(10, 0, 0, 2),
                32,
            ))
            .unwrap();
        });
        let mut stack = OutboundStack::new(
            iface,
            OutboundConfig {
                label: "test",
                name: "t".into(),
                tcp_socket_buf: 4096,
                tcp_tx_socket_buf: None,
                inner_mtu: 1280,
                src_v4: Some(smoltcp::wire::IpAddress::v4(10, 0, 0, 2)),
                src_v6: None,
                max_tcp: None,
                max_udp: None,
                udp_max_payload_v4: Some(1200),
                udp_max_payload_v6: None,
                udp_close_reaps: true,
            },
        );
        let _ = &mut stack;
        let allowed: Arc<Vec<ipnet::IpNet>> = Arc::new(vec!["0.0.0.0/0".parse().unwrap()]);
        let (reply, rx) = oneshot::channel();
        stack.udp_bind(allowed, true, false, reply);
        let conn = rx.await.expect("reply").expect("bind succeeds");
        let target: SocketAddr = "203.0.113.7:53".parse().unwrap();

        let big = vec![0u8; 1201];
        let err = conn
            .write_packet(&big, &target)
            .await
            .expect_err("oversize must fail before enqueue");
        let MeowError::Io(e) = err else {
            panic!("oversize must be an io error, got {err:?}");
        };
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);

        // A legal datagram still writes — the association is intact.
        let n = conn
            .write_packet(&vec![0u8; 1200], &target)
            .await
            .expect("legal write");
        assert_eq!(n, 1200);
        conn.close().ok();
    }

    /// v6 targets draw the v6 cap, and a v4 cap never leaks across.
    #[tokio::test(flavor = "current_thread")]
    async fn udp_write_payload_cap_is_family_scoped() {
        let mut device = ChannelDevice::new(1280);
        let mut cfg = IfaceConfig::new(HardwareAddress::Ip);
        cfg.random_seed = 0;
        let iface = Interface::new(cfg, &mut device, SmolInstant::now());
        let mut stack = OutboundStack::new(
            iface,
            OutboundConfig {
                label: "test",
                name: "t".into(),
                tcp_socket_buf: 4096,
                tcp_tx_socket_buf: None,
                inner_mtu: 1280,
                src_v4: Some(smoltcp::wire::IpAddress::v4(10, 0, 0, 2)),
                src_v6: Some("2001:db8::2".parse().unwrap()),
                max_tcp: None,
                max_udp: None,
                udp_max_payload_v4: Some(100),
                udp_max_payload_v6: Some(40),
                udp_close_reaps: true,
            },
        );
        let _ = &mut stack;
        let allowed: Arc<Vec<ipnet::IpNet>> =
            Arc::new(vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()]);
        let (reply, rx) = oneshot::channel();
        stack.udp_bind(allowed, true, true, reply);
        let conn = rx.await.expect("reply").expect("bind succeeds");
        let v4: SocketAddr = "203.0.113.7:53".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::7]:53".parse().unwrap();

        // 41–100 bytes: legal on v4, oversize on v6.
        let mid = vec![0u8; 60];
        conn.write_packet(&mid, &v4).await.expect("v4 legal");
        let err = conn.write_packet(&mid, &v6).await.expect_err("v6 oversize");
        assert!(
            matches!(&err, MeowError::Io(e) if e.kind() == std::io::ErrorKind::InvalidInput),
            "v6 oversize must be InvalidInput io, got {err:?}"
        );
        conn.close().ok();
    }

    /// The WG shape: no payload caps configured means no oversize check
    /// fires — WG transports keep their historical pass-through.
    #[tokio::test(flavor = "current_thread")]
    async fn udp_write_without_caps_passes_oversize() {
        let mut stack = test_stack(None, None);
        let _ = &mut stack;
        let allowed: Arc<Vec<ipnet::IpNet>> = Arc::new(vec!["0.0.0.0/0".parse().unwrap()]);
        let (reply, rx) = oneshot::channel();
        stack.udp_bind(allowed, true, false, reply);
        let conn = rx.await.expect("reply").expect("bind succeeds");
        let target: SocketAddr = "203.0.113.7:53".parse().unwrap();
        let big = vec![0u8; 2048];
        let n = conn
            .write_packet(&big, &target)
            .await
            .expect("uncapped write");
        assert_eq!(n, 2048);
        conn.close().ok();
    }

    /// Dialing TCP sockets accounts buffer bytes under `tcp_buf_budget`,
    /// tapering under burst load and reclaiming to zero when sockets close.
    #[test]
    fn tcp_buf_budget_accounts_dials_and_reclaims_on_close() {
        let mut device = ChannelDevice::new(1280);
        let mut iface = Interface::new(
            smoltcp::iface::Config::new(smoltcp::wire::HardwareAddress::Ip),
            &mut device,
            SmolInstant::ZERO,
        );
        iface.update_ip_addrs(|a| {
            a.push(smoltcp::wire::IpCidr::new(
                smoltcp::wire::IpAddress::v4(10, 0, 0, 2),
                32,
            ))
            .unwrap();
        });
        let mut stack = OutboundStack::new(
            iface,
            OutboundConfig {
                label: "wireguard",
                name: "test".into(),
                tcp_socket_buf: TCP_SOCKET_BUF,
                tcp_tx_socket_buf: None,
                inner_mtu: 1280,
                src_v4: Some(smoltcp::wire::IpAddress::v4(10, 0, 0, 2)),
                src_v6: None,
                max_tcp: None,
                max_udp: None,
                udp_max_payload_v4: None,
                udp_max_payload_v6: None,
                udp_close_reaps: false,
            },
        );
        let remote: SocketAddr = "203.0.113.10:443".parse().unwrap();
        let mut replies = Vec::new();
        for _ in 0..16 {
            let (tx, rx) = oneshot::channel();
            stack.dial_tcp(remote, "remote".into(), tx);
            replies.push(rx);
        }
        assert_eq!(stack.tcp.len(), 16);
        let peak = stack.tcp_buf_budget.live_bytes();
        assert!(
            peak < 16 * 2 * TCP_SOCKET_BUF,
            "16 concurrent dials should taper below naive 128 MiB, got {peak}"
        );
        assert!(peak > 0);
        // Abort every socket, run poll_stack so smoltcp transmits RSTs and
        // clears tuples, then let service_tcp_sockets reap them.
        for &h in &stack.tcp.keys().copied().collect::<Vec<_>>() {
            stack.sockets.get_mut::<tcp::Socket>(h).abort();
        }
        let mut service_bytes = 0usize;
        stack.service_sockets(
            &mut device,
            Duration::from_secs(10),
            &mut service_bytes,
            &mut |_| {},
        );
        // Aborted sockets stay alive for one poll so smoltcp can emit RSTs.
        stack.poll_stack(&mut device, SmolInstant::ZERO, &mut |_| {});
        stack.service_sockets(
            &mut device,
            Duration::from_secs(10),
            &mut service_bytes,
            &mut |_| {},
        );
        assert!(stack.tcp.is_empty());
        assert_eq!(stack.tcp_buf_budget.live_bytes(), 0);
        assert!(stack.tcp_bufs.is_empty());
        drop(replies);
    }

    #[test]
    fn udp_bind_uses_ipv6_local_addr_on_v6_only_tunnel() {
        let mut device = ChannelDevice::new(1280);
        let v6 = smoltcp::wire::IpAddress::v6(0xfd00, 0, 0, 0, 0, 0, 0, 2);
        let mut iface = Interface::new(
            smoltcp::iface::Config::new(smoltcp::wire::HardwareAddress::Ip),
            &mut device,
            SmolInstant::ZERO,
        );
        iface.update_ip_addrs(|a| {
            a.push(smoltcp::wire::IpCidr::new(v6, 128)).unwrap();
        });
        let mut stack = OutboundStack::new(
            iface,
            OutboundConfig {
                label: "wireguard",
                name: "v6".into(),
                tcp_socket_buf: crate::TCP_SOCKET_BUF_MIN,
                tcp_tx_socket_buf: None,
                inner_mtu: 1280,
                src_v4: None,
                src_v6: Some(v6),
                max_tcp: None,
                max_udp: None,
                udp_max_payload_v4: None,
                udp_max_payload_v6: None,
                udp_close_reaps: true,
            },
        );
        let (tx, rx) = oneshot::channel();
        stack.udp_bind(Arc::new(vec!["::/0".parse().unwrap()]), false, true, tx);
        let conn = rx.blocking_recv().unwrap().unwrap();
        assert!(conn.local_addr().unwrap().is_ipv6());
    }

    #[test]
    fn udp_close_flushes_queued_datagram_before_reap() {
        let mut device = ChannelDevice::new(1420);
        let v4 = smoltcp::wire::IpAddress::v4(10, 0, 0, 2);
        let mut iface = Interface::new(
            smoltcp::iface::Config::new(smoltcp::wire::HardwareAddress::Ip),
            &mut device,
            SmolInstant::ZERO,
        );
        iface.update_ip_addrs(|a| {
            a.push(smoltcp::wire::IpCidr::new(v4, 32)).unwrap();
        });
        iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Addr::new(10, 0, 0, 2))
            .unwrap();
        let mut stack = OutboundStack::new(
            iface,
            OutboundConfig {
                label: "wireguard",
                name: "udp-flush".into(),
                tcp_socket_buf: crate::TCP_SOCKET_BUF_MIN,
                tcp_tx_socket_buf: None,
                inner_mtu: 1356,
                src_v4: Some(v4),
                src_v6: None,
                max_tcp: None,
                max_udp: None,
                udp_max_payload_v4: None,
                udp_max_payload_v6: None,
                udp_close_reaps: true,
            },
        );
        let (tx, rx) = oneshot::channel();
        stack.udp_bind(
            Arc::new(vec!["0.0.0.0/0".parse().unwrap()]),
            true,
            false,
            tx,
        );
        let conn = rx.blocking_recv().unwrap().unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            conn.write_packet(b"final-dgram", &"1.1.1.1:53".parse().unwrap())
                .await
                .unwrap();
        });
        drop(conn);

        let mut service_bytes = 0usize;
        stack.service_sockets(
            &mut device,
            Duration::from_secs(10),
            &mut service_bytes,
            &mut |_| {},
        );
        // Socket stays alive one poll so `final-dgram` is actually emitted.
        assert_eq!(stack.udp.len(), 1);
        stack.poll_stack(&mut device, SmolInstant::ZERO, &mut |_| {});
        assert!(
            !device.tx_queue.is_empty(),
            "final datagram must reach device.tx_queue before socket reap"
        );
        stack.service_sockets(
            &mut device,
            Duration::from_secs(10),
            &mut service_bytes,
            &mut |_| {},
        );
        assert!(
            stack.udp.is_empty(),
            "socket must reap once send_queue drains"
        );
    }

    #[tokio::test]
    async fn time_wait_reaps_immediately_after_pending_read_drains() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut c_dev = ChannelDevice::new(1420);
        let c_ip = smoltcp::wire::IpAddress::v4(10, 0, 0, 2);
        let s_ip = smoltcp::wire::IpAddress::v4(10, 0, 0, 1);
        let mut c_iface = Interface::new(
            smoltcp::iface::Config::new(smoltcp::wire::HardwareAddress::Ip),
            &mut c_dev,
            SmolInstant::ZERO,
        );
        c_iface.update_ip_addrs(|a| a.push(smoltcp::wire::IpCidr::new(c_ip, 24)).unwrap());
        c_iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Addr::new(10, 0, 0, 1))
            .unwrap();
        let mut stack = OutboundStack::new(
            c_iface,
            OutboundConfig {
                label: "wireguard",
                name: "tw".into(),
                tcp_socket_buf: crate::TCP_SOCKET_BUF_MIN,
                tcp_tx_socket_buf: None,
                inner_mtu: 1356,
                src_v4: Some(c_ip),
                src_v6: None,
                max_tcp: None,
                max_udp: None,
                udp_max_payload_v4: None,
                udp_max_payload_v6: None,
                udp_close_reaps: true,
            },
        );

        let mut s_dev = ChannelDevice::new(1420);
        let mut s_iface = Interface::new(
            smoltcp::iface::Config::new(smoltcp::wire::HardwareAddress::Ip),
            &mut s_dev,
            SmolInstant::ZERO,
        );
        s_iface.update_ip_addrs(|a| a.push(smoltcp::wire::IpCidr::new(s_ip, 24)).unwrap());
        let mut s_sockets = SocketSet::new(vec![]);
        let mut s_sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        );
        s_sock.listen(80).unwrap();
        let s_h = s_sockets.add(s_sock);

        let pump_pair = |stack: &mut OutboundStack,
                         c_dev: &mut ChannelDevice,
                         s_iface: &mut Interface,
                         s_dev: &mut ChannelDevice,
                         s_sockets: &mut SocketSet<'_>| {
            let mut sb = 0usize;
            for _ in 0..8 {
                stack.service_sockets(c_dev, Duration::from_secs(10), &mut sb, &mut |_| {});
                stack.poll_stack(c_dev, SmolInstant::ZERO, &mut |_| {});
                while let Some(pkt) = c_dev.tx_queue.pop_front() {
                    s_dev.push_rx(Bytes::from(pkt));
                }
                s_dev.fill_rx_queue();
                s_iface.poll(SmolInstant::ZERO, s_dev, s_sockets);
                while let Some(pkt) = s_dev.tx_queue.pop_front() {
                    c_dev.push_rx(Bytes::from(pkt));
                }
            }
        };

        let (tx, rx) = oneshot::channel();
        stack.dial_tcp("10.0.0.1:80".parse().unwrap(), "srv".into(), tx);
        pump_pair(
            &mut stack,
            &mut c_dev,
            &mut s_iface,
            &mut s_dev,
            &mut s_sockets,
        );
        let mut conn = rx.await.unwrap().unwrap();
        let h = *stack.tcp.keys().next().expect("active flow");

        // Active close from client, then server sends tail bytes + FIN so
        // client enters TimeWait with a live `local_endpoint()`.
        conn.shutdown().await.unwrap();
        pump_pair(
            &mut stack,
            &mut c_dev,
            &mut s_iface,
            &mut s_dev,
            &mut s_sockets,
        );
        {
            let s = s_sockets.get_mut::<tcp::Socket>(s_h);
            s.send_slice(b"tail-bytes").unwrap();
            s.close();
        }
        // Saturate `pending_read` by parking an item in it and verifying
        // TimeWait stays alive until drained, then reaps immediately.
        stack
            .tcp
            .get_mut(&h)
            .unwrap()
            .pending_read
            .push_back(StreamEvent::Data(Bytes::from_static(b"buffered-")));
        pump_pair(
            &mut stack,
            &mut c_dev,
            &mut s_iface,
            &mut s_dev,
            &mut s_sockets,
        );
        assert!(
            stack.tcp.is_empty(),
            "once pending_read drains into the channel, TimeWait must reap immediately instead of waiting 60s"
        );
        let mut out = Vec::new();
        conn.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"buffered-tail-bytes");
    }

    #[test]
    fn poll_delay_preserves_sub_millisecond_ack_delay_without_zero_truncation() {
        let mut c_dev = ChannelDevice::new(1420);
        let c_ip = smoltcp::wire::IpAddress::v4(10, 0, 0, 2);
        let s_ip = smoltcp::wire::IpAddress::v4(10, 0, 0, 1);
        let mut c_iface = Interface::new(
            smoltcp::iface::Config::new(smoltcp::wire::HardwareAddress::Ip),
            &mut c_dev,
            SmolInstant::ZERO,
        );
        c_iface.update_ip_addrs(|a| a.push(smoltcp::wire::IpCidr::new(c_ip, 24)).unwrap());
        c_iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Addr::new(10, 0, 0, 1))
            .unwrap();
        let mut stack = OutboundStack::new(
            c_iface,
            OutboundConfig {
                label: "tailscale",
                name: "subms".into(),
                tcp_socket_buf: crate::TCP_SOCKET_BUF_MIN,
                tcp_tx_socket_buf: None,
                inner_mtu: 1356,
                src_v4: Some(c_ip),
                src_v6: None,
                max_tcp: None,
                max_udp: None,
                udp_max_payload_v4: None,
                udp_max_payload_v6: None,
                udp_close_reaps: true,
            },
        );

        let mut s_dev = ChannelDevice::new(1420);
        let mut s_iface = Interface::new(
            smoltcp::iface::Config::new(smoltcp::wire::HardwareAddress::Ip),
            &mut s_dev,
            SmolInstant::ZERO,
        );
        s_iface.update_ip_addrs(|a| a.push(smoltcp::wire::IpCidr::new(s_ip, 24)).unwrap());
        let mut s_sockets = SocketSet::new(vec![]);
        let mut s_sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        );
        s_sock.listen(80).unwrap();
        let s_h = s_sockets.add(s_sock);

        let (tx, _rx) = oneshot::channel();
        stack.dial_tcp("10.0.0.1:80".parse().unwrap(), "srv".into(), tx);
        let mut sb = 0usize;
        for _ in 0..6 {
            stack.service_sockets(&mut c_dev, Duration::from_secs(10), &mut sb, &mut |_| {});
            stack.poll_stack(&mut c_dev, SmolInstant::ZERO, &mut |_| {});
            while let Some(pkt) = c_dev.tx_queue.pop_front() {
                s_dev.push_rx(Bytes::from(pkt));
            }
            s_dev.fill_rx_queue();
            s_iface.poll(SmolInstant::ZERO, &mut s_dev, &mut s_sockets);
            while let Some(pkt) = s_dev.tx_queue.pop_front() {
                c_dev.push_rx(Bytes::from(pkt));
            }
        }

        // Deliver one payload segment to trigger smoltcp's 1 ms delayed-ACK timer,
        // then query `poll_delay` 400 µs later (600 µs remaining < 1 ms).
        s_sockets
            .get_mut::<tcp::Socket>(s_h)
            .send_slice(b"one-seg")
            .unwrap();
        s_iface.poll(SmolInstant::from_micros(100), &mut s_dev, &mut s_sockets);
        while let Some(pkt) = s_dev.tx_queue.pop_front() {
            c_dev.push_rx(Bytes::from(pkt));
        }
        stack.poll_stack(&mut c_dev, SmolInstant::from_micros(100), &mut |_| {});

        let rem = stack
            .poll_delay(SmolInstant::from_micros(500))
            .expect("1 ms delayed-ACK timer active");
        assert_eq!(rem, Duration::from_micros(600));
    }

    #[tokio::test]
    async fn pump_tcp_rx_coalesces_wrapped_ring_and_backpressured_chunks_before_eof() {
        use tokio::io::AsyncReadExt;

        let c_ip = IpAddress::v4(10, 0, 0, 2);
        let s_ip = IpAddress::v4(10, 0, 0, 1);
        let mut c_dev = ChannelDevice::new(1420);
        let mut c_iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut c_dev,
            SmolInstant::ZERO,
        );
        c_iface.update_ip_addrs(|a| a.push(smoltcp::wire::IpCidr::new(c_ip, 24)).unwrap());
        let mut stack = OutboundStack::new(
            c_iface,
            OutboundConfig {
                label: "tailscale",
                name: "rx-coalesce".into(),
                tcp_socket_buf: 512 * 1024,
                tcp_tx_socket_buf: Some(256 * 1024),
                inner_mtu: 1356,
                src_v4: Some(c_ip),
                src_v6: None,
                max_tcp: None,
                max_udp: None,
                udp_max_payload_v4: None,
                udp_max_payload_v6: None,
                udp_close_reaps: true,
            },
        );

        let mut s_dev = ChannelDevice::new(1420);
        let mut s_iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut s_dev,
            SmolInstant::ZERO,
        );
        s_iface.update_ip_addrs(|a| a.push(smoltcp::wire::IpCidr::new(s_ip, 24)).unwrap());
        let mut s_sockets = SocketSet::new(vec![]);
        let mut s_sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 512 * 1024]),
            tcp::SocketBuffer::new(vec![0u8; 512 * 1024]),
        );
        s_sock.listen(80).unwrap();
        let s_h = s_sockets.add(s_sock);

        let (tx, rx) = oneshot::channel();
        stack.dial_tcp("10.0.0.1:80".parse().unwrap(), "srv".into(), tx);
        let mut sb = 0usize;
        let mut t_us = 0i64;
        for _ in 0..6 {
            stack.service_sockets(&mut c_dev, Duration::from_secs(10), &mut sb, &mut |_| {});
            stack.poll_stack(&mut c_dev, SmolInstant::from_micros(t_us), &mut |_| {});
            while let Some(pkt) = c_dev.tx_queue.pop_front() {
                s_dev.push_rx(Bytes::from(pkt));
            }
            s_dev.fill_rx_queue();
            s_iface.poll(SmolInstant::from_micros(t_us), &mut s_dev, &mut s_sockets);
            while let Some(pkt) = s_dev.tx_queue.pop_front() {
                c_dev.push_rx(Bytes::from(pkt));
            }
            t_us += 100;
        }
        let mut conn = rx.await.unwrap().unwrap();
        let (&c_h, _) = stack.tcp.iter().next().unwrap();

        // Push 200 small 1,240 B writes one pass at a time without reading from
        // `conn` so all 64 `read_tx` slots fill up, then feed another ~168 KiB
        // across the ring wrap to exercise backpressure coalescing.
        let mut expected = Vec::new();
        for i in 0..200u32 {
            let mut seg = vec![0u8; 1240];
            for (j, b) in seg.iter_mut().enumerate() {
                *b = ((i as usize * 31 + j * 17) & 0xff) as u8;
            }
            let sent = s_sockets
                .get_mut::<tcp::Socket>(s_h)
                .send_slice(&seg)
                .unwrap();
            assert_eq!(sent, seg.len());
            expected.extend_from_slice(&seg);
            t_us += 200;
            s_iface.poll(SmolInstant::from_micros(t_us), &mut s_dev, &mut s_sockets);
            while let Some(pkt) = s_dev.tx_queue.pop_front() {
                c_dev.push_rx(Bytes::from(pkt));
            }
            let _ = stack.drain_tcp_rx();
            stack.poll_stack(&mut c_dev, SmolInstant::from_micros(t_us), &mut |_| {});
            stack.service_sockets(&mut c_dev, Duration::from_secs(10), &mut sb, &mut |_| {});
            stack.poll_stack(&mut c_dev, SmolInstant::from_micros(t_us), &mut |_| {});
            while let Some(pkt) = c_dev.tx_queue.pop_front() {
                s_dev.push_rx(Bytes::from(pkt));
            }
            s_dev.fill_rx_queue();
            s_iface.poll(SmolInstant::from_micros(t_us), &mut s_dev, &mut s_sockets);
            while let Some(pkt) = s_dev.tx_queue.pop_front() {
                c_dev.push_rx(Bytes::from(pkt));
            }
        }

        // Even with all 64 `read_tx` slots full, the backpressure coalescer
        // kept `smoltcp`'s RX ring completely empty and coalesced the excess
        // 1,240 B segments into full 64 KiB `pending_read` slabs.
        assert_eq!(stack.tcp_socket(c_h).recv_queue(), 0);
        let st = stack.tcp.get(&c_h).unwrap();
        assert_eq!(st.read_tx.capacity(), 0);
        assert!(st.has_pending_read());
        for ev in &st.pending_read {
            assert_eq!(stream_event_len(ev), TCP_READ_CHUNK);
        }
        assert!(!stack.has_ready_tcp_rx());

        // Close server (`FIN`), then drain `conn` while pumping `stack`.
        s_sockets.get_mut::<tcp::Socket>(s_h).close();
        let mut received = Vec::with_capacity(expected.len());
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            t_us += 200;
            s_iface.poll(SmolInstant::from_micros(t_us), &mut s_dev, &mut s_sockets);
            while let Some(pkt) = s_dev.tx_queue.pop_front() {
                c_dev.push_rx(Bytes::from(pkt));
            }
            let _ = stack.drain_tcp_rx();
            stack.poll_stack(&mut c_dev, SmolInstant::from_micros(t_us), &mut |_| {});
            stack.service_sockets(&mut c_dev, Duration::from_secs(10), &mut sb, &mut |_| {});
            stack.poll_stack(&mut c_dev, SmolInstant::from_micros(t_us), &mut |_| {});
            while let Some(pkt) = c_dev.tx_queue.pop_front() {
                s_dev.push_rx(Bytes::from(pkt));
            }
            s_dev.fill_rx_queue();

            match tokio::time::timeout(Duration::from_millis(5), conn.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => received.extend_from_slice(&buf[..n]),
                Ok(Err(e)) => panic!("unexpected read error: {e}"),
                Err(_) => {}
            }
        }
        assert_eq!(received.len(), expected.len());
        assert_eq!(received, expected);
        assert_eq!(
            stack
                .tcp
                .get(&c_h)
                .map_or(0, |s| s.pending_read_buf.capacity()),
            0
        );
    }

    /// silence unused-import warnings for helpers used across tests
    #[test]
    fn helpers_compile() {
        let _ = Ipv4Addr::LOCALHOST;
        let _ = TCP_SOCKET_BUF;
    }
}
