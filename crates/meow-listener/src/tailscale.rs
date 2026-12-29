//! Tailscale userspace inbound listener (`listeners: - type: tailscale` or
//! `proxies: - type: tailscale` with `inbound: true`).
//!
//! Attaches to an active `TailscaleNode` through
//! [`TailscaleControlHandle::attach_inbound`], receiving decrypted,
//! `PacketFilter`-admitted inner IPv4/IPv6 packets from tailnet peers and
//! sending inner reply packets back over the node's LPM WireGuard router.
//!
//! Inner TCP flows terminate in a single-threaded AnyIP `smoltcp` stack with a
//! lazy 64-entry listen pool, demand-paged `SparseSocketBuf` buffers, and
//! ACK-clocked [`TcpTxPacer`] window growth, then pass through
//! `sniff_first_payload` and [`meow_tunnel::tcp::route_inbound_tcp_conn`]
//! (unlocking Phase-2 dual-task zero-copy `WriteBytes` split relay). Inner UDP
//! datagrams dispatch to a
//! per-flow `(peer_identity, inner_src, inner_dst)` table backed by
//! `TunnelInner::dial_udp_routed`, wrapping downstream replies into
//! checksummed IPv4/IPv6 UDP packets. Every routed flow stamps
//! `ConnType::Tailscale` and `in_user = Some(peer_identity)`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes, BytesMut};
use meow_common::{
    ConnType, InboundRouteOverride, Metadata, Network, TailscaleControlHandle,
    TailscaleInboundBridge, TailscaleInboundPacket,
};
use meow_tunnel::{MatchedRule, PreHandleVerdict, ResolvedTarget, Tunnel, TunnelInner, UsingProxy};
use meow_wgstack::outbound::{
    recv_coalesced_tcp_chunk, stream_event_len, TCP_PENDING_READ_MAX_BYTES,
};
use meow_wgstack::{
    alloc_tcp_buffers_pair, ChannelDevice, HighResTimer, SparseSocketBuf, StreamEvent,
    TcpBufBudget, TcpIo, TcpTxPacer, TcpTxPacerConfig, WgStream, POLL_BURST, POLL_TX_BYTES_BUDGET,
    TCP_READ_QUEUE, TCP_SOCKET_BUF, TCP_WRITE_QUEUE, TX_DRAIN_BUDGET, WG_TIMER_INTERVAL,
    WIRE_DRAIN_BUDGET,
};
use smol_str::SmolStr;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp::{self, Socket as SmolTcpSocket};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpCidr, IpEndpoint, IpListenEndpoint};
use tokio::sync::{mpsc, oneshot, watch, Notify};
use tokio::time::{sleep_until, Instant as TokioInstant};
use tracing::{debug, info, warn};

use crate::sniffer::SnifferRuntime;
use crate::stream_sniff::sniff_first_payload;

const LISTEN_POOL_CAP: usize = 64;
const INBOUND_TCP_RX_CAP: usize = 2 * 1024 * 1024;
const INBOUND_TCP_TX_CAP: usize = 1024 * 1024;
const INBOUND_RX_ROUNDS: usize = 4;
const TCP_PACED_OUT_PREFETCH: usize = 4;
const TCP_READ_CHUNK: usize = 65536;
const TCP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const TCP_ORPHAN_GRACE: Duration = Duration::from_secs(10);
const RX_HOLD_CAP_PACKETS: usize = 4096;
const RX_HOLD_CAP_BYTES: usize = 8 * 1024 * 1024;
const OUTBOX_CAP: usize = 4096;
const UDP_FLOW_QUEUE: usize = 64;
const UDP_DATAGRAM_BUF: usize = 64 * 1024;

type InnerTuple = (IpAddr, u16, IpAddr, u16);

/// Configuration parameters for [`TailscaleListener`].
#[derive(Debug, Clone)]
pub struct TailscaleListenerSpec {
    /// Inner tunnel IP MTU (typically 1280 for Tailscale). Floors at 576.
    pub mtu: u16,
    /// When `false`, inner UDP datagrams are silently dropped.
    pub udp: bool,
    /// Per-flow idle eviction timeout for inner UDP sessions.
    pub udp_timeout: Duration,
}

impl Default for TailscaleListenerSpec {
    fn default() -> Self {
        Self {
            mtu: 1280,
            udp: true,
            udp_timeout: Duration::from_secs(300),
        }
    }
}

/// Userspace Tailscale inbound listener attached to one [`TailscaleControlHandle`].
pub struct TailscaleListener {
    tunnel: Tunnel,
    handle: Arc<dyn TailscaleControlHandle>,
    cfg: TailscaleListenerSpec,
    name: String,
    max_connections: usize,
    sniffer: Option<Arc<SnifferRuntime>>,
    route_override: Option<Arc<InboundRouteOverride>>,
}

impl TailscaleListener {
    #[must_use]
    pub fn new(
        tunnel: Tunnel,
        handle: Arc<dyn TailscaleControlHandle>,
        cfg: TailscaleListenerSpec,
    ) -> Self {
        let default_name = handle.name().to_owned();
        Self {
            tunnel,
            handle,
            cfg,
            name: default_name,
            max_connections: 0,
            sniffer: None,
            route_override: None,
        }
    }

    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    #[must_use]
    pub fn with_max_connections(mut self, max_connections: usize) -> Self {
        self.max_connections = max_connections;
        self
    }

    #[must_use]
    pub fn with_sniffer(mut self, sniffer: Option<Arc<SnifferRuntime>>) -> Self {
        self.sniffer = sniffer;
        self
    }

    #[must_use]
    pub fn with_route_override(
        mut self,
        route_override: Option<Arc<InboundRouteOverride>>,
    ) -> Self {
        self.route_override = route_override;
        self
    }

    /// Attach exclusively to the target Tailscale node and launch the AnyIP
    /// smoltcp + inner-UDP actor thread.
    pub fn spawn(self) -> io::Result<TailscaleListenerGuard> {
        let bridge = self.handle.attach_inbound().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrInUse,
                format!(
                    "tailscale listener '{}': node '{}' already has an active inbound listener attached",
                    self.name,
                    self.handle.name()
                ),
            )
        })?;

        let main_rt = tokio::runtime::Handle::current();
        let (stop_tx, stop_rx) = watch::channel(false);
        let (done_tx, done_rx) = oneshot::channel::<()>();
        let wake = Arc::new(Notify::new());
        let wake_actor = Arc::clone(&wake);
        let inner = Arc::clone(self.tunnel.inner());
        let name = self.name.clone();
        let cfg = self.cfg;
        let max_connections = self.max_connections;
        let sniffer = self.sniffer;
        let route_override = self.route_override;

        let thread_name = format!("meow-ts-in-{}", self.name);
        let join = std::thread::Builder::new()
            .name(thread_name)
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        warn!("tailscale listener '{name}': failed to build actor runtime: {e}");
                        let _ = done_tx.send(());
                        return;
                    }
                };
                rt.block_on(async move {
                    match TailscaleInboundActor::new(
                        name.clone(),
                        inner,
                        main_rt,
                        bridge,
                        &cfg,
                        max_connections,
                        sniffer,
                        route_override,
                        wake_actor,
                    ) {
                        Ok(actor) => actor.run(stop_rx).await,
                        Err(e) => warn!("tailscale listener '{name}': actor init failed: {e}"),
                    }
                });
                drop(rt);
                let _ = done_tx.send(());
            })?;

        info!(
            "tailscale inbound listener '{}' attached to node '{}'",
            self.name,
            self.handle.name()
        );

        Ok(TailscaleListenerGuard {
            name: self.name,
            stop_tx,
            wake,
            done_rx: Some(done_rx),
            join: Some(join),
        })
    }
}

/// RAII handle owning a running [`TailscaleListener`] actor thread.
pub struct TailscaleListenerGuard {
    name: String,
    stop_tx: watch::Sender<bool>,
    wake: Arc<Notify>,
    done_rx: Option<oneshot::Receiver<()>>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl TailscaleListenerGuard {
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn shutdown(&self) {
        let _ = self.stop_tx.send(true);
        self.wake.notify_one();
    }

    /// Signal shutdown and join the actor OS thread without coupling to the
    /// caller runtime's `spawn_blocking` pool.
    pub async fn wait(mut self) {
        self.shutdown();
        if let Some(done_rx) = self.done_rx.take() {
            let _ = done_rx.await;
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for TailscaleListenerGuard {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(join) = self.join.take() {
            if join.is_finished() {
                let _ = join.join();
            } else {
                let _ = std::thread::Builder::new()
                    .name("meow-ts-in-reap".into())
                    .spawn(move || {
                        let _ = join.join();
                    });
            }
        }
    }
}

struct TcpFlow {
    peer_identity: SmolStr,
    key: InnerTuple,
    read_tx: mpsc::Sender<StreamEvent>,
    read_rx: Option<mpsc::Receiver<StreamEvent>>,
    write_tx: Option<mpsc::Sender<TcpIo>>,
    write_rx: mpsc::Receiver<TcpIo>,
    out: VecDeque<TcpIo>,
    pending_read: VecDeque<StreamEvent>,
    pending_read_buf: BytesMut,
    pending_read_queued_bytes: usize,
    pending_read_cap: usize,
    tx_pacer: TcpTxPacer,
    eof_sent: bool,
    graceful_close: bool,
    spawned: bool,
    created: Instant,
    dead_since: Option<Instant>,
}

impl TcpFlow {
    #[inline]
    fn has_pending_read(&self) -> bool {
        !self.pending_read.is_empty() || !self.pending_read_buf.is_empty()
    }
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct UdpFlowKey {
    peer_identity: SmolStr,
    src: SocketAddr,
    dst: SocketAddr,
}

struct UdpFlowEntry {
    tx: mpsc::Sender<Bytes>,
}

struct TailscaleInboundActor {
    name: String,
    inner: Arc<TunnelInner>,
    main_rt: tokio::runtime::Handle,
    bridge_rx: mpsc::Receiver<TailscaleInboundPacket>,
    bridge_tx: mpsc::Sender<Bytes>,
    inner_mtu: usize,
    udp_enabled: bool,
    udp_timeout: Duration,
    max_connections: usize,
    sniffer: Option<Arc<SnifferRuntime>>,
    route_override: Option<Arc<InboundRouteOverride>>,
    wake: Arc<Notify>,

    device: ChannelDevice,
    iface: Interface,
    // SAFETY: `sockets` MUST be declared before `tcp_bufs` so every
    // `smoltcp::socket::tcp::Socket` drops before its backing `SparseSocketBuf`
    // unmaps OS memory.
    sockets: SocketSet<'static>,
    tcp_buf_budget: TcpBufBudget,
    tcp_bufs: HashMap<SocketHandle, SparseSocketBuf>,

    tcp_order: Vec<SocketHandle>,
    tcp: HashMap<SocketHandle, TcpFlow>,
    tcp_by_tuple: HashMap<InnerTuple, SocketHandle>,
    tcp_dying: HashMap<SocketHandle, InnerTuple>,
    dead_dying: Vec<SocketHandle>,
    pending_close: Vec<SocketHandle>,

    listen_pool: HashMap<u16, (SocketHandle, u64)>,
    listen_pool_handles: HashSet<SocketHandle>,
    listen_seq: u64,
    pending_syn: HashMap<InnerTuple, SmolStr>,
    in_flight_syns: HashSet<InnerTuple>,

    outbox: VecDeque<Bytes>,
    udp_flows: HashMap<UdpFlowKey, UdpFlowEntry>,
    last_sweep_at: Instant,
}

impl TailscaleInboundActor {
    #[allow(clippy::too_many_arguments, reason = "internal actor constructor")]
    fn new(
        name: String,
        inner: Arc<TunnelInner>,
        main_rt: tokio::runtime::Handle,
        bridge: TailscaleInboundBridge,
        cfg: &TailscaleListenerSpec,
        max_connections: usize,
        sniffer: Option<Arc<SnifferRuntime>>,
        route_override: Option<Arc<InboundRouteOverride>>,
        wake: Arc<Notify>,
    ) -> io::Result<Self> {
        let inner_mtu = usize::from(cfg.mtu).max(576);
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

        Ok(Self {
            name,
            inner,
            main_rt,
            bridge_rx: bridge.rx,
            bridge_tx: bridge.tx,
            inner_mtu,
            udp_enabled: cfg.udp,
            udp_timeout: cfg.udp_timeout,
            max_connections,
            sniffer,
            route_override,
            wake,
            device,
            iface,
            sockets: SocketSet::new(vec![]),
            tcp_buf_budget: TcpBufBudget::new(TCP_SOCKET_BUF),
            tcp_bufs: HashMap::new(),
            tcp_order: Vec::new(),
            tcp: HashMap::new(),
            tcp_by_tuple: HashMap::new(),
            tcp_dying: HashMap::new(),
            dead_dying: Vec::new(),
            pending_close: Vec::new(),
            listen_pool: HashMap::new(),
            listen_pool_handles: HashSet::new(),
            listen_seq: 0,
            pending_syn: HashMap::new(),
            in_flight_syns: HashSet::new(),
            outbox: VecDeque::new(),
            udp_flows: HashMap::new(),
            last_sweep_at: Instant::now(),
        })
    }

    async fn run(mut self, mut stop_rx: watch::Receiver<bool>) {
        let mut timer = HighResTimer::new();
        loop {
            if *stop_rx.borrow() {
                break;
            }
            self.service_pass();
            if self.bridge_rx.is_closed() && self.bridge_rx.is_empty() {
                break;
            }

            let delay = self.next_delay();
            if delay.is_zero() {
                tokio::task::yield_now().await;
                continue;
            }

            let outbox_wait_tx = (!self.outbox.is_empty()).then(|| self.bridge_tx.clone());
            tokio::select! {
                biased;
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                res = async {
                    match outbox_wait_tx.as_ref() {
                        Some(tx) => tx.reserve().await,
                        None => std::future::pending().await,
                    }
                } => {
                    match res {
                        Ok(permit) => {
                            if let Some(pkt) = self.outbox.pop_front() {
                                permit.send(pkt);
                            }
                            self.flush_outbox();
                        }
                        Err(_) => {
                            self.outbox.clear();
                            break;
                        }
                    }
                }
                maybe_pkt = self.bridge_rx.recv() => {
                    match maybe_pkt {
                        Some(pkt) => self.handle_inbound_packet(&pkt),
                        None => break,
                    }
                }
                () = self.wake.notified() => {}
                () = timer.sleep(delay) => {}
            }
        }
        debug!("tailscale inbound listener '{}' stopped", self.name);
    }

    fn service_pass(&mut self) {
        self.flush_outbox();
        let _ = self.drain_tcp_rx();
        for round in 0..INBOUND_RX_ROUNDS {
            let mut drained = 0usize;
            for _ in 0..WIRE_DRAIN_BUDGET {
                match self.bridge_rx.try_recv() {
                    Ok(pkt) => {
                        drained += 1;
                        self.handle_inbound_packet(&pkt);
                    }
                    Err(_) => break,
                }
            }
            if drained < WIRE_DRAIN_BUDGET {
                break;
            }
            if round + 1 < INBOUND_RX_ROUNDS {
                // Poll smoltcp, drain socket RX, and flush ACKs per 256-packet
                // sub-round so remote senders receive smooth cumulative ACK
                // clocking against an up-to-date receive window.
                self.poll_stack();
                let _ = self.drain_tcp_rx();
                self.drain_device_tx();
                self.flush_outbox();
            }
        }
        self.poll_stack();
        if self.service_tcp() {
            self.poll_stack();
        }
        self.drain_device_tx();
        self.flush_outbox();
        if self.last_sweep_at.elapsed() >= WG_TIMER_INTERVAL {
            self.last_sweep_at = Instant::now();
            if !self.udp_flows.is_empty() {
                self.udp_flows.retain(|_, f| !f.tx.is_closed());
            }
        }
    }

    fn paced_tx_delay(&self, now: Instant) -> Option<Duration> {
        let mut earliest: Option<Duration> = None;
        for (&handle, st) in &self.tcp {
            if st.spawned
                && (matches!(st.out.front(), Some(TcpIo::Data(b)) if !b.is_empty())
                    || !st.write_rx.is_empty())
            {
                let sock = self.sockets.get::<SmolTcpSocket>(handle);
                if sock.can_send() {
                    if let Some(d) = st.tx_pacer.next_inject_delay(sock.send_queue(), now) {
                        if d.is_zero() {
                            return Some(Duration::ZERO);
                        }
                        earliest = Some(earliest.map_or(d, |cur| cur.min(d)));
                    }
                }
            }
        }
        earliest
    }

    fn has_ready_tcp_rx(&self) -> bool {
        for (&handle, st) in &self.tcp {
            if !st.spawned {
                continue;
            }
            let sock = self.sockets.get::<SmolTcpSocket>(handle);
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

    fn drain_tcp_rx(&mut self) -> bool {
        if self.tcp.is_empty() {
            return false;
        }
        let mut smoltcp_dirty = false;
        let mut order = std::mem::take(&mut self.tcp_order);
        order.clear();
        order.extend(self.tcp.keys().copied());
        for &handle in &order {
            let Some(st) = self.tcp.get_mut(&handle) else {
                continue;
            };
            if !st.spawned {
                continue;
            }
            let socket = self.sockets.get_mut::<SmolTcpSocket>(handle);
            if pump_inbound_tcp_rx(st, socket) {
                smoltcp_dirty = true;
            }
        }
        self.tcp_order = order;
        smoltcp_dirty
    }

    fn next_delay(&mut self) -> Duration {
        let can_drain_tx = !self.device.tx_queue.is_empty() && self.outbox.is_empty();
        if !self.bridge_rx.is_empty()
            || !self.device.rx_queue.is_empty()
            || !self.device.rx_hold.is_empty()
            || !self.dead_dying.is_empty()
            || can_drain_tx
            || self.has_ready_tcp_rx()
        {
            return Duration::ZERO;
        }
        let paced = if self.outbox.is_empty() {
            self.paced_tx_delay(Instant::now())
        } else {
            None
        };
        if paced == Some(Duration::ZERO) {
            return Duration::ZERO;
        }
        let now = SmolInstant::now();
        let mut base = match self.iface.poll_delay(now, &self.sockets) {
            Some(d) => Duration::from(d).min(WG_TIMER_INTERVAL),
            None => WG_TIMER_INTERVAL,
        };
        if !self.udp_flows.is_empty() {
            let sweep_due = WG_TIMER_INTERVAL.saturating_sub(self.last_sweep_at.elapsed());
            base = base.min(sweep_due.max(Duration::from_millis(1)));
        }
        if let Some(pd) = paced {
            base = base.min(pd);
        }
        base
    }

    fn at_live_capacity(&self) -> bool {
        self.max_connections > 0 && (self.tcp.len() + self.udp_flows.len()) >= self.max_connections
    }

    fn at_syn_capacity(&self) -> bool {
        self.max_connections > 0
            && (self.tcp.len() + self.udp_flows.len() + self.in_flight_syns.len())
                >= self.max_connections
    }

    fn handle_inbound_packet(&mut self, inbound: &TailscaleInboundPacket) {
        let Some(parsed) = parse_inner_ip(&inbound.packet) else {
            return;
        };
        match parsed.proto {
            6 => self.handle_inner_tcp(inbound, &parsed),
            17 if self.udp_enabled => self.handle_inner_udp(inbound, &parsed),
            _ => {}
        }
    }

    fn handle_inner_tcp(&mut self, inbound: &TailscaleInboundPacket, view: &InnerIpView<'_>) {
        if view.l4.len() < 14 {
            return;
        }
        let sport = u16::from_be_bytes([view.l4[0], view.l4[1]]);
        let dport = u16::from_be_bytes([view.l4[2], view.l4[3]]);
        let flags = view.l4[13];
        let is_syn_only = (flags & 0x12) == 0x02;
        let tuple: InnerTuple = (view.src, sport, view.dst, dport);

        if is_syn_only && !self.tcp_by_tuple.contains_key(&tuple) {
            if self.at_syn_capacity() {
                return;
            }
            if !self.ensure_listen_socket(dport) {
                return;
            }
            self.pending_syn
                .insert(tuple, inbound.peer_identity.clone());
            self.in_flight_syns.insert(tuple);
        }

        self.device.push_rx(inbound.packet.clone());
    }

    fn ensure_listen_socket(&mut self, dport: u16) -> bool {
        if let Some(&(handle, _)) = self.listen_pool.get(&dport) {
            let still_listening = matches!(
                self.sockets.get::<SmolTcpSocket>(handle).state(),
                tcp::State::Listen
            );
            if still_listening {
                self.listen_seq = self.listen_seq.wrapping_add(1);
                if let Some(entry) = self.listen_pool.get_mut(&dport) {
                    entry.1 = self.listen_seq;
                }
                return true;
            }
            self.listen_pool.remove(&dport);
            self.listen_pool_handles.remove(&handle);
        }

        if self.listen_pool.len() >= LISTEN_POOL_CAP {
            let oldest = self
                .listen_pool
                .iter()
                .filter(|(_, (h, _))| {
                    matches!(
                        self.sockets.get::<SmolTcpSocket>(*h).state(),
                        tcp::State::Listen
                    )
                })
                .min_by_key(|(_, (_, seq))| *seq)
                .map(|(&port, &(h, _))| (port, h));
            let Some((victim_port, victim_handle)) = oldest else {
                return false;
            };
            self.listen_pool.remove(&victim_port);
            self.listen_pool_handles.remove(&victim_handle);
            self.remove_tcp_socket(victim_handle);
        }

        let rx_cap = self.tcp_buf_budget.next_buf_size().min(INBOUND_TCP_RX_CAP);
        let tx_cap = rx_cap.min(INBOUND_TCP_TX_CAP);
        // SAFETY: `self.sockets` is declared before `self.tcp_bufs` and
        // `remove_tcp_socket` drops the `Socket` strictly before removing its
        // `SparseSocketBuf` entry.
        let (rx_buf, tx_buf, backing) = unsafe { alloc_tcp_buffers_pair(rx_cap, tx_cap) };
        let mut sock = SmolTcpSocket::new(rx_buf, tx_buf);
        if sock
            .listen(IpListenEndpoint {
                addr: None,
                port: dport,
            })
            .is_err()
        {
            return false;
        }
        sock.set_nagle_enabled(false);
        sock.set_ack_delay(Some(smoltcp::time::Duration::from_millis(1)));

        let handle = self.sockets.add(sock);
        self.tcp_buf_budget.account_add(rx_cap, tx_cap);
        if let Some(b) = backing {
            self.tcp_bufs.insert(handle, b);
        }
        self.listen_seq = self.listen_seq.wrapping_add(1);
        self.listen_pool.insert(dport, (handle, self.listen_seq));
        self.listen_pool_handles.insert(handle);
        true
    }

    fn poll_stack(&mut self) {
        let now = SmolInstant::now();
        let had_rx = !self.device.rx_queue.is_empty() || !self.device.rx_hold.is_empty();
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

    fn post_poll(&mut self) {
        self.drain_dead_dying();

        let mut left_listen = Vec::new();
        for (&port, &(handle, _)) in &self.listen_pool {
            if !matches!(
                self.sockets.get::<SmolTcpSocket>(handle).state(),
                tcp::State::Listen
            ) {
                left_listen.push((port, handle));
            }
        }
        for (port, handle) in left_listen {
            self.listen_pool.remove(&port);
            self.listen_pool_handles.remove(&handle);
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
            let key: InnerTuple = (
                remote.addr.into(),
                remote.port,
                local.addr.into(),
                local.port,
            );
            let Some(peer_identity) = self.pending_syn.remove(&key) else {
                self.sockets.get_mut::<SmolTcpSocket>(handle).abort();
                continue;
            };
            self.in_flight_syns.remove(&key);
            if self.at_live_capacity() {
                self.tcp_by_tuple.insert(key, handle);
                self.tcp_dying.insert(handle, key);
                self.sockets.get_mut::<SmolTcpSocket>(handle).abort();
                continue;
            }
            self.register_tcp_flow(handle, peer_identity, local, remote);
        }

        if self.device.rx_queue.is_empty() && self.device.rx_hold.is_empty() {
            self.pending_syn.clear();
            self.in_flight_syns.clear();
        }
        self.reap_orphaned_sockets();
    }

    fn drain_dead_dying(&mut self) {
        for handle in std::mem::take(&mut self.dead_dying) {
            if let Some(key) = self.tcp_dying.remove(&handle) {
                if self.tcp_by_tuple.get(&key) == Some(&handle) {
                    self.tcp_by_tuple.remove(&key);
                }
            }
        }
    }

    fn reap_orphaned_sockets(&mut self) {
        self.drain_dead_dying();
        for handle in std::mem::take(&mut self.pending_close) {
            if self.is_orphan_dead(handle) {
                self.remove_tcp_socket(handle);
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

    fn is_orphan_dead(&self, handle: SocketHandle) -> bool {
        if self.tcp.contains_key(&handle) || self.listen_pool_handles.contains(&handle) {
            return false;
        }
        self.sockets.iter().any(|(h, s)| {
            h == handle && matches!(s, smoltcp::socket::Socket::Tcp(t) if !t.is_open())
        })
    }

    fn register_tcp_flow(
        &mut self,
        handle: SocketHandle,
        peer_identity: SmolStr,
        local: IpEndpoint,
        remote: IpEndpoint,
    ) {
        let (rx_cap, tx_cap) = {
            let sock = self.sockets.get::<SmolTcpSocket>(handle);
            (
                sock.recv_capacity().max(1280),
                sock.send_capacity().max(1280),
            )
        };
        let read_q = TCP_READ_QUEUE;
        let write_q = (tx_cap / TCP_READ_CHUNK).clamp(16, TCP_WRITE_QUEUE);
        let (read_tx, read_rx) = mpsc::channel(read_q);
        let (write_tx, write_rx) = mpsc::channel(write_q);
        let client = SocketAddr::new(remote.addr.into(), remote.port);
        let target = SocketAddr::new(local.addr.into(), local.port);
        let key = (client.ip(), client.port(), target.ip(), target.port());
        let now = Instant::now();
        debug!(
            "tailscale {}: TCP flow {client} -> {target} accepted (peer '{peer_identity}')",
            self.name
        );
        self.tcp_by_tuple.insert(key, handle);
        self.tcp.insert(
            handle,
            TcpFlow {
                peer_identity,
                key,
                read_tx,
                read_rx: Some(read_rx),
                write_tx: Some(write_tx),
                write_rx,
                out: VecDeque::new(),
                pending_read: VecDeque::new(),
                pending_read_buf: BytesMut::new(),
                pending_read_queued_bytes: 0,
                pending_read_cap: rx_cap.min(TCP_PENDING_READ_MAX_BYTES),
                tx_pacer: TcpTxPacer::new(TcpTxPacerConfig::tailscale_direct(tx_cap), now),
                eof_sent: false,
                graceful_close: false,
                spawned: false,
                created: now,
                dead_since: None,
            },
        );
    }

    fn service_tcp(&mut self) -> bool {
        let mut smoltcp_dirty = false;
        let mut dead: Vec<SocketHandle> = Vec::new();
        let mut to_spawn: Vec<(WgStream, IpEndpoint, IpEndpoint, SmolStr)> = Vec::new();
        let wake = Arc::clone(&self.wake);
        let mut order = std::mem::take(&mut self.tcp_order);
        order.clear();
        order.extend(self.tcp.keys().copied());

        for &handle in &order {
            let Some(st) = self.tcp.get_mut(&handle) else {
                continue;
            };
            let socket = self.sockets.get_mut::<SmolTcpSocket>(handle);

            if !st.spawned
                && socket.state() == tcp::State::SynReceived
                && st.created.elapsed() >= TCP_HANDSHAKE_TIMEOUT
            {
                socket.abort();
                smoltcp_dirty = true;
                dead.push(handle);
                continue;
            }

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
                to_spawn.push((stream, local, remote, st.peer_identity.clone()));
            }

            let now = Instant::now();
            let mut pacer_budget = st.tx_pacer.begin_pass(socket.send_queue(), now);
            let mut injected = 0usize;
            let mut close_handled = !socket.is_open();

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

            if pump_inbound_tcp_rx(st, socket) {
                smoltcp_dirty = true;
            }
            if st.write_rx.is_closed() && st.read_tx.is_closed() {
                match st.dead_since {
                    None => st.dead_since = Some(Instant::now()),
                    Some(t) if t.elapsed() >= TCP_ORPHAN_GRACE => {
                        socket.abort();
                        smoltcp_dirty = true;
                    }
                    _ => {}
                }
            }
            if !socket.is_open() {
                let keep_draining = st.has_pending_read()
                    && !st.read_tx.is_closed()
                    && st.dead_since.is_none_or(|t| t.elapsed() < TCP_ORPHAN_GRACE);
                if keep_draining {
                    st.dead_since.get_or_insert_with(Instant::now);
                } else {
                    dead.push(handle);
                }
            }
        }
        self.tcp_order = order;
        for handle in dead {
            self.remove_tcp_flow(handle);
        }
        for (stream, local, remote, peer_identity) in to_spawn {
            self.spawn_tcp_route_task(stream, local, remote, peer_identity);
        }
        smoltcp_dirty
    }

    fn spawn_tcp_route_task(
        &self,
        mut stream: WgStream,
        local: IpEndpoint,
        remote: IpEndpoint,
        peer_identity: SmolStr,
    ) {
        let client = SocketAddr::new(remote.addr.into(), remote.port);
        let target = SocketAddr::new(local.addr.into(), local.port);
        let inner = Arc::clone(&self.inner);
        let sniffer = self.sniffer.as_ref().map(Arc::clone);
        let in_name: SmolStr = SmolStr::new(&self.name);
        let route_override = self.route_override.as_ref().map(Arc::clone);
        let in_user = (!peer_identity.is_empty()).then_some(peer_identity);

        self.main_rt.spawn(async move {
            let mut prefix = match sniff_first_payload(&mut stream).await {
                Ok(p) => p,
                Err(e) => {
                    debug!(
                        "tailscale {in_name}: dropping TCP {client} -> {target} before payload: {e}"
                    );
                    return;
                }
            };
            let mut metadata = Metadata {
                network: Network::Tcp,
                conn_type: ConnType::Tailscale,
                src_ip: Some(client.ip()),
                src_port: client.port(),
                dst_ip: Some(target.ip()),
                dst_port: target.port(),
                in_name,
                in_user,
                ..Default::default()
            };
            InboundRouteOverride::apply_owned_arc(route_override, &mut metadata);
            if let Some(rt) = &sniffer {
                inner.prefill_inbound_host(&mut metadata);
                rt.sniff_stream(&mut stream, &mut prefix, &mut metadata)
                    .await;
            }
            let stream: Box<dyn meow_common::ProxyConn> = Box::new(stream);
            meow_tunnel::tcp::route_inbound_tcp_conn(&inner, stream, metadata, &prefix).await;
        });
    }

    fn remove_tcp_flow(&mut self, handle: SocketHandle) {
        if let Some(st) = self.tcp.remove(&handle) {
            self.tcp_dying.insert(handle, st.key);
            drop(st);
            self.pending_close.push(handle);
        } else if self.sockets.iter().any(|(h, _)| h == handle) {
            self.remove_tcp_socket(handle);
        }
    }

    fn remove_tcp_socket(&mut self, handle: SocketHandle) {
        let removed = self.sockets.remove(handle);
        self.tcp_buf_budget.account_removed(&removed);
        drop(removed);
        self.tcp_bufs.remove(&handle);
    }

    fn drain_device_tx(&mut self) {
        let mut drained = 0usize;
        while drained < TX_DRAIN_BUDGET && self.outbox.len() < OUTBOX_CAP {
            let Some(pkt) = self.device.tx_queue.pop_front() else {
                break;
            };
            drained += 1;
            self.outbox.push_back(Bytes::from(pkt));
        }
    }

    fn flush_outbox(&mut self) {
        while let Some(pkt) = self.outbox.pop_front() {
            match self.bridge_tx.try_send(pkt) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(pkt)) => {
                    self.outbox.push_front(pkt);
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.outbox.clear();
                    break;
                }
            }
        }
    }

    fn handle_inner_udp(&mut self, inbound: &TailscaleInboundPacket, view: &InnerIpView<'_>) {
        let Some((sport, dport, payload)) = parse_udp_datagram(view.l4) else {
            return;
        };
        let client = SocketAddr::new(view.src, sport);
        let target = SocketAddr::new(view.dst, dport);
        let key = UdpFlowKey {
            peer_identity: inbound.peer_identity.clone(),
            src: client,
            dst: target,
        };
        if let Some(flow) = self.udp_flows.get_mut(&key) {
            match flow.tx.try_send(Bytes::copy_from_slice(payload)) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => return,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.udp_flows.remove(&key);
                }
            }
        }
        if self.at_live_capacity() {
            return;
        }
        let (tx, rx) = mpsc::channel(UDP_FLOW_QUEUE);
        let args = UdpFlowArgs {
            inner: Arc::clone(&self.inner),
            in_name: SmolStr::new(&self.name),
            in_user: (!inbound.peer_identity.is_empty()).then(|| inbound.peer_identity.clone()),
            client,
            orig_dst: target,
            udp_timeout: self.udp_timeout,
            inner_mtu: self.inner_mtu,
            bridge_tx: self.bridge_tx.clone(),
            route_override: self.route_override.as_ref().map(Arc::clone),
        };
        self.main_rt.spawn(async move {
            if let Err(e) = run_udp_flow(args, rx).await {
                debug!("tailscale UDP flow {client} -> {target}: {e}");
            }
        });
        let _ = tx.try_send(Bytes::copy_from_slice(payload));
        self.udp_flows.insert(key, UdpFlowEntry { tx });
    }
}

fn pump_inbound_tcp_rx(st: &mut TcpFlow, socket: &mut SmolTcpSocket<'_>) -> bool {
    let mut smoltcp_dirty = false;
    if st.read_tx.is_closed() {
        if discard_socket_rx(st, socket) {
            smoltcp_dirty = true;
        }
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
                    if discard_socket_rx(st, socket) {
                        smoltcp_dirty = true;
                    }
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
                smoltcp_dirty = true;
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
                        let _ = discard_socket_rx(st, socket);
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
            smoltcp_dirty = true;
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
                    let _ = discard_socket_rx(st, socket);
                    break;
                }
            }
        }

        while !st.read_tx.is_closed()
            && socket.can_recv()
            && st.pending_read_queued_bytes + st.pending_read_buf.len() < st.pending_read_cap
        {
            let budget =
                st.pending_read_cap - (st.pending_read_queued_bytes + st.pending_read_buf.len());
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
            smoltcp_dirty = true;
            if st.pending_read_buf.len() >= TCP_READ_CHUNK {
                let chunk = st.pending_read_buf.split_to(TCP_READ_CHUNK).freeze();
                st.pending_read_queued_bytes += chunk.len();
                st.pending_read.push_back(StreamEvent::Data(chunk));
            }
        }
    }

    if !st.eof_sent
        && st.spawned
        && !st.has_pending_read()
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

fn discard_socket_rx(st: &mut TcpFlow, socket: &mut SmolTcpSocket<'_>) -> bool {
    let mut drained = false;
    while socket.can_recv() {
        match socket.recv(|data| (data.len(), ())) {
            Ok(()) => drained = true,
            Err(_) => break,
        }
    }
    st.pending_read.clear();
    st.pending_read_buf = BytesMut::new();
    st.pending_read_queued_bytes = 0;
    drained
}

struct InnerIpView<'a> {
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
    l4: &'a [u8],
}

fn parse_inner_ip(pkt: &[u8]) -> Option<InnerIpView<'_>> {
    let first = *pkt.first()?;
    match first >> 4 {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = usize::from(first & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
            if ihl < 20 || total_len < ihl || total_len > pkt.len() {
                return None;
            }
            if (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff) != 0 {
                return None;
            }
            let proto = pkt[9];
            let src = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
            Some(InnerIpView {
                src,
                dst,
                proto,
                l4: &pkt[ihl..total_len],
            })
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
            let total_len = 40usize.checked_add(payload_len)?;
            if total_len > pkt.len() {
                return None;
            }
            let proto = pkt[6];
            let mut src_b = [0u8; 16];
            src_b.copy_from_slice(&pkt[8..24]);
            let mut dst_b = [0u8; 16];
            dst_b.copy_from_slice(&pkt[24..40]);
            Some(InnerIpView {
                src: IpAddr::V6(Ipv6Addr::from(src_b)),
                dst: IpAddr::V6(Ipv6Addr::from(dst_b)),
                proto,
                l4: &pkt[40..total_len],
            })
        }
        _ => None,
    }
}

fn parse_udp_datagram(l4: &[u8]) -> Option<(u16, u16, &[u8])> {
    if l4.len() < 8 {
        return None;
    }
    let sport = u16::from_be_bytes([l4[0], l4[1]]);
    let dport = u16::from_be_bytes([l4[2], l4[3]]);
    let ulen = usize::from(u16::from_be_bytes([l4[4], l4[5]]));
    if ulen < 8 || ulen > l4.len() {
        return None;
    }
    Some((sport, dport, &l4[8..ulen]))
}

struct UdpFlowArgs {
    inner: Arc<TunnelInner>,
    in_name: SmolStr,
    in_user: Option<SmolStr>,
    client: SocketAddr,
    orig_dst: SocketAddr,
    udp_timeout: Duration,
    inner_mtu: usize,
    bridge_tx: mpsc::Sender<Bytes>,
    route_override: Option<Arc<InboundRouteOverride>>,
}

async fn run_udp_flow(args: UdpFlowArgs, mut rx: mpsc::Receiver<Bytes>) -> Result<(), String> {
    let UdpFlowArgs {
        inner,
        in_name,
        in_user,
        client,
        orig_dst,
        udp_timeout,
        inner_mtu,
        bridge_tx,
        route_override,
    } = args;

    let mut metadata = Metadata {
        network: Network::Udp,
        conn_type: ConnType::Tailscale,
        src_ip: Some(client.ip()),
        src_port: client.port(),
        dst_ip: Some(orig_dst.ip()),
        dst_port: orig_dst.port(),
        in_name: in_name.clone(),
        in_user,
        ..Default::default()
    };
    InboundRouteOverride::apply_owned_arc(route_override, &mut metadata);

    if matches!(
        inner.pre_handle_metadata(&mut metadata),
        PreHandleVerdict::Drop
    ) {
        return Err("unmapped fake-ip destination".into());
    }
    inner.pre_resolve(&mut metadata).await;
    let probed = inner.resolve_udp_dst(&mut metadata).await;
    let resolved = match probed {
        Some(target) => Some(target),
        None => inner.resolve_proxy_flow(&mut metadata).await,
    };
    let Some(ResolvedTarget {
        adapter: proxy,
        rule_name,
        rule_payload,
        route: _route,
    }) = resolved
    else {
        return Err(format!(
            "no matching rule for {}",
            metadata.remote_address()
        ));
    };

    let dst_addr = if proxy.adapter_type() == meow_common::AdapterType::Dns {
        metadata.dns_udp_dst(Some(orig_dst))
    } else {
        let Some(dst_ip) = metadata.dst_ip else {
            return Err(format!(
                "dst_ip not resolved for {}",
                metadata.remote_address()
            ));
        };
        SocketAddr::new(dst_ip, metadata.dst_port)
    };
    info!(
        "UDP {client} --> {orig_dst} match {} using {}",
        MatchedRule::new(&rule_name, &rule_payload, proxy.name()),
        UsingProxy::new(proxy.as_ref(), &metadata)
    );

    let mut flush = inner.udp_flush_watch();
    let conn: Arc<dyn meow_common::ProxyPacketConn> = Arc::from(
        inner
            .dial_udp_routed(proxy.as_ref(), &metadata, &rule_name, &rule_payload)
            .await
            .map_err(|e| format!("dial_udp via {}: {e}", proxy.name()))?,
    );
    let _conn_guard = crate::udp_guard::ConnGuard(Arc::clone(&conn));
    drop(_route);

    let (up_tx, mut up_rx) = mpsc::channel::<Bytes>(UDP_FLOW_QUEUE);
    let mut reply_task = tokio::spawn({
        let conn = Arc::clone(&conn);
        async move {
            let mut rbuf = vec![0u8; UDP_DATAGRAM_BUF];
            loop {
                match conn.read_packet(&mut rbuf).await {
                    Ok((n, _from)) => {
                        if up_tx
                            .send(Bytes::copy_from_slice(&rbuf[..n]))
                            .await
                            .is_err()
                        {
                            return Ok(());
                        }
                    }
                    Err(e) => return Err(format!("downstream read: {e}")),
                }
            }
        }
    });
    let _reply_guard = crate::udp_guard::AbortOnDrop(reply_task.abort_handle());

    let idle = sleep_until(next_deadline(udp_timeout));
    tokio::pin!(idle);
    let mut closed = conn.controller_closed();

    let result = loop {
        tokio::select! {
            () = &mut closed => break Ok(()),
            () = &mut idle => break Ok(()),
            () = flush.flushed() => break Ok(()),
            queued = rx.recv() => match queued {
                Some(data) => {
                    let write_result = tokio::select! {
                        () = &mut closed => break Ok(()),
                        () = &mut idle => break Ok(()),
                        () = flush.flushed() => break Ok(()),
                        done = &mut reply_task => break Err(match done {
                            Ok(Err(e)) => e,
                            Ok(Ok(())) => "downstream reader exited".into(),
                            Err(e) => format!("downstream reader task: {e}"),
                        }),
                        r = conn.write_packet(&data, &dst_addr) => r,
                    };
                    match write_result {
                        Ok(n) if n == data.len() => {
                            idle.as_mut().reset(next_deadline(udp_timeout));
                        }
                        Ok(n) => {
                            break Err(format!(
                                "upstream write {dst_addr}: short write {n}/{}",
                                data.len()
                            ));
                        }
                        Err(e) => break Err(format!("upstream write {dst_addr}: {e}")),
                    }
                }
                None => break Ok(()),
            },
            received = up_rx.recv() => match received {
                Some(data) => {
                    if let Some(pkt) = build_udp_reply(orig_dst, client, &data, inner_mtu) {
                        match bridge_tx.try_send(pkt) {
                            Ok(()) => idle.as_mut().reset(next_deadline(udp_timeout)),
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                debug!("tailscale {in_name}: inbound reply queue full; dropping UDP reply to {client}");
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => break Ok(()),
                        }
                    }
                }
                None => break Err("downstream reader exited".into()),
            },
            done = &mut reply_task => break Err(match done {
                Ok(Err(e)) => e,
                Ok(Ok(())) => "downstream reader exited".into(),
                Err(e) => format!("downstream reader task: {e}"),
            }),
        }
    };

    drop(_reply_guard);
    result
}

fn next_deadline(udp_timeout: Duration) -> TokioInstant {
    TokioInstant::now()
        .checked_add(udp_timeout)
        .unwrap_or_else(|| TokioInstant::now() + Duration::from_secs(86400 * 30))
}

/// Build an IPv4 or IPv6 inner UDP datagram `from -> to` with RFC 1071
/// checksums, returning `None` when the resulting IP packet exceeds `inner_mtu`.
#[must_use]
pub fn build_udp_reply(
    from: SocketAddr,
    to: SocketAddr,
    payload: &[u8],
    inner_mtu: usize,
) -> Option<Bytes> {
    match (from.ip(), to.ip()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            build_udp_reply_v4(src, from.port(), dst, to.port(), payload, inner_mtu)
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            build_udp_reply_v6(src, from.port(), dst, to.port(), payload, inner_mtu)
        }
        _ => None,
    }
}

fn build_udp_reply_v4(
    src: Ipv4Addr,
    sport: u16,
    dst: Ipv4Addr,
    dport: u16,
    payload: &[u8],
    inner_mtu: usize,
) -> Option<Bytes> {
    const IP_HDR: usize = 20;
    const UDP_HDR: usize = 8;
    let total = IP_HDR + UDP_HDR + payload.len();
    if total > inner_mtu || total > usize::from(u16::MAX) {
        return None;
    }
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());

    let udp_len = (UDP_HDR + payload.len()) as u16;
    pkt[IP_HDR..IP_HDR + 2].copy_from_slice(&sport.to_be_bytes());
    pkt[IP_HDR + 2..IP_HDR + 4].copy_from_slice(&dport.to_be_bytes());
    pkt[IP_HDR + 4..IP_HDR + 6].copy_from_slice(&udp_len.to_be_bytes());
    pkt[IP_HDR + UDP_HDR..].copy_from_slice(payload);

    let ip_sum = !checksum_fold(0, &pkt[..IP_HDR]);
    pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src.octets());
    pseudo[4..8].copy_from_slice(&dst.octets());
    pseudo[9] = 17;
    pseudo[10..12].copy_from_slice(&udp_len.to_be_bytes());
    let acc = checksum_fold(checksum_fold(0, &pseudo), &pkt[IP_HDR..]);
    let udp_sum = match !acc {
        0 => 0xffff,
        s => s,
    };
    pkt[IP_HDR + 6..IP_HDR + 8].copy_from_slice(&udp_sum.to_be_bytes());
    Some(Bytes::from(pkt))
}

fn build_udp_reply_v6(
    src: Ipv6Addr,
    sport: u16,
    dst: Ipv6Addr,
    dport: u16,
    payload: &[u8],
    inner_mtu: usize,
) -> Option<Bytes> {
    const IP_HDR: usize = 40;
    const UDP_HDR: usize = 8;
    let udp_len = UDP_HDR + payload.len();
    let total = IP_HDR + udp_len;
    if total > inner_mtu || udp_len > usize::from(u16::MAX) {
        return None;
    }
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[6] = 17;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());

    pkt[IP_HDR..IP_HDR + 2].copy_from_slice(&sport.to_be_bytes());
    pkt[IP_HDR + 2..IP_HDR + 4].copy_from_slice(&dport.to_be_bytes());
    pkt[IP_HDR + 4..IP_HDR + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[IP_HDR + UDP_HDR..].copy_from_slice(payload);

    let mut pseudo = [0u8; 40];
    pseudo[0..16].copy_from_slice(&src.octets());
    pseudo[16..32].copy_from_slice(&dst.octets());
    pseudo[32..36].copy_from_slice(&(udp_len as u32).to_be_bytes());
    pseudo[39] = 17;
    let acc = checksum_fold(checksum_fold(0, &pseudo), &pkt[IP_HDR..]);
    let udp_sum = match !acc {
        0 => 0xffff,
        s => s,
    };
    pkt[IP_HDR + 6..IP_HDR + 8].copy_from_slice(&udp_sum.to_be_bytes());
    Some(Bytes::from(pkt))
}

fn checksum_fold(initial: u16, data: &[u8]) -> u16 {
    let mut sum = u32::from(initial);
    let (pairs, rem) = data.as_chunks::<2>();
    for &pair in pairs {
        sum += u32::from(u16::from_be_bytes(pair));
    }
    if let Some(&odd) = rem.first() {
        sum += u32::from(u16::from_be_bytes([odd, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Poll};

    use async_trait::async_trait;
    use meow_common::{
        AdapterType, ConnWriteHalf, DnsMode, MeowError, Proxy, ProxyAdapter, ProxyConn,
        ProxyHealth, ProxyPacketConn, SplitConn, TailnetRouteHandle, TailscaleLoginResponse,
        TailscaleNodeDetail, TailscaleNodeSummary, TailscalePingResult,
    };
    use parking_lot::Mutex;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    use super::*;

    struct MockNodeSimple {
        attached: AtomicBool,
        bridge: Mutex<Option<TailscaleInboundBridge>>,
        route: TailnetRouteHandle,
    }

    impl MockNodeSimple {
        fn new() -> (
            Arc<Self>,
            mpsc::Sender<TailscaleInboundPacket>,
            mpsc::Receiver<Bytes>,
        ) {
            let (peer_to_listener_tx, peer_to_listener_rx) = mpsc::channel(128);
            let (listener_to_peer_tx, listener_to_peer_rx) = mpsc::channel(128);
            let node = Arc::new(Self {
                attached: AtomicBool::new(false),
                bridge: Mutex::new(Some(TailscaleInboundBridge {
                    rx: peer_to_listener_rx,
                    tx: listener_to_peer_tx,
                })),
                route: TailnetRouteHandle::new(),
            });
            (node, peer_to_listener_tx, listener_to_peer_rx)
        }
    }

    #[async_trait]
    impl TailscaleControlHandle for MockNodeSimple {
        fn name(&self) -> &str {
            "ts-inbound-test"
        }
        fn identity_fingerprint(&self) -> [u8; 32] {
            [0x11; 32]
        }
        fn route_handle(&self) -> TailnetRouteHandle {
            self.route.clone()
        }
        fn summary(&self) -> TailscaleNodeSummary {
            TailscaleNodeSummary {
                name: "ts-inbound-test".into(),
                backend_state: "Running".into(),
                tailnet_ips: vec!["100.64.0.1".parse().unwrap()],
                magic_dns_suffix: Some("tailnet.example".into()),
                home_derp: Some(1),
                auth_url: None,
                exit_node: None,
                online_peers: 1,
                total_peers: 1,
            }
        }
        fn detail(&self) -> TailscaleNodeDetail {
            TailscaleNodeDetail {
                name: "ts-inbound-test".into(),
                backend_state: "Running".into(),
                control_url: String::new(),
                hostname: "node".into(),
                tailnet_ips: vec!["100.64.0.1".parse().unwrap()],
                magic_dns_suffix: Some("tailnet.example".into()),
                key_expiry: None,
                auth_url: None,
                home_derp: Some(1),
                derp_rtt_ms: std::collections::BTreeMap::new(),
                exit_node: None,
                accept_routes: true,
                inbound_enabled: self.attached.load(Ordering::Relaxed),
                last_error: None,
                peers: Vec::new(),
            }
        }
        fn attach_inbound(&self) -> Option<TailscaleInboundBridge> {
            let b = self.bridge.lock().take()?;
            self.attached.store(true, Ordering::Relaxed);
            Some(b)
        }
        async fn query_dns(&self, _wire: &[u8]) -> Result<Vec<u8>, String> {
            Err("unused".into())
        }
        async fn resolve_host(&self, _host: &str, _ipv6: bool) -> Result<Vec<IpAddr>, String> {
            Err("unused".into())
        }
        async fn login(&self) -> Result<TailscaleLoginResponse, String> {
            Err("unused".into())
        }
        async fn logout(&self) -> Result<TailscaleLoginResponse, String> {
            Err("unused".into())
        }
        async fn set_exit_node(&self, _exit_node: &str) -> Result<TailscaleNodeSummary, String> {
            Err("unused".into())
        }
        async fn ping(&self, _target: &str) -> Result<TailscalePingResult, String> {
            Err("unused".into())
        }
        async fn shutdown(&self) {}
    }

    struct DuplexWriteHalf(tokio::io::WriteHalf<tokio::io::DuplexStream>);

    impl AsyncWrite for DuplexWriteHalf {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    impl ConnWriteHalf for DuplexWriteHalf {}

    struct DuplexProxyConn(tokio::io::DuplexStream);

    impl AsyncRead for DuplexProxyConn {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for DuplexProxyConn {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    impl ProxyConn for DuplexProxyConn {
        fn can_split(&self) -> bool {
            true
        }

        fn into_split(self: Box<Self>) -> Option<SplitConn> {
            let (rd, wr) = tokio::io::split(self.0);
            Some((Box::new(rd), Box::new(DuplexWriteHalf(wr))))
        }
    }

    struct EchoUdpConn {
        rx: tokio::sync::Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
        tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    }

    #[async_trait]
    impl ProxyPacketConn for EchoUdpConn {
        async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> meow_common::Result<usize> {
            let mut echoed = b"echo:".to_vec();
            echoed.extend_from_slice(buf);
            self.tx
                .send((echoed, *addr))
                .await
                .map_err(|_| MeowError::Io(io::Error::new(io::ErrorKind::BrokenPipe, "closed")))?;
            Ok(buf.len())
        }
        async fn read_packet(&self, buf: &mut [u8]) -> meow_common::Result<(usize, SocketAddr)> {
            let (data, from) = self.rx.lock().await.recv().await.ok_or_else(|| {
                MeowError::Io(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"))
            })?;
            buf[..data.len()].copy_from_slice(&data);
            Ok((data.len(), from))
        }
        fn local_addr(&self) -> meow_common::Result<SocketAddr> {
            Ok("127.0.0.1:0".parse().unwrap())
        }
        fn close(&self) -> meow_common::Result<()> {
            Ok(())
        }
    }

    type SeenRecord = (ConnType, Option<SmolStr>, Network);

    struct RecordingEchoAdapter {
        health: ProxyHealth,
        seen: Arc<Mutex<Vec<SeenRecord>>>,
    }

    #[async_trait]
    impl ProxyAdapter for RecordingEchoAdapter {
        fn name(&self) -> &str {
            "TS-ECHO"
        }
        fn adapter_type(&self) -> AdapterType {
            AdapterType::Direct
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, metadata: &Metadata) -> meow_common::Result<Box<dyn ProxyConn>> {
            self.seen.lock().push((
                metadata.conn_type,
                metadata.in_user.clone(),
                metadata.network,
            ));
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                let (mut rd, mut wr) = tokio::io::split(server_io);
                let mut buf = vec![0u8; 32 * 1024];
                loop {
                    match rd.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if wr.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = wr.shutdown().await;
            });
            Ok(Box::new(DuplexProxyConn(client_io)))
        }
        async fn dial_udp(
            &self,
            metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn ProxyPacketConn>> {
            self.seen.lock().push((
                metadata.conn_type,
                metadata.in_user.clone(),
                metadata.network,
            ));
            let (tx, rx) = mpsc::channel(16);
            Ok(Box::new(EchoUdpConn {
                rx: tokio::sync::Mutex::new(rx),
                tx,
            }))
        }
        fn health(&self) -> &ProxyHealth {
            &self.health
        }
    }

    impl Proxy for RecordingEchoAdapter {
        fn alive(&self) -> bool {
            self.health.alive()
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            self.health.alive()
        }
        fn last_delay(&self) -> u16 {
            self.health.last_delay()
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            self.health.last_delay()
        }
        fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
            self.health.delay_history()
        }
    }

    #[test]
    fn build_udp_reply_computes_valid_v4_and_v6_headers_and_enforces_mtu() {
        let v4_from: SocketAddr = "198.51.100.10:53".parse().unwrap();
        let v4_to: SocketAddr = "100.64.0.2:54321".parse().unwrap();
        let pkt4 = build_udp_reply(v4_from, v4_to, b"pong-v4", 1280).unwrap();
        let parsed4 = parse_inner_ip(&pkt4).unwrap();
        assert_eq!(parsed4.proto, 17);
        assert_eq!(parsed4.src, v4_from.ip());
        assert_eq!(parsed4.dst, v4_to.ip());
        assert_eq!(checksum_fold(0, &pkt4[..20]), 0xffff);
        let (sp4, dp4, body4) = parse_udp_datagram(parsed4.l4).unwrap();
        assert_eq!((sp4, dp4, body4), (53, 54321, &b"pong-v4"[..]));

        let v6_from: SocketAddr = "[2001:db8::10]:443".parse().unwrap();
        let v6_to: SocketAddr = "[fd7a:115c:a1e0::2]:55555".parse().unwrap();
        let pkt6 = build_udp_reply(v6_from, v6_to, b"pong-v6", 1280).unwrap();
        let parsed6 = parse_inner_ip(&pkt6).unwrap();
        assert_eq!(parsed6.proto, 17);
        assert_eq!(parsed6.src, v6_from.ip());
        assert_eq!(parsed6.dst, v6_to.ip());
        let (sp6, dp6, body6) = parse_udp_datagram(parsed6.l4).unwrap();
        assert_eq!((sp6, dp6, body6), (443, 55555, &b"pong-v6"[..]));

        assert!(build_udp_reply(v4_from, v4_to, &[0u8; 1300], 1280).is_none());
    }

    #[tokio::test]
    async fn tailscale_listener_routes_inner_udp_and_tcp_with_conn_type_and_peer_identity() {
        let resolver = Arc::new(meow_dns::Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
        ));
        let tunnel = Tunnel::new(resolver);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut res = meow_config::rebuild_from_raw(&Default::default()).unwrap();
        let echo: Arc<dyn Proxy> = Arc::new(RecordingEchoAdapter {
            health: ProxyHealth::new(),
            seen: Arc::clone(&seen),
        });
        res.proxies.insert(SmolStr::new("TS-ECHO"), echo);
        tunnel.update_proxies(res.proxies, res.dialer_registry);

        let rule = meow_rules::parse_rule(
            "AND,((IN-TYPE,TAILSCALE),(IN-USER,alice.tailnet.example)),TS-ECHO",
            &meow_rules::ParserContext::empty(),
        )
        .unwrap();
        let fallback = Box::new(meow_rules::final_rule::FinalRule::new("REJECT"));
        tunnel.update_rules(vec![rule, fallback]);

        let (mock_node, to_listener_tx, mut from_listener_rx) = MockNodeSimple::new();
        let handle_dyn: Arc<dyn TailscaleControlHandle> = mock_node;

        let guard = TailscaleListener::new(
            tunnel.clone(),
            Arc::clone(&handle_dyn),
            TailscaleListenerSpec::default(),
        )
        .with_name("ts-in")
        .spawn()
        .unwrap();

        // Second attach on the same node must reject with AddrInUse.
        assert!(TailscaleListener::new(
            tunnel,
            Arc::clone(&handle_dyn),
            TailscaleListenerSpec::default()
        )
        .spawn()
        .is_err());

        // 1. Test inner UDP datagram routing end-to-end:
        let peer_udp_pkt = build_udp_reply(
            "100.64.0.9:41000".parse().unwrap(),
            "198.51.100.88:9000".parse().unwrap(),
            b"hello-udp",
            1280,
        )
        .unwrap();
        to_listener_tx
            .send(TailscaleInboundPacket {
                peer_identity: SmolStr::new("alice.tailnet.example"),
                packet: peer_udp_pkt,
            })
            .await
            .unwrap();

        let reply_pkt = tokio::time::timeout(Duration::from_secs(3), from_listener_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let parsed = parse_inner_ip(&reply_pkt).unwrap();
        assert_eq!(parsed.src, "198.51.100.88".parse::<IpAddr>().unwrap());
        assert_eq!(parsed.dst, "100.64.0.9".parse::<IpAddr>().unwrap());
        let (_, _, udp_body) = parse_udp_datagram(parsed.l4).unwrap();
        assert_eq!(udp_body, b"echo:hello-udp");

        // 2. Test inner TCP stream routing end-to-end via an in-memory client smoltcp stack:
        let mut client_dev = ChannelDevice::new(1280);
        let mut client_cfg = IfaceConfig::new(HardwareAddress::Ip);
        client_cfg.random_seed = 0x1234_5678;
        let mut client_iface = Interface::new(client_cfg, &mut client_dev, SmolInstant::now());
        let client_v4 = smoltcp::wire::Ipv4Address::new(100, 64, 0, 9);
        client_iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(client_v4.into(), 32));
        });
        client_iface
            .routes_mut()
            .add_default_ipv4_route(client_v4)
            .unwrap();
        let mut client_sockets = SocketSet::new(vec![]);
        let mut cli_sock = SmolTcpSocket::new(
            tcp::SocketBuffer::new(vec![0u8; 16384]),
            tcp::SocketBuffer::new(vec![0u8; 16384]),
        );
        let remote_ep = IpEndpoint::new(
            smoltcp::wire::Ipv4Address::new(198, 51, 100, 88).into(),
            8080,
        );
        cli_sock
            .connect(client_iface.context(), remote_ep, 42000)
            .unwrap();
        let cli_h = client_sockets.add(cli_sock);

        let mut sent_payload = false;
        let mut tcp_received = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            let _ = client_iface.poll(SmolInstant::now(), &mut client_dev, &mut client_sockets);
            while let Some(tx_pkt) = client_dev.tx_queue.pop_front() {
                to_listener_tx
                    .send(TailscaleInboundPacket {
                        peer_identity: SmolStr::new("alice.tailnet.example"),
                        packet: Bytes::from(tx_pkt),
                    })
                    .await
                    .unwrap();
            }
            {
                let sock = client_sockets.get_mut::<SmolTcpSocket>(cli_h);
                if sock.can_send() && !sent_payload {
                    sock.send_slice(b"hello-tcp").unwrap();
                    sent_payload = true;
                }
                if sock.can_recv() {
                    sock.recv(|data| {
                        tcp_received.extend_from_slice(data);
                        (data.len(), ())
                    })
                    .unwrap();
                    if tcp_received == b"hello-tcp" {
                        break;
                    }
                }
            }
            if let Ok(Some(rx_pkt)) =
                tokio::time::timeout(Duration::from_millis(15), from_listener_rx.recv()).await
            {
                client_dev.push_rx(rx_pkt);
                client_dev.fill_rx_queue();
            }
        }
        assert_eq!(tcp_received, b"hello-tcp");

        {
            let records = seen.lock();
            assert_eq!(records.len(), 2);
            assert_eq!(
                records[0],
                (
                    ConnType::Tailscale,
                    Some(SmolStr::new("alice.tailnet.example")),
                    Network::Udp
                )
            );
            assert_eq!(
                records[1],
                (
                    ConnType::Tailscale,
                    Some(SmolStr::new("alice.tailnet.example")),
                    Network::Tcp
                )
            );
        }

        guard.wait().await;
    }

    #[tokio::test]
    async fn tailscale_listener_bulk_tcp_upgrades_to_phase2_split_relay_with_pacer() {
        const BULK_LEN: usize = 512 * 1024;

        let resolver = Arc::new(meow_dns::Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
        ));
        let tunnel = Tunnel::new(resolver);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut res = meow_config::rebuild_from_raw(&Default::default()).unwrap();
        let echo: Arc<dyn Proxy> = Arc::new(RecordingEchoAdapter {
            health: ProxyHealth::new(),
            seen: Arc::clone(&seen),
        });
        res.proxies.insert(SmolStr::new("TS-ECHO"), echo);
        tunnel.update_proxies(res.proxies, res.dialer_registry);
        let rule = meow_rules::parse_rule(
            "IN-TYPE,TAILSCALE,TS-ECHO",
            &meow_rules::ParserContext::empty(),
        )
        .unwrap();
        tunnel.update_rules(vec![rule]);

        let (peer_to_listener_tx, peer_to_listener_rx) = mpsc::channel(4096);
        let (listener_to_peer_tx, mut from_listener_rx) = mpsc::channel(4096);
        let mock_node = Arc::new(MockNodeSimple {
            attached: AtomicBool::new(false),
            bridge: Mutex::new(Some(TailscaleInboundBridge {
                rx: peer_to_listener_rx,
                tx: listener_to_peer_tx,
            })),
            route: TailnetRouteHandle::new(),
        });
        let guard = TailscaleListener::new(tunnel, mock_node, TailscaleListenerSpec::default())
            .with_name("ts-bulk")
            .spawn()
            .unwrap();

        let mut client_dev = ChannelDevice::new(1280);
        let mut client_cfg = IfaceConfig::new(HardwareAddress::Ip);
        client_cfg.random_seed = 0x55aa_1234;
        let mut client_iface = Interface::new(client_cfg, &mut client_dev, SmolInstant::now());
        let client_v4 = smoltcp::wire::Ipv4Address::new(100, 64, 0, 9);
        client_iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(client_v4.into(), 32));
        });
        client_iface
            .routes_mut()
            .add_default_ipv4_route(client_v4)
            .unwrap();
        let mut client_sockets = SocketSet::new(vec![]);
        let mut cli_sock = SmolTcpSocket::new(
            tcp::SocketBuffer::new(vec![0u8; 512 * 1024]),
            tcp::SocketBuffer::new(vec![0u8; 512 * 1024]),
        );
        cli_sock.set_nagle_enabled(false);
        cli_sock.set_ack_delay(Some(smoltcp::time::Duration::from_millis(1)));
        cli_sock
            .connect(
                client_iface.context(),
                IpEndpoint::new(
                    smoltcp::wire::Ipv4Address::new(198, 51, 100, 88).into(),
                    8443,
                ),
                43000,
            )
            .unwrap();
        let cli_h = client_sockets.add(cli_sock);

        let payload: Vec<u8> = (0..BULK_LEN)
            .map(|i| ((i.wrapping_mul(73)).wrapping_add(19) & 0xff) as u8)
            .collect();
        let mut sent_off = 0usize;
        let mut close_sent = false;
        let mut received = Vec::with_capacity(BULK_LEN);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);

        while tokio::time::Instant::now() < deadline && received.len() < BULK_LEN {
            for _ in 0..32 {
                client_dev.fill_rx_queue();
                if matches!(
                    client_iface.poll(SmolInstant::now(), &mut client_dev, &mut client_sockets),
                    smoltcp::iface::PollResult::None
                ) && client_dev.rx_hold.is_empty()
                {
                    break;
                }
            }
            {
                let sock = client_sockets.get_mut::<SmolTcpSocket>(cli_h);
                while sent_off < payload.len() && sock.can_send() {
                    match sock.send_slice(&payload[sent_off..]) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => sent_off += n,
                    }
                }
                if sent_off == payload.len() && !close_sent && sock.may_send() {
                    sock.close();
                    close_sent = true;
                }
                while sock.can_recv() {
                    let _ = sock.recv(|data| {
                        received.extend_from_slice(data);
                        (data.len(), ())
                    });
                }
            }
            let _ = client_iface.poll(SmolInstant::now(), &mut client_dev, &mut client_sockets);
            while let Some(tx_pkt) = client_dev.tx_queue.pop_front() {
                peer_to_listener_tx
                    .send(TailscaleInboundPacket {
                        peer_identity: SmolStr::new("bob.tailnet.example"),
                        packet: Bytes::from(tx_pkt),
                    })
                    .await
                    .unwrap();
            }
            if received.len() >= BULK_LEN {
                break;
            }
            if let Ok(Some(rx_pkt)) =
                tokio::time::timeout(Duration::from_millis(5), from_listener_rx.recv()).await
            {
                client_dev.push_rx(rx_pkt);
                while let Ok(more) = from_listener_rx.try_recv() {
                    client_dev.push_rx(more);
                }
            }
        }

        assert_eq!(seen.lock().len(), 1);
        assert_eq!(received.len(), BULK_LEN);
        assert_eq!(received, payload);
        guard.wait().await;
    }
}
