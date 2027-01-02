//! UoT v2 association for the `type: anytls` inbound — sing-box
//! udp-over-tcp carried on a normal AnyTLS logical stream whose SOCKS
//! destination is exactly `sp.v2.udp-over-tcp.arpa:0`.
//!
//! Wire contract (`meow_transport::anytls::uot` owns the codec): once per stream,
//! `isConnect u8 | <socks addr>`; then per packet —
//! Connect: `len u16be | payload`, one fixed destination;
//! Bind: `<uot addr> | len u16be | payload`, a destination per packet
//! (the uot family table `0x00/0x01/0x02`, NOT the SOCKS5 one).
//!
//! Every destination gets a bounded session routed like SOCKS5-UDP's:
//! `pre_handle_metadata` → `pre_resolve` → `resolve_udp_dst` → counted
//! `TunnelInner::dial_udp`, with the rule snapshot pinned across the
//! dial, an outbound-binding flush watch, LRU-idle eviction and a
//! bounded per-session packet queue. Replies write back onto the same
//! logical stream through a single ordered writer — the UoT stream is
//! the association's whole lifetime scope; when it dies every session
//! is torn down with it.

use bytes::Bytes;
use meow_common::atomic::AtomicU;
use meow_common::Metadata;
use meow_transport::anytls::session::StreamIo;
use meow_transport::anytls::uot::{self, UotAddr};
use meow_tunnel::TunnelInner;
use smol_str::SmolStr;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tracing::debug;

use crate::udp_assoc::{
    abort_all_flows, build_udp_metadata, establish_udp_flow, evict_lru_if_full, now_ms,
    pump_upstream_writes, sweep_idle_flows, touch_activity, DeadOnExit, EstablishedUdpFlow,
    FlowEntry, FlowMetaCtx, MeterCharge, QueuedPacket, FLOW_QUEUE, MAX_ASSOC_FLOWS, SWEEP_INTERVAL,
};

const MAX_UOT_SESSIONS: usize = MAX_ASSOC_FLOWS;
const SESSION_QUEUE: usize = FLOW_QUEUE;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum UotKey {
    Addr(SocketAddr),
    Host(SmolStr, u16),
}

impl UotKey {
    fn of(addr: &UotAddr) -> Self {
        match addr {
            UotAddr::Ip(sa) => UotKey::Addr(*sa),
            UotAddr::Domain(host, port) => UotKey::Host(Metadata::lower_host(host), *port),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum ReplyForm {
    Connect,
    Bind,
}

/// Drive one UoT v2 association until the stream ends. `io` has already
/// consumed the SOCKS destination (the v2 marker) and the SynAck the
/// caller queued; the UoT request line is read here.
pub(crate) async fn run_uot_stream(
    mut io: StreamIo,
    inner: Arc<TunnelInner>,
    flow: &crate::anytls::FlowCtx,
) {
    let peer = flow.peer;
    let (is_connect, request_dest) = match tokio::time::timeout(
        crate::DEFAULT_HANDSHAKE_TIMEOUT,
        uot::read_uot_request(&mut io),
    )
    .await
    {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            if !uot::is_eof(&e) {
                debug!("anytls uot stream {}: bad request: {e}", io.id());
            }
            return;
        }
        Err(_) => {
            debug!("anytls uot stream {}: request read timed out", io.id());
            return;
        }
    };
    if let Some(dest) = &request_dest {
        if dest.port() == 0 {
            debug!(
                "anytls uot stream {}: rejecting connect target port 0",
                io.id()
            );
            return;
        }
        if let UotAddr::Domain(host, _) = dest {
            if !meow_common::is_valid_host(host) {
                debug!("anytls uot stream {}: invalid connect target host", io.id());
                return;
            }
        }
    }
    let reply_form = if is_connect {
        ReplyForm::Connect
    } else {
        ReplyForm::Bind
    };
    debug!(
        "anytls uot stream {} from {peer}: {} association",
        io.id(),
        if is_connect { "connect" } else { "bind" }
    );

    // Single ordered writer: session reply tasks enqueue encoded UoT
    // packets here so frame interleaving is impossible. Bounded — a
    // stalled stream must not let replies pile up unbounded (the
    // session queue's budget already covers the datagrams themselves).
    // `Bytes` moves the codec's output straight to the writer — no copy.
    let (out_tx, mut out_rx) = mpsc::channel::<Bytes>(SESSION_QUEUE * 2);
    let writer = {
        let mut w = io.clone();
        tokio::spawn(async move {
            while let Some(pkt) = out_rx.recv().await {
                if w.write_all(&pkt).await.is_err() {
                    break;
                }
            }
            let _ = w.flush().await;
            w
        })
    };

    let sessions: Arc<parking_lot::Mutex<HashMap<UotKey, FlowEntry>>> =
        Arc::new(parking_lot::Mutex::new(HashMap::new()));
    let pending_bytes = Arc::clone(&flow.uot_pending_bytes);
    let session_flow_slots = Arc::clone(&flow.uot_flow_slots);
    let sweeper = tokio::spawn({
        let sessions = Arc::clone(&sessions);
        async move {
            let mut tick = tokio::time::interval(SWEEP_INTERVAL);
            tick.tick().await; // first tick fires immediately — skip it
            loop {
                tick.tick().await;
                sweep_idle_flows(&mut sessions.lock());
            }
        }
    });
    let mut guard = AssociationGuard {
        sessions: Arc::clone(&sessions),
        writer,
        sweeper,
    };

    let connect_key = if is_connect {
        request_dest.as_ref().map(UotKey::of)
    } else {
        None
    };
    let ctx = FlowMetaCtx {
        conn_type: meow_common::ConnType::Anytls,
        peer: flow.peer,
        in_name: &flow.in_name,
        in_port: flow.in_port,
        user: &flow.user,
        route_override: flow.route_override.as_ref(),
    };

    // Per-association read loop: decode packets, dispatch to (possibly
    // new) per-target sessions. `sessions` is only mutated here plus the
    // sweeper — the lock hand-off is momentary both ways.
    let read_result: Result<(), ()> = async {
        loop {
            if out_tx.is_closed() {
                break Err(());
            }
            let (key, payload) = if is_connect {
                let payload = match uot::read_uot_packet(&mut io).await {
                    Ok(p) => p,
                    Err(e) => {
                        if !uot::is_eof(&e) {
                            debug!("anytls uot stream {}: packet read: {e}", io.id());
                        }
                        return Err(());
                    }
                };
                (connect_key.clone().expect("connect key set"), payload)
            } else {
                // Bind: `<uot addr> | len | payload`. A bad address ends
                // the association — the stream has no resync boundary.
                let addr = match uot::read_uot_addr(&mut io).await {
                    Ok(a) => a,
                    Err(e) => {
                        if !uot::is_eof(&e) {
                            debug!("anytls uot stream {}: addr read: {e}", io.id());
                        }
                        return Err(());
                    }
                };
                let payload = match uot::read_uot_packet(&mut io).await {
                    Ok(p) => p,
                    Err(e) => {
                        if !uot::is_eof(&e) {
                            debug!("anytls uot stream {}: packet read: {e}", io.id());
                        }
                        return Err(());
                    }
                };
                if addr.port() == 0 {
                    debug!(
                        "anytls uot stream {}: dropping datagram with port 0",
                        io.id()
                    );
                    continue;
                }
                if let UotAddr::Domain(host, _) = &addr {
                    if !meow_common::is_valid_host(host) {
                        debug!(
                            "anytls uot stream {}: dropping datagram with invalid target host",
                            io.id()
                        );
                        continue;
                    }
                }
                (UotKey::of(&addr), payload)
            };

            // The target for a (possibly new) session — `dest` is the
            // wire address; domain targets resolve inside the session
            // task so a slow lookup cannot stall this read loop.
            let dest_for_new = if is_connect {
                request_dest.clone().expect("connect carries a destination")
            } else {
                match &key {
                    UotKey::Addr(sa) => UotAddr::Ip(*sa),
                    UotKey::Host(host, port) => UotAddr::Domain(host.to_string(), *port),
                }
            };

            // Deliver or spawn (bounded across ALL UoT streams of this session).
            let deliver = live_session_sender(&mut sessions.lock(), &key);
            let tx = match deliver {
                Some(tx) => tx,
                None => {
                    let evicted = evict_lru_if_full(&mut sessions.lock(), MAX_UOT_SESSIONS);
                    if let Some(old) = evicted {
                        old.kill();
                    }
                    let Ok(flow_permit) = Arc::clone(&session_flow_slots).try_acquire_owned()
                    else {
                        debug!(
                            "anytls uot stream {}: session-wide UoT flow cap reached, dropping datagram",
                            io.id()
                        );
                        continue;
                    };
                    let session = spawn_uot_session(
                        Arc::clone(&inner),
                        &dest_for_new,
                        &ctx,
                        out_tx.clone(),
                        reply_form,
                        flow_permit,
                    );
                    let tx = session.tx.clone();
                    sessions.lock().insert(key.clone(), session);
                    tx
                }
            };

            let Some(charge) = MeterCharge::acquire(&pending_bytes, payload.len()) else {
                debug!(
                    "anytls uot stream {}: queued byte budget exhausted, dropping datagram",
                    io.id()
                );
                continue;
            };
            match tx.try_send(QueuedPacket {
                bytes: payload,
                _charge: charge,
            }) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(queued)) => {
                    // Queue saturated — drop this datagram (UDP semantics:
                    // never block the stream for one target's backlog).
                    drop(queued);
                    debug!(
                        "anytls uot stream {}: session queue full, dropping datagram",
                        io.id()
                    );
                }
                Err(mpsc::error::TrySendError::Closed(queued)) => {
                    // Session died between lookup and send — remove the
                    // corpse so the next packet respawns it.
                    drop(queued);
                    sessions.lock().remove(&key);
                }
            }
        }
    }
    .await;

    abort_all_flows(&mut guard.sessions.lock());
    guard.sweeper.abort();
    drop(out_tx);
    if read_result.is_ok() {
        match tokio::time::timeout(std::time::Duration::from_secs(2), &mut guard.writer).await {
            Ok(Ok(w)) => w.close(),
            _ => {
                guard.writer.abort();
                io.close();
            }
        }
    } else {
        guard.writer.abort();
        io.close();
    }
}

struct AssociationGuard {
    sessions: Arc<parking_lot::Mutex<HashMap<UotKey, FlowEntry>>>,
    writer: tokio::task::JoinHandle<StreamIo>,
    sweeper: tokio::task::JoinHandle<()>,
}

impl Drop for AssociationGuard {
    fn drop(&mut self) {
        abort_all_flows(&mut self.sessions.lock());
        self.sweeper.abort();
        self.writer.abort();
    }
}

// A controller DELETE can finish between datagrams. Evict the retired
// entry before the capacity check so the first packet for that destination
// starts a new session without evicting a different, live flow.
fn live_session_sender(
    sessions: &mut HashMap<UotKey, FlowEntry>,
    key: &UotKey,
) -> Option<mpsc::Sender<QueuedPacket>> {
    let session = sessions.get(key)?;
    if session.tx.is_closed() {
        sessions.remove(key);
        return None;
    }
    touch_activity(&session.last_activity);
    Some(session.tx.clone())
}

fn spawn_uot_session(
    inner: Arc<TunnelInner>,
    dest: &UotAddr,
    ctx: &FlowMetaCtx<'_>,
    out_tx: mpsc::Sender<Bytes>,
    reply_form: ReplyForm,
    flow_permit: tokio::sync::OwnedSemaphorePermit,
) -> FlowEntry {
    let (tx, rx) = mpsc::channel::<QueuedPacket>(SESSION_QUEUE);
    let last_activity = Arc::new(AtomicU::new(now_ms()));
    let dead = Arc::new(AtomicBool::new(false));

    let (dst_ip, host, dst_port) = match dest {
        UotAddr::Ip(sa) => (Some(sa.ip()), SmolStr::default(), sa.port()),
        UotAddr::Domain(h, p) => (None, Metadata::lower_host(h), *p),
    };
    let (metadata, claimed) = build_udp_metadata(dst_ip, host, dst_port, ctx);

    let task = tokio::spawn(run_uot_session(
        inner,
        metadata,
        claimed,
        UotSessionIo {
            rx,
            out_tx,
            reply_form,
            last_activity: Arc::clone(&last_activity),
            dead: Arc::clone(&dead),
            _flow_permit: Some(flow_permit),
        },
    ));

    FlowEntry {
        tx,
        last_activity,
        dead,
        task: task.abort_handle(),
    }
}

struct UotSessionIo {
    rx: mpsc::Receiver<QueuedPacket>,
    out_tx: mpsc::Sender<Bytes>,
    reply_form: ReplyForm,
    last_activity: Arc<AtomicU>,
    dead: Arc<AtomicBool>,
    _flow_permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

async fn run_uot_session(
    inner: Arc<TunnelInner>,
    mut metadata: Metadata,
    claimed: Option<SocketAddr>,
    io: UotSessionIo,
) {
    let UotSessionIo {
        mut rx,
        out_tx,
        reply_form,
        last_activity,
        dead,
        _flow_permit,
    } = io;
    let _dead_guard = DeadOnExit(Arc::clone(&dead));
    let mut flush = inner.udp_flush_watch();

    let EstablishedUdpFlow {
        conn,
        _conn_guard,
        dst_addr,
        ..
    } = match establish_udp_flow(&inner, &mut metadata, claimed).await {
        Ok(v) => v,
        Err(e) => {
            debug!("anytls uot session to {}: {e}", metadata.remote_address());
            return;
        }
    };

    let mut rbuf = vec![0u8; 65535];
    let reply = async {
        while let Ok((m, src)) = conn.read_packet(&mut rbuf).await {
            let pkt = match reply_form {
                ReplyForm::Connect => uot::encode_uot_packet_simple(&rbuf[..m]),
                ReplyForm::Bind => uot::encode_uot_packet_from(&rbuf[..m], &src),
            };
            let Ok(pkt) = pkt else { break };
            if out_tx.send(pkt).await.is_err() {
                break;
            }
            touch_activity(&last_activity);
        }
    };
    tokio::pin!(reply);
    let writer = pump_upstream_writes(
        "anytls uot session",
        conn.as_ref(),
        dst_addr,
        &mut rx,
        &mut flush,
        &last_activity,
    );
    tokio::pin!(writer);
    tokio::select! {
        () = conn.controller_closed() => {}
        _ = &mut reply => {}
        _ = &mut writer => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meow_common::ProxyPacketConn;
    use std::sync::atomic::{AtomicUsize as StdAtomicUsize, Ordering};
    use std::time::Duration;

    #[derive(Clone, Copy)]
    enum ProbeRead {
        Dying,
        Parked,
        Reply,
    }

    /// Packet conn reporting `close()` through a shared probe; each
    /// direction's behavior is chosen at construction:
    ///  - `Dying`: read fails instantly, write parks — the N01 shape.
    ///    The reply arm terminating FIRST used to leave `run_uot_session`
    ///    awaiting an already-consumed reply `JoinHandle` (panic, and an
    ///    abort under `panic = "abort"`).
    ///  - `Parked`: both directions park — the N04 shape; aborting the
    ///    session task mid-life must still run `close`.
    ///  - `Reply`: reply immediately so a full output queue parks the relay.
    struct ProbeConn {
        closed: AtomicBool,
        probe: Arc<AtomicBool>,
        read: ProbeRead,
    }

    #[async_trait::async_trait]
    impl ProxyPacketConn for ProbeConn {
        async fn read_packet(&self, buf: &mut [u8]) -> meow_common::Result<(usize, SocketAddr)> {
            match self.read {
                ProbeRead::Dying => Err(meow_common::MeowError::Proxy("upstream closed".into())),
                ProbeRead::Parked => std::future::pending().await,
                ProbeRead::Reply => {
                    buf[0] = 42;
                    Ok((1, "1.2.3.4:443".parse().unwrap()))
                }
            }
        }
        async fn write_packet(
            &self,
            _buf: &[u8],
            _addr: &SocketAddr,
        ) -> meow_common::Result<usize> {
            std::future::pending().await
        }
        fn local_addr(&self) -> meow_common::Result<SocketAddr> {
            Ok("127.0.0.1:0".parse().unwrap())
        }
        fn close(&self) -> meow_common::Result<()> {
            self.closed.store(true, Ordering::SeqCst);
            self.probe.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    /// One proxy whose every `dial_udp` hands back a fresh `ProbeConn`.
    struct ProbeUdpProxy {
        read: ProbeRead,
        probe: Arc<AtomicBool>,
        dials: StdAtomicUsize,
        health: meow_common::ProxyHealth,
    }

    #[async_trait::async_trait]
    impl meow_common::ProxyAdapter for ProbeUdpProxy {
        fn name(&self) -> &str {
            "probe-udp"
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
        ) -> meow_common::Result<Box<dyn ProxyPacketConn>> {
            self.dials.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(ProbeConn {
                closed: AtomicBool::new(false),
                probe: Arc::clone(&self.probe),
                read: self.read,
            }))
        }
        fn health(&self) -> &meow_common::ProxyHealth {
            &self.health
        }
    }

    impl meow_common::Proxy for ProbeUdpProxy {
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

    fn tunnel_to(proxy: &Arc<ProbeUdpProxy>) -> meow_tunnel::Tunnel {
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
            "probe-udp".into(),
            Arc::clone(proxy) as Arc<dyn meow_common::Proxy>,
        );
        tunnel.update_proxies(proxies, res.dialer_registry);
        tunnel.update_rules(vec![Box::new(meow_rules::final_rule::FinalRule::new(
            "probe-udp",
        ))]);
        tunnel
    }

    fn udp_metadata() -> Metadata {
        Metadata {
            network: meow_common::Network::Udp,
            conn_type: meow_common::ConnType::Anytls,
            dst_ip: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4))),
            dst_port: 443,
            ..Default::default()
        }
    }

    fn harness(read: ProbeRead) -> (Arc<ProbeUdpProxy>, meow_tunnel::Tunnel, Arc<AtomicBool>) {
        let probe = Arc::new(AtomicBool::new(false));
        let proxy = Arc::new(ProbeUdpProxy {
            read,
            probe: Arc::clone(&probe),
            dials: StdAtomicUsize::new(0),
            health: meow_common::ProxyHealth::new(),
        });
        let tunnel = tunnel_to(&proxy);
        (proxy, tunnel, probe)
    }

    /// N01 regression: reply-side termination must retire the session
    /// cleanly — the directions are in-scope futures, so the winner is
    /// never awaited a second time — and the conn guard must still
    /// close the upstream socket.
    #[tokio::test]
    async fn reply_side_death_retires_session_and_closes_conn() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (_proxy, tunnel, probe) = harness(ProbeRead::Dying);
            let (_tx, rx) = mpsc::channel::<QueuedPacket>(4);
            let (out_tx, _out_rx) = mpsc::channel::<Bytes>(4);
            let dead = Arc::new(AtomicBool::new(false));
            run_uot_session(
                Arc::clone(tunnel.inner()),
                udp_metadata(),
                None,
                UotSessionIo {
                    rx,
                    out_tx,
                    reply_form: ReplyForm::Connect,
                    last_activity: Arc::new(AtomicU::new(now_ms())),
                    dead: Arc::clone(&dead),
                    _flow_permit: None,
                },
            )
            .await;
            assert!(dead.load(Ordering::SeqCst), "dead flag not set");
            assert!(probe.load(Ordering::SeqCst), "conn never closed");
        })
        .await
        .expect("run_uot_session did not retire on reply death");
    }

    /// DELETE must wake the owner even when neither half is in packet I/O:
    /// the reply is waiting for stream capacity and the writer for ingress.
    #[tokio::test]
    async fn controller_delete_closes_backpressured_session() {
        for all in [false, true] {
            let (_proxy, tunnel, probe) = harness(ProbeRead::Reply);
            let stats = tunnel.statistics();
            let (tx, rx) = mpsc::channel::<QueuedPacket>(1);
            let (out_tx, out_rx) = mpsc::channel::<Bytes>(1);
            out_tx.try_send(Bytes::from_static(b"full")).unwrap();
            let dead = Arc::new(AtomicBool::new(false));
            let task = tokio::spawn(run_uot_session(
                Arc::clone(tunnel.inner()),
                udp_metadata(),
                None,
                UotSessionIo {
                    rx,
                    out_tx,
                    reply_form: ReplyForm::Connect,
                    last_activity: Arc::new(AtomicU::new(now_ms())),
                    dead: Arc::clone(&dead),
                    _flow_permit: None,
                },
            ));
            tokio::time::timeout(Duration::from_secs(5), async {
                while stats.snapshot().1 == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the reply must have left read_packet");
            assert_eq!(stats.snapshot(), (0, 1));
            assert!(!task.is_finished());
            let key = UotKey::Addr("127.0.0.1:443".parse().unwrap());
            let entry = FlowEntry {
                tx: tx.clone(),
                last_activity: Arc::new(AtomicU::new(now_ms())),
                dead: Arc::clone(&dead),
                task: task.abort_handle(),
            };
            let mut sessions = HashMap::from([(key.clone(), entry)]);
            assert!(live_session_sender(&mut sessions, &key).is_some());
            if all {
                assert_eq!(stats.close_all_connections_counted(), 1);
            } else {
                stats.close_connection(stats.active_connections()[0].id);
            }
            tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("DELETE must retire the flow without draining either queue")
                .unwrap();
            assert!(tx.is_closed() && out_rx.is_closed());
            assert!(dead.load(Ordering::SeqCst));
            assert!(probe.load(Ordering::SeqCst), "socket left open");
            assert!(live_session_sender(&mut sessions, &key).is_none());
            assert!(sessions.is_empty());
        }
    }

    /// N04: a session task aborted mid-life must still close its conn —
    /// the guard's Drop covers cancellation, not only the normal tail.
    #[tokio::test]
    async fn aborted_session_task_still_closes_conn() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (proxy, tunnel, probe) = harness(ProbeRead::Parked);
            let (_tx, rx) = mpsc::channel::<QueuedPacket>(4);
            let (out_tx, _out_rx) = mpsc::channel::<Bytes>(4);
            let dead = Arc::new(AtomicBool::new(false));
            let task = tokio::spawn(run_uot_session(
                Arc::clone(tunnel.inner()),
                udp_metadata(),
                None,
                UotSessionIo {
                    rx,
                    out_tx,
                    reply_form: ReplyForm::Connect,
                    last_activity: Arc::new(AtomicU::new(now_ms())),
                    dead,
                    _flow_permit: None,
                },
            ));
            // Wait until the session actually dialed (conn exists to
            // close), then abort mid-life.
            let dialed = tokio::time::timeout(Duration::from_secs(2), async {
                while proxy.dials.load(Ordering::Relaxed) == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await;
            assert!(dialed.is_ok(), "session never dialed");
            task.abort();
            let _ = task.await;
            assert!(
                probe.load(Ordering::SeqCst),
                "aborted session left its conn open"
            );
        })
        .await
        .expect("abort test timed out");
    }
}
