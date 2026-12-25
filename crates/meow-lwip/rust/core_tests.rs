//! Netstack-level regressions for the core's pcb lifecycle.
//!
//! No root and no TUN device: the test plays the TUN peer, writing
//! hand-built IPv4/TCP frames into the `NetStack` sink and parsing the
//! stack's replies off its stream. Zeroed checksums and arbitrary
//! addresses are fine because inbound checksum checks are off
//! (`CHECKSUM_CHECK_*` = 0 in `lwipopts.h`) and this fork's
//! `ip4_input_accept` takes any destination (`TUN2SOCKS`).
//!
//! lwIP state is process-global and only one stack generation may be live
//! at a time (see the `core` module docs), while `cargo test` runs tests on
//! parallel threads. The test therefore tears its stack down and awaits
//! `core_done` before returning, and every stack-building test holds
//! [`STACK_LOCK`] for its whole body.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use futures::stream::{SplitSink, SplitStream};
use futures::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{timeout, timeout_at, Instant};

use crate::lwip::MEMP_NUM_TCP_PCB;
use crate::NetStack;

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const SERVER: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 5);
const SERVER_PORT: u16 = 80;
/// Client ISN for every connection; nothing here comes near wrapping it.
const CLIENT_ISN: u32 = 1000;
/// Bound on each wait for the stack. Every awaited reply is sent
/// synchronously from `tcp_input` or a core command, never from an lwIP
/// timer, so this only trips when the expected segment never comes.
const STEP_TIMEOUT: Duration = Duration::from_secs(5);

/// Serializes the stack-building tests (one live generation per process).
static STACK_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A segment the stack emitted, reduced to the fields the test checks.
#[derive(Debug, Clone, Copy)]
struct Seg {
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    /// TCP payload length.
    len: usize,
}

/// IPv4 + TCP frame from `CLIENT:sport` to `SERVER:SERVER_PORT`, without
/// options, with zeroed checksums.
fn tcp_frame(sport: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let total = u16::try_from(40 + payload.len()).expect("test payload fits one frame");
    let mut f = Vec::with_capacity(usize::from(total));
    f.extend_from_slice(&[0x45, 0]); // IPv4, IHL 5; TOS
    f.extend_from_slice(&total.to_be_bytes());
    f.extend_from_slice(&[0, 0, 0, 0]); // id; flags / fragment offset
    f.extend_from_slice(&[64, 6, 0, 0]); // TTL; protocol TCP; header checksum
    f.extend_from_slice(&CLIENT.octets());
    f.extend_from_slice(&SERVER.octets());
    f.extend_from_slice(&sport.to_be_bytes());
    f.extend_from_slice(&SERVER_PORT.to_be_bytes());
    f.extend_from_slice(&seq.to_be_bytes());
    f.extend_from_slice(&ack.to_be_bytes());
    f.extend_from_slice(&[0x50, flags]); // data offset 5; flags
    f.extend_from_slice(&u16::MAX.to_be_bytes()); // window
    f.extend_from_slice(&[0, 0, 0, 0]); // checksum; urgent pointer
    f.extend_from_slice(payload);
    f
}

fn parse(frame: &[u8]) -> Option<Seg> {
    if frame.len() < 40 || frame[0] >> 4 != 4 || frame[9] != 6 {
        return None;
    }
    let ihl = usize::from(frame[0] & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([frame[2], frame[3]]));
    let tcp = frame.get(ihl..total)?;
    let doff = usize::from(tcp.get(12)? >> 4) * 4;
    Some(Seg {
        dport: u16::from_be_bytes([tcp[2], tcp[3]]),
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        flags: tcp[13],
        len: tcp.len().checked_sub(doff)?,
    })
}

/// The TUN side of the netstack.
struct Peer {
    sink: SplitSink<NetStack, Vec<u8>>,
    egress: SplitStream<NetStack>,
}

impl Peer {
    async fn send(&mut self, sport: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) {
        self.sink
            .send(tcp_frame(sport, seq, ack, flags, payload))
            .await
            .expect("netstack ingress closed");
    }

    /// Reads egress until a segment satisfies `pred`. Returns every
    /// segment read on the way, the match last.
    async fn read_until(&mut self, what: &str, pred: impl Fn(&Seg) -> bool) -> Vec<Seg> {
        let deadline = Instant::now() + STEP_TIMEOUT;
        let mut seen = Vec::new();
        loop {
            let frame = timeout_at(deadline, self.egress.next())
                .await
                .unwrap_or_else(|_| panic!("timed out waiting for {what}; saw {seen:?}"))
                .unwrap_or_else(|| panic!("egress closed while waiting for {what}"))
                .expect("egress error");
            if let Some(seg) = parse(&frame) {
                seen.push(seg);
                if pred(&seg) {
                    return seen;
                }
            }
        }
    }

    async fn expect(&mut self, what: &str, pred: impl Fn(&Seg) -> bool) -> Seg {
        let seen = self.read_until(what, pred).await;
        *seen.last().expect("read_until returns the match")
    }

    /// Client half of a three-way handshake from `sport`.
    async fn handshake(&mut self, sport: u16) {
        self.send(sport, CLIENT_ISN, 0, SYN, &[]).await;
        let syn_ack = self
            .expect("SYN-ACK", |s| {
                s.dport == sport && s.flags & (SYN | ACK) == SYN | ACK
            })
            .await;
        self.send(sport, CLIENT_ISN + 1, syn_ack.seq.wrapping_add(1), ACK, &[])
            .await;
    }
}

/// Issue #695 item 1. After we half-close a stream and the peer's FIN
/// moves its pcb to TIME_WAIT, lwIP may free that pcb WITHOUT calling
/// `errf` — `tcp_kill_timewait()` when the pcb pool runs dry, or
/// `tcp_slowtmr()` at 2*TCP_MSL. The core used to keep the pointer as
/// live, so dropping the handle later ran `tcp_arg(NULL)` + `tcp_close` on
/// a memp slot that (free lists are LIFO) already belonged to a new
/// connection: FIN/RST on an unrelated live flow, plus use-after-free.
///
/// Drives the pool-pressure leg: connection A reaches TIME_WAIT with its
/// handle still held, `MEMP_NUM_TCP_PCB` filler connections force lwIP to
/// recycle A's pcb, then A's handle is dropped. Nothing may close any
/// filler, and A must still read the bytes that preceded its EOF.
#[cfg(not(feature = "libc-malloc"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timewait_pcb_recycled_by_lwip_is_not_closed_on_drop() {
    timewait_reclamation_preserves_live_handles(false).await;
}

// libc allocation has no MEMP_NUM_TCP_PCB ceiling, so filling that many
// connections does not prove the TIME_WAIT PCB was freed. Exercise the
// timer-expiry path under both allocators and observe the actual lwIP list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timewait_pcb_expired_by_lwip_is_not_closed_on_drop() {
    timewait_reclamation_preserves_live_handles(true).await;
}

async fn timewait_reclamation_preserves_live_handles(expire: bool) {
    const A_PORT: u16 = 40000;
    const FILLER_BASE: u16 = 20000;

    let _serial = STACK_LOCK.lock().await;
    let (stack, mut listener, _udp) = NetStack::new().unwrap();
    let mut core_done = stack.core_done();
    let (sink, egress) = stack.split();
    let mut peer = Peer { sink, egress };

    // A: accept, then close our side first, as the relay does when the
    // upstream finishes before the client.
    peer.handshake(A_PORT).await;
    let (mut a, _, _) = timeout(STEP_TIMEOUT, listener.next())
        .await
        .expect("A: accept timed out")
        .expect("A: listener closed");
    a.shutdown().await.unwrap();
    let our_fin = peer
        .expect("A: our FIN", |s| s.dport == A_PORT && s.flags & FIN != 0)
        .await;

    // The client ACKs our FIN (FIN_WAIT_2), then sends its last bytes with
    // its own FIN: the pcb enters TIME_WAIT and tcp_recv_cb sees the EOF.
    // lwIP ACKing that FIN marks the transition.
    let our_fin_acked = our_fin.seq.wrapping_add(1);
    let client_seq = CLIENT_ISN + 1;
    peer.send(A_PORT, client_seq, our_fin_acked, ACK, &[]).await;
    peer.send(A_PORT, client_seq, our_fin_acked, FIN | PSH | ACK, b"bye")
        .await;
    let client_fin_acked = client_seq + 3 + 1;
    peer.expect("A: ACK of the client FIN (TIME_WAIT)", |s| {
        s.dport == A_PORT && s.flags & ACK != 0 && s.ack == client_fin_acked
    })
    .await;

    assert_eq!(listener.timewait_count().await, 1, "A must reach TIME_WAIT");
    let pool = if expire {
        listener.expire_timewait().await;
        assert_eq!(
            listener.timewait_count().await,
            0,
            "timer must free A's PCB"
        );
        1
    } else {
        // Fixed-pool pressure evicts A and the LIFO free list reuses its slot.
        usize::try_from(MEMP_NUM_TCP_PCB).unwrap()
    };
    let mut fillers = Vec::with_capacity(pool);
    for i in 0..pool {
        let port = FILLER_BASE + u16::try_from(i).unwrap();
        peer.handshake(port).await;
        let (stream, _, _) = timeout(STEP_TIMEOUT, listener.next())
            .await
            .unwrap_or_else(|_| panic!("filler {i}/{pool}: accept timed out"))
            .expect("listener closed");
        fillers.push(stream);
    }

    assert_eq!(
        listener.timewait_count().await,
        0,
        "TIME_WAIT reclamation must occur before the stale handle is dropped"
    );

    // A's handle outlived its pcb but must still drain what preceded EOF.
    let mut tail = Vec::new();
    timeout(STEP_TIMEOUT, a.read_to_end(&mut tail))
        .await
        .expect("A: read timed out")
        .expect("A: read failed");
    assert_eq!(tail, b"bye");

    // Drop A, then write one byte on the first filler. Both commands travel
    // the core's FIFO command channel, so by the time that byte reaches
    // egress the core has fully handled A's drop; any FIN/RST it caused
    // was emitted ahead of the byte.
    drop(a);
    fillers[0].write_all(b"x").await.unwrap();
    let window = peer
        .read_until("the first filler's byte", |s| {
            s.dport == FILLER_BASE && s.len == 1
        })
        .await;
    let stray: Vec<&Seg> = window
        .iter()
        .filter(|s| s.flags & (FIN | RST) != 0)
        .collect();
    assert!(
        stray.is_empty(),
        "dropping A's handle closed a connection it no longer owns \
         (filler ports start at {FILLER_BASE}): {stray:?}"
    );

    // Orderly teardown, so no later stack in this process inherits a
    // half-live generation: closing ingress stops the core.
    peer.sink.close().await.unwrap();
    timeout(STEP_TIMEOUT, core_done.wait_for(|done| *done))
        .await
        .expect("core teardown timed out")
        .expect("core dropped its done signal");
}

// Closing a stack must retire its TIME_WAIT list before a new TUN can
// reuse the same address and port. Normal TIME_WAIT protection must still
// hold until ingress closes.
#[tokio::test]
async fn time_wait_ends_on_stack_close() {
    time_wait_reuse(Some(true)).await;
}

#[tokio::test]
async fn time_wait_ends_when_stack_pump_is_cancelled() {
    time_wait_reuse(Some(false)).await;
}

#[tokio::test]
async fn time_wait_accepts_fresh_syn_on_live_stack() {
    time_wait_reuse(None).await;
}

// Some(close) replaces the stack after closing or cancelling its pump.
// None reuses the tuple without ending the generation.
async fn time_wait_reuse(close: Option<bool>) {
    const PORT: u16 = 42000;
    const NEW_ISN: u32 = CLIENT_ISN + 1_000_000;

    let _serial = STACK_LOCK.lock().await;
    let (stack, mut listener, udp) = NetStack::new().unwrap();
    let mut done = stack.core_done();
    let (sink, egress) = stack.split();
    let mut peer = Peer { sink, egress };

    // The relay half-closes first. Leave two detached pcbs to exercise
    // removal of more than the list head.
    let mut old_streams = Vec::new();
    for port in [PORT, PORT + 1] {
        peer.handshake(port).await;
        let (mut stream, _, _) = timeout(STEP_TIMEOUT, listener.next())
            .await
            .unwrap()
            .unwrap();
        stream.shutdown().await.unwrap();
        let fin = peer
            .expect("our FIN", |s| s.dport == port && s.flags & FIN != 0)
            .await;
        let ack = fin.seq.wrapping_add(1);
        peer.send(port, CLIENT_ISN + 1, ack, ACK, &[]).await;
        peer.send(port, CLIENT_ISN + 1, ack, FIN | ACK, &[]).await;
        peer.expect("peer FIN acknowledged", |s| {
            s.dport == port && s.ack == CLIENT_ISN + 2
        })
        .await;
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        old_streams.push((stream, ack));
    }
    assert_eq!(listener.timewait_count().await, 2);
    // Replay the actual old SYN, then probe the exact receive boundary.
    peer.send(PORT, CLIENT_ISN, 0, SYN, &[]).await;
    let stale = peer.expect("old ACK", |s| s.dport == PORT).await;
    assert_eq!(stale.flags & (SYN | RST | ACK), ACK);
    assert_eq!(stale.ack, CLIENT_ISN + 2);
    assert_eq!(listener.timewait_count().await, 2);

    peer.send(PORT, CLIENT_ISN + 2, 0, SYN, &[]).await;
    let equal = peer.expect("boundary reset", |s| s.dport == PORT).await;
    assert_ne!(equal.flags & RST, 0);
    peer.send(PORT, NEW_ISN, 0, RST, &[]).await;
    peer.send(PORT, NEW_ISN, 0, SYN | ACK, &[]).await;
    let invalid = peer.expect("old ACK", |s| s.dport == PORT).await;
    assert_eq!(invalid.flags, ACK);
    let half_space = (CLIENT_ISN + 2).wrapping_add(0x8000_0000);
    peer.send(PORT, half_space, 0, SYN, &[]).await;
    let wrapped = peer.expect("half-space ACK", |s| s.dport == PORT).await;
    assert_eq!((wrapped.flags, wrapped.ack), (ACK, CLIENT_ISN + 2));
    peer.send(PORT, NEW_ISN, 0, SYN, b"x").await;
    let with_data = peer.expect("data SYN ACK", |s| s.dport == PORT).await;
    assert_eq!((with_data.flags, with_data.ack), (ACK, CLIENT_ISN + 2));
    peer.send(PORT, NEW_ISN, 0, SYN | FIN, &[]).await;
    let syn_fin = peer.expect("SYN|FIN ACK", |s| s.dport == PORT).await;
    assert_eq!((syn_fin.flags, syn_fin.ack), (ACK, CLIENT_ISN + 2));
    assert_eq!(listener.timewait_count().await, 2);

    if let Some(close) = close {
        drop(listener);
        drop(udp);
        if close {
            peer.sink.close().await.unwrap();
            // Retiring a TIME_WAIT pcb must not send a reset or any other frame.
            assert!(timeout(STEP_TIMEOUT, peer.egress.next())
                .await
                .unwrap()
                .is_none());
        } else {
            let pump = tokio::spawn(async move {
                std::future::pending::<()>().await;
                drop(peer);
            });
            pump.abort();
            assert!(pump.await.unwrap_err().is_cancelled());
        }
        timeout(STEP_TIMEOUT, done.wait_for(|done| *done))
            .await
            .unwrap()
            .unwrap();

        let (stack, new_listener, _udp) = NetStack::new().unwrap();
        listener = new_listener;
        done = stack.core_done();
        let (sink, egress) = stack.split();
        peer = Peer { sink, egress };
    }
    peer.send(PORT, NEW_ISN, 0, SYN, &[]).await;
    let reply = peer.expect("reply to fresh SYN", |s| s.dport == PORT).await;
    assert_eq!(reply.flags & (SYN | RST | ACK), SYN | ACK);
    assert_eq!(reply.ack, NEW_ISN + 1);
    if close.is_none() {
        assert!((reply.seq.wrapping_sub(old_streams[0].1) as i32) > 0);
    }
    assert_eq!(
        listener.timewait_count().await,
        usize::from(close.is_none())
    );
    peer.send(PORT, NEW_ISN + 1, reply.seq.wrapping_add(1), ACK, &[])
        .await;
    let (mut accepted, _, _) = timeout(STEP_TIMEOUT, listener.next())
        .await
        .unwrap()
        .unwrap();
    // A late FIN from the old sequence space and dropping the old handles
    // must not close the new stream, even if the same id was allocated.
    peer.send(PORT, CLIENT_ISN + 1, old_streams[0].1, FIN | ACK, &[])
        .await;
    drop(old_streams);
    peer.send(
        PORT,
        NEW_ISN + 1,
        reply.seq.wrapping_add(1),
        PSH | ACK,
        b"ok",
    )
    .await;
    let mut buf = [0; 2];
    timeout(STEP_TIMEOUT, accepted.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"ok");
    drop(accepted);
    peer.sink.close().await.unwrap();
    timeout(STEP_TIMEOUT, done.wait_for(|done| *done))
        .await
        .unwrap()
        .unwrap();
}

#[cfg(not(feature = "libc-malloc"))]
#[tokio::test]
async fn time_wait_reopen_reuses_matched_slot_under_pool_pressure() {
    use crate::lwip::{
        memp_free, memp_malloc, memp_t_MEMP_TCP_SEG, tcp_active_pcbs, tcp_pcb, tcp_slowtmr,
        tcp_state_CLOSING, tcp_state_ESTABLISHED, tcp_state_LAST_ACK, tcp_state_TIME_WAIT,
        tcp_tw_pcbs,
    };

    const TW_TARGET: u16 = 45000;
    const TW_SIBLING: u16 = 45001;
    const LAST_ACK_PORT: u16 = 45002;
    const CLOSING_PORT: u16 = 45003;
    const EXTRA_PORT: u16 = 45004;
    const FILLER_BASE: u16 = 20000;

    let _serial = STACK_LOCK.lock().await;
    let total = usize::try_from(MEMP_NUM_TCP_PCB).unwrap();
    let mut p = super::LwipCore::build(2048, 8, 1500).unwrap();

    let drain_cmds = |p: &mut super::CoreParts| {
        while let Ok(cmd) = p.core.cmd_rx.try_recv() {
            p.core.handle_cmd(cmd);
        }
    };
    let next_for = |p: &mut super::CoreParts, port: u16| loop {
        let seg = parse(&p.egress_rx.try_recv().expect("a reply frame")).unwrap();
        if seg.dport == port {
            break seg;
        }
    };
    let drain_egress = |p: &mut super::CoreParts| {
        while p.egress_rx.try_recv().is_ok() {}
    };
    let open_sync = |p: &mut super::CoreParts, port: u16, isn: u32| {
        p.core.input(tcp_frame(port, isn, 0, SYN, &[]));
        let syn_ack = next_for(p, port);
        assert_eq!(syn_ack.flags & (SYN | RST | ACK), SYN | ACK);
        assert_eq!(syn_ack.ack, isn.wrapping_add(1));
        let ack = syn_ack.seq.wrapping_add(1);
        p.core
            .input(tcp_frame(port, isn.wrapping_add(1), ack, ACK, &[]));
        let (stream, _, _) = p.accept_rx.try_recv().unwrap();
        drain_cmds(p);
        drain_egress(p);
        (stream, ack)
    };
    let list_len = |mut head: *mut tcp_pcb| {
        let mut n = 0usize;
        // SAFETY: STACK_LOCK is held and no background driver runs.
        unsafe {
            while !head.is_null() {
                n += 1;
                head = (*head).next;
            }
        }
        n
    };
    let find_pcb = |mut head: *mut tcp_pcb, port: u16| {
        // SAFETY: STACK_LOCK is held and no background driver runs.
        unsafe {
            while !head.is_null() {
                if (*head).remote_port == port {
                    return head;
                }
                head = (*head).next;
            }
        }
        std::ptr::null_mut()
    };

    for port in [TW_TARGET, TW_SIBLING] {
        let (mut stream, _) = open_sync(&mut p, port, CLIENT_ISN);
        stream.shutdown().await.unwrap();
        drain_cmds(&mut p);
        let fin = next_for(&mut p, port);
        assert_ne!(fin.flags & FIN, 0);
        let fin_ack = fin.seq.wrapping_add(1);
        p.core
            .input(tcp_frame(port, CLIENT_ISN + 1, fin_ack, ACK, &[]));
        p.core
            .input(tcp_frame(port, CLIENT_ISN + 1, fin_ack, FIN | ACK, &[]));
        assert_eq!(next_for(&mut p, port).ack, CLIENT_ISN + 2);
        drop(stream);
        drain_cmds(&mut p);
        drain_egress(&mut p);
    }

    let (mut last_ack_stream, last_ack_srv) = open_sync(&mut p, LAST_ACK_PORT, CLIENT_ISN);
    p.core.input(tcp_frame(
        LAST_ACK_PORT,
        CLIENT_ISN + 1,
        last_ack_srv,
        FIN | ACK,
        &[],
    ));
    drain_cmds(&mut p);
    drain_egress(&mut p);
    last_ack_stream.write_all(b"tail").await.unwrap();
    last_ack_stream.shutdown().await.unwrap();
    drop(last_ack_stream);
    drain_cmds(&mut p);
    drain_egress(&mut p);
    let last_ack_final = last_ack_srv.wrapping_add(5);

    let (mut closing_stream, closing_srv) = open_sync(&mut p, CLOSING_PORT, CLIENT_ISN);
    closing_stream.shutdown().await.unwrap();
    drain_cmds(&mut p);
    let closing_fin = next_for(&mut p, CLOSING_PORT);
    assert_ne!(closing_fin.flags & FIN, 0);
    p.core.input(tcp_frame(
        CLOSING_PORT,
        CLIENT_ISN + 1,
        closing_srv,
        FIN | ACK,
        &[],
    ));
    drop(closing_stream);
    drain_cmds(&mut p);
    drain_egress(&mut p);
    let closing_final = closing_fin.seq.wrapping_add(1);

    let mut fillers = Vec::with_capacity(total);
    for i in 0..(total - 4) {
        let port = FILLER_BASE + u16::try_from(i).unwrap();
        let (stream, _) = open_sync(&mut p, port, CLIENT_ISN);
        fillers.push(stream);
    }

    // SAFETY: STACK_LOCK is held and no background driver runs.
    unsafe {
        assert_eq!(list_len(tcp_tw_pcbs), 2);
        assert_eq!(list_len(tcp_active_pcbs), total - 2);
        assert_eq!(
            (*find_pcb(tcp_active_pcbs, LAST_ACK_PORT)).state,
            tcp_state_LAST_ACK
        );
        assert_eq!(
            (*find_pcb(tcp_active_pcbs, CLOSING_PORT)).state,
            tcp_state_CLOSING
        );
    }

    let mut segs = Vec::new();
    loop {
        // SAFETY: exhausting and immediately restoring MEMP_TCP_SEG under STACK_LOCK.
        let seg = unsafe { memp_malloc(memp_t_MEMP_TCP_SEG) };
        if seg.is_null() {
            break;
        }
        segs.push(seg);
    }
    assert!(!segs.is_empty());
    p.core
        .input(tcp_frame(TW_TARGET, CLIENT_ISN + 100_000, 0, SYN, &[]));
    assert!(p.egress_rx.try_recv().is_err());
    // SAFETY: STACK_LOCK is held and no background driver runs.
    unsafe {
        assert_eq!(list_len(tcp_tw_pcbs), 2);
        assert_eq!(list_len(tcp_active_pcbs), total - 2);
        let restored = find_pcb(tcp_tw_pcbs, TW_TARGET);
        assert!(!restored.is_null());
        assert_eq!((*restored).state, tcp_state_TIME_WAIT);
        assert_eq!((*restored).rcv_nxt, CLIENT_ISN + 2);
        assert!(find_pcb(tcp_active_pcbs, TW_TARGET).is_null());
        for seg in segs {
            memp_free(memp_t_MEMP_TCP_SEG, seg);
        }
    }

    let (mut tw_stream_1, _) = open_sync(&mut p, TW_TARGET, CLIENT_ISN + 100_000);
    // SAFETY: STACK_LOCK is held and no background driver runs.
    unsafe {
        assert_eq!(list_len(tcp_tw_pcbs), 1);
        assert!(!find_pcb(tcp_tw_pcbs, TW_SIBLING).is_null());
        assert_eq!(list_len(tcp_active_pcbs), total - 1);
        assert_eq!(
            (*find_pcb(tcp_active_pcbs, LAST_ACK_PORT)).state,
            tcp_state_LAST_ACK
        );
        assert_eq!(
            (*find_pcb(tcp_active_pcbs, CLOSING_PORT)).state,
            tcp_state_CLOSING
        );
    }

    let (sibling_reopened, _) = open_sync(&mut p, TW_SIBLING, CLIENT_ISN + 100_000);
    fillers.push(sibling_reopened);

    tw_stream_1.shutdown().await.unwrap();
    drain_cmds(&mut p);
    let fin1 = next_for(&mut p, TW_TARGET);
    let fin1_ack = fin1.seq.wrapping_add(1);
    p.core.input(tcp_frame(
        TW_TARGET,
        CLIENT_ISN + 100_001,
        fin1_ack,
        ACK,
        &[],
    ));
    p.core.input(tcp_frame(
        TW_TARGET,
        CLIENT_ISN + 100_001,
        fin1_ack,
        FIN | ACK,
        &[],
    ));
    assert_eq!(next_for(&mut p, TW_TARGET).ack, CLIENT_ISN + 100_002);
    drop(tw_stream_1);
    drain_cmds(&mut p);
    drain_egress(&mut p);

    // SAFETY: STACK_LOCK is held and no background driver runs.
    unsafe {
        assert_eq!(list_len(tcp_tw_pcbs), 1);
        assert_eq!(list_len(tcp_active_pcbs), total - 1);
    }

    let (mut tw_stream_2, _) = open_sync(&mut p, TW_TARGET, CLIENT_ISN + 200_000);
    // SAFETY: STACK_LOCK is held and no background driver runs.
    unsafe {
        assert_eq!(list_len(tcp_tw_pcbs), 0);
        assert_eq!(list_len(tcp_active_pcbs), total);
        assert_eq!(
            (*find_pcb(tcp_active_pcbs, LAST_ACK_PORT)).state,
            tcp_state_LAST_ACK
        );
        assert_eq!(
            (*find_pcb(tcp_active_pcbs, CLOSING_PORT)).state,
            tcp_state_CLOSING
        );
    }

    let mut rexmitted = false;
    for _ in 0..16 {
        // SAFETY: STACK_LOCK is held and no background driver runs.
        unsafe {
            tcp_slowtmr();
        }
        while let Ok(frame) = p.egress_rx.try_recv() {
            if let Some(seg) = parse(&frame) {
                if seg.dport == LAST_ACK_PORT && seg.len == 4 {
                    assert!(frame.ends_with(b"tail"));
                    rexmitted = true;
                }
            }
        }
        if rexmitted {
            break;
        }
    }
    assert!(rexmitted);

    p.core.input(tcp_frame(
        LAST_ACK_PORT,
        CLIENT_ISN + 2,
        last_ack_final,
        ACK,
        &[],
    ));
    p.core.input(tcp_frame(
        CLOSING_PORT,
        CLIENT_ISN + 2,
        closing_final,
        ACK,
        &[],
    ));
    drain_cmds(&mut p);
    drain_egress(&mut p);
    // SAFETY: STACK_LOCK is held and no background driver runs.
    unsafe {
        assert!(find_pcb(tcp_active_pcbs, LAST_ACK_PORT).is_null());
        assert!(!find_pcb(tcp_tw_pcbs, CLOSING_PORT).is_null());
    }

    let (closing_reopened, _) = open_sync(&mut p, CLOSING_PORT, CLIENT_ISN + 100_000);
    fillers.push(closing_reopened);
    let (extra_stream, _) = open_sync(&mut p, EXTRA_PORT, CLIENT_ISN);
    fillers.push(extra_stream);

    tw_stream_2.shutdown().await.unwrap();
    drain_cmds(&mut p);
    let fin2 = next_for(&mut p, TW_TARGET);
    let fin2_ack = fin2.seq.wrapping_add(1);
    p.core.input(tcp_frame(
        TW_TARGET,
        CLIENT_ISN + 200_001,
        fin2_ack,
        ACK,
        &[],
    ));
    p.core.input(tcp_frame(
        TW_TARGET,
        CLIENT_ISN + 200_001,
        fin2_ack,
        FIN | ACK,
        &[],
    ));
    assert_eq!(next_for(&mut p, TW_TARGET).ack, CLIENT_ISN + 200_002);
    drop(tw_stream_2);
    drain_cmds(&mut p);
    drain_egress(&mut p);

    // SAFETY: STACK_LOCK is held and no background driver runs.
    unsafe {
        assert_eq!(list_len(tcp_tw_pcbs), 1);
        assert_eq!(list_len(tcp_active_pcbs), total - 1);
        let mut cur = tcp_active_pcbs;
        while !cur.is_null() {
            assert_eq!((*cur).state, tcp_state_ESTABLISHED);
            cur = (*cur).next;
        }
    }

    let (mut reopened, reopened_ack) = open_sync(&mut p, TW_TARGET, CLIENT_ISN + 300_000);
    p.core.input(tcp_frame(
        TW_TARGET,
        CLIENT_ISN + 300_001,
        reopened_ack,
        PSH | ACK,
        b"ok",
    ));
    let mut buf = [0u8; 2];
    timeout(STEP_TIMEOUT, reopened.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"ok");

    drop((reopened, fillers));
    drop(p.ingress_tx);
    p.core.teardown();
    assert!(*p.done_rx.borrow());
}

#[tokio::test]
async fn time_wait_fresh_syn_without_listener_keeps_time_wait() {
    const PORT: u16 = 30041;
    let _serial = STACK_LOCK.lock().await;
    // Drive the real callbacks synchronously so the listener can be retired
    // while a TIME_WAIT entry for the tuple is still listed.
    let mut p = super::LwipCore::build(16, 8, 1500).unwrap();
    let next = |p: &mut super::CoreParts| loop {
        let seg = parse(&p.egress_rx.try_recv().expect("a reply frame")).unwrap();
        if seg.dport == PORT {
            break seg;
        }
    };
    p.core.input(tcp_frame(PORT, CLIENT_ISN, 0, SYN, &[]));
    let syn_ack = next(&mut p);
    assert_eq!(syn_ack.flags, SYN | ACK);
    let ack = syn_ack.seq.wrapping_add(1);
    p.core.input(tcp_frame(PORT, CLIENT_ISN + 1, ack, ACK, &[]));
    let (mut stream, _, _) = p.accept_rx.try_recv().unwrap();
    let cmd = p.core.cmd_rx.try_recv().unwrap();
    p.core.handle_cmd(cmd);
    // The relay closes first, so this side ends in TIME_WAIT.
    stream.shutdown().await.unwrap();
    let cmd = p.core.cmd_rx.try_recv().unwrap();
    p.core.handle_cmd(cmd);
    let fin = next(&mut p);
    assert_ne!(fin.flags & FIN, 0);
    let fin_ack = fin.seq.wrapping_add(1);
    p.core
        .input(tcp_frame(PORT, CLIENT_ISN + 1, fin_ack, ACK, &[]));
    p.core
        .input(tcp_frame(PORT, CLIENT_ISN + 1, fin_ack, FIN | ACK, &[]));
    assert_eq!(next(&mut p).ack, CLIENT_ISN + 2);
    let listed = |port: u16| {
        // SAFETY: the test holds STACK_LOCK and no driver was spawned.
        unsafe {
            let count = |mut pcb: *mut crate::lwip::tcp_pcb| {
                let mut n = 0;
                while !pcb.is_null() {
                    n += usize::from((*pcb).remote_port == port);
                    pcb = (*pcb).next;
                }
                n
            };
            (
                count(crate::lwip::tcp_tw_pcbs),
                count(crate::lwip::tcp_active_pcbs),
            )
        }
    };
    assert_eq!(listed(PORT), (1, 0));

    // With no listener a fresh, later SYN must get the old TIME_WAIT answer
    // and leave the entry where it was, never reaching the active path.
    p.core.close_listener();
    p.core
        .input(tcp_frame(PORT, CLIENT_ISN + 1_000_000, 0, SYN, &[]));
    let reply = next(&mut p);
    assert_eq!(reply.flags, ACK);
    assert_eq!(reply.ack, CLIENT_ISN + 2);
    assert_eq!(listed(PORT), (1, 0));
    // The entry keeps its old receive state, untouched by any active path.
    // SAFETY: as above.
    unsafe {
        let mut pcb = crate::lwip::tcp_tw_pcbs;
        while (*pcb).remote_port != PORT {
            pcb = (*pcb).next;
        }
        assert_eq!((*pcb).rcv_nxt, CLIENT_ISN + 2);
        assert_eq!(u32::from((*pcb).flags) & crate::lwip::TF_ACK_NOW, 0);
    }
    // Retransmissions keep getting the same TIME_WAIT answer.
    p.core
        .input(tcp_frame(PORT, CLIENT_ISN + 1_000_000, 0, SYN, &[]));
    let again = next(&mut p);
    assert_eq!((again.flags, again.ack), (ACK, CLIENT_ISN + 2));
    assert_eq!(listed(PORT), (1, 0));

    drop(stream);
    drop(p.ingress_tx);
    p.core.teardown();
    assert!(*p.done_rx.borrow());
}

#[tokio::test]
async fn stop_reclaims_pending_accepts_without_writing() {
    let _serial = STACK_LOCK.lock().await;
    // Drive the real callbacks synchronously, stopping before command polling.
    let mut p = super::LwipCore::build(16, 8, 1500).unwrap();
    for port in [30011, 30012] {
        p.core.input(tcp_frame(port, CLIENT_ISN, 0, SYN, &[]));
        let syn_ack = parse(&p.egress_rx.try_recv().unwrap()).unwrap();
        assert_eq!(syn_ack.flags, SYN | ACK);
        let ack = syn_ack.seq.wrapping_add(1);
        p.core.input(tcp_frame(port, CLIENT_ISN + 1, ack, ACK, &[]));
        let (mut stream, _, _) = p.accept_rx.try_recv().unwrap();
        stream.write_all(b"never send on stop").await.unwrap();
        if port == 30011 {
            // lwIP frees this pcb before NewStream is processed and may
            // reuse its address for the next handshake.
            p.core.input(tcp_frame(port, CLIENT_ISN + 1, ack, RST, &[]));
        }
    }
    assert!(p.core.streams.is_empty());
    drop(p.ingress_tx);
    p.core.teardown();
    assert!(*p.done_rx.borrow());
    assert!(p.core.cmd_rx.is_empty());
    while let Ok(frame) = p.egress_rx.try_recv() {
        assert_eq!(parse(&frame).unwrap().len, 0);
    }
    assert!(p.egress_rx.is_closed());
    // SAFETY: the test holds STACK_LOCK and no driver was spawned.
    unsafe {
        let mut pcb = crate::lwip::tcp_active_pcbs;
        while !pcb.is_null() {
            assert!(!matches!((*pcb).remote_port, 30011 | 30012));
            pcb = (*pcb).next;
        }
    }
}

#[tokio::test]
async fn listener_retirement_discards_only_half_open_children() {
    let _serial = STACK_LOCK.lock().await;
    let mut p = super::LwipCore::build(16, 8, 1500).unwrap();
    for port in [30021, 30022, 30023] {
        p.core.input(tcp_frame(port, CLIENT_ISN, 0, SYN, &[]));
        let syn_ack = parse(&p.egress_rx.try_recv().unwrap()).unwrap();
        assert_eq!(syn_ack.flags, SYN | ACK);
        if port == 30022 {
            let ack = syn_ack.seq.wrapping_add(1);
            p.core.input(tcp_frame(port, CLIENT_ISN + 1, ack, ACK, &[]));
        }
    }
    let (mut live, _, _) = p.accept_rx.try_recv().unwrap();
    let cmd = p.core.cmd_rx.try_recv().unwrap();
    p.core.handle_cmd(cmd);
    p.core.close_listener();
    assert!(p.egress_rx.try_recv().is_err());
    // Closing the listener must leave the accepted connection usable.
    live.write_all(b"kept").await.unwrap();
    let cmd = p.core.cmd_rx.try_recv().unwrap();
    p.core.handle_cmd(cmd);
    let frame = p.egress_rx.try_recv().unwrap();
    assert_eq!(parse(&frame).unwrap().dport, 30022);
    assert!(frame.ends_with(b"kept"));
    drop(p.ingress_tx);
    p.core.teardown();
    assert!(*p.done_rx.borrow());
    drop((live, p.core));

    let mut fresh = super::LwipCore::build(16, 8, 1500).unwrap();
    for port in [30021, 30023] {
        let isn = CLIENT_ISN + 900000;
        fresh.core.input(tcp_frame(port, isn, 0, SYN, &[]));
        let reply = parse(&fresh.egress_rx.try_recv().unwrap()).unwrap();
        assert_eq!(reply.flags, SYN | ACK);
        assert_eq!(reply.ack, isn + 1);
    }
    drop(fresh.ingress_tx);
    fresh.core.teardown();
}

#[tokio::test]
async fn stop_retires_detached_half_closes() {
    use crate::lwip::{
        tcp_state_CLOSING, tcp_state_FIN_WAIT_1, tcp_state_FIN_WAIT_2, tcp_state_LAST_ACK,
    };
    let _serial = STACK_LOCK.lock().await;
    // This test owns the only core and drives it synchronously.
    let states = || {
        let mut active = Vec::new();
        // SAFETY: no driver can run while inspecting the active list.
        unsafe {
            let mut pcb = crate::lwip::tcp_active_pcbs;
            while !pcb.is_null() {
                let port = (*pcb).remote_port;
                if (30031..=30034).contains(&port) {
                    active.push((port, (*pcb).state));
                }
                pcb = (*pcb).next;
            }
        }
        active.sort_unstable();
        active
    };
    let mut p = super::LwipCore::build(32, 8, 1500).unwrap();
    for port in 30031..=30034 {
        p.core.input(tcp_frame(port, CLIENT_ISN, 0, SYN, &[]));
        let syn_ack = parse(&p.egress_rx.try_recv().unwrap()).unwrap();
        assert_eq!((syn_ack.dport, syn_ack.flags), (port, SYN | ACK));
        let ack = syn_ack.seq.wrapping_add(1);
        let seq = CLIENT_ISN + 1;
        p.core.input(tcp_frame(port, seq, ack, ACK, &[]));
        let (mut stream, _, _) = p.accept_rx.try_recv().unwrap();
        if port == 30034 {
            p.core.input(tcp_frame(port, seq, ack, FIN | ACK, &[]));
        }
        stream.shutdown().await.unwrap();
        while let Ok(cmd) = p.core.cmd_rx.try_recv() {
            p.core.handle_cmd(cmd);
        }
        if port == 30032 {
            p.core
                .input(tcp_frame(port, seq, ack.wrapping_add(1), ACK, &[]));
        } else if port == 30033 {
            p.core.input(tcp_frame(port, seq, ack, FIN | ACK, &[]));
        }
        drop(stream);
        while let Ok(cmd) = p.core.cmd_rx.try_recv() {
            p.core.handle_cmd(cmd);
        }
        while p.egress_rx.try_recv().is_ok() {}
    }
    // The live stack must preserve the connection until the peer finishes.
    assert_eq!(
        states(),
        [
            (30031, tcp_state_FIN_WAIT_1),
            (30032, tcp_state_FIN_WAIT_2),
            (30033, tcp_state_CLOSING),
            (30034, tcp_state_LAST_ACK)
        ]
    );
    drop(p.ingress_tx);
    p.core.teardown();
    assert!(*p.done_rx.borrow());
    assert_eq!(
        p.egress_rx.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Disconnected)
    );
    assert_eq!(states(), []);
}

const CLIENT6: Ipv6Addr = Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 2);
const SERVER6: Ipv6Addr = Ipv6Addr::new(
    0x2001, 0xdb8, 0x1234, 0x5678, 0x9abc, 0xdef0, 0x1122, 0x3344,
);

/// IPv6 header + `l4` from `CLIENT6` to `SERVER6`.
fn v6_frame(next_header: u8, l4: &[u8]) -> Vec<u8> {
    let len = u16::try_from(l4.len()).expect("test payload fits one frame");
    let mut f = Vec::with_capacity(40 + l4.len());
    f.extend_from_slice(&[0x60, 0, 0, 0]); // version 6; traffic class; flow label
    f.extend_from_slice(&len.to_be_bytes());
    f.extend_from_slice(&[next_header, 64]); // next header; hop limit
    f.extend_from_slice(&CLIENT6.octets());
    f.extend_from_slice(&SERVER6.octets());
    f.extend_from_slice(l4);
    f
}

/// The stack's next IPv6 frame carrying `next_header`, as (src, dst, l4).
async fn next_v6(
    egress: &mut SplitStream<NetStack>,
    next_header: u8,
    what: &str,
) -> (Ipv6Addr, Ipv6Addr, Vec<u8>) {
    let deadline = Instant::now() + STEP_TIMEOUT;
    loop {
        let frame = timeout_at(deadline, egress.next())
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
            .unwrap_or_else(|| panic!("egress closed while waiting for {what}"))
            .expect("egress error");
        if frame.len() < 40 || frame[0] >> 4 != 6 || frame[6] != next_header {
            continue;
        }
        let src: [u8; 16] = frame[8..24].try_into().unwrap();
        let dst: [u8; 16] = frame[24..40].try_into().unwrap();
        return (src.into(), dst.into(), frame[40..].to_vec());
    }
}

/// IPv6 flows are carried end to end (#375): a TCP connection and a UDP
/// datagram addressed to an arbitrary global IPv6 destination are
/// terminated by the stack with the original addresses intact — in the
/// byte order `util::to_socket_addr` assumes — and replies leave as IPv6
/// frames from that destination back to the client.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_tcp_and_udp_flows_keep_their_addresses() {
    const SPORT: u16 = 41000;
    const TCP_PROTO: u8 = 6;
    const UDP_PROTO: u8 = 17;
    let client = SocketAddr::new(CLIENT6.into(), SPORT);
    let server = SocketAddr::new(SERVER6.into(), SERVER_PORT);

    let tcp = |seq: u32, ack: u32, flags: u8, payload: &[u8]| {
        // Reuse the IPv4 builder for the TCP header (bytes 20..).
        v6_frame(TCP_PROTO, &tcp_frame(SPORT, seq, ack, flags, payload)[20..])
    };

    let _serial = STACK_LOCK.lock().await;
    let (stack, mut listener, udp) = NetStack::new().unwrap();
    let mut core_done = stack.core_done();
    let (mut sink, mut egress) = stack.split();

    // TCP: handshake, then one payload in each direction.
    sink.send(tcp(CLIENT_ISN, 0, SYN, &[])).await.unwrap();
    let (src, dst, syn_ack) = next_v6(&mut egress, TCP_PROTO, "SYN-ACK").await;
    assert_eq!((src, dst), (SERVER6, CLIENT6), "SYN-ACK addresses");
    assert_eq!(syn_ack[13] & (SYN | ACK), SYN | ACK);
    let server_isn = u32::from_be_bytes(syn_ack[4..8].try_into().unwrap());
    let acked = server_isn.wrapping_add(1);
    sink.send(tcp(CLIENT_ISN + 1, acked, ACK, &[]))
        .await
        .unwrap();
    let (mut stream, accepted_src, accepted_dst) = timeout(STEP_TIMEOUT, listener.next())
        .await
        .expect("accept timed out")
        .expect("listener closed");
    assert_eq!((accepted_src, accepted_dst), (client, server));

    sink.send(tcp(CLIENT_ISN + 1, acked, PSH | ACK, b"ping6"))
        .await
        .unwrap();
    let mut buf = [0u8; 16];
    let n = timeout(STEP_TIMEOUT, stream.read(&mut buf))
        .await
        .expect("read timed out")
        .unwrap();
    assert_eq!(&buf[..n], b"ping6");

    stream.write_all(b"pong6").await.unwrap();
    loop {
        let (src, dst, seg) = next_v6(&mut egress, TCP_PROTO, "the reply segment").await;
        let doff = usize::from(seg[12] >> 4) * 4;
        if seg.len() > doff {
            assert_eq!((src, dst), (SERVER6, CLIENT6), "data segment addresses");
            assert_eq!(&seg[doff..], b"pong6");
            break;
        }
    }

    // UDP: a datagram in, and the reply out from the original destination.
    let (udp_tx, mut udp_rx) = udp.split();
    let mut datagram = Vec::new();
    datagram.extend_from_slice(&SPORT.to_be_bytes());
    datagram.extend_from_slice(&SERVER_PORT.to_be_bytes());
    datagram.extend_from_slice(&(8u16 + 5).to_be_bytes()); // length
    datagram.extend_from_slice(&[0, 0]); // checksum (not checked inbound)
    datagram.extend_from_slice(b"query");
    sink.send(v6_frame(UDP_PROTO, &datagram)).await.unwrap();
    let (payload, from, to) = timeout(STEP_TIMEOUT, udp_rx.recv_from())
        .await
        .expect("udp recv timed out")
        .unwrap();
    assert_eq!(payload, b"query");
    assert_eq!((from, to), (client, server));

    udp_tx.send_to(b"answer", &server, &client).unwrap();
    let (src, dst, reply) = next_v6(&mut egress, UDP_PROTO, "the UDP reply").await;
    assert_eq!((src, dst), (SERVER6, CLIENT6), "UDP reply addresses");
    assert_eq!(reply[..2], SERVER_PORT.to_be_bytes());
    assert_eq!(reply[2..4], SPORT.to_be_bytes());
    assert_eq!(&reply[8..], b"answer");

    drop((stream, listener, udp_tx, udp_rx));
    sink.close().await.unwrap();
    timeout(STEP_TIMEOUT, core_done.wait_for(|done| *done))
        .await
        .expect("core teardown timed out")
        .expect("core dropped its done signal");
}

fn udp_test_datagram(payload: &[u8], source: u16, destination: u16) -> Vec<u8> {
    let mut data = Vec::with_capacity(payload.len() + 8);
    data.extend_from_slice(&source.to_be_bytes());
    data.extend_from_slice(&destination.to_be_bytes());
    data.extend_from_slice(&u16::try_from(payload.len() + 8).unwrap().to_be_bytes());
    data.extend_from_slice(&[0, 0]); // inbound checksum checks are disabled
    data.extend_from_slice(payload);
    data
}

fn udp_test_fragments(ipv6: bool, mtu: u16, payload: &[u8]) -> Vec<Vec<u8>> {
    let data = udp_test_datagram(payload, 42000, SERVER_PORT);
    let header = if ipv6 { 48 } else { 20 };
    let chunk = (usize::from(mtu) - header) & !7;
    data.chunks(chunk)
        .enumerate()
        .map(|(index, part)| {
            let offset = index * chunk;
            let more = offset + part.len() < data.len();
            if ipv6 {
                let mut fragment = vec![17, 0];
                fragment.extend_from_slice(&((offset as u16) | u16::from(more)).to_be_bytes());
                fragment.extend_from_slice(&0x12345678u32.to_be_bytes());
                fragment.extend_from_slice(part);
                v6_frame(44, &fragment)
            } else {
                let mut frame = vec![0x45, 0];
                frame.extend_from_slice(&u16::try_from(20 + part.len()).unwrap().to_be_bytes());
                frame.extend_from_slice(&0x1234u16.to_be_bytes());
                let flags_offset = (offset as u16 / 8) | if more { 0x2000 } else { 0 };
                frame.extend_from_slice(&flags_offset.to_be_bytes());
                frame.extend_from_slice(&[64, 17, 0, 0]);
                frame.extend_from_slice(&CLIENT.octets());
                frame.extend_from_slice(&SERVER.octets());
                frame.extend_from_slice(part);
                frame
            }
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_fragmented_udp_reassembles() {
    let _serial = STACK_LOCK.lock().await;
    let (mut stack, listener, udp) = NetStack::new().unwrap();
    let mut done = stack.core_done();
    let (tx, mut rx) = udp.split();
    for ipv6 in [false, true] {
        let payload: Vec<u8> = (0..60000).map(|i| (i % 251) as u8).collect();
        // Reverse order also checks that the last fragment arriving first
        // does not cause premature delivery or discard the datagram.
        for frame in udp_test_fragments(ipv6, 1280, &payload).into_iter().rev() {
            stack.send(frame).await.unwrap();
        }
        let (data, src, dst) = timeout(STEP_TIMEOUT, rx.recv_from())
            .await
            .expect("large fragmented UDP was not reassembled")
            .unwrap();
        assert_eq!(data, payload);
        let expected_src = if ipv6 { CLIENT6.into() } else { CLIENT.into() };
        let expected_dst = if ipv6 { SERVER6.into() } else { SERVER.into() };
        assert_eq!(src, SocketAddr::new(expected_src, 42000));
        assert_eq!(dst, SocketAddr::new(expected_dst, SERVER_PORT));
    }
    drop((listener, tx, rx));
    stack.close().await.unwrap();
    timeout(STEP_TIMEOUT, done.wait_for(|done| *done))
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_reassembly_size_boundary_drops_and_recovers() {
    let _serial = STACK_LOCK.lock().await;
    let (mut stack, listener, udp) = NetStack::new().unwrap();
    let mut done = stack.core_done();
    let (tx, mut rx) = udp.split();
    for extension in [false, true] {
        let header = if extension { 48 } else { 40 };
        let maximum = 65535 - header - 8;
        // Reject oversized packets, then prove the queue/stack remains usable
        // at the exact largest representable reassembled pbuf length.
        for size in [maximum + 1, 65527, maximum, 60000] {
            let payload = vec![42; size];
            for frame in udp_test_fragments(true, 1272, &payload).into_iter().rev() {
                let frame = if extension {
                    let mut data = vec![44, 0, 0, 0, 0, 0, 0, 0]; // destination options
                    data.extend_from_slice(&frame[40..]);
                    v6_frame(60, &data)
                } else {
                    frame
                };
                stack.send(frame).await.unwrap();
            }
            if size <= maximum {
                let (data, _, _) = timeout(STEP_TIMEOUT, rx.recv_from())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(data, payload);
            } else {
                assert!(
                    timeout(std::time::Duration::from_millis(50), rx.recv_from())
                        .await
                        .is_err()
                );
            }
        }
    }
    drop((listener, tx, rx));
    stack.close().await.unwrap();
    timeout(STEP_TIMEOUT, done.wait_for(|done| *done))
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_accept_queue_pressure_preserves_existing_streams_and_recovers() {
    let _serial = STACK_LOCK.lock().await;
    let (stack, mut listener, _udp) = NetStack::new().unwrap();
    let mut done = stack.core_done();
    let (sink, egress) = stack.split();
    let mut peer = Peer { sink, egress };
    for i in 0..=64 {
        peer.handshake(30000 + i as u16).await;
    }
    peer.expect("new accept rejected", |s| {
        s.dport == 30000 + 64 && s.flags & RST != 0
    })
    .await;
    let mut held = Vec::new();
    for _ in 0..64 {
        held.push(
            timeout(STEP_TIMEOUT, listener.next())
                .await
                .unwrap()
                .unwrap()
                .0,
        );
    }
    held[0].write_all(b"alive").await.unwrap();
    peer.expect("existing stream survives", |s| {
        s.dport == 30000 && s.len == 5
    })
    .await;
    peer.handshake(31000).await;
    let (mut recovered, _, _) = timeout(STEP_TIMEOUT, listener.next())
        .await
        .unwrap()
        .unwrap();
    recovered.write_all(b"new").await.unwrap();
    peer.expect("new stream recovers", |s| s.dport == 31000 && s.len == 3)
        .await;
    peer.sink.close().await.unwrap();
    timeout(STEP_TIMEOUT, done.wait_for(|done| *done))
        .await
        .unwrap()
        .unwrap();
}

fn checksum_sum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

async fn check_udp_reply(egress: &mut SplitStream<NetStack>, ipv6: bool, mtu: u16, payload: &[u8]) {
    let mut data = vec![0; payload.len() + 8];
    let mut seen = vec![false; data.len()];
    let mut remaining = data.len();
    let mut identity = None;
    let deadline = Instant::now() + STEP_TIMEOUT;
    while remaining != 0 {
        let frame = timeout_at(deadline, egress.next())
            .await
            .expect("UDP reply fragments timed out")
            .unwrap()
            .unwrap();
        assert!(
            frame.len() <= usize::from(mtu),
            "IPv{} emitted {} bytes at MTU {mtu}",
            if ipv6 { 6 } else { 4 },
            frame.len()
        );
        let (offset, more, part, id) = if ipv6 {
            assert_eq!(frame[0] >> 4, 6);
            assert_eq!(
                frame.len(),
                40 + usize::from(u16::from_be_bytes([frame[4], frame[5]]))
            );
            assert_eq!(&frame[8..24], &SERVER6.octets());
            assert_eq!(&frame[24..40], &CLIENT6.octets());
            if frame[6] == 44 {
                assert_eq!(frame[40], 17);
                let field = u16::from_be_bytes([frame[42], frame[43]]);
                (
                    usize::from(field & !7),
                    field & 1 != 0,
                    &frame[48..],
                    frame[44..48].to_vec(),
                )
            } else {
                assert_eq!(frame[6], 17);
                (0, false, &frame[40..], Vec::new())
            }
        } else {
            assert_eq!(frame[0], 0x45);
            assert_eq!(frame[9], 17);
            assert_eq!(
                frame.len(),
                usize::from(u16::from_be_bytes([frame[2], frame[3]]))
            );
            assert_eq!(checksum_sum(&frame[..20]), 0xffff, "IPv4 header checksum");
            assert_eq!(&frame[12..16], &SERVER.octets());
            assert_eq!(&frame[16..20], &CLIENT.octets());
            let field = u16::from_be_bytes([frame[6], frame[7]]);
            (
                usize::from(field & 0x1fff) * 8,
                field & 0x2000 != 0,
                &frame[20..],
                frame[4..6].to_vec(),
            )
        };
        assert_eq!(
            identity.get_or_insert(id.clone()),
            &id,
            "fragment identity changed"
        );
        assert!(!part.is_empty());
        assert!(offset + part.len() <= data.len());
        assert_eq!(more, offset + part.len() < data.len());
        if more {
            assert_eq!(part.len() % 8, 0);
        }
        for byte in &mut seen[offset..offset + part.len()] {
            assert!(!*byte, "overlapping or duplicate reply fragments");
            *byte = true;
        }
        data[offset..offset + part.len()].copy_from_slice(part);
        remaining -= part.len();
    }
    assert_eq!(&data[..2], &SERVER_PORT.to_be_bytes());
    assert_eq!(&data[2..4], &42000u16.to_be_bytes());
    assert_eq!(
        usize::from(u16::from_be_bytes([data[4], data[5]])),
        data.len()
    );
    assert_eq!(&data[8..], payload, "UDP reply payload changed");
    let mut pseudo = Vec::new();
    if ipv6 {
        pseudo.extend_from_slice(&SERVER6.octets());
        pseudo.extend_from_slice(&CLIENT6.octets());
        pseudo.extend_from_slice(&(data.len() as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 17]);
    } else {
        pseudo.extend_from_slice(&SERVER.octets());
        pseudo.extend_from_slice(&CLIENT.octets());
        pseudo.extend_from_slice(&[0, 17]);
        pseudo.extend_from_slice(&(data.len() as u16).to_be_bytes());
    }
    pseudo.extend_from_slice(&data);
    assert_eq!(checksum_sum(&pseudo), 0xffff, "UDP reply checksum");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_replies_obey_mtu() {
    let _serial = STACK_LOCK.lock().await;
    // Consecutive generations reuse the process-global netif. Finish at
    // the minimum MTU to catch stale values after a larger-MTU generation.
    assert!(matches!(
        NetStack::with_mtu(1279),
        Err(crate::Error::InvalidMtu(1279))
    ));
    for mtu in [1280, 1400, 1500, 9000, 1280] {
        let (stack, listener, udp) = NetStack::with_mtu(mtu).unwrap();
        let mut done = stack.core_done();
        let (mut sink, mut egress) = stack.split();
        let (tx, rx) = udp.split();
        for ipv6 in [false, true] {
            let src = SocketAddr::new(
                if ipv6 { SERVER6.into() } else { SERVER.into() },
                SERVER_PORT,
            );
            let dst = SocketAddr::new(if ipv6 { CLIENT6.into() } else { CLIENT.into() }, 42000);
            for len in [0, 1, 64, 1232, 1352, 1374, 1600, 8192, 60000] {
                let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
                tx.send_to(&payload, &src, &dst).unwrap();
                check_udp_reply(&mut egress, ipv6, mtu, &payload).await;
            }
        }
        drop((listener, tx, rx));
        sink.close().await.unwrap();
        timeout(STEP_TIMEOUT, done.wait_for(|done| *done))
            .await
            .unwrap()
            .unwrap();
    }
}

/// TCP send segmentation derives from `netif.mtu` (`tcp_eff_send_mss_netif`
/// clamps `TCP_MSS` at `mtu - 40` for IPv4): every frame a stream write
/// emits must fit the generation's MTU. Duplicate/retransmitted segments
/// are counted by sequence high-water mark so they can't double-count.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_replies_obey_mtu() {
    const PORT: u16 = 30000;
    let _serial = STACK_LOCK.lock().await;
    for mtu in [1280u16, 1500] {
        let (stack, mut listener, _udp) = NetStack::with_mtu(mtu).unwrap();
        let mut done = stack.core_done();
        let (sink, egress) = stack.split();
        let mut peer = Peer { sink, egress };
        peer.handshake(PORT).await;
        let (mut stream, _, _) = timeout(STEP_TIMEOUT, listener.next())
            .await
            .unwrap()
            .unwrap();
        let payload = vec![0xABu8; usize::from(mtu) * 3];
        stream.write_all(&payload).await.unwrap();

        // The client must ACK each data segment or lwIP's send window
        // stalls after the first burst. ACK cumulatively at the sequence
        // high-water mark; retransmits of covered bytes count nothing.
        let mut start_seq = None;
        let mut high_water = 0u32;
        let deadline = Instant::now() + STEP_TIMEOUT;
        loop {
            let covered = start_seq.map_or(0, |s| high_water.wrapping_sub(s));
            if covered as usize >= payload.len() {
                break;
            }
            let frame = timeout_at(deadline, peer.egress.next())
                .await
                .expect("TCP reply segments timed out")
                .unwrap()
                .unwrap();
            assert!(
                frame.len() <= usize::from(mtu),
                "emitted {} bytes at MTU {mtu}",
                frame.len()
            );
            if let Some(seg) = parse(&frame) {
                if seg.dport == PORT && seg.len > 0 {
                    let end = seg.seq.wrapping_add(seg.len as u32);
                    match start_seq {
                        None => {
                            start_seq = Some(seg.seq);
                            high_water = end;
                        }
                        Some(_) if end.wrapping_sub(high_water) as i32 > 0 => {
                            high_water = end;
                        }
                        _ => {}
                    }
                    peer.send(PORT, CLIENT_ISN + 1, high_water, ACK, &[]).await;
                }
            }
        }

        drop(stream);
        drop(listener);
        peer.sink.close().await.unwrap();
        timeout(STEP_TIMEOUT, done.wait_for(|done| *done))
            .await
            .unwrap()
            .unwrap();
    }
}

/// A stalled TUN can fill the IP queue with TCP. One UDP burst still
/// fits in the existing UDP channel. Each freed slot must wake the core
/// without another write, while ordinary control commands keep running.
#[tokio::test]
async fn udp_waits_for_full_tcp_egress() {
    let _serial = STACK_LOCK.lock().await;
    let (stack, mut listener, udp) = NetStack::with_buffer_size(1, 8).unwrap();
    let mut done = stack.core_done();
    let (sink, egress) = stack.split();
    let mut peer = Peer { sink, egress };
    peer.handshake(30001).await;
    let (mut stream, _, _) = timeout(STEP_TIMEOUT, listener.next())
        .await
        .unwrap()
        .unwrap();
    let (tx, rx) = udp.split();
    let src = SocketAddr::new(SERVER.into(), SERVER_PORT);
    let dst = SocketAddr::new(CLIENT.into(), 42000);
    let before = super::egress_full_counts();
    for byte in [1, 2] {
        stream.write_all(&[byte; 128]).await.unwrap();
        // Core command FIFO barrier. Hold the first frame in the queue.
        timeout(STEP_TIMEOUT, listener.timewait_count())
            .await
            .unwrap();
    }
    assert_eq!(super::egress_full_counts(), (before.0 + 1, before.1));
    for id in 0..8u8 {
        tx.send_to(&[id; 1200], &src, &dst).unwrap();
    }
    timeout(STEP_TIMEOUT, listener.timewait_count())
        .await
        .unwrap();
    assert_eq!(super::egress_full_counts(), (before.0 + 1, before.1));
    assert_eq!(
        tx.send_to(b"full", &src, &dst).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let first = timeout(STEP_TIMEOUT, peer.egress.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(parse(&first).unwrap().len, 128);
    assert_eq!(&first[first.len() - 128..], &[1; 128]);
    for id in 0..8u8 {
        check_udp_reply(&mut peer.egress, false, 1500, &[id; 1200]).await;
    }
    assert_eq!(super::egress_full_counts(), (before.0 + 1, before.1));
    drop((tx, rx, stream, listener));
    peer.sink.close().await.unwrap();
    timeout(STEP_TIMEOUT, done.wait_for(|done| *done))
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocked_udp_does_not_delay_stack_exit() {
    let _serial = STACK_LOCK.lock().await;
    let src = SocketAddr::new(SERVER.into(), SERVER_PORT);
    let dst = SocketAddr::new(CLIENT.into(), 42000);
    for close_udp in [false, true] {
        let (mut stack, listener, udp) = NetStack::with_buffer_size(1, 8).unwrap();
        let mut done = stack.core_done();
        let (tx, rx) = udp.split();
        tx.send_to(b"first", &src, &dst).unwrap();
        tx.send_to(b"blocked", &src, &dst).unwrap();
        timeout(STEP_TIMEOUT, listener.timewait_count())
            .await
            .unwrap();
        if close_udp {
            drop(rx);
            timeout(STEP_TIMEOUT, listener.timewait_count())
                .await
                .unwrap();
        }
        stack.close().await.unwrap();
        timeout(STEP_TIMEOUT, done.wait_for(|done| *done))
            .await
            .unwrap()
            .unwrap();
        let first = stack.next().await.unwrap().unwrap();
        assert_eq!(&first[28..], b"first");
        assert!(timeout(STEP_TIMEOUT, stack.next()).await.unwrap().is_none());
    }
}

#[tokio::test]
async fn egress_counters_classify_dropped_ip_frames() {
    let _serial = STACK_LOCK.lock().await;
    let before = super::egress_full_counts();
    for ipv6 in [false, true] {
        super::count_egress_full(&udp_test_fragments(ipv6, 1280, &[42; 2000])[1]);
    }
    super::count_egress_full(&v6_frame(6, &[0; 20]));
    super::count_egress_full(&v6_frame(17, &[0; 8]));
    super::count_egress_full(&v6_frame(58, &[0; 8]));
    super::count_egress_full(&[]);
    assert_eq!(super::egress_full_counts(), (before.0 + 1, before.1 + 3));
}

#[test]
fn udp_frames_match_lwip_fragment_sizes() {
    use super::udp_frames;
    assert_eq!(udp_frames(0, false, 1500), 1);
    assert_eq!(udp_frames(1472, false, 1500), 1);
    assert_eq!(udp_frames(1473, false, 1500), 2);
    assert_eq!(udp_frames(2952, false, 1500), 2);
    assert_eq!(udp_frames(2953, false, 1500), 3);
    assert_eq!(udp_frames(1452, true, 1500), 1);
    assert_eq!(udp_frames(1453, true, 1500), 2);
    assert_eq!(udp_frames(60000, false, 1500), 41);
    assert_eq!(udp_frames(60000, true, 1500), 42);
    assert_eq!(udp_frames(60000, true, 1280), 49);
}

/// A fragmented reply needs one IP queue slot per fragment. Waiting keeps
/// its tail and the order of later replies.
#[tokio::test]
async fn fragmented_udp_waits_for_every_fragment_slot() {
    let _serial = STACK_LOCK.lock().await;
    for ipv6 in [false, true] {
        let (stack, listener, udp) = NetStack::with_buffer_size(3, 8).unwrap();
        let mut done = stack.core_done();
        let (sink, egress) = stack.split();
        let mut peer = Peer { sink, egress };
        let (tx, rx) = udp.split();
        let (src, dst) = if ipv6 {
            (
                SocketAddr::new(SERVER6.into(), SERVER_PORT),
                SocketAddr::new(CLIENT6.into(), 42000),
            )
        } else {
            (
                SocketAddr::new(SERVER.into(), SERVER_PORT),
                SocketAddr::new(CLIENT.into(), 42000),
            )
        };
        let large = [7; 3000];
        assert_eq!(super::udp_frames(large.len(), ipv6, 1500), 3);
        let before = super::egress_full_counts();
        tx.send_to(b"first", &src, &dst).unwrap();
        tx.send_to(&large, &src, &dst).unwrap();
        tx.send_to(b"after", &src, &dst).unwrap();
        // Core FIFO barrier. Two free slots cannot carry three fragments.
        timeout(STEP_TIMEOUT, listener.timewait_count())
            .await
            .unwrap();
        assert_eq!(super::egress_full_counts(), before);
        check_udp_reply(&mut peer.egress, ipv6, 1500, b"first").await;
        check_udp_reply(&mut peer.egress, ipv6, 1500, &large).await;
        check_udp_reply(&mut peer.egress, ipv6, 1500, b"after").await;
        assert_eq!(super::egress_full_counts(), before);
        drop((tx, rx, listener));
        peer.sink.close().await.unwrap();
        timeout(STEP_TIMEOUT, done.wait_for(|done| *done))
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn udp_resume_observes_receiver_drop() {
    use futures::FutureExt;
    let _serial = STACK_LOCK.lock().await;
    let src = SocketAddr::new(SERVER.into(), SERVER_PORT);
    let dst = SocketAddr::new(CLIENT.into(), 42000);
    for older_kick in [false, true] {
        let (mut stack, listener, udp) = NetStack::with_buffer_size(3, 8).unwrap();
        let mut done = stack.core_done();
        let (tx, rx) = udp.split();
        for _ in 0..3 {
            tx.send_to(b"first", &src, &dst).unwrap();
        }
        tx.send_to(b"blocked", &src, &dst).unwrap();
        timeout(STEP_TIMEOUT, listener.timewait_count())
            .await
            .unwrap();
        if older_kick {
            tx.send_to(b"queued", &src, &dst).unwrap();
        }
        drop(rx);
        tx.send_to(b"late", &src, &dst).unwrap();
        // Keep the core parked until both RemoveUdp and capacity are ready.
        for _ in 0..3 {
            let frame = stack.next().now_or_never().unwrap().unwrap().unwrap();
            assert_eq!(&frame[28..], b"first");
        }
        timeout(STEP_TIMEOUT, listener.timewait_count())
            .await
            .unwrap();
        drop((tx, listener));
        stack.close().await.unwrap();
        timeout(STEP_TIMEOUT, done.wait_for(|done| *done))
            .await
            .unwrap()
            .unwrap();
        assert!(timeout(STEP_TIMEOUT, stack.next()).await.unwrap().is_none());
    }
}

#[tokio::test]
async fn oversized_fragment_batch_does_not_block_a_small_queue() {
    let _serial = STACK_LOCK.lock().await;
    let (mut stack, _listener, udp) = NetStack::with_buffer_size(2, 8).unwrap();
    let mut done = stack.core_done();
    let (tx, _rx) = udp.split();
    let src = SocketAddr::new(SERVER.into(), SERVER_PORT);
    let dst = SocketAddr::new(CLIENT.into(), 42000);
    tx.send_to(&[7; 3000], &src, &dst).unwrap();
    tx.send_to(b"next", &src, &dst).unwrap();
    let frame = timeout(STEP_TIMEOUT, stack.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(&frame[28..], b"next");
    drop(stack);
    timeout(STEP_TIMEOUT, done.wait_for(|done| *done))
        .await
        .unwrap()
        .unwrap();
}

fn checks() -> u64 {
    super::TIMER_CHECKS.load(std::sync::atomic::Ordering::Relaxed)
}

#[tokio::test]
async fn timer_idle() {
    let _serial = STACK_LOCK.lock().await;
    let (stack, listener, udp) = NetStack::new().unwrap();
    let mut done = stack.core_done();
    // A previous generation can leave a final TCP or reassembly tick.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let start = checks();
    let arms = super::TIMER_ARMS.load(std::sync::atomic::Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let count = checks() - start;
    drop((stack, listener, udp));
    timeout(STEP_TIMEOUT, done.wait_for(|v| *v))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(count, 0);
    assert_eq!(
        super::TIMER_ARMS.load(std::sync::atomic::Ordering::Relaxed),
        arms
    );
}

#[tokio::test]
#[ignore = "wall clock timing including 2*MSL; run separately"]
async fn timer_wire() {
    let _serial = STACK_LOCK.lock().await;
    let (stack, mut listener, udp) = NetStack::new().unwrap();
    let mut done = stack.core_done();
    let (sink, egress) = stack.split();
    let mut peer = Peer { sink, egress };
    tokio::time::sleep(Duration::from_secs(5)).await;
    let port = 43000;
    let t = Instant::now();
    peer.send(port, CLIENT_ISN, 0, SYN, &[]).await;
    let syn = peer.expect("SYN", |s| s.flags & SYN != 0).await;
    peer.expect("retry", |s| s.flags & SYN != 0 && s.seq == syn.seq)
        .await;
    eprintln!("retry {:?}", t.elapsed());
    assert!((2400..3500).contains(&t.elapsed().as_millis()));
    let ack = syn.seq.wrapping_add(1);
    peer.send(port, CLIENT_ISN + 1, ack, ACK, &[]).await;
    let (mut stream, _, _) = listener.next().await.unwrap();
    let n = checks();
    tokio::time::sleep(Duration::from_millis(2100)).await;
    eprintln!("established {}", checks() - n);
    assert!((7..=9).contains(&(checks() - n)));
    let t = Instant::now();
    peer.send(port, CLIENT_ISN + 1, ack, ACK, b"x").await;
    peer.expect("delayed ack", |s| s.ack == CLIENT_ISN + 2)
        .await;
    eprintln!("ack {:?}", t.elapsed());
    assert!(t.elapsed().as_millis() < 350);
    stream.read_exact(&mut [0]).await.unwrap();
    let mut zero = tcp_frame(port, CLIENT_ISN + 2, ack, ACK, b"y");
    zero[34..36].fill(0);
    peer.sink.send(zero).await.unwrap();
    stream.read_exact(&mut [0]).await.unwrap();
    let t = Instant::now();
    stream.write_all(b"probe").await.unwrap();
    peer.expect("persist", |s| s.len == 1).await;
    eprintln!("persist {:?}", t.elapsed());
    assert!((900..1900).contains(&t.elapsed().as_millis()));
    peer.send(port, CLIENT_ISN + 3, ack, ACK, &[]).await;
    peer.expect("data", |s| s.len == 5).await;
    peer.send(port, CLIENT_ISN + 3, ack.wrapping_add(5), ACK, &[])
        .await;
    stream.shutdown().await.unwrap();
    let fin = peer.expect("fin", |s| s.flags & FIN != 0).await;
    peer.send(
        port,
        CLIENT_ISN + 3,
        fin.seq.wrapping_add(1),
        FIN | ACK,
        &[],
    )
    .await;
    peer.expect("closed", |s| s.ack == CLIENT_ISN + 4).await;
    assert_eq!(listener.timewait_count().await, 1);
    let t = Instant::now();
    let n = checks();
    tokio::time::sleep(Duration::from_millis(2100)).await;
    eprintln!("timewait {}", checks() - n);
    assert!((7..=9).contains(&(checks() - n)));
    while listener.timewait_count().await > 0 {
        assert!(t.elapsed().as_secs() < 127);
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    eprintln!("expired {:?}", t.elapsed());
    assert!(t.elapsed().as_secs() >= 119);
    drop((stream, peer, listener, udp));
    timeout(STEP_TIMEOUT, done.wait_for(|v| *v))
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
#[ignore = "wall clock fragment expiry; run separately"]
async fn timer_fragments() {
    let _serial = STACK_LOCK.lock().await;
    let (mut stack, listener, udp) = NetStack::new().unwrap();
    let mut done = stack.core_done();
    let t = Instant::now();
    for v6 in [false, true] {
        stack
            .send(udp_test_fragments(v6, 1280, &[1; 2000]).remove(0))
            .await
            .unwrap();
    }
    for (version, age) in [(4, 15), (6, 60)] {
        let f = loop {
            let f = timeout_at(t + Duration::from_secs(65), stack.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            if f[0] >> 4 == 6 && f[40] == 133 {
                continue;
            }
            break f;
        };
        eprintln!("v{version} expiry {:?}", t.elapsed());
        assert_eq!(f[0] >> 4, version);
        let offset = if version == 4 { 20 } else { 40 };
        assert_eq!(
            &f[offset..offset + 2],
            &[if version == 4 { 11 } else { 3 }, 1]
        );
        assert!((age..age + 3).contains(&t.elapsed().as_secs()));
    }
    let n = checks();
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(checks(), n);
    drop((stack, listener, udp));
    timeout(STEP_TIMEOUT, done.wait_for(|v| *v))
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn sustained_ingress_does_not_postpone_or_rearm_tcp() {
    let _serial = STACK_LOCK.lock().await;
    let (mut stack, listener, udp) = NetStack::new().unwrap();
    let mut done = stack.core_done();
    // Leave a SYN unacknowledged, then keep the input queue ready.
    stack
        .send(tcp_frame(43001, CLIENT_ISN, 0, SYN, &[]))
        .await
        .unwrap();
    timeout(STEP_TIMEOUT, stack.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let start = checks();
    let arms = super::TIMER_ARMS.load(std::sync::atomic::Ordering::Relaxed);
    let until = Instant::now() + Duration::from_millis(800);
    while Instant::now() < until {
        stack.send(Vec::new()).await.unwrap();
    }
    let ticks = checks() - start;
    let resets = super::TIMER_ARMS.load(std::sync::atomic::Ordering::Relaxed) - arms;
    drop((stack, listener, udp));
    timeout(STEP_TIMEOUT, done.wait_for(|v| *v))
        .await
        .unwrap()
        .unwrap();
    assert!(ticks >= 2);
    assert!(resets <= ticks + 1);
}

/// An inbound ND6 Router Advertisement whose neighbor transitions to
/// `ND6_STALE` (and carries an autonomous prefix option with autoconfig off)
/// must not keep the 1 s `nd6_tmr` firing forever once finite timers finish.
#[tokio::test]
async fn nd6_stale_neighbor_does_not_pin_idle_timer() {
    let _serial = STACK_LOCK.lock().await;
    let (mut stack, listener, udp) = NetStack::new().unwrap();
    let mut done = stack.core_done();

    // ICMPv6 Router Advertisement (type 134, hop limit 255, link-local source):
    // router_lifetime = 1 s, reachable_time = 1 ms, SLLAO -> neighbor enters
    // ND6_REACHABLE and transitions to ND6_STALE on the first 1 s nd6_tmr tick.
    let mut ra = Vec::with_capacity(56);
    ra.extend_from_slice(&[134, 0, 0, 0]); // type, code, checksum
    ra.extend_from_slice(&[64, 0]); // cur hop limit, flags
    ra.extend_from_slice(&1u16.to_be_bytes()); // router_lifetime = 1 s
    ra.extend_from_slice(&1u32.to_be_bytes()); // reachable_time = 1 ms
    ra.extend_from_slice(&0u32.to_be_bytes()); // retrans_timer
    ra.extend_from_slice(&[1, 1, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01]); // SLLAO

    // Autonomous-only Prefix Information Option (type 3, len 4 = 32 B, flags = 0x40).
    ra.extend_from_slice(&[3, 4, 64, 0x40]);
    ra.extend_from_slice(&60u32.to_be_bytes()); // valid lifetime
    ra.extend_from_slice(&30u32.to_be_bytes()); // preferred lifetime
    ra.extend_from_slice(&0u32.to_be_bytes()); // reserved
    ra.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 0).octets());

    let mut frame = v6_frame(58, &ra);
    frame[7] = 255; // ND6_HOPLIM
    frame[8..24].copy_from_slice(&Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).octets());
    frame[24..40].copy_from_slice(&Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1).octets());
    stack.send(frame).await.unwrap();

    // Wait for the 1 s `nd6_tmr` tick to transition the neighbor to ND6_STALE
    // and expire the 1 s default router entry, then confirm idle sleep.
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let start = checks();
    let arms = super::TIMER_ARMS.load(std::sync::atomic::Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let count = checks() - start;
    drop((stack, listener, udp));
    timeout(STEP_TIMEOUT, done.wait_for(|v| *v))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(count, 0, "ND6_STALE entry kept nd6_tmr firing");
    assert_eq!(
        super::TIMER_ARMS.load(std::sync::atomic::Ordering::Relaxed),
        arms
    );
}

/// Timer deadlines must not follow wall clock steps.
#[cfg(target_os = "linux")]
#[test]
fn lwip_time_follows_the_monotonic_clock() {
    extern "C" {
        fn sys_now() -> u32;
    }
    let mut now: libc::timespec = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) },
        0
    );
    let expected = (now.tv_sec as u64 * 1000 + now.tv_nsec as u64 / 1_000_000) as u32;
    let elapsed = unsafe { sys_now() }.wrapping_sub(expected);
    assert!(elapsed < 5000, "sys_now is {elapsed} ms ahead");
}
