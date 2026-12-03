//! `UdpSession`: proxied UDP over hysteria2 QUIC datagrams, bridged to the
//! driver over channels. Sending forwards `(addr, data)` to the driver, which
//! fragments and encodes; receiving pulls decoded `UdpMessage`s the driver
//! routed here and reassembles fragments.

use super::driver::Cmd;
use super::proto::{UdpMessage, MAX_UDP_SIZE};
use super::{Error, Result};
use meow_common::{WritePermit, WritePermitBatch, WriteTracker};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

const FRAGMENT_TTL: Duration = Duration::from_secs(10);

const CLOSE_BIT: u8 = 1;
const SESSION_DONE_BIT: u8 = 2;
const DRIVER_DONE_BIT: u8 = 4;

/// Shared close/settlement state for one UDP association. `close` is
/// synchronous admission control; the two done bits are independent
/// barriers for the adapter command task and the driver's QUIC queue.
#[derive(Clone)]
pub(crate) struct UdpCloseState {
    inner: std::sync::Arc<UdpCloseInner>,
}

struct UdpCloseInner {
    bits: AtomicU64,
    changed: watch::Sender<u8>,
    admission_open: std::sync::Mutex<bool>,
    write_tracker: WriteTracker,
}

impl UdpCloseState {
    pub(crate) fn new() -> Self {
        let (changed, _) = watch::channel(0u8);
        Self {
            inner: std::sync::Arc::new(UdpCloseInner {
                bits: AtomicU64::new(0),
                changed,
                admission_open: std::sync::Mutex::new(true),
                write_tracker: WriteTracker::new(),
            }),
        }
    }

    fn bits(&self) -> u8 {
        self.inner.bits.load(Ordering::Acquire) as u8
    }

    fn set(&self, bit: u8) {
        self.inner.bits.fetch_or(u64::from(bit), Ordering::AcqRel);
        self.inner.changed.send_modify(|bits| *bits |= bit);
    }

    pub(crate) fn close(&self) {
        // The mutex is the admission barrier: once close holds it and flips
        // the flag, no later send can mint a write permit. A permit already
        // minted is in flight and owns the settlement barrier.
        *self
            .inner
            .admission_open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = false;
        self.set(CLOSE_BIT);
    }

    /// Admit one outbound datagram into the settlement domain. `None` means
    /// close already won the admission race; the datagram must not enter any
    /// downstream queue.
    pub(crate) fn begin_write(&self) -> Option<WritePermit> {
        let open = self
            .inner
            .admission_open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (*open).then(|| self.inner.write_tracker.permit())
    }

    async fn wait_session_done(&self) {
        if self.bits() & SESSION_DONE_BIT != 0 {
            return;
        }
        let mut rx = self.inner.changed.subscribe();
        while self.bits() & SESSION_DONE_BIT == 0 {
            if rx.changed().await.is_err() {
                return;
            }
        }
    }

    /// The driver-local half of the barrier: no new datagrams may be admitted
    /// (session completion implies close/admission closure), and every permit
    /// already admitted must have reached final socket acceptance or discard.
    pub(crate) async fn finish_driver_writes(&self) {
        self.wait_session_done().await;
        self.inner.write_tracker.quiesced().await;
        self.mark_driver_done();
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.bits() & CLOSE_BIT != 0
    }

    pub(crate) fn mark_session_done(&self) {
        self.set(SESSION_DONE_BIT);
    }

    pub(crate) fn mark_driver_done(&self) {
        self.set(DRIVER_DONE_BIT);
    }

    pub(crate) fn same(a: &Self, b: &Self) -> bool {
        std::sync::Arc::ptr_eq(&a.inner, &b.inner)
    }

    pub(crate) async fn wait_closed(&self) {
        if self.is_closed() {
            return;
        }
        let mut rx = self.inner.changed.subscribe();
        while !self.is_closed() {
            if rx.changed().await.is_err() {
                return;
            }
        }
    }

    pub(crate) async fn quiesced(&self) {
        const DONE: u8 = SESSION_DONE_BIT | DRIVER_DONE_BIT;
        if self.bits() & DONE != DONE {
            let mut rx = self.inner.changed.subscribe();
            while self.bits() & DONE != DONE {
                if rx.changed().await.is_err() {
                    return;
                }
            }
        }
        // Even a legacy direct `mark_driver_done` cannot bypass obligations
        // already transferred into nested async front queues.
        self.inner.write_tracker.quiesced().await;
    }
}

/// A lightweight close handle that survives moving the session into its
/// adapter task.
#[derive(Clone)]
pub(crate) struct UdpSessionCloser {
    session_id: u32,
    cmd_tx: mpsc::Sender<Cmd>,
    close: UdpCloseState,
}

impl UdpSessionCloser {
    pub(crate) fn close(&self) {
        self.close.close();
        if matches!(
            self.cmd_tx.try_send(Cmd::UnregisterUdp {
                session_id: self.session_id,
            }),
            Err(mpsc::error::TrySendError::Closed(_))
        ) {
            self.close.mark_driver_done();
        }
    }

    pub(crate) fn state(&self) -> &UdpCloseState {
        &self.close
    }
}

pub struct UdpSession {
    session_id: u32,
    cmd_tx: mpsc::Sender<Cmd>,
    packets: mpsc::Receiver<UdpMessage>,
    close: UdpCloseState,
    tracked_writes: bool,
    defragger: UdpDefragger,
    /// This session's dropped-datagram count — see [`note_drop`].
    dropped: AtomicU64,
}

impl UdpSession {
    pub(crate) fn new(
        session_id: u32,
        cmd_tx: mpsc::Sender<Cmd>,
        packets: mpsc::Receiver<UdpMessage>,
        close: UdpCloseState,
        tracked_writes: bool,
    ) -> Self {
        Self {
            session_id,
            cmd_tx,
            packets,
            close,
            tracked_writes,
            defragger: UdpDefragger::new(),
            dropped: AtomicU64::new(0),
        }
    }

    pub(crate) fn closer(&self) -> UdpSessionCloser {
        UdpSessionCloser {
            session_id: self.session_id,
            cmd_tx: self.cmd_tx.clone(),
            close: self.close.clone(),
        }
    }

    pub(crate) fn close_state(&self) -> UdpCloseState {
        self.close.clone()
    }

    pub(crate) fn tracked_write_capability(&self) -> bool {
        self.tracked_writes
    }

    #[cfg(test)]
    pub fn send(&self, data: &[u8], addr: &str) -> Result<()> {
        self.send_tracked(data, addr, WritePermitBatch::new())
    }

    /// `send` with obligations inherited from an upper encapsulating session.
    /// Dropping the datagram at any later queue is legal UDP loss, but only
    /// because dropping the batch settles those obligations deterministically.
    pub(crate) fn send_tracked(
        &self,
        data: &[u8],
        addr: &str,
        mut inherited: WritePermitBatch,
    ) -> Result<()> {
        let Some(permit) = self.close.begin_write() else {
            return Err(Error::Closed);
        };
        inherited.push(permit);
        if data.len() > MAX_UDP_SIZE {
            // Too big for the protocol: drop it as a link would, rather
            // than fail the whole association (same teardown as `Full`).
            note_drop(&self.dropped, "oversized UDP payload");
            return Ok(());
        }
        // Skip the per-datagram allocations when the queue is a known
        // full — the common drop under sustained congestion. A dropped
        // receiver drains its queue and returns the permits, so
        // `capacity()` does not read 0 for a dead driver — it still
        // reaches `try_send` below and reports `Closed`. `!is_closed`
        // covers the other window: `Receiver::close()` marks the channel
        // without draining, so a close()d-but-still-full channel must
        // not take the drop path either.
        if self.cmd_tx.capacity() == 0 && !self.cmd_tx.is_closed() {
            note_drop(&self.dropped, "driver queue full");
            return Ok(());
        }
        match self.cmd_tx.try_send(Cmd::SendUdp {
            session_id: self.session_id,
            addr: addr.to_string(),
            data: data.to_vec(),
            close: self.close.clone(),
            writes: inherited,
        }) {
            // A full driver queue is congestion, not a dead session: drop
            // the datagram as UDP would (reported on OpenWrt). Reporting
            // `Closed` made the caller tear the association down and open
            // a new one — a new server-side socket and source port
            // mid-flow, which connected UDP peers (iperf3, QUIC, games)
            // then ignore.
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                note_drop(&self.dropped, "driver queue full");
                Ok(())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(Error::Closed),
        }
    }

    pub async fn recv(&mut self) -> Result<(Vec<u8>, String)> {
        loop {
            let message = self.packets.recv().await.ok_or(Error::Closed)?;
            match self.defragger.feed(message, &self.dropped) {
                Ok(Some(message)) => return Ok((message.data, message.addr)),
                Ok(None) => {}
                // A bad fragment set is per-datagram junk, not a dead
                // session: drop it and keep reading.
                Err(_) => note_drop(&self.dropped, "bad UDP fragment set"),
            }
        }
    }
}

/// Count a dropped datagram, logging at powers of two so a saturated
/// relay stays observable without flooding. The counter is scoped to
/// one session or one connection — never process-wide, or one busy
/// flow pushes it past the powers of two that would log a quiet
/// flow's first drops.
pub(super) fn note_drop(dropped: &AtomicU64, reason: impl std::fmt::Display) {
    let n = dropped.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    if n.is_power_of_two() {
        tracing::debug!(dropped = n, "hysteria2 udp: datagram dropped ({reason})");
    }
}

impl Drop for UdpSession {
    fn drop(&mut self) {
        self.close.close();
        if matches!(
            self.cmd_tx.try_send(Cmd::UnregisterUdp {
                session_id: self.session_id,
            }),
            Err(mpsc::error::TrySendError::Closed(_))
        ) {
            self.close.mark_driver_done();
        }
    }
}

struct UdpDefragger {
    packets: HashMap<u16, FragmentPacket>,
}

impl UdpDefragger {
    fn new() -> Self {
        Self {
            packets: HashMap::new(),
        }
    }

    fn feed(&mut self, message: UdpMessage, dropped: &AtomicU64) -> Result<Option<UdpMessage>> {
        self.evict_stale();
        if message.frag_count <= 1 {
            return Ok(Some(message));
        }
        if message.frag_id >= message.frag_count {
            note_drop(dropped, "out-of-range UDP fragment");
            return Ok(None);
        }

        let total = usize::from(message.frag_count);
        let item = self
            .packets
            .entry(message.packet_id)
            .or_insert_with(|| FragmentPacket::new(total));
        if item.fragments.len() != total {
            *item = FragmentPacket::new(total);
        }

        let index = usize::from(message.frag_id);
        if item.fragments[index].is_some() {
            note_drop(dropped, "duplicate UDP fragment");
            return Ok(None);
        }
        item.fragments[index] = Some(message);
        item.received += 1;

        if item.received != total {
            return Ok(None);
        }

        let packet_id = item.fragments[0]
            .as_ref()
            .expect("complete packet has first fragment")
            .packet_id;
        let item = self
            .packets
            .remove(&packet_id)
            .expect("fragment packet exists");
        reassemble(item).map(Some)
    }

    fn evict_stale(&mut self) {
        let now = Instant::now();
        self.packets
            .retain(|_, item| now.duration_since(item.created) <= FRAGMENT_TTL);
    }
}

struct FragmentPacket {
    created: Instant,
    fragments: Vec<Option<UdpMessage>>,
    received: usize,
}

impl FragmentPacket {
    fn new(total: usize) -> Self {
        Self {
            created: Instant::now(),
            fragments: vec![None; total],
            received: 0,
        }
    }
}

fn reassemble(item: FragmentPacket) -> Result<UdpMessage> {
    let fragments: Vec<UdpMessage> = item
        .fragments
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| Error::protocol("incomplete UDP fragments"))?;
    let first = fragments
        .first()
        .ok_or_else(|| Error::protocol("empty UDP fragment set"))?
        .clone();
    let mut data = Vec::new();
    for fragment in &fragments {
        data.extend_from_slice(&fragment.data);
    }
    if data.len() > MAX_UDP_SIZE {
        return Err(Error::protocol("reassembled UDP payload is too large"));
    }
    Ok(UdpMessage {
        session_id: first.session_id,
        packet_id: first.packet_id,
        frag_id: 0,
        frag_count: 1,
        addr: first.addr,
        data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A full driver queue drops the datagram; only a gone driver fails.
    #[test]
    fn send_drops_on_full_queue_and_fails_only_when_closed() {
        let (tx, rx) = mpsc::channel(1);
        let (_ptx, prx) = mpsc::channel(1);
        let session = UdpSession::new(7, tx, prx, UdpCloseState::new(), true);
        session.send(b"a", "1.2.3.4:5").expect("queued");
        session
            .send(b"b", "1.2.3.4:5")
            .expect("full queue drops, session stays up");
        drop(rx);
        assert!(session.send(b"c", "1.2.3.4:5").is_err(), "driver gone");
    }

    #[test]
    fn defragger_reassembles_in_order() {
        let mut defragger = UdpDefragger::new();
        let first = UdpMessage {
            session_id: 1,
            packet_id: 2,
            frag_id: 0,
            frag_count: 2,
            addr: "127.0.0.1:53".into(),
            data: b"he".to_vec(),
        };
        let second = UdpMessage {
            frag_id: 1,
            data: b"llo".to_vec(),
            ..first.clone()
        };
        let dropped = AtomicU64::new(0);
        assert!(defragger.feed(first, &dropped).unwrap().is_none());
        let complete = defragger.feed(second, &dropped).unwrap().unwrap();
        assert_eq!(complete.data, b"hello");
    }
}
