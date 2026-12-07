use crate::error::Result;
use bytes::{Bytes, BytesMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;

/// An owned-buffer write path for a connection whose downstream carries
/// `Bytes` buffers end to end — the channel-backed userspace streams
/// (WireGuard's `WgStream`) whose actor hands each item to a smoltcp
/// socket, and frame-multiplexed writers (AnyTLS) whose 7-byte frame
/// header can overlay reserved headroom in place. The relay prefers this
/// over `AsyncWrite::poll_write` when the writer exposes it: the relay's
/// `BytesMut` region moves into the conn with no `copy_from_slice`. A
/// capability interface in the spirit of [`ProxyConn::tcp_stream`]:
/// implemented only where the path is genuinely zero-copy; everything
/// else keeps the `poll_write` slice.
///
/// The `Option` slot is the *caller's* staging area, and the contract
/// keeps the caller able to re-drive the poll: on `Poll::Pending` the
/// slot stays `Some` untouched — the conn accepted nothing, so the
/// caller re-presents the same slot on the next poll. On
/// `Poll::Ready(Ok)` the conn accepted the drained prefix: the slot is
/// `None` when everything moved, or still `Some` — holding the
/// unaccepted remainder, still led by the reserved headroom — when only
/// part did, and the caller re-presents it the same way (progress is
/// the slot's shrinkage). Ordering is the conn's: anything already
/// stashed inside it (a prior `poll_write`'s parked item) drains ahead
/// of the slot's bytes.
///
/// The slot is `BytesMut` (not `Bytes`) so a writer with
/// [`want_write_headroom`](Self::want_write_headroom) `> 0` can write its
/// framing into the prefix the caller reserved: callers presenting a
/// slot to such a writer MUST begin it with that many bytes — the writer
/// treats the region as its own scratch (AnyTLS overlays the frame
/// header there, turning one relay fill into one contiguous wire frame).
/// A writer reporting `0` receives payload from byte 0, as before.
pub trait WriteBytes: Unpin {
    fn poll_write_bytes(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<std::io::Result<()>>;

    /// Byte count the caller must reserve at the front of each
    /// `poll_write_bytes` slot for this writer's own framing. `0` (the
    /// default) means the writer takes payload-only buffers; writers that
    /// cannot use headroom (e.g. `WgStream`, which ships bytes to a
    /// channel) keep it explicitly.
    fn want_write_headroom(&self) -> usize {
        0
    }
}

pub trait ProxyConn: AsyncRead + AsyncWrite + Unpin + Send + Sync {
    fn remote_destination(&self) -> String {
        String::new()
    }

    /// The kernel TCP socket this connection reads and writes byte for
    /// byte, if there is one. The relay then moves bulk traffic with
    /// `splice(2)` instead of copying it through userspace, so a wrapper
    /// that frames, encrypts, buffers or counts bytes must keep the
    /// default `None`.
    fn tcp_stream(&self) -> Option<&tokio::net::TcpStream> {
        None
    }

    /// The owned-`Bytes` write path of this connection, if it has one —
    /// the write-side counterpart of [`Self::tcp_stream`]. Writers that
    /// must copy a `&[u8]` into their own framing anyway keep the default
    /// `None`; the relay then stays on `poll_write`.
    fn write_bytes(&mut self) -> Option<&mut dyn WriteBytes> {
        None
    }
}

// Blanket impl for TcpStream etc.
impl ProxyConn for tokio::net::TcpStream {
    fn tcp_stream(&self) -> Option<&tokio::net::TcpStream> {
        Some(self)
    }
}

// Impl for Box<dyn ProxyConn>
impl<T: ProxyConn + ?Sized> ProxyConn for Box<T> {
    fn tcp_stream(&self) -> Option<&tokio::net::TcpStream> {
        (**self).tcp_stream()
    }

    fn write_bytes(&mut self) -> Option<&mut dyn WriteBytes> {
        (**self).write_bytes()
    }
}

struct WriteTrackerInner {
    pending: Mutex<usize>,
    changed: watch::Sender<usize>,
}

impl WriteTrackerInner {
    fn add(&self, n: usize) {
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *pending = pending.checked_add(n).expect("write tracker overflow");
        self.changed.send_replace(*pending);
    }

    fn sub_one(&self) {
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(*pending > 0, "write permit settled twice");
        *pending -= 1;
        self.changed.send_replace(*pending);
    }
}

/// Settlement state shared by the write obligations of one association.
/// A barrier waits for the pending count to reach zero after admission has
/// been closed; individual bytes may still be moving through nested queues
/// until then.
#[derive(Clone)]
pub struct WriteTracker {
    inner: Arc<WriteTrackerInner>,
}

impl WriteTracker {
    pub fn new() -> Self {
        let (changed, _) = watch::channel(0usize);
        Self {
            inner: Arc::new(WriteTrackerInner {
                pending: Mutex::new(0),
                changed,
            }),
        }
    }

    /// Start one independently settleable write obligation.
    pub fn permit(&self) -> WritePermit {
        self.inner.add(1);
        WritePermit {
            inner: Arc::clone(&self.inner),
        }
    }

    pub fn is_quiesced(&self) -> bool {
        *self
            .inner
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            == 0
    }

    /// Wait until every permit minted from this tracker has been dropped.
    /// The watch channel is persistent: registering before or after the last
    /// settlement observes the same final state.
    pub async fn quiesced(&self) {
        let mut rx = self.inner.changed.subscribe();
        loop {
            if *rx.borrow_and_update() == 0 {
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    }
}

impl Default for WriteTracker {
    fn default() -> Self {
        Self::new()
    }
}

/// One movable write-settlement obligation. Dropping it is the settlement
/// primitive: the owner has either handed the bytes to the final local
/// socket or irreversibly discarded them. `Clone` is deliberate branching —
/// each clone is another outstanding branch and the tracker reaches zero
/// only after every branch settles.
pub struct WritePermit {
    inner: Arc<WriteTrackerInner>,
}

impl Clone for WritePermit {
    fn clone(&self) -> Self {
        self.inner.add(1);
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl Drop for WritePermit {
    fn drop(&mut self) {
        self.inner.sub_one();
    }
}

/// The permits travelling with one datagram batch. QUIC ciphertext may mix
/// associations, so one output can carry obligations from several trackers;
/// obfuscation can then branch the batch with the output copies.
#[derive(Default)]
pub struct WritePermitBatch {
    permits: Vec<WritePermit>,
}

impl Clone for WritePermitBatch {
    fn clone(&self) -> Self {
        Self {
            permits: self.permits.clone(),
        }
    }
}

impl WritePermitBatch {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn single(permit: WritePermit) -> Self {
        Self {
            permits: vec![permit],
        }
    }

    pub fn push(&mut self, permit: WritePermit) {
        self.permits.push(permit);
    }

    pub fn merge(&mut self, mut other: Self) {
        self.permits.append(&mut other.permits);
    }

    pub fn is_empty(&self) -> bool {
        self.permits.is_empty()
    }

    /// Split this responsibility into `branches` independently settleable
    /// copies. Dropping unused branches is the deterministic-discard half of
    /// the contract; delivering all branches is the other.
    pub fn into_branches(self, branches: usize) -> Vec<Self> {
        match branches {
            0 => Vec::new(),
            1 => vec![self],
            n => {
                let mut out = Vec::with_capacity(n);
                for _ in 1..n {
                    out.push(self.clone());
                }
                out.push(self);
                out
            }
        }
    }
}

#[async_trait::async_trait]
pub trait ProxyPacketConn: Send + Sync {
    /// Per-packet conns return the real wire source; bound conns may
    /// report the bound remote or an unspecified address when the
    /// underlying transport carries no source information. Consumers
    /// filtering on the source must skip the check for unspecified
    /// addresses or they would wedge bound conns.
    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)>;
    async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> Result<usize>;

    /// Whether this conn can carry write-settlement obligations through to
    /// final local socket acceptance (or forward them to a conn that can).
    /// `false` is the honest default for stream-framed and actor-backed conns
    /// whose legacy `write_packet` completion only proves handoff.
    fn tracked_write_capability(&self) -> bool {
        false
    }

    /// `write_packet` plus a movable settlement batch. The slot is the
    /// caller's ownership cell: while the method leaves it `Some`, nothing
    /// was accepted and the caller still decides retry versus drop. An
    /// implementation that accepts the bytes must take the batch and either
    /// forward it with those bytes or settle it after a locally final
    /// outcome. Implementations without [`tracked_write_capability`](Self::tracked_write_capability) return
    /// `NotSupported` without taking the slot.
    async fn write_packet_tracked(
        &self,
        _buf: &[u8],
        _addr: &SocketAddr,
        _writes: &mut Option<WritePermitBatch>,
    ) -> Result<usize> {
        Err(crate::error::MeowError::NotSupported(
            "UDP conn cannot track asynchronous writes".into(),
        ))
    }

    fn local_addr(&self) -> Result<SocketAddr>;
    fn close(&self) -> Result<()>;

    /// Wait until datagrams accepted before `close` can no longer be
    /// emitted by this conn's internal queues. The default conn hands
    /// writes synchronously to its transport and has no such queue.
    async fn writes_quiesced(&self) {}

    /// This conn's synchronous-poll view, if it has one — a capability
    /// interface in the spirit of [`ProxyConn::tcp_stream`]: `Some` only
    /// where every hop between buffer and wire completes inside one
    /// nonblocking call (a raw kernel datagram socket plus synchronous
    /// crypto), so a caller driving a poll loop can skip the
    /// task-and-channel bridge the async surface needs. Everything
    /// async — stream-framed fronts, SOCKS5-UoT, VLESS, mux — keeps
    /// `None`.
    ///
    /// `self: Arc<Self>` because the handle lives beside the conn (a
    /// socket wrapper holds both trait objects on the same allocation)
    /// and detection happens once, not per datagram.
    fn poll_packet_conn(self: Arc<Self>) -> Option<Arc<dyn PollPacketConn>> {
        let _ = self;
        None
    }

    /// The peer a datagram written with `requested` as the write address
    /// actually reaches through this conn — locally-known evidence for
    /// reply-source attribution (a server inbound restoring a domain
    /// target onto replies must key on where the dial truly went, not on
    /// the pre-dial resolution: a DIRECT outbound under
    /// `dns.direct-nameserver` re-resolves and `connect()`s elsewhere).
    ///
    /// `Some` only where the answer is local fact: a `connect()`ed raw
    /// socket answers its bound peer; an unbound raw socket answers the
    /// canonical form of `requested` (that is where its `send_to` goes).
    /// The default `None` covers every conn whose datagrams are routed
    /// beyond local visibility — proxied, remote-resolution,
    /// stream-framed and synthetic paths — where no local evidence ties
    /// a reply to the dialed peer and attribution must stay honest by
    /// not rewriting. Transparent counting/shim wrappers forward the
    /// inner conn's answer.
    fn local_udp_destination(&self, requested: SocketAddr) -> Option<SocketAddr> {
        let _ = requested;
        None
    }

    /// Whether the successful association delegated its target as a hostname
    /// for remote resolution. `true` means a pre-dial local answer is not
    /// evidence of the peer that will reply: the remote resolver's answer may
    /// legitimately diverge. The conservative default is literal dispatch;
    /// name-bound protocol conns override this and transparent wrappers
    /// forward the successful dispatch's verdict.
    fn udp_target_is_delegated(&self) -> bool {
        false
    }

    /// Whether a concrete `read_packet` source is protocol-level evidence of
    /// the single association peer for a name-bound conn. This is stronger
    /// than merely carrying an address field: the transport must make that
    /// source part of the remote association's authenticated/sequenced reply
    /// stream, so an off-path UDP sender cannot use it to pass validation.
    /// It remains remote evidence, not proof of the original send decision;
    /// callers therefore still prefer [`Self::local_udp_destination`] when
    /// that local fact exists. Payload-transforming relays (notably nested
    /// SOCKS5 UDP) and raw datagram sockets keep the default `false`.
    fn udp_reply_source_attests_peer(&self) -> bool {
        false
    }
}

/// The synchronous-poll counterpart of [`ProxyPacketConn`], obtained
/// through [`ProxyPacketConn::poll_packet_conn`]. Same semantics per
/// direction with `Poll` added: `Ready(Ok)` means the datagram moved —
/// a read impl keeps polling through whatever per-datagram drops its
/// protocol layer filters out, so `Ready` always carries a real
/// datagram (or the truncation the underlying socket applied) —
/// `Pending` means the underlying socket is not ready and the caller
/// decides whether to park the waker or fall back to its own queueing,
/// and `Ready(Err)` is terminal — the association is dead.
///
/// Two structural contracts the async surface does not have:
///
/// - A poll impl must do its whole work inline: protocol-layer retries
///   (decrypt failures, foreign replies) loop inside one call, never
///   yield a `Pending` that is not the socket's own not-ready.
/// - The conn may only ever have **one registered waker per direction**.
///   A parked async `read_packet`/`write_packet` future and a `poll_*`
///   call register on the same kernel socket and steal each other's
///   readiness — callers must serialize so each direction is driven by
///   exactly one waiter at a time (the `PacketConnSocket` bridge
///   enforces this: reads are all-pump or all-poll, and a poll send only
///   runs while no pumped write is in flight).
pub trait PollPacketConn: ProxyPacketConn {
    /// The poll counterpart of [`ProxyPacketConn::read_packet`].
    fn poll_read_packet(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<(usize, SocketAddr)>>;

    /// The poll counterpart of [`ProxyPacketConn::write_packet`].
    fn poll_write_packet(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
        addr: &SocketAddr,
    ) -> Poll<Result<usize>>;
}

pub struct UdpPacket {
    pub data: Bytes,
    pub addr: SocketAddr,
}

#[cfg(test)]
mod write_settlement_tests {
    use super::*;

    #[test]
    fn branched_batch_settles_only_after_every_branch_drops() {
        let tracker = WriteTracker::new();
        let batch = WritePermitBatch::single(tracker.permit());
        let branches = batch.into_branches(3);
        assert!(!tracker.is_quiesced());
        let mut branches = branches;
        drop(branches.remove(0));
        assert!(!tracker.is_quiesced());
        drop(branches.remove(0));
        assert!(!tracker.is_quiesced());
        drop(branches.remove(0));
        assert!(tracker.is_quiesced());
    }

    #[tokio::test]
    async fn quiesced_is_persistent_after_the_last_settlement() {
        let tracker = WriteTracker::new();
        let permit = tracker.permit();
        drop(permit);
        tokio::time::timeout(std::time::Duration::from_millis(20), tracker.quiesced())
            .await
            .expect("a registered-after-settlement waiter must observe the final state");
    }
}
