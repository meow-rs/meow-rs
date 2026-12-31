use crate::error::Result;
use bytes::{Bytes, BytesMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite};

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

    /// Optional recycled buffer from the transport's return pool. Callers that
    /// produce `BytesMut` slabs for `poll_write_bytes` check this before
    /// allocating so cross-thread consumers can return written slabs instead of
    /// dropping large allocations into the allocator.
    fn take_write_buf(&mut self, _min_cap: usize) -> Option<BytesMut> {
        None
    }

    /// `true` when this writer recycles uniquely-owned `BytesMut` slabs back
    /// into [`Self::take_write_buf`]. Callers may then move exhausted slabs
    /// whole (avoiding `Arc` promotion and stale producer refcounts); writers
    /// without a pool keep `false` so callers can `split_to` and `try_reclaim`
    /// in place once the consumer drops its slice.
    fn recycles_write_bufs(&self) -> bool {
        false
    }
}

/// Read half of a lock-free split [`ProxyConn`].
pub trait ConnReadHalf: AsyncRead + Unpin + Send {}
impl<T: AsyncRead + Unpin + Send> ConnReadHalf for T {}

/// Write half of a lock-free split [`ProxyConn`], preserving optional
/// [`WriteBytes`] slab-recycling and bulk-sizing hints across the split.
pub trait ConnWriteHalf: AsyncWrite + Unpin + Send {
    fn write_bytes(&mut self) -> Option<&mut dyn WriteBytes> {
        None
    }

    fn preferred_bulk_write_size(&self) -> Option<usize> {
        None
    }
}

impl ConnWriteHalf for tokio::net::tcp::OwnedWriteHalf {}

impl ConnWriteHalf for Box<dyn AsyncWrite + Unpin + Send> {}

/// Independent read and write halves returned by [`ProxyConn::into_split`].
pub type SplitConn = (Box<dyn ConnReadHalf>, Box<dyn ConnWriteHalf>);

/// A listener may lend its stream to the handler for just this connection.
pub trait ClientStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ClientStream for T {}

/// An optional HTTPS processor published with the route that picked the outbound.
#[async_trait::async_trait]
pub trait HttpsHandler: Send + Sync {
    fn matches(&self, host: &str, port: u16) -> bool;

    /// Read-only, policy-local controller views. Embedders can omit diagnostics.
    fn script_list(&self) -> Vec<serde_json::Value> {
        Vec::new()
    }

    fn recent_events(&self) -> Vec<serde_json::Value> {
        Vec::new()
    }

    async fn serve(
        &self,
        host: &str,
        port: u16,
        client: &mut dyn ClientStream,
        remote: Box<dyn ProxyConn>,
    ) -> std::io::Result<()>;
}

pub type HttpsPolicy = Option<Arc<dyn HttpsHandler>>;

/// Both TLS drivers and their HTTP hooks are polled in the same connection
/// task. Keep the idle clock local to it, independent of traffic accounting.
pub mod https_idle {
    use std::cell::Cell;
    use std::future::Future;
    use std::io;
    use std::time::Duration;
    use tokio::time::Instant;

    tokio::task_local! {
        static LAST_IO: Cell<Option<Instant>>;
    }

    pub fn progress() {
        let _ = LAST_IO.try_with(|clock| {
            if clock.get().is_some() {
                clock.set(Some(Instant::now()));
            }
        });
    }

    /// The script queue and worker enforce their own shared deadline.
    /// Body buffering happens outside this scope and still needs wire progress.
    pub async fn during_script<T>(work: impl Future<Output = T>) -> T {
        struct Resume;
        impl Drop for Resume {
            fn drop(&mut self) {
                let _ = LAST_IO.try_with(|clock| clock.set(Some(Instant::now())));
            }
        }
        let _ = LAST_IO.try_with(|clock| clock.set(None));
        let _resume = Resume;
        work.await
    }

    pub async fn watch(
        timeout: Duration,
        serve: impl Future<Output = io::Result<()>>,
    ) -> io::Result<()> {
        let idle = async {
            loop {
                let last = LAST_IO.with(Cell::get).unwrap_or_else(Instant::now);
                tokio::time::sleep_until(last + timeout).await;
                if LAST_IO
                    .with(Cell::get)
                    .is_some_and(|t| t.elapsed() >= timeout)
                {
                    return Err(io::ErrorKind::TimedOut.into());
                }
            }
        };
        LAST_IO
            .scope(Cell::new(Some(Instant::now())), async {
                tokio::select! {
                    result = serve => result,
                    result = idle => result,
                }
            })
            .await
    }
}

/// A transport may return a writable stream before its Open is confirmed.
/// Only a completed Open (including a verified destination error) proves
/// reachability. A missed Open deadline is ambiguous.
pub enum OpenOutcome {
    Confirmed,
    Failed(crate::MeowError),
    Unanswered,
}

type Observer = Box<dyn FnOnce(&OpenOutcome) + Send>;

/// One result shared by all enclosing groups, even if the opening task
/// finished before registration. Never invoke a callback under the lock.
#[derive(Default)]
pub struct OpenObservation {
    outcome: std::sync::OnceLock<OpenOutcome>,
    observer: parking_lot::Mutex<Option<Observer>>,
}

impl OpenObservation {
    pub fn publish(&self, outcome: OpenOutcome) {
        if self.outcome.set(outcome).is_ok() {
            let observer = self.observer.lock().take();
            if let Some(observer) = observer {
                observer(self.outcome.get().unwrap());
            }
        }
    }

    pub fn observe(&self, observer: impl FnOnce(&OpenOutcome) + Send + 'static) {
        let mut slot = self.observer.lock();
        if let Some(outcome) = self.outcome.get() {
            drop(slot);
            observer(outcome);
        } else {
            let previous = slot.take();
            *slot = Some(Box::new(move |outcome| {
                if let Some(previous) = previous {
                    previous(outcome);
                }
                observer(outcome);
            }));
        }
    }
}

pub trait ProxyConn: AsyncRead + AsyncWrite + Unpin + Send + Sync {
    /// None for ordinary dials. Transparent wrappers forward this hook.
    fn open_observation(&self) -> Option<&OpenObservation> {
        None
    }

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

    fn has_owned_tcp_stream(&self) -> bool {
        false
    }

    fn into_tcp_stream(self: Box<Self>) -> Option<Box<tokio::net::TcpStream>> {
        None
    }

    /// The owned-`Bytes` write path of this connection, if it has one —
    /// the write-side counterpart of [`Self::tcp_stream`]. Writers that
    /// must copy a `&[u8]` into their own framing anyway keep the default
    /// `None`; the relay then stays on `poll_write`.
    fn write_bytes(&mut self) -> Option<&mut dyn WriteBytes> {
        None
    }

    /// Preferred bulk write chunk size for `meow-tunnel`'s relay scratch, or
    /// `None` for the default 64 KiB bulk buffer. AEAD/framed codecs can use
    /// this so each bulk fill aligns cleanly to whole records without trailing
    /// runt records or outer TLS/AnyTLS batch overflow.
    fn preferred_bulk_write_size(&self) -> Option<usize> {
        None
    }

    /// Whether [`Self::into_split`] can separate this connection into lock-free
    /// read and write halves right now. Wrappers with in-flight handshake or
    /// padding state must return `false` until that phase drains.
    fn can_split(&self) -> bool {
        false
    }

    /// Consume this connection into independent read and write halves. Callers
    /// must check [`Self::can_split`] first; returning `None` drops `self`.
    fn into_split(self: Box<Self>) -> Option<SplitConn> {
        None
    }
}

impl ProxyConn for tokio::net::TcpStream {
    fn tcp_stream(&self) -> Option<&tokio::net::TcpStream> {
        Some(self)
    }

    fn has_owned_tcp_stream(&self) -> bool {
        true
    }

    fn into_tcp_stream(self: Box<Self>) -> Option<Box<tokio::net::TcpStream>> {
        Some(self)
    }

    fn can_split(&self) -> bool {
        true
    }

    fn into_split(self: Box<Self>) -> Option<SplitConn> {
        let (r, w) = (*self).into_split();
        Some((Box::new(r), Box::new(w)))
    }
}

impl<T: ProxyConn + ?Sized> ProxyConn for Box<T> {
    fn open_observation(&self) -> Option<&OpenObservation> {
        (**self).open_observation()
    }

    fn tcp_stream(&self) -> Option<&tokio::net::TcpStream> {
        (**self).tcp_stream()
    }

    fn has_owned_tcp_stream(&self) -> bool {
        (**self).has_owned_tcp_stream()
    }

    fn into_tcp_stream(self: Box<Self>) -> Option<Box<tokio::net::TcpStream>> {
        (*self).into_tcp_stream()
    }

    fn write_bytes(&mut self) -> Option<&mut dyn WriteBytes> {
        (**self).write_bytes()
    }

    fn preferred_bulk_write_size(&self) -> Option<usize> {
        (**self).preferred_bulk_write_size()
    }

    fn can_split(&self) -> bool {
        (**self).can_split()
    }

    fn into_split(self: Box<Self>) -> Option<SplitConn> {
        (*self).into_split()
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

    fn local_addr(&self) -> Result<SocketAddr>;
    fn close(&self) -> Result<()>;

    /// A controller can retire the entire flow while its owner is waiting
    /// on a queue or client socket, outside `read_packet` and `write_packet`.
    /// Wait once per flow alongside the relay. Untracked connections return
    /// a zero-sized pending future, which needs no heap allocation.
    fn controller_closed(&self) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        Box::pin(std::future::pending())
    }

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
