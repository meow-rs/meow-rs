// M2 relay-buffer-pool (ADR-0011 T6):
//   `tokio::io::copy_bidirectional_with_sizes` allocates a `Box<[u8]>` per
//   direction per connection (via `CopyBuffer::new`). At 4 KiB per direction
//   that is 8 KiB heap per TCP connection setup — confirmed in the dhat
//   baseline as sites #2 and #3 (66 MB each over 8 105 connections).
//
//   This module provides `copy_bidirectional_buf` which accepts caller-supplied
//   `&mut [u8]` scratch buffers. Callers declare `[0u8; BUF]` arrays inside the
//   enclosing async fn; those arrays become part of the future's state machine
//   and are paid for at task-spawn time (one allocation per task, shared with
//   everything else in the future), not at relay-call time.
//
//   Public API: `copy_bidirectional_buf`, `RelayOptions`, `RELAY_BUF_SIZE`
//   and `RELAY_HALF_CLOSE_LINGER`.
//
// Direction fairness (#345):
//   The two directions are driven by ONE future, so they can never run on two
//   cores at once — but they must not starve each other either. Each direction
//   advances at most one buffer fill+drain cycle per turn, and turns strictly
//   alternate a→b, b→a inside the poll loop. A busy direction therefore delays
//   the other by at most one `RELAY_BUF_SIZE` cycle, instead of monopolizing
//   the task until its reader runs dry (the pre-#345 behavior, where a→b was
//   always polled first and drained to `Pending` before b→a ever ran).
//   `RELAY_CYCLES_PER_POLL` additionally bounds total work per poll so the
//   relay yields to sibling tasks even on streams that don't participate in
//   tokio's coop budget.
//
// Kernel splice (Linux / Android):
//   When both endpoints of a direction are bare TCP sockets (a SOCKS5 /
//   HTTP CONNECT / TProxy client relayed to DIRECT), the bulk tier is a pipe
//   instead of the 64 KiB buffer: `splice(2)` moves the bytes socket to
//   pipe to socket without copying them through userspace, which is how the
//   Go runtime relays TCP to TCP. Callers opt in through
//   [`RelayOptions::with_tcp_views`] and a [`TcpView`] per endpoint.
//
// Owned-Bytes writers (perf-7 P7-1):
//   A channel-backed conn — WireGuard's `WgStream`, the only current kind —
//   carries `Bytes` items to its actor, so copying the relay fill into a
//   fresh `Bytes` on every `poll_write` was a pure-overhead memcpy. Through
//   [`RelayOptions::with_write_bytes_views`] and its [`WriteBytesView`] probes,
//   a direction whose writer exposes [`WriteBytes`] bulk-relays through a
//   64 KiB `BytesMut`: reads fill uninitialised spare capacity, each fill
//   freezes into a `Bytes` that moves into the writer untouched.

use bytes::{BufMut, BytesMut};
use meow_common::{ConnReadHalf, ConnWriteHalf, ProxyConn, SplitConn, WriteBytes};
use std::future::{poll_fn, Future};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_util::io::poll_read_buf;

/// Buffer size used for each relay direction at connection setup.
/// 4 KiB halves the tokio default (8 KiB) to save 8 KiB/conn at the
/// cost of more syscalls; acceptable for proxy workloads where connections
/// are long-lived and latency matters less than memory at 5k+ conns.
/// Directions that prove bulk are upgraded to the private
/// `RELAY_BULK_BUF_SIZE` (64 KiB) — see the tiered-buffer note below.
pub const RELAY_BUF_SIZE: usize = 4 * 1024;

const RELAY_BULK_BUF_SIZE: usize = 64 * 1024;
const RELAY_BULK_BUF_SIZE_WG: usize = 64 * 1024;
/// Minimum remaining window to keep slicing a shared `Scratch::BytesMut` slab
/// before rotating to a fresh/recycled 64 KiB slab. Chosen just below 16 KiB so
/// four 16 KiB TLS reads (plus 7-byte AnyTLS headroom each) pack into one 64 KiB
/// slab instead of forcing a new 64 KiB allocation per partial read.
const RELAY_BYTES_MIN_WINDOW: usize = 16 * 1024 - 128;
const RELAY_BULK_UPGRADE_BYTES: u64 = 32 * 1024;

/// Idle window granted to the surviving relay direction after the *other*
/// direction has reached EOF.
///
/// Without a bound, a peer that closes one half of the connection and then
/// holds its read side open forever pins this future — and with it both
/// underlying sockets. That surfaces as leaked CLOSE-WAIT sockets on the
/// inbound (client) side (the client sent FIN but meow never `close()`s its
/// socket) and FIN-WAIT-2 on the outbound side. The reference mihomo kernel
/// avoids this by tearing the whole relay down once *either* direction
/// completes; this linger is the equivalent, but lenient.
///
/// The window is an **idle timeout, not an absolute deadline**: it is re-armed
/// every time the surviving direction transfers more bytes, so a legitimate
/// half-closed connection that keeps streaming (e.g. a client that shuts down
/// its write side after a request, then downloads a large response) is never
/// truncated mid-transfer. Only a connection that goes genuinely silent for the
/// full window — no progress in either direction — is reaped. A normal
/// simultaneous close drains in microseconds, far inside the window.
pub const RELAY_HALF_CLOSE_LINGER: Duration = Duration::from_secs(30);

/// Upper bound on buffer fill+drain cycles executed per `poll_fn` invocation
/// across both directions before the relay voluntarily yields back to the
/// scheduler (self-waking first, so it is promptly re-polled).
///
/// Real sockets already hit tokio's per-task coop budget (128 ops) around the
/// same magnitude, but coop is an implementation detail of tokio's leaf
/// resources — custom `ProxyConn` stacks (or the in-memory streams used in
/// tests) may never return `Pending` on their own. This cap makes the yield
/// deterministic: at 4 KiB per cycle it bounds one poll at 256 KiB relayed.
const RELAY_CYCLES_PER_POLL: u32 = 64;

const RELAY_BYTES_PER_POLL: u64 = 2 * 1024 * 1024;

/// Outcome of one [`HalfCopy::poll_cycle`] turn.
enum Cycle {
    /// EOF reached, buffer fully flushed, writer shutdown complete.
    Done,
    /// The cycle moved data and the direction may have more work available —
    /// give the peer direction a turn, then call again.
    Progress,
    /// Blocked on the reader or the writer; a waker is registered.
    Pending,
}

/// The kernel TCP socket behind a relay endpoint, when the endpoint reads
/// and writes it byte for byte. A direction whose reader and writer both
/// have one relays its bulk traffic with `splice(2)` on Linux and Android.
pub type TcpView<T> = for<'x> fn(&'x T) -> Option<&'x TcpStream>;

pub fn tcp_view(stream: &TcpStream) -> Option<&TcpStream> {
    Some(stream)
}

/// [`TcpView`] of a dialed connection: `Some` when the adapter exposes its
/// underlying socket (DIRECT immediately, or plain-TCP framed proxies like
/// VLESS once their protocol preface finishes); see [`ProxyConn::tcp_stream`].
pub fn proxy_conn_tcp_view(conn: &dyn ProxyConn) -> Option<&TcpStream> {
    conn.tcp_stream()
}

/// The owned-`Bytes` write path behind a relay endpoint, when it has one
/// (perf-7 P7-1) — the write-side counterpart of [`TcpView`]. A direction
/// whose writer answers `Some` here relays bulk traffic through
/// `BytesMut` → `Bytes` ownership transfer instead of `poll_write` on a
/// borrowed slice — the `Bytes` moves into the writer (WireGuard's
/// `WgStream`, which channels it to the pump) without a `copy_from_slice`.
pub type WriteBytesView<T> = for<'x> fn(&'x mut T) -> Option<&'x mut dyn WriteBytes>;

/// [`WriteBytesView`] for endpoints that never expose an owned-`Bytes` write
/// path (e.g. a plain `TcpStream`).
pub fn no_write_bytes_view<T: ?Sized>(_conn: &mut T) -> Option<&mut dyn WriteBytes> {
    None
}

/// [`WriteBytesView`] of a dialed connection: `Some` only when the
/// adapter's conn exposes an owned-`Bytes` write path, see
/// [`ProxyConn::write_bytes`].
///
/// The explicit `+ 'static` object bound matches `Box<dyn ProxyConn>`'s —
/// a `&mut dyn Trait` infers the borrow's lifetime instead, which is not
/// the `WriteBytesView<dyn ProxyConn>` shape the call site passes.
pub type BulkSizeView<T> = fn(&T) -> Option<usize>;

pub fn proxy_conn_write_bytes_view<'a>(
    conn: &'a mut (dyn ProxyConn + 'static),
) -> Option<&'a mut (dyn WriteBytes + 'a)> {
    conn.write_bytes()
}

pub fn proxy_conn_bulk_size_view(conn: &(dyn ProxyConn + 'static)) -> Option<usize> {
    conn.preferred_bulk_write_size()
}

/// Per-direction scratch storage: the caller's stack array until the
/// direction proves bulk, then a one-time owned upgrade (#386), a splice
/// pipe when both of its endpoints are bare sockets, or a `BytesMut`
/// when the writer accepts owned `Bytes` (perf-7 P7-1).
enum Scratch<'buf> {
    Borrowed(&'buf mut [u8]),
    Owned(Box<[u8]>),
    #[cfg(any(target_os = "linux", target_os = "android"))]
    Pipe(splice::Pipe),
    /// Owned-buffer zero-copy path: `(active_slab, pending_slot, headroom,
    /// writer_recycles)`. When `writer_recycles` is true, exhausted slabs are
    /// moved whole (zero `Arc` promotion) so the writer can return them via
    /// `WriteBytes::take_write_buf`; otherwise `split_to` keeps the handle so
    /// synchronous consumers reclaim in place via `try_reclaim`.
    BytesMut(BytesMut, Option<BytesMut>, usize, bool),
}

/// The bulk tier for a direction (#386, perf-7 P7-1): a `BytesMut`
/// scratch when the writer accepts owned `Bytes`, else a splice pipe
/// when the platform has `splice(2)` and both endpoints are bare sockets,
/// otherwise (or when the pipe cannot be created, e.g. at the fd limit)
/// the owned bulk buffer sized by `bulk_size_writer` (default 64 KiB).
fn bulk_scratch<'buf, R: ?Sized, W: ?Sized>(
    reader: &R,
    writer: &mut W,
    views: Option<(TcpView<R>, TcpView<W>)>,
    wb_writer: Option<WriteBytesView<W>>,
    bulk_size_writer: Option<BulkSizeView<W>>,
) -> Scratch<'buf> {
    if let Some(view) = wb_writer {
        if let Some(wb) = view(writer) {
            // Probe the writer's headroom want ONCE, at tier setup —
            // `want_write_headroom` is a static property of the impl,
            // so per-fill re-polling would only re-pay the view lookup.
            let headroom = wb.want_write_headroom();
            let recycles = wb.recycles_write_bufs();
            let initial = wb
                .take_write_buf(RELAY_BULK_BUF_SIZE_WG)
                .unwrap_or_else(|| BytesMut::with_capacity(RELAY_BULK_BUF_SIZE_WG));
            return Scratch::BytesMut(initial, None, headroom, recycles);
        }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some((reader_tcp, writer_tcp)) = views {
        if reader_tcp(reader).is_some() && writer_tcp(writer).is_some() {
            if let Some(pipe) = splice::Pipe::new() {
                return Scratch::Pipe(pipe);
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = (reader, views);
    let owned_size = bulk_size_writer
        .and_then(|view| view(writer))
        .map_or(RELAY_BULK_BUF_SIZE, |n| {
            n.clamp(RELAY_BUF_SIZE, RELAY_BULK_BUF_SIZE)
        });
    Scratch::Owned(vec![0u8; owned_size].into_boxed_slice())
}

fn poll_read_into<R: AsyncRead + Unpin + ?Sized>(
    cx: &mut Context<'_>,
    reader: &mut R,
    buf: &mut [u8],
) -> Poll<io::Result<usize>> {
    let mut rb = ReadBuf::new(buf);
    Pin::new(reader)
        .poll_read(cx, &mut rb)
        .map_ok(|()| rb.filled().len())
}

/// Whether a direction that has relayed `amt` bytes through a `buf_len`-byte
/// scratch buffer should upgrade to the owned [`RELAY_BULK_BUF_SIZE`] buffer.
/// Callers that already supply a bulk-sized (or larger) buffer never upgrade.
fn wants_bulk_upgrade(amt: u64, buf_len: usize) -> bool {
    amt >= RELAY_BULK_UPGRADE_BYTES && buf_len < RELAY_BULK_BUF_SIZE
}

// Keep the error kind unchanged so diagnostics never alter relay behavior.
// Applied once per failure path, by the bidirectional loop, which supplies
// the direction label; `HalfCopy` below propagates the raw error, so the
// message composes to `client-to-proxy: connection reset by peer`.
fn relay_operation_error(operation: &str, error: &io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{operation}: {error}"))
}

struct HalfCopy<'buf> {
    buf: Scratch<'buf>,
    read_done: bool,
    pos: usize,
    cap: usize,
    amt: u64,
    need_flush: bool,
}

impl<'buf> HalfCopy<'buf> {
    fn new(buf: &'buf mut [u8]) -> Self {
        Self {
            buf: Scratch::Borrowed(buf),
            read_done: false,
            pos: 0,
            cap: 0,
            amt: 0,
            need_flush: false,
        }
    }

    /// True when no unread/unwritten bytes remain buffered in this direction's
    /// scratch (making a Phase-2 socket handoff lossless).
    fn is_drained(&self) -> bool {
        self.pos == self.cap && !matches!(&self.buf, Scratch::BytesMut(_, Some(_), _, _))
    }

    /// Advance this direction by at most ONE buffer fill+drain cycle.
    ///
    /// The pre-#345 `poll_copy` looped read→write until `Pending`, so a busy
    /// direction monopolized the poll while the peer direction waited. Capping
    /// each turn at a single cycle lets the caller interleave the two
    /// directions fairly; the caller loops as long as either side reports
    /// [`Cycle::Progress`].
    ///
    /// `views` find the reader's and writer's sockets for the splice tier;
    /// in pipe mode `pos..cap` counts the bytes sitting in the pipe.
    /// `wb_writer` probes the writer's owned-`Bytes` path at tier upgrade
    /// and re-resolves it inside the `BytesMut` write arm.
    #[allow(
        clippy::too_many_arguments,
        reason = "internal poll state passes borrow-split views and upgrade gate directly"
    )]
    fn poll_cycle<R, W, F>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        writer: &mut W,
        views: Option<(TcpView<R>, TcpView<W>)>,
        wb_writer: Option<WriteBytesView<W>>,
        bulk_size_writer: Option<BulkSizeView<W>>,
        allow_upgrade: bool,
        on_progress: &mut F,
    ) -> io::Result<Cycle>
    where
        R: AsyncRead + Unpin + ?Sized,
        W: AsyncWrite + Unpin + ?Sized,
        F: FnMut(u64),
    {
        if self.pos == self.cap && !self.read_done {
            if allow_upgrade {
                if let Scratch::Borrowed(buf) = &self.buf {
                    if wants_bulk_upgrade(self.amt, buf.len()) {
                        self.buf = bulk_scratch(
                            &*reader,
                            &mut *writer,
                            views,
                            wb_writer,
                            bulk_size_writer,
                        );
                    }
                }
            }
            let read = match &mut self.buf {
                Scratch::Borrowed(buf) => poll_read_into(cx, reader, buf),
                Scratch::Owned(buf) => poll_read_into(cx, reader, buf),
                #[cfg(any(target_os = "linux", target_os = "android"))]
                Scratch::Pipe(pipe) => match views.and_then(|(reader_tcp, _)| reader_tcp(reader)) {
                    Some(src) => pipe.poll_fill(cx, src),
                    None => Poll::Ready(Err(splice::lost_socket())),
                },
                Scratch::BytesMut(bm, _, headroom, _) => {
                    // `bm` must be cleared before reserving headroom so a prior
                    // `Pending` fill cannot stack duplicate headroom prefixes.
                    bm.clear();
                    if bm.capacity() < RELAY_BULK_BUF_SIZE_WG
                        && !bm.try_reclaim(RELAY_BULK_BUF_SIZE_WG)
                        && bm.capacity() < RELAY_BYTES_MIN_WINDOW.max(*headroom + 1)
                    {
                        *bm = wb_writer
                            .and_then(|view| view(&mut *writer))
                            .and_then(|wb| wb.take_write_buf(RELAY_BULK_BUF_SIZE_WG))
                            .unwrap_or_else(|| BytesMut::with_capacity(RELAY_BULK_BUF_SIZE_WG));
                    }
                    if *headroom > 0 {
                        bm.put_bytes(0, *headroom);
                    }
                    poll_read_buf(Pin::new(&mut *reader), cx, bm)
                }
            };
            match read {
                Poll::Ready(Ok(0)) => self.read_done = true,
                Poll::Ready(Ok(filled)) => {
                    self.pos = 0;
                    self.cap = filled;
                }
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Pending => {
                    // Nothing buffered and the reader is idle: push written
                    // bytes to the peer before parking this direction.
                    if self.need_flush {
                        match Pin::new(&mut *writer).poll_flush(cx) {
                            Poll::Ready(Ok(())) => self.need_flush = false,
                            Poll::Ready(Err(e)) => return Err(e),
                            Poll::Pending => return Ok(Cycle::Pending),
                        }
                    }
                    return Ok(Cycle::Pending);
                }
            }
        }

        while self.pos < self.cap {
            let written = match &mut self.buf {
                Scratch::Borrowed(buf) => {
                    Pin::new(&mut *writer).poll_write(cx, &buf[self.pos..self.cap])
                }
                Scratch::Owned(buf) => {
                    Pin::new(&mut *writer).poll_write(cx, &buf[self.pos..self.cap])
                }
                #[cfg(any(target_os = "linux", target_os = "android"))]
                Scratch::Pipe(pipe) => match views.and_then(|(_, writer_tcp)| writer_tcp(writer)) {
                    Some(dst) => pipe.poll_drain(cx, dst, self.cap - self.pos),
                    None => Poll::Ready(Err(splice::lost_socket())),
                },
                Scratch::BytesMut(bm, pending, headroom, writer_recycles) => {
                    // Split this fill — headroom prefix and all — into
                    // the caller-held `BytesMut` slot: an ownership move
                    // on the same allocation, not a copy. `pos` does NOT
                    // advance at split time: the bytes are unwritten
                    // until the stream accepts them, and `pos < cap` is
                    // what keeps this arm (and so the retry) live on
                    // later polls while the `pending` slot carries the
                    // item across `Pending`s.
                    if pending.is_none() {
                        let take = *headroom + (self.cap - self.pos);
                        let min_window = RELAY_BYTES_MIN_WINDOW.max(*headroom + 1);
                        if *writer_recycles && bm.capacity().saturating_sub(take) < min_window {
                            // No usable window remains after this slice: move the
                            // slab whole so refcount stays 1 (zero Arc promotion)
                            // and the writer can recycle it immediately after send.
                            let mut whole = std::mem::take(bm);
                            whole.truncate(take);
                            *pending = Some(whole);
                        } else {
                            *pending = Some(bm.split_to(take));
                        }
                    }
                    // Progress counts PAYLOAD only — the headroom prefix
                    // is the writer's framing space, not relayed data.
                    let n = pending
                        .as_ref()
                        .map_or(0, |p| p.len().saturating_sub(*headroom));
                    // The scratch only exists because the probe answered
                    // `Some` at tier upgrade; like the pipe arm's
                    // `lost_socket()`, a view that stops resolving is a
                    // hard error, never a silent fallback (the `pending`
                    // bytes must not move to a different write path).
                    let Some(view) = wb_writer else {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "BytesMut scratch without a WriteBytes probe",
                        ));
                    };
                    let Some(wb) = view(&mut *writer) else {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "writer lost its WriteBytes path mid-direction",
                        ));
                    };
                    match Pin::new(wb).poll_write_bytes(cx, pending) {
                        // `Ready` may leave an unaccepted remainder in
                        // the slot (AnyTLS's >`QUEUED_FRAMES` fill
                        // continuation): progress is the payload the
                        // writer actually took; the `while` re-drives
                        // the rest.
                        Poll::Ready(Ok(())) => Poll::Ready(Ok(n.saturating_sub(
                            pending
                                .as_ref()
                                .map_or(0, |p| p.len().saturating_sub(*headroom)),
                        ))),
                        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                        Poll::Pending => Poll::Pending,
                    }
                }
            };
            match written {
                Poll::Ready(Ok(0)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero bytes to writer",
                    ));
                }
                Poll::Ready(Ok(n)) => {
                    self.pos += n;
                    self.amt += n as u64;
                    on_progress(n as u64);
                    self.need_flush = true;
                }
                Poll::Ready(Err(e)) => return Err(e),
                // Blocked on the writer — retrying this direction cannot help
                // until its waker fires, even though bytes may have moved.
                Poll::Pending => return Ok(Cycle::Pending),
            }
        }

        if self.read_done {
            return match Pin::new(&mut *writer).poll_shutdown(cx) {
                Poll::Ready(Ok(())) => Ok(Cycle::Done),
                Poll::Ready(Err(e)) => Err(e),
                Poll::Pending => Ok(Cycle::Pending),
            };
        }

        // Buffer drained and the reader has not hit EOF: more work may be
        // immediately available next turn.
        Ok(Cycle::Progress)
    }
}

/// Options configuring a bidirectional buffer relay (`copy_bidirectional_buf`).
///
/// Stacks on the caller's future with zero heap allocation (ADR-0008). Callers
/// opt into byte-progress callbacks, kernel `splice(2)` (`TcpView`), owned-`Bytes`
/// writers (`WriteBytesView`), and whole-connection idle timeouts via builder
/// methods, then drive the transfer with [`RelayOptions::run`].
pub struct RelayOptions<A: ?Sized, B: ?Sized, FA = fn(u64), FB = fn(u64)> {
    views: Option<(TcpView<A>, TcpView<B>)>,
    wb_views: Option<(WriteBytesView<A>, WriteBytesView<B>)>,
    bulk_size_views: Option<(BulkSizeView<A>, BulkSizeView<B>)>,
    on_a_to_b: FA,
    on_b_to_a: FB,
    idle_timeout: Option<Duration>,
    pending_a_to_b_flush: bool,
}

impl<A: ?Sized, B: ?Sized> Default for RelayOptions<A, B, fn(u64), fn(u64)> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: ?Sized, B: ?Sized> RelayOptions<A, B, fn(u64), fn(u64)> {
    pub fn new() -> Self {
        Self {
            views: None,
            wb_views: None,
            bulk_size_views: None,
            on_a_to_b: |_| {},
            on_b_to_a: |_| {},
            idle_timeout: None,
            pending_a_to_b_flush: false,
        }
    }
}

impl<A: ?Sized, B: ?Sized, FA, FB> RelayOptions<A, B, FA, FB> {
    pub fn with_callbacks<FA2, FB2>(
        self,
        on_a_to_b: FA2,
        on_b_to_a: FB2,
    ) -> RelayOptions<A, B, FA2, FB2>
    where
        FA2: FnMut(u64),
        FB2: FnMut(u64),
    {
        RelayOptions {
            views: self.views,
            wb_views: self.wb_views,
            bulk_size_views: self.bulk_size_views,
            on_a_to_b,
            on_b_to_a,
            idle_timeout: self.idle_timeout,
            pending_a_to_b_flush: self.pending_a_to_b_flush,
        }
    }

    /// Supply `TcpView` probes for `a` and `b`. On Linux and Android a
    /// direction whose endpoints both expose a `TcpStream` upgrades to
    /// `splice(2)` at the bulk tier.
    pub fn with_tcp_views(mut self, a: TcpView<A>, b: TcpView<B>) -> Self {
        self.views = Some((a, b));
        self
    }

    /// Supply `WriteBytesView` probes for `a` and `b`. A direction whose
    /// writer answers `Some` bulk-relays through owned `BytesMut` → `Bytes`
    /// ownership transfer with no extra copy.
    pub fn with_write_bytes_views(mut self, a: WriteBytesView<A>, b: WriteBytesView<B>) -> Self {
        self.wb_views = Some((a, b));
        self
    }

    /// Supply `BulkSizeView` probes for `a` and `b` so framed/AEAD writers can
    /// align the owned bulk scratch buffer to their natural record batch size.
    pub fn with_bulk_size_views(mut self, a: BulkSizeView<A>, b: BulkSizeView<B>) -> Self {
        self.bulk_size_views = Some((a, b));
        self
    }

    /// Bound total idle time across both directions: when `Some(d)` (`d > 0`)
    /// and zero bytes move in either direction for `d`, the relay resolves to
    /// `Err(TimedOut)` ("relay idle timeout"). `Some(Duration::ZERO)` disables
    /// the bound.
    pub fn with_idle_timeout(mut self, idle_timeout: Option<Duration>) -> Self {
        self.idle_timeout = idle_timeout;
        self
    }

    pub(crate) fn with_pending_a_to_b_flush(mut self, pending: bool) -> Self {
        self.pending_a_to_b_flush = pending;
        self
    }

    pub async fn run(
        self,
        a: &mut A,
        b: &mut B,
        buf_a_to_b: &mut [u8],
        buf_b_to_a: &mut [u8],
    ) -> io::Result<(u64, u64)>
    where
        A: AsyncRead + AsyncWrite + Unpin,
        B: AsyncRead + AsyncWrite + Unpin,
        FA: FnMut(u64),
        FB: FnMut(u64),
    {
        relay(a, b, buf_a_to_b, buf_b_to_a, self).await
    }
}

pub async fn copy_bidirectional_buf<A, B>(
    a: &mut A,
    b: &mut B,
    buf_a_to_b: &mut [u8],
    buf_b_to_a: &mut [u8],
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    RelayOptions::new().run(a, b, buf_a_to_b, buf_b_to_a).await
}

enum OwnedPhase1 {
    Done(u64, u64),
    Upgrade {
        up: u64,
        down: u64,
        up_need_flush: bool,
        down_need_flush: bool,
    },
}

struct AbortTaskOnDrop(tokio::task::AbortHandle);

impl Drop for AbortTaskOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct SharedCounts {
    epoch: tokio::time::Instant,
    up: std::sync::atomic::AtomicU64,
    dn: std::sync::atomic::AtomicU64,
    up_active_ms: std::sync::atomic::AtomicU64,
    dn_active_ms: std::sync::atomic::AtomicU64,
}

fn elapsed_ms(epoch: tokio::time::Instant) -> u64 {
    u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn remaining_deadline(
    epoch: tokio::time::Instant,
    last_ms: u64,
    window: Duration,
) -> Option<tokio::time::Instant> {
    let deadline = epoch + Duration::from_millis(last_ms) + window;
    (tokio::time::Instant::now() < deadline).then_some(deadline)
}

fn join_to_io(res: Result<io::Result<()>, tokio::task::JoinError>) -> io::Result<()> {
    match res {
        Ok(r) => r,
        Err(e) => Err(io::Error::other(format!(
            "relay downlink task terminated: {e}"
        ))),
    }
}

async fn copy_one_way_tcp<F>(
    mut rd: tokio::net::tcp::OwnedReadHalf,
    mut wr: tokio::net::tcp::OwnedWriteHalf,
    epoch: tokio::time::Instant,
    counter: &std::sync::atomic::AtomicU64,
    active_ms: &std::sync::atomic::AtomicU64,
    mut on_progress: F,
) -> io::Result<()>
where
    F: FnMut(u64),
{
    use std::sync::atomic::Ordering;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(pipe) = splice::Pipe::new() {
        loop {
            let n = poll_fn(|cx| pipe.poll_fill(cx, rd.as_ref())).await?;
            if n == 0 {
                break;
            }
            let mut rem = n;
            while rem > 0 {
                let w = poll_fn(|cx| pipe.poll_drain(cx, wr.as_ref(), rem)).await?;
                if w == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero bytes to writer",
                    ));
                }
                rem -= w;
                counter.fetch_add(w as u64, Ordering::Relaxed);
                active_ms.store(elapsed_ms(epoch), Ordering::Relaxed);
                on_progress(w as u64);
            }
        }
        return wr.shutdown().await;
    }

    let mut buf = vec![0u8; RELAY_BULK_BUF_SIZE].into_boxed_slice();
    loop {
        let n = rd.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        let mut pos = 0;
        while pos < n {
            let w = wr.write(&buf[pos..n]).await?;
            if w == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "write zero bytes to writer",
                ));
            }
            pos += w;
            counter.fetch_add(w as u64, Ordering::Relaxed);
            active_ms.store(elapsed_ms(epoch), Ordering::Relaxed);
            on_progress(w as u64);
        }
    }
    wr.shutdown().await
}

enum SplitScratch {
    Buf(Box<[u8]>),
    BytesMut {
        bm: BytesMut,
        pending: Option<BytesMut>,
        headroom: usize,
        recycles: bool,
    },
}

/// Phase-2 single-direction copy over lock-free split halves. Mirrors
/// [`HalfCopy::poll_cycle`]: preserves [`WriteBytes`] headroom + 64 KiB slab
/// recycling and `preferred_bulk_write_size`, and drives `poll_flush` whenever
/// the reader returns `Pending` with unflushed writes so buffering writers
/// (`SsFastWriteHalf`, `RealityTlsWriteHalf`) never stall request/response flows.
async fn copy_one_way_split<F>(
    mut rd: Box<dyn ConnReadHalf>,
    mut wr: Box<dyn ConnWriteHalf>,
    epoch: tokio::time::Instant,
    counter: &std::sync::atomic::AtomicU64,
    active_ms: &std::sync::atomic::AtomicU64,
    mut need_flush: bool,
    mut on_progress: F,
) -> io::Result<()>
where
    F: FnMut(u64),
{
    use std::sync::atomic::Ordering;

    let mut scratch = if let Some(wb) = wr.write_bytes() {
        let headroom = wb.want_write_headroom();
        let recycles = wb.recycles_write_bufs();
        let bm = wb
            .take_write_buf(RELAY_BULK_BUF_SIZE_WG)
            .unwrap_or_else(|| BytesMut::with_capacity(RELAY_BULK_BUF_SIZE_WG));
        SplitScratch::BytesMut {
            bm,
            pending: None,
            headroom,
            recycles,
        }
    } else {
        let owned_size = wr
            .preferred_bulk_write_size()
            .map_or(RELAY_BULK_BUF_SIZE, |n| {
                n.clamp(RELAY_BUF_SIZE, RELAY_BULK_BUF_SIZE)
            });
        SplitScratch::Buf(vec![0u8; owned_size].into_boxed_slice())
    };

    let mut pos: usize = 0;
    let mut cap: usize = 0;
    let mut read_done = false;

    poll_fn(|cx| {
        let mut cycles: u32 = 0;
        let mut poll_bytes: u64 = 0;

        loop {
            if pos == cap && !read_done {
                let read = match &mut scratch {
                    SplitScratch::Buf(buf) => poll_read_into(cx, &mut *rd, buf),
                    SplitScratch::BytesMut { bm, headroom, .. } => {
                        bm.clear();
                        if bm.capacity() < RELAY_BULK_BUF_SIZE_WG
                            && !bm.try_reclaim(RELAY_BULK_BUF_SIZE_WG)
                            && bm.capacity() < RELAY_BYTES_MIN_WINDOW.max(*headroom + 1)
                        {
                            *bm = wr
                                .write_bytes()
                                .and_then(|wb| wb.take_write_buf(RELAY_BULK_BUF_SIZE_WG))
                                .unwrap_or_else(|| BytesMut::with_capacity(RELAY_BULK_BUF_SIZE_WG));
                        }
                        if *headroom > 0 {
                            bm.put_bytes(0, *headroom);
                        }
                        poll_read_buf(Pin::new(&mut *rd), cx, bm)
                    }
                };
                match read {
                    Poll::Ready(Ok(0)) => read_done = true,
                    Poll::Ready(Ok(filled)) => {
                        pos = 0;
                        cap = filled;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => {
                        if need_flush {
                            match Pin::new(&mut *wr).poll_flush(cx) {
                                Poll::Ready(Ok(())) => need_flush = false,
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        return Poll::Pending;
                    }
                }
            }

            while pos < cap {
                let written = match &mut scratch {
                    SplitScratch::Buf(buf) => Pin::new(&mut *wr).poll_write(cx, &buf[pos..cap]),
                    SplitScratch::BytesMut {
                        bm,
                        pending,
                        headroom,
                        recycles,
                    } => {
                        if pending.is_none() {
                            let take = *headroom + (cap - pos);
                            let min_window = RELAY_BYTES_MIN_WINDOW.max(*headroom + 1);
                            if *recycles && bm.capacity().saturating_sub(take) < min_window {
                                let mut whole = std::mem::take(bm);
                                whole.truncate(take);
                                *pending = Some(whole);
                            } else {
                                *pending = Some(bm.split_to(take));
                            }
                        }
                        let before = pending
                            .as_ref()
                            .map_or(0, |p| p.len().saturating_sub(*headroom));
                        let Some(wb) = wr.write_bytes() else {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "writer lost its WriteBytes path mid-direction",
                            )));
                        };
                        match Pin::new(wb).poll_write_bytes(cx, pending) {
                            Poll::Ready(Ok(())) => Poll::Ready(Ok(before.saturating_sub(
                                pending
                                    .as_ref()
                                    .map_or(0, |p| p.len().saturating_sub(*headroom)),
                            ))),
                            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                            Poll::Pending => Poll::Pending,
                        }
                    }
                };
                match written {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "write zero bytes to writer",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        pos += n;
                        poll_bytes += n as u64;
                        counter.fetch_add(n as u64, Ordering::Relaxed);
                        active_ms.store(elapsed_ms(epoch), Ordering::Relaxed);
                        on_progress(n as u64);
                        need_flush = true;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            if read_done {
                return Pin::new(&mut *wr).poll_shutdown(cx);
            }

            cycles += 1;
            if cycles >= RELAY_CYCLES_PER_POLL || poll_bytes >= RELAY_BYTES_PER_POLL {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
    })
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal phase-1 relay loop passes borrow-split views and upgrade predicate directly"
)]
async fn relay_owned_phase1<A, B, FA, FB, U>(
    a: &mut A,
    b: &mut B,
    buf_a_to_b: &mut [u8],
    buf_b_to_a: &mut [u8],
    views_ab: Option<(TcpView<A>, TcpView<B>)>,
    views_ba: Option<(TcpView<B>, TcpView<A>)>,
    wb_a: Option<WriteBytesView<A>>,
    wb_b: Option<WriteBytesView<B>>,
    bulk_size_a: Option<BulkSizeView<A>>,
    bulk_size_b: Option<BulkSizeView<B>>,
    can_upgrade_owned: U,
    on_a_to_b: &mut FA,
    on_b_to_a: &mut FB,
    idle_timeout: Option<Duration>,
    pending_a_to_b_flush: bool,
) -> io::Result<OwnedPhase1>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
    FA: FnMut(u64),
    FB: FnMut(u64),
    U: Fn(&A, &B) -> bool,
{
    let mut a_to_b = HalfCopy::new(buf_a_to_b);
    a_to_b.need_flush = pending_a_to_b_flush;
    let mut b_to_a = HalfCopy::new(buf_b_to_a);
    let mut a_done = false;
    let mut b_done = false;

    let linger = tokio::time::sleep(RELAY_HALF_CLOSE_LINGER);
    tokio::pin!(linger);
    let mut linger_armed = false;
    let mut linger_progress: u64 = 0;

    let idle = idle_timeout.map(tokio::time::sleep);
    tokio::pin!(idle);
    let mut idle_progress: u64 = 0;

    poll_fn(|cx| {
        let mut cycles: u32 = 0;
        let poll_start_bytes = a_to_b.amt + b_to_a.amt;
        let mut a_parked = false;
        let mut b_parked = false;
        loop {
            if !a_done
                && !b_done
                && !a_to_b.read_done
                && !b_to_a.read_done
                && (a_to_b.amt >= RELAY_BULK_UPGRADE_BYTES
                    || b_to_a.amt >= RELAY_BULK_UPGRADE_BYTES)
                && a_to_b.is_drained()
                && b_to_a.is_drained()
                && can_upgrade_owned(a, b)
            {
                // Do not block on `poll_flush` here: under full-duplex
                // backpressure a flushing writer can return `Pending` while
                // the peer waits for our read side to drain. Each splittable
                // writer preserves any buffered ciphertext across `into_split`,
                // and Phase-2 carries `*_need_flush` into its independent tasks.
                return Poll::Ready(Ok(OwnedPhase1::Upgrade {
                    up: a_to_b.amt,
                    down: b_to_a.amt,
                    up_need_flush: a_to_b.need_flush,
                    down_need_flush: b_to_a.need_flush,
                }));
            }

            if a_done && b_done {
                return Poll::Ready(Ok(OwnedPhase1::Done(a_to_b.amt, b_to_a.amt)));
            }
            if (a_done || a_parked) && (b_done || b_parked) {
                break;
            }
            if cycles >= RELAY_CYCLES_PER_POLL
                || (a_to_b.amt + b_to_a.amt) - poll_start_bytes >= RELAY_BYTES_PER_POLL
            {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }

            // Defer inline bulk allocation only when both directions are still
            // open and the endpoints are already eligible for Phase-2 split;
            // otherwise let inline bulk upgrade proceed normally.
            let allow_inline_upgrade = a_done
                || b_done
                || a_to_b.read_done
                || b_to_a.read_done
                || !can_upgrade_owned(a, b);

            if !a_done && !a_parked {
                match a_to_b.poll_cycle(
                    cx,
                    a,
                    b,
                    views_ab,
                    wb_b,
                    bulk_size_b,
                    allow_inline_upgrade,
                    on_a_to_b,
                ) {
                    Ok(Cycle::Done) => a_done = true,
                    Ok(Cycle::Progress) => cycles += 1,
                    Ok(Cycle::Pending) => a_parked = true,
                    Err(e) => {
                        return Poll::Ready(Err(relay_operation_error("client-to-proxy", &e)))
                    }
                }
            }

            if !b_done && !b_parked {
                match b_to_a.poll_cycle(
                    cx,
                    b,
                    a,
                    views_ba,
                    wb_a,
                    bulk_size_a,
                    allow_inline_upgrade,
                    on_b_to_a,
                ) {
                    Ok(Cycle::Done) => b_done = true,
                    Ok(Cycle::Progress) => cycles += 1,
                    Ok(Cycle::Pending) => b_parked = true,
                    Err(e) => {
                        return Poll::Ready(Err(relay_operation_error("proxy-to-client", &e)))
                    }
                }
            }
        }

        if a_done || b_done {
            let surviving_amt = if a_done { b_to_a.amt } else { a_to_b.amt };
            if !linger_armed || surviving_amt != linger_progress {
                linger_armed = true;
                linger_progress = surviving_amt;
                linger
                    .as_mut()
                    .reset(tokio::time::Instant::now() + RELAY_HALF_CLOSE_LINGER);
            }
            if linger.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Ok(OwnedPhase1::Done(a_to_b.amt, b_to_a.amt)));
            }
        }

        if let Some(dur) = idle_timeout {
            let progress = a_to_b.amt + b_to_a.amt;
            if progress != idle_progress {
                idle_progress = progress;
                if let Some(sleep) = idle.as_mut().as_pin_mut() {
                    sleep.reset(tokio::time::Instant::now() + dur);
                }
            }
            if let Some(sleep) = idle.as_mut().as_pin_mut() {
                if sleep.poll(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "relay idle timeout",
                    )));
                }
            }
        }

        Poll::Pending
    })
    .await
}

async fn run_phase2_tasks<U, D>(
    shared: Arc<SharedCounts>,
    up_fut: U,
    dn_fut: D,
    idle_timeout: Option<Duration>,
) -> io::Result<(u64, u64)>
where
    U: Future<Output = io::Result<()>>,
    D: Future<Output = io::Result<()>> + Send + 'static,
{
    use std::sync::atomic::Ordering;

    let epoch = shared.epoch;
    let mut dn_task = tokio::spawn(dn_fut);
    let _dn_guard = AbortTaskOnDrop(dn_task.abort_handle());
    tokio::pin!(up_fut);

    let mut up_done = false;
    let mut dn_done = false;
    let idle_sleep = idle_timeout.map(|dur| tokio::time::sleep_until(epoch + dur));
    tokio::pin!(idle_sleep);

    while !up_done && !dn_done {
        if let Some(dur) = idle_timeout {
            let sleep = idle_sleep.as_mut().as_pin_mut().expect("idle_timeout set");
            tokio::select! {
                res = &mut up_fut => {
                    res.map_err(|e| relay_operation_error("client-to-proxy", &e))?;
                    up_done = true;
                }
                res = &mut dn_task => {
                    join_to_io(res).map_err(|e| relay_operation_error("proxy-to-client", &e))?;
                    dn_done = true;
                }
                () = sleep => {
                    let last_ms = shared
                        .up_active_ms
                        .load(Ordering::Relaxed)
                        .max(shared.dn_active_ms.load(Ordering::Relaxed));
                    let Some(next) = remaining_deadline(epoch, last_ms, dur) else {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "relay idle timeout"));
                    };
                    idle_sleep.as_mut().as_pin_mut().expect("idle_timeout set").reset(next);
                }
            }
        } else {
            tokio::select! {
                res = &mut up_fut => {
                    res.map_err(|e| relay_operation_error("client-to-proxy", &e))?;
                    up_done = true;
                }
                res = &mut dn_task => {
                    join_to_io(res).map_err(|e| relay_operation_error("proxy-to-client", &e))?;
                    dn_done = true;
                }
            }
        }
    }

    if !up_done || !dn_done {
        let half_close_ms = elapsed_ms(epoch);
        let linger_sleep = tokio::time::sleep_until(
            epoch + Duration::from_millis(half_close_ms) + RELAY_HALF_CLOSE_LINGER,
        );
        tokio::pin!(linger_sleep);

        while !up_done || !dn_done {
            if up_done {
                tokio::select! {
                    res = &mut dn_task => {
                        join_to_io(res).map_err(|e| relay_operation_error("proxy-to-client", &e))?;
                        dn_done = true;
                    }
                    () = &mut linger_sleep => {
                        let last_ms = half_close_ms.max(shared.dn_active_ms.load(Ordering::Relaxed));
                        let Some(next) = remaining_deadline(epoch, last_ms, RELAY_HALF_CLOSE_LINGER) else {
                            return Ok((
                                shared.up.load(Ordering::Relaxed),
                                shared.dn.load(Ordering::Relaxed),
                            ));
                        };
                        linger_sleep.as_mut().reset(next);
                    }
                    () = async {
                        if let Some(s) = idle_sleep.as_mut().as_pin_mut() {
                            s.await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    }, if idle_timeout.is_some() => {
                        let dur = idle_timeout.expect("guarded");
                        let last_ms = shared
                            .up_active_ms
                            .load(Ordering::Relaxed)
                            .max(shared.dn_active_ms.load(Ordering::Relaxed));
                        let Some(next) = remaining_deadline(epoch, last_ms, dur) else {
                            return Err(io::Error::new(io::ErrorKind::TimedOut, "relay idle timeout"));
                        };
                        idle_sleep.as_mut().as_pin_mut().expect("guarded").reset(next);
                    }
                }
            } else {
                tokio::select! {
                    res = &mut up_fut => {
                        res.map_err(|e| relay_operation_error("client-to-proxy", &e))?;
                        up_done = true;
                    }
                    () = &mut linger_sleep => {
                        let last_ms = half_close_ms.max(shared.up_active_ms.load(Ordering::Relaxed));
                        let Some(next) = remaining_deadline(epoch, last_ms, RELAY_HALF_CLOSE_LINGER) else {
                            return Ok((
                                shared.up.load(Ordering::Relaxed),
                                shared.dn.load(Ordering::Relaxed),
                            ));
                        };
                        linger_sleep.as_mut().reset(next);
                    }
                    () = async {
                        if let Some(s) = idle_sleep.as_mut().as_pin_mut() {
                            s.await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    }, if idle_timeout.is_some() => {
                        let dur = idle_timeout.expect("guarded");
                        let last_ms = shared
                            .up_active_ms
                            .load(Ordering::Relaxed)
                            .max(shared.dn_active_ms.load(Ordering::Relaxed));
                        let Some(next) = remaining_deadline(epoch, last_ms, dur) else {
                            return Err(io::Error::new(io::ErrorKind::TimedOut, "relay idle timeout"));
                        };
                        idle_sleep.as_mut().as_pin_mut().expect("guarded").reset(next);
                    }
                }
            }
        }
    }

    Ok((
        shared.up.load(Ordering::Relaxed),
        shared.dn.load(Ordering::Relaxed),
    ))
}

async fn relay_owned_tcp_phase2<FA, FB>(
    a: TcpStream,
    b: TcpStream,
    init_up: u64,
    init_down: u64,
    on_a_to_b: FA,
    on_b_to_a: FB,
    idle_timeout: Option<Duration>,
) -> io::Result<(u64, u64)>
where
    FA: FnMut(u64) + Send + 'static,
    FB: FnMut(u64) + Send + 'static,
{
    use std::sync::atomic::AtomicU64;

    let epoch = tokio::time::Instant::now();
    let shared = Arc::new(SharedCounts {
        epoch,
        up: AtomicU64::new(init_up),
        dn: AtomicU64::new(init_down),
        up_active_ms: AtomicU64::new(0),
        dn_active_ms: AtomicU64::new(0),
    });
    let (a_rd, a_wr) = a.into_split();
    let (b_rd, b_wr) = b.into_split();

    let shared_up = Arc::clone(&shared);
    let shared_dn = Arc::clone(&shared);
    let up_fut = async move {
        copy_one_way_tcp(
            a_rd,
            b_wr,
            shared_up.epoch,
            &shared_up.up,
            &shared_up.up_active_ms,
            on_a_to_b,
        )
        .await
    };
    let dn_fut = async move {
        copy_one_way_tcp(
            b_rd,
            a_wr,
            shared_dn.epoch,
            &shared_dn.dn,
            &shared_dn.dn_active_ms,
            on_b_to_a,
        )
        .await
    };
    run_phase2_tasks(shared, up_fut, dn_fut, idle_timeout).await
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal phase-2 handoff passes split halves, initial counts, flush flags, callbacks, and timeout"
)]
async fn relay_split_phase2<FA, FB>(
    (a_rd, a_wr): SplitConn,
    (b_rd, b_wr): SplitConn,
    init_up: u64,
    init_down: u64,
    up_need_flush: bool,
    down_need_flush: bool,
    on_a_to_b: FA,
    on_b_to_a: FB,
    idle_timeout: Option<Duration>,
) -> io::Result<(u64, u64)>
where
    FA: FnMut(u64) + Send + 'static,
    FB: FnMut(u64) + Send + 'static,
{
    use std::sync::atomic::AtomicU64;

    let epoch = tokio::time::Instant::now();
    let shared = Arc::new(SharedCounts {
        epoch,
        up: AtomicU64::new(init_up),
        dn: AtomicU64::new(init_down),
        up_active_ms: AtomicU64::new(0),
        dn_active_ms: AtomicU64::new(0),
    });

    let shared_up = Arc::clone(&shared);
    let shared_dn = Arc::clone(&shared);
    let up_fut = async move {
        copy_one_way_split(
            a_rd,
            b_wr,
            shared_up.epoch,
            &shared_up.up,
            &shared_up.up_active_ms,
            up_need_flush,
            on_a_to_b,
        )
        .await
    };
    let dn_fut = async move {
        copy_one_way_split(
            b_rd,
            a_wr,
            shared_dn.epoch,
            &shared_dn.dn,
            &shared_dn.dn_active_ms,
            down_need_flush,
            on_b_to_a,
        )
        .await
    };
    run_phase2_tasks(shared, up_fut, dn_fut, idle_timeout).await
}

pub async fn relay_owned_tcp<FA, FB>(
    mut a: TcpStream,
    mut b: TcpStream,
    buf_a_to_b: &mut [u8],
    buf_b_to_a: &mut [u8],
    mut on_a_to_b: FA,
    mut on_b_to_a: FB,
    idle_timeout: Option<Duration>,
) -> io::Result<(u64, u64)>
where
    FA: FnMut(u64) + Send + 'static,
    FB: FnMut(u64) + Send + 'static,
{
    let idle_timeout = idle_timeout.filter(|d| !d.is_zero());
    let views: Option<(TcpView<TcpStream>, TcpView<TcpStream>)> = Some((tcp_view, tcp_view));
    let (init_up, init_down) = match relay_owned_phase1(
        &mut a,
        &mut b,
        buf_a_to_b,
        buf_b_to_a,
        views,
        views,
        None,
        None,
        None,
        None,
        |_, _| true,
        &mut on_a_to_b,
        &mut on_b_to_a,
        idle_timeout,
        false,
    )
    .await?
    {
        OwnedPhase1::Done(up, dn) => return Ok((up, dn)),
        OwnedPhase1::Upgrade { up, down, .. } => (up, down),
    };
    relay_owned_tcp_phase2(a, b, init_up, init_down, on_a_to_b, on_b_to_a, idle_timeout).await
}

/// Relay an owned inbound `TcpStream` against a boxed [`ProxyConn`].
/// Upgrades past 32 KiB into Phase-2 dual-task `splice(2)` when `b` exposes an
/// owned `TcpStream`, or into lock-free split Phase-2 tasks when `b.can_split()`.
pub async fn relay_owned_tcp_conn<FA, FB>(
    a: TcpStream,
    b: Box<dyn ProxyConn>,
    buf_a_to_b: &mut [u8],
    buf_b_to_a: &mut [u8],
    on_a_to_b: FA,
    on_b_to_a: FB,
    idle_timeout: Option<Duration>,
) -> io::Result<(u64, u64)>
where
    FA: FnMut(u64) + Send + 'static,
    FB: FnMut(u64) + Send + 'static,
{
    relay_owned_tcp_conn_with_flush(
        a,
        b,
        buf_a_to_b,
        buf_b_to_a,
        on_a_to_b,
        on_b_to_a,
        idle_timeout,
        false,
    )
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal entry point forwards caller scratch buffers, callbacks, and prefix-flush state"
)]
pub(crate) async fn relay_owned_tcp_conn_with_flush<FA, FB>(
    mut a: TcpStream,
    mut b: Box<dyn ProxyConn>,
    buf_a_to_b: &mut [u8],
    buf_b_to_a: &mut [u8],
    mut on_a_to_b: FA,
    mut on_b_to_a: FB,
    idle_timeout: Option<Duration>,
    pending_a_to_b_flush: bool,
) -> io::Result<(u64, u64)>
where
    FA: FnMut(u64) + Send + 'static,
    FB: FnMut(u64) + Send + 'static,
{
    if b.has_owned_tcp_stream() {
        if pending_a_to_b_flush {
            use tokio::io::AsyncWriteExt;
            b.flush().await?;
        }
        let outbound_tcp = *b.into_tcp_stream().expect("has_owned_tcp_stream checked");
        return relay_owned_tcp(
            a,
            outbound_tcp,
            buf_a_to_b,
            buf_b_to_a,
            on_a_to_b,
            on_b_to_a,
            idle_timeout,
        )
        .await;
    }

    let idle_timeout = idle_timeout.filter(|d| !d.is_zero());
    let (init_up, init_down, up_need_flush, down_need_flush) = match relay_owned_phase1(
        &mut a,
        &mut *b,
        buf_a_to_b,
        buf_b_to_a,
        Some((tcp_view, proxy_conn_tcp_view)),
        Some((proxy_conn_tcp_view, tcp_view)),
        None,
        Some(proxy_conn_write_bytes_view),
        None,
        Some(proxy_conn_bulk_size_view),
        |_, conn| conn.has_owned_tcp_stream() || conn.can_split(),
        &mut on_a_to_b,
        &mut on_b_to_a,
        idle_timeout,
        pending_a_to_b_flush,
    )
    .await?
    {
        OwnedPhase1::Done(up, dn) => return Ok((up, dn)),
        OwnedPhase1::Upgrade {
            up,
            down,
            up_need_flush,
            down_need_flush,
        } => (up, down, up_need_flush, down_need_flush),
    };

    if b.has_owned_tcp_stream() {
        if up_need_flush {
            use tokio::io::AsyncWriteExt;
            b.flush()
                .await
                .map_err(|e| relay_operation_error("client-to-proxy", &e))?;
        }
        let outbound_tcp = *b
            .into_tcp_stream()
            .expect("has_owned_tcp_stream checked before Phase-2 upgrade");
        return relay_owned_tcp_phase2(
            a,
            outbound_tcp,
            init_up,
            init_down,
            on_a_to_b,
            on_b_to_a,
            idle_timeout,
        )
        .await;
    }

    let (a_rd, a_wr) = a.into_split();
    let b_split = b
        .into_split()
        .expect("can_split checked before Phase-2 upgrade");
    relay_split_phase2(
        (Box::new(a_rd), Box::new(a_wr)),
        b_split,
        init_up,
        init_down,
        up_need_flush,
        down_need_flush,
        on_a_to_b,
        on_b_to_a,
        idle_timeout,
    )
    .await
}

/// Relay two owned boxed [`ProxyConn`] endpoints, upgrading past 32 KiB into
/// Phase-2 dual-task `splice(2)` when both expose bare `TcpStream`s or into
/// lock-free split Phase-2 tasks when both report `can_split()`.
pub async fn relay_owned_conn<FA, FB>(
    a: Box<dyn ProxyConn>,
    b: Box<dyn ProxyConn>,
    buf_a_to_b: &mut [u8],
    buf_b_to_a: &mut [u8],
    on_a_to_b: FA,
    on_b_to_a: FB,
    idle_timeout: Option<Duration>,
) -> io::Result<(u64, u64)>
where
    FA: FnMut(u64) + Send + 'static,
    FB: FnMut(u64) + Send + 'static,
{
    relay_owned_conn_with_flush(
        a,
        b,
        buf_a_to_b,
        buf_b_to_a,
        on_a_to_b,
        on_b_to_a,
        idle_timeout,
        false,
    )
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal entry point forwards caller scratch buffers, callbacks, and prefix-flush state"
)]
pub(crate) async fn relay_owned_conn_with_flush<FA, FB>(
    mut a: Box<dyn ProxyConn>,
    mut b: Box<dyn ProxyConn>,
    buf_a_to_b: &mut [u8],
    buf_b_to_a: &mut [u8],
    mut on_a_to_b: FA,
    mut on_b_to_a: FB,
    idle_timeout: Option<Duration>,
    pending_a_to_b_flush: bool,
) -> io::Result<(u64, u64)>
where
    FA: FnMut(u64) + Send + 'static,
    FB: FnMut(u64) + Send + 'static,
{
    if a.has_owned_tcp_stream() && b.has_owned_tcp_stream() {
        if pending_a_to_b_flush {
            use tokio::io::AsyncWriteExt;
            b.flush().await?;
        }
        let a_tcp = *a.into_tcp_stream().expect("has_owned_tcp_stream checked");
        let b_tcp = *b.into_tcp_stream().expect("has_owned_tcp_stream checked");
        return relay_owned_tcp(
            a_tcp,
            b_tcp,
            buf_a_to_b,
            buf_b_to_a,
            on_a_to_b,
            on_b_to_a,
            idle_timeout,
        )
        .await;
    }

    let idle_timeout = idle_timeout.filter(|d| !d.is_zero());
    let (init_up, init_down, up_need_flush, down_need_flush) = match relay_owned_phase1(
        &mut *a,
        &mut *b,
        buf_a_to_b,
        buf_b_to_a,
        Some((proxy_conn_tcp_view, proxy_conn_tcp_view)),
        Some((proxy_conn_tcp_view, proxy_conn_tcp_view)),
        Some(proxy_conn_write_bytes_view),
        Some(proxy_conn_write_bytes_view),
        Some(proxy_conn_bulk_size_view),
        Some(proxy_conn_bulk_size_view),
        |lhs, rhs| {
            (lhs.has_owned_tcp_stream() && rhs.has_owned_tcp_stream())
                || (lhs.can_split() && rhs.can_split())
        },
        &mut on_a_to_b,
        &mut on_b_to_a,
        idle_timeout,
        pending_a_to_b_flush,
    )
    .await?
    {
        OwnedPhase1::Done(up, dn) => return Ok((up, dn)),
        OwnedPhase1::Upgrade {
            up,
            down,
            up_need_flush,
            down_need_flush,
        } => (up, down, up_need_flush, down_need_flush),
    };

    if a.has_owned_tcp_stream() && b.has_owned_tcp_stream() {
        use tokio::io::AsyncWriteExt;
        if up_need_flush {
            b.flush()
                .await
                .map_err(|e| relay_operation_error("client-to-proxy", &e))?;
        }
        if down_need_flush {
            a.flush()
                .await
                .map_err(|e| relay_operation_error("proxy-to-client", &e))?;
        }
        let a_tcp = *a
            .into_tcp_stream()
            .expect("has_owned_tcp_stream checked before Phase-2 upgrade");
        let b_tcp = *b
            .into_tcp_stream()
            .expect("has_owned_tcp_stream checked before Phase-2 upgrade");
        return relay_owned_tcp_phase2(
            a_tcp,
            b_tcp,
            init_up,
            init_down,
            on_a_to_b,
            on_b_to_a,
            idle_timeout,
        )
        .await;
    }

    let a_split = a
        .into_split()
        .expect("a.can_split checked before Phase-2 upgrade");
    let b_split = b
        .into_split()
        .expect("b.can_split checked before Phase-2 upgrade");
    relay_split_phase2(
        a_split,
        b_split,
        init_up,
        init_down,
        up_need_flush,
        down_need_flush,
        on_a_to_b,
        on_b_to_a,
        idle_timeout,
    )
    .await
}

async fn relay<A, B, FA, FB>(
    a: &mut A,
    b: &mut B,
    buf_a_to_b: &mut [u8],
    buf_b_to_a: &mut [u8],
    opts: RelayOptions<A, B, FA, FB>,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
    FA: FnMut(u64),
    FB: FnMut(u64),
{
    let RelayOptions {
        views,
        wb_views,
        bulk_size_views,
        mut on_a_to_b,
        mut on_b_to_a,
        idle_timeout,
        pending_a_to_b_flush,
    } = opts;
    let views_b_to_a = views.map(|(a_tcp, b_tcp)| (b_tcp, a_tcp));
    // Direction b→a reads `b` and writes `a`: the writer probe it needs is
    // `a`'s — symmetric with `views_b_to_a` above.
    let wb_views_b_to_a = wb_views.map(|(a_wb, b_wb)| (b_wb, a_wb));
    let bulk_size_b_to_a = bulk_size_views.map(|(a_bs, _)| a_bs);
    let mut a_to_b = HalfCopy::new(buf_a_to_b);
    a_to_b.need_flush = pending_a_to_b_flush;
    let mut b_to_a = HalfCopy::new(buf_b_to_a);
    let mut a_done = false;
    let mut b_done = false;

    // Linger timer reaping a half-closed-then-stuck connection. Created up front
    // so it can be pinned on the stack (no per-relay heap allocation), but not
    // polled — and therefore not registered with the timer driver — until one
    // direction has finished and the other is still running. See
    // `RELAY_HALF_CLOSE_LINGER`.
    let linger = tokio::time::sleep(RELAY_HALF_CLOSE_LINGER);
    tokio::pin!(linger);
    let mut linger_armed = false;
    // Bytes transferred by the surviving direction when the linger was last
    // (re)armed. Used to re-arm the idle window on every byte of progress so an
    // active half-closed transfer is never truncated. See `RELAY_HALF_CLOSE_LINGER`.
    let mut linger_progress: u64 = 0;

    // Whole-connection idle deadline, armed once at relay entry and re-armed
    // on every byte either direction transfers — an *idle* bound, not an
    // absolute deadline, so a healthy long-lived stream is never truncated.
    // It covers what keepalive and the half-close linger cannot: a peer that
    // never sends another byte and never errors (dead LAN device, stalled
    // netstack flow, dead upstream) pins no task/socket/permit past the
    // window. `None` leaves the relay byte-for-byte identical to before.
    // `Some(0)` is normalized away too: the tunnel-level contract for 0 is
    // "disabled", while a literal zero deadline here would arm an
    // already-elapsed timer that kills a healthy relay on its first poll.
    let idle_timeout = idle_timeout.filter(|d| !d.is_zero());
    let idle = idle_timeout.map(tokio::time::sleep);
    tokio::pin!(idle);
    // Bytes relayed in both directions when the idle deadline was last
    // armed; the deadline re-arms whenever this snapshot changes.
    let mut idle_progress: u64 = 0;

    poll_fn(move |cx| {
        // Fair interleave (#345): alternate single fill+drain cycles between
        // the directions instead of draining one to `Pending` before touching
        // the other. Loop while either direction reports `Progress`, up to
        // `RELAY_CYCLES_PER_POLL` progress cycles per poll.
        //
        // Once a direction returns `Pending` it is parked for the REST of this
        // poll: it can only become ready again by waking the task (which
        // re-enters this closure), so re-polling it every iteration would just
        // burn a readiness check + waker re-registration per 4 KiB cycle of
        // the busy direction. A readiness event that fires while we are still
        // looping marks the task notified and triggers an immediate re-poll,
        // so no wakeup is lost by parking.
        let mut cycles: u32 = 0;
        let poll_start_bytes = a_to_b.amt + b_to_a.amt;
        let mut a_parked = false;
        let mut b_parked = false;
        loop {
            let mut progressed = false;

            if !a_done && !a_parked {
                match a_to_b.poll_cycle(
                    cx,
                    &mut *a,
                    &mut *b,
                    views,
                    wb_views.map(|(_, b_wb)| b_wb),
                    bulk_size_views.map(|(_, b_bs)| b_bs),
                    true,
                    &mut on_a_to_b,
                ) {
                    Ok(Cycle::Done) => a_done = true,
                    Ok(Cycle::Progress) => {
                        progressed = true;
                        cycles += 1;
                    }
                    Ok(Cycle::Pending) => a_parked = true,
                    Err(e) => {
                        return Poll::Ready(Err(relay_operation_error("client-to-proxy", &e)))
                    }
                }
            }

            if !b_done && !b_parked {
                match b_to_a.poll_cycle(
                    cx,
                    &mut *b,
                    &mut *a,
                    views_b_to_a,
                    wb_views_b_to_a.map(|(_, a_wb)| a_wb),
                    bulk_size_b_to_a,
                    true,
                    &mut on_b_to_a,
                ) {
                    Ok(Cycle::Done) => b_done = true,
                    Ok(Cycle::Progress) => {
                        progressed = true;
                        cycles += 1;
                    }
                    Ok(Cycle::Pending) => b_parked = true,
                    Err(e) => {
                        return Poll::Ready(Err(relay_operation_error("proxy-to-client", &e)))
                    }
                }
            }

            if a_done && b_done {
                return Poll::Ready(Ok((a_to_b.amt, b_to_a.amt)));
            }

            if !progressed {
                break;
            }

            if cycles >= RELAY_CYCLES_PER_POLL
                || (a_to_b.amt + b_to_a.amt) - poll_start_bytes >= RELAY_BYTES_PER_POLL
            {
                // Yield to sibling tasks; self-wake so the scheduler re-polls
                // this relay promptly. The byte bound keeps one poll at
                // ~256 KiB even after a bulk buffer upgrade.
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }

        // Exactly one direction has finished while the other is still open.
        // Arm the idle window on that transition and re-arm it on every byte the
        // surviving direction makes progress, then let it race that direction:
        // whichever resolves first ends the relay. Because the window resets on
        // progress, an actively-streaming half-closed connection is never
        // truncated — only one that goes silent for the full window is reaped.
        // The surviving direction is re-polled above on every wake, so if it
        // drains before the timer fires we still return the full byte counts.
        if a_done || b_done {
            let surviving_amt = if a_done { b_to_a.amt } else { a_to_b.amt };
            if !linger_armed || surviving_amt != linger_progress {
                linger_armed = true;
                linger_progress = surviving_amt;
                linger
                    .as_mut()
                    .reset(tokio::time::Instant::now() + RELAY_HALF_CLOSE_LINGER);
            }
            if linger.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Ok((a_to_b.amt, b_to_a.amt)));
            }
        }

        // Whole-connection idle deadline: any byte moved in either
        // direction since the last arming resets it, so only a relay silent
        // on BOTH sides for the full window is reaped. Evaluated after the
        // half-close linger — whichever fires first ends the relay. The
        // error (not Ok) lets callers log "relay idle timeout" distinctly
        // from a clean close; dropping here frees both stream ends, the
        // listener permit and the stats entry via the guard's Drop.
        if let Some(dur) = idle_timeout {
            let progress = a_to_b.amt + b_to_a.amt;
            if progress != idle_progress {
                idle_progress = progress;
                if let Some(sleep) = idle.as_mut().as_pin_mut() {
                    sleep.reset(tokio::time::Instant::now() + dur);
                }
            }
            if let Some(sleep) = idle.as_mut().as_pin_mut() {
                if sleep.poll(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "relay idle timeout",
                    )));
                }
            }
        }

        Poll::Pending
    })
    .await
}

/// `splice(2)` plumbing for the bulk tier: socket to pipe to socket, all in
/// the kernel. One pipe per bulk direction, created at the tier upgrade and
/// closed with the relay.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) mod splice {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::task::{ready, Context, Poll};
    use tokio::io::Interest;
    use tokio::net::TcpStream;

    /// Pipe capacity asked for at creation; the default is 64 KiB.
    const PIPE_SIZE: libc::c_int = 1 << 20;

    #[cfg(test)]
    thread_local! {
        /// Pipes this thread opened, for the tests to tell which tier ran.
        pub(crate) static OPENED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// Upper bound per `splice(2)` call; the kernel stops earlier at the
    /// pipe's capacity or at what the socket has queued.
    const MAX_SPLICE: usize = 1 << 20;

    pub(super) struct Pipe {
        rd: OwnedFd,
        wr: OwnedFd,
    }

    impl Pipe {
        /// `None` when splicing could kill the process (see
        /// [`sigpipe_is_handled`]), when it is out of descriptors, or when
        /// the kernel hands out a pipe smaller than the bulk buffer: past
        /// `fs.pipe-user-pages-soft` an unprivileged user's new pipes get
        /// two pages, which would move less per call than the copy.
        pub(super) fn new() -> Option<Self> {
            if !sigpipe_is_handled() {
                return None;
            }
            let mut fds: [libc::c_int; 2] = [-1; 2];
            // SAFETY: `fds` is a valid two-element out-array for pipe2.
            if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
                return None;
            }
            // SAFETY: pipe2 succeeded, so both fds are open and owned by
            // nothing else.
            let (rd, wr) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
            // Growing the pipe is best effort, like the Go runtime: past
            // the quota or `fs.pipe-max-size` it keeps its 64 KiB.
            // SAFETY: fcntl on an fd we own.
            unsafe { libc::fcntl(wr.as_raw_fd(), libc::F_SETPIPE_SZ, PIPE_SIZE) };
            // SAFETY: fcntl on an fd we own.
            let size = unsafe { libc::fcntl(wr.as_raw_fd(), libc::F_GETPIPE_SZ) };
            if usize::try_from(size).map_or(true, |size| size < super::RELAY_BULK_BUF_SIZE) {
                return None;
            }
            #[cfg(test)]
            OPENED.with(|n| n.set(n.get() + 1));
            Some(Self { rd, wr })
        }

        /// Move what `src` has queued into this empty pipe; `Ok(0)` is EOF.
        pub(super) fn poll_fill(
            &self,
            cx: &mut Context<'_>,
            src: &TcpStream,
        ) -> Poll<io::Result<usize>> {
            let wr = self.wr.as_raw_fd();
            loop {
                ready!(src.poll_read_ready(cx))?;
                // The pipe is empty, so `WouldBlock` can only mean the
                // socket ran dry: `try_io` clears its readiness and the
                // next `poll_read_ready` parks the task.
                match src.try_io(Interest::READABLE, || {
                    splice(src.as_raw_fd(), wr, MAX_SPLICE)
                }) {
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    res => return Poll::Ready(res),
                }
            }
        }

        /// Move up to `len` of the pipe's bytes (all of them, by the
        /// caller's count) into `dst`.
        pub(super) fn poll_drain(
            &self,
            cx: &mut Context<'_>,
            dst: &TcpStream,
            len: usize,
        ) -> Poll<io::Result<usize>> {
            let rd = self.rd.as_raw_fd();
            loop {
                ready!(dst.poll_write_ready(cx))?;
                // The pipe holds `len` bytes, so `WouldBlock` can only mean
                // the socket's send buffer is full.
                match dst.try_io(Interest::WRITABLE, || splice(rd, dst.as_raw_fd(), len)) {
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    res => return Poll::Ready(res),
                }
            }
        }
    }

    /// `splice(2)` into a socket whose peer is gone raises `SIGPIPE`, as
    /// it takes no `MSG_NOSIGNAL`. The meow binary ignores the signal (the
    /// Rust runtime does so before `main`); a process that embeds the
    /// engine may not, and there the relay keeps to the copy rather than
    /// risk the signal's default action.
    fn sigpipe_is_handled() -> bool {
        let mut current = std::mem::MaybeUninit::<libc::sigaction>::zeroed();
        // SAFETY: a null new action makes this a pure query into `current`.
        if unsafe { libc::sigaction(libc::SIGPIPE, std::ptr::null(), current.as_mut_ptr()) } != 0 {
            return false;
        }
        // SAFETY: sigaction succeeded and filled `current`.
        unsafe { current.assume_init() }.sa_sigaction != libc::SIG_DFL
    }

    fn splice(from: RawFd, to: RawFd, len: usize) -> io::Result<usize> {
        // SAFETY: both fds are borrowed from live owners for the call; pipes
        // and sockets take no offsets.
        let n = unsafe {
            libc::splice(
                from,
                std::ptr::null_mut(),
                to,
                std::ptr::null_mut(),
                len,
                libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
            )
        };
        usize::try_from(n).map_err(|_| io::Error::last_os_error())
    }

    /// A `TcpView` that found a socket at the tier upgrade lost it later.
    pub(super) fn lost_socket() -> io::Error {
        io::Error::other("relay: a spliced endpoint no longer exposes its socket")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::ready;
    use tokio::io::duplex;

    #[tokio::test]
    async fn roundtrip_small() {
        let (mut a, mut b) = duplex(64);
        let (mut a2, mut b2) = duplex(64);

        // Write some data into the pipe ends that will be relayed.
        use tokio::io::AsyncWriteExt;
        a.write_all(b"hello").await.unwrap();
        a.shutdown().await.unwrap();
        b2.write_all(b"world").await.unwrap();
        b2.shutdown().await.unwrap();

        let mut buf1 = [0u8; RELAY_BUF_SIZE];
        let mut buf2 = [0u8; RELAY_BUF_SIZE];
        let (up, down) = copy_bidirectional_buf(&mut b, &mut a2, &mut buf1, &mut buf2)
            .await
            .unwrap();

        assert_eq!(up, 5, "a→b direction");
        assert_eq!(down, 5, "b→a direction");
    }

    // Tiered upgrade decision (#386): small callers upgrade only after the
    // bulk threshold; callers that already supply bulk-sized buffers never do.
    #[test]
    fn bulk_upgrade_decision() {
        assert!(!wants_bulk_upgrade(0, RELAY_BUF_SIZE));
        assert!(!wants_bulk_upgrade(
            RELAY_BULK_UPGRADE_BYTES - 1,
            RELAY_BUF_SIZE
        ));
        assert!(wants_bulk_upgrade(RELAY_BULK_UPGRADE_BYTES, RELAY_BUF_SIZE));
        assert!(!wants_bulk_upgrade(u64::MAX, RELAY_BULK_BUF_SIZE));
        assert!(!wants_bulk_upgrade(u64::MAX, RELAY_BULK_BUF_SIZE * 2));
    }

    // Data integrity across the in-flight buffer swap (#386): stream several
    // multiples of the upgrade threshold through standard small caller
    // buffers in both directions and verify every byte arrives, in order.
    #[tokio::test]
    async fn bulk_stream_survives_buffer_upgrade() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const TOTAL: usize = (RELAY_BULK_UPGRADE_BYTES as usize) * 4;

        let (mut client, mut a) = duplex(16 * 1024);
        let (mut b, mut upstream) = duplex(16 * 1024);

        let relay = tokio::spawn(async move {
            let mut buf1 = [0u8; RELAY_BUF_SIZE];
            let mut buf2 = [0u8; RELAY_BUF_SIZE];
            copy_bidirectional_buf(&mut a, &mut b, &mut buf1, &mut buf2).await
        });

        let pattern: Vec<u8> = (0..TOTAL).map(|i| (i % 251) as u8).collect();

        // client → upstream
        let tx = {
            let pattern = pattern.clone();
            tokio::spawn(async move {
                client.write_all(&pattern).await.unwrap();
                client.shutdown().await.unwrap();
                client
            })
        };
        let mut received = vec![0u8; TOTAL];
        upstream.read_exact(&mut received).await.unwrap();
        assert_eq!(
            received, pattern,
            "client→upstream bytes must survive the upgrade"
        );

        // upstream → client, past the threshold in the other direction too.
        // Write and read concurrently: the duplex pipes are far smaller than
        // TOTAL, so a sequential write-then-read would deadlock and trip the
        // half-close linger instead of exercising the upgrade.
        let tx_back = {
            let pattern = pattern.clone();
            tokio::spawn(async move {
                upstream.write_all(&pattern).await.unwrap();
                upstream.shutdown().await.unwrap();
            })
        };
        let mut client = tx.await.unwrap();
        let mut back = vec![0u8; TOTAL];
        client.read_exact(&mut back).await.unwrap();
        assert_eq!(
            back, pattern,
            "upstream→client bytes must survive the upgrade"
        );
        tx_back.await.unwrap();

        let (up, down) = relay.await.unwrap().unwrap();
        assert_eq!(up, TOTAL as u64);
        assert_eq!(down, TOTAL as u64);
    }

    // Regression: a peer that half-closes (sends EOF on its write side) and
    // then holds its read side open forever must not pin the relay. Before the
    // half-close linger, `copy_bidirectional_buf` waited for *both* directions
    // to EOF, so this hung indefinitely — surfacing in production as leaked
    // CLOSE-WAIT (inbound) / FIN-WAIT-2 (outbound) sockets.
    #[tokio::test(start_paused = true)]
    async fn half_closed_peer_does_not_pin_relay() {
        use tokio::io::AsyncWriteExt;

        // `a` is the relay's view of the "client": the client sends a byte then
        // closes its write side, so a→b sees EOF. `b` is the relay's view of the
        // "upstream", whose far end (`_upstream_held_open`) never sends and never
        // closes, so b→a would otherwise block forever. The underscore-prefixed
        // binding is kept (not dropped) for the whole test so `b` never sees EOF.
        let (mut client, mut a) = duplex(64);
        let (mut b, _upstream_held_open) = duplex(64);

        client.write_all(b"x").await.unwrap();
        client.shutdown().await.unwrap();

        let mut buf1 = [0u8; RELAY_BUF_SIZE];
        let mut buf2 = [0u8; RELAY_BUF_SIZE];

        // With paused time the linger only elapses via the runtime's auto-advance
        // once the future is genuinely stalled, so completion proves the timer —
        // not real wall-clock — drove teardown.
        let (up, down) = tokio::time::timeout(
            RELAY_HALF_CLOSE_LINGER * 4,
            copy_bidirectional_buf(&mut a, &mut b, &mut buf1, &mut buf2),
        )
        .await
        .expect("relay must tear down within the linger window, not hang")
        .expect("relay returns Ok after the linger reaps the stuck direction");

        assert_eq!(up, 1, "the client's byte was relayed before teardown");
        assert_eq!(down, 0, "upstream never sent anything");
    }

    // Regression: a legitimate half-closed connection that keeps actively
    // streaming on the surviving direction must NOT be truncated by the linger.
    // The client shuts down its write side, then the upstream streams for far
    // longer than one linger window, with each gap shorter than the window. An
    // absolute-deadline linger would cut this off at `RELAY_HALF_CLOSE_LINGER`;
    // the idle-timeout linger re-arms on every chunk and lets it all through.
    #[tokio::test(start_paused = true)]
    async fn active_half_closed_transfer_is_not_truncated() {
        use tokio::io::AsyncWriteExt;

        let (mut client, mut a) = duplex(64);
        let (mut b, mut upstream) = duplex(64);

        // Client sends one byte then half-closes — a→b sees EOF, arming the linger.
        client.write_all(b"x").await.unwrap();
        client.shutdown().await.unwrap();

        // Upstream streams 6 chunks spaced at half the linger window (total span
        // 3× the window), then closes. No single gap reaches the window, so the
        // idle timer keeps getting re-armed and never reaps the live transfer.
        let feeder = tokio::spawn(async move {
            for _ in 0..6 {
                tokio::time::sleep(RELAY_HALF_CLOSE_LINGER / 2).await;
                upstream.write_all(b"yy").await.unwrap();
            }
            upstream.shutdown().await.unwrap();
        });

        let mut buf1 = [0u8; RELAY_BUF_SIZE];
        let mut buf2 = [0u8; RELAY_BUF_SIZE];

        // Drain `a` (the relay writes upstream bytes here) so the duplex buffer
        // never backpressures and the relay can run to upstream's clean EOF.
        let drain = tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let mut sink = Vec::new();
            client.read_to_end(&mut sink).await.unwrap();
            sink.len()
        });

        let (up, down) = copy_bidirectional_buf(&mut a, &mut b, &mut buf1, &mut buf2)
            .await
            .expect("relay completes via upstream EOF, not a truncating linger");

        feeder.await.unwrap();
        let drained = drain.await.unwrap();

        assert_eq!(up, 1, "the client's byte was relayed");
        assert_eq!(
            down, 12,
            "every upstream byte must be relayed — the active transfer is not truncated"
        );
        assert_eq!(drained, 12, "client received the full upstream stream");
    }

    // Regression for #345: under symmetric load, neither direction may
    // monopolize the relay. The old `poll_copy` drained the entire a→b
    // direction to `Pending` before b→a was polled at all, so every a→b
    // progress event fired before the first b→a event. The interleaved relay
    // alternates one buffer cycle per direction, so both directions must show
    // progress from the very start of the transfer.
    #[tokio::test]
    async fn directions_interleave_under_symmetric_load() {
        use tokio::io::AsyncWriteExt;

        // 8 relay-buffers of data queued in EACH direction before the relay
        // starts, with enough duplex capacity that no write ever backpressures
        // — progress order is then determined purely by relay poll order.
        let total = RELAY_BUF_SIZE * 8;
        let (mut client, mut a) = duplex(total * 2);
        let (mut b, mut upstream) = duplex(total * 2);

        client.write_all(&vec![1u8; total]).await.unwrap();
        client.shutdown().await.unwrap();
        upstream.write_all(&vec![2u8; total]).await.unwrap();
        upstream.shutdown().await.unwrap();

        let mut buf1 = [0u8; RELAY_BUF_SIZE];
        let mut buf2 = [0u8; RELAY_BUF_SIZE];

        // Record the order of write-progress events per direction.
        let events = std::cell::RefCell::new(Vec::new());
        let (up, down) = RelayOptions::new()
            .with_callbacks(
                |n| events.borrow_mut().push(('a', n)),
                |n| events.borrow_mut().push(('b', n)),
            )
            .run(&mut a, &mut b, &mut buf1, &mut buf2)
            .await
            .unwrap();

        assert_eq!(up as usize, total, "a→b relayed everything");
        assert_eq!(down as usize, total, "b→a relayed everything");

        let events = events.into_inner();
        let first_b = events
            .iter()
            .position(|e| e.0 == 'b')
            .expect("b→a made progress");
        let last_a = events
            .iter()
            .rposition(|e| e.0 == 'a')
            .expect("a→b made progress");
        assert!(
            first_b < last_a,
            "b→a must progress before a→b fully drains (first b event at \
             index {first_b}, last a event at index {last_a})"
        );
        assert!(
            first_b <= 2,
            "with fair interleaving b→a's first progress arrives within the \
             first few cycles, not at index {first_b}"
        );
    }

    #[tokio::test]
    async fn empty_streams() {
        let (mut a, mut b) = duplex(64);
        let (mut a2, mut b2) = duplex(64);

        use tokio::io::AsyncWriteExt;
        a.shutdown().await.unwrap();
        b2.shutdown().await.unwrap();

        let mut buf1 = [0u8; RELAY_BUF_SIZE];
        let mut buf2 = [0u8; RELAY_BUF_SIZE];
        let (up, down) = copy_bidirectional_buf(&mut b, &mut a2, &mut buf1, &mut buf2)
            .await
            .unwrap();
        assert_eq!(up, 0);
        assert_eq!(down, 0);
    }

    /// The splice tier, driven over real loopback sockets. The tests run
    /// on a current-thread runtime, so the relay's pipes show up in this
    /// thread's `splice::OPENED`.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    mod spliced {
        use super::super::splice::OPENED;
        use super::*;
        use std::cell::Cell;
        use std::rc::Rc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        async fn tcp_pair() -> (TcpStream, TcpStream) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (dialed, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
            (dialed.unwrap(), accepted.unwrap().0)
        }

        fn pattern(len: usize, seed: u8) -> Vec<u8> {
            (0..len).map(|i| (i % 251) as u8 ^ seed).collect()
        }

        fn no_socket(_: &tokio::io::DuplexStream) -> Option<&TcpStream> {
            None
        }

        /// Write `data` and half-close; read the peer to EOF meanwhile.
        async fn exchange(stream: TcpStream, data: &[u8]) -> Vec<u8> {
            let (mut rd, mut wr) = stream.into_split();
            let send = async {
                wr.write_all(data).await.unwrap();
                wr.shutdown().await.unwrap();
            };
            let mut got = Vec::new();
            let recv = rd.read_to_end(&mut got);
            let ((), n) = tokio::join!(send, recv);
            n.unwrap();
            got
        }

        // Both directions at once, many multiples of the upgrade
        // threshold, through a DIRECT-shaped `dyn ProxyConn` remote: every
        // byte arrives in order, each direction opens one pipe, and the
        // callbacks see the same totals as the result.
        #[tokio::test]
        async fn bulk_both_ways_goes_through_pipes() {
            const TOTAL: usize = 8 << 20;
            let (client, mut a) = tcp_pair().await;
            let (b, upstream) = tcp_pair().await;
            let mut b: Box<dyn ProxyConn> = Box::new(b);
            let before = OPENED.with(Cell::get);

            let up_seen = Rc::new(Cell::new(0u64));
            let down_seen = Rc::new(Cell::new(0u64));
            let (up_cb, down_cb) = (Rc::clone(&up_seen), Rc::clone(&down_seen));
            let relay = async {
                let mut buf1 = [0u8; RELAY_BUF_SIZE];
                let mut buf2 = [0u8; RELAY_BUF_SIZE];
                RelayOptions::new()
                    .with_tcp_views(tcp_view, proxy_conn_tcp_view)
                    .with_callbacks(
                        |n| up_cb.set(up_cb.get() + n),
                        |n| down_cb.set(down_cb.get() + n),
                    )
                    .run(&mut a, &mut *b, &mut buf1, &mut buf2)
                    .await
            };
            let (up_data, down_data) = (pattern(TOTAL, 0), pattern(TOTAL, 0x5a));
            let (relayed, at_upstream, at_client) = tokio::join!(
                relay,
                exchange(upstream, &down_data),
                exchange(client, &up_data)
            );

            assert!(at_upstream == up_data, "client to upstream bytes differ");
            assert!(at_client == down_data, "upstream to client bytes differ");
            assert_eq!(relayed.unwrap(), (TOTAL as u64, TOTAL as u64));
            assert_eq!(
                (up_seen.get(), down_seen.get()),
                (TOTAL as u64, TOTAL as u64)
            );
            assert_eq!(OPENED.with(Cell::get) - before, 2);
        }

        // A spliced direction's EOF reaches the peer as a FIN while the
        // other direction keeps flowing: the request side half-closes
        // first and the reply still arrives in full.
        #[tokio::test]
        async fn half_close_crosses_the_pipe() {
            const LEN: usize = 1 << 20;
            let (client, mut a) = tcp_pair().await;
            let (mut b, upstream) = tcp_pair().await;
            let before = OPENED.with(Cell::get);

            let relay = async {
                let mut buf1 = [0u8; RELAY_BUF_SIZE];
                let mut buf2 = [0u8; RELAY_BUF_SIZE];
                RelayOptions::new()
                    .with_tcp_views(tcp_view, tcp_view)
                    .run(&mut a, &mut b, &mut buf1, &mut buf2)
                    .await
            };
            let request = pattern(LEN, 1);
            let reply = pattern(LEN, 2);
            let server = async {
                let (mut rd, mut wr) = upstream.into_split();
                let mut got = Vec::new();
                rd.read_to_end(&mut got).await.unwrap();
                wr.write_all(&reply).await.unwrap();
                wr.shutdown().await.unwrap();
                got
            };
            let (relayed, at_upstream, at_client) =
                tokio::join!(relay, server, exchange(client, &request));

            assert!(at_upstream == request, "request bytes differ");
            assert!(at_client == reply, "reply bytes differ");
            assert_eq!(relayed.unwrap(), (LEN as u64, LEN as u64));
            assert_eq!(OPENED.with(Cell::get) - before, 2);
        }

        // An endpoint without a socket keeps both directions on the
        // userspace buffers.
        #[tokio::test]
        async fn socketless_endpoint_keeps_the_buffer_copy() {
            const LEN: usize = 1 << 20;
            let (client, mut a) = tcp_pair().await;
            let (mut b, mut upstream) = duplex(64 * 1024);
            let before = OPENED.with(Cell::get);

            let relay = async {
                let mut buf1 = [0u8; RELAY_BUF_SIZE];
                let mut buf2 = [0u8; RELAY_BUF_SIZE];
                RelayOptions::new()
                    .with_tcp_views(tcp_view, no_socket)
                    .run(&mut a, &mut b, &mut buf1, &mut buf2)
                    .await
            };
            let request = pattern(LEN, 3);
            let reply = pattern(LEN, 4);
            let server = async {
                let mut got = vec![0u8; LEN];
                upstream.read_exact(&mut got).await.unwrap();
                upstream.write_all(&reply).await.unwrap();
                upstream.shutdown().await.unwrap();
                got
            };
            let (relayed, at_upstream, at_client) =
                tokio::join!(relay, server, exchange(client, &request));

            assert!(at_upstream == request, "request bytes differ");
            assert!(at_client == reply, "reply bytes differ");
            assert_eq!(relayed.unwrap(), (LEN as u64, LEN as u64));
            assert_eq!(OPENED.with(Cell::get), before);
        }

        // The splice entry point must carry the idle bound too: two real
        // TCP pairs held open-and-silent resolve to `Err(TimedOut)` at the
        // window. Paused time auto-advances once the relay is genuinely
        // stalled, so the error proves the timer — not a peer event — fired.
        // (Zero bytes move, so no splice pipe ever opens — this covers the
        // entry-point plumbing only, not a stall mid-splice.)
        #[tokio::test(start_paused = true)]
        async fn idle_timeout_reaps_silent_spliced_relay() {
            const IDLE: Duration = Duration::from_secs(30);

            let (_client, mut a) = tcp_pair().await;
            let (mut b, _upstream) = tcp_pair().await;

            let mut buf1 = [0u8; RELAY_BUF_SIZE];
            let mut buf2 = [0u8; RELAY_BUF_SIZE];
            let err = tokio::time::timeout(
                IDLE * 4,
                RelayOptions::new()
                    .with_tcp_views(tcp_view, tcp_view)
                    .with_idle_timeout(Some(IDLE))
                    .run(&mut a, &mut b, &mut buf1, &mut buf2),
            )
            .await
            .expect("spliced relay must resolve within the idle window")
            .expect_err("a fully silent spliced relay must fail with the idle timeout");

            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert_eq!(err.to_string(), "relay idle timeout");
        }
    }

    // Zombie-connection bound: a relay on which NEITHER direction ever moves
    // a byte (dead LAN peer, stalled netstack flow) must be torn down at the
    // configured idle window with a `TimedOut` error — the case the
    // half-close linger cannot see (it only arms after one direction EOFs).
    // With paused time the runtime auto-advances to the sleep deadline once
    // the future is genuinely stalled, so the error proves the idle timer —
    // not a peer event — drove the teardown.
    #[tokio::test(start_paused = true)]
    async fn idle_timeout_reaps_silent_relay() {
        const IDLE: Duration = Duration::from_secs(30);

        // Both far ends are held open (not dropped) and never write, so the
        // relay sees no byte and no EOF in either direction.
        let (mut a, _client_held_open) = duplex(64);
        let (mut b, _upstream_held_open) = duplex(64);

        let mut buf1 = [0u8; RELAY_BUF_SIZE];
        let mut buf2 = [0u8; RELAY_BUF_SIZE];
        let err = tokio::time::timeout(
            IDLE * 4,
            RelayOptions::new()
                .with_idle_timeout(Some(IDLE))
                .run(&mut a, &mut b, &mut buf1, &mut buf2),
        )
        .await
        .expect("relay must resolve within the idle window, not hang")
        .expect_err("a fully silent relay must fail with the idle timeout");

        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(err.to_string(), "relay idle timeout");
    }

    // The idle window is an *idle* bound, not an absolute deadline: traffic
    // in EITHER direction re-arms it, so a relay whose total span exceeds
    // several windows but whose gaps stay under one window must survive to
    // a clean EOF. A non-rearming deadline would kill the relay at the
    // first window and this test would see `Err(TimedOut)` instead.
    #[tokio::test(start_paused = true)]
    async fn idle_timeout_rearms_on_progress() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const IDLE: Duration = Duration::from_secs(5);

        let (mut client, mut a) = duplex(64);
        let (mut b, mut upstream) = duplex(64);

        // Client streams 6 chunks spaced at half the idle window (total
        // span 3× the window), then closes its write side. No single gap
        // reaches the window, so a correctly re-armed idle timer never
        // fires; an absolute deadline would have fired at `IDLE`.
        let feeder = tokio::spawn(async move {
            for _ in 0..6 {
                tokio::time::sleep(IDLE / 2).await;
                client.write_all(b"xx").await.unwrap();
            }
            client.shutdown().await.unwrap();
            // `a` now EOFs and the relay propagates it by shutting `b`'s
            // write side — observed here as `read_to_end` returning.
            // Both peer ends must outlive the relay's own shutdowns:
            // dropping one early turns that shutdown into BrokenPipe.
            let mut sink = Vec::new();
            upstream.read_to_end(&mut sink).await.unwrap();
            // Closing `upstream`'s write side gives `b` a read EOF so the
            // relay can finish `b_to_a`…
            upstream.shutdown().await.unwrap();
            // …and the relay answers by shutting `a`'s write side, which
            // is what this final read waits for — `client` must still be
            // alive when it lands.
            client.read_to_end(&mut Vec::new()).await.unwrap();
            sink.len()
        });

        let mut buf1 = [0u8; RELAY_BUF_SIZE];
        let mut buf2 = [0u8; RELAY_BUF_SIZE];
        let (up, down) = RelayOptions::new()
            .with_idle_timeout(Some(IDLE))
            .run(&mut a, &mut b, &mut buf1, &mut buf2)
            .await
            .expect("an active relay must not be truncated by the idle timer");

        let drained = feeder.await.unwrap();
        assert_eq!(up, 12, "every client byte was relayed");
        assert_eq!(drained, 12, "upstream received the full client stream");
        assert_eq!(down, 0, "upstream never sent anything");
    }

    // `Some(Duration::ZERO)` follows the tunnel-level contract ("0 disables
    // the bound"), not a literal already-elapsed deadline: without the
    // normalization in `relay()` this exchange would die with
    // `Err(TimedOut)` on the first poll instead of completing cleanly.
    #[tokio::test]
    async fn idle_timeout_zero_is_disabled() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut client, mut a) = duplex(64);
        let (mut b, mut upstream) = duplex(64);

        let peer = tokio::spawn(async move {
            upstream.read_exact(&mut [0u8; 4]).await.unwrap();
            upstream.shutdown().await.unwrap();
        });
        client.write_all(b"pong").await.unwrap();
        client.shutdown().await.unwrap();

        let mut buf1 = [0u8; RELAY_BUF_SIZE];
        let mut buf2 = [0u8; RELAY_BUF_SIZE];
        let (up, down) = RelayOptions::new()
            .with_idle_timeout(Some(Duration::ZERO))
            .run(&mut a, &mut b, &mut buf1, &mut buf2)
            .await
            .expect("a zero bound must disable the timer, not fire it instantly");

        peer.await.unwrap();
        assert_eq!((up, down), (4, 0));
    }

    // ── perf-7 P7-1: owned-Bytes (WG) bulk path ─────────────────

    /// A writer double that takes owned `BytesMut` buffers: the stand-in
    /// for `WgStream`/`AnytlsConn` on this side of the crate boundary.
    /// Everything a `poll_write_bytes` accepts lands in `received` —
    /// pointer identity and the headroom prefix are what the tests
    /// assert on.
    #[derive(Default)]
    struct BytesSink {
        received: Vec<BytesMut>,
        pool: Vec<BytesMut>,
        headroom: usize,
        recycles: bool,
    }

    impl AsyncWrite for BytesSink {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.received.push(BytesMut::from(buf));
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl WriteBytes for BytesSink {
        fn poll_write_bytes(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bytes: &mut Option<BytesMut>,
        ) -> Poll<io::Result<()>> {
            let Some(b) = bytes.take() else {
                return Poll::Ready(Ok(()));
            };
            self.received.push(b);
            Poll::Ready(Ok(()))
        }

        fn want_write_headroom(&self) -> usize {
            self.headroom
        }

        fn take_write_buf(&mut self, min_cap: usize) -> Option<BytesMut> {
            while let Some(buf) = self.pool.pop() {
                if buf.capacity() >= min_cap {
                    return Some(buf);
                }
            }
            None
        }

        fn recycles_write_bufs(&self) -> bool {
            self.recycles
        }
    }

    #[allow(
        clippy::unnecessary_wraps,
        reason = "the WriteBytesView<W> probe signature requires Option"
    )]
    fn bytes_sink_view(s: &mut BytesSink) -> Option<&mut dyn WriteBytes> {
        Some(s)
    }

    /// P7-1: a writer with no `WriteBytes` probe — `DuplexStream`, the
    /// shape every non-WG conn takes — answers `None` and keeps the
    /// copied `Scratch::Owned` bulk buffer: the old path is untouched.
    #[test]
    fn write_bytes_any_returns_none_for_duplex() {
        fn no_write_bytes<T>(_: &mut T) -> Option<&mut dyn WriteBytes> {
            None
        }
        let (a_side, mut b_side) = duplex(64);
        assert!(no_write_bytes(&mut b_side).is_none());
        match bulk_scratch(
            &a_side,
            &mut b_side,
            None,
            Some(no_write_bytes::<tokio::io::DuplexStream>),
            None,
        ) {
            Scratch::Owned(_) => {}
            Scratch::BytesMut(..) => {
                panic!("a writer without WriteBytes must keep the Owned scratch")
            }
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Scratch::Pipe(_) => panic!("no sockets in play — a pipe is impossible"),
            Scratch::Borrowed(_) => unreachable!("bulk_scratch never returns Borrowed"),
        }
    }

    /// P7-1: a `WriteBytes`-capable writer upgrades to `Scratch::BytesMut`
    /// sized exactly `RELAY_BULK_BUF_SIZE_WG` — the WG 64 KiB bulk buffer.
    #[test]
    fn relay_wg_bulk_buf_is_64k() {
        let (a_side, _unused) = duplex(64);
        let mut sink = BytesSink::default();
        match bulk_scratch(&a_side, &mut sink, None, Some(bytes_sink_view), None) {
            Scratch::BytesMut(bm, _, headroom, _) => {
                assert_eq!(bm.capacity(), RELAY_BULK_BUF_SIZE_WG);
                assert_eq!(headroom, 0, "a plain Bytes sink asks no headroom");
            }
            _ => panic!("a WriteBytes writer must get the BytesMut scratch"),
        }
    }

    /// B3: `want_write_headroom` is captured ONCE at tier setup and
    /// stored in the scratch — the read arm reserves it per fill.
    #[test]
    fn relay_headroom_writer_scratch_records_want() {
        let (a_side, _unused) = duplex(64);
        let mut sink = BytesSink {
            headroom: 7,
            ..Default::default()
        };
        match bulk_scratch(&a_side, &mut sink, None, Some(bytes_sink_view), None) {
            Scratch::BytesMut(_, _, headroom, _) => assert_eq!(headroom, 7),
            _ => panic!("a WriteBytes writer must get the BytesMut scratch"),
        }
    }

    /// P7-1: the `Bytes` the writer receives IS the relay's `BytesMut`
    /// allocation — `split_to().freeze()` gives it a refcount on the same
    /// storage, so `bm`'s remaining tail starts exactly `n` bytes past the
    /// shipped `Bytes`' pointer. A `copy_from_slice` anywhere in between
    /// would hand the writer a different allocation and break this.
    #[tokio::test]
    async fn relay_wg_bytes_not_copied() {
        use tokio::io::AsyncWriteExt;

        let payload = vec![0xABu8; 8192];
        let (mut rd, mut wr) = duplex(payload.len());
        wr.write_all(&payload).await.unwrap();

        let mut sink = BytesSink::default();
        let mut buf = [0u8; RELAY_BUF_SIZE];
        let mut hc = HalfCopy::new(&mut buf);
        // Jump straight to the BytesMut tier — `bulk_scratch` is the code
        // the real upgrade path runs, the 128 KiB warm-up only gates WHEN.
        hc.buf = bulk_scratch(&rd, &mut sink, None, Some(bytes_sink_view), None);

        // One poll cycle with the fill already readable — the read arm
        // never parks, so a oneshot cx drives it to completion.
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let cycle = hc
            .poll_cycle(
                &mut cx,
                &mut rd,
                &mut sink,
                None,
                Some(bytes_sink_view),
                None,
                true,
                &mut |_| {},
            )
            .unwrap();
        assert!(matches!(cycle, Cycle::Progress | Cycle::Done));

        assert_eq!(sink.received.len(), 1, "one fill → one BytesMut");
        let received = sink.received.pop().unwrap();
        assert_eq!(&received[..], &payload[..], "payload intact");
        match &hc.buf {
            Scratch::BytesMut(bm, _, _, _) => {
                assert_eq!(
                    bm.as_ptr() as usize,
                    received.as_ptr() as usize + received.len(),
                    "the shipped buffer and bm's tail share one allocation"
                );
            }
            _ => unreachable!("checked above"),
        }
    }

    /// B3: a headroom-declaring writer gets fills whose first
    /// `want_write_headroom()` bytes are reserved zeros — the space its
    /// framing overlays in place — while `pos`/`cap` (and so progress
    /// accounting) still count payload only.
    #[tokio::test]
    async fn relay_headroom_fill_carries_reserved_prefix() {
        use tokio::io::AsyncWriteExt;

        let payload = vec![0xCDu8; 8192];
        let (mut rd, mut wr) = duplex(payload.len());
        wr.write_all(&payload).await.unwrap();

        let mut sink = BytesSink {
            headroom: 7,
            ..Default::default()
        };
        let mut buf = [0u8; RELAY_BUF_SIZE];
        let mut hc = HalfCopy::new(&mut buf);
        hc.buf = bulk_scratch(&rd, &mut sink, None, Some(bytes_sink_view), None);

        let mut progressed = 0u64;
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let cycle = hc
            .poll_cycle(
                &mut cx,
                &mut rd,
                &mut sink,
                None,
                Some(bytes_sink_view),
                None,
                true,
                &mut |n| progressed += n,
            )
            .unwrap();
        assert!(matches!(cycle, Cycle::Progress | Cycle::Done));

        assert_eq!(sink.received.len(), 1, "one fill → one slot");
        let received = sink.received.pop().unwrap();
        assert_eq!(received.len(), 7 + payload.len());
        assert_eq!(&received[..7], &[0u8; 7], "the headroom is reserved");
        assert_eq!(&received[7..], &payload[..], "payload follows it");
        assert_eq!(progressed, payload.len() as u64, "progress is payload-only");
        assert_eq!(hc.amt, payload.len() as u64);
    }

    /// Regression: a `poll_read_buf` `Pending` leaves the headroom
    /// prefix parked in `bm`. The next fill must re-arm from an empty
    /// buffer — pre-fix the parked prefix stacked another headroom on
    /// top (and `reserve`'s content-preserving copy could keep a stale
    /// payload tail), so the slot the writer received led with foreign
    /// or zero bytes that rode onto the wire as payload.
    #[tokio::test]
    async fn relay_headroom_rearm_after_pending_fill_is_exact() {
        use tokio::io::AsyncWriteExt;

        let first_fill = vec![0x41u8; 8192];
        let second_fill = vec![0x42u8; 8192];
        let (mut rd, mut wr) = duplex(64 * 1024);
        wr.write_all(&first_fill).await.unwrap();

        let mut sink = BytesSink {
            headroom: 7,
            ..Default::default()
        };
        let mut buf = [0u8; RELAY_BUF_SIZE];
        let mut hc = HalfCopy::new(&mut buf);
        hc.buf = bulk_scratch(&rd, &mut sink, None, Some(bytes_sink_view), None);

        let mut cx = Context::from_waker(std::task::Waker::noop());
        let cycle = hc
            .poll_cycle(
                &mut cx,
                &mut rd,
                &mut sink,
                None,
                Some(bytes_sink_view),
                None,
                true,
                &mut |_| {},
            )
            .unwrap();
        assert!(matches!(cycle, Cycle::Progress | Cycle::Done));

        let cycle = hc
            .poll_cycle(
                &mut cx,
                &mut rd,
                &mut sink,
                None,
                Some(bytes_sink_view),
                None,
                true,
                &mut |_| {},
            )
            .unwrap();
        assert!(matches!(cycle, Cycle::Pending));

        wr.write_all(&second_fill).await.unwrap();
        let cycle = hc
            .poll_cycle(
                &mut cx,
                &mut rd,
                &mut sink,
                None,
                Some(bytes_sink_view),
                None,
                true,
                &mut |_| {},
            )
            .unwrap();
        assert!(matches!(cycle, Cycle::Progress | Cycle::Done));

        assert_eq!(sink.received.len(), 2, "two fills → two slots");
        let second = sink.received.pop().unwrap();
        let first = sink.received.pop().unwrap();
        assert_eq!(first.len(), 7 + first_fill.len());
        assert_eq!(&first[..7], &[0u8; 7]);
        assert_eq!(&first[7..], &first_fill[..]);
        // The parked-headroom slot: exactly one reserved prefix, then
        // the payload — no stacked zeros, no stale-tail prefix.
        assert_eq!(
            second.len(),
            7 + second_fill.len(),
            "a Pending-parked headroom must not stack onto the next fill"
        );
        assert_eq!(&second[..7], &[0u8; 7]);
        assert_eq!(&second[7..], &second_fill[..]);
    }

    async fn tcp_loopback_pair() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (c, s) = tokio::join!(TcpStream::connect(addr), listener.accept());
        (c.unwrap(), s.unwrap().0)
    }

    #[tokio::test]
    async fn relay_owned_tcp_small_and_bulk_full_duplex() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut client_s, a_s) = tcp_loopback_pair().await;
        let (b_s, mut server_s) = tcp_loopback_pair().await;
        let small_fut = tokio::spawn(async move {
            let mut b1 = [0u8; RELAY_BUF_SIZE];
            let mut b2 = [0u8; RELAY_BUF_SIZE];
            relay_owned_tcp(a_s, b_s, &mut b1, &mut b2, |_| {}, |_| {}, None).await
        });
        client_s.write_all(b"ping").await.unwrap();
        client_s.shutdown().await.unwrap();
        let mut got = [0u8; 4];
        server_s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");
        server_s.write_all(b"pong!").await.unwrap();
        server_s.shutdown().await.unwrap();
        let mut reply = Vec::new();
        client_s.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"pong!");
        assert_eq!(small_fut.await.unwrap().unwrap(), (4, 5));

        const BULK: usize = (RELAY_BULK_UPGRADE_BYTES as usize) * 8;
        let (client, a) = tcp_loopback_pair().await;
        let (b, server) = tcp_loopback_pair().await;
        let up_cb = Arc::new(AtomicU64::new(0));
        let dn_cb = Arc::new(AtomicU64::new(0));
        let up_cb2 = Arc::clone(&up_cb);
        let dn_cb2 = Arc::clone(&dn_cb);
        let relay_fut = tokio::spawn(async move {
            let mut b1 = [0u8; RELAY_BUF_SIZE];
            let mut b2 = [0u8; RELAY_BUF_SIZE];
            relay_owned_tcp(
                a,
                b,
                &mut b1,
                &mut b2,
                move |n| {
                    up_cb2.fetch_add(n, Ordering::Relaxed);
                },
                move |n| {
                    dn_cb2.fetch_add(n, Ordering::Relaxed);
                },
                None,
            )
            .await
        });

        let up_pat: Vec<u8> = (0..BULK).map(|i| (i % 251) as u8).collect();
        let dn_pat: Vec<u8> = (0..BULK).map(|i| ((i * 7) % 251) as u8).collect();

        let (mut c_rd, mut c_wr) = client.into_split();
        let (mut s_rd, mut s_wr) = server.into_split();
        let up_send = up_pat.clone();
        let dn_send = dn_pat.clone();
        let c_tx = tokio::spawn(async move {
            c_wr.write_all(&up_send).await.unwrap();
            c_wr.shutdown().await.unwrap();
        });
        let s_tx = tokio::spawn(async move {
            s_wr.write_all(&dn_send).await.unwrap();
            s_wr.shutdown().await.unwrap();
        });
        let c_rx = tokio::spawn(async move {
            let mut out = Vec::with_capacity(BULK);
            c_rd.read_to_end(&mut out).await.unwrap();
            out
        });
        let s_rx = tokio::spawn(async move {
            let mut out = Vec::with_capacity(BULK);
            s_rd.read_to_end(&mut out).await.unwrap();
            out
        });

        c_tx.await.unwrap();
        s_tx.await.unwrap();
        assert_eq!(s_rx.await.unwrap(), up_pat);
        assert_eq!(c_rx.await.unwrap(), dn_pat);
        assert_eq!(
            relay_fut.await.unwrap().unwrap(),
            (BULK as u64, BULK as u64)
        );
        assert_eq!(up_cb.load(Ordering::Relaxed), BULK as u64);
        assert_eq!(dn_cb.load(Ordering::Relaxed), BULK as u64);
    }

    #[tokio::test]
    async fn relay_owned_tcp_half_close_after_upgrade_streams_to_eof() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const BULK: usize = (RELAY_BULK_UPGRADE_BYTES as usize) * 3;
        let (client, a) = tcp_loopback_pair().await;
        let (b, server) = tcp_loopback_pair().await;

        let relay_fut = tokio::spawn(async move {
            let mut b1 = [0u8; RELAY_BUF_SIZE];
            let mut b2 = [0u8; RELAY_BUF_SIZE];
            relay_owned_tcp(a, b, &mut b1, &mut b2, |_| {}, |_| {}, None).await
        });

        let payload = vec![0x5Au8; BULK];
        let expected = payload.clone();
        let (mut c_rd, mut c_wr) = client.into_split();
        let (mut s_rd, mut s_wr) = server.into_split();

        let srv = tokio::spawn(async move {
            let mut req = Vec::new();
            s_rd.read_to_end(&mut req).await.unwrap();
            assert_eq!(req.len(), BULK);
            s_wr.write_all(&payload).await.unwrap();
            s_wr.shutdown().await.unwrap();
        });

        c_wr.write_all(&expected).await.unwrap();
        c_wr.shutdown().await.unwrap();
        let mut resp = Vec::new();
        c_rd.read_to_end(&mut resp).await.unwrap();
        srv.await.unwrap();
        assert_eq!(resp, expected);
        assert_eq!(
            relay_fut.await.unwrap().unwrap(),
            (BULK as u64, BULK as u64)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn relay_owned_tcp_phase2_idle_timeout_does_not_overshoot() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const IDLE: Duration = Duration::from_secs(30);
        const UPGRADE: usize = (RELAY_BULK_UPGRADE_BYTES as usize) * 2;
        let (mut client, a) = tcp_loopback_pair().await;
        let (b, mut server) = tcp_loopback_pair().await;

        let relay_fut = tokio::spawn(async move {
            let mut b1 = [0u8; RELAY_BUF_SIZE];
            let mut b2 = [0u8; RELAY_BUF_SIZE];
            relay_owned_tcp(a, b, &mut b1, &mut b2, |_| {}, |_| {}, Some(IDLE)).await
        });

        client.write_all(&vec![0x11u8; UPGRADE]).await.unwrap();
        let mut sink = vec![0u8; UPGRADE];
        server.read_exact(&mut sink).await.unwrap();

        tokio::time::sleep(Duration::from_secs(10)).await;
        client.write_all(b"tail").await.unwrap();
        let mut tail = [0u8; 4];
        server.read_exact(&mut tail).await.unwrap();

        let before_silent = tokio::time::Instant::now();
        let err = relay_fut
            .await
            .unwrap()
            .expect_err("silent phase2 relay must hit idle timeout");
        let elapsed = before_silent.elapsed();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            elapsed >= Duration::from_secs(29) && elapsed <= Duration::from_secs(31),
            "idle timeout must fire ~30s after last activity, got {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn relay_owned_tcp_conn_upgrades_late_tcp_passthrough() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        /// Simulates a framed protocol (like plain VLESS) that strips a 2-byte
        /// response header on first read and then exposes the raw `TcpStream`.
        struct LateTcpConn {
            inner: TcpStream,
            preface_pending: bool,
            preface_buf: [u8; 2],
            preface_pos: usize,
            unboxed: Arc<AtomicBool>,
        }

        impl AsyncRead for LateTcpConn {
            fn poll_read(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                while this.preface_pending && this.preface_pos < 2 {
                    let pos = this.preface_pos;
                    let mut rb = ReadBuf::new(&mut this.preface_buf[pos..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "eof before preface",
                                )));
                            }
                            this.preface_pos += n;
                        }
                    }
                }
                this.preface_pending = false;
                Pin::new(&mut this.inner).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for LateTcpConn {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }
            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        impl ProxyConn for LateTcpConn {
            fn tcp_stream(&self) -> Option<&TcpStream> {
                (!self.preface_pending).then_some(&self.inner)
            }
            fn has_owned_tcp_stream(&self) -> bool {
                !self.preface_pending
            }
            fn into_tcp_stream(self: Box<Self>) -> Option<Box<TcpStream>> {
                if self.preface_pending {
                    return None;
                }
                self.unboxed.store(true, Ordering::Relaxed);
                Some(Box::new(self.inner))
            }
        }

        const BULK: usize = 256 * 1024;
        let (mut client, a) = tcp_loopback_pair().await;
        let (b, mut server) = tcp_loopback_pair().await;
        let unboxed = Arc::new(AtomicBool::new(false));
        let remote: Box<dyn ProxyConn> = Box::new(LateTcpConn {
            inner: b,
            preface_pending: true,
            preface_buf: [0; 2],
            preface_pos: 0,
            unboxed: Arc::clone(&unboxed),
        });

        let relay_fut = tokio::spawn(async move {
            let mut b1 = [0u8; RELAY_BUF_SIZE];
            let mut b2 = [0u8; RELAY_BUF_SIZE];
            relay_owned_tcp_conn(a, remote, &mut b1, &mut b2, |_| {}, |_| {}, None).await
        });

        let srv = tokio::spawn(async move {
            let mut sync = [0u8; 1];
            server.read_exact(&mut sync).await.unwrap();
            server.write_all(&[0x00, 0x00, sync[0]]).await.unwrap();

            let (mut s_rd, mut s_wr) = server.into_split();
            let echo = tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                let mut total = 0usize;
                while total < BULK {
                    let n = s_rd.read(&mut buf).await.unwrap();
                    assert!(n > 0);
                    s_wr.write_all(&buf[..n]).await.unwrap();
                    total += n;
                }
                s_wr.shutdown().await.unwrap();
            });
            echo.await.unwrap();
        });

        client.write_all(&[0x5A]).await.unwrap();
        let mut ack = [0u8; 1];
        client.read_exact(&mut ack).await.unwrap();
        assert_eq!(ack[0], 0x5A);

        let payload: Vec<u8> = (0..BULK).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();
        let (mut c_rd, mut c_wr) = client.into_split();
        let wr = tokio::spawn(async move {
            c_wr.write_all(&payload).await.unwrap();
            c_wr.shutdown().await.unwrap();
        });
        let mut got = vec![0u8; BULK];
        c_rd.read_exact(&mut got).await.unwrap();
        wr.await.unwrap();
        srv.await.unwrap();

        assert_eq!(got, expected);
        assert_eq!(
            relay_fut.await.unwrap().unwrap(),
            ((BULK + 1) as u64, (BULK + 1) as u64)
        );
        assert!(
            unboxed.load(Ordering::Relaxed),
            "late-exposing ProxyConn must upgrade into Phase-2 owned TCP relay"
        );
    }

    #[tokio::test]
    async fn relay_owned_tcp_conn_flushes_pending_writes_before_phase2_unbox() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct BufferedLateTcpConn {
            inner: TcpStream,
            preface_pending: bool,
            preface_buf: [u8; 2],
            preface_pos: usize,
            dirty_write: bool,
            unboxed_cleanly: Arc<AtomicBool>,
        }

        impl AsyncRead for BufferedLateTcpConn {
            fn poll_read(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                while this.preface_pending && this.preface_pos < 2 {
                    let pos = this.preface_pos;
                    let mut rb = ReadBuf::new(&mut this.preface_buf[pos..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "eof before preface",
                                )));
                            }
                            this.preface_pos += n;
                        }
                    }
                }
                this.preface_pending = false;
                Pin::new(&mut this.inner).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for BufferedLateTcpConn {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let this = self.get_mut();
                let n = ready!(Pin::new(&mut this.inner).poll_write(cx, buf))?;
                if n > 0 {
                    this.dirty_write = true;
                }
                Poll::Ready(Ok(n))
            }
            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                ready!(Pin::new(&mut this.inner).poll_flush(cx))?;
                this.dirty_write = false;
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                ready!(Pin::new(&mut this.inner).poll_shutdown(cx))?;
                this.dirty_write = false;
                Poll::Ready(Ok(()))
            }
        }

        impl ProxyConn for BufferedLateTcpConn {
            fn tcp_stream(&self) -> Option<&TcpStream> {
                (!self.preface_pending).then_some(&self.inner)
            }
            fn has_owned_tcp_stream(&self) -> bool {
                !self.preface_pending
            }
            fn into_tcp_stream(self: Box<Self>) -> Option<Box<TcpStream>> {
                if self.preface_pending {
                    return None;
                }
                assert!(
                    !self.dirty_write,
                    "unboxed before pending write was flushed"
                );
                self.unboxed_cleanly.store(true, Ordering::Relaxed);
                Some(Box::new(self.inner))
            }
        }

        const UPLOAD: usize = (RELAY_BULK_UPGRADE_BYTES as usize) * 2;
        let (mut client, a) = tcp_loopback_pair().await;
        let (b, mut server) = tcp_loopback_pair().await;
        let unboxed_cleanly = Arc::new(AtomicBool::new(false));
        let remote: Box<dyn ProxyConn> = Box::new(BufferedLateTcpConn {
            inner: b,
            preface_pending: true,
            preface_buf: [0; 2],
            preface_pos: 0,
            dirty_write: false,
            unboxed_cleanly: Arc::clone(&unboxed_cleanly),
        });

        let relay_fut = tokio::spawn(async move {
            let mut b1 = [0u8; RELAY_BUF_SIZE];
            let mut b2 = [0u8; RELAY_BUF_SIZE];
            relay_owned_tcp_conn(a, remote, &mut b1, &mut b2, |_| {}, |_| {}, None).await
        });

        let srv = tokio::spawn(async move {
            let mut up = vec![0u8; UPLOAD];
            server.read_exact(&mut up).await.unwrap();
            // Emit only the 2-byte preface first so b_to_a consumes the preface
            // and returns Pending with zero payload bytes after upload >= 32 KiB.
            server.write_all(&[0x00, 0x00]).await.unwrap();
            tokio::task::yield_now().await;
            server.write_all(b"ok").await.unwrap();
            server.shutdown().await.unwrap();
            let mut tail = Vec::new();
            server.read_to_end(&mut tail).await.unwrap();
            assert_eq!(tail, b"tail");
        });

        client.write_all(&vec![0x33u8; UPLOAD]).await.unwrap();
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ok");
        client.write_all(b"tail").await.unwrap();
        client.shutdown().await.unwrap();
        srv.await.unwrap();
        assert_eq!(relay_fut.await.unwrap().unwrap(), ((UPLOAD + 4) as u64, 2));
        assert!(unboxed_cleanly.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn pending_prefix_flush_drains_buffered_writer_when_inbound_pends() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct FlushGatedStream {
            inner: tokio::io::DuplexStream,
            staged: Vec<u8>,
        }

        impl AsyncRead for FlushGatedStream {
            fn poll_read(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for FlushGatedStream {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.get_mut().staged.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                while !this.staged.is_empty() {
                    let n = ready!(Pin::new(&mut this.inner).poll_write(cx, &this.staged))?;
                    this.staged.drain(..n);
                }
                Pin::new(&mut this.inner).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                ready!(self.as_mut().poll_flush(cx))?;
                Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
            }
        }

        let (mut client, mut a) = duplex(1024);
        let (b_inner, mut server) = duplex(1024);
        let mut b = FlushGatedStream {
            inner: b_inner,
            staged: Vec::new(),
        };
        b.write_all(b"prefix").await.unwrap();

        let srv = tokio::spawn(async move {
            let mut got = [0u8; 6];
            server.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"prefix");
            server.write_all(b"pong").await.unwrap();
            server.shutdown().await.unwrap();
        });

        let relay_task = tokio::spawn(async move {
            let mut b1 = [0u8; RELAY_BUF_SIZE];
            let mut b2 = [0u8; RELAY_BUF_SIZE];
            RelayOptions::new()
                .with_pending_a_to_b_flush(true)
                .run(&mut a, &mut b, &mut b1, &mut b2)
                .await
        });

        let mut reply = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut reply))
            .await
            .expect("buffered prefix must be flushed while inbound waits for reply")
            .unwrap();
        assert_eq!(&reply, b"pong");
        client.shutdown().await.unwrap();
        srv.await.unwrap();
        assert_eq!(relay_task.await.unwrap().unwrap(), (0, 4));
    }

    #[tokio::test]
    async fn phase1_flushes_pending_writes_on_header_only_upgrade() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct BufferedPrefaceDuplex {
            inner: tokio::io::DuplexStream,
            preface_pending: bool,
            preface_buf: [u8; 2],
            preface_pos: usize,
            dirty_write: bool,
        }

        impl AsyncRead for BufferedPrefaceDuplex {
            fn poll_read(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                while this.preface_pending && this.preface_pos < 2 {
                    let pos = this.preface_pos;
                    let mut rb = ReadBuf::new(&mut this.preface_buf[pos..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "eof before preface",
                                )));
                            }
                            this.preface_pos += n;
                        }
                    }
                }
                this.preface_pending = false;
                Pin::new(&mut this.inner).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for BufferedPrefaceDuplex {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let this = self.get_mut();
                let n = ready!(Pin::new(&mut this.inner).poll_write(cx, buf))?;
                if n > 0 {
                    this.dirty_write = true;
                }
                Poll::Ready(Ok(n))
            }
            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                ready!(Pin::new(&mut this.inner).poll_flush(cx))?;
                this.dirty_write = false;
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                ready!(Pin::new(&mut this.inner).poll_shutdown(cx))?;
                this.dirty_write = false;
                Poll::Ready(Ok(()))
            }
        }

        const UPLOAD: usize = (RELAY_BULK_UPGRADE_BYTES as usize) * 2;
        let (mut client, mut a) = duplex(128 * 1024);
        let (b_inner, mut server) = duplex(128 * 1024);
        let mut b = BufferedPrefaceDuplex {
            inner: b_inner,
            preface_pending: true,
            preface_buf: [0; 2],
            preface_pos: 0,
            dirty_write: false,
        };

        client.write_all(&vec![0x77u8; UPLOAD]).await.unwrap();
        let srv = tokio::spawn(async move {
            let mut up = vec![0u8; UPLOAD];
            server.read_exact(&mut up).await.unwrap();
            server.write_all(&[0x00, 0x00]).await.unwrap();
            server
        });

        let mut b1 = [0u8; RELAY_BUF_SIZE];
        let mut b2 = [0u8; RELAY_BUF_SIZE];
        let outcome = tokio::time::timeout(
            Duration::from_secs(2),
            relay_owned_phase1(
                &mut a,
                &mut b,
                &mut b1,
                &mut b2,
                None,
                None,
                None,
                None,
                None,
                None,
                |_, s: &BufferedPrefaceDuplex| !s.preface_pending,
                &mut |_| {},
                &mut |_| {},
                None,
                false,
            ),
        )
        .await
        .expect("phase1 must upgrade immediately once header-only read flips eligibility")
        .unwrap();
        let _server = srv.await.unwrap();
        assert!(matches!(
            outcome,
            OwnedPhase1::Upgrade { up, down: 0, .. } if up == UPLOAD as u64
        ));
        assert!(
            !b.dirty_write,
            "pending write must be flushed before phase-2 upgrade"
        );
    }

    #[test]
    fn bulk_scratch_clamps_preferred_write_size() {
        let (a_side, mut b_side) = duplex(64);
        match bulk_scratch(&a_side, &mut b_side, None, None, Some(|_| Some(65_392))) {
            Scratch::Owned(buf) => assert_eq!(buf.len(), 65_392),
            _ => panic!("expected owned scratch"),
        }
        match bulk_scratch(&a_side, &mut b_side, None, None, Some(|_| Some(128))) {
            Scratch::Owned(buf) => assert_eq!(buf.len(), RELAY_BUF_SIZE),
            _ => panic!("expected owned scratch"),
        }
        match bulk_scratch(&a_side, &mut b_side, None, None, Some(|_| Some(256 * 1024))) {
            Scratch::Owned(buf) => assert_eq!(buf.len(), RELAY_BULK_BUF_SIZE),
            _ => panic!("expected owned scratch"),
        }
    }

    #[test]
    fn bytes_mut_scratch_draws_recycled_slab_from_writer_pool() {
        struct ChunkReader(Vec<Vec<u8>>);
        impl AsyncRead for ChunkReader {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                if this.0.is_empty() {
                    return Poll::Pending;
                }
                let next = this.0.remove(0);
                buf.put_slice(&next);
                Poll::Ready(Ok(()))
            }
        }

        let fill = vec![0x42u8; RELAY_BULK_BUF_SIZE_WG - 7];
        let mut rd = ChunkReader(vec![fill.clone(), fill.clone(), fill]);
        let mut sink = BytesSink {
            headroom: 7,
            recycles: true,
            ..Default::default()
        };
        let mut buf = [0u8; RELAY_BUF_SIZE];
        let mut hc = HalfCopy::new(&mut buf);
        hc.buf = bulk_scratch(&rd, &mut sink, None, Some(bytes_sink_view), None);
        let mut cx = Context::from_waker(std::task::Waker::noop());

        // Fill 1 occupies slab A; keep it held in `f1`.
        assert!(matches!(
            hc.poll_cycle(
                &mut cx,
                &mut rd,
                &mut sink,
                None,
                Some(bytes_sink_view),
                None,
                true,
                &mut |_| {}
            ),
            Ok(Cycle::Progress)
        ));
        let mut f1 = sink.received.pop().unwrap();
        let ptr_a = f1.as_ptr();

        // Fill 2 while f1 is held -> pool is empty so fill 2 allocates slab B.
        assert!(matches!(
            hc.poll_cycle(
                &mut cx,
                &mut rd,
                &mut sink,
                None,
                Some(bytes_sink_view),
                None,
                true,
                &mut |_| {}
            ),
            Ok(Cycle::Progress)
        ));
        let f2 = sink.received.pop().unwrap();
        let ptr_b = f2.as_ptr();
        assert_ne!(ptr_b, ptr_a);

        // Writer finishes f1, reclaims slab A (refcount 1 because relay dropped its
        // exhausted handle to A), and returns it to sink's pool -> fill 3 reuses A.
        f1.clear();
        assert!(f1.try_reclaim(RELAY_BULK_BUF_SIZE_WG));
        sink.pool.push(f1);
        assert!(matches!(
            hc.poll_cycle(
                &mut cx,
                &mut rd,
                &mut sink,
                None,
                Some(bytes_sink_view),
                None,
                true,
                &mut |_| {}
            ),
            Ok(Cycle::Progress)
        ));
        let f3 = sink.received.pop().unwrap();
        assert_eq!(f3.as_ptr(), ptr_a);
        drop(f2);
        drop(f3);
    }

    #[test]
    fn bytes_mut_scratch_packs_four_16k_reads_into_one_slab() {
        struct ChunkReader(Vec<Vec<u8>>);
        impl AsyncRead for ChunkReader {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                if this.0.is_empty() {
                    return Poll::Pending;
                }
                let next = this.0.remove(0);
                let n = next.len().min(buf.remaining());
                buf.put_slice(&next[..n]);
                Poll::Ready(Ok(()))
            }
        }

        let chunk = vec![0x33u8; 16 * 1024];
        let mut rd = ChunkReader(vec![chunk.clone(), chunk.clone(), chunk.clone(), chunk]);
        let mut sink = BytesSink {
            headroom: 7,
            ..Default::default()
        };
        let mut buf = [0u8; RELAY_BUF_SIZE];
        let mut hc = HalfCopy::new(&mut buf);
        hc.buf = bulk_scratch(&rd, &mut sink, None, Some(bytes_sink_view), None);
        let mut cx = Context::from_waker(std::task::Waker::noop());

        for _ in 0..4 {
            assert!(matches!(
                hc.poll_cycle(
                    &mut cx,
                    &mut rd,
                    &mut sink,
                    None,
                    Some(bytes_sink_view),
                    None,
                    true,
                    &mut |_| {}
                ),
                Ok(Cycle::Progress)
            ));
        }
        assert_eq!(sink.received.len(), 4);
        let base = sink.received[0].as_ptr() as usize;
        for f in &sink.received {
            let off = f.as_ptr() as usize - base;
            assert!(
                off < RELAY_BULK_BUF_SIZE_WG,
                "all 4 reads share one 64 KiB slab"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relay_owned_conn_phase2_split_buffering_writer_flushes_on_read_pending() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        /// Splittable `ProxyConn` whose write half buffers bytes in userspace
        /// until `poll_flush` or `poll_shutdown` is called — catching any
        /// missing flush-on-read-pending in `copy_one_way_split`.
        struct BufferingSplitConn {
            rd: tokio::net::tcp::OwnedReadHalf,
            wr: BufferingWriteHalf,
            splits: Arc<std::sync::atomic::AtomicUsize>,
        }
        struct BufferingWriteHalf {
            wr: tokio::net::tcp::OwnedWriteHalf,
            buf: Vec<u8>,
            pos: usize,
        }
        impl BufferingWriteHalf {
            fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                while self.pos < self.buf.len() {
                    match Pin::new(&mut self.wr).poll_write(cx, &self.buf[self.pos..]) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "zero write",
                            )))
                        }
                        Poll::Ready(Ok(n)) => self.pos += n,
                    }
                }
                self.buf.clear();
                self.pos = 0;
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for BufferingWriteHalf {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                data: &[u8],
            ) -> Poll<io::Result<usize>> {
                let this = self.get_mut();
                if this.buf.len() >= 16 * 1024 && this.drain(cx)?.is_pending() {
                    return Poll::Pending;
                }
                this.buf.extend_from_slice(data);
                Poll::Ready(Ok(data.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                match this.drain(cx) {
                    Poll::Ready(Ok(())) => Pin::new(&mut this.wr).poll_flush(cx),
                    other => other,
                }
            }
            fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                match this.drain(cx) {
                    Poll::Ready(Ok(())) => Pin::new(&mut this.wr).poll_shutdown(cx),
                    other => other,
                }
            }
        }
        impl ConnWriteHalf for BufferingWriteHalf {}
        impl AsyncRead for BufferingSplitConn {
            fn poll_read(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().rd).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for BufferingSplitConn {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                data: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.get_mut().wr).poll_write(cx, data)
            }
            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().wr).poll_flush(cx)
            }
            fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().wr).poll_shutdown(cx)
            }
        }
        impl ProxyConn for BufferingSplitConn {
            fn can_split(&self) -> bool {
                true
            }
            fn into_split(self: Box<Self>) -> Option<SplitConn> {
                self.splits
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Some((Box::new(self.rd), Box::new(self.wr)))
            }
        }

        async fn tcp_pair() -> (TcpStream, TcpStream) {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            tokio::try_join!(TcpStream::connect(addr), async {
                l.accept().await.map(|(s, _)| s)
            })
            .unwrap()
        }

        let (mut cli, a_sock) = tcp_pair().await;
        let (b_sock, mut srv) = tcp_pair().await;
        let splits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (a_rd, a_wr) = a_sock.into_split();
        let (b_rd, b_wr) = b_sock.into_split();
        let conn_a: Box<dyn ProxyConn> = Box::new(BufferingSplitConn {
            rd: a_rd,
            wr: BufferingWriteHalf {
                wr: a_wr,
                buf: Vec::new(),
                pos: 0,
            },
            splits: Arc::clone(&splits),
        });
        let conn_b: Box<dyn ProxyConn> = Box::new(BufferingSplitConn {
            rd: b_rd,
            wr: BufferingWriteHalf {
                wr: b_wr,
                buf: Vec::new(),
                pos: 0,
            },
            splits: Arc::clone(&splits),
        });

        let up_cb = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let dn_cb = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let up_cb_c = Arc::clone(&up_cb);
        let dn_cb_c = Arc::clone(&dn_cb);

        let relay_task = tokio::spawn(async move {
            let mut b1 = [0u8; RELAY_BUF_SIZE];
            let mut b2 = [0u8; RELAY_BUF_SIZE];
            relay_owned_conn(
                conn_a,
                conn_b,
                &mut b1,
                &mut b2,
                move |n| {
                    up_cb_c.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
                },
                move |n| {
                    dn_cb_c.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
                },
                None,
            )
            .await
        });

        // 1. Bulk phase (>= 64 KiB each way) triggers Phase-2 split.
        let bulk = vec![0x42u8; 96 * 1024];
        let bulk_srv = bulk.clone();
        let srv_task = tokio::spawn(async move {
            let mut got = vec![0u8; bulk_srv.len()];
            srv.read_exact(&mut got).await.unwrap();
            assert_eq!(got, bulk_srv);
            srv.write_all(&got).await.unwrap();

            // 2. Small post-split request/response (well below 16 KiB buffer
            // threshold): stalls if `copy_one_way_split` omits flush-on-Pending.
            let mut req = [0u8; 5];
            srv.read_exact(&mut req).await.unwrap();
            assert_eq!(&req, b"hello");
            srv.write_all(b"world").await.unwrap();
            srv.shutdown().await.unwrap();
        });

        cli.write_all(&bulk).await.unwrap();
        let mut echoed = vec![0u8; bulk.len()];
        cli.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, bulk);

        cli.write_all(b"hello").await.unwrap();
        let mut resp = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(2), cli.read_exact(&mut resp))
            .await
            .expect("buffering split writer must flush on reader Pending")
            .unwrap();
        assert_eq!(&resp, b"world");
        cli.shutdown().await.unwrap();

        srv_task.await.unwrap();
        let (up, dn) = relay_task.await.unwrap().unwrap();
        let expected = (bulk.len() + 5) as u64;
        assert_eq!(up, expected);
        assert_eq!(dn, expected);
        assert_eq!(up_cb.load(std::sync::atomic::Ordering::Relaxed), expected);
        assert_eq!(dn_cb.load(std::sync::atomic::Ordering::Relaxed), expected);
        assert_eq!(
            splits.load(std::sync::atomic::Ordering::Relaxed),
            2,
            "both endpoints must have entered Phase-2 split"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relay_owned_conn_phase2_split_write_bytes_and_idle_timeout() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct WbSplitConn {
            rd: tokio::net::tcp::OwnedReadHalf,
            wr: tokio::net::tcp::OwnedWriteHalf,
            wb_calls: Arc<std::sync::atomic::AtomicUsize>,
            pool_hits: Arc<std::sync::atomic::AtomicUsize>,
            pool: Arc<std::sync::Mutex<Vec<BytesMut>>>,
        }
        struct WbSplitWriteHalf {
            wr: tokio::net::tcp::OwnedWriteHalf,
            wb_calls: Arc<std::sync::atomic::AtomicUsize>,
            pool_hits: Arc<std::sync::atomic::AtomicUsize>,
            pool: Arc<std::sync::Mutex<Vec<BytesMut>>>,
        }
        impl AsyncWrite for WbSplitWriteHalf {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                panic!("Phase-2 WriteBytes writer must not fall back to poll_write");
            }
            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().wr).poll_flush(cx)
            }
            fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().wr).poll_shutdown(cx)
            }
        }
        impl WriteBytes for WbSplitWriteHalf {
            fn poll_write_bytes(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                bytes: &mut Option<BytesMut>,
            ) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                let Some(mut bm) = bytes.take() else {
                    return Poll::Ready(Ok(()));
                };
                assert_eq!(&bm[..7], &[0u8; 7]);
                match Pin::new(&mut this.wr).poll_write(cx, &bm[7..]) {
                    Poll::Pending => {
                        *bytes = Some(bm);
                        Poll::Pending
                    }
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    Poll::Ready(Ok(n)) => {
                        this.wb_calls
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if 7 + n < bm.len() {
                            let mut rem = BytesMut::with_capacity(7 + (bm.len() - 7 - n));
                            rem.put_bytes(0, 7);
                            rem.extend_from_slice(&bm[7 + n..]);
                            *bytes = Some(rem);
                        } else if bm.capacity() >= RELAY_BULK_BUF_SIZE_WG {
                            bm.clear();
                            this.pool.lock().unwrap().push(bm);
                        }
                        Poll::Ready(Ok(()))
                    }
                }
            }
            fn want_write_headroom(&self) -> usize {
                7
            }
            fn take_write_buf(&mut self, min_cap: usize) -> Option<BytesMut> {
                let mut pool = self.pool.lock().unwrap();
                let idx = pool.iter().rposition(|b| b.capacity() >= min_cap)?;
                self.pool_hits
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Some(pool.swap_remove(idx))
            }
            fn recycles_write_bufs(&self) -> bool {
                true
            }
        }
        impl ConnWriteHalf for WbSplitWriteHalf {
            fn write_bytes(&mut self) -> Option<&mut dyn WriteBytes> {
                Some(self)
            }
        }
        impl AsyncRead for WbSplitConn {
            fn poll_read(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().rd).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for WbSplitConn {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.get_mut().wr).poll_write(cx, buf)
            }
            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().wr).poll_flush(cx)
            }
            fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().wr).poll_shutdown(cx)
            }
        }
        impl ProxyConn for WbSplitConn {
            fn can_split(&self) -> bool {
                true
            }
            fn into_split(self: Box<Self>) -> Option<SplitConn> {
                Some((
                    Box::new(self.rd),
                    Box::new(WbSplitWriteHalf {
                        wr: self.wr,
                        wb_calls: self.wb_calls,
                        pool_hits: self.pool_hits,
                        pool: self.pool,
                    }),
                ))
            }
        }

        async fn tcp_pair() -> (TcpStream, TcpStream) {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            tokio::try_join!(TcpStream::connect(addr), async {
                l.accept().await.map(|(s, _)| s)
            })
            .unwrap()
        }

        let (mut cli, a_sock) = tcp_pair().await;
        let (b_sock, mut srv) = tcp_pair().await;
        let wb_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let pool_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let pool = Arc::new(std::sync::Mutex::new(vec![BytesMut::with_capacity(
            RELAY_BULK_BUF_SIZE_WG,
        )]));
        let (b_rd, b_wr) = b_sock.into_split();
        let conn_b: Box<dyn ProxyConn> = Box::new(WbSplitConn {
            rd: b_rd,
            wr: b_wr,
            wb_calls: Arc::clone(&wb_calls),
            pool_hits: Arc::clone(&pool_hits),
            pool: Arc::clone(&pool),
        });

        let relay_task = tokio::spawn(async move {
            let mut b1 = [0u8; RELAY_BUF_SIZE];
            let mut b2 = [0u8; RELAY_BUF_SIZE];
            relay_owned_tcp_conn(
                a_sock,
                conn_b,
                &mut b1,
                &mut b2,
                |_| {},
                |_| {},
                Some(Duration::from_millis(200)),
            )
            .await
        });

        let payload = vec![0x99u8; 256 * 1024];
        let payload_exp = payload.clone();
        let srv_reader = tokio::spawn(async move {
            let mut got = vec![0u8; payload_exp.len()];
            srv.read_exact(&mut got).await.unwrap();
            assert_eq!(got, payload_exp);
            srv
        });
        cli.write_all(&payload).await.unwrap();
        let _srv = srv_reader.await.unwrap();

        // Keep both sockets open silently to verify Phase-2 idle_timeout fires.
        let err = relay_task.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(wb_calls.load(std::sync::atomic::Ordering::Relaxed) > 0);
        assert!(pool_hits.load(std::sync::atomic::Ordering::Relaxed) > 0);
        drop(cli);
    }

    #[tokio::test]
    async fn relay_owned_conn_does_not_split_while_shutdown_pending() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct PendingShutdownConn {
            inner: tokio::io::DuplexStream,
            allow_shutdown: Arc<AtomicBool>,
            shutdown_waker: Arc<std::sync::Mutex<Option<std::task::Waker>>>,
            split_calls: Arc<AtomicUsize>,
        }
        impl AsyncRead for PendingShutdownConn {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for PendingShutdownConn {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }
            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                if !self.allow_shutdown.load(Ordering::Acquire) {
                    *self.shutdown_waker.lock().unwrap() = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }
        impl ProxyConn for PendingShutdownConn {
            fn can_split(&self) -> bool {
                true
            }
            fn into_split(self: Box<Self>) -> Option<SplitConn> {
                self.split_calls.fetch_add(1, Ordering::Relaxed);
                let (r, w) = tokio::io::split(self.inner);
                let w: Box<dyn AsyncWrite + Unpin + Send> = Box::new(w);
                Some((Box::new(r), Box::new(w)))
            }
        }

        let (mut cli, a_side) = tokio::io::duplex(256 * 1024);
        let (b_side, mut srv) = tokio::io::duplex(256 * 1024);
        let allow_shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_waker = Arc::new(std::sync::Mutex::new(None));
        let split_calls = Arc::new(AtomicUsize::new(0));

        let conn_a: Box<dyn ProxyConn> = Box::new(PendingShutdownConn {
            inner: a_side,
            allow_shutdown: Arc::new(AtomicBool::new(true)),
            shutdown_waker: Arc::new(std::sync::Mutex::new(None)),
            split_calls: Arc::clone(&split_calls),
        });
        let conn_b: Box<dyn ProxyConn> = Box::new(PendingShutdownConn {
            inner: b_side,
            allow_shutdown: Arc::clone(&allow_shutdown),
            shutdown_waker: Arc::clone(&shutdown_waker),
            split_calls: Arc::clone(&split_calls),
        });

        let relay = tokio::spawn(async move {
            let mut b1 = [0u8; RELAY_BUF_SIZE];
            let mut b2 = [0u8; RELAY_BUF_SIZE];
            relay_owned_conn(conn_a, conn_b, &mut b1, &mut b2, |_| {}, |_| {}, None).await
        });

        // Client immediately half-closes its write half; `conn_b::poll_shutdown`
        // stays `Pending`, so `a_to_b.read_done == true` while `!a_done`.
        cli.shutdown().await.unwrap();
        tokio::task::yield_now().await;

        // Server streams 64 KiB (> 32 KiB threshold) back to client while
        // `conn_b`'s shutdown is still pending. Phase 1 must NOT split.
        let payload = vec![0x42u8; 64 * 1024];
        let payload_exp = payload.clone();
        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            cli.read_to_end(&mut got).await.unwrap();
            got
        });
        srv.write_all(&payload).await.unwrap();
        srv.shutdown().await.unwrap();

        assert_eq!(reader.await.unwrap(), payload_exp);
        allow_shutdown.store(true, Ordering::Release);
        if let Some(w) = shutdown_waker.lock().unwrap().take() {
            w.wake();
        }
        let (up, dn) = relay.await.unwrap().unwrap();
        assert_eq!(up, 0);
        assert_eq!(dn, payload_exp.len() as u64);
        assert_eq!(
            split_calls.load(Ordering::Relaxed),
            0,
            "must not upgrade to Phase-2 split once either direction has hit EOF"
        );
    }
}
