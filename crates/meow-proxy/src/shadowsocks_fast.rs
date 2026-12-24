//! Fast-path Shadowsocks AEAD-v1 stream codec (`aes-128-gcm`, `aes-256-gcm`,
//! `chacha20-ietf-poly1305`) for TCP client (`SsFastStream`) and server
//! ([`SsFastServerStream`]) streams.
//!
//! Upstream `shadowsocks` moves at most one `0x3FFF`-byte record per poll and
//! issues one socket write per record. This codec instead:
//! - pulls ciphertext into an adaptive `wire_buf` (`18 KiB` -> `68 KiB` on
//!   bulk saturation) and opens as many AEAD records in place as fit in the
//!   caller's `ReadBuf`, avoiding per-record length reads and upstream TLS
//!   spillover copies;
//! - seals up to `WRITE_BATCH_MAX` (`64 KiB`) caller bytes into a lazily
//!   allocated `BytesMut` per `poll_write` call and flushes in one write;
//! - preserves upstream wire format, nonce order, and the deferred replay
//!   check (#442: inbound salt enters the replay filter only after the first
//!   payload record authenticates).
//!
//! Write contract (synchronous acceptance, matching `tokio::io::BufWriter`):
//! `poll_write` drains any prior batch first (`Pending` consumes nothing, so
//! cancel-and-retry with different bytes is safe), then seals the new batch
//! into `out_buf` and returns the accepted byte count immediately. Accepted
//! ciphertext drains opportunistically on `poll_write`, `poll_flush`,
//! `poll_shutdown`, and at the head of `poll_read`.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll, Wake, Waker};

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use shadowsocks::context::SharedContext;
use shadowsocks::crypto::v1::Cipher;
use shadowsocks::crypto::{CipherCategory, CipherKind};
use shadowsocks::relay::Address;

/// Maximum plaintext bytes in one AEAD v1 record (2-byte length field,
/// upper bits reserved).
const MAX_PAYLOAD: usize = 0x3FFF;

/// Bulk per-record plaintext cap: 16,348 B plaintext + 34 B AEAD v1 framing
/// (2 B length + two 16 B tags) = 16,382 B wire, so four records fit one
/// 65,529 B AnyTLS frame and one 64 KiB (4 x 16 KiB) outer TLS write batch
/// with zero trailing runt records.
pub const SS_BULK_RECORD_PAYLOAD: usize = 16_348;

/// Preferred bulk relay fill size for AEAD v1 streams (`4 * 16,348 = 65,392` B
/// plaintext -> `65,528` B wire).
pub const SS_PREFERRED_BULK_WRITE: usize = 4 * SS_BULK_RECORD_PAYLOAD;

/// Wire size of a maximal AEAD v1 record (2-byte length + `MAX_PAYLOAD` + two 16-byte tags).
const SS_MAX_RECORD_WIRE: usize = 2 + MAX_PAYLOAD + 2 * 16;

/// Maximum caller bytes consumed (and sealed) per `poll_write` call.
/// Matches `meow-tunnel`'s 64 KiB bulk relay buffer so each bulk turn
/// seals and flushes in one write instead of splitting across two.
const WRITE_BATCH_MAX: usize = 64 * 1024;

/// Slab size for bulk `WriteBytes` allocations: matches AnyTLS's 64 KiB
/// return-pool minimum so every sealed bulk batch recycles cleanly.
const SS_WB_SLAB_CAP: usize = 64 * 1024;

/// Threshold above which `out_buf` reserves full batch capacity up front.
/// Short requests and idle connections keep a minimal allocation.
const LAZY_BULK_WRITE_THRESHOLD: usize = 4 * 1024;

/// Initial wire read-ahead capacity: fits salt + one full `MAX_PAYLOAD` AEAD
/// record in one read without inflating idle connections.
const SS_INITIAL_READ_AHEAD: usize = 18 * 1024;

/// Bulk wire read-ahead capacity once a read saturates `SS_INITIAL_READ_AHEAD`:
/// fits four full `MAX_PAYLOAD` AEAD records in one `poll_read` / `recv()`.
const SS_BULK_READ_AHEAD: usize = 68 * 1024;

/// Max serialized SOCKS target `Address` (ATYP + 1-byte len + 255-byte domain + 2-byte port).
const MAX_SS_HEADER_LEN: usize = 1 + 1 + 255 + 2;

/// Records one `poll_decrypt` call may open before yielding to the scheduler
/// (bounds empty-record floods without affecting normal bulk reads).
const DECRYPT_BUDGET_PER_POLL: usize = 64;

/// Exact `out_buf` ceiling for a maximal `WRITE_BATCH_MAX` batch (including
/// optional coalesced request header and one-time outbound salt).
fn out_buf_capacity(salt_len: usize, tag_len: usize) -> usize {
    let max_plain = WRITE_BATCH_MAX + MAX_SS_HEADER_LEN;
    let max_records = max_plain.div_ceil(MAX_PAYLOAD);
    salt_len + max_plain + max_records * (2 + 2 * tag_len)
}

/// `true` for AEAD v1 ciphers — excludes `none` (`CipherCategory::None`),
/// stream ciphers (`Stream`) and AEAD-2022 (`Aead2022`).
pub fn is_aead_v1(kind: CipherKind) -> bool {
    kind.category() == CipherCategory::Aead
}

struct EncState {
    cipher: Cipher,
    /// Outbound salt, prepended to `out_buf` by the first `seal_record`
    /// call. Kept out of `out_buf` so a bare `poll_flush`/`poll_shutdown`
    /// before the first write sends nothing — upstream's `poll_flush`/
    /// `poll_shutdown` also go straight to the inner stream without
    /// draining the crypto buffer.
    salt: Option<Box<[u8]>>,
    /// Sealed records awaiting the socket.
    out_buf: BytesMut,
    /// Bytes of `out_buf` already accepted by `inner`.
    flush_pos: usize,
    /// Non-`None` when `inner` exposes a zero-copy `WriteBytes` path; carries
    /// the writer's required headroom prefix (e.g. 7 bytes for AnyTLS).
    wb_headroom: Option<usize>,
    /// Cached `WriteBytes::recycles_write_bufs()` for `inner`.
    wb_recycles: bool,
    /// Sealed `BytesMut` batch (led by `wb_headroom` zero bytes) awaiting
    /// acceptance by `inner`'s `WriteBytes` path.
    pending_wb: Option<BytesMut>,
    /// SOCKS-encoded target `Address`, prepended to the first record's
    /// plaintext (the upstream "header coalesces first payload" write).
    /// `None` for the server role — its plaintext stream carries no header.
    pending_header: Option<Bytes>,
    /// Waker of the most recent write-side poll that returned `Pending`
    /// while `out_buf` was undrained. A read-driven drain that pends keeps
    /// it parked and includes it in the writable registration; completion
    /// and errors are terminal events that must release it explicitly. A
    /// stale waker (cancelled write future) costs at most one spurious
    /// wake, which every task must already tolerate.
    parked_write_waker: Option<Waker>,
}

impl EncState {
    fn has_pending_write(&self) -> bool {
        self.pending_wb.is_some() || self.flush_pos < self.out_buf.len()
    }
}

struct DecState {
    /// `None` until the inbound salt arrives; then initialized from it.
    cipher: Option<Cipher>,
    kind: CipherKind,
    key: Box<[u8]>,
    context: SharedContext,
    /// Adaptive wire read-ahead buffer: unread ciphertext lives in
    /// `wire_buf[wire_pos..wire_end]`, avoiding tiny 18-byte length reads and
    /// upstream TLS spillover copies.
    wire_buf: Vec<u8>,
    wire_pos: usize,
    wire_end: usize,
    grow_wire_buf: bool,
    pending_plen: Option<usize>,
    /// Plaintext left over when the caller's `ReadBuf` was smaller than a
    /// decrypted record.
    carry: Vec<u8>,
    carry_pos: usize,
    /// Inbound salt awaiting the deferred replay check (upstream #442):
    /// registered in the replay filter only after the first payload
    /// record authenticates, so an attacker spraying unauthenticated
    /// salts cannot flood the filter.
    pending_salt: Option<Box<[u8]>>,
    /// Hard error parked while already-decrypted plaintext was delivered
    /// first (see `poll_decrypt`); surfaced on the next call.
    pending_err: Option<io::Error>,
    poisoned: bool,
}

impl EncState {
    fn seal_record(&mut self, chunk: &[u8]) {
        self.seal_record_parts(&[], chunk);
    }

    /// Seal `prefix ‖ chunk` (total ≤ `MAX_PAYLOAD`) as one AEAD record directly
    /// into `out_buf`. The first seal also prepends the outbound salt.
    fn seal_record_parts(&mut self, prefix: &[u8], chunk: &[u8]) {
        let total = prefix.len() + chunk.len();
        debug_assert!(total <= MAX_PAYLOAD);
        let tag_len = self.cipher.tag_len();
        let salt_len = self.salt.as_ref().map_or(0, |s| s.len());
        let record_wire = salt_len + 2 + tag_len + total + tag_len;
        if self.out_buf.capacity() < self.out_buf.len() + record_wire {
            self.out_buf.reserve(record_wire);
        }
        if let Some(salt) = self.salt.take() {
            self.out_buf.put_slice(&salt);
        }

        let h0 = self.out_buf.len();
        self.out_buf.put_u16(total as u16);
        self.out_buf.resize(h0 + 2 + tag_len, 0);
        self.cipher.encrypt_packet(&mut self.out_buf[h0..]);

        let p0 = self.out_buf.len();
        if !prefix.is_empty() {
            self.out_buf.extend_from_slice(prefix);
        }
        if !chunk.is_empty() {
            self.out_buf.extend_from_slice(chunk);
        }
        self.out_buf.resize(p0 + total + tag_len, 0);
        self.cipher.encrypt_packet(&mut self.out_buf[p0..]);
    }
}

impl DecState {
    fn new(kind: CipherKind, key: &[u8], context: SharedContext) -> Self {
        Self {
            cipher: None,
            kind,
            key: key.into(),
            context,
            wire_buf: Vec::new(),
            wire_pos: 0,
            wire_end: 0,
            grow_wire_buf: false,
            pending_plen: None,
            carry: Vec::new(),
            carry_pos: 0,
            pending_salt: None,
            pending_err: None,
            poisoned: false,
        }
    }

    fn poison(&mut self) {
        self.poisoned = true;
        self.wire_pos = 0;
        self.wire_end = 0;
        self.wire_buf = Vec::new();
        self.carry = Vec::new();
        self.carry_pos = 0;
        self.pending_err = None;
    }

    #[cfg(test)]
    fn wire_buffered_len(&self) -> usize {
        self.wire_end - self.wire_pos
    }
}

pub(crate) type InnerWriteBytesView<S> = fn(&mut S) -> Option<&mut dyn meow_common::WriteBytes>;

/// Drain `enc.out_buf` (or `enc.pending_wb` on `WriteBytes` transports) into
/// `inner`. `Ready(Ok)` when fully written. Waiter release is the caller's
/// responsibility: read-side and write-side completions have different
/// self-wake rules.
fn flush_internal<S: AsyncWrite + Unpin>(
    enc: &mut EncState,
    inner: &mut S,
    wb_view: Option<InnerWriteBytesView<S>>,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    if enc.pending_wb.is_some() {
        let Some(wb) = wb_view.and_then(|view| view(inner)) else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "ss: transport lost WriteBytes path",
            )));
        };
        while let Some(before) = enc.pending_wb.as_ref().map(BytesMut::len) {
            ready!(Pin::new(&mut *wb).poll_write_bytes(cx, &mut enc.pending_wb))?;
            if enc.pending_wb.as_ref().map(BytesMut::len) == Some(before) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "ss: WriteBytes transport accepted zero bytes",
                )));
            }
        }
        return Poll::Ready(Ok(()));
    }
    while enc.flush_pos < enc.out_buf.len() {
        let n = ready!(Pin::new(&mut *inner).poll_write(cx, &enc.out_buf[enc.flush_pos..]))?;
        if n == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "ss: transport accepted zero bytes",
            )));
        }
        enc.flush_pos += n;
    }
    enc.out_buf.clear();
    enc.flush_pos = 0;
    Poll::Ready(Ok(()))
}

fn flush_write_side<S: AsyncWrite + Unpin>(
    enc: &mut EncState,
    inner: &mut S,
    wb_view: Option<InnerWriteBytesView<S>>,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    let r = flush_internal(enc, inner, wb_view, cx);
    if matches!(r, Poll::Ready(Ok(()))) {
        wake_parked_write_waker_write_side(enc, cx);
    }
    r
}

/// Release a write-side waiter after a write-side completion. If it is the
/// caller's own waker, the poll returning `Ready` is already the release.
fn wake_parked_write_waker_write_side(enc: &mut EncState, cx: &mut Context<'_>) {
    if let Some(w) = enc.parked_write_waker.take() {
        if !w.will_wake(cx.waker()) {
            w.wake();
        }
    }
}

/// Release a write-side waiter after a read-driven terminal outcome. This is
/// unconditional even when both halves share one task waker: a join/select
/// future may have polled the writer earlier in the same outer poll, so the
/// state change still needs one fresh task notification.
fn wake_parked_write_waker_read_side(enc: &mut EncState) {
    if let Some(w) = enc.parked_write_waker.take() {
        w.wake();
    }
}

struct FanoutWake {
    read: Waker,
    write: Waker,
}

impl FanoutWake {
    fn wake_pair(read: &Waker, write: &Waker) {
        write.wake_by_ref();
        if !write.will_wake(read) {
            read.wake_by_ref();
        }
    }
}

impl Wake for FanoutWake {
    fn wake(self: Arc<Self>) {
        Self::wake_pair(&self.read, &self.write);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        Self::wake_pair(&self.read, &self.write);
    }
}

/// Snapshot a read waker and a parked write waker into one fan-out waker for
/// an inner single-waker writable slot. Returns `None` when no distinct writer
/// can be stranded, keeping the ordinary single-task drain allocation-free.
pub(crate) fn fanout_waker_for(
    parked_write: Option<&Waker>,
    read_cx: &Context<'_>,
) -> Option<Waker> {
    let write = parked_write?;
    if write.will_wake(read_cx.waker()) {
        return None;
    }
    Some(Waker::from(Arc::new(FanoutWake {
        read: read_cx.waker().clone(),
        write: write.clone(),
    })))
}

/// Snapshot the reader and parked writer into one waker for the inner
/// writable slot. `None` when no distinct writer can be stranded, keeping
/// the ordinary read-only drain allocation-free.
fn drain_fanout_waker(enc: &EncState, cx: &Context<'_>) -> Option<Waker> {
    fanout_waker_for(enc.parked_write_waker.as_ref(), cx)
}

/// Pull ciphertext from `inner` into `dec.wire_buf` until at least `need`
/// unread bytes are available in `wire_buf[wire_pos..wire_end]`.
/// When `allow_io` is `false` (plaintext has already been written into the
/// caller's `ReadBuf` in this poll), returns `Ok(false)` instead of issuing
/// another inner `poll_read`.
fn ensure_wire_bytes<S: AsyncRead + Unpin>(
    dec: &mut DecState,
    inner: &mut S,
    need: usize,
    allow_io: bool,
    cx: &mut Context<'_>,
    eof: &mut bool,
) -> io::Result<bool> {
    while dec.wire_end - dec.wire_pos < need {
        if !allow_io {
            return Ok(false);
        }
        if dec.wire_pos == dec.wire_end {
            dec.wire_pos = 0;
            dec.wire_end = 0;
        } else if dec.wire_pos > 0
            && (dec.wire_buf.len() - dec.wire_pos < need.max(SS_MAX_RECORD_WIRE)
                || dec.wire_end == dec.wire_buf.len()
                || dec.wire_pos >= dec.wire_buf.len() / 2)
        {
            dec.wire_buf.copy_within(dec.wire_pos..dec.wire_end, 0);
            dec.wire_end -= dec.wire_pos;
            dec.wire_pos = 0;
        }
        if dec.wire_buf.is_empty() {
            dec.wire_buf.resize(SS_INITIAL_READ_AHEAD.max(need), 0);
        } else if dec.grow_wire_buf && dec.wire_buf.len() < SS_BULK_READ_AHEAD {
            dec.wire_buf.resize(SS_BULK_READ_AHEAD.max(need), 0);
            dec.grow_wire_buf = false;
        } else if dec.wire_buf.len() < need {
            dec.wire_buf.resize(need, 0);
        }

        let mut rb = ReadBuf::new(&mut dec.wire_buf[dec.wire_end..]);
        match Pin::new(&mut *inner).poll_read(cx, &mut rb) {
            Poll::Pending => return Ok(false),
            Poll::Ready(Ok(())) if rb.filled().is_empty() => {
                *eof = true;
                return Ok(false);
            }
            Poll::Ready(Ok(())) => {
                dec.wire_end += rb.filled().len();
                if dec.wire_end == dec.wire_buf.len() && dec.wire_buf.len() < SS_BULK_READ_AHEAD {
                    dec.grow_wire_buf = true;
                }
            }
            Poll::Ready(Err(e)) => return Err(e),
        }
    }
    Ok(true)
}

/// Shared decrypt-side `poll_read`: salt → open as many AEAD records as
/// fit into `buf`. Once this call has added plaintext to `buf`, any
/// later `Pending`/EOF/error exit in the same call must surface as
/// `Ready(Ok(()))` so filled bytes are never stranded or discarded.
fn poll_decrypt<S: AsyncRead + Unpin>(
    dec: &mut DecState,
    inner: &mut S,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>> {
    fn fail_io(
        dec: &mut DecState,
        buf: &ReadBuf<'_>,
        filled_at_entry: usize,
        e: io::Error,
    ) -> Poll<io::Result<()>> {
        if buf.filled().len() > filled_at_entry {
            dec.pending_err = Some(e);
            Poll::Ready(Ok(()))
        } else {
            Poll::Ready(Err(e))
        }
    }

    fn fail_fatal(
        dec: &mut DecState,
        buf: &ReadBuf<'_>,
        filled_at_entry: usize,
        e: io::Error,
    ) -> Poll<io::Result<()>> {
        dec.poison();
        fail_io(dec, buf, filled_at_entry, e)
    }

    let filled_at_entry = buf.filled().len();

    if buf.remaining() == 0 {
        return Poll::Ready(Ok(()));
    }

    while dec.carry_pos < dec.carry.len() && buf.remaining() > 0 {
        let n = (dec.carry.len() - dec.carry_pos).min(buf.remaining());
        buf.put_slice(&dec.carry[dec.carry_pos..dec.carry_pos + n]);
        dec.carry_pos += n;
    }
    if dec.carry_pos < dec.carry.len() {
        return Poll::Ready(Ok(()));
    }
    dec.carry.clear();
    dec.carry_pos = 0;

    if let Some(e) = dec.pending_err.take() {
        return Poll::Ready(Err(e));
    }
    if dec.poisoned {
        return Poll::Ready(Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ss: stream poisoned by prior framing or AEAD error",
        )));
    }

    let mut eof = false;

    if dec.cipher.is_none() {
        let salt_len = dec.kind.salt_len();
        let allow_io = buf.filled().len() == filled_at_entry;
        match ensure_wire_bytes(dec, inner, salt_len, allow_io, cx, &mut eof) {
            Err(e) => return fail_io(dec, buf, filled_at_entry, e),
            Ok(false) => {
                return if eof {
                    fail_fatal(
                        dec,
                        buf,
                        filled_at_entry,
                        io::Error::new(io::ErrorKind::UnexpectedEof, "ss: EOF inside salt"),
                    )
                } else if buf.filled().len() > filled_at_entry {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Pending
                };
            }
            Ok(true) => {}
        }
        // Upstream #442: hold the salt until the first payload record
        // authenticates so unauthenticated salts cannot flood the replay filter.
        let salt: Box<[u8]> = dec.wire_buf[dec.wire_pos..dec.wire_pos + salt_len].into();
        dec.wire_pos += salt_len;
        dec.cipher = Some(Cipher::new(dec.kind, &dec.key, &salt));
        dec.pending_salt = Some(salt);
    }

    let mut iters = 0usize;
    loop {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if iters >= DECRYPT_BUDGET_PER_POLL {
            return if buf.filled().len() > filled_at_entry {
                Poll::Ready(Ok(()))
            } else {
                cx.waker().wake_by_ref();
                Poll::Pending
            };
        }
        iters += 1;
        let tag_len = dec.kind.tag_len();

        if dec.pending_plen.is_none() {
            let need = 2 + tag_len;
            let allow_io = buf.filled().len() == filled_at_entry;
            match ensure_wire_bytes(dec, inner, need, allow_io, cx, &mut eof) {
                Err(e) => return fail_io(dec, buf, filled_at_entry, e),
                Ok(false) => {
                    if eof {
                        return if dec.wire_pos < dec.wire_end {
                            fail_fatal(
                                dec,
                                buf,
                                filled_at_entry,
                                io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "ss: EOF inside record",
                                ),
                            )
                        } else {
                            Poll::Ready(Ok(()))
                        };
                    }
                    return if buf.filled().len() > filled_at_entry {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    };
                }
                Ok(true) => {}
            }
            let start = dec.wire_pos;
            let cipher = dec.cipher.as_mut().expect("ss: decrypt cipher missing");
            if !cipher.decrypt_packet(&mut dec.wire_buf[start..start + need]) {
                return fail_fatal(
                    dec,
                    buf,
                    filled_at_entry,
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ss: AEAD tag mismatch (length record)",
                    ),
                );
            }
            let plen = u16::from_be_bytes([dec.wire_buf[start], dec.wire_buf[start + 1]]) as usize;
            dec.wire_pos += need;
            if plen > MAX_PAYLOAD {
                return fail_fatal(
                    dec,
                    buf,
                    filled_at_entry,
                    io::Error::new(io::ErrorKind::InvalidData, "ss: record length out of range"),
                );
            }
            dec.pending_plen = Some(plen);
        }

        let plen = dec.pending_plen.unwrap();
        // Avoid spilling into `carry` when caller's buffer already holds
        // plaintext (e.g. 4 * 16383 = 65532 B of a 64 KiB relay buffer).
        if buf.filled().len() > filled_at_entry && buf.remaining() < plen {
            return Poll::Ready(Ok(()));
        }
        let need = plen + tag_len;
        let allow_io = buf.filled().len() == filled_at_entry;

        match ensure_wire_bytes(dec, inner, need, allow_io, cx, &mut eof) {
            Err(e) => return fail_io(dec, buf, filled_at_entry, e),
            Ok(false) => {
                return if eof {
                    fail_fatal(
                        dec,
                        buf,
                        filled_at_entry,
                        io::Error::new(io::ErrorKind::UnexpectedEof, "ss: EOF inside record"),
                    )
                } else if buf.filled().len() > filled_at_entry {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Pending
                };
            }
            Ok(true) => {}
        }
        let start = dec.wire_pos;
        let cipher = dec.cipher.as_mut().expect("ss: decrypt cipher missing");
        if !cipher.decrypt_packet(&mut dec.wire_buf[start..start + need]) {
            return fail_fatal(
                dec,
                buf,
                filled_at_entry,
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ss: AEAD tag mismatch (payload record)",
                ),
            );
        }
        dec.wire_pos += need;
        dec.pending_plen = None;

        // First authenticated record: register the salt in the replay filter (#442).
        if let Some(salt) = dec.pending_salt.take() {
            if let Err(e) = dec.context.check_nonce_replay(dec.kind, &salt) {
                return fail_fatal(
                    dec,
                    buf,
                    filled_at_entry,
                    io::Error::new(io::ErrorKind::InvalidData, e),
                );
            }
        }

        let plain = &dec.wire_buf[start..start + plen];
        if buf.remaining() >= plen {
            buf.put_slice(plain);
        } else {
            let n = buf.remaining();
            buf.put_slice(&plain[..n]);
            dec.carry.extend_from_slice(&plain[n..]);
            dec.carry_pos = 0;
            return Poll::Ready(Ok(()));
        }
    }
}

/// Shared encrypt-side `poll_write`: synchronous acceptance. Drain the
/// previous batch first — a `Pending` there means this call consumed
/// nothing, keeping cancellation harmless — then seal `buf` into as many
/// records as `WRITE_BATCH_MAX` allows (emitting `pending_header`
/// coalesced with the first payload record when set, client role) and
/// report the exact accepted count without waiting on the wire: the
/// ciphertext is already connection-owned, so a flush `Pending` behind
/// it is ordinary backpressure, not unwritten input. Errors from the
/// opportunistic post-seal flush are deliberately not reported: the
/// bytes were accepted, and tokio's `write`/`write_all` treat an error
/// as "nothing written" — surfacing one here would license a retry that
/// re-seals the same input into duplicate ciphertext. Nothing is lost:
/// the undrained backlog remains in `out_buf`, so a sticky error
/// resurfaces on the next write/flush/shutdown's drain, while a
/// transient one (`Interrupted`) is exactly what the retry there cures.
fn poll_encrypt<S: AsyncWrite + Unpin>(
    enc: &mut EncState,
    inner: &mut S,
    wb_view: Option<InnerWriteBytesView<S>>,
    cx: &mut Context<'_>,
    buf: &[u8],
) -> Poll<io::Result<usize>> {
    poll_encrypt_inner::<S, true>(enc, inner, wb_view, cx, buf)
}

fn poll_encrypt_inner<S: AsyncWrite + Unpin, const PARK_WAKER: bool>(
    enc: &mut EncState,
    inner: &mut S,
    wb_view: Option<InnerWriteBytesView<S>>,
    cx: &mut Context<'_>,
    buf: &[u8],
) -> Poll<io::Result<usize>> {
    match flush_write_side(enc, inner, wb_view, cx) {
        Poll::Ready(Ok(())) => {}
        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
        Poll::Pending => {
            if PARK_WAKER {
                park_write_waker(enc, cx);
            }
            return Poll::Pending;
        }
    }

    if let Some(headroom) = enc.wb_headroom {
        // Compute exact sealed batch size so steady-state 65,392 B bulk writes
        // plus 7 B AnyTLS headroom (65,535 B) fit inside a recycled 64 KiB slab.
        let tag_len = enc.cipher.tag_len();
        let salt_len = enc.salt.as_ref().map_or(0, |s| s.len());
        let hdr_len = enc.pending_header.as_ref().map_or(0, Bytes::len);
        let plain_len = buf.len().min(WRITE_BATCH_MAX) + hdr_len;
        let records = plain_len.max(1).div_ceil(MAX_PAYLOAD);
        let needed = headroom + salt_len + plain_len + records * (2 + 2 * tag_len);
        enc.out_buf.clear();
        if enc.out_buf.capacity() < needed && !enc.out_buf.try_reclaim(needed) {
            enc.out_buf = if needed > LAZY_BULK_WRITE_THRESHOLD {
                let alloc_cap = needed.max(SS_WB_SLAB_CAP);
                wb_view
                    .and_then(|view| view(inner))
                    .and_then(|wb| wb.take_write_buf(needed))
                    .unwrap_or_else(|| BytesMut::with_capacity(alloc_cap))
            } else {
                BytesMut::with_capacity(needed)
            };
        }
        if headroom > 0 {
            enc.out_buf.put_bytes(0, headroom);
        }
    }

    let consumed = if buf.is_empty() {
        // Empty write: emit the deferred address header alone — the
        // documented hook for server-first protocols. Once that header is
        // gone, an explicit empty write seals a len-0 record, matching
        // upstream's established writer.
        if let Some(hdr) = enc.pending_header.take() {
            enc.seal_record(&hdr);
        } else {
            enc.seal_record(&[]);
        }
        0
    } else {
        if enc.wb_headroom.is_none() && buf.len() > LAZY_BULK_WRITE_THRESHOLD {
            let cap = out_buf_capacity(
                enc.salt.as_ref().map_or(0, |s| s.len()),
                enc.cipher.tag_len(),
            );
            if enc.out_buf.capacity() < cap {
                enc.out_buf.reserve(cap - enc.out_buf.len());
            }
        }
        let mut consumed = 0usize;
        if let Some(hdr) = enc.pending_header.take() {
            debug_assert!(
                hdr.len() <= MAX_PAYLOAD,
                "ss: request header exceeds AEAD record payload"
            );
            let cap = (MAX_PAYLOAD - hdr.len()).min(buf.len());
            enc.seal_record_parts(&hdr, &buf[..cap]);
            consumed = cap;
        }
        let batch_cap = (buf.len() - consumed).min(WRITE_BATCH_MAX - consumed);
        let record_cap = if batch_cap > MAX_PAYLOAD
            && batch_cap.div_ceil(SS_BULK_RECORD_PAYLOAD) == batch_cap.div_ceil(MAX_PAYLOAD)
        {
            SS_BULK_RECORD_PAYLOAD
        } else {
            MAX_PAYLOAD
        };
        while consumed < buf.len() && consumed < WRITE_BATCH_MAX {
            let cap = (buf.len() - consumed)
                .min(record_cap)
                .min(WRITE_BATCH_MAX - consumed);
            enc.seal_record(&buf[consumed..consumed + cap]);
            consumed += cap;
        }
        consumed
    };

    if enc.wb_headroom.is_some() {
        enc.pending_wb = if enc.wb_recycles && enc.out_buf.capacity() >= SS_WB_SLAB_CAP {
            // Move pool-eligible slabs whole so refcount stays 1 (no Arc
            // promotion) and the downstream pool can recycle them. Smaller
            // `<= LAZY_BULK_WRITE_THRESHOLD` slabs are not pool-eligible, so
            // `split()` keeps the handle for in-place `try_reclaim`.
            Some(std::mem::take(&mut enc.out_buf))
        } else {
            Some(enc.out_buf.split())
        };
    }

    let _ = flush_write_side(enc, inner, wb_view, cx);
    Poll::Ready(Ok(consumed))
}

/// Opportunistically drive the ciphertext drain at the head of a read
/// poll — the write-then-read caller's only drain driver. Ordering is
/// flush-first deliberately: the tail departs at the earliest poll
/// after writability (handshake latency), and one injection point
/// covers every decrypt exit path, including carry-full and
/// budget-yield early returns. Deadlock freedom: drain progress depends
/// only on socket writability (the peer reading), never on inbound
/// progress, and the read below is never gated on the drain outcome —
/// so neither direction can wait on the other. Errors are deliberately
/// dropped for the same reason as the accepting poll's opportunistic
/// flush: the backlog stays in `out_buf`, a sticky error resurfaces on
/// the next write-side drain, and a dead transport independently
/// surfaces through the read path's own EOF/error.
///
/// A parked writer changes the context used for the drain itself: the
/// inner writable slot is often single-waker, so a read-driven `Pending`
/// would otherwise strand the writer if the reader went silent. Fan-out
/// registration makes a later writability notification reach both halves
/// without actively waking anyone now. Actively waking on `Pending` is
/// not a substitute: layering proxies can make two wakers for one outer
/// task compare unequal, manufacturing a no-progress reschedule loop.
/// Completion and error remain explicit handoffs because synchronous
/// terminal outcomes need not leave any registration or later notification.
fn drive_drain_from_read<S: AsyncWrite + Unpin>(
    enc: &mut EncState,
    inner: &mut S,
    wb_view: Option<InnerWriteBytesView<S>>,
    cx: &mut Context<'_>,
) {
    if enc.has_pending_write() {
        let r = if let Some(fanout) = drain_fanout_waker(enc, cx) {
            let mut fanout_cx = Context::from_waker(&fanout);
            flush_internal(enc, inner, wb_view, &mut fanout_cx)
        } else {
            flush_internal(enc, inner, wb_view, cx)
        };
        if matches!(r, Poll::Ready(Ok(())) | Poll::Ready(Err(_))) {
            wake_parked_write_waker_read_side(enc);
        }
    }
}

/// Park `cx`'s waker as the write-side waiter a drain completion must
/// release. Only write-side polls park: a read-driven drain attempt
/// must not overwrite a legitimately parked write waker, and the read
/// task needs no handoff — its own re-polls are already guaranteed by
/// the socket registrations its decrypt path makes.
fn park_write_waker(enc: &mut EncState, cx: &mut Context<'_>) {
    enc.parked_write_waker = Some(cx.waker().clone());
}

/// Drop-in replacement for the crate's `ProxyClientStream`: an
/// `AsyncRead + AsyncWrite` AEAD-v1 codec over any transport `S`.
pub(crate) struct SsFastStream<S> {
    inner: S,
    wb_view: Option<InnerWriteBytesView<S>>,
    enc: EncState,
    dec: DecState,
}

impl<S: AsyncRead + AsyncWrite + Unpin> SsFastStream<S> {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn new(
        inner: S,
        kind: CipherKind,
        key: &[u8],
        outbound_salt: &[u8],
        context: SharedContext,
        addr: &Address,
    ) -> Self {
        Self::new_with_write_bytes(inner, kind, key, outbound_salt, context, addr, None)
    }

    pub(crate) fn new_with_write_bytes(
        mut inner: S,
        kind: CipherKind,
        key: &[u8],
        outbound_salt: &[u8],
        context: SharedContext,
        addr: &Address,
        wb_view: Option<InnerWriteBytesView<S>>,
    ) -> Self {
        let (wb_headroom, wb_recycles) = wb_view
            .and_then(|view| view(&mut inner))
            .map_or((None, false), |wb| {
                (Some(wb.want_write_headroom()), wb.recycles_write_bufs())
            });
        let mut header = BytesMut::with_capacity(addr.serialized_len());
        addr.write_to_buf(&mut header);

        Self {
            inner,
            wb_view: wb_headroom.and(wb_view),
            enc: EncState {
                cipher: Cipher::new(kind, key, outbound_salt),
                salt: Some(outbound_salt.into()),
                out_buf: BytesMut::new(),
                flush_pos: 0,
                wb_headroom,
                wb_recycles,
                pending_wb: None,
                pending_header: Some(header.freeze()),
                parked_write_waker: None,
            },
            dec: DecState::new(kind, key, context),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for SsFastStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        drive_drain_from_read(&mut this.enc, &mut this.inner, this.wb_view, cx);
        poll_decrypt(&mut this.dec, &mut this.inner, cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for SsFastStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        poll_encrypt(&mut this.enc, &mut this.inner, this.wb_view, cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match flush_write_side(&mut this.enc, &mut this.inner, this.wb_view, cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => {
                park_write_waker(&mut this.enc, cx);
                return Poll::Pending;
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match flush_write_side(&mut this.enc, &mut this.inner, this.wb_view, cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => {
                park_write_waker(&mut this.enc, cx);
                return Poll::Pending;
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Drop-in replacement for the crate's `ProxyServerStream` on AEAD v1
/// ciphers. Roles are swapped vs `SsFastStream`: the inbound salt comes
/// off the wire, and the outbound salt is generated at construction and
/// emitted ahead of the first sealed record. `pending_header` stays
/// `None` — the server's plaintext stream carries no address header.
pub struct SsFastServerStream<S> {
    inner: S,
    enc: EncState,
    dec: DecState,
    /// Mirrors the upstream gate: `handshake()` must run before I/O.
    /// `handshake()` itself sets this first so `Address::read_from` can
    /// drive `poll_read` (its read_exact calls land on our decrypt path).
    handshaked: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> SsFastServerStream<S> {
    /// Wrap an accepted transport. `key` is the derived key from
    /// `ServerConfig::key()` (what upstream `ProxyListener` hands
    /// `ProxyServerStream::from_stream`). The outbound salt is generated
    /// here and held in `enc.salt` until the first `seal_record` — a
    /// server that never responds sends nothing, matching upstream.
    pub fn new(inner: S, kind: CipherKind, key: &[u8], context: SharedContext) -> Self {
        let salt_len = kind.salt_len();
        let mut salt = vec![0u8; salt_len];
        // `unique: true` registers the salt in the replay filter and
        // re-rolls on collision — upstream `CryptoStream::from_stream`
        // does the same for the AEAD category (`crypto_io.rs`).
        context.generate_nonce(kind, &mut salt, true);

        Self {
            inner,
            enc: EncState {
                cipher: Cipher::new(kind, key, &salt),
                salt: Some(salt.into_boxed_slice()),
                out_buf: BytesMut::new(),
                flush_pos: 0,
                wb_headroom: None,
                wb_recycles: false,
                pending_wb: None,
                pending_header: None,
                parked_write_waker: None,
            },
            dec: DecState::new(kind, key, context),
            handshaked: false,
        }
    }

    /// Read the SS v1 request header (target `Address`) at the start of the
    /// decrypted stream; trailing coalesced bytes stay in `carry` for later reads.
    pub async fn handshake(&mut self) -> io::Result<Address> {
        if self.handshaked {
            return Err(io::Error::other("stream is already handshaked"));
        }
        if self.dec.poisoned {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ss: stream handshake poisoned",
            ));
        }
        struct HandshakeGuard<'a, S>(&'a mut SsFastServerStream<S>, bool);
        impl<S> Drop for HandshakeGuard<'_, S> {
            fn drop(&mut self) {
                if !self.1 {
                    self.0.handshaked = false;
                    self.0.dec.poison();
                }
            }
        }
        self.handshaked = true;
        let mut guard = HandshakeGuard(self, false);
        let addr = Address::read_from(&mut *guard.0).await?;
        guard.1 = true;
        Ok(addr)
    }

    /// Borrow the underlying transport (used by the inbound listener to drain
    /// raw bytes after a failed handshake without exposing a byte-boundary oracle).
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for SsFastServerStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.handshaked {
            return Poll::Ready(Err(io::Error::other("stream is not handshaked yet")));
        }
        drive_drain_from_read(&mut this.enc, &mut this.inner, None, cx);
        poll_decrypt(&mut this.dec, &mut this.inner, cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for SsFastServerStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if !this.handshaked {
            return Poll::Ready(Err(io::Error::other("stream is not handshaked yet")));
        }
        poll_encrypt(&mut this.enc, &mut this.inner, None, cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match flush_write_side(&mut this.enc, &mut this.inner, None, cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => {
                park_write_waker(&mut this.enc, cx);
                return Poll::Pending;
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match flush_write_side(&mut this.enc, &mut this.inner, None, cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => {
                park_write_waker(&mut this.enc, cx);
                return Poll::Pending;
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

fn can_split_transport<S: 'static>(inner: &S) -> bool {
    let any: &dyn std::any::Any = inner;
    if any.is::<tokio::net::TcpStream>() {
        return true;
    }
    if let Some(stream) = any.downcast_ref::<Box<dyn meow_transport::Stream>>() {
        return crate::dialer::can_split_dialed_stream(&**stream);
    }
    false
}

fn try_split_transport<S: 'static>(inner: S) -> Option<meow_common::SplitConn> {
    let mut slot = Some(inner);
    let any: &mut dyn std::any::Any = &mut slot;
    if let Some(tcp) = any.downcast_mut::<Option<tokio::net::TcpStream>>() {
        let (r, w) = tcp.take()?.into_split();
        return Some((Box::new(r), Box::new(w)));
    }
    if let Some(stream) = any.downcast_mut::<Option<Box<dyn meow_transport::Stream>>>() {
        return crate::dialer::try_split_dialed_stream(stream.take()?);
    }
    None
}

/// Independent decrypt half returned when splitting [`SsFastStream`] or
/// [`SsFastServerStream`]. Never touches write state (each direction owns its
/// own driving task).
pub(crate) struct SsFastReadHalf<R> {
    inner: R,
    dec: DecState,
}

impl<R: AsyncRead + Unpin> AsyncRead for SsFastReadHalf<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        poll_decrypt(&mut this.dec, &mut this.inner, cx, buf)
    }
}

/// Independent encrypt half returned when splitting [`SsFastStream`] or
/// [`SsFastServerStream`]. Preserves downstream [`meow_common::WriteBytes`]
/// slab recycling and 4-record bulk sizing across the split.
pub(crate) struct SsFastWriteHalf<W> {
    inner: W,
    wb_view: Option<InnerWriteBytesView<W>>,
    enc: EncState,
}

impl<W: AsyncWrite + Unpin> AsyncWrite for SsFastWriteHalf<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        poll_encrypt_inner::<_, false>(&mut this.enc, &mut this.inner, this.wb_view, cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(flush_write_side(
            &mut this.enc,
            &mut this.inner,
            this.wb_view,
            cx
        ))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(flush_write_side(
            &mut this.enc,
            &mut this.inner,
            this.wb_view,
            cx
        ))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<W: AsyncWrite + Unpin + Send> meow_common::ConnWriteHalf for SsFastWriteHalf<W> {
    fn preferred_bulk_write_size(&self) -> Option<usize> {
        Some(SS_PREFERRED_BULK_WRITE)
    }
}

impl<S: 'static> SsFastStream<S> {
    pub(crate) fn can_split(&self) -> bool {
        can_split_transport(&self.inner)
    }

    pub(crate) fn into_split(mut self) -> Option<meow_common::SplitConn> {
        let (r, mut w) = try_split_transport(self.inner)?;
        self.enc.parked_write_waker = None;
        let wb_view: Option<InnerWriteBytesView<Box<dyn meow_common::ConnWriteHalf>>> =
            if let Some(headroom) = self.enc.wb_headroom {
                debug_assert!(
                    w.write_bytes().is_some(),
                    "splittable WriteBytes transport must preserve WriteBytes on its write half"
                );
                if w.write_bytes().is_some() {
                    Some(|w: &mut Box<dyn meow_common::ConnWriteHalf>| w.write_bytes())
                } else {
                    // Release-mode graceful degradation: drop WriteBytes state
                    // and move any staged batch (stripping its headroom prefix)
                    // into `out_buf` so plain `AsyncWrite` drains it cleanly.
                    self.enc.wb_headroom = None;
                    self.enc.wb_recycles = false;
                    if let Some(mut pending) = self.enc.pending_wb.take() {
                        if pending.len() > headroom {
                            let _ = pending.split_to(headroom);
                            self.enc.out_buf = pending;
                            self.enc.flush_pos = 0;
                        }
                    }
                    None
                }
            } else {
                None
            };
        Some((
            Box::new(SsFastReadHalf {
                inner: r,
                dec: self.dec,
            }),
            Box::new(SsFastWriteHalf {
                inner: w,
                wb_view,
                enc: self.enc,
            }),
        ))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static> meow_common::ProxyConn
    for SsFastServerStream<S>
{
    fn preferred_bulk_write_size(&self) -> Option<usize> {
        Some(SS_PREFERRED_BULK_WRITE)
    }

    fn can_split(&self) -> bool {
        self.handshaked && can_split_transport(&self.inner)
    }

    fn into_split(mut self: Box<Self>) -> Option<meow_common::SplitConn> {
        if !self.handshaked {
            return None;
        }
        let (r, w) = try_split_transport(self.inner)?;
        self.enc.parked_write_waker = None;
        Some((
            Box::new(SsFastReadHalf {
                inner: r,
                dec: self.dec,
            }),
            Box::new(SsFastWriteHalf {
                inner: w,
                wb_view: None,
                enc: self.enc,
            }),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shadowsocks::config::ServerType;
    use shadowsocks::context::Context;
    use shadowsocks::relay::tcprelay::proxy_stream::ProxyServerStream;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const KEY: &[u8] = b"bench-ss-pw-1234";

    /// Seal one AEAD v1 record onto `wire` with `cipher`'s running nonce —
    /// the wire-level counterpart of [`EncState::seal_record`], minus the
    /// salt (callers prepend it themselves).
    fn wire_record(cipher: &mut Cipher, payload: &[u8], wire: &mut Vec<u8>) {
        let tag_len = cipher.tag_len();
        let h0 = wire.len();
        wire.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        wire.resize(h0 + 2 + tag_len, 0);
        cipher.encrypt_packet(&mut wire[h0..]);
        let p0 = wire.len();
        wire.extend_from_slice(payload);
        wire.resize(p0 + payload.len() + tag_len, 0);
        cipher.encrypt_packet(&mut wire[p0..]);
    }

    /// `salt ‖ record(addr) ‖ record(payload)×…` — a raw client→server
    /// AEAD-v1 stream for driving `SsFastServerStream`/`SsFastStream` at
    /// wire level, no `ProxyClientStream` involved. An empty `payloads`
    /// entry produces a len-0 record, which upstream's own
    /// `poll_write_encrypted(&[])` emits on the wire.
    fn client_wire(
        ctx: &SharedContext,
        kind: CipherKind,
        key: &[u8],
        addr: &Address,
        payloads: &[&[u8]],
    ) -> Vec<u8> {
        let mut wire = vec![0u8; kind.salt_len()];
        ctx.generate_nonce(kind, &mut wire, false);
        let mut cipher = Cipher::new(kind, key, &wire);
        let mut hdr = BytesMut::with_capacity(addr.serialized_len());
        addr.write_to_buf(&mut hdr);
        wire_record(&mut cipher, &hdr, &mut wire);
        for p in payloads {
            wire_record(&mut cipher, p, &mut wire);
        }
        wire
    }

    /// `salt ‖ record(payload)×…` — a raw server→client AEAD-v1 stream.
    fn server_wire(
        ctx: &SharedContext,
        kind: CipherKind,
        key: &[u8],
        payloads: &[&[u8]],
    ) -> Vec<u8> {
        let mut wire = vec![0u8; kind.salt_len()];
        ctx.generate_nonce(kind, &mut wire, false);
        let mut cipher = Cipher::new(kind, key, &wire);
        for p in payloads {
            wire_record(&mut cipher, p, &mut wire);
        }
        wire
    }

    /// A client-role `SsFastStream` on one half of a 1 MiB duplex; returns
    /// the stream plus the raw peer end for injecting wire bytes.
    fn fast_client() -> (
        SsFastStream<tokio::io::DuplexStream>,
        tokio::io::DuplexStream,
    ) {
        let (c, s) = tokio::io::duplex(1 << 20);
        let kind = CipherKind::AES_128_GCM;
        let ctx_c = Context::new_shared(ServerType::Local);
        let addr = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());
        let mut salt = vec![0u8; kind.salt_len()];
        ctx_c.generate_nonce(kind, &mut salt, true);
        (SsFastStream::new(c, kind, KEY, &salt, ctx_c, &addr), s)
    }

    fn stream_pair() -> (
        SsFastStream<tokio::io::DuplexStream>,
        ProxyServerStream<tokio::io::DuplexStream>,
    ) {
        stream_pair_cap(1 << 20)
    }

    /// `stream_pair` with a bounded duplex capacity, so wire bytes
    /// backpressure the client exactly like a small kernel send buffer.
    fn stream_pair_cap(
        cap: usize,
    ) -> (
        SsFastStream<tokio::io::DuplexStream>,
        ProxyServerStream<tokio::io::DuplexStream>,
    ) {
        let (c, s) = tokio::io::duplex(cap);
        let kind = CipherKind::AES_128_GCM;
        let ctx_c = Context::new_shared(ServerType::Local);
        let ctx_s = Context::new_shared(ServerType::Server);
        let addr = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());
        let mut salt = vec![0u8; kind.salt_len()];
        ctx_c.generate_nonce(kind, &mut salt, true);
        let fast = SsFastStream::new(c, kind, KEY, &salt, ctx_c, &addr);
        let srv = ProxyServerStream::from_stream(ctx_s, s, kind, KEY);
        (fast, srv)
    }

    /// Client header‖payload coalesced write → server handshake yields the
    /// address, payload readable; server reply readable by the client.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn round_trip_header_and_payload() {
        let (mut cli, mut srv) = stream_pair();
        let server = tokio::spawn(async move {
            let addr = srv.handshake().await.unwrap();
            assert_eq!(
                addr,
                Address::SocketAddress("127.0.0.1:8080".parse().unwrap())
            );
            let mut got = Vec::new();
            srv.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"hello-ss");
            srv.write_all(b"pong").await.unwrap();
        });
        cli.write_all(b"hello-ss").await.unwrap();
        cli.shutdown().await.unwrap();
        let mut reply = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), cli.read_to_end(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, b"pong");
        server.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fragmented_record_reassembly() {
        let (c, s) = tokio::io::duplex(8);
        let kind = CipherKind::AES_128_GCM;
        let ctx_c = Context::new_shared(ServerType::Local);
        let ctx_s = Context::new_shared(ServerType::Server);
        let addr = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());
        let mut salt = vec![0u8; kind.salt_len()];
        ctx_c.generate_nonce(kind, &mut salt, true);
        let mut fast = SsFastStream::new(c, kind, KEY, &salt, ctx_c, &addr);
        let mut srv = ProxyServerStream::from_stream(ctx_s, s, kind, KEY);

        let server = tokio::spawn(async move {
            let addr = srv.handshake().await.unwrap();
            assert_eq!(
                addr,
                Address::SocketAddress("127.0.0.1:8080".parse().unwrap())
            );
            let mut got = Vec::new();
            srv.read_to_end(&mut got).await.unwrap();
            srv.write_all(b"fragmented-pong-payload").await.unwrap();
        });
        fast.write_all(b"frag").await.unwrap();
        fast.shutdown().await.unwrap();
        let mut reply = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), fast.read_to_end(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, b"fragmented-pong-payload");
        server.await.unwrap();
    }

    /// Regression: a poll_read that already filled the caller buf must
    /// return Ready even when the next record is still Pending upstream.
    /// A live keep-alive server holds the connection open after its
    /// response; returning Pending with data in buf strands it and
    /// deadlocks the relay (observed as `down=0` on real TCP).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn partial_data_returns_ready_not_pending() {
        let (mut cli, mut srv) = stream_pair();
        let server = tokio::spawn(async move {
            let _ = srv.handshake().await.unwrap();
            let mut got = vec![0u8; 4];
            srv.read_exact(&mut got).await.unwrap();
            srv.write_all(b"pong").await.unwrap();
            // Keep the connection OPEN — no more bytes will arrive.
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        cli.write_all(b"ping").await.unwrap();
        let mut reply = vec![0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), cli.read_exact(&mut reply))
            .await
            .expect("read hung: Pending returned with data in buf")
            .unwrap();
        assert_eq!(&reply, b"pong");
        server.abort();
    }

    /// 48 KiB in one direction: three records drain into a single large
    /// caller buffer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn multi_record_bulk() {
        let (mut cli, mut srv) = stream_pair();
        let payload = vec![0xABu8; 48 * 1024];
        let server = tokio::spawn(async move {
            let _ = srv.handshake().await.unwrap();
            let mut got = Vec::new();
            srv.read_to_end(&mut got).await.unwrap();
            got
        });
        cli.write_all(&payload).await.unwrap();
        cli.shutdown().await.unwrap();
        let got = server.await.unwrap();
        assert_eq!(got, payload);
    }

    // ─────── read-driven drain (write-then-read callers) ───────

    /// Production chain-handshake shape: `write_all` of a client greeting
    /// completes synchronously under wire backpressure, then the caller
    /// only ever reads the reply — no flush, no shutdown, no further
    /// writes. The peer answers only after the complete request arrives,
    /// so unless reads drive the drain, the ciphertext tail strands in
    /// `out_buf` and the handshake deadlocks (the relay-group/dialer
    /// `connect_over` P1).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn read_drives_drain_completes_handshake_under_backpressure() {
        // salt(16) ‖ len-rec(18) ‖ payload-rec(7+3+16) = 60 wire bytes
        // against a 9-byte pipe: the drain needs many wake cycles.
        let (mut cli, mut srv) = stream_pair_cap(9);
        let server = tokio::spawn(async move {
            let addr = srv.handshake().await.unwrap();
            assert_eq!(
                addr,
                Address::SocketAddress("127.0.0.1:8080".parse().unwrap())
            );
            let mut greeting = [0u8; 3];
            srv.read_exact(&mut greeting).await.unwrap();
            assert_eq!(&greeting, b"\x05\x01\x00");
            srv.write_all(b"\x05\x00").await.unwrap();
        });

        cli.write_all(b"\x05\x01\x00").await.unwrap();
        // From here on the write side is never driven again.
        let mut reply = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(5), cli.read_exact(&mut reply))
            .await
            .expect("handshake read hung: reads must drive the ciphertext drain")
            .unwrap();
        assert_eq!(&reply, b"\x05\x00");
        server.await.unwrap();
    }

    /// Production relay pre-write shape: a bulk prefix is written before
    /// the relay loop starts; with a bodyless request the upload side then
    /// idles and only downloads reads happen. The full batch must still
    /// reach the peer (the tcp.rs/http_proxy.rs pre-write P1).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn prewrite_then_read_only_delivers_full_batch() {
        let (mut cli, mut srv) = stream_pair_cap(64);
        let payload = vec![0xABu8; 4096];
        let server = tokio::spawn(async move {
            srv.handshake().await.unwrap();
            let mut got = vec![0u8; 4096];
            srv.read_exact(&mut got).await.unwrap();
            assert_eq!(got, vec![0xABu8; 4096]);
            srv.write_all(b"done").await.unwrap();
        });

        cli.write_all(&payload).await.unwrap();
        // No shutdown, no flush, no more writes — pure read waiting,
        // exactly what a GET-without-body upload side looks like.
        let mut reply = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), cli.read_exact(&mut reply))
            .await
            .expect("read-only wait hung: prewritten batch never fully drained")
            .unwrap();
        assert_eq!(&reply, b"done");
        server.await.unwrap();
    }

    /// Duplex wrapper counting write-side `Pending` registrations. Forwarding
    /// the caller's `Context` preserves the real single writable-slot behavior
    /// of `tokio::io::DuplexStream`, unlike the state-machine mocks below.
    struct ProbeDuplex {
        inner: tokio::io::DuplexStream,
        write_pends: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl AsyncRead for ProbeDuplex {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for ProbeDuplex {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let r = Pin::new(&mut self.inner).poll_write(cx, buf);
            if r.is_pending() {
                self.write_pends
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            r
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// Real split-task interleaving: the writer parks in `flush`, one read
    /// poll overwrites the duplex's only writable waiter, and that read task
    /// then stays alive without ever polling the codec again (the VMess
    /// terminator shape). Once the peer opens capacity, the parked writer
    /// must still resume and finish the drain.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn split_read_stall_rekeys_writable_slot_to_parked_writer() {
        let kind = CipherKind::AES_128_GCM;
        let ctx_c = Context::new_shared(ServerType::Local);
        let addr = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());
        let mut salt = vec![0u8; kind.salt_len()];
        ctx_c.generate_nonce(kind, &mut salt, true);
        let (client_io, mut peer) = tokio::io::duplex(24);
        let write_pends = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let stream = SsFastStream::new(
            ProbeDuplex {
                inner: client_io,
                write_pends: std::sync::Arc::clone(&write_pends),
            },
            kind,
            KEY,
            &salt,
            ctx_c,
            &addr,
        );
        let (mut rd, mut wr) = tokio::io::split(stream);
        let payload = vec![0xA5u8; 256];

        let (flush_tx, flush_rx) = tokio::sync::oneshot::channel();
        let writer = tokio::spawn(async move {
            wr.write_all(&payload).await.unwrap();
            wr.flush().await.unwrap();
            let _ = flush_tx.send(());
        });

        // One `Pending` belongs to the accepting write's opportunistic
        // drain, the second to the explicit flush. Reaching the second means
        // the writer task is parked inside the codec.
        tokio::time::timeout(Duration::from_secs(2), async {
            while write_pends.load(std::sync::atomic::Ordering::SeqCst) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("writer never parked in flush");

        // Task B polls the read half exactly once, then remains alive but
        // permanently silent toward the codec. Its drain attempt overwrites
        // the duplex writable waiter before it goes silent.
        let (polled_tx, polled_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let reader = tokio::spawn(async move {
            let mut scratch = [0u8; 1];
            {
                let mut read = Box::pin(rd.read(&mut scratch));
                assert!(
                    futures::poll!(&mut read).is_pending(),
                    "no inbound ciphertext: the probe read must park"
                );
            }
            let _ = polled_tx.send(());
            let _ = release_rx.await;
            drop(rd);
        });
        polled_rx.await.expect("read probe never polled");

        // Continuously open wire capacity. If the writable slot still belongs
        // to silent task B, the flush future never runs again.
        let drainer = tokio::spawn(async move {
            let mut buf = [0u8; 13];
            loop {
                if peer.read(&mut buf).await.unwrap() == 0 {
                    break;
                }
            }
        });

        tokio::time::timeout(Duration::from_secs(2), flush_rx)
            .await
            .expect("parked split writer stayed asleep after the wire became writable")
            .expect("flush completion signal");
        writer.await.expect("writer task");
        let _ = release_tx.send(());
        reader.await.expect("reader task");
        drainer.abort();
    }

    // ───────────────────────── server side ─────────────────────────

    use shadowsocks::config::ServerConfig;
    use shadowsocks::relay::tcprelay::proxy_stream::ProxyClientStream;

    fn server_cfg() -> ServerConfig {
        ServerConfig::new(("127.0.0.1", 8388), "bench-ss-pw", CipherKind::AES_128_GCM)
            .expect("server config")
    }

    /// `SsFastServerStream` (new) ↔ upstream `ProxyClientStream`: address
    /// survives the handshake, payload passes in both directions — the
    /// same round trip `round_trip_header_and_payload` proves in the
    /// other codec pairing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_round_trip_vs_upstream_client() {
        let (c, s) = tokio::io::duplex(1 << 20);
        let kind = CipherKind::AES_128_GCM;
        let ctx_c = Context::new_shared(ServerType::Local);
        let ctx_s = Context::new_shared(ServerType::Server);
        let cfg = server_cfg();
        let addr = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());

        let mut cli = ProxyClientStream::from_stream(ctx_c, c, &cfg, addr);
        let mut srv = SsFastServerStream::new(s, kind, cfg.key(), ctx_s);

        let server = tokio::spawn(async move {
            let addr = srv.handshake().await.unwrap();
            assert_eq!(
                addr,
                Address::SocketAddress("127.0.0.1:8080".parse().unwrap())
            );
            let mut got = Vec::new();
            srv.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"hello-ss");
            srv.write_all(b"pong").await.unwrap();
        });
        cli.write_all(b"hello-ss").await.unwrap();
        cli.shutdown().await.unwrap();
        let mut reply = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), cli.read_to_end(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, b"pong");
        server.await.unwrap();
    }

    /// `addr ‖ payload` sealed into ONE client record (the fast client's
    /// coalesced first write): `handshake()` must consume exactly the
    /// address and leave the payload readable.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_coalesced_header_payload_split() {
        let (mut cli, s) = {
            let (c, s) = tokio::io::duplex(1 << 20);
            let kind = CipherKind::AES_128_GCM;
            let ctx_c = Context::new_shared(ServerType::Local);
            let ctx_s = Context::new_shared(ServerType::Server);
            let addr = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());
            let mut salt = vec![0u8; kind.salt_len()];
            ctx_c.generate_nonce(kind, &mut salt, true);
            let cfg = server_cfg();
            (
                SsFastStream::new(c, kind, cfg.key(), &salt, ctx_c, &addr),
                SsFastServerStream::new(s, kind, cfg.key(), ctx_s),
            )
        };
        let mut srv = s;
        let server = tokio::spawn(async move {
            let addr = srv.handshake().await.unwrap();
            assert_eq!(
                addr,
                Address::SocketAddress("127.0.0.1:8080".parse().unwrap())
            );
            // The client coalesced addr‖payload into one record; the
            // payload part must still be readable post-handshake.
            let mut got = Vec::new();
            srv.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"coalesced-body");
        });
        cli.write_all(b"coalesced-body").await.unwrap();
        cli.shutdown().await.unwrap();
        server.await.unwrap();
    }

    /// The server's outbound salt must precede the first sealed record.
    /// With the lazy-salt design `out_buf` is empty until the first write,
    /// so assert it at wire level: the server's first write must begin
    /// with `salt_len` salt bytes that authenticate the records behind
    /// them (an upstream client would decode the same bytes).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_emits_salt_before_first_record() {
        let (mut c, s) = tokio::io::duplex(1 << 20);
        let kind = CipherKind::AES_128_GCM;
        let ctx_c = Context::new_shared(ServerType::Local);
        let ctx_s = Context::new_shared(ServerType::Server);
        let cfg = server_cfg();
        let addr = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());
        let mut srv = SsFastServerStream::new(s, kind, cfg.key(), ctx_s);

        // Drive the client end at wire level: salt ‖ addr record ‖ "q".
        let wire = client_wire(&ctx_c, kind, cfg.key(), &addr, &[b"q"]);
        c.write_all(&wire).await.unwrap();
        let got_addr = srv.handshake().await.unwrap();
        assert_eq!(got_addr, addr);

        srv.write_all(b"x").await.unwrap();
        srv.flush().await.unwrap();

        // Raw-read exactly `salt ‖ len-rec ‖ payload-rec` off the wire and
        // verify the leading bytes work as a salt for what follows.
        let salt_len = kind.salt_len();
        let tag = kind.tag_len();
        let mut raw = vec![0u8; salt_len + (2 + tag) + (1 + tag)];
        tokio::time::timeout(Duration::from_secs(5), c.read_exact(&mut raw))
            .await
            .unwrap()
            .unwrap();

        let mut dec = Cipher::new(kind, cfg.key(), &raw[..salt_len]);
        assert!(
            dec.decrypt_packet(&mut raw[salt_len..salt_len + 2 + tag]),
            "length record must authenticate under the leading salt bytes"
        );
        assert_eq!(
            u16::from_be_bytes([raw[salt_len], raw[salt_len + 1]]) as usize,
            1,
            "first record must carry the 1-byte payload"
        );
        let p0 = salt_len + 2 + tag;
        assert!(
            dec.decrypt_packet(&mut raw[p0..p0 + 1 + tag]),
            "payload record must authenticate"
        );
        assert_eq!(raw[p0], b'x');
    }

    /// Mirror of the client regression: server-side `poll_read` holding
    /// plaintext must return Ready even while the client keeps the
    /// connection open with no more bytes in flight.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_partial_data_returns_ready_not_pending() {
        let (c, s) = tokio::io::duplex(1 << 20);
        let kind = CipherKind::AES_128_GCM;
        let ctx_c = Context::new_shared(ServerType::Local);
        let ctx_s = Context::new_shared(ServerType::Server);
        let cfg = server_cfg();
        let addr = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());
        let mut cli = ProxyClientStream::from_stream(ctx_c, c, &cfg, addr);
        let mut srv = SsFastServerStream::new(s, kind, cfg.key(), ctx_s);

        let client = tokio::spawn(async move {
            cli.write_all(b"request").await.unwrap();
            // Keep the connection OPEN — no more bytes will arrive.
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let addr = srv.handshake().await.unwrap();
        let _ = addr;
        let mut got = vec![0u8; 7];
        tokio::time::timeout(Duration::from_secs(5), srv.read_exact(&mut got))
            .await
            .expect("read hung: Pending returned with data in buf")
            .unwrap();
        assert_eq!(&got, b"request");
        client.abort();
    }

    /// Every record fragmented through an 8-byte pipe, server side.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_fragmented_record_reassembly() {
        let (c, s) = tokio::io::duplex(8);
        let kind = CipherKind::AES_128_GCM;
        let ctx_c = Context::new_shared(ServerType::Local);
        let ctx_s = Context::new_shared(ServerType::Server);
        let cfg = server_cfg();
        let addr = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());
        let mut cli = ProxyClientStream::from_stream(ctx_c, c, &cfg, addr);
        let mut srv = SsFastServerStream::new(s, kind, cfg.key(), ctx_s);

        let server = tokio::spawn(async move {
            let addr = srv.handshake().await.unwrap();
            assert_eq!(
                addr,
                Address::SocketAddress("127.0.0.1:8080".parse().unwrap())
            );
            let mut got = Vec::new();
            srv.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"fragmented-request-payload");
            srv.write_all(b"fragmented-pong-payload").await.unwrap();
            // Synchronous acceptance: the pipe is narrower than the
            // sealed batch, so the tail is still in `out_buf` when
            // `write_all` returns. `shutdown` implies flush — the
            // drain hook the contract puts final delivery on.
            srv.shutdown().await.unwrap();
        });
        cli.write_all(b"fragmented-request-payload").await.unwrap();
        cli.shutdown().await.unwrap();
        let mut reply = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), cli.read_to_end(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, b"fragmented-pong-payload");
        server.await.unwrap();
    }

    /// A wrong key fails the AEAD tag check during handshake, surfacing
    /// as InvalidData — not a hang or a bogus address.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_wrong_key_fails_handshake() {
        let (c, s) = tokio::io::duplex(1 << 20);
        let kind = CipherKind::AES_128_GCM;
        let ctx_c = Context::new_shared(ServerType::Local);
        let ctx_s = Context::new_shared(ServerType::Server);
        let cfg = server_cfg();
        let addr = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());
        let mut cli = ProxyClientStream::from_stream(ctx_c, c, &cfg, addr);
        let wrong_key = b"bench-ss-pw-XXXX";
        let mut srv = SsFastServerStream::new(s, kind, wrong_key, ctx_s);

        cli.write_all(b"q").await.unwrap();
        let err = srv.handshake().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    /// A peer that closes before the salt produces a handshake error
    /// (clean EOF mid-salt or mid-record), never a hang.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_eof_before_salt_errors() {
        let (c, s) = tokio::io::duplex(64);
        let kind = CipherKind::AES_128_GCM;
        let ctx_s = Context::new_shared(ServerType::Server);
        let cfg = server_cfg();
        let mut srv = SsFastServerStream::new(s, kind, cfg.key(), ctx_s);
        drop(c); // close the client half immediately
        let err = srv.handshake().await.unwrap_err();
        assert!(matches!(
            err.kind(),
            io::ErrorKind::UnexpectedEof | io::ErrorKind::InvalidData
        ));
    }

    // ─────────────── review-fix regressions ───────────────

    /// Upstream emits len-0 records (its `poll_write_encrypted(&[])` seals
    /// one), so the fast decoder must skip them transparently instead of
    /// erroring `record length out of range`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn empty_record_tolerated() {
        let (c, s) = tokio::io::duplex(1 << 20);
        let kind = CipherKind::AES_128_GCM;
        let ctx_c = Context::new_shared(ServerType::Local);
        let ctx_s = Context::new_shared(ServerType::Server);
        let cfg = server_cfg();
        let addr = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());
        let mut cli = ProxyClientStream::from_stream(ctx_c, c, &cfg, addr.clone());
        let mut srv = SsFastServerStream::new(s, kind, cfg.key(), ctx_s);

        // The first empty write is upstream's header-deferral hook (emits
        // the addr record); the second seals a real len-0 record. `write`
        // (not `write_all`, which skips empty buffers entirely) and the
        // asserted `0` is the upstream "n = caller buf len" contract.
        assert_eq!(cli.write(&[]).await.unwrap(), 0);
        cli.write_all(b"before").await.unwrap();
        assert_eq!(cli.write(&[]).await.unwrap(), 0);
        cli.write_all(b"after").await.unwrap();
        cli.shutdown().await.unwrap();

        let got_addr = srv.handshake().await.unwrap();
        assert_eq!(got_addr, addr);
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), srv.read_to_end(&mut got))
            .await
            .expect("read hung")
            .expect("len-0 record must be tolerated, not InvalidData");
        assert_eq!(got, b"beforeafter");
    }

    /// A hard error behind already-decrypted plaintext must not swallow
    /// the data: the first `read` yields record1's plaintext and the
    /// parked `UnexpectedEof` surfaces on the *next* read — matching
    /// upstream, which produces at most one record per call so its errors
    /// always land on a clean caller buffer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn data_then_error() {
        let (mut cli, mut s) = fast_client();
        let kind = CipherKind::AES_128_GCM;
        let ctx_s = Context::new_shared(ServerType::Server);

        // salt ‖ record("record-one") ‖ len(100)‖tag ‖ only 10 of the
        // 100+tag payload bytes — then close: record2 truncates mid-body.
        let mut wire = vec![0u8; kind.salt_len()];
        ctx_s.generate_nonce(kind, &mut wire, false);
        let mut cipher = Cipher::new(kind, KEY, &wire);
        wire_record(&mut cipher, b"record-one", &mut wire);
        {
            let tag = kind.tag_len();
            let h0 = wire.len();
            wire.extend_from_slice(&100u16.to_be_bytes());
            wire.resize(h0 + 2 + tag, 0);
            cipher.encrypt_packet(&mut wire[h0..]);
            wire.extend_from_slice(b"0123456789");
        }
        s.write_all(&wire).await.unwrap();
        drop(s); // EOF right behind the truncated record

        let mut buf = vec![0u8; 64];
        let n = cli.read(&mut buf).await.unwrap();
        assert_eq!(
            &buf[..n],
            b"record-one",
            "first read must deliver record1's plaintext, not the error"
        );
        let err = cli.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    /// Server control operations are not part of the handshake-critical
    /// data path: before `handshake()`, `flush`/`shutdown` delegate to the
    /// inner stream just like upstream instead of failing with `Other`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_pre_handshake_flush_shutdown_delegate_to_inner() {
        let (mut c, s) = tokio::io::duplex(64);
        let kind = CipherKind::AES_128_GCM;
        let ctx_s = Context::new_shared(ServerType::Server);
        let cfg = server_cfg();
        let mut srv = SsFastServerStream::new(s, kind, cfg.key(), ctx_s);

        srv.flush().await.unwrap();
        srv.shutdown().await.unwrap();
        let mut one = [0u8; 1];
        assert_eq!(
            c.read(&mut one).await.unwrap(),
            0,
            "inner shutdown must reach the peer even before handshake"
        );
    }

    /// A bare flush/shutdown must send nothing on the wire: the outbound
    /// salt is injected lazily by the first `seal_record`, so a connection
    /// that never writes emits zero bytes — upstream's `poll_flush`/
    /// `poll_shutdown` go straight to the inner stream and likewise never
    /// drain the crypto buffer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn naked_salt_not_emitted() {
        let kind = CipherKind::AES_128_GCM;
        let cfg = server_cfg();

        // Client role: flush + shutdown before any write.
        {
            let (mut cli, mut s) = fast_client();
            cli.flush().await.unwrap();
            cli.shutdown().await.unwrap();
            let mut got = Vec::new();
            s.read_to_end(&mut got).await.unwrap();
            assert!(
                got.is_empty(),
                "naked client shutdown emitted {} bytes",
                got.len()
            );
        }

        // Server role: handshake first (the shutdown gate requires it),
        // then flush + shutdown without a write.
        {
            let (mut c, s) = tokio::io::duplex(1 << 20);
            let ctx_c = Context::new_shared(ServerType::Local);
            let ctx_s = Context::new_shared(ServerType::Server);
            let addr = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());
            let mut srv = SsFastServerStream::new(s, kind, cfg.key(), ctx_s);
            let wire = client_wire(&ctx_c, kind, cfg.key(), &addr, &[]);
            c.write_all(&wire).await.unwrap();
            srv.handshake().await.unwrap();
            srv.flush().await.unwrap();
            srv.shutdown().await.unwrap();
            let mut got = Vec::new();
            c.read_to_end(&mut got).await.unwrap();
            assert!(
                got.is_empty(),
                "naked server shutdown emitted {} bytes",
                got.len()
            );
        }
    }

    /// The address in its own record, not coalesced with payload (how a
    /// client that doesn't pack `addr ‖ first-payload` sends it):
    /// `handshake()` consumes exactly the address and the following
    /// payload records stay readable — for every address form.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn non_coalesced_addr_and_domain() {
        let kind = CipherKind::AES_128_GCM;
        let cfg = server_cfg();
        for (addr, payload) in [
            (
                Address::SocketAddress("127.0.0.1:8080".parse().unwrap()),
                &b"v4-body"[..],
            ),
            (
                Address::DomainNameAddress("example.com".to_string(), 443),
                &b"domain-body"[..],
            ),
            (
                Address::SocketAddress("[2001:db8::1]:443".parse().unwrap()),
                &b"v6-body"[..],
            ),
        ] {
            let (mut c, s) = tokio::io::duplex(1 << 20);
            let ctx_c = Context::new_shared(ServerType::Local);
            let ctx_s = Context::new_shared(ServerType::Server);
            let mut srv = SsFastServerStream::new(s, kind, cfg.key(), ctx_s);
            let wire = client_wire(&ctx_c, kind, cfg.key(), &addr, &[payload]);
            c.write_all(&wire).await.unwrap();
            c.shutdown().await.unwrap();
            let got_addr = srv.handshake().await.unwrap();
            assert_eq!(got_addr, addr);
            let mut got = Vec::new();
            srv.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, payload);
        }
    }

    /// Upstream #442 ordering: an *unauthenticated* salt must not enter
    /// the replay filter (an attacker spraying it would otherwise lock
    /// out the legitimate client that sends it with valid ciphertext),
    /// while a replayed salt on a fully-authenticated connection must be
    /// rejected. Three connections share one server context under
    /// `ReplayAttackPolicy::Reject`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn replay_check_deferred_until_authenticated() {
        use shadowsocks::config::ReplayAttackPolicy;

        let kind = CipherKind::AES_128_GCM;
        let cfg = server_cfg();
        let mut raw_ctx = Context::new(ServerType::Server);
        raw_ctx.set_replay_attack_policy(ReplayAttackPolicy::Reject);
        let ctx_s = SharedContext::new(raw_ctx);

        // One fixed salt reused across all three connections.
        let salt = vec![0xABu8; kind.salt_len()];
        let addr = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());
        let client_wire = |payload: &[u8]| {
            let mut wire = salt.clone();
            let mut cipher = Cipher::new(kind, cfg.key(), &wire);
            let mut hdr = BytesMut::with_capacity(addr.serialized_len());
            addr.write_to_buf(&mut hdr);
            wire_record(&mut cipher, &hdr, &mut wire);
            wire_record(&mut cipher, payload, &mut wire);
            wire
        };

        // Conn 1: same salt + undecryptable junk. The length record's tag
        // check fails, so the salt must NOT land in the filter — the
        // pre-fix ordering registered it at salt receipt and would poison
        // conn 2.
        {
            let (mut c, s) = tokio::io::duplex(1 << 20);
            let mut srv =
                SsFastServerStream::new(s, kind, cfg.key(), std::sync::Arc::clone(&ctx_s));
            let mut wire = salt.clone();
            wire.extend_from_slice(&[0x55u8; 64]);
            c.write_all(&wire).await.unwrap();
            drop(c);
            assert!(srv.handshake().await.is_err());
        }

        // Conn 2: same salt + valid ciphertext → ACCEPTED (the salt is
        // registered only now, after its first record authenticated).
        {
            let (mut c, s) = tokio::io::duplex(1 << 20);
            let mut srv =
                SsFastServerStream::new(s, kind, cfg.key(), std::sync::Arc::clone(&ctx_s));
            c.write_all(&client_wire(b"hi")).await.unwrap();
            drop(c);
            let got_addr = srv.handshake().await.unwrap();
            assert_eq!(got_addr, addr);
            let mut got = Vec::new();
            srv.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"hi");
        }

        // Conn 3: same salt + valid ciphertext again → REJECTED at the
        // deferred checkpoint, exactly where upstream rejects it.
        {
            let (mut c, s) = tokio::io::duplex(1 << 20);
            let mut srv =
                SsFastServerStream::new(s, kind, cfg.key(), std::sync::Arc::clone(&ctx_s));
            c.write_all(&client_wire(b"hi")).await.unwrap();
            drop(c);
            let err = srv.handshake().await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
    }

    /// One-byte reads spanning three records: the small-buf `carry` path
    /// must deliver every byte, in order, across record boundaries.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn one_byte_carry_reads() {
        let (mut cli, mut s) = fast_client();
        let kind = CipherKind::AES_128_GCM;
        let ctx_s = Context::new_shared(ServerType::Server);
        let wire = server_wire(&ctx_s, kind, KEY, &[b"aaa", b"bbbbb", b"cc"]);
        s.write_all(&wire).await.unwrap();
        drop(s);

        let mut got = Vec::new();
        let mut b = [0u8; 1];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(5), cli.read(&mut b))
                .await
                .expect("read hung")
                .expect("read failed");
            if n == 0 {
                break;
            }
            got.push(b[0]);
        }
        assert_eq!(got, b"aaabbbbbcc");
    }

    // ─────────── zero-copy payload reads (T-read-1..6) ───────────

    /// Read-side test inner: yields at most `quota` bytes per
    /// `poll_read` and, once the cursor position reaches `pend_at_pos`,
    /// injects one `Pending` — waking the task so the read resumes on
    /// the next poll. `calls` counts inner polls.
    struct FragIo {
        r: io::Cursor<Vec<u8>>,
        quota: usize,
        calls: usize,
        pend_at_pos: Option<u64>,
        interrupt_at_pos: Option<u64>,
    }

    impl FragIo {
        fn new(data: Vec<u8>, quota: usize) -> Self {
            Self {
                r: io::Cursor::new(data),
                quota,
                calls: 0,
                pend_at_pos: None,
                interrupt_at_pos: None,
            }
        }
    }

    impl AsyncRead for FragIo {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            this.calls += 1;
            if this
                .interrupt_at_pos
                .is_some_and(|p| this.r.position() >= p)
            {
                this.interrupt_at_pos = None;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "injected interrupt",
                )));
            }
            if this.pend_at_pos.is_some_and(|p| this.r.position() >= p) {
                this.pend_at_pos = None;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let mut sub = buf.take(this.quota);
            match Pin::new(&mut this.r).poll_read(cx, &mut sub) {
                Poll::Ready(Ok(())) => {
                    let n = sub.filled().len();
                    buf.advance(n);
                    Poll::Ready(Ok(()))
                }
                other => other,
            }
        }
    }

    impl AsyncWrite for FragIo {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().r).poll_write(cx, buf)
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().r).poll_flush(cx)
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().r).poll_shutdown(cx)
        }
    }

    /// Client-role `SsFastStream` over `FragIo`, for driving the decrypt
    /// path at wire level without a live peer.
    fn fast_client_frag(wire: Vec<u8>, quota: usize) -> SsFastStream<FragIo> {
        let kind = CipherKind::AES_128_GCM;
        let ctx_c = Context::new_shared(ServerType::Local);
        let addr = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());
        let mut salt = vec![0u8; kind.salt_len()];
        ctx_c.generate_nonce(kind, &mut salt, true);
        SsFastStream::new(FragIo::new(wire, quota), kind, KEY, &salt, ctx_c, &addr)
    }

    /// T-read-1: adaptive read-ahead pulls salt, length record, and a full
    /// `MAX_PAYLOAD` record in one inner read without spilling into `carry`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fast_path_reads_into_caller_buf() {
        let kind = CipherKind::AES_128_GCM;
        let ctx_s = Context::new_shared(ServerType::Server);
        let payload = vec![0x5Au8; MAX_PAYLOAD];
        let wire = server_wire(&ctx_s, kind, KEY, &[&payload]);
        let mut cli = fast_client_frag(wire, usize::MAX);

        let mut out = vec![0u8; 64 * 1024];
        let n = cli.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], &payload[..]);
        // One read pulls salt + length + payload; no second inner read once plaintext is ready.
        assert_eq!(cli.inner.calls, 1);
        assert!(cli.dec.carry.is_empty());
        assert_eq!(cli.dec.wire_buffered_len(), 0);
    }

    /// T-read-2: an injected `Pending` mid-salt, mid-length-record, or
    /// mid-payload preserves buffered ciphertext in `wire_buf` and delivers
    /// the complete plaintext in order once resumed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fast_path_pending_resumes_through_stage() {
        let kind = CipherKind::AES_128_GCM;
        let ctx_s = Context::new_shared(ServerType::Server);
        let payload = vec![0xABu8; 100];
        let wire = server_wire(&ctx_s, kind, KEY, &[&payload]);
        let payload_ct_pos = (kind.salt_len() + 2 + kind.tag_len()) as u64;

        for pend_at in [
            5u64,               // mid-salt
            payload_ct_pos - 4, // mid-length-record
            payload_ct_pos + 4, // mid-payload
        ] {
            let mut cli = fast_client_frag(wire.clone(), 7);
            cli.inner.pend_at_pos = Some(pend_at);
            let mut out = vec![0u8; 4096];
            let mut saw_pending = false;
            let mut buffered_at_pending = None;
            {
                let mut rb = ReadBuf::new(&mut out);
                std::future::poll_fn(|cx| {
                    let r = Pin::new(&mut cli).poll_read(cx, &mut rb);
                    if r.is_pending() {
                        saw_pending = true;
                        buffered_at_pending = Some(cli.dec.wire_buffered_len());
                    }
                    r
                })
                .await
                .unwrap();
                assert_eq!(rb.filled(), &payload[..]);
            }
            assert!(saw_pending, "injected Pending at {pend_at} never fired");
            assert!(
                buffered_at_pending.unwrap() > 0,
                "partial wire bytes must stay buffered across Pending at {pend_at}"
            );
            assert_eq!(cli.dec.wire_buffered_len(), 0);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spare_under_need_falls_back_to_stage() {
        let kind = CipherKind::AES_128_GCM;
        let ctx_s = Context::new_shared(ServerType::Server);
        let payload = vec![0x77u8; 64];

        {
            let wire = server_wire(&ctx_s, kind, KEY, &[&payload]);
            let mut cli = fast_client_frag(wire, usize::MAX);
            let mut out = vec![0u8; 64];
            let n = cli.read(&mut out).await.unwrap();
            assert_eq!(&out[..n], &payload[..]);
            assert!(cli.dec.carry.is_empty());
        }

        {
            let wire = server_wire(&ctx_s, kind, KEY, &[&payload]);
            let mut cli = fast_client_frag(wire, usize::MAX);
            let mut small = vec![0u8; 59];
            let n = cli.read(&mut small).await.unwrap();
            assert_eq!(n, 59);
            assert_eq!(cli.dec.carry.len(), 5);
            let mut rest = vec![0u8; 64];
            let m = cli.read(&mut rest).await.unwrap();
            assert_eq!(&rest[..m], &payload[59..]);
            assert!(cli.dec.carry.is_empty());
            small.extend_from_slice(&rest[..m]);
            assert_eq!(small, payload);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn eof_mid_payload_rescues_then_errors() {
        let kind = CipherKind::AES_128_GCM;
        let ctx_s = Context::new_shared(ServerType::Server);

        let mut wire = vec![0u8; kind.salt_len()];
        ctx_s.generate_nonce(kind, &mut wire, false);
        let mut cipher = Cipher::new(kind, KEY, &wire);
        wire_record(&mut cipher, b"ok------", &mut wire);
        {
            // Length record promising 100 bytes, then only 10 of the
            // payload record's ciphertext — cursor ends mid-record.
            let tag = kind.tag_len();
            let h0 = wire.len();
            wire.extend_from_slice(&100u16.to_be_bytes());
            wire.resize(h0 + 2 + tag, 0);
            cipher.encrypt_packet(&mut wire[h0..]);
            wire.extend_from_slice(&[0x33u8; 10]);
        }
        let mut cli = fast_client_frag(wire, usize::MAX);

        let mut out = vec![0u8; 4096];
        let n = cli.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], b"ok------");
        assert_eq!(
            cli.dec.wire_buffered_len(),
            10,
            "partial ciphertext must remain buffered until the error surfaces"
        );
        let err = cli.read(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    /// T-read-5: a small-buf read spills plaintext into `carry`; once it
    /// drains, the next big-buf read resumes normal record decryption in order.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn carry_then_fast_path_alternation() {
        let kind = CipherKind::AES_128_GCM;
        let ctx_s = Context::new_shared(ServerType::Server);
        let p1 = vec![b'a'; 100];
        let p2 = vec![b'b'; 200];
        let wire = server_wire(&ctx_s, kind, KEY, &[&p1, &p2]);
        let mut cli = fast_client_frag(wire, usize::MAX);

        let mut small = [0u8; 30];
        let n = cli.read(&mut small).await.unwrap();
        assert_eq!(n, 30);
        assert_eq!(cli.dec.carry.len(), 70);

        let mut big = vec![0u8; 4096];
        let m = cli.read(&mut big).await.unwrap();
        assert_eq!(m, 70 + 200);
        assert_eq!(&big[..70], &p1[30..]);
        assert_eq!(&big[70..m], &p2[..]);
        assert!(cli.dec.carry.is_empty());
        assert_eq!(cli.dec.wire_buffered_len(), 0);
    }

    /// T-read-6: `Pending` mid-record while plaintext already sits in the
    /// caller buffer returns `Ready(Ok)` and keeps the partial ciphertext
    /// buffered in `wire_buf` for the next poll.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pending_mid_fast_read_keeps_ready_with_data() {
        let kind = CipherKind::AES_128_GCM;
        let ctx_s = Context::new_shared(ServerType::Server);
        let p1 = vec![0x11u8; 100];
        let p2 = vec![0x22u8; 50];
        let wire = server_wire(&ctx_s, kind, KEY, &[&p1, &p2]);

        let p2_ct_pos = (kind.salt_len()
            + (2 + kind.tag_len())
            + (100 + kind.tag_len())
            + (2 + kind.tag_len())) as u64;
        let mut cli = fast_client_frag(wire, 7);
        cli.inner.pend_at_pos = Some(p2_ct_pos + 3);

        let mut out = vec![0u8; 8192];
        let mut bad_pending = false;
        {
            let mut rb = ReadBuf::new(&mut out);
            std::future::poll_fn(|cx| {
                let r = Pin::new(&mut cli).poll_read(cx, &mut rb);
                if r.is_pending() && !rb.filled().is_empty() {
                    bad_pending = true;
                }
                r
            })
            .await
            .unwrap();
            assert!(!bad_pending, "Pending returned with plaintext in buf");
            assert_eq!(rb.filled(), &p1[..], "first record delivered in full");
        }

        let mut saw_pending_p2 = false;
        {
            let mut rb = ReadBuf::new(&mut out[100..]);
            std::future::poll_fn(|cx| {
                let r = Pin::new(&mut cli).poll_read(cx, &mut rb);
                if r.is_pending() {
                    saw_pending_p2 = true;
                }
                r
            })
            .await
            .unwrap();
            assert_eq!(rb.filled(), &p2[..]);
        }
        assert!(
            saw_pending_p2,
            "injected Pending inside record 2 never fired"
        );
        assert_eq!(cli.dec.wire_buffered_len(), 0);
    }

    /// Regression: `poll_read` may be re-entered with a `ReadBuf` that
    /// already contains plaintext from earlier in the caller's
    /// `read_exact`. Those bytes are not output of *this* poll: when the
    /// next record is only partly on the wire and produces nothing new,
    /// the codec must pend instead of returning a zero-progress `Ready`
    /// (which `read_exact` interprets as EOF). Cover both assembly
    /// points — inside the length record and inside the payload record.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn prefilled_readbuf_waits_for_incomplete_next_record() {
        let kind = CipherKind::AES_128_GCM;
        let ctx_s = Context::new_shared(ServerType::Server);
        let wire = server_wire(&ctx_s, kind, KEY, &[b"ab", b"cd"]);
        let tag_len = kind.tag_len();
        let first_record_wire_len = (2 + tag_len) + (2 + tag_len);
        let second_len_pos = kind.salt_len() + first_record_wire_len;
        let second_payload_pos = second_len_pos + 2 + tag_len;

        for cut in [
            second_len_pos + 1,     // one byte of the second length record
            second_payload_pos + 3, // three bytes of the second payload record
        ] {
            let (mut cli, mut s) = fast_client();
            s.write_all(&wire[..cut]).await.unwrap();

            let mut out = [0u8; 16];
            let mut rb = ReadBuf::new(&mut out);
            let waker = futures::task::noop_waker();
            let mut cx = std::task::Context::from_waker(&waker);

            let first = Pin::new(&mut cli).poll_read(&mut cx, &mut rb);
            assert!(
                matches!(first, Poll::Ready(Ok(()))),
                "cut {cut}: first poll must deliver the complete first record"
            );
            assert_eq!(rb.filled(), b"ab");

            let second = Pin::new(&mut cli).poll_read(&mut cx, &mut rb);
            assert!(
                second.is_pending(),
                "cut {cut}: re-entered poll produced no new bytes and must pend"
            );
            drop(s);
        }
    }

    /// End-to-end form of the same state-machine bug through tokio's
    /// `read_exact`: two 2-byte plaintext fragments arrive in separate
    /// AEAD records, with the second record initially truncated. The
    /// first `read_exact` poll fills 2 bytes, re-enters the codec with
    /// that prefilled `ReadBuf`, and must park on the incomplete second
    /// record until the rest of the wire bytes arrive.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn read_exact_cross_record_fragment_waits_for_wire() {
        let kind = CipherKind::AES_128_GCM;
        let ctx_s = Context::new_shared(ServerType::Server);
        let wire = server_wire(&ctx_s, kind, KEY, &[b"ab", b"cd"]);
        let tag_len = kind.tag_len();
        let first_record_wire_len = (2 + tag_len) + (2 + tag_len);
        let cut = kind.salt_len() + first_record_wire_len + (2 + tag_len) + 3;

        let (mut cli, mut s) = fast_client();
        s.write_all(&wire[..cut]).await.unwrap();

        let mut out = [0u8; 4];
        {
            let mut read_exact = Box::pin(cli.read_exact(&mut out));
            let waker = futures::task::noop_waker();
            let mut cx = std::task::Context::from_waker(&waker);
            let first = std::future::Future::poll(read_exact.as_mut(), &mut cx);
            assert!(
                first.is_pending(),
                "read_exact reported {first:?} instead of waiting for the incomplete record"
            );

            s.write_all(&wire[cut..]).await.unwrap();
            let second = std::future::Future::poll(read_exact.as_mut(), &mut cx);
            assert!(
                matches!(second, Poll::Ready(Ok(4))),
                "read_exact must complete after the rest of the record arrives: {second:?}"
            );
        }
        assert_eq!(&out, b"abcd");
    }

    /// A retriable `Interrupted` error mid-payload must preserve the ciphertext
    /// already buffered in `wire_buf` without poisoning the stream.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn interrupted_direct_payload_read_resumes_from_rescued_ciphertext() {
        let kind = CipherKind::AES_128_GCM;
        let ctx_s = Context::new_shared(ServerType::Server);
        let first = vec![0x5Cu8; 100];
        let second = vec![0x6Du8; kind.tag_len()];
        let wire = server_wire(&ctx_s, kind, KEY, &[&first, &second]);
        let mut payload = first.clone();
        payload.extend_from_slice(&second);
        let payload_ct_pos = (kind.salt_len() + 2 + kind.tag_len()) as u64;

        let mut cli = fast_client_frag(wire, 7);
        cli.inner.interrupt_at_pos = Some(payload_ct_pos + 4);

        let mut out = vec![0u8; 100 + kind.tag_len()];
        cli.read_exact(&mut out)
            .await
            .expect("Interrupted must not drop partial payload ciphertext");
        assert_eq!(out, payload);
        assert_eq!(cli.dec.wire_buffered_len(), 0);
    }

    /// Before any inbound salt byte, FIN is a truncated handshake, not a
    /// clean end of stream — upstream `poll_read_salt` reports
    /// `UnexpectedEof` even when zero salt bytes were read.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn eof_before_salt_is_unexpected_eof() {
        let mut cli = fast_client_frag(Vec::new(), usize::MAX);
        let mut out = [0u8; 1];
        let err = cli
            .read(&mut out)
            .await
            .expect_err("zero-byte FIN before the salt must not be clean EOF");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    /// A peer streaming back-to-back len-0 records must not spin one
    /// `poll_read` forever: after `DECRYPT_BUDGET_PER_POLL` records the
    /// call yields (self-wake → `Pending`, since no plaintext exists
    /// yet), the flood resumes on the next poll, and real payload
    /// behind it arrives intact.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn empty_record_budget_yields() {
        let kind = CipherKind::AES_128_GCM;
        let ctx_s = Context::new_shared(ServerType::Server);
        // Budget + 36 len-0 records ahead of a real payload — more than
        // one poll's budget available in a single burst.
        let mut payloads: Vec<&[u8]> = vec![&[]; DECRYPT_BUDGET_PER_POLL + 36];
        payloads.push(&b"tail"[..]);
        let wire = server_wire(&ctx_s, kind, KEY, &payloads);
        let mut cli = fast_client_frag(wire, usize::MAX);

        let mut out = vec![0u8; 8192];
        let mut polls = 0usize;
        let mut unread_at_yield = None;
        let mut rb = ReadBuf::new(&mut out);
        std::future::poll_fn(|cx| {
            polls += 1;
            let r = Pin::new(&mut cli).poll_read(cx, &mut rb);
            if r.is_pending() && unread_at_yield.is_none() {
                unread_at_yield = Some(cli.dec.wire_buffered_len());
            }
            r
        })
        .await
        .unwrap();

        // Read-ahead pulled the whole flood into `wire_buf`, and the first poll
        // stopped after `DECRYPT_BUDGET_PER_POLL` len-0 records, leaving the
        // remaining 36 len-0 records plus the 4-byte tail record unread.
        let rec_wire = 2 + 2 * kind.tag_len();
        let tail_wire = 2 + kind.tag_len() + 4 + kind.tag_len();
        assert_eq!(
            unread_at_yield,
            Some(36 * rec_wire + tail_wire),
            "first poll must yield at the record budget"
        );
        assert_eq!(polls, 2);
        assert_eq!(rb.filled(), b"tail");
    }

    /// Multi-record bulk traffic widens `wire_buf` from `SS_INITIAL_READ_AHEAD`
    /// to `SS_BULK_READ_AHEAD`, decrypts 4 buffered records per 64 KiB read
    /// without spilling into `carry`, and never issues redundant inner polls.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wire_buf_widens_to_bulk_read_ahead() {
        let kind = CipherKind::AES_128_GCM;
        let ctx_s = Context::new_shared(ServerType::Server);
        let chunks: Vec<Vec<u8>> = (0u8..6)
            .map(|i| vec![0x30u8.wrapping_add(i); MAX_PAYLOAD])
            .collect();
        let refs: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
        let wire = server_wire(&ctx_s, kind, KEY, &refs);
        let mut cli = fast_client_frag(wire, usize::MAX);
        assert_eq!(cli.dec.wire_buf.capacity(), 0);

        let mut got = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = cli.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            assert!(
                cli.dec.carry.is_empty(),
                "64 KiB bulk reads must not spill into carry"
            );
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, chunks.concat());
        assert_eq!(cli.dec.wire_buf.len(), SS_BULK_READ_AHEAD);
        // 18 KiB initial + 68 KiB widened (records 2..5) + 68 KiB (record 6) + EOF.
        assert_eq!(cli.inner.calls, 4);
    }

    // ─────────────── write-side seal ───────────────

    /// Write-side test inner: accepts at most `max_chunk` bytes per
    /// `poll_write` and injects one `Pending` once `pend_at_total` bytes
    /// have been accepted. The wake keeps the mock inside tokio's
    /// `Pending` contract even though the tests poll it manually.
    struct LimitedWriter {
        sink: Vec<u8>,
        max_chunk: usize,
        total: usize,
        pend_at_total: Option<usize>,
    }

    impl AsyncWrite for LimitedWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if this.pend_at_total.is_some_and(|p| this.total >= p) {
                this.pend_at_total = None;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let n = this.max_chunk.min(buf.len());
            this.sink.extend_from_slice(&buf[..n]);
            this.total += n;
            Poll::Ready(Ok(n))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Upstream compatibility detail: the first empty write is the
    /// server-first-protocol hook and emits just the deferred header;
    /// once established, an explicit empty write still seals a len-0
    /// record (and consumes its nonce), even though the production
    /// adapter suppresses such writes higher up.
    #[test]
    fn empty_write_after_header_seals_len0_record() {
        let kind = CipherKind::AES_128_GCM;
        let key = vec![0x11u8; kind.key_len()];
        let salt = vec![0x22u8; kind.salt_len()];
        let mut enc = test_enc(kind, &key, &salt);
        enc.pending_header = Some(Bytes::from_static(b"hdr"));
        let mut writer = LimitedWriter {
            sink: Vec::new(),
            max_chunk: usize::MAX,
            total: 0,
            pend_at_total: None,
        };
        let waker = futures::task::noop_waker();
        let mut cx = std::task::Context::from_waker(&waker);

        for round in 0..2 {
            let r = poll_encrypt(&mut enc, &mut writer, None, &mut cx, &[]);
            assert!(
                matches!(r, Poll::Ready(Ok(0))),
                "empty write round {round} must complete: {r:?}"
            );
        }
        assert_eq!(
            decode_wire(kind, &key, &writer.sink),
            vec![b"hdr".to_vec(), Vec::new()],
            "second empty write must produce one len-0 record"
        );
    }

    /// Write-side test inner with a hard byte budget: accepts at most
    /// `max_chunk` bytes per `poll_write` and, once `budget` is exhausted,
    /// pends (self-waking) until the test refills it — a socket whose
    /// kernel buffer drains in test-controlled steps.
    struct GatedWriter {
        sink: Vec<u8>,
        max_chunk: usize,
        budget: usize,
    }

    impl AsyncWrite for GatedWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if this.budget == 0 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let n = this.max_chunk.min(buf.len()).min(this.budget);
            this.sink.extend_from_slice(&buf[..n]);
            this.budget -= n;
            Poll::Ready(Ok(n))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Contract: `poll_write` accepts synchronously — input is sealed and
    /// its exact count reported in the same poll even when the wire flush
    /// cannot complete. The caller therefore never has to re-present
    /// accepted bytes, so the tokio-legal cancel-and-retry-different-bytes
    /// shape cannot corrupt the stream: a pending retry consumed nothing,
    /// and the replacement input seals behind the original batch, in
    /// order.
    #[test]
    fn sync_accept_then_cancel_retry_with_different_bytes() {
        let kind = CipherKind::AES_128_GCM;
        let key = vec![0x11u8; kind.key_len()];
        let salt = vec![0x22u8; kind.salt_len()];
        let mut enc = test_enc(kind, &key, &salt);
        let mut writer = GatedWriter {
            sink: Vec::new(),
            max_chunk: 11,
            budget: 11,
        };
        let input1 = vec![0xA5u8; 100];
        let waker = futures::task::noop_waker();
        let mut cx = std::task::Context::from_waker(&waker);

        // The wire takes only 11 bytes before stalling, yet the batch is
        // accepted whole: the report must be the input's own length.
        let first = poll_encrypt(&mut enc, &mut writer, None, &mut cx, &input1);
        assert!(
            matches!(first, Poll::Ready(Ok(100))),
            "backpressured first write must still accept synchronously: {first:?}"
        );
        let sink_len_after_first = writer.sink.len();
        assert!(
            sink_len_after_first < kind.salt_len() + 100,
            "test writer must have stalled mid-flush"
        );

        // While the backlog is still stuck, a second write pends. tokio
        // permits cancelling it there; nothing of it may be consumed.
        let input2 = [0x55u8; 10];
        let pended = poll_encrypt(&mut enc, &mut writer, None, &mut cx, &input2);
        assert!(
            pended.is_pending(),
            "admission must pend while the backlog cannot drain: {pended:?}"
        );
        assert_eq!(
            writer.sink.len(),
            sink_len_after_first,
            "a pending write consumed bytes"
        );

        // The legal cancellation shape: the caller abandons `input2` and
        // retries with entirely different bytes once the wire unblocks.
        let input2b = [0x77u8; 6];
        writer.budget = 1 << 20;
        let retried = poll_encrypt(&mut enc, &mut writer, None, &mut cx, &input2b);
        assert!(
            matches!(retried, Poll::Ready(Ok(6))),
            "retried write must report exactly its own input: {retried:?}"
        );

        // The wire must decode input1 followed by input2b — the aborted
        // input2 nowhere, the retried bytes exactly once, in order.
        let mut want = input1.clone();
        want.extend_from_slice(&input2b);
        assert_eq!(decode_wire(kind, &key, &writer.sink).concat(), want);
    }

    /// Contract: an explicit empty write seals its len-0 record and
    /// reports `Ok(0)` in the same poll even under backpressure — it never
    /// parks state across polls. A following non-empty `write_all` must
    /// therefore never see the `Ok(0)` that tokio reports as `WriteZero`.
    #[test]
    fn empty_write_never_pends_and_next_write_never_write_zero() {
        let kind = CipherKind::AES_128_GCM;
        let key = vec![0x11u8; kind.key_len()];
        let salt = vec![0x22u8; kind.salt_len()];
        let mut enc = test_enc(kind, &key, &salt);
        // salt(16) ‖ len-rec(18) ‖ empty-payload-rec(16) = 50 wire bytes,
        // budget 11 → the flush stalls mid-record.
        let mut writer = GatedWriter {
            sink: Vec::new(),
            max_chunk: 11,
            budget: 11,
        };
        let waker = futures::task::noop_waker();
        let mut cx = std::task::Context::from_waker(&waker);

        let empty = poll_encrypt(&mut enc, &mut writer, None, &mut cx, &[]);
        assert!(
            matches!(empty, Poll::Ready(Ok(0))),
            "empty write must complete synchronously even mid-flush: {empty:?}"
        );

        // `write_all`'s exact polling shape: non-empty input after the
        // cancelled-era empty write must yield its own count, never 0.
        let payload = [0x42u8; 7];
        writer.budget = 1 << 20;
        let written = poll_encrypt(&mut enc, &mut writer, None, &mut cx, &payload);
        assert!(
            matches!(written, Poll::Ready(Ok(7))),
            "non-empty write after an empty record must not write-zero: {written:?}"
        );
        assert_eq!(
            decode_wire(kind, &key, &writer.sink),
            vec![Vec::new(), payload.to_vec()],
            "wire must carry the len-0 record then the payload"
        );
    }

    /// Contract: cancel safety in tokio's exact sense — a `poll_write`
    /// that returns `Pending` has consumed nothing, so retrying the write
    /// later with a shorter, longer, or different slice is always clean.
    /// Covers the normal same-bytes retry too: since acceptance is
    /// synchronous, there is no resend state to confuse.
    #[test]
    fn pending_admission_consumes_nothing_retry_is_clean() {
        let kind = CipherKind::AES_128_GCM;
        let key = vec![0x11u8; kind.key_len()];
        let salt = vec![0x22u8; kind.salt_len()];
        let input1 = vec![0xA5u8; 40];
        let waker = futures::task::noop_waker();
        let mut cx = std::task::Context::from_waker(&waker);

        // Three legal retry shapes after cancellation: same length,
        // longer, shorter — each must report exactly its own length and
        // land exactly once. Independent iterations, because draining the
        // gate fully leaves no backlog for a following round.
        for retry in [vec![0x55u8; 40], vec![0x66u8; 60], vec![0x77u8; 5]] {
            let mut enc = test_enc(kind, &key, &salt);
            let mut writer = GatedWriter {
                sink: Vec::new(),
                max_chunk: 8,
                budget: 8,
            };
            assert!(matches!(
                poll_encrypt(&mut enc, &mut writer, None, &mut cx, &input1),
                Poll::Ready(Ok(40))
            ));
            assert_eq!(
                writer.sink.len(),
                8,
                "test writer must stall the first batch mid-flush"
            );

            let stuck = poll_encrypt(&mut enc, &mut writer, None, &mut cx, &retry);
            assert!(
                stuck.is_pending(),
                "len {}: admission must pend while the wire is blocked",
                retry.len()
            );

            writer.budget = 1 << 20;
            let retried = poll_encrypt(&mut enc, &mut writer, None, &mut cx, &retry);
            assert!(
                matches!(retried, Poll::Ready(Ok(n)) if n == retry.len()),
                "len {}: retry must report its own length: {retried:?}",
                retry.len()
            );

            let mut want = input1.clone();
            want.extend_from_slice(&retry);
            assert_eq!(decode_wire(kind, &key, &writer.sink).concat(), want);
        }
    }

    /// Write-gated, read-idle inner for handoff tests: the write side
    /// accepts at most `budget` bytes (test-refilled) in `max_chunk`
    /// pieces, the read side pends forever — isolating the drain drive
    /// from any decrypt progress.
    struct GatedReadIdle {
        sink: Vec<u8>,
        max_chunk: usize,
        budget: usize,
        write_error: Option<io::ErrorKind>,
        write_waker: Option<Waker>,
    }

    impl AsyncRead for GatedReadIdle {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for GatedReadIdle {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if let Some(kind) = this.write_error {
                return Poll::Ready(Err(io::Error::new(kind, "gated write error")));
            }
            if this.budget == 0 {
                this.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let n = this.max_chunk.min(buf.len()).min(this.budget);
            this.sink.extend_from_slice(&buf[..n]);
            this.budget -= n;
            Poll::Ready(Ok(n))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// A waker counting its own fires — stands in for a second task in
    /// the split-across-tasks interleavings (vmess/mux layering splits
    /// the chained stream with `tokio::io::split`).
    struct CountWake(std::sync::atomic::AtomicUsize);

    impl std::task::Wake for CountWake {
        fn wake(self: std::sync::Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        fn wake_by_ref(self: &std::sync::Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    fn counting_cx() -> (std::sync::Arc<CountWake>, Waker) {
        let count = std::sync::Arc::new(CountWake(std::sync::atomic::AtomicUsize::new(0)));
        let waker = Waker::from(std::sync::Arc::clone(&count));
        (count, waker)
    }

    /// Split-task fan-out: a read-driven drain must not actively wake the
    /// writer merely because it pended. The waker the read poll leaves in the
    /// inner writable slot must instead reach both halves when the transport
    /// later fires it. Drain completion remains a terminal handoff because a
    /// synchronous completion need not produce any later readiness event.
    #[test]
    fn read_drain_registers_fanout_and_completion_releases_writer() {
        let kind = CipherKind::AES_128_GCM;
        let key = vec![0x11u8; kind.key_len()];
        let salt = vec![0x22u8; kind.salt_len()];
        let ctx_c = Context::new_shared(ServerType::Local);
        let addr = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());
        let inner = GatedReadIdle {
            sink: Vec::new(),
            max_chunk: 11,
            budget: 11,
            write_error: None,
            write_waker: None,
        };
        let mut stream = SsFastStream::new(inner, kind, &key, &salt, ctx_c, &addr);
        let input1 = vec![0xA5u8; 100];
        let input2 = [0x77u8; 6];

        let (count_a, waker_a) = counting_cx();
        let mut cx_a = std::task::Context::from_waker(&waker_a);
        let (count_b, waker_b) = counting_cx();
        let mut cx_b = std::task::Context::from_waker(&waker_b);

        // Task A: first batch accepted synchronously, wire stalls at 11.
        let first = Pin::new(&mut stream).poll_write(&mut cx_a, &input1);
        assert!(matches!(first, Poll::Ready(Ok(100))), "{first:?}");
        assert_eq!(stream.inner.sink.len(), 11);

        // Task A: second write parks in admission.
        let pended = Pin::new(&mut stream).poll_write(&mut cx_a, &input2);
        assert!(pended.is_pending(), "{pended:?}");
        assert!(stream.enc.parked_write_waker.is_some());

        // Task B makes a partial drain and then pends. That pending attempt
        // must register fan-out, not actively wake either task.
        stream.inner.budget += 20;
        let mut scratch = [0u8; 64];
        {
            let mut rb = ReadBuf::new(&mut scratch);
            let r = Pin::new(&mut stream).poll_read(&mut cx_b, &mut rb);
            assert!(r.is_pending(), "no inbound ciphertext: {r:?}");
        }
        assert_eq!(stream.inner.sink.len(), 31);
        assert_eq!(
            count_a.0.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a pending read drain must not actively wake the writer"
        );
        assert_eq!(
            count_b.0.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a pending read drain must not self-wake the reader"
        );
        assert!(stream.enc.parked_write_waker.is_some());

        // The registration left in the writable slot is the event-driven
        // handoff: firing it reaches both the silent writer and the reader.
        let registered = stream
            .inner
            .write_waker
            .clone()
            .expect("blocked read drain must register a writable waker");
        registered.wake_by_ref();
        assert_eq!(
            count_a.0.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "writable registration must reach the parked writer"
        );
        assert_eq!(
            count_b.0.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "writable registration must also reach the reader"
        );

        // Simulate A running after that notification: still no capacity, so
        // admission pends and re-parks without counting as a handoff wake.
        let repoll = Pin::new(&mut stream).poll_write(&mut cx_a, &input2);
        assert!(repoll.is_pending(), "{repoll:?}");
        assert!(stream.enc.parked_write_waker.is_some());

        count_a.0.store(0, std::sync::atomic::Ordering::SeqCst);
        count_b.0.store(0, std::sync::atomic::Ordering::SeqCst);

        // A synchronous completion inside B's read poll generates no future
        // readiness event, so completion remains the terminal writer handoff.
        stream.inner.budget += 1 << 20;
        {
            let mut rb = ReadBuf::new(&mut scratch);
            let r = Pin::new(&mut stream).poll_read(&mut cx_b, &mut rb);
            assert!(r.is_pending(), "no inbound ciphertext: {r:?}");
        }
        assert_eq!(
            count_a.0.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "drain completion in a read must wake the parked write task"
        );
        assert_eq!(
            count_b.0.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the completing reader runs already — no read-side self-wake"
        );
        assert!(stream.enc.parked_write_waker.is_none());

        // Task A re-polls: admission proceeds, the batch seals behind the
        // drained one, and the wire decodes in order.
        let retried = Pin::new(&mut stream).poll_write(&mut cx_a, &input2);
        assert!(matches!(retried, Poll::Ready(Ok(6))), "{retried:?}");
        let mut hdr = BytesMut::new();
        addr.write_to_buf(&mut hdr);
        let mut want = hdr.to_vec();
        want.extend_from_slice(&input1);
        want.extend_from_slice(&input2);
        assert_eq!(
            decode_wire(kind, &key, &stream.inner.sink).concat(),
            want,
            "wire must carry input1 then input2 behind the header, exactly once"
        );
    }

    /// A hard drain error is terminal information the parked writer cannot
    /// observe by itself when the read poll supplied the last registration.
    #[test]
    fn read_drain_error_releases_parked_writer_once() {
        let kind = CipherKind::AES_128_GCM;
        let key = vec![0x11u8; kind.key_len()];
        let salt = vec![0x22u8; kind.salt_len()];
        let ctx_c = Context::new_shared(ServerType::Local);
        let addr = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());
        let inner = GatedReadIdle {
            sink: Vec::new(),
            max_chunk: 11,
            budget: 11,
            write_error: None,
            write_waker: None,
        };
        let mut stream = SsFastStream::new(inner, kind, &key, &salt, ctx_c, &addr);
        let input1 = vec![0xA5u8; 100];
        let input2 = [0x77u8; 6];

        let (count_a, waker_a) = counting_cx();
        let mut cx_a = std::task::Context::from_waker(&waker_a);
        let (count_b, waker_b) = counting_cx();
        let mut cx_b = std::task::Context::from_waker(&waker_b);

        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx_a, &input1),
            Poll::Ready(Ok(100))
        ));
        assert!(Pin::new(&mut stream)
            .poll_write(&mut cx_a, &input2)
            .is_pending());
        stream.inner.write_error = Some(io::ErrorKind::BrokenPipe);

        let mut scratch = [0u8; 64];
        let mut rb = ReadBuf::new(&mut scratch);
        let r = Pin::new(&mut stream).poll_read(&mut cx_b, &mut rb);
        assert!(
            r.is_pending(),
            "drain errors do not fail reads directly: {r:?}"
        );
        assert_eq!(
            count_a.0.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a synchronous drain error must release the parked writer"
        );
        assert_eq!(
            count_b.0.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the reader that observed the error must not self-wake"
        );
        assert!(stream.enc.parked_write_waker.is_none());

        let retry = Pin::new(&mut stream).poll_write(&mut cx_a, &input2);
        assert!(
            matches!(retry, Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::BrokenPipe),
            "writer retry must observe the persistent transport error: {retry:?}"
        );
    }

    /// A join/select-shaped task can poll its writer first, then complete the
    /// drain from its reader in the same outer poll. Even when both halves use
    /// the same task waker, the writer still needs one terminal re-poll.
    #[test]
    fn synchronous_read_completion_wakes_same_task_parked_writer() {
        let kind = CipherKind::AES_128_GCM;
        let key = vec![0x11u8; kind.key_len()];
        let salt = vec![0x22u8; kind.salt_len()];
        let ctx_c = Context::new_shared(ServerType::Local);
        let addr = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());
        let inner = GatedReadIdle {
            sink: Vec::new(),
            max_chunk: 11,
            budget: 11,
            write_error: None,
            write_waker: None,
        };
        let mut stream = SsFastStream::new(inner, kind, &key, &salt, ctx_c, &addr);
        let input1 = vec![0xA5u8; 100];
        let input2 = [0x77u8; 6];
        let (count, waker) = counting_cx();
        let mut cx = std::task::Context::from_waker(&waker);

        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, &input1),
            Poll::Ready(Ok(100))
        ));
        assert!(Pin::new(&mut stream)
            .poll_write(&mut cx, &input2)
            .is_pending());
        stream.inner.budget += 1 << 20;

        let mut scratch = [0u8; 64];
        let mut rb = ReadBuf::new(&mut scratch);
        assert!(Pin::new(&mut stream)
            .poll_read(&mut cx, &mut rb)
            .is_pending());
        assert_eq!(
            count.0.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "same-task writer polled earlier in the outer poll still needs release"
        );
    }

    /// The production layering regression: tokio-tungstenite uses distinct
    /// read/write proxy wakers even when both lead to this one outer task.
    /// With all I/O closed, a flush followed by `poll_next` must not manufacture
    /// the wake that causes the next poll. HEAD's active pending handoff does.
    #[test]
    fn ws_proxy_read_drain_does_not_self_wake_without_io() {
        use futures::{Sink, Stream as _};
        use tokio_tungstenite::tungstenite::protocol::Role;
        use tokio_tungstenite::tungstenite::Message;

        let kind = CipherKind::AES_128_GCM;
        let key = vec![0x11u8; kind.key_len()];
        let salt = vec![0x22u8; kind.salt_len()];
        let ctx_c = Context::new_shared(ServerType::Local);
        let addr = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());
        let inner = GatedReadIdle {
            sink: Vec::new(),
            max_chunk: 11,
            budget: 0,
            write_error: None,
            write_waker: None,
        };
        let stream = SsFastStream::new(inner, kind, &key, &salt, ctx_c, &addr);
        let mut ws = futures::executor::block_on(
            tokio_tungstenite::WebSocketStream::from_raw_socket(stream, Role::Client, None),
        );
        let (count, waker) = counting_cx();
        let mut cx = std::task::Context::from_waker(&waker);

        assert!(matches!(
            Pin::new(&mut ws).poll_ready(&mut cx),
            Poll::Ready(Ok(()))
        ));
        Pin::new(&mut ws)
            .start_send(Message::Binary(b"x".to_vec().into()))
            .expect("queue websocket binary frame");

        let mut reschedules = 0;
        for round in 0..4 {
            let before = count.0.load(std::sync::atomic::Ordering::SeqCst);
            assert!(
                matches!(Pin::new(&mut ws).poll_flush(&mut cx), Poll::Pending),
                "round {round}: closed inner write gate must keep flush pending"
            );
            assert!(
                matches!(Pin::new(&mut ws).poll_next(&mut cx), Poll::Pending),
                "round {round}: no inbound frame must keep the read pending"
            );
            if count.0.load(std::sync::atomic::Ordering::SeqCst) > before {
                reschedules += 1;
            }
        }
        assert_eq!(
            reschedules, 0,
            "blocked flush+read manufactured no-progress task reschedules"
        );
        assert!(
            ws.get_ref().inner.sink.is_empty(),
            "the closed write gate must remain byte-for-byte blocked"
        );

        // Once capacity opens, firing only the registration left by the
        // read-driven drain must be enough to schedule the outer task and finish.
        let registered = ws
            .get_ref()
            .inner
            .write_waker
            .clone()
            .expect("read-driven drain must leave a writable registration");
        ws.get_mut().inner.budget = 1 << 20;
        registered.wake_by_ref();
        assert!(
            count.0.load(std::sync::atomic::Ordering::SeqCst) > 0,
            "the stored writable registration must reach the outer task"
        );
        assert!(
            matches!(Pin::new(&mut ws).poll_flush(&mut cx), Poll::Ready(Ok(()))),
            "opening the gate must let the queued frame flush"
        );
        assert!(!ws.get_ref().inner.sink.is_empty());
    }

    /// The full production layering chain: the SS stream's lower transport
    /// is a real websocket (the v2ray-plugin `mux=0` shape), and the caller
    /// splits the codec into a writer task A and a reader task B. A
    /// ciphertext batch exceeding the ws per-write accept limit strands a
    /// suffix in the codec backlog; the read-driven drain then pends inside
    /// the lower `WsStream` too. Neither layer may actively wake the other
    /// on that `Pending` — with tokio-tungstenite's proxy wakers comparing
    /// unequal to the codec fan-out, any active handoff manufactures a
    /// no-progress reschedule loop across the layering boundary. The one
    /// real writability event must instead reach both split halves through
    /// the stacked registrations.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ws_lower_layer_split_drain_manufactures_no_wakeups() {
        use meow_transport::ws::{WsConfig, WsLayer};
        use meow_transport::Transport as _;

        let (client_io, peer_io) = tokio::io::duplex(32);
        let (drain_tx, drain_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let mut ws = tokio_tungstenite::accept_async(peer_io)
                .await
                .expect("peer accepts upgrade");
            let _ = drain_rx.await;
            // Raw drain: capacity is all the client side needs.
            let mut scratch = [0u8; 256];
            loop {
                match tokio::io::AsyncReadExt::read(ws.get_mut(), &mut scratch).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        });

        let config = WsConfig {
            path: "/".into(),
            host_header: Some("example.com".into()),
            ..WsConfig::default()
        };
        let ws_stream = WsLayer::new(config)
            .expect("ws layer config")
            .connect(Box::new(client_io))
            .await
            .expect("eager ws upgrade");

        let kind = CipherKind::AES_128_GCM;
        let key = vec![0x11u8; kind.key_len()];
        let salt = vec![0x22u8; kind.salt_len()];
        let ctx_c = Context::new_shared(ServerType::Local);
        let addr = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());
        let mut stream = SsFastStream::new(ws_stream, kind, &key, &salt, ctx_c, &addr);

        let (count_a, waker_a) = counting_cx();
        let mut cx_a = std::task::Context::from_waker(&waker_a);
        let (count_b, waker_b) = counting_cx();
        let mut cx_b = std::task::Context::from_waker(&waker_b);

        // Task A: one batch larger than the ws per-write accept limit, so
        // the drain stalls mid-batch with a ciphertext suffix in the codec.
        let input = vec![0xA5u8; 20000];
        let written = Pin::new(&mut stream).poll_write(&mut cx_a, &input);
        assert!(matches!(written, Poll::Ready(Ok(20000))), "{written:?}");

        // Task A: the explicit flush pends in admission and parks the writer.
        assert!(Pin::new(&mut stream).poll_flush(&mut cx_a).is_pending());
        assert!(stream.enc.parked_write_waker.is_some());
        count_a.0.store(0, std::sync::atomic::Ordering::SeqCst);

        // Task B reads: the codec fan-out drain pends inside the lower
        // websocket, whose own read-driven flush pends at the full duplex.
        // Neither layer may manufacture a wakeup out of that chain.
        let mut scratch = [0u8; 64];
        {
            let mut rb = ReadBuf::new(&mut scratch);
            let r = Pin::new(&mut stream).poll_read(&mut cx_b, &mut rb);
            assert!(r.is_pending(), "no inbound ciphertext: {r:?}");
        }
        assert_eq!(
            count_a.0.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a pending layered drain must not actively wake the writer"
        );
        assert_eq!(
            count_b.0.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a pending layered drain must not self-wake the reader"
        );

        // The peer opening capacity is the one real writability event: it
        // must reach the parked writer and the reader through the stacked
        // fan-out registrations alone.
        let _ = drain_tx.send(());
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while count_a.0.load(std::sync::atomic::Ordering::SeqCst) == 0
                || count_b.0.load(std::sync::atomic::Ordering::SeqCst) == 0
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("writability must reach both split halves through the layered fan-out");

        // The woken writer re-polls: the drain now completes through the
        // open duplex, releasing the admission it was parked on.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if Pin::new(&mut stream).poll_flush(&mut cx_a).is_ready() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the drain never completed after writability");
        server.abort();
    }

    /// Build a bare `EncState` for write-path tests.
    fn test_enc(kind: CipherKind, key: &[u8], salt: &[u8]) -> EncState {
        EncState {
            cipher: Cipher::new(kind, key, salt),
            salt: Some(salt.into()),
            // Production sizing (`out_buf_capacity`), so capacity
            // assertions below observe the real configuration.
            out_buf: BytesMut::with_capacity(out_buf_capacity(salt.len(), kind.tag_len())),
            flush_pos: 0,
            pending_header: None,
            parked_write_waker: None,
            wb_headroom: None,
            wb_recycles: false,
            pending_wb: None,
        }
    }

    /// Walk `salt ‖ enc(len)‖tag ‖ enc(payload)‖tag …` under a fresh
    /// `Cipher` and return each record's plaintext — the independent
    /// decode path the seal side is verified against.
    fn decode_wire(kind: CipherKind, key: &[u8], wire: &[u8]) -> Vec<Vec<u8>> {
        let salt_len = kind.salt_len();
        let tag = kind.tag_len();
        let mut cipher = Cipher::new(kind, key, &wire[..salt_len]);
        let mut out = Vec::new();
        let mut off = salt_len;
        while off < wire.len() {
            let mut len_rec = wire[off..off + 2 + tag].to_vec();
            assert!(
                cipher.decrypt_packet(&mut len_rec),
                "length record must authenticate"
            );
            let plen = u16::from_be_bytes([len_rec[0], len_rec[1]]) as usize;
            off += 2 + tag;
            let mut rec = wire[off..off + plen + tag].to_vec();
            assert!(
                cipher.decrypt_packet(&mut rec),
                "payload record must authenticate"
            );
            rec.truncate(plen);
            out.push(rec);
            off += plen + tag;
        }
        out
    }

    /// `seal_record` runs `Cipher::encrypt_packet` in place — its wire
    /// bytes must be identical to the `wire_record` reference shape.
    #[test]
    fn seal_byte_identical_to_cipher() {
        let kind = CipherKind::AES_128_GCM;
        let key = vec![0x11u8; kind.key_len()];
        let salt = vec![0x22u8; kind.salt_len()];
        let mut enc = test_enc(kind, &key, &salt);
        let mut cipher = Cipher::new(kind, &key, &salt);
        let mut want = salt;
        for p in [&b"one"[..], &b"two"[..], &b"three"[..]] {
            wire_record(&mut cipher, p, &mut want);
            enc.seal_record(p);
        }
        assert_eq!(&enc.out_buf[..], &want[..]);
    }

    /// Every record the seal side emits must open under a fresh
    /// upstream `Cipher` — the golden wire check: batched sealing and
    /// the coalesced header record must preserve the salt ‖
    /// enc(len)‖tag ‖ enc(payload)‖tag shape and the nonce schedule
    /// `Cipher` itself produces, or a multi-record stream desyncs.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sealed_wire_decrypts_under_upstream_cipher() {
        let (mut cli, mut s) = fast_client();
        let kind = CipherKind::AES_128_GCM;
        let payload = vec![0xABu8; 48 * 1024];
        cli.write_all(&payload).await.unwrap();
        cli.shutdown().await.unwrap();
        let mut wire = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut wire))
            .await
            .unwrap()
            .unwrap();

        let records = decode_wire(kind, KEY, &wire);
        // First record carries addr ‖ payload-head (the coalesced
        // header); the rest are pure payload.
        let addr = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());
        let mut want = BytesMut::with_capacity(addr.serialized_len());
        addr.write_to_buf(&mut want);
        want.extend_from_slice(&payload);
        assert_eq!(records.concat(), &want[..]);
    }

    /// `out_buf` starts empty for idle/short-lived connections, reserves
    /// `out_buf_capacity` once a bulk write crosses `LAZY_BULK_WRITE_THRESHOLD`,
    /// and then covers a full `WRITE_BATCH_MAX` (+ coalesced header + salt)
    /// batch without reallocating.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn out_buf_capacity_covers_full_batch() {
        let kind = CipherKind::AES_128_GCM;
        let cap = out_buf_capacity(kind.salt_len(), kind.tag_len());

        let mut cli = fast_client_frag(Vec::new(), usize::MAX);
        assert_eq!(cli.enc.out_buf.capacity(), 0);
        assert_eq!(cli.dec.wire_buf.capacity(), 0);

        cli.write_all(&vec![0xABu8; WRITE_BATCH_MAX + 1])
            .await
            .unwrap();
        assert_eq!(
            cli.enc.out_buf.capacity(),
            cap,
            "full batch grew out_buf — reserve on the hot path"
        );

        let (_c, s) = tokio::io::duplex(1 << 20);
        let ctx_s = Context::new_shared(ServerType::Server);
        let cfg = server_cfg();
        let srv = SsFastServerStream::new(s, kind, cfg.key(), ctx_s);
        assert_eq!(srv.enc.out_buf.capacity(), 0);
        assert_eq!(srv.dec.wire_buf.capacity(), 0);

        let key = vec![0x33u8; kind.key_len()];
        let salt = vec![0x44u8; kind.salt_len()];
        let full = vec![0x5Au8; MAX_PAYLOAD];
        let rem = vec![0x5Au8; WRITE_BATCH_MAX + MAX_SS_HEADER_LEN - 4 * MAX_PAYLOAD];
        let mut enc = test_enc(kind, &key, &salt);
        for _ in 0..4 {
            enc.seal_record(&full);
        }
        enc.seal_record(&rem);
        assert_eq!(enc.out_buf.capacity(), cap, "max batch grew out_buf");
        assert_eq!(
            enc.out_buf.len(),
            cap,
            "max batch must fill out_buf exactly"
        );
    }

    #[test]
    fn is_aead_v1_selects_only_v1_aead() {
        assert!(is_aead_v1(CipherKind::AES_128_GCM));
        assert!(is_aead_v1(CipherKind::AES_256_GCM));
        assert!(is_aead_v1(CipherKind::CHACHA20_POLY1305));
        assert!(!is_aead_v1(CipherKind::NONE));
        for k in [
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
            CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
            CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305,
        ] {
            assert!(!is_aead_v1(k));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn replayed_or_cancelled_handshake_poisons_server_stream() {
        use shadowsocks::config::ReplayAttackPolicy;

        let kind = CipherKind::AES_128_GCM;
        let cfg = server_cfg();
        let mut raw_ctx = Context::new(ServerType::Server);
        raw_ctx.set_replay_attack_policy(ReplayAttackPolicy::Reject);
        let ctx_s = SharedContext::new(raw_ctx);

        let salt = vec![0xCDu8; kind.salt_len()];
        let addr = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());
        let build_wire = |payload: &[u8]| {
            let mut wire = salt.clone();
            let mut cipher = Cipher::new(kind, cfg.key(), &wire);
            let mut hdr = BytesMut::with_capacity(addr.serialized_len());
            addr.write_to_buf(&mut hdr);
            wire_record(&mut cipher, &hdr, &mut wire);
            wire_record(&mut cipher, payload, &mut wire);
            wire
        };

        {
            let (mut c, s) = tokio::io::duplex(1 << 16);
            let mut srv = SsFastServerStream::new(s, kind, cfg.key(), Arc::clone(&ctx_s));
            c.write_all(&build_wire(b"legit")).await.unwrap();
            drop(c);
            assert_eq!(srv.handshake().await.unwrap(), addr);
        }

        // Replaying the multi-record burst must poison the stream so trailing
        // records buffered in wire_buf can never be read after handshake fails.
        {
            let (mut c, s) = tokio::io::duplex(1 << 16);
            let mut srv = SsFastServerStream::new(s, kind, cfg.key(), Arc::clone(&ctx_s));
            c.write_all(&build_wire(b"replayed-tail")).await.unwrap();
            drop(c);
            assert_eq!(
                srv.handshake().await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert!(!srv.handshaked);
            let mut leak = [0u8; 32];
            assert!(srv.read(&mut leak).await.is_err());
            assert!(srv.write(b"x").await.is_err());
            assert!(srv.handshake().await.is_err());
        }

        // Cancelled handshake mid-address must roll back `handshaked` and poison.
        {
            let (mut c, s) = tokio::io::duplex(1 << 16);
            let mut srv = SsFastServerStream::new(s, kind, cfg.key(), Arc::clone(&ctx_s));
            let mut partial_salt = vec![0xEEu8; kind.salt_len()];
            ctx_s.generate_nonce(kind, &mut partial_salt, false);
            let mut cipher = Cipher::new(kind, cfg.key(), &partial_salt);
            let mut wire = partial_salt;
            wire_record(&mut cipher, &[0x03, 11, b'e', b'x'], &mut wire);
            c.write_all(&wire).await.unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(20), srv.handshake())
                    .await
                    .is_err()
            );
            assert!(!srv.handshaked);
            let mut buf = [0u8; 16];
            assert!(srv.read(&mut buf).await.is_err());
            assert!(srv.handshake().await.is_err());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn initial_read_ahead_compacts_sub_half_offset_for_max_record() {
        use std::collections::VecDeque;

        struct ChunkedIo {
            chunks: VecDeque<Vec<u8>>,
            calls: usize,
        }
        impl AsyncRead for ChunkedIo {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                self.calls += 1;
                if let Some(mut c) = self.chunks.pop_front() {
                    let take = c.len().min(buf.remaining());
                    buf.put_slice(&c[..take]);
                    if take < c.len() {
                        self.chunks.push_front(c.split_off(take));
                    }
                }
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for ChunkedIo {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let kind = CipherKind::AES_128_GCM;
        let ctx_s = Context::new_shared(ServerType::Server);
        let ctx_c = Context::new_shared(ServerType::Local);
        let rec1 = vec![0x11u8; 8 * 1024];
        let rec2 = vec![0x22u8; MAX_PAYLOAD];
        let wire = server_wire(&ctx_s, kind, KEY, &[&rec1, &rec2]);
        let split = kind.salt_len() + (2 + kind.tag_len()) + (rec1.len() + kind.tag_len()) + 4;
        let io = ChunkedIo {
            chunks: VecDeque::from([wire[..split].to_vec(), wire[split..].to_vec()]),
            calls: 0,
        };
        let mut salt = vec![0u8; kind.salt_len()];
        ctx_c.generate_nonce(kind, &mut salt, false);
        let addr = Address::SocketAddress("127.0.0.1:80".parse().unwrap());
        let mut cli = SsFastStream::new(io, kind, KEY, &salt, ctx_c, &addr);

        let mut buf = vec![0u8; 32 * 1024];
        let n1 = cli.read(&mut buf).await.unwrap();
        assert_eq!(n1, 8 * 1024);
        let n2 = cli.read(&mut buf).await.unwrap();
        assert_eq!(n2, MAX_PAYLOAD);
        assert_eq!(cli.inner.calls, 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn split_payload_after_length_chunk_does_not_shift_wire_buf() {
        use std::collections::VecDeque;

        struct PauseBetweenChunks {
            chunks: VecDeque<Vec<u8>>,
            pending_next: bool,
        }
        impl AsyncRead for PauseBetweenChunks {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.pending_next {
                    self.pending_next = false;
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                if let Some(c) = self.chunks.pop_front() {
                    buf.put_slice(&c);
                    if !self.chunks.is_empty() {
                        self.pending_next = true;
                    }
                }
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for PauseBetweenChunks {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let kind = CipherKind::AES_128_GCM;
        let ctx_s = Context::new_shared(ServerType::Server);
        let ctx_c = Context::new_shared(ServerType::Local);
        let rec = vec![0x33u8; MAX_PAYLOAD];
        let wire = server_wire(&ctx_s, kind, KEY, &[&rec]);
        let split = kind.salt_len() + (2 + kind.tag_len()) + 8 * 1024;
        let io = PauseBetweenChunks {
            chunks: VecDeque::from([wire[..split].to_vec(), wire[split..].to_vec()]),
            pending_next: false,
        };
        let mut salt = vec![0u8; kind.salt_len()];
        ctx_c.generate_nonce(kind, &mut salt, false);
        let addr = Address::SocketAddress("127.0.0.1:80".parse().unwrap());
        let mut cli = SsFastStream::new(io, kind, KEY, &salt, ctx_c, &addr);

        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let mut out = vec![0u8; 32 * 1024];
        let mut rb = ReadBuf::new(&mut out);
        assert!(Pin::new(&mut cli).poll_read(&mut cx, &mut rb).is_pending());
        // Salt + length chunk were consumed, leaving a non-zero offset well below half
        // with room for a full record; ensure_wire_bytes must not shift the 8 KiB payload.
        assert_eq!(cli.dec.wire_pos, kind.salt_len() + 2 + kind.tag_len());
        assert_eq!(cli.dec.wire_end, split);

        assert!(Pin::new(&mut cli).poll_read(&mut cx, &mut rb).is_ready());
        assert_eq!(rb.filled(), rec.as_slice());
    }

    #[test]
    fn bulk_preferred_write_seals_four_aligned_records_no_runt() {
        let kind = CipherKind::AES_128_GCM;
        let key = vec![0x33u8; kind.key_len()];
        let salt = vec![0x44u8; kind.salt_len()];
        let mut enc = test_enc(kind, &key, &salt);
        let mut writer = LimitedWriter {
            sink: Vec::new(),
            max_chunk: usize::MAX,
            total: 0,
            pend_at_total: None,
        };
        let waker = futures::task::noop_waker();
        let mut cx = std::task::Context::from_waker(&waker);

        // First write emits the salt + handshake probe.
        assert!(matches!(
            poll_encrypt(&mut enc, &mut writer, None, &mut cx, b"init"),
            Poll::Ready(Ok(4))
        ));
        let wire_before = writer.sink.len();

        // Steady-state preferred bulk chunk (65,392 B) must seal as exactly
        // 4 records of 16,348 B = 65,528 wire bytes (zero trailing runt record).
        let bulk = vec![0x5Au8; SS_PREFERRED_BULK_WRITE];
        assert!(matches!(
            poll_encrypt(&mut enc, &mut writer, None, &mut cx, &bulk),
            Poll::Ready(Ok(n)) if n == SS_PREFERRED_BULK_WRITE
        ));
        assert_eq!(
            writer.sink.len() - wire_before,
            4 * (SS_BULK_RECORD_PAYLOAD + 34)
        );
        let decoded = decode_wire(kind, &key, &writer.sink);
        assert_eq!(decoded.len(), 5);
        assert_eq!(decoded[0], b"init");
        for rec in &decoded[1..] {
            assert_eq!(rec.len(), SS_BULK_RECORD_PAYLOAD);
        }
        assert_eq!(decoded[1..].concat(), bulk);
    }

    #[tokio::test]
    async fn write_bytes_path_delivers_headroom_backpressure_and_reuses_pooled_slabs() {
        use meow_common::WriteBytes;

        struct HeadroomMock {
            headroom: usize,
            pend_once: bool,
            partial_limit: Option<usize>,
            received: Vec<BytesMut>,
            pool: Vec<BytesMut>,
            flushed: usize,
            shutdowns: usize,
        }

        impl AsyncRead for HeadroomMock {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }

        impl AsyncWrite for HeadroomMock {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                panic!("WriteBytes path must not fall back to poll_write");
            }
            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> Poll<io::Result<()>> {
                self.get_mut().flushed += 1;
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> Poll<io::Result<()>> {
                self.get_mut().shutdowns += 1;
                Poll::Ready(Ok(()))
            }
        }

        impl WriteBytes for HeadroomMock {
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
                true
            }
            fn poll_write_bytes(
                self: Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                bytes: &mut Option<BytesMut>,
            ) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                if this.pend_once {
                    this.pend_once = false;
                    return Poll::Pending;
                }
                let Some(mut buf) = bytes.take() else {
                    return Poll::Ready(Ok(()));
                };
                assert!(buf.len() >= this.headroom);
                assert!(buf[..this.headroom].iter().all(|&b| b == 0));
                if let Some(limit) = this.partial_limit.take() {
                    if buf.len() > this.headroom + limit {
                        let chunk = buf.split_to(this.headroom + limit);
                        this.received.push(chunk);
                        let mut rem = BytesMut::with_capacity(this.headroom + buf.len());
                        rem.put_bytes(0, this.headroom);
                        rem.extend_from_slice(&buf);
                        *bytes = Some(rem);
                        return Poll::Ready(Ok(()));
                    }
                }
                this.received.push(buf);
                Poll::Ready(Ok(()))
            }
        }

        let kind = CipherKind::AES_128_GCM;
        let ctx_c = Context::new_shared(ServerType::Local);
        let addr = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());
        let mut salt = vec![0u8; kind.salt_len()];
        ctx_c.generate_nonce(kind, &mut salt, false);
        let mock = HeadroomMock {
            headroom: 7,
            pend_once: true,
            partial_limit: Some(12),
            received: Vec::new(),
            pool: Vec::new(),
            flushed: 0,
            shutdowns: 0,
        };
        let mut stream = SsFastStream::new_with_write_bytes(
            mock,
            kind,
            KEY,
            &salt,
            ctx_c,
            &addr,
            Some(|s: &mut HeadroomMock| Some(s as &mut dyn WriteBytes)),
        );
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);

        // First write pends on opportunistic drain; flush completes partial + tail.
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"hello-wb"),
            Poll::Ready(Ok(8))
        ));
        assert!(stream.inner.received.is_empty());
        assert!(matches!(
            Pin::new(&mut stream).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(stream.inner.received.len(), 2);
        assert_eq!(stream.inner.flushed, 1);

        // Steady-state 65,392 B bulk writes fit in a 65,535 B slab and ping-pong
        // between two slabs when downstream holds the previous frame.
        let bulk = vec![0x7Cu8; SS_PREFERRED_BULK_WRITE];
        let mut wire = Vec::new();
        for frame in stream.inner.received.drain(..) {
            wire.extend_from_slice(&frame[7..]);
        }

        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, &bulk),
            Poll::Ready(Ok(n)) if n == SS_PREFERRED_BULK_WRITE
        ));
        let mut f1 = stream.inner.received.pop().unwrap();
        assert_eq!(f1.len(), 7 + 4 * (SS_BULK_RECORD_PAYLOAD + 34));
        let ptr_a = f1.as_ptr();
        wire.extend_from_slice(&f1[7..]);

        // Hold f1 while writing f2 -> pool is empty so f2 allocates slab B.
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, &bulk),
            Poll::Ready(Ok(n)) if n == SS_PREFERRED_BULK_WRITE
        ));
        let f2 = stream.inner.received.pop().unwrap();
        let ptr_b = f2.as_ptr();
        assert_ne!(ptr_b, ptr_a);
        wire.extend_from_slice(&f2[7..]);

        // Downstream reclaims slab A (full 64 KiB) and returns it to the pool -> f3 reuses A.
        f1.clear();
        assert!(f1.try_reclaim(SS_WB_SLAB_CAP));
        stream.inner.pool.push(f1);
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, &bulk),
            Poll::Ready(Ok(n)) if n == SS_PREFERRED_BULK_WRITE
        ));
        let f3 = stream.inner.received.pop().unwrap();
        assert_eq!(f3.as_ptr(), ptr_a);
        wire.extend_from_slice(&f3[7..]);
        drop(f2);
        drop(f3);

        // Small writes (<= LAZY_BULK_WRITE_THRESHOLD) keep `out_buf` via `split()`
        // so consecutive small packets reclaim in place without churning the pool.
        let small = b"small rpc payload";
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, small),
            Poll::Ready(Ok(n)) if n == small.len()
        ));
        let s1 = stream.inner.received.pop().unwrap();
        let small_ptr = s1.as_ptr();
        wire.extend_from_slice(&s1[7..]);
        drop(s1);
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, small),
            Poll::Ready(Ok(n)) if n == small.len()
        ));
        let s2 = stream.inner.received.pop().unwrap();
        assert_eq!(
            s2.as_ptr(),
            small_ptr,
            "small writes must reclaim in place instead of moving unpoolable slabs"
        );
        wire.extend_from_slice(&s2[7..]);
        drop(s2);

        assert!(matches!(
            Pin::new(&mut stream).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(stream.inner.shutdowns, 1);

        let decoded = decode_wire(kind, KEY, &wire);
        let mut expected_hdr = BytesMut::new();
        addr.write_to_buf(&mut expected_hdr);
        let mut expected = expected_hdr.to_vec();
        expected.extend_from_slice(b"hello-wb");
        expected.extend_from_slice(&bulk);
        expected.extend_from_slice(&bulk);
        expected.extend_from_slice(&bulk);
        expected.extend_from_slice(small);
        expected.extend_from_slice(small);
        assert_eq!(decoded.concat(), expected);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ss_fast_client_and_server_split_full_duplex_over_tcp() {
        use meow_common::ProxyConn as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (cli_tcp, srv_tcp) = tokio::try_join!(tokio::net::TcpStream::connect(addr), async {
            listener.accept().await.map(|(s, _)| s)
        })
        .unwrap();

        let kind = CipherKind::AES_128_GCM;
        let ctx_c = Context::new_shared(ServerType::Local);
        let ctx_s = Context::new_shared(ServerType::Server);
        let dst = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());
        let mut salt = vec![0u8; kind.salt_len()];
        ctx_c.generate_nonce(kind, &mut salt, true);

        let mut cli = SsFastStream::new_with_write_bytes(
            Box::new(cli_tcp) as Box<dyn meow_transport::Stream>,
            kind,
            KEY,
            &salt,
            ctx_c,
            &dst,
            None,
        );
        let mut srv = SsFastServerStream::new(srv_tcp, kind, KEY, ctx_s);

        assert!(!srv.can_split(), "server cannot split before handshake");
        assert!(cli.can_split(), "client over TcpStream is splittable");

        cli.write_all(b"hello-before-split").await.unwrap();
        cli.flush().await.unwrap();
        assert_eq!(srv.handshake().await.unwrap(), dst);
        let mut first = [0u8; 18];
        srv.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"hello-before-split");
        assert!(srv.can_split(), "server splittable after handshake");

        let (mut cli_r, mut cli_w) = cli.into_split().expect("client split");
        let (mut srv_r, mut srv_w) = Box::new(srv).into_split().expect("server split");
        assert_eq!(
            cli_w.preferred_bulk_write_size(),
            Some(SS_PREFERRED_BULK_WRITE)
        );
        assert_eq!(
            srv_w.preferred_bulk_write_size(),
            Some(SS_PREFERRED_BULK_WRITE)
        );

        let up: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
        let dn: Vec<u8> = (0..256 * 1024).map(|i| ((i * 3) % 251) as u8).collect();
        let up_exp = up.clone();
        let dn_exp = dn.clone();

        let t_cw = tokio::spawn(async move {
            cli_w.write_all(&up).await.unwrap();
            cli_w.shutdown().await.unwrap();
        });
        let t_sw = tokio::spawn(async move {
            srv_w.write_all(&dn).await.unwrap();
            srv_w.shutdown().await.unwrap();
        });
        let t_sr = tokio::spawn(async move {
            let mut got = Vec::new();
            srv_r.read_to_end(&mut got).await.unwrap();
            got
        });
        let t_cr = tokio::spawn(async move {
            let mut got = Vec::new();
            cli_r.read_to_end(&mut got).await.unwrap();
            got
        });

        t_cw.await.unwrap();
        t_sw.await.unwrap();
        assert_eq!(t_sr.await.unwrap(), up_exp);
        assert_eq!(t_cr.await.unwrap(), dn_exp);
    }

    #[tokio::test]
    async fn ss_fast_stream_split_preserves_write_bytes_and_slab_pool_through_conn_stream() {
        use std::sync::Mutex;

        struct MockWbInner {
            wire: Arc<Mutex<Vec<u8>>>,
            pool: Arc<Mutex<Vec<BytesMut>>>,
            wb_calls: Arc<std::sync::atomic::AtomicUsize>,
        }
        impl AsyncRead for MockWbInner {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for MockWbInner {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                panic!("split WriteBytes path must not fall back to poll_write");
            }
            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl meow_common::WriteBytes for MockWbInner {
            fn poll_write_bytes(
                self: Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                bytes: &mut Option<BytesMut>,
            ) -> Poll<io::Result<()>> {
                if let Some(mut bm) = bytes.take() {
                    assert_eq!(&bm[..7], &[0u8; 7]);
                    self.wire.lock().unwrap().extend_from_slice(&bm[7..]);
                    self.wb_calls
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if bm.capacity() >= SS_WB_SLAB_CAP {
                        bm.clear();
                        self.pool.lock().unwrap().push(bm);
                    }
                }
                Poll::Ready(Ok(()))
            }
            fn want_write_headroom(&self) -> usize {
                7
            }
            fn take_write_buf(&mut self, min_cap: usize) -> Option<BytesMut> {
                let mut p = self.pool.lock().unwrap();
                let idx = p.iter().rposition(|b| b.capacity() >= min_cap)?;
                Some(p.swap_remove(idx))
            }
            fn recycles_write_bufs(&self) -> bool {
                true
            }
        }
        impl meow_common::ConnWriteHalf for MockWbInner {
            fn write_bytes(&mut self) -> Option<&mut dyn meow_common::WriteBytes> {
                Some(self)
            }
        }
        impl meow_common::ProxyConn for MockWbInner {
            fn write_bytes(&mut self) -> Option<&mut dyn meow_common::WriteBytes> {
                Some(self)
            }
            fn can_split(&self) -> bool {
                true
            }
            fn into_split(self: Box<Self>) -> Option<meow_common::SplitConn> {
                let rd = MockWbInner {
                    wire: Arc::clone(&self.wire),
                    pool: Arc::clone(&self.pool),
                    wb_calls: Arc::clone(&self.wb_calls),
                };
                Some((Box::new(rd), self))
            }
        }

        let wire = Arc::new(Mutex::new(Vec::new()));
        let pool = Arc::new(Mutex::new(Vec::new()));
        let wb_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let inner_conn: Box<dyn meow_common::ProxyConn> = Box::new(MockWbInner {
            wire: Arc::clone(&wire),
            pool: Arc::clone(&pool),
            wb_calls: Arc::clone(&wb_calls),
        });
        let dialed: Box<dyn meow_transport::Stream> =
            Box::new(crate::dialer::ConnStream(inner_conn));

        let kind = CipherKind::AES_128_GCM;
        let ctx = Context::new_shared(ServerType::Local);
        let dst = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());
        let mut salt = vec![0u8; kind.salt_len()];
        ctx.generate_nonce(kind, &mut salt, true);

        let stream = SsFastStream::new_with_write_bytes(
            dialed,
            kind,
            KEY,
            &salt,
            ctx,
            &dst,
            Some(|s: &mut Box<dyn meow_transport::Stream>| {
                crate::dialer::stream_write_bytes(&mut **s)
            }),
        );
        assert!(stream.can_split());
        let (_rd, mut wr) = stream.into_split().expect("must split");
        assert_eq!(
            wr.preferred_bulk_write_size(),
            Some(SS_PREFERRED_BULK_WRITE)
        );

        let bulk = vec![0x5Au8; SS_PREFERRED_BULK_WRITE];
        wr.write_all(&bulk).await.unwrap();
        wr.write_all(&bulk).await.unwrap();
        wr.shutdown().await.unwrap();

        assert!(wb_calls.load(std::sync::atomic::Ordering::Relaxed) >= 2);
        assert!(
            !pool.lock().unwrap().is_empty(),
            "recycled 64 KiB slab must return to pool across split WriteBytes"
        );
        let decoded = decode_wire(kind, KEY, &wire.lock().unwrap());
        let mut expected = BytesMut::new();
        dst.write_to_buf(&mut expected);
        let mut want = expected.to_vec();
        want.extend_from_slice(&bulk);
        want.extend_from_slice(&bulk);
        assert_eq!(decoded.concat(), want);
    }
}
