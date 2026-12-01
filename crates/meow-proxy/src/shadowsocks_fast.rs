//! Fast-path Shadowsocks AEAD-v1 stream codec.
//!
//! Replaces the `shadowsocks` crate's `ProxyClientStream` for AEAD v1
//! ciphers (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`) on the
//! outbound path. The upstream codec moves at most one 0x3FFF-byte record
//! per `poll_read`/`poll_write` call and issues one socket write per
//! record (see `relay/tcprelay/aead.rs` in shadowsocks 1.24). Both codecs
//! copy each byte the same number of times — the win here is batching
//! (many records per poll) and write coalescing, not fewer copies: on
//! loopback the one-record-per-poll shape caps a single stream at
//! ~2.2 GB/s where the batched codec reaches ~8 GB/s.
//!
//! This implementation:
//! - drains as many records as fit in the caller's `ReadBuf` per
//!   `poll_read` — records whose ciphertext ‖ tag fit the caller's
//!   spare region are read and decrypted in place there, while
//!   fragmented or too-tight records fall back to one plaintext copy
//!   out of the staged ciphertext,
//! - seals up to `WRITE_BATCH_MAX` caller bytes into a per-connection
//!   `BytesMut` per `poll_write` call and issues a single write
//!   attempt, halving `poll_write` calls and socket writes per 32 KiB
//!   relay buffer,
//! - keeps the wire format equivalent to the upstream streams: salt ‖
//!   enc(len)‖tag ‖ enc(payload)‖tag record boundaries, nonce consumption
//!   order, and the deferred replay check (upstream #442: the inbound salt
//!   enters the replay filter only after the first payload record
//!   authenticates). Deviations are limited to error-`kind` choices and
//!   batching granularity.
//!
//! The write contract is synchronous acceptance, the same shape tokio's
//! own `io::BufWriter` (and tokio-rustls) exposes: `poll_write` seals the
//! caller's bytes into the bounded `out_buf` and reports the exact
//! accepted count in the same poll, without waiting for the socket. It
//! returns `Pending` only when the previous batch has not drained yet —
//! and then nothing of the input was consumed, so cancelling the write
//! and retrying it with different bytes (which tokio explicitly permits)
//! cannot corrupt the stream: `Pending` never consumes, `Ready(Ok(n))`
//! always accounts for exactly this call's input. Accepted ciphertext is
//! owned by the connection and drained opportunistically inside the
//! accepting poll, then by later `poll_write`/`poll_flush`/
//! `poll_shutdown` calls — and by `poll_read`: reads drive the drain
//! first, so write-then-read callers (protocol handshakes, relay
//! pre-writes, request/response alternation) deliver the tail without
//! ever touching the write side again. Only a caller that writes and
//! then never reads, writes, flushes, or shuts down may strand the
//! tail — the documented `BufWriter` contract. Unlike upstream's resend
//! state machine, there is no cross-poll write state to cancel out from
//! under.
//!
//! The TCP client (`SsFastStream`) and server (`SsFastServerStream`)
//! directions are implemented; UDP, AEAD-2022, `none`, and stream ciphers
//! stay on the upstream codec.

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

/// Maximum caller bytes consumed (and sealed) per `poll_write` call.
/// Bounds `out_buf` while amortizing `poll_write` calls over several
/// records; covers the relay's 32 KiB bulk buffer in one call.
const WRITE_BATCH_MAX: usize = 32 * 1024;

/// Records one `poll_decrypt` call may open before it must yield to
/// the scheduler. A len-0 record consumes wire bytes but produces no
/// plaintext, so without a bound a peer streaming them would spin a
/// single `poll_read` forever — a Tokio cooperative-scheduling
/// violation. 64 is far above what a normal bulk read needs (~2 full
/// records fill the relay's 32 KiB buffer), so it only ever fires on
/// an empty-record flood — defensive, not a protocol limit.
const DECRYPT_BUDGET_PER_POLL: usize = 64;

/// `out_buf` capacity, sized for a whole `WRITE_BATCH_MAX` batch: the
/// batch seals into `WRITE_BATCH_MAX.div_ceil(MAX_PAYLOAD)` records
/// (3 at 32 KiB), each ≤ `MAX_PAYLOAD + 2 + 2*tag_len` wire bytes,
/// plus the one-time outbound salt. The prior 2-record estimate hit
/// `BytesMut::reserve` on the third record of every full batch — a
/// realloc + memcpy of the already-sealed ciphertext, once per batch
/// on the hot path.
fn out_buf_capacity(salt_len: usize, tag_len: usize) -> usize {
    salt_len + WRITE_BATCH_MAX.div_ceil(MAX_PAYLOAD) * (MAX_PAYLOAD + 2 + 2 * tag_len)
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

struct DecState {
    /// `None` until the inbound salt arrives; then initialized from it.
    cipher: Option<Cipher>,
    kind: CipherKind,
    key: Box<[u8]>,
    context: SharedContext,
    /// Ciphertext staging for partial records across `poll_read` calls:
    /// length records, payload records the caller's spare region cannot
    /// take whole, and ciphertext rescued from the caller's buffer when
    /// a direct-decrypt fast read is interrupted by `Pending`.
    stage: Vec<u8>,
    /// Valid bytes in `stage`.
    stage_len: usize,
    /// Payload length of the record being assembled, once its length
    /// record has been opened.
    pending_plen: Option<usize>,
    /// Plaintext left over by the small-buffer fallback.
    carry: Vec<u8>,
    carry_pos: usize,
    /// Inbound salt awaiting the deferred replay check (upstream #442):
    /// registered in the replay filter only after the first payload
    /// record authenticates, so an attacker spraying unauthenticated
    /// salts cannot flood the filter.
    pending_salt: Option<Box<[u8]>>,
    /// Hard error parked while already-decrypted plaintext was delivered
    /// first (see `fail` in `poll_decrypt`); surfaced on the next call.
    pending_err: Option<io::Error>,
    /// Ciphertext bytes a fast-path read into the caller's buffer had
    /// collected before an inner `Pending` or retriable `Interrupted`
    /// interrupted it, rescued into `stage` where the record resumes
    /// through `read_exact_into_stage`. Ranges `[0, plen + tag_len)`;
    /// zero when no direct-decrypt was in flight.
    stage_pending_ct_len: usize,
}

impl EncState {
    /// Seal `chunk` (≤ `MAX_PAYLOAD`) as one AEAD record into `out_buf`.
    /// The first seal also prepends the outbound salt, so salt and first
    /// record leave in the same write — upstream's `EncryptedWriter`
    /// produces the identical wire shape.
    fn seal_record(&mut self, chunk: &[u8]) {
        debug_assert!(chunk.len() <= MAX_PAYLOAD);
        if let Some(salt) = self.salt.take() {
            self.out_buf.put_slice(&salt);
        }
        let tag_len = self.cipher.tag_len();

        // `Cipher::encrypt_packet` seals in place: each half (length,
        // payload) is copied into `out_buf` first, then encrypted under
        // its tail.
        let h0 = self.out_buf.len();
        self.out_buf.put_u16(chunk.len() as u16);
        self.out_buf.resize(h0 + 2 + tag_len, 0);
        self.cipher.encrypt_packet(&mut self.out_buf[h0..]);

        let p0 = self.out_buf.len();
        self.out_buf.extend_from_slice(chunk);
        self.out_buf.resize(p0 + chunk.len() + tag_len, 0);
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
            stage: Vec::with_capacity(MAX_PAYLOAD + 64),
            stage_len: 0,
            pending_plen: None,
            carry: Vec::new(),
            carry_pos: 0,
            pending_salt: None,
            pending_err: None,
            stage_pending_ct_len: 0,
        }
    }
}

/// Drain `enc.out_buf` into `inner`. `Ready(Ok)` when fully written.
/// Waiter release is the caller's responsibility: read-side and write-side
/// completions have different self-wake rules.
fn flush_internal<S: AsyncWrite + Unpin>(
    enc: &mut EncState,
    inner: &mut S,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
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
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    let r = flush_internal(enc, inner, cx);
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

/// Snapshot the reader and parked writer into one waker for the inner
/// writable slot. `None` when no distinct writer can be stranded, keeping
/// the ordinary read-only drain allocation-free.
fn drain_fanout_waker(enc: &EncState, cx: &Context<'_>) -> Option<Waker> {
    let write = enc.parked_write_waker.as_ref()?;
    if write.will_wake(cx.waker()) {
        return None;
    }
    Some(Waker::from(Arc::new(FanoutWake {
        read: cx.waker().clone(),
        write: write.clone(),
    })))
}

/// Fill `dec.stage[0..need]` from `inner`. `Ok(true)` when complete;
/// `Ok(false)` after a `Pending` (waker already registered).
/// `eof` reports a clean close with no partial record in flight.
/// A record rescued by an interrupted fast read needs no special
/// handling — it is simply `stage_len` bytes already staged — and its
/// `stage_pending_ct_len` marker is cleared once the stage is full.
fn read_exact_into_stage<S: AsyncRead + Unpin>(
    dec: &mut DecState,
    inner: &mut S,
    need: usize,
    cx: &mut Context<'_>,
    eof: &mut bool,
) -> io::Result<bool> {
    while dec.stage_len < need {
        if dec.stage.len() < need {
            dec.stage.resize(need, 0);
        }
        let mut rb = ReadBuf::new(&mut dec.stage[dec.stage_len..need]);
        match Pin::new(&mut *inner).poll_read(cx, &mut rb) {
            Poll::Pending => return Ok(false),
            Poll::Ready(Ok(())) if rb.filled().is_empty() => {
                if dec.stage_len == 0 {
                    *eof = true;
                    return Ok(false);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "ss: EOF inside record",
                ));
            }
            Poll::Ready(Ok(())) => dec.stage_len += rb.filled().len(),
            Poll::Ready(Err(e)) => return Err(e),
        }
    }
    dec.stage_pending_ct_len = 0;
    Ok(true)
}

/// Move the `k` ciphertext bytes an interrupted fast-path read left in
/// `buf`'s unfilled region into `dec.stage`, so the record resumes
/// through `read_exact_into_stage` on the next call and no ciphertext
/// stays stranded in the caller's buffer (invariant I-3).
fn rescue_into_stage(dec: &mut DecState, buf: &ReadBuf<'_>, k: usize) {
    if dec.stage.len() < k {
        dec.stage.resize(k, 0);
    }
    let f0 = buf.filled().len();
    dec.stage[..k].copy_from_slice(&buf.initialized()[f0..f0 + k]);
    dec.stage_len = k;
}

/// Shared decrypt-side `poll_read`: salt → open as many AEAD records as
/// fit into `buf`. Once this call has added plaintext to `buf`, any
/// later `Pending`/EOF/error exit in the same call must surface as
/// `Ready(Ok(()))` — a `Pending` return strands filled bytes and deadlocks
/// the caller (the `down=0` real-TCP regression), and an `Err` return
/// would discard plaintext the caller was never shown (upstream produces
/// at most one record per call, so its errors always arrive on a clean
/// buffer). Bytes already filled at entry do not count: returning a
/// zero-progress `Ready` there is EOF to tokio's `read_exact`.
fn poll_decrypt<S: AsyncRead + Unpin>(
    dec: &mut DecState,
    inner: &mut S,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>> {
    /// Surface a hard error without dropping plaintext produced by this
    /// poll: with newly filled bytes in `buf`, park the error in
    /// `pending_err` and report `Ready(Ok)` so this batch is delivered
    /// first; the error returns on the next call once the buffer is clean
    /// again. Bytes already present when the poll began are the caller's
    /// in-progress `read_exact` state, not output of this poll, so they
    /// must not count here.
    fn fail(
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

    let filled_at_entry = buf.filled().len();

    if buf.remaining() == 0 {
        return Poll::Ready(Ok(()));
    }

    // Drain plaintext carried over from a small caller buffer.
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

    // Only now — every produced byte delivered — may a parked error fire.
    if let Some(e) = dec.pending_err.take() {
        return Poll::Ready(Err(e));
    }

    let mut eof = false;

    // Inbound salt, once per connection.
    if dec.cipher.is_none() {
        let salt_len = dec.kind.salt_len();
        match read_exact_into_stage(dec, inner, salt_len, cx, &mut eof) {
            Err(e) => return fail(dec, buf, filled_at_entry, e),
            Ok(false) => {
                return if eof {
                    fail(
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
        // authenticates — registering an unauthenticated salt here would
        // let an attacker flood the replay filter with garbage salts and
        // lock out legitimate clients.
        let salt: Box<[u8]> = dec.stage[..salt_len].into();
        dec.cipher = Some(Cipher::new(dec.kind, &dec.key, &salt));
        dec.pending_salt = Some(salt);
        dec.stage_len = 0;
    }

    // One loop pass opens one record. Len-0 records are legal (upstream
    // emits them) but produce no plaintext, so bound each call to
    // DECRYPT_BUDGET_PER_POLL records and then yield — a peer could
    // otherwise stream nothing but empty records and spin this loop
    // inside a single poll forever.
    let mut iters = 0usize;
    loop {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if iters >= DECRYPT_BUDGET_PER_POLL {
            return if buf.filled().len() > filled_at_entry {
                Poll::Ready(Ok(()))
            } else {
                // No plaintext to strand: self-wake so the task is
                // rescheduled immediately while yielding the worker.
                cx.waker().wake_by_ref();
                Poll::Pending
            };
        }
        iters += 1;
        let tag_len = dec.kind.tag_len();

        if dec.pending_plen.is_none() {
            let need = 2 + tag_len;
            match read_exact_into_stage(dec, inner, need, cx, &mut eof) {
                Err(e) => return fail(dec, buf, filled_at_entry, e),
                Ok(false) => {
                    return if buf.filled().len() > filled_at_entry || eof {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    };
                }
                Ok(true) => {}
            }
            let cipher = dec.cipher.as_mut().expect("ss: decrypt cipher missing");
            if !cipher.decrypt_packet(&mut dec.stage[..need]) {
                return fail(
                    dec,
                    buf,
                    filled_at_entry,
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ss: AEAD tag mismatch (length record)",
                    ),
                );
            }
            let plen = u16::from_be_bytes([dec.stage[0], dec.stage[1]]) as usize;
            // Upstream tolerates empty records (its own
            // `poll_write_encrypted(&[])` emits them); only the reserved
            // high bits of the length field are a hard error.
            if plen > MAX_PAYLOAD {
                return fail(
                    dec,
                    buf,
                    filled_at_entry,
                    io::Error::new(io::ErrorKind::InvalidData, "ss: record length out of range"),
                );
            }
            dec.stage_len = 0;
            dec.pending_plen = Some(plen);
        }

        let plen = dec.pending_plen.unwrap();
        let need = plen + tag_len;

        // Direct-decrypt fast path: nothing of this record staged yet
        // and the caller's buffer can hold ciphertext ‖ tag — read the
        // whole record into the caller's unfilled region and decrypt it
        // there, saving the stage→caller copy. A record already
        // partially staged (fragmented slow-path read, or a rescued
        // fast read) always finishes through `read_exact_into_stage`.
        if dec.stage_len == 0 && buf.remaining() >= need {
            /// `usize` arms carry the ciphertext bytes the inner already
            /// delivered into the caller's unfilled region.
            enum Direct {
                Done,
                Pending(usize),
                Eof(usize),
                Err(io::Error, usize),
                BadTag,
            }
            let outcome = {
                let mut sub = ReadBuf::new(buf.initialize_unfilled_to(need));
                loop {
                    if sub.filled().len() == need {
                        let cipher = dec.cipher.as_mut().expect("ss: decrypt cipher missing");
                        break if cipher.decrypt_packet(sub.filled_mut()) {
                            Direct::Done
                        } else {
                            Direct::BadTag
                        };
                    }
                    let before = sub.filled().len();
                    match Pin::new(&mut *inner).poll_read(cx, &mut sub) {
                        // Ready(Ok) without new bytes is the EOF signal.
                        Poll::Ready(Ok(())) if sub.filled().len() == before => {
                            break Direct::Eof(before);
                        }
                        Poll::Ready(Ok(())) => {}
                        Poll::Ready(Err(e)) => break Direct::Err(e, sub.filled().len()),
                        Poll::Pending => break Direct::Pending(before),
                    }
                }
            };
            match outcome {
                Direct::Done => {
                    dec.pending_plen = None;
                    // First authenticated record: register the salt in
                    // the replay filter — the upstream #442 checkpoint,
                    // at the same point as the staged path.
                    if let Some(salt) = dec.pending_salt.take() {
                        if let Err(e) = dec.context.check_nonce_replay(dec.kind, &salt) {
                            return fail(
                                dec,
                                buf,
                                filled_at_entry,
                                io::Error::new(io::ErrorKind::InvalidData, e),
                            );
                        }
                    }
                    // The tag bytes stay behind in the unfilled region.
                    buf.advance(plen);
                    continue;
                }
                Direct::Pending(k) => {
                    rescue_into_stage(dec, buf, k);
                    dec.stage_pending_ct_len = k;
                    return if buf.filled().len() > filled_at_entry {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    };
                }
                Direct::Eof(k) => {
                    // Rescue first so `stage_len > 0` marks the truncated
                    // record exactly like a staged read that hit EOF;
                    // `stage_pending_ct_len` stays 0 — there is no
                    // pending resume left, the error is terminal.
                    rescue_into_stage(dec, buf, k);
                    return if k == 0 && buf.filled().len() > filled_at_entry {
                        Poll::Ready(Ok(()))
                    } else {
                        fail(
                            dec,
                            buf,
                            filled_at_entry,
                            io::Error::new(io::ErrorKind::UnexpectedEof, "ss: EOF inside record"),
                        )
                    };
                }
                Direct::Err(e, k) => {
                    // The inner stream has already consumed these
                    // ciphertext bytes. Preserve them even though the
                    // error itself is returned: tokio retries
                    // `Interrupted`, and the retried poll must resume
                    // the record through `stage` rather than restarting
                    // it at the advanced wire cursor.
                    rescue_into_stage(dec, buf, k);
                    if e.kind() == io::ErrorKind::Interrupted {
                        dec.stage_pending_ct_len = k;
                    }
                    return fail(dec, buf, filled_at_entry, e);
                }
                Direct::BadTag => {
                    return fail(
                        dec,
                        buf,
                        filled_at_entry,
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "ss: AEAD tag mismatch (payload record)",
                        ),
                    );
                }
            }
        }

        match read_exact_into_stage(dec, inner, need, cx, &mut eof) {
            Err(e) => return fail(dec, buf, filled_at_entry, e),
            Ok(false) => {
                return if buf.filled().len() > filled_at_entry {
                    Poll::Ready(Ok(()))
                } else if eof {
                    fail(
                        dec,
                        buf,
                        filled_at_entry,
                        io::Error::new(io::ErrorKind::UnexpectedEof, "ss: EOF inside record"),
                    )
                } else {
                    Poll::Pending
                };
            }
            Ok(true) => {}
        }
        let cipher = dec.cipher.as_mut().expect("ss: decrypt cipher missing");
        if !cipher.decrypt_packet(&mut dec.stage[..need]) {
            return fail(
                dec,
                buf,
                filled_at_entry,
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ss: AEAD tag mismatch (payload record)",
                ),
            );
        }
        dec.stage_len = 0;
        dec.pending_plen = None;

        // First authenticated record: register the salt in the replay
        // filter now — the upstream #442 checkpoint, deferred from salt
        // receipt to here (upstream `poll_read_data` does the same).
        if let Some(salt) = dec.pending_salt.take() {
            if let Err(e) = dec.context.check_nonce_replay(dec.kind, &salt) {
                return fail(
                    dec,
                    buf,
                    filled_at_entry,
                    io::Error::new(io::ErrorKind::InvalidData, e),
                );
            }
        }

        if buf.remaining() >= plen {
            buf.put_slice(&dec.stage[..plen]);
        } else {
            // Small-buf fallback: emit what fits, carry the rest.
            let n = buf.remaining();
            buf.put_slice(&dec.stage[..n]);
            dec.carry.extend_from_slice(&dec.stage[n..plen]);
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
    cx: &mut Context<'_>,
    buf: &[u8],
) -> Poll<io::Result<usize>> {
    // Admission control: `out_buf` holds at most one batch, so a new
    // batch may only seal into an empty buffer. On an empty buffer this
    // is a no-op fallthrough. A task parked here is released by its own
    // writable wake, by fan-out from a read-driven registration, or by a
    // terminal drain handoff.
    match flush_write_side(enc, inner, cx) {
        Poll::Ready(Ok(())) => {}
        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
        Poll::Pending => {
            park_write_waker(enc, cx);
            return Poll::Pending;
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
        let mut consumed = 0usize;
        if let Some(hdr) = enc.pending_header.take() {
            // First record: addr ‖ first payload bytes, one AEAD record.
            // `hdr` is a SOCKS-encoded `Address` (≤ 259 B, far under
            // MAX_PAYLOAD) — the assert pins that invariant against future
            // header producers so the subtraction can never underflow.
            debug_assert!(
                hdr.len() <= MAX_PAYLOAD,
                "ss: request header exceeds AEAD record payload"
            );
            let cap = (MAX_PAYLOAD - hdr.len()).min(buf.len());
            let mut coalesced = Vec::with_capacity(hdr.len() + cap);
            coalesced.extend_from_slice(&hdr);
            coalesced.extend_from_slice(&buf[..cap]);
            enc.seal_record(&coalesced);
            consumed = cap;
        }
        while consumed < buf.len() && consumed < WRITE_BATCH_MAX {
            let cap = (buf.len() - consumed)
                .min(MAX_PAYLOAD)
                .min(WRITE_BATCH_MAX - consumed);
            enc.seal_record(&buf[consumed..consumed + cap]);
            consumed += cap;
        }
        consumed
    };

    // Opportunistic flush: in the common no-backpressure case the batch
    // leaves in this same poll, so wire timing is identical to a blocking
    // codec. Under backpressure the report no longer waits for the tail —
    // the accepted count is final either way, and the socket-writable
    // wakes that a blocking write would have spent re-polling the write
    // future instead drive the drain through the next write/flush, one
    // batch of read-ahead overlap with zero extra syscall or wake count.
    // `Pending` and `Err` both leave the backlog in `out_buf` — the
    // drain-chain reasoning above covers why neither is reported here.
    let _ = flush_write_side(enc, inner, cx);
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
    cx: &mut Context<'_>,
) {
    if enc.flush_pos < enc.out_buf.len() {
        let r = if let Some(fanout) = drain_fanout_waker(enc, cx) {
            let mut fanout_cx = Context::from_waker(&fanout);
            flush_internal(enc, inner, &mut fanout_cx)
        } else {
            flush_internal(enc, inner, cx)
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
    enc: EncState,
    dec: DecState,
}

impl<S: AsyncRead + AsyncWrite + Unpin> SsFastStream<S> {
    pub(crate) fn new(
        inner: S,
        kind: CipherKind,
        key: &[u8],
        outbound_salt: &[u8],
        context: SharedContext,
        addr: &Address,
    ) -> Self {
        let out_buf =
            BytesMut::with_capacity(out_buf_capacity(outbound_salt.len(), kind.tag_len()));

        let mut header = BytesMut::with_capacity(addr.serialized_len());
        addr.write_to_buf(&mut header);

        Self {
            inner,
            enc: EncState {
                cipher: Cipher::new(kind, key, outbound_salt),
                salt: Some(outbound_salt.into()),
                out_buf,
                flush_pos: 0,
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
        drive_drain_from_read(&mut this.enc, &mut this.inner, cx);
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
        poll_encrypt(&mut this.enc, &mut this.inner, cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match flush_write_side(&mut this.enc, &mut this.inner, cx) {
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
        match flush_write_side(&mut this.enc, &mut this.inner, cx) {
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

        let out_buf = BytesMut::with_capacity(out_buf_capacity(salt_len, kind.tag_len()));

        Self {
            inner,
            enc: EncState {
                cipher: Cipher::new(kind, key, &salt),
                salt: Some(salt.into_boxed_slice()),
                out_buf,
                flush_pos: 0,
                pending_header: None,
                parked_write_waker: None,
            },
            dec: DecState::new(kind, key, context),
            handshaked: false,
        }
    }

    /// Read the SS v1 request header — just the target `Address` at the
    /// start of the decrypted stream. Decrypted bytes beyond the address
    /// stay in the record stage/`carry` and surface on later reads, so
    /// clients that coalesce `addr ‖ payload` into one record lose
    /// nothing (upstream `ProxyServerStream::handshake` semantics).
    pub async fn handshake(&mut self) -> io::Result<Address> {
        if self.handshaked {
            return Err(io::Error::other("stream is already handshaked"));
        }
        self.handshaked = true;
        let addr = Address::read_from(self).await?;
        Ok(addr)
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
        drive_drain_from_read(&mut this.enc, &mut this.inner, cx);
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
        poll_encrypt(&mut this.enc, &mut this.inner, cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match flush_write_side(&mut this.enc, &mut this.inner, cx) {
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
        match flush_write_side(&mut this.enc, &mut this.inner, cx) {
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

    /// Same round trip through an 8-byte-capacity pipe: every record is
    /// fragmented across many `poll_read` calls, exercising `stage`.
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

    /// T-read-1: a caller buffer that fits ciphertext ‖ tag gets the
    /// record read and decrypted in place — no transit through
    /// `dec.stage`, no `carry`, minimal inner polls.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fast_path_reads_into_caller_buf() {
        let kind = CipherKind::AES_128_GCM;
        let ctx_s = Context::new_shared(ServerType::Server);
        // Exactly one maximally-sized record.
        let payload = vec![0x5Au8; MAX_PAYLOAD];
        let wire = server_wire(&ctx_s, kind, KEY, &[&payload]);
        let mut cli = fast_client_frag(wire, usize::MAX);

        let mut out = vec![0u8; 64 * 1024];
        let n = cli.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], &payload[..]);
        // salt, length record, payload record, plus the terminating EOF
        // probe on the next length record.
        assert_eq!(cli.inner.calls, 4);
        // The payload record never transited `stage`: it still holds the
        // decrypted *length* record's leading bytes — a staged payload
        // would have overwritten them with 0x5A plaintext.
        assert_eq!(
            cli.dec.stage[..2],
            (payload.len() as u16).to_be_bytes(),
            "payload must not transit dec.stage"
        );
        assert!(cli.dec.carry.is_empty());
        assert_eq!(cli.dec.stage_pending_ct_len, 0);
    }

    /// T-read-2: an injected `Pending` at any point — mid-salt,
    /// mid-length-record, or mid-payload inside a fast read — is
    /// survived intact: rescued ciphertext resumes through `stage` and
    /// the plaintext arrives complete, in order.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fast_path_pending_resumes_through_stage() {
        let kind = CipherKind::AES_128_GCM;
        let ctx_s = Context::new_shared(ServerType::Server);
        let payload = vec![0xABu8; 100];
        let wire = server_wire(&ctx_s, kind, KEY, &[&payload]);
        // Wire offset where the payload record's ciphertext starts:
        // salt ‖ length-record.
        let payload_ct_pos = (kind.salt_len() + 2 + kind.tag_len()) as u64;

        for pend_at in [
            5u64,               // mid-salt
            payload_ct_pos - 4, // mid-length-record
            payload_ct_pos + 4, // mid-payload, inside the fast read
        ] {
            let mut cli = fast_client_frag(wire.clone(), 7);
            cli.inner.pend_at_pos = Some(pend_at);
            let mut out = vec![0u8; 4096];
            let mut saw_pending = false;
            let mut marker_at_pending = None;
            {
                let mut rb = ReadBuf::new(&mut out);
                std::future::poll_fn(|cx| {
                    let r = Pin::new(&mut cli).poll_read(cx, &mut rb);
                    if r.is_pending() {
                        saw_pending = true;
                        marker_at_pending = Some(cli.dec.stage_pending_ct_len);
                    }
                    r
                })
                .await
                .unwrap();
                assert_eq!(rb.filled(), &payload[..]);
            }
            assert!(saw_pending, "injected Pending at {pend_at} never fired");
            // The rescue marker is set only for a mid-payload fast read —
            // one 7-byte quota chunk is rescued — and cleared once the
            // record completes through the staged path.
            let expected = if pend_at > payload_ct_pos { 7 } else { 0 };
            assert_eq!(marker_at_pending, Some(expected));
            assert_eq!(cli.dec.stage_pending_ct_len, 0);
        }
    }

    /// T-read-3: a caller buffer with room for the plaintext but not the
    /// tag stays on the staged path — an exact fit fills without carry,
    /// a short buffer spills into `carry` and still delivers everything.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spare_under_need_falls_back_to_stage() {
        let kind = CipherKind::AES_128_GCM;
        let ctx_s = Context::new_shared(ServerType::Server);
        let payload = vec![0x77u8; 64];

        // caller buf == plen: no tag space → staged path, no carry.
        {
            let wire = server_wire(&ctx_s, kind, KEY, &[&payload]);
            let mut cli = fast_client_frag(wire, usize::MAX);
            let mut out = vec![0u8; 64];
            let n = cli.read(&mut out).await.unwrap();
            assert_eq!(&out[..n], &payload[..]);
            assert!(cli.dec.carry.is_empty());
        }

        // caller buf == plen - 5: staged path spills 5 bytes into carry.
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

    /// T-read-4: EOF mid-payload during a fast read — partial ciphertext
    /// is rescued into `stage` (the same state a staged read leaves at
    /// EOF), produced plaintext is delivered, `UnexpectedEof` follows,
    /// and `stage_pending_ct_len` stays 0: a terminal error leaves
    /// nothing pending to resume.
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
            cli.dec.stage_len, 10,
            "partial ciphertext must be rescued into stage"
        );
        assert_eq!(cli.dec.stage_pending_ct_len, 0);
        let err = cli.read(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(cli.dec.stage_pending_ct_len, 0);
    }

    /// T-read-5: a small-buf read spills plaintext into `carry`; once it
    /// drains, the next big-buf read resumes on the fast path —
    /// plaintext order preserved across the transition.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn carry_then_fast_path_alternation() {
        let kind = CipherKind::AES_128_GCM;
        let ctx_s = Context::new_shared(ServerType::Server);
        let p1 = vec![b'a'; 100];
        let p2 = vec![b'b'; 200];
        let wire = server_wire(&ctx_s, kind, KEY, &[&p1, &p2]);
        let mut cli = fast_client_frag(wire, usize::MAX);

        // Record 1 through a too-small buffer → staged read + carry.
        let mut small = [0u8; 30];
        let n = cli.read(&mut small).await.unwrap();
        assert_eq!(n, 30);
        assert_eq!(cli.dec.carry.len(), 70);

        // Big buffer: carry drains first, record 2 decrypts in place.
        let mut big = vec![0u8; 4096];
        let m = cli.read(&mut big).await.unwrap();
        assert_eq!(m, 70 + 200);
        assert_eq!(&big[..70], &p1[30..]);
        assert_eq!(&big[70..m], &p2[..]);
        assert!(cli.dec.carry.is_empty());
        assert_eq!(cli.dec.stage_pending_ct_len, 0);
    }

    /// T-read-6: a fast read interrupted while plaintext already sits in
    /// the caller buffer still returns `Ready(Ok)` — rescued ciphertext
    /// waits in `stage` and the record completes on the next poll.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pending_mid_fast_read_keeps_ready_with_data() {
        let kind = CipherKind::AES_128_GCM;
        let ctx_s = Context::new_shared(ServerType::Server);
        let p1 = vec![0x11u8; 100];
        let p2 = vec![0x22u8; 50];
        let wire = server_wire(&ctx_s, kind, KEY, &[&p1, &p2]);

        // Pend once the cursor is 3 bytes into record 2's ciphertext:
        // salt ‖ len-rec ‖ p1-ct ‖ len-rec ‖ 3.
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
        // One 7-byte quota chunk of record 2's ciphertext was rescued.
        assert_eq!(cli.dec.stage_pending_ct_len, 7);

        // Resume: record 2 completes through the staged path.
        {
            let mut rb = ReadBuf::new(&mut out[100..]);
            std::future::poll_fn(|cx| Pin::new(&mut cli).poll_read(cx, &mut rb))
                .await
                .unwrap();
            assert_eq!(rb.filled(), &p2[..]);
        }
        assert_eq!(cli.dec.stage_pending_ct_len, 0);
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

    /// Regression: a direct-decrypt payload read that is interrupted by
    /// a retriable `Interrupted` error must rescue the ciphertext it
    /// already consumed. Otherwise the retried read starts the record
    /// again at the middle of the wire stream and EOFs or fails its tag.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn interrupted_direct_payload_read_resumes_from_rescued_ciphertext() {
        let kind = CipherKind::AES_128_GCM;
        let ctx_s = Context::new_shared(ServerType::Server);
        // The caller buffer must fit ciphertext ‖ tag for the direct
        // path, so the read_exact target is `100 + tag_len`; the second
        // record supplies the trailing plaintext bytes.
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
        assert_eq!(cli.dec.stage_len, 0);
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
        let mut pos_at_yield = None;
        let mut rb = ReadBuf::new(&mut out);
        std::future::poll_fn(|cx| {
            polls += 1;
            let r = Pin::new(&mut cli).poll_read(cx, &mut rb);
            if r.is_pending() && pos_at_yield.is_none() {
                pos_at_yield = Some(cli.inner.r.position());
            }
            r
        })
        .await
        .unwrap();

        // The first poll stopped at the budget — exactly
        // DECRYPT_BUDGET_PER_POLL len-0 records past the salt (each is
        // a length record + tag-only payload record on the wire) —
        // instead of draining the whole flood in one call.
        let rec_wire = (2 + 2 * kind.tag_len()) as u64;
        assert_eq!(
            pos_at_yield,
            Some(kind.salt_len() as u64 + DECRYPT_BUDGET_PER_POLL as u64 * rec_wire),
            "first poll must yield at the record budget"
        );
        // The self-wake rescheduled the task immediately: the second
        // poll finishes the flood and delivers the real payload.
        assert_eq!(polls, 2);
        assert_eq!(rb.filled(), b"tail");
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
            let r = poll_encrypt(&mut enc, &mut writer, &mut cx, &[]);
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
        let first = poll_encrypt(&mut enc, &mut writer, &mut cx, &input1);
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
        let pended = poll_encrypt(&mut enc, &mut writer, &mut cx, &input2);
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
        let retried = poll_encrypt(&mut enc, &mut writer, &mut cx, &input2b);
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

        let empty = poll_encrypt(&mut enc, &mut writer, &mut cx, &[]);
        assert!(
            matches!(empty, Poll::Ready(Ok(0))),
            "empty write must complete synchronously even mid-flush: {empty:?}"
        );

        // `write_all`'s exact polling shape: non-empty input after the
        // cancelled-era empty write must yield its own count, never 0.
        let payload = [0x42u8; 7];
        writer.budget = 1 << 20;
        let written = poll_encrypt(&mut enc, &mut writer, &mut cx, &payload);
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
                poll_encrypt(&mut enc, &mut writer, &mut cx, &input1),
                Poll::Ready(Ok(40))
            ));
            assert_eq!(
                writer.sink.len(),
                8,
                "test writer must stall the first batch mid-flush"
            );

            let stuck = poll_encrypt(&mut enc, &mut writer, &mut cx, &retry);
            assert!(
                stuck.is_pending(),
                "len {}: admission must pend while the wire is blocked",
                retry.len()
            );

            writer.budget = 1 << 20;
            let retried = poll_encrypt(&mut enc, &mut writer, &mut cx, &retry);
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

    /// `out_buf` is pre-sized for a whole `WRITE_BATCH_MAX` batch —
    /// `div_ceil(WRITE_BATCH_MAX, MAX_PAYLOAD)` records (3 at 32 KiB)
    /// plus the salt — so a maximal `poll_write` never reaches
    /// `BytesMut::reserve` (a realloc + memcpy of the already-sealed
    /// ciphertext, once per batch on the hot path).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn out_buf_capacity_covers_full_batch() {
        let kind = CipherKind::AES_128_GCM;
        let cap = out_buf_capacity(kind.salt_len(), kind.tag_len());

        // Client role — the production `SsFastStream::new` sizing. A
        // maximal batch (WRITE_BATCH_MAX caller bytes, addr header
        // coalesced into record 1) seals into ≤ 3 records; capacity
        // must be identical afterwards — a reserve would have grown it.
        let mut cli = fast_client_frag(Vec::new(), usize::MAX);
        assert_eq!(cli.enc.out_buf.capacity(), cap);
        cli.write_all(&vec![0xABu8; WRITE_BATCH_MAX + 1])
            .await
            .unwrap();
        assert_eq!(
            cli.enc.out_buf.capacity(),
            cap,
            "full batch grew out_buf — reserve on the hot path"
        );

        // Server role — same production sizing via
        // `SsFastServerStream::new`.
        let (_c, s) = tokio::io::duplex(1 << 20);
        let ctx_s = Context::new_shared(ServerType::Server);
        let cfg = server_cfg();
        let srv = SsFastServerStream::new(s, kind, cfg.key(), ctx_s);
        assert_eq!(srv.enc.out_buf.capacity(), cap);

        // At exactly capacity: 3 full records fill the buffer to the
        // byte — one record less of headroom and the third seal would
        // grow it.
        let key = vec![0x33u8; kind.key_len()];
        let salt = vec![0x44u8; kind.salt_len()];
        let full = vec![0x5Au8; MAX_PAYLOAD];
        let mut enc = test_enc(kind, &key, &salt);
        for _ in 0..3 {
            enc.seal_record(&full);
        }
        assert_eq!(enc.out_buf.capacity(), cap, "3-record batch grew out_buf");
        assert_eq!(
            enc.out_buf.len(),
            cap,
            "3 records must fill out_buf exactly"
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
}
