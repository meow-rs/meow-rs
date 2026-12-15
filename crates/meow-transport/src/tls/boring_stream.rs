//! [`BoringTlsStream`] — the stream [`TlsLayer`](super::TlsLayer) and
//! [`TlsServer`](super::TlsServer) hand out on the BoringSSL path, with:
//!
//! * **Adaptive read-ahead ([`BufferedTlsIo`])** — BoringSSL does not implement
//!   TLS read-ahead (`SSL_read` asks the BIO for 5 header bytes, then the
//!   record body).  Buffering the underlying stream turns 8 `recv()` syscalls
//!   per 64 KiB into 1, starting at 18.5 KiB (one max TLS record) and widening
//!   to 68 KiB (four full records) once bulk traffic saturates a read.
//! * **On-demand bulk write coalescing** — small writes (`<= 16 KiB`) pass
//!   straight through without an extra copy; bulk writes (`> 16 KiB`, up to
//!   64 KiB) seal multiple TLS records into a reusable scratch buffer and flush
//!   them to the transport in one `send()` syscall.
//! * **XTLS-Vision one-way switches to raw passthrough**
//!   ([`crate::enable_raw_read_passthrough`] /
//!   [`crate::enable_raw_write_passthrough`]) — BoringSSL still has zero
//!   internal TLS read-ahead (`SSL_has_pending == 0` at a clean record
//!   boundary), and any raw bytes read ahead past the switch point remain
//!   untouched in [`BufferedTlsIo`]'s read buffer and drain verbatim before
//!   delegating straight to the underlying transport.
//! * **Opt-in multi-record bulk decryption** ([`crate::enable_bulk_read`]) —
//!   once a caller guarantees raw read passthrough will never be requested
//!   (for example Vision after `PaddingCommand::End`, or AnyTLS/Trojan),
//!   `poll_read` decrypts every complete TLS record already buffered in RAM
//!   into the caller's `ReadBuf` in one poll.

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use foreign_types::ForeignTypeRef;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::Stream;

/// Initial read-ahead allocation: fits the largest legal TLS 1.3 record
/// (16 KiB plaintext + overhead, up to 18 KiB wire ceiling) in one `recv()`
/// without inflating idle TLS connections.
const INITIAL_READ_AHEAD: usize = 18 * 1024 + 512;
/// Bulk read-ahead capacity once a read saturates `INITIAL_READ_AHEAD`:
/// holds four full 16 KiB TLS records plus headers/tags in one `recv()`.
const BULK_READ_AHEAD: usize = 68 * 1024;
/// Single TLS 1.3 record plaintext ceiling; writes at or below this size go
/// straight through without activating the coalescing scratch.
const TLS_RECORD_PLAINTEXT_CAP: usize = 16 * 1024;
/// Maximum plaintext sealed into one coalesced write batch (four records).
const MAX_WRITE_BATCH: usize = 4 * TLS_RECORD_PLAINTEXT_CAP;
/// Hard ceiling on `write_buf` while batching before draining to `inner`
/// (generous per-record headroom covers both TLS 1.3 AEAD and TLS 1.2 CBC).
const WRITE_BATCH_WIRE_CAP: usize = MAX_WRITE_BATCH + 4 * 256;

/// Transport wrapper underneath `tokio_boring::SslStream` supplying adaptive
/// read-ahead and on-demand bulk write coalescing while preserving lossless
/// raw-passthrough transitions.
pub(crate) struct BufferedTlsIo<S> {
    inner: S,
    read_buf: Vec<u8>,
    read_pos: usize,
    read_end: usize,
    grow_read_buf: bool,
    read_passthrough: bool,
    write_buf: Vec<u8>,
    write_pos: usize,
    write_batching: bool,
    write_passthrough: bool,
}

impl<S> BufferedTlsIo<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self {
            inner,
            read_buf: Vec::new(),
            read_pos: 0,
            read_end: 0,
            grow_read_buf: false,
            read_passthrough: false,
            write_buf: Vec::new(),
            write_pos: 0,
            write_batching: false,
            write_passthrough: false,
        }
    }

    pub(crate) fn enter_read_passthrough(&mut self) {
        self.read_passthrough = true;
        if self.read_pos == self.read_end {
            self.read_pos = 0;
            self.read_end = 0;
            self.read_buf = Vec::new();
        }
    }

    pub(crate) fn enter_write_passthrough(&mut self) {
        self.write_passthrough = true;
        self.write_batching = false;
        if self.write_pos == self.write_buf.len() {
            self.write_pos = 0;
            self.write_buf = Vec::new();
        }
    }

    fn set_write_batching(&mut self, enabled: bool) {
        self.write_batching = enabled;
    }

    fn has_pending_write(&self) -> bool {
        self.write_pos < self.write_buf.len()
    }

    /// True when `read_buf` already holds at least one complete 5-byte-framed
    /// TLS record in RAM so another `SSL_read` can decrypt without issuing a
    /// socket `recv()`.
    fn has_complete_tls_record(&self) -> bool {
        let avail = self.read_end - self.read_pos;
        if avail < 5 {
            return false;
        }
        let body_len = u16::from_be_bytes([
            self.read_buf[self.read_pos + 3],
            self.read_buf[self.read_pos + 4],
        ]) as usize;
        avail >= 5 + body_len
    }

    fn drain_read_buf(&mut self, buf: &mut ReadBuf<'_>) -> bool {
        let avail = self.read_end - self.read_pos;
        if avail == 0 {
            return false;
        }
        let take = avail.min(buf.remaining());
        buf.put_slice(&self.read_buf[self.read_pos..self.read_pos + take]);
        self.read_pos += take;
        if self.read_pos == self.read_end {
            self.read_pos = 0;
            self.read_end = 0;
            if self.read_passthrough {
                self.read_buf = Vec::new();
            }
        }
        true
    }
}

impl<S: AsyncWrite + Unpin> BufferedTlsIo<S> {
    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "boring tls: zero write while draining batch",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_pos += n,
            }
        }
        self.write_pos = 0;
        if self.write_passthrough {
            self.write_buf = Vec::new();
        } else {
            self.write_buf.clear();
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for BufferedTlsIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.drain_read_buf(buf) {
            return Poll::Ready(Ok(()));
        }
        if this.read_passthrough {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }

        if this.read_buf.is_empty() {
            this.read_buf.resize(INITIAL_READ_AHEAD, 0);
        } else if this.grow_read_buf && this.read_buf.len() < BULK_READ_AHEAD {
            this.read_buf.resize(BULK_READ_AHEAD, 0);
            this.grow_read_buf = false;
        }

        let mut rb = ReadBuf::new(&mut this.read_buf);
        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
        let n = rb.filled().len();
        if n == 0 {
            return Poll::Ready(Ok(()));
        }
        if n == this.read_buf.len() && this.read_buf.len() < BULK_READ_AHEAD {
            this.grow_read_buf = true;
        }
        let take = n.min(buf.remaining());
        buf.put_slice(&this.read_buf[..take]);
        if take < n {
            this.read_pos = take;
            this.read_end = n;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for BufferedTlsIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_batching {
            if this.write_buf.len() + buf.len() <= WRITE_BATCH_WIRE_CAP {
                if this.write_buf.capacity() < WRITE_BATCH_WIRE_CAP {
                    this.write_buf
                        .reserve(WRITE_BATCH_WIRE_CAP - this.write_buf.len());
                }
                this.write_buf.extend_from_slice(buf);
                return Poll::Ready(Ok(buf.len()));
            }
            ready!(this.poll_drain_write(cx))?;
            if buf.len() <= WRITE_BATCH_WIRE_CAP {
                this.write_buf.extend_from_slice(buf);
                return Poll::Ready(Ok(buf.len()));
            }
        }
        ready!(this.poll_drain_write(cx))?;
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_drain_write(cx))?;
        Pin::new(&mut this.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        !self.has_pending_write() && self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_write(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_write(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

pub(crate) struct BoringTlsStream {
    tls: tokio_boring::SslStream<BufferedTlsIo<Box<dyn Stream>>>,
    raw_read: bool,
    raw_write: bool,
    bulk_read: bool,
    /// The last TLS `poll_write` returned `Pending`: BoringSSL still holds
    /// a sealed record that must reach the transport before any raw byte.
    tls_write_pending: bool,
}

impl BoringTlsStream {
    pub(super) fn new(tls: tokio_boring::SslStream<BufferedTlsIo<Box<dyn Stream>>>) -> Self {
        Self {
            tls,
            raw_read: false,
            raw_write: false,
            bulk_read: false,
            tls_write_pending: false,
        }
    }

    /// Opt in to decrypting multiple already-buffered TLS records per
    /// `poll_read`. Only safe once the caller commits never to request raw
    /// read passthrough.
    pub(crate) fn enable_bulk_read(&mut self) -> bool {
        if self.raw_read {
            return false;
        }
        self.bulk_read = true;
        true
    }

    /// Read from the transport under TLS from now on, after any plaintext
    /// left over from the current record.  Refuses (returns `false`,
    /// staying on TLS) if BoringSSL has already buffered bytes past that
    /// record — only possible if the caller read beyond the peer's switch
    /// point, and those bytes could not be handed back.
    pub(crate) fn enable_raw_read_passthrough(&mut self) -> bool {
        if self.bulk_read {
            tracing::warn!("BoringSSL raw read switch refused: bulk multi-record read enabled");
            return false;
        }
        let ssl = self.tls.ssl();
        // SAFETY: `ssl` is the live `SSL` owned by `self.tls`;
        // `SSL_has_pending` only reads its buffer lengths.
        let stranded =
            ssl.pending() == 0 && unsafe { boring_sys::SSL_has_pending(ssl.as_ptr()) } != 0;
        if stranded {
            tracing::warn!("BoringSSL raw read switch refused: ciphertext already buffered");
            return false;
        }
        self.raw_read = true;
        self.tls.get_mut().enter_read_passthrough();
        tracing::debug!("BoringSSL TLS raw read passthrough enabled");
        true
    }

    /// Write to the transport under TLS from now on.  Refuses (returns
    /// `false`) while a TLS write is still pending inside BoringSSL.
    pub(crate) fn enable_raw_write_passthrough(&mut self) -> bool {
        if self.tls_write_pending {
            tracing::warn!("BoringSSL raw write switch refused: a TLS record is still pending");
            return false;
        }
        self.raw_write = true;
        self.tls.get_mut().enter_write_passthrough();
        tracing::debug!("BoringSSL TLS raw write passthrough enabled");
        true
    }
}

impl AsyncRead for BoringTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // With plaintext pending, `SSL_read` serves it without touching the
        // transport; with none, it would pull the next record header —
        // which, once switched, is the peer's raw data (sitting in
        // `BufferedTlsIo`'s read buffer or in `inner`).
        if this.raw_read && this.tls.ssl().pending() == 0 {
            return Pin::new(this.tls.get_mut()).poll_read(cx, buf);
        }

        let before = buf.filled().len();
        ready!(Pin::new(&mut this.tls).poll_read(cx, buf))?;
        if !this.bulk_read || this.raw_read || buf.filled().len() == before {
            return Poll::Ready(Ok(()));
        }

        // Multi-record bulk mode: decrypt any additional complete TLS records
        // already sitting in `BufferedTlsIo`'s RAM buffer (zero extra syscalls).
        while buf.remaining() > 0
            && (this.tls.ssl().pending() > 0 || this.tls.get_ref().has_complete_tls_record())
        {
            let prev = buf.filled().len();
            match Pin::new(&mut this.tls).poll_read(cx, buf) {
                Poll::Ready(Ok(())) => {
                    if buf.filled().len() == prev {
                        // Peer EOF / close_notify after valid plaintext: return
                        // the plaintext already placed in `buf`; the next call
                        // will surface EOF cleanly.
                        break;
                    }
                }
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for BoringTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.tls.get_ref().has_pending_write() {
            ready!(this.tls.get_mut().poll_drain_write(cx))?;
        }
        if this.raw_write {
            return Pin::new(this.tls.get_mut()).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if buf.len() <= TLS_RECORD_PLAINTEXT_CAP {
            let res = Pin::new(&mut this.tls).poll_write(cx, buf);
            this.tls_write_pending = res.is_pending();
            return res;
        }

        // Bulk write: seal up to `MAX_WRITE_BATCH` (4 records) into
        // `BufferedTlsIo::write_buf`, then flush all records in one syscall.
        let chunk_len = buf.len().min(MAX_WRITE_BATCH);
        let mut written = 0usize;
        this.tls.get_mut().set_write_batching(true);
        while written < chunk_len {
            match Pin::new(&mut this.tls).poll_write(cx, &buf[written..chunk_len]) {
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => {
                    written += n;
                    this.tls_write_pending = false;
                }
                Poll::Pending => {
                    this.tls_write_pending = true;
                    break;
                }
                Poll::Ready(Err(e)) => {
                    this.tls.get_mut().set_write_batching(false);
                    this.tls_write_pending = false;
                    return Poll::Ready(Err(e));
                }
            }
        }
        this.tls.get_mut().set_write_batching(false);

        if written == 0 {
            return Poll::Pending;
        }
        // Records are already sealed into `write_buf`; drive the transport now
        // and report `written` even on `Pending` (next write/flush/shutdown
        // finishes draining before accepting new bytes).
        match this.tls.get_mut().poll_drain_write(cx) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            _ => Poll::Ready(Ok(written)),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.tls.get_ref().has_pending_write() {
            ready!(this.tls.get_mut().poll_drain_write(cx))?;
        }
        if this.raw_write {
            return Pin::new(this.tls.get_mut()).poll_write_vectored(cx, bufs);
        }
        // `SslStream` has no vectored path: seal the first non-empty
        // slice, exactly like tokio's default `poll_write_vectored`.
        let buf = bufs
            .iter()
            .find(|b| !b.is_empty())
            .map_or(&[][..], |b| &**b);
        Pin::new(this).poll_write(cx, buf)
    }

    fn is_write_vectored(&self) -> bool {
        self.raw_write && self.tls.get_ref().is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.tls.get_ref().has_pending_write() {
            ready!(this.tls.get_mut().poll_drain_write(cx))?;
        }
        if this.raw_write {
            return Pin::new(this.tls.get_mut()).poll_flush(cx);
        }
        Pin::new(&mut this.tls).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.tls.get_ref().has_pending_write() {
            ready!(this.tls.get_mut().poll_drain_write(cx))?;
        }
        // The peer now reads this direction raw: a close_notify record
        // would land in its plaintext, so close the transport directly.
        if this.raw_write {
            return Pin::new(this.tls.get_mut()).poll_shutdown(cx);
        }
        Pin::new(&mut this.tls).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct CountingIo {
        reads: VecDeque<Vec<u8>>,
        read_calls: Arc<AtomicUsize>,
        writes: Arc<Mutex<Vec<Vec<u8>>>>,
        max_write: usize,
    }

    impl AsyncRead for CountingIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.read_calls.fetch_add(1, Ordering::Relaxed);
            if let Some(mut chunk) = self.reads.pop_front() {
                let take = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..take]);
                if take < chunk.len() {
                    self.reads.push_front(chunk.split_off(take));
                }
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for CountingIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let take = buf.len().min(self.max_write);
            self.writes.lock().unwrap().push(buf[..take].to_vec());
            Poll::Ready(Ok(take))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn buffered_tls_io_read_ahead_coalesces_header_and_body_and_widens() {
        let read_calls = Arc::new(AtomicUsize::new(0));
        let mut wire = Vec::new();
        // Record 1: 5B header + 100B body, followed immediately by raw tail.
        wire.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 100]);
        wire.extend_from_slice(&[0xAA; 100]);
        wire.extend_from_slice(b"raw-tail");

        let mut io = BufferedTlsIo::new(CountingIo {
            reads: VecDeque::from([wire]),
            read_calls: Arc::clone(&read_calls),
            writes: Arc::new(Mutex::new(Vec::new())),
            max_write: 65536,
        });

        let mut hdr = [0u8; 5];
        io.read_exact(&mut hdr).await.unwrap();
        assert_eq!(&hdr, &[0x17, 0x03, 0x03, 0x00, 100]);
        let mut body = [0u8; 100];
        io.read_exact(&mut body).await.unwrap();
        assert_eq!(body, [0xAA; 100]);
        // Header + body served from a single underlying poll_read.
        assert_eq!(read_calls.load(Ordering::Relaxed), 1);

        // Raw switch must deliver the already-buffered "raw-tail" verbatim and
        // free the read-ahead buffer once drained.
        io.enter_read_passthrough();
        let mut raw = [0u8; 8];
        io.read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, b"raw-tail");
        assert_eq!(io.read_buf.capacity(), 0);
        assert_eq!(read_calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn buffered_tls_io_batches_writes_and_drains_in_one_call() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let mut io = BufferedTlsIo::new(CountingIo {
            reads: VecDeque::new(),
            read_calls: Arc::new(AtomicUsize::new(0)),
            writes: Arc::clone(&writes),
            max_write: 128 * 1024,
        });

        io.set_write_batching(true);
        io.write_all(&[0x11; 16 * 1024]).await.unwrap();
        io.write_all(&[0x22; 16 * 1024]).await.unwrap();
        assert!(writes.lock().unwrap().is_empty());
        io.set_write_batching(false);
        io.flush().await.unwrap();

        let recorded = writes.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].len(), 32 * 1024);
    }
}
