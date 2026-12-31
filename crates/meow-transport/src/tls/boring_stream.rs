//! [`BoringTlsStream`] — BoringSSL stream wrapper providing adaptive
//! read-ahead, non-blocking bulk write batching, XTLS-Vision raw passthrough
//! switches, and opt-in multi-record bulk decryption.

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use foreign_types::ForeignTypeRef;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::Stream;

const INITIAL_READ_AHEAD: usize = 18 * 1024 + 512;
const BULK_READ_AHEAD: usize = 68 * 1024;
const TLS_RECORD_PLAINTEXT_CAP: usize = 16 * 1024;
/// Five full TLS records (`80 KiB`) so a 64 KiB bulk write plus transport
/// framing (H2 9 B, gRPC 10 B, WS 14 B, VLESS header) seals and flushes in a
/// single batch without leaving a trailing runt record for a second syscall.
const MAX_WRITE_BATCH: usize = 5 * TLS_RECORD_PLAINTEXT_CAP;
const TLS_RECORD_OVERHEAD_CAP: usize = 64;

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

    fn begin_write_batch(&mut self, expected_wire_bytes: usize) {
        debug_assert!(!self.has_pending_write());
        self.write_batching = true;
        let spare = self.write_buf.capacity() - self.write_buf.len();
        if spare < expected_wire_bytes {
            self.write_buf.reserve(expected_wire_bytes - spare);
        }
    }

    fn end_write_batch(&mut self) {
        self.write_batching = false;
    }

    fn has_pending_write(&self) -> bool {
        self.write_pos < self.write_buf.len()
    }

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
        // Never drain mid-batch: a `Pending` from `BIO_write` after BoringSSL
        // seals record N would strand ciphertext in `wpend_buf` while
        // `BoringTlsStream::poll_write` reports only records `0..N` consumed.
        if this.write_batching {
            this.write_buf.extend_from_slice(buf);
            return Poll::Ready(Ok(buf.len()));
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
    /// Direct single-record `SSL_write` returned `Pending`; BoringSSL still
    /// holds that record internally and must finish flushing it before
    /// batching or switching writes to raw passthrough.
    tls_write_pending: bool,
    pending_read_err: Option<io::Error>,
    pending_write_err: Option<io::Error>,
}

impl BoringTlsStream {
    pub(super) fn new(tls: tokio_boring::SslStream<BufferedTlsIo<Box<dyn Stream>>>) -> Self {
        Self {
            tls,
            raw_read: false,
            raw_write: false,
            bulk_read: false,
            tls_write_pending: false,
            pending_read_err: None,
            pending_write_err: None,
        }
    }

    pub(crate) fn enable_bulk_read(&mut self) -> bool {
        if self.raw_read {
            return false;
        }
        self.bulk_read = true;
        true
    }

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

    fn poll_seal_record(
        &mut self,
        cx: &mut Context<'_>,
        record: &[u8],
        batch_err: &mut Option<io::Error>,
    ) -> Option<usize> {
        debug_assert!(record.len() <= TLS_RECORD_PLAINTEXT_CAP);
        let mut done = 0usize;
        while done < record.len() {
            match Pin::new(&mut self.tls).poll_write(cx, &record[done..]) {
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => {
                    done += n;
                    self.tls_write_pending = false;
                }
                Poll::Pending => {
                    self.tls_write_pending = true;
                    break;
                }
                Poll::Ready(Err(e)) => {
                    self.tls_write_pending = false;
                    *batch_err = Some(e);
                    break;
                }
            }
        }
        (done > 0).then_some(done)
    }
}

impl AsyncRead for BoringTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.tls.ssl().pending() == 0 {
            if let Some(err) = this.pending_read_err.take() {
                return Poll::Ready(Err(err));
            }
            if this.raw_read {
                return Pin::new(this.tls.get_mut()).poll_read(cx, buf);
            }
        }

        let before = buf.filled().len();
        ready!(Pin::new(&mut this.tls).poll_read(cx, buf))?;
        if !this.bulk_read || this.raw_read || buf.filled().len() == before {
            return Poll::Ready(Ok(()));
        }

        while buf.remaining() > 0
            && (this.tls.ssl().pending() > 0 || this.tls.get_ref().has_complete_tls_record())
        {
            let prev = buf.filled().len();
            match Pin::new(&mut this.tls).poll_read(cx, buf) {
                Poll::Ready(Ok(())) => {
                    if buf.filled().len() == prev {
                        break;
                    }
                }
                Poll::Pending => break,
                Poll::Ready(Err(e)) => {
                    this.pending_read_err = Some(e);
                    break;
                }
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
        if let Some(err) = this.pending_write_err.take() {
            return Poll::Ready(Err(err));
        }
        if this.raw_write {
            return Pin::new(this.tls.get_mut()).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.tls_write_pending || buf.len() <= TLS_RECORD_PLAINTEXT_CAP {
            let res = Pin::new(&mut this.tls).poll_write(cx, buf);
            this.tls_write_pending = res.is_pending();
            return res;
        }

        let chunk_len = buf.len().min(MAX_WRITE_BATCH);
        let records = chunk_len.div_ceil(TLS_RECORD_PLAINTEXT_CAP);
        let mut written = 0usize;
        let mut batch_err = None;
        this.tls
            .get_mut()
            .begin_write_batch(chunk_len + records * TLS_RECORD_OVERHEAD_CAP);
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
                    this.tls_write_pending = false;
                    batch_err = Some(e);
                    break;
                }
            }
        }
        this.tls.get_mut().end_write_batch();

        if written == 0 {
            return match batch_err {
                Some(e) => Poll::Ready(Err(e)),
                None => Poll::Pending,
            };
        }
        this.pending_write_err = batch_err;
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
        if let Some(err) = this.pending_write_err.take() {
            return Poll::Ready(Err(err));
        }
        if this.raw_write {
            return Pin::new(this.tls.get_mut()).poll_write_vectored(cx, bufs);
        }
        if this.tls_write_pending {
            let buf = bufs
                .iter()
                .find(|b| !b.is_empty())
                .map_or(&[][..], |b| &**b);
            return Pin::new(this).poll_write(cx, buf);
        }

        let mut non_empty = 0usize;
        let mut first_slice: &[u8] = &[];
        let mut total = 0usize;
        for b in bufs {
            if !b.is_empty() {
                if non_empty == 0 {
                    first_slice = b;
                }
                non_empty += 1;
                total = total.saturating_add(b.len());
            }
        }
        if non_empty == 0 {
            return Poll::Ready(Ok(0));
        }
        if non_empty == 1 {
            return Pin::new(this).poll_write(cx, first_slice);
        }

        // Coalesce multi-slice writes (such as `h2` `[9 B header, payload]`
        // frames) across `IoSlice` boundaries into full 16 KiB TLS records in
        // one buffered batch so `h2`/`tokio_util::io::poll_write_buf` does not
        // fall back to 1 KiB + 15 KiB split records and double syscalls.
        let chunk_len = total.min(MAX_WRITE_BATCH);
        let records = chunk_len.div_ceil(TLS_RECORD_PLAINTEXT_CAP);
        let mut stage = [0u8; TLS_RECORD_PLAINTEXT_CAP];
        let mut stage_len = 0usize;
        let mut remaining = chunk_len;
        let mut written = 0usize;
        let mut batch_err = None;

        this.tls
            .get_mut()
            .begin_write_batch(chunk_len + records * TLS_RECORD_OVERHEAD_CAP);

        'outer: for b in bufs {
            if remaining == 0 {
                break;
            }
            let take_total = b.len().min(remaining);
            let mut slice = &b[..take_total];
            remaining -= take_total;

            while !slice.is_empty() {
                if stage_len == 0 && slice.len() >= TLS_RECORD_PLAINTEXT_CAP {
                    let record = &slice[..TLS_RECORD_PLAINTEXT_CAP];
                    match this.poll_seal_record(cx, record, &mut batch_err) {
                        Some(n) => {
                            written += n;
                            if n < record.len() {
                                break 'outer;
                            }
                            slice = &slice[TLS_RECORD_PLAINTEXT_CAP..];
                        }
                        None => break 'outer,
                    }
                } else {
                    let copy_n = (TLS_RECORD_PLAINTEXT_CAP - stage_len).min(slice.len());
                    stage[stage_len..stage_len + copy_n].copy_from_slice(&slice[..copy_n]);
                    stage_len += copy_n;
                    slice = &slice[copy_n..];
                    if stage_len == TLS_RECORD_PLAINTEXT_CAP {
                        match this.poll_seal_record(cx, &stage, &mut batch_err) {
                            Some(n) => {
                                written += n;
                                stage_len = 0;
                                if n < TLS_RECORD_PLAINTEXT_CAP {
                                    break 'outer;
                                }
                            }
                            None => {
                                stage_len = 0;
                                break 'outer;
                            }
                        }
                    }
                }
            }
        }

        if stage_len > 0 && batch_err.is_none() && !this.tls_write_pending {
            if let Some(n) = this.poll_seal_record(cx, &stage[..stage_len], &mut batch_err) {
                written += n;
            }
        }
        this.tls.get_mut().end_write_batch();

        if written == 0 {
            return match batch_err {
                Some(e) => Poll::Ready(Err(e)),
                None => Poll::Pending,
            };
        }
        this.pending_write_err = batch_err;
        match this.tls.get_mut().poll_drain_write(cx) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            _ => Poll::Ready(Ok(written)),
        }
    }

    fn is_write_vectored(&self) -> bool {
        !self.raw_write || self.tls.get_ref().is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.tls.get_ref().has_pending_write() {
            ready!(this.tls.get_mut().poll_drain_write(cx))?;
        }
        if let Some(err) = this.pending_write_err.take() {
            return Poll::Ready(Err(err));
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
        if let Some(err) = this.pending_write_err.take() {
            return Poll::Ready(Err(err));
        }
        if this.raw_write {
            return Pin::new(this.tls.get_mut()).poll_shutdown(cx);
        }
        Pin::new(&mut this.tls).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::server::{TlsServer, TlsServerConfig};
    use crate::tls::{TlsConfig, TlsLayer};
    use crate::Transport;
    use std::collections::VecDeque;
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    struct CountingIo {
        reads: VecDeque<Vec<u8>>,
        read_calls: Arc<AtomicUsize>,
        writes: Arc<Mutex<Vec<Vec<u8>>>>,
        max_write: usize,
        pend_writes: bool,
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
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.pend_writes {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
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
        wire.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 100]);
        wire.extend_from_slice(&[0xAA; 100]);
        wire.extend_from_slice(b"raw-tail");

        let mut io = BufferedTlsIo::new(CountingIo {
            reads: VecDeque::from([wire]),
            read_calls: Arc::clone(&read_calls),
            writes: Arc::new(Mutex::new(Vec::new())),
            max_write: 65536,
            pend_writes: false,
        });

        let mut hdr = [0u8; 5];
        io.read_exact(&mut hdr).await.unwrap();
        assert_eq!(&hdr, &[0x17, 0x03, 0x03, 0x00, 100]);
        let mut body = [0u8; 100];
        io.read_exact(&mut body).await.unwrap();
        assert_eq!(body, [0xAA; 100]);
        assert_eq!(read_calls.load(Ordering::Relaxed), 1);

        io.enter_read_passthrough();
        let mut raw = [0u8; 8];
        io.read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, b"raw-tail");
        assert_eq!(io.read_buf.capacity(), 0);
        assert_eq!(read_calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn buffered_tls_io_batches_writes_without_draining_mid_batch() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let mut io = BufferedTlsIo::new(CountingIo {
            reads: VecDeque::new(),
            read_calls: Arc::new(AtomicUsize::new(0)),
            writes: Arc::clone(&writes),
            max_write: 128 * 1024,
            pend_writes: true,
        });

        io.begin_write_batch(32 * 1024);
        for _ in 0..5 {
            io.write_all(&[0x11; 16 * 1024 + 512]).await.unwrap();
        }
        io.end_write_batch();
        assert!(writes.lock().unwrap().is_empty());
        assert_eq!(io.write_buf.len(), 5 * (16 * 1024 + 512));

        io.inner.pend_writes = false;
        io.flush().await.unwrap();

        let recorded = writes.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].len(), 5 * (16 * 1024 + 512));
    }

    struct ThrottledDuplex {
        inner: DuplexStream,
        throttle_writes: Arc<AtomicBool>,
        max_write: usize,
        flip_pend: bool,
        corrupt_tail: Arc<AtomicBool>,
    }

    impl AsyncRead for ThrottledDuplex {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let before = buf.filled().len();
            ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
            if self.corrupt_tail.swap(false, Ordering::SeqCst) && buf.filled().len() > before {
                let last = buf.filled().len() - 1;
                buf.filled_mut()[last] ^= 0xFF;
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for ThrottledDuplex {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.throttle_writes.load(Ordering::Relaxed) {
                self.flip_pend = !self.flip_pend;
                if self.flip_pend {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let limit = buf.len().min(self.max_write);
                return Pin::new(&mut self.inner).poll_write(cx, &buf[..limit]);
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    async fn duplex_tls_pair() -> (
        Box<dyn Stream>,
        Box<dyn Stream>,
        Arc<AtomicBool>,
        Arc<AtomicBool>,
    ) {
        let generated = rcgen::generate_simple_self_signed(vec!["example.test".into()]).unwrap();
        let server = TlsServer::new(&TlsServerConfig {
            certificate_chain_pem: generated.cert.pem().into_bytes(),
            private_key_pem: generated.key_pair.serialize_pem().into_bytes(),
            alpn: vec![],
        })
        .unwrap();
        let client_layer = TlsLayer::new(&TlsConfig {
            skip_cert_verify: true,
            ..TlsConfig::new("example.test")
        })
        .unwrap();

        let (c_raw, s_raw) = tokio::io::duplex(256 * 1024);
        let throttle = Arc::new(AtomicBool::new(false));
        let corrupt = Arc::new(AtomicBool::new(false));
        let c_wrapped = ThrottledDuplex {
            inner: c_raw,
            throttle_writes: Arc::clone(&throttle),
            max_write: 1024,
            flip_pend: false,
            corrupt_tail: Arc::clone(&corrupt),
        };
        let (c_res, s_res) = tokio::join!(
            client_layer.connect(Box::new(c_wrapped)),
            server.accept(Box::new(s_raw)),
        );
        (c_res.unwrap(), s_res.unwrap(), throttle, corrupt)
    }

    #[tokio::test]
    async fn boring_stream_batched_and_moving_writes_survive_backpressure() {
        let (mut client, mut server, throttle, _corrupt) = duplex_tls_pair().await;
        assert!(crate::enable_bulk_read(&mut *server));
        throttle.store(true, Ordering::Relaxed);

        let reader = tokio::spawn(async move {
            let mut received = Vec::new();
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = server.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..n]);
            }
            received
        });

        let mut expected = Vec::new();
        // 1) 64 KiB batched write followed immediately by a different tiny buffer
        // while the batch is still draining under backpressure.
        let big: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
        let n = client.write(&big).await.unwrap();
        assert_eq!(n, big.len());
        expected.extend_from_slice(&big);

        let tiny = [0x5Au8; 37];
        client.write_all(&tiny).await.unwrap();
        expected.extend_from_slice(&tiny);

        // 2) Single-record (`<= 16 KiB`) write retried from a relocated heap buffer
        // after `Pending` (`ACCEPT_MOVING_WRITE_BUFFER`).
        let single_data = vec![0xA5u8; 8192];
        let mut relocated = single_data.clone();
        let mut written_single = false;
        std::future::poll_fn(
            |cx| match Pin::new(&mut *client).poll_write(cx, &relocated) {
                Poll::Pending => {
                    let mut moved = Vec::with_capacity(relocated.len() + 64);
                    moved.extend_from_slice(&relocated);
                    relocated = moved;
                    Poll::Pending
                }
                Poll::Ready(Ok(n)) => {
                    assert_eq!(n, 8192);
                    written_single = true;
                    Poll::Ready(())
                }
                Poll::Ready(Err(e)) => panic!("moving write buffer retry failed: {e}"),
            },
        )
        .await;
        assert!(written_single);
        expected.extend_from_slice(&single_data);

        client.shutdown().await.unwrap();
        let got = reader.await.unwrap();
        assert_eq!(got, expected);
    }

    #[tokio::test]
    async fn boring_stream_bulk_read_preserves_valid_prefix_before_corrupt_record_error() {
        let (mut client, mut server, _throttle, corrupt) = duplex_tls_pair().await;
        assert!(crate::enable_bulk_read(&mut *client));

        let rec1 = vec![0x31u8; 4096];
        let rec2 = vec![0x32u8; 4096];
        server.write_all(&rec1).await.unwrap();
        server.flush().await.unwrap();
        server.write_all(&rec2).await.unwrap();
        server.flush().await.unwrap();

        corrupt.store(true, Ordering::SeqCst);
        let mut out = vec![0u8; 16 * 1024];
        let n = client.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], &rec1[..]);

        let err = client.read(&mut out).await.unwrap_err();
        assert_ne!(err.kind(), io::ErrorKind::WouldBlock);
    }

    #[tokio::test]
    async fn boring_stream_vectored_writes_coalesce_h2_frames_into_single_batch() {
        struct WriteRecorder {
            inner: DuplexStream,
            recording: Arc<AtomicBool>,
            writes: Arc<Mutex<Vec<usize>>>,
        }

        impl AsyncRead for WriteRecorder {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for WriteRecorder {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let n = ready!(Pin::new(&mut self.inner).poll_write(cx, buf))?;
                if self.recording.load(Ordering::Relaxed) {
                    self.writes.lock().unwrap().push(n);
                }
                Poll::Ready(Ok(n))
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

        let generated = rcgen::generate_simple_self_signed(vec!["example.test".into()]).unwrap();
        let server_tls = TlsServer::new(&TlsServerConfig {
            certificate_chain_pem: generated.cert.pem().into_bytes(),
            private_key_pem: generated.key_pair.serialize_pem().into_bytes(),
            alpn: vec![],
        })
        .unwrap();
        let client_layer = TlsLayer::new(&TlsConfig {
            skip_cert_verify: true,
            ..TlsConfig::new("example.test")
        })
        .unwrap();

        let (c_raw, s_raw) = tokio::io::duplex(256 * 1024);
        let recording = Arc::new(AtomicBool::new(false));
        let writes = Arc::new(Mutex::new(Vec::new()));
        let c_rec = WriteRecorder {
            inner: c_raw,
            recording: Arc::clone(&recording),
            writes: Arc::clone(&writes),
        };
        let (c_res, s_res) = tokio::join!(
            client_layer.connect(Box::new(c_rec)),
            server_tls.accept(Box::new(s_raw)),
        );
        let mut client = c_res.unwrap();
        let mut server = s_res.unwrap();
        assert!(crate::enable_bulk_read(&mut *server));
        assert!(client.is_write_vectored());
        recording.store(true, Ordering::Relaxed);

        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            server.read_to_end(&mut got).await.unwrap();
            got
        });

        let hdr1 = vec![0x11u8; 256];
        let body1 = vec![0x22u8; 16_137];
        let hdr2 = vec![0x33u8; 256];
        let body2 = vec![0x44u8; 16_137];
        let slices1 = [
            io::IoSlice::new(&hdr1),
            io::IoSlice::new(&body1),
            io::IoSlice::new(&hdr2),
            io::IoSlice::new(&body2),
        ];
        let n1 =
            std::future::poll_fn(|cx| Pin::new(&mut *client).poll_write_vectored(cx, &slices1))
                .await
                .unwrap();
        assert_eq!(n1, 32_786);
        client.flush().await.unwrap();

        {
            let recorded = writes.lock().unwrap();
            assert_eq!(
                recorded.len(),
                1,
                "expected 1 coalesced write, got {recorded:?}"
            );
            // 32,786 B packs into 2 full 16 KiB TLS 1.3 records + 18 B tail (3 records, not 4).
            assert_eq!(recorded[0], 32_786 + 3 * 22);
        }
        writes.lock().unwrap().clear();

        let hdr3 = vec![0x55u8; 256];
        let body3 = vec![0x66u8; 65_289];
        let slices2 = [io::IoSlice::new(&hdr3), io::IoSlice::new(&body3)];
        let n2 =
            std::future::poll_fn(|cx| Pin::new(&mut *client).poll_write_vectored(cx, &slices2))
                .await
                .unwrap();
        assert_eq!(n2, 65_545);
        client.flush().await.unwrap();

        {
            let recorded = writes.lock().unwrap();
            assert_eq!(
                recorded.len(),
                1,
                "expected 1 coalesced write, got {recorded:?}"
            );
            // 65,545 B packs into 4 full 16 KiB TLS 1.3 records + 9 B tail (5 records).
            assert_eq!(recorded[0], 65_545 + 5 * 22);
        }

        recording.store(false, Ordering::Relaxed);
        client.shutdown().await.unwrap();

        let mut expected = Vec::with_capacity(32_786 + 65_545);
        expected.extend_from_slice(&hdr1);
        expected.extend_from_slice(&body1);
        expected.extend_from_slice(&hdr2);
        expected.extend_from_slice(&body2);
        expected.extend_from_slice(&hdr3);
        expected.extend_from_slice(&body3);
        assert_eq!(reader.await.unwrap(), expected);
    }
}
