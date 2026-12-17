//! StreamReader - 独立的流读取器
//!
//! 负责从 Session 接收数据并提供给上层读取
//! 与 Stream 的写入操作完全分离

use crate::session::session::PendingBytes;
use bytes::Bytes;
use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex as StdMutex};
use tokio::sync::{Notify, mpsc};

/// Client receive-channel marks. Payload bytes never ride this channel:
/// a data mark only says the stream's single slot was filled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientRxMark {
    Data,
    End,
}

pub(crate) const CLIENT_RECV_WINDOW_FRAMES: usize = 4;

#[derive(Debug)]
struct ClientRecvItem {
    seq: u64,
    bytes: Bytes,
    offset: usize,
    reading: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientDeliveryOutcome {
    Consumed,
    Revoked,
}

struct ClientRecvSlotInner {
    queue: VecDeque<ClientRecvItem>,
    next_seq: u64,
    completed_through: u64,
    retired: bool,
}

/// Event-synchronous client demux occupancy. Bytes/items enter at slot
/// insertion and leave only at final consumption or revocation — never at
/// channel dequeue.
#[derive(Debug, Default)]
pub(crate) struct ClientDemuxMeter {
    current_bytes: std::sync::atomic::AtomicUsize,
    current_items: std::sync::atomic::AtomicUsize,
    hwm_bytes: std::sync::atomic::AtomicUsize,
    hwm_items: std::sync::atomic::AtomicUsize,
}

impl ClientDemuxMeter {
    fn add(&self, bytes: usize) {
        use std::sync::atomic::Ordering::Relaxed;
        let bytes_now = self.current_bytes.fetch_add(bytes, Relaxed) + bytes;
        let items_now = self.current_items.fetch_add(1, Relaxed) + 1;
        self.hwm_bytes.fetch_max(bytes_now, Relaxed);
        self.hwm_items.fetch_max(items_now, Relaxed);
    }

    fn remove(&self, bytes: usize) {
        use std::sync::atomic::Ordering::Relaxed;
        if bytes != 0 {
            self.current_bytes.fetch_sub(bytes, Relaxed);
        }
        self.current_items.fetch_sub(1, Relaxed);
    }

    pub(crate) fn snapshot(&self) -> (usize, usize, usize, usize) {
        use std::sync::atomic::Ordering::Relaxed;
        (
            self.current_bytes.load(Relaxed),
            self.current_items.load(Relaxed),
            self.hwm_bytes.load(Relaxed),
            self.hwm_items.load(Relaxed),
        )
    }
}

/// Temporary decode-side occupancy charge. Production moves it into the
/// receiving slot by disarming after a successful offer; every early exit
/// drops it and releases the byte/item counts.
pub(crate) struct ClientDemuxCharge<'a> {
    meter: &'a Arc<ClientDemuxMeter>,
    len: usize,
    active: bool,
}

impl<'a> ClientDemuxCharge<'a> {
    pub(crate) fn new(meter: &'a Arc<ClientDemuxMeter>, len: usize) -> Self {
        meter.add(len);
        Self {
            meter,
            len,
            active: true,
        }
    }

    pub(crate) fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for ClientDemuxCharge<'_> {
    fn drop(&mut self) {
        if self.active {
            self.meter.remove(self.len);
        }
    }
}

/// One client stream's revocable receive queue. `recv_loop` owns delivery
/// exclusion through a small FIFO of per-frame guards; the slot preserves
/// wire order, partial-read offsets, and synchronous close/revoke races.
pub(crate) struct ClientRecvSlot {
    inner: StdMutex<ClientRecvSlotInner>,
    notify: Arc<Notify>,
    tx: StdMutex<Option<mpsc::WeakUnboundedSender<ClientRxMark>>>,
    meter: Arc<ClientDemuxMeter>,
}

/// Inert proof that one client frame reached its final byte. Carrying the
/// notifier out of the slot lets the outermost read entry choose the lock
/// boundary at which the wakeup is fired.
#[derive(Debug)]
pub(crate) struct ClientReadCompletion {
    notify: Arc<Notify>,
}

impl ClientReadCompletion {
    pub(crate) fn dispatch(self) {
        self.notify.notify_waiters();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientOfferState {
    Ready,
    Empty,
    Retired,
}

#[derive(Debug)]
pub(crate) enum ClientSlotRead {
    Copied {
        len: usize,
        completion: Option<ClientReadCompletion>,
    },
    NoData,
    Retired,
}

impl ClientRecvSlot {
    fn new(meter: Arc<ClientDemuxMeter>) -> Self {
        Self {
            inner: StdMutex::new(ClientRecvSlotInner {
                queue: VecDeque::new(),
                next_seq: 1,
                completed_through: 0,
                retired: false,
            }),
            notify: Arc::new(Notify::new()),
            tx: StdMutex::new(None),
            meter,
        }
    }

    fn bind_sender(&self, tx: &mpsc::UnboundedSender<ClientRxMark>) {
        *self.tx.lock().unwrap() = Some(tx.downgrade());
    }

    #[cfg(test)]
    pub(crate) fn inner_is_unlocked_for_test(&self) -> bool {
        self.inner.try_lock().is_ok()
    }

    /// Move a decoded payload into the slot, then publish its data mark
    /// after the slot lock has been released. The returned guard owns
    /// revocation if the producer future is cancelled before observing the
    /// outcome.
    pub(crate) fn offer_and_mark(
        self: &Arc<Self>,
        bytes: Bytes,
        tx: &mpsc::UnboundedSender<ClientRxMark>,
    ) -> Option<ClientDeliveryGuard> {
        self.offer_and_mark_inner(bytes, tx, None)
    }

    /// Offer a payload whose decode-side occupancy charge is already held
    /// by the caller. Successful insertion disarms that charge: terminal
    /// removal is slot-owned from that point, including a send failure.
    pub(crate) fn offer_and_mark_charged<'a>(
        self: &Arc<Self>,
        bytes: Bytes,
        tx: &mpsc::UnboundedSender<ClientRxMark>,
        charge: &mut ClientDemuxCharge<'a>,
    ) -> Option<ClientDeliveryGuard> {
        self.offer_and_mark_inner(bytes, tx, Some(charge))
    }

    fn offer_and_mark_inner<'a>(
        self: &Arc<Self>,
        bytes: Bytes,
        tx: &mpsc::UnboundedSender<ClientRxMark>,
        charge: Option<&mut ClientDemuxCharge<'a>>,
    ) -> Option<ClientDeliveryGuard> {
        let seq = {
            let mut inner = self.inner.lock().unwrap();
            if inner.retired || inner.queue.len() >= CLIENT_RECV_WINDOW_FRAMES {
                return None;
            }
            let seq = inner.next_seq;
            inner.next_seq += 1;
            let len = bytes.len();
            inner.queue.push_back(ClientRecvItem {
                seq,
                bytes,
                offset: 0,
                reading: false,
            });
            if let Some(charge) = charge {
                charge.disarm();
            } else {
                self.meter.add(len);
            }
            seq
        };
        if tx.send(ClientRxMark::Data).is_err() {
            self.terminate();
            return None;
        }
        Some(ClientDeliveryGuard {
            slot: Arc::clone(self),
            seq,
            armed: true,
        })
    }

    /// Promote the oldest offered payload after its data mark is consumed.
    /// Bytes never leave the queue until final consumption or revocation.
    pub(crate) fn begin_read(&self) -> ClientOfferState {
        let mut inner = self.inner.lock().unwrap();
        if inner.retired {
            return ClientOfferState::Retired;
        }
        if let Some(item) = inner.queue.front_mut() {
            item.reading = true;
            ClientOfferState::Ready
        } else {
            ClientOfferState::Empty
        }
    }

    pub(crate) fn read_slice(&self, dst: &mut [u8]) -> ClientSlotRead {
        let (bytes, seq, offset, n) = {
            let inner = self.inner.lock().unwrap();
            if inner.retired {
                return ClientSlotRead::Retired;
            }
            let Some(item) = inner.queue.front() else {
                return ClientSlotRead::NoData;
            };
            if !item.reading {
                return ClientSlotRead::NoData;
            }
            let n = (item.bytes.len() - item.offset).min(dst.len());
            (item.bytes.clone(), item.seq, item.offset, n)
        };
        dst[..n].copy_from_slice(&bytes[offset..offset + n]);
        drop(bytes);
        self.finish_read(seq, n)
    }

    pub(crate) fn read_readbuf(&self, buf: &mut tokio::io::ReadBuf<'_>) -> ClientSlotRead {
        let (bytes, seq, offset, n) = {
            let inner = self.inner.lock().unwrap();
            if inner.retired {
                return ClientSlotRead::Retired;
            }
            let Some(item) = inner.queue.front() else {
                return ClientSlotRead::NoData;
            };
            if !item.reading {
                return ClientSlotRead::NoData;
            }
            let n = (item.bytes.len() - item.offset).min(buf.remaining());
            (item.bytes.clone(), item.seq, item.offset, n)
        };
        let dst = buf.initialize_unfilled_to(n);
        dst.copy_from_slice(&bytes[offset..offset + n]);
        // ReadBuf progress is the consumer-visible commit point; only
        // after it may the slot release the frame.
        buf.advance(n);
        drop(bytes);
        self.finish_read(seq, n)
    }

    fn finish_read(&self, seq: u64, n: usize) -> ClientSlotRead {
        let (popped, completion) = {
            let mut inner = self.inner.lock().unwrap();
            if inner.retired {
                return ClientSlotRead::Copied {
                    len: n,
                    completion: None,
                };
            }
            let Some(item) = inner.queue.front_mut() else {
                return ClientSlotRead::Copied {
                    len: n,
                    completion: None,
                };
            };
            debug_assert_eq!(item.seq, seq);
            item.offset += n;
            if item.offset != item.bytes.len() {
                return ClientSlotRead::Copied {
                    len: n,
                    completion: None,
                };
            }
            let item = inner.queue.pop_front().expect("front item exists");
            inner.completed_through = item.seq;
            self.meter.remove(item.bytes.len());
            (
                item,
                Some(ClientReadCompletion {
                    notify: Arc::clone(&self.notify),
                }),
            )
        };
        // Drop the `Bytes` payload outside the slot mutex so slab reclamation
        // or deallocation never stalls `recv_loop`.
        drop(popped);
        ClientSlotRead::Copied { len: n, completion }
    }

    pub(crate) fn unread_len(&self) -> usize {
        let inner = self.inner.lock().unwrap();
        if inner.retired {
            return 0;
        }
        inner
            .queue
            .iter()
            .map(|item| item.bytes.len() - item.offset)
            .sum()
    }

    pub(crate) fn is_retired(&self) -> bool {
        self.inner.lock().unwrap().retired
    }

    fn delivery_outcome(&self, seq: u64) -> Option<ClientDeliveryOutcome> {
        let inner = self.inner.lock().unwrap();
        if seq <= inner.completed_through {
            Some(ClientDeliveryOutcome::Consumed)
        } else if inner.retired {
            Some(ClientDeliveryOutcome::Revoked)
        } else {
            None
        }
    }

    /// Terminate this stream's receive side. The first caller wins and is
    /// the only one allowed to emit the end mark; later close/removal/drop
    /// paths remain idempotent.
    pub(crate) fn terminate(&self) {
        let first = {
            let mut inner = self.inner.lock().unwrap();
            if inner.retired {
                false
            } else {
                inner.retired = true;
                let lens = inner
                    .queue
                    .drain(..)
                    .map(|item| item.bytes.len())
                    .collect::<Vec<_>>();
                for len in lens {
                    self.meter.remove(len);
                }
                true
            }
        };
        if !first {
            return;
        }
        let tx = {
            let tx = self.tx.lock().unwrap();
            tx.as_ref().and_then(|weak| weak.upgrade())
        };
        if let Some(tx) = tx {
            let _ = tx.send(ClientRxMark::End);
        }
        self.notify.notify_waiters();
    }
}

pub(crate) struct ClientDeliveryGuard {
    slot: Arc<ClientRecvSlot>,
    seq: u64,
    armed: bool,
}

impl ClientDeliveryGuard {
    pub(crate) async fn wait(&self) -> ClientDeliveryOutcome {
        loop {
            let notified = self.slot.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(outcome) = self.slot.delivery_outcome(self.seq) {
                return outcome;
            }
            notified.await;
        }
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ClientDeliveryGuard {
    fn drop(&mut self) {
        if self.armed {
            self.slot.terminate();
        }
    }
}

pub(crate) fn client_receive_channel(
    meter: Arc<ClientDemuxMeter>,
) -> (
    mpsc::UnboundedSender<ClientRxMark>,
    mpsc::UnboundedReceiver<ClientRxMark>,
    Arc<ClientRecvSlot>,
) {
    let (tx, rx) = mpsc::unbounded_channel();
    let slot = Arc::new(ClientRecvSlot::new(meter));
    slot.bind_sender(&tx);
    (tx, rx, slot)
}

enum ReaderBackend {
    Server {
        rx: mpsc::UnboundedReceiver<PendingBytes>,
    },
    Client {
        events: mpsc::UnboundedReceiver<ClientRxMark>,
        slot: Arc<ClientRecvSlot>,
    },
}

/// StreamReader 管理单个流的读取状态
///
/// 设计要点：
/// 1. reader_rx 和 reader_buffer 在同一个结构内，无需额外的锁
/// 2. 外部通过 &mut self 访问，保证互斥
/// 3. 不持有 Stream 的引用，完全独立
pub struct StreamReader {
    /// 流 ID（用于日志）
    id: u32,

    backend: ReaderBackend,

    /// Server-side unread remainder of the last `PendingBytes` chunk. The
    /// client receive slot carries its own `Bytes,offset` state instead.
    reader_buffer: Option<(PendingBytes, usize)>,

    /// EOF 标志
    eof: bool,
}

impl StreamReader {
    /// 创建新的 StreamReader
    pub fn new(id: u32, reader_rx: mpsc::UnboundedReceiver<PendingBytes>) -> Self {
        Self {
            id,
            backend: ReaderBackend::Server { rx: reader_rx },
            reader_buffer: None,
            eof: false,
        }
    }

    pub(crate) fn new_client(
        id: u32,
        events: mpsc::UnboundedReceiver<ClientRxMark>,
        slot: Arc<ClientRecvSlot>,
    ) -> Self {
        Self {
            id,
            backend: ReaderBackend::Client { events, slot },
            reader_buffer: None,
            eof: false,
        }
    }

    pub(crate) fn client_recv_slot(&self) -> Option<Arc<ClientRecvSlot>> {
        match &self.backend {
            ReaderBackend::Client { slot, .. } => Some(Arc::clone(slot)),
            ReaderBackend::Server { .. } => None,
        }
    }

    /// Bytes still unread in the server-side buffered remainder.
    fn server_buffered_len(&self) -> usize {
        self.reader_buffer
            .as_ref()
            .map_or(0, |(b, off)| b.len() - off)
    }

    /// Copy out of the server-side buffered remainder, advancing its
    /// offset and releasing the `Bytes` once fully consumed.
    fn read_server_buffered(&mut self, buf: &mut [u8]) -> usize {
        let Some((b, off)) = self.reader_buffer.as_mut() else {
            return 0;
        };
        let avail = b.len() - *off;
        let n = avail.min(buf.len());
        buf[..n].copy_from_slice(&b[*off..*off + n]);
        *off += n;
        let consumed = *off == b.len();
        if consumed {
            self.reader_buffer = None;
        }
        n
    }

    /// Synchronously parse a complete SOCKS5 destination address from the
    /// already-queued server frame without entering the async `read_exact`
    /// loop. Leaves buffered bytes untouched on `Ok(None)` so the caller can
    /// fall back to `uot::read_socks_addr`.
    pub(crate) fn try_read_server_socks_addr(
        &mut self,
    ) -> crate::util::Result<Option<crate::uot::UotAddr>> {
        let ReaderBackend::Server { rx } = &mut self.backend else {
            return Ok(None);
        };
        if self.reader_buffer.is_none() && !self.eof {
            match rx.try_recv() {
                Ok(data) => self.reader_buffer = Some((data, 0)),
                Err(mpsc::error::TryRecvError::Empty) => return Ok(None),
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    self.eof = true;
                    return Ok(None);
                }
            }
        }
        let Some((b, off)) = self.reader_buffer.as_mut() else {
            return Ok(None);
        };
        let Some((addr, consumed)) = crate::uot::parse_socks_addr_prefix(&b[*off..])? else {
            return Ok(None);
        };
        *off += consumed;
        if *off == b.len() {
            self.reader_buffer = None;
        }
        Ok(Some(addr))
    }

    async fn read_server(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.eof && self.server_buffered_len() == 0 {
            return Ok(0);
        }

        if self.server_buffered_len() > 0 {
            return Ok(self.read_server_buffered(buf));
        }

        let ReaderBackend::Server { rx } = &mut self.backend else {
            unreachable!("server read on client reader");
        };
        match rx.recv().await {
            Some(data) => {
                let n = std::cmp::min(data.len(), buf.len());
                buf[..n].copy_from_slice(&data[..n]);

                if n < data.len() {
                    self.reader_buffer = Some((data, n));
                }

                Ok(n)
            }
            None => {
                tracing::debug!(
                    "[StreamReader] Channel closed (EOF) for stream_id={}",
                    self.id
                );
                self.eof = true;
                Ok(0)
            }
        }
    }

    async fn read_client(
        &mut self,
        buf: &mut [u8],
    ) -> io::Result<(usize, Option<ClientReadCompletion>)> {
        if self.eof {
            return Ok((0, None));
        }
        let ReaderBackend::Client { events, slot } = &mut self.backend else {
            unreachable!("client read on server reader");
        };
        loop {
            match slot.read_slice(buf) {
                ClientSlotRead::Copied { len, completion } => {
                    return Ok((len, completion));
                }
                ClientSlotRead::Retired => {
                    self.eof = true;
                    return Ok((0, None));
                }
                ClientSlotRead::NoData => {}
            }
            match events.recv().await {
                Some(ClientRxMark::Data) => match slot.begin_read() {
                    ClientOfferState::Ready => match slot.read_slice(buf) {
                        ClientSlotRead::Copied { len, completion } => {
                            return Ok((len, completion));
                        }
                        ClientSlotRead::Retired => {
                            self.eof = true;
                            return Ok((0, None));
                        }
                        ClientSlotRead::NoData => {}
                    },
                    ClientOfferState::Retired => {
                        self.eof = true;
                        return Ok((0, None));
                    }
                    ClientOfferState::Empty => {}
                },
                Some(ClientRxMark::End) | None => {
                    self.eof = true;
                    return Ok((0, None));
                }
            }
        }
    }

    /// 读取数据到 buffer
    pub async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if matches!(&self.backend, ReaderBackend::Server { .. }) {
            return self.read_server(buf).await;
        }
        // Client zero-length reads are not data probes: they neither
        // consume a ready mark nor publish a spurious EOF-sized result.
        // The server branch keeps its historical channel semantics.
        if buf.is_empty() {
            return Ok(0);
        }
        let (len, completion) = self.read_client(buf).await?;
        if let Some(completion) = completion {
            completion.dispatch();
        }
        Ok(len)
    }

    /// 获取流 ID
    pub fn id(&self) -> u32 {
        self.id
    }

    /// 检查是否到达 EOF
    pub fn is_eof(&self) -> bool {
        self.eof
    }

    /// 获取缓冲区大小（用于诊断）
    pub fn buffer_len(&self) -> usize {
        match &self.backend {
            ReaderBackend::Server { .. } => self.server_buffered_len(),
            ReaderBackend::Client { slot, .. } => slot.unread_len(),
        }
    }

    /// 精确读取指定数量的字节（辅助方法）
    ///
    /// 类似于 AsyncReadExt::read_exact，但使用我们自己的 read() 方法
    pub async fn read_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        let mut offset = 0;
        let total = buf.len();

        while offset < total {
            let n = self.read(&mut buf[offset..]).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("Failed to read exact {} bytes, only read {}", total, offset),
                ));
            }
            offset += n;
        }

        Ok(())
    }

    /// Persistent data/EOF visibility after a physical poll. This is only a
    /// coordinator hint: consumers still re-poll the reader as the source of
    /// truth, but it prevents a permit release from masquerading as data
    /// readiness when the poll was empty.
    pub(crate) fn readiness_available(&self) -> bool {
        if self.eof {
            return true;
        }
        match &self.backend {
            ReaderBackend::Server { rx } => {
                self.server_buffered_len() > 0 || !rx.is_empty() || rx.is_closed()
            }
            ReaderBackend::Client { events, slot } => {
                slot.unread_len() > 0
                    || slot.is_retired()
                    || !events.is_empty()
                    || events.is_closed()
            }
        }
    }

    /// Physical poll entry used by the managed stream reader. The completion
    /// token is returned inert; the outermost managed entry decides when to
    /// dispatch it. The trait implementation below is that outermost entry
    /// for users driving a bare `StreamReader` directly.
    pub(crate) fn poll_read_with_completion(
        &mut self,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> (
        std::task::Poll<io::Result<()>>,
        Option<ClientReadCompletion>,
    ) {
        use std::task::Poll;

        if matches!(&self.backend, ReaderBackend::Server { .. }) {
            if self.eof && self.server_buffered_len() == 0 {
                return (Poll::Ready(Ok(())), None);
            }
            if self.server_buffered_len() > 0 {
                let take = buf.remaining().min(self.server_buffered_len());
                let dst = buf.initialize_unfilled_to(take);
                let n = self.read_server_buffered(dst);
                buf.advance(n);
                return (Poll::Ready(Ok(())), None);
            }
            let ReaderBackend::Server { rx } = &mut self.backend else {
                unreachable!();
            };
            let mut leftover = None;
            let mut eof = false;
            let result = match rx.poll_recv(cx) {
                Poll::Ready(Some(data)) => {
                    let n = std::cmp::min(data.len(), buf.remaining());
                    buf.put_slice(&data[..n]);
                    if n < data.len() {
                        leftover = Some((data, n));
                    }
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(None) => {
                    eof = true;
                    Poll::Ready(Ok(()))
                }
                Poll::Pending => Poll::Pending,
            };
            if let Some(leftover) = leftover {
                self.reader_buffer = Some(leftover);
            }
            if eof {
                self.eof = true;
            }
            return (result, None);
        }

        if buf.remaining() == 0 {
            return (Poll::Ready(Ok(())), None);
        }
        if self.eof {
            return (Poll::Ready(Ok(())), None);
        }
        let ReaderBackend::Client { events, slot } = &mut self.backend else {
            unreachable!();
        };
        loop {
            match slot.read_readbuf(buf) {
                ClientSlotRead::Copied { completion, .. } => {
                    return (Poll::Ready(Ok(())), completion);
                }
                ClientSlotRead::Retired => {
                    self.eof = true;
                    return (Poll::Ready(Ok(())), None);
                }
                ClientSlotRead::NoData => {}
            }
            match events.poll_recv(cx) {
                Poll::Ready(Some(ClientRxMark::Data)) => match slot.begin_read() {
                    ClientOfferState::Ready => match slot.read_readbuf(buf) {
                        ClientSlotRead::Copied { completion, .. } => {
                            return (Poll::Ready(Ok(())), completion);
                        }
                        ClientSlotRead::Retired => {
                            self.eof = true;
                            return (Poll::Ready(Ok(())), None);
                        }
                        ClientSlotRead::NoData => {}
                    },
                    ClientOfferState::Retired => {
                        self.eof = true;
                        return (Poll::Ready(Ok(())), None);
                    }
                    ClientOfferState::Empty => {}
                },
                Poll::Ready(Some(ClientRxMark::End)) | Poll::Ready(None) => {
                    self.eof = true;
                    return (Poll::Ready(Ok(())), None);
                }
                Poll::Pending => return (Poll::Pending, None),
            }
        }
    }
}

impl Drop for StreamReader {
    fn drop(&mut self) {
        if let ReaderBackend::Client { slot, .. } = &self.backend {
            slot.terminate();
        }
    }
}

// StreamReader 不需要实现 Clone
// 因为它包含 UnboundedReceiver（不可 Clone）

/// `AsyncRead` over the same state machine as [`read`](Self::read) —
/// lets shared parsers (`uot` address headers) drive the reader
/// generically alongside `tokio::io::ReadHalf`.
impl tokio::io::AsyncRead for StreamReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        let (result, completion) = this.poll_read_with_completion(cx, buf);
        if let Some(completion) = completion {
            completion.dispatch();
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Wake, Waker};
    use tokio::io::AsyncRead;

    struct EndLockProbe {
        slot: Arc<ClientRecvSlot>,
        state: AtomicUsize,
    }

    impl Wake for EndLockProbe {
        fn wake(self: Arc<Self>) {
            self.state.store(
                if self.slot.tx.try_lock().is_ok() {
                    1
                } else {
                    2
                },
                Ordering::SeqCst,
            );
        }
    }

    #[tokio::test]
    async fn end_mark_waker_runs_after_sender_mutex_is_released() {
        let meter = Arc::new(ClientDemuxMeter::default());
        let (_tx, events, slot) = client_receive_channel(meter);
        let mut reader = StreamReader::new_client(1, events, Arc::clone(&slot));
        let probe = Arc::new(EndLockProbe {
            slot: Arc::clone(&slot),
            state: AtomicUsize::new(0),
        });
        let waker = Waker::from(Arc::clone(&probe));
        let mut cx = Context::from_waker(&waker);
        let mut storage = [0u8; 1];
        let mut buf = tokio::io::ReadBuf::new(&mut storage);
        assert!(
            Pin::new(&mut reader)
                .poll_read(&mut cx, &mut buf)
                .is_pending()
        );

        slot.terminate();
        assert_eq!(
            probe.state.load(Ordering::SeqCst),
            1,
            "End wake ran while the weak sender mutex was still held"
        );
    }
    use bytes::Bytes;
    use std::time::Duration;

    #[tokio::test]
    async fn test_stream_reader_basic() {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut reader = StreamReader::new(1, rx);

        // 发送数据
        tx.send(Bytes::from("hello").into()).unwrap();

        // 读取数据
        let mut buf = vec![0u8; 10];
        let n = reader.read(&mut buf).await.unwrap();

        assert_eq!(n, 5);
        assert_eq!(&buf[..n], b"hello");
    }

    #[tokio::test]
    async fn test_stream_reader_buffering() {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut reader = StreamReader::new(1, rx);

        // 发送较大的数据
        tx.send(Bytes::from("hello world").into()).unwrap();

        // 分两次读取
        let mut buf = vec![0u8; 5];

        let n1 = reader.read(&mut buf).await.unwrap();
        assert_eq!(n1, 5);
        assert_eq!(&buf[..n1], b"hello");

        let n2 = reader.read(&mut buf).await.unwrap();
        assert_eq!(n2, 5);
        assert_eq!(&buf[..n2], b" worl");

        let n3 = reader.read(&mut buf).await.unwrap();
        assert_eq!(n3, 1);
        assert_eq!(&buf[..n3], b"d");
    }

    #[tokio::test]
    async fn test_stream_reader_eof() {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut reader = StreamReader::new(1, rx);

        // 关闭 channel
        drop(tx);

        // 读取应该返回 0（EOF）
        let mut buf = vec![0u8; 10];
        let n = reader.read(&mut buf).await.unwrap();
        assert_eq!(n, 0);
        assert!(reader.is_eof());
    }

    /// B4: the leftover keeps the channel item's allocation — the
    /// remainder shares the sent `Bytes`' storage (no `extend_from_slice`
    /// copy), reads advance an offset, and `buffer_len` tracks it.
    #[tokio::test]
    async fn leftover_rides_the_channel_bytes_allocation() {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut reader = StreamReader::new(1, rx);

        let sent = Bytes::from(vec![0xEEu8; 1024]);
        let sent_ptr = sent.as_ptr();
        tx.send(sent.into()).unwrap();

        // Read less than the chunk — the rest must stay in the SAME
        // allocation the channel delivered.
        let mut buf = vec![0u8; 100];
        let n = reader.read(&mut buf).await.unwrap();
        assert_eq!(n, 100);
        assert_eq!(reader.buffer_len(), 924);
        let (leftover, off) = reader.reader_buffer.as_ref().expect("leftover buffered");
        assert_eq!(*off, 100);
        assert_eq!(
            leftover.as_ptr(),
            sent_ptr,
            "leftover shares the allocation"
        );

        // Draining the leftover returns the same bytes and releases it.
        let mut rest = vec![0u8; 1024];
        let mut got = 0;
        while reader.buffer_len() > 0 {
            got += reader.read(&mut rest[got..]).await.unwrap();
        }
        assert_eq!(got, 924);
        assert!(rest[..got].iter().all(|b| *b == 0xEE));
        assert!(reader.reader_buffer.is_none());
    }

    /// B4: EOF + leftover interplay — reads after the channel closes
    /// must still drain the buffered remainder before reporting EOF,
    /// and `read` returns 0 only once both are empty.
    #[tokio::test]
    async fn eof_drains_leftover_before_zero() {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut reader = StreamReader::new(1, rx);
        tx.send(Bytes::from_static(b"abcdef").into()).unwrap();
        drop(tx);

        let mut buf = vec![0u8; 2];
        assert_eq!(reader.read(&mut buf).await.unwrap(), 2);
        assert_eq!(&buf, b"ab");
        // Channel is closed but the leftover must still be served.
        assert_eq!(reader.read(&mut buf).await.unwrap(), 2);
        assert_eq!(&buf, b"cd");
        assert_eq!(reader.read(&mut buf).await.unwrap(), 2);
        assert_eq!(&buf, b"ef");
        assert_eq!(reader.read(&mut buf).await.unwrap(), 0);
        assert!(reader.is_eof());
    }

    #[tokio::test]
    async fn test_stream_reader_multiple_chunks() {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut reader = StreamReader::new(1, rx);

        // 发送多个数据块
        tx.send(Bytes::from("chunk1").into()).unwrap();
        tx.send(Bytes::from("chunk2").into()).unwrap();
        tx.send(Bytes::from("chunk3").into()).unwrap();

        // 关闭 channel 以触发 EOF
        drop(tx);

        let mut buf = vec![0u8; 100];
        let mut total = Vec::new();

        // 读取所有数据
        loop {
            let n = reader.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            total.extend_from_slice(&buf[..n]);
        }

        assert_eq!(total, b"chunk1chunk2chunk3");
    }

    #[tokio::test]
    async fn client_poll_read_commits_completion_only_at_final_byte() {
        let meter = Arc::new(ClientDemuxMeter::default());
        let (tx, rx, slot) = client_receive_channel(Arc::clone(&meter));
        let mut reader = StreamReader::new_client(7, rx, Arc::clone(&slot));
        let payload = Bytes::from_static(b"poll-read-client-frame");
        let mut delivery = slot
            .offer_and_mark(payload.clone(), &tx)
            .expect("initial offer accepted");

        let mut first = [0u8; 5];
        tokio::io::AsyncReadExt::read_exact(&mut reader, &mut first)
            .await
            .unwrap();
        assert_eq!(&first, b"poll-");
        assert_eq!(meter.snapshot().0, payload.len());
        assert_eq!(meter.snapshot().1, 1);

        let mut rest = vec![0u8; payload.len() - first.len()];
        tokio::io::AsyncReadExt::read_exact(&mut reader, &mut rest)
            .await
            .unwrap();
        assert_eq!(rest, payload[5..]);
        assert_eq!(meter.snapshot().0, 0);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), delivery.wait())
                .await
                .unwrap(),
            ClientDeliveryOutcome::Consumed
        );
        delivery.disarm();
    }

    #[tokio::test]
    async fn client_two_queued_frames_complete_in_order() {
        let meter = Arc::new(ClientDemuxMeter::default());
        let (tx, rx, slot) = client_receive_channel(Arc::clone(&meter));
        let mut reader = StreamReader::new_client(7, rx, Arc::clone(&slot));
        let mut first_delivery = slot
            .offer_and_mark(Bytes::from_static(b"first"), &tx)
            .expect("first offer accepted");
        let mut second_delivery = slot
            .offer_and_mark(Bytes::from_static(b"second"), &tx)
            .expect("second offer accepted");
        assert_eq!(meter.snapshot(), (11, 2, 11, 2));

        let mut first = [0u8; 5];
        tokio::io::AsyncReadExt::read_exact(&mut reader, &mut first)
            .await
            .unwrap();
        assert_eq!(&first, b"first");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), first_delivery.wait())
                .await
                .unwrap(),
            ClientDeliveryOutcome::Consumed
        );
        first_delivery.disarm();
        assert_eq!(meter.snapshot(), (6, 1, 11, 2));

        let mut second = [0u8; 6];
        tokio::io::AsyncReadExt::read_exact(&mut reader, &mut second)
            .await
            .unwrap();
        assert_eq!(&second, b"second");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), second_delivery.wait())
                .await
                .unwrap(),
            ClientDeliveryOutcome::Consumed
        );
        second_delivery.disarm();
        assert_eq!(meter.snapshot().0, 0);
    }

    #[tokio::test]
    async fn client_revocation_after_first_completion_is_per_frame() {
        let meter = Arc::new(ClientDemuxMeter::default());
        let (tx, rx, slot) = client_receive_channel(Arc::clone(&meter));
        let mut reader = StreamReader::new_client(7, rx, Arc::clone(&slot));
        let mut first_delivery = slot
            .offer_and_mark(Bytes::from_static(b"done"), &tx)
            .expect("first offer accepted");
        let mut second_delivery = slot
            .offer_and_mark(Bytes::from_static(b"revoked"), &tx)
            .expect("second offer accepted");

        let mut first = [0u8; 4];
        tokio::io::AsyncReadExt::read_exact(&mut reader, &mut first)
            .await
            .unwrap();
        slot.terminate();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), first_delivery.wait())
                .await
                .unwrap(),
            ClientDeliveryOutcome::Consumed,
            "completion of the first frame must survive later revocation"
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), second_delivery.wait())
                .await
                .unwrap(),
            ClientDeliveryOutcome::Revoked
        );
        assert_eq!(meter.snapshot().0, 0);
        let mut byte = [0u8; 1];
        assert_eq!(reader.read(&mut byte).await.unwrap(), 0);
        first_delivery.disarm();
        second_delivery.disarm();
    }

    #[tokio::test]
    async fn client_partial_first_read_revokes_both_credits_exactly_once() {
        let meter = Arc::new(ClientDemuxMeter::default());
        let (tx, rx, slot) = client_receive_channel(Arc::clone(&meter));
        let mut reader = StreamReader::new_client(7, rx, Arc::clone(&slot));
        let mut first_delivery = slot
            .offer_and_mark(Bytes::from_static(b"partial"), &tx)
            .expect("first offer accepted");
        let mut second_delivery = slot
            .offer_and_mark(Bytes::from_static(b"queued"), &tx)
            .expect("second offer accepted");
        assert_eq!(meter.snapshot(), (13, 2, 13, 2));

        let mut prefix = [0u8; 3];
        tokio::io::AsyncReadExt::read_exact(&mut reader, &mut prefix)
            .await
            .unwrap();
        assert_eq!(meter.snapshot(), (13, 2, 13, 2));
        slot.terminate();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), first_delivery.wait())
                .await
                .unwrap(),
            ClientDeliveryOutcome::Revoked
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), second_delivery.wait())
                .await
                .unwrap(),
            ClientDeliveryOutcome::Revoked
        );
        assert_eq!(meter.snapshot(), (0, 0, 13, 2));
        first_delivery.disarm();
        second_delivery.disarm();
    }

    #[tokio::test]
    async fn client_reader_drop_while_reading_revokes_delivery() {
        let meter = Arc::new(ClientDemuxMeter::default());
        let (tx, rx, slot) = client_receive_channel(Arc::clone(&meter));
        let mut reader = StreamReader::new_client(7, rx, Arc::clone(&slot));
        let payload = Bytes::from_static(b"reader-drop-mid-frame");
        let mut delivery = slot
            .offer_and_mark(payload.clone(), &tx)
            .expect("initial offer accepted");

        let mut first = [0u8; 6];
        tokio::io::AsyncReadExt::read_exact(&mut reader, &mut first)
            .await
            .unwrap();
        assert_eq!(&first, b"reader");
        assert_eq!(meter.snapshot(), (payload.len(), 1, payload.len(), 1));
        drop(reader);

        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), delivery.wait())
                .await
                .unwrap(),
            ClientDeliveryOutcome::Revoked
        );
        assert_eq!(meter.snapshot().0, 0);
        delivery.disarm();
    }

    #[tokio::test]
    async fn client_final_byte_before_terminate_keeps_consumed_outcome() {
        let meter = Arc::new(ClientDemuxMeter::default());
        let (tx, rx, slot) = client_receive_channel(Arc::clone(&meter));
        let mut reader = StreamReader::new_client(7, rx, Arc::clone(&slot));
        let mut delivery = slot
            .offer_and_mark(Bytes::from_static(b"abc"), &tx)
            .expect("initial offer accepted");
        let mut all = [0u8; 3];
        tokio::io::AsyncReadExt::read_exact(&mut reader, &mut all)
            .await
            .unwrap();

        slot.terminate();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), delivery.wait())
                .await
                .unwrap(),
            ClientDeliveryOutcome::Consumed,
            "the terminal outcome is linearized at the final-byte commit"
        );
        assert_eq!(meter.snapshot().0, 0);
        delivery.disarm();
    }

    #[tokio::test]
    async fn client_terminate_before_final_byte_keeps_revoked_outcome() {
        let meter = Arc::new(ClientDemuxMeter::default());
        let (tx, rx, slot) = client_receive_channel(Arc::clone(&meter));
        let mut reader = StreamReader::new_client(7, rx, Arc::clone(&slot));
        let mut delivery = slot
            .offer_and_mark(Bytes::from_static(b"abc"), &tx)
            .expect("initial offer accepted");
        let mut first = [0u8; 1];
        tokio::io::AsyncReadExt::read_exact(&mut reader, &mut first)
            .await
            .unwrap();

        slot.terminate();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), delivery.wait())
                .await
                .unwrap(),
            ClientDeliveryOutcome::Revoked,
            "the terminal outcome is linearized at close/revocation"
        );
        let mut byte = [0u8; 1];
        assert_eq!(reader.read(&mut byte).await.unwrap(), 0);
        assert_eq!(meter.snapshot().0, 0);
        delivery.disarm();
    }
}
