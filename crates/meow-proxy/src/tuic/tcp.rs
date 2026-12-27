use super::driver::{Cmd, ReadItem};
use bytes::{Bytes, BytesMut};
use meow_common::{ConnWriteHalf, WriteBytes};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc::error::{SendError, TrySendError};
use tokio::sync::{
    mpsc, oneshot, AcquireError, Notify, OwnedSemaphorePermit, Semaphore, TryAcquireError,
};

/// Per-stream in-flight write backlog between the relay task and the quiche
/// driver task (8 × 64 KiB bulk relay slabs). Allocated lazily per active
/// write; idle streams hold zero bytes.
pub(crate) const WRITE_BUFFER_BYTES: u32 = 512 * 1024;
/// Matches `meow-tunnel`'s `RELAY_BULK_BUF_SIZE` (64 KiB) 1-to-1 so a bulk
/// relay slab enters the driver channel in a single zero-copy `Bytes` send.
pub(crate) const WRITE_CHUNK_BYTES: usize = 64 * 1024;

pub(crate) const WRITER_OPEN: u8 = 0;
pub(crate) const WRITER_GRACEFUL_DROP: u8 = 1;
pub(crate) const WRITER_ABORTED_DROP: u8 = 2;

type AcquireFut = Pin<
    Box<dyn Future<Output = std::result::Result<OwnedSemaphorePermit, AcquireError>> + Send + Sync>,
>;
type ReserveFut = Pin<
    Box<
        dyn Future<Output = std::result::Result<mpsc::OwnedPermit<Cmd>, SendError<()>>>
            + Send
            + Sync,
    >,
>;

/// Cloneable finish/notify handle for a [`DuplexStream`]: lets the UoT
/// adapter ask the driver to FIN the stream and wake the driver loop without
/// owning the stream halves.
#[derive(Clone)]
pub(crate) struct DuplexFin {
    id: u64,
    shutdown_requested: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    read_notify: Arc<Notify>,
    cmd_tx: mpsc::Sender<Cmd>,
}

impl DuplexFin {
    pub(crate) fn request_shutdown(&self) {
        self.shutdown_requested.store(true, Ordering::Release);
        if self.cmd_tx.try_send(Cmd::Shutdown { id: self.id }).is_err() {
            self.shutdown.store(true, Ordering::Release);
            self.read_notify.notify_one();
        }
    }

    /// Wait until the driver has flushed this stream's send queue (the
    /// teardown barrier for a conn fronting a `dialer-proxy`).
    pub(crate) async fn quiesce(&self) {
        let (done_tx, done_rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(Cmd::Quiesce {
                done: done_tx,
                target: super::driver::QuiesceTarget::Stream(self.id),
            })
            .await
            .is_ok()
        {
            let _ = done_rx.await;
        }
    }
}

fn broken_pipe() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "tuic connection closed")
}

/// Lock-free read half of a TUIC [`DuplexStream`].
pub struct DuplexReadHalf {
    read_rx: mpsc::Receiver<ReadItem>,
    read_notify: Arc<Notify>,
    leftover: Vec<u8>,
    leftover_pos: usize,
    read_done: bool,
}

impl DuplexReadHalf {
    fn drain_leftover(&mut self, buf: &mut ReadBuf<'_>) -> bool {
        if self.leftover_pos >= self.leftover.len() {
            return false;
        }
        let avail = &self.leftover[self.leftover_pos..];
        let n = avail.len().min(buf.remaining());
        buf.put_slice(&avail[..n]);
        self.leftover_pos += n;
        true
    }
}

impl AsyncRead for DuplexReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.drain_leftover(buf) {
            return Poll::Ready(Ok(()));
        }
        if this.read_done {
            return Poll::Ready(Ok(()));
        }
        match this.read_rx.poll_recv(cx) {
            Poll::Ready(Some(ReadItem::Data(v))) => {
                this.leftover = v;
                this.leftover_pos = 0;
                this.read_notify.notify_one();
                this.drain_leftover(buf);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(ReadItem::Eof)) => {
                this.read_done = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => {
                this.read_done = true;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "tuic driver closed",
                )))
            }
            Poll::Ready(Some(ReadItem::Err(kind))) => {
                this.read_done = true;
                Poll::Ready(Err(io::Error::new(kind, "tuic stream error")))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for DuplexReadHalf {
    fn drop(&mut self) {
        self.read_rx.close();
        self.read_notify.notify_one();
    }
}

impl Unpin for DuplexReadHalf {}

/// Lock-free write half of a TUIC [`DuplexStream`], supporting zero-copy
/// [`WriteBytes`] transfers straight into the driver's QUIC send queue.
pub struct DuplexWriteHalf {
    id: u64,
    read_notify: Arc<Notify>,
    cmd_tx: mpsc::Sender<Cmd>,
    capacity: Arc<Semaphore>,
    total_capacity: u32,
    held_sem: Option<(u32, OwnedSemaphorePermit)>,
    acquire_fut: Option<(u32, AcquireFut)>,
    held_cmd: Option<mpsc::OwnedPermit<Cmd>>,
    reserve_fut: Option<ReserveFut>,
    shutdown_sent: bool,
    shutdown_requested: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    writer_state: Arc<AtomicU8>,
}

impl DuplexWriteHalf {
    fn poll_acquire_sem(
        &mut self,
        cx: &mut Context<'_>,
        needed: u32,
    ) -> Poll<io::Result<OwnedSemaphorePermit>> {
        if let Some((held_n, mut permit)) = self.held_sem.take() {
            if held_n == needed {
                return Poll::Ready(Ok(permit));
            }
            if held_n > needed {
                if let Some(split) = permit.split(needed as usize) {
                    return Poll::Ready(Ok(split));
                }
            }
            drop(permit);
        }
        if self
            .acquire_fut
            .as_ref()
            .is_some_and(|(requested, _)| *requested != needed)
        {
            self.acquire_fut = None;
        }
        if self.acquire_fut.is_none() {
            match Arc::clone(&self.capacity).try_acquire_many_owned(needed) {
                Ok(permit) => return Poll::Ready(Ok(permit)),
                Err(TryAcquireError::Closed) => return Poll::Ready(Err(broken_pipe())),
                Err(TryAcquireError::NoPermits) => {}
            }
        }
        let (_, fut) = self.acquire_fut.get_or_insert_with(|| {
            (
                needed,
                Box::pin(Arc::clone(&self.capacity).acquire_many_owned(needed)),
            )
        });
        match fut.as_mut().poll(cx) {
            Poll::Ready(Ok(permit)) => {
                self.acquire_fut = None;
                Poll::Ready(Ok(permit))
            }
            Poll::Ready(Err(_)) => {
                self.acquire_fut = None;
                Poll::Ready(Err(broken_pipe()))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_wait_cmd(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.held_cmd.is_some() {
            return Poll::Ready(Ok(()));
        }
        let fut = self
            .reserve_fut
            .get_or_insert_with(|| Box::pin(self.cmd_tx.clone().reserve_owned()));
        match fut.as_mut().poll(cx) {
            Poll::Ready(Ok(permit)) => {
                self.reserve_fut = None;
                self.held_cmd = Some(permit);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => {
                self.reserve_fut = None;
                Poll::Ready(Err(broken_pipe()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for DuplexWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.shutdown_sent {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(WRITE_CHUNK_BYTES);
        loop {
            let sem_permit = std::task::ready!(this.poll_acquire_sem(cx, n as u32))?;
            if let Some(cmd_permit) = this.held_cmd.take() {
                cmd_permit.send(Cmd::Write {
                    id: this.id,
                    data: Bytes::copy_from_slice(&buf[..n]),
                    permit: sem_permit,
                });
                return Poll::Ready(Ok(n));
            }
            match this.cmd_tx.try_reserve() {
                Ok(cmd_permit) => {
                    this.reserve_fut = None;
                    cmd_permit.send(Cmd::Write {
                        id: this.id,
                        data: Bytes::copy_from_slice(&buf[..n]),
                        permit: sem_permit,
                    });
                    return Poll::Ready(Ok(n));
                }
                Err(TrySendError::Closed(())) => return Poll::Ready(Err(broken_pipe())),
                Err(TrySendError::Full(())) => {}
            }
            this.held_sem = Some((n as u32, sem_permit));
            std::task::ready!(this.poll_wait_cmd(cx))?;
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let total = this.total_capacity;
        let _permit = std::task::ready!(this.poll_acquire_sem(cx, total))?;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut this = self;
        if this.shutdown_sent {
            return Poll::Ready(Ok(()));
        }
        std::task::ready!(this.as_mut().poll_flush(cx))?;
        let this = this.get_mut();
        loop {
            if let Some(cmd_permit) = this.held_cmd.take() {
                this.shutdown_requested.store(true, Ordering::Release);
                cmd_permit.send(Cmd::Shutdown { id: this.id });
                this.shutdown_sent = true;
                return Poll::Ready(Ok(()));
            }
            match this.cmd_tx.try_reserve() {
                Ok(cmd_permit) => {
                    this.reserve_fut = None;
                    this.shutdown_requested.store(true, Ordering::Release);
                    cmd_permit.send(Cmd::Shutdown { id: this.id });
                    this.shutdown_sent = true;
                    return Poll::Ready(Ok(()));
                }
                Err(TrySendError::Closed(())) => {
                    this.shutdown_requested.store(true, Ordering::Release);
                    this.shutdown.store(true, Ordering::Release);
                    this.read_notify.notify_one();
                    this.shutdown_sent = true;
                    return Poll::Ready(Ok(()));
                }
                Err(TrySendError::Full(())) => {}
            }
            match this.poll_wait_cmd(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(_)) => {
                    this.shutdown_requested.store(true, Ordering::Release);
                    this.shutdown.store(true, Ordering::Release);
                    this.read_notify.notify_one();
                    this.shutdown_sent = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl WriteBytes for DuplexWriteHalf {
    fn poll_write_bytes(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.shutdown_sent {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let n = match bytes.as_ref() {
            None => return Poll::Ready(Ok(())),
            Some(b) if b.is_empty() => {
                *bytes = None;
                return Poll::Ready(Ok(()));
            }
            Some(b) => b.len().min(WRITE_CHUNK_BYTES),
        };
        loop {
            let sem_permit = std::task::ready!(this.poll_acquire_sem(cx, n as u32))?;
            if let Some(cmd_permit) = this.held_cmd.take() {
                let data = take_chunk(bytes, n);
                cmd_permit.send(Cmd::Write {
                    id: this.id,
                    data,
                    permit: sem_permit,
                });
                return Poll::Ready(Ok(()));
            }
            match this.cmd_tx.try_reserve() {
                Ok(cmd_permit) => {
                    this.reserve_fut = None;
                    let data = take_chunk(bytes, n);
                    cmd_permit.send(Cmd::Write {
                        id: this.id,
                        data,
                        permit: sem_permit,
                    });
                    return Poll::Ready(Ok(()));
                }
                Err(TrySendError::Closed(())) => return Poll::Ready(Err(broken_pipe())),
                Err(TrySendError::Full(())) => {}
            }
            this.held_sem = Some((n as u32, sem_permit));
            std::task::ready!(this.poll_wait_cmd(cx))?;
        }
    }
}

fn take_chunk(bytes: &mut Option<BytesMut>, n: usize) -> Bytes {
    let is_whole = bytes.as_ref().is_some_and(|b| b.len() <= n);
    if is_whole {
        bytes.take().expect("checked Some above").freeze()
    } else {
        bytes
            .as_mut()
            .expect("checked Some above")
            .split_to(n)
            .freeze()
    }
}

impl ConnWriteHalf for DuplexWriteHalf {
    fn write_bytes(&mut self) -> Option<&mut dyn WriteBytes> {
        Some(self)
    }
}

impl Drop for DuplexWriteHalf {
    fn drop(&mut self) {
        self.held_cmd = None;
        self.reserve_fut = None;
        self.held_sem = None;
        self.acquire_fut = None;
        let final_state = if self.shutdown_sent || self.shutdown_requested.load(Ordering::Acquire) {
            WRITER_GRACEFUL_DROP
        } else {
            WRITER_ABORTED_DROP
        };
        self.writer_state.store(final_state, Ordering::Release);
        self.read_notify.notify_one();
    }
}

impl Unpin for DuplexWriteHalf {}

pub struct DuplexStream {
    read: DuplexReadHalf,
    write: DuplexWriteHalf,
    connected: Option<oneshot::Receiver<super::Result<()>>>,
}

impl DuplexStream {
    #[allow(clippy::too_many_arguments, reason = "internal stream construction")]
    pub(crate) fn new(
        id: u64,
        read_rx: mpsc::Receiver<ReadItem>,
        read_notify: Arc<Notify>,
        cmd_tx: mpsc::Sender<Cmd>,
        capacity: Arc<Semaphore>,
        connected: oneshot::Receiver<super::Result<()>>,
        shutdown: Arc<AtomicBool>,
        writer_state: Arc<AtomicU8>,
    ) -> Self {
        let total_capacity = u32::try_from(capacity.available_permits())
            .unwrap_or(WRITE_BUFFER_BYTES)
            .max(1);
        Self {
            read: DuplexReadHalf {
                read_rx,
                read_notify: Arc::clone(&read_notify),
                leftover: Vec::new(),
                leftover_pos: 0,
                read_done: false,
            },
            write: DuplexWriteHalf {
                id,
                read_notify,
                cmd_tx,
                capacity,
                total_capacity,
                held_sem: None,
                acquire_fut: None,
                held_cmd: None,
                reserve_fut: None,
                shutdown_sent: false,
                shutdown_requested: Arc::new(AtomicBool::new(false)),
                shutdown,
                writer_state,
            },
            connected: Some(connected),
        }
    }

    pub(crate) fn fin_handle(&self) -> DuplexFin {
        DuplexFin {
            id: self.write.id,
            shutdown_requested: Arc::clone(&self.write.shutdown_requested),
            shutdown: Arc::clone(&self.write.shutdown),
            read_notify: Arc::clone(&self.write.read_notify),
            cmd_tx: self.write.cmd_tx.clone(),
        }
    }

    pub(crate) async fn wait_connected(&mut self) -> super::Result<()> {
        if let Some(connected) = self.connected.take() {
            connected.await.map_err(|_| super::Error::Closed)??;
        }
        Ok(())
    }

    pub fn into_split(self) -> (DuplexReadHalf, DuplexWriteHalf) {
        (self.read, self.write)
    }
}

#[cfg(test)]
pub(crate) struct TestDuplexInput {
    tx: mpsc::Sender<super::driver::ReadItem>,
    pub(crate) cmd_rx: mpsc::Receiver<Cmd>,
}

#[cfg(test)]
impl TestDuplexInput {
    pub(crate) async fn send_data(&self, data: Vec<u8>) {
        self.tx
            .send(super::driver::ReadItem::Data(data))
            .await
            .expect("test read channel closed");
    }
}

#[cfg(test)]
impl DuplexStream {
    pub(crate) fn test_stream() -> (Self, TestDuplexInput) {
        let (read_tx, read_rx) = mpsc::channel(8);
        let (cmd_tx, cmd_rx) = mpsc::channel(8);
        let (connected_tx, connected_rx) = oneshot::channel();
        drop(connected_tx);
        let stream = Self::new(
            0,
            read_rx,
            Arc::new(Notify::new()),
            cmd_tx,
            Arc::new(Semaphore::new(1024)),
            connected_rx,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU8::new(WRITER_OPEN)),
        );
        (
            stream,
            TestDuplexInput {
                tx: read_tx,
                cmd_rx,
            },
        )
    }
}

impl AsyncRead for DuplexStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().read).poll_read(cx, buf)
    }
}

impl AsyncWrite for DuplexStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().write).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_shutdown(cx)
    }
}

impl WriteBytes for DuplexStream {
    fn poll_write_bytes(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_write_bytes(cx, bytes)
    }
}

impl Unpin for DuplexStream {}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn write_bytes_zero_copy_moves_allocation_and_preserves_fifo() {
        let (read_tx, read_rx) = mpsc::channel(4);
        let (cmd_tx, mut cmd_rx) = mpsc::channel(2);
        let (connected_tx, connected_rx) = oneshot::channel();
        let _ = connected_tx.send(Ok(()));
        let stream = DuplexStream::new(
            4,
            read_rx,
            Arc::new(Notify::new()),
            cmd_tx,
            Arc::new(Semaphore::new(WRITE_BUFFER_BYTES as usize)),
            connected_rx,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU8::new(WRITER_OPEN)),
        );
        drop(read_tx);
        let (_rd, mut wr) = stream.into_split();

        let slab = BytesMut::from(&vec![0x5a; WRITE_CHUNK_BYTES][..]);
        let ptr = slab.as_ptr();
        let mut slot = Some(slab);
        std::future::poll_fn(|cx| Pin::new(&mut wr).poll_write_bytes(cx, &mut slot))
            .await
            .unwrap();
        assert!(slot.is_none(), "64 KiB slab moves in one write");

        match cmd_rx.recv().await {
            Some(Cmd::Write { id, data, permit }) => {
                assert_eq!(id, 4);
                assert_eq!(data.len(), WRITE_CHUNK_BYTES);
                assert_eq!(data.as_ptr(), ptr, "WriteBytes must avoid copying");
                drop(permit);
            }
            _ => panic!("expected Cmd::Write"),
        }
    }

    #[tokio::test]
    async fn write_bytes_splits_oversize_slab_and_retains_slot_on_pending() {
        let (_read_tx, read_rx) = mpsc::channel(4);
        let (cmd_tx, mut cmd_rx) = mpsc::channel(1);
        let (connected_tx, connected_rx) = oneshot::channel();
        let _ = connected_tx.send(Ok(()));
        let mut stream = DuplexStream::new(
            8,
            read_rx,
            Arc::new(Notify::new()),
            cmd_tx,
            Arc::new(Semaphore::new(WRITE_BUFFER_BYTES as usize)),
            connected_rx,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU8::new(WRITER_OPEN)),
        );

        let mut big = BytesMut::with_capacity(WRITE_CHUNK_BYTES + 128);
        big.extend_from_slice(&vec![0x11; WRITE_CHUNK_BYTES]);
        big.extend_from_slice(&[0x22; 128]);
        let mut slot = Some(big);

        // First call drains 64 KiB prefix and leaves 128 B remainder.
        std::future::poll_fn(|cx| Pin::new(&mut stream).poll_write_bytes(cx, &mut slot))
            .await
            .unwrap();
        assert_eq!(slot.as_ref().unwrap().len(), 128);

        // Channel capacity (1) is now full; next poll must report Pending and keep the 128 B.
        std::future::poll_fn(
            |cx| match Pin::new(&mut stream).poll_write_bytes(cx, &mut slot) {
                Poll::Pending => Poll::Ready(()),
                Poll::Ready(r) => panic!("expected Pending on full channel, got {r:?}"),
            },
        )
        .await;
        assert_eq!(slot.as_ref().unwrap().len(), 128);

        // Drain first chunk, then flush remainder.
        match cmd_rx.recv().await {
            Some(Cmd::Write { data, .. }) => assert_eq!(data.len(), WRITE_CHUNK_BYTES),
            _ => panic!("expected first Cmd::Write"),
        }
        std::future::poll_fn(|cx| Pin::new(&mut stream).poll_write_bytes(cx, &mut slot))
            .await
            .unwrap();
        assert!(slot.is_none());
        match cmd_rx.recv().await {
            Some(Cmd::Write { data, .. }) => assert_eq!(&data[..], &[0x22; 128]),
            _ => panic!("expected second Cmd::Write"),
        }
    }
}
