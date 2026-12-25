//! `DuplexStream`: an `AsyncRead`/`AsyncWrite` view of one proxied TUIC TCP
//! stream, bridged to the quiche driver over channels.

use super::driver::{Cmd, ReadItem};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, Notify, Semaphore};
use tokio_util::sync::{PollSemaphore, PollSender};

pub(crate) const WRITE_BUFFER_BYTES: u32 = 64 * 1024;

/// Cloneable finish/notify handle for a [`DuplexStream`]: lets the UoT
/// adapter ask the driver to FIN the stream and wake the driver loop without
/// owning the stream halves.
#[derive(Clone)]
pub(crate) struct DuplexFin {
    id: u64,
    shutdown: Arc<AtomicBool>,
    read_notify: Arc<Notify>,
    cmd_tx: mpsc::Sender<Cmd>,
}

impl DuplexFin {
    pub(crate) fn request_shutdown(&self) {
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
const WRITE_CHUNK_BYTES: usize = 16 * 1024;

/// Bidirectional stream to a proxied TCP target.
pub struct DuplexStream {
    id: u64,
    read_rx: mpsc::Receiver<ReadItem>,
    read_notify: Arc<Notify>,
    cmd_tx: mpsc::Sender<Cmd>,
    writer: PollSender<Cmd>,
    write_capacity: PollSemaphore,
    connected: Option<oneshot::Receiver<super::Result<()>>>,
    leftover: Vec<u8>,
    leftover_pos: usize,
    read_done: bool,
    shutdown_sent: bool,
    shutdown: Arc<AtomicBool>,
}

impl DuplexStream {
    pub(crate) fn new(
        id: u64,
        read_rx: mpsc::Receiver<ReadItem>,
        read_notify: Arc<Notify>,
        cmd_tx: mpsc::Sender<Cmd>,
        capacity: Arc<Semaphore>,
        connected: oneshot::Receiver<super::Result<()>>,
        shutdown: Arc<AtomicBool>,
    ) -> Self {
        Self {
            id,
            read_rx,
            read_notify,
            writer: PollSender::new(cmd_tx.clone()),
            cmd_tx,
            write_capacity: PollSemaphore::new(capacity),
            connected: Some(connected),
            leftover: Vec::new(),
            leftover_pos: 0,
            read_done: false,
            shutdown_sent: false,
            shutdown,
        }
    }

    pub(crate) fn fin_handle(&self) -> DuplexFin {
        DuplexFin {
            id: self.id,
            shutdown: Arc::clone(&self.shutdown),
            read_notify: Arc::clone(&self.read_notify),
            cmd_tx: self.cmd_tx.clone(),
        }
    }

    pub(crate) async fn wait_connected(&mut self) -> super::Result<()> {
        if let Some(connected) = self.connected.take() {
            connected.await.map_err(|_| super::Error::Closed)??;
        }
        Ok(())
    }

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

#[cfg(test)]
pub(crate) struct TestDuplexInput {
    tx: mpsc::Sender<super::driver::ReadItem>,
    _cmd_rx: mpsc::Receiver<Cmd>,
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
        );
        (
            stream,
            TestDuplexInput {
                tx: read_tx,
                _cmd_rx: cmd_rx,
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

impl AsyncWrite for DuplexStream {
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
        let permit = match this.write_capacity.poll_acquire_many(cx, n as u32) {
            Poll::Ready(Some(permit)) => permit,
            Poll::Ready(None) => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Poll::Pending => return Poll::Pending,
        };
        match this.writer.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {
                match this.writer.send_item(Cmd::Write {
                    id: this.id,
                    data: buf[..n].to_vec(),
                    permit,
                }) {
                    Ok(()) => Poll::Ready(Ok(n)),
                    Err(_) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "tuic connection closed",
                    ))),
                }
            }
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tuic connection closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self
            .get_mut()
            .write_capacity
            .poll_acquire_many(cx, WRITE_BUFFER_BYTES)
        {
            Poll::Ready(Some(_permit)) => Poll::Ready(Ok(())),
            Poll::Ready(None) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut this = self;
        if this.shutdown_sent {
            return Poll::Ready(Ok(()));
        }
        std::task::ready!(this.as_mut().poll_flush(cx))?;
        let this = this.get_mut();
        match this.writer.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {
                if this
                    .writer
                    .send_item(Cmd::Shutdown { id: this.id })
                    .is_err()
                {
                    this.shutdown.store(true, Ordering::Release);
                    this.read_notify.notify_one();
                }
                this.shutdown_sent = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => {
                this.shutdown.store(true, Ordering::Release);
                this.read_notify.notify_one();
                this.shutdown_sent = true;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for DuplexStream {
    fn drop(&mut self) {
        self.read_rx.close();
        self.read_notify.notify_one();
    }
}

impl Unpin for DuplexStream {}
