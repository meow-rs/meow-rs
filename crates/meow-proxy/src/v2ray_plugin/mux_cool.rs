use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const STATUS_NEW: u8 = 0x01;
const STATUS_KEEP: u8 = 0x02;
const STATUS_END: u8 = 0x03;
const STATUS_KEEP_ALIVE: u8 = 0x04;

const OPT_DATA: u8 = 0x01;
const OPT_ERROR: u8 = 0x02;

const NETWORK_TCP: u8 = 0x01;
const ATYPE_IPV4: u8 = 0x01;

const SESSION_ID: u16 = 1;
const SID: [u8; 2] = SESSION_ID.to_be_bytes();

// v2ray-core splits stream frames at 8 KiB.
pub(super) const MAX_PAYLOAD: usize = 8 * 1024;
const _: () = assert!(MAX_PAYLOAD <= u16::MAX as usize);

// v2ray-core rejects metadata lengths outside 4..=512.
const MIN_META: usize = 4;
const MAX_META: usize = 512;

// Wire: meta_len=12, id=1, New, D, TCP, port=0, IPv4 127.0.0.1 (upstream dokodemo-door dummy target).
const NEW_HEAD: [u8; 14] = [
    0,
    12,
    SID[0],
    SID[1],
    STATUS_NEW,
    OPT_DATA,
    NETWORK_TCP,
    0,
    0,
    ATYPE_IPV4,
    127,
    0,
    0,
    1,
];

const KEEP_HEAD: [u8; 6] = [0, 4, SID[0], SID[1], STATUS_KEEP, OPT_DATA];

const END_FRAME: [u8; 6] = [0, 4, SID[0], SID[1], STATUS_END, 0];

const HEADER_CAP: usize = 2 + MAX_META + 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteState {
    Idle,
    Open,
    Ending,
    Ended,
    Unopened,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadState {
    Header,
    Data {
        remaining: usize,
        deliver: bool,
        end: bool,
    },
    Eof,
    Failed(io::ErrorKind),
}

pub(super) struct MuxCoolStream<S> {
    inner: S,
    write_buf: Vec<u8>,
    write_pos: usize,
    write: WriteState,
    // Preserved via waker fan-out when poll_read opportunistically drains write_buf.
    parked_write_waker: Option<std::task::Waker>,
    // Surfaces read-driven drain errors to write/flush callers so they do not hang.
    pending_write_err: Option<io::Error>,
    read: ReadState,
    header: [u8; HEADER_CAP],
    header_len: usize,
    header_need: usize,
}

impl<S> MuxCoolStream<S> {
    pub(super) fn new(inner: S) -> Self {
        Self {
            inner,
            write_buf: Vec::new(),
            write_pos: 0,
            write: WriteState::Idle,
            parked_write_waker: None,
            pending_write_err: None,
            read: ReadState::Header,
            header: [0; HEADER_CAP],
            header_len: 0,
            header_need: 2,
        }
    }
}

fn fail<T>(read: &mut ReadState, kind: io::ErrorKind, msg: String) -> Poll<io::Result<T>> {
    *read = ReadState::Failed(kind);
    Poll::Ready(Err(io::Error::new(kind, msg)))
}

impl<S: AsyncRead + AsyncWrite + Unpin> MuxCoolStream<S> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            let n = ready!(
                Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.write_pos += n;
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn poll_drain_write_side(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(e) = self.pending_write_err.take() {
            return Poll::Ready(Err(e));
        }
        match self.poll_drain(cx) {
            Poll::Ready(res) => {
                if let Some(w) = self.parked_write_waker.take() {
                    if !w.will_wake(cx.waker()) {
                        w.wake();
                    }
                }
                Poll::Ready(res)
            }
            Poll::Pending => {
                self.parked_write_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    /// Opportunistic drain right before `poll_write` returns `Ready(Ok(n))`: never parks `parked_write_waker`.
    fn poll_drain_opportunistic(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(e) = self.pending_write_err.take() {
            return Poll::Ready(Err(e));
        }
        match self.poll_drain(cx) {
            Poll::Ready(res) => {
                if let Some(w) = self.parked_write_waker.take() {
                    if !w.will_wake(cx.waker()) {
                        w.wake();
                    }
                }
                Poll::Ready(res)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn drive_drain_from_read(&mut self, cx: &mut Context<'_>) -> Option<io::Error> {
        if self.write_pos >= self.write_buf.len() {
            return None;
        }
        let res = if let Some(fanout) =
            crate::shadowsocks_fast::fanout_waker_for(self.parked_write_waker.as_ref(), cx)
        {
            let mut fanout_cx = Context::from_waker(&fanout);
            self.poll_drain(&mut fanout_cx)
        } else {
            self.poll_drain(cx)
        };
        match res {
            Poll::Ready(Ok(())) => {
                if let Some(w) = self.parked_write_waker.take() {
                    w.wake();
                }
                None
            }
            Poll::Ready(Err(e)) => {
                if let Some(w) = self.parked_write_waker.take() {
                    if self.pending_write_err.is_none() {
                        self.pending_write_err = Some(e);
                    }
                    w.wake();
                    None
                } else {
                    if self.pending_write_err.is_none() {
                        self.pending_write_err = Some(io::Error::new(e.kind(), e.to_string()));
                    }
                    Some(e)
                }
            }
            Poll::Pending => None,
        }
    }

    fn poll_header(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        while self.header_len < self.header_need {
            let mut rb = ReadBuf::new(&mut self.header[self.header_len..self.header_need]);
            ready!(Pin::new(&mut self.inner).poll_read(cx, &mut rb))?;
            let n = rb.filled().len();
            if n == 0 {
                if self.header_len == 0 {
                    return Poll::Ready(Ok(false));
                }
                return fail(
                    &mut self.read,
                    io::ErrorKind::UnexpectedEof,
                    "mux.cool: connection closed inside a frame header".into(),
                );
            }
            self.header_len += n;
        }
        Poll::Ready(Ok(true))
    }
}

fn after_header(header: &[u8; HEADER_CAP], meta_end: usize) -> io::Result<ReadState> {
    let session = u16::from_be_bytes([header[2], header[3]]);
    let status = header[4];
    let opt = header[5];
    let data_len = if opt & OPT_DATA == 0 {
        0
    } else {
        usize::from(u16::from_be_bytes([header[meta_end], header[meta_end + 1]]))
    };
    match status {
        STATUS_KEEP | STATUS_END if session == SESSION_ID => {
            if opt & OPT_ERROR != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "mux.cool: the server ended the session with an error",
                ));
            }
            let end = status == STATUS_END;
            Ok(if data_len > 0 {
                ReadState::Data {
                    remaining: data_len,
                    deliver: true,
                    end,
                }
            } else if end {
                ReadState::Eof
            } else {
                ReadState::Header
            })
        }
        // Skip KeepAlive, other sessions, and unexpected server New frames.
        STATUS_NEW | STATUS_KEEP | STATUS_END | STATUS_KEEP_ALIVE => Ok(if data_len > 0 {
            ReadState::Data {
                remaining: data_len,
                deliver: false,
                end: false,
            }
        } else {
            ReadState::Header
        }),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("mux.cool: unknown session status {other:#04x}"),
        )),
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for MuxCoolStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Drain queued writes from poll_read so write-then-read callers do not deadlock.
        let mut unowned_write_err = this.drive_drain_from_read(cx);
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            match this.read {
                ReadState::Eof => return Poll::Ready(Ok(())),
                ReadState::Failed(kind) => {
                    return Poll::Ready(Err(io::Error::new(
                        kind,
                        "mux.cool: session unusable after an earlier error",
                    )));
                }
                ReadState::Data {
                    remaining,
                    deliver: true,
                    end,
                } => {
                    let limit = remaining.min(buf.remaining());
                    let n = {
                        let mut data = ReadBuf::new(buf.initialize_unfilled_to(limit));
                        match Pin::new(&mut this.inner).poll_read(cx, &mut data) {
                            Poll::Ready(Ok(())) => data.filled().len(),
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => {
                                if let Some(e) = unowned_write_err.take() {
                                    return Poll::Ready(Err(e));
                                }
                                return Poll::Pending;
                            }
                        }
                    };
                    if n == 0 {
                        return fail(
                            &mut this.read,
                            io::ErrorKind::UnexpectedEof,
                            "mux.cool: connection closed inside frame data".into(),
                        );
                    }
                    buf.advance(n);
                    this.read = match remaining - n {
                        0 if end => ReadState::Eof,
                        0 => ReadState::Header,
                        remaining => ReadState::Data {
                            remaining,
                            deliver: true,
                            end,
                        },
                    };
                    return Poll::Ready(Ok(()));
                }
                ReadState::Data {
                    remaining,
                    deliver: false,
                    ..
                } => {
                    let limit = remaining.min(HEADER_CAP);
                    let mut skip = ReadBuf::new(&mut this.header[..limit]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut skip) {
                        Poll::Ready(Ok(())) => {}
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => {
                            if let Some(e) = unowned_write_err.take() {
                                return Poll::Ready(Err(e));
                            }
                            return Poll::Pending;
                        }
                    }
                    let n = skip.filled().len();
                    if n == 0 {
                        return fail(
                            &mut this.read,
                            io::ErrorKind::UnexpectedEof,
                            "mux.cool: connection closed inside frame data".into(),
                        );
                    }
                    this.read = if remaining == n {
                        ReadState::Header
                    } else {
                        ReadState::Data {
                            remaining: remaining - n,
                            deliver: false,
                            end: false,
                        }
                    };
                }
                ReadState::Header => {
                    match this.poll_header(cx) {
                        Poll::Ready(Ok(false)) => {
                            this.read = ReadState::Eof;
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Ok(true)) => {}
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => {
                            if let Some(e) = unowned_write_err.take() {
                                return Poll::Ready(Err(e));
                            }
                            return Poll::Pending;
                        }
                    }
                    let meta_len =
                        usize::from(u16::from_be_bytes([this.header[0], this.header[1]]));
                    let meta_end = 2 + meta_len;
                    if this.header_need == 2 {
                        if !(MIN_META..=MAX_META).contains(&meta_len) {
                            return fail(
                                &mut this.read,
                                io::ErrorKind::InvalidData,
                                format!("mux.cool: invalid metadata length {meta_len}"),
                            );
                        }
                        this.header_need = meta_end;
                    } else if this.header_need == meta_end && this.header[5] & OPT_DATA != 0 {
                        this.header_need += 2;
                    } else {
                        this.header_len = 0;
                        this.header_need = 2;
                        match after_header(&this.header, meta_end) {
                            Ok(next) => this.read = next,
                            Err(e) => {
                                this.read = ReadState::Failed(e.kind());
                                return Poll::Ready(Err(e));
                            }
                        }
                    }
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for MuxCoolStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let head: &[u8] = match this.write {
            WriteState::Idle => &NEW_HEAD,
            WriteState::Open => &KEEP_HEAD,
            WriteState::Ending | WriteState::Ended | WriteState::Unopened => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "mux.cool: write after shutdown",
                )));
            }
        };
        ready!(this.poll_drain_write_side(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(MAX_PAYLOAD);
        let len = (n as u16).to_be_bytes();
        this.write_buf.extend_from_slice(head);
        this.write_buf.extend_from_slice(&len);
        this.write_buf.extend_from_slice(&buf[..n]);
        this.write = WriteState::Open;
        if let Poll::Ready(Err(e)) = this.poll_drain_opportunistic(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_write_side(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match this.write {
                WriteState::Idle => this.write = WriteState::Unopened,
                WriteState::Unopened => return Pin::new(&mut this.inner).poll_shutdown(cx),
                WriteState::Open => {
                    ready!(this.poll_drain_write_side(cx))?;
                    this.write_buf.extend_from_slice(&END_FRAME);
                    this.write = WriteState::Ending;
                }
                WriteState::Ending => {
                    ready!(this.poll_drain_write_side(cx))?;
                    ready!(Pin::new(&mut this.inner).poll_flush(cx))?;
                    this.write = WriteState::Ended;
                }
                WriteState::Ended => {
                    // Defer inner shutdown until server End/EOF so in-flight replies are not truncated.
                    if matches!(this.read, ReadState::Eof | ReadState::Failed(_)) {
                        return Pin::new(&mut this.inner).poll_shutdown(cx);
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::task::Waker;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Default)]
    struct Mock {
        chunks: VecDeque<Vec<u8>>,
        stall_reads: bool,
        read_stalled: bool,
        written: Vec<u8>,
        write_max: usize,
        stall_writes: bool,
        write_stalled: bool,
        shut_down: bool,
    }

    impl Mock {
        fn reading(chunks: impl IntoIterator<Item = Vec<u8>>) -> Self {
            Self {
                chunks: chunks.into_iter().filter(|c| !c.is_empty()).collect(),
                ..Self::default()
            }
        }
    }

    impl AsyncRead for Mock {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.stall_reads && !self.read_stalled {
                self.read_stalled = true;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.read_stalled = false;
            if let Some(mut chunk) = self.chunks.pop_front() {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    chunk.drain(..n);
                    self.chunks.push_front(chunk);
                }
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Mock {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.stall_writes && !self.write_stalled {
                self.write_stalled = true;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.write_stalled = false;
            let n = match self.write_max {
                0 => buf.len(),
                max => buf.len().min(max),
            };
            self.written.extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.shut_down = true;
            Poll::Ready(Ok(()))
        }
    }

    fn frame(session: u16, status: u8, opt: u8, data: Option<&[u8]>) -> Vec<u8> {
        let mut f = vec![0, 4];
        f.extend_from_slice(&session.to_be_bytes());
        f.push(status);
        f.push(opt | if data.is_some() { OPT_DATA } else { 0 });
        if let Some(data) = data {
            f.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
            f.extend_from_slice(data);
        }
        f
    }

    fn keep(data: &[u8]) -> Vec<u8> {
        frame(SESSION_ID, STATUS_KEEP, 0, Some(data))
    }

    fn end() -> Vec<u8> {
        frame(SESSION_ID, STATUS_END, 0, None)
    }

    fn sent_frames(mut wire: &[u8]) -> Vec<(u8, Vec<u8>)> {
        let mut frames = Vec::new();
        while !wire.is_empty() {
            let meta_len = usize::from(u16::from_be_bytes([wire[0], wire[1]]));
            let meta = &wire[2..2 + meta_len];
            assert_eq!(u16::from_be_bytes([meta[0], meta[1]]), SESSION_ID);
            let (status, opt) = (meta[2], meta[3]);
            if status == STATUS_NEW {
                assert_eq!(&meta[4..], &[NETWORK_TCP, 0, 0, ATYPE_IPV4, 127, 0, 0, 1]);
            } else {
                assert_eq!(meta_len, 4);
            }
            wire = &wire[2 + meta_len..];
            let mut data = Vec::new();
            if opt & OPT_DATA != 0 {
                let len = usize::from(u16::from_be_bytes([wire[0], wire[1]]));
                data.extend_from_slice(&wire[2..2 + len]);
                wire = &wire[2 + len..];
            }
            frames.push((status, data));
        }
        frames
    }

    fn sent_data(frames: &[(u8, Vec<u8>)]) -> Vec<u8> {
        frames.iter().flat_map(|(_, d)| d.iter().copied()).collect()
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[tokio::test]
    async fn first_write_is_new_with_data_then_keep() {
        let mut s = MuxCoolStream::new(Mock::default());
        s.write_all(b"hello").await.unwrap();
        s.write_all(b"ab").await.unwrap();
        let mut want = vec![0, 12, 0, 1, 1, 1, 1, 0, 0, 1, 127, 0, 0, 1, 0, 5];
        want.extend_from_slice(b"hello");
        want.extend_from_slice(&[0, 4, 0, 1, 2, 1, 0, 2]);
        want.extend_from_slice(b"ab");
        assert_eq!(s.inner.written, want);
    }

    #[tokio::test]
    async fn writes_are_split_at_max_payload() {
        let data = pattern(2 * MAX_PAYLOAD + 100);
        let mut s = MuxCoolStream::new(Mock::default());
        s.write_all(&data).await.unwrap();
        let frames = sent_frames(&s.inner.written);
        let shape: Vec<(u8, usize)> = frames.iter().map(|(st, d)| (*st, d.len())).collect();
        assert_eq!(
            shape,
            [
                (STATUS_NEW, MAX_PAYLOAD),
                (STATUS_KEEP, MAX_PAYLOAD),
                (STATUS_KEEP, 100)
            ]
        );
        assert_eq!(sent_data(&frames), data);
    }

    #[tokio::test]
    async fn frames_survive_a_slow_inner_stream() {
        let data = pattern(3 * MAX_PAYLOAD);
        let mut s = MuxCoolStream::new(Mock {
            write_max: 3,
            stall_writes: true,
            ..Mock::default()
        });
        for piece in data.chunks(1000) {
            s.write_all(piece).await.unwrap();
        }
        s.shutdown().await.unwrap();
        let frames = sent_frames(&s.inner.written);
        assert_eq!(frames.first().unwrap().0, STATUS_NEW);
        assert_eq!(frames.last().unwrap(), &(STATUS_END, Vec::new()));
        assert_eq!(sent_data(&frames), data);
    }

    #[test]
    fn queued_frame_is_drained_by_a_read() {
        let mut s = MuxCoolStream::new(Mock {
            stall_writes: true,
            ..Mock::reading([end()])
        });
        let mut cx = Context::from_waker(Waker::noop());
        let n = Pin::new(&mut s).poll_write(&mut cx, b"request");
        assert!(matches!(n, Poll::Ready(Ok(7))), "{n:?}");
        assert!(
            s.inner.written.is_empty(),
            "the busy WebSocket took nothing"
        );
        let mut buf = [0u8; 16];
        let mut rb = ReadBuf::new(&mut buf);
        assert!(matches!(
            Pin::new(&mut s).poll_read(&mut cx, &mut rb),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(
            sent_frames(&s.inner.written),
            [(STATUS_NEW, b"request".to_vec())]
        );
    }

    #[tokio::test]
    async fn shutdown_sends_end_and_keeps_reading_the_reply() {
        let mut s = MuxCoolStream::new(Mock::reading([keep(b"reply"), end()]));
        s.write_all(b"x").await.unwrap();
        s.shutdown().await.unwrap();
        assert!(s.inner.written.ends_with(&END_FRAME));
        assert!(!s.inner.shut_down, "the reply is still on its way");
        let mut reply = Vec::new();
        s.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"reply");
        s.shutdown().await.unwrap();
        assert!(s.inner.shut_down);
        assert_eq!(
            sent_frames(&s.inner.written),
            [(STATUS_NEW, b"x".to_vec()), (STATUS_END, Vec::new())]
        );
    }

    #[tokio::test]
    async fn shutdown_after_the_server_ended_closes_the_websocket() {
        let mut s = MuxCoolStream::new(Mock::reading([keep(b"bye"), end()]));
        s.write_all(b"x").await.unwrap();
        let mut reply = Vec::new();
        s.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"bye");
        s.shutdown().await.unwrap();
        assert!(s.inner.written.ends_with(&END_FRAME));
        assert!(s.inner.shut_down);
    }

    #[tokio::test]
    async fn shutdown_before_any_write_sends_no_frame() {
        let mut s = MuxCoolStream::new(Mock::default());
        s.shutdown().await.unwrap();
        assert!(s.inner.written.is_empty());
        assert!(s.inner.shut_down);
        let err = s.write_all(b"late").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn write_after_shutdown_is_a_broken_pipe() {
        let mut s = MuxCoolStream::new(Mock::default());
        s.write_all(b"x").await.unwrap();
        s.shutdown().await.unwrap();
        let err = s.write_all(b"late").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    fn busy_reply() -> (Vec<u8>, Vec<u8>) {
        let wire = [
            frame(0, STATUS_KEEP_ALIVE, 0, None),
            frame(7, STATUS_KEEP_ALIVE, 0, Some(b"ping")),
            frame(2, STATUS_KEEP, 0, Some(b"not ours")),
            keep(b"hello "),
            frame(2, STATUS_END, OPT_ERROR, None),
            keep(b""),
            frame(SESSION_ID, STATUS_NEW, 0, Some(b"no New from a server")),
            keep(&pattern(1000)),
            frame(3, STATUS_END, 0, Some(b"bye from 3")),
            keep(b"world"),
            end(),
            keep(b"after the end"),
        ]
        .concat();
        let mut want = b"hello ".to_vec();
        want.extend_from_slice(&pattern(1000));
        want.extend_from_slice(b"world");
        (wire, want)
    }

    async fn read_all(mock: Mock) -> io::Result<Vec<u8>> {
        let mut s = MuxCoolStream::new(mock);
        let mut out = Vec::new();
        s.read_to_end(&mut out).await?;
        Ok(out)
    }

    #[tokio::test]
    async fn read_survives_a_split_at_every_byte_boundary() {
        let (wire, want) = busy_reply();
        for cut in 0..=wire.len() {
            let mock = Mock {
                stall_reads: true,
                ..Mock::reading([wire[..cut].to_vec(), wire[cut..].to_vec()])
            };
            assert_eq!(read_all(mock).await.unwrap(), want, "cut at {cut}");
        }
    }

    #[tokio::test]
    async fn read_survives_one_byte_at_a_time() {
        let (wire, want) = busy_reply();
        let mock = Mock {
            stall_reads: true,
            ..Mock::reading(wire.iter().map(|b| vec![*b]))
        };
        assert_eq!(read_all(mock).await.unwrap(), want);
    }

    #[tokio::test]
    async fn read_into_a_small_buffer() {
        let (wire, want) = busy_reply();
        let mut s = MuxCoolStream::new(Mock::reading([wire]));
        let mut out = Vec::new();
        let mut buf = [0u8; 3];
        loop {
            let n = s.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        assert_eq!(out, want);
    }

    #[tokio::test]
    async fn end_with_data_delivers_it_then_eof() {
        let wire = [keep(b"a"), frame(SESSION_ID, STATUS_END, 0, Some(b"bc"))].concat();
        assert_eq!(read_all(Mock::reading([wire])).await.unwrap(), b"abc");
    }

    #[tokio::test]
    async fn connection_closed_between_frames_is_eof() {
        assert_eq!(read_all(Mock::reading([keep(b"a")])).await.unwrap(), b"a");
        assert!(read_all(Mock::default()).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn connection_closed_inside_a_frame_is_unexpected_eof() {
        let whole = keep(b"abc");
        for cut in 1..whole.len() {
            let err = read_all(Mock::reading([whole[..cut].to_vec()]))
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof, "cut at {cut}");
        }
    }

    #[tokio::test]
    async fn error_option_on_our_session_fails_the_read() {
        for bad in [
            frame(SESSION_ID, STATUS_END, OPT_ERROR, None),
            frame(SESSION_ID, STATUS_KEEP, OPT_ERROR, Some(b"x")),
        ] {
            let mut s = MuxCoolStream::new(Mock::reading([keep(b"a"), bad]));
            let mut out = Vec::new();
            let err = s.read_to_end(&mut out).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
            assert_eq!(out, b"a");
            let mut buf = [0u8; 4];
            let again = s.read(&mut buf).await.unwrap_err();
            assert_eq!(again.kind(), io::ErrorKind::ConnectionReset);
        }
    }

    #[tokio::test]
    async fn malformed_metadata_length_is_rejected() {
        for meta_len in [0u16, 3, 513, u16::MAX] {
            let mut wire = meta_len.to_be_bytes().to_vec();
            wire.extend_from_slice(&[0; 600]);
            let err = read_all(Mock::reading([wire])).await.unwrap_err();
            assert_eq!(
                err.kind(),
                io::ErrorKind::InvalidData,
                "meta_len {meta_len}"
            );
        }
        let mut wire = 512u16.to_be_bytes().to_vec();
        wire.extend_from_slice(&[0, 1, STATUS_KEEP, OPT_DATA]);
        wire.extend_from_slice(&[0; 508]);
        wire.extend_from_slice(&[0, 2]);
        wire.extend_from_slice(b"ok");
        assert_eq!(read_all(Mock::reading([wire])).await.unwrap(), b"ok");
    }

    #[tokio::test]
    async fn unknown_status_is_rejected() {
        let wire = frame(SESSION_ID, 0x05, 0, None);
        let err = read_all(Mock::reading([wire])).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn poll_read_drain_preserves_parked_write_waker_and_propagates_write_error() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        use std::task::{Context, Poll, Wake, Waker};

        struct CountWake(AtomicUsize);
        impl Wake for CountWake {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        struct StallThenErr {
            fail_write: bool,
            stored_write_waker: Option<Waker>,
        }
        impl AsyncRead for StallThenErr {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }
        impl AsyncWrite for StallThenErr {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.fail_write {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "boom")));
                }
                self.stored_write_waker = Some(cx.waker().clone());
                Poll::Pending
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let mut stream = MuxCoolStream::new(StallThenErr {
            fail_write: false,
            stored_write_waker: None,
        });
        let write_cnt = Arc::new(CountWake(AtomicUsize::new(0)));
        let read_cnt = Arc::new(CountWake(AtomicUsize::new(0)));
        let write_waker = Waker::from(Arc::clone(&write_cnt));
        let read_waker = Waker::from(Arc::clone(&read_cnt));

        let mut wcx = Context::from_waker(&write_waker);
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut wcx, b"hi"),
            Poll::Ready(Ok(2))
        ));
        assert!(matches!(
            Pin::new(&mut stream).poll_flush(&mut wcx),
            Poll::Pending
        ));

        let mut rcx = Context::from_waker(&read_waker);
        let mut rbuf_mem = [0u8; 8];
        let mut rbuf = ReadBuf::new(&mut rbuf_mem);
        assert!(matches!(
            Pin::new(&mut stream).poll_read(&mut rcx, &mut rbuf),
            Poll::Pending
        ));
        stream
            .inner
            .stored_write_waker
            .take()
            .expect("waker stored")
            .wake();
        assert_eq!(write_cnt.0.load(Ordering::SeqCst), 1);
        assert_eq!(read_cnt.0.load(Ordering::SeqCst), 1);

        stream.inner.fail_write = true;
        let mut rbuf2 = ReadBuf::new(&mut rbuf_mem);
        assert!(matches!(
            Pin::new(&mut stream).poll_read(&mut rcx, &mut rbuf2),
            Poll::Pending
        ));
        assert_eq!(write_cnt.0.load(Ordering::SeqCst), 2);
        match Pin::new(&mut stream).poll_flush(&mut wcx) {
            Poll::Ready(Err(e)) => assert_eq!(e.kind(), io::ErrorKind::BrokenPipe),
            other => panic!("expected BrokenPipe, got {other:?}"),
        }
    }

    #[test]
    fn poll_write_ready_does_not_park_stale_waker_or_swallow_read_driven_write_error() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        use std::task::Wake;
        struct CountWake(AtomicUsize);
        impl Wake for CountWake {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        struct StallThenFailWrite {
            fail_write: bool,
        }
        impl AsyncRead for StallThenFailWrite {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }
        impl AsyncWrite for StallThenFailWrite {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.fail_write {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "dead")));
                }
                Poll::Pending
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let mut stream = MuxCoolStream::new(StallThenFailWrite { fail_write: false });
        let w_waker = Waker::from(Arc::new(CountWake(AtomicUsize::new(0))));
        let r_waker = Waker::from(Arc::new(CountWake(AtomicUsize::new(0))));
        let mut wcx = Context::from_waker(&w_waker);
        let mut rcx = Context::from_waker(&r_waker);

        // poll_write returns Ready(Ok(2)) even though inner pended -> must NOT park write waker.
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut wcx, b"hi"),
            Poll::Ready(Ok(2))
        ));
        assert!(stream.parked_write_waker.is_none());

        // Write-then-read caller now calls poll_read; write error must surface immediately to poll_read.
        stream.inner.fail_write = true;
        let mut buf = [0u8; 8];
        let mut rb = ReadBuf::new(&mut buf);
        match Pin::new(&mut stream).poll_read(&mut rcx, &mut rb) {
            Poll::Ready(Err(e)) => assert_eq!(e.kind(), io::ErrorKind::BrokenPipe),
            other => panic!("expected BrokenPipe surfaced to poll_read, got {other:?}"),
        }
    }
}
