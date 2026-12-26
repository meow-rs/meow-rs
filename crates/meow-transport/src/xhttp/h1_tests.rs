use super::super::h1_stream::H1ChunkedWriter;
use super::*;
use std::collections::VecDeque;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWrite, ReadBuf};

struct ScriptReader {
    chunks: VecDeque<Vec<u8>>,
}

impl ScriptReader {
    fn new(chunks: &[&[u8]]) -> Self {
        Self {
            chunks: chunks.iter().map(|chunk| chunk.to_vec()).collect(),
        }
    }
}

impl AsyncRead for ScriptReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(chunk) = self.chunks.pop_front() {
            let take = chunk.len().min(buf.remaining());
            buf.put_slice(&chunk[..take]);
            if take < chunk.len() {
                self.chunks.push_front(chunk[take..].to_vec());
            }
        }
        Poll::Ready(Ok(()))
    }
}

struct PendingReader;

impl AsyncRead for PendingReader {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

#[tokio::test]
async fn body_reader_times_out_waiting_for_response_head() {
    let mut reader = H1BodyReader::with_timeout(PendingReader, Duration::from_millis(20));
    let mut buf = [0u8; 8];
    let error = tokio::time::timeout(Duration::from_secs(2), reader.read(&mut buf))
        .await
        .expect("response timeout must not hang")
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

async fn read_all<R: AsyncRead + Unpin>(mut reader: H1BodyReader<R>) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut scratch = [0u8; 7];
    loop {
        let n = reader.read(&mut scratch).await?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&scratch[..n]);
    }
    Ok(out)
}

#[test]
fn encode_request_head_framing_and_sanitization() {
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri("http://example.com:8080/x/sid/7?ed=1")
        .header("Host", "evil.example")
        .header("Content-Length", "999")
        .header("Transfer-Encoding", "gzip")
        .header("X-Keep", "v")
        .body(())
        .unwrap();
    let head = encode_request_head(&request, BodyMode::Fixed(5), false).unwrap();
    let text = String::from_utf8(head).unwrap();
    assert!(text.starts_with("POST /x/sid/7?ed=1 HTTP/1.1\r\n"));
    assert_eq!(text.matches("Host:").count(), 1);
    assert!(text.contains("Host: example.com:8080\r\n"));
    assert!(text.contains("x-keep: v\r\n"));
    assert!(text.contains("Content-Length: 5\r\n"));
    assert!(!text.contains("999"));
    assert!(!text.contains("gzip"));
    assert!(!text.contains("evil.example"));

    let get = http::Request::builder()
        .method(http::Method::GET)
        .uri("http://example.com/")
        .header("Content-Length", "10")
        .body(())
        .unwrap();
    let get_head =
        String::from_utf8(encode_request_head(&get, BodyMode::None, false).unwrap()).unwrap();
    assert!(!get_head.contains("Content-Length"));
    assert!(!get_head.contains("Transfer-Encoding"));

    let chunked =
        String::from_utf8(encode_request_head(&request, BodyMode::Chunked, false).unwrap())
            .unwrap();
    assert!(chunked.contains("Transfer-Encoding: chunked\r\n"));
    assert!(!chunked.contains("Content-Length"));
}

#[test]
fn response_head_rejects_ambiguous_and_malformed_framing() {
    for bad in [
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
        b"HTTP/2 200 OK\r\n\r\n",
        b"HTTP/1.1 99x OK\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nBadHeader\r\n\r\n",
    ] {
        assert!(
            parse_response_head(bad).is_err(),
            "must reject {:?}",
            String::from_utf8_lossy(bad)
        );
    }
    let chunked = parse_response_head(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
        .expect("chunked head");
    assert_eq!(chunked.status, 200);
    assert!(matches!(chunked.body, BodyDecoder::Chunked { .. }));
    let empty =
        parse_response_head(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").expect("empty head");
    assert!(matches!(empty.body, BodyDecoder::Done));
    let until_eof = parse_response_head(b"HTTP/1.0 200 Fine\r\nX: y\r\n\r\n").expect("1.0 head");
    assert!(matches!(until_eof.body, BodyDecoder::UntilEof));
}

#[tokio::test]
async fn chunked_body_decodes_across_single_byte_chunks_with_extensions_and_trailers() {
    let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
            5;ext=1\r\nhello\r\n\
            6\r\n world\r\n\
            0\r\nX-Trailer: yes\r\n\r\n";
    let chunks: Vec<Vec<u8>> = wire.iter().map(|&byte| vec![byte]).collect();
    let reader = H1BodyReader::new(ScriptReader {
        chunks: chunks.into(),
    });
    let body = read_all(reader).await.expect("chunked body");
    assert_eq!(body, b"hello world");
}

#[tokio::test]
async fn fixed_and_until_eof_and_status_errors() {
    let fixed = H1BodyReader::new(ScriptReader::new(&[
        b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello",
        b" world",
    ]));
    assert_eq!(read_all(fixed).await.expect("fixed"), b"hello world");

    let until_eof = H1BodyReader::new(ScriptReader::new(&[b"HTTP/1.1 200 OK\r\n\r\nabc", b"def"]));
    assert_eq!(read_all(until_eof).await.expect("until eof"), b"abcdef");

    let non_200 = H1BodyReader::new(ScriptReader::new(&[
        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
    ]));
    let err = read_all(non_200).await.expect_err("non-200");
    assert!(err.to_string().contains("403"), "{err}");

    let truncated = H1BodyReader::new(ScriptReader::new(&[
        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort",
    ]));
    let err = read_all(truncated).await.expect_err("truncated body");
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

    let truncated_chunk = H1BodyReader::new(ScriptReader::new(&[
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel",
    ]));
    let err = read_all(truncated_chunk)
        .await
        .expect_err("truncated chunk");
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

    let bad_chunk = H1BodyReader::new(ScriptReader::new(&[
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
    ]));
    let err = read_all(bad_chunk).await.expect_err("bad chunk size");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn pending_reads_resume_as_bytes_arrive() {
    let (mut tx, rx) = tokio::io::duplex(64);
    let reader = H1BodyReader::new(rx);
    let task = tokio::spawn(read_all(reader));
    // Pause so the reader hits Pending waiting for response bytes.
    tokio::time::sleep(Duration::from_millis(10)).await;
    tx.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;
    tx.write_all(b"3\r\nabc\r\n0\r\n\r\n").await.unwrap();
    drop(tx);
    let body = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("no hang")
        .expect("task")
        .expect("body");
    assert_eq!(body, b"abc");
}

#[tokio::test]
async fn packet_response_reader_keeps_leftover_for_next_response() {
    let joined = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n\
            HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok\
            HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nz\r\n0\r\n\r\n";
    let mut buf = H1Buf::new(ScriptReader::new(&[joined.as_slice()]));
    for _ in 0..2 {
        let head = buf.expect_ok_head().await.expect("head");
        buf.drain_body(head.body).await.expect("drain");
    }
    let head = buf.expect_ok_head().await.expect("chunked head");
    buf.drain_body(head.body).await.expect("drain chunked");
    assert!(buf.available().is_empty());
}

struct PartialWriteSink {
    max_write: usize,
    written: Vec<u8>,
    fail_after: Option<usize>,
}

impl AsyncWrite for PartialWriteSink {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(limit) = self.fail_after {
            if self.written.len() >= limit {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "sink full")));
            }
        }
        let count = buf.len().min(self.max_write);
        if count == 0 {
            return Poll::Ready(Ok(0));
        }
        let self_mut = &mut *self;
        self_mut.written.extend_from_slice(&buf[..count]);
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn chunked_writer_frames_retries_and_terminates() {
    let sink = PartialWriteSink {
        max_write: 3,
        written: Vec::new(),
        fail_after: None,
    };
    let mut writer = H1ChunkedWriter::new(sink);
    writer
        .write_all(b"hello world")
        .await
        .expect("chunked write");
    writer.shutdown().await.expect("shutdown");
    assert_eq!(
        writer.inner.written,
        b"b\r\nhello world\r\n0\r\n\r\n".to_vec()
    );
    assert_eq!(
        writer
            .write(b"late")
            .await
            .expect_err("write after shutdown")
            .kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[tokio::test]
async fn chunked_writer_flush_and_drop_do_not_emit_implicit_terminal() {
    let sink = PartialWriteSink {
        max_write: 2,
        written: Vec::new(),
        fail_after: None,
    };
    let mut writer = H1ChunkedWriter::new(sink);
    writer.write_all(b"ab").await.expect("write");
    writer.flush().await.expect("flush");
    assert_eq!(writer.inner.written, b"2\r\nab\r\n".to_vec());
    drop(writer);
    // Dropping the writer flushes nothing further: the terminal chunk is
    // only written by an explicit shutdown.
}
struct GatedSink {
    allow: std::sync::Arc<std::sync::atomic::AtomicBool>,
    written: Vec<u8>,
}

impl AsyncWrite for GatedSink {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.allow.load(std::sync::atomic::Ordering::SeqCst) {
            return Poll::Pending;
        }
        let this = &mut *self;
        this.written.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn chunked_writer_rejects_changed_buffer_after_pending_and_poison() {
    let allow = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut writer = H1ChunkedWriter::new(GatedSink {
        allow: std::sync::Arc::clone(&allow),
        written: Vec::new(),
    });
    let timed = tokio::time::timeout(Duration::from_millis(10), writer.write(b"first")).await;
    assert!(timed.is_err(), "gated sink must park the write");
    allow.store(true, std::sync::atomic::Ordering::SeqCst);
    let error = writer
        .write(b"second")
        .await
        .expect_err("different buffer after Pending must be rejected");
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(
        writer.inner.written.is_empty(),
        "the abandoned first buffer must not be sent under the new write"
    );
    assert!(
        writer.write_all(b"third").await.is_err(),
        "poisoned writer stays failed"
    );
    assert!(writer.shutdown().await.is_err());
}

#[tokio::test]
async fn chunked_writer_error_poisons_later_shutdown() {
    let sink = PartialWriteSink {
        max_write: 1,
        written: Vec::new(),
        fail_after: Some(0),
    };
    let mut writer = H1ChunkedWriter::new(sink);
    assert!(writer.write_all(b"x").await.is_err());
    assert!(
        writer.shutdown().await.is_err(),
        "a failed writer must not retry stale bytes at shutdown"
    );
}

#[tokio::test]
async fn response_head_skips_interim_responses_and_rejects_malformed() {
    let mut reader = H1BodyReader::new(ScriptReader::new(&[
        b"HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    ]));
    let mut out = Vec::new();
    let mut scratch = [0u8; 8];
    loop {
        let n = reader.read(&mut scratch).await.unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&scratch[..n]);
    }
    assert_eq!(out, b"ok");

    for bad in [
        b"HTTP/1.1 0200 OK\r\nContent-Length: 0\r\n\r\n".as_slice(),
        b"HTTP/1.1 +200 OK\r\nContent-Length: 0\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nBad Name: x\r\nContent-Length: 0\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nX: a\r\n folded: b\r\nContent-Length: 0\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\n".as_slice(),
    ] {
        let mut reader = H1BodyReader::new(ScriptReader::new(&[bad]));
        let mut buf = [0u8; 8];
        let err = reader.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{bad:?}");
        let err2 = reader.read(&mut buf).await.unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::InvalidData, "{bad:?}");
    }

    let mut head = H1Buf::new(ScriptReader::new(&[
        b"HTTP/1.1 200 OK\r\nConnection: close, keep-alive\r\n\r\n",
    ]));
    let parsed = head.read_response_head().await.unwrap();
    assert!(parsed.connection_close, "close must dominate keep-alive");
}

#[tokio::test]
async fn body_reader_latches_terminal_errors_and_rejects_unsolicited_bytes() {
    let mut reader = H1BodyReader::new(ScriptReader::new(&[
        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
    ]));
    let mut buf = [0u8; 8];
    let first = reader.read(&mut buf).await.unwrap_err();
    assert!(first.to_string().contains("403"), "{first}");
    let second = reader.read(&mut buf).await.unwrap_err();
    assert_eq!(second.kind(), first.kind());
    assert_eq!(second.to_string(), first.to_string());

    let mut pending = H1Buf::new(ScriptReader::new(&[b"unexpected"]));
    assert!(
        pending.idle_closed(),
        "idle bytes must be treated as desync"
    );
}

#[tokio::test]
async fn body_reader_timeout_arms_on_first_read_not_construction() {
    let mut reader = H1BodyReader::with_timeout(PendingReader, Duration::from_millis(200));
    tokio::time::sleep(Duration::from_millis(250)).await;
    let mut buf = [0u8; 8];
    let probe = tokio::time::timeout(Duration::from_millis(20), reader.read(&mut buf)).await;
    assert!(
        probe.is_err(),
        "deadline must not start before the first read: {probe:?}"
    );
    let error = tokio::time::timeout(Duration::from_secs(2), reader.read(&mut buf))
        .await
        .expect("lazy timer must eventually fire")
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[tokio::test]
async fn idle_closed_reports_already_buffered_bytes() {
    let mut buf = H1Buf::new(ScriptReader::new(&[b"stale response bytes"]));
    buf.fill().await.unwrap();
    assert!(buf.idle_closed(), "buffered idle bytes are desync/closed");
}
