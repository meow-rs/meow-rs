use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::record_io::{serve_pending, OutboxWaker, RecordAssembler, RECORD_HDR};
use crate::restls::tls13::{pop_handshake_message, CipherSuite, RecordKey, HS_KEY_UPDATE};
use crate::restls::wire::{
    TLS_RECORD_ALERT, TLS_RECORD_APPLICATION_DATA, TLS_RECORD_CHANGE_CIPHER_SPEC,
    TLS_RECORD_HANDSHAKE,
};
use crate::{Result, Stream, TransportError};

const MAX_PLAINTEXT: usize = 16384;
const MAX_RECORD: usize = 16640;
const OUTBOX_CAP: usize = 256 * 1024;
/// Upstream `maxHandshake` (64 KiB) + 4-byte handshake header.
const MAX_POST_HANDSHAKE_BUF: usize = 64 * 1024 + 4;
/// Upstream `maxUselessRecords` bound to prevent `poll_read` livelock.
const MAX_USELESS_RECORDS: u8 = 32;

pub(crate) struct JlsStream<S> {
    inner: S,
    read_key: RecordKey,
    write_key: RecordKey,
    hs_buf: VecDeque<u8>,
    asm: RecordAssembler,
    inbox: VecDeque<u8>,
    outbox: VecDeque<u8>,
    outbox_waker: OutboxWaker,
    eof: bool,
    sent_close_notify: bool,
    useless_records: u8,
}

impl<S> JlsStream<S> {
    pub(crate) fn new(
        inner: S,
        cipher: CipherSuite,
        client_secret: &[u8],
        server_secret: &[u8],
    ) -> Self {
        Self {
            read_key: RecordKey::new(cipher, server_secret),
            write_key: RecordKey::new(cipher, client_secret),
            inner,
            hs_buf: VecDeque::new(),
            asm: RecordAssembler::new(),
            inbox: VecDeque::new(),
            outbox: VecDeque::new(),
            outbox_waker: OutboxWaker::default(),
            eof: false,
            sent_close_notify: false,
            useless_records: 0,
        }
    }

    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: Stream,
    {
        self.outbox_waker
            .poll_drain_from_write(&mut self.inner, &mut self.outbox, cx, "jls")
    }

    fn poll_drain_read(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: Stream,
    {
        self.outbox_waker
            .poll_drain_from_read(&mut self.inner, &mut self.outbox, cx, "jls")
    }

    fn seal_appdata(&mut self, mut plaintext: &[u8]) -> Result<()> {
        while !plaintext.is_empty() {
            let chunk = plaintext.len().min(MAX_PLAINTEXT);
            let record = self
                .write_key
                .seal(TLS_RECORD_APPLICATION_DATA, &plaintext[..chunk])?;
            self.outbox.extend(record);
            plaintext = &plaintext[chunk..];
        }
        Ok(())
    }

    // Saturating: `poll_read` is not fused, so post-error re-polls must not wrap.
    fn tick_useless(&mut self) -> io::Result<()> {
        self.useless_records = self.useless_records.saturating_add(1);
        if self.useless_records > MAX_USELESS_RECORDS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "jls: too many useless records",
            ));
        }
        Ok(())
    }

    fn handle_inner(&mut self, typ: u8, body: &[u8]) -> Result<usize> {
        match typ {
            TLS_RECORD_HANDSHAKE => {
                if body.is_empty() {
                    return Err(TransportError::Tls(
                        "jls: empty post-handshake record".into(),
                    ));
                }
                self.hs_buf.extend(body);
                if self.hs_buf.len() > MAX_POST_HANDSHAKE_BUF {
                    return Err(TransportError::Tls(
                        "jls: post-handshake buffer overflow".into(),
                    ));
                }
                let mut consumed = 0usize;
                while let Some(msg) = pop_handshake_message(&mut self.hs_buf) {
                    consumed += 1;
                    if msg.typ != HS_KEY_UPDATE {
                        // Ignore NewSessionTicket etc.; a jls cover never sends post-handshake CertificateRequest.
                        continue;
                    }
                    // RFC 8446 §5.1: KeyUpdate triggers a key change and must align with a record boundary.
                    if !self.hs_buf.is_empty() {
                        return Err(TransportError::Tls(
                            "jls: trailing handshake bytes after KeyUpdate".into(),
                        ));
                    }
                    match msg.body.as_slice() {
                        [0] => self.read_key.rekey(),
                        // Answer KeyUpdate(0) under current write key before rotating; skip after close_notify.
                        [1] => {
                            self.read_key.rekey();
                            if !self.sent_close_notify {
                                if self.outbox.len() >= OUTBOX_CAP {
                                    return Err(TransportError::Tls(
                                        "jls: outbox full while answering KeyUpdate".into(),
                                    ));
                                }
                                let sealed = self.write_key.seal_key_update_response()?;
                                self.outbox.extend(sealed);
                            }
                        }
                        _ => {
                            return Err(TransportError::Tls(format!(
                                "jls: malformed KeyUpdate body {:?}",
                                msg.body
                            )))
                        }
                    }
                }
                Ok(consumed)
            }
            // close_notify (description 0) -> clean EOF.
            TLS_RECORD_ALERT if body.len() == 2 && body[1] == 0 => {
                self.eof = true;
                Ok(0)
            }
            TLS_RECORD_ALERT => Err(TransportError::Tls(format!("jls: TLS alert: {body:?}"))),
            other => Err(TransportError::Tls(format!(
                "jls: unexpected inner record type {other}"
            ))),
        }
    }
}

impl<S> AsyncRead for JlsStream<S>
where
    S: Stream,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Poll::Ready(Err(e)) = this.poll_drain_read(cx) {
            return Poll::Ready(Err(e));
        }
        loop {
            if !this.inbox.is_empty() {
                serve_pending(&mut this.inbox, buf);
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            match this.asm.poll_fill(
                &mut this.inner,
                cx,
                None,
                true,
                &mut |hdr| {
                    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                    if len > MAX_RECORD {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "jls: record too large",
                        ));
                    }
                    Ok(())
                },
                "jls",
            ) {
                Poll::Pending => {
                    // Flush any KeyUpdate response staged mid-fill before parking on read.
                    match this.poll_drain_read(cx) {
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        _ => return Poll::Pending,
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(None)) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Ok(Some(()))) => {}
            }
            // Stray CCS is legal post-handshake; count toward useless-record limit.
            if this.asm.rec.first() == Some(&TLS_RECORD_CHANGE_CIPHER_SPEC) {
                if let Err(e) = this.tick_useless() {
                    return Poll::Ready(Err(e));
                }
                continue;
            }
            let mut header = [0u8; RECORD_HDR];
            header.copy_from_slice(&this.asm.rec[..RECORD_HDR]);
            let (typ, body) = match this.read_key.open(&header, &this.asm.rec[RECORD_HDR..]) {
                Ok(v) => v,
                Err(e) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        e.to_string(),
                    )))
                }
            };
            if typ == TLS_RECORD_APPLICATION_DATA {
                // Empty appdata (TLS 1.3 padding) counts as useless so it cannot reset the streak.
                if body.is_empty() {
                    if let Err(e) = this.tick_useless() {
                        return Poll::Ready(Err(e));
                    }
                    continue;
                }
                this.useless_records = 0;
                this.inbox.extend(&body[..]);
                continue;
            }
            let consumed = match this.handle_inner(typ, &body) {
                Ok(n) => n,
                Err(e) => {
                    let kind = if typ == TLS_RECORD_ALERT {
                        io::ErrorKind::ConnectionAborted
                    } else {
                        io::ErrorKind::InvalidData
                    };
                    return Poll::Ready(Err(io::Error::new(kind, e.to_string())));
                }
            };
            if typ == TLS_RECORD_HANDSHAKE {
                // Handshake fragments still increment `useless_records` by at least 1.
                let n = consumed.max(1).min(u8::MAX as usize) as u8;
                this.useless_records = this.useless_records.saturating_add(n);
                if this.useless_records > MAX_USELESS_RECORDS {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "jls: too many useless records",
                    )));
                }
            }
            if let Poll::Ready(Err(e)) = this.poll_drain_read(cx) {
                return Poll::Ready(Err(e));
            }
        }
    }
}

impl<S> AsyncWrite for JlsStream<S>
where
    S: Stream,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.sent_close_notify {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "jls: write after close_notify",
            )));
        }
        if this.outbox.len() > OUTBOX_CAP {
            match this.poll_drain_write(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        if let Err(e) = this.seal_appdata(buf) {
            return Poll::Ready(Err(io::Error::other(e.to_string())));
        }
        // Bytes are sealed/committed; returning `Pending` would re-seal under bumped seq numbers.
        if let Poll::Ready(Err(e)) = this.poll_drain_write(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match this.poll_drain_write(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.sent_close_notify {
            this.sent_close_notify = true;
            if let Ok(sealed) = this.write_key.seal(TLS_RECORD_ALERT, &[1, 0]) {
                this.outbox.extend(sealed);
            }
        }
        match this.poll_drain_write(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyupdate_after_close_notify_rekeys_read_without_writing_and_empty_hs_rejected() {
        let (inner, _peer) = tokio::io::duplex(64);
        let mut s = JlsStream::new(inner, CipherSuite::Aes128GcmSha256, &[1u8; 32], &[2u8; 32]);
        assert!(s.handle_inner(TLS_RECORD_HANDSHAKE, &[]).is_err());
        s.sent_close_notify = true;
        s.outbox.clear();
        let consumed = s
            .handle_inner(TLS_RECORD_HANDSHAKE, &[HS_KEY_UPDATE, 0, 0, 1, 1])
            .unwrap();
        assert_eq!(consumed, 1);
        assert!(
            s.outbox.is_empty(),
            "must not emit KeyUpdate(0) after close_notify"
        );
    }

    #[test]
    fn keyupdate_rejects_trailing_bytes_and_full_outbox() {
        let (inner, _peer) = tokio::io::duplex(64);
        let mut s = JlsStream::new(inner, CipherSuite::Aes128GcmSha256, &[1u8; 32], &[2u8; 32]);
        let err = s
            .handle_inner(
                TLS_RECORD_HANDSHAKE,
                &[HS_KEY_UPDATE, 0, 0, 1, 0, 4, 0, 0, 1, 0],
            )
            .unwrap_err();
        assert!(
            err.to_string().contains("trailing handshake bytes"),
            "{err}"
        );

        let (inner2, _peer2) = tokio::io::duplex(64);
        let mut s2 = JlsStream::new(inner2, CipherSuite::Aes128GcmSha256, &[1u8; 32], &[2u8; 32]);
        s2.outbox.resize(OUTBOX_CAP, 0);
        let err = s2
            .handle_inner(TLS_RECORD_HANDSHAKE, &[HS_KEY_UPDATE, 0, 0, 1, 1])
            .unwrap_err();
        assert!(err.to_string().contains("outbox full"), "{err}");
    }
}
