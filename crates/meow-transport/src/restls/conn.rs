use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::record_io::{serve_pending, OutboxWaker, RecordAssembler};
use crate::restls::script::{act_according_to_script, Command, Line};
use crate::restls::tls13::{pop_handshake_message, HS_KEY_UPDATE};
use crate::restls::wire::{
    self, AUTH_HEADER_LEN, GCM_NONCE_LEN, RECORD_HDR, TLS_RECORD_ALERT,
    TLS_RECORD_APPLICATION_DATA, TLS_RECORD_CHANGE_CIPHER_SPEC, TLS_RECORD_HANDSHAKE,
};

/// Backpressure cap on `send_buf` behind a `<` interrupt (upstream is unbounded).
const SEND_BUF_CAP: usize = 256 * 1024;

const OUTBOX_CAP: usize = 256 * 1024;

const MAX_USELESS_RECORDS: u8 = 32;

/// 64 KiB body cap (upstream `maxHandshake`) + 4-byte handshake header.
const MAX_COVER_HS_BUF: usize = 64 * 1024 + 4;

pub(crate) trait CoverCipher: Send + Sync {
    /// Decrypts one record (including 5-byte header) -> (inner type, plaintext).
    fn open(&mut self, record: &mut [u8]) -> Option<(u8, Vec<u8>)>;
    fn seal(&mut self, body: &[u8]) -> io::Result<Vec<u8>>;
    fn seal_close_notify(&mut self) -> Vec<u8>;
    fn rekey(&mut self) {}
    /// Seals `key_update_not_requested` and rekeys outbound (TLS 1.3 only).
    fn seal_key_update_response(&mut self) -> io::Result<Option<Vec<u8>>> {
        Ok(None)
    }
}

pub(crate) struct RestlsUpgraded<S> {
    pub(crate) inner: S,
    pub(crate) server_random: [u8; 32],
    /// Sealed client Finished mixed into the first tagged record MAC (TLS 1.3 / resumed 1.2).
    pub(crate) client_finished: Option<Vec<u8>>,
    pub(crate) authed: bool,
    pub(crate) cover_read: Option<Box<dyn CoverCipher>>,
    pub(crate) cover_write: Option<Box<dyn CoverCipher>>,
    pub(crate) tls12_gcm: bool,
    pub(crate) gcm_ctr_disabled: bool,
    /// Post-handshake cover inbound seq; continues handshake count (e.g. after NST before Finished).
    pub(crate) gcm_next_seq: u64,
}

enum CoverOutcome {
    Rejected,
    Consumed(u8),
    Eof,
}

pub(crate) struct RestlsStream<S> {
    inner: S,
    secret: [u8; 32],
    server_random: [u8; 32],
    script: Vec<Line>,
    /// False degrades to transparent cover-TLS passthrough.
    authed: bool,

    to_server_ctr: u64,
    to_client_ctr: u64,
    tls12_gcm: bool,
    gcm_ctr_disabled: bool,

    client_finished: Option<Vec<u8>>,
    cover_read: Option<Box<dyn CoverCipher>>,
    cover_write: Option<Box<dyn CoverCipher>>,
    gcm_read_seq: u64,
    sent_close_notify: bool,

    send_buf: VecDeque<u8>,
    outbox: VecDeque<u8>,
    outbox_waker: OutboxWaker,
    /// Script `<` interrupt hold; cleared on next inbound tagged record.
    write_pending: bool,

    asm: RecordAssembler,
    inbox: VecDeque<u8>,
    /// Wakes a write half parked on `SEND_BUF_CAP` when `poll_read` clears `write_pending`.
    blocked_write_waker: Option<std::task::Waker>,
    useless_records: u8,
    cover_hs_buf: VecDeque<u8>,
    eof: bool,
}

fn rand_pad(buf: &mut [u8]) {
    rand::Rng::fill(&mut rand::rng(), buf);
}

impl<S> RestlsStream<S> {
    pub(crate) fn new(up: RestlsUpgraded<S>, secret: [u8; 32], script: Vec<Line>) -> Self {
        Self {
            inner: up.inner,
            secret,
            server_random: up.server_random,
            script,
            authed: up.authed,
            to_server_ctr: 0,
            to_client_ctr: 0,
            tls12_gcm: up.tls12_gcm,
            gcm_ctr_disabled: up.gcm_ctr_disabled,
            client_finished: up.client_finished,
            cover_read: up.cover_read,
            cover_write: up.cover_write,
            gcm_read_seq: up.gcm_next_seq,
            sent_close_notify: false,
            send_buf: VecDeque::new(),
            outbox: VecDeque::new(),
            outbox_waker: OutboxWaker::default(),
            write_pending: false,
            asm: RecordAssembler::new(),
            inbox: VecDeque::new(),
            blocked_write_waker: None,
            useless_records: 0,
            cover_hs_buf: VecDeque::new(),
            eof: false,
        }
    }

    /// Client always emits the 8-byte GCM nonce slot (server rejects outbound records without it, ignoring `disableCtr`).
    fn out_nonce_slot(&self) -> bool {
        self.tls12_gcm
    }

    /// Inbound-only asymmetry: server drops the nonce slot when cover nonces aren't seq-derived (`gcm_ctr_disabled`).
    fn in_nonce_slot(&self) -> bool {
        self.tls12_gcm && !self.gcm_ctr_disabled
    }

    fn max_record(&self) -> usize {
        if self.tls12_gcm {
            18432
        } else {
            16640
        }
    }

    fn out_header_len(&self) -> usize {
        AUTH_HEADER_LEN
            + if self.out_nonce_slot() {
                GCM_NONCE_LEN
            } else {
                0
            }
    }

    fn stage_record(&mut self, data: &[u8], fake: bool) -> io::Result<(usize, Command)> {
        let next_ctr = self.to_server_ctr.checked_add(1).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "restls: outbound record counter overflow",
            )
        })?;
        let client_finished = self.client_finished.take();
        let (payload_len, data_len, padding_len, command) = act_according_to_script(
            data,
            self.to_server_ctr,
            &self.script,
            self.out_header_len(),
        );
        let spec = wire::TaggedRecord {
            counter: self.to_server_ctr,
            data,
            payload_len,
            data_len,
            padding_len,
            command,
            client_finished: client_finished.as_deref(),
            tls12_gcm: self.out_nonce_slot(),
        };
        let record = wire::build_tagged_record(&self.secret, &self.server_random, &spec, rand_pad)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        self.outbox.extend(&record);
        self.to_server_ctr = next_ctr;
        if command.need_interrupt() && !fake {
            self.write_pending = true;
        }
        Ok((data_len, command))
    }

    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        self.outbox_waker
            .poll_drain_from_write(&mut self.inner, &mut self.outbox, cx, "restls")
    }

    fn poll_drain_read(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        self.outbox_waker
            .poll_drain_from_read(&mut self.inner, &mut self.outbox, cx, "restls")
    }

    fn mark_eof(&mut self) {
        self.eof = true;
        self.write_pending = false;
        if let Some(w) = self.blocked_write_waker.take() {
            w.wake();
        }
    }

    /// Returns true if at least one record was staged (decrements `Respond(n)` fakes).
    fn flush_send_buf(&mut self) -> io::Result<bool> {
        let mut emitted = false;
        let header_len = self.out_header_len();
        let nonce_slot = self.out_nonce_slot();
        loop {
            if self.send_buf.is_empty() {
                break;
            }
            let next_ctr = self.to_server_ctr.checked_add(1).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "restls: outbound record counter overflow",
                )
            })?;
            let staged = {
                let data = self.send_buf.make_contiguous();
                // Take only when data is non-empty so a zero-length flush does not drop the Finished binding.
                let client_finished = self.client_finished.take();
                let (payload_len, data_len, padding_len, command) =
                    act_according_to_script(data, self.to_server_ctr, &self.script, header_len);
                let spec = wire::TaggedRecord {
                    counter: self.to_server_ctr,
                    data,
                    payload_len,
                    data_len,
                    padding_len,
                    command,
                    client_finished: client_finished.as_deref(),
                    tls12_gcm: nonce_slot,
                };
                let record =
                    wire::build_tagged_record(&self.secret, &self.server_random, &spec, rand_pad)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                (data_len, command, record)
            };
            self.outbox.extend(&staged.2);
            self.to_server_ctr = next_ctr;
            emitted = true;
            self.send_buf.drain(..staged.0);
            if staged.1.need_interrupt() {
                self.write_pending = true;
                break;
            }
            // Zero-data script lines advance `to_server_ctr`; keep looping until `send_buf` drains or `<` interrupts.
        }
        Ok(emitted)
    }

    /// `Respond(n)` stages `n` fake all-padding records, minus one if a released write just emitted.
    fn handle_command(&mut self, command: Command, released: bool) -> io::Result<()> {
        if self.sent_close_notify || !self.send_buf.is_empty() {
            return Ok(());
        }
        let Command::Respond(n) = command else {
            return Ok(());
        };
        let n = if released { n.saturating_sub(1) } else { n };
        for _ in 0..n {
            // Cap queued fakes at `OUTBOX_CAP`; dropping excess traffic-shaping bytes does not affect data.
            if self.outbox.len() > OUTBOX_CAP {
                break;
            }
            // Fake responses clear `write_pending` per upstream (`restlsRandomResponseMagic`).
            self.write_pending = false;
            self.stage_record(&[], true)?;
        }
        Ok(())
    }

    /// Saturating so a post-error re-poll on non-fused `poll_read` cannot wrap.
    fn tick_useless(&mut self) -> io::Result<()> {
        self.useless_records = self.useless_records.saturating_add(1);
        if self.useless_records > MAX_USELESS_RECORDS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "restls: too many useless records",
            ));
        }
        Ok(())
    }

    fn accept_cover_record(&mut self, record: &mut [u8]) -> io::Result<CoverOutcome> {
        let nonce_slot = self.in_nonce_slot();
        let Some(cover) = &mut self.cover_read else {
            return Ok(CoverOutcome::Rejected);
        };
        if nonce_slot {
            // Tagged and cover explicit nonces share this slot; overwrite with `gcm_read_seq` before decrypting.
            if record.len() < RECORD_HDR + GCM_NONCE_LEN {
                return Ok(CoverOutcome::Rejected);
            }
            let next_seq = self.gcm_read_seq.checked_add(1).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "restls: cover GCM sequence overflow",
                )
            })?;
            record[RECORD_HDR..RECORD_HDR + GCM_NONCE_LEN]
                .copy_from_slice(&self.gcm_read_seq.to_be_bytes());
            self.gcm_read_seq = next_seq;
        }
        match cover.open(record) {
            Some((typ, plain)) => {
                if typ == TLS_RECORD_ALERT {
                    if plain.len() == 2 && plain[1] == 0 {
                        self.mark_eof();
                        return Ok(CoverOutcome::Eof);
                    }
                    // TLS 1.2 permits bounded warning alerts (`[1, _]`); TLS 1.3 alerts are always fatal.
                    if self.tls12_gcm && plain.len() == 2 && plain[0] == 1 {
                        return Ok(CoverOutcome::Consumed(1));
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "restls: cover alert",
                    ));
                }
                if typ == wire::TLS_RECORD_HANDSHAKE {
                    if plain.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "restls: empty cover handshake record",
                        ));
                    }
                    // Count >= 1 tick even for fragments so partial handshake records cannot bypass `MAX_USELESS_RECORDS`.
                    let n = self.handle_cover_handshake(&plain)?;
                    return Ok(CoverOutcome::Consumed(n.max(1).min(u8::MAX as usize) as u8));
                }
                Ok(CoverOutcome::Consumed(1))
            }
            None => Ok(CoverOutcome::Rejected),
        }
    }

    fn handle_cover_handshake(&mut self, hs: &[u8]) -> io::Result<usize> {
        self.cover_hs_buf.extend(hs.iter().copied());
        if self.cover_hs_buf.len() > MAX_COVER_HS_BUF {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "restls: oversized cover handshake message",
            ));
        }
        let mut consumed = 0usize;
        while let Some(msg) = pop_handshake_message(&mut self.cover_hs_buf) {
            if msg.typ == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "restls: cover renegotiation unsupported",
                ));
            }
            if msg.typ == HS_KEY_UPDATE {
                if self.tls12_gcm {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "restls: KeyUpdate not valid in TLS 1.2",
                    ));
                }
                if !self.cover_hs_buf.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "restls: trailing handshake bytes after KeyUpdate",
                    ));
                }
                if msg.body.len() != 1 || msg.body[0] > 1 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "restls: malformed cover KeyUpdate",
                    ));
                }
                if let Some(read) = &mut self.cover_read {
                    read.rekey();
                }
                // Only reply to KeyUpdate(1) in transparent mode before `close_notify`; authed outbound carries tagged records only.
                if msg.body[0] == 1 && !self.authed && !self.sent_close_notify {
                    if self.outbox.len() >= OUTBOX_CAP {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "restls: outbox full while answering KeyUpdate",
                        ));
                    }
                    if let Some(write) = &mut self.cover_write {
                        if let Some(record) = write.seal_key_update_response()? {
                            self.outbox.extend(&record);
                        }
                    }
                }
            }
            consumed += 1;
        }
        Ok(consumed)
    }

    fn process_record(&mut self, mut record: Vec<u8>) -> io::Result<()> {
        // TLS 1.3 outer alerts are unencrypted/fatal; TLS 1.2 encrypted alerts must fall through to `accept_cover_record`.
        if !self.tls12_gcm && record.first() == Some(&TLS_RECORD_ALERT) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "restls: alert record",
            ));
        }
        if record.first() == Some(&TLS_RECORD_CHANGE_CIPHER_SPEC) {
            // Stray post-handshake CCS bypasses tagged auth so neither record counter ticks.
            self.tick_useless()?;
            return Ok(());
        }
        let tagged = wire::extract_tagged_record(
            &record,
            &self.secret,
            &self.server_random,
            self.to_client_ctr,
            self.tls12_gcm,
            self.gcm_ctr_disabled,
        );
        let next_client_ctr = self.to_client_ctr.checked_add(1).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "restls: inbound record counter overflow",
            )
        })?;
        match tagged {
            Ok(decoded) => {
                self.inbox.extend(
                    record[decoded.payload_start..decoded.payload_start + decoded.data_len]
                        .iter()
                        .copied(),
                );
                self.to_client_ctr = next_client_ctr;
                if decoded.data_len == 0 {
                    self.tick_useless()?;
                } else {
                    self.useless_records = 0;
                }
                let mut released = false;
                if self.write_pending {
                    self.write_pending = false;
                    released = self.flush_send_buf()?;
                    if let Some(w) = self.blocked_write_waker.take() {
                        w.wake();
                    }
                }
                self.handle_command(decoded.command, released)?;
                Ok(())
            }
            Err(_) => match self.accept_cover_record(&mut record) {
                Ok(CoverOutcome::Consumed(n)) => {
                    self.to_client_ctr = next_client_ctr;
                    self.useless_records = self.useless_records.saturating_add(n);
                    if self.useless_records > MAX_USELESS_RECORDS {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "restls: too many useless records",
                        ));
                    }
                    Ok(())
                }
                Ok(CoverOutcome::Eof) => {
                    self.to_client_ctr = next_client_ctr;
                    Ok(())
                }
                Ok(CoverOutcome::Rejected) => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "restls: record failed authentication",
                )),
                Err(e) => Err(e),
            },
        }
    }
}

impl<S> AsyncRead for RestlsStream<S>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        // Drain staged output on read so `<`-paced scripts/fakes don't stall behind an idle writer.
        if let Poll::Ready(Err(e)) = this.poll_drain_read(cx) {
            return Poll::Ready(Err(e));
        }
        if !this.inbox.is_empty() {
            serve_pending(&mut this.inbox, buf);
            return Poll::Ready(Ok(()));
        }
        if this.eof {
            return Poll::Ready(Ok(()));
        }

        loop {
            let max_record = this.max_record();
            let ready = this.asm.poll_fill(
                &mut this.inner,
                cx,
                None,
                true,
                &mut |hdr| {
                    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                    if len > max_record {
                        Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "restls: record too large",
                        ))
                    } else {
                        Ok(())
                    }
                },
                "restls",
            );
            match ready {
                Poll::Ready(Ok(None)) => {
                    this.mark_eof();
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    // Flush responses staged by earlier loop iterations before parking.
                    if let Poll::Ready(Err(e)) = this.poll_drain_read(cx) {
                        return Poll::Ready(Err(e));
                    }
                    return Poll::Pending;
                }
                Poll::Ready(Ok(Some(()))) => {}
            }
            let mut record = std::mem::take(&mut this.asm.rec);

            if !this.authed {
                if record.first() == Some(&TLS_RECORD_CHANGE_CIPHER_SPEC) {
                    if let Err(e) = this.tick_useless() {
                        return Poll::Ready(Err(e));
                    }
                    continue;
                }
                match this.cover_read.as_mut().and_then(|c| c.open(&mut record)) {
                    Some((typ, plain)) if typ == TLS_RECORD_APPLICATION_DATA => {
                        // Empty appdata must not return Ready(0) (which callers treat as EOF).
                        if plain.is_empty() {
                            if let Err(e) = this.tick_useless() {
                                return Poll::Ready(Err(e));
                            }
                            continue;
                        }
                        this.useless_records = 0;
                        this.inbox.extend(&plain[..]);
                        serve_pending(&mut this.inbox, buf);
                        return Poll::Ready(Ok(()));
                    }
                    Some((typ, plain)) if typ == TLS_RECORD_HANDSHAKE => {
                        if plain.is_empty() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "restls: empty cover handshake record",
                            )));
                        }
                        let n = match this.handle_cover_handshake(&plain) {
                            Ok(n) => n.max(1).min(u8::MAX as usize) as u8,
                            Err(e) => return Poll::Ready(Err(e)),
                        };
                        this.useless_records = this.useless_records.saturating_add(n);
                        if this.useless_records > MAX_USELESS_RECORDS {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "restls: too many useless records",
                            )));
                        }
                        if let Poll::Ready(Err(e)) = this.poll_drain_read(cx) {
                            return Poll::Ready(Err(e));
                        }
                        continue;
                    }
                    Some((typ, plain)) if typ == TLS_RECORD_ALERT => {
                        if plain.len() == 2 && plain[1] == 0 {
                            this.mark_eof();
                            return Poll::Ready(Ok(()));
                        }
                        if this.tls12_gcm && plain.len() == 2 && plain[0] == 1 {
                            if let Err(e) = this.tick_useless() {
                                return Poll::Ready(Err(e));
                            }
                            continue;
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "restls: cover alert",
                        )));
                    }
                    Some((typ, _)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            format!("restls: cover record type {typ}"),
                        )));
                    }
                    None => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "restls: bad cover record",
                        )));
                    }
                }
            }

            if let Err(e) = this.process_record(record) {
                return Poll::Ready(Err(e));
            }
            if let Poll::Ready(Err(e)) = this.poll_drain_read(cx) {
                return Poll::Ready(Err(e));
            }
            if !this.inbox.is_empty() {
                serve_pending(&mut this.inbox, buf);
                return Poll::Ready(Ok(()));
            }
            // Return EOF immediately if `process_record` hit `close_notify`, rather than parking in `poll_fill`.
            if this.eof {
                return Poll::Ready(Ok(()));
            }
        }
    }
}

impl<S> AsyncWrite for RestlsStream<S>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.sent_close_notify {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "restls: write after close_notify",
            )));
        }
        if !self.authed {
            if self.outbox.len() > OUTBOX_CAP {
                match self.poll_drain_write(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {}
                }
            }
            let Some(cover) = &mut self.cover_write else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "restls: no cover cipher",
                )));
            };
            let record = match cover.seal(buf) {
                Ok(r) => r,
                Err(e) => return Poll::Ready(Err(e)),
            };
            self.outbox.extend(&record);
            // Once sealed into `outbox`, report Ready(buf.len()) even if drain is Pending to avoid re-sealing on retry.
            if let Poll::Ready(Err(e)) = self.poll_drain_write(cx) {
                return Poll::Ready(Err(e));
            }
            return Poll::Ready(Ok(buf.len()));
        }
        // Held behind `<`: keep draining the staged `<`-interrupting record and accept up to `SEND_BUF_CAP`.
        if self.write_pending {
            if let Poll::Ready(Err(e)) = self.poll_drain_write(cx) {
                return Poll::Ready(Err(e));
            }
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let avail = SEND_BUF_CAP.saturating_sub(self.send_buf.len());
            if avail == 0 {
                self.blocked_write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let take = buf.len().min(avail);
            self.send_buf.extend(&buf[..take]);
            return Poll::Ready(Ok(take));
        }
        match self.poll_drain_write(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        self.send_buf.extend(buf);
        if let Err(e) = self.flush_send_buf() {
            return Poll::Ready(Err(e));
        }
        if let Poll::Ready(Err(e)) = self.poll_drain_write(cx) {
            return Poll::Ready(Err(e));
        }
        // Bytes are already staged into `outbox`; return Ready(buf.len()) even if drain is Pending.
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_drain_write(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.authed {
            // Clear `<` holds in a loop so all `send_buf` data flushes as tagged records;
            // never emit a cover TLS `close_notify` on the authed tagged-record channel.
            while !this.send_buf.is_empty() {
                this.write_pending = false;
                if let Err(e) = this.flush_send_buf() {
                    return Poll::Ready(Err(e));
                }
            }
            this.sent_close_notify = true;
        } else if !this.sent_close_notify {
            this.sent_close_notify = true;
            if let Some(cover) = &mut this.cover_write {
                let rec = cover.seal_close_notify();
                this.outbox.extend(&rec);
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
    use std::collections::VecDeque as Vdq;
    use tokio::io::AsyncWriteExt;

    const CCS_RECORD: [u8; 6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];

    struct MockCover {
        opens: Vdq<(u8, Vec<u8>)>,
        rekeys: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl MockCover {
        fn new(
            opens: impl IntoIterator<Item = (u8, Vec<u8>)>,
        ) -> (Self, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
            let rekeys = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            (
                Self {
                    opens: opens.into_iter().collect(),
                    rekeys: std::sync::Arc::clone(&rekeys),
                },
                rekeys,
            )
        }
    }

    impl CoverCipher for MockCover {
        fn open(&mut self, _record: &mut [u8]) -> Option<(u8, Vec<u8>)> {
            self.opens.pop_front()
        }
        fn seal(&mut self, _body: &[u8]) -> io::Result<Vec<u8>> {
            Ok(Vec::new())
        }
        fn seal_close_notify(&mut self) -> Vec<u8> {
            self.rekeys
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            vec![0x17, 0x03, 0x03, 0, 2, 1, 0]
        }
        fn rekey(&mut self) {
            self.rekeys
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        fn seal_key_update_response(&mut self) -> io::Result<Option<Vec<u8>>> {
            self.rekeys
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(Some(vec![0x16, 0x03, 0x03, 0, 5, 24, 0, 0, 1, 0]))
        }
    }

    fn stream(authed: bool, cover: Option<MockCover>) -> RestlsStream<tokio::io::DuplexStream> {
        stream_full(authed, cover, None)
    }

    fn stream_full(
        authed: bool,
        cover: Option<MockCover>,
        cover_write: Option<MockCover>,
    ) -> RestlsStream<tokio::io::DuplexStream> {
        let (inner, _peer) = tokio::io::duplex(64);
        RestlsStream::new(
            RestlsUpgraded {
                inner,
                server_random: [7u8; 32],
                client_finished: None,
                authed,
                cover_read: cover.map(|c| Box::new(c) as _),
                cover_write: cover_write.map(|c| Box::new(c) as _),
                tls12_gcm: false,
                gcm_ctr_disabled: false,
                gcm_next_seq: 0,
            },
            wire::derive_secret(b"pw"),
            Vec::new(),
        )
    }

    fn server_record(data: &[u8], ctr: u64) -> Vec<u8> {
        let secret = wire::derive_secret(b"pw");
        let sr = [7u8; 32];
        let payload_len = AUTH_HEADER_LEN + data.len();
        let mut out = Vec::with_capacity(RECORD_HDR + payload_len);
        out.extend_from_slice(&[0x17, 0x03, 0x03]);
        out.extend_from_slice(&(payload_len as u16).to_be_bytes());
        out.resize(RECORD_HDR + AUTH_HEADER_LEN, 0);
        out.extend_from_slice(data);
        let mut hmask = blake3::Hasher::new_keyed(&secret);
        hmask.update(&sr);
        hmask.update(b"server-to-client");
        hmask.update(&ctr.to_be_bytes());
        hmask.update(&data[..data.len().min(32)]);
        let mask = hmask.finalize();
        let field = &mut out[RECORD_HDR + 8..RECORD_HDR + 12];
        field[..2].copy_from_slice(&(data.len() as u16).to_be_bytes());
        field[2..4].copy_from_slice(&[0, 0]);
        for (b, m) in field.iter_mut().zip(mask.as_bytes().iter()) {
            *b ^= m;
        }
        let mut hmac = blake3::Hasher::new_keyed(&secret);
        hmac.update(&sr);
        hmac.update(b"server-to-client");
        hmac.update(&ctr.to_be_bytes());
        hmac.update(&out[..RECORD_HDR]);
        hmac.update(&out[RECORD_HDR + 8..]);
        out[RECORD_HDR..RECORD_HDR + 8].copy_from_slice(&hmac.finalize().as_bytes()[..8]);
        out
    }

    #[test]
    fn stray_ccs_bounded() {
        let mut s = stream(true, None);
        for i in 0..MAX_USELESS_RECORDS {
            s.process_record(CCS_RECORD.to_vec())
                .unwrap_or_else(|e| panic!("CCS {i} rejected early: {e}"));
        }
        assert!(s.process_record(CCS_RECORD.to_vec()).is_err());
    }

    #[test]
    fn ccs_streak_resets_on_real_record() {
        let mut s = stream(true, None);
        for _ in 0..MAX_USELESS_RECORDS {
            s.process_record(CCS_RECORD.to_vec()).unwrap();
        }
        s.process_record(server_record(b"d", 0)).unwrap();
        for _ in 0..MAX_USELESS_RECORDS {
            s.process_record(CCS_RECORD.to_vec()).unwrap();
        }
        assert!(s.process_record(CCS_RECORD.to_vec()).is_err());
    }

    #[test]
    fn cover_handshake_counts_useless() {
        let mut packed = Vec::new();
        for _ in 0..=MAX_USELESS_RECORDS {
            packed.extend_from_slice(&[4u8, 0, 0, 2, 0, 0]);
        }
        let (cover, _) = MockCover::new([(TLS_RECORD_HANDSHAKE, packed)]);
        let mut s = stream(true, Some(cover));
        assert!(s.process_record(vec![0x17, 0x03, 0x03, 0, 6]).is_err());
    }

    #[test]
    fn cover_handshake_records_accumulate_streak() {
        let (cover, _) = MockCover::new(std::iter::repeat_n(
            (TLS_RECORD_HANDSHAKE, vec![4u8, 0, 0, 2, 0, 0]),
            3 * MAX_USELESS_RECORDS as usize,
        ));
        let mut s = stream(true, Some(cover));
        for i in 0..MAX_USELESS_RECORDS {
            s.process_record(vec![0x17, 0x03, 0x03, 0, 6]).unwrap();
            assert_eq!(s.useless_records, i + 1);
        }
        assert!(s.process_record(vec![0x17, 0x03, 0x03, 0, 6]).is_err());
    }

    #[test]
    fn empty_tagged_record_counts_useless() {
        let mut s = stream(true, None);
        s.process_record(server_record(b"", 0)).unwrap();
        assert_eq!(s.useless_records, 1);
        s.process_record(CCS_RECORD.to_vec()).unwrap();
        assert_eq!(s.useless_records, 2);
        s.process_record(server_record(b"d", 1)).unwrap();
        assert_eq!(s.useless_records, 0);
    }

    #[test]
    fn close_notify_at_streak_boundary_is_eof() {
        let (cover, _) = MockCover::new([(TLS_RECORD_ALERT, vec![1, 0])]);
        let mut s = stream(true, Some(cover));
        s.useless_records = MAX_USELESS_RECORDS;
        s.process_record(vec![0x17, 0x03, 0x03, 0, 0]).unwrap();
        assert!(s.eof);
    }

    #[test]
    fn tls12_warning_alert_tolerated() {
        let (cover, _) = MockCover::new([(TLS_RECORD_ALERT, vec![1, 90])]);
        let mut s = stream(true, Some(cover));
        // Bypass nonce-slot rewrite so MockCover's alert surfaces.
        s.tls12_gcm = true;
        s.gcm_ctr_disabled = true;
        s.process_record(vec![0x17, 0x03, 0x03, 0, 0]).unwrap();
        assert!(!s.eof);
    }

    #[test]
    fn cover_close_notify_is_eof() {
        let (cover, _) = MockCover::new([(TLS_RECORD_ALERT, vec![1, 0])]);
        let mut s = stream(true, Some(cover));
        s.process_record(vec![0x17, 0x03, 0x03, 0, 0]).unwrap();
        assert!(s.eof);
    }

    #[test]
    fn cover_alert_fatal() {
        let (cover, _) = MockCover::new([(TLS_RECORD_ALERT, vec![2, 40])]);
        let mut s = stream(true, Some(cover));
        assert!(s.process_record(vec![0x17, 0x03, 0x03, 0, 0]).is_err());
    }

    #[test]
    fn cover_keyupdate_rekeys_across_records() {
        let (cover, rekeys) = MockCover::new([
            (TLS_RECORD_HANDSHAKE, vec![24u8, 0x00]),
            (TLS_RECORD_HANDSHAKE, vec![0x00u8, 0x01, 0x00]),
        ]);
        let mut s = stream(true, Some(cover));
        s.accept_cover_record(&mut [0x17, 0x03, 0x03, 0, 2])
            .unwrap();
        assert_eq!(
            rekeys.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "rekeyed on an incomplete KeyUpdate"
        );
        s.accept_cover_record(&mut [0x17, 0x03, 0x03, 0, 3])
            .unwrap();
        assert_eq!(rekeys.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[test]
    fn keyupdate_request_stages_response() {
        let (read, read_rekeys) = MockCover::new([(TLS_RECORD_HANDSHAKE, vec![24u8, 0, 0, 1, 1])]);
        let (write, write_rekeys) = MockCover::new([]);
        let mut s = stream_full(false, Some(read), Some(write));
        s.accept_cover_record(&mut [0x17, 0x03, 0x03, 0, 5])
            .unwrap();
        assert_eq!(read_rekeys.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(write_rekeys.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert!(
            !s.outbox.is_empty(),
            "KU response not staged in transparent mode"
        );

        let (read2, read_rekeys2) =
            MockCover::new([(TLS_RECORD_HANDSHAKE, vec![24u8, 0, 0, 1, 1])]);
        let (write2, write_rekeys2) = MockCover::new([]);
        let mut s2 = stream_full(true, Some(read2), Some(write2));
        s2.accept_cover_record(&mut [0x17, 0x03, 0x03, 0, 5])
            .unwrap();
        assert_eq!(read_rekeys2.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(write_rekeys2.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert!(s2.outbox.is_empty(), "authed mode must not stage cover KU");
    }

    #[test]
    fn cover_hs_buf_bounded() {
        let mut s = stream(true, None);
        let giant = [4u8, 0x01, 0x00, 0x00];
        s.handle_cover_handshake(&giant).unwrap();
        let chunk = vec![0u8; 32 * 1024];
        s.handle_cover_handshake(&chunk).unwrap();
        let giant2 = [4u8, 0x02, 0x00, 0x00];
        s.handle_cover_handshake(&chunk).unwrap();
        s.handle_cover_handshake(&giant2).unwrap();
        s.handle_cover_handshake(&chunk).unwrap();
        s.handle_cover_handshake(&chunk).unwrap();
        assert!(s.handle_cover_handshake(&chunk).is_err());
    }

    #[tokio::test]
    async fn close_notify_prompt_eof() {
        use std::future::poll_fn;
        let (cover, _) = MockCover::new([(TLS_RECORD_ALERT, vec![1, 0])]);
        let mut s = stream(true, Some(cover));
        s.process_record(vec![0x17, 0x03, 0x03, 0, 0]).unwrap();
        let mut buf_storage = [0u8; 16];
        let mut buf = tokio::io::ReadBuf::new(&mut buf_storage);
        poll_fn(|cx| {
            let poll = std::pin::Pin::new(&mut s).poll_read(cx, &mut buf);
            assert!(poll.is_ready(), "close_notify did not surface EOF");
            poll
        })
        .await
        .unwrap();
        assert!(buf.filled().is_empty());
    }

    #[tokio::test]
    async fn transparent_empty_appdata_skips() {
        use std::future::poll_fn;
        let (cover, _) = MockCover::new([(TLS_RECORD_APPLICATION_DATA, Vec::new())]);
        let (inner, mut peer) = tokio::io::duplex(64);
        let mut s = {
            RestlsStream::new(
                RestlsUpgraded {
                    inner,
                    server_random: [7u8; 32],
                    client_finished: None,
                    authed: false,
                    cover_read: Some(Box::new(cover)),
                    cover_write: None,
                    tls12_gcm: false,
                    gcm_ctr_disabled: false,
                    gcm_next_seq: 0,
                },
                wire::derive_secret(b"pw"),
                Vec::new(),
            )
        };
        tokio::io::AsyncWriteExt::write_all(&mut peer, &[0x17, 0x03, 0x03, 0, 1, 0])
            .await
            .unwrap();
        let mut buf_storage = [0u8; 16];
        let mut buf = tokio::io::ReadBuf::new(&mut buf_storage);
        let polled = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            poll_fn(|cx| std::pin::Pin::new(&mut s).poll_read(cx, &mut buf)),
        )
        .await;
        assert!(
            polled.is_err(),
            "empty appdata read as EOF instead of being skipped"
        );
    }

    #[tokio::test]
    async fn transparent_ccs_skipped_then_data() {
        use std::future::poll_fn;
        let (cover, _) = MockCover::new([(TLS_RECORD_APPLICATION_DATA, b"hi".to_vec())]);
        let (inner, mut peer) = tokio::io::duplex(256);
        let mut s = {
            RestlsStream::new(
                RestlsUpgraded {
                    inner,
                    server_random: [7u8; 32],
                    client_finished: None,
                    authed: false,
                    cover_read: Some(Box::new(cover)),
                    cover_write: None,
                    tls12_gcm: false,
                    gcm_ctr_disabled: false,
                    gcm_next_seq: 0,
                },
                wire::derive_secret(b"pw"),
                Vec::new(),
            )
        };
        for _ in 0..3 {
            peer.write_all(&CCS_RECORD).await.unwrap();
        }
        peer.write_all(&[0x17, 0x03, 0x03, 0, 1, 0]).await.unwrap();
        let mut buf_storage = [0u8; 16];
        let mut buf = tokio::io::ReadBuf::new(&mut buf_storage);
        poll_fn(|cx| std::pin::Pin::new(&mut s).poll_read(cx, &mut buf))
            .await
            .unwrap();
        assert_eq!(buf.filled(), b"hi");
        assert_eq!(s.useless_records, 0);
    }

    #[tokio::test]
    async fn transparent_ccs_bounded() {
        use std::future::poll_fn;
        let (cover, _) = MockCover::new([]);
        let (inner, mut peer) = tokio::io::duplex(4096);
        let mut s = {
            RestlsStream::new(
                RestlsUpgraded {
                    inner,
                    server_random: [7u8; 32],
                    client_finished: None,
                    authed: false,
                    cover_read: Some(Box::new(cover)),
                    cover_write: None,
                    tls12_gcm: false,
                    gcm_ctr_disabled: false,
                    gcm_next_seq: 0,
                },
                wire::derive_secret(b"pw"),
                Vec::new(),
            )
        };
        for _ in 0..=MAX_USELESS_RECORDS {
            peer.write_all(&CCS_RECORD).await.unwrap();
        }
        let mut buf_storage = [0u8; 16];
        let mut buf = tokio::io::ReadBuf::new(&mut buf_storage);
        let res = poll_fn(|cx| std::pin::Pin::new(&mut s).poll_read(cx, &mut buf)).await;
        assert!(res.is_err(), "CCS flood should die at the bound");
    }

    #[test]
    fn cover_hs_multi_message_drain() {
        let mut s = stream(true, None);
        // Coalesced NewSessionTicket (type 4) messages + trailing fragment.
        let buf = [4u8, 0, 0, 1, 0, 4, 0, 0, 1, 0, 4, 0];
        assert_eq!(s.handle_cover_handshake(&buf).unwrap(), 2);
        assert_eq!(s.cover_hs_buf, VecDeque::from(vec![4, 0]));
        assert_eq!(s.handle_cover_handshake(&[0, 1, 0]).unwrap(), 1);
        assert!(s.cover_hs_buf.is_empty());
    }

    #[test]
    fn cover_hs_keyupdate_enforces_boundary_tls12_and_outbox_cap() {
        let (cover, _) = MockCover::new([]);
        let mut s = stream(true, Some(cover));
        let err = s
            .handle_cover_handshake(&[24, 0, 0, 1, 0, 4, 0, 0, 1, 0])
            .unwrap_err();
        assert!(
            err.to_string().contains("trailing handshake bytes"),
            "{err}"
        );

        let (read, _) = MockCover::new([]);
        let (write, _) = MockCover::new([]);
        let mut s2 = stream_full(false, Some(read), Some(write));
        s2.outbox.resize(OUTBOX_CAP, 0);
        let err = s2.handle_cover_handshake(&[24, 0, 0, 1, 1]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WriteZero);

        let mut s3 = stream(true, None);
        s3.tls12_gcm = true;
        let err = s3.handle_cover_handshake(&[24, 0, 0, 1, 0]).unwrap_err();
        assert!(err.to_string().contains("not valid in TLS 1.2"), "{err}");
    }

    #[test]
    fn respond_command_preserves_write_pending_when_send_buf_non_empty() {
        let mut s = stream(true, None);
        s.script = crate::restls::script::parse_record_script("5<1,5<1").unwrap();
        s.write_pending = true;
        s.send_buf.extend(b"abcdefghij");
        // Inbound Respond(2) releases the first 5-byte `<1` chunk and leaves 5 bytes in `send_buf`.
        let secret = wire::derive_secret(b"pw");
        let sr = [7u8; 32];
        let spec = wire::TaggedRecord {
            counter: 0,
            data: b"x",
            payload_len: AUTH_HEADER_LEN + 1,
            data_len: 1,
            padding_len: 0,
            command: Command::Respond(2),
            client_finished: None,
            tls12_gcm: false,
        };
        let mut rec = wire::build_tagged_record(&secret, &sr, &spec, |_| {}).unwrap();
        let mut hmask = blake3::Hasher::new_keyed(&secret);
        hmask.update(&sr);
        hmask.update(b"server-to-client");
        hmask.update(&0u64.to_be_bytes());
        hmask.update(b"x");
        let mask = hmask.finalize();
        let field = &mut rec[RECORD_HDR + 8..RECORD_HDR + 12];
        field[..2].copy_from_slice(&1u16.to_be_bytes());
        field[2..4].copy_from_slice(&Command::Respond(2).to_bytes());
        for (b, m) in field.iter_mut().zip(mask.as_bytes().iter()) {
            *b ^= m;
        }
        let mut hmac = blake3::Hasher::new_keyed(&secret);
        hmac.update(&sr);
        hmac.update(b"server-to-client");
        hmac.update(&0u64.to_be_bytes());
        hmac.update(&rec[..RECORD_HDR]);
        hmac.update(&rec[RECORD_HDR + 8..]);
        rec[RECORD_HDR..RECORD_HDR + 8].copy_from_slice(&hmac.finalize().as_bytes()[..8]);

        s.process_record(rec).unwrap();
        assert_eq!(s.send_buf.len(), 5);
        assert!(
            s.write_pending,
            "write_pending must remain set while send_buf still holds queued payload"
        );
        // After close_notify, handle_command must not stage fake records.
        s.send_buf.clear();
        s.outbox.clear();
        s.sent_close_notify = true;
        s.handle_command(Command::Respond(3), false).unwrap();
        assert!(s.outbox.is_empty());
    }

    #[tokio::test]
    async fn write_pending_drains_staged_interrupt_record_under_backpressure() {
        let (inner, mut peer) = tokio::io::duplex(16);
        let secret = wire::derive_secret(b"pw");
        let mut s = RestlsStream::new(
            RestlsUpgraded {
                inner,
                server_random: [7u8; 32],
                client_finished: None,
                authed: true,
                cover_read: None,
                cover_write: None,
                tls12_gcm: false,
                gcm_ctr_disabled: false,
                gcm_next_seq: 0,
            },
            secret,
            crate::restls::script::parse_record_script("32<1").unwrap(),
        );
        // First write stages a >16-byte `<1` record; inner duplex(16) holds part of it in `outbox`.
        s.write_all(&[0x11; 32]).await.unwrap();
        assert!(s.write_pending);
        assert!(!s.outbox.is_empty());

        // Drain the first 16 bytes from peer so `inner` becomes writable again.
        let mut got = vec![0u8; 16];
        tokio::io::AsyncReadExt::read_exact(&mut peer, &mut got)
            .await
            .unwrap();
        let before = s.outbox.len();
        // Subsequent poll_write while write_pending must still drive `poll_drain_write`.
        let mut wcx = Context::from_waker(std::task::Waker::noop());
        let _ = Pin::new(&mut s).poll_write(&mut wcx, b"more");
        assert!(
            s.outbox.len() < before,
            "poll_write while write_pending must keep draining outbox"
        );
    }

    #[tokio::test]
    async fn authed_shutdown_does_not_emit_cover_close_notify() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        let (cover_write, close_calls) = MockCover::new([]);
        let mut s = RestlsStream::new(
            RestlsUpgraded {
                inner,
                server_random: [7u8; 32],
                client_finished: None,
                authed: true,
                cover_read: None,
                cover_write: Some(Box::new(cover_write)),
                tls12_gcm: false,
                gcm_ctr_disabled: false,
                gcm_next_seq: 0,
            },
            wire::derive_secret(b"pw"),
            Vec::new(),
        );
        s.write_all(b"hello").await.unwrap();
        s.shutdown().await.unwrap();
        assert_eq!(
            close_calls.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "authed shutdown must not emit a cover close_notify record"
        );
        let mut wire_bytes = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut peer, &mut wire_bytes)
            .await
            .unwrap();
        assert!(!wire_bytes.is_empty());
    }

    #[tokio::test]
    async fn shutdown_flushes_send_buf_and_rejects_post_shutdown_writes() {
        let (inner, mut peer) = tokio::io::duplex(4096);
        let secret = wire::derive_secret(b"pw");
        let mut s = RestlsStream::new(
            RestlsUpgraded {
                inner,
                server_random: [7u8; 32],
                client_finished: None,
                authed: true,
                cover_read: None,
                cover_write: None,
                tls12_gcm: false,
                gcm_ctr_disabled: false,
                gcm_next_seq: 0,
            },
            secret,
            Vec::new(),
        );
        s.write_pending = true;
        let big = vec![0x42u8; SEND_BUF_CAP + 1024];
        let mut wcx = Context::from_waker(std::task::Waker::noop());
        match Pin::new(&mut s).poll_write(&mut wcx, &big) {
            Poll::Ready(Ok(n)) => assert_eq!(n, SEND_BUF_CAP),
            other => panic!("expected partial write of SEND_BUF_CAP, got {other:?}"),
        }
        s.script = crate::restls::script::parse_record_script("20<1,20<1").unwrap();
        s.send_buf.clear();
        s.send_buf.extend(b"last-words-all-flushed");
        s.shutdown().await.unwrap();
        assert!(
            s.send_buf.is_empty(),
            "shutdown must drain send_buf across multiple script interrupts"
        );
        let mut wire_bytes = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut peer, &mut wire_bytes)
            .await
            .unwrap();
        assert!(
            !wire_bytes.is_empty(),
            "shutdown must flush queued send_buf"
        );

        let err = s.write(b"after").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn tls12_encrypted_close_notify_surfaces_clean_eof_and_malformed_ku_errors() {
        let (cover, _) = MockCover::new([(TLS_RECORD_ALERT, vec![1, 0])]);
        let (inner, _peer) = tokio::io::duplex(64);
        let mut s = RestlsStream::new(
            RestlsUpgraded {
                inner,
                server_random: [7u8; 32],
                client_finished: None,
                authed: true,
                cover_read: Some(Box::new(cover)),
                cover_write: None,
                tls12_gcm: true,
                gcm_ctr_disabled: true,
                gcm_next_seq: 0,
            },
            wire::derive_secret(b"pw"),
            Vec::new(),
        );
        s.process_record(vec![TLS_RECORD_ALERT, 0x03, 0x03, 0, 0])
            .unwrap();
        assert!(s.eof);

        assert!(s.handle_cover_handshake(&[24, 0, 0, 1, 2]).is_err());
        assert!(s.handle_cover_handshake(&[24, 0, 0, 0]).is_err());
    }
}
