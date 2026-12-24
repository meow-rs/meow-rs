use std::cmp;
use std::collections::VecDeque;
use std::error::Error as StdError;
use std::fmt::{self, Debug};
use std::io::{self, Cursor, ErrorKind, Write};

use bytes::{Buf, BufMut, BytesMut};
use tracing::{debug, trace};

#[derive(Debug, thiserror::Error)]
pub enum KcpError {
    #[error("conv inconsistent, expected {0}, found {1}")]
    ConvInconsistent(u32, u32),
    #[error("invalid mtu {0}")]
    InvalidMtu(usize),
    #[error("invalid segment size {0}")]
    InvalidSegmentSize(usize),
    #[error("invalid mss {0}")]
    InvalidMss(usize),
    #[error("invalid segment data size, expected {0}, found {1}")]
    InvalidSegmentDataSize(usize, usize),
    #[error("{0}")]
    IoError(#[from] io::Error),
    #[error("need to call update() once")]
    NeedUpdate,
    #[error("recv queue is empty")]
    RecvQueueEmpty,
    #[error("expecting fragment")]
    ExpectingFragment,
    #[error("command {0} is not supported")]
    UnsupportedCmd(u8),
    #[error("user's send buffer is too big")]
    UserBufTooBig,
    #[error("user's recv buffer is too small")]
    UserBufTooSmall,
    #[error("empty send buffer")]
    EmptySend,
}

fn make_io_error<T>(kind: ErrorKind, msg: T) -> io::Error
where
    T: Into<Box<dyn StdError + Send + Sync>>,
{
    io::Error::new(kind, msg)
}

impl From<KcpError> for io::Error {
    fn from(err: KcpError) -> io::Error {
        let kind = match err {
            KcpError::RecvQueueEmpty | KcpError::ExpectingFragment | KcpError::UserBufTooSmall => {
                ErrorKind::WouldBlock
            }
            KcpError::IoError(err) => return err,
            _ => ErrorKind::Other,
        };
        make_io_error(kind, err)
    }
}

pub type KcpResult<T> = Result<T, KcpError>;

const KCP_RTO_NDL: u32 = 30;
const KCP_RTO_MIN: u32 = 100;
const KCP_RTO_DEF: u32 = 200;
const KCP_RTO_MAX: u32 = 60000;

const KCP_CMD_PUSH: u8 = 81;
const KCP_CMD_ACK: u8 = 82;
const KCP_CMD_WASK: u8 = 83;
const KCP_CMD_WINS: u8 = 84;

const KCP_ASK_SEND: u32 = 1;
const KCP_ASK_TELL: u32 = 2;

const KCP_WND_SND: u32 = 32;
const KCP_WND_RCV: u32 = 32;

const KCP_MTU_DEF: usize = 1400;

const KCP_INTERVAL: u32 = 100;
pub const KCP_OVERHEAD: usize = 24;
const KCP_DEADLINK: u32 = 20;

const KCP_THRESH_INIT: u32 = 2;
const KCP_THRESH_MIN: u32 = 2;

const KCP_PROBE_INIT: u32 = 500;
const KCP_PROBE_LIMIT: u32 = 120000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum FlushType {
    AckOnly,
    Full,
}

pub fn get_conv(mut buf: &[u8]) -> u32 {
    if buf.len() < KCP_OVERHEAD {
        return 0;
    }
    buf.get_u32_le()
}

pub fn set_conv(mut buf: &mut [u8], conv: u32) {
    if buf.len() < KCP_OVERHEAD {
        return;
    }
    buf.put_u32_le(conv);
}

pub fn get_sn(buf: &[u8]) -> u32 {
    if buf.len() < KCP_OVERHEAD {
        return 0;
    }
    (&buf[12..]).get_u32_le()
}

#[inline]
fn bound(lower: u32, v: u32, upper: u32) -> u32 {
    cmp::min(cmp::max(lower, v), upper)
}

#[inline]
fn timediff(later: u32, earlier: u32) -> i32 {
    // Wrapping u32 diff before i32 cast; `(later as i32) - (earlier as i32)` overflows in debug.
    later.wrapping_sub(earlier) as i32
}

#[derive(Default, Clone, Debug)]
struct KcpSegment {
    conv: u32,
    cmd: u8,
    frg: u8,
    wnd: u16,
    ts: u32,
    sn: u32,
    una: u32,
    resendts: u32,
    rto: u32,
    fastack: u32,
    xmit: u32,
    // Marked by parse_ack; stays in snd_buf until parse_una slides past it (upstream kcp-go).
    acked: bool,
    data: BytesMut,
}

impl KcpSegment {
    fn new_with_data(data: BytesMut) -> Self {
        KcpSegment {
            conv: 0,
            cmd: 0,
            frg: 0,
            wnd: 0,
            ts: 0,
            sn: 0,
            una: 0,
            resendts: 0,
            rto: 0,
            fastack: 0,
            xmit: 0,
            acked: false,
            data,
        }
    }

    fn encode(&self, buf: &mut BytesMut) {
        if buf.remaining_mut() < self.encoded_len() {
            panic!(
                "REMAIN {} encoded {} {:?}",
                buf.remaining_mut(),
                self.encoded_len(),
                self
            );
        }

        buf.put_u32_le(self.conv);
        buf.put_u8(self.cmd);
        buf.put_u8(self.frg);
        buf.put_u16_le(self.wnd);
        buf.put_u32_le(self.ts);
        buf.put_u32_le(self.sn);
        buf.put_u32_le(self.una);
        buf.put_u32_le(self.data.len() as u32);
        buf.put_slice(&self.data);
    }

    fn encoded_len(&self) -> usize {
        KCP_OVERHEAD + self.data.len()
    }
}

#[derive(Default)]
struct KcpOutput<O>(O);

impl<O: Write> Write for KcpOutput<O> {
    #[inline]
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        trace!("[RO] {} bytes", data.len());
        self.0.write(data)
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// Callers must call `update(now)` or `set_current(now)` before `input`/`flush`/`flush_ack` to avoid stale `ts`/`resendts`.
pub struct Kcp<Output> {
    conv: u32,
    mtu: usize,
    mss: usize,
    state: i32,

    snd_una: u32,
    snd_nxt: u32,
    rcv_nxt: u32,

    ssthresh: u32,

    rx_rttval: i32,
    rx_srtt: i32,
    rx_rto: u32,
    rx_minrto: u32,

    snd_wnd: u32,
    rcv_wnd: u32,
    rmt_wnd: u32,
    cwnd: u32,
    probe: u32,

    current: u32,
    interval: u32,
    ts_flush: u32,

    nodelay: bool,
    updated: bool,

    ts_probe: u32,
    probe_wait: u32,

    dead_link: u32,
    incr: u32,

    snd_queue: VecDeque<KcpSegment>,
    rcv_queue: VecDeque<KcpSegment>,
    snd_buf: VecDeque<KcpSegment>,
    rcv_buf: VecDeque<KcpSegment>,

    acklist: VecDeque<(u32, u32)>,
    buf: BytesMut,

    fastresend: u32,
    nocwnd: bool,
    stream: bool,

    input_conv: bool,

    output: KcpOutput<Output>,
}

impl<Output> Debug for Kcp<Output> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Kcp")
            .field("conv", &self.conv)
            .field("mtu", &self.mtu)
            .field("mss", &self.mss)
            .field("state", &self.state)
            .field("snd_una", &self.snd_una)
            .field("snd_nxt", &self.snd_nxt)
            .field("rcv_nxt", &self.rcv_nxt)
            .field("ssthresh", &self.ssthresh)
            .field("rx_rttval", &self.rx_rttval)
            .field("rx_srtt", &self.rx_srtt)
            .field("rx_rto", &self.rx_rto)
            .field("rx_minrto", &self.rx_minrto)
            .field("snd_wnd", &self.snd_wnd)
            .field("rcv_wnd", &self.rcv_wnd)
            .field("rmt_wnd", &self.rmt_wnd)
            .field("cwnd", &self.cwnd)
            .field("probe", &self.probe)
            .field("current", &self.current)
            .field("interval", &self.interval)
            .field("ts_flush", &self.ts_flush)
            .field("nodelay", &self.nodelay)
            .field("updated", &self.updated)
            .field("ts_probe", &self.ts_probe)
            .field("probe_wait", &self.probe_wait)
            .field("dead_link", &self.dead_link)
            .field("incr", &self.incr)
            .field("snd_queue.len", &self.snd_queue.len())
            .field("rcv_queue.len", &self.rcv_queue.len())
            .field("snd_buf.len", &self.snd_buf.len())
            .field("rcv_buf.len", &self.rcv_buf.len())
            .field("acklist.len", &self.acklist.len())
            .field("buf.len", &self.buf.len())
            .field("fastresend", &self.fastresend)
            .field("nocwnd", &self.nocwnd)
            .field("stream", &self.stream)
            .field("input_conv", &self.input_conv)
            .finish()
    }
}

impl<Output> Kcp<Output> {
    pub fn new(conv: u32, output: Output) -> Self {
        Kcp::construct(conv, output, false)
    }

    pub fn new_stream(conv: u32, output: Output) -> Self {
        Kcp::construct(conv, output, true)
    }

    fn construct(conv: u32, output: Output, stream: bool) -> Self {
        Kcp {
            conv,
            snd_una: 0,
            snd_nxt: 0,
            rcv_nxt: 0,
            ts_probe: 0,
            probe_wait: 0,
            snd_wnd: KCP_WND_SND,
            rcv_wnd: KCP_WND_RCV,
            rmt_wnd: KCP_WND_RCV,
            cwnd: 0,
            incr: 0,
            probe: 0,
            mtu: KCP_MTU_DEF,
            mss: KCP_MTU_DEF - KCP_OVERHEAD,
            stream,

            buf: BytesMut::with_capacity((KCP_MTU_DEF + KCP_OVERHEAD) * 3),

            snd_queue: VecDeque::new(),
            rcv_queue: VecDeque::new(),
            snd_buf: VecDeque::new(),
            rcv_buf: VecDeque::new(),

            state: 0,

            acklist: VecDeque::new(),

            rx_srtt: 0,
            rx_rttval: 0,
            rx_rto: KCP_RTO_DEF,
            rx_minrto: KCP_RTO_MIN,

            current: 0,
            interval: KCP_INTERVAL,
            ts_flush: KCP_INTERVAL,
            nodelay: false,
            updated: false,
            ssthresh: KCP_THRESH_INIT,
            fastresend: 0,
            nocwnd: false,
            dead_link: KCP_DEADLINK,

            input_conv: false,
            output: KcpOutput(output),
        }
    }

    pub fn move_buf(&mut self) {
        while !self.rcv_buf.is_empty() {
            let nrcv_que = self.rcv_queue.len();
            {
                let seg = self.rcv_buf.front().unwrap();
                if seg.sn == self.rcv_nxt && nrcv_que < self.rcv_wnd as usize {
                    self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                } else {
                    break;
                }
            }

            let seg = self.rcv_buf.pop_front().unwrap();
            self.rcv_queue.push_back(seg);
        }
    }

    pub fn recv(&mut self, buf: &mut [u8]) -> KcpResult<usize> {
        if self.rcv_queue.is_empty() {
            return Err(KcpError::RecvQueueEmpty);
        }

        let peeksize = self.peeksize()?;

        if peeksize > buf.len() {
            debug!("recv peeksize={} bufsize={} too small", peeksize, buf.len());
            return Err(KcpError::UserBufTooSmall);
        }

        let recover = self.rcv_queue.len() >= self.rcv_wnd as usize;

        let mut cur = Cursor::new(buf);
        while let Some(seg) = self.rcv_queue.pop_front() {
            Write::write_all(&mut cur, &seg.data)?;

            trace!("recv sn={}", seg.sn);

            if seg.frg == 0 {
                break;
            }
        }
        debug_assert_eq!(cur.position() as usize, peeksize);

        self.move_buf();

        if self.rcv_queue.len() < self.rcv_wnd as usize && recover {
            self.probe |= KCP_ASK_TELL;
        }

        Ok(cur.position() as usize)
    }

    pub fn peeksize(&self) -> KcpResult<usize> {
        match self.rcv_queue.front() {
            Some(segment) => {
                if segment.frg == 0 {
                    return Ok(segment.data.len());
                }

                // Stricter than Go's wrapping u8 `frg+1`: rejects truncated streams at frg==255.
                if self.rcv_queue.len() < segment.frg as usize + 1 {
                    return Err(KcpError::ExpectingFragment);
                }

                let mut len = 0;

                for segment in &self.rcv_queue {
                    len += segment.data.len();
                    if segment.frg == 0 {
                        break;
                    }
                }

                Ok(len)
            }
            None => Err(KcpError::RecvQueueEmpty),
        }
    }

    pub fn send(&mut self, mut buf: &[u8]) -> KcpResult<usize> {
        let mut sent_size = 0;

        if self.mss == 0 {
            return Err(KcpError::InvalidMss(0));
        }

        if buf.is_empty() {
            return Err(KcpError::EmptySend);
        }

        if self.stream {
            if let Some(old) = self.snd_queue.back_mut() {
                let l = old.data.len();
                if l < self.mss {
                    let capacity = self.mss - l;
                    let extend = cmp::min(buf.len(), capacity);

                    trace!(
                        "send stream mss={} last length={} extend={}",
                        self.mss,
                        l,
                        extend
                    );

                    let (lf, rt) = buf.split_at(extend);
                    old.data.extend_from_slice(lf);
                    buf = rt;

                    old.frg = 0;
                    sent_size += extend;
                }
            }

            if buf.is_empty() {
                return Ok(sent_size);
            }
        }

        let count = if buf.len() <= self.mss {
            1
        } else {
            buf.len().div_ceil(self.mss)
        };

        if count > 255 {
            debug!("send bufsize={} mss={} too large", buf.len(), self.mss);
            return Err(KcpError::UserBufTooBig);
        }

        let count = cmp::max(1, count);

        for i in 0..count {
            let size = cmp::min(self.mss, buf.len());

            let (lf, rt) = buf.split_at(size);

            let mut new_segment = KcpSegment::new_with_data(lf.into());
            buf = rt;

            new_segment.frg = if self.stream {
                0
            } else {
                (count - i - 1) as u8
            };

            self.snd_queue.push_back(new_segment);
            sent_size += size;
        }

        Ok(sent_size)
    }

    // Upstream kcp-go RTT estimator: damped >>5 weight below (srtt - rttval) prevents fast ACKs from starving RTO.
    fn update_ack(&mut self, rtt: i32) {
        if self.rx_srtt == 0 {
            self.rx_srtt = rtt;
            self.rx_rttval = rtt >> 1;
        } else {
            let mut delta = rtt.wrapping_sub(self.rx_srtt);
            self.rx_srtt = self.rx_srtt.wrapping_add(delta >> 3);
            if delta < 0 {
                // Mirror Go's wrapping i32 negation at i32::MIN.
                delta = delta.wrapping_neg();
            }
            if rtt < self.rx_srtt.wrapping_sub(self.rx_rttval) {
                self.rx_rttval = self
                    .rx_rttval
                    .wrapping_add(delta.wrapping_sub(self.rx_rttval) >> 5);
            } else {
                self.rx_rttval = self
                    .rx_rttval
                    .wrapping_add(delta.wrapping_sub(self.rx_rttval) >> 2);
            }
        }
        let rto = (self.rx_srtt as u32)
            .wrapping_add(cmp::max(self.interval, (self.rx_rttval as u32) << 2));
        self.rx_rto = bound(self.rx_minrto, rto, KCP_RTO_MAX);
    }

    #[inline]
    fn shrink_buf(&mut self) {
        self.snd_una = match self.snd_buf.front() {
            Some(seg) => seg.sn,
            None => self.snd_nxt,
        };
    }

    // Marks acked lazily; parse_una removes segments later so parse_fastack sees boundary segments.
    fn parse_ack(&mut self, sn: u32) {
        if timediff(sn, self.snd_una) < 0 || timediff(sn, self.snd_nxt) >= 0 {
            return;
        }

        let mut idx = 0;
        while idx < self.snd_buf.len() {
            let seg_sn = self.snd_buf[idx].sn;
            if sn == seg_sn {
                let seg = &mut self.snd_buf[idx];
                seg.acked = true;
                // Free payload early while waiting for parse_una.
                seg.data = BytesMut::new();
                break;
            }
            if timediff(sn, seg_sn) < 0 {
                break;
            }
            idx += 1;
        }
    }

    fn parse_una(&mut self, una: u32) -> usize {
        let mut count = 0;
        while let Some(seg) = self.snd_buf.front() {
            if timediff(una, seg.sn) > 0 {
                self.snd_buf.pop_front();
                count += 1;
            } else {
                break;
            }
        }
        count
    }

    // Increments dup-ack counts for earlier segments; 0xFFFFFFFF locks repeat fast retransmits until RTO.
    fn parse_fastack(&mut self, sn: u32, ts: u32) -> u32 {
        if timediff(sn, self.snd_una) < 0 || timediff(sn, self.snd_nxt) >= 0 {
            return 0;
        }

        let mut should_fastack = 0;
        for seg in &mut self.snd_buf {
            if timediff(sn, seg.sn) < 0 {
                break;
            } else if sn != seg.sn && timediff(seg.ts, ts) <= 0 && seg.fastack != 0xFFFFFFFF {
                seg.fastack = seg.fastack.wrapping_add(1);
                if seg.fastack >= self.fastresend {
                    should_fastack = 1;
                }
            }
        }
        should_fastack
    }

    #[inline]
    fn ack_push(&mut self, sn: u32, ts: u32) {
        self.acklist.push_back((sn, ts));
    }

    // Delayed-copy insert: duplicates scan without allocating.
    #[allow(
        clippy::too_many_arguments,
        reason = "one-to-one with the on-wire segment header — a struct would just re-pack it"
    )]
    fn parse_data(
        &mut self,
        conv: u32,
        cmd: u8,
        frg: u8,
        wnd: u16,
        ts: u32,
        sn: u32,
        una: u32,
        data: &[u8],
    ) {
        if timediff(sn, self.rcv_nxt.wrapping_add(self.rcv_wnd)) >= 0
            || timediff(sn, self.rcv_nxt) < 0
        {
            return;
        }

        let mut repeat = false;
        let mut new_index = self.rcv_buf.len();

        for segment in self.rcv_buf.iter().rev() {
            if segment.sn == sn {
                repeat = true;
                break;
            }
            if timediff(sn, segment.sn) > 0 {
                break;
            }
            new_index -= 1;
        }

        if !repeat {
            let mut new_segment = KcpSegment::new_with_data(BytesMut::from(data));
            new_segment.conv = conv;
            new_segment.cmd = cmd;
            new_segment.frg = frg;
            new_segment.wnd = wnd;
            new_segment.ts = ts;
            new_segment.sn = sn;
            new_segment.una = una;
            self.rcv_buf.insert(new_index, new_segment);
        }

        self.move_buf();
    }

    #[inline]
    pub fn input_conv(&mut self) {
        self.input_conv = true;
    }

    #[inline]
    pub fn waiting_conv(&self) -> bool {
        self.input_conv
    }

    #[inline]
    pub fn set_conv(&mut self, conv: u32) {
        self.conv = conv;
    }

    #[inline]
    pub fn conv(&self) -> u32 {
        self.conv
    }

    #[inline]
    pub fn set_current(&mut self, current: u32) {
        self.current = current;
    }

    #[inline]
    pub fn output_mut(&mut self) -> &mut Output {
        &mut self.output.0
    }

    fn wnd_unused(&self) -> u16 {
        if (self.rcv_queue.len() as u32) < self.rcv_wnd {
            (self.rcv_wnd - self.rcv_queue.len() as u32).min(u16::MAX as u32) as u16
        } else {
            0
        }
    }

    fn probe_wnd_size(&mut self) {
        if self.rmt_wnd == 0 {
            if self.probe_wait == 0 {
                self.probe_wait = KCP_PROBE_INIT;
                self.ts_probe = self.current.wrapping_add(self.probe_wait);
            } else {
                if timediff(self.current, self.ts_probe) >= 0 {
                    if self.probe_wait < KCP_PROBE_INIT {
                        self.probe_wait = KCP_PROBE_INIT;
                    }

                    self.probe_wait = self.probe_wait.wrapping_add(self.probe_wait / 2);

                    if self.probe_wait > KCP_PROBE_LIMIT {
                        self.probe_wait = KCP_PROBE_LIMIT;
                    }

                    self.ts_probe = self.current.wrapping_add(self.probe_wait);
                    self.probe |= KCP_ASK_SEND;
                }
            }
        } else {
            self.ts_probe = 0;
            self.probe_wait = 0;
        }
    }

    pub fn check(&self, current: u32) -> u32 {
        if !self.updated {
            return 0;
        }

        let mut ts_flush = self.ts_flush;
        let mut tm_packet = u32::MAX;

        if timediff(current, ts_flush) >= 10000 || timediff(current, ts_flush) < -10000 {
            ts_flush = current;
        }

        if timediff(current, ts_flush) >= 0 {
            return 0;
        }

        let tm_flush = timediff(ts_flush, current) as u32;
        for seg in &self.snd_buf {
            // Skip acked (stale resendts) and xmit==0 (deferred to next Full flush) so poll callers don't spin at 0ms.
            if seg.acked || seg.xmit == 0 {
                continue;
            }
            let diff = timediff(seg.resendts, current);
            if diff <= 0 {
                return 0;
            }
            if (diff as u32) < tm_packet {
                tm_packet = diff as u32;
            }
        }

        let mut minimal = cmp::min(tm_packet, tm_flush);
        if minimal >= self.interval {
            minimal = self.interval;
        }

        minimal
    }

    /// Upstream kcp-go rejects only `mtu <= KCP_OVERHEAD` (no 50-byte floor).
    pub fn set_mtu(&mut self, mtu: usize) -> KcpResult<()> {
        if mtu <= KCP_OVERHEAD {
            debug!("set_mtu mtu={} invalid", mtu);
            return Err(KcpError::InvalidMtu(mtu));
        }

        self.mtu = mtu;
        self.mss = self.mtu - KCP_OVERHEAD;

        let target_size = mtu.saturating_add(KCP_OVERHEAD).saturating_mul(3);
        if target_size > self.buf.capacity() {
            self.buf.reserve(target_size - self.buf.capacity());
        }

        Ok(())
    }

    #[inline]
    pub fn mtu(&self) -> usize {
        self.mtu
    }

    pub fn set_interval(&mut self, interval: u32) {
        self.interval = interval.clamp(10, 5000);
    }

    pub fn set_nodelay(&mut self, nodelay: bool, interval: i32, resend: i32, nc: bool) {
        if nodelay {
            self.nodelay = true;
            self.rx_minrto = KCP_RTO_NDL;
        } else {
            self.nodelay = false;
            self.rx_minrto = KCP_RTO_MIN;
        }

        if interval >= 0 {
            self.interval = (interval as u32).clamp(10, 5000);
        }

        if resend >= 0 {
            self.fastresend = resend as u32;
        }

        self.nocwnd = nc;
    }

    /// Upstream `WndSize` applies exact values without a 128-packet `rcv_wnd` floor.
    pub fn set_wndsize(&mut self, sndwnd: u32, rcvwnd: u32) {
        if sndwnd > 0 {
            self.snd_wnd = sndwnd;
        }

        if rcvwnd > 0 {
            self.rcv_wnd = rcvwnd.min(u16::MAX as u32);
        }
    }

    #[inline]
    pub fn snd_wnd(&self) -> u32 {
        self.snd_wnd
    }

    #[inline]
    pub fn rcv_wnd(&self) -> u32 {
        self.rcv_wnd
    }

    #[inline]
    pub fn wait_snd(&self) -> usize {
        self.snd_buf.len() + self.snd_queue.len()
    }

    #[inline]
    pub fn rmt_wnd(&self) -> u32 {
        self.rmt_wnd
    }

    #[inline]
    pub fn set_rx_minrto(&mut self, rto: u32) {
        self.rx_minrto = rto;
    }

    #[inline]
    pub fn set_fast_resend(&mut self, fr: u32) {
        self.fastresend = fr;
    }

    #[inline]
    pub fn header_len() -> usize {
        KCP_OVERHEAD
    }

    #[inline]
    pub fn is_stream(&self) -> bool {
        self.stream
    }

    #[inline]
    pub fn mss(&self) -> usize {
        self.mss
    }

    #[inline]
    pub fn set_maximum_resend_times(&mut self, dead_link: u32) {
        self.dead_link = dead_link;
    }

    #[inline]
    pub fn is_dead_link(&self) -> bool {
        self.state != 0
    }
}

impl<Output: Write> Kcp<Output> {
    fn _flush_ack(&mut self, segment: &mut KcpSegment) -> KcpResult<()> {
        // Skip stale ACKs already covered by rcv_nxt, except the newest to keep wire una/wnd fresh.
        let last = self.acklist.len().saturating_sub(1);
        for (i, &(sn, ts)) in self.acklist.iter().enumerate() {
            if self.buf.len() + KCP_OVERHEAD > self.mtu {
                self.output.write_all(&self.buf)?;
                self.buf.clear();
            }
            if timediff(sn, self.rcv_nxt) >= 0 || i == last {
                segment.sn = sn;
                segment.ts = ts;
                segment.encode(&mut self.buf);
            }
        }
        self.acklist.clear();

        Ok(())
    }

    fn _flush_probe_commands(&mut self, cmd: u8, segment: &mut KcpSegment) -> KcpResult<()> {
        segment.cmd = cmd;
        if self.buf.len() + KCP_OVERHEAD > self.mtu {
            self.output.write_all(&self.buf)?;
            self.buf.clear();
        }
        segment.encode(&mut self.buf);
        Ok(())
    }

    fn flush_probe_commands(&mut self, segment: &mut KcpSegment) -> KcpResult<()> {
        if (self.probe & KCP_ASK_SEND) != 0 {
            self._flush_probe_commands(KCP_CMD_WASK, segment)?;
        }

        if (self.probe & KCP_ASK_TELL) != 0 {
            self._flush_probe_commands(KCP_CMD_WINS, segment)?;
        }
        self.probe = 0;
        Ok(())
    }

    pub fn flush_ack(&mut self) -> KcpResult<()> {
        if !self.updated {
            debug!("flush updated() must be called at least once");
            return Err(KcpError::NeedUpdate);
        }

        self.flush_inner(FlushType::AckOnly)
    }

    pub fn flush(&mut self) -> KcpResult<()> {
        if !self.updated {
            debug!("flush updated() must be called at least once");
            return Err(KcpError::NeedUpdate);
        }

        self.flush_inner(FlushType::Full)
    }

    /// `regular = false` marks FEC-recovered payloads (excluded from `rmt_wnd` and RTT); `ack_nodelay` flushes ACKs immediately.
    pub fn input(&mut self, buf: &[u8], regular: bool, ack_nodelay: bool) -> KcpResult<usize> {
        let input_size = buf.len();

        trace!("[RI] {} bytes", buf.len());

        if buf.len() < KCP_OVERHEAD {
            debug!(
                "input bufsize={} too small, at least {}",
                buf.len(),
                KCP_OVERHEAD
            );
            return Err(KcpError::InvalidSegmentSize(buf.len()));
        }

        let old_una = self.snd_una;
        let mut update_rtt = false;
        let mut latest = 0u32;
        let mut flush_segments = 0u32;

        let mut buf = Cursor::new(buf);
        while buf.remaining() >= KCP_OVERHEAD {
            let conv = buf.get_u32_le();
            if conv != self.conv {
                if self.input_conv {
                    debug!("input conv={} updated, original conv={}", conv, self.conv);
                    self.conv = conv;
                    self.input_conv = false;
                } else {
                    debug!("input conv={} expected conv={} not match", conv, self.conv);
                    return Err(KcpError::ConvInconsistent(self.conv, conv));
                }
            }

            let cmd = buf.get_u8();
            let frg = buf.get_u8();
            let wnd = buf.get_u16_le();
            let ts = buf.get_u32_le();
            let sn = buf.get_u32_le();
            let una = buf.get_u32_le();
            let len = buf.get_u32_le() as usize;

            if buf.remaining() < len {
                debug!(
                    "input bufsize={} payload length={} remaining={} not match",
                    input_size,
                    len,
                    buf.remaining()
                );
                return Err(KcpError::InvalidSegmentDataSize(len, buf.remaining()));
            }

            match cmd {
                KCP_CMD_PUSH | KCP_CMD_ACK | KCP_CMD_WASK | KCP_CMD_WINS => {}
                _ => {
                    debug!("input cmd={} unrecognized", cmd);
                    return Err(KcpError::UnsupportedCmd(cmd));
                }
            }

            if regular {
                self.rmt_wnd = wnd as u32;
            }

            if self.parse_una(una) > 0 {
                flush_segments |= 1;
            }
            self.shrink_buf();

            let mut has_read_data = false;

            match cmd {
                KCP_CMD_ACK => {
                    // Defer RTT sampling to the newest ACK in the datagram.
                    self.parse_ack(sn);
                    flush_segments |= self.parse_fastack(sn, ts);
                    update_rtt = true;
                    latest = ts;

                    trace!(
                        "input ack: sn={} rtt={} rto={}",
                        sn,
                        timediff(self.current, ts),
                        self.rx_rto
                    );
                }
                KCP_CMD_PUSH => {
                    trace!("input psh: sn={} ts={}", sn, ts);

                    // Stream mode always emits frg=0; ignore non-zero frg so a spoofed/corrupt packet cannot wedge peeksize().
                    if self.stream && frg != 0 {
                        buf.advance(len);
                        has_read_data = true;
                    } else if timediff(sn, self.rcv_nxt.wrapping_add(self.rcv_wnd)) < 0 {
                        self.ack_push(sn, ts);
                        if timediff(sn, self.rcv_nxt) >= 0 {
                            self.parse_data(conv, cmd, frg, wnd, ts, sn, una, &buf.chunk()[..len]);
                            buf.advance(len);
                            has_read_data = true;
                        }
                    }
                }
                KCP_CMD_WASK => {
                    trace!("input probe");
                    self.probe |= KCP_ASK_TELL;
                }
                KCP_CMD_WINS => {
                    trace!("input wins: {}", wnd);
                }
                _ => unreachable!(),
            }

            if !has_read_data {
                let next_pos = buf.position() + len as u64;
                buf.set_position(next_pos);
            }
        }

        if update_rtt && regular {
            let rtt = timediff(self.current, latest);
            if rtt >= 0 {
                self.update_ack(rtt);
            }
        }

        if !self.nocwnd && timediff(self.snd_una, old_una) > 0 && self.cwnd < self.rmt_wnd {
            let mss = self.mss as u32;
            if self.cwnd < self.ssthresh {
                self.cwnd += 1;
                self.incr = self.incr.wrapping_add(mss);
            } else {
                if self.incr < mss {
                    self.incr = mss;
                }
                self.incr = self
                    .incr
                    .wrapping_add((mss.wrapping_mul(mss) / self.incr).wrapping_add(mss / 16));
                if self.cwnd.wrapping_add(1).wrapping_mul(mss) <= self.incr {
                    self.cwnd = self.incr.wrapping_add(mss).wrapping_sub(1) / mss;
                }
            }
            if self.cwnd > self.rmt_wnd {
                self.cwnd = self.rmt_wnd;
                self.incr = self.rmt_wnd.wrapping_mul(mss);
            }
        }

        // Upstream Input tail: flush Full immediately on UNA slide or fast-retransmit, else AckOnly on ack backlog/nodelay.
        if flush_segments != 0 {
            self.flush_inner(FlushType::Full)?;
        } else if self.acklist.len() >= self.mtu / KCP_OVERHEAD
            || (ack_nodelay && !self.acklist.is_empty())
        {
            self.flush_inner(FlushType::AckOnly)?;
        }

        Ok(buf.position() as usize)
    }

    // AckOnly still runs window probing and slides snd_queue (so new_segs gates early retransmit); only retransmission is Full-only.
    fn flush_inner(&mut self, flush_type: FlushType) -> KcpResult<()> {
        let mut segment = KcpSegment {
            conv: self.conv,
            cmd: KCP_CMD_ACK,
            wnd: self.wnd_unused(),
            una: self.rcv_nxt,
            ..Default::default()
        };

        self._flush_ack(&mut segment)?;
        self.probe_wnd_size();
        self.flush_probe_commands(&mut segment)?;

        let mut cwnd = cmp::min(self.snd_wnd, self.rmt_wnd);
        if !self.nocwnd {
            cwnd = cmp::min(self.cwnd, cwnd);
        }

        let mut new_segs = 0usize;
        while timediff(self.snd_nxt, self.snd_una.wrapping_add(cwnd)) < 0 {
            match self.snd_queue.pop_front() {
                Some(mut new_segment) => {
                    new_segment.conv = self.conv;
                    new_segment.cmd = KCP_CMD_PUSH;
                    new_segment.sn = self.snd_nxt;
                    self.snd_nxt = self.snd_nxt.wrapping_add(1);
                    self.snd_buf.push_back(new_segment);
                    new_segs += 1;
                }
                None => break,
            }
        }

        let resent = if self.fastresend > 0 {
            self.fastresend
        } else {
            u32::MAX
        };

        let mut lost = false;
        let mut change = 0;

        if flush_type == FlushType::Full {
            for snd_segment in &mut self.snd_buf {
                let mut need_send = false;

                if snd_segment.acked {
                    continue;
                }

                if snd_segment.xmit == 0 {
                    // Initial xmit schedules RTO at current + rx_rto (no +rtomin delay).
                    need_send = true;
                    snd_segment.rto = self.rx_rto;
                    snd_segment.resendts = self.current.wrapping_add(snd_segment.rto);
                } else if snd_segment.fastack >= resent && snd_segment.fastack != 0xFFFFFFFF {
                    // 0xFFFFFFFF sentinel locks repeat fast retransmits until RTO resets fastack.
                    need_send = true;
                    snd_segment.fastack = 0xFFFFFFFF;
                    snd_segment.rto = self.rx_rto;
                    snd_segment.resendts = self.current.wrapping_add(snd_segment.rto);
                    change += 1;
                } else if snd_segment.fastack > 0
                    && snd_segment.fastack != 0xFFFFFFFF
                    && new_segs == 0
                {
                    // Early retransmit: resend on any dup-ack when no new segments queued.
                    need_send = true;
                    snd_segment.fastack = 0xFFFFFFFF;
                    snd_segment.rto = self.rx_rto;
                    snd_segment.resendts = self.current.wrapping_add(snd_segment.rto);
                    change += 1;
                } else if timediff(self.current, snd_segment.resendts) >= 0 {
                    // Linear RTO backoff (+rx_rto/2 with nodelay, +rx_rto otherwise).
                    need_send = true;
                    if self.nodelay {
                        snd_segment.rto = snd_segment.rto.wrapping_add(self.rx_rto / 2);
                    } else {
                        snd_segment.rto = snd_segment.rto.wrapping_add(self.rx_rto);
                    }
                    snd_segment.fastack = 0;
                    snd_segment.resendts = self.current.wrapping_add(snd_segment.rto);
                    lost = true;
                }

                if need_send {
                    snd_segment.xmit = snd_segment.xmit.wrapping_add(1);
                    snd_segment.ts = self.current;
                    snd_segment.wnd = segment.wnd;
                    snd_segment.una = self.rcv_nxt;

                    let need = KCP_OVERHEAD + snd_segment.data.len();

                    if self.buf.len() + need > self.mtu {
                        self.output.write_all(&self.buf)?;
                        self.buf.clear();
                    }

                    snd_segment.encode(&mut self.buf);

                    if snd_segment.xmit >= self.dead_link {
                        self.state = -1;
                    }
                }
            }
        }

        if !self.buf.is_empty() {
            self.output.write_all(&self.buf)?;
            self.buf.clear();
        }

        if !self.nocwnd {
            if change > 0 {
                let inflight = self.snd_nxt.wrapping_sub(self.snd_una);
                self.ssthresh = cmp::max(inflight / 2, KCP_THRESH_MIN);
                self.cwnd = self.ssthresh.wrapping_add(resent);
                self.incr = self.cwnd.wrapping_mul(self.mss as u32);
            }

            if lost {
                self.ssthresh = cmp::max(cwnd / 2, KCP_THRESH_MIN);
                self.cwnd = 1;
                self.incr = self.mss as u32;
            }

            if self.cwnd < 1 {
                self.cwnd = 1;
                self.incr = self.mss as u32;
            }
        }

        Ok(())
    }

    pub fn update(&mut self, current: u32) -> KcpResult<()> {
        self.current = current;

        if !self.updated {
            self.updated = true;
            self.ts_flush = self.current;
        }

        let mut slap = timediff(self.current, self.ts_flush);

        if !(-10000..10000).contains(&slap) {
            self.ts_flush = self.current;
            slap = 0;
        }

        if slap >= 0 {
            self.ts_flush = self.ts_flush.wrapping_add(self.interval);
            if timediff(self.current, self.ts_flush) >= 0 {
                self.ts_flush = self.current.wrapping_add(self.interval);
            }
            self.flush()?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Sink(Vec<Vec<u8>>);

    impl Write for Sink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.push(buf.to_vec());
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn seg(conv: u32, cmd: u8, wnd: u16, ts: u32, sn: u32, una: u32, data: &[u8]) -> Vec<u8> {
        let mut b = Vec::with_capacity(KCP_OVERHEAD + data.len());
        b.extend_from_slice(&conv.to_le_bytes());
        b.push(cmd);
        b.push(0);
        b.extend_from_slice(&wnd.to_le_bytes());
        b.extend_from_slice(&ts.to_le_bytes());
        b.extend_from_slice(&sn.to_le_bytes());
        b.extend_from_slice(&una.to_le_bytes());
        b.extend_from_slice(&(data.len() as u32).to_le_bytes());
        b.extend_from_slice(data);
        b
    }

    fn push(conv: u32, wnd: u16, ts: u32, sn: u32, una: u32, data: &[u8]) -> Vec<u8> {
        seg(conv, KCP_CMD_PUSH, wnd, ts, sn, una, data)
    }

    fn ack(conv: u32, wnd: u16, ts: u32, sn: u32, una: u32) -> Vec<u8> {
        seg(conv, KCP_CMD_ACK, wnd, ts, sn, una, &[])
    }

    fn wire_cmds(kcp: &Kcp<Sink>) -> Vec<(u8, u32)> {
        let mut out = Vec::new();
        for dgram in &kcp.output.0 .0 {
            let mut cur = Cursor::new(&dgram[..]);
            while cur.remaining() >= KCP_OVERHEAD {
                let _conv = cur.get_u32_le();
                let cmd = cur.get_u8();
                let _frg = cur.get_u8();
                let _wnd = cur.get_u16_le();
                let _ts = cur.get_u32_le();
                let sn = cur.get_u32_le();
                let _una = cur.get_u32_le();
                let len = cur.get_u32_le() as usize;
                cur.set_position(cur.position() + len as u64);
                out.push((cmd, sn));
            }
        }
        out
    }

    fn fast3() -> Kcp<Sink> {
        let mut k = Kcp::new(1, Sink::default());
        k.set_nodelay(true, 10, 2, true);
        k
    }

    #[test]
    fn send_with_zero_mss_errors_instead_of_panicking() {
        let mut k = fast3();
        k.mss = 0;
        assert!(matches!(k.send(b"aa"), Err(KcpError::InvalidMss(0))));
    }

    #[test]
    fn una_slide_flushes_immediately() {
        let mut k = fast3();
        k.update(0).unwrap();
        k.send(b"aa").unwrap();
        k.update(10).unwrap();
        assert_eq!(wire_cmds(&k), vec![(KCP_CMD_PUSH, 0)]);

        k.send(b"bb").unwrap();
        k.input(&ack(1, 32, 0, 0, 1), true, false).unwrap();
        assert!(wire_cmds(&k).contains(&(KCP_CMD_PUSH, 1)));
    }

    #[test]
    fn fast_retransmit_fires_once_per_rto() {
        let mut k = fast3();
        k.update(0).unwrap();
        for _ in 0..4 {
            k.send(b"x").unwrap();
        }
        k.update(10).unwrap();
        let base = wire_cmds(&k).len();

        k.input(&ack(1, 32, 10, 3, 0), true, false).unwrap();
        k.input(&ack(1, 32, 10, 3, 0), true, false).unwrap();
        let after = wire_cmds(&k);
        let retransmits: Vec<u32> = after[base..]
            .iter()
            .filter(|&&(cmd, _)| cmd == KCP_CMD_PUSH)
            .map(|&(_, s)| s)
            .collect();
        assert_eq!(retransmits, vec![0, 1, 2]);

        let n = wire_cmds(&k).len();
        for _ in 0..3 {
            k.input(&ack(1, 32, 10, 3, 0), true, false).unwrap();
        }
        let later = wire_cmds(&k);
        assert!(
            !later[n..].iter().any(|&(cmd, _)| cmd == KCP_CMD_PUSH),
            "sentinel must suppress repeat fast retransmits: {later:?}"
        );
    }

    #[test]
    fn early_retransmit_on_dup_ack() {
        let mut k = Kcp::new(1, Sink::default());
        k.set_nodelay(true, 10, 0, true);
        k.update(0).unwrap();
        k.send(b"a").unwrap();
        k.send(b"b").unwrap();
        k.update(10).unwrap();
        let base = wire_cmds(&k).len();

        k.input(&ack(1, 32, 10, 1, 0), true, false).unwrap();
        let after = wire_cmds(&k);
        let pushes: Vec<_> = after[base..]
            .iter()
            .filter(|&&(cmd, _)| cmd == KCP_CMD_PUSH)
            .collect();
        assert_eq!(pushes.len(), 1);
        assert_eq!(pushes[0].1, 0);
    }

    #[test]
    fn rto_backoff_is_linear() {
        let mut k = Kcp::new(1, Sink::default());
        k.set_nodelay(false, 10, 2, false);
        k.update(0).unwrap();
        k.send(b"data").unwrap();
        k.update(10).unwrap();
        assert_eq!(k.snd_buf[0].rto, k.rx_rto);

        let t1 = k.snd_buf[0].resendts + 1;
        k.update(t1).unwrap();
        assert_eq!(k.snd_buf[0].xmit, 2);
        assert_eq!(k.snd_buf[0].rto, 2 * k.rx_rto, "linear +rx_rto");

        let t2 = k.snd_buf[0].resendts + 1;
        k.update(t2).unwrap();
        assert_eq!(k.snd_buf[0].xmit, 3);
        assert_eq!(k.snd_buf[0].rto, 3 * k.rx_rto, "still linear, not 4x");
    }

    #[test]
    fn ack_clocking_emits_without_update() {
        let mut k = fast3();
        k.update(0).unwrap();
        let threshold = k.mtu / KCP_OVERHEAD;

        let mut buf = Vec::new();
        for sn in 0..threshold as u32 {
            buf.extend_from_slice(&push(1, 32, 0, sn, 0, &[]));
        }
        k.input(&buf[..(threshold - 1) * KCP_OVERHEAD], true, false)
            .unwrap();
        assert!(k.output.0 .0.is_empty(), "below clocking bound");

        k.input(&buf[(threshold - 1) * KCP_OVERHEAD..], true, false)
            .unwrap();
        assert_eq!(k.output.0 .0.len(), 1);
        assert!(
            wire_cmds(&k).iter().all(|&(c, _)| c == KCP_CMD_ACK),
            "ACKONLY datagram carries only ACKs"
        );
    }

    #[test]
    fn ack_nodelay_emits_immediately() {
        let mut k = fast3();
        k.update(0).unwrap();
        k.input(&push(1, 32, 0, 0, 0, b"d"), true, true).unwrap();
        assert_eq!(wire_cmds(&k), vec![(KCP_CMD_ACK, 0)]);

        let mut k2 = fast3();
        k2.update(0).unwrap();
        k2.input(&push(1, 32, 0, 0, 0, b"d"), true, false).unwrap();
        assert!(k2.output.0 .0.is_empty());
        k2.update(50).unwrap();
        assert_eq!(wire_cmds(&k2), vec![(KCP_CMD_ACK, 0)]);
    }

    #[test]
    fn fec_input_ignores_wnd_and_rtt() {
        let mut k = fast3();
        k.update(0).unwrap();
        k.send(b"x").unwrap();
        k.update(10).unwrap();

        k.input(&ack(1, 1, 0, 0, 1), false, false).unwrap();
        assert_eq!(k.rmt_wnd, KCP_WND_RCV, "FEC packet must not shrink wnd");
        assert_eq!(k.rx_srtt, 0, "FEC packet must not sample RTT");

        k.input(&ack(1, 7, 0, 0, 1), true, false).unwrap();
        assert_eq!(k.rmt_wnd, 7);
        assert_ne!(k.rx_srtt, 0, "regular ACK samples RTT");
    }

    #[test]
    fn stale_acks_filtered_except_newest() {
        let mut k = fast3();
        k.update(0).unwrap();
        let mut buf = Vec::new();
        for sn in 0..3u32 {
            buf.extend_from_slice(&push(1, 32, 0, sn, 0, &[]));
        }
        k.input(&buf, true, false).unwrap();
        assert_eq!(k.rcv_nxt, 3);

        k.update(50).unwrap();
        assert_eq!(wire_cmds(&k), vec![(KCP_CMD_ACK, 2)]);
    }

    #[test]
    fn acked_segments_stay_until_una() {
        let mut k = fast3();
        k.update(0).unwrap();
        k.send(b"0").unwrap();
        k.send(b"1").unwrap();
        k.update(10).unwrap();
        assert_eq!(k.snd_buf.len(), 2);

        k.input(&ack(1, 32, 10, 0, 0), true, false).unwrap();
        assert_eq!(k.snd_buf.len(), 2);
        assert!(k.snd_buf[0].acked);
        assert_eq!(k.snd_una, 0);

        k.input(&ack(1, 32, 10, 1, 1), true, false).unwrap();
        assert_eq!(k.snd_buf.len(), 1);
        assert_eq!(k.snd_una, 1);
    }

    #[test]
    fn acked_segments_never_retransmit() {
        let mut k = fast3();
        k.update(0).unwrap();
        k.send(b"a").unwrap();
        k.send(b"b").unwrap();
        k.update(10).unwrap();
        let base = wire_cmds(&k).len();

        k.input(&ack(1, 32, 10, 0, 0), true, false).unwrap();

        let t = k.snd_buf[1].resendts + 1;
        k.update(t).unwrap();
        let after = wire_cmds(&k);
        let resends: Vec<u32> = after[base..]
            .iter()
            .filter(|&&(c, _)| c == KCP_CMD_PUSH)
            .map(|&(_, s)| s)
            .collect();
        assert_eq!(resends, vec![1], "only the unacked seg retransmits");
    }

    #[test]
    fn send_fragment_cap_and_empty() {
        let mut k = fast3();
        assert!(k.send(&[]).is_err());
        let mss = k.mss();
        assert_eq!(k.send(&vec![0u8; 255 * mss]).unwrap(), 255 * mss);
        assert!(k.send(&vec![0u8; 256 * mss]).is_err());

        k.set_wndsize(0, 1);
        assert_eq!(k.rcv_wnd, 1, "no 128 floor upstream");
        k.set_wndsize(0, 0);
        assert_eq!(k.rcv_wnd, 1, "zero keeps the previous value");
    }

    #[test]
    fn mtu_bound_matches_upstream() {
        let mut k = fast3();
        assert!(k.set_mtu(24).is_err());
        assert!(k.set_mtu(25).is_ok());
        assert_eq!(k.mss(), 1);
    }

    #[test]
    fn seq_numbers_wraparound() {
        let mut k = fast3();
        k.snd_nxt = u32::MAX - 1;
        k.snd_una = k.snd_nxt;
        k.rcv_nxt = k.snd_nxt;
        k.update(0).unwrap();

        k.send(b"a").unwrap();
        k.send(b"b").unwrap();
        k.update(10).unwrap();
        let wire = wire_cmds(&k);
        assert!(wire.contains(&(KCP_CMD_PUSH, u32::MAX - 1)));
        assert!(wire.contains(&(KCP_CMD_PUSH, u32::MAX)));

        k.input(&ack(1, 32, 10, u32::MAX, 0), true, false).unwrap();
        assert_eq!(k.snd_una, 0);
        assert!(k.snd_buf.is_empty());

        k.send(b"c").unwrap();
        k.update(20).unwrap();
        assert!(wire_cmds(&k).contains(&(KCP_CMD_PUSH, 0)));

        let mut buf = Vec::new();
        for sn in [u32::MAX - 1, u32::MAX, 0] {
            buf.extend_from_slice(&push(1, 32, 0, sn, 0, b"p"));
        }
        k.input(&buf, true, false).unwrap();
        assert_eq!(k.rcv_nxt, 1);

        let mut out = [0u8; 4];
        for _ in 0..3 {
            let n = k.recv(&mut out).unwrap();
            assert_eq!(&out[..n], b"p");
        }
    }

    #[test]
    fn window_probe_wask_wins() {
        let mut k = fast3();
        k.update(0).unwrap();
        k.send(b"x").unwrap();
        k.update(10).unwrap();

        k.input(&ack(1, 0, 10, 0, 1), true, false).unwrap();
        assert_eq!(k.rmt_wnd, 0);
        assert_eq!(k.probe_wait, KCP_PROBE_INIT);

        let t = k.ts_probe + 1;
        k.update(t).unwrap();
        assert!(wire_cmds(&k).iter().any(|&(c, _)| c == KCP_CMD_WASK));
        assert!(k.probe_wait > KCP_PROBE_INIT, "escalating backoff");

        k.input(&seg(1, KCP_CMD_WASK, 32, 0, 0, 0, &[]), true, false)
            .unwrap();
        let base = wire_cmds(&k).len();
        k.update(t + 20).unwrap();
        assert!(wire_cmds(&k)[base..]
            .iter()
            .any(|&(c, _)| c == KCP_CMD_WINS));

        k.input(&ack(1, 64, 0, 0, 0), true, false).unwrap();
        k.update(t + 40).unwrap();
        assert_eq!(k.probe_wait, 0);
    }

    #[test]
    fn fast_retransmit_rearms_after_rto() {
        let mut k = fast3();
        k.update(0).unwrap();
        k.send(b"a").unwrap();
        k.send(b"b").unwrap();
        k.update(10).unwrap();

        k.input(&ack(1, 32, 10, 1, 0), true, false).unwrap();
        k.input(&ack(1, 32, 10, 1, 0), true, false).unwrap();
        assert_eq!(k.snd_buf[0].fastack, 0xFFFFFFFF);
        let xmit_after_fast = k.snd_buf[0].xmit;

        let t = k.snd_buf[0].resendts + 1;
        k.update(t).unwrap();
        assert_eq!(k.snd_buf[0].fastack, 0, "RTO arm resets fastack");

        let base = wire_cmds(&k).len();
        for _ in 0..2 {
            k.input(&ack(1, 32, t, 1, 0), true, false).unwrap();
        }
        let after = wire_cmds(&k);
        assert!(
            after[base..].contains(&(KCP_CMD_PUSH, 0)),
            "fast retransmit must fire again after RTO reset"
        );
        assert!(k.snd_buf[0].xmit > xmit_after_fast);
    }

    #[test]
    fn nodelay_halves_rto_backoff() {
        let mut k = Kcp::new(1, Sink::default());
        k.set_nodelay(true, 10, 2, false);
        k.update(0).unwrap();
        k.send(b"data").unwrap();
        k.update(10).unwrap();
        assert_eq!(k.snd_buf[0].rto, k.rx_rto);

        let t1 = k.snd_buf[0].resendts + 1;
        k.update(t1).unwrap();
        assert_eq!(
            k.snd_buf[0].rto,
            k.rx_rto + k.rx_rto / 2,
            "nodelay backoff is +rx_rto/2"
        );
    }

    #[test]
    fn stream_mode_coalesces_sends() {
        let mut k = Kcp::new_stream(1, Sink::default());
        k.set_nodelay(true, 10, 2, true);
        k.update(0).unwrap();
        k.send(b"ab").unwrap();
        k.send(b"cd").unwrap();
        k.update(10).unwrap();

        let wire = wire_cmds(&k);
        let pushes = wire.iter().filter(|&&(c, _)| c == KCP_CMD_PUSH).count();
        assert_eq!(pushes, 1, "two sends merge into one segment");
    }

    #[test]
    fn rtt_estimator_tracks_upstream() {
        let mut k = fast3();
        k.update(0).unwrap();
        k.send(b"a").unwrap();
        k.send(b"b").unwrap();
        k.send(b"c").unwrap();
        k.update(10).unwrap();

        k.update(100).unwrap();
        k.input(&ack(1, 32, 10, 0, 1), true, false).unwrap();
        assert_eq!(k.rx_srtt, 90);
        assert_eq!(k.rx_rttval, 45);
        assert_eq!(k.rx_rto, 90 + cmp::max(10, 4 * 45));

        k.update(120).unwrap();
        k.input(&ack(1, 32, 10, 1, 2), true, false).unwrap();
        assert_eq!(k.rx_srtt, 92);
        assert_eq!(k.rx_rttval, 38);
        assert_eq!(k.rx_rto, 92 + cmp::max(10, 4 * 38));

        k.update(130).unwrap();
        k.input(&ack(1, 32, 100, 2, 3), true, false).unwrap();
        assert_eq!(k.rx_srtt, 84);
        assert_eq!(k.rx_rttval, 38);
        assert_eq!(k.rx_rto, 84 + cmp::max(10, 4 * 38));
    }

    #[test]
    fn rtt_estimator_minrto_floor() {
        let mut k = fast3();
        k.update(0).unwrap();
        k.send(b"a").unwrap();
        k.update(10).unwrap();
        k.update(11).unwrap();
        k.input(&ack(1, 32, 10, 0, 1), true, false).unwrap();
        assert_eq!(k.rx_rto, 30);
    }

    #[test]
    fn cwnd_reno_state_machine() {
        let mut k = Kcp::new(1, Sink::default());
        k.set_nodelay(true, 10, 2, false);
        let mss = k.mss as u32;

        k.update(0).unwrap();
        assert_eq!((k.cwnd, k.incr), (1, mss));

        for _ in 0..10 {
            k.send(b"payload").unwrap();
        }
        k.update(10).unwrap();
        assert_eq!(wire_cmds(&k), vec![(KCP_CMD_PUSH, 0)]);

        k.input(&ack(1, 32, 10, 0, 1), true, false).unwrap();
        assert_eq!((k.cwnd, k.incr), (2, 2 * mss));
        assert_eq!(
            wire_cmds(&k),
            vec![(KCP_CMD_PUSH, 0), (KCP_CMD_PUSH, 1), (KCP_CMD_PUSH, 2)]
        );

        k.input(&ack(1, 32, 10, 2, 3), true, false).unwrap();
        let incr = 2 * mss + mss * mss / (2 * mss) + mss / 16;
        assert_eq!(k.incr, incr);
        assert_eq!(k.cwnd, 2, "3*mss not yet accumulated");

        k.input(&ack(1, 32, 10, 4, 5), true, false).unwrap();
        let incr = incr + mss * mss / incr + mss / 16;
        assert_eq!(k.incr, incr);
        assert_eq!(k.cwnd, incr.div_ceil(mss), "AIMD restamp");
        assert_eq!(k.cwnd, 4);

        k.input(&ack(1, 32, 10, 6, 5), true, false).unwrap();
        k.input(&ack(1, 32, 10, 6, 5), true, false).unwrap();
        assert!(
            wire_cmds(&k)
                .iter()
                .any(|&(c, s)| c == KCP_CMD_PUSH && s == 5),
            "seg5 fast-retransmitted"
        );
        assert_eq!(k.ssthresh, cmp::max((9 - 5) / 2, 2));
        assert_eq!(k.cwnd, k.ssthresh + 2);
        assert_eq!(k.incr, k.cwnd * mss);

        let t1 = k.snd_buf[0].resendts + 1;
        k.update(t1).unwrap();
        assert_eq!((k.cwnd, k.incr), (1, mss));
        assert_eq!(k.ssthresh, cmp::max(4 / 2, 2));
    }

    #[test]
    fn emitted_headers_carry_echoed_ts_and_live_wnd_una() {
        let mut k = fast3();
        k.update(0).unwrap();
        k.input(&push(1, 32, 1234, 0, 0, b"hi"), true, false)
            .unwrap();
        k.update(10).unwrap();

        let mut cur = Cursor::new(&k.output.0 .0[0][..]);
        assert_eq!(cur.get_u32_le(), 1);
        assert_eq!(cur.get_u8(), KCP_CMD_ACK);
        let _frg = cur.get_u8();
        assert_eq!(cur.get_u16_le(), 31, "wnd = wnd_unused = 32 - 1");
        assert_eq!(cur.get_u32_le(), 1234, "ACK echoes the PUSH ts");
        let _sn = cur.get_u32_le();
        assert_eq!(cur.get_u32_le(), 1, "una = rcv_nxt after sn=0");

        k.send(b"x").unwrap();
        k.update(20).unwrap();
        let t1 = k.snd_buf[0].resendts + 1;
        k.update(t1).unwrap();
        let last = k.output.0 .0.last().unwrap();
        let mut cur = Cursor::new(&last[..]);
        let _conv = cur.get_u32_le();
        assert_eq!(cur.get_u8(), KCP_CMD_PUSH);
        let _frg = cur.get_u8();
        assert_eq!(cur.get_u16_le(), 31);
        assert_eq!(cur.get_u32_le(), t1, "retransmit stamps fresh ts");
        let _sn = cur.get_u32_le();
        assert_eq!(cur.get_u32_le(), 1, "una still rcv_nxt");
    }

    #[test]
    fn parse_data_bounds_dedup_and_reorders() {
        let mut k = fast3();
        k.update(0).unwrap();
        k.input(&push(1, 32, 0, 32, 0, b"far"), true, false)
            .unwrap();
        assert!(k.rcv_buf.is_empty());
        assert!(k.acklist.is_empty(), "out-of-window gets no ACK");

        for (sn, p) in [(2u32, &b"c"[..]), (1, &b"b"[..]), (0, &b"a"[..])] {
            k.input(&push(1, 32, 0, sn, 0, p), true, false).unwrap();
        }
        k.input(&push(1, 32, 0, 1, 0, b"b"), true, false).unwrap();

        let mut buf = [0u8; 8];
        for &expected in b"abc" {
            assert_eq!(k.recv(&mut buf).unwrap(), 1);
            assert_eq!(buf[0], expected);
        }
        assert_eq!(k.rcv_nxt, 3);
    }

    #[test]
    fn early_retransmit_waits_for_empty_queue() {
        let mut k = Kcp::new(1, Sink::default());
        k.set_nodelay(true, 10, 0, true);
        k.update(0).unwrap();
        k.send(b"a").unwrap();
        k.send(b"b").unwrap();
        k.update(10).unwrap();
        k.send(b"c").unwrap();

        k.input(&ack(1, 32, 10, 1, 0), true, false).unwrap();
        let pushes: Vec<u32> = wire_cmds(&k)
            .iter()
            .filter(|&&(c, _)| c == KCP_CMD_PUSH)
            .map(|&(_, s)| s)
            .collect();
        assert_eq!(pushes, vec![0, 1, 2]);

        k.input(&ack(1, 32, 10, 1, 0), true, false).unwrap();
        let pushes: Vec<u32> = wire_cmds(&k)
            .iter()
            .filter(|&&(c, _)| c == KCP_CMD_PUSH)
            .map(|&(_, s)| s)
            .collect();
        assert_eq!(pushes, vec![0, 1, 2, 0]);
    }

    #[test]
    fn check_ignores_acked_and_unsent_segments() {
        let mut k = fast3();
        k.update(0).unwrap();
        k.send(b"a").unwrap();
        k.update(10).unwrap();
        k.input(&ack(1, 32, 10, 0, 0), true, false).unwrap();
        k.snd_buf[0].resendts = 5;
        assert_eq!(k.check(15), 5, "acked seg must not report due-now");

        k.snd_buf[0].acked = false;
        k.snd_buf[0].xmit = 0;
        k.snd_buf[0].resendts = 0;
        assert_eq!(k.check(15), 5, "xmit==0 seg defers to tm_flush");
    }

    #[test]
    fn stream_mode_ignores_nonzero_frg_push_segments() {
        let mut k = Kcp::new_stream(1, Vec::new());
        k.update(0).unwrap();
        let mut forged = Vec::new();
        forged.put_u32_le(1);
        forged.put_u8(KCP_CMD_PUSH);
        forged.put_u8(255); // forged non-zero frg
        forged.put_u16_le(32);
        forged.put_u32_le(10);
        forged.put_u32_le(0);
        forged.put_u32_le(0);
        forged.put_u32_le(4);
        forged.extend_from_slice(b"evil");
        k.input(&forged, true, false).unwrap();
        assert!(
            k.peeksize().is_err(),
            "forged frg=255 must not enter rcv_queue"
        );

        let mut valid = Vec::new();
        valid.put_u32_le(1);
        valid.put_u8(KCP_CMD_PUSH);
        valid.put_u8(0);
        valid.put_u16_le(32);
        valid.put_u32_le(10);
        valid.put_u32_le(0);
        valid.put_u32_le(0);
        valid.put_u32_le(4);
        valid.extend_from_slice(b"good");
        k.input(&valid, true, false).unwrap();
        let mut out = [0u8; 4];
        assert_eq!(k.recv(&mut out).unwrap(), 4);
        assert_eq!(&out, b"good");
    }
}
