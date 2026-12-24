use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use meow_common::atomic::{AtomicU, Uint};
use meow_common::error::{MeowError, Result};
use meow_common::ProxyPacketConn;
use meow_transport::kcptun::{comp_stream, KcpConfig, KcpStream};
use meow_transport::Stream;
use parking_lot::Mutex;
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};
use tracing::{debug, warn};

use crate::dialer::TcpDialer;
use crate::mux::smux;
use crate::plugin_util::{parse_bool, parse_bool_strict, sip003_opts};
use crate::uot::{encode_uot_addr, read_uot_addr, read_uot_payload};

/// Magic SS destination for legacy UDP-over-TCP datagram pipes (`addr || u16be len || payload`).
pub(crate) const UOT_MAGIC_HOST: &str = "sp.udp-over-tcp.arpa";
pub(crate) const UOT_MAGIC_PORT: u16 = 0;

const MAX_SESSION_ATTEMPTS: usize = 3;

/// smux default silence window; kept fixed unless `keepalive` scales past it.
const SMUX_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(30);

fn num<T>(v: &str, what: &str) -> Result<T>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    v.parse::<T>()
        .map_err(|e| MeowError::Config(format!("kcptun: bad {what} '{v}': {e}")))
}

pub(crate) fn parse_opts(opts: &str) -> Result<KcpConfig> {
    // Start blank so `mode=manual` receives zero-state defaults instead of `fast` preset leftovers.
    let mut cfg = KcpConfig::blank();
    for (k, v) in sip003_opts(opts) {
        match k.as_str() {
            "key" => cfg.key = v,
            "crypt" => cfg.crypt = v.to_ascii_lowercase(),
            "mode" => cfg.mode = v.to_ascii_lowercase(),
            "conn" => cfg.conn = num(&v, "conn")?,
            "autoexpire" => cfg.auto_expire = num(&v, "autoexpire")?,
            "scavengettl" => cfg.scavenge_ttl = num(&v, "scavengettl")?,
            "mtu" => cfg.mtu = num(&v, "mtu")?,
            "ratelimit" => cfg.rate_limit = num(&v, "ratelimit")?,
            "sndwnd" => cfg.snd_wnd = num(&v, "sndwnd")?,
            "rcvwnd" => {
                let rcv_wnd: u32 = num(&v, "rcvwnd")?;
                if rcv_wnd > u16::MAX as u32 {
                    return Err(MeowError::Config(format!(
                        "kcptun: rcvwnd {rcv_wnd} exceeds KCP's 16-bit wire window (max {})",
                        u16::MAX
                    )));
                }
                cfg.rcv_wnd = rcv_wnd;
            }
            "datashard" => cfg.data_shard = num(&v, "datashard")?,
            "parityshard" => cfg.parity_shard = num(&v, "parityshard")?,
            "dscp" => {
                let dscp: u32 = num(&v, "dscp")?;
                if dscp > u8::MAX as u32 {
                    return Err(MeowError::Config(format!(
                        "kcptun: dscp {dscp} exceeds the TOS byte"
                    )));
                }
                cfg.dscp = dscp;
            }
            // Strict: toggling compression silently breaks wire framing.
            "nocomp" => cfg.no_comp = parse_bool_strict(&v, "kcptun", "nocomp")?,
            "acknodelay" => cfg.ack_nodelay = parse_bool(&v, "kcptun", "acknodelay"),
            "nodelay" => cfg.nodelay = num(&v, "nodelay")?,
            "interval" => cfg.interval = num(&v, "interval")?,
            "resend" => cfg.resend = num(&v, "resend")?,
            "nc" => cfg.nc = num(&v, "nc")?,
            "sockbuf" => cfg.sock_buf = num(&v, "sockbuf")?,
            "smuxver" => cfg.smux_ver = num(&v, "smuxver")?,
            "smuxbuf" => cfg.smux_buf = num(&v, "smuxbuf")?,
            "framesize" => cfg.frame_size = num(&v, "framesize")?,
            "streambuf" => cfg.stream_buf = num(&v, "streambuf")?,
            "keepalive" => cfg.keep_alive = num(&v, "keepalive")?,
            other => warn!("kcptun: ignoring unknown option '{other}'"),
        }
    }
    // Apply presets after parsing so non-manual modes override explicit KCP knobs.
    cfg.fill_defaults();

    match cfg.mode.as_str() {
        "normal" | "fast" | "fast2" | "fast3" | "manual" => {}
        other => warn!("kcptun: unrecognized mode '{other}' — KCP knobs stay as configured"),
    }
    match cfg.crypt.as_str() {
        "aes" | "aes-256" | "aes-128" | "aes-192" | "aes-128-gcm" | "salsa20" | "none" | "null"
        | "xor" | "tea" | "xtea" | "blowfish" | "twofish" | "cast5" | "3des" | "sm4" => {}
        other => warn!("kcptun: unrecognized crypt '{other}' maps to aes-256 (upstream default)"),
    }

    if cfg.smux_ver != 1 {
        return Err(MeowError::Config(format!(
            "kcptun: smuxver={} is not supported (this build speaks smux v1 only)",
            cfg.smux_ver
        )));
    }
    if cfg.crypt == "sm4" {
        return Err(MeowError::Config(
            "kcptun: crypt=sm4 is not supported by this build".into(),
        ));
    }
    if (cfg.smux_buf as usize) < u16::MAX as usize {
        return Err(MeowError::Config(format!(
            "kcptun: smuxbuf {} is below one max smux frame ({} bytes)",
            cfg.smux_buf,
            u16::MAX
        )));
    }
    if cfg.data_shard.saturating_add(cfg.parity_shard) > 256 {
        warn!(
            "kcptun: datashard={} + parityshard={} exceeds the Reed-Solomon \
             256-shard limit; parity is disabled on encode and the decoder \
             falls back to pass-through",
            cfg.data_shard, cfg.parity_shard
        );
    }
    Ok(cfg)
}

struct Pooled {
    session: Arc<smux::Session>,
    /// Stops new stream assignment only; active streams run to completion.
    expire_at: Option<Instant>,
}

pub(crate) struct KcptunClient {
    cfg: KcpConfig,
    server: String,
    port: u16,
    dialer: Arc<dyn TcpDialer>,
    pool: Mutex<Vec<Pooled>>,
    /// Serializes refill dials to prevent concurrent cold-start stampedes.
    dial_lock: tokio::sync::Mutex<()>,
    rr: AtomicUsize,
    /// Bumped by `reset` to discard in-flight dials that straddle a reset (equality-only; wrap is safe).
    generation: AtomicU,
}

impl KcptunClient {
    pub(crate) fn new(cfg: KcpConfig, server: &str, port: u16, dialer: Arc<dyn TcpDialer>) -> Self {
        Self {
            cfg,
            server: server.to_string(),
            port,
            dialer,
            pool: Mutex::new(Vec::new()),
            dial_lock: tokio::sync::Mutex::new(()),
            rr: AtomicUsize::new(0),
            generation: AtomicU::new(0),
        }
    }

    /// Closes all pooled sessions (e.g. on interface binding change) and bumps `generation` so stale dials are discarded.
    pub(crate) fn reset(&self) -> usize {
        let mut pool = self.pool.lock();
        self.generation.fetch_add(1, Ordering::SeqCst);
        for pooled in pool.iter() {
            pooled.session.close();
        }
        let closed = pool.len();
        pool.clear();
        closed
    }

    fn generation(&self) -> Uint {
        self.generation.load(Ordering::SeqCst)
    }

    /// Picks a pooled session (or dials one) and opens a smux stream, retrying dead sessions up to `MAX_SESSION_ATTEMPTS`.
    pub(crate) async fn open_stream(&self) -> Result<Box<dyn Stream>> {
        for _ in 0..MAX_SESSION_ATTEMPTS {
            let session = self.pick().await?;
            match session.open_stream().await {
                Ok(stream) => return Ok(Box::new(stream)),
                Err(e) if session.is_dead() => {
                    self.evict(&session);
                    debug!("kcptun: pooled session died ({e}); redialing");
                }
                Err(e) => {
                    return Err(MeowError::io_with("kcptun: smux open_stream", e));
                }
            }
        }
        Err(MeowError::Proxy(
            "kcptun: pooled sessions keep dying; giving up".into(),
        ))
    }

    fn evict(&self, session: &Arc<smux::Session>) {
        self.pool
            .lock()
            .retain(|p| !Arc::ptr_eq(&p.session, session));
    }

    async fn pick(&self) -> Result<Arc<smux::Session>> {
        let target_conns = (self.cfg.conn as usize).max(1);
        let _dial_guard = {
            let mut pool = self.pool.lock();
            pool.retain(Self::usable);
            if pool.len() >= target_conns {
                let i = self.rr.fetch_add(1, Ordering::Relaxed) % pool.len();
                return Ok(Arc::clone(&pool[i].session));
            }
            if pool.is_empty() {
                None
            } else {
                match self.dial_lock.try_lock() {
                    Ok(guard) => Some(guard),
                    Err(_) => {
                        let i = self.rr.fetch_add(1, Ordering::Relaxed) % pool.len();
                        return Ok(Arc::clone(&pool[i].session));
                    }
                }
            }
        };
        let _dial_guard = match _dial_guard {
            Some(g) => g,
            None => self.dial_lock.lock().await,
        };
        // Retry once if `reset` bumps `generation` mid-dial.
        for _ in 0..2 {
            let generation = {
                let mut pool = self.pool.lock();
                pool.retain(Self::usable);
                if pool.len() >= target_conns {
                    let i = self.rr.fetch_add(1, Ordering::Relaxed) % pool.len();
                    return Ok(Arc::clone(&pool[i].session));
                }
                // Sample under `pool` lock, matching `reset`.
                self.generation()
            };

            let session = match self.dial().await {
                Ok(s) => s,
                Err(e) => {
                    let mut pool = self.pool.lock();
                    pool.retain(Self::usable);
                    if !pool.is_empty() {
                        let i = self.rr.fetch_add(1, Ordering::Relaxed) % pool.len();
                        return Ok(Arc::clone(&pool[i].session));
                    }
                    return Err(e);
                }
            };
            let expire_at = (self.cfg.auto_expire > 0)
                .then(|| {
                    Instant::now().checked_add(Duration::from_secs(self.cfg.auto_expire as u64))
                })
                .flatten();
            let mut pool = self.pool.lock();
            if self.generation() != generation {
                session.close();
                continue;
            }
            pool.retain(Self::usable);
            if pool.len() < target_conns {
                pool.push(Pooled {
                    session: Arc::clone(&session),
                    expire_at,
                });
            }
            return Ok(session);
        }
        Err(MeowError::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionAborted,
            "kcptun: session pool reset during setup",
        )))
    }

    /// Live and unexpired; `scavengettl` linger is unnecessary since active streams hold `Arc<smux::Session>`.
    fn usable(p: &Pooled) -> bool {
        !p.session.is_dead() && p.expire_at.is_none_or(|t| Instant::now() < t)
    }

    async fn dial(&self) -> Result<Arc<smux::Session>> {
        // When behind a `dialer-proxy` with a hostname target, delegate name resolution to the front proxy.
        if self.dialer.is_proxy() && self.server.parse::<IpAddr>().is_err() {
            let target = crate::dialer::UdpTarget::named(&self.server, self.port);
            let res = crate::dialer::dial_udp_with_name_fallback(
                self.dialer.as_ref(),
                target,
                false,
                false,
                "kcptun udp",
                || async { self.resolve().await },
            )
            .await;
            let (conn, bound, _) = match res {
                Ok(v) => v,
                Err(crate::dialer::UdpNameFallbackError::Resolve(e)) => return Err(e),
                Err(crate::dialer::UdpNameFallbackError::NoCandidates) => {
                    return Err(MeowError::Proxy("kcptun: no server address".into()));
                }
                Err(crate::dialer::UdpNameFallbackError::Dial { target, error }) => {
                    if error.kind() == std::io::ErrorKind::Unsupported {
                        return Err(MeowError::NotSupported(format!(
                            "kcptun: udp endpoint for {target}: {error}"
                        )));
                    }
                    return Err(MeowError::io_with(
                        &format!("kcptun: udp endpoint for {target}"),
                        error,
                    ));
                }
            };
            let socket: Box<dyn meow_transport::kcptun::SocketIo> =
                Box::new(crate::dialer::PacketConnSocket::new_source_filtered(
                    conn,
                    bound.write_dst(),
                    bound,
                ));
            return self.start_session(socket);
        }

        let candidates = self.resolve().await?;
        let mut last_err: Option<MeowError> = None;
        for remote in candidates {
            let socket = match self.dialer.dial_udp_endpoint(remote).await {
                Ok(s) => s,
                Err(e) => {
                    // Front-proxy refusal applies to all candidates; propagate NotSupported so the node isn't marked dead.
                    if e.kind() == std::io::ErrorKind::Unsupported {
                        return Err(MeowError::NotSupported(format!(
                            "kcptun: udp endpoint for {remote}: {e}"
                        )));
                    }
                    last_err = MeowError::prefer_errno(
                        last_err,
                        MeowError::io_with(&format!("kcptun: udp endpoint for {remote}"), e),
                    );
                    continue;
                }
            };
            match self.start_session(socket) {
                Ok(session) => return Ok(session),
                Err(e) => {
                    last_err = MeowError::prefer_errno(last_err, e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| MeowError::Proxy("kcptun: no server address".into())))
    }

    async fn resolve(&self) -> Result<Vec<SocketAddr>> {
        if let Ok(ip) = self.server.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, self.port)]);
        }
        meow_common::resolve_host_all(&self.server, self.port)
            .await
            .map_err(|e| {
                MeowError::io_with(&format!("kcptun: resolve {}:{}", self.server, self.port), e)
            })
    }

    fn start_session(
        &self,
        socket: Box<dyn meow_transport::kcptun::SocketIo>,
    ) -> Result<Arc<smux::Session>> {
        let conv = rand::random::<u32>();
        let kcp = KcpStream::connect(socket, conv, &self.cfg)
            .map_err(|e| MeowError::io_with("kcptun: kcp connect", e))?;
        let io: Box<dyn Stream> = if self.cfg.no_comp {
            Box::new(kcp)
        } else {
            Box::new(comp_stream(kcp))
        };
        let keepalive = Duration::from_secs(self.cfg.keep_alive as u64);
        // Scale timeout above `keepalive` so intervals >= 30s do not time out before the first NOP.
        let keepalive_timeout = if self.cfg.keep_alive > 0 {
            SMUX_KEEPALIVE_TIMEOUT.max(Duration::from_secs(
                (self.cfg.keep_alive as u64).saturating_mul(3),
            ))
        } else {
            SMUX_KEEPALIVE_TIMEOUT
        };
        let smux_buf = (self.cfg.smux_buf as usize)
            .clamp(u16::MAX as usize, tokio::sync::Semaphore::MAX_PERMITS);
        smux::Session::client_kcptun(
            io,
            self.cfg.stream_buf as usize,
            keepalive,
            keepalive_timeout,
            self.cfg.frame_size as usize,
            smux_buf,
        )
        .map(Arc::new)
        .map_err(|e| MeowError::io_with("kcptun: smux session", e))
    }
}

/// Legacy UDP-over-TCP `ProxyPacketConn` (`ATYP | Addr | Port | u16be Len | Payload`); split mutexes prevent blocked reads from stalling writes.
pub(crate) struct UotPacketConn {
    reader: tokio::sync::Mutex<ReadHalf<Box<dyn Stream>>>,
    writer: tokio::sync::Mutex<WriteHalf<Box<dyn Stream>>>,
    /// Poisoned on cancelled partial frame I/O so later ops fail fast instead of reading misaligned frames.
    poisoned: std::sync::atomic::AtomicBool,
}

impl UotPacketConn {
    pub(crate) fn new(stream: Box<dyn Stream>) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: tokio::sync::Mutex::new(reader),
            writer: tokio::sync::Mutex::new(writer),
            poisoned: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

#[async_trait]
impl ProxyPacketConn for UotPacketConn {
    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        crate::check_not_desynced(&self.poisoned)?;
        let mut reader = self.reader.lock().await;
        // Re-check post-lock in case an earlier parked reader poisoned the stream.
        crate::check_not_desynced(&self.poisoned)?;
        let mut guard = crate::PoisonOnIncomplete::new(&self.poisoned);
        let addr = read_uot_addr(&mut *reader).await?;
        let n = read_uot_payload(&mut *reader, buf).await?;
        guard.complete = true;
        Ok((n, addr))
    }

    async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> Result<usize> {
        crate::check_not_desynced(&self.poisoned)?;
        if buf.len() > u16::MAX as usize {
            return Err(MeowError::Proxy(format!(
                "kcptun uot: datagram too large ({})",
                buf.len()
            )));
        }
        let mut frame = Vec::with_capacity(buf.len() + 24);
        encode_uot_addr(&mut frame, addr);
        frame.extend_from_slice(&(buf.len() as u16).to_be_bytes());
        frame.extend_from_slice(buf);
        let mut writer = self.writer.lock().await;
        crate::check_not_desynced(&self.poisoned)?;
        let mut guard = crate::PoisonOnIncomplete::new(&self.poisoned);
        writer.write_all(&frame).await.map_err(MeowError::Io)?;
        // `write_all` buffers the full frame in smux's channel; a cancelled flush cannot tear framing.
        guard.complete = true;
        writer.flush().await.map_err(MeowError::Io)?;
        Ok(buf.len())
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
    }

    fn close(&self) -> Result<()> {
        // No UoT close handshake; dropping the split stream queues a smux FIN.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_upstream() {
        let cfg = parse_opts("").unwrap();
        assert_eq!(cfg.key, "it's a secrect");
        assert_eq!(cfg.crypt, "aes");
        assert_eq!(cfg.mode, "fast");
        assert_eq!(cfg.conn, 1);
        assert_eq!(cfg.scavenge_ttl, 600);
        assert_eq!(cfg.mtu, 1350);
        assert_eq!(cfg.snd_wnd, 128);
        assert_eq!(cfg.rcv_wnd, 512);
        assert_eq!(cfg.data_shard, 10);
        assert_eq!(cfg.parity_shard, 3);
        assert_eq!(cfg.sock_buf, 4194304);
        assert_eq!(cfg.smux_ver, 1);
        assert_eq!(cfg.smux_buf, 4194304);
        assert_eq!(cfg.frame_size, 8192);
        assert_eq!(cfg.stream_buf, 2097152);
        assert_eq!(cfg.keep_alive, 10);
        assert_eq!(
            (cfg.nodelay, cfg.interval, cfg.resend, cfg.nc),
            (0, 30, 2, 1)
        );
    }

    #[test]
    fn manual_mode_keeps_knobs() {
        let cfg = parse_opts("mode=manual;nodelay=1;interval=20;resend=5;nc=0").unwrap();
        assert_eq!(
            (cfg.nodelay, cfg.interval, cfg.resend, cfg.nc),
            (1, 20, 5, 0)
        );
        let cfg = parse_opts("mode=manual;interval=7").unwrap();
        assert_eq!(cfg.interval, 10);
        let cfg = parse_opts("mode=manual;interval=9999").unwrap();
        assert_eq!(cfg.interval, 5000);
        let cfg = parse_opts("nodelay=1;interval=7;mode=fast3").unwrap();
        assert_eq!(
            (cfg.nodelay, cfg.interval, cfg.resend, cfg.nc),
            (1, 10, 2, 1)
        );
        let cfg = parse_opts("mode=manual").unwrap();
        assert_eq!(
            (cfg.nodelay, cfg.interval, cfg.resend, cfg.nc),
            (0, 50, 0, 0)
        );
    }

    #[test]
    fn rejects_bad_numbers_and_smuxver() {
        assert!(parse_opts("conn=notanumber").is_err());
        assert!(parse_opts("conn=99999").is_err());
        assert!(parse_opts("smuxver=2").is_err());
        assert!(parse_opts("dscp=256").is_err());
        assert!(parse_opts("crypt=sm4").is_err());
        assert!(parse_opts(&format!("datashard={};parityshard=1", usize::MAX)).is_ok());
        assert!(parse_opts("rcvwnd=65536").is_err());
        assert!(parse_opts("smuxbuf=1024").is_err());
    }

    #[test]
    fn bools_and_unknowns() {
        let cfg = parse_opts("nocomp=true;bogus=1").unwrap();
        assert!(cfg.no_comp);
        let cfg = parse_opts("nocomp=yes").unwrap();
        assert!(cfg.no_comp);
    }

    use meow_transport::kcptun::SocketIo;
    use std::io;
    use std::task::{Context, Poll};
    use tokio::io::ReadBuf;

    struct SilentSocket;
    impl SocketIo for SilentSocket {
        fn poll_send(&mut self, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_recv(&mut self, _: &mut Context<'_>, _: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    struct FailSocket;
    impl SocketIo for FailSocket {
        fn poll_send(&mut self, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_recv(&mut self, _: &mut Context<'_>, _: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::other("fail")))
        }
    }

    struct SilentDialer;
    #[async_trait]
    impl TcpDialer for SilentDialer {
        async fn dial(&self, _: &str, _: u16, _: bool) -> io::Result<Box<dyn Stream>> {
            Err(io::Error::other("unused in pool tests"))
        }
        async fn dial_udp_endpoint(&self, _: SocketAddr) -> io::Result<Box<dyn SocketIo>> {
            Ok(Box::new(SilentSocket))
        }
    }

    struct FailOnceDialer(AtomicUsize);
    #[async_trait]
    impl TcpDialer for FailOnceDialer {
        async fn dial(&self, _: &str, _: u16, _: bool) -> io::Result<Box<dyn Stream>> {
            Err(io::Error::other("unused in pool tests"))
        }
        async fn dial_udp_endpoint(&self, _: SocketAddr) -> io::Result<Box<dyn SocketIo>> {
            if self.0.fetch_add(1, Ordering::Relaxed) == 0 {
                Ok(Box::new(FailSocket))
            } else {
                Ok(Box::new(SilentSocket))
            }
        }
    }

    fn client(opts: &str, dialer: Arc<dyn TcpDialer>) -> KcptunClient {
        KcptunClient::new(parse_opts(opts).unwrap(), "127.0.0.1", 8388, dialer)
    }

    #[tokio::test]
    async fn pool_grows_to_conn_then_round_robins() {
        let c = client("conn=2;nocomp=true", Arc::new(SilentDialer));
        let a = c.pick().await.unwrap();
        let b = c.pick().await.unwrap();
        assert!(!Arc::ptr_eq(&a, &b));
        assert!(Arc::ptr_eq(&c.pick().await.unwrap(), &a));
        assert!(Arc::ptr_eq(&c.pick().await.unwrap(), &b));
    }

    #[tokio::test]
    async fn dead_session_is_evicted_and_redialed() {
        let c = client(
            "conn=1;nocomp=true",
            Arc::new(FailOnceDialer(AtomicUsize::new(0))),
        );
        let dead = c.pick().await.unwrap();
        for _ in 0..50 {
            if dead.is_dead() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(dead.is_dead());
        let live = c.pick().await.unwrap();
        assert!(!Arc::ptr_eq(&dead, &live));
        assert!(!live.is_dead());
        assert_eq!(c.pool.lock().len(), 1);
    }

    #[tokio::test]
    async fn autoexpire_rotates_session() {
        let c = client("conn=1;nocomp=true;autoexpire=1", Arc::new(SilentDialer));
        let first = c.pick().await.unwrap();
        assert!(Arc::ptr_eq(&c.pick().await.unwrap(), &first));
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let second = c.pick().await.unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
    }

    struct DropFlagSocket(Arc<std::sync::atomic::AtomicBool>);
    impl SocketIo for DropFlagSocket {
        fn poll_send(&mut self, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_recv(&mut self, _: &mut Context<'_>, _: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }
    impl Drop for DropFlagSocket {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    struct GatedDialer {
        gate: tokio::sync::Notify,
        dropped: Mutex<Vec<Arc<std::sync::atomic::AtomicBool>>>,
    }
    #[async_trait]
    impl TcpDialer for GatedDialer {
        async fn dial(&self, _: &str, _: u16, _: bool) -> io::Result<Box<dyn Stream>> {
            Err(io::Error::other("unused in pool tests"))
        }
        async fn dial_udp_endpoint(&self, _: SocketAddr) -> io::Result<Box<dyn SocketIo>> {
            let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let first = {
                let mut dropped = self.dropped.lock();
                dropped.push(Arc::clone(&flag));
                dropped.len() == 1
            };
            if first {
                self.gate.notified().await;
            }
            Ok(Box::new(DropFlagSocket(flag)))
        }
    }

    async fn wait_until(what: &str, cond: impl Fn() -> bool) {
        for _ in 0..200 {
            if cond() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("timed out waiting for {what}");
    }

    #[tokio::test]
    async fn reset_closes_pooled_sessions_and_redials() {
        let c = client("conn=2;nocomp=true", Arc::new(SilentDialer));
        let a = c.pick().await.unwrap();
        let b = c.pick().await.unwrap();
        assert_eq!(c.reset(), 2);
        assert!(a.is_dead() && b.is_dead(), "pooled sessions are closed");
        assert!(c.pool.lock().is_empty());
        let fresh = c.pick().await.unwrap();
        assert!(!fresh.is_dead());
        assert!(!Arc::ptr_eq(&fresh, &a) && !Arc::ptr_eq(&fresh, &b));
        assert_eq!(c.pool.lock().len(), 1);
        assert_eq!(c.reset(), 1);
    }

    #[tokio::test]
    async fn reset_discards_a_session_dialled_across_it() {
        let dialer = Arc::new(GatedDialer {
            gate: tokio::sync::Notify::new(),
            dropped: Mutex::new(Vec::new()),
        });
        let c = Arc::new(client(
            "conn=1;nocomp=true",
            Arc::clone(&dialer) as Arc<dyn TcpDialer>,
        ));
        let pick = tokio::spawn({
            let c = Arc::clone(&c);
            async move { c.pick().await }
        });
        wait_until("the first dial", || dialer.dropped.lock().len() == 1).await;
        assert_eq!(c.reset(), 0, "nothing pooled yet");
        dialer.gate.notify_one();
        let session = pick.await.unwrap().unwrap();
        assert!(!session.is_dead());
        let flags = dialer.dropped.lock().clone();
        assert_eq!(flags.len(), 2, "the straddling dial is redialled");
        wait_until("the stale session's teardown", || {
            flags[0].load(Ordering::SeqCst)
        })
        .await;
        assert!(!flags[1].load(Ordering::SeqCst));
        assert_eq!(c.pool.lock().len(), 1);
    }
}
