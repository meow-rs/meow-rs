//! `MasqueAdapter` — the [`ProxyAdapter`] face of the Cloudflare WARP
//! MASQUE outbound (#1043, phase 2).
//!
//! Thin by the WG adapter's design: it resolves dial targets, owns the
//! one lazy session actor ([`super::driver`]) per generation, enforces
//! the spec §4 redial policy (typed failure cache: network-class
//! establishment failures back off, deterministic rejections are
//! terminal until reset), and relays dial/bind over the actor mailbox.
//! All QUIC/H3/smoltcp state lives inside the driver task.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant as StdInstant};

use meow_common::{
    AdapterType, HostResolver, MeowError, Metadata, Network, ProxyAdapter, ProxyConn, ProxyHealth,
    ProxyPacketConn, Result,
};
use tokio::sync::{mpsc, oneshot};

use crate::dialer::{PacketConnSocket, TcpDialer, UdpTarget};

use super::config::{MasqueConfig, TCP_SOCKET_BUF};
use super::driver::{self, ExitClass, ExitVerdict, MasqueMsg, MasqueSocket};

/// Outer dial deadline — the WG adapter's shape: the driver answers a
/// `DialTcp` well inside this (Established, refusal, or its own
/// in-driver deadlines), so a timeout here means "the actor is gone or
/// stuffed".
const DIAL_TIMEOUT: Duration = Duration::from_secs(30);

/// Spec §4 redial policy: network-class establishment failures (path
/// loss, timeout, 429, 5xx) back off at least one second; dials landing
/// inside the window get the cached error without a new connection
/// attempt.
const RETRY_BACKOFF: Duration = Duration::from_secs(1);

/// A live session: the mailbox, the task handle and the exit verdict
/// the driver publishes on its way out. Never awaited — dropping the
/// handle detaches (a `JoinHandle` drop is not an abort), the WG
/// adapter's reaping semantics.
struct SessionHandle {
    tx: mpsc::Sender<MasqueMsg>,
    task: Option<tokio::task::JoinHandle<()>>,
    verdict: ExitVerdict,
    /// The generation this session was spawned under — failure records
    /// and install races check it so an old generation never overwrites
    /// a newer one's state (spec §4 reset semantics).
    gen: u64,
}

impl SessionHandle {
    /// Death is either task completion or a published exit verdict —
    /// the driver marks its verdict before tearing down, so a session
    /// still winding down already reports dead. Without the verdict
    /// half, a dial landing in the teardown window would queue into a
    /// mailbox whose receiver is mid-drop and wait out the full outer
    /// dial deadline.
    fn is_dead(&self) -> bool {
        self.task
            .as_ref()
            .is_some_and(tokio::task::JoinHandle::is_finished)
            || self.verdict.class() != ExitClass::Running
    }
}

impl Drop for SessionHandle {
    fn drop(&mut self) {
        // Sender close is the guaranteed terminator — the driver exits
        // on `Disconnected`/`is_closed` even when this `try_send` drops
        // `Shutdown` against a full mailbox. That is the spec §4
        // "shutdown must not depend on command-queue free slots" rule:
        // the close, not the message, carries the cancellation.
        let _ = self.tx.try_send(MasqueMsg::Shutdown);
        drop(self.task.take());
    }
}

/// One establishment attempt's outcome — Ready publish, typed
/// terminal verdict, budget exhaustion (network-class) or a reset
/// moving the generation underneath the attempt.
enum AttemptOutcome {
    Ready,
    Terminal(ExitClass),
    TimedOut,
    Reset,
}

/// The typed failure cache (spec §4): one per generation. `until` is
/// the backoff window for network-class establishment failures;
/// `None` marks a deterministic rejection — pin mismatch, auth-class
/// refusal, capability incompatibility — cached until `reset_sessions`
/// or config replacement.
struct CachedFailure {
    gen: u64,
    until: Option<StdInstant>,
    message: String,
}

/// The Cloudflare WARP MASQUE outbound. Constructed per proxy entry by
/// the config parser; boxed as `Arc<dyn ProxyAdapter>` from there.
pub struct MasqueAdapter {
    config: MasqueConfig,
    /// `server:port` display form for `addr()`.
    addr: String,
    resolver: Option<Arc<dyn HostResolver>>,
    /// Optional `dialer-proxy` dialer the endpoint's QUIC/UDP transport
    /// dials through — the hysteria2 injection shape: a bound UDP
    /// association wrapped in a [`PacketConnSocket`] becomes the
    /// driver's `SocketIo` endpoint.
    dialer: Option<Arc<dyn TcpDialer>>,
    /// The session actor, lazily spawned; at most one published Ready
    /// session per adapter instance (spec §4).
    session: Mutex<Option<Arc<SessionHandle>>>,
    /// Serializes cold-start spawns: a burst of concurrent first dials
    /// must open exactly one QUIC connection — the WG adapter's
    /// spawn-lock discipline, same rate-limit reasoning.
    spawn_lock: tokio::sync::Mutex<()>,
    /// Bumped by `reset_sessions`; a spawn that began before the bump
    /// discards its handle rather than resurrecting a killed session.
    session_gen: std::sync::atomic::AtomicU64,
    /// The per-generation typed failure cache.
    failure: Mutex<Option<CachedFailure>>,
    /// §6 shrink memory: the inner-payload ceiling a collapsing path
    /// budget established — the next session clamps its configured MTU
    /// to it instead of re-blackholing. Path truth, not failure policy:
    /// deliberately survives reset and generation turnover.
    mtu_hint: Mutex<Option<usize>>,
    health: ProxyHealth,
}

impl std::fmt::Debug for MasqueAdapter {
    /// Name and endpoint only — the config carries key material whose
    /// redaction must survive any accidental debug chain.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasqueAdapter")
            .field("name", &self.config.name)
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

impl MasqueAdapter {
    pub fn new(config: MasqueConfig) -> Self {
        let addr = match config.server.parse::<IpAddr>() {
            Ok(IpAddr::V6(ip)) => format!("[{ip}]:{}", config.port),
            _ => format!("{}:{}", config.server, config.port),
        };
        Self {
            config,
            addr,
            resolver: None,
            dialer: None,
            session: Mutex::new(None),
            spawn_lock: tokio::sync::Mutex::new(()),
            session_gen: std::sync::atomic::AtomicU64::new(0),
            failure: Mutex::new(None),
            mtu_hint: Mutex::new(None),
            health: ProxyHealth::new(),
        }
    }

    /// Inject the resolver hook the wiring layer prefers over the
    /// global one — the WG adapter's builder shape.
    pub fn with_resolver(mut self, resolver: Arc<dyn HostResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// Inject the `dialer-proxy` dialer the endpoint transport dials
    /// through.
    pub fn with_dialer(mut self, dialer: Arc<dyn TcpDialer>) -> Self {
        self.dialer = Some(dialer);
        self
    }

    /// `resolve_host_all` with the WG adapter's re-entrancy scoping.
    async fn resolve_all(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        if let Some(resolver) = &self.resolver {
            return meow_common::resolve_host_all_via(resolver.as_ref(), host, port).await;
        }
        meow_common::resolve_host_all(host, port).await
    }

    async fn resolve_checked(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        self.resolve_all(host, port).await.map_err(|e| {
            if meow_common::MeowError::io_errno_backed(&e) {
                MeowError::Io(e)
            } else {
                MeowError::Dns(format!("{host}:{port}: {e}"))
            }
        })
    }

    /// Resolve the dial destination to a literal `SocketAddr` — the WG
    /// adapter's contract: `dst_ip` wins, bare-IP hosts parse directly,
    /// domains need the resolver. MASQUE carries any family the tunnel
    /// has an address for; there is no `remote-dns-resolve` (spec §2:
    /// `true` is a parse-time unimplemented error), so domain targets
    /// resolve locally through the same hooks.
    async fn resolve_destination(&self, metadata: &Metadata) -> Result<SocketAddr> {
        if let Some(ip) = metadata.dst_ip {
            return Ok(SocketAddr::new(ip, metadata.dst_port));
        }
        let host = metadata.host.as_str();
        if let Some(ip) = meow_common::metadata_ip_literal(host) {
            return Ok(SocketAddr::new(ip, metadata.dst_port));
        }
        if host.is_empty() {
            return Err(MeowError::Dns(format!(
                "masque {}: empty dial destination",
                self.config.name
            )));
        }
        let unfiltered = meow_common::DialerOpts {
            ip_version: meow_common::IpVersion::Dual,
            ..meow_common::dialer_opts()
        };
        let resolved = meow_common::dialer_opts_scope(
            unfiltered,
            self.resolve_checked(host, metadata.dst_port),
        )
        .await?;
        // Spec §7: answers are selected against the node's effective
        // inner families, not taken head-first — a v4-only node facing
        // `AAAA, A` answers must reach the `A`, not reject a reachable
        // target because the first answer was the wrong family. Within
        // the usable families the resolver's own order is preserved.
        resolved
            .into_iter()
            .find(|addr| {
                if addr.ip().is_ipv4() {
                    self.config.src_v4.is_some()
                } else {
                    self.config.src_v6.is_some()
                }
            })
            .ok_or_else(|| {
                MeowError::Dns(format!(
                    "masque {}: {host} resolved to no address in the configured families",
                    self.config.name
                ))
            })
    }

    /// cf-connect-ip is a full tunnel — the ROUTE_ADVERTISEMENT covers
    /// everything — so per-target policy is the family check alone
    /// (spec §2: a target of a disabled family is a capability error).
    fn check_tunnel_target(&self, addr: SocketAddr) -> Result<()> {
        let ip = addr.ip();
        let has_family = if ip.is_ipv4() {
            self.config.src_v4.is_some()
        } else {
            self.config.src_v6.is_some()
        };
        if !has_family {
            return Err(MeowError::NotSupported(format!(
                "masque {}: no {} tunnel address configured",
                self.config.name,
                if ip.is_ipv4() { "IPv4" } else { "IPv6" }
            )));
        }
        Ok(())
    }

    /// Bind + connect the raw endpoint socket through the outbound
    /// chokepoint — `bind_udp_for_peer`, never a raw `UdpSocket::bind`,
    /// so TUN global-route interface binding and Android `protect()`
    /// apply before the first QUIC Initial leaves (issue #695
    /// precedent, same as the WG adapter).
    async fn bind_endpoint(&self, addr: SocketAddr) -> std::io::Result<MasqueSocket> {
        let peer = meow_common::canonical_socket_addr(addr);
        let socket = meow_common::bind_udp_for_peer(peer.ip()).await?;
        meow_wgstack::enlarge_recv_buffer(&socket);
        meow_wgstack::enlarge_send_buffer(&socket);
        let std_sock = socket.into_std()?;
        std_sock.connect(peer)?;
        std_sock.set_nonblocking(true)?;
        Ok(MasqueSocket::Raw(tokio::net::UdpSocket::from_std(
            std_sock,
        )?))
    }

    /// The `dialer-proxy` arm: one UDP association through the front
    /// hop, wrapped as the driver's `SocketIo` endpoint — the
    /// hysteria2/WireGuard injection shape, including the documented
    /// `Unsupported` fallback for fronts that cannot carry a domain
    /// target.
    async fn bind_via_dialer(
        &self,
        dialer: &Arc<dyn TcpDialer>,
    ) -> Result<(MasqueSocket, SocketAddr)> {
        let target = UdpTarget::named(&self.config.server, self.config.port);
        // `internal` stays false — the WG adapter's lazy-front
        // accounting rule: this association is the only dial signal a
        // lazy front sees for the tunnel's whole lifetime.
        let (conn, endpoint_addr, filter_target) =
            match dialer.dial_udp_conn(target.clone(), false).await {
                Ok(conn) => {
                    // A Name-bound success must not trigger a redundant
                    // local DNS lookup (spec §8): the front resolved the
                    // name on its own path and the conn ignores the write
                    // addr, so the unspecified-port placeholder is the
                    // correct write destination. The source check carries
                    // the target's own `src_matches` semantics instead —
                    // full canonical match for a literal, port-level for a
                    // name.
                    let endpoint_addr = target.write_dst();
                    (conn, endpoint_addr, target.clone())
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::Unsupported
                        && matches!(target, UdpTarget::Name { .. }) =>
                {
                    let endpoints = self
                        .resolve_checked(&self.config.server, self.config.port)
                        .await?;
                    let mut last_err: Option<std::io::Error> = None;
                    let mut bound = None;
                    for addr in endpoints {
                        match dialer.dial_udp_conn(UdpTarget::Addr(addr), false).await {
                            Ok(conn) => {
                                bound = Some((conn, addr));
                                break;
                            }
                            Err(e) => last_err = MeowError::prefer_errno_io(last_err, e),
                        }
                    }
                    match bound {
                        // The fallback dialed a literal — the filter takes
                        // the stricter full canonical match of what was
                        // actually dialed, not the name's port semantics.
                        Some((conn, addr)) => (conn, addr, UdpTarget::Addr(addr)),
                        None => {
                            return Err(match last_err {
                                Some(e) => MeowError::Io(e),
                                None => MeowError::Proxy(format!(
                                    "masque {}: no usable endpoint address",
                                    self.config.name
                                )),
                            })
                        }
                    }
                }
                Err(e) => return Err(MeowError::Io(e)),
            };
        let socket = PacketConnSocket::new_source_filtered(conn, endpoint_addr, filter_target);
        Ok((
            MasqueSocket::Io {
                io: Box::new(socket),
            },
            endpoint_addr,
        ))
    }

    /// Record a dead session's verdict into the per-generation failure
    /// cache — nothing at all for a proven-then-lost session (the path
    /// demonstrably worked; the next dial redials immediately), the
    /// backoff window for establishment-time network failure, terminal
    /// for deterministic rejections. A stale generation records
    /// nothing: its verdict must never overwrite the successor's state.
    fn note_dead_session(&self, handle: &SessionHandle) {
        // §6 shrink memory is harvested before the generation check —
        // it is path truth about this endpoint/transport, not failure
        // policy, so reset and turnover must not erase it. The clamp
        // only ever tightens: a smaller later observation wins.
        if let Some(hint) = handle.verdict.shrink_hint() {
            let mut guard = self
                .mtu_hint
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.is_none_or(|cur| hint < cur) {
                *guard = Some(hint);
            }
        }
        let gen = self.session_gen.load(std::sync::atomic::Ordering::Relaxed);
        if handle.gen != gen {
            return;
        }
        let class = handle.verdict.class();
        let was_ready = handle.verdict.was_ready();
        // Ready-then-lost sessions record nothing (the path provably
        // worked — redial immediately); clean exits record nothing.
        let record = match (class, was_ready) {
            (ExitClass::Network, false) => Some(CachedFailure {
                gen,
                until: Some(StdInstant::now() + RETRY_BACKOFF),
                message: format!(
                    "masque {}: session establishment failed (network)",
                    self.config.name
                ),
            }),
            (ExitClass::PinMismatch, false) => Some(CachedFailure {
                gen,
                until: None,
                message: format!(
                    "masque {}: server leaf pin mismatch — refusing redial until reset",
                    self.config.name
                ),
            }),
            (ExitClass::Incompatible, false) => Some(CachedFailure {
                gen,
                until: None,
                message: format!(
                    "masque {}: server rejected the session deterministically",
                    self.config.name
                ),
            }),
            _ => None,
        };
        if let Some(record) = record {
            *self
                .failure
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(record);
        }
    }

    /// Backoff-cache a pre-spawn network failure for this generation —
    /// endpoint resolution, front association and socket bind errors
    /// share the driver's network-class window.
    fn cache_network_failure(&self, gen: u64) {
        if self.session_gen.load(std::sync::atomic::Ordering::Relaxed) != gen {
            return;
        }
        *self
            .failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(CachedFailure {
            gen,
            until: Some(StdInstant::now() + RETRY_BACKOFF),
            message: format!(
                "masque {}: endpoint setup failed (network)",
                self.config.name
            ),
        });
    }

    /// The cached failure for this generation, if it still applies.
    fn cached_failure(&self) -> Option<MeowError> {
        let gen = self.session_gen.load(std::sync::atomic::Ordering::Relaxed);
        let guard = self
            .failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cached = guard.as_ref()?;
        if cached.gen != gen {
            return None;
        }
        match cached.until {
            Some(until) if StdInstant::now() < until => {
                Some(MeowError::Proxy(cached.message.clone()))
            }
            Some(_) => None,
            None => Some(MeowError::Proxy(cached.message.clone())),
        }
    }

    fn install_session(
        &self,
        gen: u64,
        tx: mpsc::Sender<MasqueMsg>,
        task: tokio::task::JoinHandle<()>,
        verdict: ExitVerdict,
    ) -> Result<Arc<SessionHandle>> {
        let handle = Arc::new(SessionHandle {
            tx,
            task: Some(task),
            verdict,
            gen,
        });
        let mut guard = self
            .session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.session_gen.load(std::sync::atomic::Ordering::Relaxed) != gen {
            return Err(MeowError::Proxy(format!(
                "masque {}: sessions reset during startup",
                self.config.name
            )));
        }
        if let Some(existing) = guard.as_ref() {
            return Ok(Arc::clone(existing));
        }
        *guard = Some(Arc::clone(&handle));
        Ok(handle)
    }

    /// Wait one establishment attempt to its outcome: Ready, a typed
    /// terminal verdict, the attempt budget expiring, or reset moving
    /// the generation underneath it — the reset arm is what releases
    /// old waiters without depending on command-queue slots (spec §4).
    /// Returns `(verdict-class, timed-out)`; the caller classifies.
    async fn await_attempt(
        &self,
        verdict: &ExitVerdict,
        gen: u64,
        attempt_deadline: StdInstant,
    ) -> AttemptOutcome {
        loop {
            if verdict.is_ready() {
                return AttemptOutcome::Ready;
            }
            let class = verdict.class();
            if class != ExitClass::Running {
                return AttemptOutcome::Terminal(class);
            }
            if self.session_gen.load(std::sync::atomic::Ordering::Relaxed) != gen {
                return AttemptOutcome::Reset;
            }
            if StdInstant::now() >= attempt_deadline {
                return AttemptOutcome::TimedOut;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }

    /// The live session, lazily established. Spec §4 shape: the cache
    /// gate first, then — all outside the spawn lock, so a chained
    /// resolver or front association can never self-join — endpoint
    /// resolution and candidate binding. Inside the single-flight
    /// section only driver spawns and verdict waits run: exactly one
    /// establishment per adapter, losers take the winner's published
    /// session. Nothing is published before Ready; the deadline is one
    /// absolute budget from Preparing across DNS, association and
    /// establishment; the first of at most two endpoint addresses gets
    /// half the remaining budget, and only network-class failure may
    /// move on to the second.
    async fn ensure_session(&self) -> Result<Arc<SessionHandle>> {
        {
            let guard = self
                .session
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(h) = guard.as_ref() {
                if !h.is_dead() {
                    return Ok(Arc::clone(h));
                }
            }
        }
        if let Some(err) = self.cached_failure() {
            return Err(err);
        }
        let entry_gen = self.session_gen.load(std::sync::atomic::Ordering::Relaxed);

        // ── Preparation, entirely outside the spawn lock ──
        // One absolute deadline begins at Preparing and covers
        // resolution, association and establishment alike.
        let preparing = StdInstant::now();
        let deadline = preparing + self.config.handshake_timeout;

        enum Prepared {
            Direct(Vec<(MasqueSocket, SocketAddr)>),
            Chained(MasqueSocket, SocketAddr),
        }
        let prepared: Prepared = if let Some(dialer) = &self.dialer {
            match self.bind_via_dialer(dialer).await {
                Ok((socket, peer)) => Prepared::Chained(socket, peer),
                Err(e) => {
                    self.cache_network_failure(entry_gen);
                    return Err(e);
                }
            }
        } else {
            let endpoints = match self
                .resolve_checked(&self.config.server, self.config.port)
                .await
            {
                Ok(v) => v,
                Err(e) => {
                    self.cache_network_failure(entry_gen);
                    return Err(e);
                }
            };
            // At most the first two candidates enter the fallback
            // contract; each is bound up front so the critical section
            // never performs reentrant I/O. A bind failure is local to
            // its candidate — the next still gets its chance.
            let mut candidates = Vec::new();
            for addr in endpoints.into_iter().take(2) {
                if StdInstant::now() >= deadline {
                    break;
                }
                match self.bind_endpoint(addr).await {
                    Ok(socket) => {
                        candidates.push((socket, meow_common::canonical_socket_addr(addr)))
                    }
                    Err(_) => continue,
                }
            }
            if candidates.is_empty() {
                self.cache_network_failure(entry_gen);
                return Err(MeowError::Io(std::io::Error::other(format!(
                    "masque {}: no bindable endpoint address",
                    self.config.name
                ))));
            }
            Prepared::Direct(candidates)
        };

        let _spawn_guard = self.spawn_lock.lock().await;
        // A reset that landed while this dial queued on the lock
        // terminates it — waiting dials of the old generation never
        // establish into the new one.
        if self.session_gen.load(std::sync::atomic::Ordering::Relaxed) != entry_gen {
            return Err(MeowError::Proxy(format!(
                "masque {}: sessions reset during startup",
                self.config.name
            )));
        }
        // Re-check inside the critical section: the winner's session or
        // a fresh failure record may have landed while we prepared.
        let stale = {
            let mut guard = self
                .session
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match guard.take() {
                Some(h) if !h.is_dead() => {
                    *guard = Some(Arc::clone(&h));
                    return Ok(h);
                }
                dead => dead,
            }
        };
        if let Some(dead) = stale.as_deref() {
            self.note_dead_session(dead);
        }
        if let Some(err) = self.cached_failure() {
            return Err(err);
        }
        let gen = entry_gen;

        // ── Establishment attempts: spawns and verdict waits only ──
        let candidates: Vec<(MasqueSocket, SocketAddr)> = match prepared {
            Prepared::Chained(socket, peer) => vec![(socket, peer)],
            Prepared::Direct(v) => v,
        };
        let two = candidates.len() > 1;
        let mut last_network = true;
        for (idx, (socket, peer)) in candidates.into_iter().enumerate() {
            let remaining = deadline.saturating_duration_since(StdInstant::now());
            if remaining.is_zero() {
                break;
            }
            // The first of two candidates gets half the remaining
            // budget; anything later gets whatever is left.
            let budget = if idx == 0 && two {
                (remaining / 2).max(Duration::from_millis(200))
            } else {
                remaining
            };
            let attempt_deadline = StdInstant::now() + budget.min(remaining);
            let (tx, task, verdict) = match driver::spawn_driver(driver::DriverInput {
                name: self.config.name.clone(),
                sni: self.config.sni.clone(),
                identity: self.config.identity.clone(),
                pin: self.config.pin.clone(),
                socket,
                peer,
                src_v4: self.config.src_v4,
                src_v6: self.config.src_v6,
                inner_mtu: self
                    .mtu_hint
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .map_or(self.config.mtu, |hint| self.config.mtu.min(hint)),
                handshake_timeout: budget.min(remaining),
                tcp_socket_buf: TCP_SOCKET_BUF,
                congestion_control: self.config.congestion_control,
            }) {
                Ok(v) => v,
                Err(e) => {
                    // Driver construction failing is endpoint-local
                    // resource exhaustion — network-class for fallback,
                    // logged so the final error path stays honest.
                    tracing::debug!(
                        "masque {}: driver spawn failed for a candidate: {e}",
                        self.config.name
                    );
                    last_network = true;
                    continue;
                }
            };
            let outcome = self.await_attempt(&verdict, gen, attempt_deadline).await;
            match outcome {
                AttemptOutcome::Ready => {
                    return self.install_session(gen, tx, task, verdict);
                }
                AttemptOutcome::Terminal(class) => {
                    // Typed, generation-scoped caching: network-class
                    // backoff or terminal deterministic — and only the
                    // network class may move to the second address.
                    let probe = SessionHandle {
                        tx,
                        task: Some(task),
                        verdict: verdict.clone(),
                        gen,
                    };
                    self.note_dead_session(&probe);
                    drop(probe);
                    let typed = self.cached_failure().unwrap_or_else(|| {
                        MeowError::Proxy(format!(
                            "masque {}: session establishment failed",
                            self.config.name
                        ))
                    });
                    if class != ExitClass::Network {
                        return Err(typed);
                    }
                    last_network = true;
                    // network-class: the fallback loop continues
                }
                AttemptOutcome::TimedOut => {
                    // Drop the driver (sender close terminates it) and
                    // treat as network-class — the path blackholed.
                    drop((tx, task));
                    self.cache_network_failure(gen);
                    last_network = true;
                }
                AttemptOutcome::Reset => {
                    drop((tx, task));
                    return Err(MeowError::Proxy(format!(
                        "masque {}: sessions reset during startup",
                        self.config.name
                    )));
                }
            }
            let _ = last_network;
        }
        Err(self.cached_failure().unwrap_or_else(|| {
            MeowError::Proxy(format!(
                "masque {}: session establishment failed (network)",
                self.config.name
            ))
        }))
    }

    fn dead_session() -> MeowError {
        MeowError::Proxy("masque: session actor stopped".into())
    }
}

#[async_trait::async_trait]
impl ProxyAdapter for MasqueAdapter {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn adapter_type(&self) -> AdapterType {
        AdapterType::Masque
    }

    fn addr(&self) -> &str {
        &self.addr
    }

    fn support_udp(&self) -> bool {
        self.config.udp
    }

    /// Every flow's hop to the peer travels as a QUIC datagram over
    /// UDP, TCP flows included — the same whole-transport shape as
    /// WireGuard and hysteria2.
    fn dialer_hop_network(&self, _flow: Network) -> Network {
        Network::Udp
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let remote = self.resolve_destination(metadata).await?;
        self.check_tunnel_target(remote)?;
        let handle = self.ensure_session().await?;
        let (reply_tx, reply_rx) = oneshot::channel();
        handle
            .tx
            .send(MasqueMsg::DialTcp {
                remote,
                display: metadata.host.to_string(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| Self::dead_session())?;
        match tokio::time::timeout(DIAL_TIMEOUT, reply_rx).await {
            Ok(Ok(conn)) => conn,
            Ok(Err(_)) => Err(Self::dead_session()),
            Err(_) => Err(MeowError::Proxy(format!(
                "masque {}: dial timed out after {DIAL_TIMEOUT:?}",
                self.config.name
            ))),
        }
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        if !self.config.udp {
            return Err(MeowError::UdpNotSupported);
        }
        // smoltcp sockets take literal endpoints; a domain-only UDP
        // target cannot be expressed — the WG precedent: answer
        // NotSupported rather than binding a conn whose write_packet
        // would stamp an address the caller never had (spec §5).
        if metadata.domain_udp_target().is_some() {
            return Err(MeowError::NotSupported(format!(
                "masque {}: domain UDP target",
                self.config.name
            )));
        }
        if let Some(ip) = metadata.dst_ip {
            self.check_tunnel_target(SocketAddr::new(ip, metadata.dst_port))?;
        }
        let handle = self.ensure_session().await?;
        let (reply_tx, reply_rx) = oneshot::channel();
        handle
            .tx
            .send(MasqueMsg::UdpBind {
                has_v4: self.config.src_v4.is_some(),
                has_v6: self.config.src_v6.is_some(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| Self::dead_session())?;
        match tokio::time::timeout(DIAL_TIMEOUT, reply_rx).await {
            Ok(Ok(conn)) => conn,
            Ok(Err(_)) => Err(Self::dead_session()),
            Err(_) => Err(MeowError::Proxy(format!(
                "masque {}: udp bind timed out after {DIAL_TIMEOUT:?}",
                self.config.name
            ))),
        }
    }

    /// Spec §4 reset: atomically advance the generation, clear the
    /// failure cache, cancel the in-flight establishment and the actor
    /// — the cancellation rides the sender close, never a command-queue
    /// slot. Waiting dials terminate with their replies; old streams
    /// end (read EOF, write broken pipe) as their channels close.
    fn reset_sessions(&self) {
        self.session_gen
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let handle = self
            .session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        drop(handle);
        *self
            .failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    fn health(&self) -> &ProxyHealth {
        &self.health
    }
}

impl Drop for MasqueAdapter {
    fn drop(&mut self) {
        // The final drop reuses the reset termination path (spec §4).
        self.reset_sessions();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// Answers in `AAAA, A` resolver order regardless of query.
    struct V6FirstResolver;

    #[async_trait::async_trait]
    impl HostResolver for V6FirstResolver {
        async fn resolve(&self, _host: &str) -> std::io::Result<IpAddr> {
            Ok(IpAddr::V6(Ipv6Addr::LOCALHOST))
        }
        async fn resolve_all(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
            Ok(vec![
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            ])
        }
    }

    fn v4_only_config() -> MasqueConfig {
        MasqueConfig {
            name: "t".into(),
            server: "127.0.0.1".into(),
            port: 443,
            sni: "consumer-masque.cloudflareclient.com".into(),
            identity: super::super::keys::ClientIdentity::parse_base64(
                "MHcCAQEEIJCrtswrYZwmb8p21CcYA0rvN/udndmQtFJZPKNTbEGDoAoGCCqGSM49AwEHoUQDQgAE+D4id65dWu1FAYkhNCsuxGJxjMqQ9SGjxi1TAiyotUpW03Jrm/J4Z3j7r6kx+BOyOXZG1yQNzVm8ssSSUCobBg==",
            )
            .unwrap(),
            pin: super::super::keys::ServerPin::parse_base64(
                "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE+D4id65dWu1FAYkhNCsuxGJxjMqQ9SGjxi1TAiyotUpW03Jrm/J4Z3j7r6kx+BOyOXZG1yQNzVm8ssSSUCobBg==",
            )
            .unwrap(),
            src_v4: Some(Ipv4Addr::new(172, 16, 0, 2)),
            src_v6: None,
            mtu: 1280,
            udp: true,
            handshake_timeout: Duration::from_secs(4),
            congestion_control: None,
        }
    }

    /// Spec §7: a v4-only node resolving a dual answer in `AAAA, A`
    /// order must select the `A` — the old head-first logic rejected
    /// the reachable target as a family mismatch.
    #[tokio::test]
    async fn dns_selection_filters_to_configured_families() {
        let adapter = MasqueAdapter::new(v4_only_config()).with_resolver(Arc::new(V6FirstResolver));
        let meta = Metadata {
            network: Network::Tcp,
            host: "dual.example".into(),
            dst_ip: None,
            dst_port: 443,
            ..Default::default()
        };
        let addr = adapter
            .resolve_destination(&meta)
            .await
            .expect("the A answer is reachable for a v4-only node");
        assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    }
}
