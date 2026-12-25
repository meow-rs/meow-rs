//! AnyTLS Client implementation

use crate::client::session_pool::{
    Checkout, CheckoutAttempt, CheckoutState, SessionPool, SessionPoolConfig,
};
use crate::padding::{PaddingFactory, SharedPaddingFactory};
use crate::session::stream::{OwnerEnd, OwnerEndCallback};
use crate::session::{Session, SessionHeartbeatConfig, Stream};
use crate::util::{
    AnyTlsError, Result, TlsConnect, TransportDialer, hash_password, send_authentication,
};
use bytes::Bytes;
use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

/// Serializes owner-end settlement with the fixed frame-enqueue sequence of
/// one proxy open. A fast remote FIN may evict the stream while that sequence
/// is still running; the lease must not become reusable until the opening
/// caller cannot enqueue another frame for the retired owner.
struct OwnerEndGate {
    state: std::sync::Weak<CheckoutState>,
    inner: std::sync::Mutex<OwnerEndGateInner>,
}

struct OwnerEndGateInner {
    open: bool,
    pending: Option<OwnerEnd>,
}

impl OwnerEndGate {
    fn new_open(state: &Arc<CheckoutState>) -> Arc<Self> {
        Arc::new(Self {
            state: Arc::downgrade(state),
            inner: std::sync::Mutex::new(OwnerEndGateInner {
                open: true,
                pending: None,
            }),
        })
    }

    fn fire(&self, end: OwnerEnd) {
        let settle = {
            let mut inner = self.inner.lock().unwrap();
            if inner.open {
                inner.pending = Some(end);
                None
            } else {
                Some(end)
            }
        };
        if let Some(end) = settle {
            self.settle(end);
        }
    }

    fn close_open_window(&self) {
        let pending = {
            let mut inner = self.inner.lock().unwrap();
            inner.open = false;
            inner.pending.take()
        };
        if let Some(end) = pending {
            self.settle(end);
        }
    }

    fn settle(&self, end: OwnerEnd) {
        let Some(state) = self.state.upgrade() else {
            return;
        };
        match end {
            OwnerEnd::LocalFinCommitted | OwnerEnd::RemoteFin => {
                if state.session().is_closed() {
                    state.finish_discard_after_clean_end();
                } else {
                    state.finish_return();
                }
            }
            OwnerEnd::Discard => state.finish_discard(),
        }
    }
}

struct OwnerEndOpenWindow(Arc<OwnerEndGate>);

impl Drop for OwnerEndOpenWindow {
    fn drop(&mut self) {
        self.0.close_open_window();
    }
}

struct OwnerEndInstall {
    callback: OwnerEndCallback,
    confirm: Box<dyn FnOnce() -> bool + Send>,
    gate: Arc<OwnerEndGate>,
    handoff_state: std::sync::Weak<CheckoutState>,
}

/// Client manages connections to AnyTLS servers
///
/// TLS is supplied by the host through [`TlsConnect`]; the client dials TCP,
/// hands the socket to the hook, and speaks AnyTLS over whatever stream
/// comes back. With a [`TransportDialer`] installed the same handshake runs
/// over the chained stream that dialer returns (meow-rs `dialer-proxy`).
pub struct Client {
    password_hash: [u8; 32],
    server_addr: String,
    tls: Arc<dyn TlsConnect>,
    /// Per-client transport dialer (meow-rs `dialer-proxy` chaining).
    /// `None` dials the server with the global [`crate::util::TcpDialer`] /
    /// connect path; `Some` hands session establishment to the injected
    /// dialer. Because it is fixed per client, every session the pool
    /// hands out was established the same way — pooled sessions can never
    /// be mixed across the two transport classes.
    transport_dialer: Option<Arc<dyn TransportDialer>>,
    /// Padding factory in force for this server, shared with every session the
    /// client opens so an `UpdatePaddingScheme` push outlives the session that
    /// received it.
    padding: SharedPaddingFactory,
    session_pool: Arc<SessionPool>,
    pool_config: SessionPoolConfig,
    #[cfg(test)]
    pre_publish: tokio::sync::Mutex<Option<PrePublishPark>>,
}

impl Client {
    /// Create a new client with default session pool configuration
    pub fn new(
        password: &str,
        server_addr: String,
        tls: Arc<dyn TlsConnect>,
        padding: Arc<PaddingFactory>,
    ) -> Self {
        Self::with_pool_config(
            password,
            server_addr,
            tls,
            padding,
            crate::client::SessionPoolConfig::default(),
        )
    }

    /// Create a new client with custom session pool configuration
    pub fn with_pool_config(
        password: &str,
        server_addr: String,
        tls: Arc<dyn TlsConnect>,
        padding: Arc<PaddingFactory>,
        pool_config: crate::client::SessionPoolConfig,
    ) -> Self {
        let password_hash = hash_password(password);
        let session_pool = Arc::new(SessionPool::with_config(pool_config));

        tracing::debug!("[Client] Creating new client for server: {}", server_addr);

        Self {
            password_hash,
            server_addr,
            tls,
            transport_dialer: None,
            padding: padding.into_shared(),
            session_pool,
            pool_config,
            #[cfg(test)]
            pre_publish: tokio::sync::Mutex::new(None),
        }
    }

    /// Install the per-client [`TransportDialer`] sessions are
    /// established through — meow-rs's `dialer-proxy` edge: the dialer
    /// returns an already-connected stream tunnelled through the front
    /// proxy, and the client runs its usual TLS handshake
    /// ([`TlsConnect::connect_stream`]) plus AnyTLS auth/session on top.
    ///
    /// Call before the first dial. Because the field is fixed for the
    /// client's life, the session pool carries exactly one transport
    /// class — chained sessions pool and reuse exactly like direct ones,
    /// and a pooled session can never be handed out against the other
    /// path. `reset_sessions` flushes either class identically.
    pub fn set_transport_dialer(&mut self, dialer: Arc<dyn TransportDialer>) {
        self.transport_dialer = Some(dialer);
    }

    /// Create a new stream by establishing or reusing a session.
    ///
    /// The returned [`PooledStream`] exclusively holds one TLS session until
    /// the stream ends and the session is returned to idle — or until the
    /// handle is dropped without FIN cleanup, which closes the session.
    pub async fn create_proxy_stream(&self, destination: (String, u16)) -> Result<PooledStream> {
        self.create_proxy_stream_with_payload(destination, None)
            .await
    }

    /// Create a new stream like [`Client::create_proxy_stream`], but write
    /// `payload` to the wire right after the destination address.
    ///
    /// Used for udp-over-tcp: sing-box's anytls inbound reads the UoT
    /// request inside `RouteConnectionEx` and only reports handshake success
    /// (SYNACK) once it has it (meow-rs issue #535). Opening no longer waits
    /// for SYNACK, so that ordering can no longer deadlock; the eager write
    /// just keeps the request in the stream's first flush.
    pub async fn create_proxy_stream_with_payload(
        &self,
        destination: (String, u16),
        payload: Option<Bytes>,
    ) -> Result<PooledStream> {
        tracing::debug!(
            "[Client] create_proxy_stream: {}:{}",
            destination.0,
            destination.1
        );

        let checkout = self.create_stream().await?;
        tracing::debug!("[Client] Got session for proxy stream");
        let state =
            CheckoutState::from_checkout(Arc::downgrade(self.session_pool.inner()), checkout);
        let mut open_guard = CheckoutGuard::new(Arc::clone(&state));
        let session = Arc::clone(state.session());
        let owner_end = Self::owner_end_install(&state);
        let stream =
            Self::open_proxy_stream_inner(&session, destination, payload, Some(owner_end)).await?;
        open_guard.disarm();
        Ok(PooledStream::from_checkout(stream, session, state))
    }

    /// Open a proxy stream on an already-established session: open the
    /// stream, write the SOCKS5-form destination and the optional eager
    /// payload, and return without waiting for SYNACK.
    async fn open_proxy_stream(
        session: &Arc<Session>,
        destination: (String, u16),
        payload: Option<Bytes>,
    ) -> Result<Arc<crate::session::Stream>> {
        Self::open_proxy_stream_inner(session, destination, payload, None).await
    }

    async fn open_proxy_stream_inner(
        session: &Arc<Session>,
        destination: (String, u16),
        payload: Option<Bytes>,
        owner_end: Option<OwnerEndInstall>,
    ) -> Result<Arc<crate::session::Stream>> {
        let (addr, port) = destination;
        let mut stack_buf = [0u8; 1 + 1 + 255 + 2];
        let addr_len = if let Ok(ipv4) = addr.parse::<Ipv4Addr>() {
            stack_buf[0] = 0x01; // ATYP_IPV4
            stack_buf[1..5].copy_from_slice(&ipv4.octets());
            stack_buf[5..7].copy_from_slice(&port.to_be_bytes());
            7
        } else if let Ok(ipv6) = addr.parse::<Ipv6Addr>() {
            stack_buf[0] = 0x04; // ATYP_IPV6
            stack_buf[1..17].copy_from_slice(&ipv6.octets());
            stack_buf[17..19].copy_from_slice(&port.to_be_bytes());
            19
        } else {
            let domain_bytes = addr.as_bytes();
            if domain_bytes.len() > 255 {
                return Err(AnyTlsError::Protocol("Domain name too long".to_string()));
            }
            let len = domain_bytes.len();
            stack_buf[0] = 0x03; // ATYP_DOMAIN
            stack_buf[1] = len as u8;
            stack_buf[2..2 + len].copy_from_slice(domain_bytes);
            stack_buf[2 + len..4 + len].copy_from_slice(&port.to_be_bytes());
            4 + len
        };
        let addr_bytes = Bytes::copy_from_slice(&stack_buf[..addr_len]);

        let _open_window = owner_end
            .as_ref()
            .map(|install| OwnerEndOpenWindow(Arc::clone(&install.gate)));
        let handoff_state = owner_end
            .as_ref()
            .map(|install| install.handoff_state.clone());
        let owner_end_pair = owner_end.map(|install| (install.callback, install.confirm));

        let stream = session
            .open_stream_with_initial_frames(addr_bytes, payload, owner_end_pair)
            .await?;
        let mut guard = crate::session::stream::OpeningStreamGuard::new(Arc::clone(&stream));

        #[cfg(test)]
        session.wait_proxy_open_tail_if_armed().await;
        // Validate while owner-end settlement is still gated. Once this
        // function returns, a deferred clean terminal may legitimately
        // release the lease, so checking any later would reject that fast
        // open; checking any earlier would miss a reset after the last
        // fixed open frame.
        if handoff_state.is_some_and(|state| {
            !state
                .upgrade()
                .is_some_and(|state| state.checkout_generation_is_current())
        }) {
            return Err(AnyTlsError::SessionClosed);
        }
        // Hand the stream back without waiting for SYNACK (anytls-go parity).
        // A refused open closes the stream on the error SynAck so the caller's
        // next read sees EOF and next write fails.
        guard.disarm();
        Ok(stream)
    }

    /// Create a new stream by establishing or reusing a session.
    ///
    /// At most one new dial per open: a reset that lands mid-dial closes the
    /// unpublished session and fails this call rather than starting another.
    /// Internal: callers must go through [`create_proxy_stream`] so a
    /// `CheckoutGuard` owns the exclusive checkout.
    async fn create_stream(&self) -> Result<Checkout> {
        const CLOSING_RETURN_WAIT: std::time::Duration = std::time::Duration::from_millis(2);

        let generation = match self.session_pool.checkout_or_claim_closing_wait() {
            CheckoutAttempt::CheckedOut(checkout) => {
                tracing::debug!("[Client] Reusing idle session from pool");
                return Ok(checkout);
            }
            CheckoutAttempt::Dial(generation) => generation,
            CheckoutAttempt::WaitClosing(_wait_guard) => {
                let deadline = tokio::time::Instant::now() + CLOSING_RETURN_WAIT;
                loop {
                    let notified = self.session_pool.return_notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    match self.session_pool.poll_closing_checkout() {
                        Ok(Some(checkout)) => {
                            tracing::debug!(
                                "[Client] Reused session returned during closing micro-wait"
                            );
                            return Ok(checkout);
                        }
                        Err(generation) => break generation,
                        Ok(None) => {}
                    }
                    if tokio::time::timeout_at(deadline, notified).await.is_err() {
                        match self.session_pool.checkout() {
                            Ok(checkout) => return Ok(checkout),
                            Err(generation) => break generation,
                        }
                    }
                }
            }
        };

        tracing::debug!("[Client] No idle session found, creating new session");
        self.create_new_session(generation)
            .await?
            .ok_or(AnyTlsError::SessionClosed)
    }

    fn owner_end_install(state: &Arc<CheckoutState>) -> OwnerEndInstall {
        // Weak: Stream's owner-end must not keep CheckoutState (and thus
        // Session) alive after the checkout is dropped — otherwise
        // Session → Stream → callback → CheckoutState → Session cycles
        // and a current-thread runtime drop leaks the transport (#201).
        let gate = OwnerEndGate::new_open(state);
        let callback_gate = Arc::clone(&gate);
        let callback = Box::new(move |end: OwnerEnd| callback_gate.fire(end));
        let confirm_state = Arc::clone(state);
        OwnerEndInstall {
            callback,
            confirm: Box::new(move || confirm_state.checkout_is_current()),
            gate,
            handoff_state: Arc::downgrade(state),
        }
    }

    /// Close every pooled session so the next stream dials a fresh
    /// connection (see `SessionPool::reset`). Non-blocking.
    pub fn reset_sessions(&self) {
        self.session_pool.reset();
    }

    /// Create a new session with the server. `None` when a pool reset ran
    /// while it was being dialled: the session was closed, not pooled.
    async fn create_new_session(
        &self,
        generation: meow_common::atomic::Uint,
    ) -> Result<Option<Checkout>> {
        tracing::debug!("[Client] Creating new session to {}", self.server_addr);

        // Establish the transport to the server, then run TLS on it. Two
        // shapes produce the same `Box<dyn AsyncStream>` for
        // `session_over_transport`:
        //
        // - the default dial below (global `TcpDialer` / system connect +
        //   protector) yields a `TcpStream`, handed to
        //   `TlsConnect::connect`;
        // - an injected `TransportDialer` (meow-rs `dialer-proxy`) yields
        //   an already-connected chained stream, handed to
        //   `TlsConnect::connect_stream` — TLS stays the client's so SNI,
        //   ALPN, pins and fingerprints are identical on both paths, and
        //   the session is pooled just like a direct one.
        let tls_stream = match &self.transport_dialer {
            Some(dialer) => {
                tracing::trace!(
                    "[Client] Dialling {} through the transport dialer",
                    self.server_addr
                );
                let (host, port) = crate::util::socket_protect::split_host_port(&self.server_addr)
                    .ok_or_else(|| {
                        AnyTlsError::Protocol(format!(
                            "malformed server address {} (expected host:port)",
                            self.server_addr
                        ))
                    })?;
                // The injected dialer owns reachability — resolution,
                // binding, the chain itself — so the resolve/connect
                // troubleshooting arm below does not apply here.
                let transport = dialer.dial(host, port).await.map_err(|e| {
                    tracing::error!(
                        "[Client] Transport dialer failed for {}: {}",
                        self.server_addr,
                        e
                    );
                    AnyTlsError::Io(e)
                })?;
                tracing::debug!(
                    "[Client] Chained transport established to {}",
                    self.server_addr
                );
                tracing::trace!("[Client] Starting TLS handshake over the chained stream");
                self.tls.connect_stream(transport).await.map_err(|e| {
                    tracing::error!("[Client] TLS handshake failed: {}", e);
                    e
                })?
            }
            None => {
                tracing::trace!(
                    "[Client] Connecting TCP to {} (this may trigger DNS lookup)",
                    self.server_addr
                );
                // Dial via the socket-protect helper: an installed `TcpDialer`
                // (host-app bridge, e.g. meow-common's resolver + protector stack)
                // takes the whole resolve+connect path; otherwise the fallback
                // applies the `SocketProtector` (Android) around a system-resolver
                // dial, degrading to plain `TcpStream::connect` off-Android. The
                // dialer hook matters inside VPN apps whose system DNS is a fake-IP
                // server — `lookup_host` there returns unroutable fake IPs.
                let tcp_stream = match crate::util::socket_protect::connect_tcp_addr(
                    &self.server_addr,
                )
                .await
                {
                    Ok(stream) => stream,
                    Err(e) => {
                        tracing::error!(
                            "[Client] Failed to connect to {}: {}",
                            self.server_addr,
                            e
                        );

                        // Provide helpful error messages
                        let error_str = format!("{}", e);
                        if error_str.contains("lookup")
                            || error_str.contains("DNS")
                            || error_str.contains("Try again")
                        {
                            tracing::error!(
                                "[Client] DNS resolution failed for '{}'",
                                self.server_addr
                            );
                            tracing::error!("[Client] Troubleshooting steps:");
                            tracing::error!(
                                "[Client]   1. Check if server address is correct: {}",
                                self.server_addr
                            );
                            tracing::error!(
                                "[Client]   2. Try using IP address instead of hostname"
                            );
                            tracing::error!(
                                "[Client]   3. Test DNS: nslookup $(echo {} | cut -d: -f1)",
                                self.server_addr
                            );
                            tracing::error!(
                                "[Client]   4. Test TCP connection: nc -zv $(echo {} | cut -d: -f1) $(echo {} | cut -d: -f2)",
                                self.server_addr,
                                self.server_addr
                            );
                        } else if error_str.contains("Connection refused") {
                            tracing::error!(
                                "[Client] Connection refused. Server may not be running or not listening on {}",
                                self.server_addr
                            );
                        } else if error_str.contains("Connection timed out") {
                            tracing::error!(
                                "[Client] Connection timed out. Check network connectivity and firewall settings"
                            );
                        }

                        return Err(AnyTlsError::Io(e));
                    }
                };
                // `connect_tcp_addr` already tuned the stream at the
                // dispatch: bridge-owned dials keep the host's keepalive
                // posture plus NODELAY; the standalone fallback got this
                // crate's defaults.
                tracing::debug!(
                    "[Client] TCP connection established to {}",
                    self.server_addr
                );

                // Perform TLS handshake through the host-supplied hook
                tracing::trace!("[Client] Starting TLS handshake");
                self.tls.connect(tcp_stream).await.map_err(|e| {
                    tracing::error!("[Client] TLS handshake failed: {}", e);
                    e
                })?
            }
        };
        tracing::debug!("[Client] TLS handshake successful");

        let session = self.session_over_transport(tls_stream).await?;

        // The session's background tasks keep it alive on their own, so
        // dropping this future while the session is unpublished would
        // orphan a running session that no reaper owns. Close it on drop.
        let mut guard = SessionCloseGuard::new(session.clone());

        #[cfg(test)]
        if let Some(park) = self.pre_publish.lock().await.take() {
            park.entered.wait().await;
            let _ = park.release.await;
        }

        let Some(checkout) = self
            .session_pool
            .register_checked_out(session.clone(), generation)
        else {
            tracing::debug!("[Client] Pool reset during dial; closing the new session");
            return Ok(None);
        };
        guard.disarm();
        tracing::debug!("[Client] Session registered as checked out");

        Ok(Some(checkout))
    }

    /// Build and start a client session on an already-handshaken TLS
    /// stream: split it, send authentication, create and start the session.
    ///
    /// Does **not** touch the session pool — callers decide whether the
    /// session is poolable (`create_new_session`) or single-purpose
    /// ([`create_proxy_stream_on_tls`]).
    async fn session_over_transport<S>(&self, tls_stream: S) -> Result<Arc<Session>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
    {
        // Send authentication
        // Split TLS stream into reader and writer
        let (reader, mut writer) = tokio::io::split(tls_stream);
        tracing::trace!("[Client] Sending authentication");
        let padding = self.padding.load();
        send_authentication(&mut writer, &self.password_hash, &padding).await?;
        tracing::debug!("[Client] Authentication sent successfully");

        let heartbeat_config =
            (!self.pool_config.check_interval.is_zero()).then(|| SessionHeartbeatConfig {
                interval: self.pool_config.check_interval,
                timeout: self.pool_config.check_interval.saturating_mul(2),
            });
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            self.padding.clone(),
            heartbeat_config,
        ));

        // Set sequence number for pool ordering (use timestamp-based counter)
        static SEQ_COUNTER: meow_common::atomic::AtomicU = meow_common::atomic::AtomicU::new(0);
        #[allow(
            clippy::useless_conversion,
            reason = "identity on 64-bit; widens u32 on targets without 64-bit atomics"
        )]
        let seq: u64 = SEQ_COUNTER
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            .into();
        session.set_seq(seq);
        tracing::debug!("[Client] Session created with seq={}", seq);

        // Start session (send settings and start loops)
        tracing::trace!("[Client] Starting client session");
        session.clone().start_client().await?;
        tracing::debug!("[Client] Client session started successfully");

        Ok(session)
    }

    /// Open a proxy stream on a caller-supplied, already-handshaken TLS
    /// stream to this server.
    ///
    /// Used by relay chaining (`ProxyAdapter::connect_over`): the preceding
    /// hop's stream already terminates at this server and carries whatever
    /// outer transport the chain established, so only the AnyTLS
    /// authentication + session setup run here.
    ///
    /// The created session is deliberately **not** added to the shared pool:
    /// it is bound to the passed stream's lifetime, and pooling it would let
    /// a later direct `dial_tcp` silently reuse the relay channel. The
    /// caller owns the returned `Arc<Session>` and should close it when the
    /// stream is dropped.
    ///
    /// Cancellation-safe: if the host's dial timeout (5 s) drops this future
    /// mid-open, the guard — not the `Err` branch — is what closes the
    /// session.
    pub async fn create_proxy_stream_on_tls<S>(
        &self,
        tls_stream: S,
        destination: (String, u16),
    ) -> Result<(Arc<crate::session::Stream>, Arc<Session>)>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
    {
        let session = self.session_over_transport(tls_stream).await?;
        // Once `start_client` has run, the session's background tasks hold
        // `Arc<Session>` references of their own: dropping this future no
        // longer destroys it. The unpooled session is invisible to the pool
        // reaper and a live server keeps answering heartbeats, so without a
        // guard it leaks (with the whole relay leg) indefinitely.
        let mut guard = SessionCloseGuard::new(session.clone());
        // No inline `session.close()` on `Err`: `Session::close` sets
        // `is_closed` in its first poll, so a close that is itself
        // cancelled mid-flight (same dial timeout) would leave the flag
        // set with the teardown half-done — and the guard's retry would
        // then early-return on `already_closed`. Dropping the armed guard
        // instead spawns a detached close that runs to completion.
        let stream = Self::open_proxy_stream(&session, destination, None).await?;
        guard.disarm();
        Ok((stream, session))
    }

    /// Stop the background cleanup task in the session pool (primarily for tests)
    pub async fn stop_session_pool_cleanup(&self) {
        self.session_pool.stop_cleanup_task().await;
    }

    /// Live and idle session counts for cross-crate diagnostics. The pool
    /// itself stays crate-private so callers cannot bypass checkout exclusivity.
    pub fn session_pool_counts(&self) -> (usize, usize) {
        (self.session_pool.live_len(), self.session_pool.idle_len())
    }

    pub fn pool_config(&self) -> &SessionPoolConfig {
        &self.pool_config
    }

    pub fn has_cleanup_task(&self) -> bool {
        self.session_pool.has_cleanup_task()
    }

    /// In-crate test access to pool transitions. Not public: mutable pool
    /// access would let a caller clone a checked-out `Session` and bypass
    /// the exclusive lease.
    #[cfg(test)]
    pub(crate) fn session_pool(&self) -> &SessionPool {
        &self.session_pool
    }

    #[cfg(test)]
    async fn set_pre_publish_park(
        &self,
        entered: Arc<tokio::sync::Barrier>,
        release: tokio::sync::oneshot::Receiver<()>,
    ) {
        *self.pre_publish.lock().await = Some(PrePublishPark { entered, release });
    }
}

#[cfg(test)]
struct PrePublishPark {
    entered: Arc<tokio::sync::Barrier>,
    release: tokio::sync::oneshot::Receiver<()>,
}

/// Pooled proxy stream: exclusive checkout plus a Drop fallback that closes
/// the session if FIN cleanup never starts.
pub struct PooledStream {
    stream: Arc<Stream>,
    session: Arc<Session>,
    /// Survives [`start_close`](Self::start_close) taking the Drop guard so
    /// [`close`](Self::close) can still wait for return/discard.
    state: Arc<CheckoutState>,
    guard: Option<CheckoutGuard>,
    close_wait: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
}

impl PooledStream {
    fn from_checkout(
        stream: Arc<Stream>,
        session: Arc<Session>,
        state: Arc<CheckoutState>,
    ) -> Self {
        Self {
            stream,
            session,
            state: Arc::clone(&state),
            guard: Some(CheckoutGuard::new(state)),
            close_wait: None,
        }
    }

    fn wait_for_checkout_done(
        state: Arc<CheckoutState>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(async move {
            let notified = state.done().notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !state.is_completed() {
                notified.await;
            }
        })
    }

    pub fn id(&self) -> u32 {
        self.stream.id()
    }

    /// IO handle. Cloning this `Arc` is the relay path after
    /// [`start_close`](Self::start_close); it does not check out the session.
    pub fn stream(&self) -> &Arc<Stream> {
        &self.stream
    }

    /// In-crate session handle (socks5/http_proxy and tests).
    ///
    /// Not `pub`: a public `&Arc<Session>` would let a caller clone it,
    /// return this checkout to idle, and `open_stream()` on the clone
    /// while [`Client::create_proxy_stream`] checks out the same TLS
    /// (issue #1015).
    pub(crate) fn session(&self) -> &Arc<Session> {
        &self.session
    }

    /// Checkout state for tests that park `finish_return`.
    #[cfg(test)]
    fn checkout_state(&self) -> Arc<CheckoutState> {
        Arc::clone(&self.state)
    }

    /// Park the next `CheckoutState::finish_return` after `taken` and
    /// before idle insert.
    #[cfg(test)]
    fn hold_finish_return(
        &self,
        entered: Arc<std::sync::Barrier>,
        release: std::sync::mpsc::Receiver<()>,
    ) {
        self.checkout_state().hold_finish_return(entered, release);
    }

    /// Shutdown this lease: queue its FIN, then wait only for this checkout's
    /// owner-end settlement. Once that lease has already ended (for example
    /// after a remote FIN), there is nothing left to flush on its behalf —
    /// enqueueing a fresh session-wide barrier would couple this shutdown to
    /// the next tenant's backpressure.
    pub fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.state.is_completed() {
            return Poll::Ready(self.shutdown_result());
        }
        self.state.mark_closing();
        self.stream.close();
        if self.close_wait.is_none() {
            self.close_wait = Some(Self::wait_for_checkout_done(Arc::clone(&self.state)));
        }
        let wait = self.close_wait.as_mut().expect("close wait installed");
        match wait.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(()) => {
                self.close_wait = None;
                Poll::Ready(self.shutdown_result())
            }
        }
    }

    fn shutdown_result(&self) -> std::io::Result<()> {
        if self.state.lease_shutdown_succeeded() {
            Ok(())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "session checkout discarded before shutdown completed",
            ))
        }
    }

    /// Enqueue FIN and keep the checkout guard alive until owner-end.
    /// A later Drop of this handle is then a no-op.
    pub fn start_close(&mut self) {
        self.state.mark_closing();
        self.stream.close();
        let Some(guard) = self.guard.take() else {
            return;
        };
        let Some(state) = guard.state_arc() else {
            return;
        };
        let handle = self
            .session
            .runtime_handle()
            .cloned()
            .or_else(|| tokio::runtime::Handle::try_current().ok());
        match handle {
            Some(handle) => {
                handle.spawn(async move {
                    let notified = state.done().notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if !state.is_completed() {
                        tokio::select! {
                            biased;
                            () = notified => {}
                            () = state.session().wait_closed() => {
                                state.finish_discard();
                            }
                        }
                    }
                    drop(guard);
                });
            }
            None => drop(guard),
        }
    }

    /// FIN the stream and wait until the checkout is returned or discarded.
    /// Cancelling this future discards the checkout (closes the session)
    /// when the Drop guard is still armed; after [`start_close`](Self::start_close)
    /// the spawn owns that guard, so cancel only stops waiting.
    pub async fn close(self) {
        self.state.mark_closing();
        self.stream.close();
        let notified = self.state.done().notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if !self.state.is_completed() {
            notified.await;
        }
    }
}

/// Covers create_stream → successful open_proxy_stream. Drop discards the
/// checkout and closes the session.
struct CheckoutGuard(Option<Arc<CheckoutState>>);

impl CheckoutGuard {
    fn new(state: Arc<CheckoutState>) -> Self {
        Self(Some(state))
    }

    fn state_arc(&self) -> Option<Arc<CheckoutState>> {
        self.0.clone()
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for CheckoutGuard {
    fn drop(&mut self) {
        if let Some(state) = self.0.take() {
            state.finish_discard();
        }
    }
}

/// Close a session whose ownership has not been handed off yet if the
/// owning future is dropped.
///
/// `Session::start_client` spawns background tasks (recv loop, stream
/// writer, heartbeat) that each retain an `Arc<Session>`: once they exist,
/// dropping the caller's handle no longer destroys the session. When the
/// host's dial timeout cancels the open, or an early `?` returns, this
/// guard closes the session so the transport and tasks die with it.
///
/// `Drop` cannot `.await`, so the close is spawned on the session's
/// stored runtime Handle.
struct SessionCloseGuard(Option<Arc<Session>>);

impl SessionCloseGuard {
    fn new(session: Arc<Session>) -> Self {
        Self(Some(session))
    }

    /// Ownership successfully handed to the caller/pool: leave the session
    /// running.
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for SessionCloseGuard {
    fn drop(&mut self) {
        let Some(session) = self.0.take() else {
            return;
        };
        session.spawn_close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::{AnyTlsError, TlsConnectFuture};
    use std::future::Future;
    use std::task::{Context, Poll, Waker};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpStream;
    use tokio::time::Duration;

    /// `create_proxy_stream_on_tls` never touches the TLS hook (the caller
    /// supplies an already-handshaken stream), so a stub suffices.
    struct NoTls;

    impl TlsConnect for NoTls {
        fn connect(&self, _tcp: TcpStream) -> TlsConnectFuture<'_> {
            Box::pin(async { Err(AnyTlsError::Protocol("NoTls stub".into())) })
        }
    }

    /// Regression: a cancelled unpooled open must close its session — and
    /// with it the transport. The dial timeout can drop the open future
    /// after `start_client` has spawned the session's recv/writer/heartbeat
    /// tasks but before the stream is handed back; without
    /// `SessionCloseGuard` those tasks keep the session (and the whole
    /// relay leg underneath) alive indefinitely.
    ///
    /// The open's SYN/address frames are fire-and-forget now, so the last
    /// mid-open park is the session writer's permit budget. The test
    /// saturates it on a wire the peer never drains, then drops the same
    /// composite `create_proxy_stream_on_tls` builds — an armed guard
    /// around the in-flight `open_proxy_stream` future.
    #[tokio::test]
    async fn cancelled_unpooled_open_closes_session_and_transport() {
        let client = Client::new(
            "password",
            "127.0.0.1:1".to_string(),
            Arc::new(NoTls),
            PaddingFactory::default(),
        );

        // A pipe the peer never drains: the 64-byte auth record goes out,
        // then the session writer stalls mid-write and releases no
        // permits.
        let (tls_half, mut peer) = tokio::io::duplex(160);
        let session = client.session_over_transport(tls_half).await.unwrap();

        // While `buffering` holds, classified frames fold into the
        // session buffer without a wire write — the queue drains freely
        // and its permits release at once, so the budget can never
        // saturate. Queue the same flush marker a real open gets (a
        // bare `disable_buffering` would also work, but the FIFO path is
        // what production uses). Fire-and-forget: the marker's batch
        // stalls on the small pipe mid-Settings-write, so its barrier
        // never resolves — what matters is that classification disables
        // buffering before any later-enqueued data frame is classified.
        session.enqueue_flush_marker().unwrap();

        // One queued frame holds one budget permit; queueing while the
        // stalled write releases none empties the budget, so the next
        // open's SYN enqueue parks — the in-flight point a dial-timeout
        // drop lands on. Saturation is proven by a `send_data` that can
        // no longer take a permit rather than a fixed count, so the
        // interleave between the writer drain and this task can't shift
        // where the budget runs out.
        let (first_stream, _synack_rx) = session.open_stream().await.unwrap();
        let mut queued = 0;
        loop {
            let r = tokio::time::timeout(
                Duration::from_millis(100),
                first_stream.send_data(Bytes::from_static(&[7u8; 256])),
            )
            .await;
            match r {
                Ok(Ok(())) => queued += 1,
                Ok(Err(e)) => panic!("send_data failed while saturating: {e}"),
                Err(_) => break, // permit acquire pending: budget exhausted
            }
        }
        assert!(queued > 0, "the stream must queue frames before saturating");

        {
            // `create_proxy_stream_on_tls`'s armed guard + open future.
            let _dial_guard = SessionCloseGuard::new(session.clone());
            let open = Client::open_proxy_stream(&session, ("example.com".into(), 443), None);
            tokio::pin!(open);

            // The SYN enqueue must park on the saturated budget — this is
            // the in-flight point a cancelled dial leaves behind.
            let mut cx = Context::from_waker(Waker::noop());
            match open.as_mut().poll(&mut cx) {
                std::task::Poll::Pending => {}
                std::task::Poll::Ready(Ok(_)) => {
                    panic!("open must park on the saturated session writer budget; got Ready(Ok)")
                }
                std::task::Poll::Ready(Err(e)) => panic!(
                    "open must park on the saturated session writer budget; got Ready(Err({e}))"
                ),
            }
            // `open` and the armed `_dial_guard` drop at scope end:
            // the cancellation.
        }

        // The guard must close the session: writer shutdown propagates EOF
        // to the peer. Without the fix this read pends forever.
        let mut drained = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), peer.read_to_end(&mut drained))
            .await
            .expect("session close must propagate EOF to the transport")
            .expect("read_to_end must succeed once the transport closes");
        assert!(
            !drained.is_empty(),
            "auth + settings + SYN bytes must have reached the peer"
        );
    }

    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf as IoReadBuf};
    use tokio::sync::{Barrier, Mutex as TokioMutex};

    struct DialStats {
        dials: AtomicUsize,
        drops: AtomicUsize,
        drop_notify: tokio::sync::Notify,
        shutdowns: AtomicUsize,
        /// Peer write halves: tests inject remote FINs here.
        peers: TokioMutex<Vec<tokio::io::WriteHalf<tokio::io::DuplexStream>>>,
        /// Drain tasks holding the matching read halves so session writes
        /// cannot fill the 64 KiB duplex and trip CONTROL_WRITE_TIMEOUT.
        drain_handles: TokioMutex<Vec<tokio::task::JoinHandle<()>>>,
        /// Held unread peer read halves when [`Self::drain_reads`] is false.
        undrained_reads: TokioMutex<Vec<tokio::io::ReadHalf<tokio::io::DuplexStream>>>,
        /// Drain peer reads by default so sequential churn cannot stall.
        drain_reads: AtomicBool,
        /// 1-based dial index to park on, or 0.
        block_on: AtomicUsize,
        block_entered: TokioMutex<Option<Arc<Barrier>>>,
        block_release: TokioMutex<Option<tokio::sync::oneshot::Receiver<()>>>,
        pause_writes: AtomicBool,
        pause_waker: std::sync::Mutex<Option<Waker>>,
        saw_pause: tokio::sync::Notify,
        /// Inject a write error on the client transport (FIN-write failure).
        fail_writes: AtomicBool,
    }

    impl DialStats {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                dials: AtomicUsize::new(0),
                drops: AtomicUsize::new(0),
                drop_notify: tokio::sync::Notify::new(),
                shutdowns: AtomicUsize::new(0),
                peers: TokioMutex::new(Vec::new()),
                drain_handles: TokioMutex::new(Vec::new()),
                undrained_reads: TokioMutex::new(Vec::new()),
                drain_reads: AtomicBool::new(true),
                block_on: AtomicUsize::new(0),
                block_entered: TokioMutex::new(None),
                block_release: TokioMutex::new(None),
                pause_writes: AtomicBool::new(false),
                pause_waker: std::sync::Mutex::new(None),
                saw_pause: tokio::sync::Notify::new(),
                fail_writes: AtomicBool::new(false),
            })
        }
    }

    struct CountedStream {
        inner: tokio::io::DuplexStream,
        stats: Arc<DialStats>,
    }

    impl Drop for CountedStream {
        fn drop(&mut self) {
            self.stats.drops.fetch_add(1, Ordering::SeqCst);
            self.stats.drop_notify.notify_one();
        }
    }

    impl AsyncRead for CountedStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut IoReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for CountedStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if self.stats.fail_writes.load(Ordering::SeqCst) {
                return Poll::Ready(Err(std::io::Error::other("injected write failure")));
            }
            if self.stats.pause_writes.load(Ordering::SeqCst) {
                *self.stats.pause_waker.lock().unwrap() = Some(cx.waker().clone());
                self.stats.saw_pause.notify_waiters();
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            if self.stats.fail_writes.load(Ordering::SeqCst) {
                return Poll::Ready(Err(std::io::Error::other("injected write failure")));
            }
            if self.stats.pause_writes.load(Ordering::SeqCst) {
                *self.stats.pause_waker.lock().unwrap() = Some(cx.waker().clone());
                self.stats.saw_pause.notify_waiters();
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            self.stats.shutdowns.fetch_add(1, Ordering::SeqCst);
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    struct DuplexDialer {
        stats: Arc<DialStats>,
    }

    impl crate::util::TransportDialer for DuplexDialer {
        fn dial<'a>(&'a self, host: &'a str, port: u16) -> crate::util::TransportDialFuture<'a> {
            Box::pin(async move {
                assert_eq!((host, port), ("anytls.test", 443));
                let n = self.stats.dials.fetch_add(1, Ordering::SeqCst) + 1;
                if n == self.stats.block_on.load(Ordering::SeqCst) {
                    if let Some(entered) = self.stats.block_entered.lock().await.clone() {
                        entered.wait().await;
                    }
                    if let Some(release) = self.stats.block_release.lock().await.take() {
                        let _ = release.await;
                    }
                }
                let (client_half, peer_half) = tokio::io::duplex(64 * 1024);
                let (peer_read, peer_write) = tokio::io::split(peer_half);
                if self.stats.drain_reads.load(Ordering::SeqCst) {
                    let drain = tokio::spawn(async move {
                        let mut peer_read = peer_read;
                        let mut buf = [0u8; 4096];
                        loop {
                            match tokio::io::AsyncReadExt::read(&mut peer_read, &mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {}
                            }
                        }
                    });
                    self.stats.drain_handles.lock().await.push(drain);
                } else {
                    self.stats.undrained_reads.lock().await.push(peer_read);
                }
                self.stats.peers.lock().await.push(peer_write);
                Ok(Box::new(CountedStream {
                    inner: client_half,
                    stats: Arc::clone(&self.stats),
                }) as Box<dyn crate::util::SyncStream>)
            })
        }
    }

    /// Passthrough TLS over the chained stream — reaching
    /// `connect_stream` (rather than `connect`) is itself part of the
    /// assertion.
    struct PlainTls;
    impl TlsConnect for PlainTls {
        fn connect(&self, _tcp: TcpStream) -> TlsConnectFuture<'_> {
            Box::pin(async {
                Err(AnyTlsError::Protocol(
                    "PlainTls: TcpStream path must not be reached".into(),
                ))
            })
        }

        fn connect_stream(&self, stream: Box<dyn crate::util::SyncStream>) -> TlsConnectFuture<'_> {
            Box::pin(async move { Ok(Box::new(stream) as Box<dyn crate::util::AsyncStream>) })
        }
    }

    fn pooled_client(stats: &Arc<DialStats>) -> Client {
        let mut client = Client::new(
            "password",
            "anytls.test:443".to_string(),
            Arc::new(PlainTls),
            PaddingFactory::default(),
        );
        client.set_transport_dialer(Arc::new(DuplexDialer {
            stats: Arc::clone(stats),
        }) as Arc<dyn crate::util::TransportDialer>);
        client
    }

    async fn wait_pool(client: &Client, live: usize, idle: usize) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if client.session_pool().live_len() == live
                    && client.session_pool().idle_len() == idle
                {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "pool did not reach live={live} idle={idle} (live={} idle={})",
                client.session_pool().live_len(),
                client.session_pool().idle_len()
            )
        });
    }

    async fn write_wire_frames(
        peer: &mut tokio::io::WriteHalf<tokio::io::DuplexStream>,
        frames: &[(crate::protocol::Command, u32, Bytes)],
    ) {
        let mut wire = Vec::new();
        for (cmd, sid, data) in frames {
            wire.push(u8::from(*cmd));
            wire.extend_from_slice(&sid.to_be_bytes());
            wire.extend_from_slice(&(data.len() as u16).to_be_bytes());
            wire.extend_from_slice(data);
        }
        tokio::io::AsyncWriteExt::write_all(peer, &wire)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn close_with_error_locks_discard_before_releasing_buffered_fin() {
        let stats = DialStats::new();
        let client = pooled_client(&stats);
        let stream = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        let state = stream.checkout_state();
        let session = Arc::clone(stream.session());
        let stream_arc = Arc::clone(stream.stream());
        let sid = stream_arc.id();
        let mut frames = session.frame_probe();
        let payload = Bytes::from(vec![0x42; 65_535]);
        {
            let mut peers = stats.peers.lock().await;
            let peer = peers.last_mut().expect("peer");
            write_wire_frames(
                peer,
                &[
                    (crate::protocol::Command::SynAck, sid, Bytes::new()),
                    (crate::protocol::Command::Push, sid, payload.clone()),
                    (crate::protocol::Command::Fin, sid, Bytes::new()),
                ],
            )
            .await;
        }
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), frames.recv())
                .await
                .expect("SYNACK probe stalled")
                .unwrap(),
            (crate::protocol::Command::SynAck, sid, 0)
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), frames.recv())
                .await
                .expect("PSH probe stalled")
                .unwrap(),
            (crate::protocol::Command::Push, sid, payload.len())
        );

        // Keep the old reader alive and its mutex held after a partial
        // read: the regression race must not depend on reader drop or on
        // acquiring that mutex.
        let mut reader = stream_arc.read_guard().await;
        let mut first = [0u8; 32 * 1024];
        tokio::io::AsyncReadExt::read_exact(&mut reader, &mut first)
            .await
            .unwrap();
        assert_eq!(session.client_demux_snapshot().0, payload.len());

        let fin_entered = Arc::new(Barrier::new(2));
        let (fin_release_tx, fin_release_rx) = tokio::sync::oneshot::channel();
        session.hold_remote_fin(Arc::clone(&fin_entered), fin_release_rx);
        let fin_done = Arc::new(Barrier::new(2));
        let (fin_done_release_tx, fin_done_release_rx) = tokio::sync::oneshot::channel();
        session.hold_remote_fin_done(Arc::clone(&fin_done), fin_done_release_rx);

        let close_entered = Arc::new(std::sync::Barrier::new(2));
        let close_release = Arc::new(std::sync::Barrier::new(2));
        stream_arc.hold_close_with_error_after_revoke(
            Arc::clone(&close_entered),
            Arc::clone(&close_release),
        );
        let close_stream = Arc::clone(&stream_arc);
        let close_thread = std::thread::spawn(move || {
            close_stream.close_with_error(AnyTlsError::StreamClosed);
        });
        let entered = Arc::clone(&close_entered);
        tokio::task::spawn_blocking(move || entered.wait())
            .await
            .expect("close hook thread panicked");

        // The revoked slot releases recv_loop into the already-buffered FIN.
        // Let that FIN pass the owner-end point while close_with_error is
        // still paused before its own settlement.
        tokio::time::timeout(Duration::from_secs(2), fin_entered.wait())
            .await
            .expect("buffered FIN did not reach owner-end handling");
        let _ = fin_release_tx.send(());
        tokio::time::timeout(Duration::from_secs(2), fin_done.wait())
            .await
            .expect("buffered FIN did not finish owner-end handling");
        let _ = fin_done_release_tx.send(());

        let release = Arc::clone(&close_release);
        tokio::task::spawn_blocking(move || release.wait())
            .await
            .expect("close release thread panicked");
        tokio::task::spawn_blocking(move || close_thread.join())
            .await
            .expect("close join thread panicked")
            .expect("close_with_error thread panicked");

        assert!(
            state.is_completed(),
            "the contested close must settle the checkout lease"
        );
        assert!(
            !state.lease_shutdown_succeeded(),
            "close_with_error must win as discard; a buffered FIN must not return the lease"
        );
        wait_pool(&client, 0, 0).await;
        drop(reader);
    }

    #[tokio::test]
    async fn reset_revokes_a_partially_read_occupied_slot() {
        let stats = DialStats::new();
        let client = pooled_client(&stats);
        let stream = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        let session = Arc::clone(stream.session());
        let stream_arc = Arc::clone(stream.stream());
        let sid = stream_arc.id();
        let mut frames = session.frame_probe();
        let payload = Bytes::from(vec![0x33; 65_535]);
        {
            let mut peers = stats.peers.lock().await;
            let peer = peers.last_mut().expect("peer");
            write_wire_frames(
                peer,
                &[(crate::protocol::Command::Push, sid, payload.clone())],
            )
            .await;
        }
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), frames.recv())
                .await
                .expect("PSH probe stalled")
                .unwrap(),
            (crate::protocol::Command::Push, sid, payload.len())
        );
        let mut reader = stream_arc.read_guard().await;
        let mut first = vec![0u8; 32 * 1024];
        tokio::io::AsyncReadExt::read_exact(&mut reader, &mut first)
            .await
            .unwrap();
        assert_eq!(session.client_demux_snapshot().0, payload.len());

        client.reset_sessions();
        for _ in 0..100 {
            tokio::task::yield_now().await;
            if session.client_demux_snapshot().0 == 0 {
                break;
            }
        }
        assert_eq!(session.client_demux_snapshot().0, 0);
        let mut byte = [0u8; 1];
        assert_eq!(
            tokio::time::timeout(
                Duration::from_secs(2),
                tokio::io::AsyncReadExt::read(&mut reader, &mut byte),
            )
            .await
            .expect("reset revocation wake stalled")
            .unwrap(),
            0
        );
        drop(reader);
        wait_pool(&client, 0, 0).await;
    }

    /// The injected [`crate::util::TransportDialer`] path (meow-rs
    /// `dialer-proxy`): concurrent streams each own a session; sequential
    /// reuse skips the handshake; reset forces a new dial.
    #[tokio::test]
    async fn transport_dialer_sessions_pool_and_reset() {
        let stats = DialStats::new();
        let client = Arc::new(pooled_client(&stats));
        const N: usize = 4;
        let hold = Arc::new(Barrier::new(N + 1));
        let mut handles = Vec::new();
        for _ in 0..N {
            let client = Arc::clone(&client);
            let hold = Arc::clone(&hold);
            handles.push(tokio::spawn(async move {
                let stream = client
                    .create_proxy_stream(("example.com".into(), 443))
                    .await
                    .expect("concurrent open");
                hold.wait().await;
                stream
            }));
        }
        hold.wait().await;
        assert_eq!(stats.dials.load(Ordering::SeqCst), N);
        assert_eq!(client.session_pool().live_len(), N);
        assert_eq!(client.session_pool().idle_len(), 0);
        let mut session_ids = Vec::new();
        let mut streams = Vec::new();
        for handle in handles {
            let stream = handle.await.unwrap();
            session_ids.push(stream.session().id());
            streams.push(stream);
        }
        session_ids.sort_unstable();
        session_ids.dedup();
        assert_eq!(
            session_ids.len(),
            N,
            "concurrent streams use distinct sessions"
        );

        for stream in streams {
            stream.close().await;
        }
        wait_pool(&client, N, N).await;
        assert_eq!(
            stats.dials.load(Ordering::SeqCst),
            N,
            "return must not redial"
        );

        let first = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .expect("serial open");
        let first_id = first.session().id();
        first.close().await;
        wait_pool(&client, N, N).await;
        let second = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .expect("serial reuse");
        assert_eq!(second.session().id(), first_id);
        assert_eq!(stats.dials.load(Ordering::SeqCst), N);
        second.close().await;
        wait_pool(&client, N, N).await;

        client.reset_sessions();
        wait_pool(&client, 0, 0).await;
        client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .expect("a post-reset stream opens a fresh session")
            .close()
            .await;
        assert_eq!(stats.dials.load(Ordering::SeqCst), N + 1);
        wait_pool(&client, 1, 1).await;
    }

    #[tokio::test]
    async fn bare_drop_closes_transport_without_pooling() {
        let stats = DialStats::new();
        let client = pooled_client(&stats);
        let stream = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        drop(stream);
        wait_pool(&client, 0, 0).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while stats.drops.load(Ordering::SeqCst) == 0
                && stats.shutdowns.load(Ordering::SeqCst) == 0
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("bare drop must close the transport");
    }

    #[tokio::test]
    async fn close_with_error_discards_pooled_checkout() {
        let stats = DialStats::new();
        let client = pooled_client(&stats);
        let mut stream = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        let state = stream.checkout_state();

        // This is the public error-teardown path a relay can reach through
        // `PooledStream::stream()`. It bypasses FIN by design, so the lease
        // must be discarded explicitly rather than left for a FIN that will
        // never be emitted.
        stream.stream().close_with_error(AnyTlsError::StreamClosed);
        assert!(
            state.is_completed(),
            "local error teardown must settle the checkout lease"
        );
        assert!(
            !state.lease_shutdown_succeeded(),
            "error teardown is a discard, not a clean FIN shutdown"
        );

        stream.start_close();
        drop(stream);
        wait_pool(&client, 0, 0).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while stats.drops.load(Ordering::SeqCst) == 0
                && stats.shutdowns.load(Ordering::SeqCst) == 0
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("local error teardown must close the session transport");
    }

    #[tokio::test]
    async fn late_drop_after_return_does_not_close_next_checkout() {
        let stats = DialStats::new();
        let client = pooled_client(&stats);
        let mut first = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        first.start_close();
        wait_pool(&client, 1, 1).await;
        let second = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        let second_id = second.session().id();
        drop(first);
        assert_eq!(client.session_pool().live_len(), 1);
        assert!(!second.session().is_closed());
        assert_eq!(second.session().id(), second_id);
        second.close().await;
        wait_pool(&client, 1, 1).await;
        assert_eq!(stats.dials.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn local_fin_does_not_idle_before_writer_commit() {
        let stats = DialStats::new();
        let client = pooled_client(&stats);
        let stream = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        wait_pool(&client, 1, 0).await;
        stats.pause_writes.store(true, Ordering::SeqCst);
        let mut stream = stream;
        stream.start_close();
        tokio::time::timeout(Duration::from_secs(5), stats.saw_pause.notified())
            .await
            .expect("FIN must reach the paused writer");
        assert_eq!(
            client.session_pool().idle_len(),
            0,
            "must not idle before FIN commit"
        );
        assert_eq!(client.session_pool().live_len(), 1);
        stats.pause_writes.store(false, Ordering::SeqCst);
        if let Some(waker) = stats.pause_waker.lock().unwrap().take() {
            waker.wake();
        }
        wait_pool(&client, 1, 1).await;
        assert_eq!(stats.dials.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn writer_fail_during_fin_unregisters() {
        let stats = DialStats::new();
        let client = pooled_client(&stats);
        let stream = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        stats.fail_writes.store(true, Ordering::SeqCst);
        stream.close().await;
        wait_pool(&client, 0, 0).await;
    }

    #[tokio::test]
    async fn lease_shutdown_reports_committed_fin_success() {
        let stats = DialStats::new();
        let client = pooled_client(&stats);
        let mut stream = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            std::future::poll_fn(|cx| stream.poll_shutdown(cx)),
        )
        .await
        .expect("committed FIN shutdown must settle");
        assert!(result.is_ok(), "committed FIN shutdown must succeed");
        wait_pool(&client, 1, 1).await;
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            matches!(stream.poll_shutdown(&mut cx), Poll::Ready(Ok(()))),
            "a settled clean shutdown must stay Ok on repoll"
        );
    }

    #[tokio::test]
    async fn lease_shutdown_reports_fin_write_failure() {
        let stats = DialStats::new();
        let client = pooled_client(&stats);
        let mut stream = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        stats.fail_writes.store(true, Ordering::SeqCst);
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            std::future::poll_fn(|cx| stream.poll_shutdown(cx)),
        )
        .await
        .expect("failed FIN shutdown must settle");
        let err = result.expect_err("FIN write failure must not collapse to Ok");
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
        wait_pool(&client, 0, 0).await;
        let mut cx = Context::from_waker(Waker::noop());
        match stream.poll_shutdown(&mut cx) {
            Poll::Ready(Err(err)) if err.kind() == std::io::ErrorKind::BrokenPipe => {}
            other => panic!("a settled failed shutdown must keep its error on repoll: {other:?}"),
        }
    }

    #[tokio::test]
    async fn crossing_remote_fin_after_committed_local_fin_shutdown_succeeds() {
        let stats = DialStats::new();
        let client = pooled_client(&stats);
        let mut stream = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        let sid = stream.id();
        let session = Arc::clone(stream.session());

        // Stop the session writer after the local FIN's write+flush has
        // succeeded but before the writer can evict the owner.
        let write_entered = Arc::new(Barrier::new(2));
        let (write_release_tx, write_release_rx) = tokio::sync::oneshot::channel();
        session.hold_post_fin_write(Arc::clone(&write_entered), write_release_rx);
        let shutdown =
            tokio::spawn(async move { std::future::poll_fn(|cx| stream.poll_shutdown(cx)).await });
        tokio::time::timeout(Duration::from_secs(5), write_entered.wait())
            .await
            .expect("local FIN must reach the post-write/pre-evict breakpoint");

        // Inject the crossing FIN in exactly that window. `hold_remote_fin`
        // proves the peer FIN evicted the owner before the writer resumes.
        let fin_entered = Arc::new(Barrier::new(2));
        let (fin_release_tx, fin_release_rx) = tokio::sync::oneshot::channel();
        session.hold_remote_fin(Arc::clone(&fin_entered), fin_release_rx);
        {
            let mut peers = stats.peers.lock().await;
            let peer = peers.last_mut().expect("peer");
            let mut fin = [0u8; 7];
            fin[0] = u8::from(crate::protocol::Command::Fin);
            fin[1..5].copy_from_slice(&sid.to_be_bytes());
            tokio::io::AsyncWriteExt::write_all(peer, &fin)
                .await
                .unwrap();
        }
        tokio::time::timeout(Duration::from_secs(5), fin_entered.wait())
            .await
            .expect("remote FIN must evict the owner before the writer resumes");

        let _ = write_release_tx.send(());
        let _ = fin_release_tx.send(());
        let result = tokio::time::timeout(Duration::from_secs(5), shutdown)
            .await
            .expect("crossing shutdown must settle")
            .expect("shutdown task");
        assert!(
            result.is_ok(),
            "a FIN already committed to the wire must not be reclassified as a failed shutdown: {result:?}"
        );
        wait_pool(&client, 1, 1).await;
        assert_eq!(stats.dials.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn remote_fin_returns_healthy_session() {
        let stats = DialStats::new();
        let client = pooled_client(&stats);
        let stream = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        let sid = stream.id();
        {
            let mut peers = stats.peers.lock().await;
            let peer = peers.last_mut().expect("peer");
            let mut fin = [0u8; 7];
            fin[0] = u8::from(crate::protocol::Command::Fin);
            fin[1..5].copy_from_slice(&sid.to_be_bytes());
            tokio::io::AsyncWriteExt::write_all(peer, &fin)
                .await
                .unwrap();
        }
        wait_pool(&client, 1, 1).await;
        drop(stream);
        wait_pool(&client, 1, 1).await;
        assert_eq!(stats.dials.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn pure_fin_owner_end_does_not_release_opening_lease() {
        let stats = DialStats::new();
        let client = Arc::new(pooled_client(&stats));
        let first = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        let session = Arc::clone(first.session());
        first.close().await;
        wait_pool(&client, 1, 1).await;

        let open_entered = Arc::new(Barrier::new(2));
        let (open_release_tx, open_release_rx) = tokio::sync::oneshot::channel();
        session.hold_proxy_open_tail(Arc::clone(&open_entered), open_release_rx);
        let open = {
            let client = Arc::clone(&client);
            tokio::spawn(async move {
                client
                    .create_proxy_stream(("example.com".into(), 443))
                    .await
            })
        };
        tokio::time::timeout(Duration::from_secs(5), open_entered.wait())
            .await
            .expect("open must reach the post-enqueue breakpoint");

        let sid = 2u32;
        let fin_entered = Arc::new(Barrier::new(2));
        let (fin_release_tx, fin_release_rx) = tokio::sync::oneshot::channel();
        session.hold_remote_fin(Arc::clone(&fin_entered), fin_release_rx);
        let fin_done_entered = Arc::new(Barrier::new(2));
        let (fin_done_release_tx, fin_done_release_rx) = tokio::sync::oneshot::channel();
        session.hold_remote_fin_done(Arc::clone(&fin_done_entered), fin_done_release_rx);
        {
            let mut peers = stats.peers.lock().await;
            let peer = peers.last_mut().expect("peer");
            let mut wire = Vec::new();
            let mut frame = |cmd: crate::protocol::Command, data: &[u8]| {
                wire.push(u8::from(cmd));
                wire.extend_from_slice(&sid.to_be_bytes());
                wire.extend_from_slice(&(data.len() as u16).to_be_bytes());
                wire.extend_from_slice(data);
            };
            frame(crate::protocol::Command::SynAck, &[]);
            frame(crate::protocol::Command::Fin, &[]);
            tokio::io::AsyncWriteExt::write_all(peer, &wire)
                .await
                .unwrap();
        }
        tokio::time::timeout(Duration::from_secs(5), fin_entered.wait())
            .await
            .expect("remote FIN must evict the opening stream");
        let _ = fin_release_tx.send(());
        tokio::time::timeout(Duration::from_secs(5), fin_done_entered.wait())
            .await
            .expect("owner-end must fire while the open window is still open");
        assert_eq!(
            client.session_pool_counts(),
            (1, 0),
            "owner-end during the open window must not release the lease early"
        );
        let _ = open_release_tx.send(());
        let _ = fin_done_release_tx.send(());
        let opened = tokio::time::timeout(Duration::from_secs(5), open)
            .await
            .expect("open must settle")
            .expect("open task")
            .expect("a successful fast open must still return its stream");
        let mut reader = opened.stream().read_guard().await;
        let mut eof = [0u8; 1];
        assert_eq!(reader.read(&mut eof).await.unwrap(), 0);
        drop(reader);
        wait_pool(&client, 1, 1).await;
        assert_eq!(stats.dials.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn fast_success_response_survives_owner_end_install_race() {
        let stats = DialStats::new();
        let client = Arc::new(pooled_client(&stats));
        let first = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        let session = Arc::clone(first.session());
        first.close().await;
        wait_pool(&client, 1, 1).await;

        // Park handoff after the open write. The response below is then
        // already inside the session, but its FIN cannot pass the unread PSH.
        let open_entered = Arc::new(Barrier::new(2));
        let (open_release_tx, open_release_rx) = tokio::sync::oneshot::channel();
        session.hold_proxy_open_tail(Arc::clone(&open_entered), open_release_rx);
        let open = {
            let client = Arc::clone(&client);
            tokio::spawn(async move {
                client
                    .create_proxy_stream(("example.com".into(), 443))
                    .await
            })
        };
        tokio::time::timeout(Duration::from_secs(5), open_entered.wait())
            .await
            .expect("open must reach the post-enqueue breakpoint");

        let sid = 2u32;
        let payload = b"fast-response";
        {
            let mut peers = stats.peers.lock().await;
            let peer = peers.last_mut().expect("peer");
            let mut wire = Vec::new();
            let mut frame = |cmd: crate::protocol::Command, data: &[u8]| {
                wire.push(u8::from(cmd));
                wire.extend_from_slice(&sid.to_be_bytes());
                wire.extend_from_slice(&(data.len() as u16).to_be_bytes());
                wire.extend_from_slice(data);
            };
            frame(crate::protocol::Command::SynAck, &[]);
            frame(crate::protocol::Command::Push, payload);
            frame(crate::protocol::Command::Fin, &[]);
            tokio::io::AsyncWriteExt::write_all(peer, &wire)
                .await
                .unwrap();
        }

        // Handoff must not wait for either payload consumption or the FIN
        // behind it. Only after the application drains the PSH may FIN/EOF
        // and the checkout's owner-end settlement proceed.
        let _ = open_release_tx.send(());
        let opened = tokio::time::timeout(Duration::from_secs(5), open)
            .await
            .expect("handoff must not wait for payload consumption or FIN")
            .expect("open task")
            .expect("a successful fast open must still return its stream");
        assert_eq!(
            client.session_pool_counts(),
            (1, 0),
            "the lease must not return before the unread payload's FIN is processed"
        );

        let mut reader = opened.stream().read_guard().await;
        let mut response = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(2), reader.read_exact(&mut response))
            .await
            .expect("payload read stalled")
            .unwrap();
        assert_eq!(&response, payload);
        let mut eof = [0u8; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), reader.read(&mut eof))
                .await
                .expect("EOF after FIN stalled")
                .unwrap(),
            0,
            "the preserved terminal state must publish EOF after the response"
        );
        drop(reader);
        wait_pool(&client, 1, 1).await;
        assert_eq!(stats.dials.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn fast_response_survives_session_eof_before_handoff() {
        let stats = DialStats::new();
        let client = Arc::new(pooled_client(&stats));
        let first = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        let session = Arc::clone(first.session());
        first.close().await;
        wait_pool(&client, 1, 1).await;

        let open_entered = Arc::new(Barrier::new(2));
        let (open_release_tx, open_release_rx) = tokio::sync::oneshot::channel();
        session.hold_proxy_open_tail(Arc::clone(&open_entered), open_release_rx);
        let open = {
            let client = Arc::clone(&client);
            tokio::spawn(async move {
                client
                    .create_proxy_stream(("example.com".into(), 443))
                    .await
            })
        };
        tokio::time::timeout(Duration::from_secs(5), open_entered.wait())
            .await
            .expect("open must reach the post-enqueue breakpoint");

        let sid = 2u32;
        let payload = b"fast-response-before-eof";
        {
            let mut peers = stats.peers.lock().await;
            let peer = peers.last_mut().expect("peer");
            let mut wire = Vec::new();
            let mut frame = |cmd: crate::protocol::Command, data: &[u8]| {
                wire.push(u8::from(cmd));
                wire.extend_from_slice(&sid.to_be_bytes());
                wire.extend_from_slice(&(data.len() as u16).to_be_bytes());
                wire.extend_from_slice(data);
            };
            frame(crate::protocol::Command::SynAck, &[]);
            frame(crate::protocol::Command::Push, payload);
            frame(crate::protocol::Command::Fin, &[]);
            tokio::io::AsyncWriteExt::write_all(peer, &wire)
                .await
                .unwrap();
            tokio::io::AsyncWriteExt::shutdown(peer).await.unwrap();
        }

        // Transport EOF is behind the payload in the same ordered stream.
        // The open handoff therefore must not wait for session close first.
        let _ = open_release_tx.send(());
        let opened = tokio::time::timeout(Duration::from_secs(5), open)
            .await
            .expect("handoff must not wait for transport EOF behind the payload")
            .expect("open task")
            .expect("clean response already received before EOF must be delivered");
        let mut reader = opened.stream().read_guard().await;
        let mut response = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(2), reader.read_exact(&mut response))
            .await
            .expect("payload read stalled")
            .unwrap();
        assert_eq!(&response, payload);
        let mut eof = [0u8; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), reader.read(&mut eof))
                .await
                .expect("EOF after transport close stalled")
                .unwrap(),
            0
        );
        drop(reader);
        tokio::time::timeout(Duration::from_secs(5), session.wait_closed())
            .await
            .expect("transport EOF must close the same-generation session after the payload");
        wait_pool(&client, 0, 0).await;
        assert_eq!(stats.dials.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn discard_interrupts_sleeping_heartbeat_and_drops_transport() {
        let stats = DialStats::new();
        let client = pooled_client(&stats);
        let (client_half, peer_half) = tokio::io::duplex(64 * 1024);
        let (mut peer_read, peer_write) = tokio::io::split(peer_half);
        let drain = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while matches!(peer_read.read(&mut buf).await, Ok(n) if n > 0) {}
        });
        let (reader, writer) = tokio::io::split(CountedStream {
            inner: client_half,
            stats: Arc::clone(&stats),
        });
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            PaddingFactory::default().into_shared(),
            Some(SessionHeartbeatConfig {
                interval: Duration::from_secs(60),
                timeout: Duration::from_secs(60),
            }),
        ));
        let mut probe = session.heartbeat_wait_probe();
        Arc::clone(&session).start_client().await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match probe.recv().await {
                    Some(1) => break,
                    Some(_) => {}
                    None => panic!("heartbeat task exited before its first sleep"),
                }
            }
        })
        .await
        .expect("heartbeat must reach its first post-write sleep");

        let pool = client.session_pool();
        let checkout = pool
            .register_checked_out(Arc::clone(&session), pool.generation())
            .expect("register heartbeat session");
        pool.discard_checkout(&checkout);
        drop(checkout);
        drop(session);
        tokio::time::timeout(Duration::from_secs(2), async {
            while stats.drops.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("discard must not wait for the 60s heartbeat tick to drop the transport");
        drop(peer_write);
        drain.abort();
    }

    #[tokio::test]
    async fn close_between_heartbeat_write_and_resubscribe_exits_heartbeat() {
        let stats = DialStats::new();
        let (client_half, peer_half) = tokio::io::duplex(64 * 1024);
        let (mut peer_read, peer_write) = tokio::io::split(peer_half);
        let drain = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while matches!(peer_read.read(&mut buf).await, Ok(n) if n > 0) {}
        });
        let (reader, writer) = tokio::io::split(CountedStream {
            inner: client_half,
            stats: Arc::clone(&stats),
        });
        let session = Arc::new(Session::new_client(
            reader,
            writer,
            PaddingFactory::default().into_shared(),
            Some(SessionHeartbeatConfig {
                interval: Duration::from_secs(60),
                timeout: Duration::from_secs(60),
            }),
        ));
        let mut probe = session.heartbeat_wait_probe();
        let (arrived_tx, arrived_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        session.hold_heartbeat_post_write(arrived_tx, release_rx);
        Arc::clone(&session).start_client().await.unwrap();
        // `start_client` returns without yielding after spawning the loop on
        // this current-thread runtime, so buffering is off before the first
        // heartbeat can be classified into the initial Settings buffer.
        session.disable_buffering();
        tokio::time::timeout(Duration::from_secs(5), arrived_rx)
            .await
            .expect("heartbeat must reach the post-write hold")
            .expect("heartbeat post-write hold sender must stay alive");
        assert_eq!(
            probe.try_recv().ok(),
            Some(0),
            "the first heartbeat wait must be reported before its first write"
        );

        // The heartbeat is parked after consuming its write completion and
        // before creating the next Notified. Publish close in exactly the
        // broadcast-loss window, then let it continue.
        session.close().await.unwrap();
        let _ = release_tx.send(());
        drop(session);

        let drop_wait = stats.drop_notify.notified();
        tokio::pin!(drop_wait);
        let mut resubscribed = None;
        tokio::select! {
            biased;
            event = probe.recv() => {
                if event.is_some() {
                    resubscribed = event;
                }
            }
            _ = &mut drop_wait => {}
            _ = tokio::time::sleep(Duration::from_secs(2)) => {
                panic!("closed session did not settle before the failure deadline")
            }
        }
        if let Ok(event) = probe.try_recv() {
            resubscribed = Some(event);
        }
        assert_eq!(
            resubscribed, None,
            "heartbeat re-entered its close wait after the close broadcast"
        );
        assert!(
            stats.drops.load(Ordering::SeqCst) > 0,
            "closed session must drop its transport promptly"
        );
        drop(peer_write);
        drain.abort();
    }

    #[tokio::test]
    async fn remote_fin_closes_write_side_before_eof_publication() {
        let stats = DialStats::new();
        let client = pooled_client(&stats);
        let stream = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        let sid = stream.id();
        let entered = Arc::new(Barrier::new(2));
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        stream
            .session()
            .hold_remote_fin(Arc::clone(&entered), release_rx);
        {
            let mut peers = stats.peers.lock().await;
            let peer = peers.last_mut().expect("peer");
            let mut fin = [0u8; 7];
            fin[0] = u8::from(crate::protocol::Command::Fin);
            fin[1..5].copy_from_slice(&sid.to_be_bytes());
            tokio::io::AsyncWriteExt::write_all(peer, &fin)
                .await
                .unwrap();
        }
        tokio::time::timeout(Duration::from_secs(5), entered.wait())
            .await
            .expect("remote FIN must reach the pre-EOF breakpoint");
        assert!(
            stream.stream().is_closed(),
            "write side must already be terminated before EOF is published"
        );
        {
            let mut reader = stream.stream().reader().try_lock().expect("reader free");
            let mut backing = [0u8; 1];
            let mut buf = IoReadBuf::new(&mut backing);
            let mut cx = Context::from_waker(Waker::noop());
            assert!(
                Pin::new(&mut *reader)
                    .poll_read(&mut cx, &mut buf)
                    .is_pending(),
                "receive sender must still be alive at the breakpoint"
            );
        }
        // The application-side EOF/Drop path can now race in. Because the
        // write side was already terminated, this close must not enqueue a
        // self-induced FIN that `close_locally` later mistakes for a lease
        // whose transport write is still outstanding.
        stream.stream().close();
        drop(release_tx);
        wait_pool(&client, 1, 1).await;
        drop(stream);
        wait_pool(&client, 1, 1).await;
        assert_eq!(stats.dials.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn returned_stream_shutdown_does_not_wait_for_next_tenant_backpressure() {
        let stats = DialStats::new();
        let client = pooled_client(&stats);
        let mut first = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        let sid = first.id();
        {
            let mut peers = stats.peers.lock().await;
            let peer = peers.last_mut().expect("peer");
            let mut fin = [0u8; 7];
            fin[0] = u8::from(crate::protocol::Command::Fin);
            fin[1..5].copy_from_slice(&sid.to_be_bytes());
            tokio::io::AsyncWriteExt::write_all(peer, &fin)
                .await
                .unwrap();
        }
        wait_pool(&client, 1, 1).await;

        let second = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        assert_eq!(second.session().id(), first.session().id());
        stats.pause_writes.store(true, Ordering::SeqCst);
        second
            .stream()
            .send_data(Bytes::from_static(b"next tenant"))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), stats.saw_pause.notified())
            .await
            .expect("next tenant must backpressure the shared writer");

        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            matches!(first.poll_shutdown(&mut cx), Poll::Ready(Ok(()))),
            "returned lease shutdown must not enqueue/wait behind the new tenant"
        );

        stats.pause_writes.store(false, Ordering::SeqCst);
        if let Some(waker) = stats.pause_waker.lock().unwrap().take() {
            waker.wake();
        }
        second.close().await;
        wait_pool(&client, 1, 1).await;
        assert_eq!(stats.dials.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn open_stream_failure_does_not_leak() {
        let stats = DialStats::new();
        let client = pooled_client(&stats);
        let first = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        let session = Arc::clone(first.session());
        session.fail_next_open_stream();
        first.close().await;
        wait_pool(&client, 1, 1).await;
        assert!(
            !session.is_closed(),
            "injected open_stream failure must hit a live session"
        );
        let err = client
            .create_proxy_stream(("example.com".into(), 443))
            .await;
        assert!(
            err.is_err(),
            "create_proxy_stream must surface open_stream failure"
        );
        wait_pool(&client, 0, 0).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while stats.drops.load(Ordering::SeqCst) == 0
                && stats.shutdowns.load(Ordering::SeqCst) == 0
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("open_stream failure must close the transport");
    }

    #[tokio::test]
    async fn open_proxy_stream_failure_discards_checkout() {
        let stats = DialStats::new();
        let client = pooled_client(&stats);
        let err = client.create_proxy_stream(("x".repeat(256), 443)).await;
        assert!(err.is_err());
        wait_pool(&client, 0, 0).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while stats.drops.load(Ordering::SeqCst) == 0
                && stats.shutdowns.load(Ordering::SeqCst) == 0
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("failed open must close the transport");
    }

    #[tokio::test]
    async fn unpublished_session_cancel_does_not_leak() {
        let stats = DialStats::new();
        let client = Arc::new(pooled_client(&stats));
        let entered = Arc::new(Barrier::new(2));
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        client
            .set_pre_publish_park(Arc::clone(&entered), release_rx)
            .await;
        let task = {
            let client = Arc::clone(&client);
            tokio::spawn(async move {
                client
                    .create_proxy_stream(("example.com".into(), 443))
                    .await
            })
        };
        entered.wait().await;
        task.abort();
        drop(release_tx);
        wait_pool(&client, 0, 0).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while stats.drops.load(Ordering::SeqCst) == 0
                && stats.shutdowns.load(Ordering::SeqCst) == 0
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("unpublished cancel must close the transport");
    }

    #[tokio::test]
    async fn reset_closes_busy_idle_and_inflight_old_generation() {
        let stats = DialStats::new();
        let client = Arc::new(pooled_client(&stats));
        let busy = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        wait_pool(&client, 1, 0).await;

        // Park the old-generation dial while idle is still empty so checkout
        // misses and the inflight future actually dials. Opening idle first
        // would let inflight steal that session and never reach the barrier.
        let entered = Arc::new(Barrier::new(2));
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        stats.block_on.store(2, Ordering::SeqCst);
        *stats.block_entered.lock().await = Some(Arc::clone(&entered));
        *stats.block_release.lock().await = Some(release_rx);

        let inflight = {
            let client = Arc::clone(&client);
            tokio::spawn(async move {
                client
                    .create_proxy_stream(("example.com".into(), 443))
                    .await
            })
        };
        entered.wait().await;
        assert_eq!(stats.dials.load(Ordering::SeqCst), 2);

        let idle = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        idle.close().await;
        wait_pool(&client, 2, 1).await;
        assert_eq!(stats.dials.load(Ordering::SeqCst), 3);

        client.reset_sessions();
        wait_pool(&client, 0, 0).await;
        tokio::time::timeout(Duration::from_secs(5), busy.session().wait_closed())
            .await
            .expect("reset closes the busy session");
        drop(release_tx);
        let result = inflight.await.expect("join");
        assert!(
            result.is_err(),
            "old-generation dial must not deliver a stream"
        );
        wait_pool(&client, 0, 0).await;

        let fresh = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .expect("new-generation dial works");
        assert_eq!(client.session_pool().live_len(), 1);
        drop(busy);
        wait_pool(&client, 1, 0).await;
        fresh.close().await;
        wait_pool(&client, 1, 1).await;
    }

    #[tokio::test]
    async fn reset_during_open_rejects_stale_handoff() {
        let stats = DialStats::new();
        let client = Arc::new(pooled_client(&stats));
        let first = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        let session = Arc::clone(first.session());
        first.close().await;
        wait_pool(&client, 1, 1).await;

        let open_entered = Arc::new(Barrier::new(2));
        let (open_release_tx, open_release_rx) = tokio::sync::oneshot::channel();
        session.hold_proxy_open_tail(Arc::clone(&open_entered), open_release_rx);
        let open = {
            let client = Arc::clone(&client);
            tokio::spawn(async move {
                client
                    .create_proxy_stream(("example.com".into(), 443))
                    .await
            })
        };
        tokio::time::timeout(Duration::from_secs(5), open_entered.wait())
            .await
            .expect("open must reach the post-enqueue breakpoint");

        client.reset_sessions();
        tokio::time::timeout(Duration::from_secs(5), session.wait_closed())
            .await
            .expect("reset must close the checked-out old session");
        let _ = open_release_tx.send(());
        let result = tokio::time::timeout(Duration::from_secs(5), open)
            .await
            .expect("open must settle")
            .expect("open task");
        assert!(
            matches!(&result, Err(AnyTlsError::SessionClosed)),
            "a reset before handoff must reject the stale generation, got {}",
            result
                .err()
                .map(|error| error.to_string())
                .unwrap_or_else(|| "Ok(PooledStream)".to_string())
        );
        wait_pool(&client, 0, 0).await;
        assert_eq!(stats.dials.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn ten_thousand_short_streams_reuse_one_session() {
        let stats = DialStats::new();
        let client = pooled_client(&stats);
        for i in 0..10_000 {
            let stream = client
                .create_proxy_stream(("example.com".into(), 443))
                .await
                .unwrap_or_else(|e| panic!("stream {i}: {e}"));
            assert!(
                client.session_pool().live_len() <= 1,
                "live grew to {} at {i}",
                client.session_pool().live_len()
            );
            assert!(
                client.session_pool().idle_len() <= 1,
                "idle grew to {} at {i}",
                client.session_pool().idle_len()
            );
            stream.close().await;
            wait_pool(&client, 1, 1).await;
        }
        assert_eq!(stats.dials.load(Ordering::SeqCst), 1);
        client.reset_sessions();
        wait_pool(&client, 0, 0).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let dials = stats.dials.load(Ordering::SeqCst);
                let drops = stats.drops.load(Ordering::SeqCst);
                let shutdowns = stats.shutdowns.load(Ordering::SeqCst);
                if drops >= dials || shutdowns >= dials {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("reset must close the remaining transport");
        assert_eq!(client.session_pool().live_len(), 0);
        assert_eq!(client.session_pool().idle_len(), 0);
    }

    #[tokio::test]
    async fn create_proxy_stream_on_tls_does_not_touch_the_pool() {
        let stats = DialStats::new();
        let client = pooled_client(&stats);
        let (tls_half, mut peer) = tokio::io::duplex(64 * 1024);
        let (stream, session) = client
            .create_proxy_stream_on_tls(tls_half, ("example.com".into(), 443))
            .await
            .unwrap();
        assert_eq!(client.session_pool().live_len(), 0);
        assert_eq!(client.session_pool().idle_len(), 0);
        assert_eq!(stats.dials.load(Ordering::SeqCst), 0);
        drop(stream);
        session.close().await.unwrap();
        let mut drained = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), peer.read_to_end(&mut drained))
            .await
            .expect("unpooled session close must shut the transport")
            .unwrap();
        assert_eq!(client.session_pool().live_len(), 0);
        assert_eq!(client.session_pool().idle_len(), 0);
    }

    #[tokio::test]
    async fn open_proxy_stream_cancel_discards_checkout() {
        let stats = DialStats::new();
        stats.drain_reads.store(false, Ordering::SeqCst);
        let client = Arc::new(pooled_client(&stats));
        let first = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        let session = Arc::clone(first.session());
        first.close().await;
        wait_pool(&client, 1, 1).await;

        // Fill the writer budget so the next SYN enqueue parks inside
        // production `open_proxy_stream` (fire-and-forget frames do not
        // wait on pause_writes).
        session.enqueue_flush_marker().unwrap();
        let (extra, _synack_rx) = session.open_stream().await.unwrap();
        loop {
            let r = tokio::time::timeout(
                Duration::from_millis(100),
                extra.send_data(Bytes::from_static(&[7u8; 256])),
            )
            .await;
            match r {
                Ok(Ok(())) => {}
                Ok(Err(e)) => panic!("send_data failed while saturating: {e}"),
                Err(_) => break,
            }
        }

        let task = {
            let client = Arc::clone(&client);
            tokio::spawn(async move {
                client
                    .create_proxy_stream(("example.com".into(), 443))
                    .await
            })
        };
        wait_pool(&client, 1, 0).await;
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if !task.is_finished() {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("create_proxy_stream must stay pending in open_proxy_stream");
        task.abort();
        wait_pool(&client, 0, 0).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while stats.drops.load(Ordering::SeqCst) == 0
                && stats.shutdowns.load(Ordering::SeqCst) == 0
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cancelled create_proxy_stream must close the transport");
    }

    #[tokio::test]
    async fn synack_error_discards_pooled_session() {
        let stats = DialStats::new();
        let client = pooled_client(&stats);
        let stream = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        let sid = stream.id();
        wait_pool(&client, 1, 0).await;
        {
            let mut peers = stats.peers.lock().await;
            let peer = peers.last_mut().expect("peer");
            let msg = b"refused";
            let mut synack_err = Vec::with_capacity(7 + msg.len());
            synack_err.push(u8::from(crate::protocol::Command::SynAck));
            synack_err.extend_from_slice(&sid.to_be_bytes());
            synack_err.extend_from_slice(&(msg.len() as u16).to_be_bytes());
            synack_err.extend_from_slice(msg);
            tokio::io::AsyncWriteExt::write_all(peer, &synack_err)
                .await
                .unwrap();
        }
        wait_pool(&client, 0, 0).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while stats.drops.load(Ordering::SeqCst) == 0
                && stats.shutdowns.load(Ordering::SeqCst) == 0
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("SynAck-error eviction must close the transport");
        drop(stream);
        wait_pool(&client, 0, 0).await;
        assert_eq!(stats.dials.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn owner_end_defers_lease_return_until_open_window_closes() {
        let session = Arc::new(Session::new_client(
            tokio::io::empty(),
            tokio::io::sink(),
            PaddingFactory::default().into_shared(),
            None,
        ));
        let pool = SessionPool::new();
        let checkout = pool
            .register_checked_out(Arc::clone(&session), pool.generation())
            .expect("register");
        let state = CheckoutState::from_checkout(Arc::downgrade(pool.inner()), checkout);
        let gate = OwnerEndGate::new_open(&state);
        let window = OwnerEndOpenWindow(Arc::clone(&gate));

        gate.fire(OwnerEnd::RemoteFin);
        assert!(
            !state.is_completed(),
            "owner-end during the open window must not settle the lease"
        );
        assert_eq!(pool.idle_len(), 0);
        drop(window);
        assert!(
            state.is_completed(),
            "closing the open window must release the deferred owner-end"
        );
        assert!(state.lease_shutdown_succeeded());
        assert_eq!(pool.idle_len(), 1);
    }

    #[tokio::test]
    async fn owner_end_callback_does_not_keep_checkout_alive() {
        let session = Arc::new(Session::new_client(
            tokio::io::empty(),
            tokio::io::sink(),
            PaddingFactory::default().into_shared(),
            None,
        ));
        let (stream, _synack) = session.open_stream().await.unwrap();
        let pool = SessionPool::new();
        let checkout = pool
            .register_checked_out(Arc::clone(&session), pool.generation())
            .expect("register");
        let state = CheckoutState::from_checkout(Arc::downgrade(pool.inner()), checkout);
        let install = Client::owner_end_install(&state);
        let gate = Arc::clone(&install.gate);
        assert!(
            state
                .session()
                .try_install_owner_end(&stream, install.callback, install.confirm)
                .await
                .is_ok(),
            "owner-end must install on the live stream"
        );
        gate.close_open_window();
        let weak_state = Arc::downgrade(&state);
        let session_count = Arc::strong_count(&session);
        drop(state);
        assert!(
            weak_state.upgrade().is_none(),
            "owner-end callback must hold Weak<CheckoutState>, not Arc"
        );
        assert_eq!(
            Arc::strong_count(&session),
            session_count - 1,
            "dropping CheckoutState must drop its Session ref"
        );
        if let Some(callback) = stream.take_owner_end() {
            callback(OwnerEnd::Discard);
        }
    }

    #[tokio::test]
    async fn dropped_create_stream_checkout_closes_session() {
        let stats = DialStats::new();
        let client = pooled_client(&stats);
        let checkout = client.create_stream().await.expect("dialled checkout");
        assert_eq!(client.session_pool().live_len(), 1);
        assert_eq!(client.session_pool().idle_len(), 0);
        drop(checkout);
        wait_pool(&client, 0, 0).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while stats.drops.load(Ordering::SeqCst) == 0
                && stats.shutdowns.load(Ordering::SeqCst) == 0
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("dropped Checkout must close the transport");
    }

    #[tokio::test]
    async fn off_runtime_start_close_returns_session_to_idle() {
        let stats = DialStats::new();
        let client = pooled_client(&stats);
        let stream = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        wait_pool(&client, 1, 0).await;
        let joined = std::thread::spawn(move || {
            let mut stream = stream;
            stream.start_close();
        })
        .join();
        assert!(joined.is_ok(), "off-runtime start_close must not panic");
        wait_pool(&client, 1, 1).await;
        assert_eq!(
            stats.dials.load(Ordering::SeqCst),
            1,
            "adapter Drop/start_close must return the session, not redial"
        );
        let reused = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        assert_eq!(stats.dials.load(Ordering::SeqCst), 1);
        reused.close().await;
        wait_pool(&client, 1, 1).await;
    }

    #[tokio::test]
    async fn off_runtime_drop_without_recv_loop_shuts_writer() {
        let stats = DialStats::new();
        let client = pooled_client(&stats);
        let (writer, _peer) = tokio::io::duplex(64 * 1024);
        let session = Arc::new(Session::new_client(
            tokio::io::empty(),
            CountedStream {
                inner: writer,
                stats: Arc::clone(&stats),
            },
            PaddingFactory::default().into_shared(),
            None,
        ));
        let checkout = client
            .session_pool()
            .register_checked_out(Arc::clone(&session), client.session_pool().generation())
            .expect("register");
        assert_eq!(client.session_pool().live_len(), 1);
        assert_eq!(client.session_pool().idle_len(), 0);
        let joined = std::thread::spawn(move || {
            drop(checkout);
        })
        .join();
        assert!(joined.is_ok(), "off-runtime Checkout Drop must not panic");
        wait_pool(&client, 0, 0).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while stats.shutdowns.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("off-runtime Drop without recv_loop must poll_shutdown the writer");
        assert!(
            stats.shutdowns.load(Ordering::SeqCst) >= 1,
            "initiate_close alone must not satisfy this pin"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn close_await_then_immediate_open_reuses_session() {
        let stats = DialStats::new();
        let client = pooled_client(&stats);
        let first = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        let first_id = first.session().id();
        let state = first.checkout_state();
        let entered = Arc::new(std::sync::Barrier::new(2));
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        first.hold_finish_return(Arc::clone(&entered), release_rx);

        let close = tokio::spawn(async move {
            first.close().await;
        });
        entered.wait();
        assert!(
            !state.is_completed(),
            "finish_return must not settle before return_checkout"
        );
        assert_eq!(
            client.session_pool().idle_len(),
            0,
            "idle must stay empty while finish_return is parked"
        );
        assert!(
            !close.is_finished(),
            "close().await must stay pending until return_checkout finishes"
        );
        drop(release_tx);
        close.await.expect("close task");
        let second = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .expect("immediate open after close().await");
        assert_eq!(
            second.session().id(),
            first_id,
            "close().await must settle idle before returning"
        );
        assert_eq!(stats.dials.load(Ordering::SeqCst), 1);
        assert_eq!(client.session_pool().live_len(), 1);
        assert_eq!(client.session_pool().idle_len(), 0);
        second.close().await;
        wait_pool(&client, 1, 1).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn close_after_start_close_waits_for_return() {
        let stats = DialStats::new();
        let client = pooled_client(&stats);
        let mut first = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        let first_id = first.session().id();
        let state = first.checkout_state();
        let entered = Arc::new(std::sync::Barrier::new(2));
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        first.hold_finish_return(Arc::clone(&entered), release_rx);
        first.start_close();
        let close = tokio::spawn(async move {
            first.close().await;
        });
        entered.wait();
        assert!(
            !state.is_completed(),
            "finish_return must not settle before return_checkout"
        );
        assert!(
            !close.is_finished(),
            "close().await after start_close must wait for return"
        );
        drop(release_tx);
        close.await.expect("close task");
        let second = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .expect("serial open after close().await");
        assert_eq!(
            second.session().id(),
            first_id,
            "close().await after start_close must settle idle before returning"
        );
        assert_eq!(stats.dials.load(Ordering::SeqCst), 1);
        second.close().await;
        wait_pool(&client, 1, 1).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closing_checkout_micro_wait_reuses_returning_session() {
        let stats = DialStats::new();
        let client = pooled_client(&stats);
        let mut first = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        let first_id = first.session().id();

        first.start_close();
        let second = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .expect("open racing start_close");
        assert_eq!(
            second.session().id(),
            first_id,
            "closing micro-wait must reuse the returning warm session"
        );
        assert_eq!(stats.dials.load(Ordering::SeqCst), 1);
        second.close().await;
        wait_pool(&client, 1, 1).await;
    }

    #[tokio::test(start_paused = true)]
    async fn closing_checkout_discard_wakes_waiter_to_redial() {
        let stats = DialStats::new();
        let client = Arc::new(pooled_client(&stats));
        let mut first = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        let first_id = first.session().id();

        stats.pause_writes.store(true, Ordering::SeqCst);
        first.start_close();
        stats.saw_pause.notified().await;

        let waiter_client = Arc::clone(&client);
        let waiter = tokio::spawn(async move {
            waiter_client
                .create_proxy_stream(("example.com".into(), 443))
                .await
        });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());

        stats.pause_writes.store(false, Ordering::SeqCst);
        let _ = first.session().close().await;

        let second = waiter.await.unwrap().unwrap();
        assert_ne!(second.session().id(), first_id);
        assert_eq!(stats.dials.load(Ordering::SeqCst), 2);
        second.close().await;
        wait_pool(&client, 1, 1).await;
    }

    #[tokio::test]
    async fn concurrent_opens_beyond_closing_count_bypass_micro_wait() {
        let stats = DialStats::new();
        let client = Arc::new(pooled_client(&stats));
        let mut first = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        let first_id = first.session().id();

        stats.pause_writes.store(true, Ordering::SeqCst);
        first.start_close();
        tokio::time::timeout(Duration::from_secs(2), stats.saw_pause.notified())
            .await
            .unwrap();

        let attempt = client.session_pool().checkout_or_claim_closing_wait();
        let CheckoutAttempt::WaitClosing(_claimed) = attempt else {
            panic!("expected WaitClosing slot for the single closing session");
        };
        assert!(matches!(
            client.session_pool().checkout_or_claim_closing_wait(),
            CheckoutAttempt::Dial(_)
        ));
        drop(_claimed);

        stats.pause_writes.store(false, Ordering::SeqCst);
        if let Some(waker) = stats.pause_waker.lock().unwrap().take() {
            waker.wake();
        }
        let reused = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        assert_eq!(reused.session().id(), first_id);
        assert_eq!(stats.dials.load(Ordering::SeqCst), 1);
        reused.close().await;
        wait_pool(&client, 1, 1).await;
    }

    #[test]
    fn client_constructs_outside_tokio_runtime() {
        let client = Client::new(
            "password",
            "anytls.test:443".to_string(),
            Arc::new(PlainTls),
            PaddingFactory::default(),
        );
        assert_eq!(client.session_pool_counts(), (0, 0));
        assert!(!client.has_cleanup_task());
    }

    #[tokio::test]
    async fn disable_reuse_dials_per_stream_closes_on_return_and_honors_reset() {
        let stats = DialStats::new();
        let mut client = Client::with_pool_config(
            "password",
            "anytls.test:443".to_string(),
            Arc::new(PlainTls),
            PaddingFactory::default(),
            SessionPoolConfig {
                disable_reuse: true,
                ..SessionPoolConfig::default()
            },
        );
        client.set_transport_dialer(Arc::new(DuplexDialer {
            stats: Arc::clone(&stats),
        }));

        let mut first = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        let first_id = first.session().id();
        assert_eq!(client.session_pool_counts(), (1, 0));
        assert!(!client.has_cleanup_task());

        let shutdown = tokio::time::timeout(
            Duration::from_secs(2),
            std::future::poll_fn(|cx| first.poll_shutdown(cx)),
        )
        .await
        .expect("shutdown must settle");
        assert!(shutdown.is_ok(), "clean FIN commit must succeed");
        wait_pool(&client, 0, 0).await;
        assert!(!client.has_cleanup_task());

        let second = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        assert_ne!(second.session().id(), first_id);
        assert_eq!(stats.dials.load(Ordering::SeqCst), 2);
        let sid = second.id();
        {
            let mut peers = stats.peers.lock().await;
            let peer = peers.last_mut().expect("peer");
            write_wire_frames(
                peer,
                &[
                    (crate::protocol::Command::SynAck, sid, Bytes::new()),
                    (
                        crate::protocol::Command::Push,
                        sid,
                        Bytes::from_static(b"one-shot-payload"),
                    ),
                    (crate::protocol::Command::Fin, sid, Bytes::new()),
                ],
            )
            .await;
        }
        let mut reader = second.stream().read_guard().await;
        let mut buf = [0u8; 16];
        tokio::io::AsyncReadExt::read_exact(&mut reader, &mut buf)
            .await
            .unwrap();
        assert_eq!(&buf, b"one-shot-payload");
        let mut eof = [0u8; 1];
        assert_eq!(
            tokio::io::AsyncReadExt::read(&mut reader, &mut eof)
                .await
                .unwrap(),
            0
        );
        drop(reader);
        wait_pool(&client, 0, 0).await;
        assert!(!client.has_cleanup_task());

        let active = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        let active_session = Arc::clone(active.session());
        assert_eq!(client.session_pool_counts(), (1, 0));
        client.reset_sessions();
        wait_pool(&client, 0, 0).await;
        tokio::time::timeout(Duration::from_secs(2), active_session.wait_closed())
            .await
            .expect("reset_sessions must close active disable_reuse session");
    }

    #[tokio::test(start_paused = true)]
    async fn active_stream_survives_heartbeat_when_idle_timeout_at_or_below_check_interval() {
        for idle_timeout in [Duration::from_secs(30), Duration::from_secs(5)] {
            let (client_half, mut peer_half) = tokio::io::duplex(64 * 1024);
            let peer_task = tokio::spawn(async move {
                let mut auth_hdr = [0u8; 34];
                if tokio::io::AsyncReadExt::read_exact(&mut peer_half, &mut auth_hdr)
                    .await
                    .is_err()
                {
                    return;
                }
                let pad_len = u16::from_be_bytes([auth_hdr[32], auth_hdr[33]]) as usize;
                let mut pad = vec![0u8; pad_len];
                if tokio::io::AsyncReadExt::read_exact(&mut peer_half, &mut pad)
                    .await
                    .is_err()
                {
                    return;
                }
                loop {
                    let mut header = [0u8; 7];
                    if tokio::io::AsyncReadExt::read_exact(&mut peer_half, &mut header)
                        .await
                        .is_err()
                    {
                        break;
                    }
                    let cmd = crate::protocol::Command::from(header[0]);
                    let sid = u32::from_be_bytes(header[1..5].try_into().unwrap());
                    let len = u16::from_be_bytes([header[5], header[6]]) as usize;
                    let mut data = vec![0u8; len];
                    if tokio::io::AsyncReadExt::read_exact(&mut peer_half, &mut data)
                        .await
                        .is_err()
                    {
                        break;
                    }
                    if cmd == crate::protocol::Command::HeartRequest {
                        let mut resp = [0u8; 7];
                        resp[0] = u8::from(crate::protocol::Command::HeartResponse);
                        resp[1..5].copy_from_slice(&sid.to_be_bytes());
                        if tokio::io::AsyncWriteExt::write_all(&mut peer_half, &resp)
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            });

            let client = Client::with_pool_config(
                "password",
                "anytls.test:443".to_string(),
                Arc::new(PlainTls),
                PaddingFactory::default(),
                SessionPoolConfig {
                    check_interval: Duration::from_secs(30),
                    idle_timeout,
                    min_idle_sessions: 0,
                    disable_reuse: false,
                },
            );
            let (_stream, session) = client
                .create_proxy_stream_on_tls(client_half, ("example.com".into(), 443))
                .await
                .unwrap();
            for _ in 0..4 {
                tokio::time::advance(Duration::from_secs(30) + Duration::from_millis(25)).await;
                for _ in 0..10 {
                    tokio::task::yield_now().await;
                }
                assert!(
                    !session.is_closed(),
                    "active session with idle_timeout={idle_timeout:?} must survive answered heartbeats"
                );
            }

            peer_task.abort();
            for _ in 0..4 {
                tokio::time::advance(Duration::from_secs(31)).await;
                for _ in 0..10 {
                    tokio::task::yield_now().await;
                }
                if session.is_closed() {
                    break;
                }
            }
            assert!(
                session.is_closed(),
                "unanswered heartbeats must still close a dead session"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn create_proxy_stream_dials_fresh_after_idle_timeout_before_sweep() {
        let stats = DialStats::new();
        let mut client = Client::with_pool_config(
            "password",
            "anytls.test:443".to_string(),
            Arc::new(PlainTls),
            PaddingFactory::default(),
            SessionPoolConfig {
                check_interval: Duration::from_secs(30),
                idle_timeout: Duration::from_secs(10),
                min_idle_sessions: 0,
                disable_reuse: false,
            },
        );
        client.set_transport_dialer(Arc::new(DuplexDialer {
            stats: Arc::clone(&stats),
        }));

        let first = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        let first_session = Arc::clone(first.session());
        let first_id = first_session.id();
        assert_eq!(stats.dials.load(Ordering::SeqCst), 1);
        first.close().await;
        wait_pool(&client, 1, 1).await;

        // Within idle_timeout (5s < 10s): session is reused without dialing.
        tokio::time::advance(Duration::from_secs(5)).await;
        let second = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        assert_eq!(second.session().id(), first_id);
        assert_eq!(stats.dials.load(Ordering::SeqCst), 1);
        second.close().await;
        wait_pool(&client, 1, 1).await;

        // Past idle_timeout (11s >= 10s) and still well before the 30s
        // background sweep tick: checkout must evict the expired session and
        // dial a fresh one.
        tokio::time::advance(Duration::from_secs(11)).await;
        let third = client
            .create_proxy_stream(("example.com".into(), 443))
            .await
            .unwrap();
        assert_ne!(third.session().id(), first_id);
        assert_eq!(stats.dials.load(Ordering::SeqCst), 2);
        tokio::time::timeout(Duration::from_secs(1), first_session.wait_closed())
            .await
            .expect("expired idle session must close when evicted on checkout");
        third.close().await;
        wait_pool(&client, 1, 1).await;
    }
}
