//! REST API server for runtime control.

#[cfg(feature = "http-capture")]
mod capture;
pub mod cors;
pub mod endpoint;
pub mod external_ui;
pub use external_ui::ExternalUiConfig;
pub mod log_stream;
mod logbook;
pub mod routes;
pub use routes::ControllerPeerIp;
mod storage;
pub use storage::{UiStorage, UiStorageSlot};
mod traffic_ledger;
pub mod ui;

use dashmap::DashMap;
use log_stream::LogMessage;
use meow_config::{
    proxy_provider::ProxyProvider, raw::RawConfig, rule_provider::RuleProvider, NamedListener,
};
use meow_tunnel::Tunnel;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::broadcast;
use tracing::{info, warn};

/// 300 s covers slow Windows wintun/PowerShell DNS setup; config reload awaits this under CONFIG_MUTATION.
pub const TUN_STARTUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

#[cfg(feature = "listener-tun")]
pub fn tun_config_to_listener_config(
    tun: &meow_config::TunConfig,
) -> meow_listener::TunListenerConfig {
    meow_listener::TunListenerConfig {
        device: tun.device.clone(),
        mtu: tun.mtu,
        inet4_address: tun.inet4_address,
        inet6_address: tun.inet6_address,
        auto_route: tun.auto_route,
        route_exclude_address: tun.route_exclude_address.clone(),
        route_scope: match tun.route_mode {
            meow_config::TunRouteMode::FakeIp => meow_listener::TunRouteScope::FakeIp,
            meow_config::TunRouteMode::Global => meow_listener::TunRouteScope::Global,
        },
        outbound_interface: tun.outbound_interface.clone(),
        dns_hijack: tun.dns_hijack,
        udp_timeout: tun.udp_timeout,
        max_connections: tun.max_connections,
        stack: match tun.stack {
            meow_config::TunStack::Lwip => meow_listener::TunStack::Lwip,
            meow_config::TunStack::System => meow_listener::TunStack::System,
        },
    }
}

#[cfg(feature = "listener-tun")]
pub(crate) type OutboundBinding = meow_listener::OutboundBinding;
#[cfg(not(feature = "listener-tun"))]
pub(crate) type OutboundBinding = std::convert::Infallible;

/// Pre-installed `tun.auto-route: global` outbound binding; dropping restores the prior owner or clears it.
#[must_use = "dropping it gives the pre-installed binding up immediately"]
#[derive(Debug, Default)]
pub struct PreinstalledBinding {
    binding: Option<OutboundBinding>,
    interface_changed: bool,
}

impl PreinstalledBinding {
    pub fn is_installed(&self) -> bool {
        self.binding.is_some()
    }

    /// True when the bound interface changed; prior sockets/sessions stay unbound to the new interface and must be flushed.
    pub fn interface_changed(&self) -> bool {
        self.interface_changed
    }

    #[cfg(feature = "listener-tun")]
    pub fn into_binding(self) -> Option<meow_listener::OutboundBinding> {
        self.binding
    }

    pub(crate) fn take_binding(&mut self) -> Option<OutboundBinding> {
        self.binding.take()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreinstallScope {
    Startup,
    /// Only `tun:` may install on live mutations; a running named TUN owns its binding until restart.
    Mutation {
        named_tun_running: bool,
    },
}

/// Pre-install the global-route outbound binding before any candidate dials; install errors are non-fatal here (the listener retries before installing routes).
#[cfg(feature = "listener-tun")]
pub fn preinstall_global_route_binding(
    raw: &RawConfig,
    scope: PreinstallScope,
) -> PreinstalledBinding {
    let iface = match scope {
        PreinstallScope::Startup => meow_config::global_route_outbound_interface(raw.tun.as_ref())
            .or_else(|| meow_config::named_tun_global_route_interface(raw)),
        PreinstallScope::Mutation {
            named_tun_running: false,
        } => meow_config::global_route_outbound_interface(raw.tun.as_ref()),
        PreinstallScope::Mutation {
            named_tun_running: true,
        } => None,
    };
    let Some(iface) = iface else {
        return PreinstalledBinding::default();
    };
    let previous = meow_common::outbound_interface();
    match meow_listener::OutboundBinding::install(iface.as_deref()) {
        Ok(binding) => PreinstalledBinding {
            interface_changed: previous.as_deref() != Some(binding.interface()),
            binding: Some(binding),
        },
        Err(e) => {
            tracing::debug!(
                "early outbound-interface binding failed ({e}); the TUN listener retries \
                 before installing routes"
            );
            PreinstalledBinding::default()
        }
    }
}

#[cfg(not(feature = "listener-tun"))]
pub fn preinstall_global_route_binding(
    _raw: &RawConfig,
    _scope: PreinstallScope,
) -> PreinstalledBinding {
    PreinstalledBinding::default()
}

pub type ListenerGate = fn(&meow_config::ListenerSpec) -> Option<&'static str>;

pub fn permissive_listener_gate(_spec: &meow_config::ListenerSpec) -> Option<&'static str> {
    None
}

static LISTENER_GATE: std::sync::OnceLock<ListenerGate> = std::sync::OnceLock::new();

/// Process-global feature gate set once at startup (`meow-api` lacks `meow-listener`; tests must not set it).
pub fn set_listener_gate(gate: ListenerGate) {
    let _ = LISTENER_GATE.set(gate);
}

pub fn listener_gate() -> ListenerGate {
    LISTENER_GATE
        .get()
        .copied()
        .unwrap_or(permissive_listener_gate)
}

pub type ListenerValidator = fn(&[meow_config::NamedListener]) -> Result<(), anyhow::Error>;

pub fn permissive_listener_validator(
    _listeners: &[meow_config::NamedListener],
) -> Result<(), anyhow::Error> {
    Ok(())
}

static LISTENER_VALIDATOR: std::sync::OnceLock<ListenerValidator> = std::sync::OnceLock::new();

pub fn set_listener_validator(validator: ListenerValidator) {
    let _ = LISTENER_VALIDATOR.set(validator);
}

pub fn listener_validator() -> ListenerValidator {
    LISTENER_VALIDATOR
        .get()
        .copied()
        .unwrap_or(permissive_listener_validator)
}

pub fn ensure_listeners_supported(
    named: &[NamedListener],
    gate: ListenerGate,
) -> Result<(), anyhow::Error> {
    let missing: Vec<String> = named
        .iter()
        .filter_map(|l| {
            gate(&l.spec).map(|feature| {
                format!(
                    "'{}' (type {}, needs feature '{feature}')",
                    l.name,
                    l.spec.type_name()
                )
            })
        })
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    anyhow::bail!(
        "listener(s) require cargo features this build lacks: {} — \
         rebuild with the named feature(s) or remove the listener entries",
        missing.join(", ")
    )
}

pub struct ApiServer {
    listen_addr: Option<SocketAddr>,
    state: Arc<routes::AppState>,
}

impl ApiServer {
    #[allow(
        clippy::too_many_arguments,
        reason = "startup wiring funnel: every arg is an independently owned \
                  runtime handle assembled in main; bundling them into a \
                  params struct would only rename the same arity"
    )]
    pub fn new(
        tunnel: Tunnel,
        listen_addr: Option<SocketAddr>,
        secret: Option<String>,
        cors: meow_config::ApiCorsConfig,
        config_path: Option<String>,
        raw_config: Arc<RwLock<RawConfig>>,
        disk_baseline: Arc<meow_config::DiskConfigBaseline>,
        log_tx: broadcast::Sender<LogMessage>,
        proxy_providers: Arc<DashMap<String, Arc<ProxyProvider>>>,
        rule_providers: Arc<RwLock<HashMap<String, Arc<RuleProvider>>>>,
        rule_provider_refresh: Arc<meow_config::rule_provider_refresh::RefreshSupervisor>,
        proxy_provider_refresh: Arc<
            meow_config::proxy_provider_refresh::ProxyProviderRefreshSupervisor,
        >,
        listeners: Vec<NamedListener>,
        external_ui: Option<&std::path::Path>,
        external_ui_name: Option<&str>,
        dns_server: Arc<RwLock<Option<routes::DnsServerHandle>>>,
        provider_dialer_registry: meow_proxy::dialer::ProxyRegistry,
        ntp_reconcile: Option<routes::NtpReconcile>,
        lan_acl_slot: meow_common::LanAclSlot,
    ) -> Self {
        Self {
            listen_addr,
            state: Arc::new(routes::AppState {
                tunnel,
                secret,
                config_path,
                raw_config,
                disk_baseline,
                log_tx,
                proxy_providers,
                rule_providers,
                rule_provider_refresh,
                proxy_provider_refresh,
                listeners,
                external_ui: resolve_external_ui(external_ui, external_ui_name),
                traffic_feed: Default::default(),
                dns_server,
                ui_storage: Default::default(),
                provider_dialer_registry,
                ntp_reconcile,
                lan_acl_slot,
                listener_gate: None,
                cors,
            }),
        }
    }

    pub fn router(&self) -> axum::Router {
        routes::create_router(Arc::clone(&self.state))
    }

    pub async fn run(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let addr = self
            .listen_addr
            .ok_or("external-controller is not configured")?;
        let listener = tokio::net::TcpListener::bind(addr).await?;
        self.run_on(listener).await
    }

    pub async fn serve_on<L>(&self, listener: L) -> std::io::Result<()>
    where
        L: axum::serve::Listener,
        L::Addr: std::fmt::Debug,
    {
        serve_erased(
            ErasedApiListener::without_peer_ip(listener),
            self.router(),
            None,
        )
        .await
    }

    /// Only a concrete Unix endpoint can attest to peer ownership.
    #[cfg(unix)]
    pub async fn serve_unix_on(&self, listener: endpoint::UnixEndpoint) -> std::io::Result<()> {
        if !listener.verifies_owner() {
            return self.serve_on(listener).await;
        }
        let router = self.router().layer(axum::Extension(MihomoUnixPeer));
        serve_erased(ErasedApiListener::without_peer_ip(listener), router, None).await
    }

    /// Marks requests with `TlsTransport` so the no-secret origin guard sees `https` after TLS termination.
    #[cfg(feature = "api-tls")]
    pub async fn serve_tls_on<L>(&self, listener: L) -> std::io::Result<()>
    where
        L: axum::serve::Listener<Addr = SocketAddr>,
    {
        if !self.state.has_secret() {
            if let Ok(bound) = listener.local_addr() {
                if !bound.ip().to_canonical().is_loopback() {
                    warn!(
                        "external-controller-tls on {bound} has no 'secret' configured; non-loopback clients will be rejected with 401 Unauthorized until a secret is set"
                    );
                }
            }
        }
        let full = self
            .router()
            .layer(axum::middleware::from_fn(routes::mark_tls_transport));
        let unauthed_remote = (!self.state.has_secret())
            .then(|| routes::create_unauthed_remote_router(Arc::clone(&self.state)));
        serve_erased(
            ErasedApiListener::with_socket_addr(listener),
            full,
            unauthed_remote,
        )
        .await
    }

    pub async fn run_on(
        &self,
        listener: tokio::net::TcpListener,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let bound_addr = listener.local_addr().ok().or(self.listen_addr);
        if !self.state.has_secret() {
            if let Some(b) = bound_addr.filter(|b| !b.ip().to_canonical().is_loopback()) {
                warn!(
                    "external-controller on {b} has no 'secret' configured; non-loopback clients will be rejected with 401 Unauthorized until a secret is set"
                );
            }
        }
        let bound = bound_addr.map_or_else(|| "<unknown>".to_string(), |a| a.to_string());
        info!("REST API listening on {bound}");
        info!("Web UI available at http://{bound}/ui");
        let unauthed_remote = (!self.state.has_secret())
            .then(|| routes::create_unauthed_remote_router(Arc::clone(&self.state)));
        serve_erased(
            ErasedApiListener::with_socket_addr(listener),
            self.router(),
            unauthed_remote,
        )
        .await?;
        Ok(())
    }
}

trait ApiIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static> ApiIo for T {}

type BoxApiIo = Box<dyn ApiIo>;
type AcceptFuture<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = (BoxApiIo, Option<std::net::IpAddr>)> + Send + 'a>,
>;

trait DynApiListener: Send + 'static {
    fn accept(&mut self) -> AcceptFuture<'_>;
    fn local_ip(&self) -> std::io::Result<Option<std::net::IpAddr>>;
}

struct MappedApiListener<L: axum::serve::Listener> {
    inner: L,
    peer_ip: fn(&L::Addr) -> Option<std::net::IpAddr>,
}

impl<L: axum::serve::Listener> DynApiListener for MappedApiListener<L> {
    fn accept(&mut self) -> AcceptFuture<'_> {
        let peer_ip = self.peer_ip;
        Box::pin(async move {
            let (io, addr) = self.inner.accept().await;
            let ip = peer_ip(&addr);
            (Box::new(io) as BoxApiIo, ip)
        })
    }

    fn local_ip(&self) -> std::io::Result<Option<std::net::IpAddr>> {
        self.inner.local_addr().map(|addr| (self.peer_ip)(&addr))
    }
}

struct ErasedApiListener(Box<dyn DynApiListener>);

impl ErasedApiListener {
    fn without_peer_ip<L: axum::serve::Listener>(listener: L) -> Self {
        Self(Box::new(MappedApiListener {
            inner: listener,
            peer_ip: |_| None,
        }))
    }

    fn with_socket_addr<L: axum::serve::Listener<Addr = SocketAddr>>(listener: L) -> Self {
        Self(Box::new(MappedApiListener {
            inner: listener,
            peer_ip: |addr| Some(addr.ip()),
        }))
    }
}

impl axum::serve::Listener for ErasedApiListener {
    type Io = BoxApiIo;
    type Addr = Option<std::net::IpAddr>;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        self.0.accept().await
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.0.local_ip()
    }
}

/// Private to the owner-checked Unix listener. Never derived from HTTP input.
#[derive(Clone, Copy)]
struct MihomoUnixPeer;

async fn serve_erased(
    listener: ErasedApiListener,
    full: axum::Router,
    unauthed_remote: Option<axum::Router>,
) -> std::io::Result<()> {
    axum::serve(
        listener,
        PeerGatedRouter {
            full,
            unauthed_remote,
        },
    )
    .await
}

#[derive(Clone)]
struct PeerGatedRouter {
    full: axum::Router,
    unauthed_remote: Option<axum::Router>,
}

impl tower::Service<axum::serve::IncomingStream<'_, ErasedApiListener>> for PeerGatedRouter {
    type Response = axum::Router;
    type Error = std::convert::Infallible;
    type Future = std::future::Ready<Result<axum::Router, std::convert::Infallible>>;

    fn poll_ready(
        &mut self,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, stream: axum::serve::IncomingStream<'_, ErasedApiListener>) -> Self::Future {
        let router = match (&self.unauthed_remote, *stream.remote_addr()) {
            (Some(remote), Some(ip)) if !ip.to_canonical().is_loopback() => remote.clone(),
            _ => self.full.clone(),
        };
        std::future::ready(Ok(router))
    }
}

/// Kept even if `dir` is absent so `POST /upgrade/ui` can populate it live without a restart.
fn resolve_external_ui(
    dir: Option<&std::path::Path>,
    default_subdir: Option<&str>,
) -> Option<ExternalUiConfig> {
    let dir = dir?;
    let default_subdir = default_subdir
        .filter(|s| !s.is_empty())
        .filter(|s| meow_config::validate_external_ui_name(Some(s)).is_ok())
        .map(str::to_owned);
    if dir.is_dir() {
        info!("Serving external Web UI from {}", dir.display());
    } else {
        warn!(
            "external-ui directory {} not found; serving the built-in panel instead",
            dir.display()
        );
    }
    Some(ExternalUiConfig {
        root: dir.to_path_buf(),
        default_subdir,
    })
}
