use axum::{
    body::Body,
    extract::ws::{Message, WebSocket, WebSocketUpgrade},
    extract::{FromRequestParts, Path, Query, Request, State},
    http::{header, request::Parts, uri::Authority, Method, StatusCode, Version},
    middleware::{self, Next},
    response::{IntoResponse, Json, Response},
    routing::{delete, get, patch, post, put, MethodFilter},
    Router,
};
use dashmap::DashMap;
use meow_common::logbook::{self, Level};
use meow_common::{TunnelMode, EPOCH_RFC3339};
use meow_config::{
    proxy_provider::ProxyProvider,
    raw::{RawAutoRoute, RawConfig, RawProxyGroup, RawSubscription, RawTun},
    rule_provider::RuleProvider,
    NamedListener,
};
use meow_tunnel::{TrackedTcp, Tunnel};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, Mutex};
use tower::Layer;
use tracing::{debug, info, warn};

#[cfg(feature = "listener-tun")]
use meow_listener::TunListener;

use crate::log_stream::{parse_log_level, LogMessage};
use crate::{
    preinstall_global_route_binding, OutboundBinding, PreinstallScope, PreinstalledBinding,
};

struct MaybeWebSocket(Option<WebSocketUpgrade>);

/// Whether the request is a WebSocket upgrade attempt on either HTTP
/// version axum serves: `GET` with `Upgrade: websocket` on HTTP/1.1, or an
/// RFC 8441 extended CONNECT on h2 — `axum::serve` advertises
/// `SETTINGS_ENABLE_CONNECT_PROTOCOL` (no opt-out), so h2 clients may
/// legitimately arrive this way (issue #974).
fn is_websocket_attempt(method: &Method, version: Version, headers: &header::HeaderMap) -> bool {
    (*method == Method::GET
        && headers
            .get(header::UPGRADE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket")))
        || (*method == Method::CONNECT && version >= Version::HTTP_2)
}

/// Only the four streaming endpoints that support WebSocket upgrades accept
/// `?token=` query auth; REST endpoints remain strictly Header Bearer.
fn is_websocket_path(path: &str) -> bool {
    matches!(path, "/connections" | "/traffic" | "/logs" | "/memory")
}

/// Percent-decode a single `application/x-www-form-urlencoded` value (`+` as
/// space, `%XX` as hex byte). Returns `None` on malformed escapes or invalid
/// UTF-8 so auth middleware answers 401 instead of 400.
fn decode_form_value(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                let hex = bytes.get(i + 1..i + 3)?;
                let hex_str = std::str::from_utf8(hex).ok()?;
                let b = u8::from_str_radix(hex_str, 16).ok()?;
                out.push(b);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// Extract the `token` parameter from a raw URI query string without running
/// Axum's `Query` extractor ahead of authentication.
fn extract_query_token(query: Option<&str>) -> Option<String> {
    let query = query?;
    let mut found = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "token" {
                found = Some(decode_form_value(v)?);
            }
        }
    }
    found
}

fn ws_peer_closed(msg: Option<&Result<Message, axum::Error>>) -> bool {
    matches!(msg, None | Some(Err(_)) | Some(Ok(Message::Close(_))))
}

async fn pump_ws_broadcast(mut socket: WebSocket, mut feed: broadcast::Receiver<Arc<str>>) {
    loop {
        tokio::select! {
            res = feed.recv() => {
                let frame = match res {
                    Ok(frame) => frame,
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                };
                if socket
                    .send(Message::Text(frame.as_ref().into()))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            msg = socket.recv() => {
                if ws_peer_closed(msg.as_ref()) {
                    break;
                }
            }
        }
    }
}

impl<S> FromRequestParts<S> for MaybeWebSocket
where
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        // CONNECT only reaches these routes for an RFC 8441 upgrade —
        // anything that is not a valid upgrade is an ordinary
        // method-mismatch, answered like upstream chi's 405 for a
        // GET-only route (never the route's GET body, which would fake
        // a tunnel).
        if parts.method == Method::CONNECT {
            return WebSocketUpgrade::from_request_parts(parts, state)
                .await
                .map(|upgrade| Self(Some(upgrade)))
                .map_err(|_| {
                    (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "GET")]).into_response()
                });
        }
        if !is_websocket_attempt(&parts.method, parts.version, &parts.headers) {
            return Ok(Self(None));
        }
        Ok(Self(
            WebSocketUpgrade::from_request_parts(parts, state)
                .await
                .ok(),
        ))
    }
}
#[derive(Default)]
pub struct TrafficFeed {
    sender: std::sync::Mutex<Option<broadcast::Sender<Arc<str>>>>,
}

/// The commit lane's handle into the daemon's NTP supervisor: called
/// with each accepted document's resolved [`meow_config::NtpConfig`]
/// (issue #974).
pub type NtpReconcile = Arc<dyn Fn(meow_config::NtpConfig) + Send + Sync>;

pub struct AppState {
    pub tunnel: Tunnel,
    /// Optional Bearer token enforced by `require_auth`. `None` or empty disables auth.
    pub secret: Option<String>,
    /// Backing config file — `None` when the daemon was loaded via
    /// `--config-string`; persist endpoints refuse then (issue #717).
    pub config_path: Option<String>,
    pub raw_config: Arc<RwLock<RawConfig>>,
    pub disk_baseline: Arc<meow_config::DiskConfigBaseline>,
    /// Fan-out channel for log events. Each WS client subscribes a Receiver.
    pub log_tx: broadcast::Sender<LogMessage>,
    /// The NTP supervisor's reconcile handle — the commit lane feeds it
    /// each accepted document's resolved service config; `None` for
    /// embedders/tests without a supervisor (issue #974).
    pub ntp_reconcile: Option<NtpReconcile>,
    /// Live proxy-provider registry — refreshed by background task and PUT endpoint.
    pub proxy_providers: Arc<DashMap<String, Arc<ProxyProvider>>>,
    /// The cell provider-sourced `dialer-proxy` targets resolve against.
    /// Newly declared providers materialized by a `PUT /configs` rebuild
    /// must share it — it is the registry the tunnel republishes the route
    /// map into (issue #489).
    pub provider_dialer_registry: meow_proxy::dialer::ProxyRegistry,
    /// Live rule-provider registry — swapped wholesale to the committed
    /// build's provider set on every successful config commit, so `RULE-SET`
    /// rules, DNS `rule-set:` matchers, and `PUT /providers/rules/{name}`
    /// refreshes all share one object per provider (issue #533 review).
    pub rule_providers: Arc<RwLock<HashMap<String, Arc<RuleProvider>>>>,
    /// Owns the per-provider interval refresh tasks — reconciled on every
    /// commit that swaps `rule_providers` so providers added, removed, or
    /// re-`interval`ed by a reload gain/lose their task (issue #543).
    pub rule_provider_refresh: Arc<meow_config::rule_provider_refresh::RefreshSupervisor>,
    /// Owns the per-provider `interval` refresh tasks for
    /// `proxy_providers` — reconciled by [`commit_proxy_providers`] on
    /// every commit so added/removed/re-`interval`ed providers gain/lose
    /// their task (issue #625).
    pub proxy_provider_refresh:
        Arc<meow_config::proxy_provider_refresh::ProxyProviderRefreshSupervisor>,
    /// Snapshot of active named listeners (read-only, startup-time only in M1).
    pub listeners: Vec<NamedListener>,
    /// Validated external Web UI root mounted at `/ui/`. `None` serves the
    /// built-in single-page panel.
    pub external_ui: Option<crate::ExternalUiConfig>,
    /// Shared on-demand traffic sampler. No timer runs until a client
    /// subscribes to `/traffic`.
    pub traffic_feed: TrafficFeed,
    /// Running standalone DNS server (config `dns.listen`), if bound. The
    /// shared `Arc` is handed in by the embedder (main.rs), which fills it
    /// after spawning the server; `PUT /configs` hot-swaps the resolver
    /// slot or rebinds the socket on a `dns.listen` change (issue #514).
    pub dns_server: Arc<RwLock<Option<DnsServerHandle>>>,
    /// `/storage/{key}`, opened on first use (`crate::storage`).
    pub ui_storage: crate::storage::UiStorageSlot,
    /// `external-controller-cors` resolved at startup — every transport
    /// (TCP/TLS/unix/pipe) serves this one policy (issue #974).
    pub cors: meow_config::ApiCorsConfig,
    pub lan_acl_slot: meow_common::LanAclSlot,
    /// Per-state listener-feature gate override. Production state leaves
    /// this `None` and uses the process-wide gate installed by the
    /// embedder; tests can scope a missing-feature gate to one router
    /// instead of poisoning the process-global `OnceLock` for siblings.
    pub listener_gate: Option<crate::ListenerGate>,
}

/// Handle to the running standalone DNS server (config `dns.listen`).
pub struct DnsServerHandle {
    /// Bound listen address — a `dns.listen` change triggers a rebind.
    pub listen: std::net::SocketAddr,
    /// Serve task — abort releases the socket promptly (the serve loop is
    /// the socket's only strong owner).
    pub task: tokio::task::JoinHandle<()>,
    /// Slot the serve workers read per query — write the rebuilt resolver
    /// here to hot-swap without rebinding.
    pub resolver_slot: meow_dns::ResolverSlot,
    /// Weak ref into the serve loop's UDP socket: `upgrade` failing is the
    /// proof of port release, covering an in-flight reply that holds a
    /// strong ref briefly past the task's join. `None` for handles whose
    /// socket never passed through [`meow_dns::BoundDnsServer`].
    pub socket: Option<std::sync::Weak<tokio::net::UdpSocket>>,
    /// Graceful-stop handle for the serve loop. `None` for test/hand-made
    /// handles; process shutdown then falls back to aborting the task.
    pub shutdown: Option<meow_dns::DnsServerShutdown>,
}

/// A listener [`install_dns_publish`] retired: its task was aborted but
/// the socket's actual release is only proven by joining the task AND
/// watching the weak ref die. [`plan_dns_listen`] drains this queue
/// before attempting any bind, so a remove→re-add at the same address
/// can never bind over a still-held port (Codex review).
struct RetiredDnsListener {
    task: tokio::task::JoinHandle<()>,
    socket: Option<std::sync::Weak<tokio::net::UdpSocket>>,
}

/// Retired listeners awaiting teardown proof — process-global like the
/// sockets themselves (and like [`CONFIG_MUTATION`], the sole lane every
/// drain and retire runs under). Never held across an `.await`.
static DNS_RETIRING: parking_lot::Mutex<Vec<RetiredDnsListener>> =
    parking_lot::Mutex::new(Vec::new());

fn retire_dns_listener(old: DnsServerHandle) {
    old.task.abort();
    DNS_RETIRING.lock().push(RetiredDnsListener {
        task: old.task,
        socket: old.socket,
    });
}

/// Bounded time to wait for a retired listener's serve task to die —
/// abort lands on the next yield, so this only bounds a wedged runtime.
const DNS_RETIRE_JOIN_WAIT: Duration = Duration::from_secs(5);
/// Bounded time to wait out an in-flight reply's upgraded socket ref —
/// the reply holds it only across a `send_to`, so this is a safety cap,
/// not a pacing delay.
const DNS_SOCKET_RELEASE_WAIT: Duration = Duration::from_secs(5);

/// Join every retired listener and wait out its socket's last upgraded
/// ref — the actual-release barrier `plan_dns_listen` runs before
/// binding. A retired handle embedders built without a socket probe is
/// covered by the join alone.
async fn drain_retired_dns() {
    let retired = std::mem::take(&mut *DNS_RETIRING.lock());
    for mut old in retired {
        let _ = tokio::time::timeout(DNS_RETIRE_JOIN_WAIT, &mut old.task).await;
        if let Some(socket) = old.socket {
            let deadline = tokio::time::Instant::now() + DNS_SOCKET_RELEASE_WAIT;
            while socket.upgrade().is_some() {
                if tokio::time::timeout_at(deadline, tokio::task::yield_now())
                    .await
                    .is_err()
                {
                    warn!("retired DNS listener's socket outlived its release bound");
                    break;
                }
            }
        }
    }
}

/// Whether `listen` shares the socket set a Windows TUN's loopback-DNS
/// bind claims — `local_dns::bind` takes `127.0.0.1:53` and `[::1]:53`,
/// so only a `:53` loopback or wildcard standalone listener collides (a
/// `192.0.2.x:53` bind does not).
fn standalone_listen_collides_with_tun_local_dns(listen: std::net::SocketAddr) -> bool {
    listen.port() == 53 && (listen.ip().is_unspecified() || listen.ip().is_loopback())
}

/// Whether the commit must retire the standalone `dns.listen` socket
/// BEFORE its TUN (re)spawn — the Windows DNS→TUN `:53` handoff. A
/// `Remove` plan only retires the socket inside the commit section,
/// after the spawn, but a spawning TUN whose hijack shape calls
/// `local_dns::bind` then hits `EADDRINUSE`: the rollback turns
/// `tun.enable` off while the committed document still drops
/// `dns.listen`, stranding both listeners on a single PUT (Codex
/// review). A `Bound` plan retires the same socket at the same point —
/// the replacement was bound elsewhere pre-commit — so a move off `:53`
/// needs the identical handoff. `Keep`/`BindFailed` keep the old
/// listener serving and never hand off. `windows_local_dns` carries
/// `cfg!(target_os = "windows") && tun_wants_local_dns_bind` from the
/// call site — kept a parameter so the decision matrix is testable on
/// every target.
fn dns_retire_conflicts_with_tun_bind(
    dns_plan: &Option<DnsListenPlan>,
    tun_will_spawn: bool,
    windows_local_dns: bool,
    held_listen: Option<std::net::SocketAddr>,
) -> bool {
    matches!(
        dns_plan,
        Some(DnsListenPlan::Remove | DnsListenPlan::Bound(..))
    ) && tun_will_spawn
        && windows_local_dns
        && held_listen.is_some_and(standalone_listen_collides_with_tun_local_dns)
}

/// Retire the held standalone `dns.listen` handle and await its socket's
/// release — the handoff a TUN spawn's loopback `:53` bind needs before
/// it runs. After it returns, `install_dns_publish`'s `Remove`/`Bound`
/// arms take/replace a `None` handle: no second teardown, and the
/// resolver-slot install still runs.
async fn release_standalone_dns_for_tun(dns_server: &RwLock<Option<DnsServerHandle>>) {
    if let Some(old) = dns_server.write().take() {
        retire_dns_listener(old);
    }
    drain_retired_dns().await;
}

/// Wake resource schedulers after a successful full profile replacement.
pub static CONFIG_RELOADED: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// The API server owns one raw/runtime configuration, so all mutation
/// endpoints share one commit lane. Reads remain independent.
///
/// `pub` so `meow-app`'s subscription refresh loop serializes on the same
/// lane: without it a refresh commit could interleave between a `PUT
/// /configs` rebuild and its raw-config write, silently reverting the
/// subscription-owned sections (issue #514).
pub static CONFIG_MUTATION: Mutex<()> = Mutex::const_new(());

/// Latched when process shutdown begins. Late reloads that were already
/// holding `CONFIG_MUTATION` must not install a new resolver or DNS listener
/// after shutdown has drained/stabilized state.
static SHUTDOWN_FENCE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Latch the shutdown fence so queued/ongoing config mutations cannot publish
/// a resolver or DNS listener after shutdown has started.
pub fn begin_shutdown() {
    SHUTDOWN_FENCE.store(true, std::sync::atomic::Ordering::Release);
}

/// Whether process shutdown has begun.
pub fn shutdown_requested() -> bool {
    SHUTDOWN_FENCE.load(std::sync::atomic::Ordering::Acquire)
}

impl AppState {
    pub fn has_secret(&self) -> bool {
        self.secret.as_deref().is_some_and(|s| !s.is_empty())
    }

    fn auth_required(&self) -> bool {
        self.has_secret()
    }

    fn listener_gate(&self) -> crate::ListenerGate {
        self.listener_gate.unwrap_or_else(crate::listener_gate)
    }
}

/// Pin the peer-only surface to known controller routes. New routes and
/// meow-specific services such as HTTP Capture still require the secret.
fn mihomo_peer_route(req: &Request) -> bool {
    let Some(route) = req.extensions().get::<axum::extract::MatchedPath>() else {
        return false;
    };
    match route.as_str() {
        "/rules" => req.method() == axum::http::Method::GET,
        "/"
        | "/version"
        | "/configs"
        | "/proxies"
        | "/proxies/{name}"
        | "/proxies/{name}/delay"
        | "/group"
        | "/group/{name}"
        | "/group/{name}/delay"
        | "/connections"
        | "/connections/{id}"
        | "/traffic"
        | "/memory"
        | "/logs"
        | "/providers/proxies"
        | "/providers/proxies/{name}"
        | "/providers/proxies/{name}/healthcheck"
        | "/providers/rules"
        | "/providers/rules/{name}"
        | "/dns/query"
        | "/cache/dns/flush"
        | "/cache/fakeip/flush" => true,
        _ => false,
    }
}

/// Auth middleware for all API routes. Accepts `Authorization: Bearer <secret>`
/// header. For WebSocket upgrade requests on WebSocket endpoints, also accepts
/// `?token=<secret>` query param (browser WebSocket clients cannot set custom
/// headers). Parses the query string manually so unauthenticated requests with
/// malformed query strings still receive 401 rather than 400.
async fn require_auth_ws(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    // A verified Unix peer can omit the secret. Never fall back to peer
    // identity for an explicit credential, including a malformed token.
    if req.extensions().get::<crate::MihomoUnixPeer>().is_some()
        && mihomo_peer_route(&req)
        && !req.headers().contains_key(header::AUTHORIZATION)
        && !req.uri().query().is_some_and(|q| {
            q.split('&')
                .any(|p| p == "token" || p.starts_with("token="))
        })
    {
        return require_controller_origin(req, next).await;
    }
    let expected = state.secret.as_deref().unwrap_or("");

    let bearer = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));

    let query_token = if bearer.is_none()
        && is_websocket_path(req.uri().path())
        && is_websocket_attempt(req.method(), req.version(), req.headers())
    {
        extract_query_token(req.uri().query())
    } else {
        None
    };
    let provided = bearer.or(query_token.as_deref());

    let ok = match provided {
        Some(t) if t.len() == expected.len() => {
            use subtle::ConstantTimeEq;
            t.as_bytes().ct_eq(expected.as_bytes()).into()
        }
        _ => false,
    };
    if ok {
        next.run(req).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"message": "Unauthorized"})),
        )
            .into_response()
    }
}

/// Marker extension the `external-controller-tls` router clone inserts:
/// the no-secret origin guard compares `Origin` against the transport's
/// real scheme, and an HTTP/1.1 request line carries no scheme of its own
/// — without the marker a same-origin `https://` dashboard would look
/// cross-scheme (issue #974).
#[derive(Clone, Copy)]
pub struct TlsTransport;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControllerPeerIp(pub std::net::IpAddr);

fn unauthed_non_loopback_response() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({
            "message": "Controller requires a secret for non-loopback clients"
        })),
    )
        .into_response()
}

/// Outer layer for the TLS endpoint's router — runs before the origin
/// guard inside `create_router`.
pub async fn mark_tls_transport(mut req: Request, next: Next) -> Response {
    req.extensions_mut().insert(TlsTransport);
    next.run(req).await
}

/// chi emits `Allow` only on a real 405 — one header line per registered
/// method — while axum's `MethodRouter` attaches a combined `allow:`
/// (including the `HEAD` `get` implies) to *every* response that passes
/// through its method fallback: the 405, but also preflights and auth
/// rejections answered by middleware. Nothing layered inside `Router`
/// runs after that attach, so `create_router` puts this behind a
/// catch-all fallback service where the map sees the finished wire:
/// `allow` is stripped from non-405s and a 405's combined list is
/// rewritten into chi's per-method lines minus `HEAD` — and minus the
/// `CONNECT` the WS routes take for h2 extended-CONNECT upgrades, which
/// upstream never advertises (issue #974).
async fn allow_header_compat(mut resp: Response) -> Response {
    let Some(allow) = resp.headers_mut().remove(header::ALLOW) else {
        return resp;
    };
    if resp.status() != StatusCode::METHOD_NOT_ALLOWED {
        return resp;
    }
    let Ok(list) = allow.to_str() else {
        return resp;
    };
    for method in list
        .split(',')
        .map(str::trim)
        .filter(|m| !m.is_empty() && *m != "HEAD" && *m != "CONNECT")
    {
        if let Ok(v) = method.parse() {
            resp.headers_mut().append(header::ALLOW, v);
        }
    }
    resp
}

/// Restrict browser access when the controller has no token. In particular,
/// an arbitrary DNS name is never a trusted Host, even when Origin matches it.
async fn require_controller_origin(req: Request, next: Next) -> Response {
    if req
        .extensions()
        .get::<ControllerPeerIp>()
        .is_some_and(|p| !p.0.to_canonical().is_loopback())
    {
        return unauthed_non_loopback_response();
    }
    if controller_origin_allowed(&req) {
        next.run(req).await
    } else {
        (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "message": "Controller requires a secret for this host or origin"
            })),
        )
            .into_response()
    }
}

fn controller_origin_allowed(req: &Request) -> bool {
    let headers = req.headers();
    // Also reject cross-site browser requests that did not send an Origin.
    if headers
        .get("sec-fetch-site")
        .is_some_and(|site| site != "same-origin" && site != "none")
    {
        return false;
    }

    let host_header;
    let authority = match (req.uri().authority(), headers.get(header::HOST)) {
        (Some(authority), _) => Some(authority),
        (None, Some(host)) => {
            host_header = host
                .to_str()
                .ok()
                .and_then(|host| host.parse::<Authority>().ok());
            let Some(authority) = host_header.as_ref() else {
                return false;
            };
            Some(authority)
        }
        // Embedded and HTTP/1.0 clients may send neither header.
        (None, None) => None,
    };

    if authority.is_some_and(|authority| !allowed_controller_authority(authority)) {
        return false;
    }

    let Some(origin) = headers.get(header::ORIGIN) else {
        return true;
    };
    let parsed_origin = origin
        .to_str()
        .ok()
        .and_then(|origin| origin.split_once("://"));
    let (Some(authority), Some((scheme, origin_authority))) = (authority, parsed_origin) else {
        return false;
    };
    let default_port = match scheme {
        "http" => 80,
        "https" => 443,
        _ => return false,
    };
    let served_scheme = if req.extensions().get::<TlsTransport>().is_some() {
        "https"
    } else {
        req.uri().scheme_str().unwrap_or("http")
    };
    if scheme != served_scheme {
        return false;
    }
    let Ok(origin_authority) = origin_authority.parse::<Authority>() else {
        return false;
    };
    allowed_controller_authority(&origin_authority)
        && origin_authority
            .host()
            .eq_ignore_ascii_case(authority.host())
        && origin_authority.port_u16().unwrap_or(default_port)
            == authority.port_u16().unwrap_or(default_port)
}

fn allowed_controller_authority(authority: &Authority) -> bool {
    let host = authority.host();
    if authority.as_str().contains('@')
        || (authority.as_str() != host && authority.port_u16().is_none())
    {
        return false;
    }
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<Ipv4Addr>().is_ok()
        || host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .is_some_and(|host| host.parse::<Ipv6Addr>().is_ok())
}

/// mihomo decodes request bodies as JSON whatever their `Content-Type`
/// (`render.DecodeJSON`), and dashboards rely on it: some send a selection
/// PUT as `text/plain` or with no type at all. axum's `Json` extractor
/// answers anything but a JSON media type with 415, so every body that is
/// not typed JSON (absent, empty, unreadable or any other media type) is
/// relabelled `application/json` before it reaches a handler. No handler
/// reads the request type, so this only turns 415s into what mihomo does.
async fn assume_json_body(mut req: Request) -> Request {
    let relabel = match req.headers().get(header::CONTENT_TYPE) {
        None => !matches!(
            *req.method(),
            axum::http::Method::GET | axum::http::Method::HEAD
        ),
        Some(v) => !v.to_str().is_ok_and(is_json_media_type),
    };
    if relabel {
        req.headers_mut().insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/json"),
        );
    }
    req
}

/// `application/json` or a `+json` suffix type, parameters ignored, as
/// axum's `Json` accepts them.
fn is_json_media_type(t: &str) -> bool {
    let media = t.split(';').next().unwrap_or("").trim();
    let Some((ty, sub)) = media.split_once('/') else {
        return false;
    };
    ty.eq_ignore_ascii_case("application")
        && (sub.eq_ignore_ascii_case("json")
            || sub
                .len()
                .checked_sub(5)
                .filter(|&n| n > 0)
                .and_then(|n| sub.get(n..))
                .is_some_and(|tail| tail.eq_ignore_ascii_case("+json")))
}

async fn get_scripts(State(state): State<Arc<AppState>>) -> Json<Vec<serde_json::Value>> {
    Json(
        state
            .tunnel
            .route_snapshot()
            .https
            .as_ref()
            .map(|p| p.script_list())
            .unwrap_or_default(),
    )
}

async fn get_script_logs(State(state): State<Arc<AppState>>) -> Json<Vec<serde_json::Value>> {
    Json(
        state
            .tunnel
            .route_snapshot()
            .https
            .as_ref()
            .map(|p| p.recent_events())
            .unwrap_or_default(),
    )
}

pub fn create_router(state: Arc<AppState>) -> Router {
    // WS routes — accept header or ?token= query param for browser dashboard compat.
    // REST API routes gated behind the Bearer middleware (header-only).
    let api = Router::new()
        .route("/", get(hello))
        .route("/version", get(version))
        .route("/proxies", get(get_proxies))
        .route(
            "/proxies/{name}",
            get(get_proxy).put(update_proxy).delete(unfix_proxy),
        )
        .route("/proxies/{name}/delay", get(get_proxy_delay))
        .route("/proxies/{name}/chain-health", get(get_chain_health))
        .route("/group", get(get_groups))
        .route("/group/{name}", get(get_group))
        .route("/group/{name}/delay", get(get_group_delay))
        .route(
            "/rules",
            get(get_rules).post(replace_rules).put(update_rule_at_index),
        )
        .route("/rules/append", post(append_rule))
        .route("/rules/{index}", delete(delete_rule))
        .route("/rules/disable", patch(disable_rules))
        .route("/rules/reorder", post(reorder_rules))
        // WebSocket-capable routes also take CONNECT so an RFC 8441
        // extended-CONNECT upgrade over h2 reaches the handler — the
        // route's `Allow` output keeps chi's shape (CONNECT filtered in
        // `allow_header_compat`) (issue #974).
        .route(
            "/connections",
            get(get_connections).on(MethodFilter::CONNECT, get_connections),
        )
        .route(
            "/connections/{id}",
            get(get_connection).delete(close_connection),
        )
        .route("/connections", delete(close_all_connections))
        // Registered in upstream's handler order so the 405 `Allow` lines
        // come out identical (issue #974).
        .route(
            "/configs",
            get(get_configs).put(put_configs).patch(update_configs),
        )
        .route("/scripts", get(get_scripts))
        .route("/scripts/logs", get(get_script_logs))
        .route("/metrics", get(get_metrics))
        .route(
            "/traffic",
            get(get_traffic).on(MethodFilter::CONNECT, get_traffic),
        )
        .route(
            "/traffic/ledger",
            get(crate::traffic_ledger::get_ledger).delete(crate::traffic_ledger::clear_ledger),
        )
        .route("/statistics", get(get_statistics))
        .route("/logs", get(get_logs).on(MethodFilter::CONNECT, get_logs))
        .route(
            "/logbook",
            get(crate::logbook::get_logbook).delete(crate::logbook::clear_logbook),
        )
        .route(
            "/memory",
            get(get_memory).on(MethodFilter::CONNECT, get_memory),
        )
        // Dashboard settings sync (zashboard), as mihomo's cache.db store.
        .route(
            "/storage/{key}",
            get(crate::storage::get_storage)
                .put(crate::storage::set_storage)
                .delete(crate::storage::delete_storage),
        )
        .route("/dns/results", get(get_dns_results))
        .route("/dns/query", get(dns_query_get).post(dns_query))
        .route("/cache/dns/flush", post(flush_dns_cache))
        .route("/cache/fakeip/flush", post(flush_fakeip_cache))
        .route("/upgrade/ui", post(crate::external_ui::upgrade_ui))
        // Config save
        .route("/api/config/save", post(save_config))
        // Subscriptions
        .route(
            "/api/subscriptions",
            get(get_subscriptions).post(add_subscription),
        )
        .route("/api/subscriptions/{name}", delete(delete_subscription))
        .route(
            "/api/subscriptions/{name}/refresh",
            post(refresh_subscription),
        )
        // Proxy groups
        .route(
            "/api/proxy-groups",
            get(get_proxy_groups).post(create_proxy_group),
        )
        .route(
            "/api/proxy-groups/{name}",
            put(update_proxy_group).delete(delete_proxy_group),
        )
        .route(
            "/api/proxy-groups/{name}/select",
            put(select_proxy_in_group),
        )
        // Proxy providers
        .route("/providers/proxies", get(get_providers))
        .route(
            "/providers/proxies/{name}",
            get(get_provider).put(refresh_provider),
        )
        .route(
            "/providers/proxies/{name}/healthcheck",
            get(provider_healthcheck),
        )
        .route(
            "/providers/proxies/{provider_name}/{proxy_name}",
            get(get_provider_proxy),
        )
        .route(
            "/providers/proxies/{provider_name}/{proxy_name}/healthcheck",
            get(provider_proxy_healthcheck),
        )
        // Rule providers
        .route("/providers/rules", get(get_rule_providers))
        .route(
            "/providers/rules/{name}",
            get(get_rule_provider).put(refresh_rule_provider),
        )
        // Listeners (read-only list)
        .route("/listeners", get(get_listeners));
    #[cfg(feature = "tailscale")]
    let api = api
        // Tailscale / Headscale control & status
        .route("/tailscale", get(tailscale::list_nodes))
        .route("/tailscale/{name}", get(tailscale::get_node))
        .route("/tailscale/{name}/login", post(tailscale::login_node))
        .route("/tailscale/{name}/logout", post(tailscale::logout_node))
        .route("/tailscale/{name}/exit-node", put(tailscale::put_exit_node))
        .route("/tailscale/{name}/ping", post(tailscale::ping_peer));
    #[cfg(feature = "http-capture")]
    let api = api.merge(crate::capture::router(state.has_secret()));
    let auth_required = state.auth_required();
    let api = if auth_required {
        api.route_layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            require_auth_ws,
        ))
    } else {
        api.layer(middleware::from_fn(require_controller_origin))
    };

    // Web UI is intentionally unauthenticated so dashboards can load and then
    // present a token prompt, matching upstream mihomo.
    let router = crate::external_ui::mount_routes(api, state.external_ui.clone());

    let router = router.layer(middleware::map_request(assume_json_body));
    // CORS answers preflights outside Bearer auth on every transport —
    // upstream mounts the middleware on the router itself. Deliberate
    // divergence (issue #974): the no-secret mode keeps its no-grants
    // posture and mounts no CORS layer at all — cross-origin dashboards
    // must configure a secret.
    let router = if auth_required {
        router.layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            crate::cors::handle,
        ))
    } else {
        router
    };
    let app = router.with_state(state);
    // `allow_header_compat` has to see the response after the method
    // router attaches `allow`, so the routes are served behind a catch-all
    // fallback service — a `Route` endpoint carries no allow list of its
    // own, so nothing re-adds the header the shim removed (issue #974).
    wrap_allow_header_compat(app)
}

pub(crate) fn create_unauthed_remote_router(state: Arc<AppState>) -> Router {
    let external_ui = state.external_ui.clone();
    let app = crate::external_ui::mount_routes(Router::new(), external_ui)
        .fallback(|| async { unauthed_non_loopback_response() })
        .with_state(state);
    wrap_allow_header_compat(app)
}

fn wrap_allow_header_compat(app: Router) -> Router {
    Router::new()
        .fallback_service(middleware::map_response::<_, ()>(allow_header_compat).layer(app))
}

// ── Basic endpoints ──────────────────────────────────────────────────

#[derive(Serialize)]
struct HelloResponse {
    hello: &'static str,
}

async fn hello() -> Json<HelloResponse> {
    Json(HelloResponse { hello: "meow" })
}

#[derive(Serialize)]
struct VersionResponse {
    version: String,
    meta: bool,
}

async fn version() -> Json<VersionResponse> {
    Json(VersionResponse {
        version: format!("v{}", env!("CARGO_PKG_VERSION")),
        meta: true,
    })
}

#[derive(Serialize)]
struct ProxyInfo {
    name: String,
    #[serde(rename = "type")]
    proxy_type: String,
    alive: bool,
    history: Vec<meow_common::DelayHistory>,
    udp: bool,
    /// Group-only: ordered list of member proxy names.
    #[serde(skip_serializing_if = "Option::is_none")]
    all: Option<Vec<String>>,
    /// Group-only: name of the currently active member.
    #[serde(skip_serializing_if = "Option::is_none")]
    now: Option<String>,
    /// Automatic-group user pin. `Some("")` means automatic mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    fixed: Option<String>,
    #[serde(rename = "testUrl", skip_serializing_if = "Option::is_none")]
    test_url: Option<String>,
    #[serde(rename = "expectedStatus", skip_serializing_if = "Option::is_none")]
    expected_status: Option<String>,
    /// Last measured delay in ms; omitted until a probe has succeeded.
    #[serde(skip_serializing_if = "Option::is_none")]
    delay: Option<u16>,
    /// The proxy-provider the proxy came from; `""` for inline proxies,
    /// groups and built-ins. Present on every entry, as in mihomo, and GUIs
    /// key on it: Clash Party probes a node whose `provider-name` is set
    /// through `/providers/proxies/{provider}/{name}/healthcheck`.
    #[serde(rename = "provider-name")]
    provider_name: String,
    /// Group-only: the group's `hidden:` key.
    #[serde(skip_serializing_if = "Option::is_none")]
    hidden: Option<bool>,
    /// Group-only: the group's `icon:` key, `""` when unset.
    #[serde(skip_serializing_if = "Option::is_none")]
    icon: Option<String>,
}

impl ProxyInfo {
    /// `provider` names the proxy-provider `proxy` was read from; pass `""`
    /// for route-table entries, which never come from one.
    fn from_proxy(proxy: &Arc<dyn meow_common::Proxy>, provider: &str) -> Self {
        let members = proxy.members();
        let current = proxy.current();
        // mihomo reports both keys on every group, `false` / `""` when the
        // config leaves them out.
        let display = members
            .is_some()
            .then(|| proxy.group_display().cloned().unwrap_or_default());
        debug!(
            name = proxy.name(),
            proxy_type = %proxy.adapter_type(),
            member_count = members.as_ref().map(std::vec::Vec::len),
            current = ?current,
            "building ProxyInfo",
        );
        let delay = Some(proxy.last_delay()).filter(|&d| d > 0);
        Self {
            name: proxy.name().to_string(),
            proxy_type: proxy.adapter_type().to_string(),
            alive: proxy.alive(),
            history: proxy.delay_history(),
            udp: proxy.support_udp(),
            all: members,
            now: current,
            fixed: proxy
                .selection()
                .and_then(meow_common::ProxySelection::fixed),
            test_url: proxy.test_url().map(str::to_string),
            expected_status: proxy.expected_status().map(str::to_string),
            delay,
            provider_name: provider.to_string(),
            hidden: display.as_ref().map(|d| d.hidden),
            icon: display.map(|d| d.icon.into_string()),
        }
    }
}

#[derive(Serialize)]
struct ProxiesResponse {
    proxies: std::collections::HashMap<String, ProxyInfo>,
}

async fn get_proxies(State(state): State<Arc<AppState>>) -> Json<ProxiesResponse> {
    let route = state.tunnel.route_snapshot();
    let mut result = std::collections::HashMap::new();
    for (name, proxy) in route.proxies.iter() {
        result.insert(name.to_string(), ProxyInfo::from_proxy(proxy, ""));
    }
    Json(ProxiesResponse { proxies: result })
}

/// The proxy a `GET /proxies/{name}[/delay]` path names, with the
/// proxy-provider it came from (`""` for a route-table entry).
///
/// Route-table keys come first: inline proxies, groups and built-ins, the
/// set mihomo answers there. A miss falls back to the proxy-providers'
/// members, where mihomo answers 404: a client that probes each member of
/// a `use:` group through this route would otherwise see every provider
/// node as down. Providers are searched in name order, the order
/// `include-all` lists them in, so when two providers ship the same name
/// the first one answers; `/providers/proxies/{provider}/{name}` reaches
/// either.
fn find_proxy(
    state: &AppState,
    proxies: &HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>>,
    name: &str,
) -> Option<(Arc<dyn meow_common::Proxy>, String)> {
    if let Some(proxy) = proxies.get(name) {
        return Some((Arc::clone(proxy), String::new()));
    }
    let mut providers: Vec<(String, Arc<ProxyProvider>)> = state
        .proxy_providers
        .iter()
        .map(|entry| (entry.key().clone(), Arc::clone(entry.value())))
        .collect();
    providers.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    providers.into_iter().find_map(|(provider_name, provider)| {
        let member = provider
            .slot
            .read()
            .iter()
            .find(|proxy| proxy.name() == name)
            .cloned()?;
        Some((member, provider_name))
    })
}

async fn get_proxy(State(state): State<Arc<AppState>>, Path(name): Path<String>) -> Response {
    let route = state.tunnel.route_snapshot();
    // mihomo answers an unknown name with `{"message": ...}`, not an empty body.
    let Some((proxy, provider)) = find_proxy(&state, &route.proxies, &name) else {
        return msg_err(StatusCode::NOT_FOUND, "Resource not found");
    };
    Json(ProxyInfo::from_proxy(&proxy, &provider)).into_response()
}

#[derive(Deserialize)]
struct UpdateProxyRequest {
    name: String,
}

async fn update_proxy(
    State(state): State<Arc<AppState>>,
    Path(group_name): Path<String>,
    Json(body): Json<UpdateProxyRequest>,
) -> Response {
    let route = state.tunnel.route_snapshot();
    let Some(proxy) = route.proxies.get(group_name.as_str()).cloned() else {
        return msg_err(StatusCode::NOT_FOUND, "Resource not found");
    };
    let Some(selection) = proxy.selection() else {
        return msg_err(StatusCode::BAD_REQUEST, "Must be a Selector");
    };
    match selection.set(&body.name).await {
        Ok(()) => {
            info!("Proxy group '{}' switched to '{}'", group_name, body.name);
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"message": format!("Selector update error: {e}")})),
        )
            .into_response(),
    }
}

async fn unfix_proxy(
    State(state): State<Arc<AppState>>,
    Path(group_name): Path<String>,
) -> Response {
    let route = state.tunnel.route_snapshot();
    let Some(proxy) = route.proxies.get(group_name.as_str()).cloned() else {
        return msg_err(StatusCode::NOT_FOUND, "Resource not found");
    };
    let Some(selection) = proxy.selection() else {
        return msg_err(StatusCode::BAD_REQUEST, "Body invalid");
    };
    if !selection.can_unfix() {
        return msg_err(StatusCode::BAD_REQUEST, "Body invalid");
    }
    selection.force_set(None);
    StatusCode::NO_CONTENT.into_response()
}

async fn get_groups(
    State(state): State<Arc<AppState>>,
    peer: Option<axum::Extension<crate::MihomoUnixPeer>>,
) -> Response {
    let route = state.tunnel.route_snapshot();
    let proxies = route
        .proxies
        .iter()
        .filter(|(_, proxy)| proxy.members().is_some());
    if peer.is_some() {
        // mihomo returns a list for /group and a map for /proxies.
        #[derive(Serialize)]
        struct Groups {
            proxies: Vec<ProxyInfo>,
        }
        let mut proxies: Vec<_> = proxies.map(|(_, p)| ProxyInfo::from_proxy(p, "")).collect();
        proxies.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        return Json(Groups { proxies }).into_response();
    }
    let proxies = proxies
        .map(|(name, p)| (name.to_string(), ProxyInfo::from_proxy(p, "")))
        .collect();
    Json(ProxiesResponse { proxies }).into_response()
}

async fn get_group(State(state): State<Arc<AppState>>, Path(name): Path<String>) -> Response {
    let route = state.tunnel.route_snapshot();
    match route.proxies.get(name.as_str()) {
        Some(proxy) if proxy.members().is_some() => {
            Json(ProxyInfo::from_proxy(proxy, "")).into_response()
        }
        _ => msg_err(StatusCode::NOT_FOUND, "Resource not found"),
    }
}

#[derive(Serialize)]
struct RuleInfo<'a> {
    index: usize,
    /// mihomo's type name (`DomainSuffix`), which dashboards show.
    #[serde(rename = "type")]
    rule_type: &'static str,
    payload: &'a str,
    proxy: &'a str,
    size: i64,
    extra: RuleExtra,
}

/// mihomo's `RuleExtra` (`hub/route/rules.go`): dashboards draw the
/// enable switch and hit statistics from it. Misses are not counted
/// (see `meow_tunnel::rule_stats`), so they stay zero / the epoch.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RuleExtra {
    disabled: bool,
    hit_count: u64,
    /// `Cow` so the never-hit epoch answer stays one shared constant
    /// instead of an allocation per rule.
    hit_at: std::borrow::Cow<'static, str>,
    miss_count: u64,
    miss_at: &'static str,
}

#[derive(Serialize)]
struct RulesResponse<'a> {
    rules: Vec<RuleInfo<'a>>,
}

async fn get_rules(State(state): State<Arc<AppState>>) -> Response {
    // Serialise straight off the route snapshot — the old rules_info()
    // accessor built 3 Strings per rule per call (audit #182).
    let route = state.tunnel.route_snapshot();
    let result: Vec<RuleInfo> = route
        .rules
        .iter()
        .enumerate()
        .map(|(index, r)| {
            let stat = route.rule_stats.view(index);
            RuleInfo {
                index,
                rule_type: r.rule_type().mihomo_name(),
                payload: r.payload(),
                proxy: r.adapter(),
                size: r.size(),
                extra: RuleExtra {
                    disabled: stat.disabled,
                    hit_count: stat.hits,
                    hit_at: unix_rfc3339(u64::from(stat.hit_at))
                        .map_or(std::borrow::Cow::Borrowed(EPOCH_RFC3339), |s| {
                            std::borrow::Cow::Owned(s)
                        }),
                    miss_count: 0,
                    miss_at: EPOCH_RFC3339,
                },
            }
        })
        .collect();
    Json(RulesResponse { rules: result }).into_response()
}

/// `PATCH /rules/disable` — mihomo's `disableRules`: a JSON object of rule
/// index → disabled. Indexes past the end are skipped. A switch follows
/// its rule across rebuilds (config commits, subscription refreshes) by
/// type, payload and target.
///
/// The body is read as JSON whatever its `Content-Type`, as upstream's
/// `render.DecodeJSON` does — panels do not all send the header.
async fn disable_rules(State(state): State<Arc<AppState>>, body: axum::body::Bytes) -> Response {
    // The rule-mutation lane every sibling handler takes: `update_rules`
    // /`update_routing` compute `RuleStats::carried` from a snapshot taken
    // before their route write, so a disable landing between the snapshot
    // and the install would be silently reverted despite answering 204.
    let _mutation = CONFIG_MUTATION.lock().await;
    // Decoded whole before anything applies, as upstream's `map[int]bool`:
    // a bad key fails the request with nothing changed; an index outside
    // the list (negative included) is skipped. `null` decodes to the nil
    // map upstream — an empty patch, 204; `{"0":null}` is a `false`.
    let Ok(body) = serde_json::from_slice::<Option<HashMap<i64, Option<bool>>>>(&body) else {
        return msg_err(StatusCode::BAD_REQUEST, "Body invalid");
    };
    state
        .tunnel
        .set_rules_disabled(body.unwrap_or_default().into_iter().filter_map(
            |(index, disabled)| Some((usize::try_from(index).ok()?, disabled.unwrap_or(false))),
        ));
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConnectionsResponse<'a> {
    upload_total: i64,
    download_total: i64,
    memory: u64,
    /// Serialised straight from the live table — no per-connection
    /// `serde_json::Value` tree, no cloned snapshot Vec (audit M8). The
    /// JSON shape (id/upload/download/start/chains/rule/rulePayload) comes
    /// from `ConnectionInfo`'s `Serialize` derive.
    connections: meow_tunnel::statistics::ActiveConnectionsView<'a>,
}

#[derive(Deserialize)]
struct ConnectionsParams {
    interval: Option<String>,
}

/// Floor for the `/connections` WebSocket push interval. Each tick
/// re-serializes the whole connection table while holding DashMap shard
/// read-guards, so a sub-100ms interval is a self-DoS lever on the API
/// worker rather than a useful refresh rate. Out-of-range values are
/// clamped, not rejected: `0` stays a 400 (upstream contract), anything
/// else is a well-formed request that just asked for too much.
const MIN_CONNECTIONS_INTERVAL_MS: u64 = 100;

/// Parse the `interval` query param: `None` on `0` / non-numeric input
/// (rendered as `400 Body invalid` by the caller), otherwise the value in
/// milliseconds, defaulted to 1000 and clamped between
/// [`MIN_CONNECTIONS_INTERVAL_MS`] and `MAX_DURATION_SECS * 1000`.
fn parse_connections_interval(raw: Option<&str>) -> Option<u64> {
    match raw {
        Some(raw) => match raw.parse::<u64>() {
            Ok(0) | Err(_) => None,
            // The value feeds `tokio::time::interval(Duration::from_millis)`
            // — clamp the top end so an absurd query cannot build a
            // far-future deadline (issue #648 review).
            Ok(value) => Some(value.clamp(
                MIN_CONNECTIONS_INTERVAL_MS,
                meow_common::MAX_DURATION_SECS.saturating_mul(1000),
            )),
        },
        None => Some(1000),
    }
}

async fn connections_json(state: &AppState) -> String {
    let stats = state.tunnel.statistics();
    let (up, down) = stats.snapshot();
    let memory = read_rss_bytes().await;
    #[allow(
        clippy::unnecessary_cast,
        reason = "no-op on 64-bit; widens i32 on targets without 64-bit atomics"
    )]
    let upload = up as i64;
    #[allow(
        clippy::unnecessary_cast,
        reason = "no-op on 64-bit; widens i32 on targets without 64-bit atomics"
    )]
    let download = down as i64;
    serde_json::to_string(&ConnectionsResponse {
        upload_total: upload,
        download_total: download,
        memory,
        connections: stats.active_connections_view(),
    })
    .unwrap_or_else(|_| {
        "{\"uploadTotal\":0,\"downloadTotal\":0,\"memory\":0,\"connections\":[]}".into()
    })
}

async fn get_connections(
    State(state): State<Arc<AppState>>,
    Query(params): Query<ConnectionsParams>,
    MaybeWebSocket(ws): MaybeWebSocket,
) -> Response {
    let Some(interval_ms) = parse_connections_interval(params.interval.as_deref()) else {
        return msg_err(StatusCode::BAD_REQUEST, "Body invalid");
    };

    if let Some(ws) = ws {
        return ws.on_upgrade(move |mut socket| async move {
            if socket
                .send(Message::Text(connections_json(&state).await.into()))
                .await
                .is_err()
            {
                return;
            }
            let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        if socket
                            .send(Message::Text(connections_json(&state).await.into()))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    msg = socket.recv() => {
                        if ws_peer_closed(msg.as_ref()) {
                            break;
                        }
                    }
                }
            }
        });
    }

    let body = connections_json(&state).await;
    ([(header::CONTENT_TYPE, "application/json")], body).into_response()
}

/// One live or recently closed connection with its notes (a meow
/// extension; mihomo only has `DELETE` here). Closed connections stay
/// readable only when they recorded notes, until the ring ages them out.
async fn get_connection(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    let Ok(uuid) = uuid::Uuid::parse_str(&id) else {
        return msg_err(StatusCode::BAD_REQUEST, "Body invalid");
    };
    match state.tunnel.statistics().connection_detail(uuid) {
        Some(detail) => Json(detail).into_response(),
        None => msg_err(StatusCode::NOT_FOUND, "Resource not found"),
    }
}

async fn close_connection(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> StatusCode {
    match uuid::Uuid::parse_str(&id) {
        Ok(uuid) => {
            state.tunnel.statistics().close_connection(uuid);
            StatusCode::NO_CONTENT
        }
        Err(_) => StatusCode::BAD_REQUEST,
    }
}

/// The `ntp:` section as `GET /configs` reports it — the resolved
/// service configuration (`enable`/`server`/`port`/`interval`/
/// `dialer-proxy`), with `write-to-system` always `false`: the knob is
/// parsed for compatibility but meow never writes the OS clock
/// (issue #974). The offset reaches only the protocol clock — there is
/// no "synced" claim.
#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
struct NtpFields {
    enable: bool,
    server: String,
    port: u16,
    /// `interval` in minutes, as the config spells it.
    interval: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    dialer_proxy: Option<String>,
    write_to_system: bool,
}

impl From<meow_config::NtpConfig> for NtpFields {
    fn from(cfg: meow_config::NtpConfig) -> Self {
        Self {
            enable: cfg.enable,
            server: cfg.server,
            port: cfg.port,
            interval: cfg.interval_minutes,
            dialer_proxy: cfg.dialer_proxy,
            write_to_system: false,
        }
    }
}

#[derive(Serialize)]
struct ConfigResponse {
    mode: String,
    #[serde(rename = "log-level")]
    log_level: String,
    // Ports are always numbers, `0` when unset, as in mihomo: dashboards
    // bind their port inputs to these keys.
    #[serde(rename = "mixed-port")]
    mixed_port: u16,
    #[serde(rename = "socks-port")]
    socks_port: u16,
    #[serde(rename = "port")]
    http_port: u16,
    #[serde(rename = "redir-port")]
    redir_port: u16,
    #[serde(rename = "tproxy-port")]
    tproxy_port: u16,
    #[serde(
        rename = "external-controller",
        skip_serializing_if = "Option::is_none"
    )]
    external_controller: Option<String>,
    #[serde(rename = "allow-lan")]
    allow_lan: bool,
    #[serde(rename = "allow-inbound-loopback")]
    allow_inbound_loopback: bool,
    #[serde(rename = "disallow-inbound-private")]
    disallow_inbound_private: bool,
    #[serde(rename = "bind-address")]
    bind_address: String,
    #[serde(rename = "ipv6")]
    ipv6: bool,
    #[serde(rename = "unified-delay")]
    unified_delay: bool,
    /// Top-level `health-check-lazy` default (`true` when unset) — inherited by
    /// checkable proxy groups and proxy-provider health checks that omit `lazy`.
    /// PUT-only: providers bake `health_check.lazy` and `ProviderUsage` at build.
    #[serde(rename = "health-check-lazy")]
    health_check_lazy: bool,
    /// `sniffer.enable`, under mihomo's name for it.
    sniffing: bool,
    #[serde(rename = "skip-auth-prefixes")]
    skip_auth_prefixes: Vec<String>,
    #[serde(rename = "routing-mark")]
    routing_mark: u32,
    /// mihomo's top-level `interface-name` (issue #974) — the live global
    /// binding ("" when unset), like `routing-mark` above.
    #[serde(rename = "interface-name")]
    interface_name: String,
    /// mihomo's top-level `global-ua` (issue #974) — the live UA override
    /// internal fetches and probes send ("" when unset = the default
    /// `clash.meta/<version>`).
    #[serde(rename = "global-ua")]
    global_ua: String,
    /// mihomo's top-level `global-client-fingerprint` (issue #974) — the
    /// committed document's value ("" when unset). PUT-only: adapters bake
    /// it at parse, so it cannot hot-swap.
    #[serde(rename = "global-client-fingerprint")]
    global_client_fingerprint: String,
    /// mihomo's `tcp-concurrent` — the live dial policy (always reported:
    /// the process-global the next candidate selection reads, not the
    /// document's).
    #[serde(rename = "tcp-concurrent")]
    tcp_concurrent: bool,
    /// mihomo's `find-process-mode` — the tunnel's live lookup policy
    /// (`always`/`strict`/`off`), not the document's (issue #974).
    #[serde(rename = "find-process-mode")]
    find_process_mode: String,
    /// mihomo's `keep-alive-idle`/`keep-alive-interval`/`disable-keep-alive`
    /// — the effective outbound-dial keepalive policy (seconds), like the
    /// other live globals above: what the next `connect_tcp` applies, not
    /// necessarily the committed document's spellings (`0`/absent → 15 s).
    #[serde(rename = "keep-alive-idle")]
    keep_alive_idle: u64,
    #[serde(rename = "keep-alive-interval")]
    keep_alive_interval: u64,
    #[serde(rename = "disable-keep-alive")]
    disable_keep_alive: bool,
    /// The effective `profile:` flags — resolved over the committed
    /// document (`profile.store-fake-ip` > `dns.store-fake-ip` > false),
    /// matching how mihomo reports them flat on `GET /configs`
    /// (issue #974).
    #[serde(rename = "store-selected")]
    store_selected: bool,
    #[serde(rename = "store-fake-ip")]
    store_fake_ip: bool,
    /// Whether the TUN listener is currently running (issue #326).
    /// Mirrors `tun.enable` from the raw config and reflects actual
    /// runtime state so nyanpasu can correctly render its toggle.
    #[serde(rename = "tun-enable")]
    tun_enable: bool,
    /// The `tun:` section as mihomo reports it, for clients reading
    /// `tun.enable` rather than `tun-enable`: `enable` is the running
    /// state, the other keys echo the committed section.
    tun: TunFields,
    /// The resolved `ntp:` section (issue #974).
    ntp: NtpFields,
}

async fn get_configs(State(state): State<Arc<AppState>>) -> Json<ConfigResponse> {
    // `tun-enable`/`tun.enable` report the top-level section's device
    // only — a running named `type: tun` listener is not `tun.enable`
    // (its lifecycle belongs to startup, not this toggle).
    let tun_running = matches!(
        state.tunnel.tun_owner(),
        Some(meow_tunnel::TunOwner::TopLevel)
    );
    let raw = state.raw_config.read();
    Json(ConfigResponse {
        mode: state.tunnel.mode().to_string(),
        log_level: raw.log_level.clone().unwrap_or_else(|| "info".to_string()),
        mixed_port: raw.mixed_port.unwrap_or(0),
        socks_port: raw.socks_port.unwrap_or(0),
        http_port: raw.port.unwrap_or(0),
        redir_port: raw.redir_port.unwrap_or(0),
        tproxy_port: raw.tproxy_port.unwrap_or(0),
        external_controller: raw.external_controller.clone(),
        allow_lan: raw.allow_lan.unwrap_or(false),
        allow_inbound_loopback: state.tunnel.allow_inbound_loopback(),
        disallow_inbound_private: state.tunnel.disallow_inbound_private(),
        bind_address: raw
            .bind_address
            .clone()
            .unwrap_or_else(|| "0.0.0.0".to_string()),
        ipv6: meow_config::effective_ipv6(raw.ipv6),
        // The live setting, as mihomo reports `UnifiedDelay.Load()`.
        unified_delay: meow_proxy::health::unified_delay(),
        health_check_lazy: meow_config::effective_health_check_lazy(raw.health_check_lazy),
        // The field echoes the committed config's intent: `sniffer.enable`
        // when the block is present — an explicit block wins over the
        // deprecated `tproxy-sni` alias even without an `enable:` key
        // (absent `enable` means off, matching the listener synthesis).
        // Read directly from `raw` — re-running `sniffer_config_from_raw`
        // per poll would re-emit that parser's deprecation/force-dns-mapping
        // warns on every dashboard GET.
        sniffing: raw.sniffer.as_ref().map_or_else(
            || raw.tproxy_sni.unwrap_or(false),
            |s| s.enable.unwrap_or(false),
        ),
        skip_auth_prefixes: raw.skip_auth_prefixes.clone().unwrap_or_default(),
        // The live mark (what outbound sockets carry), not the document's.
        routing_mark: meow_common::routing_mark(),
        // The live global interface binding likewise (issue #974).
        interface_name: meow_common::global_interface_name()
            .as_deref()
            .unwrap_or("")
            .to_string(),
        // The live UA override likewise — what the next internal fetch or
        // latency probe actually sends (issue #974).
        global_ua: meow_common::global_ua()
            .as_deref()
            .unwrap_or("")
            .to_string(),
        // Echo the committed value normalized, as the parsers resolve it:
        // `"none"`/`""`/whitespace report unset, case/space folds away.
        global_client_fingerprint: meow_config::proxy_parser::normalize_client_fingerprint(
            raw.global_client_fingerprint.as_deref(),
        )
        .unwrap_or_default(),
        // The live dial policy likewise — what the next candidate run
        // observes; a PATCH can flip it without a committed-document
        // round-trip (like `unified-delay` above).
        tcp_concurrent: meow_common::dial::tcp_concurrent(),
        // The live policy on the tunnel — a PATCH can change it without a
        // committed-document round-trip, like `tcp-concurrent` above.
        find_process_mode: state.tunnel.process_lookup_mode().to_string(),
        // The live outbound keepalive posture — same live-vs-document
        // reporting as `tcp-concurrent` (issue #974).
        keep_alive_idle: meow_common::outbound_tcp_keepalive().idle.as_secs(),
        keep_alive_interval: meow_common::outbound_tcp_keepalive().interval.as_secs(),
        disable_keep_alive: !meow_common::outbound_tcp_keepalive().enabled,
        // Effective profile flags — the resolved pair, so `GET` reports
        // what selection/fake-IP persistence actually does, not the
        // spelling the operator happened to use.
        store_selected: meow_config::resolve_profile(&raw).store_selected,
        store_fake_ip: meow_config::resolve_profile(&raw).store_fake_ip,
        tun_enable: tun_running,
        tun: TunFields::reported(raw.tun.as_ref(), tun_running),
        // The committed document always resolves — it passed admission;
        // the fallback keeps a hand-rolled test raw from failing the GET.
        ntp: meow_config::resolve_ntp(&raw).map_or(
            NtpFields {
                enable: false,
                server: "time.apple.com".to_string(),
                port: 123,
                interval: 30,
                dialer_proxy: None,
                write_to_system: false,
            },
            NtpFields::from,
        ),
    })
}

/// The `tun` keys `PATCH /configs` applies and `GET /configs` reports:
/// the ones the TUN listener implements, under their `tun:` config names.
///
/// In a patch every key is optional and `null` counts as absent: the keys
/// it carries are merged over the committed section and the rest keep
/// their value, `enable` included (mihomo reads an omitted `enable` as
/// `false`). Any other key is ignored, mihomo's upstream-only ones
/// (`strict-route`, `auto-detect-interface`, `auto-redirect`, …)
/// included.
#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
struct TunFields {
    #[serde(skip_serializing_if = "Option::is_none")]
    enable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mtu: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    inet4_address: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    inet6_address: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auto_route: Option<RawAutoRoute>,
    #[serde(skip_serializing_if = "Option::is_none")]
    route_exclude_address: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    outbound_interface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dns_hijack: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    udp_timeout: Option<u64>,
    /// `stack` is free-form like `RawTun`'s: `system`/`mixed` select the
    /// kernel TCP stack, anything else commits verbatim and warns at
    /// parse — the same contract the `tun:` file section gets, rather
    /// than a 400 for the whole PATCH.
    #[serde(skip_serializing_if = "Option::is_none")]
    stack: Option<serde_json::Value>,
}

impl TunFields {
    /// What `GET /configs` reports for the committed section `tun` while
    /// the listener is `running`.
    fn reported(tun: Option<&RawTun>, running: bool) -> Self {
        let tun = tun.cloned().unwrap_or_default();
        Self {
            enable: Some(running),
            device: tun.device,
            mtu: tun.mtu,
            inet4_address: reported_inet4(tun.inet4_address),
            inet6_address: tun.inet6_address,
            auto_route: tun.auto_route,
            route_exclude_address: tun.route_exclude_address,
            outbound_interface: tun.outbound_interface,
            dns_hijack: tun.dns_hijack,
            udp_timeout: tun.udp_timeout,
            stack: tun.stack,
        }
    }

    /// Merge the keys this patch carries over `tun`.
    fn merge_into(self, tun: &mut RawTun) {
        fn merge<T>(slot: &mut Option<T>, patched: Option<T>) {
            if patched.is_some() {
                *slot = patched;
            }
        }
        if let Some(enable) = self.enable {
            tun.enable = enable;
        }
        merge(&mut tun.device, self.device);
        merge(&mut tun.mtu, self.mtu);
        merge(&mut tun.inet4_address, self.inet4_address);
        merge(&mut tun.inet6_address, self.inet6_address);
        merge(&mut tun.auto_route, self.auto_route);
        merge(&mut tun.route_exclude_address, self.route_exclude_address);
        merge(&mut tun.outbound_interface, self.outbound_interface);
        merge(&mut tun.dns_hijack, self.dns_hijack);
        merge(&mut tun.udp_timeout, self.udp_timeout);
        merge(&mut tun.stack, self.stack);
    }
}

/// `GET /configs`'s `tun.inet4-address` is a plain CIDR string — or absent
/// — no matter which spelling the committed `tun:` section uses: `RawTun`
/// keeps the user's form, which may be mihomo's list (`[]netip.Prefix`).
/// Reporting the first list entry — the one `parse_tun_config` assigns the
/// device — restores the `string | absent` contract list-typed clients
/// broke on; `[]` and `null` report absent, while `""` reports `""`,
/// exactly as the `Option<String>` field behaved before.
/// A client that echoes the report back through `PATCH /configs` commits
/// the string spelling — the parsed address is identical, so the
/// reconcile's parsed-`TunConfig` diff does not restart the listener.
/// `inet6-address` keeps echoing its committed form: a raw `Value` there
/// is its shipped contract, not a regression.
fn reported_inet4(raw: Option<serde_json::Value>) -> Option<serde_json::Value> {
    let first = match raw {
        Some(serde_json::Value::Array(entries)) => entries.into_iter().next(),
        other => other,
    };
    first.filter(serde_json::Value::is_string)
}

#[derive(Deserialize)]
struct UpdateConfigRequest {
    mode: Option<String>,
    #[serde(rename = "log-level")]
    log_level: Option<String>,
    #[serde(rename = "routing-mark")]
    routing_mark: Option<u32>,
    /// mihomo's top-level `interface-name` (issue #974); `""` clears.
    #[serde(rename = "interface-name")]
    interface_name: Option<String>,
    /// mihomo's top-level `global-ua` (issue #974); `""` clears to the
    /// default UA. Rejected when it carries CR/LF/NUL/control bytes.
    #[serde(rename = "global-ua")]
    global_ua: Option<String>,
    /// mihomo's `tcp-concurrent` — live dial policy; absent/null leaves
    /// the running value alone.
    #[serde(rename = "tcp-concurrent")]
    tcp_concurrent: Option<bool>,
    /// mihomo's `find-process-mode` — live lookup policy; absent/null
    /// leaves the running mode alone. Case-insensitive like the YAML key;
    /// an unknown spelling fails JSON extraction with 422 before anything
    /// is applied (issue #974).
    #[serde(rename = "find-process-mode")]
    find_process_mode: Option<meow_common::ProcessLookupMode>,
    /// mihomo's `keep-alive-*` outbound-dial knobs — merged over the
    /// committed document like every field here; absent/null keeps the
    /// committed value (issue #974). Raw `Value` so a malformed number
    /// (negative, fractional, past u64) reaches the handler's 400 gate
    /// instead of dying as a 422 extraction failure.
    #[serde(rename = "keep-alive-idle")]
    keep_alive_idle: Option<serde_json::Value>,
    #[serde(rename = "keep-alive-interval")]
    keep_alive_interval: Option<serde_json::Value>,
    #[serde(rename = "disable-keep-alive")]
    disable_keep_alive: Option<bool>,
    #[serde(rename = "allow-inbound-loopback")]
    allow_inbound_loopback: Option<bool>,
    #[serde(rename = "disallow-inbound-private")]
    disallow_inbound_private: Option<bool>,
    tun: Option<TunFields>,
}

async fn update_configs(
    State(state): State<Arc<AppState>>,
    Json(mut body): Json<UpdateConfigRequest>,
) -> Response {
    // Validate every field first so we never partially apply on error.
    let mode = body.mode.map(|s| s.parse::<TunnelMode>());
    if let Some(Err(_)) = mode {
        return msg_err(StatusCode::BAD_REQUEST, "Body invalid");
    }
    if let Some(ref level) = body.log_level {
        if !crate::log_stream::is_valid_log_level(level) {
            return msg_err(StatusCode::BAD_REQUEST, "Body invalid");
        }
    }
    // `global-ua` gate (issue #974): CR/LF/NUL/control bytes are header
    // injection — reject before anything below is applied.
    if let Some(ref ua) = body.global_ua {
        if let Err(e) = meow_config::validate_global_ua(Some(ua)) {
            return msg_err(StatusCode::BAD_REQUEST, e.to_string().as_str());
        }
    }

    // Enter the shared mutation lane before applying anything: a bare
    // `raw_config.write()` here would race a concurrent PUT /configs,
    // whose candidate swap would clobber the patched fields (issue #514).
    let mutation = CONFIG_MUTATION.lock().await;
    // The routing-mark refusal gate runs before ANY mutation below —
    // under pinned managed tproxy rules a change rejects the whole PATCH
    // rather than partially apply it (same refusal `PUT /configs`
    // enforces at commit).
    if body.routing_mark.is_some() {
        let mut candidate = state.raw_config.read().clone();
        candidate.routing_mark = body.routing_mark;
        if let Some(msg) = routing_mark_change_refused(&candidate) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "message": msg })),
            )
                .into_response();
        }
    }
    // `keep-alive-*` patch: merge the supplied fields over the committed
    // document and validate the COMPLETE result before anything below is
    // applied — a bad merged posture rejects the whole PATCH, like the
    // `global-ua` gate above (issue #974). The numeric fields arrive as
    // raw `Value`s: a non-`u64` number (negative, fractional, oversized)
    // or non-number is a shape defect — 400, the verdict every other bad
    // field in this PATCH gets, not a 422 extraction failure (Codex
    // review).
    let keep_alive_idle = match body.keep_alive_idle.take() {
        Some(v) => match v.as_u64() {
            Some(v) => Some(v),
            None => return msg_err(StatusCode::BAD_REQUEST, "Body invalid"),
        },
        None => None,
    };
    let keep_alive_interval = match body.keep_alive_interval.take() {
        Some(v) => match v.as_u64() {
            Some(v) => Some(v),
            None => return msg_err(StatusCode::BAD_REQUEST, "Body invalid"),
        },
        None => None,
    };
    let keepalive_supplied = keep_alive_idle.is_some()
        || keep_alive_interval.is_some()
        || body.disable_keep_alive.is_some();
    let keepalive = if keepalive_supplied {
        let mut candidate = state.raw_config.read().clone();
        if let Some(v) = keep_alive_idle {
            candidate.keep_alive_idle = Some(v);
        }
        if let Some(v) = keep_alive_interval {
            candidate.keep_alive_interval = Some(v);
        }
        if let Some(v) = body.disable_keep_alive {
            candidate.disable_keep_alive = Some(v);
        }
        match meow_config::resolve_outbound_tcp_keepalive(&candidate) {
            Ok(ka) => Some((candidate, ka)),
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "message": e.to_string() })),
                )
                    .into_response()
            }
        }
    } else {
        None
    };
    // The patched `tun:` section, checked like a `PUT /configs` one before
    // anything is applied; `None` when the patch leaves it as it is.
    let tun = match body.tun {
        None => None,
        Some(patch) => {
            let raw = state.raw_config.read();
            let mut tun = raw.tun.clone().unwrap_or_default();
            patch.merge_into(&mut tun);
            if let Err(e) = meow_config::parse_tun_config_with_dns(
                Some(&tun),
                raw.max_connections,
                raw.dns.as_ref(),
            ) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "message": format!("tun config error: {e}") })),
                )
                    .into_response();
            }
            // A merged `enable: true` runs the same one-effective-TUN
            // rule `PUT /configs` enforces: refused while a named
            // `type: tun` device holds the slot or the committed
            // document still stages one (a PATCH cannot drop
            // `listeners:`, so the doc check is against `raw` itself).
            if tun.enable
                && (matches!(
                    state.tunnel.tun_owner(),
                    Some(meow_tunnel::TunOwner::Named(_))
                ) || raw
                    .listeners
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .any(|l| l.listener_type.eq_ignore_ascii_case("tun")))
            {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "message": "tun.enable cannot be set while a named `type: tun` listener is declared — meow-rs runs one effective TUN" })),
                )
                    .into_response();
            }
            // A merged section that differs and stays enabled runs the
            // reconcile's stop → spawn — the same spawn-side sniffer
            // parse `PUT /configs` gates at admission (review #887). A
            // committed `sniffer:` the parser rejects (only a forced
            // earlier PUT can have committed one) would otherwise tear
            // the running listener down here and answer 500; reject the
            // PATCH instead and keep the listener up. A disable or
            // no-change patch never spawns, so it is not gated.
            if tun.enable && raw.tun.as_ref() != Some(&tun) {
                if let Err(e) = meow_config::sniffer_config_from_raw(&raw) {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(
                            serde_json::json!({ "message": format!("sniffer config error: {e}") }),
                        ),
                    )
                        .into_response();
                }
            }
            (raw.tun.as_ref() != Some(&tun)).then_some(tun)
        }
    };
    // The remaining writes share one commit shape — packaged so the TUN
    // arm can carry the identical tail inside the owned task.
    let tail = PatchTail {
        mode: mode.and_then(Result::ok),
        log_level: body.log_level.take(),
        routing_mark: body.routing_mark,
        interface_name: body.interface_name.take(),
        global_ua: body.global_ua.take(),
        tcp_concurrent: body.tcp_concurrent,
        find_process_mode: body.find_process_mode,
        allow_inbound_loopback: body.allow_inbound_loopback,
        disallow_inbound_private: body.disallow_inbound_private,
        keepalive,
    };
    // Apply the fallible sides first — committing mode before a failed
    // step would partially apply the PATCH (issue #514). TUN goes first:
    // it is the step that fails in practice (a device the process may not
    // create), so such a PATCH leaves mode and log level as they were. The
    // TUN change runs the reload path's reconcile, rollback included —
    // the whole arm rides `run_owned_mutation` so a cancelled request
    // cannot interrupt stop → spawn → commit → tail-write partway.
    if let Some(tun) = tun {
        let prior = state.raw_config.read().clone();
        let mut candidate = prior.clone();
        candidate.tun = Some(tun);
        // The tail fields deliberately do NOT ride the candidate: the
        // swap's commit would publish them (and the keepalive posture it
        // resolves from `final_doc`) BEFORE `finish_patch_writes` runs
        // the fallible log-level reload — a reloader error would answer
        // 500 over an already-committed PATCH. With `candidate` carrying
        // only the `tun:` change, the swap's process-global installs all
        // re-assert the committed values (no-ops) and every tail knob
        // still lands in `finish_patch_writes`, after every fallible
        // step — the same ordering the non-TUN path below already uses.
        let preinstalled = preinstall_global_route_binding(
            &candidate,
            PreinstallScope::Mutation {
                named_tun_running: matches!(
                    state.tunnel.tun_owner(),
                    Some(meow_tunnel::TunOwner::Named(_))
                ),
            },
        );
        // No routing publish runs here, so tracked TCP predating a
        // pre-installed global-route binding is still live. The rollback
        // document is the pre-patch one: a failed spawn commits it with
        // `tun.enable` rolled back, and the tail fields were never
        // merged into the candidate — a rejected PATCH publishes none of
        // them (issue #974).
        let (lane, response) = run_owned_mutation(&state, mutation, |state| async move {
            let receipt = swap_config_and_reconcile_tun(
                &state,
                candidate,
                PendingPublish::default(),
                state.tunnel.resolver(),
                preinstalled,
                TrackedTcp::Cancel,
                Some(prior),
            )
            .await;
            let receipt = match receipt {
                Ok(receipt) => receipt,
                Err((status, msg)) => return msg_err(status, &msg),
            };
            if let Err(e) = receipt.tun {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "message": e })),
                )
                    .into_response();
            }
            finish_patch_writes(&state, tail)
        })
        .await;
        let _mutation = lane;
        return response;
    }
    finish_patch_writes(&state, tail)
}

/// The PATCH fields `finish_patch_writes` installs and writes into the
/// committed document — after every fallible step (the TUN reconcile,
/// the log-level reload), so both PATCH paths land the same set of
/// knobs with the same failure semantics.
struct PatchTail {
    mode: Option<TunnelMode>,
    log_level: Option<String>,
    routing_mark: Option<u32>,
    interface_name: Option<String>,
    global_ua: Option<String>,
    tcp_concurrent: Option<bool>,
    find_process_mode: Option<meow_common::ProcessLookupMode>,
    allow_inbound_loopback: Option<bool>,
    disallow_inbound_private: Option<bool>,
    keepalive: Option<(RawConfig, meow_common::OutboundTcpKeepalive)>,
}

/// Write `tail`'s fields into the committed document and the live
/// process-globals — the PATCH's own commit point, run after every
/// fallible step (the TUN reconcile, when present, already landed).
fn finish_patch_writes(state: &AppState, tail: PatchTail) -> Response {
    if let Some(level) = tail.log_level.as_deref() {
        if let Err(e) = crate::log_stream::reload_log_level(level) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"message": e})),
            )
                .into_response();
        }
    }
    let mut raw = state.raw_config.write();
    if let Some(parsed_mode) = tail.mode {
        state.tunnel.set_mode(parsed_mode);
        raw.mode = Some(parsed_mode.to_string());
        info!("Mode changed to {}", parsed_mode);
    }
    if let Some(level) = tail.log_level {
        raw.log_level = Some(level);
    }
    if let Some(mark) = tail.routing_mark {
        // Commit point: the refusal gate passed before any mutation above.
        // `set_routing_mark` treats `Some(0)` as unset, like PUT's
        // `routing-mark: 0`.
        meow_common::set_routing_mark(Some(mark));
        raw.routing_mark = Some(mark);
        info!("routing-mark changed to {mark}");
    }
    if let Some(name) = tail.interface_name {
        // The setter normalizes the same way as the node parser (issue
        // #974): trimmed, empty meaning unset — so `interface-name: ""`
        // clears.
        let trimmed = name.trim();
        meow_common::set_global_interface_name(Some(trimmed));
        info!("interface-name changed to {trimmed}");
        raw.interface_name = Some(name);
    }
    if let Some(ua) = tail.global_ua {
        // Already validated above; the setter re-trims, and `""` clears
        // to the default `clash.meta/<version>` UA (issue #974).
        meow_common::set_global_ua(Some(ua.trim()));
        info!("global-ua changed to {}", ua.trim());
        raw.global_ua = Some(ua);
    }
    if let Some(concurrent) = tail.tcp_concurrent {
        // Dial policy is a live process-global like `global-ua`: commit
        // here after every fallible step above.
        meow_common::dial::set_tcp_concurrent(concurrent);
        info!("tcp-concurrent changed to {concurrent}");
        raw.tcp_concurrent = Some(concurrent);
    }
    if let Some(mode) = tail.find_process_mode {
        // The tunnel's live policy — the traffic ledger shares the cell,
        // so queued app lookups recheck it too (issue #974).
        state.tunnel.set_process_lookup_mode(mode);
        info!("find-process-mode changed to {mode}");
        raw.find_process_mode = Some(mode);
    }
    if let Some(allow) = tail.allow_inbound_loopback {
        state.tunnel.set_allow_inbound_loopback(allow);
        info!("allow-inbound-loopback changed to {allow}");
        raw.allow_inbound_loopback = Some(allow);
    }
    if let Some(disallow) = tail.disallow_inbound_private {
        state.tunnel.set_disallow_inbound_private(disallow);
        info!("disallow-inbound-private changed to {disallow}");
        raw.disallow_inbound_private = Some(disallow);
    }
    if let Some((merged, ka)) = tail.keepalive {
        // Commit point after every fallible step above: install the
        // merged policy and echo the merged fields into the document —
        // an omitted key keeps its committed value.
        meow_common::set_outbound_tcp_keepalive(ka);
        raw.keep_alive_idle = merged.keep_alive_idle;
        raw.keep_alive_interval = merged.keep_alive_interval;
        raw.disable_keep_alive = merged.disable_keep_alive;
    }
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Serialize)]
struct TrafficResponse {
    up: i64,
    down: i64,
    #[serde(rename = "upTotal")]
    up_total: i64,
    #[serde(rename = "downTotal")]
    down_total: i64,
}

fn traffic_json(state: &AppState) -> String {
    let (up, down, up_total, down_total) = state.tunnel.statistics().traffic_snapshot();
    #[allow(
        clippy::useless_conversion,
        reason = "identity on 64-bit; widens i32 on targets without 64-bit atomics"
    )]
    serde_json::to_string(&TrafficResponse {
        up: up.into(),
        down: down.into(),
        up_total: up_total.into(),
        down_total: down_total.into(),
    })
    .unwrap_or_default()
}

fn subscribe_traffic_feed(state: &Arc<AppState>) -> broadcast::Receiver<Arc<str>> {
    let mut guard = state
        .traffic_feed
        .sender
        .lock()
        .expect("traffic feed lock poisoned");
    if let Some(tx) = guard.as_ref() {
        return tx.subscribe();
    }

    let (tx, rx) = broadcast::channel(2);
    *guard = Some(tx.clone());
    drop(guard);

    // Establish a baseline before the first one-second window. Otherwise all
    // traffic accumulated while nobody was subscribed would be reported as
    // the first frame's instantaneous rate.
    state.tunnel.statistics().sample_traffic();

    let state = Arc::clone(state);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            if tx.receiver_count() == 0 {
                let mut guard = state
                    .traffic_feed
                    .sender
                    .lock()
                    .expect("traffic feed lock poisoned");
                if tx.receiver_count() == 0 {
                    *guard = None;
                    break;
                }
            }
            state.tunnel.statistics().sample_traffic();
            let frame: Arc<str> = Arc::from(traffic_json(&state));
            let _ = tx.send(frame);
        }
    });
    rx
}

async fn get_traffic(
    State(state): State<Arc<AppState>>,
    MaybeWebSocket(ws): MaybeWebSocket,
) -> Response {
    let feed = subscribe_traffic_feed(&state);
    if let Some(ws) = ws {
        return ws.on_upgrade(move |socket| pump_ws_broadcast(socket, feed));
    }

    let stream = futures::stream::unfold(feed, |mut feed| async move {
        loop {
            match feed.recv().await {
                Ok(frame) => {
                    return Some((
                        Ok::<String, std::convert::Infallible>(format!("{frame}\n")),
                        feed,
                    ));
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from_stream(stream))
        .expect("valid traffic stream response")
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StatisticsResponse {
    upload_total: meow_common::atomic::Int,
    download_total: meow_common::atomic::Int,
    proxies: BTreeMap<Arc<str>, ProxyTotals>,
}

#[derive(Serialize)]
struct ProxyTotals {
    upload: meow_common::atomic::Int,
    download: meow_common::atomic::Int,
}

/// `GET /statistics` (meow extension, no mihomo equivalent): the byte totals
/// and what each proxy carried since the tunnel started, TCP and UDP. A
/// group's traffic is counted at the member that carried it, so `proxies`
/// holds the leaves a flow ended at, plus the members of `dialer-proxy`
/// groups that carried a chained outbound's hop (counted once in the
/// totals); a proxy stays listed after a reload removes it. Empty `proxies`
/// when the tunnel runs headless.
async fn get_statistics(State(state): State<Arc<AppState>>) -> Json<StatisticsResponse> {
    let stats = state.tunnel.statistics();
    let (upload_total, download_total) = stats.snapshot();
    let proxies = stats
        .proxy_traffic()
        .into_iter()
        .map(|(name, (upload, download))| (name, ProxyTotals { upload, download }))
        .collect();
    Json(StatisticsResponse {
        upload_total,
        download_total,
        proxies,
    })
}

#[derive(Deserialize)]
struct DnsQueryRequest {
    name: String,
    #[serde(rename = "type")]
    qtype: Option<String>,
}

#[derive(Deserialize)]
struct DnsResultsQuery {
    search: Option<String>,
    limit: Option<usize>,
}

#[derive(Serialize)]
struct DnsResultEntry {
    name: String,
    ips: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    from_server: Option<String>,
    ttl: u64,
}

async fn get_dns_results(
    State(state): State<Arc<AppState>>,
    Query(params): Query<DnsResultsQuery>,
) -> Json<Vec<DnsResultEntry>> {
    let limit = params.limit.unwrap_or(256).min(1024);
    let results = state
        .tunnel
        .resolver()
        .dns_results(params.search.as_deref(), limit)
        .into_iter()
        .map(|entry| DnsResultEntry {
            name: entry.name,
            ips: entry.ips.into_iter().map(|ip| ip.to_string()).collect(),
            from_server: entry.source,
            ttl: entry.ttl.as_secs(),
        })
        .collect();
    Json(results)
}

async fn dns_query(
    State(state): State<Arc<AppState>>,
    Json(body): Json<DnsQueryRequest>,
) -> Json<serde_json::Value> {
    let resolver = state.tunnel.resolver();
    let result = resolver.resolve_ip(&body.name).await.ok().flatten();
    let _ = body.qtype;
    Json(serde_json::json!({ "name": body.name, "answer": result.map(|ip| ip.to_string()) }))
}

// upstream: hub/route/dns.go — GET alias added alongside existing POST.
// Class B per ADR-0002: POST kept for back-compat; GET matches upstream's current form.
async fn dns_query_get(
    State(state): State<Arc<AppState>>,
    Query(params): Query<DnsQueryRequest>,
) -> Response {
    let enabled = state
        .raw_config
        .read()
        .dns
        .as_ref()
        .is_some_and(|dns| dns.enable.unwrap_or(false));
    if !enabled {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"message": "DNS section is disabled"})),
        )
            .into_response();
    }

    use hickory_proto::rr::RecordType;
    let qtype_text = params.qtype.as_deref().unwrap_or("A").to_ascii_uppercase();
    let Ok(record_type) = qtype_text.parse::<RecordType>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"message": "invalid query type"})),
        )
            .into_response();
    };

    let resolver = state.tunnel.resolver();
    let fqdn = if params.name.ends_with('.') {
        params.name.clone()
    } else {
        format!("{}.", params.name)
    };
    let question = serde_json::json!({
        "Name": fqdn,
        "Qtype": u16::from(record_type),
        "Qclass": 1,
    });

    let mut response = serde_json::Map::new();
    response.insert("Status".into(), 0.into());
    response.insert("Question".into(), serde_json::Value::Array(vec![question]));
    response.insert("TC".into(), false.into());
    response.insert("RD".into(), true.into());
    response.insert("RA".into(), true.into());
    response.insert("AD".into(), false.into());
    response.insert("CD".into(), false.into());

    if matches!(record_type, RecordType::A | RecordType::AAAA) {
        let ips = match resolver.resolve_ips(&params.name).await {
            Ok(ips) => ips.unwrap_or_default(),
            Err(_) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({"message": "DNS query failed"})),
                )
                    .into_response();
            }
        };
        let answers: Vec<_> = ips
            .into_iter()
            .filter(|ip| {
                matches!(record_type, RecordType::A) && ip.is_ipv4()
                    || matches!(record_type, RecordType::AAAA) && ip.is_ipv6()
            })
            .map(|ip| {
                serde_json::json!({
                    "name": fqdn,
                    "type": u16::from(record_type),
                    "TTL": 60,
                    "data": ip.to_string(),
                })
            })
            .collect();
        if !answers.is_empty() {
            response.insert("Answer".into(), serde_json::Value::Array(answers));
        }
    } else if let Some(message) = {
        let Ok(query_name) = fqdn.parse::<hickory_proto::rr::Name>() else {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"message": "DNS query failed"})),
            )
                .into_response();
        };
        resolver
            .forward_generic(&params.name, &query_name, record_type)
            .await
    } {
        let metadata = &message.metadata;
        response.insert("Status".into(), u16::from(metadata.response_code).into());
        response.insert("TC".into(), metadata.truncation.into());
        response.insert("RD".into(), metadata.recursion_desired.into());
        response.insert("RA".into(), metadata.recursion_available.into());
        response.insert("AD".into(), metadata.authentic_data.into());
        response.insert("CD".into(), metadata.checking_disabled.into());
        insert_dns_records(&mut response, "Answer", &message.answers);
        insert_dns_records(&mut response, "Authority", &message.authorities);
        insert_dns_records(&mut response, "Additional", &message.additionals);
    } else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"message": "DNS query failed"})),
        )
            .into_response();
    }

    Json(serde_json::Value::Object(response)).into_response()
}

fn insert_dns_records(
    target: &mut serde_json::Map<String, serde_json::Value>,
    key: &str,
    records: &[hickory_proto::rr::Record],
) {
    if records.is_empty() {
        return;
    }
    target.insert(
        key.to_string(),
        serde_json::Value::Array(
            records
                .iter()
                .map(|record| {
                    serde_json::json!({
                        "name": record.name.to_string(),
                        "type": u16::from(record.record_type()),
                        "TTL": record.ttl,
                        "data": record.data.to_string(),
                    })
                })
                .collect(),
        ),
    );
}

async fn flush_dns_cache(State(state): State<Arc<AppState>>) -> StatusCode {
    state.tunnel.resolver().clear_cache();
    StatusCode::NO_CONTENT
}

/// `POST /cache/fakeip/flush` — clear every fake-IP allocation. Mirrors
/// upstream `hub/route/cache.go::flushFakeIPPool`. Returns 204 on success,
/// 400 with a JSON `{message: ...}` body if persistence flushing fails.
async fn flush_fakeip_cache(
    State(state): State<Arc<AppState>>,
) -> Result<StatusCode, (StatusCode, Json<serde_json::Value>)> {
    match state.tunnel.resolver().flush_fake_ip() {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        Err(e) => Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "message": e.to_string() })),
        )),
    }
}

async fn close_all_connections(State(state): State<Arc<AppState>>) -> StatusCode {
    state.tunnel.statistics().close_all_connections();
    StatusCode::NO_CONTENT
}

// ── Config save ──────────────────────────────────────────────────────

/// The daemon's backing config file, or a client-visible refusal when the
/// daemon was started from `--config-string` — persisting would otherwise
/// create a phantom `config.yaml` the user never asked for (issue #717).
fn backing_config_path(state: &AppState) -> Result<&str, (StatusCode, String)> {
    state
        .config_path
        .as_deref()
        .filter(|p| !p.is_empty())
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "no backing config file — the daemon was started via --config-string".into(),
            )
        })
}

async fn save_config(
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    // Hold the lane so the snapshot cannot land mid-commit — between the
    // raw swap and a possible `tun.enable` rollback — and persist a state
    // the runtime immediately reverts (issue #543).
    let _mutation = CONFIG_MUTATION.lock().await;
    let raw = state.raw_config.read().clone();
    meow_config::persist_raw_config_async(backing_config_path(&state)?, &raw, &state.disk_baseline)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({"message": "config saved"})))
}

// ── Helper: rebuild proxies/rules from raw and apply to tunnel ───────

/// Resolve a candidate's `tcp-idle-timeout` via
/// [`meow_config::resolve_tcp_idle_timeout`] — the same `build_config`
/// rules the boot path enforces — flattening the error to the response
/// `String`. The rebuild passes never see general fields (`RebuildResult`
/// carries none), so each commit resolves the raw value itself and
/// replays it beside `set_connection_notes` — otherwise the committed
/// document and the running bound silently diverge until restart.
fn resolve_tcp_idle_timeout(raw: &RawConfig) -> Result<Option<Duration>, String> {
    meow_config::resolve_tcp_idle_timeout(raw).map_err(|e| e.to_string())
}

/// Pre-resolve DNS-sourced ECH then rebuild proxies/rules from `raw` and
/// apply to the live tunnel. Takes the config *by value* so callers
/// clone-and-drop their `parking_lot` guard before awaiting — those guards
/// are not Send and would otherwise break the axum Handler bound.
///
/// Returns the candidate's publish payload — the rebuilt route table,
/// provider registries and [`meow_config::DnsConfig`] when its inputs
/// changed, unpublished — plus the resolver generation that was live
/// before the rebuild, which the caller passes to
/// [`swap_config_and_reconcile_tun`] so the TUN fake-IP comparison sees
/// the true old state (issue #533 review). Nothing here installs a live
/// structure: every publish lands inside the swap's synchronous commit
/// section so a cancelled request changes nothing (issue #974 review).
///
/// Callers must hold the `CONFIG_MUTATION` lane (issue #543).
async fn apply_raw_to_tunnel(
    raw: RawConfig,
    state: &AppState,
) -> Result<(PendingPublish, Arc<meow_dns::Resolver>), (StatusCode, String)> {
    debug_assert!(
        CONFIG_MUTATION.try_lock().is_err(),
        "caller must hold the CONFIG_MUTATION lane"
    );
    let connection_notes = raw.connection_notes.unwrap_or(false);
    // Same ceiling `build_config` enforces at startup — a candidate that
    // fails it is rejected before the rebuild runs (400 like the bails
    // below); the resolved bound is replayed at the commit point.
    let tcp_idle_timeout =
        resolve_tcp_idle_timeout(&raw).map_err(|msg| (StatusCode::BAD_REQUEST, msg))?;
    let expected_groups: Vec<String> = raw
        .proxy_groups
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|group| group.name.clone())
        .collect();
    // Defect-check only, no DNS: every writer preresolves ECH into the
    // stored raw before committing (subscription add/refresh before the
    // lane; PUT /configs in the lane, under its pre-installed binding —
    // issue #695), so remaining work here would be retrying a
    // previously-failed lookup — an async network call that would
    // serialize every other commit behind it (issue #533 review).
    if let Some(ps) = raw.proxies.as_ref() {
        meow_config::ech_dns::check_ech_defects(ps, raw.strict.unwrap_or(false))
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("{e} (strict mode)")))?;
    }
    let providers = state
        .proxy_providers
        .iter()
        .map(|entry| (entry.key().clone(), Arc::clone(entry.value())))
        .collect();
    // Same provider-cache directory the daemon loaded its startup config
    // with — this is a trusted rebuild of the daemon's own running config,
    // not an untrusted candidate, so relative rule-provider paths must keep
    // resolving instead of hard-failing with `cache_dir: None` (issue #429
    // follow-up). A `--config-string` run has no backing file and gets the
    // same `None` startup used — reloads cannot admit paths startup would
    // have rejected (issue #717).
    let cache_dir = state
        .config_path
        .as_deref()
        .filter(|p| !p.is_empty())
        .map(meow_config::resource_cache_dir_for_config_path);
    // Share the tunnel's resolver slot so the rebuilt map's DIRECT adapter
    // tracks later `set_resolver` swaps (issue #514).
    let resolver_slot = state.tunnel.resolver_slot();
    // A rebuild failure is a defect in the candidate config the caller
    // supplied — 400, not 500 (issue #533 review).
    let result = rebuild_from_raw_runtime_async(
        raw.clone(),
        resolver_slot,
        providers,
        cache_dir,
        state.provider_dialer_registry.clone(),
        state.tunnel.selection_backing(),
        state.tunnel.dns_outbound_cell(),
        state.tunnel.direct_policy_cell(),
        Arc::clone(state.tunnel.tailscale_registry()),
        None,
    )
    .await
    .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let meow_config::RebuildResult {
        https,
        proxies,
        rules,
        sub_rules,
        dialer_registry,
        rule_providers,
        proxy_providers,
        prefetched_payloads,
        dropped_providers,
        tailscale_nodes,
    } = result;
    if let Some(missing) = expected_groups
        .iter()
        .find(|name| !proxies.contains_key(name.as_str()))
    {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("proxy group '{missing}' failed validation"),
        ));
    }
    // The prospective-route sweep: the candidate's own `listeners[]`
    // references and the still-running listeners' `proxy:`/`rule`
    // overrides must all keep resolving against this map — before the
    // DNS rebuild dials or `update_routing` publishes anything.
    listener_route_deps_guard(
        &state.listeners,
        &raw,
        &proxies,
        &sub_rules,
        &proxy_providers,
    )?;
    // Issue #514: a changed `dns:`/`hosts:`/`ipv6:`/`geodata:` section must
    // rebuild the resolver, not just land in the persisted config. Parse
    // against the freshly rebuilt proxy registry so circular
    // `proxy-server-nameserver` detection sees current names; a parse
    // failure rejects the whole mutation before anything is published.
    let dns = reconcile_dns_config(
        &state.raw_config,
        &raw,
        state.config_path.as_deref(),
        &proxies,
        Some(&rule_providers),
        Some(&prefetched_payloads),
        Some(state.tunnel.resolver()),
        Some(&dialer_registry),
    )
    .await?;
    // Snapshot the resolver being replaced before the commit — the swap
    // compares its fake-IP inputs against the candidate's; reading
    // `tunnel.resolver()` at the commit still sees the old generation
    // because nothing has installed yet (issue #533 review).
    let prior_resolver = state.tunnel.resolver();
    // The named-TUN fake-IP pin gates first so a rejected candidate never
    // publishes the moving pool. The resolver itself — and every other
    // install this rebuild produced — stays unpublished until the swap's
    // synchronous commit section (issue #974 review): a candidate-side
    // await or cancellation below changes nothing live.
    if let Some(dns) = &dns {
        named_tun_fake_ip_guard(state, &prior_resolver, dns)?;
    }
    Ok((
        PendingPublish {
            routing: Some(PendingRouting {
                https,
                proxies,
                rules,
                sub_rules,
                dialer_registry,
                rule_providers,
                proxy_providers,
                dropped_providers,
                connection_notes,
                nftset: raw
                    .dns
                    .as_ref()
                    .and_then(|d| d.nftset.as_ref())
                    .and_then(|n| n.parse().ok().flatten()),
                tcp_idle_timeout,
                store_selected: meow_config::resolve_profile(&raw).store_selected,
                strict: raw.strict.unwrap_or(false),
                raw_proxy_providers: raw.proxy_providers,
                tailscale_nodes,
                install: RouteInstall::KeepTrackedTcp,
            }),
            dns,
            lan_acl: None,
        },
        prior_resolver,
    ))
}

/// Rebuild routing + DNS from `candidate`, then commit it as the new raw
/// config and reconcile the TUN listener. Callers must hold the
/// `CONFIG_MUTATION` lane — it is the sole serialisation of the
/// read-old → write-new → reconcile sequence (issue #543).
///
/// The candidate's global-route binding is installed before the rebuild
/// dials anything, like `PUT /configs` (issue #695). Today's callers only
/// rewrite proxies / groups / rules / subscriptions, so for them it merely
/// re-asserts the running listener's binding for the rebuild and is handed
/// back on return — but any `tun:` or fake-IP change reaching the reconcile
/// is covered the same way as on the cold path.
///
/// `change` is recorded in the logbook once the candidate is committed.
/// The candidate build (`apply_raw_to_tunnel`) still runs request-side
/// so a cancelled caller leaves zero change; everything from the swap on
/// — the TUN transition and the synchronous publish — runs inside
/// [`run_owned_mutation`], which holds the lane continuously until the
/// whole commit has landed. The lane is returned so the caller keeps its
/// critical section.
async fn commit_raw_candidate(
    state: &Arc<AppState>,
    candidate: RawConfig,
    change: impl Into<Option<logbook::Event>>,
    lane: tokio::sync::MutexGuard<'static, ()>,
) -> Result<tokio::sync::MutexGuard<'static, ()>, (StatusCode, String)> {
    debug_assert!(
        CONFIG_MUTATION.try_lock().is_err(),
        "caller must hold the CONFIG_MUTATION lane"
    );
    // The `PUT /configs` admission gates, conditionally (review #887): a
    // caller that rewrites a `tun:`-reconcile input fires the restart in
    // `swap_config_and_reconcile_tun` below, whose spawn re-parses `tun:`
    // and `sniffer:` — a section that fails must be rejected here, before
    // `stop_tun` can tear a healthy listener down. The tuple is the
    // fast-path's plus the DNS inputs `fake_ip_changed` watches — a
    // rebuilt resolver whose fake-IP pool moved restarts too. Today's
    // callers only touch proxies/groups/rules/subscriptions, so it always
    // compares equal and the gate never fires — including when a forced
    // PUT committed an invalid section (mutations that cannot restart
    // must not be blocked by it).
    let restarts_tun = {
        let committed = state.raw_config.read();
        candidate.tun.as_ref().is_some_and(|t| t.enable)
            && (committed.tun != candidate.tun
                || committed.max_connections != candidate.max_connections
                || committed.sniffer != candidate.sniffer
                || committed.tproxy_sni != candidate.tproxy_sni
                || committed.fake_ip_range() != candidate.fake_ip_range()
                || !dns_inputs_equal(&committed, &candidate))
    };
    if restarts_tun {
        meow_config::parse_tun_config_with_dns(
            candidate.tun.as_ref(),
            candidate.max_connections,
            candidate.dns.as_ref(),
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("tun config error: {e}")))?;
        meow_config::sniffer_config_from_raw(&candidate).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                format!("sniffer config error: {e}"),
            )
        })?;
    }
    if let Some(msg) = named_tun_enable_blocked(state, &candidate) {
        return Err((StatusCode::BAD_REQUEST, msg));
    }
    if let Some(msg) = routing_mark_change_refused(&candidate) {
        return Err((StatusCode::BAD_REQUEST, msg));
    }
    let preinstalled = preinstall_global_route_binding(
        &candidate,
        PreinstallScope::Mutation {
            named_tun_running: matches!(
                state.tunnel.tun_owner(),
                Some(meow_tunnel::TunOwner::Named(_))
            ),
        },
    );
    let (publish, prior_resolver) = apply_raw_to_tunnel(candidate.clone(), state).await?;
    // `apply_raw_to_tunnel` publishes through `update_routing`, which keeps
    // tracked TCP: a flush must cancel the flows that predate the binding.
    // A TUN restart that fails is rolled back and recorded there; the edit
    // itself is committed.
    let change = change.into();
    let (lane, receipt) = run_owned_mutation(state, lane, |state| async move {
        swap_config_and_reconcile_tun(
            &state,
            candidate,
            publish,
            prior_resolver,
            preinstalled,
            TrackedTcp::Cancel,
            None,
        )
        .await?;
        if let Some(change) = change {
            change.record();
        }
        Ok::<_, (StatusCode, String)>(())
    })
    .await;
    receipt?;
    Ok(lane)
}

/// A candidate that enables the top-level `tun:` section collides with a
/// named `listeners: type: tun` — meow runs one effective TUN. Refused
/// while the named device owns the slot (it keeps it until a restart
/// publishes the request's `listeners:` — removing the entry in the same
/// PUT does not free the slot) and whenever the next-boot document itself
/// declares a named TUN. Hard admission, unbypassable by `?force`, and
/// checked before the pre-installed binding so a rejected candidate never
/// disturbs the running device's outbound-interface binding.
fn named_tun_enable_blocked(state: &AppState, candidate: &RawConfig) -> Option<String> {
    if !candidate.tun.as_ref().is_some_and(|t| t.enable) {
        return None;
    }
    if let Some(meow_tunnel::TunOwner::Named(name)) = state.tunnel.tun_owner() {
        return Some(format!(
            "tun.enable: named `type: tun` listener '{name}' holds the TUN slot — \
             meow-rs runs one effective TUN; restart on a config without it before \
             enabling the top-level section"
        ));
    }
    candidate
        .listeners
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .find(|l| l.listener_type.eq_ignore_ascii_case("tun"))
        .map(|l| {
            format!(
                "tun.enable: cannot coexist with named `type: tun` listener '{}' — \
                 meow-rs runs one effective TUN; drop one of them",
                l.name
            )
        })
}

/// The named-TUN fake-IP pin: a `listeners: type: tun` device snapshots
/// the fake-IP pool it was started with — its default device address,
/// fake-IP routes and DNS-hijack target all derive from it — and has no
/// restart path, so a resolver generation that would move the pinned
/// pool (either family net or the v4 gateway, [`tun_fake_ip_changed`])
/// is refused wholesale. Unrelated resolver changes keep the device
/// alive. Runs before the candidate's `install_resolver_everywhere` so a
/// rejected mutation never publishes the moving pool.
fn named_tun_fake_ip_guard(
    state: &AppState,
    prior: &meow_dns::Resolver,
    dns: &meow_config::DnsConfig,
) -> Result<(), (StatusCode, String)> {
    if let Some(meow_tunnel::TunOwner::Named(name)) = state.tunnel.tun_owner() {
        if tun_fake_ip_changed(prior, &dns.resolver) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "resolver change moves the fake-IP pool while named `type: tun` \
                     listener '{name}' is running — the device pins the pool it \
                     started with; restart meow to apply it"
                ),
            ));
        }
    }
    Ok(())
}

/// The `tun:` reconcile tuple `swap_config_and_reconcile_tun` restarts a
/// running device on — extracted so the forced-commit fallbacks can
/// refuse a transition the candidate cannot safely fire (issue #974):
/// when the rebuild (or just its dns half) failed under `force`, the
/// committed document keeps the PREVIOUS resolver generation, so a
/// respawned device would derive its fake-IP geometry from a document
/// whose pool the kept resolver does not implement — mismatched routes
/// and hijack target. The compare itself mirrors the reconcile's:
/// semantic diff on the PARSED `TunConfig`s plus the sniffer-enable
/// half, raw-diff conservative when either side fails to parse.
fn tun_reconcile_differs(old: &RawConfig, candidate: &RawConfig) -> bool {
    if old.tun == candidate.tun
        && old.max_connections == candidate.max_connections
        && old.sniffer == candidate.sniffer
        && old.tproxy_sni == candidate.tproxy_sni
        && old.fake_ip_range() == candidate.fake_ip_range()
    {
        // Fast path: identical raw sections cannot differ semantically —
        // and skipping the parse avoids re-warn!ing on every commit that
        // never touched `tun:` (upstream-only fields like `strict-route:`
        // and `stack:`'s warn-and-fall-back spellings all warn at parse).
        return false;
    }
    match (
        meow_config::parse_tun_config_with_dns(
            old.tun.as_ref(),
            old.max_connections,
            old.dns.as_ref(),
        ),
        meow_config::parse_tun_config_with_dns(
            candidate.tun.as_ref(),
            candidate.max_connections,
            candidate.dns.as_ref(),
        ),
    ) {
        (Ok(o), Ok(n)) => {
            o != n
                || match (
                    meow_config::sniffer_config_from_raw(old),
                    meow_config::sniffer_config_from_raw(candidate),
                ) {
                    // A disabled sniffer's remaining fields are dead
                    // config — `enable: false` with a different timeout
                    // or port list is the same off state, not a
                    // restart-worthy change (review #887).
                    (Ok(a), Ok(b)) => a.enable != b.enable || (a.enable && a != b),
                    _ => old.sniffer != candidate.sniffer,
                }
        }
        // Raw sections already known to differ — a broken candidate stays
        // conservative: restart → spawn fails → `enable` rolls back.
        _ => true,
    }
}

/// Whether committing `candidate` would fire the TUN reconcile — an
/// `enable` flip, or a restart-worthy `tun:`-tuple diff while a device
/// runs. The resolver-kept forced fallbacks refuse it wholesale: the
/// transition would run on a document whose fake-IP geometry the kept
/// resolver generation does not implement.
fn tun_transition_pending(old: &RawConfig, candidate: &RawConfig) -> bool {
    let old_enable = old.tun.as_ref().is_some_and(|t| t.enable);
    let new_enable = candidate.tun.as_ref().is_some_and(|t| t.enable);
    old_enable != new_enable || (old_enable && tun_reconcile_differs(old, candidate))
}

/// The prospective-route dependency sweep every publication must pass:
///
/// 1. The candidate's own `listeners[].proxy`/`rule` references must
///    resolve in the rebuilt map — a committed dangling reference fails
///    the next boot's `build_config` the same way `-t` already rejects
///    it ([`meow_config::listener_proxy_target_err`], and `rule:` is
///    rechecked against the PARSED block set, not just the raw keys).
/// 2. The still-running listeners' `proxy:`/`rule:` overrides must keep
///    resolving: PUT never rebinds running inbounds, so a route that
///    drops their forced target or selected block strands them — the
///    flow then fails closed at resolve time, which is exactly the
///    silent break this rejects. `force` cannot push past either check.
///
/// `sub_rules` keys are `String` on the rebuild side
/// ([`meow_config::RebuildResult`]) and `SmolStr` on the route-table
/// side — names compare by `str`.
pub fn listener_route_deps_guard(
    running: &[meow_config::NamedListener],
    raw: &RawConfig,
    proxies: &std::collections::HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>>,
    sub_rules: &meow_config::sub_rules_parser::SubRuleBlocks,
    proxy_providers: &std::collections::HashMap<String, Arc<ProxyProvider>>,
) -> Result<(), (StatusCode, String)> {
    for l in raw.listeners.as_deref().unwrap_or(&[]) {
        if let Some(name) = l.proxy.as_deref().filter(|s| !s.is_empty()) {
            if let Some(why) =
                meow_config::listener_proxy_target_err(name, proxies, proxy_providers)
            {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("listeners[{}].proxy: {why}", l.name),
                ));
            }
        }
        if let Some(name) = l.rule.as_deref().filter(|s| !s.is_empty()) {
            if !sub_rules.contains_key(name) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!(
                        "listeners[{}].rule: '{name}' references undefined sub-rules block",
                        l.name
                    ),
                ));
            }
        }
    }
    for l in running {
        let Some(ov) = &l.route_override else {
            continue;
        };
        if let Some(proxy) = &ov.proxy {
            if !proxies.contains_key(proxy.as_str()) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!(
                        "listener '{}' forces proxy '{proxy}', which this route removes — \
                         the running listener still references it and cannot be re-pointed \
                         without a restart",
                        l.name
                    ),
                ));
            }
        }
        if let Some(block) = &ov.rule {
            if !sub_rules.contains_key(block.as_str()) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!(
                        "listener '{}' selects sub-rules block '{block}', which this route \
                         removes — the running listener still references it and cannot be \
                         re-pointed without a restart",
                        l.name
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// A candidate that changes `routing-mark` while firewall rules
/// exempt the current one: applying it would mark meow's own
/// traffic with a mark nothing exempts, and the rules recapture it.
fn routing_mark_change_refused(candidate: &RawConfig) -> Option<String> {
    let new = candidate.routing_mark.unwrap_or(0);
    (meow_common::routing_mark_pinned() && new != meow_common::routing_mark()).then(|| {
        format!(
            "routing-mark cannot change to {new} at runtime: mark {} is pinned for firewall rules; \
             restart meow to apply it",
            meow_common::routing_mark()
        )
    })
}

/// A `config.change` logbook event, for [`commit_raw_candidate`].
fn config_change(message: String) -> logbook::Event {
    logbook::event(logbook::kind::CONFIG_CHANGE, Level::Info, message)
}

/// `{verb} subscription 'name': 84 proxies, 2 groups, 10 rules`, counting
/// what the subscription itself contributes to `raw` — not the merged
/// section totals [`meow_config::subscription::apply_subscription`] returns,
/// which include local entries and sibling subscriptions.
pub fn subscription_event(
    kind: &'static str,
    verb: &str,
    raw: &RawConfig,
    name: &str,
) -> logbook::Event {
    let (proxies, groups, rules) = raw
        .subscriptions
        .iter()
        .flatten()
        .find(|s| s.name == name)
        .map_or((0, 0, 0), |s| {
            (
                s.applied_proxies.len(),
                s.applied_groups.len(),
                s.applied_rules.len(),
            )
        });
    logbook::event(
        kind,
        Level::Info,
        format!("{verb} subscription '{name}': {proxies} proxies, {groups} groups, {rules} rules"),
    )
    .subject(name)
    .field("proxies", proxies)
    .field("groups", groups)
    .field("rules", rules)
}

/// The `subscription.update` entry for a refresh that merged subscription
/// `name` into `previous`, giving `raw`. `None` when the merge changed no
/// proxy, group or rule and the subscription is not recovering from a
/// failure: refetching the same payload says nothing new.
pub fn subscription_update(
    previous: &RawConfig,
    raw: &RawConfig,
    name: &str,
) -> Option<logbook::Event> {
    let changed = previous.proxies != raw.proxies
        || previous.proxy_groups != raw.proxy_groups
        || previous.rules != raw.rules;
    let kind = logbook::kind::SUBSCRIPTION_UPDATE;
    (changed || logbook::failing(kind, name))
        .then(|| subscription_event(kind, "Updated", raw, name))
}

/// Updating subscription `name` failed. Repeats fold while it keeps failing.
pub fn subscription_failed(name: &str, error: &str) {
    logbook::event(
        logbook::kind::SUBSCRIPTION_UPDATE,
        Level::Error,
        format!("Updating subscription '{name}' failed: {error}"),
    )
    .subject(name)
    .field("error", error)
    .coalesce()
    .record();
}

/// Commit a validated candidate proxy-provider set into the live registry.
/// Call only after the rebuild's commit point — the groups installed by the
/// routing swap already reference these Arcs (still-declared names reuse the
/// live objects; new declarations are fresh empty providers).
///
/// Insert-before-prune ordering: a concurrent `use:`/refresh lookup never
/// observes a declared provider missing. Each committed provider adopts the
/// candidate generation's `strict` flag so reused objects follow the new
/// config (issue #533 review). Providers whose object is new — newly
/// declared names, or re-declared names whose definition changed — get a
/// detached initial fetch so `use:` groups populate without a manual
/// refresh; acquisition failure is a runtime condition, not a config defect.
///
/// Callers must hold the `CONFIG_MUTATION` lane (issue #543) — the
/// insert/prune ordering below is only meaningful when no sibling commit
/// can interleave a registry swap.
///
/// `raws` is the *candidate's* `proxy-providers:` declarations (the same
/// map `candidate` was materialized from) and `refresh` the shared
/// supervisor: after the registry swap, `reconcile` diffs them so
/// providers added, removed, or re-`interval`ed by this commit gain/lose
/// their background refresh task without a restart (issue #625). Pass
/// `None` for `raws` only when the candidate carried no
/// `proxy-providers:` section.
pub fn commit_proxy_providers(
    registry: &Arc<DashMap<String, Arc<ProxyProvider>>>,
    candidate: &std::collections::HashMap<String, Arc<ProxyProvider>>,
    strict: bool,
    raws: Option<&std::collections::HashMap<String, meow_config::raw::RawProxyProvider>>,
    refresh: &meow_config::proxy_provider_refresh::ProxyProviderRefreshSupervisor,
) {
    debug_assert!(
        CONFIG_MUTATION.try_lock().is_err(),
        "caller must hold the CONFIG_MUTATION lane"
    );
    for (name, provider) in candidate {
        provider.set_strict(strict);
        // Reused providers may carry dead derived slots from failed
        // candidate builds — prune now that the committed groups hold their
        // views alive (issue #533 review).
        provider.prune_dead_derived();
        // Fetch when the committed object is *not* the one already live —
        // a newly declared name inserts fresh, and a re-declared name whose
        // definition changed carries a rebuilt provider that has never
        // fetched (issue #533 review).
        //
        // Detached on purpose: this runs inside the `CONFIG_MUTATION` lane,
        // where an awaited download would serialize every other commit
        // behind one slow or blackholed provider URL — the same reason ECH
        // preresolution is kept out of `apply_raw_to_tunnel` (issue #533
        // review). The one verdict a commit can still owe — a strict
        // `file:` payload defect — was already settled inside
        // `materialize_proxy_providers`, and a remote parse defect degrades
        // to registered-empty + this fetch's retry rather than rejecting,
        // so there is nothing left here for a pre-commit await to gate.
        let reused = registry
            .insert(name.clone(), Arc::clone(provider))
            .is_some_and(|previous| Arc::ptr_eq(&previous, provider));
        if !reused {
            // A freshly committed provider has an empty slot: serve its
            // on-disk cache first (offline bootstrap — refresh ticks
            // deliberately skip it to keep the in-memory last-good set),
            // then fetch the remote, retrying with backoff.
            provider.spawn_initial_fetch();
        } else if provider.take_deferred_initial() {
            // A reused provider whose `proxy:` could not resolve before
            // this commit's map was published — the name may resolve now,
            // so retry once. `refresh`, not `acquire_initial`: the cache
            // fallback already ran at startup, and rewinding a populated
            // slot to a staler cache would be a regression (issue #625
            // review).
            let provider = Arc::clone(provider);
            let name = name.clone();
            tokio::spawn(async move {
                if let Err(e) = provider.refresh().await {
                    tracing::warn!("proxy-provider '{name}': deferred fetch failed: {e}");
                }
            });
        }
    }
    registry.retain(|name, _| candidate.contains_key(name));
    // Publish first, then supervise — the interval refresh loops follow
    // the committed declarations: a provider added or re-`interval`ed by
    // this commit gains/respawns its task, a removed one loses it
    // (issue #625).
    refresh.reconcile(registry, raws);
}

/// `true` when the `dns:` section references runtime objects outside
/// itself: `#name`-tagged nameservers capture `Arc<dyn Proxy>` snapshots
/// at resolver-build time, and `rule-set:` nameserver-policy keys resolve
/// against the rule-provider registry. When either config references
/// them, a proxies/groups/rule-providers change must also rebuild DNS —
/// otherwise the resolver keeps dialing through adapters the new route
/// table no longer owns (issue #514 review).
fn dns_uses_runtime_refs(raw: &RawConfig) -> bool {
    dns_uses_proxy_refs(raw) || meow_config::dns_parser::dns_needs_rule_providers(raw)
}

/// `true` when the `dns:` section names a proxy adapter (`#name` tags) —
/// the subset of runtime refs that capture `Arc<dyn Proxy>` at build time.
/// Unlike `rule-set:` policy matchers (whose providers live in
/// `state.rule_providers` and refresh independently), a retained resolver
/// must be rebuilt whenever the route table's registry generation is
/// replaced, so this subset forces a rebuild on every commit (issue #533).
fn dns_uses_proxy_refs(raw: &RawConfig) -> bool {
    let Some(dns) = raw.dns.as_ref() else {
        return false;
    };
    // Decide from the parsed entry, not a raw `#`: on `tls://` / `https://`
    // the fragment is SNI (`tls://1.1.1.1#dns.google`), not a proxy tag. An
    // unparseable entry fails the DNS build itself, so it is no ref here.
    let tagged =
        |s: &str| meow_dns::NameServerEntry::parse(s).is_ok_and(|entry| entry.proxy.is_some());
    let urls_tagged = |urls: &Option<Vec<String>>| {
        urls.as_deref()
            .is_some_and(|us| us.iter().any(|u| tagged(u)))
    };
    urls_tagged(&dns.nameserver)
        || urls_tagged(&dns.fallback)
        || urls_tagged(&dns.default_nameserver)
        || urls_tagged(&dns.proxy_server_nameserver)
        || urls_tagged(&dns.direct_nameserver)
        || dns
            .nameserver_policy
            .iter()
            .chain(dns.proxy_server_nameserver_policy.iter())
            .any(|m| m.iter().any(|(_k, v)| v.as_urls().into_iter().any(tagged)))
}

/// `true` when two raw configs carry identical DNS-relevant inputs —
/// `dns:` plus `hosts:`, `ipv6`, and `geodata`, which all feed the
/// resolver build. Compared structurally (the `Raw*` types derive
/// `PartialEq`; map sections are order-insensitive, list sections keep
/// list order — same semantics the JSON comparison had, without building
/// a DOM per commit) — with two exceptions: both nameserver-policy maps' key
/// order IS semantic (document order = lookup priority) and `hosts` key
/// order decides same-slot collision winners (the document-last writer
/// wins, so a pure reorder must rebuild), but `IndexMap`'s `==` cannot
/// see either, so those maps get a pairwise order-sensitive pass below.
/// When a `dns:` section references
/// proxies/rule-providers (`#name` nameserver tags, `rule-set:` policy
/// keys), those sections join the comparison — the resolver snapshots
/// them at build time. Unmodelled `extra` keys ride the `==`s, so an
/// unknown-key-only edit reads as a change — a safe over-trigger.
fn dns_inputs_equal(a: &RawConfig, b: &RawConfig) -> bool {
    // A pure key reorder of `nameserver-policy` must read as a change —
    // `a.dns == b.dns` alone is order-insensitive for this section.
    fn policies(raw: &RawConfig) -> [Option<&meow_config::raw::RawNameserverPolicy>; 2] {
        raw.dns.as_ref().map_or([None, None], |dns| {
            [
                dns.nameserver_policy.as_ref(),
                dns.proxy_server_nameserver_policy.as_ref(),
            ]
        })
    }
    let nsp_equal = policies(a)
        .into_iter()
        .zip(policies(b))
        .all(|(pa, pb)| match (pa, pb) {
            (None, None) => true,
            (Some(ma), Some(mb)) => {
                ma.len() == mb.len()
                    && ma
                        .iter()
                        .zip(mb.iter())
                        .all(|((ka, va), (kb, vb))| ka == kb && va == vb)
            }
            _ => false,
        });
    // A pure key reorder of `hosts` must read as a change — document order
    // decides same-slot collision winners, and `IndexMap`'s `==` is
    // order-insensitive.
    let hosts_equal = {
        match (&a.hosts, &b.hosts) {
            (None, None) => true,
            (Some(ma), Some(mb)) => {
                ma.len() == mb.len()
                    && ma
                        .iter()
                        .zip(mb.iter())
                        .all(|((ka, va), (kb, vb))| ka == kb && va == vb)
            }
            _ => false,
        }
    };
    // `store-fake-ip` compares on its resolved value — `profile` and
    // `dns` spellings fold to one effective flag (`profile` wins), so an
    // alias move with an equal verdict is not a pool change; a changed
    // effective flag is (issue #974). Normalized out of the section
    // compare so the raw spelling can't trigger a spurious rebuild.
    let dns_sections_equal = {
        let (mut da, mut db) = (a.dns.clone(), b.dns.clone());
        for d in [&mut da, &mut db].into_iter().flatten() {
            d.store_fake_ip = None;
        }
        da == db
            && meow_config::resolve_profile(a).store_fake_ip
                == meow_config::resolve_profile(b).store_fake_ip
    };
    // `geox-url` is the top-level alias for `geodata.url.*` — it feeds the
    // same `parse_geodata` result, so it joins the DNS-input comparison.
    let base = hosts_equal
        && nsp_equal
        && dns_sections_equal
        && a.ipv6 == b.ipv6
        && a.geodata == b.geodata
        && a.geox_url == b.geox_url;
    if !base || !(dns_uses_runtime_refs(a) || dns_uses_runtime_refs(b)) {
        return base;
    }
    a.proxies == b.proxies
        && a.proxy_groups == b.proxy_groups
        && a.rule_providers == b.rule_providers
}

/// Decide whether `candidate` requires a DNS rebuild, and if so parse it.
/// `raw_config` must still hold the PRE-commit raw when this runs — the
/// comparison is old-vs-candidate. Shared by the API commit paths and the
/// subscription refresh loop (issue #514). `None` means unchanged — the
/// running resolver stays — which is only possible when neither side uses
/// `#name`/`rule-set:` runtime refs: those capture adapters whose registry
/// generation dies with the route swap, so they force a rebuild even on
/// unrelated changes (issue #533). `Err` rejects the whole mutation (issue
/// #514): a broken dns section must fail the PUT, not silently persist
/// while the process keeps resolving through the old resolver.
/// `rule_providers` is the CANDIDATE build's provider set
/// (`RebuildResult::rule_providers`) — `rule-set:` policy matchers clone
/// these Arcs so the resolver shares one provider object with the rules
/// and the live registry the commit installs (issue #533 review).
/// `prefetched_payloads` is the same build's payload snapshot
/// (`RebuildResult::prefetched_payloads`) — the DNS geo scan and private
/// provider load reuse those bytes instead of re-fetching them (issue
/// #543). Pass `None` only when no routing rebuild ran for this commit.
/// `prior_resolver` is the resolver generation being replaced — the
/// tunnel's live resolver — so the rebuild can carry the fake-IP pool
/// over when the range and store identity (in-memory vs the same
/// backing file) are unchanged (issue #514 review follow-up).
/// `dialer_registry` is the registry generation `proxies` was published
/// into — the candidate build's own cell. Provider fetch contexts built
/// here retain it so chained download adapters keep resolving after later
/// rebuilds (issue #533).
///
/// Callers must hold the `CONFIG_MUTATION` lane — the old-vs-candidate
/// comparison is only meaningful while no sibling commit can interleave
/// (issue #543).
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is a distinct piece of one commit's rebuild context"
)]
pub async fn reconcile_dns_config(
    raw_config: &RwLock<RawConfig>,
    candidate: &RawConfig,
    config_path: Option<&str>,
    proxies: &std::collections::HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>>,
    rule_providers: Option<&HashMap<String, Arc<meow_config::rule_provider::RuleProvider>>>,
    prefetched_payloads: Option<&Arc<meow_config::rule_provider::PrefetchedPayloads>>,
    prior_resolver: Option<Arc<meow_dns::Resolver>>,
    dialer_registry: Option<&meow_proxy::dialer::ProxyRegistry>,
) -> Result<Option<meow_config::DnsConfig>, (StatusCode, String)> {
    debug_assert!(
        CONFIG_MUTATION.try_lock().is_err(),
        "caller must hold the CONFIG_MUTATION lane"
    );
    let unchanged = {
        let old = raw_config.read();
        // `#name`/`rule-set:` references capture objects whose identity is
        // generation-bound: proxy Arcs die with this commit's registry
        // cell, and a retained resolver's provider matchers would orphan
        // the moment the commit swaps `state.rule_providers` — they would
        // keep working but miss every later `PUT /providers/rules/{name}`
        // refresh (issue #533 review). Rebuild whenever either side has
        // them, even when the raw inputs compare equal.
        dns_inputs_equal(&old, candidate)
            && !dns_uses_runtime_refs(&old)
            && !dns_uses_runtime_refs(candidate)
    };
    if unchanged {
        return Ok(None);
    }
    let cache_dir = config_path
        .filter(|p| !p.is_empty())
        .map(meow_config::resource_cache_dir_for_config_path);
    meow_config::parse_dns_from_raw(
        candidate,
        cache_dir.as_deref(),
        proxies,
        rule_providers,
        prefetched_payloads,
        prior_resolver.as_deref(),
        dialer_registry,
    )
    .await
    .map(Some)
    .map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("dns config rebuild failed: {e}"),
        )
    })
}

/// Publish a generation's `dns.respect-rules` dialer into its cell.
///
/// Deliberately **not** part of [`install_resolver_everywhere`]: the resolver
/// swap must precede the route publish (a retained `#name` upstream would
/// fail closed otherwise), while the rule-routed dialer must come *after* it —
/// a dial landing between the two would otherwise route the new upstreams
/// through the old rule table. Until this runs the cell is empty and such a
/// dial fails closed, which is the contract the cell exists for.
///
/// Callers must hold the `CONFIG_MUTATION` lane, like the installs.
pub fn publish_respect_rules(dns: &meow_config::DnsConfig, tunnel: &Tunnel) {
    debug_assert!(
        CONFIG_MUTATION.try_lock().is_err(),
        "caller must hold the CONFIG_MUTATION lane"
    );
    if let Some(cell) = &dns.respect_rules_cell {
        meow_tunnel::rules_dialer::publish(cell, tunnel, dns.respect_rules_bootstrap.clone());
    }
}

/// Publish `dns.resolver` to every consumer that must not lag a route
/// swap: the tunnel slot, the process-wide host-resolver hook, and a live
/// standalone `dns.listen` server's resolver slot.
///
/// Commit paths call this BEFORE `update_routing`/`reload_routing` — the
/// swap drops the old `RouteTable` and its dialer-registry cell, so a
/// consumer still serving the old resolver would see its chained `#name`
/// upstreams fail closed until `publish_dns` ran (issue #533 review).
/// Idempotent: `publish_dns` re-runs the same installs (and additionally
/// handles listener rebinds). Writing the slot of a soon-to-be-rebound
/// server is harmless — it either keeps serving on the new generation or
/// is torn down moments later.
///
/// Callers must hold the `CONFIG_MUTATION` lane (issue #543) — the slot
/// swap must be ordered against the commit that produced `dns`.
pub fn install_resolver_everywhere(
    tunnel: &Tunnel,
    dns_server: &RwLock<Option<DnsServerHandle>>,
    dns: &meow_config::DnsConfig,
) {
    debug_assert!(
        CONFIG_MUTATION.try_lock().is_err(),
        "caller must hold the CONFIG_MUTATION lane"
    );
    if shutdown_requested() {
        return;
    }
    let previous = tunnel.resolver();
    // Claim persistence for the incoming generation before retiring the old
    // one: on a shared path the old store then sees it is no longer owner and
    // cannot overwrite the new snapshot from its debounce task or Drop.
    dns.resolver.activate_fake_ip_persistence();
    tunnel.set_resolver(Arc::clone(&dns.resolver), dns.enabled);

    // Bind the dns-outbound indirection to the tunnel's live slot
    // (issue #974): `type: dns` leaves parsed under this or any earlier
    // config — including provider nodes — read the *generation* inside
    // the slot, so one write serves every past and future swap. The
    // `enabled` verdict travels inside `ResolverGen`, so a disabled
    // `dns:` section still binds: the leaves SERVFAIL on `enabled`, not
    // on an unbound cell.
    *tunnel.dns_outbound_cell().write() = Some(tunnel.resolver_slot());

    // Same host-resolver policy as `main.rs` startup: installed whenever
    // DNS is enabled, unconditionally on VPN platforms where it is the
    // only thing keeping proxy-server lookups off libc `getaddrinfo`.
    const VPN_PLATFORM: bool = cfg!(any(target_os = "android", target_os = "ios"));
    if dns.enabled || VPN_PLATFORM {
        meow_common::set_host_resolver(Arc::new(
            meow_dns::ResolverHostHook::new_with_proxy_resolver(
                Arc::clone(&dns.resolver),
                dns.proxy_resolver.clone(),
            ),
        ));
    } else {
        meow_common::clear_host_resolver();
    }

    if let Some(h) = dns_server.read().as_ref() {
        *h.resolver_slot.write() = meow_dns::ResolverGen {
            resolver: Arc::clone(&dns.resolver),
            enabled: dns.enabled,
        };
    }

    // Swap every consumer (including the live DNS listener slot) before
    // freezing/retiring the old generation so concurrent queries never see a
    // frozen old pool while still pointing at it.
    if !Arc::ptr_eq(&previous, &dns.resolver) {
        previous.retire_replaced_fake_ip(Some(dns.resolver.as_ref()));
    }
}

/// The standalone `dns.listen` outcome a commit applies — decided and
/// bound in the await phase so [`install_dns_publish`] needs no `.await`
/// inside the raw-config write guard (issue #974 review).
pub enum DnsListenPlan {
    /// Existing listener keeps serving — `install_resolver_everywhere`
    /// already moved its resolver slot; nothing else to do.
    Keep,
    /// The rebind's socket was bound pre-commit: spawn it and replace
    /// the handle, detaching the old listener's teardown.
    Bound(meow_dns::BoundDnsServer, meow_dns::ResolverSlot),
    /// A rebind was wanted (`dns.enabled` + `listen`) but the socket
    /// bind failed. Controller reloads (`PUT /configs`) abort before commit
    /// and return HTTP 503 with the address/error while keeping the active
    /// document, resolver, and listener intact (issue #1056); background
    /// `publish_dns` callers still keep the old listener as a last resort.
    BindFailed {
        addr: std::net::SocketAddr,
        error: String,
    },
    /// Server off or no `listen` — drop the handle; teardown detached.
    Remove,
}

/// Decide the standalone `dns.listen` outcome and attempt any required
/// socket bind — the only `await` the DNS publish needs. Must run before
/// the commit point: a bind is fallible I/O, and a failed bind must not
/// strand the running server (issue #514). Callers must hold the
/// `CONFIG_MUTATION` lane.
pub async fn plan_dns_listen(
    dns_server: &RwLock<Option<DnsServerHandle>>,
    dns: &meow_config::DnsConfig,
) -> DnsListenPlan {
    debug_assert!(
        CONFIG_MUTATION.try_lock().is_err(),
        "caller must hold the CONFIG_MUTATION lane"
    );
    // Reap every listener a previous commit retired — task joined AND
    // socket released — before the keep-check and any bind below. A bind
    // attempted over a still-held port fails EADDRINUSE and would leave
    // the committed document's `dns.listen` with no listener.
    drain_retired_dns().await;
    // Keep-decision: an unchanged listen addr with a live serve task
    // needs nothing but the resolver slot's swap at install.
    {
        let guard = dns_server.read();
        if let Some(h) = guard.as_ref() {
            if dns.enabled && dns.listen_addr == Some(h.listen) && !h.task.is_finished() {
                return DnsListenPlan::Keep;
            }
        }
    }
    if !dns.enabled {
        return DnsListenPlan::Remove;
    }
    match dns.listen_addr {
        Some(addr) => {
            let server = meow_dns::DnsServer::new(Arc::clone(&dns.resolver), addr);
            let slot = server.resolver_slot();
            match server.bind().await {
                Ok(bound) => DnsListenPlan::Bound(bound, slot),
                Err(e) => {
                    warn!("dns.listen {addr} bind failed after config reload: {e}");
                    DnsListenPlan::BindFailed {
                        addr,
                        error: e.to_string(),
                    }
                }
            }
        }
        None => DnsListenPlan::Remove,
    }
}

/// Apply a [`plan_dns_listen`] outcome plus the resolver-slot installs —
/// the synchronous half of [`publish_dns`], callable inside the commit
/// section's write guard. Replaced listeners abort now and move to
/// `DNS_RETIRING`: `abort` is synchronous, so the handle swap can never
/// leave the slot empty with zero DNS listeners (issue #621), and the
/// next `plan_dns_listen` drains the queue for actual socket release
/// before any same-address bind.
pub fn install_dns_publish(
    tunnel: &Tunnel,
    dns_server: &RwLock<Option<DnsServerHandle>>,
    dns: &meow_config::DnsConfig,
    plan: DnsListenPlan,
) {
    if shutdown_requested() {
        return;
    }
    install_resolver_everywhere(tunnel, dns_server, dns);
    match plan {
        DnsListenPlan::Keep => {
            info!("DNS resolver hot-swapped on unchanged listen socket");
        }
        DnsListenPlan::BindFailed { .. } => {
            let mut guard = dns_server.write();
            match guard.as_ref() {
                Some(h) if !h.task.is_finished() => {
                    warn!(
                        "dns.listen rebind failed; keeping existing listener on {}",
                        h.listen
                    );
                }
                _ => {
                    // A finished task is no working path — drop the dead
                    // handle the way the awaited tail used to abort it.
                    let _ = guard.take();
                }
            }
        }
        DnsListenPlan::Remove => {
            let old = dns_server.write().take();
            if let Some(old) = old {
                retire_dns_listener(old);
            }
        }
        DnsListenPlan::Bound(bound, slot) => {
            let shutdown = bound.shutdown_handle();
            let socket = bound.socket_weak();
            let task = tokio::spawn(async move {
                if let Err(e) = bound.run().await {
                    warn!("DNS server error: {e}");
                }
            });
            let old = dns_server.write().replace(DnsServerHandle {
                listen: dns.listen_addr.unwrap(),
                task,
                resolver_slot: slot,
                socket: Some(socket),
                shutdown: Some(shutdown),
            });
            if let Some(old) = old {
                retire_dns_listener(old);
            }
        }
    }
}

/// Publish a rebuilt [`meow_config::DnsConfig`]: swap the tunnel's resolver
/// slot (routing lookups + built-in DIRECT), refresh the standalone DNS
/// server (in-place resolver swap when the listen addr is unchanged,
/// rebind otherwise), and re-install the process-wide host-resolver hook
/// under the same policy startup uses (issue #514). Callers must hold
/// the `CONFIG_MUTATION` lane (issue #543).
pub async fn publish_dns(
    tunnel: &Tunnel,
    dns_server: &RwLock<Option<DnsServerHandle>>,
    dns: &meow_config::DnsConfig,
) {
    debug_assert!(
        CONFIG_MUTATION.try_lock().is_err(),
        "caller must hold the CONFIG_MUTATION lane"
    );
    if shutdown_requested() {
        return;
    }
    let plan = plan_dns_listen(dns_server, dns).await;
    install_dns_publish(tunnel, dns_server, dns, plan);
}

#[allow(
    clippy::too_many_arguments,
    reason = "the runtime rebuild wires independent live-owner slots plus the force rule-policy override"
)]
async fn rebuild_from_raw_runtime_async(
    raw: RawConfig,
    resolver_slot: meow_dns::ResolverSlot,
    providers: HashMap<String, Arc<ProxyProvider>>,
    cache_dir: Option<std::path::PathBuf>,
    provider_dialer_registry: meow_proxy::dialer::ProxyRegistry,
    // The running config's `profile.store-selected` owner — the same
    // backing startup installed on the tunnel, so rebuilt groups keep
    // persisted picks and the commit's epoch bump fences correctly
    // (issue #974).
    selection: Arc<meow_proxy::SelectionBacking>,
    // The tunnel's dns-outbound indirection — `type: dns` leaves the
    // candidate builds resolve the live slot through it (issue #974).
    provider_dns_cell: meow_dns::DnsOutboundCell,
    direct_policy: meow_common::DirectPolicyCell,
    tailscale_registry: Arc<meow_common::TailscaleRegistry>,
    rule_admission_override: Option<meow_config::RuleAdmissionOverride>,
) -> Result<meow_config::RebuildResult, anyhow::Error> {
    // The error stays typed across the boundary: the PUT handler downcasts
    // the built-map `ntp.dialer-proxy` rejection — a verdict the forced
    // verbatim fallback's dry-run mirror cannot re-judge (codex r3).
    // Carry the caller's tracing dispatcher into the rebuild thread — the
    // same propagation `spawn_blocking_with_current_dispatcher` applies
    // inside meow-config — so warnings emitted there reach the subscriber
    // in effect at the call site.
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    tokio::task::spawn_blocking(move || {
        tracing::dispatcher::with_default(&dispatch, || {
            meow_common::with_tailscale_registry_scope(&tailscale_registry, || {
                meow_config::rebuild_from_raw_runtime_with_policy(
                    &raw,
                    Some(&resolver_slot),
                    &providers,
                    cache_dir.as_deref(),
                    &provider_dialer_registry,
                    &selection,
                    &provider_dns_cell,
                    Some(&direct_policy),
                    rule_admission_override,
                )
            })
        })
    })
    .await
    .map_err(|e| anyhow::anyhow!("config rebuild task failed: {e}"))?
}

mod config_reload;
mod delay;
mod observability;
mod providers;
mod subscriptions;
pub mod tailscale;
#[cfg(test)]
mod tests;

use config_reload::*;
pub use config_reload::{tun_failed, tun_fake_ip_changed};
pub(crate) use delay::msg_err;
use delay::*;
use observability::*;
use providers::*;
use subscriptions::*;
