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
use crate::ui;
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
    /// Validated directory for a third-party web UI. When `Some`, it is served
    /// at `/ui`; when `None`, the built-in panel is served (issue #223).
    pub external_ui: Option<std::path::PathBuf>,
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

/// The API server owns one raw/runtime configuration, so all mutation
/// endpoints share one commit lane. Reads remain independent.
///
/// `pub` so `meow-app`'s subscription refresh loop serializes on the same
/// lane: without it a refresh commit could interleave between a `PUT
/// /configs` rebuild and its raw-config write, silently reverting the
/// subscription-owned sections (issue #514).
pub static CONFIG_MUTATION: Mutex<()> = Mutex::const_new(());

impl AppState {
    fn auth_required(&self) -> bool {
        self.secret.as_deref().is_some_and(|s| !s.is_empty())
    }

    fn listener_gate(&self) -> crate::ListenerGate {
        self.listener_gate.unwrap_or_else(crate::listener_gate)
    }
}

/// Auth middleware for all API routes. Accepts `Authorization: Bearer <secret>`
/// header. For WebSocket upgrade requests on WebSocket endpoints, also accepts
/// `?token=<secret>` query param (browser WebSocket clients cannot set custom
/// headers). Parses the query string manually so unauthenticated requests with
/// malformed query strings still receive 401 rather than 400.
async fn require_auth_ws(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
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
    // present a token prompt; this matches upstream mihomo behaviour.
    //
    // When `external-ui` is configured (issue #223) the static directory is
    // served at `/ui` via tower-http's `ServeDir`; otherwise the built-in
    // single-page panel is served.
    let router = if let Some(dir) = state.external_ui.clone() {
        // `ServeDir` resolves `index.html` for the directory root and serves
        // any nested asset; `nest_service("/ui", …)` strips the `/ui` prefix so
        // both `/ui` and `/ui/<asset>` resolve. Dashboards (metacubexd, yacd)
        // use hash routing, so no server-side SPA fallback is required.
        api.nest_service("/ui", tower_http::services::ServeDir::new(dir))
    } else {
        api.route("/ui", get(ui::serve_ui))
            .route("/ui/{*rest}", get(ui::serve_ui))
    };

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

async fn get_groups(State(state): State<Arc<AppState>>) -> Json<ProxiesResponse> {
    let route = state.tunnel.route_snapshot();
    let proxies = route
        .proxies
        .iter()
        .filter(|(_, proxy)| proxy.members().is_some())
        .map(|(name, proxy)| (name.to_string(), ProxyInfo::from_proxy(proxy, "")))
        .collect();
    Json(ProxiesResponse { proxies })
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
    #[serde(rename = "bind-address")]
    bind_address: String,
    #[serde(rename = "ipv6")]
    ipv6: bool,
    #[serde(rename = "unified-delay")]
    unified_delay: bool,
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
        bind_address: raw
            .bind_address
            .clone()
            .unwrap_or_else(|| "0.0.0.0".to_string()),
        ipv6: meow_config::effective_ipv6(raw.ipv6),
        // The live setting, as mihomo reports `UnifiedDelay.Load()`.
        unified_delay: meow_proxy::health::unified_delay(),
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
            if let Err(e) =
                meow_config::parse_tun_config(Some(&tun), raw.max_connections, raw.fake_ip_range())
            {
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
        let ips = resolver
            .resolve_ips(&params.name)
            .await
            .ok()
            .flatten()
            .unwrap_or_default();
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
    meow_config::save_raw_config_async(backing_config_path(&state)?, &raw)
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
        None,
    )
    .await
    .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let meow_config::RebuildResult {
        proxies,
        rules,
        sub_rules,
        dialer_registry,
        rule_providers,
        proxy_providers,
        prefetched_payloads,
        dropped_providers,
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
                install: RouteInstall::KeepTrackedTcp,
            }),
            dns,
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
        meow_config::parse_tun_config(
            candidate.tun.as_ref(),
            candidate.max_connections,
            candidate.fake_ip_range(),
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
        let receipt = swap_config_and_reconcile_tun(
            &state,
            candidate,
            publish,
            prior_resolver,
            preinstalled,
            TrackedTcp::Cancel,
            None,
        )
        .await;
        if receipt.dns_bind.is_ok() {
            if let Some(change) = change {
                change.record();
            }
        }
        receipt
    })
    .await;
    if let Err(msg) = receipt.dns_bind {
        return Err((StatusCode::SERVICE_UNAVAILABLE, msg));
    }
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
        meow_config::parse_tun_config(old.tun.as_ref(), old.max_connections, old.fake_ip_range()),
        meow_config::parse_tun_config(
            candidate.tun.as_ref(),
            candidate.max_connections,
            candidate.fake_ip_range(),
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
            meow_config::rebuild_from_raw_runtime_with_rule_strict(
                &raw,
                Some(&resolver_slot),
                &providers,
                cache_dir.as_deref(),
                &provider_dialer_registry,
                &selection,
                &provider_dns_cell,
                rule_admission_override,
            )
        })
    })
    .await
    .map_err(|e| anyhow::anyhow!("config rebuild task failed: {e}"))?
}

// ── Subscriptions ────────────────────────────────────────────────────
// Subscriptions merge their payload in as a tracked contribution —
// `applied-*` bookkeeping on the entry records which proxies/groups/rules
// it added, so local content and sibling subscriptions survive
// add/refresh/delete (issue #640).

#[derive(Serialize)]
struct SubscriptionInfo {
    name: String,
    url: String,
    interval: Option<u64>,
    last_updated: Option<i64>,
    proxy: Option<String>,
    proxy_count: usize,
    group_count: usize,
    rule_count: usize,
}

async fn get_subscriptions(State(state): State<Arc<AppState>>) -> Json<Vec<SubscriptionInfo>> {
    let raw = state.raw_config.read();
    let subs = raw.subscriptions.as_deref().unwrap_or(&[]);
    let result: Vec<SubscriptionInfo> = subs
        .iter()
        .map(|s| SubscriptionInfo {
            name: s.name.clone(),
            url: s.url.clone(),
            interval: s.interval,
            last_updated: s.last_updated,
            proxy: s.proxy.clone(),
            // Per-subscription contribution counts (issue #640) — the
            // entries this subscription last applied, not merged section
            // totals (those are identical on every row and in the
            // add/refresh response).
            proxy_count: s.applied_proxies.len(),
            group_count: s.applied_groups.len(),
            rule_count: s.applied_rules.len(),
        })
        .collect();
    Json(result)
}

#[derive(Deserialize)]
struct AddSubscriptionRequest {
    name: String,
    url: String,
    interval: Option<u64>,
    proxy: Option<String>,
}

async fn add_subscription(
    State(state): State<Arc<AppState>>,
    Json(body): Json<AddSubscriptionRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    // `strict` follows the daemon's live config — the subscription payload
    // doesn't carry the flag (issue #533).
    let strict = state.raw_config.read().strict.unwrap_or(false);
    // `proxy:` resolves against the live route map — an unknown name fails
    // the request instead of silently fetching direct (issue #625).
    let download_proxy = meow_config::internal_http::resolve_download_proxy(
        &state.provider_dialer_registry,
        body.proxy.as_deref(),
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let mut fetched =
        meow_config::subscription::fetch_subscription(&body.url, strict, download_proxy.as_ref())
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("fetch failed: {e}")))?;
    // Resolve DNS-sourced ECH configs BEFORE the mutation lane — this is
    // async network I/O and must not serialize other config commits; the
    // stored snapshot then carries inline `ech-opts.config` so the in-lane
    // preresolve in `apply_raw_to_tunnel` is a no-op scan (issue #533).
    meow_config::ech_dns::preresolve_ech(&mut fetched.proxies, strict)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("{e} (strict mode)")))?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    let mutation = CONFIG_MUTATION.lock().await;
    let (snapshot, counts) = {
        let mut raw = state.raw_config.read().clone();

        if body.name.trim().is_empty() {
            return Err((
                StatusCode::BAD_REQUEST,
                "subscription name must not be empty".into(),
            ));
        }
        if let Some(ref subs) = raw.subscriptions {
            if subs.iter().any(|s| s.name == body.name) {
                return Err((
                    StatusCode::CONFLICT,
                    "subscription name already exists".into(),
                ));
            }
        }

        let sub = RawSubscription {
            name: body.name.clone(),
            url: body.url.clone(),
            interval: body.interval,
            last_updated: Some(now),
            proxy: body
                .proxy
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            applied_proxies: Vec::new(),
            applied_groups: Vec::new(),
            applied_rules: Vec::new(),
            extra: Default::default(),
        };
        raw.subscriptions.get_or_insert_with(Vec::new).push(sub);

        // Contribution merge (issue #640): the payload replaces only this
        // subscription's tracked entries — local proxies/groups/rules and
        // other subscriptions' content survive.
        let counts = meow_config::subscription::apply_subscription(&mut raw, &body.name, fetched)
            .expect("the subscription entry was just pushed");

        (raw, counts)
    };
    let change = subscription_event(logbook::kind::CONFIG_CHANGE, "Added", &snapshot, &body.name);
    let _mutation = commit_raw_candidate(&state, snapshot.clone(), change, mutation).await?;

    // Auto-save so subscription data is cached on disk — skipped (with a
    // warning and `persisted: false`) when the daemon was started via
    // `--config-string` and has no backing file (issue #717).
    let persisted = persist_candidate(&state, &snapshot, &body.name).await?;

    Ok(Json(serde_json::json!({
        "message": "subscription added",
        "proxy_count": counts.proxies,
        "group_count": counts.proxy_groups,
        "rule_count": counts.rules,
        "persisted": persisted,
    })))
}

async fn delete_subscription(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();

        if raw
            .subscriptions
            .as_ref()
            .is_none_or(|subs| !subs.iter().any(|s| s.name == name))
        {
            return Err((StatusCode::NOT_FOUND, "subscription not found".into()));
        }

        // Drop only what this subscription contributed (issue #640) —
        // local proxies/groups/rules and sibling subscriptions' content
        // stay. A subscription written before contribution tracking
        // existed removes nothing.
        meow_config::subscription::remove_subscription_contribution(&mut raw, &name);
        if let Some(ref mut subs) = raw.subscriptions {
            subs.retain(|s| s.name != name);
            if subs.is_empty() {
                raw.subscriptions = None;
            }
        }

        raw
    };
    let change = config_change(format!("Removed subscription '{name}'")).subject(name.as_str());
    let _mutation = commit_raw_candidate(&state, snapshot.clone(), change, mutation).await?;
    persist_candidate(&state, &snapshot, &name).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn refresh_subscription(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let (url, proxy_name, strict) = {
        let raw = state.raw_config.read();
        let (url, proxy_name) = raw
            .subscriptions
            .as_ref()
            .and_then(|subs| subs.iter().find(|s| s.name == name))
            .map(|s| (s.url.clone(), s.proxy.clone()))
            .ok_or_else(|| (StatusCode::NOT_FOUND, "subscription not found".into()))?;
        (url, proxy_name, raw.strict.unwrap_or(false))
    };

    let failed = |message: String| {
        subscription_failed(&name, &message);
        (StatusCode::BAD_REQUEST, message)
    };
    let download_proxy = meow_config::internal_http::resolve_download_proxy(
        &state.provider_dialer_registry,
        proxy_name.as_deref(),
    )
    .map_err(|e| failed(e.to_string()))?;
    let mut fetched =
        meow_config::subscription::fetch_subscription(&url, strict, download_proxy.as_ref())
            .await
            .map_err(|e| failed(format!("fetch failed: {e}")))?;
    // Same pre-lane ECH resolution as `add_subscription` (issue #533).
    meow_config::ech_dns::preresolve_ech(&mut fetched.proxies, strict)
        .await
        .map_err(|e| failed(format!("{e} (strict mode)")))?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    let mutation = CONFIG_MUTATION.lock().await;
    let (snapshot, counts) = {
        let mut raw = state.raw_config.read().clone();

        // The subscription may have been deleted while the fetch ran —
        // re-verify inside the lane so a removed subscription's payload
        // cannot resurrect (issue #543).
        let sub_url = raw
            .subscriptions
            .as_ref()
            .and_then(|subs| subs.iter().find(|s| s.name == name))
            .map(|s| s.url.clone())
            .ok_or_else(|| (StatusCode::NOT_FOUND, "subscription not found".into()))?;
        // A same-name re-add (or `PUT /configs` rewrite) with a different
        // URL must not inherit the payload fetched from the old one
        // (issue #543 review).
        if sub_url != url {
            return Err((
                StatusCode::CONFLICT,
                "subscription changed while refresh was in flight".into(),
            ));
        }
        if let Some(sub) = raw
            .subscriptions
            .as_mut()
            .and_then(|subs| subs.iter_mut().find(|s| s.name == name))
        {
            sub.last_updated = Some(now);
        }

        // Contribution merge (issue #640): local content and sibling
        // subscriptions' entries survive; only this subscription's tracked
        // contribution is replaced.
        let counts = meow_config::subscription::apply_subscription(&mut raw, &name, fetched)
            .ok_or_else(|| (StatusCode::NOT_FOUND, "subscription not found".into()))?;

        (raw, counts)
    };
    let update = subscription_update(&state.raw_config.read(), &snapshot, &name);
    let _mutation = commit_raw_candidate(&state, snapshot.clone(), update, mutation)
        .await
        .inspect_err(|(_, message)| subscription_failed(&name, message))?;

    // Auto-save so subscription data is cached on disk — skipped (with a
    // warning and `persisted: false`) when the daemon was started via
    // `--config-string` and has no backing file (issue #717).
    let persisted = persist_candidate(&state, &snapshot, &name).await?;

    Ok(Json(serde_json::json!({
        "message": "subscription refreshed",
        "proxy_count": counts.proxies,
        "group_count": counts.proxy_groups,
        "rule_count": counts.rules,
        "persisted": persisted,
    })))
}

/// Persist a committed subscription candidate to the backing file.
/// Returns `false` without writing when the daemon was started via
/// `--config-string` — there is no file to update, and inventing
/// `./config.yaml` would resurrect as an unrelated backing file next boot
/// (issue #717).
async fn persist_candidate(
    state: &AppState,
    snapshot: &RawConfig,
    name: &str,
) -> Result<bool, (StatusCode, String)> {
    match backing_config_path(state) {
        Ok(path) => {
            meow_config::save_raw_config_async(path, snapshot)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            Ok(true)
        }
        Err(_) => {
            warn!(
                "subscription '{name}' change not persisted — \
                 no backing config file (--config-string)"
            );
            Ok(false)
        }
    }
}

// ── Proxy Groups ─────────────────────────────────────────────────────

#[derive(Serialize)]
struct ProxyGroupInfo {
    name: String,
    #[serde(rename = "type")]
    group_type: String,
    proxies: Vec<String>,
    now: Option<String>,
    url: Option<String>,
    interval: Option<u64>,
    tolerance: Option<u16>,
}

async fn get_proxy_groups(State(state): State<Arc<AppState>>) -> Json<Vec<ProxyGroupInfo>> {
    let raw = state.raw_config.read();
    let groups = raw.proxy_groups.as_deref().unwrap_or(&[]);
    let route = state.tunnel.route_snapshot();
    let tunnel_proxies = &route.proxies;

    let result: Vec<ProxyGroupInfo> = groups
        .iter()
        .map(|g| {
            let runtime = tunnel_proxies.get(g.name.as_str());
            let now = runtime.and_then(|p| p.current());
            let proxies = runtime
                .and_then(|p| p.members())
                .unwrap_or_else(|| g.proxies.clone().unwrap_or_default());
            ProxyGroupInfo {
                name: g.name.clone(),
                group_type: g.group_type.clone(),
                proxies,
                now,
                url: g.url.clone(),
                interval: g.interval,
                tolerance: g.tolerance,
            }
        })
        .collect();
    Json(result)
}

#[derive(Deserialize)]
struct CreateProxyGroupRequest {
    name: String,
    #[serde(rename = "type")]
    group_type: String,
    proxies: Vec<String>,
    url: Option<String>,
    interval: Option<u64>,
    tolerance: Option<u16>,
}

async fn create_proxy_group(
    State(state): State<Arc<AppState>>,
    Json(body): Json<CreateProxyGroupRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let group_name = body.name.clone();
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();
        if let Some(ref groups) = raw.proxy_groups {
            if groups.iter().any(|g| g.name == body.name) {
                return Err((StatusCode::CONFLICT, "group name already exists".into()));
            }
        }
        let group = RawProxyGroup {
            name: body.name,
            group_type: body.group_type,
            proxies: Some(body.proxies),
            url: body.url,
            interval: body.interval,
            tolerance: body.tolerance,
            ..Default::default()
        };
        raw.proxy_groups.get_or_insert_with(Vec::new).push(group);
        raw
    };
    let change =
        config_change(format!("Created proxy group '{group_name}'")).subject(group_name.as_str());
    let _mutation = commit_raw_candidate(&state, snapshot, change, mutation).await?;
    Ok(Json(
        serde_json::json!({"message": "group created", "name": group_name}),
    ))
}

async fn update_proxy_group(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Json(body): Json<CreateProxyGroupRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();
        let group = raw
            .proxy_groups
            .as_mut()
            .and_then(|groups| groups.iter_mut().find(|g| g.name == name))
            .ok_or_else(|| (StatusCode::NOT_FOUND, "group not found".into()))?;
        group.group_type = body.group_type;
        group.proxies = Some(body.proxies);
        group.url = body.url;
        group.interval = body.interval;
        group.tolerance = body.tolerance;
        raw
    };
    let change = config_change(format!("Changed proxy group '{name}'")).subject(name.as_str());
    let _mutation = commit_raw_candidate(&state, snapshot, change, mutation).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_proxy_group(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();
        if let Some(ref mut groups) = raw.proxy_groups {
            let before = groups.len();
            groups.retain(|g| g.name != name);
            if groups.len() == before {
                return Err((StatusCode::NOT_FOUND, "group not found".into()));
            }
        } else {
            return Err((StatusCode::NOT_FOUND, "no groups".into()));
        }
        let prior_rules = raw.rules.clone().unwrap_or_default();
        if let Some(ref mut rules) = raw.rules {
            rules.retain(|r| {
                let parts: Vec<&str> = r.split(',').collect();
                parts.last().is_none_or(|target| target.trim() != name)
            });
        }
        // The deletion can orphan a subscription's `applied-*` claim on
        // this group or the pruned rules — release stale claims so a
        // later refresh/`DELETE` cannot eat a user re-created entry
        // (issue #640 review).
        meow_config::subscription::reconcile_contribution_claims(&mut raw, &prior_rules);
        raw
    };
    let change = config_change(format!("Deleted proxy group '{name}'")).subject(name.as_str());
    let _mutation = commit_raw_candidate(&state, snapshot, change, mutation).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct SelectProxyRequest {
    name: String,
}

async fn select_proxy_in_group(
    State(state): State<Arc<AppState>>,
    Path(group_name): Path<String>,
    Json(body): Json<SelectProxyRequest>,
) -> StatusCode {
    let route = state.tunnel.route_snapshot();
    let Some(proxy) = route.proxies.get(group_name.as_str()).cloned() else {
        return StatusCode::NOT_FOUND;
    };
    let Some(selection) = proxy.selection() else {
        return StatusCode::BAD_REQUEST;
    };
    match selection.set(&body.name).await {
        Ok(()) => {
            info!("Proxy group '{}' switched to '{}'", group_name, body.name);
            StatusCode::NO_CONTENT
        }
        Err(_) => StatusCode::BAD_REQUEST,
    }
}

// ── Rules CRUD ───────────────────────────────────────────────────────

#[derive(Deserialize)]
struct ReplaceRulesRequest {
    rules: Vec<String>,
}

async fn replace_rules(
    State(state): State<Arc<AppState>>,
    Json(body): Json<ReplaceRulesRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let count = body.rules.len();
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();
        // Same contract as `append_rule`: a line the reload would warn
        // and skip fails here — first bad line wins, all-or-nothing.
        for line in &body.rules {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                if let Err(e) = dry_parse_rule_line(&state, &raw, trimmed) {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!("rule '{trimmed}' failed to parse: {e}"),
                    ));
                }
            }
        }
        let prior_rules = raw.rules.clone().unwrap_or_default();
        raw.rules = Some(body.rules);
        meow_config::subscription::reconcile_contribution_claims(&mut raw, &prior_rules);
        raw
    };
    let change = config_change(format!("Replaced the rules ({count})")).field("rules", count);
    let _mutation = commit_raw_candidate(&state, snapshot, change, mutation).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct UpdateRuleRequest {
    index: usize,
    rule: String,
}

async fn update_rule_at_index(
    State(state): State<Arc<AppState>>,
    Json(body): Json<UpdateRuleRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();
        // Same contract as `append_rule`: a line the reload would warn
        // and skip fails here instead of answering 204 to a no-op.
        let trimmed = body.rule.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            if let Err(e) = dry_parse_rule_line(&state, &raw, trimmed) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("rule '{trimmed}' failed to parse: {e}"),
                ));
            }
        }
        let prior_rules = raw.rules.clone().unwrap_or_default();
        let rules = raw.rules.get_or_insert_with(Vec::new);
        if body.index >= rules.len() {
            return Err((StatusCode::BAD_REQUEST, "index out of range".into()));
        }
        rules[body.index] = body.rule;
        meow_config::subscription::reconcile_contribution_claims(&mut raw, &prior_rules);
        raw
    };
    let change = config_change(format!("Changed rule {}", body.index)).field("index", body.index);
    let _mutation = commit_raw_candidate(&state, snapshot, change, mutation).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct AppendRuleRequest {
    rule: String,
}

/// `POST /rules/append` (meow): add one line after the config's rules.
async fn append_rule(
    State(state): State<Arc<AppState>>,
    Json(body): Json<AppendRuleRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();
        // `parse_rules_full` warns and skips a line that fails — an append
        // would answer 204 while the rule never lands (a logic rule's
        // display payload, e.g. `((T,p) && (T,p))`, is one such line).
        // Dry-parse first so the caller hears about it; comments and blank
        // lines parse as nothing by config-file convention and pass.
        let trimmed = body.rule.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            if let Err(e) = dry_parse_rule_line(&state, &raw, trimmed) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("rule '{trimmed}' failed to parse: {e}"),
                ));
            }
        }
        let prior_rules = raw.rules.clone().unwrap_or_default();
        raw.rules.get_or_insert_with(Vec::new).push(body.rule);
        meow_config::subscription::reconcile_contribution_claims(&mut raw, &prior_rules);
        raw
    };
    let _mutation = commit_raw_candidate(
        &state,
        snapshot,
        config_change("Appended a rule".into()),
        mutation,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Dry-run one `rules:` line through [`meow_config::rule_parser`]'s
/// per-line path against the inputs the commit's rebuild will use — the
/// live rule-provider sets and the config's sub-rule blocks. The geo
/// context carries empty indexes, the same stand-in the offline `-t`
/// validation uses: a GEOIP/IP-ASN line still parses, and were the real
/// MMDB unreadable the rebuild's own context load would fail the commit
/// anyway.
fn dry_parse_rule_line(state: &AppState, raw: &RawConfig, line: &str) -> Result<(), String> {
    let providers = meow_config::rule_provider::live_ruleset_map(&state.rule_providers.read());
    let ctx = meow_rules::ParserContext {
        geoip: Some(Arc::new(meow_rules::country_index::CountryIndex::default())),
        asn: Some(Arc::new(meow_rules::asn_index::AsnIndex::default())),
        geosite: None,
    };
    let sub_rules = match raw.sub_rules.as_ref() {
        // A committed `sub-rules:` section always parses — but when it
        // does not, the parse error is the real defect the caller needs,
        // not a phantom "block not defined" under an empty map.
        Some(map) if !map.is_empty() => {
            meow_config::sub_rules_parser::parse_sub_rules(map, &providers, &ctx, false)
                .map_err(|e| format!("sub-rules: {e}"))?
        }
        _ => Default::default(),
    };
    meow_config::rule_parser::parse_one_rule_or_subrule(line, &providers, &ctx, &sub_rules)
        .map(|_| ())
}

async fn delete_rule(
    State(state): State<Arc<AppState>>,
    Path(index): Path<usize>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();
        let prior_rules = raw.rules.clone().unwrap_or_default();
        let rules = raw.rules.get_or_insert_with(Vec::new);
        if index >= rules.len() {
            return Err((StatusCode::BAD_REQUEST, "index out of range".into()));
        }
        rules.remove(index);
        meow_config::subscription::reconcile_contribution_claims(&mut raw, &prior_rules);
        raw
    };
    let change = config_change(format!("Deleted rule {index}")).field("index", index);
    let _mutation = commit_raw_candidate(&state, snapshot, change, mutation).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct ReorderRulesRequest {
    from: usize,
    to: usize,
}

async fn reorder_rules(
    State(state): State<Arc<AppState>>,
    Json(body): Json<ReorderRulesRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();
        let rules = raw.rules.get_or_insert_with(Vec::new);
        if body.from >= rules.len() || body.to >= rules.len() {
            return Err((StatusCode::BAD_REQUEST, "index out of range".into()));
        }
        let rule = rules.remove(body.from);
        rules.insert(body.to, rule);
        raw
    };
    let change = config_change(format!("Moved rule {} to {}", body.from, body.to))
        .field("from", body.from)
        .field("to", body.to);
    let _mutation = commit_raw_candidate(&state, snapshot, change, mutation).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ── Delay probe endpoints ────────────────────────────────────────────
//
// Matches upstream mihomo `hub/route/proxies.go::getProxyDelay` and
// `hub/route/groups.go::getGroupDelay`. Error bodies are byte-exact copies
// of upstream's `ErrBadRequest` / `ErrNotFound` / `ErrRequestTimeout` /
// `newError("An error occurred in the delay test")`.

#[derive(Deserialize)]
struct DelayParams {
    url: Option<String>,
    timeout: Option<String>,
    expected: Option<String>,
}

#[derive(Serialize)]
struct DelayResp {
    delay: u16,
}

/// `{"message": "..."}` body matching upstream's error render.
pub(crate) fn msg_err(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({ "message": message }))).into_response()
}

/// Validate `url` and `timeout`. Returns `timeout` as `Duration` on success,
/// or the `400 Body invalid` response on any validation failure — matching
/// upstream's single "ErrBadRequest" shape for all parse errors.
fn parse_delay_params(params: &DelayParams) -> Result<Duration, Box<Response>> {
    // upstream: hub/route/proxies.go::getProxyDelay — url is not strictly
    // validated upstream, but an empty host would panic our prober.
    let url = params.url.as_deref().unwrap_or("").trim();
    if url.is_empty() {
        return Err(Box::new(msg_err(StatusCode::BAD_REQUEST, "Body invalid")));
    }

    // upstream parses `timeout` as int16 and treats parse failure as
    // ErrBadRequest. We reject 0 as well (a zero-budget probe is never useful).
    let timeout_str = params
        .timeout
        .as_deref()
        .ok_or_else(|| Box::new(msg_err(StatusCode::BAD_REQUEST, "Body invalid")))?;
    let timeout_ms: u16 = timeout_str
        .trim()
        .parse()
        .map_err(|_| Box::new(msg_err(StatusCode::BAD_REQUEST, "Body invalid")))?;
    if timeout_ms == 0 {
        return Err(Box::new(msg_err(StatusCode::BAD_REQUEST, "Body invalid")));
    }
    Ok(Duration::from_millis(timeout_ms as u64))
}

/// Probe a single adapter and record the result into its health handle.
/// On success records the measured delay; on any failure records `0` so
/// the proxy's `last_delay` tracks the most recent outcome.
async fn probe_and_record(
    proxy: &Arc<dyn meow_common::Proxy>,
    url: &str,
    expected: Option<&str>,
    timeout: Duration,
) -> Result<u16, meow_proxy::health::UrlTestError> {
    meow_proxy::health::probe_and_record(proxy, url, expected, timeout).await
}

async fn get_proxy_delay(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Query(params): Query<DelayParams>,
) -> Response {
    let timeout = match parse_delay_params(&params) {
        Ok(t) => t,
        Err(resp) => return *resp,
    };
    let url = params.url.as_deref().unwrap_or("").to_string();
    let expected = params.expected.clone();

    let route = state.tunnel.route_snapshot();
    // upstream: hub/route/proxies.go::getProxyDelay — findProxyByName
    // middleware; provider members also resolve here (see `find_proxy`).
    let Some((proxy, _)) = find_proxy(&state, &route.proxies, &name) else {
        return msg_err(StatusCode::NOT_FOUND, "resource not found");
    };
    // `route` stays alive across the probe — it owns this generation's
    // dialer registry, and a mid-probe route swap would fail a chained
    // member closed and report a live node dead (issue #533).

    match probe_and_record(&proxy, &url, expected.as_deref(), timeout).await {
        Ok(delay) => Json(DelayResp { delay }).into_response(),
        // upstream: `render.Status(r, http.StatusGatewayTimeout)` → 504.
        Err(meow_proxy::health::UrlTestError::Timeout) => {
            msg_err(StatusCode::GATEWAY_TIMEOUT, "Timeout")
        }
        // upstream: `newError("An error occurred in the delay test")` → 503.
        Err(meow_proxy::health::UrlTestError::Transport(_)) => msg_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "An error occurred in the delay test",
        ),
    }
}

async fn get_group_delay(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Query(params): Query<DelayParams>,
) -> Response {
    use futures::StreamExt as _;

    let route = state.tunnel.route_snapshot();
    let Some(group) = route.proxies.get(name.as_str()).cloned() else {
        return msg_err(StatusCode::NOT_FOUND, "resource not found");
    };
    // upstream: findProxyByName rejects non-groups with 404 for this route.
    // Resolved through the group rather than the proxies map so `use:` /
    // `include-all` provider members — which are not registry keys — are
    // probed and reported too (issue #543 item 1).
    let Some(member_proxies) = group.member_proxies() else {
        return msg_err(StatusCode::NOT_FOUND, "resource not found");
    };

    let timeout = match parse_delay_params(&params) {
        Ok(t) => t,
        Err(resp) => return *resp,
    };

    // mihomo clears a URLTest/Fallback user pin before every group-wide
    // health check. Moved after query validation so a malformed request
    // does not silently clear user state.
    if let Some(selection) = group.selection().filter(|s| s.can_unfix()) {
        selection.force_set(None);
    }

    let url = params.url.as_deref().unwrap_or("").to_string();
    let expected = params.expected.clone();

    // The spawned tasks hold their own Arc clones, so the route snapshot
    // only needs to outlive the probe — it owns this generation's dialer
    // registry, and a mid-probe route swap would fail chained members
    // closed and report live nodes dead (issue #533).
    let members: Vec<(String, Arc<dyn meow_common::Proxy>)> = member_proxies
        .into_iter()
        .map(|p| (p.name().to_string(), p))
        .collect();

    // One deadline for the whole batch, as in mihomo: a slow member does
    // not get a budget of its own. The answer maps the members whose probe
    // passed by then to their delay; one that failed or was still probing
    // is left out, and only a batch where none passed is a 504.
    let deadline = tokio::time::Instant::now() + timeout;
    let mut probes = std::pin::pin!(meow_proxy::health::probe_stream_bounded(
        members,
        &url,
        expected.as_deref(),
        timeout,
        meow_proxy::health::GROUP_DELAY_CONCURRENCY,
    ));
    let mut result: BTreeMap<String, u16> = BTreeMap::new();
    while let Ok(Some(probe)) = tokio::time::timeout_at(deadline, probes.next()).await {
        if probe.error.is_none() {
            result.insert(probe.name, probe.delay);
        }
    }
    if result.is_empty() {
        return msg_err(StatusCode::GATEWAY_TIMEOUT, "Timeout");
    }
    Json(result).into_response()
}

#[derive(Deserialize)]
struct ChainHealthParams {
    dialer: Option<String>,
}

/// `GET /proxies/{name}/chain-health`: what [`diagnose_chain`] finds for
/// each member of `dialer`.
///
/// [`diagnose_chain`]: meow_proxy::health::diagnose_chain
#[derive(Serialize)]
struct ChainHealthResp {
    proxy: String,
    server: String,
    dialer: String,
    members: Vec<ChainHealthMember>,
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
struct ChainHealthMember {
    name: String,
    verdict: &'static str,
    /// Through the chain.
    #[serde(skip_serializing_if = "Option::is_none")]
    delay: Option<u16>,
    /// The member alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    member_delay: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
}

impl From<meow_proxy::health::MemberDiagnosis> for ChainHealthMember {
    fn from(found: meow_proxy::health::MemberDiagnosis) -> Self {
        use meow_proxy::health::ChainDiagnosis as D;
        let (verdict, delay, member_delay, reason) = match found.diagnosis {
            D::Reached {
                delay,
                member_delay,
            } => ("reached", Some(delay), member_delay, None),
            D::Failed {
                member_delay,
                reason,
            } => ("failed", None, Some(member_delay), Some(reason)),
            D::Inconclusive {
                member_delay,
                reason,
            } => ("inconclusive", None, Some(member_delay), Some(reason)),
            D::Down { reason } => ("down", None, None, Some(reason)),
            D::Skipped { reason } => ("skipped", None, None, Some(reason)),
        };
        Self {
            name: found.name,
            verdict,
            delay,
            member_delay,
            reason,
        }
    }
}

/// Probe proxy `name` as a chained outbound through each member of
/// `dialer`, a group or a single proxy, whether or not `name` sets a
/// `dialer-proxy`. A meow extension: mihomo has no such route. Records
/// nothing, so it is safe to run against the live config.
async fn get_chain_health(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Query(params): Query<DelayParams>,
    Query(ChainHealthParams { dialer }): Query<ChainHealthParams>,
) -> Response {
    use meow_proxy::health::{diagnose_chain, ChainDiagnosisError};

    let timeout = match parse_delay_params(&params) {
        Ok(t) => t,
        Err(resp) => return *resp,
    };
    let Some(dialer) = dialer.filter(|d| !d.is_empty()) else {
        return msg_err(StatusCode::BAD_REQUEST, "Body invalid");
    };
    let url = params.url.as_deref().unwrap_or("").trim();

    // Held across the probes, as in `get_proxy_delay` (issue #533).
    let route = state.tunnel.route_snapshot();
    let Some((owner, _)) = find_proxy(&state, &route.proxies, &name) else {
        return msg_err(StatusCode::NOT_FOUND, &format!("no proxy named '{name}'"));
    };
    let Some((front, _)) = find_proxy(&state, &route.proxies, &dialer) else {
        return msg_err(
            StatusCode::NOT_FOUND,
            &format!("no proxy or group named '{dialer}'"),
        );
    };
    let members = front
        .member_proxies()
        .unwrap_or_else(|| vec![Arc::clone(&front)]);

    match diagnose_chain(&owner, &members, url, params.expected.as_deref(), timeout).await {
        Ok(found) => Json(ChainHealthResp {
            proxy: name,
            server: owner.addr().to_string(),
            dialer,
            members: found.into_iter().map(ChainHealthMember::from).collect(),
        })
        .into_response(),
        Err(ChainDiagnosisError::Group) => msg_err(
            StatusCode::BAD_REQUEST,
            &format!("'{name}' is a group; name one of its proxies"),
        ),
        Err(ChainDiagnosisError::NoServer) => msg_err(
            StatusCode::BAD_REQUEST,
            &format!("'{name}' has no server to dial through '{dialer}'"),
        ),
        Err(ChainDiagnosisError::Unsupported) => msg_err(
            StatusCode::UNPROCESSABLE_ENTITY,
            &format!("'{name}' cannot run over another proxy's stream, so it cannot be chained"),
        ),
    }
}

// ── Config reload (M1.G-10) ──────────────────────────────────────────
// upstream: hub/server.go::patchConfig
// Class B per ADR-0002: payload must be base64 — a deliberate divergence
// from upstream, which consistently takes raw YAML bytes in `payload`;
// YAML parse errors always return 400 even with force=true; NOT upstream
// silent broken-config apply.

/// Spawn a TUN listener from a raw config and wait for device readiness.
/// Returns `Ok(Some(handle))` on success — the [`TunHandle`] carries the
/// lwIP core's done signal so `stop_tun` can await real teardown
/// (issue #514) — `Ok(None)` when `tun.enable` is false, or `Err(msg)`
/// when startup fails: an unparsable `tun:` or `sniffer:` section (the
/// listener carries the parsed `SnifferConfig`; review #887), permission
/// denied, device-name conflict, timeout, or the `listener-tun` feature
/// not compiled in.
///
/// `binding` is the global-route binding the mutation pre-installed for
/// `raw` ([`preinstall_global_route_binding`], issue #695); the listener
/// adopts it, so it stays in effect from the mutation's first dial through
/// the listener's lifetime. On any failure it is dropped with the listener,
/// which hands the binding back to an older live owner or clears it.
///
/// `setup_resolver` is the *candidate* generation's resolver — the
/// device gateway and fake-IP routes must be built from the fake-IP
/// geometry being committed, not the live resolver the previous
/// generation still owns (Codex review; the candidate is not published
/// until the commit section runs).
#[cfg(feature = "listener-tun")]
async fn spawn_tun_from_raw(
    tunnel: &Tunnel,
    raw: &RawConfig,
    binding: Option<OutboundBinding>,
    setup_resolver: &meow_dns::Resolver,
) -> Result<Option<meow_tunnel::TunHandle>, String> {
    let tun_cfg = match meow_config::parse_tun_config(
        raw.tun.as_ref(),
        raw.max_connections,
        raw.fake_ip_range(),
    ) {
        Ok(c) => c,
        Err(e) => {
            return Err(format!("tun config parse error: {e}"));
        }
    };
    if !tun_cfg.enable {
        return Ok(None);
    }

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let mut listener = TunListener::new(
        tunnel.clone(),
        crate::tun_config_to_listener_config(&tun_cfg),
        "meow-tun".to_string(),
    )
    .with_readiness_signal(ready_tx)
    .with_tcp_dns_hijack(tun_cfg.dns_hijack)
    .with_setup_resolver(Some(setup_resolver));
    // A broken `sniffer:` section is a parse error like `tun:`'s above,
    // not a warn-and-continue — silently spawning a snifferless TUN while
    // the API still reports success hides the defect (review #887).
    let sniffer_cfg = match meow_config::sniffer_config_from_raw(raw) {
        Ok(c) => c,
        Err(e) => {
            return Err(format!("sniffer config parse error: {e}"));
        }
    };
    listener = listener.with_sniffer(Arc::new(meow_listener::SnifferRuntime::new(sniffer_cfg)));
    if let Some(binding) = binding {
        listener = listener.with_outbound_binding(binding);
    }

    let handle = tokio::spawn(async move {
        if let Err(e) = listener.run().await {
            tracing::error!("TUN listener error: {e}");
        }
    });

    // Await the readiness signal so we don't store a dead JoinHandle when
    // device creation fails (e.g. os error 5 / permission denied). The
    // timeout guards against a genuinely stuck startup path; immediate
    // failures are reported through `TunReady::Failed` without delay.
    let (core_done, udp_flows) =
        match tokio::time::timeout(crate::TUN_STARTUP_TIMEOUT, ready_rx).await {
            Ok(Ok(meow_listener::TunReady::Ready {
                core_done,
                udp_flows,
            })) => (core_done, udp_flows),
            Ok(Ok(meow_listener::TunReady::Failed(msg))) => {
                tracing::error!(
                    "TUN listener failed to start: {msg} \
                 (check permissions / admin / CAP_NET_ADMIN)"
                );
                handle.abort();
                // Reap so the rollback commits while the device is truly
                // gone — not merely scheduled to die.
                let _ = handle.await;
                return Err(msg);
            }
            Ok(Err(_)) => {
                // Should not happen with ReadyNotifier, but handle defensively.
                tracing::error!("TUN listener readiness signal dropped unexpectedly");
                handle.abort();
                let _ = handle.await;
                return Err("TUN listener readiness signal dropped unexpectedly".into());
            }
            Err(_) => {
                let msg = format!(
                    "TUN listener startup timed out after {} s",
                    crate::TUN_STARTUP_TIMEOUT.as_secs()
                );
                tracing::error!("{msg}");
                handle.abort();
                let _ = handle.await;
                return Err(msg);
            }
        };

    Ok(Some(meow_tunnel::TunHandle {
        task: handle,
        owner: meow_tunnel::TunOwner::TopLevel,
        core_done: Some(core_done),
        udp_flows,
    }))
}

#[cfg(not(feature = "listener-tun"))]
async fn spawn_tun_from_raw(
    _tunnel: &Tunnel,
    raw: &RawConfig,
    _binding: Option<OutboundBinding>,
    _setup_resolver: &meow_dns::Resolver,
) -> Result<Option<meow_tunnel::TunHandle>, String> {
    if raw.tun.as_ref().is_some_and(|t| t.enable) {
        // Err (not Ok(None)) so the off→on reconcile path rolls
        // `tun.enable` back — otherwise the stored config would claim TUN
        // is enabled while nothing can ever run.
        return Err("this build lacks the 'listener-tun' feature".into());
    }
    Ok(None)
}

pub fn tun_fake_ip_changed(prior: &meow_dns::Resolver, current: &meow_dns::Resolver) -> bool {
    prior.fake_ip_v4_net() != current.fake_ip_v4_net()
        || prior.fake_ip_v4_gateway() != current.fake_ip_v4_gateway()
        || prior.fake_ip_v6_net() != current.fake_ip_v6_net()
}

/// Whether the candidate's TUN selection makes a spawned listener call
/// `local_dns::bind` — `dns-hijack && auto-route` with a fake-IP v4
/// gateway, the gate `TunListener::run_inner` applies (the bind itself
/// is Windows-only). `setup_resolver` is the candidate generation the
/// spawn reads its geometry from. An unparseable `tun:` section fails
/// the spawn on the same error — nothing to hand off, answer `false`.
#[cfg(feature = "listener-tun")]
fn tun_wants_local_dns_bind(raw: &RawConfig, setup_resolver: &meow_dns::Resolver) -> bool {
    let Ok(tun_cfg) =
        meow_config::parse_tun_config(raw.tun.as_ref(), raw.max_connections, raw.fake_ip_range())
    else {
        return false;
    };
    tun_cfg.dns_hijack && tun_cfg.auto_route && setup_resolver.fake_ip_v4_gateway().is_some()
}

#[cfg(not(feature = "listener-tun"))]
fn tun_wants_local_dns_bind(_raw: &RawConfig, _setup_resolver: &meow_dns::Resolver) -> bool {
    false
}

/// Commit `candidate` as the new raw config and reconcile the TUN listener
/// against the `tun:` diff: an `enable` transition starts/stops it, and an
/// unchanged `enable: true` with any other parameter change (or changed
/// fake-IP inputs) restarts it so the running stack matches the committed
/// raw (issue #543). The whole sequence runs inside the
/// `CONFIG_MUTATION` lane every caller already holds, so two concurrent
/// mutations cannot interleave their TUN start/stop operations — without
/// that a disable→stop could run before a sibling enable→start has stored
/// its handle, leaving a running device behind an `enable=false` config.
///
/// On an off→on transition, if the TUN listener fails to start the stored
/// config is rolled back (`tun.enable` set to `false`) to prevent state
/// inconsistency (the HTTP API would report TUN as enabled but nothing is
/// actually running); a failed restart rolls back the same way. The error
/// is logged, recorded, and returned: `PUT /configs` and the warm
/// mutations still answer success, since the rest of their document is
/// committed, while `PATCH /configs`, whose `tun` change is the request,
/// answers it with an error.
///
/// Everything a mutation's commit section publishes atomically with the
/// document — assembled candidate-side and carried unpublished so the
/// whole install fits inside one `raw_config` write guard with no
/// `await` between its steps (issue #974 review).
#[derive(Default)]
struct PendingPublish {
    /// The rebuilt route table plus the provider registries its rules
    /// reference — `None` on lanes with no routing publish (PATCH, the
    /// forced verbatim fallback).
    routing: Option<PendingRouting>,
    /// The rebuilt DNS runtime — `None` when `dns:`/`hosts:`/`ipv6:`/
    /// `geodata:` inputs did not move.
    dns: Option<meow_config::DnsConfig>,
}

/// The route-table halves a rebuild produced plus everything that must
/// publish with them.
struct PendingRouting {
    proxies: HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>>,
    rules: Vec<Box<dyn meow_common::Rule>>,
    sub_rules: meow_config::sub_rules_parser::SubRuleBlocks,
    dialer_registry: meow_proxy::dialer::ProxyRegistry,
    rule_providers: HashMap<String, Arc<RuleProvider>>,
    proxy_providers: HashMap<String, Arc<ProxyProvider>>,
    dropped_providers: meow_config::DroppedProviders,
    connection_notes: bool,
    nftset: Option<meow_common::nftset::NftsetConfig>,
    tcp_idle_timeout: Option<Duration>,
    /// `profile.store-selected` resolved from the candidate — committed
    /// with the epoch flip, before the new group writers go live.
    store_selected: bool,
    strict: bool,
    raw_proxy_providers: Option<HashMap<String, meow_config::raw::RawProxyProvider>>,
    install: RouteInstall,
}

/// Which routing publish the commit section runs.
enum RouteInstall {
    /// `update_routing` — keeps tracked TCP flows (warm mutations).
    KeepTrackedTcp,
    /// `reload_routing` — cancels tracked TCP and may install `mode`
    /// (the `PUT /configs` cold path).
    CancelTrackedTcp { mode: Option<TunnelMode> },
}

/// What a [`swap_config_and_reconcile_tun`] call settled.
struct PublishReceipt {
    /// Tracked TCP flows the routing publish closed — 0 on lanes that
    /// publish no routing or keep tracked TCP.
    dropped: usize,
    /// The TUN reconcile outcome — `Err` means the candidate's
    /// `tun.enable` was rolled back inside the committed document.
    tun: Result<(), String>,
    /// Standalone `dns.listen` bind failure before the commit point — when
    /// `Err`, nothing was committed and the active document, resolver, TUN,
    /// and existing DNS listener remain untouched (issue #1056).
    dns_bind: Result<(), String>,
}

/// Run `work` to completion detached from the request's cancellation:
/// the `CONFIG_MUTATION` guard moves into the spawned task, keeps the
/// lane continuously held for the whole operation, and comes back
/// through the JoinHandle. Cancelling the handler future can no longer
/// interrupt a commit halfway — once `work` starts it always lands
/// before the lane lets a sibling in (issue #974, Codex review).
async fn run_owned_mutation<T, Fut>(
    state: &Arc<AppState>,
    lane: tokio::sync::MutexGuard<'static, ()>,
    work: impl FnOnce(Arc<AppState>) -> Fut + Send + 'static,
) -> (tokio::sync::MutexGuard<'static, ()>, T)
where
    Fut: Future<Output = T> + Send,
    T: Send + 'static,
{
    let state = Arc::clone(state);
    let task = tokio::spawn(async move { (lane, work(state).await) });
    task.await.expect("config commit task panicked")
}

/// `dns`/`prior_resolver` carry the rebuilt DNS runtime and the resolver
/// generation it replaces — the fake-IP comparison must read its inputs,
/// not `tunnel.resolver()` (nothing has installed the candidate yet, so
/// the live slot still serves the old generation — issue #533 review).
///
/// `preinstalled` is the candidate's global-route binding, installed by
/// the caller under this lane before the mutation's first dial
/// ([`preinstall_global_route_binding`], issue #695). A (re)spawned
/// listener adopts it, so the binding never lapses across `stop_tun` →
/// spawn — the old listener's teardown cannot clear an owner installed
/// after it. Without a spawn it is dropped on return, handing the binding
/// back to the running listener (or clearing it when none runs).
///
/// `tracked_tcp` says whether the publish payload's routing install
/// already cancels every tracked TCP flow after the binding was installed
/// (`reload_routing`), for [`outbound_binding_adopted`]'s flush.
///
/// `rollback_doc` is the document to commit when the TUN reconcile fails
/// — PATCH supplies the pre-patch document so the rejected request
/// publishes nothing of the candidate's riding fields; `None` (PUT and
/// warm lanes) keeps the candidate with `tun.enable` rolled back.
async fn swap_config_and_reconcile_tun(
    state: &Arc<AppState>,
    mut candidate: RawConfig,
    publish: PendingPublish,
    prior_resolver: Arc<meow_dns::Resolver>,
    mut preinstalled: PreinstalledBinding,
    tracked_tcp: TrackedTcp,
    rollback_doc: Option<RawConfig>,
) -> PublishReceipt {
    debug_assert!(
        CONFIG_MUTATION.try_lock().is_err(),
        "caller must hold the CONFIG_MUTATION lane"
    );
    let new_enable = candidate.tun.as_ref().is_some_and(|t| t.enable);
    // Read the committed document for the old-side diffs — a read guard
    // only: `CONFIG_MUTATION` is the sole writer lane, so these stay true
    // through the candidate-stage settles below. Nothing here may await:
    // every settle is hoisted above the publish so a cancelled request
    // never leaves a committed document whose tail (the keepalive install
    // and `ntp:` reconcile) never ran.
    let (
        old_enable,
        tun_changed,
        specs,
        new_log_level,
        logbook_enable,
        geo_schedule_changed,
        controller_changed,
        listeners_changed,
    ) = {
        let guard = state.raw_config.read();
        let old = guard.tun.as_ref().is_some_and(|t| t.enable);
        // Semantic diff (issue #543): compare the PARSED `TunConfig`s so
        // any real listener-parameter change (`mtu`, `auto-route`,
        // `dns-hijack`, addresses, `stack`, inherited `max-connections`,
        // …) restarts a running listener while no-op respellings
        // (`auto-route: true` vs `fake-ip`, explicit defaults, `stack`
        // spellings that parse to the same `TunStack`) and warn-only
        // ignored fields (`strict-route`, `auto-detect-interface`, …)
        // do not. Shared with the forced-commit fallbacks above as
        // [`tun_reconcile_differs`].
        let tun_changed = tun_reconcile_differs(&guard, &candidate);
        // Extract health-check specs straight from the candidate — no
        // second read of `raw_config` and no deep clone of the group
        // section (issue #514 review).
        let specs = meow_config::extract_health_check_specs(
            candidate.proxy_groups.as_deref().unwrap_or(&[]),
        );
        // Same for `log-level`: a full-config PUT commits raw.log_level
        // (GET /configs echoes it) — apply it so reported and effective
        // level can't diverge (issue #729). PATCH semantics: an explicit
        // PUT is an operator override, so RUST_LOG does not gate it.
        // Gated on the value actually changing: the warm-mutation callers
        // (rules/groups/subscriptions) clone the committed raw and can
        // never alter log_level, so they must not re-assert it — that
        // would silently undo a RUST_LOG override mid-session (issue #729
        // review).
        let new_log_level =
            (guard.log_level != candidate.log_level).then(|| candidate.log_level.clone());
        let logbook_enable = meow_config::raw::RawLogbook::enabled(candidate.logbook.as_ref());
        // The geo update schedule is a startup snapshot (`auto_update_loop`
        // captured it at boot) — a committed change lands on restart; flag
        // that to the operator rather than letting it sit silently stale.
        let geo_schedule_changed = meow_config::geodata::update_schedule(&guard)
            != meow_config::geodata::update_schedule(&candidate);
        // The controller listener surface — addresses, CORS, the `tls:`
        // identity — is a startup snapshot like the geo schedule: the PUT
        // commits the raw document but listeners/CORS only re-evaluate on
        // restart, so flag it rather than let it sit silently stale
        // (issue #974).
        let controller_changed = guard.external_controller != candidate.external_controller
            || guard.external_controller_tls != candidate.external_controller_tls
            || guard.external_controller_unix != candidate.external_controller_unix
            || guard.external_controller_pipe != candidate.external_controller_pipe
            || guard.external_controller_cors != candidate.external_controller_cors
            || guard.tls != candidate.tls;
        // `listeners:` is likewise a startup snapshot — but the EFFECTIVE
        // set is what `resolve_named_listeners` produces, and a raw
        // `listeners:` array that did not change can still resolve
        // differently when shared inputs move: the `allow-lan`/bind
        // default, global `max-connections`, `sniffer:` (which deadens
        // `tproxy-sni` synthesis), proxy names behind `listeners[].proxy`,
        // `rule:` overrides, `routing-mark` — none live under the
        // `listeners:` key (F18). Compare the resolved lists both ways:
        // a raw diff that resolves identically is a respelling (no warn),
        // an inherited change still warns. A failed old-side resolve
        // counts as "changed" — conservative, since the committed doc
        // already built once.
        let listeners_changed = {
            let effective_keepalive = |raw: &meow_config::raw::RawConfig| {
                raw.tcp_keepalive.unwrap_or(true).then(|| {
                    (
                        raw.tcp_keepalive_idle
                            .unwrap_or(meow_common::tcp_opts::DEFAULT_TCP_KEEPALIVE_IDLE_SECS),
                        raw.tcp_keepalive_interval
                            .unwrap_or(meow_common::tcp_opts::DEFAULT_TCP_KEEPALIVE_INTERVAL_SECS),
                        raw.tcp_keepalive_probes
                            .unwrap_or(meow_common::tcp_opts::DEFAULT_TCP_KEEPALIVE_PROBES),
                    )
                })
            };
            let has_top_level_tcp_inbound = |raw: &meow_config::raw::RawConfig| {
                raw.port.unwrap_or(0) != 0
                    || raw.socks_port.unwrap_or(0) != 0
                    || raw.mixed_port.unwrap_or(0) != 0
                    || raw.redir_port.unwrap_or(0) != 0
                    || raw.tproxy_port.unwrap_or(0) != 0
            };
            let projection = |raw: &meow_config::raw::RawConfig| {
                let list = meow_config::resolve_named_listeners(raw).ok()?;
                let has_tcp_listener = has_top_level_tcp_inbound(raw)
                    || list.iter().any(|l| {
                        !matches!(
                            l.spec,
                            meow_config::ListenerSpec::WireGuard(_)
                                | meow_config::ListenerSpec::Tun(_)
                        )
                    });
                let keepalive = has_tcp_listener.then(|| effective_keepalive(raw));
                serde_json::to_value((list, keepalive)).ok()
            };
            projection(&guard) != projection(&candidate)
        };
        (
            old,
            tun_changed,
            specs,
            new_log_level,
            logbook_enable,
            geo_schedule_changed,
            controller_changed,
            listeners_changed,
        )
    };

    // The standalone `dns.listen` bind — fallible socket I/O — belongs
    // to the candidate-side await phase like every other settle; the
    // handle itself installs inside the commit section. If the requested
    // listener cannot bind, abort before touching TUN or committing the
    // candidate so the active document, resolver, and old listener stay
    // consistent (issue #1056).
    let dns_plan = match &publish.dns {
        Some(dns) => Some(plan_dns_listen(&state.dns_server, dns).await),
        None => None,
    };
    if let Some(DnsListenPlan::BindFailed { addr, error }) = dns_plan {
        return PublishReceipt {
            dropped: 0,
            tun: Ok(()),
            dns_bind: Err(format!("dns.listen {addr} bind failed: {error}")),
        };
    }
    // The TUN listener snapshots both fake-IP pool prefixes, the v4 gateway
    // and DnsGuard when the stack is built; after a resolver swap those are
    // stale — restart it so either fake-ip range or enhanced-mode changes
    // take effect instead of blackholing the new pool (issue #514).
    // Nothing is installed yet: the fake-IP inputs of the resolver being
    // replaced come from `prior_resolver`, the candidate's from the
    // publish payload's `dns.resolver` (issue #533 review).
    let fake_ip_changed = publish
        .dns
        .as_ref()
        .is_some_and(|dns| tun_fake_ip_changed(&prior_resolver, &dns.resolver));
    // The resolver the (re)spawn derives its device gateway and fake-IP
    // routes from — the candidate generation, unpublished until the
    // commit section. Without a DNS publish there is no new resolver
    // generation, so the live one already is the candidate's (Codex
    // review: snapshotting `tunnel.resolver()` inside the listener used
    // the OLD geometry whenever `publish.dns` carried a new pool).
    let setup_resolver = publish
        .dns
        .as_ref()
        .map_or_else(|| state.tunnel.resolver(), |dns| Arc::clone(&dns.resolver));

    // Windows DNS→TUN `:53` handoff (Codex review): a `Remove` plan
    // retires the standalone `dns.listen` socket only inside the commit
    // section — after the spawn — while a spawning TUN whose hijack
    // shape calls `local_dns::bind` claims `127.0.0.1:53`/`[::1]:53`
    // first and fails `EADDRINUSE`; the rollback then turns `tun.enable`
    // off while the document still drops `dns.listen` — neither
    // listener. A `Bound` plan (a `dns.listen` move — the replacement is
    // already bound to its new addr) retires the old socket at the same
    // point, so it needs the identical release. Retire + drain the held
    // socket BEFORE the spawn when the sets collide, so the one PUT
    // hands the port over. On every other target `local_dns::bind` is
    // compiled out — the netstack answers `:53` internally — so nothing
    // collides.
    let tun_will_spawn = new_enable && (!old_enable || fake_ip_changed || tun_changed);
    let windows_local_dns =
        cfg!(target_os = "windows") && tun_wants_local_dns_bind(&candidate, &setup_resolver);
    let held_listen = state.dns_server.read().as_ref().map(|h| h.listen);
    if dns_retire_conflicts_with_tun_bind(&dns_plan, tun_will_spawn, windows_local_dns, held_listen)
    {
        release_standalone_dns_for_tun(&state.dns_server).await;
    }

    // The TUN transition is the last candidate-stage settle: `stop_tun`
    // tears the previous listener down and a (re)spawn brings its device
    // up, so both must resolve — and may fail — before the commit. A
    // failed (re)spawn rolls `tun.enable` back inside the candidate, so
    // the committed document lands exactly like the old in-place rollback.
    // The spawned listener's handle is only stored inside the commit
    // section (`install_tun_handle` is synchronous; `stop_tun`/`spawn`
    // are not); `tun_result` picks `final_doc` and the receipt below.
    let mut tun_handle: Option<meow_tunnel::TunHandle> = None;
    // Whether the (re)spawned listener adopted the pre-installed global
    // binding — the commit section then flushes sessions opened before
    // its interface went live.
    let mut adopted_binding: Option<bool> = None;
    let tun_result = if old_enable == new_enable {
        // on → on with changed fake-IP inputs or any real `tun:` parameter
        // change: restart the listener so the running stack matches the
        // committed raw (issue #543). No `has_tun()` gate — a dead
        // but-enabled listener must attempt a respawn too, and a failed
        // one rolls `enable` back so it self-limits to one attempt.
        if old_enable && (fake_ip_changed || tun_changed) {
            // The candidate's binding (if global) is already in effect, so
            // the stop → spawn gap below is covered (issue #695).
            state.tunnel.stop_tun().await;
            let binding = preinstalled.take_binding();
            let adopted = binding.is_some();
            match spawn_tun_from_raw(&state.tunnel, &candidate, binding, setup_resolver.as_ref())
                .await
            {
                Ok(Some(handle)) => {
                    tun_handle = Some(handle);
                    adopted_binding = adopted.then(|| preinstalled.interface_changed());
                    info!(
                        fake_ip_changed,
                        tun_changed, "TUN listener restarted via config reload"
                    );
                    Ok(())
                }
                // Unreachable like the off→on arm — `enable` is still true
                // in the candidate. Roll back the same way rather than
                // persist `enable: true` with nothing running.
                Ok(None) => {
                    warn!("TUN listener restart returned no handle (config rolled back)");
                    if let Some(ref mut tun) = candidate.tun {
                        tun.enable = false;
                    }
                    Err("TUN did not restart and was turned off".into())
                }
                Err(e) => {
                    warn!("TUN listener failed to restart: {e} (config rolled back)");
                    let message = format!("TUN failed to restart and was turned off: {e}");
                    tun_failed(message.clone());
                    if let Some(ref mut tun) = candidate.tun {
                        tun.enable = false;
                    }
                    Err(message)
                }
            }
        } else {
            Ok(())
        }
    } else if new_enable {
        // off → on. Defensive: if a handle somehow outlives a raw config
        // that already says `enable: false`, stop it first — the new
        // listener must never build a second lwIP core over a live one
        // (its PREVIOUS_CORE gate hard-fails the spawn after a 10 s
        // teardown timeout rather than stack two generations).
        state.tunnel.stop_tun().await;
        let binding = preinstalled.take_binding();
        let adopted = binding.is_some();
        match spawn_tun_from_raw(&state.tunnel, &candidate, binding, setup_resolver.as_ref()).await
        {
            Ok(Some(handle)) => {
                tun_handle = Some(handle);
                adopted_binding = adopted.then(|| preinstalled.interface_changed());
                info!("TUN listener started via config reload");
                Ok(())
            }
            Ok(None) => {
                // Unreachable today — `spawn_tun_from_raw` only yields
                // `Ok(None)` when `tun.enable` is false and this arm only
                // runs for off→on. Roll back like the `Err` arm rather
                // than persist `enable: true` with nothing running.
                warn!("TUN listener spawn returned no handle on off→on (config rolled back)");
                if let Some(ref mut tun) = candidate.tun {
                    tun.enable = false;
                }
                Err("TUN did not start and was turned off".into())
            }
            Err(e) => {
                // TUN failed to start — roll back tun.enable to false so
                // nyanpasu / the dashboard don't show TUN as active when
                // nothing is actually running.
                warn!("TUN listener failed to start: {e} (config rolled back)");
                let message = format!("TUN failed to start and was turned off: {e}");
                tun_failed(message.clone());
                if let Some(ref mut tun) = candidate.tun {
                    tun.enable = false;
                }
                Err(message)
            }
        }
    } else {
        // on → off
        state.tunnel.stop_tun().await;
        info!("TUN listener stopped via config reload");
        Ok(())
    };

    // The document the commit actually installs: on a failed TUN
    // transition it is the caller's rollback document (the pre-patch
    // one for PATCH — its riding fields never publish at all) or the
    // candidate with `tun.enable` rolled back (PUT/warm lanes keep the
    // rest of the committed edit). `keep-alive-*` and `ntp:` resolve
    // from the same document that lands, so a failed PATCH cannot leak
    // the rejected posture even transiently (issue #974, Codex review).
    let final_doc = if tun_result.is_err() {
        rollback_doc
            .map(|mut doc| {
                doc.tun = candidate.tun.take();
                doc
            })
            .unwrap_or(candidate)
    } else {
        candidate
    };
    let keepalive = match meow_config::resolve_outbound_tcp_keepalive(&final_doc) {
        Ok(ka) => Some(ka),
        Err(e) => {
            warn!("outbound keepalive resolution failed at commit: {e}");
            None
        }
    };
    // `ntp:` resolved against the same final document and reconciled once
    // the commit below settles (issue #974 — the worker must never dial
    // through a half-published commit, and the keepalive install above
    // lands before it).
    let ntp_resolved = meow_config::resolve_ntp(&final_doc);

    // Commit point: a rejected candidate never reaches here. ONE
    // synchronous section inside the write guard — no awaits — installs
    // the document, the riding dial globals, the keepalive posture, the
    // selection epoch, the resolver + DNS listener, the route table, the
    // provider registries, the TUN handle and the binding flush together,
    // so a request cancelled anywhere above leaves zero live change and
    // no reader can observe a new document against stale globals or old
    // routes (issue #974 review).
    let PendingPublish { routing, dns } = publish;
    let dns = dns.zip(dns_plan);
    let mut dropped = 0;
    {
        let mut guard = state.raw_config.write();
        // (mihomo re-applies `routing-mark` on every load); a change
        // under pinned managed rules was refused before this.
        meow_proxy::health::set_unified_delay(final_doc.unified_delay.unwrap_or(false));
        meow_common::set_routing_mark(final_doc.routing_mark);
        // `interface-name` re-applies on every load the same way
        // (issue #974); the setter normalizes — trimmed, empty meaning
        // unset.
        meow_common::set_global_interface_name(final_doc.interface_name.as_deref());
        // `global-ua` likewise re-applies on every committed load — only
        // here, after the candidate passed every gate, so a rejected
        // rebuild never mutates the live override (issue #974).
        meow_common::set_global_ua(final_doc.global_ua.as_deref());
        // `tcp-concurrent` on the same lane: the accepted candidate's
        // value (omission resets to the meow-rs default `true`); candidate
        // fetches ran under the previous live policy — only the next
        // candidate run sees this.
        meow_common::dial::set_tcp_concurrent(meow_config::effective_tcp_concurrent(
            final_doc.tcp_concurrent,
        ));
        // `find-process-mode` on the same lane: the accepted candidate's
        // value (omission resets to the upstream default `strict`); flows
        // already mid-resolution keep the mode they read (issue #974).
        state
            .tunnel
            .set_process_lookup_mode(final_doc.find_process_mode.unwrap_or_default());
        if let Some(ka) = keepalive {
            meow_common::set_outbound_tcp_keepalive(ka);
        }
        // DNS install stays ahead of the route swap (a retained `#name`
        // upstream must not outlive its registry cell), but the generation is
        // kept: `dns.respect-rules` is published only *after* the route swap
        // (`publish_respect_rules`), so a dial in between fails closed instead
        // of dialling the new upstreams through the old rule table.
        let dns = if let Some((dns, plan)) = dns {
            install_dns_publish(&state.tunnel, &state.dns_server, &dns, plan);
            Some(dns)
        } else {
            None
        };
        if let Some(routing) = routing {
            // Selection-persistence commit BEFORE the route swap exposes
            // the candidate's groups (issue #974 review): the epoch flip
            // must land before any live `select` can reach the new
            // writers — an off→on select admitted in the gap would be
            // acknowledged but fenced (in-memory only, lost on restart),
            // and an on→off stale writer could still flush to the file.
            // The pending store's adoption rides the same call.
            state
                .tunnel
                .selection_backing()
                .commit(routing.store_selected);
            // The resolver swap precedes the route publish: the swap
            // drops the old `RouteTable` and its dialer-registry cell, so
            // every consumer — the tunnel slot, the host hook, a live
            // `dns.listen` server, every `type: dns` outbound reading the
            // shared cell — must already serve the new generation or
            // chained `#name` upstreams fail closed in between
            // (issue #533 review). The `else` arm covers the lanes that
            // keep the previous route table — PATCH and the forced
            // verbatim fallback — where the committed document's `dns:`
            // verdict (enabled bit included) must still land or a
            // verbatim `dns.enable: false` commit leaves the old enabled
            // generation answering (issue #974 review).
            dropped = match routing.install {
                RouteInstall::KeepTrackedTcp => {
                    state.tunnel.update_routing(
                        routing.proxies,
                        routing.rules,
                        routing.sub_rules,
                        routing.dialer_registry,
                    );
                    0
                }
                RouteInstall::CancelTrackedTcp { mode } => {
                    let n = state.tunnel.reload_routing(
                        routing.proxies,
                        routing.rules,
                        routing.sub_rules,
                        mode,
                        routing.dialer_registry,
                    );
                    if n > 0 {
                        tracing::warn!(
                            connections_dropped = n,
                            "connection closure requested for cold reload"
                        );
                    }
                    n
                }
            };
            // Route table published: the rule-routed dialer can now read a
            // generation that matches the resolver that was just installed.
            if let Some(dns) = &dns {
                publish_respect_rules(dns, &state.tunnel);
            }
            state.tunnel.set_connection_notes(routing.connection_notes);
            meow_tunnel::nftset::install(&state.tunnel, routing.nftset);
            state.tunnel.set_tcp_idle_timeout(routing.tcp_idle_timeout);
            // The candidate's provider sets become the live registries —
            // the rules and DNS `rule-set:` matchers installed above
            // already reference these Arcs (issue #533 review).
            // `commit_registry` publishes the map *and* reconciles the
            // interval refresh loops so providers added, removed, or
            // re-intervalled by this commit gain/lose their task
            // (issue #543).
            state
                .rule_provider_refresh
                .commit_registry(&state.rule_providers, routing.rule_providers);
            commit_proxy_providers(
                &state.proxy_providers,
                &routing.proxy_providers,
                routing.strict,
                routing.raw_proxy_providers.as_ref(),
                &state.proxy_provider_refresh,
            );
            routing.dropped_providers.record();
        } else if let Some(dns) = &dns {
            // No route swap: the live table already matches this generation.
            publish_respect_rules(dns, &state.tunnel);
        }
        // The (re)spawned listener's device already runs — its handle
        // joins the published runtime; a replaced straggler tears down
        // on a detached task since nothing here may await it.
        if let Some(handle) = tun_handle {
            if let Some(prev) = state.tunnel.install_tun_handle(handle) {
                let tunnel = state.tunnel.clone();
                tokio::spawn(async move {
                    tunnel.teardown_tun_handle(prev).await;
                });
            }
        }
        // The adopted binding's flush closes the sessions that predate
        // its interface — after the provider registries so provider
        // member roots resolve against the committed set.
        if let Some(interface_changed) = adopted_binding {
            outbound_binding_adopted(state, interface_changed, tracked_tcp);
        }
        // `profile.store-selected` committed above with the route
        // publish; lanes that reach here without one (the verbatim
        // fallback, a knobs-only PATCH) never carry a flag diff, so
        // nothing remains to retire.
        *guard = final_doc;
        // Reconcile health-check tasks with the committed proxy-group
        // section — groups added get a check, removed abort, changed
        // specs respawn (issue #514). Sync; spawns under the lane lock
        // are cheap.
        state.tunnel.reconcile_health_checks(&specs);
        // `ntp:` reconciles last — after the route publish, DNS install,
        // dial globals, the keepalive posture, and the TUN transition
        // (or its rollback) settle, so the worker never dials a
        // half-published commit (issue #974). The supervisor sees every
        // committed document's resolved service config and restarts
        // only on a real change; a disabled/unchanged section never
        // re-schedules.
        if let Some(reconcile) = &state.ntp_reconcile {
            match ntp_resolved {
                Ok(cfg) => reconcile(cfg),
                Err(e) => warn!("ntp resolution failed at commit: {e}"),
            }
        }
    }

    if geo_schedule_changed {
        warn!(
            "geodata update schedule changed (geo-auto-update / geo-update-interval / \
             geodata.auto-update*): the running schedule is a startup snapshot — \
             restart meow to apply it"
        );
    }
    if controller_changed {
        warn!(
            "external-controller* / external-controller-cors / tls changed: the \
             controller listener surface is a startup snapshot — restart meow to \
             rebind or re-apply it"
        );
    }
    if listeners_changed {
        warn!(
            "listeners: changed (mixed/socks5/http/tproxy/shadowsocks/wireguard/\
             anytls/tun entries): inbounds are a startup snapshot — restart meow \
             to apply the committed listener set"
        );
    }
    logbook::reconfigure(logbook_enable);

    if let Some(new_log_level) = new_log_level {
        let level = new_log_level.as_deref().unwrap_or("info");
        if crate::log_stream::is_valid_log_level(level) {
            if let Err(e) = crate::log_stream::reload_log_level(level) {
                warn!("failed to apply log-level '{level}': {e}");
            }
        } else {
            warn!(
                "unknown log-level '{level}' in PUT /configs — keeping current \
                 filter (expected one of: debug, info, warning, warn, error, silent)"
            );
        }
    }

    // The ledger's sqlite open/close cannot join the synchronous section
    // — it waits on its database — so it runs on the blocking pool, but
    // the lane must hold until the apply lands: answering first would let
    // a 204 acknowledge a `traffic-ledger` switch the old policy has not
    // handed off yet (Codex review). The tuple is re-read from the
    // COMMITTED document rather than a captured candidate, and this lane
    // still holds it — the apply matches the document just installed.
    let ledger = {
        let guard = state.raw_config.read();
        let raw = guard.traffic_ledger.as_ref();
        (
            meow_config::raw::RawTrafficLedger::enabled(raw),
            meow_config::raw::RawTrafficLedger::options(raw),
        )
    };
    let _ = tokio::task::spawn_blocking(move || {
        meow_common::traffic_ledger::reconfigure(ledger.0, ledger.1);
    })
    .await;
    PublishReceipt {
        dropped,
        tun: tun_result,
        dns_bind: Ok(()),
    }
}

/// Record a TUN listener that did not (re)start, at startup or on a config
/// reload, and was turned off.
pub fn tun_failed(message: String) {
    logbook::event(logbook::kind::LISTENER_START, Level::Error, message)
        .subject("tun")
        .record();
}

/// A committed mutation's TUN listener came up with the global-route binding
/// the mutation pre-installed ([`preinstall_global_route_binding`]) — the
/// binding is now the configuration's, for as long as the listener runs.
///
/// When the binding changed the interface in effect (`interface_changed`:
/// the `None → Some(Y)` / `Some(X) → Some(Y ≠ X)` transition read under the
/// lane before the install), sessions opened before it — UDP NAT and
/// listener flows, DNS upstream pools, pooled QUIC/mux/smux sessions of
/// adapters retained across the reload, tracked TCP unless `tracked_tcp`
/// says the routing publish already cancelled it — are not bound to `Y` and
/// would loop into the TUN, so they are flushed
/// ([`Tunnel::flush_for_outbound_interface_change`], issue #695). Proxy
/// provider members are passed as extra roots: a provider no group `use:`s
/// is not reachable from the route table. Nothing opened within this
/// mutation predates the binding — it was installed before the mutation's
/// first dial — and what the flush closes redials bound.
///
/// Runs only after a successful (re)spawn: a rejected mutation or failed
/// spawn leaves no global routes of this configuration for an old session
/// to loop on. Not reached when the pre-install itself failed (the
/// listener's own install then binds only what it dials) or on
/// `Some(X) → None` (global → off removes the routes that could loop).
fn outbound_binding_adopted(
    state: &AppState,
    interface_changed: bool,
    tracked_tcp: TrackedTcp,
) -> Option<meow_tunnel::OutboundFlush> {
    if !interface_changed {
        return None;
    }
    // Collected first: no DashMap shard lock is held across the flush.
    let provider_members: Vec<Arc<dyn meow_common::Proxy>> = state
        .proxy_providers
        .iter()
        .flat_map(|entry| entry.value().proxies())
        .collect();
    Some(
        state
            .tunnel
            .flush_for_outbound_interface_change(tracked_tcp, provider_members),
    )
}

#[derive(Deserialize)]
struct PutConfigsBody {
    path: Option<String>,
    payload: Option<String>,
}

/// Cap on config YAML read via `PUT /configs` (path or base64 payload) so a
/// huge file or special device cannot OOM the daemon.
const MAX_API_CONFIG_BYTES: u64 = 16 * 1024 * 1024;

/// Resolve a `PUT /configs` `path` inside the configured safe roots (home dir
/// or `SAFE_PATHS`), or permit an exact canonical match to the daemon's own
/// startup `config_path` (e.g. `-f /etc/meow/config.yaml`). Returns a uniform
/// error on rejection so outside paths cannot be probed as an existence oracle.
fn resolve_api_config_path(
    requested: &str,
    current_config_path: Option<&str>,
) -> Result<std::path::PathBuf, String> {
    let req_path = std::path::Path::new(requested);
    if let Ok(resolved) = meow_config::resolve_home_contained(req_path) {
        return Ok(resolved);
    }
    if let Some(current) = current_config_path.filter(|s| !s.is_empty()) {
        if let (Ok(canon_req), Ok(canon_cur)) = (
            std::fs::canonicalize(req_path),
            std::fs::canonicalize(current),
        ) {
            if canon_req == canon_cur {
                return Ok(canon_req);
            }
        }
    }
    Err("config path escapes the configured safe roots".to_string())
}

fn read_regular_config_file(path: &std::path::Path) -> Result<String, String> {
    use std::io::Read as _;

    // Pre-check via `stat` (never blocks on FIFOs) so directories on Windows
    // report the clean "must be a regular file" error instead of OS error 5,
    // then re-verify via `fstat` on the O_NONBLOCK-opened fd to close TOCTOU.
    let pre_meta = std::fs::metadata(path).map_err(|e| format!("cannot stat config file: {e}"))?;
    if !pre_meta.is_file() {
        return Err("config path must be a regular file".to_string());
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut opts, libc::O_NONBLOCK);
    let file = opts
        .open(path)
        .map_err(|e| format!("cannot open config file: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat config file: {e}"))?;
    if !meta.is_file() {
        return Err("config path must be a regular file".to_string());
    }
    let mut bytes = Vec::new();
    file.take(MAX_API_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read config file: {e}"))?;
    if bytes.len() as u64 > MAX_API_CONFIG_BYTES {
        return Err(format!(
            "config file exceeds maximum size of {MAX_API_CONFIG_BYTES} bytes"
        ));
    }
    let slice = bytes
        .strip_prefix(b"\xEF\xBB\xBF")
        .unwrap_or(bytes.as_slice());
    std::str::from_utf8(slice)
        .map(ToOwned::to_owned)
        .map_err(|_| "config file is not valid UTF-8".to_string())
}

/// Reject configs submitted over the REST API that request external SIP003
/// executables — matching the untrusted-input gate already enforced for
/// `proxy-providers` and `subscriptions`. Built-in in-process plugins stay
/// allowed.
fn reject_api_external_plugins(raw: &RawConfig) -> Result<(), String> {
    for node in raw.proxies.as_deref().unwrap_or(&[]) {
        if meow_config::proxy_parser::node_selects_external_plugin(node) {
            let name = node.get("name").and_then(|v| v.as_str()).unwrap_or("?");
            let plugin = node.get("plugin").and_then(|v| v.as_str()).unwrap_or("");
            return Err(format!(
                "ss[{name}]: external SIP003 plugin '{plugin}' is not allowed via PUT /configs; \
                 configure external plugins in the local startup config file instead"
            ));
        }
    }
    if let Some(providers) = &raw.proxy_providers {
        for (name, provider) in providers {
            if provider.allow_external_plugin == Some(true) {
                return Err(format!(
                    "proxy-provider '{name}': allow-external-plugin is not allowed via PUT /configs"
                ));
            }
        }
    }
    Ok(())
}

async fn put_configs(
    State(state): State<Arc<AppState>>,
    Query(params): Query<HashMap<String, String>>,
    Json(body): Json<PutConfigsBody>,
) -> Response {
    let force = params.get("force").is_some_and(|v| v == "true");

    // Read (with containment, O_NONBLOCK, regular-file check, and size cap)
    // and parse YAML off the async worker threads.
    let current_config_path = state.config_path.clone();
    let parsed = match (body.path, body.payload) {
        (Some(p), _) => {
            tokio::task::spawn_blocking(move || {
                let resolved = resolve_api_config_path(&p, current_config_path.as_deref())?;
                let yaml = read_regular_config_file(&resolved)?;
                meow_config::parse_raw_yaml(&yaml).map_err(|e| format!("config parse error: {e}"))
            })
            .await
        }
        (_, Some(b64)) => {
            tokio::task::spawn_blocking(move || {
                use base64::engine::general_purpose::STANDARD;
                use base64::Engine as _;
                let bytes = STANDARD
                    .decode(&b64)
                    .map_err(|_| "payload is not valid base64".to_string())?;
                if bytes.len() as u64 > MAX_API_CONFIG_BYTES {
                    return Err(format!(
                        "payload exceeds maximum size of {MAX_API_CONFIG_BYTES} bytes"
                    ));
                }
                let slice = bytes
                    .strip_prefix(b"\xEF\xBB\xBF")
                    .unwrap_or(bytes.as_slice());
                let yaml = std::str::from_utf8(slice)
                    .map_err(|_| "payload is not valid UTF-8".to_string())?;
                meow_config::parse_raw_yaml(yaml).map_err(|e| format!("config parse error: {e}"))
            })
            .await
        }
        _ => {
            return reload_rejected(
                StatusCode::BAD_REQUEST,
                "request body must contain 'path' or 'payload'",
            )
        }
    };

    // YAML syntax check — always 400 even with force=true (per spec).
    // `parse_raw_yaml` applies the nesting-depth guard and merge-key
    // expansion the file-load path gets (issue #648 review).
    let mut raw_config: RawConfig = match parsed {
        Ok(Ok(c)) => c,
        Ok(Err(msg)) => return reload_rejected(StatusCode::BAD_REQUEST, &msg),
        Err(join) => {
            return reload_rejected(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("config parse task failed: {join}"),
            )
        }
    };

    if let Err(msg) = reject_api_external_plugins(&raw_config) {
        return reload_rejected(StatusCode::BAD_REQUEST, &msg);
    }
    if let Err(e) = meow_config::validate_external_ui_name(raw_config.external_ui_name.as_deref()) {
        return reload_rejected(StatusCode::BAD_REQUEST, &e.to_string());
    }

    // Duplicate `subscriptions:` names must never commit — not even under
    // `?force=true`: they split `applied-*` contribution bookkeeping
    // between same-named entries, and the persisted file would then fail
    // the next boot's rebuild-time dup check (issue #640 review).
    {
        let mut seen = std::collections::HashSet::new();
        if raw_config
            .subscriptions
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .any(|s| !seen.insert(s.name.as_str()))
        {
            return reload_rejected(StatusCode::BAD_REQUEST, "duplicate subscription name");
        }
    }

    // Enter the mutation lane before the first network I/O this candidate
    // triggers — the ECH pre-resolution below — so its global-route binding
    // can be installed first (issue #695): a candidate that turns on, or
    // re-targets, `tun.auto-route: global` must have every socket it
    // creates bound, and the registry may only be touched in the lane. The
    // cost is that a slow ECH lookup now also queues sibling mutations;
    // this cold path already holds the lane across the rebuild's provider
    // fetches, which dominate it. (The warm-path writers — subscription
    // add/refresh — keep resolving before the lane: they never change
    // `tun:`, so the running listener's binding already covers them.)
    let mutation = CONFIG_MUTATION.lock().await;
    // Compare YAML fields to preserve reloads with a startup secret override.
    let secret_changed = {
        let live = state.raw_config.read();
        raw_config.secret.as_deref().unwrap_or_default()
            != live.secret.as_deref().unwrap_or_default()
    };
    if secret_changed {
        return reload_rejected(
            StatusCode::BAD_REQUEST,
            "changing the controller secret requires a restart",
        );
    }

    // Dropped on every rejection below, restoring the running listener's
    // binding; a TUN (re)spawn in the reconcile adopts it instead.
    if let Some(msg) = routing_mark_change_refused(&raw_config) {
        return reload_rejected(StatusCode::BAD_REQUEST, &msg);
    }
    // One effective TUN, unbypassable by `force` like the lan-ACL gate:
    // a candidate enabling `tun:` while a named `type: tun` device holds
    // the slot — or whose own document stages one — must not bind,
    // mutate, or persist.
    if let Some(msg) = named_tun_enable_blocked(&state, &raw_config) {
        return reload_rejected(StatusCode::BAD_REQUEST, &msg);
    }
    // Document-shape admission, unbypassable by `?force` and placed
    // BEFORE the rebuild's force early-return (which commits `raw_config`
    // when nothing builds — a check after that arm could not gate the
    // persisted document): the lan ACL and the `listeners:` shape —
    // duplicate names/ports, `rule:` blocks, the one-TUN checks —
    // are properties of the document itself, so they must never be
    // committed malformed the way an environment failure may. Feature
    // gates are split below: gates that only decide whether this build can
    // bind right now stay degradable, while anytls/vless are hard-rejected
    // because persisting an unservable entry breaks the next startup.
    if let Err(e) = meow_config::resolve_lan_acl(&raw_config) {
        return reload_rejected(
            StatusCode::BAD_REQUEST,
            &format!("lan ACL config error: {e}"),
        );
    }
    let named_listeners = match meow_config::resolve_named_listeners(&raw_config) {
        Ok(named) => named,
        Err(e) => {
            return reload_rejected(
                StatusCode::BAD_REQUEST,
                &format!("listeners config error: {e}"),
            )
        }
    };
    // The `type: anytls`/`type: vless` feature gates are unbypassable,
    // unlike the degradable gate below: a persisted entry this build cannot
    // serve fails the NEXT boot's `ensure_inbounds_supported` hard-check, so
    // committing it is a Class-A defect like malformed shape — reject it
    // identically even under `?force`.
    let gate = state.listener_gate();
    if let Some(l) = named_listeners.iter().find(|l| {
        matches!(
            l.spec,
            meow_config::ListenerSpec::Anytls(_) | meow_config::ListenerSpec::Vless(_)
        ) && gate(&l.spec).is_some()
    }) {
        let feature = gate(&l.spec).expect("find() already selected a missing feature");
        return reload_rejected(
            StatusCode::BAD_REQUEST,
            &format!(
                "listener '{}' (type {}) requires cargo feature '{feature}', \
                 which this build lacks — refusing to persist a config the next \
                 startup could not serve",
                l.name,
                l.spec.type_name()
            ),
        );
    }
    // VLESS security identity is a startup snapshot too: validate the same
    // certificate/key pair and REALITY parameters before commit, without
    // binding sockets or contacting the cover. `force` cannot waive this —
    // unlike an environment failure, a bad identity can never boot as written.
    for l in &named_listeners {
        if let meow_config::ListenerSpec::Vless(cfg) = &l.spec {
            if let Err(e) = meow_config::validate_vless_security_identity(&cfg.security) {
                return reload_rejected(
                    StatusCode::BAD_REQUEST,
                    &format!("listener '{}': invalid vless security: {e}", l.name),
                );
            }
        }
    }
    // A `listeners[].proxy` target the document itself never declares —
    // not a `proxies:`/`proxy-groups:` name or a built-in — is a
    // document-shape defect too: provider members are not registry keys,
    // so the name can never resolve no matter how the build goes. Refused
    // even when `force` would otherwise commit a candidate nothing builds
    // (the map-level check inside the rebuild gates declared names that
    // merely failed to build — that failure is environment, not shape).
    if let Some(msg) = meow_config::listener_proxy_target_shape_err(&raw_config) {
        return reload_rejected(StatusCode::BAD_REQUEST, &msg);
    }
    // Errors `force` pushed past, for the logbook.
    let mut forced: Vec<String> = Vec::new();

    // Local shape/range gates BEFORE the first candidate network work
    // (issue #974): the ECH pre-resolution below opens sockets — a
    // defect these resolvers would catch must reject the request before
    // that, not after. Each gate also has to land before the rebuild's
    // force early-return, which commits `raw_config` when nothing
    // builds — a check placed after that arm could not gate the
    // persisted document.
    //
    // `tcp-idle-timeout`: the rebuild never sees general fields, so its
    // ceiling must gate persistence here — committed unchecked, the next
    // boot's `build_config` would hard-error on a value this PUT
    // accepted. `force` keeps the running bound, the same degrade the
    // dns arm applies below — AND normalizes the committed field to that
    // bound: the warm-path commits (`commit_raw_candidate` →
    // `apply_raw_to_tunnel`) re-resolve this field on every mutation, so
    // persisting the invalid value would make every later unrelated
    // PATCH fail with this same error.
    let tcp_idle_timeout = match resolve_tcp_idle_timeout(&raw_config) {
        Ok(timeout) => timeout,
        Err(msg) => {
            if force {
                tracing::error!("config reload forced despite {msg}");
                forced.push(msg);
                let running = state.tunnel.inner().tcp_idle_timeout();
                // Rewrite the invalid value to what is actually running —
                // semantically equivalent for the next boot's
                // `build_config` (0 = disabled) and boot-valid by
                // construction.
                raw_config.tcp_idle_timeout = Some(running.map_or(0, |d| d.as_secs()));
                running
            } else {
                return reload_rejected(StatusCode::BAD_REQUEST, &msg);
            }
        }
    };

    // `tcp-keepalive*`: same boot-validity contract. The resolved posture
    // is a startup snapshot like `listeners:` (no hot-apply), so under
    // `force` there is no running value to keep — the degrade is warn +
    // commit, matching the listeners arm. Unlike `tcp-idle-timeout` the
    // committed value is NOT normalized (nothing running to normalize
    // to): a forced bad value can still reach `save_config` and
    // hard-error the next boot, the same exposure `listeners:`/`tun:`
    // already carry.
    if let Err(e) = meow_config::resolve_tcp_keepalive(&raw_config) {
        if force {
            tracing::error!("config reload forced despite {e}");
            forced.push(e.to_string());
        } else {
            return reload_rejected(StatusCode::BAD_REQUEST, &e.to_string());
        }
    }

    // `keep-alive-*` semantic admission — unbypassable by `?force` like
    // the document-shape gates: the outbound socket policy is installed
    // at commit, so a candidate that cannot resolve it must never
    // persist. `keep-alive-idle`/`-interval` hold 0–32767 s even under
    // `disable-keep-alive` (negative values already failed raw parse).
    if let Err(e) = meow_config::resolve_outbound_tcp_keepalive(&raw_config) {
        return reload_rejected(StatusCode::BAD_REQUEST, &e.to_string());
    }

    // `ntp:` semantic admission on the same unbypassable footing
    // (issue #974): ranges and server shape are validated even when the
    // section is disabled, and the supervisor is reconciled at commit,
    // so a candidate that cannot resolve must never persist. The named
    // `dialer-proxy` target additionally resolves against the built
    // candidate inside `rebuild_from_raw_impl` — under the verbatim
    // fallback below the change-gate refuses an `ntp:` diff instead.
    if let Err(e) = meow_config::resolve_ntp(&raw_config) {
        return reload_rejected(StatusCode::BAD_REQUEST, &format!("ntp config error: {e}"));
    }

    // `global-ua`: it is validated inside `rebuild_from_raw_impl`, but
    // under `force` a candidate whose strict and lenient rebuilds both
    // fail commits `raw_config` verbatim — and the value is re-validated
    // on every warm mutation (`commit_raw_candidate` →
    // `apply_raw_to_tunnel`) and on the next boot's `build_config`, so
    // persisting an invalid UA would latch every later mutation to a 400
    // and fail the reload. Under `force`, rewrite it to the live
    // override — boot-valid by construction (None clears, matching
    // `set_global_ua`'s own normalization).
    if let Err(e) = meow_config::validate_global_ua(raw_config.global_ua.as_deref()) {
        if force {
            tracing::error!("config reload forced despite {e}");
            forced.push(e.to_string());
            raw_config.global_ua = meow_common::global_ua().map(|ua| ua.to_string());
        } else {
            return reload_rejected(StatusCode::BAD_REQUEST, &e.to_string());
        }
    }

    // The geo schedule resolves inside `parse_geodata`, which the rebuild
    // reaches only when it gets that far — a forced fallback would commit
    // the verbatim poison and the next boot's `build_config` hard-errors
    // on it. So the gate is unconditional (like duplicate subscription
    // names): `force` cannot push an invalid effective interval through.
    if let Err(e) = meow_config::geodata::parse_geodata(&raw_config) {
        return reload_rejected(
            StatusCode::BAD_REQUEST,
            &format!("geodata config error: {e}"),
        );
    }

    // A `tun:` section the listener cannot parse must be rejected before
    // commit (issue #543): admitted unchecked, the reconcile's restart
    // would tear down a healthy listener and only then fail the spawn-side
    // parse — leaving TUN down on a 204. `force` degrades to an error log
    // like the dns arm below; the restart's rollback still prevents a
    // false `enable`. This is a raw-level gate (section + `max-connections`
    // + `fake-ip-range` — no built artifacts), so it runs with the other
    // local gates BEFORE the ECH pre-resolution opens sockets.
    if let Err(e) = meow_config::parse_tun_config(
        raw_config.tun.as_ref(),
        raw_config.max_connections,
        raw_config.fake_ip_range(),
    ) {
        if force {
            tracing::error!("config reload forced despite tun config error: {e}");
            forced.push(format!("tun config error: {e}"));
        } else {
            return reload_rejected(StatusCode::BAD_REQUEST, &format!("tun config error: {e}"));
        }
    }

    let preinstalled = preinstall_global_route_binding(
        &raw_config,
        PreinstallScope::Mutation {
            named_tun_running: matches!(
                state.tunnel.tun_owner(),
                Some(meow_tunnel::TunOwner::Named(_))
            ),
        },
    );
    // `smux:`/`mux:` blocks on the static leaves are the last local
    // shape check before candidate network work — a malformed one must
    // reject here, before the ECH pre-resolution opens sockets
    // (issue #974 review). The gate mirrors the parse's strictness: a
    // bad block is a node-level defect, so only `strict` rejects the
    // document — and under `?force` it degrades leniently like every
    // other strict defect class (the ECH retry just below): the lenient
    // rebuild binds the node dead and the PUT commits.
    if let Err(e) = meow_config::proxy_parser::check_mux_shape(
        &raw_config,
        raw_config.strict.unwrap_or(false) && !force,
    ) {
        return reload_rejected(StatusCode::BAD_REQUEST, &e);
    }
    // Pre-resolve any DNS-sourced ECH configs into inline base64. Under
    // `force`, a strict-ECH defect is retried leniently so it degrades the
    // same way as every other strict defect class (issue #533 review).
    if let Some(ps) = raw_config.proxies.as_mut() {
        if let Err(e) =
            meow_config::ech_dns::preresolve_ech(ps, raw_config.strict.unwrap_or(false)).await
        {
            if !force {
                return reload_rejected(StatusCode::BAD_REQUEST, &format!("{e} (strict mode)"));
            }
            tracing::warn!("config reload: {e}; retrying ECH preresolve leniently under force");
            forced.push(e.to_string());
            let _ = meow_config::ech_dns::preresolve_ech(ps, false).await;
        }
    }

    // Contribution tracking is authoritative, never document-trusted
    // (issue #640 review): subscriptions the PUT document keeps (same
    // name + same URL) inherit the live `applied-*` sets — without this
    // a PUT that omits the bookkeeping fields would orphan tracking and
    // remote-dropped nodes could never be removed again. Entries whose
    // URL changed are a different feed: their claims start empty —
    // trusting document-supplied sets there would let a stale or crafted
    // `applied-*` mark user content for removal.
    let prior_rules = {
        let live = state.raw_config.read();
        let live_subs = live.subscriptions.as_deref().unwrap_or(&[]);
        if let Some(new_subs) = raw_config.subscriptions.as_mut() {
            for new in new_subs.iter_mut() {
                match live_subs
                    .iter()
                    .find(|o| o.name == new.name && o.url == new.url)
                {
                    Some(old) => {
                        new.applied_proxies = old.applied_proxies.clone();
                        new.applied_groups = old.applied_groups.clone();
                        new.applied_rules = old.applied_rules.clone();
                    }
                    None => {
                        new.applied_proxies.clear();
                        new.applied_groups.clear();
                        new.applied_rules.clear();
                    }
                }
            }
        }
        live.rules.clone().unwrap_or_default()
    };
    // The document may rewrite the sections independently of the
    // subscriptions it keeps — clamp claims to entries that actually
    // made it into the PUT, and invalidate claims whose surviving copies
    // can no longer be proven feed-owned (issue #1062 review: deleting
    // one occurrence of a feed/operator duplicate must not transfer the
    // feed's leniency to whichever copy survives).
    meow_config::subscription::reconcile_contribution_claims(&mut raw_config, &prior_rules);

    // Semantic rebuild (proxy/rule parsing). Share the tunnel's resolver
    // slot so the rebuilt map's DIRECT adapter tracks later
    // `set_resolver` swaps (issue #514).
    let resolver_slot = state.tunnel.resolver_slot();
    let providers: std::collections::HashMap<_, _> = state
        .proxy_providers
        .iter()
        .map(|entry| (entry.key().clone(), Arc::clone(entry.value())))
        .collect();
    let cache_dir = state
        .config_path
        .as_deref()
        .filter(|p| !p.is_empty())
        .map(meow_config::resource_cache_dir_for_config_path);
    // When the strict rebuild fails and `force` retries leniently, the
    // DNS reconcile below must parse with the SAME effective strictness —
    // a `#name` reference to a proxy the lenient build dropped is a hard
    // error under `strict: true` but resolvable under the mode that
    // actually built `proxies` (issue #533 review).
    let mut dns_raw: Option<RawConfig> = None;
    let result = match rebuild_from_raw_runtime_async(
        raw_config.clone(),
        Arc::clone(&resolver_slot),
        providers.clone(),
        cache_dir.clone(),
        state.provider_dialer_registry.clone(),
        state.tunnel.selection_backing(),
        state.tunnel.dns_outbound_cell(),
        None,
    )
    .await
    {
        Ok(r) => Some(r),
        Err(e) => {
            if force {
                // `force` overrides `strict`: retry the rebuild leniently so
                // a strict-only defect doesn't wipe routing with an empty
                // `Default` result (issue #533 review). The retry prefetches
                // rule-provider payloads a second time — the failed build's
                // snapshot is discarded with it, so "one fetch per commit"
                // holds per *build*, not per request (issue #543 review).
                tracing::error!(
                    "config reload: rebuild failed ({e}); retrying leniently under force"
                );
                // Force degrades unrelated sections, never the rule-admission
                // policy the document will persist. Validate that policy
                // independently before the retry: the rebuild may stop on a
                // proxy/DNS defect before it ever reaches rule parsing, and
                // the verbatim fallback below must not become a persistence
                // bypass (issue #1062).
                let admission_raw = raw_config.clone();
                let admission_cache_dir = cache_dir.clone();
                let admission = match tokio::task::spawn_blocking(move || {
                    meow_config::validate_rule_admission_candidate(
                        &admission_raw,
                        admission_cache_dir.as_deref(),
                    )
                })
                .await
                {
                    Ok(admission) => admission,
                    Err(join) => {
                        return reload_rejected(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            &format!("rule admission validation task failed: {join}"),
                        );
                    }
                };
                if let Err(rule_err) = admission {
                    return reload_rejected(
                        StatusCode::BAD_REQUEST,
                        &format!("forced config violates rule admission policy: {rule_err}"),
                    );
                }
                forced.push(e.to_string());
                let mut lenient = raw_config.clone();
                lenient.strict = Some(false);
                match rebuild_from_raw_runtime_async(
                    lenient.clone(),
                    resolver_slot,
                    providers,
                    cache_dir.clone(),
                    state.provider_dialer_registry.clone(),
                    state.tunnel.selection_backing(),
                    state.tunnel.dns_outbound_cell(),
                    Some(meow_config::RuleAdmissionOverride {
                        strict: meow_config::effective_rule_strict(raw_config.strict),
                        strict_key_present: raw_config.strict.is_some(),
                    }),
                )
                .await
                {
                    Ok(r) => {
                        dns_raw = Some(lenient);
                        Some(r)
                    }
                    Err(e2) => {
                        tracing::error!(
                            "forced config reload still failed: {e2}; keeping previous routing"
                        );
                        // The lenient build is the most permissive one the
                        // next startup can run, so when its failure IS the
                        // built-map `ntp.dialer-proxy` gate the verdict is
                        // authoritative: the document can never boot as
                        // written. The verbatim fallback cannot re-judge it —
                        // its mirror parses with external plugin spawns
                        // suppressed, so a node dead only because its plugin
                        // never started constructs fine there and the gate
                        // would pass a startup-fatal document (codex r3).
                        if e2.chain().any(
                            <dyn std::error::Error + 'static>::is::<
                                meow_config::NtpDialerTargetRejection,
                            >,
                        ) {
                            return reload_rejected(
                                StatusCode::BAD_REQUEST,
                                &format!(
                                    "config validation failed under force, and the failure \
                                     is the candidate's ntp.dialer-proxy gate — a document \
                                     the build itself rejected there cannot be committed \
                                     verbatim: {e2}"
                                ),
                            );
                        }
                        // Same authoritative-verdict treatment for rule
                        // admission (issue #1062 review): the retry parsed
                        // the candidate's rules under the policy the document
                        // will persist, so this failure re-occurs verbatim at
                        // the next boot — it is not an unrelated defect force
                        // may degrade, and the fallback must not launder it
                        // into a commit. The pre-retry admission validation
                        // already judges the same policy; this is the
                        // defense-in-depth backstop for any divergence.
                        if e2.chain().any(
                            <dyn std::error::Error + 'static>::is::<
                                meow_config::RuleAdmissionRejection,
                            >,
                        ) {
                            return reload_rejected(
                                StatusCode::BAD_REQUEST,
                                &format!(
                                    "config validation failed under force, and the failure                                      is the candidate's rule admission — a document the                                      build itself rejected there cannot be committed                                      verbatim: {e2}"
                                ),
                            );
                        }
                        forced.push(e2.to_string());
                        None
                    }
                }
            } else {
                return reload_rejected(
                    StatusCode::BAD_REQUEST,
                    &format!("config validation error: {e}"),
                );
            }
        }
    };
    let Some(result) = result else {
        // The force contract accepts the config even when nothing in it
        // builds — persist the raw config but keep the previous routing,
        // resolver, and provider registries untouched. One limit (issue
        // #974): the verbatim commit installs live policy from the
        // candidate, so a fallback that would *change* an effective
        // profile/NTP/outbound-keepalive knob claims a switch it never
        // earned — reject rather than publish.
        let ntp_candidate = {
            let committed = state.raw_config.read();
            let profile_changed = meow_config::resolve_profile(&committed)
                != meow_config::resolve_profile(&raw_config);
            let keepalive_changed = match (
                meow_config::resolve_outbound_tcp_keepalive(&committed),
                meow_config::resolve_outbound_tcp_keepalive(&raw_config),
            ) {
                (Ok(old), Ok(new)) => old != new,
                _ => true,
            };
            // `ntp:` on the same footing — compared on its effective
            // service config (`enable` gates the rest), the shape the
            // supervisor's reconcile actually sees.
            let ntp_changed = match (
                meow_config::resolve_ntp(&committed),
                meow_config::resolve_ntp(&raw_config),
            ) {
                (Ok(old), Ok(new)) => old.enable.then_some(old) != new.enable.then_some(new),
                _ => true,
            };
            // And the TUN reconcile: the verbatim commit below still runs
            // `swap_config_and_reconcile_tun`, but with the PREVIOUS
            // routing and resolver — an `enable` flip or a restart-worthy
            // `tun:`/`fake-ip-range` diff would (re)spawn the device on a
            // document whose pool geometry the kept resolver does not
            // implement. The raw-checkable listener-dep half is already
            // gated unconditionally above (`listener_proxy_target_shape_err`
            // + `resolve_named_listeners`); the live-state half cannot be
            // proven without a built candidate, so refuse it (issue #974).
            let tun_changed = tun_transition_pending(&committed, &raw_config);
            // `find-process-mode` is the same class: the commit installs
            // the candidate's mode on the tunnel's live policy (issue
            // #974 review).
            let fpm_changed = committed.find_process_mode.unwrap_or_default()
                != raw_config.find_process_mode.unwrap_or_default();
            if profile_changed || keepalive_changed || ntp_changed || tun_changed || fpm_changed {
                return reload_rejected(
                    StatusCode::BAD_REQUEST,
                    "config validation failed under force, and the candidate \
                     changes an effective profile/ntp/outbound-keepalive/tun/\
                     find-process-mode policy — the fallback would claim a \
                     switch it cannot apply; fix the defect and retry",
                );
            }
            meow_config::resolve_ntp(&raw_config).ok()
        };
        // `sub-rules:` has no lenient arm — every block parse is strict,
        // so a structurally broken section committed verbatim would fail
        // the next boot and every warm mutation until then. Gate it like
        // the other document checks; declared rule-provider names stand
        // in for sets the failed builds could not produce (their
        // availability is environment, not shape) — issue #974 review.
        let stand_ins: meow_rules::RuleSets = raw_config
            .rule_providers
            .as_ref()
            .map(|providers| {
                providers
                    .keys()
                    .map(|name| {
                        let set: Arc<dyn meow_rules::RuleSet> =
                            Arc::from(meow_rules::build_rule_set(
                                meow_rules::RuleSetBehavior::Classical,
                                &[],
                                &meow_rules::ParserContext::empty(),
                            ));
                        (name.clone(), set)
                    })
                    .collect()
            })
            .unwrap_or_default();
        let shape_ctx = meow_rules::ParserContext {
            geoip: Some(Arc::new(meow_rules::country_index::CountryIndex::default())),
            asn: Some(Arc::new(meow_rules::asn_index::AsnIndex::default())),
            geosite: None,
        };
        // Run unconditionally — the rebuild's undefined-block gate does
        // too (a `SUB-RULE` reference with no `sub-rules:` section fails
        // the next boot the same way). The resolved blocks also feed the
        // REMATCH-NAME check below, whose conditional
        // `SUB-RULE,(cond),<name>` lines only parse block-aware
        // (issue #974).
        let empty_sub_map = HashMap::new();
        let shape_blocks = match meow_config::sub_rules_parser::check_sub_rules_shape(
            raw_config.rules.as_deref().unwrap_or(&[]),
            raw_config.sub_rules.as_ref().unwrap_or(&empty_sub_map),
            &stand_ins,
            &shape_ctx,
        ) {
            Ok(blocks) => blocks,
            Err(e) => {
                return reload_rejected(
                    StatusCode::BAD_REQUEST,
                    &format!(
                        "config validation failed under force, and the candidate's \
                              sub-rules are structurally unsafe to commit verbatim: {e}"
                    ),
                );
            }
        };
        // The rematch pair is strict in both modes the same way — a
        // malformed `type: rematch` action or `REMATCH-NAME` predicate
        // committed verbatim would hard-fail the next boot. Check them
        // with or without a `sub-rules:` section; rule lines go through
        // the build's block-aware parser, so a `(cond)` inside
        // `SUB-RULE` and the legs inside logic groups get the same
        // verdict as the build did (issue #974).
        for node in raw_config.proxies.as_deref().unwrap_or(&[]) {
            if node.get("type").and_then(|v| v.as_str()) == Some("rematch") {
                if let Err(e) = meow_config::proxy_parser::check_rematch_node(node) {
                    return reload_rejected(
                        StatusCode::BAD_REQUEST,
                        &format!(
                            "config validation failed under force, and the candidate's \
                             rematch nodes are structurally unsafe to commit verbatim: {e}"
                        ),
                    );
                }
            }
        }
        // `type: dns` carries the same verbatim-commit obligation: the
        // force path never ran the build's structural gate, so a dns node
        // missing `name` must be refused here — everything else the type
        // tolerates by contract (issue #974).
        for node in raw_config.proxies.as_deref().unwrap_or(&[]) {
            if node.get("type").and_then(|v| v.as_str()) == Some("dns") {
                if let Err(e) = meow_config::proxy_parser::check_dns_node(node) {
                    return reload_rejected(
                        StatusCode::BAD_REQUEST,
                        &format!(
                            "config validation failed under force, and the candidate's \
                             dns nodes are structurally unsafe to commit verbatim: {e}"
                        ),
                    );
                }
            }
        }
        // The name set the edges are judged against is the map the build
        // produces — last-wins and built-in shadows included — not every
        // raw `type: rematch` declaration: a rematch shadowed by a later
        // same-named transport never becomes the leaf a member or
        // `dialer-proxy` binds (issue #974).
        let rematch_names =
            meow_config::declared_rematch_names(raw_config.proxies.as_deref().unwrap_or(&[]));
        // `type: dns` leaves fail the same two contracts a rematch does —
        // neither can front a `dialer-proxy` hop nor carry a relay leg
        // (issue #974) — so the edge/membership sweeps judge the union.
        let dns_names =
            meow_config::declared_dns_names(raw_config.proxies.as_deref().unwrap_or(&[]));
        let non_transport_names =
            |name: &str| rematch_names.contains(name) || dns_names.contains(name);
        // The reverse edge is the same hard defect the build's
        // `apply_dialer_proxies_validate` reports: a `dialer-proxy`
        // naming a statically known rematch leaf can never carry the
        // hop — a rematch re-enters routing, it does not dial. Judge the
        // edges that will actually bind — last-wins dedupe, built-in
        // shadows and rematch nodes skipped like the build does — not
        // every raw `dialer-proxy` key (issue #974).
        match meow_config::declared_dialer_edges(raw_config.proxies.as_deref().unwrap_or(&[])) {
            Ok(edges) => {
                for (_, dialer) in edges {
                    if non_transport_names(dialer.as_str()) {
                        return reload_rejected(
                            StatusCode::BAD_REQUEST,
                            &format!(
                                "config validation failed under force, and the candidate's \
                                 dialer-proxy edges are structurally unsafe to commit verbatim: \
                                 dialer-proxy '{dialer}' is a control/resolver leaf",
                            ),
                        );
                    }
                }
            }
            Err(e) => {
                return reload_rejected(
                    StatusCode::BAD_REQUEST,
                    &format!(
                        "config validation failed under force, and the candidate's \
                         dialer-proxy edges are structurally unsafe to commit verbatim: {e}"
                    ),
                );
            }
        }
        // Relay membership is the same hard defect the build reports at
        // `rebuild_from_raw`: a relay hop must dial and a rematch leaf
        // never does — both a static `proxies:` member and an
        // `include-all-proxies` expansion picking a declared leaf.
        // A *group* member's dynamic rematch pick is the probe's
        // business instead, exactly as in the build (issue #974).
        for group in raw_config.proxy_groups.as_deref().unwrap_or(&[]) {
            if group.group_type != "relay" {
                continue;
            }
            for member in group.proxies.as_deref().unwrap_or(&[]) {
                // Untrimmed like the build's `proxies.get(member)` — a
                // padded member name the registry never binds must not
                // collide with a leaf it never becomes.
                if non_transport_names(member.as_str()) {
                    return reload_rejected(
                        StatusCode::BAD_REQUEST,
                        &format!(
                            "config validation failed under force, and the candidate's \
                             relay groups are structurally unsafe to commit verbatim: \
                             relay group '{}' member '{member}' is a control/resolver \
                             leaf",
                            group.name,
                        ),
                    );
                }
            }
            if group.include_all_proxies.unwrap_or(false) {
                let leaf = rematch_names.iter().chain(dns_names.iter()).next();
                if let Some(leaf) = leaf {
                    return reload_rejected(
                        StatusCode::BAD_REQUEST,
                        &format!(
                            "config validation failed under force, and the candidate's \
                             relay groups are structurally unsafe to commit verbatim: \
                             relay group '{}' include-all-proxies supplies \
                             control/resolver leaf '{leaf}'",
                            group.name,
                        ),
                    );
                }
            }
        }
        for line in raw_config.rules.as_deref().unwrap_or(&[]) {
            if !meow_rules::line_mentions_rematch_name(line) {
                continue;
            }
            if let Err(e) = meow_config::rule_parser::parse_one_rule_or_subrule(
                line,
                &stand_ins,
                &shape_ctx,
                &shape_blocks,
            ) {
                return reload_rejected(
                    StatusCode::BAD_REQUEST,
                    &format!(
                        "config validation failed under force, and the candidate's \
                         REMATCH-NAME rules are structurally unsafe to commit verbatim: {e}"
                    ),
                );
            }
        }
        // The leaf/group duplicate-name gate is the same hard defect the
        // build reports: a failed static leaf still occupies its name as a
        // placeholder, so a same-named group collides with it at startup
        // exactly as a live leaf does. With no built candidate the mirror
        // predicts occupancy from the candidate's own declarations — a
        // document it rejects can never start up cleanly (codex review r1:
        // the fallback committed it, and the next config-save persisted a
        // startup-fatal document). Same blocking-pool discipline as the
        // NTP mirror below: the prediction runs constructor dry-runs.
        // An unchanged `ntp:` block escapes the diff gate even when
        // the candidate deleted the dialer target itself — committing
        // it verbatim would persist a reference the next startup's
        // built-map check hard-fails. With no built candidate the
        // name can only be proven against the candidate's own
        // declared proxies/groups (issue #974 review). The declared
        // provider mirror canonicalizes safe paths — real filesystem
        // reads — so it runs on the blocking pool, after the raw read
        // guard above has dropped.
        {
            let raw = raw_config.clone();
            let dir = cache_dir.clone();
            let checked = tokio::task::spawn_blocking(move || {
                meow_config::check_declared_group_name_conflicts(&raw)?;
                if let Some(ntp) = ntp_candidate {
                    meow_config::check_ntp_dialer_target_declared(&ntp, &raw, dir.as_deref())?;
                }
                Ok::<(), anyhow::Error>(())
            })
            .await;
            match checked {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    return reload_rejected(StatusCode::BAD_REQUEST, &e.to_string());
                }
                Err(e) => {
                    return reload_rejected(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("declared document checks failed: {e}"),
                    );
                }
            }
        }
        let prior_resolver = state.tunnel.resolver();
        // The committed document's `dns:` verdict must still land on the
        // verbatim lane: it keeps the previous route table but a skipped
        // publish leaves the old resolver generation — `dns.enable: false`
        // in particular — answering forever, and a later same-inputs PUT
        // short-circuits on `dns_inputs_equal` so it can never reconcile
        // (issue #974 review). Rebuild against the KEPT proxies, provider
        // map and the live route table's own dialer-registry cell; a
        // rebuild failure rejects rather than committing a `dns:` section
        // nothing can serve.
        let verbatim_dns = {
            let live_route = state.tunnel.route_snapshot();
            // Cloned rather than holding the read guard across the await —
            // the commit's `commit_registry` write would deadlock on it.
            let rule_providers = state.rule_providers.read().clone();
            match reconcile_dns_config(
                &state.raw_config,
                &raw_config,
                state.config_path.as_deref(),
                live_route.proxies.as_ref(),
                Some(&rule_providers),
                None,
                Some(Arc::clone(&prior_resolver)),
                Some(&live_route.dialer_registry),
            )
            .await
            {
                Ok(dns) => dns,
                Err((code, msg)) => return reload_rejected(code, &msg),
            }
        };
        // No `reload_routing` ran, so tracked TCP predating the binding
        // is still live. A TUN that fails to come up is rolled back and
        // recorded there; the document is committed, so the PUT succeeds.
        let (_lane, receipt) = run_owned_mutation(&state, mutation, |state| async move {
            swap_config_and_reconcile_tun(
                &state,
                raw_config,
                PendingPublish {
                    routing: None,
                    dns: verbatim_dns,
                },
                prior_resolver,
                preinstalled,
                TrackedTcp::Cancel,
                None,
            )
            .await
        })
        .await;
        if let Err(msg) = receipt.dns_bind {
            return reload_rejected(StatusCode::SERVICE_UNAVAILABLE, &msg);
        }
        logbook::event(
            logbook::kind::CONFIG_RELOAD,
            Level::Error,
            format!(
                "Saved the forced config, but nothing in it built; kept the previous routing: {}",
                forced.join("; ")
            ),
        )
        .field("error", forced.join("; "))
        .record();
        return StatusCode::NO_CONTENT.into_response();
    };
    let meow_config::RebuildResult {
        proxies,
        rules,
        sub_rules,
        dialer_registry,
        rule_providers,
        proxy_providers,
        prefetched_payloads,
        dropped_providers,
    } = result;

    // Same admission contract for `sniffer:` (review #887): the TUN
    // carries the parsed `SnifferConfig` it was spawned with, and a
    // section `spawn_tun_from_raw` cannot parse fails the same restart a
    // sniffer diff triggers — tearing a healthy listener down on a 204
    // exactly as an unparsable `tun:` did before its gate. `force`
    // degrades the same way; the restart's rollback still prevents a
    // false `enable`. The rebuild never sees this section either, so it
    // must gate here — committed unchecked, the next boot's
    // `build_config` would hard-error on a value this PUT accepted.
    // Still ahead of `reconcile_dns_config` so a doomed PUT cannot
    // trigger that path's provider-registry side effects.
    if let Err(e) = meow_config::sniffer_config_from_raw(&raw_config) {
        if force {
            tracing::error!("config reload forced despite sniffer config error: {e}");
            forced.push(format!("sniffer config error: {e}"));
        } else {
            return reload_rejected(
                StatusCode::BAD_REQUEST,
                &format!("sniffer config error: {e}"),
            );
        }
    }

    // The listener *shape* was already gated unconditionally above; what
    // remains is the feature gate — whether THIS build serves a declared
    // type (e.g. `type: shadowsocks` without `listener-shadowsocks`), an
    // environment property `force` degrades like the other rebuild
    // failures. Listeners are still a startup snapshot (no hot-reload),
    // this only gates persistence.
    if let Err(e) = crate::ensure_listeners_supported(&named_listeners, state.listener_gate()) {
        if force {
            tracing::error!("config reload forced despite listeners config error: {e}");
            forced.push(format!("listeners config error: {e}"));
        } else {
            return reload_rejected(
                StatusCode::BAD_REQUEST,
                &format!("listeners config error: {e}"),
            );
        }
    }

    // The prospective-route dependency sweep — hard even under `force`:
    // the candidate's own `listeners[].proxy`/`rule` references and every
    // still-running listener's overrides must resolve against this map,
    // or publishing would strand a live inbound (a PUT removing both the
    // listener AND its dependency still has the running listener holding
    // the reference). Before the DNS rebuild dials and before
    // `reload_routing` publishes.
    if let Err((status, msg)) = listener_route_deps_guard(
        &state.listeners,
        &raw_config,
        &proxies,
        &sub_rules,
        &proxy_providers,
    ) {
        return reload_rejected(status, &msg);
    }

    // Issue #514: rebuild the DNS runtime too when its inputs changed —
    // failing here rejects the PUT before `reload_routing` publishes
    // anything (under `force` a broken dns section degrades to warn +
    // fallback, matching how force tolerates proxy errors).
    let dns = match reconcile_dns_config(
        &state.raw_config,
        dns_raw.as_ref().unwrap_or(&raw_config),
        state.config_path.as_deref(),
        &proxies,
        Some(&rule_providers),
        Some(&prefetched_payloads),
        Some(state.tunnel.resolver()),
        Some(&dialer_registry),
    )
    .await
    {
        Ok(d) => d,
        Err((status, msg)) => {
            if force {
                tracing::error!("config reload forced despite dns rebuild error: {msg}");
                forced.push(msg.clone());
                // Keeping the old resolver is only safe when it references
                // no runtime objects — `#name`/`rule-set:` adapters capture
                // refs whose registry/provider generation dies with the
                // route swap below. In that case fall back to a dns-less
                // candidate: a default resolver beats a dead one under the
                // force contract (issue #533 review).
                let kept = if dns_uses_runtime_refs(&state.raw_config.read()) {
                    let mut stripped = dns_raw.clone().unwrap_or_else(|| raw_config.clone());
                    stripped.dns = None;
                    stripped.strict = Some(false);
                    reconcile_dns_config(
                        &state.raw_config,
                        &stripped,
                        state.config_path.as_deref(),
                        &proxies,
                        Some(&rule_providers),
                        Some(&prefetched_payloads),
                        Some(state.tunnel.resolver()),
                        Some(&dialer_registry),
                    )
                    .await
                    .unwrap_or_else(|(status2, msg2)| {
                        tracing::error!(
                            "dns-stripped reconcile failed ({status2}: {msg2}); \
                             keeping previous resolver"
                        );
                        None
                    })
                } else {
                    None
                };
                // A `None` keeps the previous resolver — whose fake-IP pool
                // implements the COMMITTED document's persistence flag. When
                // the candidate changed the effective flag
                // (`profile.store-fake-ip` > `dns.store-fake-ip` > false),
                // committing would claim a posture the kept pool never
                // implements — reject instead (issue #974). A `Some` carries
                // the dns-less build above: no fake-IP pool, nothing to
                // diverge.
                let resolver_kept = kept.is_none();
                if resolver_kept
                    && meow_config::resolve_profile(&state.raw_config.read()).store_fake_ip
                        != meow_config::resolve_profile(&raw_config).store_fake_ip
                {
                    return reload_rejected(
                        StatusCode::BAD_REQUEST,
                        "config validation failed under force, and the candidate \
                         changes the effective store-fake-ip flag while the \
                         kept resolver still implements the old one — \
                         fix the defect and retry",
                    );
                }
                // Same exposure for the TUN reconcile (issue #974): with
                // the previous resolver kept, `swap_config_and_reconcile_tun`
                // below would still fire an `enable` flip or a `tun:`-tuple
                // restart — respawning the device on a document whose
                // fake-IP geometry (`fake-ip-range` feeds both the device
                // address and the pool) the kept generation does not
                // implement.
                if resolver_kept && tun_transition_pending(&state.raw_config.read(), &raw_config) {
                    return reload_rejected(
                        StatusCode::BAD_REQUEST,
                        "config validation failed under force, and the candidate \
                         fires a tun transition while the kept resolver still \
                         implements the old fake-IP geometry — fix the defect \
                         and retry",
                    );
                }
                kept
            } else {
                return reload_rejected(status, &msg);
            }
        }
    };

    // Prepare routing before the synchronous admission/cancellation boundary.
    // No old-policy setup can register after this cold reload completes.
    let mode = raw_config
        .mode
        .as_deref()
        .and_then(|mode| mode.parse().ok());
    // Snapshot the resolver being replaced before the commit — the swap
    // compares its fake-IP inputs against the publish payload's new
    // generation (issue #533 review).
    let prior_resolver = state.tunnel.resolver();
    // The named-TUN fake-IP pin gates first — unbypassable by `force`,
    // like the enable check above. Nothing else installs until the
    // swap's synchronous commit section (issue #974 review).
    if let Some(dns) = &dns {
        if let Err((status, msg)) = named_tun_fake_ip_guard(&state, &prior_resolver, dns) {
            return reload_rejected(status, &msg);
        }
    }
    // The logbook event's section counts — the document moves into the
    // swap before the publish's drop count is known.
    let reload_counts = (
        raw_config.proxies.as_ref().map_or(0, Vec::len),
        raw_config.proxy_groups.as_ref().map_or(0, Vec::len),
        raw_config.rules.as_ref().map_or(0, Vec::len),
    );
    let publish = PendingPublish {
        routing: Some(PendingRouting {
            proxies,
            rules,
            sub_rules,
            dialer_registry,
            rule_providers,
            proxy_providers,
            dropped_providers,
            connection_notes: raw_config.connection_notes.unwrap_or(false),
            nftset: raw_config
                .dns
                .as_ref()
                .and_then(|d| d.nftset.as_ref())
                .and_then(|n| n.parse().ok().flatten()),
            tcp_idle_timeout,
            store_selected: meow_config::resolve_profile(&raw_config).store_selected,
            strict: raw_config.strict.unwrap_or(false),
            raw_proxy_providers: raw_config.proxy_providers.clone(),
            install: RouteInstall::CancelTrackedTcp { mode },
        }),
        dns,
    };
    // `reload_routing` inside the commit section cancels every tracked
    // TCP flow; any admitted since dialled under the binding. A TUN
    // that fails to come up is rolled back and recorded there; the
    // document is committed, so the PUT succeeds.
    let (_lane, receipt) = run_owned_mutation(&state, mutation, |state| async move {
        swap_config_and_reconcile_tun(
            &state,
            raw_config,
            publish,
            prior_resolver,
            preinstalled,
            TrackedTcp::AlreadyCancelled,
            None,
        )
        .await
    })
    .await;
    if let Err(msg) = receipt.dns_bind {
        return reload_rejected(StatusCode::SERVICE_UNAVAILABLE, &msg);
    }
    let reloaded = reload_succeeded(reload_counts, &forced, receipt.dropped);
    reloaded.record();

    StatusCode::NO_CONTENT.into_response()
}

/// Answer a rejected `PUT /configs`, recording the failure in the logbook.
fn reload_rejected(status: StatusCode, message: &str) -> Response {
    logbook::event(
        logbook::kind::CONFIG_RELOAD,
        Level::Error,
        format!("Reloading the config failed: {message}"),
    )
    .field("error", message)
    .record();
    (status, Json(serde_json::json!({ "message": message }))).into_response()
}

/// The logbook event of a committed `PUT /configs`; a warning when `force`
/// pushed past errors.
fn reload_succeeded(
    (proxies, groups, rules): (usize, usize, usize),
    forced: &[String],
    dropped: usize,
) -> logbook::Event {
    let counts = format!("{proxies} proxies, {groups} groups, {rules} rules");
    let event = if forced.is_empty() {
        logbook::event(
            logbook::kind::CONFIG_RELOAD,
            Level::Info,
            format!("Reloaded the config: {counts}"),
        )
    } else {
        logbook::event(
            logbook::kind::CONFIG_RELOAD,
            Level::Warning,
            format!(
                "Reloaded the config past errors (force): {counts}; {}",
                forced.join("; ")
            ),
        )
        .field("error", forced.join("; "))
    };
    event
        .field("proxies", proxies)
        .field("groups", groups)
        .field("rules", rules)
        .field("connectionsClosed", dropped)
}

// ── Prometheus metrics (M1.H-2) ──────────────────────────────────────
// upstream: N/A — meow-rs enhancement; Go mihomo has no native /metrics endpoint.

async fn get_metrics(State(_state): State<Arc<AppState>>) -> Response {
    // prometheus-client 0.22 requires AtomicU64/AtomicI64. On targets without
    // 64-bit atomics (e.g. MIPS32) these types don't exist in std, so we
    // return 501. cfg(target_has_atomic) is the correct gate — i686 Windows
    // is 32-bit-pointer but DOES have AtomicU64 via CMPXCHG8B.
    #[cfg(not(target_has_atomic = "64"))]
    {
        return (
            StatusCode::NOT_IMPLEMENTED,
            "metrics require 64-bit atomic support",
        )
            .into_response();
    }

    #[cfg(target_has_atomic = "64")]
    {
        use prometheus_client::encoding::text::encode;
        use prometheus_client::metrics::counter::Counter;
        use prometheus_client::metrics::family::Family;
        use prometheus_client::metrics::gauge::Gauge;
        use prometheus_client::registry::Registry;
        use std::sync::atomic::{AtomicI64, AtomicU64};

        let mut registry = Registry::default();
        let stats = _state.tunnel.statistics();
        let (upload_total, download_total) = stats.snapshot();

        // meow_traffic_bytes — counter{direction}
        let traffic = Family::<Vec<(String, String)>, Counter<u64, AtomicU64>>::default();
        traffic
            .get_or_create(&vec![("direction".to_string(), "upload".to_string())])
            .inc_by(upload_total.max(0) as u64);
        traffic
            .get_or_create(&vec![("direction".to_string(), "download".to_string())])
            .inc_by(download_total.max(0) as u64);
        registry.register(
            "meow_traffic_bytes",
            "Cumulative bytes transferred since process start",
            traffic,
        );

        // meow_connections_active — gauge
        let connections_active = Gauge::<i64, AtomicI64>::default();
        connections_active.set(stats.active_connection_count() as i64);
        registry.register(
            "meow_connections_active",
            "Number of currently open connections",
            connections_active,
        );

        // meow_proxy_alive and meow_proxy_delay_ms — gauge{proxy_name,adapter_type}
        let proxy_alive = Family::<Vec<(String, String)>, Gauge<i64, AtomicI64>>::default();
        let proxy_delay = Family::<Vec<(String, String)>, Gauge<i64, AtomicI64>>::default();
        let route = _state.tunnel.route_snapshot();
        for (name, proxy) in route.proxies.iter() {
            let labels = vec![
                ("proxy_name".to_string(), name.to_string()),
                ("adapter_type".to_string(), proxy.adapter_type().to_string()),
            ];
            proxy_alive
                .get_or_create(&labels)
                .set(if proxy.alive() { 1 } else { 0 });
            // Omit delay series entirely when no health check has run (empty history).
            // NOT -1, NOT 0 — absence is the correct Prometheus signal for "unknown".
            if !proxy.delay_history().is_empty() {
                proxy_delay
                    .get_or_create(&labels)
                    .set(proxy.last_delay() as i64);
            }
        }
        registry.register(
            "meow_proxy_alive",
            "Proxy alive status (1=alive, 0=dead)",
            proxy_alive,
        );
        registry.register(
            "meow_proxy_delay_ms",
            "Last measured proxy round-trip delay in milliseconds",
            proxy_delay,
        );

        // meow_rules_matched — counter{rule_type,action}
        let rules_matched = Family::<Vec<(String, String)>, Counter<u64, AtomicU64>>::default();
        for ((rule_type, action), count) in stats.rule_match.snapshot() {
            rules_matched
                .get_or_create(&vec![
                    ("rule_type".to_string(), rule_type.to_string()),
                    ("action".to_string(), action.to_string()),
                ])
                .inc_by(count);
        }
        registry.register(
            "meow_rules_matched",
            "Cumulative rule matches by type and action",
            rules_matched,
        );

        // meow_memory_rss_bytes — gauge
        let memory_rss = Gauge::<i64, AtomicI64>::default();
        memory_rss.set(read_rss_bytes().await as i64);
        registry.register(
            "meow_memory_rss_bytes",
            "Current process RSS in bytes",
            memory_rss,
        );

        // meow_info — gauge{version,mode} always = 1
        let info = Family::<Vec<(String, String)>, Gauge<i64, AtomicI64>>::default();
        info.get_or_create(&vec![
            ("version".to_string(), env!("CARGO_PKG_VERSION").to_string()),
            ("mode".to_string(), _state.tunnel.mode().to_string()),
        ])
        .set(1);
        registry.register("meow_info", "meow-rs runtime info", info);

        let mut body = String::new();
        encode(&mut body, &registry).expect("prometheus text encoding is infallible");
        (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )],
            body,
        )
            .into_response()
    }
}

// ── WebSocket: log stream ────────────────────────────────────────────

#[derive(Deserialize)]
struct LogsParams {
    level: Option<String>,
    format: Option<String>,
}

fn parse_requested_log_level(
    value: Option<&str>,
) -> Result<crate::log_stream::LogLevel, Box<Response>> {
    let value = value.unwrap_or("info");
    match value.to_ascii_lowercase().as_str() {
        "debug" | "info" | "warning" | "warn" | "error" | "silent" => Ok(parse_log_level(value)),
        _ => Err(Box::new(msg_err(StatusCode::BAD_REQUEST, "Body invalid"))),
    }
}

fn log_json(msg: &LogMessage, structured: bool) -> String {
    if !structured {
        return serde_json::json!({"type": msg.level.as_str(), "payload": msg.payload}).to_string();
    }
    let level = if msg.level.as_str() == "warning" {
        "warn"
    } else {
        msg.level.as_str()
    };
    let t = msg.time.time();
    serde_json::json!({
        "time": format!("{:02}:{:02}:{:02}", t.hour(), t.minute(), t.second()),
        "level": level,
        "message": msg.payload,
        "fields": [],
    })
    .to_string()
}

// upstream: hub/route/logs.go::getLogs
async fn get_logs(
    State(state): State<Arc<AppState>>,
    Query(params): Query<LogsParams>,
    MaybeWebSocket(ws): MaybeWebSocket,
) -> Response {
    let level = match parse_requested_log_level(params.level.as_deref()) {
        Ok(level) => level,
        Err(response) => return *response,
    };
    let structured = params.format.as_deref() == Some("structured");
    let mut rx = state.log_tx.subscribe();
    if let Some(ws) = ws {
        return ws.on_upgrade(move |mut socket| async move {
            loop {
                tokio::select! {
                    res = rx.recv() => {
                        match res {
                            Ok(msg) if msg.level >= level => {
                                if socket
                                    .send(Message::Text(log_json(&msg, structured).into()))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                            Err(broadcast::error::RecvError::Closed) => break,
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

    let stream = futures::stream::unfold(rx, move |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(msg) if msg.level >= level => {
                    return Some((
                        Ok::<String, std::convert::Infallible>(format!(
                            "{}\n",
                            log_json(&msg, structured)
                        )),
                        rx,
                    ));
                }
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from_stream(stream))
        .expect("valid log stream response")
}

// ── WebSocket: memory stream ─────────────────────────────────────────

// upstream: hub/route/memory.go
//
// One process-wide sampler task reads RSS + limit and serialises the JSON
// frame once per tick; every connected socket forwards the shared string
// (audit M8 — previously each socket sampled and serialised independently,
// per-socket per-tick). The sampler starts with the first subscriber and
// exits once the last socket disconnects, so an idle API server pays nothing.
// Model: the log websocket's single-serialisation broadcast fan-out.
static MEMORY_FEED: std::sync::Mutex<Option<broadcast::Sender<Arc<str>>>> =
    std::sync::Mutex::new(None);

fn subscribe_memory_feed() -> broadcast::Receiver<Arc<str>> {
    let mut guard = MEMORY_FEED.lock().expect("memory feed lock poisoned");
    if let Some(tx) = guard.as_ref() {
        // Sampler still alive (it clears the slot under this lock on exit).
        return tx.subscribe();
    }
    let (tx, rx) = broadcast::channel(2);
    *guard = Some(tx.clone());
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            interval.tick().await;
            if tx.receiver_count() == 0 {
                // Re-check under the lock so a subscriber arriving right now
                // either sees the live sender or a cleared slot — never a
                // sender whose sampler has already exited.
                let mut guard = MEMORY_FEED.lock().expect("memory feed lock poisoned");
                if tx.receiver_count() == 0 {
                    *guard = None;
                    break;
                }
            }
            let inuse = read_rss_bytes().await;
            let oslimit = read_os_memory_limit().await;
            let msg: Arc<str> = Arc::from(format!("{{\"inuse\":{inuse},\"oslimit\":{oslimit}}}"));
            let _ = tx.send(msg);
        }
    });
    rx
}

async fn get_memory(
    State(_state): State<Arc<AppState>>,
    MaybeWebSocket(ws): MaybeWebSocket,
) -> Response {
    let first: Arc<str> = Arc::from("{\"inuse\":0,\"oslimit\":0}");
    if let Some(ws) = ws {
        return ws.on_upgrade(move |mut socket| async move {
            if socket
                .send(Message::Text(first.as_ref().into()))
                .await
                .is_err()
            {
                return;
            }
            let feed = subscribe_memory_feed();
            pump_ws_broadcast(socket, feed).await;
        });
    }

    let feed = subscribe_memory_feed();
    let stream = futures::stream::unfold((Some(first), feed), |(first, mut feed)| async move {
        if let Some(first) = first {
            return Some((
                Ok::<String, std::convert::Infallible>(format!("{first}\n")),
                (None, feed),
            ));
        }
        loop {
            match feed.recv().await {
                Ok(msg) => {
                    return Some((
                        Ok::<String, std::convert::Infallible>(format!("{msg}\n")),
                        (None, feed),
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
        .expect("valid memory stream response")
}

/// Parse the `VmRSS:` value (KiB, per procfs) out of a `/proc/self/status`
/// payload and return it in bytes. `None` if the line is missing/malformed.
#[cfg(any(target_os = "linux", test))]
fn parse_vmrss_bytes(status: &str) -> Option<u64> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest
                .split_whitespace()
                .next()
                .and_then(|kb| kb.parse::<u64>().ok())
                .map(|kb| kb.saturating_mul(1024));
        }
    }
    None
}

#[cfg(target_os = "linux")]
async fn read_rss_bytes() -> u64 {
    // VmRSS is the same kernel counter sysinfo's Process::memory() exposes;
    // reading /proc directly keeps sysinfo (and its rayon/disk/network
    // default features) out of the shipped Linux binary. Deliberately not
    // /proc/self/statm: its fields are page counts and the page size is a
    // kernel-config variable, not a constant.
    let Ok(status) = tokio::fs::read_to_string("/proc/self/status").await else {
        return 0;
    };
    parse_vmrss_bytes(&status).unwrap_or(0)
}

#[cfg(not(target_os = "linux"))]
async fn read_rss_bytes() -> u64 {
    tokio::task::spawn_blocking(|| {
        use sysinfo::{Pid, ProcessesToUpdate, System};
        let pid = Pid::from_u32(std::process::id());
        let mut sys = System::new();
        sys.refresh_processes(ProcessesToUpdate::Some(&[pid]), false);
        sys.process(pid).map_or(0, sysinfo::Process::memory)
    })
    .await
    .unwrap_or(0)
}

async fn read_os_memory_limit() -> u64 {
    #[cfg(target_os = "linux")]
    {
        read_os_memory_limit_linux().await
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

#[cfg(target_os = "linux")]
async fn read_os_memory_limit_linux() -> u64 {
    // Try cgroup v2 memory limit first, fall back to rlimit.
    if let Ok(s) = tokio::fs::read_to_string("/sys/fs/cgroup/memory.max").await {
        if let Ok(n) = s.trim().parse::<u64>() {
            return n;
        }
    }
    // rlimit RLIMIT_AS (virtual address space) as a proxy; RLIMIT_RSS is deprecated.
    unsafe {
        let mut rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_AS, &mut rl) == 0 && rl.rlim_cur != libc::RLIM_INFINITY {
            #[cfg(target_pointer_width = "32")]
            {
                return rl.rlim_cur as u64;
            }
            #[cfg(not(target_pointer_width = "32"))]
            {
                return rl.rlim_cur;
            }
        }
    }
    0
}

// ── Proxy providers ───────────────────────────────────────────────────

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProviderInfo {
    name: String,
    #[serde(rename = "type")]
    provider_type: String,
    vehicle_type: String,
    proxies: Vec<ProxyInfo>,
    #[serde(rename = "testUrl")]
    test_url: String,
    #[serde(rename = "expectedStatus")]
    expected_status: String,
    #[serde(rename = "updatedAt", skip_serializing_if = "Option::is_none")]
    updated_at: Option<String>,
    /// The plan usage the provider's server reported in its
    /// `subscription-userinfo` header, as mihomo reports it.
    #[serde(rename = "subscriptionInfo", skip_serializing_if = "Option::is_none")]
    subscription_info: Option<ProviderSubscriptionInfo>,
}

/// `subscriptionInfo` of a proxy provider: bytes uploaded, downloaded and
/// allowed on the plan, and its end in Unix seconds. A key the server left
/// out reads 0.
#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct ProviderSubscriptionInfo {
    upload: u64,
    download: u64,
    total: u64,
    expire: u64,
}

impl From<meow_config::subscription_userinfo::SubscriptionUserinfo> for ProviderSubscriptionInfo {
    fn from(usage: meow_config::subscription_userinfo::SubscriptionUserinfo) -> Self {
        Self {
            upload: usage.upload,
            download: usage.download,
            total: usage.total,
            expire: usage.expire,
        }
    }
}

fn unix_rfc3339(seconds: u64) -> Option<String> {
    use time::format_description::well_known::Rfc3339;
    (seconds > 0)
        .then(|| time::OffsetDateTime::from_unix_timestamp(seconds as i64).ok())
        .flatten()
        .and_then(|time| time.format(&Rfc3339).ok())
}

fn provider_to_info(name: &str, provider: &ProxyProvider) -> ProviderInfo {
    let proxies = provider
        .proxies()
        .iter()
        .map(|proxy| ProxyInfo::from_proxy(proxy, name))
        .collect();
    ProviderInfo {
        name: name.to_string(),
        provider_type: "Proxy".to_string(),
        vehicle_type: provider.vehicle_type.to_string(),
        proxies,
        test_url: provider
            .health_check
            .as_ref()
            .map_or_else(String::new, |hc| hc.url.clone()),
        expected_status: provider
            .health_check
            .as_ref()
            .map_or_else(String::new, |hc| hc.expected_status.clone()),
        updated_at: unix_rfc3339(provider.updated_at_secs()),
        subscription_info: provider.subscription_userinfo().map(Into::into),
    }
}

async fn get_providers(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let mut map = serde_json::Map::new();
    for entry in state.proxy_providers.iter() {
        let info = provider_to_info(entry.key(), entry.value());
        map.insert(
            entry.key().clone(),
            serde_json::to_value(info).unwrap_or_default(),
        );
    }
    Json(serde_json::json!({ "providers": map }))
}

async fn get_provider(State(state): State<Arc<AppState>>, Path(name): Path<String>) -> Response {
    match state.proxy_providers.get(&name) {
        Some(entry) => Json(provider_to_info(&name, entry.value())).into_response(),
        None => msg_err(StatusCode::NOT_FOUND, "resource not found"),
    }
}

async fn refresh_provider(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Response {
    let provider = match state.proxy_providers.get(&name) {
        Some(entry) => Arc::clone(entry.value()),
        None => return msg_err(StatusCode::NOT_FOUND, "resource not found"),
    };
    match provider.refresh().await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        // Fetch/parser errors can include private URLs, headers or payloads.
        Err(_) => msg_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "Proxy provider refresh failed; the last valid proxies are unchanged",
        ),
    }
}

/// Trigger a health check for all proxies in the named provider, using the
/// provider's own `health-check` url/timeout/expected-status. Query params
/// are not accepted — per-proxy overrides live on
/// `/providers/proxies/{provider}/{name}/healthcheck`.
async fn provider_healthcheck(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Response {
    let provider = match state.proxy_providers.get(&name) {
        Some(entry) => Arc::clone(entry.value()),
        None => return msg_err(StatusCode::NOT_FOUND, "resource not found"),
    };

    // mihomo's `execute` skips an empty testUrl ("Health Check has been
    // skipped due to testUrl is empty") — no block or no url both answer
    // 204 without probing. `enable` deliberately does not gate this: a
    // manual request is not the periodic sweep it disables.
    let Some(health) = provider
        .health_check
        .as_ref()
        .filter(|hc| !hc.url.is_empty())
    else {
        return StatusCode::NO_CONTENT.into_response();
    };
    let timeout = Duration::from_millis(health.timeout.max(1));
    let url = health.url.clone();
    let expected = (!health.expected_status.is_empty()).then(|| health.expected_status.clone());

    let members = provider
        .proxies()
        .into_iter()
        .map(|proxy| (proxy.name().to_string(), proxy))
        .collect();

    let _ = meow_proxy::health::probe_many_bounded(
        members,
        &url,
        expected.as_deref(),
        timeout,
        meow_proxy::health::PROVIDER_HEALTHCHECK_CONCURRENCY,
    )
    .await;

    StatusCode::NO_CONTENT.into_response()
}

async fn get_provider_proxy(
    State(state): State<Arc<AppState>>,
    Path((provider_name, proxy_name)): Path<(String, String)>,
) -> Response {
    let Some(provider) = state.proxy_providers.get(&provider_name) else {
        return msg_err(StatusCode::NOT_FOUND, "Resource not found");
    };
    match provider
        .proxies()
        .into_iter()
        .find(|p| p.name() == proxy_name)
    {
        Some(proxy) => Json(ProxyInfo::from_proxy(&proxy, &provider_name)).into_response(),
        None => msg_err(StatusCode::NOT_FOUND, "Resource not found"),
    }
}

async fn provider_proxy_healthcheck(
    State(state): State<Arc<AppState>>,
    Path((provider_name, proxy_name)): Path<(String, String)>,
    Query(params): Query<DelayParams>,
) -> Response {
    let timeout = match parse_delay_params(&params) {
        Ok(timeout) => timeout,
        Err(response) => return *response,
    };
    let Some(provider) = state.proxy_providers.get(&provider_name) else {
        return msg_err(StatusCode::NOT_FOUND, "Resource not found");
    };
    let Some(proxy) = provider
        .proxies()
        .into_iter()
        .find(|p| p.name() == proxy_name)
    else {
        return msg_err(StatusCode::NOT_FOUND, "Resource not found");
    };
    match probe_and_record(
        &proxy,
        params.url.as_deref().unwrap_or(""),
        params.expected.as_deref(),
        timeout,
    )
    .await
    {
        Ok(delay) => Json(DelayResp { delay }).into_response(),
        Err(meow_proxy::health::UrlTestError::Timeout) => {
            msg_err(StatusCode::GATEWAY_TIMEOUT, "Timeout")
        }
        Err(meow_proxy::health::UrlTestError::Transport(_)) => msg_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "An error occurred in the delay test",
        ),
    }
}

// ── Rule Providers ────────────────────────────────────────────────────

#[derive(Serialize)]
struct RuleProviderInfo {
    name: String,
    #[serde(rename = "type")]
    provider_type: String,
    behavior: String,
    format: &'static str,
    #[serde(rename = "ruleCount")]
    rule_count: usize,
    #[serde(rename = "updatedAt")]
    updated_at: String,
    #[serde(rename = "vehicleType")]
    vehicle_type: String,
}

/// A rule-provider format by the name mihomo reports it under, which
/// panels switch on (an `MrsRule` set is binary, for one).
fn rule_format_name(format: meow_rules::RuleSetFormat) -> &'static str {
    use meow_rules::RuleSetFormat;
    match format {
        RuleSetFormat::Yaml => "YamlRule",
        RuleSetFormat::Text => "TextRule",
        RuleSetFormat::Mrs => "MrsRule",
    }
}

impl RuleProviderInfo {
    fn from_provider(p: &Arc<RuleProvider>) -> Self {
        let vehicle_type = match p.provider_type {
            meow_config::rule_provider::ProviderType::Http => "HTTP",
            meow_config::rule_provider::ProviderType::File => "File",
            meow_config::rule_provider::ProviderType::Inline => "Inline",
        };
        Self {
            name: p.name.clone(),
            provider_type: "Rule".to_string(),
            behavior: p.behavior.to_string(),
            format: rule_format_name(p.format()),
            rule_count: p.rule_count(),
            updated_at: unix_rfc3339(p.updated_at_secs()).unwrap_or_default(),
            vehicle_type: vehicle_type.to_string(),
        }
    }
}

#[derive(Serialize)]
struct RuleProvidersResponse {
    providers: HashMap<String, RuleProviderInfo>,
}

async fn get_rule_providers(State(state): State<Arc<AppState>>) -> Json<RuleProvidersResponse> {
    let providers = state.rule_providers.read();
    let map: HashMap<String, RuleProviderInfo> = providers
        .iter()
        .map(|(name, p): (&String, &Arc<RuleProvider>)| {
            (name.clone(), RuleProviderInfo::from_provider(p))
        })
        .collect();
    Json(RuleProvidersResponse { providers: map })
}

async fn get_rule_provider(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Result<Json<RuleProviderInfo>, StatusCode> {
    let providers = state.rule_providers.read();
    let p = providers.get(&name).ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(RuleProviderInfo::from_provider(p)))
}

async fn refresh_rule_provider(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Response {
    let provider = {
        let providers = state.rule_providers.read();
        providers.get(&name).cloned()
    };
    let Some(p) = provider else {
        return msg_err(StatusCode::NOT_FOUND, "resource not found");
    };
    // The provider re-parses in its own load-time ParserContext, so a
    // classical payload with GEOIP/GEOSITE entries survives the refresh
    // (issue #533 review).
    match p.refresh().await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        // Keep the existing last-good owner; only the response changes. Do
        // not echo the error chain, which may contain a private URL/payload.
        Err(_) => {
            tracing::warn!(provider = %name, "rule-provider refresh failed");
            msg_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "Rule provider refresh failed; the last valid rules are unchanged",
            )
        }
    }
}

// ── Listeners ─────────────────────────────────────────────────────────

async fn get_listeners(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let items: Vec<serde_json::Value> = state
        .listeners
        .iter()
        .map(|l| {
            // A `type: tun` entry owns no socket — report name and type
            // only; `port`/`listen` would claim an endpoint that does not
            // exist.
            let mut item = serde_json::json!({
                "name": l.name,
                "type": l.spec.type_name(),
            });
            if !matches!(l.spec, meow_config::ListenerSpec::Tun(_)) {
                item["port"] = serde_json::json!(l.port);
                item["listen"] = serde_json::json!(l.listen);
            }
            // Multi-address AnyTLS/VLESS entries report every bound target
            // in declaration order — `listen`/`port` above stay the first
            // entry for single-address parity. Only `listen`/`port` is
            // emitted: credentials, certificate material and private keys
            // never appear in API output.
            let multi_addresses = match &l.spec {
                meow_config::ListenerSpec::Anytls(cfg) => Some(&cfg.addresses),
                meow_config::ListenerSpec::Vless(cfg) => Some(&cfg.addresses),
                _ => None,
            };
            if let Some(addresses) = multi_addresses {
                if addresses.len() > 1 {
                    item["addresses"] = serde_json::json!(addresses
                        .iter()
                        .map(|a| serde_json::json!({
                            "listen": a.listen,
                            "port": a.port,
                        }))
                        .collect::<Vec<_>>());
                }
            }
            // TProxy listeners disclose who owns the redirect rules — a
            // deployer checking whether the table/anchor they installed is
            // supposed to coexist with a meow-managed one reads this field
            // (issue #563). `udp`/`udp-timeout` are disclosed for the same
            // reason: external TPROXY rules are only useful if the UDP
            // path is actually enabled (issue #564).
            // `transparent`: TCP by real TPROXY rather than REDIRECT
            // (mihomo `type: tproxy`); a `redir` entry is a tproxy listener
            // with both off.
            if let meow_config::ListenerSpec::TProxy {
                firewall,
                udp,
                udp_timeout,
                transparent,
                ..
            } = &l.spec
            {
                item["firewall"] = serde_json::json!(firewall);
                item["transparent"] = serde_json::json!(transparent);
                item["udp"] = serde_json::json!(udp);
                item["udp-timeout"] = serde_json::json!(udp_timeout);
            }
            item
        })
        .collect();
    Json(serde_json::json!(items))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connections_interval_rejects_zero_and_garbage() {
        // `0` and non-numeric input stay a 400 at the handler — the parser
        // signals both with `None`.
        assert_eq!(parse_connections_interval(Some("0")), None);
        assert_eq!(parse_connections_interval(Some("abc")), None);
        assert_eq!(parse_connections_interval(Some("-1")), None);
        assert_eq!(parse_connections_interval(Some("")), None);
    }

    #[test]
    fn connections_interval_clamps_to_floor() {
        assert_eq!(parse_connections_interval(Some("1")), Some(100));
        assert_eq!(parse_connections_interval(Some("99")), Some(100));
        assert_eq!(parse_connections_interval(Some("100")), Some(100));
    }

    #[test]
    fn connections_interval_passes_through_above_floor() {
        assert_eq!(parse_connections_interval(Some("101")), Some(101));
        assert_eq!(parse_connections_interval(Some("5000")), Some(5000));
        assert_eq!(parse_connections_interval(None), Some(1000));
    }

    /// On `tls://` / `https://` the `#` fragment is SNI, not a proxy tag —
    /// it must not force a DNS rebuild on every commit. A plain-form
    /// `#name` in any list (including `direct-nameserver`) still does.
    #[test]
    fn sni_fragment_is_not_a_dns_proxy_ref() {
        let raw = |yaml: &str| -> RawConfig { serde_saphyr::from_str(yaml).unwrap() };
        for list in ["nameserver", "direct-nameserver", "proxy-server-nameserver"] {
            assert!(
                !dns_uses_proxy_refs(&raw(&format!(
                    "dns:\n  {list}:\n    - tls://1.1.1.1#dns.google\n    - https://1.1.1.1/dns-query#cloudflare-dns.com\n"
                ))),
                "{list}: SNI fragment counted as a proxy ref"
            );
            assert!(
                dns_uses_proxy_refs(&raw(&format!("dns:\n  {list}:\n    - 8.8.8.8#P\n"))),
                "{list}: plain `#name` must count as a proxy ref"
            );
        }
        assert!(!dns_uses_proxy_refs(&raw(
            "dns:\n  nameserver-policy:\n    'example.com': tls://1.1.1.1#dns.google\n"
        )));
        assert!(dns_uses_proxy_refs(&raw(
            "dns:\n  nameserver-policy:\n    'example.com': [tcp://1.1.1.1#P]\n"
        )));
    }

    /// Issue #533: a `#name` nameserver captures adapters whose registry
    /// generation dies with every route swap, and a `rule-set:` policy key
    /// captures provider Arcs whose identity dies when the commit swaps
    /// `state.rule_providers` — a retained resolver would keep matching
    /// against orphaned objects. When either ref exists the resolver must
    /// rebuild on EVERY commit; "unchanged" is only valid without them
    /// (issue #533 review).
    #[test]
    fn runtime_refs_force_dns_rebuild_on_identical_inputs() {
        let raw_with_tag: RawConfig =
            serde_saphyr::from_str("dns:\n  enable: true\n  nameserver:\n    - tcp://1.1.1.1#P\n")
                .unwrap();
        // Identical raw on both sides — dns_inputs_equal says unchanged, but
        // the proxy ref must override (its adapters' cell died in the swap).
        assert!(dns_inputs_equal(&raw_with_tag, &raw_with_tag));
        assert!(dns_uses_proxy_refs(&raw_with_tag));

        let unchanged = dns_inputs_equal(&raw_with_tag, &raw_with_tag)
            && !dns_uses_runtime_refs(&raw_with_tag)
            && !dns_uses_runtime_refs(&raw_with_tag);
        assert!(!unchanged, "a `#name` nameserver must force a rebuild");

        // `?proxy=` on an encrypted entry is the same runtime ref under a
        // different spelling — missing it would let a hot reload retain
        // stale proxy adapters (issue #67 phase 2 review).
        for field in [
            "nameserver:\n    - tls://1.1.1.1?proxy=P\n",
            "nameserver:\n    - https://1.1.1.1/dns-query?proxy=P\n",
            "fallback:\n    - tls://8.8.8.8?proxy=P\n  nameserver:\n    - 223.5.5.5\n",
            "nameserver:\n    - 223.5.5.5\n  proxy-server-nameserver:\n    - tls://223.5.5.5?proxy=P\n",
        ] {
            let raw: RawConfig =
                serde_saphyr::from_str(&format!("dns:\n  enable: true\n  {field}")).unwrap();
            assert!(
                dns_uses_proxy_refs(&raw),
                "{field} must register as a proxy runtime ref"
            );
        }
        // Policy URLs check the same pair of spellings.
        let raw_policy: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  nameserver:\n    - 223.5.5.5\n  nameserver-policy:\n    'geosite:cn':\n      - tls://1.1.1.1?proxy=P\n",
        )
        .unwrap();
        assert!(dns_uses_proxy_refs(&raw_policy));

        // rule-set: policy refs also force a rebuild — the matcher holds
        // provider Arcs that must track the committed generation's set.
        let raw_with_ruleset: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  nameserver-policy:\n    'rule-set:cn':\n      - 223.5.5.5\nrule-providers:\n  cn:\n    type: inline\n    behavior: domain\n    payload: [example.cn]\n",
        )
        .unwrap();
        assert!(!dns_uses_proxy_refs(&raw_with_ruleset));
        assert!(dns_uses_runtime_refs(&raw_with_ruleset));
        let unchanged = dns_inputs_equal(&raw_with_ruleset, &raw_with_ruleset)
            && !dns_uses_runtime_refs(&raw_with_ruleset)
            && !dns_uses_runtime_refs(&raw_with_ruleset);
        assert!(!unchanged, "a `rule-set:` policy ref must force a rebuild");

        let raw_plain: RawConfig =
            serde_saphyr::from_str("dns:\n  enable: true\n  nameserver:\n    - 223.5.5.5\n")
                .unwrap();
        assert!(!dns_uses_runtime_refs(&raw_plain));
        assert!(
            dns_inputs_equal(&raw_plain, &raw_plain)
                && !dns_uses_runtime_refs(&raw_plain)
                && !dns_uses_runtime_refs(&raw_plain)
        );
    }

    /// `geox-url` feeds `parse_geodata`, which feeds the DNS build — two
    /// raws that differ ONLY in `geox-url` must compare unequal, otherwise a
    /// `PUT /configs` that touches just the alias would be judged unchanged
    /// and skip the resolver-side geodata reparse.
    #[test]
    fn dns_inputs_equal_counts_geox_url() {
        let raw_a: RawConfig =
            serde_saphyr::from_str("dns:\n  enable: true\n  nameserver:\n    - 223.5.5.5\n")
                .unwrap();
        let raw_b: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  nameserver:\n    - 223.5.5.5\n\
             geox-url:\n  mmdb: https://cdn.test/Country.mmdb\n",
        )
        .unwrap();
        assert!(!dns_inputs_equal(&raw_a, &raw_b));
        assert!(!dns_inputs_equal(&raw_b, &raw_a));
        assert!(dns_inputs_equal(&raw_b, &raw_b));
    }

    /// `nameserver-policy` key order IS semantic — document order is the
    /// lookup priority — but `IndexMap`'s `==` is order-insensitive, so
    /// `dns_inputs_equal` compares that map pairwise. A `PUT /configs`
    /// that only reorders the policy keys must still rebuild the
    /// resolver.
    #[test]
    fn node_policy_reorder_and_proxy_references_rebuild_dns() {
        let raw_a: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  proxy-server-nameserver: [rcode://success]\n  proxy-server-nameserver-policy:\n    z.test: 'tcp://192.0.2.1#P'\n    a.test: rcode://refused\n"
        ).unwrap();
        let raw_b: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  proxy-server-nameserver: [rcode://success]\n  proxy-server-nameserver-policy:\n    a.test: rcode://refused\n    z.test: 'tcp://192.0.2.1#P'\n"
        ).unwrap();
        assert!(!dns_inputs_equal(&raw_a, &raw_b));
        assert!(!dns_inputs_equal(&raw_b, &raw_a));
        assert!(dns_inputs_equal(&raw_a, &raw_a));
        assert!(dns_uses_proxy_refs(&raw_a));
    }

    #[test]
    fn dns_inputs_equal_sees_nameserver_policy_key_order() {
        let raw_a: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  nameserver-policy:\n    '+.a.example': 1.1.1.1\n    '+.b.example': 2.2.2.2\n",
        )
        .unwrap();
        let raw_b: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  nameserver-policy:\n    '+.b.example': 2.2.2.2\n    '+.a.example': 1.1.1.1\n",
        )
        .unwrap();
        // Same keys, same values, different document order → not equal.
        assert!(!dns_inputs_equal(&raw_a, &raw_b));
        assert!(!dns_inputs_equal(&raw_b, &raw_a));
        // Same order, same content → equal.
        let raw_c: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  nameserver-policy:\n    '+.a.example': 1.1.1.1\n    '+.b.example': 2.2.2.2\n",
        )
        .unwrap();
        assert!(dns_inputs_equal(&raw_a, &raw_c));
        // Same order, different value → not equal.
        let raw_d: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  nameserver-policy:\n    '+.a.example': 1.1.1.1\n    '+.b.example': 9.9.9.9\n",
        )
        .unwrap();
        assert!(!dns_inputs_equal(&raw_a, &raw_d));
    }

    /// A `nameserver-policy` length mismatch must read as a change too:
    /// `zip` truncates to the shorter side, so `{a, b}` vs `{a}` is a case
    /// the pairwise pass only sees through its explicit `len` guard (the
    /// derived `RawDns` `==` — `IndexMap`'s `==` being length-sensitive —
    /// catches it today as a second net). Pin the observable contract
    /// with a prefix-identical pair where length is the ONLY difference.
    #[test]
    fn dns_inputs_equal_sees_nameserver_policy_len_mismatch() {
        let raw_ab: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  nameserver-policy:\n    '+.a.example': 1.1.1.1\n    '+.b.example': 2.2.2.2\n",
        )
        .unwrap();
        let raw_a: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  nameserver-policy:\n    '+.a.example': 1.1.1.1\n",
        )
        .unwrap();
        // The shared prefix `+.a.example` is identical in both maps — only
        // `len` differs.
        assert!(!dns_inputs_equal(&raw_ab, &raw_a));
        assert!(!dns_inputs_equal(&raw_a, &raw_ab));
    }

    /// `hosts` key order is semantic too — document order decides
    /// same-slot collision winners (the document-last writer wins) — but
    /// `IndexMap`'s `==` is order-insensitive, so `dns_inputs_equal`
    /// compares that map pairwise like `nameserver-policy`. A `PUT
    /// /configs` that only reorders the hosts keys must still rebuild
    /// the resolver.
    #[test]
    fn dns_inputs_equal_sees_hosts_key_order() {
        let raw_a: RawConfig =
            serde_saphyr::from_str("hosts:\n  '+.a.example': 1.1.1.1\n  '+.b.example': 2.2.2.2\n")
                .unwrap();
        let raw_b: RawConfig =
            serde_saphyr::from_str("hosts:\n  '+.b.example': 2.2.2.2\n  '+.a.example': 1.1.1.1\n")
                .unwrap();
        // Same keys, same values, different document order → not equal.
        assert!(!dns_inputs_equal(&raw_a, &raw_b));
        assert!(!dns_inputs_equal(&raw_b, &raw_a));
        // Same order, same content → equal.
        let raw_c: RawConfig =
            serde_saphyr::from_str("hosts:\n  '+.a.example': 1.1.1.1\n  '+.b.example': 2.2.2.2\n")
                .unwrap();
        assert!(dns_inputs_equal(&raw_a, &raw_c));
        // Same order, different value → not equal.
        let raw_d: RawConfig =
            serde_saphyr::from_str("hosts:\n  '+.a.example': 1.1.1.1\n  '+.b.example': 9.9.9.9\n")
                .unwrap();
        assert!(!dns_inputs_equal(&raw_a, &raw_d));
        // `None` vs `Some(empty)` reads as a change — the Option-diff
        // semantics the `_ => false` arm pins.
        let raw_none: RawConfig = serde_saphyr::from_str("mode: rule\n").unwrap();
        let raw_empty: RawConfig = serde_saphyr::from_str("hosts: {}\n").unwrap();
        assert!(
            raw_empty.hosts.as_ref().unwrap().is_empty(),
            "`hosts: {{}}` must parse as `Some(empty)`"
        );
        assert!(!dns_inputs_equal(&raw_none, &raw_empty));
        assert!(!dns_inputs_equal(&raw_empty, &raw_none));
    }

    /// The `hosts` pairwise pass has the same `zip`-truncation trap:
    /// `{a, b}` vs `{a}` would compare equal without the explicit `len`
    /// guard, so a `PUT /configs` that only deletes a trailing hosts
    /// entry would skip the rebuild and keep serving the deleted name.
    /// Pin it with a prefix-identical pair where length is the ONLY
    /// difference.
    #[test]
    fn dns_inputs_equal_sees_hosts_len_mismatch() {
        let raw_ab: RawConfig =
            serde_saphyr::from_str("hosts:\n  '+.a.example': 1.1.1.1\n  '+.b.example': 2.2.2.2\n")
                .unwrap();
        let raw_a: RawConfig =
            serde_saphyr::from_str("hosts:\n  '+.a.example': 1.1.1.1\n").unwrap();
        // The shared prefix `+.a.example` is identical in both maps — only
        // `len` differs, so this is the `ma.len() == mb.len()` guard's pin.
        assert!(!dns_inputs_equal(&raw_ab, &raw_a));
        assert!(!dns_inputs_equal(&raw_a, &raw_ab));
    }

    /// `dns.respect-rules` binds the resolver to the route generation at dial
    /// time, so `dns_uses_proxy_refs` must report it: a commit that swaps the
    /// generation has to rebuild the resolver, and flipping the key itself is
    /// a DNS-input change.
    #[test]
    fn dns_inputs_equal_sees_respect_rules() {
        let off: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  nameserver: [1.1.1.1]\n  proxy-server-nameserver: [223.5.5.5]\n",
        )
        .unwrap();
        let on: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  respect-rules: true\n  nameserver: [1.1.1.1]\n  proxy-server-nameserver: [223.5.5.5]\n",
        )
        .unwrap();
        assert!(!dns_inputs_equal(&off, &on));
        assert!(!dns_inputs_equal(&on, &off));
        // Deliberately NOT a runtime ref: the resolver's nameserver holds a
        // forwarding cell whose dialer re-reads the live route table per dial
        // (`meow_tunnel::rules_dialer`), so a retained resolver stays correct
        // across a `rules:`/`proxies:` swap. Reporting it here would rebuild
        // DNS (and re-run the bootstrap lookups) on every commit.
        assert!(!dns_uses_proxy_refs(&off));
        assert!(!dns_uses_proxy_refs(&on));
    }

    /// The runtime contract the flag depends on: installing a DNS generation
    /// fills its cell before the generation becomes reachable.
    #[tokio::test]
    async fn install_resolver_everywhere_publishes_the_respect_rules_dialer() {
        use parking_lot::RwLock as PlRwLock;
        let raw: RawConfig = meow_config::parse_raw_yaml(
            "mode: rule\nrules:\n  - MATCH,DIRECT\ndns:\n  enable: true\n  respect-rules: true\n  \
             nameserver: [1.1.1.1]\n  proxy-server-nameserver: [223.5.5.5]\n",
        )
        .unwrap();
        let dns = meow_config::parse_dns_from_raw(
            &raw,
            None,
            &std::collections::HashMap::new(),
            None,
            None,
            None,
            None,
        )
        .await
        .expect("dns build");
        let cell = dns
            .respect_rules_cell
            .clone()
            .expect("cell for respect-rules");
        let tunnel = Tunnel::new(std::sync::Arc::clone(&dns.resolver));
        let dns_server = PlRwLock::new(None);
        let _mutation = CONFIG_MUTATION.lock().await;
        install_resolver_everywhere(&tunnel, &dns_server, &dns);
        assert!(
            cell.read().is_none(),
            "the install must not publish: the dialer lands after the route swap"
        );
        publish_respect_rules(&dns, &tunnel);
        let published = cell.read().clone().expect("cell must be published");
        assert_eq!(published.name(), meow_dns::RESPECT_RULES_PROXY);
    }

    /// Issue #533 review: `swap_config_and_reconcile_tun` compares the TUN
    /// listener's fake-IP inputs against the resolver generation being
    /// REPLACED — captured before the caller's early `set_resolver`. Reading
    /// `tunnel.resolver()` at that point would see the new generation and
    /// `fake_ip_changed` could never fire. Pin the building blocks: the
    /// comparison reads `prior_resolver`'s accessors, and a changed pool
    /// range must compare unequal.
    #[test]
    fn fake_ip_inputs_come_from_the_prior_resolver() {
        let mk = |net: &str| {
            let mut r = meow_dns::Resolver::new(
                vec![],
                vec![],
                meow_common::DnsMode::FakeIp,
                meow_trie::DomainTrie::new(),
                true,
                true,
            );
            r.set_fakeip_v4(Arc::new(
                meow_dns::Pool::new(
                    net.parse().unwrap(),
                    Arc::new(meow_dns::MemoryStore::new(1024)),
                )
                .unwrap(),
            ));
            r
        };
        let prior = mk("198.18.0.0/16");
        let candidate_same = mk("198.18.0.0/16");
        let candidate_changed = mk("198.19.0.0/16");

        let inputs = |r: &meow_dns::Resolver| (r.fake_ip_v4_net(), r.fake_ip_v4_gateway());
        assert_eq!(inputs(&prior), inputs(&candidate_same));
        assert_ne!(
            inputs(&prior),
            inputs(&candidate_changed),
            "a fake-IP range change must be visible across generations"
        );
    }

    #[test]
    fn tun_reload_sees_ipv6_fake_ip_pool_add_change_and_remove() {
        let make = |prefix: Option<&str>| {
            let mut resolver = meow_dns::Resolver::new(
                vec![],
                vec![],
                meow_common::DnsMode::FakeIp,
                meow_trie::DomainTrie::new(),
                false,
                true,
            );
            if let Some(prefix) = prefix {
                resolver.set_fakeip_v6(Arc::new(
                    meow_dns::Pool::new(
                        prefix.parse().unwrap(),
                        Arc::new(meow_dns::MemoryStore::new(16)),
                    )
                    .unwrap(),
                ));
            }
            resolver
        };
        let absent = make(None);
        let first = make(Some("fdfe:dcba:9876::/64"));
        let same = make(Some("fdfe:dcba:9876::/64"));
        let changed = make(Some("fdfe:dcba:9877::/64"));
        assert!(
            tun_fake_ip_changed(&absent, &first),
            "adding an IPv6 pool requires route installation"
        );
        assert!(!tun_fake_ip_changed(&first, &same));
        assert!(
            tun_fake_ip_changed(&first, &changed),
            "changing only the IPv6 pool requires route replacement"
        );
        assert!(
            tun_fake_ip_changed(&first, &absent),
            "removing an IPv6 pool requires route cleanup"
        );
    }

    /// Issue #533 review: committing a candidate provider set must reuse the
    /// SAME Arc for still-declared names (provider slots bound into rebuilt
    /// groups keep tracking the live object), install newly declared ones,
    /// drop removed ones, and propagate the generation's `strict` flag onto
    /// every committed provider.
    #[tokio::test]
    async fn commit_proxy_providers_swaps_registry_membership() {
        use meow_config::proxy_provider::ProxyProvider;
        use meow_config::raw::RawProxyProvider;

        let mk = |name: &str| {
            let def: RawProxyProvider =
                serde_saphyr::from_str("type: http\nurl: http://127.0.0.1:1/x.yaml").unwrap();
            Arc::new(
                ProxyProvider::new(name, &def, None, false, false, Default::default()).unwrap(),
            )
        };
        let registry: Arc<DashMap<String, Arc<ProxyProvider>>> = Arc::new(DashMap::new());
        let keep = mk("keep");
        registry.insert("keep".to_string(), Arc::clone(&keep));
        registry.insert("gone".to_string(), mk("gone"));
        let refresh =
            meow_config::proxy_provider_refresh::ProxyProviderRefreshSupervisor::default();

        // `commit_proxy_providers` asserts the caller holds the lane.
        let _lane = CONFIG_MUTATION.lock().await;

        let candidate: HashMap<String, Arc<ProxyProvider>> = HashMap::from([
            ("keep".to_string(), Arc::clone(&keep)), // reused Arc
            ("fresh".to_string(), mk("fresh")),
        ]);
        commit_proxy_providers(&registry, &candidate, true, None, &refresh);

        assert!(Arc::ptr_eq(registry.get("keep").unwrap().value(), &keep));
        assert!(registry.contains_key("fresh"));
        assert!(!registry.contains_key("gone"), "removed decls are pruned");

        // A candidate with no providers at all clears the registry.
        commit_proxy_providers(&registry, &HashMap::new(), false, None, &refresh);
        assert!(registry.is_empty());
    }

    /// Issue #625: the commit must wire the interval supervisor end to end —
    /// a committed `file` provider with `interval: 1` must tick-refresh its
    /// slot without any manual PUT. Driven on a real file + real clock so a
    /// missing `reconcile` call fails the assertion outright.
    ///
    /// The provider is pre-seeded into the registry so the commit's
    /// `needs_fetch` is false — otherwise the detached initial fetch (which
    /// polls on the test's first `.await`, after the file is rewritten)
    /// satisfies the assertion even with `reconcile` stubbed out.
    #[tokio::test]
    async fn commit_proxy_providers_reconciles_interval_tasks() {
        use meow_config::proxy_provider::ProxyProvider;
        use meow_config::raw::RawProxyProvider;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.yaml");
        std::fs::write(&path, "proxies: []\n").unwrap();
        let raw = RawProxyProvider {
            provider_type: "file".to_string(),
            url: None,
            path: Some("p.yaml".to_string()),
            interval: Some(1),
            filter: None,
            exclude_filter: None,
            exclude_type: None,
            health_check: None,
            allow_external_plugin: None,
            header: None,
            override_: None,
            proxy: None,
            dialer_proxy: None,
            extra: Default::default(),
        };
        let provider = Arc::new(
            ProxyProvider::new(
                "p",
                &raw,
                Some(dir.path()),
                false,
                false,
                Default::default(),
            )
            .unwrap(),
        );
        assert_eq!(provider.proxies().len(), 0);

        let registry: Arc<DashMap<String, Arc<ProxyProvider>>> = Arc::new(DashMap::new());
        // Pre-seed: same Arc ⇒ `needs_fetch` false ⇒ no detached initial
        // fetch — the interval task is the only refresher in this test.
        registry.insert("p".to_string(), Arc::clone(&provider));
        let refresh =
            meow_config::proxy_provider_refresh::ProxyProviderRefreshSupervisor::default();
        let _lane = CONFIG_MUTATION.lock().await;
        let candidate: HashMap<String, Arc<ProxyProvider>> =
            HashMap::from([("p".to_string(), Arc::clone(&provider))]);
        let raws: HashMap<String, RawProxyProvider> = HashMap::from([("p".to_string(), raw)]);
        commit_proxy_providers(&registry, &candidate, false, Some(&raws), &refresh);
        drop(_lane);

        // Write a node; the next tick must pick it up with no manual
        // refresh. Generous bound for loaded CI machines.
        std::fs::write(&path, "proxies:\n  - {name: a, type: direct}\n").unwrap();
        for _ in 0..50 {
            if provider.proxies().len() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(
            provider.proxies().len(),
            1,
            "the committed interval task must refresh the provider"
        );
    }

    /// Issue #625: a provider whose `proxy:` name could not resolve at
    /// startup carries `deferred_initial`; when a later commit reuses the
    /// same provider object (`needs_fetch` false) the commit must still
    /// consume the flag and spawn `refresh()` — otherwise a provider with
    /// no `interval` would stay empty forever once its proxy appears.
    #[tokio::test]
    async fn commit_proxy_providers_retries_deferred_reused_provider() {
        use meow_common::{
            AdapterType, DelayHistory, MeowError, Metadata, Proxy, ProxyAdapter, ProxyConn,
            ProxyHealth, ProxyPacketConn,
        };
        use meow_config::proxy_provider::ProxyProvider;
        use meow_config::raw::RawProxyProvider;

        // Passthrough outbound: the provider payload can only arrive if
        // the fetch dialed through this hop.
        struct Front {
            health: ProxyHealth,
        }
        #[async_trait::async_trait]
        impl ProxyAdapter for Front {
            fn name(&self) -> &str {
                "ghost"
            }
            fn adapter_type(&self) -> AdapterType {
                AdapterType::Direct
            }
            fn addr(&self) -> &str {
                ""
            }
            fn support_udp(&self) -> bool {
                false
            }
            async fn dial_tcp(&self, m: &Metadata) -> meow_common::Result<Box<dyn ProxyConn>> {
                let stream = tokio::net::TcpStream::connect((m.host.as_str(), m.dst_port))
                    .await
                    .map_err(MeowError::Io)?;
                Ok(Box::new(stream))
            }
            async fn dial_udp(
                &self,
                _m: &Metadata,
            ) -> meow_common::Result<Box<dyn ProxyPacketConn>> {
                unimplemented!("no udp")
            }
            fn health(&self) -> &ProxyHealth {
                &self.health
            }
        }
        impl Proxy for Front {
            fn alive(&self) -> bool {
                true
            }
            fn alive_for_url(&self, _url: &str) -> bool {
                true
            }
            fn last_delay(&self) -> u16 {
                0
            }
            fn last_delay_for_url(&self, _url: &str) -> u16 {
                0
            }
            fn delay_history(&self) -> Vec<DelayHistory> {
                Vec::new()
            }
        }

        // Origin serving a one-node provider payload.
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = origin.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = origin.accept().await {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                // Read the request first — closing with unread client
                // bytes resets the connection before the response lands.
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let body = "proxies:\n  - {name: n1, type: direct}\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            }
        });

        let dialer_registry = meow_proxy::dialer::ProxyRegistry::default();
        let def: RawProxyProvider = serde_saphyr::from_str(&format!(
            "type: http\nurl: http://127.0.0.1:{port}/x.yaml\nproxy: ghost"
        ))
        .unwrap();
        let provider = Arc::new(
            ProxyProvider::new("p", &def, None, false, false, dialer_registry.clone()).unwrap(),
        );

        // Startup fetch: `ghost` is not published — resolution fails
        // closed and arms the deferred flag inside `fetch_source`.
        provider
            .acquire_initial()
            .await
            .expect_err("unresolvable proxy must fail closed");
        assert!(provider.proxies().is_empty());

        // A later commit republishes the route map — `ghost` resolves now.
        let front = Arc::new(Front {
            health: ProxyHealth::new(),
        });
        dialer_registry.publish(Arc::new(std::collections::HashMap::from([(
            smol_str::SmolStr::from("ghost"),
            Arc::clone(&front) as Arc<dyn Proxy>,
        )])));

        let registry: Arc<DashMap<String, Arc<ProxyProvider>>> = Arc::new(DashMap::new());
        registry.insert("p".to_string(), Arc::clone(&provider));
        let refresh =
            meow_config::proxy_provider_refresh::ProxyProviderRefreshSupervisor::default();
        let _lane = CONFIG_MUTATION.lock().await;
        // Same Arc in the candidate ⇒ `needs_fetch` is false ⇒ only the
        // deferred arm can populate this provider.
        let candidate: HashMap<String, Arc<ProxyProvider>> =
            HashMap::from([("p".to_string(), Arc::clone(&provider))]);
        commit_proxy_providers(&registry, &candidate, false, None, &refresh);
        drop(_lane);

        for _ in 0..50 {
            if provider.proxies().len() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(
            provider.proxies().len(),
            1,
            "the commit must consume deferred_initial and refresh through the now-resolvable proxy"
        );
    }

    /// The real `/proc/self/status` line shape: tab, space-padded KiB value.
    /// 12345 KiB × 1024 = 12,641,280 B.
    #[test]
    fn parse_vmrss_bytes_parses_real_proc_line() {
        assert_eq!(parse_vmrss_bytes("VmRSS:\t   12345 kB\n"), Some(12_641_280));
    }

    #[test]
    fn parse_vmrss_bytes_missing_line_is_none() {
        assert_eq!(parse_vmrss_bytes("Name:\tmeow\nVmHWM:\t   123 kB\n"), None);
        assert_eq!(parse_vmrss_bytes(""), None);
    }

    #[test]
    fn parse_vmrss_bytes_malformed_value_is_none() {
        assert_eq!(parse_vmrss_bytes("VmRSS:\tabc kB\n"), None);
        assert_eq!(parse_vmrss_bytes("VmRSS:\t\n"), None);
    }

    /// The prefix must be exactly `VmRSS:` — `VmHWM:` or `VmRSS ` don't match.
    #[test]
    fn parse_vmrss_bytes_requires_exact_prefix() {
        assert_eq!(parse_vmrss_bytes("VmRSS  123 kB\n"), None);
        assert_eq!(parse_vmrss_bytes("VmHWM:\t   123 kB\n"), None);
    }

    /// F-03: a KiB value that would overflow `u64` on `× 1024` saturates
    /// instead of panicking (debug) or wrapping (release).
    #[test]
    fn parse_vmrss_bytes_saturates_instead_of_overflow() {
        assert_eq!(
            parse_vmrss_bytes("VmRSS:\t18446744073709551615 kB\n"),
            Some(u64::MAX)
        );
    }

    /// End-to-end over whichever branch this target compiles: on Linux the
    /// real `/proc/self/status` read + `VmRSS:` parse, elsewhere `sysinfo`.
    /// A running test process always has resident pages, so `0` (the
    /// failure sentinel) means the probe is broken on this platform. The
    /// upper bound catches a unit mix-up (KiB not scaled, or scaled twice).
    #[tokio::test]
    async fn read_rss_bytes_reports_live_process_rss() {
        let rss = read_rss_bytes().await;
        assert!(rss > 0, "RSS probe returned the failure sentinel 0");
        assert!(
            (1 << 20..1 << 40).contains(&rss),
            "RSS {rss} B is outside a plausible 1 MiB..1 TiB range"
        );
    }
}

/// Issue #695: the post-spawn flush hook (`outbound_binding_adopted`).
#[cfg(test)]
mod outbound_flush_tests {
    use super::*;
    use meow_common::ProxyAdapter as _;

    fn test_state() -> Arc<AppState> {
        let resolver = Arc::new(meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
        ));
        let tunnel = Tunnel::new(resolver);
        let raw = meow_config::parse_raw_yaml("mode: rule\nrules:\n  - MATCH,DIRECT\n").unwrap();
        let meow_config::RebuildResult {
            proxies,
            rules,
            sub_rules,
            dialer_registry,
            ..
        } = meow_config::rebuild_from_raw(&raw).unwrap();
        tunnel.update_routing(proxies, rules, sub_rules, dialer_registry);
        Arc::new(AppState {
            tunnel,
            secret: None,
            config_path: Some(
                std::env::temp_dir()
                    .join("meow-api-695-flush.yaml")
                    .to_string_lossy()
                    .into_owned(),
            ),
            raw_config: Arc::new(RwLock::new(raw)),
            log_tx: broadcast::channel(16).0,
            proxy_providers: Arc::new(DashMap::new()),
            provider_dialer_registry: Default::default(),
            ntp_reconcile: None,
            rule_providers: Arc::new(RwLock::new(HashMap::new())),
            rule_provider_refresh: Default::default(),
            proxy_provider_refresh: Default::default(),
            listeners: vec![],
            external_ui: None,
            traffic_feed: TrafficFeed::default(),
            dns_server: Default::default(),
            ui_storage: Default::default(),
            listener_gate: None,
            cors: Default::default(),
        })
    }

    async fn insert_nat_session(state: &AppState) {
        let conn = meow_proxy::RejectAdapter::new(false)
            .dial_udp(&meow_common::Metadata::default())
            .await
            .unwrap();
        state.tunnel.inner().nat_table.insert(
            (
                "127.0.0.1:40000".parse().unwrap(),
                "203.0.113.10:443".parse().unwrap(),
            ),
            Arc::new(meow_tunnel::udp::UdpSession::new(conn, Arc::from("DIRECT"))),
        );
    }

    fn tracked_tcp(state: &AppState) -> meow_tunnel::ConnectionGuard<'_> {
        meow_tunnel::ConnectionGuard::track(
            state.tunnel.statistics(),
            meow_common::Metadata {
                network: meow_common::Network::Tcp,
                host: "example.com".into(),
                dst_port: 443,
                ..Default::default()
            },
            "MATCH".into(),
            "".into(),
            Default::default(),
        )
    }

    /// Issue #695: the adoption hook flushes only on an interface change;
    /// the caller decides whether tracked TCP still needs cancelling; and
    /// members of a proxy provider no group uses are reset too.
    #[tokio::test]
    async fn adoption_flushes_only_when_the_interface_changed() {
        let state = test_state();
        insert_nat_session(&state).await;
        let listener_flow = state.tunnel.inner().udp_flush_watch();
        let tcp = tracked_tcp(&state);

        assert_eq!(
            outbound_binding_adopted(&state, false, TrackedTcp::Cancel),
            None
        );
        assert_eq!(state.tunnel.inner().nat_table.len(), 1);
        assert!(!listener_flow.is_flushed());
        assert_eq!(tcp.run_until_closed(async {}).await, Some(()));

        // Cold `PUT /configs`: `reload_routing` already cancelled TCP.
        let cold = outbound_binding_adopted(&state, true, TrackedTcp::AlreadyCancelled)
            .expect("an interface change flushes");
        assert_eq!((cold.tcp, cold.udp), (0, 2));
        assert!(cold.adapters > 0, "the route table's adapters are reset");
        assert!(state.tunnel.inner().nat_table.is_empty());
        assert!(listener_flow.is_flushed());
        assert_eq!(tcp.run_until_closed(async {}).await, Some(()));

        // Warm commit (`update_routing` keeps TCP), with a provider that no
        // group references: its two members are extra roots.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("members.yaml"),
            "proxies:\n  \
             - {name: a, type: socks5, server: 192.0.2.1, port: 1080}\n  \
             - {name: b, type: http, server: 192.0.2.2, port: 8080}\n",
        )
        .unwrap();
        let def: meow_config::raw::RawProxyProvider =
            serde_saphyr::from_str("type: file\npath: members.yaml").unwrap();
        let provider = Arc::new(
            ProxyProvider::new(
                "p",
                &def,
                Some(dir.path()),
                false,
                false,
                Default::default(),
            )
            .unwrap(),
        );
        provider.acquire_initial().await.unwrap();
        assert_eq!(provider.proxies().len(), 2);
        state.proxy_providers.insert("p".into(), provider);
        let warm = outbound_binding_adopted(&state, true, TrackedTcp::Cancel).unwrap();
        assert_eq!(warm.tcp, 1);
        assert_eq!(warm.adapters, cold.adapters + 2);
        assert_eq!(tcp.run_until_closed(async {}).await, None);
    }
}

/// Codex review (Windows DNS→TUN `:53` handoff): a PUT that removes
/// `dns.listen: 127.0.0.1:53` while enabling a fake-IP `auto-route` TUN
/// with `dns-hijack` collides on the loopback `:53` pair — the spawn's
/// `local_dns::bind` runs before the commit's `Remove` arm retires the
/// standalone socket, so the bind fails, the rollback turns TUN off, and
/// the document still drops `dns.listen` — no listener at all. The fix
/// releases the retiring socket BEFORE the spawn; the actual bind is
/// Windows-only, so the tests below prove the decision matrix and the
/// release ordering on every target.
#[cfg(test)]
mod dns_tun_handoff_tests {
    use super::*;
    use std::net::SocketAddr;

    /// Serializes these tests against any sibling that retires into the
    /// process-global [`DNS_RETIRING`] queue.
    static HANDOFF_GATE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn test_resolver() -> Arc<meow_dns::Resolver> {
        Arc::new(meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
        ))
    }

    /// Only a `:53` loopback/wildcard standalone shares the socket set the
    /// Windows `local_dns::bind` claims — a bound NIC address or any other
    /// port leaves the standalone socket alone.
    #[test]
    fn standalone_listen_collision_matrix() {
        for (addr, collides) in [
            ("127.0.0.1:53", true),
            ("0.0.0.0:53", true),
            ("[::1]:53", true),
            ("[::]:53", true),
            ("127.0.0.1:1053", false),
            ("127.0.0.2:53", true), // any loopback :53 still pins the pair
            ("192.0.2.4:53", false),
            ("203.0.113.9:53", false),
        ] {
            let listen: SocketAddr = addr.parse().unwrap();
            assert_eq!(
                standalone_listen_collides_with_tun_local_dns(listen),
                collides,
                "{addr}"
            );
        }
    }

    /// The early drain fires only when every arm of the handoff holds:
    /// the plan retires the standalone listener (`Remove` or `Bound`),
    /// a TUN spawn is queued, the spawn's shape binds loopback DNS
    /// (Windows + hijack + auto-route + fake-IP gateway), and the held
    /// socket collides.
    #[test]
    fn dns_retire_conflict_requires_the_full_handoff_shape() {
        let remove = Some(DnsListenPlan::Remove);
        let loopback53: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let other: SocketAddr = "127.0.0.1:5353".parse().unwrap();

        assert!(dns_retire_conflicts_with_tun_bind(
            &remove,
            true,
            true,
            Some(loopback53)
        ));
        // Keep/BindFailed/absent plans do not retire the socket at all.
        for plan in [
            &Some(DnsListenPlan::Keep),
            &Some(DnsListenPlan::BindFailed {
                addr: loopback53,
                error: "address in use".into(),
            }),
            &None,
        ] {
            assert!(
                !dns_retire_conflicts_with_tun_bind(plan, true, true, Some(loopback53)),
                "non-retiring plan must never hand off"
            );
        }
        // No queued spawn, no Windows hijack shape, or no colliding
        // socket each leave the standalone listener to the commit arm.
        assert!(!dns_retire_conflicts_with_tun_bind(
            &remove,
            false,
            true,
            Some(loopback53)
        ));
        assert!(!dns_retire_conflicts_with_tun_bind(
            &remove,
            true,
            false,
            Some(loopback53)
        ));
        assert!(!dns_retire_conflicts_with_tun_bind(
            &remove, true, true, None
        ));
        assert!(!dns_retire_conflicts_with_tun_bind(
            &remove,
            true,
            true,
            Some(other)
        ));
    }

    /// A `dns.listen` move produces a `Bound` plan whose replacement
    /// socket is already bound elsewhere — the retiring old socket still
    /// collides with the TUN spawn's `:53` claim until the commit arm
    /// runs, so the handoff must drain it exactly like `Remove`.
    #[tokio::test]
    async fn dns_bound_plan_hands_off_like_remove() {
        let _gate = HANDOFF_GATE.lock().await;
        let loopback53: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let resolver = test_resolver();
        let bound = meow_dns::DnsServer::new(resolver, "127.0.0.1:0".parse().unwrap())
            .bind()
            .await
            .expect("replacement bind");
        let slot = bound.resolver_slot();
        let bound_plan = Some(DnsListenPlan::Bound(bound, slot));

        assert!(dns_retire_conflicts_with_tun_bind(
            &bound_plan,
            true,
            true,
            Some(loopback53)
        ));
        assert!(!dns_retire_conflicts_with_tun_bind(
            &bound_plan,
            true,
            true,
            Some("127.0.0.1:5353".parse().unwrap())
        ));
    }

    /// The handoff is an awaited release, not a detached retire: after
    /// [`release_standalone_dns_for_tun`] returns, the old socket is
    /// provably free and the same address binds immediately — the
    /// ordering `local_dns::bind` needs inside the same PUT (the bind
    /// stands in for the Windows-only TUN half; nothing strands either
    /// side).
    #[tokio::test]
    async fn release_standalone_dns_frees_the_socket_before_the_next_bind() {
        let _gate = HANDOFF_GATE.lock().await;
        let dns_server: RwLock<Option<DnsServerHandle>> = RwLock::new(None);

        let resolver = test_resolver();
        let server =
            meow_dns::DnsServer::new(Arc::clone(&resolver), "127.0.0.1:0".parse().unwrap());
        let bound = server.bind().await.expect("standalone bind");
        let listen = bound.local_addr().unwrap();
        let slot = bound.resolver_slot();
        let socket = bound.socket_weak();
        let task = tokio::spawn(async move {
            let _ = bound.run().await;
        });
        *dns_server.write() = Some(DnsServerHandle {
            listen,
            task,
            resolver_slot: slot,
            socket: Some(socket),
        });
        // Baseline: the retiring socket really holds the port.
        assert!(tokio::net::UdpSocket::bind(listen).await.is_err());

        release_standalone_dns_for_tun(&dns_server).await;

        assert!(
            dns_server.read().is_none(),
            "the retired handle must be gone before the spawn is attempted"
        );
        tokio::net::UdpSocket::bind(listen).await.expect(
            "the drained socket must rebind immediately — the TUN-side bind never sees EADDRINUSE",
        );
    }
}

/// Issue #695: a config mutation installs its candidate's global-route
/// binding before its first dial, and gives it back on every exit that does
/// not hand it to a running listener. Needs the real `OutboundBinding`
/// (`listener-tun`) and Linux's `SO_BINDTODEVICE`; runs unprivileged —
/// every TUN spawn below fails before touching a device or route.
#[cfg(all(test, feature = "listener-tun", target_os = "linux"))]
mod global_route_binding_tests {
    use super::*;
    use meow_common::ProxyAdapter as _;
    use std::io::{Read as _, Write as _};
    use std::sync::atomic::{AtomicBool, Ordering};
    use tower::ServiceExt as _;

    fn raw(yaml: &str) -> RawConfig {
        meow_config::parse_raw_yaml(yaml).unwrap()
    }

    fn iface() -> Option<String> {
        meow_common::outbound_interface().map(|s| s.to_string())
    }

    fn test_state(raw: RawConfig) -> Arc<AppState> {
        let resolver = Arc::new(meow_dns::Resolver::new(
            vec!["127.0.0.1:53".parse().unwrap()],
            vec![],
            meow_common::DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            true,
            true,
        ));
        let tunnel = Tunnel::new(resolver);
        let meow_config::RebuildResult {
            proxies,
            rules,
            sub_rules,
            ..
        } = meow_config::rebuild_from_raw(&raw).unwrap();
        tunnel.update_proxies(proxies, Default::default());
        tunnel.update_rules_with_sub_rules(rules, sub_rules);
        let dir = std::env::temp_dir().join(format!("meow-api-695-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Arc::new(AppState {
            tunnel,
            secret: None,
            config_path: Some(dir.join("config.yaml").to_string_lossy().into_owned()),
            raw_config: Arc::new(RwLock::new(raw)),
            log_tx: broadcast::channel(16).0,
            proxy_providers: Arc::new(DashMap::new()),
            provider_dialer_registry: Default::default(),
            ntp_reconcile: None,
            rule_providers: Arc::new(RwLock::new(HashMap::new())),
            rule_provider_refresh: Default::default(),
            proxy_provider_refresh: Default::default(),
            listeners: vec![],
            external_ui: None,
            traffic_feed: TrafficFeed::default(),
            dns_server: Default::default(),
            ui_storage: Default::default(),
            listener_gate: None,
            cors: Default::default(),
        })
    }

    /// Rule-provider origin that records the outbound-interface binding in
    /// effect when each fetch arrives — i.e. the binding the rebuild's
    /// socket was created under (it binds at creation, before connect).
    struct RecordingOrigin {
        addr: std::net::SocketAddr,
        seen: Arc<parking_lot::Mutex<Vec<Option<String>>>>,
        stop: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl RecordingOrigin {
        fn start() -> Self {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap();
            let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let thread = std::thread::spawn({
                let seen = Arc::clone(&seen);
                let stop = Arc::clone(&stop);
                move || {
                    while !stop.load(Ordering::SeqCst) {
                        match listener.accept() {
                            Ok((mut stream, _)) => {
                                seen.lock().push(iface());
                                stream.set_nonblocking(false).unwrap();
                                let timeout = Some(Duration::from_secs(2));
                                let _ = stream.set_read_timeout(timeout);
                                let _ = stream.set_write_timeout(timeout);
                                let mut buf = [0_u8; 2048];
                                let _ = stream.read(&mut buf);
                                let body = "payload:\n  - '+.example.com'\n";
                                let _ = write!(
                                    stream,
                                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\
                                     connection: close\r\n\r\n{body}",
                                    body.len()
                                );
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                std::thread::sleep(Duration::from_millis(5));
                            }
                            Err(_) => break,
                        }
                    }
                }
            });
            Self {
                addr,
                seen,
                stop,
                thread: Some(thread),
            }
        }

        fn take_seen(&self) -> Vec<Option<String>> {
            std::mem::take(&mut *self.seen.lock())
        }
    }

    impl Drop for RecordingOrigin {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    /// A candidate whose rebuild fetches a rule-provider from `origin`.
    /// Rule-providers load cache-first, so each candidate names a fresh
    /// cache file — the one an earlier PUT's fetch wrote would otherwise
    /// satisfy the rebuild without a request.
    fn candidate(tun: &str, origin: &RecordingOrigin, tail: &str) -> String {
        static CANDIDATES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = CANDIDATES.fetch_add(1, Ordering::Relaxed);
        format!(
            "mode: rule\n{tun}rule-providers:\n  p:\n    type: http\n    behavior: domain\n    \
             url: http://{}/rules.yaml\n    path: ./rule-providers/p-{n}.yaml\n\
             rules:\n  - MATCH,DIRECT\n{tail}",
            origin.addr
        )
    }

    /// Rejected after the rebuild (and so after its fetch) by a
    /// `listeners:` admission check — but not the document-shape one:
    /// `resolve_named_listeners` now runs before the global-route
    /// preinstall, so a malformed entry (the old `udp: true` + managed
    /// firewall) is refused before the binding ever installs and this
    /// test could no longer observe it. `proxy: ghost` is document-shape
    /// *valid* because a group declares the name, yet the group itself
    /// keeps the lenient warn-drop contract (`type: bogus` builds in no
    /// feature build, and `strict: false` pins the lenient path a strict
    /// document would turn into a pre-fetch bail), so the rebuilt map has
    /// no `ghost` and `validate_listener_proxy_targets` refuses it after
    /// the rule-provider prefetch. A completely undeclared name cannot
    /// exercise this path: PUT's shape gate rejects it before the
    /// preinstall and before any fetch. The only later listeners gate,
    /// `ensure_listeners_supported`, is unreachable here: tests get the
    /// permissive `listener_gate`.
    const BAD_LISTENERS: &str = "strict: false\n\
         proxy-groups:\n  - name: ghost\n    type: bogus\n\
         listeners:\n  - name: tp\n    type: mixed\n    port: 7895\n    proxy: ghost\n";

    const GLOBAL_LO: &str =
        "tun:\n  enable: true\n  auto-route: global\n  outbound-interface: lo\n";

    async fn put(state: &Arc<AppState>, yaml: &str) -> (StatusCode, String) {
        use base64::Engine as _;
        use http_body_util::BodyExt as _;
        let payload = base64::engine::general_purpose::STANDARD.encode(yaml);
        let resp = create_router(Arc::clone(state))
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/configs")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({ "payload": payload }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    /// A mutation-scope call with no named TUN running — what PUT/PATCH
    /// pass while the slot is free or top-level-owned.
    const MUT: PreinstallScope = PreinstallScope::Mutation {
        named_tun_running: false,
    };

    /// Stand-in for the running global-scope listener: owns a binding, and
    /// records the binding in effect right after giving its own up — i.e.
    /// across `stop_tun`, before the successor spawns.
    struct OldListener {
        binding: Option<meow_listener::OutboundBinding>,
        after_drop: Arc<parking_lot::Mutex<Option<Option<String>>>>,
    }

    impl Drop for OldListener {
        fn drop(&mut self) {
            drop(self.binding.take());
            *self.after_drop.lock() = Some(iface());
        }
    }

    /// One test drives every case because the registry is process-global;
    /// separate `#[test]` fns would race each other.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mutations_preinstall_and_restore_the_binding() {
        assert_eq!(iface(), None);

        // ── The helper: only an enabled global-scope TUN installs. ──
        for yaml in [
            "port: 7890\n",
            "tun:\n  enable: false\n  auto-route: global\n  outbound-interface: lo\n",
            "tun:\n  enable: true\n  auto-route: fake-ip\n  outbound-interface: lo\n",
            "tun:\n  enable: true\n  auto-route: false\n",
            "tun:\n  enable: true\n  auto-route: bogus\n  outbound-interface: lo\n",
            // A missing interface: not fatal here, nothing installed.
            "tun:\n  enable: true\n  auto-route: global\n  outbound-interface: no-such-iface-zz9\n",
        ] {
            let p = preinstall_global_route_binding(&raw(yaml), MUT);
            assert!(!p.is_installed() && !p.interface_changed(), "{yaml}");
            assert_eq!(iface(), None, "{yaml}");
        }
        // None → Some(lo) is a change; a second owner of the same
        // interface is not; a non-global candidate leaves it alone.
        let first = preinstall_global_route_binding(&raw(GLOBAL_LO), MUT);
        assert!(first.is_installed() && first.interface_changed());
        assert_eq!(iface().as_deref(), Some("lo"));
        let second = preinstall_global_route_binding(&raw(GLOBAL_LO), MUT);
        assert!(second.is_installed() && !second.interface_changed());
        let fake_ip = preinstall_global_route_binding(
            &raw("tun:\n  enable: true\n  auto-route: fake-ip\n"),
            MUT,
        );
        assert!(!fake_ip.is_installed() && !fake_ip.interface_changed());
        drop(second);
        assert_eq!(iface().as_deref(), Some("lo"), "first owner restored");
        drop(first);
        assert_eq!(iface(), None);
        // `auto-route` unset or `true` selects global scope as well.
        for yaml in [
            "tun:\n  enable: true\n  outbound-interface: lo\n",
            "tun:\n  enable: true\n  auto-route: true\n  outbound-interface: lo\n",
        ] {
            let p = preinstall_global_route_binding(&raw(yaml), MUT);
            assert!(p.is_installed() && p.interface_changed(), "{yaml}");
            assert_eq!(iface().as_deref(), Some("lo"), "{yaml}");
            drop(p);
            assert_eq!(iface(), None, "{yaml}");
        }

        let origin = RecordingOrigin::start();
        let state = test_state(raw("mode: rule\nrules:\n  - MATCH,DIRECT\n"));

        // ── Rejected PUT, nothing running: the rebuild's fetch already
        // runs under the candidate's binding, and the rejection clears it.
        // The binding was a `None → lo` change, yet nothing is flushed: a
        // rejected mutation installs no routes to loop on.
        let nat_key = (
            "127.0.0.1:40000".parse().unwrap(),
            "203.0.113.10:443".parse().unwrap(),
        );
        state.tunnel.inner().nat_table.insert(
            nat_key,
            Arc::new(meow_tunnel::udp::UdpSession::new(
                meow_proxy::RejectAdapter::new(false)
                    .dial_udp(&meow_common::Metadata::default())
                    .await
                    .unwrap(),
                Arc::from("DIRECT"),
            )),
        );
        let listener_flow = state.tunnel.inner().udp_flush_watch();
        let (status, body) = put(&state, &candidate(GLOBAL_LO, &origin, BAD_LISTENERS)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        // The dangling `listeners[].proxy` target is what refuses the
        // candidate — the same admission family as the old shape gate,
        // reached inside the rebuild after the fetch.
        assert!(body.contains("listeners[tp].proxy: 'ghost'"), "{body}");
        assert_eq!(origin.take_seen(), vec![Some("lo".to_string())]);
        assert_eq!(iface(), None, "a rejected PUT must not leave a binding");
        assert!(state.tunnel.inner().nat_table.contains_key(&nat_key));
        assert!(!listener_flow.is_flushed(), "a rejected PUT must not flush");

        // ── Rejected PUT over a running global listener: its binding is
        // back in effect afterwards, and the PUT's own owner is gone.
        let running = meow_listener::OutboundBinding::install(Some("lo")).unwrap();
        let (status, body) = put(&state, &candidate(GLOBAL_LO, &origin, BAD_LISTENERS)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(origin.take_seen(), vec![Some("lo".to_string())]);
        assert_eq!(iface().as_deref(), Some("lo"));
        drop(running);
        assert_eq!(iface(), None, "the rejected PUT's owner must be released");

        // ── Non-global candidates never install (no behaviour change).
        for tun in ["", "tun:\n  enable: true\n  auto-route: fake-ip\n"] {
            let (status, body) = put(&state, &candidate(tun, &origin, BAD_LISTENERS)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert_eq!(origin.take_seen(), vec![None], "{tun}");
            assert_eq!(iface(), None, "{tun}");
        }

        // ── Accepted global → global restart (`mtu` changed): the binding
        // stays in effect across `stop_tun` → spawn. The spawn then fails
        // (the device name exceeds IFNAMSIZ, so not even root creates a
        // device), `enable` rolls back, and with nothing running the
        // binding is cleared.
        state.raw_config.write().tun = raw(GLOBAL_LO).tun;
        let after_drop = Arc::new(parking_lot::Mutex::new(None));
        let old = OldListener {
            binding: Some(meow_listener::OutboundBinding::install(Some("lo")).unwrap()),
            after_drop: Arc::clone(&after_drop),
        };
        state
            .tunnel
            .set_tun_handle(meow_tunnel::TunHandle {
                task: tokio::spawn(async move {
                    let _old = old;
                    std::future::pending::<()>().await;
                }),
                owner: meow_tunnel::TunOwner::TopLevel,
                core_done: None,
                udp_flows: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            })
            .await;
        let restart =
            format!("{GLOBAL_LO}  mtu: 9000\n  device: meow-name-too-long-for-ifnamsiz\n");
        let (status, body) = put(&state, &candidate(&restart, &origin, "")).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        assert_eq!(origin.take_seen(), vec![Some("lo".to_string())]);
        assert_eq!(
            *after_drop.lock(),
            Some(Some("lo".to_string())),
            "the old listener's teardown must leave the reload's binding in effect"
        );
        assert!(
            state
                .raw_config
                .read()
                .tun
                .as_ref()
                .is_some_and(|t| !t.enable),
            "the failed spawn rolls `enable` back"
        );
        assert!(!state.tunnel.has_tun());
        assert_eq!(iface(), None, "nothing runs, so nothing stays bound");

        // ── A staged named global-route TUN is next-boot only: no
        // mutation may install its binding, so the rebuild's fetch and
        // every dial before it stay unbound. Startup does take the same
        // document's named arm.
        const NAMED_GLOBAL_LO: &str = "listeners:\n  - name: ntun\n    type: tun\n    \
                                     auto-route: global\n    outbound-interface: lo\n";
        let p = preinstall_global_route_binding(&raw(NAMED_GLOBAL_LO), MUT);
        assert!(!p.is_installed() && !p.interface_changed());
        assert_eq!(iface(), None);
        let p = preinstall_global_route_binding(&raw(NAMED_GLOBAL_LO), PreinstallScope::Startup);
        assert!(p.is_installed() && p.interface_changed());
        assert_eq!(iface().as_deref(), Some("lo"));
        drop(p);
        assert_eq!(iface(), None);
        // While a named TUN runs, even a global `tun:` candidate installs
        // nothing — the running device's binding survives the reconcile.
        // (Admission separately refuses `tun.enable` here; the scope gate
        // is the hard backstop.)
        let running = meow_listener::OutboundBinding::install(Some("lo")).unwrap();
        let p = preinstall_global_route_binding(
            &raw(GLOBAL_LO),
            PreinstallScope::Mutation {
                named_tun_running: true,
            },
        );
        assert!(!p.is_installed());
        assert_eq!(iface().as_deref(), Some("lo"), "running binding untouched");
        drop(p);
        assert_eq!(iface().as_deref(), Some("lo"));
        drop(running);
        assert_eq!(iface(), None);
        // The PUT-level pin: a candidate staging only the named device
        // fetches unbound — the named arm is startup-only.
        let (status, body) = put(&state, &candidate("", &origin, NAMED_GLOBAL_LO)).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        assert_eq!(origin.take_seen(), vec![None]);
        assert_eq!(iface(), None);
    }
}

/// Lenient static-leaf placeholders are valid forced listener targets:
/// the reference resolves, and the flow dies on the named dead node.
#[cfg(test)]
mod listener_dead_target_tests {
    use super::*;
    use meow_common::{Metadata, Network};
    use tower::ServiceExt as _;

    fn test_state() -> Arc<AppState> {
        let resolver = Arc::new(meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
        ));
        let tunnel = Tunnel::new(resolver);
        let raw = meow_config::parse_raw_yaml("mode: rule\nrules:\n  - MATCH,DIRECT\n").unwrap();
        let meow_config::RebuildResult {
            proxies,
            rules,
            sub_rules,
            dialer_registry,
            ..
        } = meow_config::rebuild_from_raw(&raw).unwrap();
        tunnel.update_routing(proxies, rules, sub_rules, dialer_registry);
        Arc::new(AppState {
            tunnel,
            secret: None,
            config_path: None,
            raw_config: Arc::new(RwLock::new(raw)),
            log_tx: broadcast::channel(16).0,
            proxy_providers: Arc::new(DashMap::new()),
            provider_dialer_registry: Default::default(),
            ntp_reconcile: None,
            rule_providers: Arc::new(RwLock::new(HashMap::new())),
            rule_provider_refresh: Default::default(),
            proxy_provider_refresh: Default::default(),
            listeners: vec![],
            external_ui: None,
            traffic_feed: TrafficFeed::default(),
            dns_server: Default::default(),
            ui_storage: Default::default(),
            listener_gate: None,
            cors: Default::default(),
        })
    }

    async fn put(state: &Arc<AppState>, yaml: &str) -> (StatusCode, String) {
        use base64::Engine as _;
        use http_body_util::BodyExt as _;
        let payload = base64::engine::general_purpose::STANDARD.encode(yaml);
        let resp = create_router(Arc::clone(state))
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/configs")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({ "payload": payload }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    #[tokio::test]
    async fn lenient_put_accepts_listener_bound_to_dead_leaf_and_fails_its_flows_closed() {
        let state = test_state();
        let yaml = concat!(
            "strict: false\n",
            "mode: rule\n",
            "proxies:\n",
            "  - name: ghost\n",
            "    type: bogus\n",
            "listeners:\n",
            "  - name: forced\n",
            "    type: mixed\n",
            "    port: 17895\n",
            "    proxy: ghost\n",
            "rules:\n",
            "  - MATCH,DIRECT\n",
        );

        let (status, body) = put(&state, yaml).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

        // A declared leaf that cannot build is not dangling: lenient mode
        // binds its name dead so references cannot slide to another egress.
        // Listener forced targets therefore follow the same acceptance
        // contract as rule targets — rejecting the whole reload would let
        // one bad node veto every still-valid listener and route. The
        // fail-closed half is the dials below, not admission.
        let ghost = state
            .tunnel
            .proxy("ghost")
            .expect("the failed static leaf must stay bound");
        assert!(!ghost.alive());
        assert_eq!(ghost.adapter_type(), meow_common::AdapterType::Unavailable);
        assert!(ghost.support_udp());

        let listeners = meow_config::resolve_named_listeners(&state.raw_config.read()).unwrap();
        let route_override = listeners
            .iter()
            .find(|l| l.name == "forced")
            .and_then(|l| l.route_override.as_ref())
            .expect("the committed listener must carry its forced proxy override");
        for network in [Network::Tcp, Network::Udp] {
            let mut metadata = Metadata {
                host: "198.51.100.10".into(),
                dst_port: 443,
                network,
                ..Default::default()
            };
            route_override.apply(&mut metadata);
            let target = state
                .tunnel
                .inner()
                .resolve_proxy_flow(&mut metadata)
                .await
                .expect("a forced listener route always resolves");
            assert_eq!(target.rule_name, "ListenerProxy");
            assert_eq!(
                target.adapter.name(),
                "ghost",
                "{network}: the forced route must stay on the dead node"
            );
            let err = match network {
                Network::Tcp => target
                    .adapter
                    .dial_tcp(&metadata)
                    .await
                    .err()
                    .expect("the dead leaf must refuse TCP")
                    .to_string(),
                Network::Udp => target
                    .adapter
                    .dial_udp(&metadata)
                    .await
                    .err()
                    .expect("the dead leaf must refuse UDP")
                    .to_string(),
            };
            assert!(err.contains("ghost"), "{network}: {err}");
            assert!(err.contains("unavailable"), "{network}: {err}");
        }
    }
}

#[cfg(test)]
mod listener_deps_tests {
    use super::*;

    fn ov(proxy: Option<&str>, rule: Option<&str>) -> NamedListener {
        NamedListener {
            name: "nl".into(),
            spec: meow_config::ListenerSpec::Mixed,
            port: 0,
            listen: "127.0.0.1".into(),
            max_connections: 0,
            route_override: meow_common::InboundRouteOverride::new(proxy, rule),
            routing_mark: None,
        }
    }

    fn raw_with(yaml: &str) -> RawConfig {
        meow_config::parse_raw_yaml(yaml).unwrap()
    }

    fn proxies() -> HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>> {
        HashMap::from([(
            smol_str::SmolStr::from("DIRECT"),
            Arc::new(meow_config::proxy_parser::WrappedProxy::new(Box::new(
                meow_proxy::DirectAdapter::new(),
            ))) as Arc<dyn meow_common::Proxy>,
        )])
    }

    #[test]
    fn candidate_listener_references_must_resolve() {
        let empty = meow_config::sub_rules_parser::SubRuleBlocks::new();
        let providers = HashMap::new();
        // A dangling `proxy:` target fails the candidate itself.
        let raw =
            raw_with("listeners:\n  - name: a\n    type: mixed\n    port: 0\n    proxy: ghost\n");
        let (_s, msg) =
            listener_route_deps_guard(&[], &raw, &proxies(), &empty, &providers).unwrap_err();
        assert!(msg.contains("ghost"), "{msg}");
        // As does a dangling `rule:` block.
        let raw =
            raw_with("listeners:\n  - name: a\n    type: mixed\n    port: 0\n    rule: blk\n");
        let (_s, msg) =
            listener_route_deps_guard(&[], &raw, &proxies(), &empty, &providers).unwrap_err();
        assert!(msg.contains("blk"), "{msg}");
    }

    #[test]
    fn running_listener_deps_survive_candidate_removal() {
        // The PUT removes BOTH the listener and its target — the running
        // inbound still holds the reference, so the publish must refuse.
        let running = vec![ov(Some("DIRECT"), Some("blk"))];
        let raw = raw_with("rules:\n  - MATCH,DIRECT\n");
        let mut blocks = meow_config::sub_rules_parser::SubRuleBlocks::new();
        let (_s, msg) =
            listener_route_deps_guard(&running, &raw, &HashMap::new(), &blocks, &HashMap::new())
                .unwrap_err();
        assert!(msg.contains("DIRECT"), "{msg}");
        // Once the forced proxy resolves, the missing block still refuses.
        let (_s, msg) =
            listener_route_deps_guard(&running, &raw, &proxies(), &blocks, &HashMap::new())
                .unwrap_err();
        assert!(msg.contains("blk"), "{msg}");
        // And with both dependencies present the sweep passes.
        blocks.insert("blk".to_string(), std::sync::Arc::new(vec![]));
        listener_route_deps_guard(&running, &raw, &proxies(), &blocks, &HashMap::new())
            .expect("all dependencies resolve");
    }
}

/// `GET /listeners` for `type: anytls` — every bound address surfaces,
/// user digests and TLS material never do.
#[cfg(test)]
mod anytls_listeners_api_tests {
    use super::*;
    use meow_config::{AnytlsListenerConfig, ListenerBind, ListenerSpec, NamedListener};

    fn test_state(listeners: Vec<NamedListener>) -> Arc<AppState> {
        let resolver = Arc::new(meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
        ));
        let tunnel = Tunnel::new(resolver);
        let raw = meow_config::parse_raw_yaml("mode: rule\nrules:\n  - MATCH,DIRECT\n").unwrap();
        let meow_config::RebuildResult {
            proxies,
            rules,
            sub_rules,
            dialer_registry,
            ..
        } = meow_config::rebuild_from_raw(&raw).unwrap();
        tunnel.update_routing(proxies, rules, sub_rules, dialer_registry);
        Arc::new(AppState {
            tunnel,
            secret: None,
            config_path: None,
            raw_config: Arc::new(RwLock::new(raw)),
            log_tx: broadcast::channel(16).0,
            proxy_providers: Arc::new(DashMap::new()),
            provider_dialer_registry: Default::default(),
            ntp_reconcile: None,
            rule_providers: Arc::new(RwLock::new(HashMap::new())),
            rule_provider_refresh: Default::default(),
            proxy_provider_refresh: Default::default(),
            listeners,
            external_ui: None,
            traffic_feed: TrafficFeed::default(),
            dns_server: Default::default(),
            ui_storage: Default::default(),
            listener_gate: None,
            cors: Default::default(),
        })
    }

    fn anytls_listener(addresses: &[(&str, u16)]) -> NamedListener {
        let (listen, port) = addresses[0];
        NamedListener {
            name: "at".into(),
            spec: ListenerSpec::Anytls(AnytlsListenerConfig {
                users: vec![meow_config::AnytlsUser {
                    name: "alice".into(),
                    password_sha256: [0xAB; 32],
                }],
                certificate: Some("-----BEGIN CERTIFICATE-----".into()),
                private_key: Some("-----BEGIN PRIVATE KEY-----".into()),
                allow_insecure: false,
                padding_scheme: None,
                addresses: addresses
                    .iter()
                    .map(|(l, p)| ListenerBind {
                        listen: (*l).to_string(),
                        port: *p,
                    })
                    .collect(),
            }),
            port,
            listen: listen.into(),
            max_connections: 256,
            route_override: None,
            routing_mark: None,
        }
    }

    #[tokio::test]
    async fn listeners_reports_every_anytls_address_and_no_secrets() {
        let state = test_state(vec![anytls_listener(&[("127.0.0.1", 8443), ("::1", 8443)])]);
        let Json(body) = get_listeners(State(state)).await;
        let item = &body[0];
        assert_eq!(item["name"], "at");
        assert_eq!(item["type"], "anytls");
        assert_eq!(item["listen"], "127.0.0.1");
        assert_eq!(item["port"], 8443);
        assert_eq!(
            item["addresses"],
            serde_json::json!([
                {"listen": "127.0.0.1", "port": 8443},
                {"listen": "::1", "port": 8443},
            ])
        );

        // Nothing sensitive may appear — the username/password digest,
        // PEM blocks and the padding scheme are config-only.
        let serialized = body.to_string();
        for secret in [
            "alice",
            "password",
            "sha256",
            "certificate",
            "private",
            "BEGIN",
            "ABABAB",
            "padding",
        ] {
            assert!(
                !serialized.contains(secret),
                "GET /listeners leaked '{secret}': {serialized}"
            );
        }
    }

    #[tokio::test]
    async fn listeners_single_address_anytls_omits_addresses_key() {
        let state = test_state(vec![anytls_listener(&[("0.0.0.0", 9443)])]);
        let Json(body) = get_listeners(State(state)).await;
        let item = &body[0];
        assert_eq!(item["type"], "anytls");
        assert_eq!(item["listen"], "0.0.0.0");
        assert_eq!(item["port"], 9443);
        // `addresses` only disambiguates multi-address entries — a
        // single-address item stays byte-identical to other listeners.
        assert!(item.get("addresses").is_none(), "{item}");
    }
}
