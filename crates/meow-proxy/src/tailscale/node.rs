//! `TailscaleNode` runtime supervisor coordinating persistent node identity,
//! TS2021 control-plane registration and streaming `MapResponse` delta sync,
//! `Magicsock` + DERP v2 transport actors, `meow-wgstack` userspace L3/L4
//! netstack, MagicDNS / Split-DNS resolution, and `TailscaleControlHandle`
//! REST / CLI operations.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use hickory_proto::serialize::binary::{BinDecodable as _, BinEncodable as _};
use meow_common::logbook::{self, Level};
use meow_common::{
    MeowError, ProxyConn, ProxyHealth, ProxyPacketConn, Result, TailnetRouteHandle,
    TailscaleControlHandle, TailscaleInboundBridge, TailscaleInboundPacket, TailscaleLoginResponse,
    TailscaleNodeDetail, TailscaleNodeSummary, TailscalePeerStatus, TailscalePingResult,
};
use meow_wgstack::outbound::{OutboundConfig, OutboundStack, TcpDialReply};
use meow_wgstack::{
    enlarge_recv_buffer, enlarge_send_buffer, BridgedEndpoint, ChannelDevice, HighResTimer,
    TcpTxPacerConfig, CHAINED_TCP_SOCK_BUF, WG_TIMER_INTERVAL, WIRE_DRAIN_BUDGET,
};
use parking_lot::{Mutex, RwLock};
use sha2::{Digest, Sha256};
use smoltcp::iface::{Config as IfaceConfig, Interface};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::{mpsc, oneshot, watch, Notify};

use crate::dialer::{DirectDialer, TcpDialer, UdpTarget};

use super::control::{exchange_oauth_secret, fetch_server_key, ControlEndpoint, Ts2021Session};
use super::derp::{DerpEvent, DerpPool};
use super::magicsock::{
    collect_clean_local_endpoints, is_clean_underlay_ip, MagicsockAction, MagicsockEngine,
    ENDPOINT_TYPE_LOCAL, ENDPOINT_TYPE_STUN,
};
use super::router::{
    extract_dst_ip, parse_inner_ip_tuple, AllowedIpsTable, CompiledPacketFilter, MagicDnsLookup,
    MagicDnsTable, RouteDecision,
};
use super::state::{credential_sha256, LoadedIdentity, PersistedNodeState, SecretKey32};
use super::types::{
    format_prefixed_key, HostinfoWire, MapRequestWire, NetInfoWire, NetmapState, RegisterAuthWire,
    RegisterRequestWire, CAPABILITY_VERSION, KEY_PREFIX_DISCO, KEY_PREFIX_NODE,
};

const STARTUP_READY_TIMEOUT: Duration = Duration::from_secs(20);
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DNS_FORWARD_TIMEOUT: Duration = Duration::from_secs(4);
const DIAGNOSTIC_PING_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_ACTOR_SLEEP: Duration = Duration::from_millis(40);
const STUN_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
/// Direct Tailscale TCP RX (`2 MiB`, RFC 7323 window scale 6 -> 16 Gbps at
/// 1 ms RTT) and TX (`1 MiB` -> > 8 Gbps at 1 ms RTT) ceilings, demand-paged via
/// `SparseSocketBuf` and paired with microburst-paced `TcpTxPacer` (`128 KiB`
/// unpaced ceiling) so unprivileged `208 KiB` `rmem_max` peers never drop GSO
/// super-packets while symmetric peak RSS stays below official `tailscaled`.
const DIRECT_TCP_RX_BUF: usize = 2 * 1024 * 1024;
const DIRECT_TCP_TX_BUF: usize = 1024 * 1024;
const INBOUND_BRIDGE_CAP: usize = 4096;
const UDP_OUTBOX_CAP: usize = 4096;
const UDP_OUTBOX_DATA_CAP: usize = 3840;
const UDP_OUTBOX_STALL_BACKOFF: Duration = Duration::from_millis(1);
const RX_FLOOD_ROUNDS: usize = 4;
const RX_HEARTBEAT_STRIDE: u32 = 32;

/// Mutable routing preferences that can be updated in-place across hot reloads
/// or `PUT /tailscale/{name}/exit-node` without tearing down WireGuard sessions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TailscaleMutablePrefs {
    pub exit_node: String,
    pub exit_node_allow_lan_access: bool,
    pub advertise_routes: Vec<ipnet::IpNet>,
    pub advertise_exit_node: bool,
    pub allow_inbound_lan: bool,
    pub allow_inbound_loopback: bool,
}

/// Configuration for a single `type: tailscale` node.
#[derive(Debug, Clone)]
pub struct TailscaleConfig {
    pub name: String,
    pub state_file: PathBuf,
    pub control_url: String,
    pub auth_key: Option<String>,
    pub oauth_client_secret: Option<String>,
    pub hostname: String,
    pub ephemeral: bool,
    pub advertise_tags: Vec<String>,
    pub listen_port: u16,
    pub mtu: u16,
    pub udp: bool,
    pub ipv6: bool,
    pub accept_routes: bool,
    pub magic_dns: bool,
    pub accept_search_domain: bool,
    pub inbound: bool,
    pub on_demand: bool,
    pub skip_cert_verify: bool,
    pub allow_loopback_endpoints: bool,
    pub node_dialer_opts: meow_common::NodeDialerOpts,
    pub detour_chain_names: [String; 3],
    pub prefs: TailscaleMutablePrefs,
}

impl TailscaleConfig {
    /// Compute a canonical 32-byte SHA-256 fingerprint over identity-bearing
    /// fields so `PUT /configs` reuses live nodes whose identity did not change.
    #[must_use]
    pub fn identity_fingerprint_with_url(&self, canonical_control_url: &str) -> [u8; 32] {
        let mut h = Sha256::new();
        let write_field = |hasher: &mut Sha256, bytes: &[u8]| {
            hasher.update((bytes.len() as u32).to_le_bytes());
            hasher.update(bytes);
        };
        write_field(&mut h, self.name.as_bytes());
        write_field(&mut h, self.state_file.to_string_lossy().as_bytes());
        write_field(&mut h, canonical_control_url.as_bytes());
        let auth_sha = self
            .auth_key
            .as_deref()
            .and_then(credential_sha256)
            .unwrap_or_default();
        write_field(&mut h, auth_sha.as_bytes());
        let oauth_sha = self
            .oauth_client_secret
            .as_deref()
            .and_then(credential_sha256)
            .unwrap_or_default();
        write_field(&mut h, oauth_sha.as_bytes());
        h.update((self.advertise_tags.len() as u32).to_le_bytes());
        for tag in &self.advertise_tags {
            write_field(&mut h, tag.as_bytes());
        }
        write_field(
            &mut h,
            self.node_dialer_opts
                .interface_name
                .as_deref()
                .unwrap_or("")
                .as_bytes(),
        );
        h.update(
            self.node_dialer_opts
                .routing_mark
                .unwrap_or(0)
                .to_le_bytes(),
        );
        for detour in &self.detour_chain_names {
            write_field(&mut h, detour.as_bytes());
        }
        h.update([
            u8::from(self.ephemeral),
            u8::from(self.ipv6),
            u8::from(self.inbound),
            u8::from(self.skip_cert_verify),
            u8::from(self.udp),
        ]);
        h.update(self.listen_port.to_le_bytes());
        h.update(self.mtu.to_le_bytes());
        h.finalize().into()
    }
}

/// 3-way split underlay dialers (`control-dialer-proxy`, `derp-dialer-proxy`,
/// `wg-dialer-proxy`, each falling back to `dialer-proxy` or `DirectDialer`).
#[derive(Clone)]
pub struct TailscaleDialers {
    pub control: Arc<dyn TcpDialer>,
    pub derp: Arc<dyn TcpDialer>,
    pub wg: Arc<dyn TcpDialer>,
}

impl TailscaleDialers {
    #[must_use]
    pub fn direct() -> Self {
        let direct: Arc<dyn TcpDialer> = Arc::new(DirectDialer);
        Self {
            control: Arc::clone(&direct),
            derp: Arc::clone(&direct),
            wg: direct,
        }
    }
}

impl Default for TailscaleDialers {
    fn default() -> Self {
        Self::direct()
    }
}

#[derive(Debug, Clone)]
struct MutableNodeSettings {
    hostname: String,
    accept_routes: bool,
    magic_dns: bool,
    accept_search_domain: bool,
    prefs: TailscaleMutablePrefs,
}

#[derive(Debug, Clone)]
struct NodeRuntimeStatus {
    backend_state: &'static str,
    tailnet_ips: Vec<IpAddr>,
    self_v4: Option<Ipv4Addr>,
    self_v6: Option<Ipv6Addr>,
    magic_dns_suffix: Option<String>,
    key_expiry: Option<String>,
    auth_url: Option<String>,
    home_derp: Option<u16>,
    derp_rtt_ms: BTreeMap<u16, f64>,
    active_exit_node: Option<String>,
    inbound_attached: bool,
    last_error: Option<String>,
    peers: Vec<TailscalePeerStatus>,
}

impl Default for NodeRuntimeStatus {
    fn default() -> Self {
        Self {
            backend_state: "NoState",
            tailnet_ips: Vec::new(),
            self_v4: None,
            self_v6: None,
            magic_dns_suffix: None,
            key_expiry: None,
            auth_url: None,
            home_derp: None,
            derp_rtt_ms: BTreeMap::new(),
            active_exit_node: None,
            inbound_attached: false,
            last_error: None,
            peers: Vec::new(),
        }
    }
}

enum DataplaneCmd {
    DialTcp {
        remote: SocketAddr,
        display: String,
        reply: TcpDialReply,
    },
    BindUdp {
        reply: oneshot::Sender<Result<Box<dyn ProxyPacketConn>>>,
    },
    SyncNetmap {
        netmap: Box<NetmapState>,
        router: Box<AllowedIpsTable>,
        filter: CompiledPacketFilter,
        cached_home_derp: Option<u16>,
    },
    Ping {
        target: String,
        reply: oneshot::Sender<std::result::Result<TailscalePingResult, String>>,
    },
    InterfaceHandoff,
    ResetIdentity {
        node_secret: [u8; 32],
        disco_secret: [u8; 32],
    },
    Shutdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ControlDirective {
    RefreshPrefs,
    ForceInteractiveLogin,
    LogoutAndRotate,
}

struct RuntimeHandles {
    dataplane_tx: mpsc::Sender<DataplaneCmd>,
    control_cmd_tx: mpsc::Sender<ControlDirective>,
    dp_stop_tx: watch::Sender<bool>,
    dp_done_rx: Option<oneshot::Receiver<()>>,
    dataplane_thread: Option<std::thread::JoinHandle<()>>,
    control_task: tokio::task::JoinHandle<()>,
}

impl Drop for RuntimeHandles {
    fn drop(&mut self) {
        self.control_task.abort();
        let _ = self.dp_stop_tx.send(true);
        let _ = self.dataplane_tx.try_send(DataplaneCmd::Shutdown);
        if let Some(join) = self.dataplane_thread.take() {
            if join.is_finished() {
                let _ = join.join();
            } else {
                let _ = std::thread::Builder::new()
                    .name("meow-ts-dp-reap".into())
                    .spawn(move || {
                        let _ = join.join();
                    });
            }
        }
    }
}

struct NodeShared {
    config: TailscaleConfig,
    control_endpoint: ControlEndpoint,
    fingerprint: [u8; 32],
    dialers: TailscaleDialers,
    mutable: RwLock<MutableNodeSettings>,
    route_handle: TailnetRouteHandle,
    magic_dns: RwLock<Arc<MagicDnsTable>>,
    netmap_cache: RwLock<NetmapState>,
    status: RwLock<NodeRuntimeStatus>,
    active_disco_pub: RwLock<[u8; 32]>,
    discovered_endpoints: RwLock<Vec<(SocketAddr, i32)>>,
    endpoint_update_notify: Notify,
    ready_notify: Notify,
    stopping: AtomicBool,
    inbound_pkt_tx: RwLock<Option<mpsc::Sender<TailscaleInboundPacket>>>,
    inbound_reply_tx: mpsc::Sender<Bytes>,
    inbound_reply_rx: Mutex<Option<mpsc::Receiver<Bytes>>>,
    start_gate: tokio::sync::Mutex<Option<RuntimeHandles>>,
}

/// Shared Tailscale / Headscale mesh node backing [`super::TailscaleAdapter`],
/// `ts` DNS upstreams, `TAILSCALE,<name>` rules, `listeners: - type: tailscale`,
/// and `/tailscale/*` REST endpoints.
pub struct TailscaleNode {
    shared: Arc<NodeShared>,
    health: ProxyHealth,
}

impl Drop for TailscaleNode {
    fn drop(&mut self) {
        self.shared.stopping.store(true, Ordering::Release);
        if let Ok(mut guard) = self.shared.start_gate.try_lock() {
            let _ = guard.take();
        }
        self.shared.ready_notify.notify_waiters();
    }
}

impl TailscaleNode {
    /// Construct a `TailscaleNode` with zero disk or network side effects.
    ///
    /// Disk state (`state-file`), UDP sockets, `OutboundStack`, and TS2021
    /// control-plane tasks start lazily on [`Self::ensure_started`] or
    /// [`Self::start`] so offline config validation (`meow -t`) never touches
    /// the filesystem or network.
    pub fn new(
        config: TailscaleConfig,
        dialers: TailscaleDialers,
    ) -> std::result::Result<Arc<Self>, String> {
        Self::with_route_handle(config, dialers, TailnetRouteHandle::new())
    }

    pub fn with_route_handle(
        config: TailscaleConfig,
        dialers: TailscaleDialers,
        route_handle: TailnetRouteHandle,
    ) -> std::result::Result<Arc<Self>, String> {
        let control_endpoint = ControlEndpoint::parse(&config.control_url)?;
        let fingerprint = config.identity_fingerprint_with_url(&control_endpoint.canonical_url);
        let mutable = MutableNodeSettings {
            hostname: config.hostname.clone(),
            accept_routes: config.accept_routes,
            magic_dns: config.magic_dns,
            accept_search_domain: config.accept_search_domain,
            prefs: config.prefs.clone(),
        };
        let (inbound_reply_tx, inbound_reply_rx) = mpsc::channel(INBOUND_BRIDGE_CAP);
        let inbound_initial = config.inbound;

        let shared = Arc::new(NodeShared {
            config,
            control_endpoint,
            fingerprint,
            dialers,
            mutable: RwLock::new(mutable),
            route_handle,
            magic_dns: RwLock::new(Arc::new(MagicDnsTable::default())),
            netmap_cache: RwLock::new(NetmapState::default()),
            status: RwLock::new(NodeRuntimeStatus {
                inbound_attached: inbound_initial,
                ..NodeRuntimeStatus::default()
            }),
            active_disco_pub: RwLock::new([0u8; 32]),
            discovered_endpoints: RwLock::new(Vec::new()),
            endpoint_update_notify: Notify::new(),
            ready_notify: Notify::new(),
            stopping: AtomicBool::new(false),
            inbound_pkt_tx: RwLock::new(None),
            inbound_reply_tx,
            inbound_reply_rx: Mutex::new(Some(inbound_reply_rx)),
            start_gate: tokio::sync::Mutex::new(None),
        });

        Ok(Arc::new(Self {
            shared,
            health: ProxyHealth::new(),
        }))
    }

    #[must_use]
    pub fn config(&self) -> &TailscaleConfig {
        &self.shared.config
    }

    #[must_use]
    pub fn control_endpoint(&self) -> &ControlEndpoint {
        &self.shared.control_endpoint
    }

    #[must_use]
    pub fn name_str(&self) -> &str {
        &self.shared.config.name
    }

    #[must_use]
    pub fn route_handle(&self) -> TailnetRouteHandle {
        self.shared.route_handle.clone()
    }

    #[must_use]
    pub fn health(&self) -> &ProxyHealth {
        &self.health
    }

    #[must_use]
    pub fn local_tunnel_ip_for(&self, dst: IpAddr) -> Option<IpAddr> {
        let st = self.shared.status.read();
        match dst.to_canonical() {
            IpAddr::V4(_) => st.self_v4.map(IpAddr::V4),
            IpAddr::V6(_) => st.self_v6.map(IpAddr::V6),
        }
    }

    /// Update mutable routing and DNS preferences on a live reused node
    /// during `PUT /configs` without dropping WireGuard sessions.
    pub async fn apply_reloaded_config(&self, next: &TailscaleConfig) {
        {
            let mut m = self.shared.mutable.write();
            m.hostname.clone_from(&next.hostname);
            m.accept_routes = next.accept_routes;
            m.magic_dns = next.magic_dns;
            m.accept_search_domain = next.accept_search_domain;
            m.prefs = next.prefs.clone();
        }
        self.recompute_tables_from_cached_netmap().await;
        if let Some(handles) = self.shared.start_gate.lock().await.as_ref() {
            let _ = handles
                .control_cmd_tx
                .try_send(ControlDirective::RefreshPrefs);
        }
    }

    /// Synchronous variant used by synchronous config-layer proxy construction
    /// when reusing a fingerprint-matched live node across hot reloads.
    pub fn apply_reloaded_config_sync(&self, next: &TailscaleConfig) {
        {
            let mut m = self.shared.mutable.write();
            m.hostname.clone_from(&next.hostname);
            m.accept_routes = next.accept_routes;
            m.magic_dns = next.magic_dns;
            m.accept_search_domain = next.accept_search_domain;
            m.prefs = next.prefs.clone();
        }
        let nm = self.shared.netmap_cache.read().clone();
        if nm.has_received_map {
            let (accept_routes, magic_dns_on, accept_search, prefs) = {
                let m = self.shared.mutable.read();
                (
                    m.accept_routes,
                    m.magic_dns,
                    m.accept_search_domain,
                    m.prefs.clone(),
                )
            };
            let router = AllowedIpsTable::build(
                &nm,
                accept_routes,
                &prefs.exit_node,
                prefs.exit_node_allow_lan_access,
            );
            let filter = CompiledPacketFilter::compile(&nm.packet_filter);
            let (dns_table, route_snap) = MagicDnsTable::build_with_route_snapshot(
                &nm,
                magic_dns_on,
                accept_search,
                accept_routes,
            );
            *self.shared.magic_dns.write() = Arc::new(dns_table);
            self.shared.route_handle.store(route_snap);
            self.shared
                .status
                .write()
                .active_exit_node
                .clone_from(&router.active_exit_node_label);
            if let Ok(guard) = self.shared.start_gate.try_lock() {
                if let Some(handles) = guard.as_ref() {
                    let cached_home = self.shared.status.read().home_derp;
                    let _ = handles.dataplane_tx.try_send(DataplaneCmd::SyncNetmap {
                        netmap: Box::new(nm),
                        router: Box::new(router),
                        filter,
                        cached_home_derp: cached_home,
                    });
                    let _ = handles
                        .control_cmd_tx
                        .try_send(ControlDirective::RefreshPrefs);
                }
            }
        } else if let Ok(guard) = self.shared.start_gate.try_lock() {
            if let Some(handles) = guard.as_ref() {
                let _ = handles
                    .control_cmd_tx
                    .try_send(ControlDirective::RefreshPrefs);
            }
        }
    }

    /// Launch background dataplane and control-plane actors if not yet running,
    /// without blocking for the initial `MapResponse`.
    pub async fn start(&self) -> Result<()> {
        if self.shared.stopping.load(Ordering::Acquire) {
            return Err(MeowError::Proxy(format!(
                "tailscale {}: node is shutting down",
                self.name_str()
            )));
        }
        let mut guard = self.shared.start_gate.lock().await;
        if guard.is_some() {
            return Ok(());
        }

        let loaded = PersistedNodeState::load_or_init(
            &self.shared.config.state_file,
            &self.shared.control_endpoint.canonical_url,
            self.shared.config.auth_key.as_deref(),
            self.shared.config.ephemeral,
        )
        .map_err(MeowError::Io)?;

        {
            let mut st = self.shared.status.write();
            st.backend_state = "Starting";
            st.last_error = None;
        }

        let (dp_tx, dp_rx) = mpsc::channel::<DataplaneCmd>(512);
        let (ctrl_tx, ctrl_rx) = mpsc::channel::<ControlDirective>(32);

        let inbound_reply_rx = self
            .shared
            .inbound_reply_rx
            .lock()
            .take()
            .unwrap_or_else(|| {
                let (_tx, rx) = mpsc::channel(1);
                rx
            });

        let effective_opts = meow_common::DialerOpts::resolve(
            &self.shared.config.node_dialer_opts,
            &meow_common::global_dialer_opts(),
        );
        let dp_opts = effective_opts.clone();
        *self.shared.active_disco_pub.write() = loaded.disco_private_key.public_key_bytes();
        let dp_shared = Arc::clone(&self.shared);
        let node_sk_bytes = *loaded.state.node_private_key.as_bytes();
        let disco_sk_bytes = *loaded.disco_private_key.as_bytes();
        let (dp_stop_tx, dp_stop_rx) = watch::channel(false);
        let (dp_done_tx, dp_done_rx) = oneshot::channel::<()>();
        let thread_name = format!("meow-ts-dp-{}", self.shared.config.name);

        // Single-threaded runtime pinned to the dedicated `meow-ts-dp` OS
        // thread: wire RX runs on `BridgedEndpoint`'s dedicated `poll(2)`
        // thread while wire TX flushes non-blocking batches directly from
        // `udp_outbox_v4`/`v6` via `BridgedEndpoint::send_outbox_direct` with
        // zero intermediate channel or worker-thread hops.
        let dp_rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(MeowError::Io)?;
        let dataplane_thread = std::thread::Builder::new()
            .name(thread_name)
            .stack_size(1024 * 1024)
            .spawn(move || {
                dp_rt.block_on(meow_common::dialer_opts_scope(dp_opts, async move {
                    run_dataplane_actor(
                        dp_shared,
                        node_sk_bytes,
                        disco_sk_bytes,
                        dp_rx,
                        inbound_reply_rx,
                        dp_stop_rx,
                    )
                    .await;
                }));
                drop(dp_rt);
                let _ = dp_done_tx.send(());
            })
            .map_err(MeowError::Io)?;

        let ctrl_shared = Arc::clone(&self.shared);
        let ctrl_dp_tx = dp_tx.clone();
        let control_task =
            tokio::spawn(meow_common::dialer_opts_scope(effective_opts, async move {
                run_control_supervisor(ctrl_shared, loaded, ctrl_dp_tx, ctrl_rx).await;
            }));

        *guard = Some(RuntimeHandles {
            dataplane_tx: dp_tx,
            control_cmd_tx: ctrl_tx,
            dp_stop_tx,
            dp_done_rx: Some(dp_done_rx),
            dataplane_thread: Some(dataplane_thread),
            control_task,
        });
        Ok(())
    }

    /// Ensure the node is started and wait up to `STARTUP_READY_TIMEOUT` for
    /// the initial `MapResponse` to program Tailnet addresses (failing fast on
    /// `NeedsLogin` or fatal auth rejection).
    pub async fn ensure_started(&self) -> Result<()> {
        // Register the notified waiter BEFORE checking `snapshot().ready` so we
        // cannot miss a concurrent `ready_notify.notify_waiters()` transition.
        let notified = self.shared.ready_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        self.start().await?;

        if self.shared.route_handle.snapshot().ready {
            return Ok(());
        }
        {
            let st = self.shared.status.read();
            if st.backend_state == "NeedsLogin" {
                let hint = st
                    .auth_url
                    .as_deref()
                    .unwrap_or("run meow-cli tailscale login");
                return Err(MeowError::Proxy(format!(
                    "tailscale {}: interactive login required ({hint})",
                    self.name_str()
                )));
            }
        }

        let wait_res = tokio::time::timeout(STARTUP_READY_TIMEOUT, notified).await;
        if self.shared.route_handle.snapshot().ready {
            return Ok(());
        }
        let st = self.shared.status.read();
        if st.backend_state == "NeedsLogin" {
            let hint = st
                .auth_url
                .as_deref()
                .unwrap_or("run meow-cli tailscale login");
            return Err(MeowError::Proxy(format!(
                "tailscale {}: interactive login required ({hint})",
                self.name_str()
            )));
        }
        if let Some(err) = &st.last_error {
            return Err(MeowError::Proxy(format!(
                "tailscale {}: {err}",
                self.name_str()
            )));
        }
        if wait_res.is_err() {
            return Err(MeowError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "tailscale {}: timed out waiting for control netmap",
                    self.name_str()
                ),
            )));
        }
        Err(MeowError::Proxy(format!(
            "tailscale {}: node not ready (state={})",
            self.name_str(),
            st.backend_state
        )))
    }

    pub async fn dial_tcp_addr(
        &self,
        addr: SocketAddr,
        display: String,
    ) -> Result<Box<dyn ProxyConn>> {
        self.ensure_started().await?;
        let dp_tx = self.dataplane_sender().await?;
        let (reply_tx, reply_rx) = oneshot::channel();
        dp_tx
            .send(DataplaneCmd::DialTcp {
                remote: meow_common::canonical_socket_addr(addr),
                display,
                reply: reply_tx,
            })
            .await
            .map_err(|_| {
                MeowError::Proxy(format!("tailscale {}: dataplane closed", self.name_str()))
            })?;
        reply_rx.await.map_err(|_| {
            MeowError::Proxy(format!("tailscale {}: tcp dial cancelled", self.name_str()))
        })?
    }

    pub async fn bind_udp_conn(&self) -> Result<Box<dyn ProxyPacketConn>> {
        self.ensure_started().await?;
        let dp_tx = self.dataplane_sender().await?;
        let (reply_tx, reply_rx) = oneshot::channel();
        dp_tx
            .send(DataplaneCmd::BindUdp { reply: reply_tx })
            .await
            .map_err(|_| {
                MeowError::Proxy(format!("tailscale {}: dataplane closed", self.name_str()))
            })?;
        reply_rx.await.map_err(|_| {
            MeowError::Proxy(format!("tailscale {}: udp bind cancelled", self.name_str()))
        })?
    }

    pub fn trigger_interface_handoff(&self) {
        if let Ok(guard) = self.shared.start_gate.try_lock() {
            if let Some(handles) = guard.as_ref() {
                let _ = handles
                    .dataplane_tx
                    .try_send(DataplaneCmd::InterfaceHandoff);
            }
        }
    }

    /// Resolve a Tailnet or Split-DNS hostname to IP addresses.
    pub async fn resolve_tailnet_host(
        &self,
        host: &str,
        include_ipv6: bool,
    ) -> std::result::Result<Vec<IpAddr>, String> {
        self.ensure_started().await.map_err(|e| e.to_string())?;

        let table = Arc::clone(&self.shared.magic_dns.read());
        if let Some(local_ips) = table.resolve_local_ips(host, include_ipv6) {
            return Ok(local_ips);
        }

        let Some(upstreams) = table.split_upstreams_for(host).map(<[SocketAddr]>::to_vec) else {
            return Ok(Vec::new());
        };

        let mut out = Vec::new();
        let q_v4 = build_dns_wire_query(host, RecordType::A)?;
        if let Ok(wire_resp) = self.forward_split_dns(&q_v4, &upstreams).await {
            parse_dns_answer_ips(&wire_resp, false, &mut out);
        }
        if include_ipv6 {
            let q_v6 = build_dns_wire_query(host, RecordType::AAAA)?;
            if let Ok(wire_resp) = self.forward_split_dns(&q_v6, &upstreams).await {
                parse_dns_answer_ips(&wire_resp, true, &mut out);
            }
        }
        Ok(out)
    }

    async fn forward_split_dns(
        &self,
        wire_query: &[u8],
        upstreams: &[SocketAddr],
    ) -> std::result::Result<Vec<u8>, String> {
        let mut last_err = String::from("no split-dns upstreams available");
        for &upstream in upstreams {
            if self.shared.config.udp {
                if let Ok(udp_conn) = self.bind_udp_conn().await {
                    let expected_peer = meow_common::canonical_socket_addr(upstream);
                    let udp_attempt = tokio::time::timeout(DNS_FORWARD_TIMEOUT, async {
                        udp_conn
                            .write_packet(wire_query, &expected_peer)
                            .await
                            .map_err(|e| e.to_string())?;
                        let mut buf = vec![0u8; 4096];
                        loop {
                            let (n, from) = udp_conn
                                .read_packet(&mut buf)
                                .await
                                .map_err(|e| e.to_string())?;
                            if meow_common::canonical_socket_addr(from) != expected_peer {
                                continue;
                            }
                            if wire_query.len() >= 2 && (n < 2 || buf[0..2] != wire_query[0..2]) {
                                continue;
                            }
                            buf.truncate(n);
                            return Ok::<Vec<u8>, String>(buf);
                        }
                    })
                    .await;
                    let _ = udp_conn.close();

                    match udp_attempt {
                        Ok(Ok(resp)) => {
                            let truncated =
                                Message::from_bytes(&resp).is_ok_and(|m| m.metadata.truncation);
                            if !truncated {
                                return Ok(resp);
                            }
                        }
                        Ok(Err(e)) => {
                            tracing::debug!(upstream = %upstream, error = %e, "split-dns UDP failed; retrying over TCP");
                        }
                        Err(_) => {
                            tracing::debug!(upstream = %upstream, "split-dns UDP timed out; retrying over TCP");
                        }
                    }
                }
            }

            // RFC 7766 2-byte big-endian length-prefixed DNS-over-TCP fallback
            // inside the Tailscale tunnel (handles TC=1 or `udp: false`).
            let tcp_attempt = tokio::time::timeout(DNS_FORWARD_TIMEOUT, async {
                let mut stream = self
                    .dial_tcp_addr(upstream, upstream.to_string())
                    .await
                    .map_err(|e| e.to_string())?;
                let len = u16::try_from(wire_query.len())
                    .map_err(|_| String::from("DNS query exceeds 65535 bytes"))?;
                let mut framed = Vec::with_capacity(2 + wire_query.len());
                framed.extend_from_slice(&len.to_be_bytes());
                framed.extend_from_slice(wire_query);
                stream.write_all(&framed).await.map_err(|e| e.to_string())?;
                stream.flush().await.map_err(|e| e.to_string())?;

                let mut len_hdr = [0u8; 2];
                stream
                    .read_exact(&mut len_hdr)
                    .await
                    .map_err(|e| e.to_string())?;
                let resp_len = u16::from_be_bytes(len_hdr) as usize;
                let mut body = vec![0u8; resp_len];
                stream
                    .read_exact(&mut body)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok::<Vec<u8>, String>(body)
            })
            .await;

            match tcp_attempt {
                Ok(Ok(resp)) => return Ok(resp),
                Ok(Err(e)) => last_err = e,
                Err(_) => last_err = format!("split-dns TCP {upstream} timed out"),
            }
        }
        Err(last_err)
    }

    async fn dataplane_sender(&self) -> Result<mpsc::Sender<DataplaneCmd>> {
        let guard = self.shared.start_gate.lock().await;
        guard
            .as_ref()
            .map(|h| h.dataplane_tx.clone())
            .ok_or_else(|| {
                MeowError::Proxy(format!(
                    "tailscale {}: runtime not running",
                    self.name_str()
                ))
            })
    }

    async fn recompute_tables_from_cached_netmap(&self) {
        let nm = self.shared.netmap_cache.read().clone();
        if !nm.has_received_map {
            return;
        }
        let (accept_routes, magic_dns_on, accept_search, prefs) = {
            let m = self.shared.mutable.read();
            (
                m.accept_routes,
                m.magic_dns,
                m.accept_search_domain,
                m.prefs.clone(),
            )
        };
        let router = AllowedIpsTable::build(
            &nm,
            accept_routes,
            &prefs.exit_node,
            prefs.exit_node_allow_lan_access,
        );
        if router.exit_node_unresolved() {
            logbook::event(
                logbook::kind::TAILSCALE_STATE,
                Level::Warning,
                format!(
                    "Configured exit-node '{}' was not found in tailnet peers; routing without exit node.",
                    prefs.exit_node
                ),
            )
            .subject(self.name_str())
            .coalesce()
            .record();
        }
        let filter = CompiledPacketFilter::compile(&nm.packet_filter);
        let (dns_table, route_snap) = MagicDnsTable::build_with_route_snapshot(
            &nm,
            magic_dns_on,
            accept_search,
            accept_routes,
        );
        *self.shared.magic_dns.write() = Arc::new(dns_table);
        self.shared.route_handle.store(route_snap);
        {
            let mut st = self.shared.status.write();
            st.active_exit_node
                .clone_from(&router.active_exit_node_label);
        }

        if let Some(handles) = self.shared.start_gate.lock().await.as_ref() {
            let cached_home = self.shared.status.read().home_derp;
            let _ = handles
                .dataplane_tx
                .send(DataplaneCmd::SyncNetmap {
                    netmap: Box::new(nm),
                    router: Box::new(router),
                    filter,
                    cached_home_derp: cached_home,
                })
                .await;
        }
    }
}

#[async_trait]
impl TailscaleControlHandle for TailscaleNode {
    fn name(&self) -> &str {
        self.name_str()
    }

    fn identity_fingerprint(&self) -> [u8; 32] {
        self.shared.fingerprint
    }

    fn route_handle(&self) -> TailnetRouteHandle {
        self.shared.route_handle.clone()
    }

    fn summary(&self) -> TailscaleNodeSummary {
        let st = self.shared.status.read();
        let online_peers = st.peers.iter().filter(|p| p.online != Some(false)).count();
        TailscaleNodeSummary {
            name: self.shared.config.name.clone(),
            backend_state: st.backend_state.to_owned(),
            tailnet_ips: st.tailnet_ips.clone(),
            magic_dns_suffix: st.magic_dns_suffix.clone(),
            home_derp: st.home_derp,
            auth_url: st.auth_url.clone(),
            exit_node: st.active_exit_node.clone(),
            online_peers,
            total_peers: st.peers.len(),
        }
    }

    fn detail(&self) -> TailscaleNodeDetail {
        let st = self.shared.status.read();
        let m = self.shared.mutable.read();
        TailscaleNodeDetail {
            name: self.shared.config.name.clone(),
            backend_state: st.backend_state.to_owned(),
            control_url: self.shared.control_endpoint.canonical_url.clone(),
            hostname: m.hostname.clone(),
            tailnet_ips: st.tailnet_ips.clone(),
            magic_dns_suffix: st.magic_dns_suffix.clone(),
            key_expiry: st.key_expiry.clone(),
            auth_url: st.auth_url.clone(),
            home_derp: st.home_derp,
            derp_rtt_ms: st.derp_rtt_ms.clone(),
            exit_node: st.active_exit_node.clone(),
            accept_routes: m.accept_routes,
            inbound_enabled: st.inbound_attached,
            last_error: st.last_error.clone(),
            peers: st.peers.clone(),
        }
    }

    fn is_on_demand(&self) -> bool {
        self.shared.config.on_demand
    }

    fn inline_inbound_config(&self) -> Option<(u16, bool)> {
        self.shared
            .config
            .inbound
            .then_some((self.shared.config.mtu, self.shared.config.udp))
    }

    fn attach_inbound(&self) -> Option<TailscaleInboundBridge> {
        let (pkt_tx, pkt_rx) = mpsc::channel(INBOUND_BRIDGE_CAP);
        *self.shared.inbound_pkt_tx.write() = Some(pkt_tx);
        self.shared.status.write().inbound_attached = true;
        Some(TailscaleInboundBridge {
            rx: pkt_rx,
            tx: self.shared.inbound_reply_tx.clone(),
        })
    }

    fn detach_inbound(&self) {
        *self.shared.inbound_pkt_tx.write() = None;
        self.shared.status.write().inbound_attached = false;
    }

    async fn start_background(&self) -> std::result::Result<(), String> {
        self.start().await.map_err(|e| e.to_string())
    }

    async fn query_dns(&self, wire_query: &[u8]) -> std::result::Result<Vec<u8>, String> {
        self.ensure_started().await.map_err(|e| e.to_string())?;
        let lookup = {
            let table = Arc::clone(&self.shared.magic_dns.read());
            table.handle_wire_query(wire_query)?
        };
        match lookup {
            MagicDnsLookup::LocalAnswer(bytes) => Ok(bytes),
            MagicDnsLookup::ForwardTo(upstreams) => {
                self.forward_split_dns(wire_query, &upstreams).await
            }
        }
    }

    async fn resolve_host(
        &self,
        host: &str,
        ipv6: bool,
    ) -> std::result::Result<Vec<IpAddr>, String> {
        self.resolve_tailnet_host(host, ipv6).await
    }

    async fn login(&self) -> std::result::Result<TailscaleLoginResponse, String> {
        let notified = self.shared.ready_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        self.start().await.map_err(|e| e.to_string())?;
        {
            let st = self.shared.status.read();
            if st.backend_state == "Running" {
                return Ok(TailscaleLoginResponse {
                    state: "Running".into(),
                    auth_url: None,
                });
            }
            if st.backend_state == "NeedsLogin" && st.auth_url.is_some() {
                return Ok(TailscaleLoginResponse {
                    state: "NeedsLogin".into(),
                    auth_url: st.auth_url.clone(),
                });
            }
        }

        if let Some(handles) = self.shared.start_gate.lock().await.as_ref() {
            let _ = handles
                .control_cmd_tx
                .send(ControlDirective::ForceInteractiveLogin)
                .await;
        }
        let _ = tokio::time::timeout(Duration::from_secs(10), notified).await;
        let st = self.shared.status.read();
        Ok(TailscaleLoginResponse {
            state: st.backend_state.to_owned(),
            auth_url: st.auth_url.clone(),
        })
    }

    async fn logout(&self) -> std::result::Result<TailscaleLoginResponse, String> {
        let notified = self.shared.ready_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        self.start().await.map_err(|e| e.to_string())?;
        if let Some(handles) = self.shared.start_gate.lock().await.as_ref() {
            let _ = handles
                .control_cmd_tx
                .send(ControlDirective::LogoutAndRotate)
                .await;
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), notified).await;
        let st = self.shared.status.read();
        Ok(TailscaleLoginResponse {
            state: st.backend_state.to_owned(),
            auth_url: st.auth_url.clone(),
        })
    }

    async fn set_exit_node(
        &self,
        exit_node: &str,
    ) -> std::result::Result<TailscaleNodeSummary, String> {
        self.ensure_started().await.map_err(|e| e.to_string())?;
        let trimmed = exit_node.trim();
        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("none") {
            let nm = self.shared.netmap_cache.read();
            let resolved = super::router::resolve_exit_node_peer(&nm, trimmed);
            let Some(peer) = resolved else {
                return Err(format!(
                    "exit-node '{trimmed}' does not match any live tailnet peer"
                ));
            };
            if !peer.is_exit_node_option() {
                return Err(format!(
                    "peer '{}' does not advertise exit-node default routes (0.0.0.0/0)",
                    peer.hostname_label()
                ));
            }
        }
        {
            let mut m = self.shared.mutable.write();
            if trimmed.eq_ignore_ascii_case("none") {
                m.prefs.exit_node.clear();
            } else {
                m.prefs.exit_node = trimmed.to_owned();
            }
        }
        self.recompute_tables_from_cached_netmap().await;
        Ok(self.summary())
    }

    async fn ping(&self, target: &str) -> std::result::Result<TailscalePingResult, String> {
        self.ensure_started().await.map_err(|e| e.to_string())?;
        let dp_tx = self.dataplane_sender().await.map_err(|e| e.to_string())?;
        let (reply_tx, reply_rx) = oneshot::channel();
        dp_tx
            .send(DataplaneCmd::Ping {
                target: target.to_owned(),
                reply: reply_tx,
            })
            .await
            .map_err(|_| String::from("tailscale dataplane closed"))?;
        match tokio::time::timeout(DIAGNOSTIC_PING_TIMEOUT, reply_rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(String::from("diagnostic ping cancelled")),
            Err(_) => Err(format!("ping to '{target}' timed out")),
        }
    }

    async fn shutdown(&self) {
        self.shared.stopping.store(true, Ordering::Release);
        let handles = self.shared.start_gate.lock().await.take();
        if let Some(mut h) = handles {
            let _ = h.dp_stop_tx.send(true);
            let _ = h.dataplane_tx.try_send(DataplaneCmd::Shutdown);
            h.control_task.abort();
            let exited = match h.dp_done_rx.take() {
                Some(done_rx) => tokio::time::timeout(Duration::from_secs(2), done_rx)
                    .await
                    .is_ok(),
                None => false,
            };
            if exited {
                if let Some(th) = h.dataplane_thread.take() {
                    let _ = th.join();
                }
            }
        }
        self.shared.status.write().backend_state = "Stopped";
        self.shared.ready_notify.notify_waiters();
    }
}

fn build_dns_wire_query(host: &str, qtype: RecordType) -> std::result::Result<Vec<u8>, String> {
    let fqdn = format!("{}.", meow_common::normalize_dns_name(host));
    let name = Name::from_ascii(&fqdn).map_err(|e| format!("invalid DNS name '{host}': {e}"))?;
    let mut msg = Message::new(rand::random(), MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.add_query(Query::query(name, qtype));
    msg.to_bytes()
        .map_err(|e| format!("failed to encode DNS query for '{host}': {e}"))
}

fn parse_dns_answer_ips(wire_resp: &[u8], ipv6: bool, out: &mut Vec<IpAddr>) {
    let Ok(msg) = Message::from_bytes(wire_resp) else {
        return;
    };
    for rec in &msg.answers {
        match &rec.data {
            RData::A(a) if !ipv6 => {
                let ip = IpAddr::V4(a.0);
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
            RData::AAAA(aaaa) if ipv6 => {
                let ip = IpAddr::V6(aaaa.0);
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
            _ => {}
        }
    }
}

fn build_hostinfo(shared: &NodeShared) -> HostinfoWire {
    let (hostname, mut routable_ips, advertise_exit) = {
        let m = shared.mutable.read();
        (
            m.hostname.clone(),
            m.prefs.advertise_routes.clone(),
            m.prefs.advertise_exit_node,
        )
    };
    if advertise_exit {
        let v4_default: ipnet::IpNet = ipnet::Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0)
            .expect("0/0 valid")
            .into();
        let v6_default: ipnet::IpNet = ipnet::Ipv6Net::new(Ipv6Addr::UNSPECIFIED, 0)
            .expect("::/0 valid")
            .into();
        if !routable_ips.contains(&v4_default) {
            routable_ips.push(v4_default);
        }
        if !routable_ips.contains(&v6_default) {
            routable_ips.push(v6_default);
        }
    }
    let home_derp = shared.status.read().home_derp.filter(|&r| r > 0);
    let net_info = home_derp.map(|region| NetInfoWire {
        preferred_derp: Some(region),
        working_udp: Some(true),
        working_ipv6: Some(shared.config.ipv6),
    });
    HostinfoWire {
        ipn_version: Some(format!("1.106.0-meow-{}", env!("CARGO_PKG_VERSION"))),
        os: Some(std::env::consts::OS.to_owned()),
        hostname: (!hostname.trim().is_empty()).then_some(hostname),
        app: Some(String::from("meow-rs")),
        routable_ips,
        request_tags: shared.config.advertise_tags.clone(),
        net_info,
    }
}

async fn run_control_supervisor(
    shared: Arc<NodeShared>,
    mut identity: LoadedIdentity,
    dp_tx: mpsc::Sender<DataplaneCmd>,
    mut cmd_rx: mpsc::Receiver<ControlDirective>,
) {
    let mut backoff = Duration::from_millis(500);
    let mut interactive_requested =
        shared.config.auth_key.is_none() && shared.config.oauth_client_secret.is_none();
    let mut logged_out_hold = false;

    while !shared.stopping.load(Ordering::Acquire) {
        if logged_out_hold {
            tokio::select! {
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(ControlDirective::ForceInteractiveLogin) => {
                            logged_out_hold = false;
                            interactive_requested = true;
                        }
                        Some(ControlDirective::LogoutAndRotate) | Some(ControlDirective::RefreshPrefs) => {}
                        None => break,
                    }
                }
            }
            continue;
        }

        let attempt = control_connect_and_stream(
            &shared,
            &mut identity,
            &dp_tx,
            &mut cmd_rx,
            &mut interactive_requested,
            &mut logged_out_hold,
        )
        .await;

        if shared.stopping.load(Ordering::Acquire) {
            break;
        }

        match attempt {
            Ok(()) => {
                backoff = Duration::from_millis(500);
            }
            Err(err_msg) => {
                tracing::warn!(
                    "tailscale {}: control session interrupted: {err_msg}",
                    shared.config.name
                );
                {
                    let mut st = shared.status.write();
                    st.last_error = Some(err_msg.clone());
                    if st.backend_state == "Starting" {
                        st.backend_state = "Disconnected";
                    }
                }
                logbook::event(
                    logbook::kind::TAILSCALE_STATE,
                    Level::Warning,
                    format!("Control connection lost: {err_msg}"),
                )
                .subject(shared.config.name.as_str())
                .coalesce()
                .record();
                shared.ready_notify.notify_waiters();

                let jitter_ms = rand::random::<u64>() % 250;
                let sleep_for = backoff + Duration::from_millis(jitter_ms);
                backoff = (backoff * 2).min(Duration::from_secs(30));

                tokio::select! {
                    _ = tokio::time::sleep(sleep_for) => {}
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(ControlDirective::ForceInteractiveLogin) => {
                                interactive_requested = true;
                                logged_out_hold = false;
                                backoff = Duration::from_millis(250);
                            }
                            Some(ControlDirective::LogoutAndRotate) => {
                                rotate_identity_on_logout(&shared, &mut identity, &dp_tx).await;
                                logged_out_hold = true;
                            }
                            Some(ControlDirective::RefreshPrefs) => {}
                            None => break,
                        }
                    }
                }
            }
        }
    }
}

async fn rotate_identity_on_logout(
    shared: &NodeShared,
    identity: &mut LoadedIdentity,
    dp_tx: &mpsc::Sender<DataplaneCmd>,
) {
    identity.old_node_public_key = Some(identity.state.node_private_key.public_key_bytes());
    identity.state.node_private_key = SecretKey32::generate();
    identity.state.node_id = None;
    identity.disco_private_key = SecretKey32::generate();
    *shared.active_disco_pub.write() = identity.disco_private_key.public_key_bytes();
    if !shared.config.ephemeral {
        let _ = identity.state.save_atomic(&shared.config.state_file);
    }
    let _ = dp_tx
        .send(DataplaneCmd::ResetIdentity {
            node_secret: *identity.state.node_private_key.as_bytes(),
            disco_secret: *identity.disco_private_key.as_bytes(),
        })
        .await;
    shared
        .route_handle
        .store(meow_common::TailnetRouteSnapshot::default());
    {
        let mut st = shared.status.write();
        st.backend_state = "NeedsLogin";
        st.auth_url = None;
        st.tailnet_ips.clear();
        st.self_v4 = None;
        st.self_v6 = None;
        st.peers.clear();
    }
    logbook::event(
        logbook::kind::TAILSCALE_AUTH,
        Level::Info,
        "Logged out and rotated Tailscale node key.",
    )
    .subject(shared.config.name.as_str())
    .record();
    shared.ready_notify.notify_waiters();
}

async fn control_connect_and_stream(
    shared: &Arc<NodeShared>,
    identity: &mut LoadedIdentity,
    dp_tx: &mpsc::Sender<DataplaneCmd>,
    cmd_rx: &mut mpsc::Receiver<ControlDirective>,
    interactive_requested: &mut bool,
    logged_out_hold: &mut bool,
) -> std::result::Result<(), String> {
    let server_pub = fetch_server_key(
        &shared.control_endpoint,
        shared.dialers.control.as_ref(),
        shared.config.skip_cert_verify,
    )
    .await
    .map_err(|e| format!("fetch /key: {e}"))?;

    let mut effective_auth_key: Option<String> = None;
    if let Some(oauth_secret) = shared
        .config
        .oauth_client_secret
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        let token = exchange_oauth_secret(
            &shared.control_endpoint,
            shared.dialers.control.as_ref(),
            shared.config.skip_cert_verify,
            oauth_secret,
        )
        .await
        .map_err(|e| format!("oauth token exchange: {e}"))?;
        effective_auth_key = Some(token);
    } else if let Some(ak) = shared
        .config
        .auth_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if identity.force_reauth || identity.state.node_id.is_none() {
            effective_auth_key = Some(ak.to_owned());
        }
    }

    let session = Ts2021Session::connect(
        &shared.control_endpoint,
        shared.dialers.control.as_ref(),
        shared.config.skip_cert_verify,
        identity.state.machine_private_key.to_static_secret(),
        &server_pub,
    )
    .await
    .map_err(|e| format!("ts2021 noise upgrade: {e}"))?;

    let node_pub = identity.state.node_private_key.public_key_bytes();
    let reg_req = RegisterRequestWire {
        version: CAPABILITY_VERSION,
        node_key: format_prefixed_key(KEY_PREFIX_NODE, &node_pub),
        old_node_key: identity
            .old_node_public_key
            .map(|old| format_prefixed_key(KEY_PREFIX_NODE, &old)),
        auth: effective_auth_key.map(|k| RegisterAuthWire { auth_key: Some(k) }),
        expiry: None,
        followup: None,
        hostinfo: Some(build_hostinfo(shared)),
        ephemeral: shared.config.ephemeral,
    };

    let mut reg_resp = session
        .register(&node_pub, &reg_req)
        .await
        .map_err(|e| format!("/machine/register: {e}"))?;

    if reg_resp.node_key_expired {
        {
            let mut st = shared.status.write();
            st.backend_state = "NeedsLogin";
            st.last_error = Some(String::from("node key expired"));
        }
        logbook::event(
            logbook::kind::TAILSCALE_AUTH,
            Level::Error,
            "Tailscale node key expired; re-authentication required.",
        )
        .subject(shared.config.name.as_str())
        .coalesce()
        .record();
        shared.ready_notify.notify_waiters();
        if reg_resp.auth_url.is_empty() && *interactive_requested {
            // Rotate the expired node key (preserving OldNodeKey so the server
            // keeps our NodeID and Tailnet IP) and re-register for a fresh AuthURL.
            identity.old_node_public_key = Some(node_pub);
            identity.state.node_private_key = SecretKey32::generate();
            if !shared.config.ephemeral {
                let _ = identity.state.save_atomic(&shared.config.state_file);
            }
            *shared.active_disco_pub.write() = identity.disco_private_key.public_key_bytes();
            let _ = dp_tx
                .send(DataplaneCmd::ResetIdentity {
                    node_secret: *identity.state.node_private_key.as_bytes(),
                    disco_secret: *identity.disco_private_key.as_bytes(),
                })
                .await;
            let rotated_pub = identity.state.node_private_key.public_key_bytes();
            let retry_req = RegisterRequestWire {
                version: CAPABILITY_VERSION,
                node_key: format_prefixed_key(KEY_PREFIX_NODE, &rotated_pub),
                old_node_key: Some(format_prefixed_key(KEY_PREFIX_NODE, &node_pub)),
                auth: None,
                expiry: None,
                followup: None,
                hostinfo: Some(build_hostinfo(shared)),
                ephemeral: shared.config.ephemeral,
            };
            reg_resp = session
                .register(&rotated_pub, &retry_req)
                .await
                .map_err(|e| format!("rotated /machine/register: {e}"))?;
        }
    }

    if !reg_resp.machine_authorized && !reg_resp.auth_url.is_empty() {
        let auth_url = reg_resp.auth_url.clone();
        {
            let mut st = shared.status.write();
            st.backend_state = "NeedsLogin";
            st.auth_url = Some(auth_url.clone());
        }
        logbook::event(
            logbook::kind::TAILSCALE_AUTH,
            Level::Warning,
            "Interactive Tailscale login required; approve this node via auth_url.",
        )
        .subject(shared.config.name.as_str())
        .field("auth_url", auth_url.as_str())
        .coalesce()
        .record();
        shared.ready_notify.notify_waiters();

        if !*interactive_requested && shared.config.auth_key.is_some() {
            return Err(String::from(
                "control server rejected auth-key and requested interactive login",
            ));
        }

        let active_node_pub = identity.state.node_private_key.public_key_bytes();
        let followup_req = RegisterRequestWire {
            version: CAPABILITY_VERSION,
            node_key: format_prefixed_key(KEY_PREFIX_NODE, &active_node_pub),
            old_node_key: None,
            auth: None,
            expiry: None,
            followup: Some(auth_url),
            hostinfo: Some(build_hostinfo(shared)),
            ephemeral: shared.config.ephemeral,
        };

        tokio::select! {
            res = session.register(&active_node_pub, &followup_req) => {
                reg_resp = res.map_err(|e| format!("followup /machine/register: {e}"))?;
            }
            cmd = cmd_rx.recv() => {
                if let Some(ControlDirective::LogoutAndRotate) = cmd {
                    rotate_identity_on_logout(shared, identity, dp_tx).await;
                    *logged_out_hold = true;
                }
                return Ok(());
            }
        }
    }

    if !reg_resp.machine_authorized && reg_resp.node_key_expired {
        return Err(String::from("node key expired and unauthorized"));
    }

    identity.force_reauth = false;
    identity.old_node_public_key = None;
    {
        let mut st = shared.status.write();
        st.auth_url = None;
    }

    let node_pub = identity.state.node_private_key.public_key_bytes();
    if let Some(cached_derp) = identity.state.cached_derp_home_region.filter(|&r| r > 0) {
        let mut st = shared.status.write();
        if st.home_derp.is_none() {
            st.home_derp = Some(cached_derp);
        }
    }
    let disco_pub = {
        let current = *shared.active_disco_pub.read();
        if current == [0u8; 32] {
            let init = identity.disco_private_key.public_key_bytes();
            *shared.active_disco_pub.write() = init;
            init
        } else {
            current
        }
    };
    let (eps, ep_types) = current_endpoint_lists(shared);
    let map_req = MapRequestWire {
        version: CAPABILITY_VERSION,
        compress: String::from("zstd"),
        keep_alive: true,
        node_key: format_prefixed_key(KEY_PREFIX_NODE, &node_pub),
        disco_key: format_prefixed_key(KEY_PREFIX_DISCO, &disco_pub),
        stream: true,
        read_only: None,
        omit_peers: None,
        endpoints: eps,
        endpoint_types: ep_types,
        hostinfo: Some(build_hostinfo(shared)),
    };

    let mut map_stream = session
        .open_map_stream(&node_pub, &map_req)
        .await
        .map_err(|e| format!("/machine/map open: {e}"))?;

    let mut netmap = NetmapState::default();
    let mut was_running = false;

    loop {
        tokio::select! {
            biased;
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(ControlDirective::LogoutAndRotate) => {
                        rotate_identity_on_logout(shared, identity, dp_tx).await;
                        *logged_out_hold = true;
                        return Ok(());
                    }
                    Some(ControlDirective::ForceInteractiveLogin) => {
                        *interactive_requested = true;
                    }
                    Some(ControlDirective::RefreshPrefs) => {
                        persist_cached_home_derp(shared, identity);
                        let live_disco_pub = *shared.active_disco_pub.read();
                        send_lite_map_update(&session, shared, &node_pub, &live_disco_pub).await;
                    }
                    None => return Ok(()),
                }
            }
            _ = shared.endpoint_update_notify.notified() => {
                persist_cached_home_derp(shared, identity);
                let live_disco_pub = *shared.active_disco_pub.read();
                send_lite_map_update(&session, shared, &node_pub, &live_disco_pub).await;
            }
            frame = map_stream.next_response() => {
                let resp = frame.map_err(|e| format!("/machine/map stream: {e}"))?;
                let Some(resp) = resp else {
                    return Err(String::from("control closed /machine/map stream"));
                };
                if !netmap.apply_delta(resp) {
                    continue;
                }
                if netmap
                    .self_node
                    .as_ref()
                    .is_some_and(|me| me.is_expired_at(super::types::current_unix_secs()))
                {
                    handle_server_side_node_expiry(shared, identity, &netmap, dp_tx).await;
                    *logged_out_hold = true;
                    return Ok(());
                }
                apply_netmap_to_node(shared, identity, &netmap, dp_tx, &mut was_running).await;
            }
        }
    }
}

fn current_endpoint_lists(shared: &NodeShared) -> (Vec<SocketAddr>, Vec<i32>) {
    let list = shared.discovered_endpoints.read().clone();
    let mut eps = Vec::with_capacity(list.len());
    let mut types = Vec::with_capacity(list.len());
    for (addr, kind) in list {
        eps.push(addr);
        types.push(kind);
    }
    (eps, types)
}

fn persist_cached_home_derp(shared: &NodeShared, identity: &mut LoadedIdentity) {
    if shared.config.ephemeral {
        return;
    }
    let home = shared.status.read().home_derp.filter(|&r| r > 0);
    if home.is_some() && identity.state.cached_derp_home_region != home {
        identity.state.cached_derp_home_region = home;
        let _ = identity.state.save_atomic(&shared.config.state_file);
    }
}

async fn handle_server_side_node_expiry(
    shared: &NodeShared,
    identity: &mut LoadedIdentity,
    netmap: &NetmapState,
    dp_tx: &mpsc::Sender<DataplaneCmd>,
) {
    let key_expiry = netmap
        .self_node
        .as_ref()
        .and_then(|me| me.key_expiry.clone());
    // Rotate the expired node key while preserving `old_node_public_key` so a
    // subsequent `POST /tailscale/{name}/login` keeps the same NodeID and IP.
    identity.old_node_public_key = Some(identity.state.node_private_key.public_key_bytes());
    identity.state.node_private_key = SecretKey32::generate();
    identity.force_reauth = true;
    if !shared.config.ephemeral {
        let _ = identity.state.save_atomic(&shared.config.state_file);
    }
    *shared.magic_dns.write() = Arc::new(MagicDnsTable::default());
    shared
        .route_handle
        .store(meow_common::TailnetRouteSnapshot::default());
    *shared.active_disco_pub.write() = identity.disco_private_key.public_key_bytes();
    let _ = dp_tx
        .send(DataplaneCmd::ResetIdentity {
            node_secret: *identity.state.node_private_key.as_bytes(),
            disco_secret: *identity.disco_private_key.as_bytes(),
        })
        .await;
    {
        let mut st = shared.status.write();
        st.backend_state = "NeedsLogin";
        st.auth_url = None;
        st.key_expiry = key_expiry;
        st.last_error = Some(String::from("node key expired"));
        st.tailnet_ips.clear();
        st.self_v4 = None;
        st.self_v6 = None;
        st.peers.clear();
    }
    logbook::event(
        logbook::kind::TAILSCALE_AUTH,
        Level::Warning,
        "Tailscale node key expired on coordination server; re-authentication required.",
    )
    .subject(shared.config.name.as_str())
    .coalesce()
    .record();
    shared.ready_notify.notify_waiters();
}

async fn send_lite_map_update(
    session: &Ts2021Session,
    shared: &NodeShared,
    node_pub: &[u8; 32],
    disco_pub: &[u8; 32],
) {
    let (eps, ep_types) = current_endpoint_lists(shared);
    let lite = MapRequestWire {
        version: CAPABILITY_VERSION,
        compress: String::from("zstd"),
        keep_alive: false,
        node_key: format_prefixed_key(KEY_PREFIX_NODE, node_pub),
        disco_key: format_prefixed_key(KEY_PREFIX_DISCO, disco_pub),
        stream: false,
        read_only: None,
        omit_peers: Some(true),
        endpoints: eps,
        endpoint_types: ep_types,
        hostinfo: Some(build_hostinfo(shared)),
    };
    if let Ok(mut reader) = session.open_map_stream(node_pub, &lite).await {
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            while let Ok(Some(_)) = reader.next_response().await {}
        })
        .await;
    }
}

async fn apply_netmap_to_node(
    shared: &Arc<NodeShared>,
    identity: &mut LoadedIdentity,
    netmap: &NetmapState,
    dp_tx: &mpsc::Sender<DataplaneCmd>,
    was_running: &mut bool,
) {
    *shared.netmap_cache.write() = netmap.clone();

    let (accept_routes, magic_dns_on, accept_search, prefs) = {
        let m = shared.mutable.read();
        (
            m.accept_routes,
            m.magic_dns,
            m.accept_search_domain,
            m.prefs.clone(),
        )
    };

    let router = AllowedIpsTable::build(
        netmap,
        accept_routes,
        &prefs.exit_node,
        prefs.exit_node_allow_lan_access,
    );
    let filter = CompiledPacketFilter::compile(&netmap.packet_filter);
    let (dns_table, route_snap) = MagicDnsTable::build_with_route_snapshot(
        netmap,
        magic_dns_on,
        accept_search,
        accept_routes,
    );

    let mut self_ips = Vec::new();
    let mut self_v4 = None;
    let mut self_v6 = None;
    let mut key_expiry = None;
    let mut node_id_opt = None;
    if let Some(me) = &netmap.self_node {
        node_id_opt = (me.id != 0).then_some(me.id);
        key_expiry.clone_from(&me.key_expiry);
        for prefix in &me.addresses {
            let ip = prefix.addr().to_canonical();
            self_ips.push(ip);
            match ip {
                IpAddr::V4(v4) if self_v4.is_none() => self_v4 = Some(v4),
                IpAddr::V6(v6) if shared.config.ipv6 && self_v6.is_none() => self_v6 = Some(v6),
                _ => {}
            }
        }
    }

    let effective_suffix = netmap.effective_magic_dns_suffix();

    if !shared.config.ephemeral {
        let mut dirty = false;
        if node_id_opt.is_some() && identity.state.node_id != node_id_opt {
            identity.state.node_id = node_id_opt;
            dirty = true;
        }
        if effective_suffix.is_some() && identity.state.tailnet_domain != effective_suffix {
            identity.state.tailnet_domain.clone_from(&effective_suffix);
            dirty = true;
        }
        if dirty {
            let _ = identity.state.save_atomic(&shared.config.state_file);
        }
    }

    *shared.magic_dns.write() = Arc::new(dns_table);
    shared.route_handle.store(route_snap);

    {
        let mut st = shared.status.write();
        st.backend_state = "Running";
        st.tailnet_ips = self_ips;
        st.self_v4 = self_v4;
        st.self_v6 = self_v6;
        st.magic_dns_suffix = effective_suffix;
        st.key_expiry = key_expiry;
        st.active_exit_node
            .clone_from(&router.active_exit_node_label);
        st.last_error = None;
    }

    let _ = dp_tx
        .send(DataplaneCmd::SyncNetmap {
            netmap: Box::new(netmap.clone()),
            router: Box::new(router),
            filter,
            cached_home_derp: identity.state.cached_derp_home_region,
        })
        .await;

    if !*was_running {
        *was_running = true;
        logbook::event(
            logbook::kind::TAILSCALE_STATE,
            Level::Info,
            "Tailscale node connected and synchronized network map.",
        )
        .subject(shared.config.name.as_str())
        .coalesce()
        .record();
    }
    shared.ready_notify.notify_waiters();
}

struct DataplaneState {
    shared: Arc<NodeShared>,
    device: ChannelDevice,
    stack: OutboundStack,
    magicsock: MagicsockEngine,
    derp_pool: DerpPool,
    derp_rx: mpsc::Receiver<DerpEvent>,
    derp_tx: mpsc::Sender<DerpEvent>,
    router: AllowedIpsTable,
    last_route_cache: Option<(IpAddr, RouteDecision)>,
    filter: CompiledPacketFilter,
    netmap: NetmapState,
    udp_v4: Option<BridgedEndpoint>,
    udp_v6: Option<BridgedEndpoint>,
    udp_outbox_v4: VecDeque<(SocketAddr, Bytes)>,
    udp_outbox_v6: VecDeque<(SocketAddr, Bytes)>,
    udp_outbox_stalled: bool,
    chained_udp_assocs: HashMap<SocketAddr, mpsc::Sender<Bytes>>,
    chained_udp_rx: mpsc::Receiver<(SocketAddr, Bytes)>,
    chained_udp_tx: mpsc::Sender<(SocketAddr, Bytes)>,
    rx_wire_scratch: Vec<(SocketAddr, Bytes)>,
    local_endpoints: Vec<SocketAddr>,
    stun_reflexive: HashSet<SocketAddr>,
    advertised_endpoints: Vec<SocketAddr>,
    last_stun_at: Option<Instant>,
    last_timer_at: Instant,
}

async fn bind_underlay_sockets(
    cfg: &TailscaleConfig,
    is_proxied_wg: bool,
) -> (Option<BridgedEndpoint>, Option<BridgedEndpoint>) {
    if is_proxied_wg {
        return (None, None);
    }
    let mut v4_ep = None;
    let bind_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), cfg.listen_port);
    match meow_common::bind_udp(bind_v4).await {
        Ok(sock) => {
            enlarge_recv_buffer(&sock);
            enlarge_send_buffer(&sock);
            v4_ep = Some(BridgedEndpoint::unconnected_direct_tx(sock));
        }
        Err(e) => {
            tracing::warn!(
                "tailscale {}: IPv4 UDP bind {bind_v4} failed: {e}",
                cfg.name
            );
        }
    }

    let mut v6_ep = None;
    if cfg.ipv6 {
        let v6_port = cfg.listen_port;
        let bind_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), v6_port);
        if let Ok(sock) = meow_common::bind_udp(bind_v6).await {
            enlarge_recv_buffer(&sock);
            enlarge_send_buffer(&sock);
            v6_ep = Some(BridgedEndpoint::unconnected_direct_tx(sock));
        } else if v6_port != 0 {
            let fallback = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
            if let Ok(sock) = meow_common::bind_udp(fallback).await {
                enlarge_recv_buffer(&sock);
                enlarge_send_buffer(&sock);
                v6_ep = Some(BridgedEndpoint::unconnected_direct_tx(sock));
            }
        }
    }
    (v4_ep, v6_ep)
}

async fn wait_for_stop(stop_rx: &mut watch::Receiver<bool>) {
    while !*stop_rx.borrow_and_update() {
        if stop_rx.changed().await.is_err() {
            return;
        }
    }
}

async fn run_dataplane_actor(
    shared: Arc<NodeShared>,
    node_secret_bytes: [u8; 32],
    disco_secret_bytes: [u8; 32],
    mut cmd_rx: mpsc::Receiver<DataplaneCmd>,
    mut inbound_reply_rx: mpsc::Receiver<Bytes>,
    mut dp_stop_rx: watch::Receiver<bool>,
) {
    let inner_mtu = usize::from(shared.config.mtu).clamp(1280, 9000);
    let mut device = ChannelDevice::new(inner_mtu);
    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    iface_cfg.random_seed = rand::random();
    let iface = Interface::new(iface_cfg, &mut device, SmolInstant::now());

    let is_chained = shared.dialers.derp.is_proxy() || shared.dialers.wg.is_proxy();
    let (tcp_rx_buf, tcp_tx_buf) = if is_chained {
        (CHAINED_TCP_SOCK_BUF, CHAINED_TCP_SOCK_BUF)
    } else {
        (DIRECT_TCP_RX_BUF, DIRECT_TCP_TX_BUF)
    };
    let mut stack = OutboundStack::new(
        iface,
        OutboundConfig {
            label: "tailscale",
            name: shared.config.name.clone(),
            tcp_socket_buf: tcp_rx_buf,
            tcp_tx_socket_buf: Some(tcp_tx_buf),
            inner_mtu,
            src_v4: None,
            src_v6: None,
            max_tcp: None,
            max_udp: None,
            udp_max_payload_v4: None,
            udp_max_payload_v6: None,
            udp_close_reaps: true,
        },
    );
    if !is_chained {
        stack.set_tcp_tx_pacer(Some(TcpTxPacerConfig::tailscale_direct(tcp_tx_buf)));
    }
    let stack_wake = stack.wake();

    let magicsock = MagicsockEngine::new(
        meow_wireguard::x25519::StaticSecret::from(node_secret_bytes),
        meow_wireguard::x25519::StaticSecret::from(disco_secret_bytes),
        shared.config.allow_loopback_endpoints,
    );

    let (derp_tx, derp_rx) = mpsc::channel::<DerpEvent>(1024);
    let derp_pool = DerpPool::new(
        Arc::clone(&shared.dialers.derp),
        x25519_dalek::StaticSecret::from(node_secret_bytes),
        shared.config.skip_cert_verify,
        !shared.control_endpoint.is_https,
        derp_tx.clone(),
    );

    let (udp_v4, udp_v6) =
        bind_underlay_sockets(&shared.config, shared.dialers.wg.is_proxy()).await;
    let (chained_udp_tx, chained_udp_rx) = mpsc::channel::<(SocketAddr, Bytes)>(1024);
    let started_at = Instant::now();

    let mut state = DataplaneState {
        shared,
        device,
        stack,
        magicsock,
        derp_pool,
        derp_rx,
        derp_tx,
        router: AllowedIpsTable::default(),
        last_route_cache: None,
        filter: CompiledPacketFilter::default(),
        netmap: NetmapState::default(),
        udp_v4,
        udp_v6,
        udp_outbox_v4: VecDeque::new(),
        udp_outbox_v6: VecDeque::new(),
        udp_outbox_stalled: false,
        chained_udp_assocs: HashMap::new(),
        chained_udp_rx,
        chained_udp_tx,
        rx_wire_scratch: Vec::with_capacity(RX_BURST_DRAIN_CAP),
        local_endpoints: Vec::new(),
        stun_reflexive: HashSet::new(),
        advertised_endpoints: Vec::new(),
        last_stun_at: None,
        last_timer_at: started_at,
    };

    refresh_local_endpoints(&mut state);

    let mut stop_rx_loop = dp_stop_rx.clone();
    tokio::select! {
        biased;
        () = wait_for_stop(&mut dp_stop_rx) => {}
        () = run_dataplane_loop(
            &mut state,
            &mut cmd_rx,
            &mut inbound_reply_rx,
            &stack_wake,
            &mut stop_rx_loop,
        ) => {}
    }

    state.derp_pool.shutdown_all();
    state.chained_udp_assocs.clear();
}

async fn run_dataplane_loop(
    state: &mut DataplaneState,
    cmd_rx: &mut mpsc::Receiver<DataplaneCmd>,
    inbound_reply_rx: &mut mpsc::Receiver<Bytes>,
    stack_wake: &Notify,
    dp_stop_rx: &mut watch::Receiver<bool>,
) {
    let mut actions = Vec::with_capacity(256);
    let mut timer = HighResTimer::new();

    loop {
        if state.shared.stopping.load(Ordering::Relaxed) || *dp_stop_rx.borrow() {
            break;
        }
        service_dataplane_pass(state, inbound_reply_rx, &mut actions).await;

        let sleep_dur = compute_dataplane_delay(state, inbound_reply_rx);
        if sleep_dur.is_zero() {
            if state.shared.stopping.load(Ordering::Relaxed) || *dp_stop_rx.borrow() {
                break;
            }
            match cmd_rx.try_recv() {
                Ok(cmd) => {
                    if handle_dataplane_cmd(state, cmd, &mut actions).await {
                        break;
                    }
                }
                Err(mpsc::error::TryRecvError::Disconnected) => break,
                Err(mpsc::error::TryRecvError::Empty) => {}
            }
            tokio::task::yield_now().await;
            continue;
        }

        let stalled_v4 = (!state.udp_outbox_v4.is_empty())
            .then(|| state.udp_v4.as_ref().map(BridgedEndpoint::batch_endpoint))
            .flatten();
        let stalled_v6 = (!state.udp_outbox_v6.is_empty())
            .then(|| state.udp_v6.as_ref().map(BridgedEndpoint::batch_endpoint))
            .flatten();

        tokio::select! {
            biased;
            () = wait_for_stop(dp_stop_rx) => break,
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else { break; };
                if handle_dataplane_cmd(state, cmd, &mut actions).await {
                    break;
                }
            }
            reply_pkt = inbound_reply_rx.recv(), if udp_outbox_remaining_data_budget(state) > 0 => {
                if let Some(pkt) = reply_pkt {
                    drain_inbound_reply_burst(state, pkt, inbound_reply_rx, &mut actions).await;
                }
            }
            derp_ev = state.derp_rx.recv() => {
                if let Some(ev) = derp_ev {
                    let now = Instant::now();
                    handle_derp_event(state, ev, now, &mut actions);
                    state.magicsock.flush_rx_crypto_jobs(now, &mut actions);
                    dispatch_magicsock_actions(state, &mut actions).await;
                }
            }
            res4 = async {
                match state.udp_v4.as_mut() {
                    Some(ep) => ep.recv_from_bytes().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok((pkt, src)) = res4 {
                    let now = Instant::now();
                    state.magicsock.stage_udp_datagram_owned(src, pkt, now, &mut actions);
                    drain_nonblocking_udp_v4(state, now, &mut actions);
                    state.magicsock.flush_rx_crypto_jobs(now, &mut actions);
                    dispatch_magicsock_actions(state, &mut actions).await;
                }
            }
            res6 = async {
                match state.udp_v6.as_mut() {
                    Some(ep) => ep.recv_from_bytes().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok((pkt, src)) = res6 {
                    let now = Instant::now();
                    state.magicsock.stage_udp_datagram_owned(src, pkt, now, &mut actions);
                    drain_nonblocking_udp_v6(state, now, &mut actions);
                    state.magicsock.flush_rx_crypto_jobs(now, &mut actions);
                    dispatch_magicsock_actions(state, &mut actions).await;
                }
            }
            proxied_dgram = state.chained_udp_rx.recv() => {
                if let Some((src, data)) = proxied_dgram {
                    let now = Instant::now();
                    state.magicsock.stage_udp_datagram_owned(src, data, now, &mut actions);
                    state.magicsock.flush_rx_crypto_jobs(now, &mut actions);
                    dispatch_magicsock_actions(state, &mut actions).await;
                }
            }
            Ok(()) = async {
                match stalled_v4.as_ref() {
                    Some(ep) => ep.writable().await,
                    None => std::future::pending().await,
                }
            } => {
                flush_udp_outboxes(state);
            }
            Ok(()) = async {
                match stalled_v6.as_ref() {
                    Some(ep) => ep.writable().await,
                    None => std::future::pending().await,
                }
            } => {
                flush_udp_outboxes(state);
            }
            _ = stack_wake.notified() => {}
            () = timer.sleep(sleep_dur) => {}
        }
    }
}

const RX_BURST_DRAIN_CAP: usize = WIRE_DRAIN_BUDGET;
const TX_PASS_DRAIN_CAP: usize = 2 * WIRE_DRAIN_BUDGET;

fn drain_nonblocking_udp_v4(
    state: &mut DataplaneState,
    now: Instant,
    actions: &mut Vec<MagicsockAction>,
) -> usize {
    let Some(ep) = state.udp_v4.as_mut() else {
        return 0;
    };
    state.rx_wire_scratch.clear();
    let _ = ep.try_recv_many(&mut state.rx_wire_scratch, RX_BURST_DRAIN_CAP);
    let count = state.rx_wire_scratch.len();
    let mut scratch = std::mem::take(&mut state.rx_wire_scratch);
    for (src, pkt) in scratch.drain(..) {
        state
            .magicsock
            .stage_udp_datagram_owned(src, pkt, now, actions);
    }
    state.rx_wire_scratch = scratch;
    count
}

fn drain_nonblocking_udp_v6(
    state: &mut DataplaneState,
    now: Instant,
    actions: &mut Vec<MagicsockAction>,
) -> usize {
    let Some(ep) = state.udp_v6.as_mut() else {
        return 0;
    };
    state.rx_wire_scratch.clear();
    let _ = ep.try_recv_many(&mut state.rx_wire_scratch, RX_BURST_DRAIN_CAP);
    let count = state.rx_wire_scratch.len();
    let mut scratch = std::mem::take(&mut state.rx_wire_scratch);
    for (src, pkt) in scratch.drain(..) {
        state
            .magicsock
            .stage_udp_datagram_owned(src, pkt, now, actions);
    }
    state.rx_wire_scratch = scratch;
    count
}

fn refresh_local_endpoints(state: &mut DataplaneState) {
    let p4 = state
        .udp_v4
        .as_ref()
        .and_then(|e| e.local_addr().ok())
        .map(|a| a.port());
    let p6 = state
        .udp_v6
        .as_ref()
        .and_then(|e| e.local_addr().ok())
        .map(|a| a.port());

    let pairs =
        collect_clean_local_endpoints(p4, p6, state.shared.config.allow_loopback_endpoints, &[]);
    state.local_endpoints = pairs.iter().map(|&(sa, _)| sa).collect();
    publish_combined_endpoints(state);
}

fn publish_combined_endpoints(state: &mut DataplaneState) {
    let mut combined: Vec<(SocketAddr, i32)> = Vec::new();
    let mut flat_addrs: Vec<SocketAddr> = Vec::new();
    let mut seen = HashSet::new();
    for &sa in &state.stun_reflexive {
        if seen.insert(sa) {
            combined.push((sa, ENDPOINT_TYPE_STUN));
            flat_addrs.push(sa);
        }
    }
    for &sa in &state.local_endpoints {
        if seen.insert(sa) {
            combined.push((sa, ENDPOINT_TYPE_LOCAL));
            flat_addrs.push(sa);
        }
    }
    state.advertised_endpoints = flat_addrs;
    let mut guard = state.shared.discovered_endpoints.write();
    if *guard != combined {
        *guard = combined;
        drop(guard);
        state.shared.endpoint_update_notify.notify_one();
    }
}

fn program_stack_addresses(
    stack: &mut OutboundStack,
    self_v4: Option<Ipv4Addr>,
    self_v6: Option<Ipv6Addr>,
) {
    let smol_v4 = self_v4.map(IpAddress::Ipv4);
    let smol_v6 = self_v6.map(IpAddress::Ipv6);
    if stack.src_v4 == smol_v4 && stack.src_v6 == smol_v6 {
        return;
    }
    stack.src_v4 = smol_v4;
    stack.src_v6 = smol_v6;
    stack.iface.update_ip_addrs(|addrs| {
        addrs.clear();
        if let Some(v4) = smol_v4 {
            let _ = addrs.push(IpCidr::new(v4, 32));
        }
        if let Some(v6) = smol_v6 {
            let _ = addrs.push(IpCidr::new(v6, 128));
        }
    });
    stack.iface.routes_mut().remove_default_ipv4_route();
    stack.iface.routes_mut().remove_default_ipv6_route();
    if let Some(v4) = self_v4 {
        let _ = stack.iface.routes_mut().add_default_ipv4_route(v4);
    }
    if let Some(v6) = self_v6 {
        let _ = stack.iface.routes_mut().add_default_ipv6_route(v6);
    }
}

async fn handle_dataplane_cmd(
    state: &mut DataplaneState,
    cmd: DataplaneCmd,
    actions: &mut Vec<MagicsockAction>,
) -> bool {
    match cmd {
        DataplaneCmd::DialTcp {
            remote,
            display,
            reply,
        } => {
            state.stack.dial_tcp(remote, display, reply);
        }
        DataplaneCmd::BindUdp { reply } => {
            let has_v4 = state.stack.src_v4.is_some();
            let has_v6 = state.stack.src_v6.is_some();
            state
                .stack
                .udp_bind(state.router.allowed_nets(), has_v4, has_v6, reply);
        }
        DataplaneCmd::SyncNetmap {
            netmap,
            router,
            filter,
            cached_home_derp,
        } => {
            let (self_v4, self_v6) = {
                let st = state.shared.status.read();
                (st.self_v4, st.self_v6)
            };
            program_stack_addresses(&mut state.stack, self_v4, self_v6);
            state.router = *router;
            state.last_route_cache = None;
            state.filter = filter;
            state.magicsock.sync_netmap(&netmap);
            state.netmap = *netmap;

            if !state.netmap.derp_map.regions.is_empty() {
                let _ = state
                    .derp_pool
                    .update_map(state.netmap.derp_map.clone(), cached_home_derp)
                    .await;
                maybe_fire_stun_probes(state, actions);
                dispatch_magicsock_actions(state, actions).await;
            }
            sync_runtime_status_snapshot(state);
        }
        DataplaneCmd::Ping { target, reply } => {
            match state.magicsock.initiate_diagnostic_ping(
                &target,
                &state.advertised_endpoints,
                Instant::now(),
                actions,
            ) {
                Ok(waiter) => {
                    dispatch_magicsock_actions(state, actions).await;
                    tokio::spawn(async move {
                        let res = waiter
                            .await
                            .map_err(|_| format!("ping to '{target}' dropped"));
                        let _ = reply.send(res);
                    });
                }
                Err(e) => {
                    let _ = reply.send(Err(e));
                }
            }
        }
        DataplaneCmd::InterfaceHandoff => {
            state.magicsock.on_interface_handoff();
            state.stun_reflexive.clear();
            state.chained_udp_assocs.clear();
            state.udp_outbox_v4.clear();
            state.udp_outbox_v6.clear();
            state.udp_outbox_stalled = false;
            if !state.shared.dialers.wg.is_proxy() {
                let (v4, v6) = bind_underlay_sockets(&state.shared.config, false).await;
                state.udp_v4 = v4;
                state.udp_v6 = v6;
            }
            refresh_local_endpoints(state);
            maybe_fire_stun_probes(state, actions);
            dispatch_magicsock_actions(state, actions).await;
        }
        DataplaneCmd::ResetIdentity {
            node_secret,
            disco_secret,
        } => {
            state.derp_pool.shutdown_all();
            state.udp_outbox_v4.clear();
            state.udp_outbox_v6.clear();
            state.udp_outbox_stalled = false;
            state.derp_pool = DerpPool::new(
                Arc::clone(&state.shared.dialers.derp),
                x25519_dalek::StaticSecret::from(node_secret),
                state.shared.config.skip_cert_verify,
                !state.shared.control_endpoint.is_https,
                state.derp_tx.clone(),
            );
            state.magicsock = MagicsockEngine::new(
                meow_wireguard::x25519::StaticSecret::from(node_secret),
                meow_wireguard::x25519::StaticSecret::from(disco_secret),
                state.shared.config.allow_loopback_endpoints,
            );
            state.router = AllowedIpsTable::default();
            state.last_route_cache = None;
            state.filter = CompiledPacketFilter::default();
            state.netmap = NetmapState::default();
            program_stack_addresses(&mut state.stack, None, None);
        }
        DataplaneCmd::Shutdown => return true,
    }
    false
}

fn maybe_fire_stun_probes(state: &mut DataplaneState, actions: &mut Vec<MagicsockAction>) {
    let now = Instant::now();
    if let Some(last) = state.last_stun_at {
        if now.saturating_duration_since(last) < STUN_REFRESH_INTERVAL {
            return;
        }
    }
    state.last_stun_at = Some(now);

    for region in state.netmap.derp_map.regions.values().filter(|r| !r.avoid) {
        for node in region.nodes.iter().take(1) {
            let port = node.effective_stun_port();
            if port == 0 {
                continue;
            }
            if let Ok(ip) = node.ipv4.trim().parse::<IpAddr>() {
                if is_clean_underlay_ip(ip, state.shared.config.allow_loopback_endpoints, &[]) {
                    let target = SocketAddr::new(ip, port);
                    let pkt = state.magicsock.start_stun_probe(target, now);
                    actions.push(MagicsockAction::SendUdp {
                        dst: target,
                        data: Bytes::copy_from_slice(&pkt),
                    });
                }
            }
        }
    }
}

fn handle_derp_event(
    state: &mut DataplaneState,
    ev: DerpEvent,
    now: Instant,
    actions: &mut Vec<MagicsockAction>,
) {
    match ev {
        DerpEvent::RecvPacket {
            region_id,
            src_key,
            data,
        } => {
            state
                .magicsock
                .stage_derp_packet_owned(region_id, src_key, data, now, actions);
        }
        DerpEvent::PeerGone { .. } | DerpEvent::Restarting { .. } => {}
        DerpEvent::Health { region_id, problem } => {
            if let Some(prob) = problem {
                tracing::debug!(
                    "tailscale {}: DERP region {region_id} reported health problem: {prob}",
                    state.shared.config.name
                );
            }
        }
    }
}

#[inline]
fn lookup_route_cached(
    router: &AllowedIpsTable,
    cache: &mut Option<(IpAddr, RouteDecision)>,
    dst_ip: IpAddr,
) -> RouteDecision {
    if let Some((cached_ip, cached_dec)) = *cache {
        if cached_ip == dst_ip {
            return cached_dec;
        }
    }
    let dec = router.lookup(dst_ip);
    *cache = Some((dst_ip, dec));
    dec
}

async fn drain_inbound_reply_burst(
    state: &mut DataplaneState,
    first: Bytes,
    inbound_reply_rx: &mut mpsc::Receiver<Bytes>,
    actions: &mut Vec<MagicsockAction>,
) {
    let burst_cap = TX_PASS_DRAIN_CAP.min(udp_outbox_remaining_data_budget(state).max(1));
    let now = Instant::now();
    state.magicsock.begin_tx_batch();
    stage_egress_owned_bytes(state, first, now, actions);
    let mut drained = 1usize;
    while drained < burst_cap {
        let Ok(more) = inbound_reply_rx.try_recv() else {
            break;
        };
        drained += 1;
        stage_egress_owned_bytes(state, more, now, actions);
    }
    let DataplaneState {
        magicsock,
        device,
        advertised_endpoints,
        ..
    } = state;
    magicsock.flush_tx_crypto_jobs(advertised_endpoints, now, actions, |buf| {
        device.return_tx_buf(buf);
    });
    dispatch_magicsock_actions(state, actions).await;
}

fn stage_egress_owned_bytes(
    state: &mut DataplaneState,
    pkt: Bytes,
    now: Instant,
    actions: &mut Vec<MagicsockAction>,
) {
    let Some(dst_ip) = extract_dst_ip(&pkt) else {
        return;
    };
    match lookup_route_cached(&state.router, &mut state.last_route_cache, dst_ip) {
        RouteDecision::Peer { node_id } => {
            let vec = match pkt.try_into_mut() {
                Ok(bm) => Vec::<u8>::from(bm),
                Err(shared) => shared.to_vec(),
            };
            let DataplaneState {
                magicsock,
                device,
                advertised_endpoints,
                ..
            } = state;
            magicsock.stage_tx_to_peer(node_id, vec, advertised_endpoints, now, actions, |buf| {
                device.return_tx_buf(buf);
            });
        }
        RouteDecision::LocalSelf => {
            state.device.push_rx(pkt);
        }
        RouteDecision::Unreachable => {}
    }
}

fn drain_midpass_udp_into_scratch(
    udp_v4: &mut Option<BridgedEndpoint>,
    udp_v6: &mut Option<BridgedEndpoint>,
    scratch: &mut Vec<(SocketAddr, Bytes)>,
) {
    const MIDPASS_SCRATCH_CAP: usize = RX_FLOOD_ROUNDS * RX_BURST_DRAIN_CAP;
    let room = MIDPASS_SCRATCH_CAP.saturating_sub(scratch.len());
    if room == 0 {
        return;
    }
    if let Some(ep) = udp_v4.as_mut() {
        let _ = ep.try_recv_many(scratch, room.min(RX_BURST_DRAIN_CAP));
    }
    let room = MIDPASS_SCRATCH_CAP.saturating_sub(scratch.len());
    if room > 0 {
        if let Some(ep) = udp_v6.as_mut() {
            let _ = ep.try_recv_many(scratch, room.min(RX_BURST_DRAIN_CAP));
        }
    }
}

async fn flush_midpass_scratch(state: &mut DataplaneState, actions: &mut Vec<MagicsockAction>) {
    if state.rx_wire_scratch.is_empty() {
        return;
    }
    let now = Instant::now();
    let mut scratch = std::mem::take(&mut state.rx_wire_scratch);
    for (src, pkt) in scratch.drain(..) {
        state
            .magicsock
            .stage_udp_datagram_owned(src, pkt, now, actions);
    }
    state.rx_wire_scratch = scratch;
    state.magicsock.flush_rx_crypto_jobs(now, actions);
    dispatch_magicsock_actions(state, actions).await;
}

async fn service_dataplane_pass(
    state: &mut DataplaneState,
    inbound_reply_rx: &mut mpsc::Receiver<Bytes>,
    actions: &mut Vec<MagicsockAction>,
) {
    flush_udp_outboxes(state);
    let mut service_bytes = state.stack.drain_tcp_rx();

    for round in 0..RX_FLOOD_ROUNDS {
        let rx_now = Instant::now();
        let mut round_pkts = 0usize;
        round_pkts += drain_nonblocking_udp_v4(state, rx_now, actions);
        round_pkts += drain_nonblocking_udp_v6(state, rx_now, actions);
        for _ in 0..RX_BURST_DRAIN_CAP {
            let Ok((msrc, mdata)) = state.chained_udp_rx.try_recv() else {
                break;
            };
            round_pkts += 1;
            state
                .magicsock
                .stage_udp_datagram_owned(msrc, mdata, rx_now, actions);
        }
        for _ in 0..RX_BURST_DRAIN_CAP {
            let Ok(ev) = state.derp_rx.try_recv() else {
                break;
            };
            round_pkts += 1;
            handle_derp_event(state, ev, rx_now, actions);
        }
        state.magicsock.flush_rx_crypto_jobs(rx_now, actions);
        dispatch_magicsock_actions(state, actions).await;
        if round_pkts < RX_BURST_DRAIN_CAP {
            break;
        }
        if round + 1 < RX_FLOOD_ROUNDS && !state.device.rx_queue.is_empty() {
            // Clock smoltcp cumulative ACKs and drain socket RX per 256-packet
            // sub-round rather than accumulating 1,024 segments in `rx_buffer`.
            state
                .stack
                .poll_stack(&mut state.device, SmolInstant::now(), &mut |_| {});
            service_bytes += state.stack.drain_tcp_rx();
        }
    }
    let mut hb_tick = 0u32;
    state.rx_wire_scratch.clear();
    state.stack.scan_udp_offered(&state.device);
    {
        let DataplaneState {
            device,
            stack,
            udp_v4,
            udp_v6,
            rx_wire_scratch,
            ..
        } = state;
        stack.poll_stack(device, SmolInstant::now(), &mut |_| {
            hb_tick = hb_tick.wrapping_add(1);
            if hb_tick.is_multiple_of(RX_HEARTBEAT_STRIDE) {
                drain_midpass_udp_into_scratch(udp_v4, udp_v6, rx_wire_scratch);
            }
        });
        stack.account_udp_drops(device);
        stack.service_sockets(device, TCP_CONNECT_TIMEOUT, &mut service_bytes, &mut |_| {
            hb_tick = hb_tick.wrapping_add(1);
            if hb_tick.is_multiple_of(RX_HEARTBEAT_STRIDE) {
                drain_midpass_udp_into_scratch(udp_v4, udp_v6, rx_wire_scratch);
            }
        });
        let smol_now = SmolInstant::now();
        if service_bytes > 0 || stack.poll_delay(smol_now) == Some(Duration::ZERO) {
            stack.poll_stack(device, smol_now, &mut |_| {
                hb_tick = hb_tick.wrapping_add(1);
                if hb_tick.is_multiple_of(RX_HEARTBEAT_STRIDE) {
                    drain_midpass_udp_into_scratch(udp_v4, udp_v6, rx_wire_scratch);
                }
            });
        }
    }
    flush_midpass_scratch(state, actions).await;

    let now = Instant::now();
    let _ = drain_dataplane_tx_pass(state, inbound_reply_rx, now, actions);

    if state.last_timer_at.elapsed() >= WG_TIMER_INTERVAL {
        state.last_timer_at = now;
        state
            .magicsock
            .tick(&state.advertised_endpoints, now, actions);
        state.derp_pool.tick_maintenance().await;
        maybe_fire_stun_probes(state, actions);
        sync_runtime_status_snapshot(state);
    } else if state
        .magicsock
        .next_blackhole_deadline(now)
        .is_some_and(|deadline| now >= deadline)
    {
        state
            .magicsock
            .tick_blackhole_checks(&state.advertised_endpoints, now, actions);
    }

    dispatch_magicsock_actions(state, actions).await;
    state.stack.log_socket_stats();
}

fn drain_dataplane_tx_pass(
    state: &mut DataplaneState,
    inbound_reply_rx: &mut mpsc::Receiver<Bytes>,
    now: Instant,
    actions: &mut Vec<MagicsockAction>,
) -> usize {
    let pass_budget = TX_PASS_DRAIN_CAP.min(udp_outbox_remaining_data_budget(state));
    if pass_budget == 0 {
        return 0;
    }

    let mut drained_tx = 0usize;
    state.magicsock.begin_tx_batch();

    // Split the per-pass TX cap fairly when both inbound replies and outbound
    // stack segments are queued so bidirectional transfers never starve ACKs,
    // while strictly bounding total staged packets to `pass_budget` so
    // `UDP_OUTBOX_DATA_CAP` (and the 256-slot control reserve) cannot overrun.
    let first_reply_cap = if state.device.tx_queue.is_empty() {
        pass_budget
    } else {
        pass_budget.div_ceil(2)
    };
    while drained_tx < first_reply_cap {
        let Ok(reply_pkt) = inbound_reply_rx.try_recv() else {
            break;
        };
        drained_tx += 1;
        stage_egress_owned_bytes(state, reply_pkt, now, actions);
    }

    while drained_tx < pass_budget {
        let Some(pkt_vec) = state.device.tx_queue.pop_front() else {
            break;
        };
        drained_tx += 1;
        let Some(dst_ip) = extract_dst_ip(&pkt_vec) else {
            state.device.return_tx_buf(pkt_vec);
            continue;
        };
        match lookup_route_cached(&state.router, &mut state.last_route_cache, dst_ip) {
            RouteDecision::Peer { node_id } => {
                let DataplaneState {
                    magicsock,
                    device,
                    advertised_endpoints,
                    ..
                } = state;
                magicsock.stage_tx_to_peer(
                    node_id,
                    pkt_vec,
                    advertised_endpoints,
                    now,
                    actions,
                    |buf| device.return_tx_buf(buf),
                );
            }
            RouteDecision::LocalSelf => {
                state.device.push_rx(Bytes::from(pkt_vec));
            }
            RouteDecision::Unreachable => {
                state.device.return_tx_buf(pkt_vec);
            }
        }
    }

    while drained_tx < pass_budget {
        let Ok(reply_pkt) = inbound_reply_rx.try_recv() else {
            break;
        };
        drained_tx += 1;
        stage_egress_owned_bytes(state, reply_pkt, now, actions);
    }
    {
        let DataplaneState {
            magicsock,
            device,
            advertised_endpoints,
            ..
        } = state;
        magicsock.flush_tx_crypto_jobs(advertised_endpoints, now, actions, |buf| {
            device.return_tx_buf(buf);
        });
    }
    drained_tx
}

fn sync_runtime_status_snapshot(state: &DataplaneState) {
    let peers = state
        .magicsock
        .peer_statuses(state.router.active_exit_node_id, Instant::now());
    let home = state.derp_pool.home_region();
    let rtts = state.derp_pool.rtt_map_ms();
    let mut home_changed = false;
    {
        let mut st = state.shared.status.write();
        st.peers = peers;
        if st.home_derp != home {
            st.home_derp = home;
            home_changed = home.is_some();
        }
        st.derp_rtt_ms = rtts;
    }
    if home_changed {
        // Announce our selected `Hostinfo.NetInfo.PreferredDERP` to the control
        // plane immediately so peers without direct UDP know our home DERP relay.
        state.shared.endpoint_update_notify.notify_one();
    }
}

async fn dispatch_magicsock_actions(
    state: &mut DataplaneState,
    actions: &mut Vec<MagicsockAction>,
) {
    if actions.is_empty() {
        return;
    }
    let is_proxied_wg = state.shared.dialers.wg.is_proxy();
    let mut queued_direct_udp = false;
    let mut dropped = 0u64;
    for act in actions.drain(..) {
        match act {
            MagicsockAction::SendUdp { dst, data } => {
                if is_proxied_wg {
                    send_underlay_udp_proxied(state, dst, data);
                } else {
                    enqueue_direct_family_udp(state, dst, data, &mut dropped);
                    queued_direct_udp = true;
                }
            }
            MagicsockAction::SendDerp {
                region_id,
                dst_key,
                data,
            } => {
                let _ = state.derp_pool.send_packet(region_id, dst_key, data).await;
            }
            MagicsockAction::DeliverInner {
                peer_identity,
                packet,
                ..
            } => {
                deliver_inner_packet(state, peer_identity, packet);
            }
            MagicsockAction::StunEndpointDiscovered { reflexive, .. } => {
                if state.stun_reflexive.insert(reflexive) {
                    publish_combined_endpoints(state);
                }
            }
            MagicsockAction::DiscoKeyRotated { disco_pub } => {
                let mut guard = state.shared.active_disco_pub.write();
                if *guard != disco_pub {
                    *guard = disco_pub;
                    drop(guard);
                    state.shared.endpoint_update_notify.notify_one();
                }
            }
        }
    }
    if dropped > 0 {
        state.stack.stats_mut().outbox_dropped =
            state.stack.stats().outbox_dropped.saturating_add(dropped);
    }
    if queued_direct_udp {
        flush_udp_outboxes(state);
    }
}

fn udp_outbox_remaining_data_budget(state: &DataplaneState) -> usize {
    if state.udp_outbox_stalled {
        return 0;
    }
    UDP_OUTBOX_DATA_CAP
        .saturating_sub(state.udp_outbox_v4.len())
        .min(UDP_OUTBOX_DATA_CAP.saturating_sub(state.udp_outbox_v6.len()))
}

fn flush_family_outbox(
    ep_opt: Option<&BridgedEndpoint>,
    outbox: &mut VecDeque<(SocketAddr, Bytes)>,
    dropped: &mut u64,
) -> bool {
    let Some(ep) = ep_opt else {
        outbox.clear();
        return false;
    };
    ep.send_outbox_direct(outbox, dropped)
}

fn flush_udp_outboxes(state: &mut DataplaneState) {
    let mut dropped = 0u64;
    let stalled_v4 = flush_family_outbox(
        state.udp_v4.as_ref(),
        &mut state.udp_outbox_v4,
        &mut dropped,
    );
    let stalled_v6 = flush_family_outbox(
        state.udp_v6.as_ref(),
        &mut state.udp_outbox_v6,
        &mut dropped,
    );
    if dropped > 0 {
        state.stack.stats_mut().outbox_dropped =
            state.stack.stats().outbox_dropped.saturating_add(dropped);
    }
    state.udp_outbox_stalled = stalled_v4 || stalled_v6;
}

fn queue_family_udp(
    ep_opt: Option<&BridgedEndpoint>,
    outbox: &mut VecDeque<(SocketAddr, Bytes)>,
    dst: SocketAddr,
    data: Bytes,
    outbox_dropped: &mut u64,
) {
    if ep_opt.is_none() {
        return;
    }
    if outbox.len() < UDP_OUTBOX_CAP {
        outbox.push_back((dst, data));
    } else {
        *outbox_dropped = outbox_dropped.saturating_add(1);
    }
}

fn enqueue_direct_family_udp(
    state: &mut DataplaneState,
    dst: SocketAddr,
    data: Bytes,
    dropped: &mut u64,
) {
    let canonical = meow_common::canonical_socket_addr(dst);
    match canonical {
        SocketAddr::V4(_) => {
            queue_family_udp(
                state.udp_v4.as_ref(),
                &mut state.udp_outbox_v4,
                canonical,
                data,
                dropped,
            );
        }
        SocketAddr::V6(_) => {
            queue_family_udp(
                state.udp_v6.as_ref(),
                &mut state.udp_outbox_v6,
                canonical,
                data,
                dropped,
            );
        }
    }
}

fn send_underlay_udp_proxied(state: &mut DataplaneState, dst: SocketAddr, data: Bytes) {
    let canonical = meow_common::canonical_socket_addr(dst);

    if !state.shared.dialers.wg.supports_udp() {
        return;
    }

    if let Some(tx) = state.chained_udp_assocs.get(&canonical) {
        if tx.try_send(data.clone()).is_ok() {
            return;
        }
        state.chained_udp_assocs.remove(&canonical);
    }

    let wg_dialer = Arc::clone(&state.shared.dialers.wg);
    let rx_forward = state.chained_udp_tx.clone();
    let (tx, mut rx) = mpsc::channel::<Bytes>(128);
    let _ = tx.try_send(data);
    state.chained_udp_assocs.insert(canonical, tx);

    tokio::spawn(async move {
        let Ok(conn) = wg_dialer
            .dial_udp_conn(UdpTarget::Addr(canonical), true)
            .await
        else {
            return;
        };
        let reader = Arc::clone(&conn);
        let read_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok((n, _)) = reader.read_packet(&mut buf).await {
                if rx_forward
                    .send((canonical, Bytes::copy_from_slice(&buf[..n])))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        while let Some(pkt) = rx.recv().await {
            if conn.write_packet(&pkt, &canonical).await.is_err() {
                break;
            }
        }
        read_task.abort();
        let _ = conn.close();
    });
}

fn is_private_lan_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00 || v6.is_unicast_link_local(),
    }
}

fn deliver_inner_packet(
    state: &mut DataplaneState,
    peer_identity: smol_str::SmolStr,
    packet: Bytes,
) {
    let mut dst_is_self = false;
    let mut parsed_dst_ip = None;
    if let Some((_, dst_ip, proto, dst_port)) = parse_inner_ip_tuple(&packet) {
        let canon = dst_ip.to_canonical();
        parsed_dst_ip = Some(canon);
        dst_is_self = match canon {
            IpAddr::V4(v4) => state.stack.src_v4 == Some(IpAddress::Ipv4(v4)),
            IpAddr::V6(v6) => state.stack.src_v6 == Some(IpAddress::Ipv6(v6)),
        };

        // Stateful return traffic for TCP/UDP sockets opened by our own
        // `OutboundStack` bypasses inbound `PacketFilter` checks.
        if dst_is_self && matches!(proto, 6 | 17) && state.stack.used_ports.contains(&dst_port) {
            state.device.push_rx(packet);
            return;
        }
    }

    // Inbound peer-initiated traffic must pass `MapResponse.PacketFilter`
    // (default-deny when empty).
    if !state.filter.allows_packet(&packet) {
        return;
    }

    if let Some(dst_ip) = parsed_dst_ip {
        if !dst_is_self {
            let m = state.shared.mutable.read();
            if dst_ip.is_loopback() && !m.prefs.allow_inbound_loopback {
                return;
            }
            let explicitly_advertised = m
                .prefs
                .advertise_routes
                .iter()
                .any(|net| net.contains(&dst_ip));
            if is_private_lan_ip(dst_ip) && !m.prefs.allow_inbound_lan && !explicitly_advertised {
                return;
            }
            if !explicitly_advertised
                && !m.prefs.advertise_exit_node
                && !m.prefs.allow_inbound_lan
                && !(dst_ip.is_loopback() && m.prefs.allow_inbound_loopback)
            {
                return;
            }
        }
    }

    if let Some(tx) = state.shared.inbound_pkt_tx.read().as_ref() {
        let _ = tx.try_send(TailscaleInboundPacket {
            peer_identity,
            packet,
        });
        return;
    }

    // When `PacketFilter` admits the packet (e.g. ICMP echo or probe to a
    // closed port when no inbound listener is attached), let `OutboundStack`
    // generate standard ICMP Echo Reply / TCP RST responses.
    state.device.push_rx(packet);
}

fn compute_dataplane_delay(
    state: &mut DataplaneState,
    inbound_reply_rx: &mpsc::Receiver<Bytes>,
) -> Duration {
    let can_drain_egress = udp_outbox_remaining_data_budget(state) > 0;
    let has_wire_rx = state
        .udp_v4
        .as_ref()
        .is_some_and(BridgedEndpoint::has_pending_rx)
        || state
            .udp_v6
            .as_ref()
            .is_some_and(BridgedEndpoint::has_pending_rx)
        || !state.derp_rx.is_empty()
        || !state.chained_udp_rx.is_empty();
    if has_wire_rx
        || !state.device.rx_queue.is_empty()
        || !state.device.rx_hold.is_empty()
        || state.stack.has_ready_tcp_rx()
    {
        return Duration::ZERO;
    }
    if can_drain_egress && (!state.device.tx_queue.is_empty() || !inbound_reply_rx.is_empty()) {
        return Duration::ZERO;
    }
    let now = Instant::now();
    let paced_delay = if state.udp_outbox_stalled {
        None
    } else {
        state.stack.paced_tx_delay(now)
    };
    if paced_delay == Some(Duration::ZERO) {
        return Duration::ZERO;
    }
    let smol_delay = state
        .stack
        .poll_delay(SmolInstant::now())
        .unwrap_or(IDLE_ACTOR_SLEEP);
    let wg_due = WG_TIMER_INTERVAL
        .checked_sub(state.last_timer_at.elapsed())
        .unwrap_or(Duration::ZERO);
    let mut delay = smol_delay.min(wg_due).min(IDLE_ACTOR_SLEEP);
    if let Some(pd) = paced_delay {
        delay = delay.min(pd);
    }
    if let Some(deadline) = state.magicsock.next_blackhole_deadline(now) {
        delay = delay.min(deadline.saturating_duration_since(now));
    }
    if state.udp_outbox_stalled {
        delay = delay.min(UDP_OUTBOX_STALL_BACKOFF);
    }
    delay
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config(state_file: PathBuf) -> TailscaleConfig {
        TailscaleConfig {
            name: String::from("ts-corp"),
            state_file,
            control_url: format!("{}://hs.corp.example:8080", "http"),
            auth_key: Some(String::from("tskey-auth-secret")),
            oauth_client_secret: None,
            hostname: String::from("meow-gw"),
            ephemeral: false,
            advertise_tags: Vec::new(),
            listen_port: 0,
            mtu: 1280,
            udp: true,
            ipv6: true,
            accept_routes: true,
            magic_dns: true,
            accept_search_domain: true,
            inbound: false,
            on_demand: false,
            skip_cert_verify: false,
            allow_loopback_endpoints: true,
            node_dialer_opts: meow_common::NodeDialerOpts::default(),
            detour_chain_names: [String::new(), String::new(), String::new()],
            prefs: TailscaleMutablePrefs::default(),
        }
    }

    #[test]
    fn node_new_performs_zero_disk_io_and_tracks_identity_fingerprint() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("tailscale/ts-corp.json");
        let cfg1 = sample_config(state_path.clone());
        let node1 = TailscaleNode::new(cfg1.clone(), TailscaleDialers::direct()).unwrap();

        assert!(
            !state_path.exists(),
            "TailscaleNode::new must not touch disk during offline config validation"
        );

        // Changing mutable preferences (hostname, exit-node, accept-routes) keeps
        // the exact same identity_fingerprint for hot-reload session reuse!
        let mut cfg_mutable_changed = cfg1.clone();
        cfg_mutable_changed.hostname = String::from("meow-gw-renamed");
        cfg_mutable_changed.accept_routes = false;
        cfg_mutable_changed.prefs.exit_node = String::from("tokyo-exit");
        let node2 = TailscaleNode::new(cfg_mutable_changed, TailscaleDialers::direct()).unwrap();
        assert_eq!(node1.identity_fingerprint(), node2.identity_fingerprint());

        // Changing auth-key or control-url produces a distinct identity_fingerprint.
        let mut cfg_auth_changed = cfg1;
        cfg_auth_changed.auth_key = Some(String::from("tskey-auth-rotated"));
        let node3 = TailscaleNode::new(cfg_auth_changed, TailscaleDialers::direct()).unwrap();
        assert_ne!(node1.identity_fingerprint(), node3.identity_fingerprint());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn underlay_udp_direct_outbox_flushes_batches_in_fifo_order_and_respects_cap() {
        const INITIAL_BURST: usize = 48;
        const TOTAL_SENT: usize = 80;

        let sender_std = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sender_std.set_nonblocking(true).unwrap();
        let receiver_std = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver_std.set_nonblocking(true).unwrap();
        let dst = receiver_std.local_addr().unwrap();

        let recv_tokio = tokio::net::UdpSocket::from_std(receiver_std).unwrap();
        enlarge_recv_buffer(&recv_tokio);
        let sender_tokio = tokio::net::UdpSocket::from_std(sender_std).unwrap();
        enlarge_send_buffer(&sender_tokio);
        let ep = BridgedEndpoint::unconnected_direct_tx(sender_tokio);
        let mut outbox = VecDeque::new();
        let mut dropped = 0u64;

        // Pre-load 16 frames to simulate a partially remaining outbox prefix,
        // append 32 more frames behind them, flush via `send_outbox_direct`,
        // then enqueue and flush the remaining 32 frames (80 total <= 103 KiB
        // `sk_buff` truesize, safe on stock 208 KiB `rmem_max` Linux).
        for seq in 0..16 {
            let mut pkt = vec![0u8; 96];
            pkt[0..4].copy_from_slice(&(seq as u32).to_be_bytes());
            queue_family_udp(Some(&ep), &mut outbox, dst, Bytes::from(pkt), &mut dropped);
        }
        assert_eq!(outbox.len(), 16);
        for seq in 16..INITIAL_BURST {
            let mut pkt = vec![0u8; 96];
            pkt[0..4].copy_from_slice(&(seq as u32).to_be_bytes());
            queue_family_udp(Some(&ep), &mut outbox, dst, Bytes::from(pkt), &mut dropped);
        }
        assert_eq!(dropped, 0);
        let _ = flush_family_outbox(Some(&ep), &mut outbox, &mut dropped);

        for seq in INITIAL_BURST..TOTAL_SENT {
            let mut pkt = vec![0u8; 96];
            pkt[0..4].copy_from_slice(&(seq as u32).to_be_bytes());
            queue_family_udp(Some(&ep), &mut outbox, dst, Bytes::from(pkt), &mut dropped);
        }
        let _ = flush_family_outbox(Some(&ep), &mut outbox, &mut dropped);
        assert_eq!(dropped, 0);

        let mut received = Vec::with_capacity(TOTAL_SENT);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while received.len() < TOTAL_SENT && tokio::time::Instant::now() < deadline {
            let mut buf = [0u8; 128];
            while let Ok((n, _)) = recv_tokio.try_recv_from(&mut buf) {
                if n >= 4 {
                    received.push(u32::from_be_bytes(buf[0..4].try_into().unwrap()) as usize);
                }
            }
            if !outbox.is_empty() {
                let _ = flush_family_outbox(Some(&ep), &mut outbox, &mut dropped);
            }
            if received.len() < TOTAL_SENT {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        assert!(outbox.is_empty(), "outbox must drain completely");
        assert_eq!(received.len(), TOTAL_SENT);
        for (idx, &val) in received.iter().enumerate() {
            assert_eq!(val, idx, "FIFO packet ordering violated at index {idx}");
        }

        // Verify `UDP_OUTBOX_CAP` bounds overflow deterministically.
        let mut capped = VecDeque::with_capacity(UDP_OUTBOX_CAP);
        for _ in 0..UDP_OUTBOX_CAP + 5 {
            queue_family_udp(
                Some(&ep),
                &mut capped,
                dst,
                Bytes::from_static(b"cap"),
                &mut dropped,
            );
        }
        assert_eq!(capped.len(), UDP_OUTBOX_CAP);
        assert_eq!(dropped, 5);
    }

    #[cfg(unix)]
    fn build_ipv4_dummy_packet(src: Ipv4Addr, dst: Ipv4Addr, seq: u16) -> Bytes {
        let mut pkt = [0u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[4..6].copy_from_slice(&seq.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        Bytes::copy_from_slice(&pkt)
    }

    #[test]
    fn stalled_derp_handshake_shutdown_and_runtime_drop_exit_promptly() {
        use super::super::types::{DerpMapWire, DerpNodeWire, DerpRegionWire};
        use std::io::Read as _;

        let ctrl_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let ctrl_port = ctrl_listener.local_addr().unwrap().port();
        let (stop_srv_tx, stop_srv_rx) = std::sync::mpsc::channel::<()>();
        let ctrl_guard = std::thread::spawn(move || {
            let _ = ctrl_listener.set_nonblocking(true);
            let mut held = Vec::new();
            while stop_srv_rx.try_recv().is_err() {
                if let Ok((s, _)) = ctrl_listener.accept() {
                    held.push(s);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });

        let derp_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let derp_port = derp_listener.local_addr().unwrap().port();
        let (hs_tx, hs_rx) = std::sync::mpsc::channel::<()>();
        let (eof_tx, eof_rx) = std::sync::mpsc::channel::<()>();
        let (stop_derp_tx, stop_derp_rx) = std::sync::mpsc::channel::<()>();
        let derp_guard = std::thread::spawn(move || {
            let _ = derp_listener.set_nonblocking(true);
            let mut waiters = Vec::new();
            while stop_derp_rx.try_recv().is_err() {
                if let Ok((mut stream, _)) = derp_listener.accept() {
                    let hs_tx = hs_tx.clone();
                    let eof_tx = eof_tx.clone();
                    waiters.push(std::thread::spawn(move || {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                        let mut req = Vec::with_capacity(256);
                        let mut chunk = [0u8; 256];
                        while !req.windows(9).any(|w| w == b"GET /derp") {
                            match stream.read(&mut chunk) {
                                Ok(0) | Err(_) => return,
                                Ok(n) => req.extend_from_slice(&chunk[..n]),
                            }
                        }
                        let _ = hs_tx.send(());
                        // Hold the accepted socket open without sending an HTTP
                        // response until the client cancels and closes its end.
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        loop {
                            match stream.read(&mut chunk) {
                                Ok(0) | Err(_) => {
                                    let _ = eof_tx.send(());
                                    break;
                                }
                                Ok(_) => {}
                            }
                        }
                    }));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            for w in waiters {
                let _ = w.join();
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let make_stalled_netmap = || {
            let mut regions = BTreeMap::new();
            regions.insert(
                1,
                DerpRegionWire {
                    region_id: 1,
                    region_code: String::from("stalled"),
                    region_name: String::from("Stalled"),
                    nodes: vec![DerpNodeWire {
                        name: String::from("1a"),
                        region_id: 1,
                        host_name: String::from("127.0.0.1"),
                        ipv4: String::from("127.0.0.1"),
                        derp_port,
                        stun_port: 65535,
                        stun_only: false,
                        insecure_for_tests: true,
                        ..DerpNodeWire::default()
                    }],
                    ..DerpRegionWire::default()
                },
            );
            NetmapState {
                derp_map: DerpMapWire {
                    regions,
                    omit_default_regions: true,
                    ..DerpMapWire::default()
                },
                has_received_map: true,
                ..NetmapState::default()
            }
        };

        // Case 1: explicit `node.shutdown().await` + `drop(caller_rt)` while
        // `meow-ts-dp` is blocked mid-flight inside `DerpClient::connect_node`.
        {
            let caller_rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            let mut cfg = sample_config(tmp.path().join("stalled-1.json"));
            cfg.control_url = format!("{}://127.0.0.1:{ctrl_port}", "http");
            cfg.ipv6 = false;
            let node = caller_rt.block_on(async {
                let node = TailscaleNode::new(cfg, TailscaleDialers::direct()).unwrap();
                node.start().await.unwrap();
                let dp_tx = node
                    .shared
                    .start_gate
                    .lock()
                    .await
                    .as_ref()
                    .unwrap()
                    .dataplane_tx
                    .clone();
                dp_tx
                    .send(DataplaneCmd::SyncNetmap {
                        netmap: Box::new(make_stalled_netmap()),
                        router: Box::default(),
                        filter: CompiledPacketFilter::default(),
                        cached_home_derp: Some(1),
                    })
                    .await
                    .unwrap();
                node
            });

            hs_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("dataplane actor must enter DERP HTTP upgrade handshake");

            let t0 = Instant::now();
            caller_rt.block_on(node.shutdown());
            drop(node);
            drop(caller_rt);
            let elapsed = t0.elapsed();
            assert!(
                elapsed < Duration::from_millis(750),
                "shutdown + Runtime::drop took {elapsed:?} (>= 750ms) on stalled DERP handshake"
            );
            eof_rx
                .recv_timeout(Duration::from_millis(750))
                .expect("cancelled DERP handshake must close TCP socket promptly");
        }

        // Case 2: dropping `TailscaleNode` and `caller_rt` directly without
        // calling `shutdown()` must also cancel in-flight DERP I/O without
        // blocking `Runtime::drop`.
        {
            let caller_rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            let mut cfg = sample_config(tmp.path().join("stalled-2.json"));
            cfg.control_url = format!("{}://127.0.0.1:{ctrl_port}", "http");
            cfg.ipv6 = false;
            let node = caller_rt.block_on(async {
                let node = TailscaleNode::new(cfg, TailscaleDialers::direct()).unwrap();
                node.start().await.unwrap();
                let dp_tx = node
                    .shared
                    .start_gate
                    .lock()
                    .await
                    .as_ref()
                    .unwrap()
                    .dataplane_tx
                    .clone();
                dp_tx
                    .send(DataplaneCmd::SyncNetmap {
                        netmap: Box::new(make_stalled_netmap()),
                        router: Box::default(),
                        filter: CompiledPacketFilter::default(),
                        cached_home_derp: Some(1),
                    })
                    .await
                    .unwrap();
                node
            });

            hs_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("second dataplane actor must enter DERP HTTP upgrade handshake");

            let t1 = Instant::now();
            drop(node);
            drop(caller_rt);
            let elapsed = t1.elapsed();
            assert!(
                elapsed < Duration::from_millis(750),
                "direct drop(node) + Runtime::drop took {elapsed:?} (>= 750ms)"
            );
            eof_rx
                .recv_timeout(Duration::from_millis(750))
                .expect("dropped node must cancel and close stalled DERP socket promptly");
        }

        let _ = stop_derp_tx.send(());
        let _ = stop_srv_tx.send(());
        let _ = derp_guard.join();
        let _ = ctrl_guard.join();
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn service_dataplane_pass_respects_remaining_outbox_data_budget_and_stalled_flag() {
        use super::super::types::NodeWire;
        use std::os::fd::{FromRawFd as _, OwnedFd};

        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = sample_config(tmp.path().join("ts-budget.json"));
        cfg.ipv6 = false;
        let node = TailscaleNode::new(cfg, TailscaleDialers::direct()).unwrap();

        // Use a real kernel `AF_UNIX` `SOCK_STREAM` `socketpair` whose send/recv
        // queue is saturated so `sendmsg` / `sendmsg_x` / `try_send`
        // deterministically returns `WouldBlock` on both Linux and macOS XNU.
        let sink_addr: SocketAddr = "127.0.0.1:41642".parse().unwrap();
        let mut fds = [-1i32; 2];
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair(AF_UNIX, SOCK_STREAM) failed");
        let tx_owned = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let _rx_owned = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let small_buf: libc::c_int = 4096;
        for &fd in &fds {
            unsafe {
                let flags = libc::fcntl(fd, libc::F_GETFL);
                let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
                let _ = libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&raw const small_buf).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
                let _ = libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&raw const small_buf).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
        let fill_payload = [0x55u8; 1024];
        let mut hit_would_block = false;
        for _ in 0..4096 {
            let n = unsafe {
                libc::send(
                    fds[0],
                    fill_payload.as_ptr().cast::<libc::c_void>(),
                    fill_payload.len(),
                    0,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                assert_eq!(
                    err.kind(),
                    io::ErrorKind::WouldBlock,
                    "unexpected datagram fill error: {err}"
                );
                hit_would_block = true;
                break;
            }
        }
        assert!(
            hit_would_block,
            "kernel datagram queue must reach WouldBlock"
        );

        let sender_std = std::net::UdpSocket::from(tx_owned);
        let ep = BridgedEndpoint::connected(
            tokio::net::UdpSocket::from_std(sender_std).unwrap(),
            sink_addr,
        );

        // Establish an in-memory DISCO direct path + WireGuard session between
        // `node_ms` and `peer_ms` so every staged inner reply emits `SendUdp`.
        let node_sk = [0x11u8; 32];
        let node_disco = [0x12u8; 32];
        let peer_sk = [0x21u8; 32];
        let peer_disco = [0x22u8; 32];
        let node_pub = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(node_sk));
        let node_dpub =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(node_disco));
        let peer_pub = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(peer_sk));
        let peer_dpub =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(peer_disco));

        let self_v4 = Ipv4Addr::new(100, 64, 0, 1);
        let peer_v4 = Ipv4Addr::new(100, 64, 0, 2);
        let node_addr: SocketAddr = "127.0.0.1:41641".parse().unwrap();

        let self_wire = NodeWire {
            id: 1,
            name: String::from("self.ts.net."),
            key: format_prefixed_key(KEY_PREFIX_NODE, node_pub.as_bytes()),
            disco_key: Some(format_prefixed_key(KEY_PREFIX_DISCO, node_dpub.as_bytes())),
            addresses: vec![ipnet::IpNet::from(
                ipnet::Ipv4Net::new(self_v4, 32).unwrap(),
            )],
            endpoints: vec![node_addr],
            ..NodeWire::default()
        };
        let peer_wire = NodeWire {
            id: 2,
            name: String::from("peer.ts.net."),
            key: format_prefixed_key(KEY_PREFIX_NODE, peer_pub.as_bytes()),
            disco_key: Some(format_prefixed_key(KEY_PREFIX_DISCO, peer_dpub.as_bytes())),
            addresses: vec![ipnet::IpNet::from(
                ipnet::Ipv4Net::new(peer_v4, 32).unwrap(),
            )],
            endpoints: vec![sink_addr],
            ..NodeWire::default()
        };

        let mut nm_node = NetmapState {
            self_node: Some(self_wire.clone()),
            has_received_map: true,
            ..NetmapState::default()
        };
        nm_node.peers.insert(2, peer_wire.clone());

        let mut nm_peer = NetmapState {
            self_node: Some(peer_wire),
            has_received_map: true,
            ..NetmapState::default()
        };
        nm_peer.peers.insert(1, self_wire);

        let mut node_ms = MagicsockEngine::new(
            meow_wireguard::x25519::StaticSecret::from(node_sk),
            meow_wireguard::x25519::StaticSecret::from(node_disco),
            true,
        );
        let mut peer_ms = MagicsockEngine::new(
            meow_wireguard::x25519::StaticSecret::from(peer_sk),
            meow_wireguard::x25519::StaticSecret::from(peer_disco),
            true,
        );
        node_ms.sync_netmap(&nm_node);
        peer_ms.sync_netmap(&nm_peer);

        let now = Instant::now();
        let mut hs_actions = Vec::new();
        let mut peer_actions = Vec::new();
        let _ping_rx = node_ms
            .initiate_diagnostic_ping("peer", &[node_addr], now, &mut hs_actions)
            .unwrap();
        for act in hs_actions.drain(..) {
            if let MagicsockAction::SendUdp { data, .. } = act {
                peer_ms.stage_udp_datagram_owned(node_addr, data, now, &mut peer_actions);
            }
        }
        peer_ms.flush_rx_crypto_jobs(now, &mut peer_actions);
        for act in peer_actions.drain(..) {
            if let MagicsockAction::SendUdp { data, .. } = act {
                node_ms.stage_udp_datagram_owned(sink_addr, data, now, &mut hs_actions);
            }
        }
        node_ms.flush_rx_crypto_jobs(now, &mut hs_actions);
        hs_actions.clear();

        node_ms.begin_tx_batch();
        node_ms.stage_tx_to_peer(
            2,
            build_ipv4_dummy_packet(self_v4, peer_v4, 0).to_vec(),
            &[node_addr],
            now,
            &mut hs_actions,
            |_| {},
        );
        node_ms.flush_tx_crypto_jobs(&[node_addr], now, &mut hs_actions, |_| {});
        for act in hs_actions.drain(..) {
            if let MagicsockAction::SendUdp { data, .. } = act {
                peer_ms.stage_udp_datagram_owned(node_addr, data, now, &mut peer_actions);
            }
        }
        peer_ms.flush_rx_crypto_jobs(now, &mut peer_actions);
        for act in peer_actions.drain(..) {
            if let MagicsockAction::SendUdp { data, .. } = act {
                node_ms.stage_udp_datagram_owned(sink_addr, data, now, &mut hs_actions);
            }
        }
        node_ms.flush_rx_crypto_jobs(now, &mut hs_actions);
        hs_actions.clear();

        let router = AllowedIpsTable::build(&nm_node, true, "", false);
        let mut device = ChannelDevice::new(1280);
        let iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut device,
            SmolInstant::now(),
        );
        let stack = OutboundStack::new(
            iface,
            OutboundConfig {
                label: "tailscale",
                name: String::from("ts-budget"),
                tcp_socket_buf: DIRECT_TCP_RX_BUF,
                tcp_tx_socket_buf: Some(DIRECT_TCP_TX_BUF),
                inner_mtu: 1280,
                src_v4: Some(smoltcp::wire::IpAddress::Ipv4(self_v4)),
                src_v6: None,
                max_tcp: None,
                max_udp: None,
                udp_max_payload_v4: None,
                udp_max_payload_v6: None,
                udp_close_reaps: true,
            },
        );
        let (derp_tx, derp_rx) = mpsc::channel(16);
        let derp_pool = DerpPool::new(
            Arc::clone(&node.shared.dialers.derp),
            x25519_dalek::StaticSecret::from(node_sk),
            true,
            true,
            derp_tx.clone(),
        );
        let (chained_udp_tx, chained_udp_rx) = mpsc::channel(16);

        let mut udp_outbox_v4 = VecDeque::with_capacity(UDP_OUTBOX_CAP);
        for _ in 0..(UDP_OUTBOX_DATA_CAP - 1) {
            udp_outbox_v4.push_back((sink_addr, Bytes::from_static(b"queued-wg-frame")));
        }

        let mut state = DataplaneState {
            shared: Arc::clone(&node.shared),
            device,
            stack,
            magicsock: node_ms,
            derp_pool,
            derp_rx,
            derp_tx,
            router,
            last_route_cache: None,
            filter: CompiledPacketFilter::default(),
            netmap: nm_node,
            udp_v4: Some(ep),
            udp_v6: None,
            udp_outbox_v4,
            udp_outbox_v6: VecDeque::new(),
            udp_outbox_stalled: false,
            chained_udp_assocs: HashMap::new(),
            chained_udp_rx,
            chained_udp_tx,
            rx_wire_scratch: Vec::new(),
            local_endpoints: vec![node_addr],
            stun_reflexive: HashSet::new(),
            advertised_endpoints: vec![node_addr],
            last_stun_at: Some(now),
            last_timer_at: now,
        };

        let (inbound_reply_tx, mut inbound_reply_rx) = mpsc::channel(1024);
        for seq in 0..TX_PASS_DRAIN_CAP {
            inbound_reply_tx
                .try_send(build_ipv4_dummy_packet(self_v4, peer_v4, seq as u16))
                .unwrap();
        }
        assert_eq!(inbound_reply_rx.len(), TX_PASS_DRAIN_CAP);

        // 1. With `3,839` queued datagrams (`1` slot below `UDP_OUTBOX_DATA_CAP`)
        //    and `512` inbound replies waiting, a TX pass must stage strictly `1`
        //    reply, preserving all `256` control-plane reserve slots (`3840..4096`)
        //    with zero drops and leaving `511` replies in `inbound_reply_rx`.
        let mut actions = Vec::new();
        let drained = drain_dataplane_tx_pass(
            &mut state,
            &mut inbound_reply_rx,
            Instant::now(),
            &mut actions,
        );
        dispatch_magicsock_actions(&mut state, &mut actions).await;
        assert_eq!(drained, 1);
        assert_eq!(state.udp_outbox_v4.len(), UDP_OUTBOX_DATA_CAP);
        assert_eq!(state.stack.stats().outbox_dropped, 0);
        assert!(state.udp_outbox_stalled);
        assert_eq!(inbound_reply_rx.len(), TX_PASS_DRAIN_CAP - 1);

        // 2. Even when `udp_outbox_v4.len()` drops back to `3,839`, a full
        //    `service_dataplane_pass` while the kernel socket still returns
        //    `WouldBlock` keeps `udp_outbox_stalled == true` and drains `0` data
        //    packets (`compute_dataplane_delay` must also report non-zero sleep).
        let _ = state.udp_outbox_v4.pop_front();
        assert_eq!(state.udp_outbox_v4.len(), UDP_OUTBOX_DATA_CAP - 1);
        service_dataplane_pass(&mut state, &mut inbound_reply_rx, &mut actions).await;
        assert!(state.udp_outbox_stalled);
        assert_eq!(state.udp_outbox_v4.len(), UDP_OUTBOX_DATA_CAP - 1);
        assert_eq!(state.stack.stats().outbox_dropped, 0);
        assert_eq!(inbound_reply_rx.len(), TX_PASS_DRAIN_CAP - 1);
        assert!(
            !compute_dataplane_delay(&mut state, &inbound_reply_rx).is_zero(),
            "stalled outbox must not spin-yield at Duration::ZERO"
        );

        // 3. `drain_inbound_reply_burst` (used by `select!`) must also bound its
        //    burst strictly to `udp_outbox_remaining_data_budget`.
        state.udp_outbox_stalled = false;
        let first = inbound_reply_rx.try_recv().unwrap();
        drain_inbound_reply_burst(&mut state, first, &mut inbound_reply_rx, &mut actions).await;
        assert_eq!(state.udp_outbox_v4.len(), UDP_OUTBOX_DATA_CAP);
        assert_eq!(state.stack.stats().outbox_dropped, 0);
        assert_eq!(inbound_reply_rx.len(), TX_PASS_DRAIN_CAP - 2);
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos"
    ))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dataplane_actor_high_res_timer_paces_sub_millisecond_subbursts_without_wire_events() {
        use super::super::types::NodeWire;
        use smoltcp::iface::SocketSet;
        use smoltcp::socket::tcp as smol_tcp;

        let ctrl_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctrl_port = ctrl_listener.local_addr().unwrap().port();
        let ctrl_hold = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = ctrl_listener.accept().await {
                held.push(s);
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let state_file = tmp.path().join("ts-hires.json");
        let mut cfg = sample_config(state_file.clone());
        cfg.control_url = format!("{}://127.0.0.1:{ctrl_port}", "http");
        cfg.ipv6 = false;
        let node = TailscaleNode::new(cfg, TailscaleDialers::direct()).unwrap();
        node.start().await.unwrap();

        let loaded = PersistedNodeState::load_or_init(
            &state_file,
            &node.shared.control_endpoint.canonical_url,
            node.shared.config.auth_key.as_deref(),
            false,
        )
        .unwrap();
        let node_pub = loaded.state.node_private_key.public_key_bytes();
        let node_dpub = *node.shared.active_disco_pub.read();

        let peer_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        enlarge_recv_buffer(&peer_udp);
        let peer_addr = peer_udp.local_addr().unwrap();

        let peer_sk = [0x31u8; 32];
        let peer_disco = [0x32u8; 32];
        let peer_pub =
            *x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(peer_sk)).as_bytes();
        let peer_dpub =
            *x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(peer_disco))
                .as_bytes();

        let self_v4 = Ipv4Addr::new(100, 64, 0, 1);
        let peer_v4 = Ipv4Addr::new(100, 64, 0, 2);

        // Wait briefly for `meow-ts-dp` to publish its bound local IPv4 endpoint.
        let mut node_udp_addr = None;
        for _ in 0..50 {
            node_udp_addr = node
                .shared
                .discovered_endpoints
                .read()
                .iter()
                .map(|(sa, _)| *sa)
                .find(SocketAddr::is_ipv4);
            if node_udp_addr.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let node_addr = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            node_udp_addr.expect("node bound IPv4 UDP port").port(),
        );

        let self_wire = NodeWire {
            id: 1,
            name: String::from("self.ts.net."),
            key: format_prefixed_key(KEY_PREFIX_NODE, &node_pub),
            disco_key: Some(format_prefixed_key(KEY_PREFIX_DISCO, &node_dpub)),
            addresses: vec![ipnet::IpNet::from(
                ipnet::Ipv4Net::new(self_v4, 32).unwrap(),
            )],
            endpoints: vec![node_addr],
            ..NodeWire::default()
        };
        let peer_wire = NodeWire {
            id: 2,
            name: String::from("peer.ts.net."),
            key: format_prefixed_key(KEY_PREFIX_NODE, &peer_pub),
            disco_key: Some(format_prefixed_key(KEY_PREFIX_DISCO, &peer_dpub)),
            addresses: vec![ipnet::IpNet::from(
                ipnet::Ipv4Net::new(peer_v4, 32).unwrap(),
            )],
            endpoints: vec![peer_addr],
            ..NodeWire::default()
        };

        let mut nm_node = NetmapState {
            self_node: Some(self_wire.clone()),
            has_received_map: true,
            ..NetmapState::default()
        };
        nm_node.peers.insert(2, peer_wire.clone());
        let router = AllowedIpsTable::build(&nm_node, true, "", false);

        {
            let mut st = node.shared.status.write();
            st.self_v4 = Some(self_v4);
        }
        let dp_tx = node
            .shared
            .start_gate
            .lock()
            .await
            .as_ref()
            .unwrap()
            .dataplane_tx
            .clone();
        dp_tx
            .send(DataplaneCmd::SyncNetmap {
                netmap: Box::new(nm_node),
                router: Box::new(router),
                filter: CompiledPacketFilter::default(),
                cached_home_derp: None,
            })
            .await
            .unwrap();

        let mut nm_peer = NetmapState {
            self_node: Some(peer_wire),
            has_received_map: true,
            ..NetmapState::default()
        };
        nm_peer.peers.insert(1, self_wire);
        let mut peer_ms = MagicsockEngine::new(
            meow_wireguard::x25519::StaticSecret::from(peer_sk),
            meow_wireguard::x25519::StaticSecret::from(peer_disco),
            true,
        );
        peer_ms.sync_netmap(&nm_peer);

        let mut wire_buf = vec![0u8; 4096];
        let mut actions = Vec::new();

        // Upgrade both sides (`node` -> `peer_ms` and `peer_ms` -> `node`) to
        // direct UDP via DISCO Ping/Pong before dialing inner TCP streams.
        let mut peer_ping_rx = peer_ms
            .initiate_diagnostic_ping("self", &[peer_addr], Instant::now(), &mut actions)
            .unwrap();
        for act in actions.drain(..) {
            if let MagicsockAction::SendUdp { dst, data } = act {
                let _ = peer_udp.send_to(&data, dst).await;
            }
        }
        let (node_ping_tx, mut node_ping_rx) = oneshot::channel();
        dp_tx
            .send(DataplaneCmd::Ping {
                target: String::from("peer"),
                reply: node_ping_tx,
            })
            .await
            .unwrap();
        let mut node_ping_done = false;
        let mut peer_ping_done = false;
        while !(node_ping_done && peer_ping_done) {
            tokio::select! {
                res = &mut node_ping_rx, if !node_ping_done => {
                    assert_eq!(res.unwrap().unwrap().path, "direct");
                    node_ping_done = true;
                }
                res = &mut peer_ping_rx, if !peer_ping_done => {
                    assert_eq!(res.unwrap().path, "direct");
                    peer_ping_done = true;
                }
                recv_res = peer_udp.recv_from(&mut wire_buf) => {
                    let (n, src) = recv_res.unwrap();
                    let now = Instant::now();
                    peer_ms.stage_udp_datagram_owned(
                        src,
                        Bytes::copy_from_slice(&wire_buf[..n]),
                        now,
                        &mut actions,
                    );
                    peer_ms.flush_rx_crypto_jobs(now, &mut actions);
                    for act in actions.drain(..) {
                        if let MagicsockAction::SendUdp { dst, data } = act {
                            let _ = peer_udp.send_to(&data, dst).await;
                        }
                    }
                }
            }
        }

        let mut peer_dev = ChannelDevice::new(1280);
        let mut peer_iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut peer_dev,
            SmolInstant::now(),
        );
        peer_iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(peer_v4), 32));
        });
        let _ = peer_iface.routes_mut().add_default_ipv4_route(peer_v4);
        let mut peer_sockets = SocketSet::new(vec![]);

        let payload_128k = vec![0x61u8; 128 * 1024];
        let mut held_streams = Vec::new();
        let mut gaps = Vec::with_capacity(5);

        for idx in 0..5u16 {
            let port = 9100 + idx;
            let rx_buf = smol_tcp::SocketBuffer::new(vec![0u8; 256 * 1024]);
            let tx_buf = smol_tcp::SocketBuffer::new(vec![0u8; 64 * 1024]);
            let mut srv_sock = smol_tcp::Socket::new(rx_buf, tx_buf);
            srv_sock.set_ack_delay(None);
            srv_sock.listen(port).unwrap();
            let srv_handle = peer_sockets.add(srv_sock);

            let (dial_tx, mut dial_rx) = oneshot::channel();
            dp_tx
                .send(DataplaneCmd::DialTcp {
                    remote: SocketAddr::new(IpAddr::V4(peer_v4), port),
                    display: format!("100.64.0.2:{port}"),
                    reply: dial_tx,
                })
                .await
                .unwrap();

            // Drive WireGuard + TCP 3-way handshake ONLY until `dial_rx` resolves.
            let mut stream = loop {
                tokio::select! {
                    biased;
                    res = &mut dial_rx => {
                        break res.unwrap().unwrap();
                    }
                    recv_res = peer_udp.recv_from(&mut wire_buf) => {
                        let (n, src) = recv_res.unwrap();
                        let now = Instant::now();
                        peer_ms.stage_udp_datagram_owned(
                            src,
                            Bytes::copy_from_slice(&wire_buf[..n]),
                            now,
                            &mut actions,
                        );
                        peer_ms.flush_rx_crypto_jobs(now, &mut actions);
                        for act in actions.drain(..) {
                            match act {
                                MagicsockAction::SendUdp { dst, data } => {
                                    let _ = peer_udp.send_to(&data, dst).await;
                                }
                                MagicsockAction::DeliverInner { packet, .. } => {
                                    peer_dev.push_rx(packet);
                                }
                                MagicsockAction::SendDerp { .. }
                                | MagicsockAction::StunEndpointDiscovered { .. }
                                | MagicsockAction::DiscoKeyRotated { .. } => {}
                            }
                        }
                        let _ = peer_iface.poll(SmolInstant::now(), &mut peer_dev, &mut peer_sockets);
                        peer_ms.begin_tx_batch();
                        while let Some(tx_pkt) = peer_dev.tx_queue.pop_front() {
                            peer_ms.stage_tx_to_peer(
                                1,
                                tx_pkt,
                                &[peer_addr],
                                now,
                                &mut actions,
                                |_| {},
                            );
                        }
                        peer_ms.flush_tx_crypto_jobs(&[peer_addr], now, &mut actions, |_| {});
                        for act in actions.drain(..) {
                            if let MagicsockAction::SendUdp { dst, data } = act {
                                let _ = peer_udp.send_to(&data, dst).await;
                            }
                        }
                    }
                }
            };

            // RFC 7323 §2.2: SYN/SYN-ACK window fields are unscaled (<= 65,535 B).
            // Exchange 1 warmup byte + immediate scaled-window ACK before going
            // silent so `smoltcp` sees the full 256 KiB receiver window.
            stream.write_all(b"w").await.unwrap();
            stream.flush().await.unwrap();
            loop {
                let (n, src) = peer_udp.recv_from(&mut wire_buf).await.unwrap();
                let now = Instant::now();
                peer_ms.stage_udp_datagram_owned(
                    src,
                    Bytes::copy_from_slice(&wire_buf[..n]),
                    now,
                    &mut actions,
                );
                peer_ms.flush_rx_crypto_jobs(now, &mut actions);
                for act in actions.drain(..) {
                    if let MagicsockAction::DeliverInner { packet, .. } = act {
                        peer_dev.push_rx(packet);
                    }
                }
                let _ = peer_iface.poll(SmolInstant::now(), &mut peer_dev, &mut peer_sockets);
                let mut drained_warmup = false;
                {
                    let sock = peer_sockets.get_mut::<smol_tcp::Socket>(srv_handle);
                    if sock.can_recv() {
                        let mut one = [0u8; 8];
                        let _ = sock.recv_slice(&mut one);
                        drained_warmup = true;
                    }
                }
                let _ = peer_iface.poll(SmolInstant::now(), &mut peer_dev, &mut peer_sockets);
                peer_ms.begin_tx_batch();
                while let Some(tx_pkt) = peer_dev.tx_queue.pop_front() {
                    peer_ms.stage_tx_to_peer(1, tx_pkt, &[peer_addr], now, &mut actions, |_| {});
                }
                peer_ms.flush_tx_crypto_jobs(&[peer_addr], now, &mut actions, |_| {});
                for act in actions.drain(..) {
                    if let MagicsockAction::SendUdp { dst, data } = act {
                        let _ = peer_udp.send_to(&data, dst).await;
                    }
                }
                if drained_warmup {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;

            // Zero intervening wire RX events from here onward: write 128 KiB
            // (> 96 KiB `max_unpaced_burst`, <= 128 KiB `initial_cwnd`) and
            // passively measure the gap between the 96 KiB unpaced burst and
            // the HighResTimer-paced 128 KiB follow-up sub-burst.
            stream.write_all(&payload_128k).await.unwrap();
            stream.flush().await.unwrap();

            let mut payload_seen = 0usize;
            let mut t_96k: Option<Instant> = None;
            let t_128k = tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    let (n, src) = peer_udp.recv_from(&mut wire_buf).await.unwrap();
                    let obs_at = Instant::now();
                    peer_ms.stage_udp_datagram_owned(
                        src,
                        Bytes::copy_from_slice(&wire_buf[..n]),
                        obs_at,
                        &mut actions,
                    );
                    peer_ms.flush_rx_crypto_jobs(obs_at, &mut actions);
                    for act in actions.drain(..) {
                        if let MagicsockAction::DeliverInner { packet, .. } = act {
                            if packet.len() >= 40 && (packet[0] >> 4) == 4 && packet[9] == 6 {
                                let ihl = usize::from(packet[0] & 0x0f) * 4;
                                let total_len =
                                    usize::from(u16::from_be_bytes([packet[2], packet[3]]));
                                if packet.len() >= ihl + 13 && total_len >= ihl + 20 {
                                    let tcp_off = usize::from(packet[ihl + 12] >> 4) * 4;
                                    let tcp_port =
                                        u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
                                    if tcp_port == port && total_len >= ihl + tcp_off {
                                        payload_seen += total_len - ihl - tcp_off;
                                    }
                                }
                            }
                        }
                    }
                    if t_96k.is_none() && payload_seen >= 96 * 1024 {
                        t_96k = Some(obs_at);
                    }
                    if payload_seen >= 128 * 1024 {
                        break obs_at;
                    }
                }
            })
            .await
            .expect("128 KiB initial cwnd flight must arrive without wire ACKs");

            gaps.push(t_128k.saturating_duration_since(t_96k.unwrap()));
            held_streams.push(stream);
        }

        gaps.sort();
        let median = gaps[gaps.len() / 2];
        assert!(
            median < Duration::from_micros(750),
            "actor HighResTimer median sub-burst wakeup gap {median:?} >= 750µs (samples={gaps:?})"
        );

        drop(held_streams);
        node.shutdown().await;
        ctrl_hold.abort();
    }
}
