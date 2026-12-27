//! Shared Tailscale / Headscale runtime contracts, atomic route snapshots,
//! DNS query hooks, inbound responder channels, and REST / CLI status DTOs.

#[cfg(not(feature = "tailscale"))]
mod disabled {
    use std::sync::{Arc, OnceLock};

    /// Zero-sized stub registry compiled when the `tailscale` feature is disabled.
    #[derive(Debug, Default)]
    pub struct TailscaleRegistry([(); 0]);

    impl TailscaleRegistry {
        #[must_use]
        #[inline]
        pub fn new() -> Arc<Self> {
            Arc::clone(global_tailscale_registry())
        }
    }

    /// Return the process-wide zero-sized stub [`TailscaleRegistry`].
    pub fn global_tailscale_registry() -> &'static Arc<TailscaleRegistry> {
        static REGISTRY: OnceLock<Arc<TailscaleRegistry>> = OnceLock::new();
        REGISTRY.get_or_init(|| Arc::new(TailscaleRegistry([])))
    }

    /// Zero-overhead passthrough when the `tailscale` feature is disabled.
    #[inline]
    pub fn with_tailscale_registry_scope<R>(
        _registry: &Arc<TailscaleRegistry>,
        f: impl FnOnce() -> R,
    ) -> R {
        f()
    }

    /// Zero-sized staged-node placeholder when the `tailscale` feature is disabled.
    #[derive(Debug, Default)]
    pub struct StagedTailscaleNodes([(); 0]);
}

#[cfg(not(feature = "tailscale"))]
pub use disabled::{
    global_tailscale_registry, with_tailscale_registry_scope, StagedTailscaleNodes,
    TailscaleRegistry,
};

#[cfg(feature = "tailscale")]
mod enabled {
    use std::collections::{BTreeMap, HashMap, HashSet};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::{Arc, OnceLock};

    use async_trait::async_trait;
    use bytes::Bytes;
    use ipnet::IpNet;
    use parking_lot::RwLock;
    use serde::{Deserialize, Serialize};
    use smol_str::SmolStr;
    use tokio::sync::mpsc;

    /// MagicDNS / Quad100 virtual IPv4 resolver address (`100.100.100.100`).
    pub const QUAD100_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);

    /// MagicDNS / Quad100 virtual IPv6 resolver address (`fd7a:115c:a1e0::53`).
    pub const QUAD100_V6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x0053);

    /// Whether `ip` is Tailscale's Quad100 virtual DNS resolver (`100.100.100.100`
    /// or `fd7a:115c:a1e0::53`).
    #[must_use]
    pub fn is_quad100(ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(v4) => v4 == QUAD100_V4,
            IpAddr::V6(v6) => v6 == QUAD100_V6,
        }
    }

    /// Whether `ip` falls inside Tailscale's CGNAT (`100.64.0.0/10`) or ULA
    /// (`fd7a:115c:a1e0::/48`) virtual address space.
    #[must_use]
    pub fn is_tailscale_virtual_ip(ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(v4) => {
                let octets = v4.octets();
                octets[0] == 100 && (octets[1] & 0b1100_0000) == 64
            }
            IpAddr::V6(v6) => {
                let seg = v6.segments();
                seg[0] == 0xfd7a && seg[1] == 0x115c && seg[2] == 0xa1e0
            }
        }
    }

    /// Normalize a DNS hostname into canonical lowercase ASCII without a trailing dot.
    #[must_use]
    pub fn normalize_dns_name(host: &str) -> String {
        host.trim().trim_end_matches('.').to_ascii_lowercase()
    }

    /// Returns `true` when `norm` (already lowercase, without trailing dot) is a
    /// reverse-DNS (`in-addr.arpa` / `ip6.arpa`) name inside Tailscale's CGNAT
    /// (`100.64.0.0/10`) or ULA (`fd7a:115c:a1e0::/48`) virtual address space.
    #[must_use]
    pub fn is_tailscale_reverse_ptr_domain(norm: &str) -> bool {
        if let Some(rest) = norm.strip_suffix(".in-addr.arpa") {
            let mut parts = rest.split('.');
            let (Some(d), Some(c), Some(b), Some(a), None) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) else {
                return false;
            };
            let (Ok(a), Ok(b), Ok(c), Ok(d)) = (
                a.parse::<u8>(),
                b.parse::<u8>(),
                c.parse::<u8>(),
                d.parse::<u8>(),
            ) else {
                return false;
            };
            return is_tailscale_virtual_ip(IpAddr::V4(Ipv4Addr::new(a, b, c, d)));
        }
        if let Some(rest) = norm.strip_suffix(".ip6.arpa") {
            let mut nibbles = [0u8; 32];
            let mut count = 0usize;
            for part in rest.split('.') {
                if part.len() != 1 || count >= 32 {
                    return false;
                }
                let Some(val) = part.chars().next().and_then(|ch| ch.to_digit(16)) else {
                    return false;
                };
                nibbles[31 - count] = val as u8;
                count += 1;
            }
            if count != 32 {
                return false;
            }
            let mut bytes = [0u8; 16];
            for i in 0..16 {
                bytes[i] = (nibbles[i * 2] << 4) | nibbles[i * 2 + 1];
            }
            return is_tailscale_virtual_ip(IpAddr::V6(Ipv6Addr::from(bytes)));
        }
        false
    }

    /// Immutable point-in-time snapshot of a Tailscale node's owned peer addresses,
    /// accepted subnet routes, and MagicDNS / Split-DNS domains.
    ///
    /// Backed by [`TailnetRouteHandle`] so `TAILSCALE,<name>` rule evaluations and
    /// FakeIP bypass checks execute lock-free after cloning the current `Arc`
    /// without capturing unrelated `100.64.0.0/10` carrier CGNAT addresses.
    #[derive(Debug, Clone, Default)]
    pub struct TailnetRouteSnapshot {
        pub ready: bool,
        pub magic_dns: bool,
        pub self_ips: Vec<IpAddr>,
        pub routed_nets: Vec<IpNet>,
        pub exact_domains: HashSet<SmolStr>,
        pub domain_suffixes: Vec<SmolStr>,
    }

    impl TailnetRouteSnapshot {
        /// Returns `true` when `ip` belongs to a live Tailnet peer, Quad100
        /// (when MagicDNS is enabled), or an accepted Subnet Router CIDR.
        ///
        /// Default routes (`0.0.0.0/0`, `::/0`) from an active Exit Node are
        /// intentionally excluded from `routed_nets` so `TAILSCALE,<name>` rules
        /// match Tailnet resources without hijacking general Internet traffic.
        #[must_use]
        pub fn matches_ip(&self, ip: IpAddr) -> bool {
            let canonical = ip.to_canonical();
            self.routed_nets.iter().any(|net| net.contains(&canonical))
        }

        /// Returns `true` when `host` matches an exact Tailnet node FQDN,
        /// `ExtraRecords` entry, single-label search hostname (when enabled),
        /// MagicDNS tailnet suffix, or Split-DNS route suffix.
        #[must_use]
        pub fn matches_domain(&self, host: &str) -> bool {
            let norm = normalize_dns_name(host);
            if norm.is_empty() || norm.parse::<IpAddr>().is_ok() {
                return false;
            }
            if self.exact_domains.contains(norm.as_str()) {
                return true;
            }
            if self.ready && self.magic_dns && is_tailscale_reverse_ptr_domain(&norm) {
                return true;
            }
            self.domain_suffixes.iter().any(|suffix| {
                let s = suffix.as_str();
                norm == s
                    || (norm.len() > s.len()
                        && norm.ends_with(s)
                        && norm.as_bytes()[norm.len() - s.len() - 1] == b'.')
            })
        }

        /// Returns `true` when FakeIP allocation should be bypassed so MagicDNS /
        /// Split-DNS returns real Tailnet addresses directly.
        #[must_use]
        pub fn should_bypass_fake_ip(&self, host: &str) -> bool {
            self.magic_dns && self.matches_domain(host)
        }
    }

    /// Shared atomic handle to a node's [`TailnetRouteSnapshot`].
    #[derive(Debug, Clone)]
    pub struct TailnetRouteHandle {
        inner: Arc<RwLock<Arc<TailnetRouteSnapshot>>>,
    }

    impl Default for TailnetRouteHandle {
        fn default() -> Self {
            Self::new()
        }
    }

    impl TailnetRouteHandle {
        #[must_use]
        pub fn new() -> Self {
            Self {
                inner: Arc::new(RwLock::new(Arc::new(TailnetRouteSnapshot::default()))),
            }
        }

        #[must_use]
        pub fn from_snapshot(snapshot: TailnetRouteSnapshot) -> Self {
            Self {
                inner: Arc::new(RwLock::new(Arc::new(snapshot))),
            }
        }

        #[must_use]
        pub fn snapshot(&self) -> Arc<TailnetRouteSnapshot> {
            Arc::clone(&self.inner.read())
        }

        pub fn store(&self, snapshot: TailnetRouteSnapshot) {
            *self.inner.write() = Arc::new(snapshot);
        }

        #[must_use]
        pub fn matches_ip(&self, ip: IpAddr) -> bool {
            self.snapshot().matches_ip(ip)
        }

        #[must_use]
        pub fn matches_domain(&self, host: &str) -> bool {
            self.snapshot().matches_domain(host)
        }

        #[must_use]
        pub fn should_bypass_fake_ip(&self, host: &str) -> bool {
            self.snapshot().should_bypass_fake_ip(host)
        }
    }

    /// One inbound decrypted inner IPv4/IPv6 packet admitted from an authenticated
    /// Tailnet peer after anti-spoofing and `PacketFilter` checks.
    #[derive(Debug, Clone)]
    pub struct TailscaleInboundPacket {
        /// Authenticated peer identity (DNS name or hostname) stamped onto
        /// `Metadata.inbound_user` for `IN-USER` rule matching.
        pub peer_identity: SmolStr,
        /// Raw inner IPv4 or IPv6 packet bytes.
        pub packet: Bytes,
    }

    /// Bidirectional packet bridge between a running `TailscaleNode` and an
    /// attached inbound responder (`inbound: true` or `listeners: - type: tailscale`).
    pub struct TailscaleInboundBridge {
        /// Admitted inner packets arriving from Tailnet peers.
        pub rx: mpsc::Receiver<TailscaleInboundPacket>,
        /// Reply inner packets emitted by the responder's AnyIP netstack back to peers.
        pub tx: mpsc::Sender<Bytes>,
    }

    /// Summary view of a configured Tailscale node (`GET /tailscale`).
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct TailscaleNodeSummary {
        pub name: String,
        pub backend_state: String,
        pub tailnet_ips: Vec<IpAddr>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub magic_dns_suffix: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub home_derp: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub auth_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub exit_node: Option<String>,
        pub online_peers: usize,
        pub total_peers: usize,
    }

    /// Per-peer runtime state reported by `GET /tailscale/{name}`.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct TailscalePeerStatus {
        pub node_id: i64,
        pub hostname: String,
        pub dns_name: String,
        pub ips: Vec<IpAddr>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub online: Option<bool>,
        pub active_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub endpoint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub derp_region: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rtt_ms: Option<f64>,
        pub rx_bytes: u64,
        pub tx_bytes: u64,
        pub exit_node_option: bool,
        pub exit_node_active: bool,
        pub primary_routes: Vec<String>,
    }

    /// Full status view of one Tailscale node (`GET /tailscale/{name}`).
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct TailscaleNodeDetail {
        pub name: String,
        pub backend_state: String,
        pub control_url: String,
        pub hostname: String,
        pub tailnet_ips: Vec<IpAddr>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub magic_dns_suffix: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub key_expiry: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub auth_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub home_derp: Option<u16>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        pub derp_rtt_ms: BTreeMap<u16, f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub exit_node: Option<String>,
        pub accept_routes: bool,
        pub inbound_enabled: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub last_error: Option<String>,
        pub peers: Vec<TailscalePeerStatus>,
    }

    /// Response returned by `POST /tailscale/{name}/login` and `/logout`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct TailscaleLoginResponse {
        pub state: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub auth_url: Option<String>,
    }

    /// Request body for `PUT /tailscale/{name}/exit-node`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct TailscaleExitNodeRequest {
        pub exit_node: String,
    }

    /// Request body for `POST /tailscale/{name}/ping`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct TailscalePingRequest {
        pub target: String,
    }

    /// Response body for `POST /tailscale/{name}/ping`.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct TailscalePingResult {
        pub peer: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ip: Option<IpAddr>,
        pub path: String,
        pub endpoint: String,
        pub rtt_ms: f64,
    }

    /// Object-safe control, DNS, and inbound bridge interface implemented by
    /// `meow_proxy::tailscale::TailscaleNode`.
    #[async_trait]
    pub trait TailscaleControlHandle: std::any::Any + Send + Sync {
        fn name(&self) -> &str;
        fn identity_fingerprint(&self) -> [u8; 32];
        fn route_handle(&self) -> TailnetRouteHandle;
        fn summary(&self) -> TailscaleNodeSummary;
        fn detail(&self) -> TailscaleNodeDetail;
        #[must_use]
        fn is_on_demand(&self) -> bool {
            false
        }
        /// Returns `Some((mtu, udp))` when the `proxies:` entry itself declared
        /// `inbound: true` so the daemon and hot-reload manager can attach a
        /// responder listener without an explicit `listeners: - type: tailscale`.
        #[must_use]
        fn inline_inbound_config(&self) -> Option<(u16, bool)> {
            None
        }
        /// Claim or replace the inbound responder packet bridge for this node.
        fn attach_inbound(&self) -> Option<TailscaleInboundBridge>;
        /// Detach any active inbound responder packet bridge on hot-reload.
        fn detach_inbound(&self) {}
        /// Spawn background control-plane and dataplane tasks if not already
        /// running, without blocking on initial `MapResponse` delivery.
        async fn start_background(&self) -> Result<(), String> {
            Ok(())
        }
        /// Answer a DNS wire-format query via MagicDNS / Split-DNS (`ts` scheme
        /// and Quad100 `100.100.100.100`).
        async fn query_dns(&self, wire_query: &[u8]) -> Result<Vec<u8>, String>;
        /// Resolve a hostname to IP addresses via MagicDNS / Split-DNS.
        async fn resolve_host(&self, host: &str, ipv6: bool) -> Result<Vec<IpAddr>, String>;
        async fn login(&self) -> Result<TailscaleLoginResponse, String>;
        async fn logout(&self) -> Result<TailscaleLoginResponse, String>;
        async fn set_exit_node(&self, exit_node: &str) -> Result<TailscaleNodeSummary, String>;
        async fn ping(&self, target: &str) -> Result<TailscalePingResult, String>;
        async fn shutdown(&self);
    }

    /// Process- or engine-scoped registry of active Tailscale nodes, supporting
    /// generation-keyed hot-reload reuse and deterministic teardown on `PUT /configs`.
    #[derive(Default)]
    pub struct TailscaleRegistry {
        nodes: RwLock<HashMap<SmolStr, Arc<dyn TailscaleControlHandle>>>,
        route_handles: RwLock<HashMap<SmolStr, TailnetRouteHandle>>,
    }

    impl std::fmt::Debug for TailscaleRegistry {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            let names: Vec<SmolStr> = self.nodes.read().keys().cloned().collect();
            f.debug_struct("TailscaleRegistry")
                .field("nodes", &names)
                .finish()
        }
    }

    impl TailscaleRegistry {
        #[must_use]
        pub fn new() -> Arc<Self> {
            Arc::new(Self::default())
        }

        /// Obtain or pre-create the [`TailnetRouteHandle`] for `name` so rules
        /// parsed during config loading share the exact handle populated when the
        /// node starts or hot-reloads.
        #[must_use]
        pub fn route_handle_for(&self, name: &str) -> TailnetRouteHandle {
            if let Some(existing) = self.route_handles.read().get(name) {
                return existing.clone();
            }
            let mut guard = self.route_handles.write();
            guard.entry(SmolStr::new(name)).or_default().clone()
        }

        #[must_use]
        pub fn get(&self, name: &str) -> Option<Arc<dyn TailscaleControlHandle>> {
            self.nodes.read().get(name).cloned()
        }

        /// Look up an existing node only if its `identity_fingerprint` matches,
        /// allowing `PUT /configs` to reuse the live UDP socket and WireGuard
        /// sessions across reloads.
        #[must_use]
        pub fn get_matching(
            &self,
            name: &str,
            fingerprint: &[u8; 32],
        ) -> Option<Arc<dyn TailscaleControlHandle>> {
            self.nodes
                .read()
                .get(name)
                .filter(|n| &n.identity_fingerprint() == fingerprint)
                .cloned()
        }

        /// Return the first active node whose MagicDNS is enabled (used for
        /// Quad100 `100.100.100.100` / `fd7a:115c:a1e0::53` interception and
        /// FakeIP bypass checks).
        #[must_use]
        pub fn find_magic_dns_responder(
            &self,
            host: Option<&str>,
        ) -> Option<Arc<dyn TailscaleControlHandle>> {
            let guard = self.nodes.read();
            if let Some(h) = host {
                if let Some(matched) = guard
                    .values()
                    .find(|node| node.route_handle().should_bypass_fake_ip(h))
                {
                    return Some(Arc::clone(matched));
                }
            }
            guard
                .values()
                .find(|node| node.route_handle().snapshot().magic_dns)
                .cloned()
        }

        /// Return the names of all active nodes whose MagicDNS / Split-DNS domain
        /// table claims `host` (`should_bypass_fake_ip(host)`).
        #[must_use]
        pub fn matching_magic_dns_nodes(&self, host: &str) -> Vec<SmolStr> {
            self.nodes
                .read()
                .iter()
                .filter(|(_, node)| node.route_handle().should_bypass_fake_ip(host))
                .map(|(name, _)| name.clone())
                .collect()
        }

        #[must_use]
        pub fn should_bypass_fake_ip(&self, host: &str) -> bool {
            self.nodes
                .read()
                .values()
                .any(|node| node.route_handle().should_bypass_fake_ip(host))
        }

        #[must_use]
        pub fn list_summaries(&self) -> Vec<TailscaleNodeSummary> {
            let mut out: Vec<TailscaleNodeSummary> =
                self.nodes.read().values().map(|n| n.summary()).collect();
            out.sort_by(|a, b| a.name.cmp(&b.name));
            out
        }

        /// Register or replace a single node, returning any displaced handle so
        /// the caller can shut it down outside the lock.
        pub fn upsert(
            &self,
            node: Arc<dyn TailscaleControlHandle>,
        ) -> Option<Arc<dyn TailscaleControlHandle>> {
            let name = SmolStr::new(node.name());
            let handle = node.route_handle();
            self.route_handles.write().insert(name.clone(), handle);
            self.nodes.write().insert(name, node)
        }

        /// Atomically commit a new generation of Tailscale nodes (e.g. after
        /// `PUT /configs`), returning all retired or fingerprint-changed nodes
        /// whose tasks and sockets must be shut down.
        pub fn reconcile(
            &self,
            next_nodes: Vec<Arc<dyn TailscaleControlHandle>>,
        ) -> Vec<Arc<dyn TailscaleControlHandle>> {
            let mut next_map = HashMap::with_capacity(next_nodes.len());
            let mut next_routes = HashMap::with_capacity(next_nodes.len());
            for node in next_nodes {
                let key = SmolStr::new(node.name());
                next_routes.insert(key.clone(), node.route_handle());
                next_map.insert(key, node);
            }

            let prev_map = {
                let mut nodes_guard = self.nodes.write();
                let mut routes_guard = self.route_handles.write();
                *routes_guard = next_routes;
                std::mem::replace(&mut *nodes_guard, next_map.clone())
            };

            let mut retired = Vec::new();
            for (name, old_node) in prev_map {
                let reused = next_map
                    .get(&name)
                    .is_some_and(|new_node| Arc::ptr_eq(&old_node, new_node));
                if !reused {
                    retired.push(old_node);
                }
            }
            retired
        }
    }

    /// Process-wide default [`TailscaleRegistry`] used by daemon runtime commits.
    #[must_use]
    pub fn global_tailscale_registry() -> &'static Arc<TailscaleRegistry> {
        static GLOBAL: OnceLock<Arc<TailscaleRegistry>> = OnceLock::new();
        GLOBAL.get_or_init(TailscaleRegistry::new)
    }

    std::thread_local! {
        static SCOPED_TAILSCALE_REGISTRY: std::cell::RefCell<Option<Arc<TailscaleRegistry>>> =
            const { std::cell::RefCell::new(None) };
    }

    /// Return the active [`TailscaleRegistry`] for the current thread scope,
    /// falling back to [`global_tailscale_registry`] when no override is installed.
    #[must_use]
    pub fn active_tailscale_registry() -> Arc<TailscaleRegistry> {
        SCOPED_TAILSCALE_REGISTRY
            .with(|cell| cell.borrow().as_ref().map(Arc::clone))
            .unwrap_or_else(|| Arc::clone(global_tailscale_registry()))
    }

    /// Run `f` with `registry` installed as the thread-local [`active_tailscale_registry`],
    /// restoring the prior scope even on unwind.
    pub fn with_tailscale_registry_scope<R>(
        registry: &Arc<TailscaleRegistry>,
        f: impl FnOnce() -> R,
    ) -> R {
        struct Reset(Option<Arc<TailscaleRegistry>>);
        impl Drop for Reset {
            fn drop(&mut self) {
                let prev = self.0.take();
                SCOPED_TAILSCALE_REGISTRY.with(|cell| *cell.borrow_mut() = prev);
            }
        }
        let prev =
            SCOPED_TAILSCALE_REGISTRY.with(|cell| cell.borrow_mut().replace(Arc::clone(registry)));
        let _guard = Reset(prev);
        f()
    }

    type StagedTailscaleEntry = (
        Arc<dyn TailscaleControlHandle>,
        Option<Box<dyn FnOnce() + Send>>,
    );

    /// Candidate generation of Tailscale nodes produced during config building.
    ///
    /// Dropping an uncommitted [`StagedTailscaleNodes`] (for example on `meow -t`
    /// or a rejected `PUT /configs`) mutates zero global registry entries, leaves
    /// live reused nodes untouched, touches zero files on disk, and spawns zero tasks.
    #[derive(Default)]
    pub struct StagedTailscaleNodes {
        entries: Vec<StagedTailscaleEntry>,
    }

    impl std::fmt::Debug for StagedTailscaleNodes {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            let names: Vec<&str> = self.entries.iter().map(|(n, _)| n.name()).collect();
            f.debug_struct("StagedTailscaleNodes")
                .field("nodes", &names)
                .finish()
        }
    }

    impl StagedTailscaleNodes {
        pub fn push(
            &mut self,
            node: Arc<dyn TailscaleControlHandle>,
            on_commit: Option<Box<dyn FnOnce() + Send>>,
        ) {
            self.remove_by_name(node.name());
            self.entries.push((node, on_commit));
        }

        pub fn remove_by_name(&mut self, name: &str) {
            self.entries.retain(|(n, _)| n.name() != name);
        }

        #[must_use]
        pub fn is_empty(&self) -> bool {
            self.entries.is_empty()
        }

        #[must_use]
        pub fn len(&self) -> usize {
            self.entries.len()
        }

        pub fn iter_nodes(&self) -> impl Iterator<Item = &Arc<dyn TailscaleControlHandle>> {
            self.entries.iter().map(|(n, _)| n)
        }

        #[must_use]
        pub fn get(&self, name: &str) -> Option<&Arc<dyn TailscaleControlHandle>> {
            self.entries
                .iter()
                .find(|(n, _)| n.name() == name)
                .map(|(n, _)| n)
        }

        /// Apply any staged mutable-preference updates on reused nodes and commit
        /// the generation into `registry`, returning retired handles for shutdown.
        pub fn commit_into(
            self,
            registry: &TailscaleRegistry,
        ) -> Vec<Arc<dyn TailscaleControlHandle>> {
            let mut nodes = Vec::with_capacity(self.entries.len());
            for (node, on_commit) in self.entries {
                if let Some(apply) = on_commit {
                    apply();
                }
                nodes.push(node);
            }
            registry.reconcile(nodes)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn route_snapshot_matches_peers_without_capturing_unrelated_cgnat() {
            let mut exact = HashSet::new();
            exact.insert(SmolStr::new("nas.tailnet.example"));
            exact.insert(SmolStr::new("nas"));

            let snap = TailnetRouteSnapshot {
                ready: true,
                magic_dns: true,
                self_ips: vec!["100.64.0.1".parse().unwrap()],
                routed_nets: vec![
                    "100.64.0.2/32".parse().unwrap(),
                    "100.100.100.100/32".parse().unwrap(),
                    "fd7a:115c:a1e0::2/128".parse().unwrap(),
                    "fd7a:115c:a1e0::53/128".parse().unwrap(),
                    "192.168.50.0/24".parse().unwrap(),
                ],
                exact_domains: exact,
                domain_suffixes: vec![
                    SmolStr::new("tailnet.example"),
                    SmolStr::new("corp.example"),
                ],
            };

            assert!(snap.matches_ip("100.64.0.2".parse().unwrap()));
            assert!(snap.matches_ip("100.100.100.100".parse().unwrap()));
            assert!(snap.matches_ip("192.168.50.25".parse().unwrap()));
            assert!(!snap.matches_ip("100.64.99.99".parse().unwrap()));
            assert!(!snap.matches_ip("198.18.0.10".parse().unwrap()));

            assert!(snap.matches_domain("NAS.tailnet.example."));
            assert!(snap.matches_domain("db.tailnet.example"));
            assert!(snap.matches_domain("git.corp.example"));
            assert!(snap.matches_domain("nas"));
            assert!(!snap.matches_domain("notcorp.example"));
            assert!(!snap.matches_domain("100.64.0.2"));
            assert!(snap.should_bypass_fake_ip("db.tailnet.example"));
        }

        #[test]
        fn quad100_and_virtual_space_classifiers() {
            assert!(is_quad100(IpAddr::V4(QUAD100_V4)));
            assert!(is_quad100(IpAddr::V6(QUAD100_V6)));
            assert!(!is_quad100("100.64.0.2".parse().unwrap()));
            assert!(is_tailscale_virtual_ip("100.64.0.2".parse().unwrap()));
            assert!(is_tailscale_virtual_ip("100.127.255.254".parse().unwrap()));
            assert!(!is_tailscale_virtual_ip("100.128.0.1".parse().unwrap()));
            assert!(is_tailscale_virtual_ip(
                "fd7a:115c:a1e0::1".parse().unwrap()
            ));
        }
    }
}

#[cfg(feature = "tailscale")]
pub use enabled::*;
