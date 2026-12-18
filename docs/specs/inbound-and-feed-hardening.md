# Spec: Inbound Loopback Guard, Unified Socket LAN ACL, and Remote Feed Hardening

Status: Draft (architect 2026-12-17)
Owner: pm / security
Depends on: [`docs/specs/inbound-auth-acl.md`](inbound-auth-acl.md), [`docs/specs/listeners-unified.md`](listeners-unified.md), [`docs/specs/proxy-providers.md`](proxy-providers.md), [`docs/specs/api-config-reload.md`](api-config-reload.md)
See also: [ADR-0002](../adr/0002-upstream-divergence-policy.md), [ADR-0008](../adr/0008-m2-allocator-audit.md), [ADR-0011](../adr/0011-m2-footprint-targets.md)
Upstream reference: `adapter/outbound/direct.go`, `listener/inbound/*.go` (`ipfilter`), `config/config.go`, `dns/server.go`

## Motivation

`meow-rs` frequently runs simultaneously as a LAN/OpenWrt gateway (`allow-lan: true`, `tproxy`, `dns.listen: 0.0.0.0:1053`), a multi-protocol server inbound (`shadowsocks`, `anytls`, `vless`, `wireguard`), and a consumer of third-party remote feeds (`subscriptions:` and `type: http` `proxy-providers:`). Four defense-in-depth gaps currently exist at the boundary between network ingress, remote configuration feeds, and host-local services:

1. **Host-loopback & link-local pivot via `DirectAdapter` (F1)**: When an external peer connects to any non-loopback proxy inbound (e.g. `mixed-port` with `allow-lan: true`, `shadowsocks`, `vless`, `anytls`, `wireguard`, or a LAN browser triggering FakeIP/DNS rebinding through `tproxy` or gateway `tun`) and routes to `DIRECT`, `DirectAdapter` dials `127.0.0.0/8`, `::1`, `0.0.0.0`, `::`, `169.254.0.0/16`, and `fe80::/10` from the `meow` process itself. From the kernel's perspective the connection originates from `127.0.0.1`, bypassing loopback-bound management boundaries such as `external-controller: 127.0.0.1:9090` (unauthenticated when `secret` is empty and `Host`/`Origin` is an IP literal or omitted), router admin daemons (OpenWrt `uhttpd`/LuCI on `127.0.0.1:80`), local `dnsmasq`, or cloud instance metadata (`169.254.169.254`).
2. **Incomplete `LanAcl` enforcement across socket inbounds (F2)**: `lan-allowed-ips` and `lan-disallowed-ips` are parsed into `Config::listeners.lan_acl` (`meow_common::LanAcl`), but only `MixedListener` (`mixed`/`http`/`socks5`) consults it. `ShadowsocksListener` (TCP and UDP), `AnytlsListener`, `VlessListener`, `WireGuardListener` (outer UDP endpoint IP), and standalone `DnsServer` (`dns.listen` UDP and TCP) accept packets from disallowed source IPs. In addition, `lan_acl` is frozen at startup instead of updating live on `PUT /configs`.
3. **Asymmetric external SIP003 plugin policy and OpenWrt template defaults (F3 / F5)**: `subscriptions:` unconditionally strips external SIP003 `plugin:` executables from remote YAML (`crates/meow-config/src/subscription.rs`), whereas `proxy-providers:` currently honors `allow-external-plugin: true` even on `type: http` remote feeds (and under `strict: true`, a single external-plugin node in an `http` feed fails the whole batch rather than dropping only that node). Separately, `openwrt/meow/files/config.yaml` ships `external-controller: 0.0.0.0:9090` with `secret: ""` and omits a default RFC 8375 / local-domain `dns.fake-ip-filter`, exposing manual `/usr/bin/meow -f /etc/meow/config.yaml` invocations on all interfaces without authentication.
4. **No local-priority rule slot ahead of `subscriptions:` rules (F4)**: `apply_subscription` unconditionally prepends remote `fetched.rules` at index `0` of `raw.rules`. While prepending prevents a local fallback `MATCH,DIRECT` from shadowing remote rules, it gives remote subscription publishers first-match priority over every local rule — allowing a remote feed to hijack LAN subnets (`192.168.0.0/16`, `10.0.0.0/8`) or internal domains (`+.home.arpa`, `+.lan`) through a remote proxy node before local `DIRECT`/`REJECT` guard rules are evaluated.

This specification closes all four gaps while preserving zero-friction defaults for desktop and OpenWrt users, normal LAN NAS/printer access, standard `MATCH`-terminated subscriptions, and full mihomo configuration compatibility.

## Scope

In scope:

1. **Inbound Loopback / Link-Local Guard (`allow-inbound-loopback`, F1)**:
   - Default-deny in `DirectAdapter` (`DIRECT`, `COMPATIBLE`, and user/provider `type: direct` leaves) for resolved destination IPs in loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`), and unspecified (`0.0.0.0`, `::`) ranges (including IPv4-mapped IPv6 equivalents via `IpAddr::to_canonical()`) whenever the inbound flow originates from a non-loopback client.
   - Automatic exemption for engine-internal dials (`Metadata::is_internal()` and `ConnType::Inner`), programmatic dials (`src_ip == None`), and host-local socket proxy clients (`src_ip` is loopback on non-`WireGuard` socket inbounds).
   - Non-blocking preservation of RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and IPv6 ULA (`fc00::/7`) destinations so LAN NAS, printers, and inter-VLAN routing continue working untouched.
   - Top-level `allow-inbound-loopback: bool` config key (default `false`), hot-updatable via `PUT /configs` and `PATCH /configs`, and reported by `GET /configs`.
2. **Unified `LanAcl` across all socket listeners and `DnsServer` (F2)**:
   - Shared `LanAclSlot` (`Arc<parking_lot::RwLock<Arc<LanAcl>>>`) wired into `MixedListener`, `ShadowsocksListener` (TCP accept and pre-decrypt UDP socket wrapper), `AnytlsListener`, `VlessListener` (prior to connection-slot acquisition and REALITY `dial-first` cover probes), `WireGuardListener` (outer peer endpoint IP prior to Noise handshake/classify/roaming), and `DnsServer` (UDP `recvmsg`/`recv_from` and TCP accept).
   - Atomic hot-swap of `LanAclSlot` inside `PUT /configs`'s synchronous commit section (including preservation across `dns.listen` socket rebinds).
3. **Remote `proxy-provider` plugin convergence and OpenWrt template hardening (F3 / F5)**:
   - Disallow external SIP003 plugins unconditionally on `type: http` `proxy-providers`: pre-filter external-plugin nodes with a warning during `parse_proxy_maps` (matching `subscription.rs`), and warn-ignore `allow-external-plugin: true` when declared on `type: http` (keeping `allow-external-plugin: true` functional for operator-local `type: file` and `type: inline` providers when `--no-external-plugins` is not set).
   - Harden `openwrt/meow/files/config.yaml` to `external-controller: 127.0.0.1:9090` and populate a default `dns.fake-ip-filter` covering RFC 6761 / RFC 8375 local domains (`localhost`, `+.localhost`, `+.local`, `+.lan`, `+.home.arpa`).
4. **Local-priority rule ordering for `subscriptions:` (`prepend-rules`, F4)**:
   - Per-subscription `prepend-rules: bool` option on `subscriptions[]` (default `true` for 100% backward compatibility) and `POST /api/subscriptions` / `GET /api/subscriptions`.
   - Smart pre-`MATCH` anchor when `prepend-rules: false`: remote rules insert immediately after local non-`MATCH` guard rules and immediately before any local fallback `MATCH,` rule (or at the end of `rules:` when no local `MATCH,` exists), preserving `#640` / `#1062` multiset `applied-rules` tracking and single-array `/rules` API indexing.

Out of scope:

- Blocking RFC 1918 / ULA destinations in `DirectAdapter` by default (breaks standard LAN split-tunneling and side-router setups; operators wanting LAN isolation use `IP-CIDR,<subnet>,REJECT,no-resolve` local guard rules with `prepend-rules: false` or `sub-rules:` per listener).
- Applying `LanAcl` to transparent L3/netfilter captures (`TProxyListener` and `TunListener`), which remain governed by OS routing tables and `nftables`/`pf` rulesets (`gateway.sh`).
- Per-listener `lan-allowed-ips` overrides (`lan-*` keys remain top-level engine policy, matching upstream mihomo).

## User-facing config

```yaml
# Top-level inbound->DIRECT loopback/link-local guard (default: false).
# When false, non-loopback inbound clients cannot dial 127.0.0.0/8, ::1,
# 169.254.0.0/16, fe80::/10, 0.0.0.0, or :: through DIRECT / COMPATIBLE /
# type: direct adapters. Local apps connecting from 127.0.0.1 / ::1 and
# internal health/provider fetches remain unaffected.
allow-inbound-loopback: false

# Top-level CIDR admission control for all socket inbounds (mixed, http,
# socks5, shadowsocks TCP/UDP, anytls, vless, wireguard outer endpoint)
# and standalone dns.listen (UDP/TCP). Hot-applied on PUT /configs.
# Note: when setting an explicit lan-allowed-ips allowlist, include
# 127.0.0.0/8 and ::1/128 if local processes also use those listeners.
lan-allowed-ips:
  - 127.0.0.0/8
  - ::1/128
  - 192.168.0.0/16
  - 10.0.0.0/8
lan-disallowed-ips:
  - 192.168.99.0/24

proxy-providers:
  remote-feed:
    type: http
    url: <remote-provider-feed-url>
    path: ./providers/nodes.yaml
    interval: 3600
    # Ignored with a Class-B warning on `type: http`: remote HTTP feeds
    # never spawn local SIP003 executables; nodes requesting external
    # plugins are warn-dropped individually while built-in plugins
    # (`obfs`, `v2ray-plugin`, `shadow-tls`, `restls`, `kcptun`, `gost-plugin`)
    # remain available.

subscriptions:
  - name: primary
    url: <remote-subscription-feed-url>
    interval: 86400
    # When false, local non-MATCH rules in `rules:` stay ahead of this
    # subscription's rules, while any local trailing `MATCH,DIRECT` stays
    # behind the subscription's own rules/MATCH. Default: true.
    prepend-rules: false

rules:
  # Local high-priority LAN & router protection rules (evaluated BEFORE
  # remote subscription rules when `prepend-rules: false`):
  - DOMAIN-SUFFIX,home.arpa,DIRECT
  - DOMAIN-SUFFIX,lan,DIRECT
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve
  # Fallback when no subscription is active or subscription omits MATCH:
  - MATCH,DIRECT
```

Field reference:

| Field | Location | Type | Default | Live Reload | Meaning |
|-------|----------|------|---------|-------------|---------|
| `allow-inbound-loopback` | Top-level | `bool` | `false` | `PUT /configs`, `PATCH /configs` | Allow non-loopback inbound flows to dial host loopback, link-local, or unspecified addresses via `DirectAdapter`. |
| `lan-allowed-ips` | Top-level | `[]string` (CIDR) | `["0.0.0.0/0", "::/0"]` | `PUT /configs` | Source CIDRs admitted by socket listeners and `dns.listen`. |
| `lan-disallowed-ips` | Top-level | `[]string` (CIDR) | `[]` | `PUT /configs` | Source CIDRs denied by socket listeners and `dns.listen` (wins over `lan-allowed-ips`). |
| `allow-external-plugin` | `proxy-providers.<name>` | `bool` | `false` | `PUT /configs` | Permitted only on local `type: file` / `type: inline` providers; warn-ignored and forced `false` on `type: http`. |
| `prepend-rules` | `subscriptions[]` | `bool` | `true` | `PUT /configs`, `POST /api/subscriptions` | `true`: prepend subscription rules at index `0`; `false`: insert subscription rules after local non-`MATCH` rules and before the first local `MATCH` rule. |

**Divergences from upstream** (classified per [ADR-0002](../adr/0002-upstream-divergence-policy.md)):

| # | Case | Class | Rationale |
|---|------|:-----:|-----------|
| 1 | Non-loopback inbound client dials `127.0.0.0/8`, `::1`, `169.254.0.0/16`, `fe80::/10`, `0.0.0.0`, or `::` via `DIRECT` — upstream mihomo dials host loopback unconditionally | B | Deliberate security hardening (`allow-inbound-loopback: false` by default). Prevents unauthenticated `external-controller` / router WebUI / cloud-IMDS SSRF pivoting from LAN or remote proxy clients while exempting `127.0.0.1`/`::1` local proxy clients and internal engine probes. Operators needing remote-to-loopback tunneling can set `allow-inbound-loopback: true`. |
| 2 | `lan-allowed-ips` / `lan-disallowed-ips` enforced on `dns.listen` (UDP/TCP) and `wireguard` outer endpoints in addition to proxy listeners, and hot-applied on `PUT /configs` | — | Matches upstream `listener.IsRemoteAddrDisAllowed` intent across server sockets and removes the startup-only staleness window on config reload. |
| 3 | `proxy-providers.<name>.allow-external-plugin: true` on `type: http` — previously honored | B | Warn-once at provider construction and force `false`; individual external-SIP003 nodes in `type: http` payloads are warn-skipped pre-parse (aligning `http` providers with `subscriptions:`). Remote third-party HTTP feeds must never select arbitrary local binaries for `Command::new`. |
| 4 | `subscriptions[].prepend-rules` (`bool`, default `true`) | — | `subscriptions:` itself is a `meow-rs` extension (mihomo uses `proxy-providers` + `rule-providers`). Default `true` preserves existing behavior; `false` provides deterministic local-guard-first rule composition. |

## Internal design

### 1. Inbound Loopback & Link-Local Guard in `DirectAdapter` (F1)

#### 1.1 Policy ownership & zero-footprint invariants

To avoid process-global mutable test races while keeping `Metadata` at **0 B delta** ([ADR-0011](../adr/0011-m2-footprint-targets.md)) and zero per-dial heap allocations ([ADR-0008](../adr/0008-m2-allocator-audit.md)):

- `TunnelInner` owns `allow_inbound_loopback: Arc<AtomicBool>` (initialized to `AtomicBool::new(false)`).
- `Tunnel` exposes `pub fn allow_inbound_loopback_cell(&self) -> Arc<AtomicBool>` and `pub fn set_allow_inbound_loopback(&self, allow: bool)` (`Ordering::Relaxed`).
- `DirectAdapter` adds `allow_inbound_loopback: Option<Arc<AtomicBool>>` (default `None`, which evaluates as **`false` — fail-closed by default** even for standalone `DirectAdapter::new()` callers) plus builder `pub fn with_allow_inbound_loopback(mut self, cell: Arc<AtomicBool>) -> Self`.
- Every `DirectAdapter` constructed for a `Config` or runtime rebuild (`build_proxy_layer` built-ins `DIRECT` and `COMPATIBLE`, `parse_static_proxy` / `parse_proxy_provider_node` for `type: direct`, and `Tunnel::new_with_slot`'s initial fallback `DirectAdapter`) shares one `DirectPolicyCell` (`Arc<AtomicBool>`) per `Tunnel` — wired identically to `provider_dns_cell` (`Config::direct_loopback_cell: Arc<AtomicBool>` bound onto `Tunnel`).
- Updating `allow-inbound-loopback` on `PUT /configs` or `PATCH /configs` writes the `AtomicBool` inside the `CONFIG_MUTATION` synchronous commit section and updates `raw_config.allow_inbound_loopback`, taking effect immediately on all live `DirectAdapter` instances without rebuilding the route table. `GET /configs` reports `"allow-inbound-loopback": state.tunnel.allow_inbound_loopback()`.

#### 1.2 Source exemption predicate (`requires_inbound_local_guard`)

`Metadata` already carries `conn_type: ConnType`, `internal: bool`, and `src_ip: Option<IpAddr>`. No new fields are added to `Metadata`.

```rust
// crates/meow-proxy/src/direct.rs

#[inline]
fn is_host_local_target(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_link_local() || v4.is_unspecified(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.is_unicast_link_local() || v6.is_unspecified()
        }
    }
}

#[inline]
fn requires_inbound_local_guard(metadata: &Metadata, allow_inbound_loopback: bool) -> bool {
    if allow_inbound_loopback
        || metadata.is_internal()
        || metadata.conn_type == meow_common::ConnType::Inner
    {
        return false;
    }
    // WireGuard inbound `metadata.src_ip` is the peer's inner tunnel address
    // (`actor.rs`), NOT a host OS socket address. Even if an operator
    // misconfigured `allowed-ips: [127.0.0.1/32]`, a WireGuard peer is a
    // remote network peer and is never exempt as host loopback.
    if metadata.conn_type == meow_common::ConnType::WireGuard {
        return true;
    }
    match metadata.src_ip {
        // Programmatic / internal callers that omit `src_ip` are host-internal.
        None => false,
        // Host-local proxy clients connecting over OS loopback (`127.0.0.0/8`,
        // `::1`, `::ffff:127.0.0.1`) already execute on the local host and
        // legitimately reach localhost dev servers through the local proxy.
        Some(src) => !src.to_canonical().is_loopback(),
    }
}
```

Key subtle properties of this predicate:

- **DNS Rebinding & FakeIP Rebinding immunity**: Because enforcement lives inside `DirectAdapter` **after** `resolve_targets` (covering `dns.direct-nameserver`, `metadata.dst_ip`, bracketed literals, internal `Resolver` / `hosts:`, and `tokio::net::lookup_host` fallback including hex/octal IPv4 spellings folded by libc), a domain such as `rebind.example.test` resolving to `127.0.0.1`, `::1`, `0.0.0.0`, or `169.254.169.254` is caught right before `connect_tcp_ordered` / UDP send even when `metadata.dst_ip` was `None` or a FakeIP (`198.18.x.x`) during rule matching.
- **Unspecified address (`0.0.0.0` / `::`) closure**: On Linux and macOS, `connect(0.0.0.0:9090)` and `connect([::]:9090)` route to the host's own loopback listener on port `9090`. Including `is_unspecified()` closes the `0.0.0.0` / `::` alias bypass.
- **IPv4-mapped IPv6 closure**: `ip.to_canonical()` folds `::ffff:127.0.0.1`, `::ffff:169.254.169.254`, and `::ffff:0.0.0.0` to `IpAddr::V4` before classification.
- **Desktop & Linux gateway `TUN` compatibility**: Local host applications connecting to `127.0.0.1` traverse the kernel `lo`/`lo0` interface directly (`local` table priority 0 on Linux; skipped `/8` + `lo0` on macOS; loopback bypass on Windows) and never enter `TunListener`. Conversely, forwarded LAN client flows entering a Linux `tun.auto-route: true` gateway carry the LAN client's non-loopback `src_ip` (e.g. `192.168.1.50`), so `requires_inbound_local_guard` returns `true` and blocks FakeIP DNS-rebinding attacks from LAN clients against the router's `127.0.0.1` services.
- **UDP unpinned `DirectPacketConn` closure**:
  - In `DirectAdapter::dial_tcp`: when `guard` is `true`, filter resolved `targets` via `!is_host_local_target(addr.ip())`. If all candidates are filtered out, fail fast with `MeowError::Proxy("direct dial to loopback/link-local target <dst> blocked for non-loopback inbound client <src> (set allow-inbound-loopback: true to permit)")` (`io::ErrorKind::PermissionDenied` on UDP).
  - In `DirectAdapter::dial_udp`: enforce the same check on resolved/pinned targets AND store `block_local_targets: bool` on `DirectPacketConn::Single` and `DirectPacketConn::MultiCandidate`. On unpinned `DirectPacketConn::Single { bound: None, block_local_targets: true, .. }`, check `is_host_local_target(target.ip())` inside `write_packet` and `poll_write_packet` before `send_to`, returning `io::Error::new(io::ErrorKind::PermissionDenied, "direct UDP send to loopback/link-local target blocked for non-loopback inbound client")` so a reused FullCone UDP session (SOCKS5 UDP ASSOCIATE, SS UDP, XUDP, UoT) can never pivot to `127.0.0.1:1053` or `127.0.0.1:53` on subsequent datagrams.

### 2. Unified `LanAcl` Across All Socket Listeners and `DnsServer` (F2)

#### 2.1 Live-reloadable `LanAclSlot`

In `crates/meow-common/src/acl.rs`, define:

```rust
pub type LanAclSlot = std::sync::Arc<parking_lot::RwLock<std::sync::Arc<LanAcl>>>;

pub fn new_lan_acl_slot(acl: std::sync::Arc<LanAcl>) -> LanAclSlot {
    std::sync::Arc::new(parking_lot::RwLock::new(acl))
}
```

- `ListenerConfig` holds `pub lan_acl: Arc<LanAcl>` and `pub lan_acl_slot: meow_common::LanAclSlot` (initialized from `Arc::clone(&lan_acl)`).
- `AppState` in `meow-api` stores `pub lan_acl_slot: meow_common::LanAclSlot` (passed from `main.rs`; defaulted to `new_lan_acl_slot(Arc::new(LanAcl::allow_all()))` in test harnesses).
- Inside `PUT /configs` (`put_configs` -> `swap_config_and_reconcile_tun`): `resolve_lan_acl(&raw_config)` is already validated unconditionally ahead of commit (`config_reload.rs:1204`). Pass the resolved `Arc<LanAcl>` in `PendingPublish` and write `*state.lan_acl_slot.write() = new_lan_acl;` inside the synchronous commit section. Even under `?force=true`'s verbatim fallback, `resolve_lan_acl` already succeeded before the rebuild attempt, so `lan_acl_slot` updates consistently with the committed document.
- Existing builder `.with_lan_acl(acl: Arc<LanAcl>)` on `MixedListener` is preserved for backward compatibility with unit/integration tests (wrapping `new_lan_acl_slot(acl)` internally), alongside `.with_lan_acl_slot(slot: LanAclSlot)` across all socket listeners and `DnsServer`.

#### 2.2 Per-listener pre-handshake enforcement points

Every denied packet or stream is dropped silently (`trace!` only, never `warn!`/`info!` to prevent log-flood DoS) **before** allocating tasks, consuming `max-connections` / handshake permits (or releasing immediately prior to spawn), performing cryptographic handshakes, or dialing cover targets:

| Component | Transport | Exact Enforcement Point | Pre-empted Work |
|-----------|-----------|-------------------------|-----------------|
| `MixedListener` | TCP + SOCKS5 UDP | `mixed.rs` right after `listener.accept()` (existing; upgraded to `LanAclSlot`). SOCKS5 UDP (`socks5_udp.rs:188`) already pins `client.ip() == control_src_addr.ip()`. | `tokio::spawn`, auth, protocol sniff |
| `ShadowsocksListener` | TCP | `shadowsocks.rs::accept_loop`: check `peer.ip()` before `SsFastServerStream::new` / `tokio::spawn` (for `Upstream`, inside `accept_loop` right after `accept_map` returns `(ss, peer)` before `tokio::spawn` and `SsHandshake::handshake()`). Drop stream + permit on deny. | `tokio::spawn`, AEAD/2022 header decrypt |
| `ShadowsocksListener` | UDP | Wrap `shadowsocks::net::UdpSocket` in `AclUdpSocket { inner, lan_acl: Option<LanAclSlot> }` implementing `DatagramReceive` + `DatagramSend` (looping in `poll_recv_from` when `!acl.read().allows(peer.ip())`). Pass `ProxySocket<AclUdpSocket>` to `run_udp_relay`. | Outer AEAD / AEAD-2022 cipher decrypt, replay window, session & flow tables |
| `AnytlsListener` | TCP (incl. UoT) | `anytls.rs::run_on` right after `listener.accept().await` returns `(stream, peer)`. | `conn_slots` permit, `tcp_posture::apply`, BoringSSL TLS handshake, `tokio::spawn` |
| `VlessListener` | TCP (incl. XUDP) | `vless.rs::run_on` right after `listener.accept().await` returns `(stream, peer)`. | `conn_slots` & `reality.handshake_slots` permits, REALITY v2 `dial-first` cover probe, TLS/REALITY handshake, `conns.spawn` |
| `WireGuardListener` | UDP | `wireguard/actor.rs`: check `lan_acl` against outer `src.ip()` at the top of `demux_one` AND right after `socket.recv_from` in `drain_wire_with`. | `classify_datagram`, Blake2s `mac1`/cookie check, X25519 Noise DH, peer endpoint roaming |
| `DnsServer` | UDP | `meow-dns/src/server.rs::run_udp`: on Linux (`udp_reply::recv`), add `Reply::peer_ip(&self) -> Option<IpAddr>` reading `AF_INET` / `AF_INET6` from `sockaddr_storage` and drop when `!acl.read().allows(ip)`; on non-Linux (`socket.recv_from`), check `peer.ip()`. | `parse_query_meta`, DNS cache lookup, `inflight` semaphore, `tokio::spawn`, FakeIP allocation |
| `DnsServer` | TCP | `meow-dns/src/server.rs::run_tcp_listener` right after `tcp.accept().await` returns `(stream, peer)`. | `tcp_posture`, `clients.spawn`, `inflight` semaphore |

When `plan_dns_listen` in `meow-api` rebinds `DnsServer` on a `dns.listen` address change, it attaches `Arc::clone(&lan_acl_slot)` to the new `DnsServer` before calling `.bind().await`, ensuring rebinds never drop the active ACL.

### 3. Converging `proxy-providers` External Plugin Policy & OpenWrt Defaults (F3 / F5)

#### 3.1 `proxy-providers` (`type: http` vs `type: file` / `type: inline`)

1. **Construction gate (`ProxyProvider::new_with_client_fingerprint` in `crates/meow-config/src/proxy_provider.rs`)**:
   - Determine `is_remote_http = matches!(vehicle, Vehicle::Http { .. })`.
   - If `is_remote_http`:
     - If `raw.allow_external_plugin == Some(true)`, emit a Class-B warning:
       `warn!(provider = %name, "proxy-provider '{name}': allow-external-plugin is ignored on remote 'http' providers; external SIP003 executables are permitted only on local 'file' or 'inline' providers");`
     - Force `self.allow_external_plugin = false`.
   - If `Vehicle::File` or `Vehicle::Inline`: retain `raw.allow_external_plugin.unwrap_or(false)` (still gated by process-wide `meow_config::external_plugins_allowed()`, which `--no-external-plugins` sets to `false` on OpenWrt, and still rejected via `PUT /configs` by `reject_api_external_plugins`).
2. **Pre-parse node filter on `Vehicle::Http` (`ProxyProvider::parse_proxy_maps`)**:
   - On `Vehicle::Http`, before applying `override:` or calling `parse_node` (and before `strict` evaluation can abort the batch), check `crate::proxy_parser::node_selects_external_plugin(&node_map)` — the exact check `subscription.rs:399` uses (`plugin:` names a non-built-in SIP003 binary). Also re-check after `apply_override` in case a local `override:` block injected an external `plugin:` onto an `http` provider.
   - When true, log `warn!(provider = %self.name, "proxy-provider '{}' [{}]: dropping ss node '{}' with external SIP003 plugin '{}' — remote HTTP providers cannot run local executables", self.name, idx, name, plugin)` and `continue` (skipping only that node, never failing the remaining nodes in the HTTP feed even when the daemon runs with `strict: true`, and never binding an external-plugin spawn path).
   - Built-in in-process plugins (`obfs`, `simple-obfs`, `v2ray-plugin`, `gost-plugin`, `shadow-tls`, `restls`, `kcptun`) return `false` from `node_selects_external_plugin` and continue working normally (or bind a dead build-gap placeholder when their Cargo feature is compiled out).

#### 3.2 OpenWrt default template (`openwrt/meow/files/config.yaml`)

1. Change line 18 from `external-controller: 0.0.0.0:9090` to `external-controller: 127.0.0.1:9090`, and update the preceding comment to match `openwrt/meow/files/meow.init`: `meow.init` passes `--ext-ctl 127.0.0.1:<panel_port>` when `meow.main.secret` is empty and `--ext-ctl 0.0.0.0:<panel_port> --secret-file ...` only when a UCI secret is configured. Binding `127.0.0.1:9090` in `/etc/meow/config.yaml` ensures manual invocations (`/usr/bin/meow -f /etc/meow/config.yaml`) are safe by default.
2. Under `dns:` (`enhanced-mode: fake-ip`), add a default `fake-ip-filter` list so local LAN/mDNS/router hostnames resolve to their real LAN addresses (or NXDOMAIN) instead of receiving synthetic `198.18.x.x` FakeIPs:
   ```yaml
   fake-ip-filter:
     - "localhost"
     - "+.localhost"
     - "+.local"
     - "+.lan"
     - "+.home.arpa"
   ```

### 4. Local-Priority Rule Ordering for `subscriptions:` (`prepend-rules`, F4)

#### 4.1 Schema & API surface

1. `RawSubscription` (`crates/meow-config/src/raw.rs`):
   ```rust
   /// When `true` (the default), `apply_subscription` prepends remote rules
   /// at index 0. When `false`, remote rules are inserted after local
   /// non-`MATCH` guard rules and before the first local `MATCH` rule.
   #[serde(default, skip_serializing_if = "Option::is_none")]
   pub prepend_rules: Option<bool>,
   ```
2. REST API (`crates/meow-api/src/routes/subscriptions.rs`):
   - `AddSubscriptionRequest` (`POST /api/subscriptions`) accepts:
     ```rust
     #[serde(default, rename = "prepend-rules", alias = "prepend_rules")]
     prepend_rules: Option<bool>,
     ```
   - `SubscriptionInfo` (`GET /api/subscriptions`) serializes:
     ```rust
     #[serde(rename = "prepend-rules")]
     prepend_rules: bool, // s.prepend_rules.unwrap_or(true)
     ```
   - `PUT /configs` (`config_reload.rs:1422-1441`) already preserves every field on the candidate's `RawSubscription` while copying `applied_proxies` / `applied_groups` / `applied_rules` from the matching `(name, url)` live entry, so toggling `prepend-rules` in `config.yaml` + `PUT /configs` works automatically.

#### 4.2 Smart pre-`MATCH` insertion algorithm in `apply_subscription`

Keeping `raw.rules` as the **single** rule array preserves 1-to-1 indexing across `GET /rules`, `POST /rules`, `PUT /rules`, `POST /rules/append`, `DELETE /rules/{index}`, `POST /rules/reorder`, `PATCH /rules/disable`, `reconcile_contribution_claims` (`#640`), and `subscription_lenient_rule_indices` (`#1062` — which already uses position-independent multiset counting).

In `crates/meow-config/src/subscription.rs::apply_subscription`:

1. Extract `let prev_rules = std::mem::take(&mut sub.applied_rules);` and `let prepend_rules = sub.prepend_rules.unwrap_or(true);`.
2. Build `kept = subtract_rules(raw.rules.take().unwrap_or_default(), &prev_rules);` (unchanged).
3. Record `sub.applied_rules = fetched.rules.clone();`.
4. Determine insertion index into `kept`:
   - **If `prepend_rules == true` (default)**: insert at `0` (`kept.splice(0..0, fetched.rules)`), identical to existing behavior.
   - **If `prepend_rules == false`**:
     Compute `insert_at = local_guard_prefix_end(&kept, sibling_claimed_counts)` where:
     - `sibling_claimed_counts: HashMap<&str, usize>` sums `applied_rules` across all *other* subscriptions (`s.name != sub_name`).
     - Walk `kept` left-to-right (`idx = 0..kept.len()`):
       - Ignore blank lines and `#` comment lines (they stay attached to the local prefix ahead of `insert_at`).
       - If `line` has a remaining count `> 0` in `sibling_claimed_counts`, stop and return `idx` (never push a newly refreshed subscription behind a sibling subscription's rules/terminal `MATCH`).
       - If `is_top_level_match_rule(line)` (trimmed line starts with `MATCH,` or `MATCH` as the rule type, ASCII case-insensitive), stop and return `idx`.
     - If the loop finishes without hitting either condition, return `kept.len()`.
     - Execute `kept.splice(insert_at..insert_at, fetched.rules);` and store `raw.rules = Some(kept);`.

Lifecycle invariants of this algorithm:

1. **Local LAN/router guards + local `MATCH,DIRECT` fallback**:
   - Local `rules`: `[DOMAIN-SUFFIX,home.arpa,DIRECT, IP-CIDR,192.168.0.0/16,DIRECT,no-resolve, MATCH,DIRECT]`.
   - Subscription (`prepend-rules: false`) fetches `[DOMAIN-SUFFIX,example.test,Proxy, MATCH,Proxy]`.
   - `insert_at = 2` (right before `MATCH,DIRECT`).
   - Merged `rules`: `[DOMAIN-SUFFIX,home.arpa,DIRECT, IP-CIDR,192.168.0.0/16,DIRECT,no-resolve, DOMAIN-SUFFIX,example.test,Proxy, MATCH,Proxy, MATCH,DIRECT]`.
   - Result: LAN guards always match first; normal internet traffic uses the subscription's rules and `MATCH,Proxy`; `MATCH,DIRECT` stays at the bottom as a safety net.
2. **Local LAN guards without a local `MATCH` rule**:
   - Local `rules`: `[IP-CIDR,192.168.0.0/16,DIRECT,no-resolve]`.
   - `insert_at = 1` (`kept.len()`).
   - Merged `rules`: `[IP-CIDR,192.168.0.0/16,DIRECT,no-resolve, DOMAIN-SUFFIX,example.test,Proxy, MATCH,Proxy]`.
3. **Refresh idempotence & clean deletion**:
   - On refresh, `subtract_rules` removes the previous `applied_rules`, restoring `kept` to `[local guards..., MATCH,DIRECT]`, and re-splices the updated `fetched.rules` at `insert_at`.
   - On `DELETE /api/subscriptions/{name}`, `remove_subscription_contribution` subtracts `applied_rules`, restoring `[local guards..., MATCH,DIRECT]` verbatim.
4. **Multiple subscriptions**:
   - Local prefix (`0..insert_at`) stays strictly ahead of all `prepend-rules: false` subscriptions, and sibling subscriptions never bury a refreshed subscription behind another subscription's `MATCH` rule.

### 5. Footprint & Performance Verification (ADR-0006 / -0007 / -0008 / -0011)

- **`Metadata` (`crates/meow-common/src/metadata.rs`)**: adds `#[serde(skip)] pub local_origin: bool` inside existing padding (`0 B` delta; remains 224 B).
- **`ConnectionInfo` / `UdpSession` / `CacheEntry` / `ReverseEntry`**: untouched (`0 B` delta).
- **Relay hot path (`relay.rs`, `tcp.rs`)**: zero changes, zero per-relay-setup allocations (HP-1/HP-2/HP-3 unchanged).
- **`DirectAdapter` & `LanAcl` hot paths**:
  - `DirectAdapter` guard performs one `AtomicBool::load(Ordering::Relaxed)` plus stack-only `IpAddr::to_canonical()` bit checks (`0` heap allocations).
  - `LanAclSlot` check performs one uncontended `parking_lot::RwLock::read()` + slice CIDR prefix scan (`0` heap allocations) once per accepted socket / outer UDP packet.

## Acceptance criteria

1. **F1 — Non-loopback TCP blocked from host loopback/link-local/unspecified**: With default config (`allow-inbound-loopback` omitted / `false`), a flow with `src_ip = Some(192.0.2.10)` (or `ConnType::WireGuard` even with `src_ip = Some(127.0.0.1)`) dialing `127.0.0.1`, `127.0.0.53`, `::1`, `::ffff:127.0.0.1`, `169.254.169.254`, `fe80::1`, `0.0.0.0`, or `::` via `DirectAdapter` (`dial_tcp` and `dial_udp`) is rejected before opening a socket to the target.
2. **F1 — DNS Rebinding blocked post-resolution**: A flow with `src_ip = Some(192.0.2.10)` and `host = "rebind.example.test"` (`dst_ip = None`) whose resolver (`hosts:`, main `Resolver`, or `direct-nameserver`) returns `127.0.0.1` or `::1` is rejected by `DirectAdapter`; if the resolver returns `[127.0.0.1, 198.51.100.20]`, `127.0.0.1` is filtered out and `198.51.100.20` remains dialable.
3. **F1 — Unpinned UDP `send_to` blocked**: On an established `DirectPacketConn` created for a non-loopback `src_ip`, calling `write_packet` toward `127.0.0.1:9090` or `[::1]:53` returns `io::ErrorKind::PermissionDenied`.
4. **F1 — Localhost clients, internal probes, and RFC 1918 LAN targets unaffected**:
   - `src_ip = Some(127.0.0.1)` or `Some(::1)` on `Mixed`/`Http`/`Socks5`/`Shadowsocks`/`Anytls`/`Vless` dialing `127.0.0.1:<port>` succeeds.
   - `Metadata::internal == true`, `ConnType::Tunnel`, or `ConnType::Inner` dialing `127.0.0.1:<port>` succeeds regardless of `src_ip`.
   - `src_ip = Some(192.168.1.50)` dialing `192.168.1.10:445` or `10.0.0.5:80` via `DIRECT` succeeds by default.
5. **F1 — Opt-in & live reload**: Setting `allow-inbound-loopback: true` in `config.yaml`, `PUT /configs`, or `PATCH /configs` permits non-loopback `src_ip` flows to dial `127.0.0.1` via `DIRECT`, and `GET /configs` echoes `"allow-inbound-loopback": true`; flipping back to `false` immediately re-enables blocking on live `DirectAdapter` instances.
6. **F2 — Unified `LanAcl` enforcement**: Configuring `lan-disallowed-ips: ["127.0.0.1/32"]` (or an allowlist excluding the client IP) silently drops inbound connections/packets on:
   - `MixedListener` (TCP + SOCKS5 UDP)
   - `ShadowsocksListener` (TCP and UDP — UDP dropped before cipher decryption/session creation)
   - `AnytlsListener` (TCP, before TLS handshake)
   - `VlessListener` (TCP, before TLS/REALITY handshake and before REALITY `dial-first` cover dials)
   - `WireGuardListener` (outer UDP endpoint IP, before Noise handshake response or endpoint roaming)
   - `DnsServer` (UDP and TCP, on both Linux `IP_PKTINFO` `recvmsg` and non-Linux `recv_from`)
7. **F2 — `LanAcl` hot-reload**: Updating `lan-allowed-ips` / `lan-disallowed-ips` via `PUT /configs` immediately updates admission on already-running socket listeners and `DnsServer` (and survives a `dns.listen` rebind).
8. **F3 — Remote `http` `proxy-provider` external plugin rejection**:
   - A `type: http` `proxy-provider` payload containing an `ss` node with `plugin: /usr/bin/arbitrary` (or any non-built-in SIP003 plugin name, before or after `override:`) warn-drops that node while loading all valid sibling nodes in the same payload — even when top-level `strict: true` and `allow-external-plugin: true` are set.
   - Setting `allow-external-plugin: true` on `type: http` emits a startup/reload warning and never enables external plugin execution.
   - Local `type: file` and `type: inline` providers with `allow-external-plugin: true` continue to work when `external_plugins_allowed()` is `true`.
9. **F4 — `subscriptions[].prepend-rules: false`**:
   - Default (`prepend-rules` omitted or `true`) keeps prepending remote rules at index `0`.
   - With `prepend-rules: false` and local `rules: [DOMAIN-SUFFIX,home.arpa,DIRECT, IP-CIDR,192.168.0.0/16,DIRECT,no-resolve, MATCH,DIRECT]`, applying/refreshing a subscription with `[DOMAIN-SUFFIX,example.test,Proxy, MATCH,Proxy]` produces `[DOMAIN-SUFFIX,home.arpa,DIRECT, IP-CIDR,192.168.0.0/16,DIRECT,no-resolve, DOMAIN-SUFFIX,example.test,Proxy, MATCH,Proxy, MATCH,DIRECT]`.
   - Refreshing and deleting the subscription preserve local rules without duplication or loss, and `#1062` `subscription_lenient_rule_indices` continues granting feed leniency accurately to the subscription-owned rule indices.
10. **F5 — OpenWrt `config.yaml` defaults**: `openwrt/meow/files/config.yaml` sets `external-controller: 127.0.0.1:9090` and includes default local-domain `fake-ip-filter` entries (`localhost`, `+.localhost`, `+.local`, `+.lan`, `+.home.arpa`), passing `meow -f openwrt/meow/files/config.yaml -t`.

## Test plan

**Unit (`meow-proxy::direct`):**

- `non_loopback_inbound_blocks_loopback_link_local_and_unspecified_tcp` — `src_ip = 198.51.100.7` blocked for `127.0.0.1`, `127.255.255.254`, `::1`, `::ffff:127.0.0.1`, `169.254.169.254`, `fe80::1`, `0.0.0.0`, `::`.
- `non_loopback_inbound_blocks_dns_rebinding_to_loopback` — resolver seeded with `rebind.example.test -> 127.0.0.1` fails closed for `src_ip = 192.168.1.20`; mixed `[127.0.0.1, <valid>]` filters `127.0.0.1` and dials `<valid>`.
- `non_loopback_inbound_blocks_unpinned_udp_send_to_loopback` — unpinned `DirectPacketConn` rejects `write_packet` to `127.0.0.1` and `0.0.0.0` with `PermissionDenied` while allowing `192.168.1.10`.
- `loopback_client_and_internal_metadata_exempt_from_local_guard` — `src_ip = 127.0.0.1`, `src_ip = ::1`, `src_ip = None`, `metadata.internal = true`, `ConnType::Tunnel`, and `ConnType::Inner` all dial `127.0.0.1` echo server cleanly.
- `wireguard_conn_type_never_exempt_even_with_loopback_inner_src` — `ConnType::WireGuard` with `src_ip = Some(127.0.0.1)` is still blocked unless `allow-inbound-loopback: true`.
- `allow_inbound_loopback_cell_toggles_live` — flipping the shared `Arc<AtomicBool>` toggles `DirectAdapter` admission without reconstruction.

**Integration (`meow-listener` & `meow-dns`):**

- Note on existing `crates/meow-listener/tests/wireguard_listener.rs`: existing transport tests route inner peer `10.0.0.2` via `DIRECT` to an in-process `127.0.0.1:0` / `[::1]:0` echo mock; opt that test harness's `direct_tunnel` helper into `tunnel.set_allow_inbound_loopback(true)` for transport-echo legs, and add `listener_blocks_loopback_target_by_default` verifying default `false` rejects inner `10.0.0.2 -> 127.0.0.1` / `[::1]` dials.
- `ss_listener_lan_acl_drops_tcp_and_udp_before_session` — denied peer gets TCP EOF and UDP silence with zero entries in `UdpRelayState::sessions` / `flows`.
- `anytls_listener_lan_acl_drops_before_tls` — denied peer closed immediately before TLS ServerHello.
- `vless_listener_lan_acl_drops_before_reality_cover_dial` — denied peer closed with `cover_accepts == 0` under REALITY `mimic.mode: dial-first`.
- `wireguard_listener_lan_acl_drops_outer_init_and_roam` — denied outer IP gets no handshake response and cannot roam an established peer's endpoint.
- `dns_server_lan_acl_drops_udp_and_tcp_and_hot_reloads` — denied IP receives no UDP/TCP DNS response (exercising `udp_reply` on Linux and `recv_from` elsewhere) and recovers when `LanAclSlot` swaps to allow-all.

**Unit & API (`meow-config` & `meow-api`):**

- `http_proxy_provider_strips_external_sip003_plugin_even_when_opted_in_or_strict` — `type: http` with `allow-external-plugin: true` and `strict: true` warns, drops only the external-plugin `ss` node (including via `override:`), and loads valid sibling nodes; local `type: file` / `type: inline` keeps `allow-external-plugin: true` working.
- `subscription_prepend_rules_false_preserves_local_guards_ahead_of_remote_and_local_match_behind` — single-sub, no-local-`MATCH`, multi-sub, refresh idempotence, `DELETE` inverse, and `#1062` `validate_rule_admission_candidate` leniency preservation.
- `api_patch_and_put_allow_inbound_loopback_and_lan_acl_hot_reload` — `GET /configs`, `PATCH /configs`, and `PUT /configs` round-trip `allow-inbound-loopback` and hot-swap `lan_acl_slot`.
- `openwrt_default_config_validates_and_binds_loopback_controller` — parse `openwrt/meow/files/config.yaml`, assert `external_controller == "127.0.0.1:9090"`, non-empty `dns.fake_ip_filter`, and offline `-t` validation pass.

## Implementation checklist (engineer handoff)

- [x] **F1 (`meow-common`, `meow-tunnel`, `meow-proxy`, `meow-config`, `meow-api`)**:
  - [x] Add `allow_inbound_loopback: Arc<AtomicBool>` (default `false`) and getters/setters on `TunnelInner` / `Tunnel`.
  - [x] Add `is_host_local_target` + `requires_inbound_local_guard` to `DirectAdapter` (`crates/meow-proxy/src/direct.rs`), filtering `dial_tcp` / `dial_udp` targets and guarding unpinned `DirectPacketConn` `write_packet` / `poll_write_packet`.
  - [x] Add `allow_inbound_loopback: Option<bool>` to `RawConfig`, wire `Config::direct_loopback_cell` into built-in `DIRECT`/`COMPATIBLE` and `type: direct` parsers, install at startup / `PUT /configs` / `PATCH /configs`, and expose on `GET /configs`.
  - [x] Update `crates/meow-listener/tests/wireguard_listener.rs` localhost echo harness and add `listener_blocks_loopback_target_by_default`.
- [x] **F2 (`meow-common`, `meow-dns`, `meow-listener`, `meow-app`, `meow-api`)**:
  - [x] Add `LanAclSlot` (`Arc<RwLock<Arc<LanAcl>>>`) in `crates/meow-common/src/acl.rs`.
  - [x] Wire `LanAclSlot` into `MixedListener`, `ShadowsocksListener` (TCP + `AclUdpSocket`), `AnytlsListener`, `VlessListener`, `WireGuardListener` (`WgActor`), and `DnsServer` (UDP incl. `udp_reply::Reply::peer_ip` on Linux + TCP).
  - [x] Hot-swap `state.lan_acl_slot` inside `swap_config_and_reconcile_tun` and propagate `lan_acl_slot` into `plan_dns_listen` rebinds.
- [ ] **F3 / F5 (`meow-config`, `openwrt`)**:
  - [ ] Force `allow_external_plugin = false` (with Class-B `warn!`) on `Vehicle::Http` in `crates/meow-config/src/proxy_provider.rs`, and pre-filter `node_selects_external_plugin` (pre- and post-`override:`) with warn-and-skip on `Vehicle::Http`.
  - [ ] Update `openwrt/meow/files/config.yaml` (`external-controller: 127.0.0.1:9090` + default `dns.fake-ip-filter`).
- [ ] **F4 (`meow-config`, `meow-api`)**:
  - [ ] Add `prepend_rules: Option<bool>` to `RawSubscription` (`crates/meow-config/src/raw.rs`) and `POST`/`GET /api/subscriptions`.
  - [ ] Implement `local_guard_prefix_end` pre-`MATCH` insertion when `prepend-rules: false` in `crates/meow-config/src/subscription.rs`.
- [ ] **Docs & Regression Bar**:
  - [ ] Update `config.example.yaml` and `website/guide/configuration.md` for `allow-inbound-loopback`, expanded live `lan-allowed-ips` / `lan-disallowed-ips`, `proxy-providers` `http` plugin policy, and `subscriptions[].prepend-rules`.
  - [ ] Run full `CLAUDE.md` Regression Bar (`cargo fmt`, 3-way `clippy -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc`, unit + integration suites).
