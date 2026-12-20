# Spec: Server-Node Egress Isolation, Cloud-IMDS Closure, Per-Listener Client ACL, and Controller Peer Guard

Status: Draft (architect 2026-12-18)
Owner: pm / security
Depends on: [`docs/specs/inbound-and-feed-hardening.md`](inbound-and-feed-hardening.md), [`docs/specs/inbound-auth-acl.md`](inbound-auth-acl.md), [`docs/specs/listeners-unified.md`](listeners-unified.md), [`docs/specs/listener-vless.md`](listener-vless.md), [`docs/specs/proxy-wireguard-server.md`](proxy-wireguard-server.md), [`docs/specs/api-config-reload.md`](api-config-reload.md)
See also: [ADR-0002](../adr/0002-upstream-divergence-policy.md), [ADR-0006](../adr/0006-m2-benchmark-methodology.md), [ADR-0008](../adr/0008-m2-allocator-audit.md), [ADR-0011](../adr/0011-m2-footprint-targets.md)
Upstream reference: `adapter/outbound/direct.go`, `hub/route/server.go` (CVE-2024-47187), `listener/inbound/*.go`

## Motivation

When `meow-rs` is deployed on VPS or gateway nodes serving authenticated WAN proxy inbounds (`vless`, `anytls`, `shadowsocks`, `wireguard`, or WAN-exposed `mixed`/`socks5`/`http`), a leaked client subscription URL exposes valid bearer credentials (UUIDs, passwords, PSKs, REALITY `public-key`/`short-id`) for every node in that feed. An attacker holding a leaked subscription becomes a fully authenticated proxy client on all listed nodes.

While [`inbound-and-feed-hardening.md`](inbound-and-feed-hardening.md) (F1 & F2, landed in `#1197`) blocks non-local inbound clients from dialing `127.0.0.0/8`, `::1`, `169.254.0.0/16`, `fe80::/10`, `0.0.0.0`, and `::` through `DirectAdapter`, four critical server-side security gaps remain when bearer credentials leak:

1. **Host-interface self-address pivot bypassing cloud Security Groups and `iif lo` firewalls (S1a)**:
   `DirectAdapter::is_host_local_target` (`crates/meow-proxy/src/direct.rs`) currently permits non-local inbound flows to dial the node server's **own unicast interface addresses** (its public NIC IP, VPC private NIC IP, `docker0` gateway IP `172.17.0.1`, or overlay NIC IP). When `meow-rs` dials one of the host's own unicast IPs, the OS kernel routes the packet internally through the `local` routing table (`lo`) without ever egressing the physical NIC — completely bypassing external cloud Security Groups (AWS SG, Alibaba Cloud SG, GCP/Hetzner firewalls) and bypassing host `iptables`/`nftables`/`ufw` rules that begin with `iif lo accept`. Internal services bound to `0.0.0.0:<port>` or `<nic_ip>:<port>` (e.g. Redis, Docker-published ports, Prometheus exporters, SSH, or `external-controller: 0.0.0.0:9090`) become reachable through the proxy tunnel.
2. **Non-`169.254` Cloud IMDS endpoints & VPC / Docker / Overlay lateral movement (S1b & S2)**:
   - Major cloud providers serve instance metadata outside `169.254.0.0/16` and `fe80::/10`: **Alibaba Cloud ECS IMDS** uses `100.100.100.200/32` (inside RFC 6598 CGNAT `100.64.0.0/10`), and **AWS EC2 IPv6 IMDS** uses `fd00:ec2::254/128` (inside RFC 4193 ULA `fc00::/7`). Because `DirectAdapter` originates connections from the host process with full IP TTL / Hop Limit (`64`/`255`), AWS IMDSv2's `HttpPutResponseHopLimit = 1` forwarding defense does not block `meow-rs` from fetching session tokens and IAM role credentials on an attacker's behalf.
   - Because `DirectAdapter` permits RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), CGNAT (`100.64.0.0/10`), and IPv6 ULA (`fc00::/7`) by default for LAN side-router compatibility, a compromised client credential on a server node can pivot into co-located Docker bridge containers (`172.17.0.0/16`), sibling VPC instances, Tailscale/WireGuard overlay peers, or a home LAN behind a residential return node. Rule-stage `IP-CIDR,...,REJECT` rules alone cannot fully close this gap because `MATCH,DIRECT` (without forced pre-resolution), `dns.direct-nameserver` re-resolution, TTL-0 DNS rebinding, and mid-session FullCone UDP (`XUDP`, `UoT`, `SS UDP`, `SOCKS5 UDP`) target switching resolve or choose destination IPs *inside* `DirectAdapter` after rule matching has already completed.
3. **No source-IP CIDR allowlist/denylist for WAN server inbounds (S3)**:
   To preserve upstream mihomo `adapter/inbound/ipfilter` compatibility, top-level `lan-allowed-ips` / `lan-disallowed-ips` apply strictly to `MixedListener` (`mixed`/`http`/`socks5`). Operators running `vless`, `anytls`, `shadowsocks`, or `wireguard` server inbounds have no per-listener source-CIDR ACL in `meow-rs` (e.g. restricting a private relay or home-return node to trusted carrier/CDN/relay egress CIDRs, or blocking abusive scanner prefixes before TLS/REALITY cover probing and AEAD trial decryption).
4. **Unauthenticated `external-controller` exposure on non-loopback binds (S4)**:
   When `secret` is unset or empty and `external-controller` (or `external-controller-tls`) binds `0.0.0.0:9090`, `[::]:9090`, `:9090`, or a non-loopback NIC IP, `meow-api`'s `controller_origin_allowed` (`crates/meow-api/src/routes.rs`) rejects DNS-name `Host` headers (anti-DNS-rebinding) but permits **any IP-literal `Host` header without an `Origin` header** (e.g. `curl http://<server_ip>:9090/configs`). Upstream mihomo closed this class of exposure (CVE-2024-47187) by refusing unauthenticated non-loopback controller access.

This specification closes all four gaps with zero impact on desktop users, LAN/OpenWrt gateways, standard subscriptions, or mihomo configuration compatibility, while preserving ADR-0006/0007/0008/0011 performance and footprint budgets.

## Scope

In scope:

1. **Default-On Non-Routable & Cloud-IMDS Closure + Shared Host-Interface Snapshot in `DirectAdapter` (S1)**:
   - Extend `is_host_local_target` to cover `0.0.0.0/8` (RFC 1122 "this network", which aliases host loopback on Linux/BSD), **Alibaba Cloud IMDS (`100.100.100.200/32`)**, and **AWS IPv6 IMDS (`fd00:ec2::254/128`)** (including canonicalized IPv4-mapped IPv6 `::ffff:100.100.100.200`) by default whenever `allow-inbound-loopback` is `false`.
   - Provide a shared, 30 s TTL-cached, zero-per-dial-allocation sorted `Arc<[IpAddr]>` host-interface snapshot (`HostAddrCache`) in `meow-common` (unifying Unix `getifaddrs` and Windows `GetAdaptersAddresses`), enforced unconditionally alongside private/non-global targets whenever `disallow-inbound-private` or `listeners[].disallow-private` is active (regardless of `allow-inbound-loopback`) — keeping default OpenWrt/LAN gateway services on the router's own LAN/Docker bridge IP reachable when both isolation flags are `false` without forcing `allow-inbound-loopback: true`.
   - Keep local-origin traffic (`Metadata::is_internal()`, `Metadata::local_origin`, `ConnType::Inner`, `src_ip == None`, and OS-loopback socket clients on non-`WireGuard` inbounds) exempt from top-level guards, and allow `allow-inbound-loopback: true` to opt out of loopback/`0.0.0.0/8`/link-local/IMDS blocking when private/server-node egress isolation is not active on that flow.
2. **Post-Resolution Private / Non-Global Egress Isolation (`disallow-inbound-private` & `listeners[].disallow-private`, S2)**:
   - Top-level `disallow-inbound-private: bool` (default `false`, hot-updatable via `PUT /configs` and `PATCH /configs`, exposed on `GET /configs`).
   - Per-listener `listeners[].disallow-private: bool` (default `false`), stamping `#[serde(skip)] Metadata::disallow_private: bool` inside existing `Metadata` alignment padding (`0 B` struct size delta, `0` heap allocations) so hybrid LAN+WAN gateways can isolate WAN server inbounds (`vless`, `anytls`, `shadowsocks`, `wireguard`) from both the host's own NIC IPs and the home/office LAN while keeping LAN `mixed-port`/`tproxy`/`tun` access to LAN NAS, printers, and router LuCI intact.
   - Post-DNS-resolution TCP/UDP filtering in `DirectAdapter` and live per-packet enforcement in `DirectPacketConn` (`Single` and `MultiCandidate`) unconditionally blocking host-own interface IPs (including public WAN NIC addresses, even when `allow-inbound-loopback: true`), RFC 1918, RFC 6598 CGNAT, RFC 4193 ULA, benchmarking/FakeIP (`198.18.0.0/15`), multicast, and reserved non-global IPv4/IPv6 ranges (preserving RFC 7723/8155 global anycast `192.0.0.9`/`.10`).
3. **Per-Listener Outer Client CIDR ACL (`listeners[].client-allowed-ips` / `listeners[].client-disallowed-ips`, S3)**:
   - Optional `client-allowed-ips` and `client-disallowed-ips` CIDR lists on `listeners[]` entries for all socket listeners (`vless`, `anytls`, `shadowsocks`, `wireguard`, `mixed`, `http`, `socks5`/`socks`, `tproxy`, `redir`), backed by `meow_common::LanAcl`.
   - Enforced at outer socket admission ahead of connection permits, REALITY handshake/cover slots and `dial-first` probes, TLS handshakes, SS AEAD trial decryption (with `MAX_DROPPED_PER_POLL = 64` cooperative yield on UDP), TProxy TCP/UDP flow creation, and WireGuard Noise `mac1`/roaming.
   - Hard config error if declared on L3 virtual-interface listener `type: tun` so an unenforceable outer-socket ACL never fails open silently.
4. **Unauthenticated Controller Non-Loopback Peer Guard in `meow-api` (S4)**:
   - When `AppState.has_secret()` is `false` (no non-empty `secret` after YAML and CLI `--secret`/`--secret-file` overrides), `meow-api` emits a startup warning when `external-controller` or `external-controller-tls` resolves to a non-loopback bind address, and rejects any TCP/TLS REST or WebSocket request (plus unknown API fallback paths) whose canonical socket peer IP is not loopback (`!peer_ip.to_canonical().is_loopback()`) with `401 Unauthorized`, while leaving static `/ui` assets reachable so remote browsers render the dashboard's authentication prompt cleanly.
   - Loopback peers (`127.0.0.1`, `::1`, `::ffff:127.0.0.1`), `external-controller-unix`, and `external-controller-pipe` continue working without a `secret`, avoiding daemon boot crashes on legacy configs while closing CVE-2024-47187-class WAN/LAN/self-NIC controller takeover.

Out of scope:

- Changing `disallow-inbound-private`'s top-level default to `true` (would break existing LAN gateway and side-router deployments that route LAN subnets via `DIRECT`; server-node operators enable `disallow-inbound-private: true` or `listeners[].disallow-private: true`).
- Per-user bandwidth quotas, commercial multi-tenant billing, or automated credential rotation (belong to external control planes / panels managing `PUT /configs`).
- F3 (`proxy-providers` `http` external SIP003 plugin stripping), F4 (`subscriptions[].prepend-rules`), and F5 (OpenWrt `config.yaml` defaults), which remain tracked in [`docs/specs/inbound-and-feed-hardening.md`](inbound-and-feed-hardening.md).

## User-facing config

### Pure VPS / Edge Server Node Profile

```yaml
# Controller bound to loopback (or set a strong `secret` if remote API access is needed).
external-controller: 127.0.0.1:9090

# Default false: blocks non-local inbound clients from dialing 127.0.0.0/8, ::1,
# 0.0.0.0/8, ::, 169.254.0.0/16, fe80::/10, 100.100.100.200, and fd00:ec2::254.
allow-inbound-loopback: false

# Server-node egress isolation: blocks non-local inbound clients from dialing
# this server's own network interface IPs and any private / non-global destination
# (RFC 1918 VPC/Docker subnets, 100.64.0.0/10 CGNAT/Tailscale, fc00::/7 ULA,
# multicast, reserved ranges) post-DNS-resolution and per UDP datagram.
disallow-inbound-private: true

listeners:
  - name: wan-vless
    type: vless
    listen: "::"
    port: 443
    udp: true
    # Optional outer client CIDR ACL (evaluated before REALITY cover probes / TLS):
    client-disallowed-ips:
      - 198.51.100.0/24
    users:
      - username: edge-user
        uuid: 00000000-0000-4000-8000-000000000001
    reality-config:
      dest: example.com:443
      private-key: "<x25519-private-key>"
      short-id: ["0123456789abcdef"]
      server-names: ["example.com"]

rules:
  # Optional egress port policy (e.g. block outbound SMTP abuse):
  - DST-PORT,25,REJECT
  - DST-PORT,465,REJECT
  - DST-PORT,587,REJECT
  - MATCH,DIRECT
```

### Hybrid Home / Office Gateway Profile (LAN Gateway + Public Home-Return Inbound)

```yaml
mixed-port: 7890
allow-lan: true
allow-inbound-loopback: false
# Keep false globally so LAN clients on mixed-port / tproxy can still reach LAN NAS:
disallow-inbound-private: false

lan-allowed-ips:
  - 127.0.0.0/8
  - ::1/128
  - 192.168.0.0/16

listeners:
  - name: home-return-anytls
    type: anytls
    listen: "::"
    port: 8443
    # Isolate this WAN inbound from the home LAN even if its password leaks:
    disallow-private: true
    # Optional: restrict which external networks may connect to this port:
    client-allowed-ips:
      - 203.0.113.0/24
    certificate: ./server.crt
    private-key: ./server.key
    users:
      roadwarrior: "<strong-password>"
```

Field reference:

| Field | Location | Type | Default | Live Reload | Meaning |
|-------|----------|------|---------|-------------|---------|
| `allow-inbound-loopback` | Top-level | `bool` | `false` | `PUT /configs`, `PATCH /configs` | Existing F1 key; when `false`, blocks `127.0.0.0/8`, `::1`, `0.0.0.0/8`, `::`, `169.254.0.0/16`, `fe80::/10`, `100.100.100.200`, and `fd00:ec2::254` for non-local inbound flows (does not override `disallow-inbound-private` or `listeners[].disallow-private`). |
| `disallow-inbound-private` | Top-level | `bool` | `false` | `PUT /configs`, `PATCH /configs` | Block non-local inbound flows from dialing host-own interface IPs (including public NIC IPs, regardless of `allow-inbound-loopback`) and any private / non-global IPv4 or IPv6 destination via `DirectAdapter`. |
| `disallow-private` | `listeners[]` | `bool` | `false` | Restart (with `listeners:`) | Per-listener host-self and private/non-global egress block in `DirectAdapter` (active regardless of `allow-inbound-loopback`, even when top-level `disallow-inbound-private` is `false` or the client connected from loopback to that listener). |
| `client-allowed-ips` | `listeners[]` | `[]string` (CIDR) | `["0.0.0.0/0", "::/0"]` | Restart (with `listeners:`) | Outer peer CIDRs admitted by this socket listener (`vless`, `anytls`, `shadowsocks`, `wireguard`, `mixed`, `http`, `socks5`, `tproxy`, `redir`). |
| `client-disallowed-ips` | `listeners[]` | `[]string` (CIDR) | `[]` | Restart (with `listeners:`) | Outer peer CIDRs denied by this socket listener (wins over `client-allowed-ips`). |

**Divergences from upstream** (classified per [ADR-0002](../adr/0002-upstream-divergence-policy.md)):

| # | Case | Class | Rationale |
|---|------|:-----:|-----------|
| 1 | Non-local inbound flow dials `0.0.0.0/8`, `100.100.100.200`, or `fd00:ec2::254` via `DIRECT` — upstream mihomo dials unconditionally | B | Extends F1 (`allow-inbound-loopback: false`). Closes `0.0.0.0/8` host-loopback aliasing and Alibaba Cloud / AWS IPv6 IMDSv2 credential theft when proxy credentials leak without breaking OpenWrt/LAN gateway services on the router's own LAN IP. Local-origin flows remain exempt; `allow-inbound-loopback: true` opts out. |
| 2 | `disallow-inbound-private` (top-level) and `listeners[].disallow-private` — meow-rs extensions | — | Opt-in (`false` by default). Enforces post-DNS-resolution and per-UDP-datagram host-interface self-IP and private/non-global egress isolation inside `DirectAdapter`, closing Security Group / `iif lo` self-NIC pivots, DNS-rebinding, and XUDP/UoT target-switching bypasses. |
| 3 | `listeners[].client-allowed-ips` / `listeners[].client-disallowed-ips` — meow-rs extensions | — | Opt-in per socket listener (including `tproxy`/`redir`) while preserving top-level `lan-allowed-ips` / `lan-disallowed-ips` strictly for `MixedListener` (`http`/`socks`/`mixed`) and `peers[].allowed-ips` strictly for WireGuard inner L3 routing. |
| 4 | Unauthenticated (`secret` unset/empty) non-loopback `external-controller` / `external-controller-tls` rejects non-loopback TCP peers with `401 Unauthorized` on all REST/WS routes while serving static `/ui` (upstream mihomo aborts controller startup on non-loopback bind without `secret`) | B | Achieves the full CVE-2024-47187 security guarantee (no remote, LAN, or self-NIC unauthenticated controller API/WS access) without crashing daemon startup on legacy configs and while letting remote browsers load the `/ui` login prompt cleanly. |

## Internal design

### 1. Shared Host Interface Snapshot & Cloud-IMDS Closure (S1)

#### 1.1 Cross-platform interface address enumeration in `meow-common`

Currently Unix `getifaddrs` lives in `crates/meow-listener/src/lib.rs` (`local_interface_addrs`) and Windows `GetAdaptersAddresses` lives in `crates/meow-listener/src/vless.rs` (`local_interface_addrs_windows`). Move and unify both into `crates/meow-common/src/net_ifs.rs`:

```rust
// crates/meow-common/src/net_ifs.rs

/// Enumerate all canonicalized unicast IP addresses currently assigned to
/// local network interfaces. Returns `None` if OS enumeration fails or yields
/// an empty set.
pub fn local_interface_addrs() -> Option<Vec<IpAddr>>;
```

- Canonicalizes every address via `IpAddr::to_canonical()`, sorts, and deduplicates (`Vec::sort_unstable` + `Vec::dedup`).
- `meow-listener` (`vless.rs` and `tproxy/mod.rs`) reuses `meow_common::local_interface_addrs()`, deleting duplicate platform FFI code.

#### 1.2 Zero-hot-path-allocation `HostAddrCache`

To check host interface addresses inside `DirectAdapter::dial_tcp`, `dial_udp`, and per-packet `DirectPacketConn::write_packet` / `poll_write_packet` with **zero syscalls and zero heap allocations on the steady-state hot path** ([ADR-0008](../adr/0008-m2-allocator-audit.md)):

```rust
// crates/meow-common/src/net_ifs.rs

pub struct HostAddrCache {
    expires_at_ms: AtomicU64,
    addrs: parking_lot::RwLock<Arc<[IpAddr]>>,
    refresh_lock: parking_lot::Mutex<()>,
}
```

- **TTL**: `30_000 ms` against a process-monotonic clock (`OnceLock<Instant>`).
- **Fast path (`contains(&self, ip: IpAddr) -> bool`)**:
  1. Load `expires_at_ms` (`Ordering::Acquire`). If `now_ms < expires_at_ms`, take `self.addrs.read()` and run `addrs.binary_search(&ip.to_canonical()).is_ok()` — zero allocations, zero syscalls, `< 10` comparisons across typical 3–12 host IPs.
  2. **Slow path (once every 30 s when an untrusted direct dial occurs)**: `try_lock()` on `refresh_lock` so concurrent flows never stampede `getifaddrs`; the winning caller refreshes `Arc<[IpAddr]>` and bumps `expires_at_ms` (`Ordering::Release`), while concurrent readers continue consulting the previous `Arc<[IpAddr]>` without blocking. If `local_interface_addrs()` returns `None` on refresh, retain the last known non-empty snapshot (or empty slice if none ever succeeded) and retry after `5_000 ms`.
- A single process-wide `global_host_addr_cache() -> &'static HostAddrCache` (plus injectable test constructor on `DirectPolicy` for deterministic unit tests with synthetic host IPs) serves all `DirectAdapter` instances.

#### 1.3 Expanded `is_host_local_target` predicate

Update `is_host_local_target` in `crates/meow-proxy/src/direct.rs`:

```rust
const ALIYUN_IMDS_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 200);
const AWS_IMDS_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254);

#[inline]
fn is_host_local_target(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_link_local()
                || v4.octets()[0] == 0
                || v4 == ALIYUN_IMDS_V4
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unicast_link_local()
                || v6.is_unspecified()
                || v6 == AWS_IMDS_V6
        }
    }
}
```

When `allow-inbound-loopback` is `false` and `is_untrusted_inbound_source(metadata)` is `true`, `is_host_local_target(ip)` is blocked unconditionally, while `host_addrs.contains(ip)` (`is_self_ip`) is enforced unconditionally whenever private/server-node egress isolation (`disallow-inbound-private` or `listeners[].disallow-private`) is active, regardless of `allow-inbound-loopback`.

### 2. Post-Resolution Private / Non-Global Egress Isolation (S2)

#### 2.1 Non-global IP classification (`is_non_global_target`)

Define `is_non_global_target(ip: IpAddr) -> bool` in `crates/meow-proxy/src/direct.rs` (stable Rust without nightly `IpAddr::is_global`):

- **IPv4 (`ip.to_canonical()` -> `IpAddr::V4(v4)`)**:
  - `is_host_local_target(IpAddr::V4(v4))` (`127.0.0.0/8`, `169.254.0.0/16`, `0.0.0.0/8`, `100.100.100.200`)
  - `v4.is_private()` (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
  - `(v4.octets()[0] == 100) && (v4.octets()[1] & 0b1100_0000 == 0b0100_0000)` (`100.64.0.0/10` Shared Address Space / CGNAT / Tailscale, RFC 6598)
  - `(v4.octets()[0] == 198) && (v4.octets()[1] & 0b1111_1110 == 18)` (`198.18.0.0/15` Benchmarking / FakeIP default pool, RFC 2544)
  - `v4.octets()[0] == 192 && v4.octets()[1] == 0 && v4.octets()[2] == 0 && !matches!(v4.octets()[3], 9 | 10)` (`192.0.0.0/24` IETF Protocol Assignments, exempting RFC 7723/8155 global anycast `192.0.0.9` and `192.0.0.10`)
  - `v4.is_multicast()` (`224.0.0.0/4`)
  - `(v4.octets()[0] & 0b1111_0000 == 0b1111_0000)` (`240.0.0.0/4` Reserved & `255.255.255.255` Broadcast)
- **IPv6 (`ip.to_canonical()` -> `IpAddr::V6(v6)`)**:
  - `is_host_local_target(IpAddr::V6(v6))` (`::1`, `fe80::/10`, `::`, `fd00:ec2::254`)
  - `v6.is_unique_local()` (`fc00::/7` ULA, RFC 4193)
  - `v6.is_multicast()` (`ff00::/8`)
  - `(v6.segments()[0] & 0xffc0) == 0xfec0` (`fec0::/10` deprecated site-local)

#### 2.2 Unified `DirectEgressPolicy` cell & zero-byte `Metadata::disallow_private`

Instead of threading multiple separate `Arc<AtomicBool>` pointers through `Tunnel`, `DirectAdapter`, `meow-config`, and `DirectPacketConn`:

1. Pack the live tunnel-level direct policy bits into one shared **`DirectPolicyCell`** (`Arc<DirectPolicyState>` in `meow-common` or `meow-proxy`):
   - `bits: AtomicU8` (`BIT_ALLOW_INBOUND_LOOPBACK = 0x01`, `BIT_DISALLOW_INBOUND_PRIVATE = 0x02`), plus `host_addrs: &'static HostAddrCache` (overridable in unit tests).
   - Preserves `Tunnel::allow_inbound_loopback()`, `Tunnel::set_allow_inbound_loopback(bool)`, and adds `Tunnel::disallow_inbound_private()` / `Tunnel::set_disallow_inbound_private(bool)`.
2. In `crates/meow-common/src/metadata.rs`, add:
   ```rust
   #[serde(skip)]
   pub disallow_private: bool,
   ```
   placed immediately after `pub local_origin: bool`. Because `internal: bool` (1 B) and `local_origin: bool` (1 B) precede an 8-byte-aligned `Option<Arc<SmolStr>>`, 6 bytes of tail alignment padding exist today; `std::mem::size_of::<Metadata>()` remains **224 B (`+0 B` delta per ADR-0011)**, pinned by `metadata_size_stays_at_adr0011_budget`.
3. Per-flow evaluation on `DirectAdapter` and `LocalTargetGuard`:
   - **Internal housekeeping dials** (`metadata.is_internal()` or `metadata.conn_type == ConnType::Inner`) are **always exempt** from both guards (health probes, subscription/provider/geodata fetches).
   - **Loopback / `0.0.0.0/8` / link-local / IMDS guard** applies when `is_untrusted_inbound_source(metadata)` is `true` AND `!policy.allow_inbound_loopback()`.
   - **Private / non-global & host-interface self-IP guard** (`is_non_global_target(ip) || policy.is_self_ip(ip)`, falling back to `global_host_addr_cache().contains(ip)` when no `DirectPolicyCell` is attached) applies when:
     - `metadata.disallow_private` is `true` (explicit per-listener `disallow-private: true`, which applies to **all** client flows on that listener regardless of client source IP), **OR**
     - `is_untrusted_inbound_source(metadata)` is `true` AND `policy.disallow_inbound_private()` is `true`.
   - `LocalTargetGuard` on `DirectPacketConn::Single` and `MultiCandidateDirectConn` stores `{ untrusted_source: bool, force_disallow_private: bool, policy: Option<DirectPolicyCell> }` (16 bytes total, zero per-packet allocations), so live `PATCH /configs` or `PUT /configs` changes to *either* `allow-inbound-loopback` or `disallow-inbound-private` take effect immediately on already-open UDP sessions (including `MultiCandidateDirectConn` pre-`proven` candidate fallback).

### 3. Per-Listener Outer Client CIDR ACL (S3)

1. **Config schema (`crates/meow-config/src/raw.rs` & `lib.rs`)**:
   - Add `client_allowed_ips: Option<Vec<String>>` and `client_disallowed_ips: Option<Vec<String>>` (using `deserialize_lan_acl`) to `RawListener`.
   - Resolve into `NamedListener.client_acl: Option<Arc<meow_common::LanAcl>>` (`None` when both keys are omitted so default listeners pay zero check cost; `Some(Arc<LanAcl>)` when either key is present, using the exact `parse_lan_cidr` and `admit = any(allow) && !any(deny)` semantics of `resolve_lan_acl`, where omitted `client-allowed-ips` defaults to `0.0.0.0/0` + `::/0` and explicit `[]` denies all).
   - Reject `client-allowed-ips` / `client-disallowed-ips` with a Class-A config validation error only when `listener.type` is `tun` (`"listeners[<name>].client-allowed-ips is supported only on socket listeners (mixed, http, socks5, tproxy, redir, shadowsocks, anytls, vless, wireguard), not on transparent L3 listener 'tun'"`), while keeping `check_listener_acl_placement`'s helpful error when a user misplaces top-level `lan-allowed-ips` under `listeners[]`.
2. **Listener enforcement points (`crates/meow-listener/src/`)**:
   - **`VlessListener` (`vless.rs`)**: Check `client_acl` immediately after `listener.accept()` on `peer.ip().to_canonical()` **before** acquiring `conn_slots`, **before** acquiring `reality.handshake_slots`, and **before** spawning `handle_conn` / `dial_first_target` — ensuring denied scanner IPs never trigger outbound REALITY v2 `dial-first` probes to the cover site or consume handshake slots.
   - **`AnytlsListener` (`anytls.rs`)**: Check `client_acl` immediately after `listener.accept()` before acquiring `conn_slots` or starting the BoringSSL handshake.
   - **`ShadowsocksListener` (`shadowsocks.rs`)**:
     - TCP: Check `client_acl` immediately on accepted peer IP before `conn_slots` / stream cipher / AEAD handshake.
     - UDP: Wrap the bound UDP socket in `AclUdpSocket` when `client_acl.is_some()`, dropping denied outer peer datagrams before AEAD trial decryption or UDP NAT flow creation, capped at `MAX_DROPPED_PER_POLL = 64` consecutive drops before `cx.waker().wake_by_ref(); return Poll::Pending`.
   - **`WireGuardListener` (`wireguard/actor.rs`)**: Check `client_acl` at the top of `drain_wire` on the outer UDP endpoint `src.ip()` **before** `PeerTable` lookup, `RateLimiter` cookie/mac1 replies, Noise handshake processing, or peer endpoint roaming (so a leaked WireGuard peer private key cannot connect or roam a live session from a disallowed outer IP).
   - **`MixedListener` (`mixed.rs`)**: Evaluate both the live top-level `LanAclSlot` and the listener's optional `client_acl` (`lan_acl.allows(ip) && client_acl.allows(ip)`); SOCKS5 `UDP ASSOCIATE` already pins datagram `src_addr.ip() == control_client.ip()` (`socks5_udp.rs`).
   - **`TProxyListener` (`tproxy/mod.rs` & `tproxy/udp.rs`)**: Evaluate `client_acl` immediately after TCP `accept()` (before permit acquisition or orig-dst recovery) and at the top of Linux `FlowDispatch::dispatch` on `client.ip()` (covering both `tproxy` and `redir`).

### 4. Unauthenticated `external-controller` Non-Loopback Peer Guard (S4)

1. **Peer IP extraction (`crates/meow-api/src/lib.rs` & `endpoint.rs`)**:
   - Insert a `ControllerPeerIp(IpAddr)` request extension in the TCP accept/serve loop (`axum::serve(..., router.into_make_service_with_connect_info::<ControllerPeerIp>())` for `external-controller`, and in the BoringSSL TLS accept wrapper in `endpoint.rs` for `external-controller-tls`).
   - Do **not** attach `ControllerPeerIp` on `external-controller-unix` or `external-controller-pipe` (local IPC transports have no IP peer and are governed by filesystem mode / Windows owner DACL).
2. **Middleware check (`crates/meow-api/src/routes.rs`)**:
   - When `!state.has_secret()`:
     - Attach `require_loopback_peer_without_secret` onto the API router ahead of `external_ui::mount_routes`: if `ControllerPeerIp(ip)` is present and `!ip.to_canonical().is_loopback()`, immediately return `401 Unauthorized` with JSON body `{"message": "Controller requires a secret for non-loopback clients"}` across all REST routes, WebSocket upgrades (`/logs`, `/traffic`, `/memory`, `/connections`), and unknown API fallback paths, while allowing static `/ui` assets to load.
     - Loopback peers (`127.0.0.1`, `::1`, `::ffff:127.0.0.1`) proceed to `controller_origin_allowed` (preserving browser DNS-rebinding / cross-origin protection on `localhost`).
   - Note that a local process or `DirectAdapter` connecting to the host's own non-loopback NIC IP (e.g. `connect(203.0.113.10:9090)`) presents `peer_ip == 203.0.113.10` (`!is_loopback()`), so S4 also serves as an independent second layer behind S1.
3. **Startup diagnostic (`crates/meow-api/src/lib.rs` & `endpoint.rs`)**:
   - When `!has_secret` and the bound TCP or TLS `SocketAddr` has `!bound.ip().to_canonical().is_loopback()`, log:
     `warn!("external-controller on {bound} has no 'secret' configured; non-loopback clients will be rejected with 401 Unauthorized until a secret is set");`

### 5. Footprint & Performance Verification (ADR-0006 / -0007 / -0008 / -0011)

- **`Metadata` (`crates/meow-common/src/metadata.rs`)**: `224 B -> 224 B` (`+0 B` delta; `disallow_private: bool` packs into the existing 6-byte padding block alongside `internal` and `local_origin`).
- **`ConnectionInfo` / `UdpSession` / `CacheEntry` / `ReverseEntry`**: untouched (`0 B` delta).
- **Relay hot path (`relay.rs`, `tcp.rs`)**: untouched (`0` per-relay-setup allocations).
- **`DirectAdapter` dial & UDP write path**:
  - Trusted local flows (`local_origin`, loopback `src_ip`, `internal`) without `disallow-private` take `LocalTargetGuard::Disabled` (`0` atomic loads, `0` lock acquisitions, `0` allocations).
  - Untrusted inbound flows perform `1` `AtomicU8::load(Ordering::Relaxed)`, stack bit checks, and `1` uncontended `parking_lot::RwLock::read()` + slice binary search over `<= ~16` `IpAddr`s (`0` heap allocations; `getifaddrs` runs at most once per 30 s off a `try_lock`).

## Acceptance criteria

1. **S1a — Host-interface self-address unconditionally blocked under egress isolation while preserving LAN gateway compatibility**: With default desktop/LAN gateway config (`allow-inbound-loopback: false`, `disallow-inbound-private: false`), router/host LAN interface services remain reachable without touching `HostAddrCache`; when `disallow-inbound-private: true` or `listeners[].disallow-private: true` is active, any IP present in `HostAddrCache` (including public WAN NIC IPs, IPv4-mapped spellings, VPC IPs, and `docker0`) is rejected unconditionally — even when `allow-inbound-loopback: true` is set (such as on a hybrid LAN+WAN gateway isolating a WAN listener via `listeners[].disallow-private: true`).
2. **S1b — `0.0.0.0/8` & Non-`169.254` Cloud IMDS blocked by default**: With `allow-inbound-loopback: false`, untrusted inbound TCP and UDP dials/writes to `0.0.0.0/8` (e.g. `0.0.0.1`), `100.100.100.200`, `::ffff:100.100.100.200`, and `fd00:ec2::254` are rejected post-resolution, while sibling addresses `100.100.100.201` and `fd00:ec2::1` remain permitted unless `disallow-inbound-private` / `disallow-private` is enabled.
3. **S2 — Top-level `disallow-inbound-private` & live reload**:
   - When `disallow-inbound-private: true`, untrusted inbound TCP/UDP dials and live `DirectPacketConn` writes (including DNS-rebound hostnames and `MultiCandidateDirectConn` fallback candidates) to host-own interface IPs and `10.0.0.1`, `172.17.0.2`, `192.168.1.1`, `100.64.0.5`, `198.18.0.2`, `fc00::1`, and `fd7a:115c:a1e0::1` are blocked, while public global destinations (including RFC 7723/8155 `192.0.0.9`/`.10`, `1.1.1.1`, `2606:4700:4700::1111`) and `local_origin` / loopback client flows remain permitted.
   - `GET /configs` reports `"disallow-inbound-private": <bool>`, and toggling via `PATCH /configs` or `PUT /configs` immediately updates both new dials and already-open UDP sessions.
4. **S2 — Per-listener `listeners[].disallow-private`**: A flow entering a listener configured with `disallow-private: true` has `metadata.disallow_private == true` (both TCP and UDP/XUDP/UoT/WireGuard inner UDP) and is blocked from dialing host-own interface IPs and private/non-global destinations via `DirectAdapter` even when top-level `disallow-inbound-private` is `false` and even if the client connected to that listener from `127.0.0.1`, while sibling listeners without `disallow-private: true` continue reaching RFC 1918 LAN targets.
5. **S3 — Per-listener `client-allowed-ips` / `client-disallowed-ips`**:
   - Admitted outer peer IPs pass; denied outer peer IPs are dropped before consuming concurrency slots, before `VlessListener` REALITY `dial-first` cover TCP connects (`tcp_connect_started_total == 0`), before `AnytlsListener` TLS handshakes, before `ShadowsocksListener` TCP/UDP AEAD decryption (with UDP flood yielding after `64` drops), before `TProxyListener` TCP/UDP flow handling, and before `WireGuardListener` handshake replies or peer roaming.
   - Declaring `client-allowed-ips` or `client-disallowed-ips` on `type: tun` fails config validation (`meow -t` and `PUT /configs`) with an explicit listener-type error, while all socket listeners (`mixed`, `http`, `socks5`, `tproxy`, `redir`, `shadowsocks`, `anytls`, `vless`, `wireguard`) accept it and `PUT /configs` emits the listener restart warning when `client-allowed-ips`, `client-disallowed-ips`, or `disallow-private` changes.
6. **S4 — Non-loopback `external-controller` peer guard without `secret`**:
   - When `secret` is unset or `""`, requests arriving over TCP or TLS from a non-loopback peer IP receive `401 Unauthorized` on all REST endpoints, WebSocket endpoints, and unknown API fallback paths (even with an IP-literal `Host` header and no `Origin`), while static `/ui` assets remain reachable and requests from `127.0.0.1` / `::1` and Unix/Named-Pipe endpoints continue succeeding.
   - When a non-empty `secret` is configured, non-loopback peers authenticate via `Authorization: Bearer <secret>` (or `?token=<secret>` on WebSocket upgrades) as before.
7. **ADR-0011 & ADR-0008 invariants**: `std::mem::size_of::<Metadata>()` remains `224` bytes (`0 B` delta), and allocator audit tests (`test-alloc`) show zero additional heap allocations on relay and steady-state direct paths.

## Test plan

**Unit (`meow-common::net_ifs` & `meow-proxy::direct`):**

- `host_addr_cache_enumerates_canonical_sorted_addrs_and_caches_within_ttl` — verifies `local_interface_addrs()` returns non-empty canonical sorted addresses and `HostAddrCache::contains` matches both native and IPv4-mapped spellings without re-enumerating inside the TTL window.
- `untrusted_inbound_blocks_host_own_interface_ips_and_cloud_imds` — synthetic `HostAddrCache` seeded with `[203.0.113.50, 10.0.0.5, 2001:db8::50]`: default policy blocks `0.0.0.1`, `100.100.100.200`, `::ffff:100.100.100.200`, and `fd00:ec2::254` while permitting `203.0.113.50` / `10.0.0.5` until `disallow_inbound_private` or `disallow_private` is enabled, and keeps `203.0.113.50`, `::ffff:203.0.113.50`, `10.0.0.5`, and `2001:db8::50` blocked under `disallow_inbound_private` / `disallow_private` even when `allow_inbound_loopback` is `true`.
- `is_non_global_target_classifies_private_cgnat_ula_fakeip_and_public_ips` — exhaustive table test covering RFC 1918, `0.0.0.0/8`, `100.64.0.0/10`, `198.18.0.0/15`, `192.0.0.0/24` (with `192.0.0.9`/`.10` exempt), multicast, reserved, `fc00::/7`, `fec0::/10` vs public global IPv4/IPv6.
- `disallow_inbound_private_toggles_live_across_tcp_and_existing_udp_sessions` — flipping `DirectPolicyCell`'s `disallow_inbound_private` bit immediately blocks/permits private targets on live `DirectAdapter` dials and open `DirectPacketConn` sessions.
- `per_listener_disallow_private_blocks_even_loopback_client_on_that_listener` — `metadata.disallow_private = true` with `src_ip = Some(127.0.0.1)` blocks RFC 1918 targets while `metadata.disallow_private = false` allows them.

**Integration (`meow-listener`):**

- `vless_client_acl_drops_before_reality_dial_first_probe` — REALITY `dial-first` listener with `client-disallowed-ips: [127.0.0.0/8]` refuses a loopback TCP probe with `dial_started_total == 0` and `tcp_connect_started_total == 0`.
- `anytls_and_ss_and_wireguard_client_acl_enforced` & `accept_loop_client_acl_drops_disallowed_peer_before_handler` — verifies `client-allowed-ips` / `client-disallowed-ips` admission across `AnytlsListener`, `ShadowsocksListener` (TCP + UDP flood yield), `TProxyListener`, and `WireGuardListener` (outer UDP handshake + roaming denial).

**API & Config (`meow-config` & `meow-api`):**

- `listener_client_acl_rejected_on_tun_and_accepted_on_tproxy_and_socket` — validates Class-A error on `type: tun` and acceptance on `mixed`, `tproxy`, and `redir`.
- `api_patch_and_put_disallow_inbound_private_roundtrip` & `put_configs_warns_when_listener_client_acl_or_disallow_private_changes` — `GET /configs`, `PATCH /configs`, and `PUT /configs` round-trip `disallow-inbound-private` and emit the listener restart warning on `disallow-private` / `client-allowed-ips` changes.
- `unauthenticated_controller_rejects_non_loopback_peer_and_allows_ui_and_loopback` — router tested with `ControllerPeerIp(198.51.100.9)` + `Host: 198.51.100.1:9090` returns `401 Unauthorized` on REST/WS/unknown routes and `200 OK` on `/ui` when `secret` is `None`/`""`, returns `200 OK` for `ControllerPeerIp(127.0.0.1)` and Unix-socket requests (no `ControllerPeerIp`), and returns `200 OK` for `ControllerPeerIp(198.51.100.9)` once `Bearer <secret>` is configured.

## Implementation checklist (engineer handoff)

- [x] **S1 (`meow-common`, `meow-listener`, `meow-proxy`)**:
  - [x] Extract cross-platform `local_interface_addrs()` and 30 s TTL `HostAddrCache` into `crates/meow-common/src/net_ifs.rs`; switch `vless.rs` and `tproxy/mod.rs` to use `meow_common::local_interface_addrs`.
  - [x] Add `0.0.0.0/8`, `100.100.100.200`, and `fd00:ec2::254` to `is_host_local_target`, and enforce `HostAddrCache::contains` unconditionally whenever `disallow-inbound-private` or `listeners[].disallow-private` is active (regardless of `allow-inbound-loopback`).
- [x] **S2 (`meow-common`, `meow-tunnel`, `meow-proxy`, `meow-listener`, `meow-config`, `meow-api`)**:
  - [x] Add `#[serde(skip)] pub disallow_private: bool` to `Metadata` (`224 B -> 224 B`, `0 B` delta) and stamp it from `listeners[].disallow-private` across TCP and UDP/XUDP/UoT/WireGuard listener flows.
  - [x] Replace `allow_inbound_loopback: Arc<AtomicBool>` with `DirectPolicyCell` carrying both `allow_inbound_loopback` and `disallow_inbound_private` bits; implement `is_non_global_target` in `DirectAdapter` and `LocalTargetGuard`.
  - [x] Expose `disallow-inbound-private` in `RawConfig`, `GET /configs`, `PATCH /configs`, `PUT /configs`, and subscription refresh rebuilds.
- [x] **S3 (`meow-config`, `meow-listener`, `meow-app`)**:
  - [x] Parse `listeners[].client-allowed-ips` and `listeners[].client-disallowed-ips` into `NamedListener.client_acl: Option<Arc<LanAcl>>` (rejecting `tun`).
  - [x] Wire `with_client_acl` into `VlessListener`, `AnytlsListener`, `ShadowsocksListener` (TCP + `AclUdpSocket`), `WireGuardListener` (`WgActor::drain_wire`), `MixedListener`, and `TProxyListener` (TCP + Linux UDP).
- [x] **S4 (`meow-api`)**:
  - [x] Inject `ControllerPeerIp` on TCP (`external-controller`) and TLS (`external-controller-tls`) connections, emit startup `warn!` on unauthenticated non-loopback binds, and reject non-loopback peers with `401 Unauthorized` across REST/WS/fallback routes while serving `/ui` when `!state.has_secret()`.
- [x] **Docs & Regression Bar**:
  - [x] Update `config.example.yaml` and user configuration docs.
  - [x] Run full `CLAUDE.md` Regression Bar (`cargo fmt`, 3-way `clippy -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc`, unit + integration + `test-alloc` suites) using `/Volumes/CK_Data/rust-target`.
