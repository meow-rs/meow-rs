# DNS Reverse-Cache Snooping Inbound & Mode Isolation (Issue #1208)

Status: Implemented  
Scope: `meow-common`, `meow-tunnel`, `meow-listener`

## 1. Problem Statement

`DnsCache::merge_family` (`crates/meow-dns/src/cache.rs`) populates the `reverse: LruCache<IpAddr, ReverseEntry>` (`IP -> domain`) table on every forward DNS resolution (`REVERSE_TTL_FLOOR = 600s`) regardless of `DnsMode`.

That reverse mapping is intended strictly for **DNS snooping (`redir-host` / `DnsMode::Mapping`, and real-IP `fake-ip-filter` bypasses under `DnsMode::FakeIp`) on transparent L3/L4 inbounds** (`Tun`, `Redir`, `TProxy`), where the local OS or a LAN gateway client resolved `domain -> IP` through `meow-rs` and then opened a bare-IP socket without proxy-protocol target metadata.

Prior to this change, both `TunnelInner` and `meow-listener` consulted `resolver.reverse_lookup(ip)` unconditionally outside the configured `fake-ip-range`:

1. **`TunnelInner::pre_handle_metadata_with_provenance`** (`crates/meow-tunnel/src/tunnel.rs`):
   - Rewrote any empty-`host` flow (`metadata.dst_ip = Some(ip)`, `metadata.host.is_empty()`) using `resolver.reverse_lookup(ip)` without checking `dns.enable` (`ResolverGen.enabled`), `resolver.mode().mapping_enabled()`, or `metadata.conn_type`.
2. **Listener pre-sniff hooks** (`crates/meow-listener/src/tproxy/mod.rs` and `crates/meow-listener/src/sniffer.rs::prefill_host`, called from `tun/mod.rs`, `tun/udp.rs`, and `wireguard/actor.rs`):
   - Looked up `resolver.reverse_lookup(ip)` unconditionally before `SnifferRuntime`, bypassing `dns.enable`, `DnsMode`, and `ConnType` checks, and failed to stamp `metadata.dns_mode = DnsMode::Mapping` when pre-filling a snooped host.
3. **`TunnelInner::needs_sniffed_name`** (`crates/meow-tunnel/src/tunnel.rs`):
   - Treated any `resolver.reverse_lookup(ip).is_some()` hit on `198.18.0.0/15` (`is_benchmarking_ip`) outside `in_fake_ip_range` as already named, skipping `sniff_unnamed` foreign-fake-IP rescue even on flows that should not snoop `DnsCache::reverse`.

### 1.1 Security & Routing Consequences

- **Cross-connection / cross-tenant domain spoofing on explicit & server inbounds**:
  - On multi-user server deployments (`VLESS`, `AnyTLS`, `Shadowsocks`, `WireGuard`) or explicit proxy listeners (`SOCKS5`, `HTTP`, `Mixed`), Client A connects by domain `attacker.example` (or any domain whose authoritative DNS returns `203.0.113.10`, an IP shared with `trusted.example` or a raw IP target). Forward resolution records `reverse[203.0.113.10] = attacker.example` for at least 10 minutes.
  - When Client B connects directly to bare IP `203.0.113.10` (with empty `metadata.host`), `reverse_lookup` stamps `metadata.host = "attacker.example"`.
  - Downstream `DOMAIN` / `DOMAIN-SUFFIX` / `GEOSITE` rules, `TrafficLedger` host attribution, REST API `/connections` snapshots, and named-host proxy forwarding (`DirectAdapter`, `DialerProxyAdapter`, remote proxy target authorities when `dns_mode` was left `Normal`) operate on Client A's domain name.
- **`DnsMode::Normal` & `dns.enable: false` contract violation**:
  - Even when `dns.enhanced-mode: normal` or `dns.enable: false` is configured, internal forward resolutions (outbound proxy server resolution, health checks, rule/provider fetches) still populate `Resolver`'s `DnsCache::reverse`, silently mutating subsequent bare-IP flows and short-circuiting `sniffer.parse-pure-ip: true` TLS/HTTP/QUIC sniffing on `TProxy` and `TUN`.

## 2. Threat Model & Design Contract

### 2.1 Inbound Classification (`ConnType::supports_dns_snooping`)

`meow_common::ConnType` defines `pub const fn supports_dns_snooping(self) -> bool`:

| `ConnType` Variants | `supports_dns_snooping()` | Rationale |
| --- | --- | --- |
| `Tun`, `Redir`, `TProxy` | `true` | Transparent kernel/L3 capture inbounds where sockets carry only `(dst_ip, dst_port)` and rely on prior DNS snooping (`redir-host` / `fake-ip-filter`) to recover hostname context. Matches `app_lookup` local transparent inbound classification. |
| `Http`, `Https`, `Socks4`, `Socks5`, `Shadowsocks`, `Vmess`, `Vless`, `Trojan`, `Tuic`, `Hysteria2`, `Anytls` | `false` | Explicit proxy and authenticated server protocols whose wire header explicitly encodes whether the client requested a domain name (`ATYP=DOMAIN`) or a bare IP literal (`ATYP=IPV4/IPV6`). |
| `WireGuard` | `false` | Multi-peer authenticated L3 server inbound (`listeners: - type: wireguard`, treated as untrusted multi-peer source in `DirectAdapter::is_untrusted_inbound_source`). Peers sharing one `Tunnel` must not cross-pollinate `DnsCache::reverse` host labels onto another peer's bare-IP packets. (Fake-IP literals inside `fake-ip-range` continue to work when peers use `meow-rs` Fake-IP DNS; see §2.2.) |
| `Tunnel`, `Inner` | `false` | Static port-forward (`L4` target fixed by config) and kernel-internal probes/fetches (`Inner`). |

### 2.2 Fake-IP Range vs. Reverse-Cache Snooping Matrix

`TunnelInner` snapshots `(Arc<Resolver>, bool)` atomically under a single `ResolverSlot` read lock (`resolver_state()`) so hot-reloads via `Tunnel::set_resolver(resolver, enabled)` cannot tear `resolver` and `enabled` across checks.

Define:

```rust
fn can_snoop_reverse_cache(
    dns_enabled: bool,
    resolver: &Resolver,
    conn_type: ConnType,
) -> bool {
    dns_enabled && resolver.mode().mapping_enabled() && conn_type.supports_dns_snooping()
}
```

where `DnsMode::mapping_enabled()` is `matches!(self, DnsMode::Mapping | DnsMode::FakeIp)`.

For an inbound flow with empty `metadata.host` and `dst_ip = Some(ip)` (canonicalized via `ip.to_canonical()`):

| `dns_enabled` | `resolver.in_fake_ip_range(ip)` | `resolver.mode()` | `conn_type.supports_dns_snooping()` | Behavior |
| --- | --- | --- | --- | --- |
| `false` | any | any | any | **No lookup**: `metadata.host` remains empty, `dst_ip` preserved. |
| `true` | `true` (`FakeIp` mode only; `in_fake_ip_range` is `false` otherwise) | `FakeIp` | **any** (`true` or `false`) | **Fake-IP range resolution preserved across all inbounds**: explicit-proxy (`SOCKS5`, `HTTP`), `WireGuard`, and transparent clients configured to query `meow-rs` Fake-IP DNS connect to synthetic `198.18.x.y` / `fc00::/18` addresses. Pool entries (`FakeIp`) and in-range static/hosts entries (`FakeRangeCacheHit`, #1074) resolve `host` and clear synthetic `dst_ip = None`; unmapped synthetic addresses fail closed with `FakeIpUnmapped`. |
| `true` | `false` | `Normal` | any | **No reverse-cache snooping**: `metadata.host` remains empty; `SnifferRuntime` (`parse-pure-ip: true`) is not short-circuited by stale DNS cache entries. |
| `true` | `false` | `Mapping` or `FakeIp` | `false` (`Vless`, `Anytls`, `Shadowsocks`, `Socks5`, `Http`, `WireGuard`, `Tunnel`, `Inner`, ...) | **No reverse-cache snooping**: bare-IP flows keep `metadata.host` empty and cannot be poisoned by other clients' DNS resolutions. |
| `true` | `false` | `Mapping` or `FakeIp` | `true` (`Tun`, `Redir`, `TProxy`) | **Snooped mapping hit**: if `resolver.reverse_lookup(ip)` returns a valid host (`is_valid_host`), sets `metadata.host = host`, sets `metadata.dns_mode = DnsMode::Mapping`, and preserves `metadata.dst_ip = Some(ip)`. (Covers both `enhanced-mode: redir-host` and `fake-ip-filter` real-IP resolutions under `enhanced-mode: fake-ip`.) |

### 2.3 Unified Pre-Sniff & Post-Sniff Pipeline (`prefill_inbound_host` & `SnifferRuntime`)

All listener pre-sniff reverse lookups (`tproxy/mod.rs`, `tun/mod.rs` system & lwIP stacks, `tun/udp.rs`, and `wireguard/actor.rs`) route through a single entrypoint: `TunnelInner::prefill_inbound_host(&self, metadata: &mut Metadata)` (removing `meow_listener::sniffer::prefill_host` and `listener-wireguard`'s direct `meow-dns` dependency).

1. **Before `SnifferRuntime` (`TunnelInner::prefill_inbound_host`)**:
   - No-op if `!metadata.host.is_empty()`, `metadata.dst_ip.is_none()`, or `!dns_enabled`.
   - Inside `resolver.in_fake_ip_range(ip)`: pre-populates `metadata.host` (if valid) while leaving `metadata.dst_ip` intact so post-sniff `pre_handle_metadata_with_provenance` still executes its authoritative Fake-IP pool / `FakeRangeCacheHit` / `FakeIpUnmapped` / `sniff_host` cleanup.
   - Outside `resolver.in_fake_ip_range(ip)`: pre-populates `metadata.host` **and** stamps `metadata.dns_mode = DnsMode::Mapping` **only** when `can_snoop_reverse_cache(dns_enabled, &resolver, metadata.conn_type)` holds.
   - Consequence for `SnifferRuntime`:
     - Under `DnsMode::Normal`, `prefill_inbound_host` leaves `metadata.host` empty on `TProxy`/`Tun`, so `sniffer.parse-pure-ip: true` inspects TLS SNI / HTTP Host / QUIC Initial as configured instead of being short-circuited by `DnsCache::reverse`.
     - Under `DnsMode::Mapping` / `FakeIp` on `TProxy`/`Tun`, `prefill_inbound_host` populates `metadata.host` and stamps `DnsMode::Mapping` so `parse-pure-ip: true` skips already-named flows while `force-domain` / `skip-domain` lists match against the snooped domain.
2. **Inside `SnifferRuntime::maybe_apply_sniff`**:
   - When `override-destination: false` (default), sniffed protocol authority is stored in `metadata.sniff_host`; `metadata.host` and `metadata.dns_mode` remain unchanged.
   - When `override-destination: true` and sniffing extracts `host`: if `metadata.dns_mode == DnsMode::Mapping` and `!metadata.host.eq_ignore_ascii_case(&host)` (e.g. `parse-pure-ip: false` or `force-domain` overrode a stale snooped label with a distinct TLS SNI / HTTP Host), `metadata.dns_mode` resets to `DnsMode::Normal` so downstream adapters (`DirectAdapter::is_named`, `DialerProxyAdapter`, `WireGuardAdapter`) honor the overridden hostname rather than treating it as a passive snooped label.
3. **Inside `ConnNotes::scope` (`TunnelInner::pre_handle_metadata_with_provenance`)**:
   - Outside `in_fake_ip_range(ip)`:
     - If `prefill_inbound_host` already snooped the flow (`metadata.dns_mode == DnsMode::Mapping && !metadata.host.is_empty()`), emits the `conn_note!(Dns, ...)` diagnostic inside the active `ConnNotes::scope` and marks `snooped = true` **without** a redundant second `RwLock` + LRU `reverse_lookup` call.
     - Otherwise, if `metadata.host.is_empty() && can_snoop_reverse_cache(dns_enabled, &resolver, metadata.conn_type)`, performs the single `reverse_lookup` and sets `metadata.host`, `metadata.dns_mode = DnsMode::Mapping`, and `snooped = true`.
4. **`TunnelInner::needs_sniffed_name` Consistency**:
   - Inside `dns_enabled && resolver.in_fake_ip_range(ip)`: returns `!resolver.is_fake_ip(ip) && resolver.reverse_lookup(ip).is_none()`.
   - Outside: returns `is_benchmarking_ip(ip) && !(can_snoop_reverse_cache(dns_enabled, &resolver, metadata.conn_type) && resolver.reverse_lookup(ip).is_some())`, ensuring foreign `198.18.0.0/15` literals on non-snooping flows still get rescued via `sniff_unnamed`.

## 3. Footprint & Hot-Path Budget Impact

- **ADR-0011 Struct Layouts**: `0 B` delta across `Metadata` (`224 B`), `ConnectionInfo` (`120 B`), `UdpSession` (`40 B`), `CacheEntry` (`72 B`), and `ReverseEntry` — no struct fields added or widened.
- **ADR-0008 Hot-Path Allocations**: Zero heap allocations added; non-snooping flows (`Normal` mode, explicit proxies, server inbounds) now skip `DnsCache::reverse` mutex acquisition and `String` cloning completely, and snooped `TProxy`/`Tun` flows with sniffer enabled eliminate the duplicate `reverse_lookup` across pre-sniff and `pre_handle_metadata`.

## 4. Verification Matrix

1. **`meow-common` unit tests**:
   - Exhaustive 17-variant `ConnType::supports_dns_snooping` table test (`Tun | Redir | TProxy` -> `true`; all other 14 variants -> `false`).
2. **`meow-tunnel` unit & multi-client poisoning regression tests**:
   - Cross-client cache-poisoning regression across non-transparent `ConnType`s (`Http`, `Https`, `Socks4`, `Socks5`, `Shadowsocks`, `Vmess`, `Vless`, `Trojan`, `Tuic`, `Hysteria2`, `Anytls`, `WireGuard`, `Tunnel`, `Inner`) in both `DnsMode::Mapping` and `DnsMode::FakeIp` (`fake-ip-filter` real IP): Client A resolves `attacker.example -> 203.0.113.10`; Client B's bare-IP TCP/UDP flow to `203.0.113.10` retains `host == ""`, `dns_mode == DnsMode::Normal`, and `DOMAIN,attacker.example` rule immunity.
   - Transparent inbounds (`Tun`, `Redir`, `TProxy`) continue to snoop `203.0.113.10 -> trusted.example` (`dns_mode == DnsMode::Mapping`, `dst_ip` preserved) in `DnsMode::Mapping` and `DnsMode::FakeIp` (`fake-ip-filter`), but **not** in `DnsMode::Normal` and **not** when `dns.enable == false` (including after `Tunnel::set_resolver(resolver, false)` hot-reload).
   - Fake-IP pool (`198.18.x.y`) and `FakeRangeCacheHit` static hosts inside `in_fake_ip_range` continue to resolve across `Socks5`, `Http`, `WireGuard`, and `Tun` when `dns_enabled == true`, and stop when `Tunnel::set_resolver(..., false)` disables DNS.
   - `prefill_inbound_host` -> `pre_handle_metadata` pipeline preserves `ConnNotes` diagnostics and `snooped` foreign-benchmark-IP retention without double lookup.
   - `needs_sniffed_name` rescues `198.18.1.220` on non-transparent or `DnsMode::Normal` flows even when `198.18.1.220` sits in `DnsCache::reverse`.
3. **`meow-listener` tests**:
   - `SnifferRuntime::maybe_apply_sniff`: `override-destination: true` overriding a snooped `DnsMode::Mapping` host resets `dns_mode` to `DnsMode::Normal`, while matching host or `override-destination: false` preserves `DnsMode::Mapping`.
   - `TProxy` pre-sniff test: under `DnsMode::Normal`, a warm `DnsCache::reverse` entry does **not** pre-fill `metadata.host` or short-circuit `parse-pure-ip: true` TLS SNI extraction; under `DnsMode::Mapping`, `prefill_inbound_host` populates `metadata.host` and `DnsMode::Mapping`.
   - `WireGuard` / explicit listener routing test confirming bare-IP flows ignore poisoned `DnsCache::reverse` entries while Fake-IP pool destinations still route by domain.
