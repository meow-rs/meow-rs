# System DNS Resolution When `dns.enable` Is `false`

## Status

Implemented (Issue [#1211](https://github.com/meow-rs/meow-rs/issues/1211)).

## Problem Statement

When a configuration omits the `dns:` block or explicitly sets `dns.enable: false`, `meow-config` previously constructed a placeholder `meow_dns::Resolver` backed by hardcoded `8.8.8.8:53` (`DnsConfig` in `parse_dns_with_system_hosts` and `stub_resolver` in `build_config`) and stored it inside a disabled `ResolverSlot` (`ResolverGeneration { resolver, enabled: false }`).

Built-in `DIRECT`, built-in `COMPATIBLE`, `TunnelInner` (`pre_resolve`, `resolve_udp_dst`, `match_rule_route`), `MasqueAdapter` / `WireGuardAdapter` (`destination_dns`), and `ResolverHostHook` still received that `ResolverSlot` and resolved domain names through `slot.read().resolver` without honoring `enabled == false`. As a result:

1. Direct connections in intranet, split-horizon VPN, mDNS/Bonjour, `/etc/hosts`, or air-gapped environments queried `8.8.8.8:53` over plain UDP instead of the host OS/system resolver, breaking private domains and leaking internal queries externally.
2. Users running an HTTP/SOCKS listener without `dns:` enabled saw unexpected outbound UDP traffic to `8.8.8.8:53` for every `DIRECT` domain dial.

## Design Goals

1. **Zero Hardcoded Public DNS Fallbacks**: Eliminate hardcoded `8.8.8.8:53` from disabled-DNS configuration paths (`parse_dns_with_system_hosts` and `build_config`).
2. **Preserve `hosts:` & Address-Family Policy**: When `dns.enable: false`, top-level `hosts:` (subject to `dns.use-hosts`, defaulting to `true`), `ipv6`, and per-node `ip-version` continue to apply identically, while `system_hosts` stays unloaded unless `dns.enable: true` and `dns.use-system-hosts: true` (because the OS resolver already consults `/etc/hosts` natively on standard hosts).
3. **Loop-Free TUN / VPN / Routing-Mark Safety**:
   - On standard desktop/server proxy setups without TUN/VPN socket protection, interface binding, routing marks, custom DNS `SocketFactory`, or explicit platform nameserver overrides, resolve through the OS stub resolver (`meow_common::resolve_host_all_system`, backed by `getaddrinfo` / `tokio::net::lookup_host` or OpenHarmony's protected bootstrap resolver) so `/etc/hosts`, NSS/mDNS, macOS `scutil --dns` scoped resolvers, and enterprise split-DNS work natively.
   - Whenever outbound socket protection is active (`android` / `ios`, `SocketProtector`, `outbound_interface`, `routing_mark != 0`, `global_interface_name`, custom `meow_dns::client::SocketFactory`, or explicit `update_system_nameservers`), bypass `getaddrinfo` (whose OS-managed UDP sockets cannot invoke `protect(fd)` or `SO_MARK` / `IP_BOUND_IF`, risking TUN routing loops) and query platform nameservers via protected `DnsClient::system()`.
4. **Consistent Disabled-Slot Semantics Across All Consumers**:
   - `Resolver::new_system(hosts, use_hosts, ipv6)` constructs a system-backed `Resolver` (`main = [DnsClient::system()]`, `os_fallback = true`).
   - `Resolver::resolve_ips_system(host)` resolves via `hosts:` first and then dispatches to OS resolution or protected `DnsClient::system()`, never querying arbitrary custom `self.main` upstreams even if a caller constructs a disabled `ResolverSlot` around a custom `Resolver` in tests or embeddings.
   - `DirectAdapter`, `MasqueAdapter`, and `WireGuardAdapter` inspect `(gen.resolver, gen.enabled)` atomically under a single `slot.read()` guard: `enabled == true` calls `resolve_ips`, `enabled == false` calls `resolve_ips_system`, and `DirectAdapter::direct_resolver()` returns `None` when `enabled == false`.
   - `Tunnel` (`pre_resolve`, `resolve_udp_dst`, `match_rule_route`), `ResolverHostHook`, and raw DNS wire forwarding (`tun.dns-hijack`, `POST /dns/query`) automatically use `Resolver::new_system` (OS/protected `DnsClient::system()` for IP lookups; `DnsClient::system()` for raw DNS wire queries) instead of `8.8.8.8:53`.
5. **Unchanged Disabled-DNS Guardrails**:
   - `type: dns` outbound adapter still checks `slot.read().enabled` and returns `SERVFAIL` when `dns.enable: false`.
   - `GET /dns/query` REST endpoint still checks `state.dns_enabled()` and returns HTTP 500 `"DNS section is disabled"`.
   - `DirectAdapter` `LocalTargetGuard` still validates every resolved IP returned by `resolve_ips_system` (blocking untrusted inbound dials that resolve to loopback/link-local addresses such as `localhost` or hex IP literals).

## Resolution Flow (`dns.enable: false`)

1. **Static `hosts:` Lookup**:
   - Evaluate `lookup_hosts_entry(host)` when `use_hosts` is `true`.
   - `HostEntry::Addresses(ips)`: if at least one address matches `self.ipv6`, return those addresses immediately; if all static entries belong to a disabled family (e.g., IPv6-only entry when `ipv6: false`), fall through to step 2 using the terminal alias target (or original `host` when unaliased).
   - `HostEntry::Alias(target)`: continue to step 2 with `lookup_host = target`.
2. **System / Protected Platform DNS**:
   - Check `must_use_protected_system_dns()`:
     - `cfg!(any(target_os = "android", target_os = "ios"))`
     - `meow_common::socket_protector().is_some()` (on `android` / `ohos`)
     - `meow_common::outbound_interface().is_some()`
     - `meow_common::routing_mark() != 0`
     - `meow_common::global_interface_name().is_some()`
     - `meow_dns::client::has_custom_socket_factory()`
     - `meow_dns::system::has_explicit_system_nameservers()`
   - **False (standard host mode)**: call `meow_common::resolve_host_all_system(lookup_host, 0)`, canonicalize (`IpAddr::to_canonical`) and deduplicate while preserving OS / RFC 6724 ordering, and filter by `self.ipv6`. Name-resolution negatives (`EAI_NONAME` / `EAI_NODATA` / Windows `WSAHOST_NOT_FOUND..=WSANO_DATA`) map to `Ok(None)`, while errno-backed / local-resource / `NotConnected` / `Unsupported` `io::Error`s propagate intact.
   - **True (protected TUN/VPN/mark mode)**: run under `DialerOpts::global_only()` (so per-node `interface-name` or `brutal` scopes never steer shared DNS sockets):
     - When `self.os_fallback` is `true` (`Resolver::new_system`), execute the `Resolver` cache + singleflight pipeline over `self.main` (`[DnsClient::system()]`).
     - When `self.os_fallback` is `false` (arbitrary `Resolver` wrapped in a disabled `ResolverSlot`), execute `query_pool_set` + `collapse_outcome` over `[Arc::new(DnsClient::system())]` directly so `self.main` is never contacted.

## Verification Matrix

- Unit tests in `meow-dns`:
  - `Resolver::new_system` resolves `localhost` via OS DNS without network egress.
  - `hosts:` exact/wildcard match, domain alias (`alias.test -> localhost`), disabled-family fallthrough, `use_hosts: false`, and `ipv6: false` vs `ipv6: true`.
  - Protected-mode switch (`update_system_nameservers` and `SocketProtector`) routes both `Resolver::new_system` and `resolve_ips_system` (even on a `Resolver` whose `main` points at a dead/blackhole socket) through `DnsClient::system()` without touching `self.main`.
  - Raw DNS wire forwarding (`lookup_ipv4`, `forward_generic`) on `Resolver::new_system` forwards to platform nameservers rather than `8.8.8.8:53`.
- Unit & integration tests in `meow-proxy`, `meow-config`, `meow-tunnel`, and `meow-api`:
  - `DirectAdapter` and `Compatible` (TCP & UDP) with a disabled `ResolverSlot` resolve `localhost` via system DNS, never query a blackhole upstream inside the disabled slot, honor `hosts:` and `ip-version`, and enforce `LocalTargetGuard` against untrusted inbound loopback dials.
  - `MasqueAdapter` and `WireGuardAdapter` `destination_dns` honor `enabled == false` on `ResolverSlot`.
  - `load_config_from_str` with `dns:` omitted and `dns.enable: false` resolves `DIRECT`, `Tunnel` `IP-CIDR` `pre_resolve`, and UDP rule resolution without contacting `8.8.8.8:53`, while `type: dns` (`SERVFAIL`), `GET /dns/query` (HTTP 500), and `PUT /configs` hot-reload (`dns.enable: false -> true -> false`) behave as specified.
