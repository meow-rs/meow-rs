# Spec: WireGuard outbound per-node in-tunnel DNS (Phase-2)

Status: In implementation (2026-12-19)
Owner: proxy/data-path lane
Tracks issue: #1195
User guide: [`docs/wireguard.md`](../wireguard.md)
Cargo feature: `wireguard` (`full`, not `minimal`)

## 1. Motivation and scope

Phase-1 WireGuard outbound (#899) parsed the per-node `dns:` field on
`type: wireguard` (`String` or `Array<String>`), logged a Phase-1 warning,
and resolved destination domains locally outside the tunnel when
`remote-dns-resolve` defaulted to `true`. That behavior had two defects:

1. Split-horizon private zones reachable only inside the WireGuard peer's
   network could not resolve, and public destination queries exited locally
   outside the WireGuard tunnel (leaking query metadata and skewing GeoDNS
   relative to the WireGuard egress).
2. User-facing documentation inaccurately described `remote-dns-resolve: true`
   alone as resolving destination domains inside the tunnel.

In scope:

- Per-node in-tunnel DNS resolution (`wireguard.dns`) routed exclusively
  through the node's own userspace smoltcp + boringtun stack;
- UDP, TCP (including automatic `TC=1` UDP-to-TCP retry), DoT (`tls://`),
  DoH (`https` nameserver scheme, HTTP/1.1 and HTTP/2), and (when `quic-dns`
  is compiled in) DoQ (`quic://`) and DoH3 (`?h3=prefer` / `?h3=true`)
  upstreams inside the tunnel;
- Two-tier cycle-free in-tunnel bootstrap for hostname DNS upstreams when at
  least one IP-literal DNS upstream is present on the same node;
- Accurate 2x2 `(remote-dns-resolve, dns)` semantics across TCP and UDP dials,
  including split-horizon override of locally pre-resolved `dst_ip` while
  preserving `DnsMode::Mapping` client-dialed IPs;
- Endpoint (`server`) bootstrap isolation from inner `tunnel_dns`;
- `terminal_is_local_resolution` accuracy and wrapper forwarding
  (`WrappedProxy`, `ChainedProxy`) for `RulesDialer` (`dns.respect-rules`);
- Synchronized connection-pool teardown on `reset_sessions`;
- Truthful documentation, warnings, and migration notes.

Out of scope: intercepting raw inner port-53 traffic without a listener
(`type: dns` and `tun.dns-hijack` already cover inbound DNS termination),
routing global `dns.nameserver` implicitly through a WireGuard node's `dns:`
list unless explicitly targeted via `#PROXY` / `?proxy=` or
`dns.respect-rules`, kernel `ip-stack: system`, and AmneziaWG.

## 2. Configuration matrix and validation contract

### 2.1 `(remote-dns-resolve, dns)` 2x2 matrix

`remote-dns-resolve` defaults to `true`. `dns` accepts an optional string or
list of strings (`None`, `null`, or `[]` means empty).

| `remote-dns-resolve` | `dns` | Runtime behavior | Parse-time warning |
| --- | --- | --- | --- |
| `true` | non-empty | Named destinations resolve **inside the WireGuard tunnel** via a per-node `meow_dns::Resolver` (`tunnel_dns`) whose upstream sockets traverse the node's smoltcp stack. | None |
| `true` | empty / absent | Named destinations resolve **locally** outside the tunnel through the live tunnel destination DNS cell (`DnsOutboundCell`, or the injected `HostResolver` / system fallback in standalone adapter construction), then connect to the resolved IP through the tunnel. | None |
| `false` | empty / absent | Only IP-literal destinations (`metadata.dst_ip` or IP-literal `metadata.host`) are dialed. Domain-only TCP and UDP dials fail closed before `ensure_pump()` with `MeowError::Dns`. | None |
| `false` | non-empty | All `dns` entries are still validated fail-fast at construction/parse time, no `tunnel_dns` is built, and dials enforce the `remote-dns-resolve: false` IP-literal-only contract. | Warn once: `wireguard {name}: 'dns' has no effect when 'remote-dns-resolve' is false` |

### 2.2 `wireguard.dns` entry validation (Class A fail-fast)

Both `meow-config` (`parse_wireguard_with_destination`) and programmatic
`WireGuardAdapter::new` validate every `config.dns` string through
`meow_dns::NameServerEntry::parse` and
`Resolver::try_build_single_resolver_with_proxy`:

1. **Syntax & feature gates**: malformed URLs, empty strings (`dns: ""` or an
   empty element), unknown schemes, disabled `encrypted` (DoT / DoH) or
   disabled `quic-dns` (DoQ / DoH3 `?h3=true|prefer`) return a hard
   configuration error naming the entry and (where applicable) the missing
   Cargo feature — never panicking inside `Resolver`.
2. **No nested proxy tags**: entries carrying `#PROXY` or `?proxy=`
   (`entry.proxy.is_some()`) are rejected; per-node `wireguard.dns` is
   implicitly scoped to its owning WireGuard tunnel.
3. **Unsupported pseudo-upstreams**: `system` (`NameServerUrl::System`) and
   `rcode://` (`NameServerUrl::RCode`) are rejected because they do not
   represent reachable in-tunnel recursive servers.
4. **Tunnel reachability of IP-literal upstreams**: every IP-literal upstream
   (`HostOrIp::Ip(ip)`) must satisfy `check_tunnel_target(SocketAddr::new(ip, port))`
   at construction time — its address family must have a configured tunnel
   interface address (`ip` for IPv4, `ipv6` for IPv6) and `ip` must fall
   within effective `allowed-ips`. Misconfigured unreachable upstreams fail
   at config load instead of blackholing every domain dial at runtime.
5. **Two-tier hostname upstream bootstrap**:
   - If any entry uses a hostname (`HostOrIp::Host(_)`), the same node's
     `dns:` list must contain at least one valid IP-literal entry; otherwise
     construction fails with a hard error explaining that an IP-literal sibling
     entry is required for in-tunnel bootstrap.
   - When both IP-literal and hostname entries are present, construction builds
     `bootstrap_dns: Arc<meow_dns::Resolver>` from **only** the IP-literal
     entries over a `WgTunnelTransport` with `bootstrap_dns: None`, and wires
     `Some(bootstrap_dns)` into the primary `WgTunnelTransport` serving
     `tunnel_dns`. Hostname upstreams resolve strictly inside the tunnel in a
     two-tier DAG with zero cycles and zero host-OS DNS leakage.

## 3. Ownership, concurrency and cycle-free architecture

### 3.1 `WireGuardCore` split

To avoid `Arc` reference cycles between `WireGuardAdapter` and the
`DnsClient`s inside `tunnel_dns`, the transport/pump state is factored into
`WireGuardCore`:

```
WireGuardAdapter
 ├── core: Arc<WireGuardCore>
 ├── tunnel_dns: Option<Arc<meow_dns::Resolver>>
 │    └── DnsClient -> proxy: Arc<WgTunnelTransport>
 │                      ├── core: Arc<WireGuardCore>
 │                      └── bootstrap_dns: Option<Arc<meow_dns::Resolver>>
 │                           └── DnsClient -> proxy: Arc<WgTunnelTransport { core, bootstrap_dns: None }>
 ├── bootstrap_dns: Option<Arc<meow_dns::Resolver>>
 └── destination_dns: Option<meow_dns::DnsOutboundCell>
```

The ownership graph is a strict DAG. Dropping `WireGuardAdapter` drops
`tunnel_dns` and `bootstrap_dns`, which drops every `WgTunnelTransport` and
releases the final `Arc<WireGuardCore>`, running `PumpHandle::drop` (`Shutdown`
+ task detach).

### 3.2 Endpoint bootstrap vs. inner DNS namespace isolation

1. **Outer WireGuard endpoint (`config.server`)**: `WireGuardCore::ensure_pump`
   and `bind_via_dialer` resolve `config.server` exclusively via
   `WireGuardCore::resolve_checked` (`self.resolver` hook -> global
   `HostResolver` -> platform `getaddrinfo`), obeying the node's outer
   `DialerOpts` (`ip-version`, `routing-mark`, `interface-name`). Endpoint
   resolution **never** consults `tunnel_dns` or `destination_dns`, preventing
   chicken-and-egg recursion when the pump is cold or respawning.
2. **Local inner destination DNS (`remote-dns-resolve: true`, `dns` empty)**:
   Uses `destination_dns` (`DnsOutboundCell`, wired by `meow-config` for both
   static and provider nodes so hot-reloaded resolver generations apply
   immediately), falling back to `WireGuardCore::resolve_checked` when
   `destination_dns` is unbound (standalone programmatic/unit-test construction).
   Inner destination lookups run with `DialerOpts.ip_version = Dual` so the
   outer endpoint's `ip-version` does not filter inner tunnel families.
3. **In-tunnel destination DNS (`remote-dns-resolve: true`, `dns` non-empty)**:
   `tunnel_dns` is constructed via `Resolver::from_clients(clients, has_ipv6)`
   with `DnsMode::Normal`, `use_hosts: false`, an isolated 4096-entry
   `DnsCache`, singleflight deduplication, and `ipv6 = config.ipv6.is_some()`.
   Queries invoke `Resolver::resolve_ips_direct(host)` (bypassing the
   process-wide `in_dns_via_proxy_dial()` fence) so that even when
   `WireGuardAdapter` itself is dialed as a `#PROXY` / `?proxy=` /
   `respect-rules` carrier for an outer DNS lookup, `tunnel_dns` still queries
   its in-tunnel upstreams over `WgTunnelTransport` rather than falling back to
   `tokio::net::lookup_host`.

### 3.3 `WgTunnelTransport` and `udp: false` independence

`WgTunnelTransport` is a private `Proxy` + `ProxyAdapter` implementation
backing `tunnel_dns` (and `bootstrap_dns`):

- `support_udp(&self)` is unconditionally `true`. `WireGuardCore::bind_udp_raw`
  allocates a smoltcp UDP socket without checking `config.udp`. Consequently,
  a WireGuard node configured with `udp: false` rejects user `dial_udp` calls
  with `MeowError::UdpNotSupported` while still permitting `tunnel_dns` to send
  in-tunnel UDP, DoQ, and DoH3 DNS queries for TCP flows.
- `DnsClient` instances built for `WgTunnelTransport` enable domain-target UDP
  (`with_domain_udp(true)`), so plain UDP hostname upstreams
  (`udp://dns.internal.example:53`) resolve via `bootstrap_dns` inside
  `WgTunnelTransport::dial_udp` and exchange real UDP datagrams (with standard
  in-tunnel TCP retry on `TC=1`) instead of forcing TCP-only framing.
- For TCP dials (`tcp://`, DoT, DoH, and `TC=1` fallback),
  `WgTunnelTransport::dial_tcp` tries all tunnel-eligible resolved candidates
  in order until one smoltcp TCP handshake succeeds.

### 3.4 `reset_sessions` teardown

`WireGuardAdapter::reset_sessions` atomically bumps `core.pump_gen`, drops the
active `PumpHandle`, **and** calls `Resolver::reset_connections()` on both
`tunnel_dns` and `bootstrap_dns` (if present). Pooled in-tunnel TCP, DoT,
DoH/H2, and DoQ/DoH3 connections are retired immediately so subsequent lookups
never write into streams belonging to a torn-down smoltcp instance.

## 4. Destination precedence, candidate filtering and UDP pinning

### 4.1 `host` vs `dst_ip` precedence

Let `has_domain_host(metadata)` be
`!metadata.host.is_empty() && metadata_ip_literal(&metadata.host).is_none()`.

1. **In-tunnel DNS active (`tunnel_dns.is_some()`)**:
   - When `has_domain_host(metadata)` holds **and**
     `!(metadata.dns_mode == DnsMode::Mapping && metadata.dst_ip.is_some())`,
     `WireGuardAdapter` resolves `metadata.host` through `tunnel_dns`,
     **overriding** any locally pre-resolved `metadata.dst_ip` (such as from
     `IP-CIDR` / `GEOIP` rule evaluation in `DnsMode::Normal` or `FakeIp`).
     This matches `DirectAdapter` with `direct-nameserver` and guarantees
     split-horizon private answers and tunnel-side GeoDNS consistency.
   - Under `DnsMode::Mapping` (redir-host / DNS snooping where the client
     application already chose and dialed a concrete IP and `Tunnel` recovered
     `metadata.host` from the reverse table), `metadata.dst_ip` is honored
     verbatim so connection destination identity matches what the client dialed.
   - Otherwise, `metadata.dst_ip` or IP-literal `metadata.host` is used
     directly.
2. **No in-tunnel DNS (`tunnel_dns.is_none()`)**:
   - `metadata.dst_ip` or IP-literal `metadata.host` wins immediately.
   - If only a domain `metadata.host` is present:
     - `remote_dns_resolve == false` returns
       `Err(MeowError::Dns("wireguard {name}: domain target {host} but remote-dns-resolve is off"))`
       on **both** `dial_tcp` and `dial_udp` (note: `MeowError::Dns` is not a
       capability error, so `TunnelInner::dial_udp_with_literal_retry_routed`
       does not silently fall back to local DNS resolution).
     - `remote_dns_resolve == true` resolves locally on `dial_tcp` via
       `destination_dns` (or `core.resolve_checked`), while `dial_udp` with
       `domain_udp_target().is_some()` returns `MeowError::NotSupported` so the
       tunnel's UDP literal-retry path resolves locally once and redials with
       `dst_ip`.

### 4.2 Candidate filtering against tunnel capabilities

When resolving a hostname (via `tunnel_dns`, `bootstrap_dns`, or local
`destination_dns`), answers are filtered against the tunnel's configured
capabilities rather than taking `.next()` blindly:

- An address `ip` is eligible iff `allowed.iter().any(|net| net.contains(&ip))`
  **and** `config.tunnel_addr_for(ip).is_some()`.
- For example, on an IPv4-only WireGuard tunnel (`ip` set, `ipv6` unset), a
  dual-stack `[AAAA, A]` answer selects the `A` record instead of failing with
  `NotSupported`.
- On `dial_tcp`, eligible candidates are tried in resolver order (IPv4-first as
  returned by `meow-dns`); if no candidate is eligible despite a non-empty DNS
  answer, the adapter classifies the error accurately:
  `MeowError::NotSupported` when excluded solely by missing tunnel address
  family (preserving group member health), or `MeowError::Proxy` when excluded
  by `allowed-ips`.

### 4.3 `PinnedWgPacketConn` for UDP domain targets

When `WireGuardAdapter::dial_udp` resolves a domain via `tunnel_dns` (either
because `metadata.domain_udp_target().is_some()` on lazy SOCKS5-UDP / XUDP or
because `tunnel_dns` overrode a locally pre-resolved `metadata.dst_ip`), it
checks `check_tunnel_target(peer)`, binds a smoltcp UDP socket via
`bind_udp_raw()`, and returns `PinnedWgPacketConn { inner, peer }`:

- `write_packet(buf, _addr)` sends every datagram on this association to
  `&self.peer` (ignoring the caller's `0.0.0.0:port` domain placeholder or
  stale locally pre-resolved `SocketAddr`).
- `read_packet(buf)` forwards datagrams from `self.peer` (canonicalized) and
  drops unrelated sources.
- `local_udp_destination(_requested)` returns `Some(self.peer)`, enabling
  accurate reply-source attribution for FakeIP / SOCKS5-UDP / XUDP inbounds
  and `QuicUpstream` path verification.

### 4.4 `terminal_is_local_resolution` and wrapper forwarding

`WireGuardAdapter` overrides:

```rust
fn terminal_is_local_resolution(&self, _metadata: &Metadata) -> bool {
    self.tunnel_dns.is_none()
}
```

Both `WrappedProxy` and `ChainedProxy` in `meow-config` forward
`terminal_is_local_resolution` to their inner adapter (fixing a latent wrapper
shadowing gap where `ProxyAdapter`'s default match on `AdapterType::WireGuard`
always returned `true`).

Effect on `RulesDialer` (`dns.respect-rules: true`):

- WireGuard node **with** `tunnel_dns`: `terminal_is_local == false`, so
  `RulesDialer` retains `metadata.host` and clears the external bootstrap
  `dst_ip`, allowing `WireGuardAdapter` to resolve the upstream DNS hostname
  inside the WireGuard tunnel.
- WireGuard node **without** `tunnel_dns`: `terminal_is_local == true`,
  preserving existing pre-resolved literal IP behavior.

## 5. Verification and documentation contract

Required automated test coverage:

1. **Config & constructor validation**:
   - `(remote-dns-resolve, dns)` 2x2 warning and acceptance behavior (`dns: []`
     vs `dns: ""`, `remote-dns-resolve: false` warning text, removal of the
     Phase-1 ignore warning when `remote-dns-resolve: true`);
   - Rejection of `#PROXY`, `?proxy=`, `system`, `rcode://`, malformed entries,
     IP-literal upstreams outside `allowed-ips` or missing `ip`/`ipv6` family,
     and hostname upstreams without an IP-literal bootstrap sibling;
   - Feature-gated rejection (never panic) when `encrypted` or `quic-dns` is
     absent.
2. **Real-wire two-peer WireGuard integration (`wireguard_integration.rs`)**:
   - In-tunnel UDP DNS (`10.99.0.1`) and TCP DNS (`tcp://10.99.0.1:53`), plus
     truncated UDP (`TC=1`) automatic retry over in-tunnel TCP;
   - In-tunnel DoT (`tls://10.99.0.1:853#dns.internal.example`) and DoH
     (port 443 `/dns-query#dns.internal.example`) over BoringSSL;
   - Two-tier in-tunnel bootstrap of a hostname encrypted upstream
     (`tls://dns.internal.example:853`) via a sibling IP-literal entry
     (`10.99.0.1`) with zero host DNS queries;
   - Split-horizon override of locally pre-resolved `metadata.dst_ip` under
     `DnsMode::Normal` / `DnsMode::FakeIp` vs preservation of `metadata.dst_ip`
     under `DnsMode::Mapping`;
   - Fence immunity when `WireGuardAdapter` is dialed inside
     `dns_via_proxy_dial_scope` (no OS DNS leak);
   - `udp: false` node succeeding on in-tunnel UDP DNS for TCP flows while
     refusing user `dial_udp` with `UdpNotSupported`;
   - Single-stack (`ip` only) `[AAAA, A]` candidate filtering and `allowed-ips`
     filtering;
   - User UDP domain flow (`domain_udp_target`) resolving in-tunnel via
     `PinnedWgPacketConn` (`local_udp_destination` attested), and
     `remote-dns-resolve: false` failing closed on UDP domain targets;
   - `reset_sessions()` flushing pooled in-tunnel TCP/DoT DNS connections
     alongside the pump;
   - `terminal_is_local` returning `false` through `WrappedProxy` and
     `ChainedProxy` when `tunnel_dns` is active, and `true` otherwise.

Documentation updates required in lockstep:

- `docs/wireguard.md`
- `docs/migration-from-go-mihomo.md`
- `website/guide/proxies.md`
- `CHANGELOG.md` (`[Unreleased]`)
