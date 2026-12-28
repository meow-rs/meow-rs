# Tailscale & Headscale Native Integration Specification

- **Status**: Accepted Specification
- **Target Path**: `docs/specs/tailscale.md`
- **Baseline**: `meow-rs` `v0.33.3` (`rust-version = "1.91"`, Edition `2021`, MIT)
- **Related Specs & ADRs**:
  - `docs/specs/proxy-wireguard-server.md` (multi-peer `receiver_idx >> 8` demux, AnyIP `smoltcp` actor, inner UDP flow table)
  - `docs/specs/proxy-wireguard-dns.md` (cycle-free in-tunnel `Resolver` via `resolve_ips_direct`, FakeIP pre-resolve override)
  - `docs/specs/proxy-masque.md` (persistent identity enrollment & key-state lifecycle)
  - `docs/adr/0001-meow-transport-crate.md` (single BoringSSL transport layer)
  - `docs/adr/0006-m2-benchmark-methodology.md` & `docs/adr/0007-m2-footprint-budget.md` (throughput & stripped binary caps: `18 MiB` `aarch64-musl`, `20 MiB` `x86_64-musl`, `8.5 MiB` `minimal`)
  - `docs/adr/0008-m2-allocator-audit.md` & `docs/adr/0011-m2-footprint-targets.md` (zero per-relay-setup heap allocation; frozen byte sizes on `Metadata`, `ConnectionInfo`, `UdpSession`, `CacheEntry`)
  - `docs/adr/0009-cleanup-scope.md` (15-crate `crates.io` lockstep workspace boundary policy)
  - `docs/adr/0014-logbook.md` (durable operational event log without destination leakage)

## 1. Problem Statement & Motivation

Users of `meow-rs` across OpenWrt routers, Linux/macOS/Windows desktops, and mobile clients (`meow-android` and `meow-ios`) increasingly combine rule-based Internet proxying with private mesh overlay networks powered by Tailscale or self-hosted Headscale. Running an external `tailscaled` daemon alongside a transparent proxy or TUN engine introduces severe structural failures across every target platform:

1. **Mobile Single-VPN Hard Wall (Android & iOS/tvOS)**: Non-rooted Android (`VpnService`) and iOS/iPadOS/tvOS (`NEPacketTunnelProvider`) permit only one active VPN tunnel process at the OS level (`MetaCubeX/mihomo#3203`, `MetaCubeX/mihomo#1571`). Furthermore, Tailscale's iOS app runs its LocalAPI inside a private Network Extension container unreachable by third-party apps. Native in-process Tailscale execution inside `meow-rs` is the **only** way to use Tailnet resources and proxy rules simultaneously on non-rooted mobile devices.
2. **Linux / OpenWrt Policy-Routing & `fwmark` Collisions**: Stock `tailscaled` installs fixed-priority policy rules `5210` (`fwmark 0x80000/0xff0000 lookup main`), `5230` (`lookup default`), `5250` (`unreachable`), and `5270` (`lookup 52`) even when `--netfilter-mode=off` is set (`vernesong/OpenClash#2391`, `tailscale/tailscale#21146`), and injects IPv6 routes directly into `main` (`table 254`, `tailscale/tailscale#10974`). Any firewall mark bit overlap triggers rule `5250` (`unreachable`), blackholing peer traffic, while competing with `meow-rs` TUN policy rules (`9200–9205` in `crates/meow-listener/src/tun/policy_route.rs`) and OpenWrt TPROXY marks (`0x2333` / `0x2537`).
3. **DNS Hijacking, FakeIP Leaks & CGNAT Blackholes**: Redirecting LAN `:53` to FakeIP (`198.18.0.0/15`) breaks external `tailscaled` MagicDNS (`100.100.100.100`) and control-plane resolution (`anasfanani/magisk-tailscaled#5`). Conversely, routing blanket `IP-CIDR,100.64.0.0/10` into a Tailscale outbound blackholes carrier, enterprise, and campus CGNAT networks (`MetaCubeX/mihomo#3486`).
4. **Censored / Restricted Underlay Networks (`dialer-proxy`)**: In restricted networks where Tailscale's control plane, public DERP relays, or UDP STUN/WireGuard ports are throttled or blocked, Tailscale's own control plane, DERP HTTPS streams, and optionally peer WireGuard packets must detour cleanly through a `meow-rs` outbound adapter or group (`Selector` / `URLTest` / `Fallback`). External daemons and C-FFI libraries cannot bind to `meow-rs` `ProxyAdapter` chains per hop.
5. **Flash & RAM Ceilings on Routers and iOS Network Extensions**: Stock `tailscaled` + `tailscale` CLI consumes 25.4–68.1 MB on flash and 60–75 MB RSS. Even Go-embedded `tsnet` inside `sing-box` adds ~18 MB to the ELF binary, reaches 45–58 MB RSS on 256 MB OpenWrt routers (`SagerNet/sing-box#4144`), and triggers Jetsam OOM loops at 40–47.83 MiB against iOS's 50 MiB Network Extension ceiling (`SagerNet/sing-box#4469`).

## 2. GitHub Ecosystem Survey & Architectural Alternatives

### 2.1 Proxy Kernel Landscape Comparison

| Dimension | `SagerNet/sing-box` (`1.11–1.15.0`) | `MetaCubeX/mihomo` (`v1.19.33–1.19.36`) | External `tailscaled` (`--tun=userspace-networking`) | External `tailscaled` (Kernel TUN) | `meow-rs` Target Architecture |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Graph Model** | Unified bidirectional `endpoint` + `dns` `tailscale` + `preferred_by` rule | Outbound-only `proxies[]` (`type: tailscale`) + `ts://<name>` DNS | Sidecar SOCKS5/HTTP daemon chained via `socks5` outbound | Separate OS TUN (`tailscale0`) + `table 52` policy routing | **Shared `TailscaleNode` engine**: `mihomo`-compatible `proxies[]` outbound + opt-in bidirectional inbound responder + dynamic `TAILSCALE` rule |
| **Implementation Stack** | Go `sagernet/tailscale` (`tsnet` + `gVisor` netstack) | Go `metacubex/tailscale` fork (backported to Go 1.20) | Go `tailscaled` sidecar process | Go `tailscaled` daemon + kernel WireGuard/TUN | **Clean-room pure Rust** reusing `meow-wireguard` (BoringSSL AEAD), `meow-wgstack` (`smoltcp`), and `meow-transport` (BoringSSL TLS + `h2`) |
| **Inbound from Tailnet Peers** | Yes (`inbound: "ts-ep"`, L3-to-L3 forwarding in 1.14+) | **No** (outbound-only adapter) | **No** (localhost services only) | Host services only (TProxy/TUN reply hijack hazard) | **Yes** (`inbound: true` or `listeners: - type: tailscale` sharing the same node, enforcing `PacketFilter` ACLs) |
| **Dynamic Route Matching** | Yes (`preferred_by: ["ts-ep"]` matches live peers & MagicDNS) | **No** in stable (`100.64.0.0/10` breaks CGNAT; `#3486`/`#3487` pending) | Manual proxy rules only | OS `table 52` + `main` IPv6 routes | **Yes** (`TAILSCALE,<name>` rule backed by atomic `Arc<TailnetRouteSnapshot>` of live peer IPs, Quad100, accepted subnets, and MagicDNS domains) |
| **Detour / `dialer-proxy`** | 3-way split in 1.15.0: top-level (control), `derp_dialer`, `wireguard_dialer` | Single `dialer-proxy` (control + DERP/STUN only) | `HTTPS_PROXY` env var only (no UDP detour) | Fragile `fwmark` / `pname(tailscaled)` bypass | **3-way capable**: `dialer-proxy` (default control + DERP) plus optional `control-dialer-proxy`, `derp-dialer-proxy`, and `wg-dialer-proxy` |
| **Mobile Single-VPN (iOS/Android)** | Yes, but hits 40–47.83 MiB iOS Jetsam OOM (`#4469`) | Yes, but lacks REST `AuthURL` API (`#3203`) & had `protect()` bugs (`FlClash#3187`) | Root-only (`magisk-tailscaled`) | **Impossible** on non-rooted iOS/Android | **Yes** (single VPN process, ~1.5–2.5 MiB RSS overhead, structured REST `AuthURL` & status API, `SocketProtector` + interface rebind) |
| **Binary Size Delta** | **+~18 MiB** uncompressed ELF (`with_tailscale`) | Full `mihomo.gz` ~23.2–26.9 MB | +25.4–38.5 MB external binary | +25.4–38.5 MB external binary | **+~180–260 KiB** stripped (`aarch64-unknown-linux-musl`, `opt-level = "z"`, LTO) |

### 2.2 Evaluation of Rust Crates, Pure-Rust Ports & Go FFI Candidates

Every identifiable Rust crate, pure-Rust Tailscale repository, and Go FFI wrapper on GitHub and `crates.io` (as of December 2026) was audited against `meow-rs` hard engineering constraints (`rust-version = "1.91"`, Edition `2021`, MIT, 15 crates published to `crates.io` with zero `git` dependencies, 12 cross-compiled release targets, single BoringSSL + RustCrypto stack with zero `ring`/`aws-lc-rs`/`rustls`, and ADR-0007 binary caps):

| Candidate | Version & License | Architecture | Protocol Coverage | Disqualifying Blockers / Assessment for `meow-rs` |
| :--- | :--- | :--- | :--- | :--- |
| `tailscale/tailscale-rs` (`tailscale` crate) | `v0.8.1` (Dec 2026), BSD-3-Clause | Official experimental Rust client | TS2021, WG, DERP, partial direct UDP; **no** Exit Nodes, Subnet Routers, MagicDNS, Split DNS, Private DERP, Android, or iOS | **Rejected as dependency**: (1) Hardcodes `tokio-rustls` + `aws-lc-rs` (`#533`, `#521`) + `webpki-roots` (MPL-2.0); (2) Rolling MSRV `1.97` + Edition `2024` exceeds `1.91`; (3) `aws-lc-sys` fails cross-builds on `armv7-unknown-linux-musleabihf` (`#439`); (4) Missing Exit Nodes, Subnet Routers, and MagicDNS; (5) Owns TCP/TLS sockets directly without `ProxyAdapter` hooks. |
| `GeiserX/tailscale-rs` (`geiserx_tailscale`) | `v0.70.0` (Dec 2026), BSD-3-Clause | Community fork of `tailscale-rs` | TS2021, WG, DERP, DISCO, MagicDNS, opt-in exit nodes/subnets | **Rejected as dependency**: Hardcodes `ring` + `tokio-rustls` + `webpki-roots` + `rcgen`; MSRV `1.94.1` exceeds `1.91`; pulls `kameo`/`hyper` actor tree and owns TLS sockets directly. |
| `arkitektio/arkitekt-mesh` (`arkitekt-mesh-core`) | `v0.15.1` (Nov 2026), MIT | Sans-IO `no_std + alloc` state machines | TS2021, WG, DERP, DISCO/STUN, peer relays, `PacketFilter`, Headscale; **no** MagicDNS | **Rejected as direct Cargo dependency, adopted as sans-IO architectural validation**: Clean of `ring`/`aws-lc`/`rustls`, but depends on a forked `arkitekt-mesh-smoltcp = "0.13.1"` (duplicating `meow-wgstack`'s `smoltcp = "0.13"`), `crypto_box 0.9` (`xsalsa20poly1305` `RUSTSEC-2023-0037` + duplicate `x25519-dalek 2`), `ed25519-dalek`, and `argon2`, while bypassing `meow-wireguard`'s BoringSSL `AeadCtx` assembly data path and lacking MagicDNS/Exit-Node routing. |
| `signal-slot/tailnet-rs` & `no-std-rs/tailfeather` | `v0.1.0` (MIT) / `v0.3.1` (MIT/Apache-2.0) | Embedded `alloc`/`no_std` nodes | Core TS2021, WG, DERP, DISCO, STUN (`MSRV 1.88`) | **Reference only**: Firmware-oriented crates (`esp-idf` / Bazel) lacking general-purpose proxy capabilities (MagicDNS, Split DNS, Subnet Router, Exit Node, OAuth, multi-peer netstack pooling). Confirm that a complete pure-Rust TS2021+DERP+DISCO engine fits in under 500 KiB flash (`punnerud/tailscale-mpe-rust` measured +488 KiB flash / ~2 KiB static RAM on ESP32-S3, though unlicensed). |
| `viogus/keelscale` & `spullara/tailcat-rs` | `v0.9.4` (BSD-3) / `v0.1.0` (BSD-3) | Standalone daemon / control-less DERP+WG | `keelscale` has `publish = false` & MSRV `1.100`; `tailcat` lacks TS2021 | **Rejected**: Unpublished / MSRV `1.100` (`keelscale`), or missing TS2021 control plane + hardcoded `rustls`/`reqwest` (`tailcat`). |
| `n0-computer/iroh` (`iroh-relay`) | `0.3x+` (Dec 2026), Apache-2.0 | Custom P2P relay & QUIC hole-punching | Custom revised DERP framing over WebSocket + QUIC | **Incompatible**: Explicitly diverged from Tailscale DERP wire framing (`ClientToRelayDatagram`) and calls `rustls::ConnectionCommon::export_keying_material`. |
| `tailscale/libtailscale` (`messense/libtailscale-rs`) | Unversioned C-FFI (`v0.2.2` wrapper), BSD-3 / MIT | Go `buildmode=c-archive` static library | Full Go `tsnet` parity | **Rejected on 5 hard blockers**: (1) Go cgo on Windows emits MinGW `-mthreads` flags, breaking MSVC `x86_64/aarch64/i686-pc-windows-msvc` (`roc-lang/roc#8779`), plus `aarch64-musl` `c-archive` linker bugs (`golang/go#62556`); (2) Requires Go 1.26+ compiler during `cargo build`, breaking `crates.io` builds; (3) Adds ~18–23 MiB binary bloat (breaching ADR-0007 `18/20 MiB` total binary caps) + 45–75 MiB Go GC RSS + signal handler hijacking; (4) `tailscale.h` exposes zero callbacks for `dialer-proxy`, `SO_MARK`, `OutboundBinding`, or Android `protect()`. |
| `bouk/tslocal` / `jtdowney/tailscale-localapi` | `v1.1.0` (BSD-3) / `v0.6.0` (MIT) | Unix socket / named-pipe LocalAPI client | Status, certs, WhoIs against external `tailscaled` | **Rejected as primary engine**: Requires pre-installed `tailscaled`; cannot pass data-plane traffic on iOS/Android or headless single-binary router deployments. |

## 3. Architectural Decision & Revisit Triggers

### 3.1 Decision: Clean-Room Pure-Rust In-Tree Tailscale Engine

`meow-rs` implements a **clean-room, pure-Rust Tailscale/Headscale engine** inside `crates/meow-proxy/src/tailscale/` (with shared route/DNS/control contracts in `crates/meow-common/src/tailscale.rs` and responder listener wiring in `crates/meow-listener/src/tailscale.rs`), preserving the exact 15-crate `crates.io` lockstep publishing invariant (`crate_publish_metadata_test.rs` & ADR-0009) while layering directly over `meow-rs`'s existing primitives:

1. **90% Data-Plane & Transport Reuse**:
   - **WireGuard Data Plane**: Reuses `crates/meow-wireguard` (`Tunn::new_at_slot(slot)` with `wireguard-boring` BoringSSL `AeadCtx` assembly ChaCha20-Poly1305, ~5x faster than software AEAD under `opt-level = "z"`, and `receiver_idx >> 8` O(1) multi-peer demultiplexing up to $2^{24}$ peer slots).
   - **Userspace L3/L4 TCP/IP Netstack**: Reuses `crates/meow-wgstack` (`smoltcp = "0.13"` with demand-paged `mmap`/`VirtualAlloc` sparse TCP buffers in `sparse_buf.rs`, batched `sendmmsg`/`recvmmsg`/`sendmsg_x`/`recvmsg_x` UDP I/O, and AnyIP inbound TCP termination mirroring `meow-listener/src/wireguard/actor.rs`).
   - **TLS 1.3, HTTP/2 & Compression**: Reuses `crates/meow-transport::tls::TlsLayer` (BoringSSL `5.2`, including post-quantum `X25519MLKEM768` hybrid key exchange for Tailscale's 2026 `pq-https` control endpoint), workspace `h2 = "0.4"` (for TS2021 inner `h2c` streams), and workspace `zstd = "0.14"` (for streaming `MapResponse` decoding).
   - **DNS Codec & In-Tunnel Resolution**: Reuses `crates/meow-dns` (`hickory-proto = "0.26"` and `Resolver::resolve_ips_direct` cycle-free in-tunnel resolution from `docs/specs/proxy-wireguard-dns.md`).
2. **Zero New External Transitive Crates & Zero RustSec Advisories**:
   - Every cryptographic primitive required by TS2021, DERP v2, and DISCO is already in `Cargo.lock`:
     - TS2021 `controlbase` (`Noise_IK_25519_ChaChaPoly_BLAKE2s`): workspace `x25519-dalek = "3"`, `chacha20poly1305 = "0.10"`, `blake2 = "0.10"`, `hmac = "0.12"` / HKDF-BLAKE2s, `zeroize = "1.9"`.
     - DERP `FrameClientInfo` & DISCO (`NaCl crypto_box` = `X25519` + `HSalsa20` + `XSalsa20-Poly1305`): **Do not depend on `crypto_box 0.9.1` or `xsalsa20poly1305 0.9.1`**, because `xsalsa20poly1305 0.9.1` carries `RUSTSEC-2023-0037` (unmaintained/deprecated) and `crypto_box 0.9.1` pulls duplicate `x25519-dalek 2` / `curve25519-dalek 4` (while `0.10.0-pre.0` is an unpublished-stable pre-release). Instead, `meow_proxy::tailscale::crypto::nacl_box` implements `#![forbid(unsafe_code)]` constant-time `HSalsa20` + `XSalsa20` stream encryption directly composed with workspace `x25519-dalek = "3"`, `poly1305 = "0.8"` (already present in `Cargo.lock` via `chacha20poly1305 = "0.10"`), `subtle = "2"`, and `zeroize = "1.9"`, verified against official NaCl and libsodium test vectors.
3. **Dual-Role Node Architecture (`mihomo` Config Ergonomics + `sing-box` Unified Endpoint Power)**:
   - Declaring `proxies: - { name: ts-corp, type: tailscale, ... }` constructs both an outbound `ProxyAdapter` **and** a shared `Arc<TailscaleNode>` reconciled through the runtime `TailscaleRegistry`.
   - Enabling `inbound: true` on that proxy entry (or referencing `proxy: ts-corp` from `listeners: - { name: ts-in, type: tailscale, proxy: ts-corp }`) attaches the inbound AnyIP responder directly to the **same** `Arc<TailscaleNode>`—sharing one `NodeKey`, one TS2021 session, one DERP pool, and one `Magicsock` UDP socket.
   - Adding `TAILSCALE,ts-corp` in `rules:` dynamically matches live Tailnet peer `/32` & `/128` IPs, `100.100.100.100/32`, `fd7a:115c:a1e0::53/128`, accepted Subnet Router CIDRs, and MagicDNS / Split-DNS domains without touching non-Tailnet `100.64.0.0/10` CGNAT space.

### 3.2 Revisit Triggers

This architectural decision should only be revisited if **all** of the following conditions become true simultaneously in a future upstream release of `tailscale/tailscale-rs`:
1. `tailscale-rs` decouples its TLS and AEAD providers from `rustls` and `aws-lc-rs` behind a caller-supplied transport/crypto trait compatible with BoringSSL and `ProxyAdapter` (`dialer-proxy` + `OutboundBinding`).
2. `tailscale-rs` ships production support for Exit Nodes, Subnet Routers, MagicDNS, Split DNS, Private DERP, Android, iOS, `armv7-unknown-linux-musleabihf`, `riscv64gc-unknown-linux-musl`, and `i686-pc-windows-msvc`.
3. `meow-rs`'s pinned workspace MSRV advances to meet or exceed `tailscale-rs`'s rolling Rust 2024 MSRV (`>= 1.97`) without breaching ADR-0007 stripped binary budgets.

## 4. Workspace Crate Layout & Feature Gating

### 4.1 Crate Boundaries (ADR-0001 & ADR-0009)

```mermaid
flowchart TD
    App["meow-app (full bundle)"] --> Config["meow-config (tailscale)"]
    App --> Tunnel["meow-tunnel"]
    App --> Listener["meow-listener (listener-tailscale)"]
    App --> Api["meow-api (tailscale)"]
    Tunnel --> Proxy["meow-proxy (tailscale)"]
    Tunnel --> Rules["meow-rules"]
    Tunnel --> Dns["meow-dns"]
    Listener --> Proxy
    Dns --> Common["meow-common (tailscale contracts & snapshots)"]
    Rules --> Common
    Api --> Common
    Proxy --> WG["meow-wireguard (Noise_IKpsk2 + BoringSSL AEAD)"]
    Proxy --> WGS["meow-wgstack (smoltcp L3/L4 + sparse buffers)"]
    Proxy --> Trans["meow-transport (BoringSSL TlsLayer + h2)"]
    Proxy --> Common
```

- **`crates/meow-proxy/src/tailscale/`** (feature `tailscale`, keeping the 17-crate / 15-published-crate workspace topology intact):
  - `crypto.rs`: `controlbase` (`Noise_IK_25519_ChaChaPoly_BLAKE2s` with big-endian `u64` transport nonces + `AsyncRead`/`AsyncWrite` stream) and `nacl_box` (`X25519` + `HSalsa20` + `XSalsa20-Poly1305` `PrecomputedBox`, `#![forbid(unsafe_code)]`).
  - `state.rs`: Atomic `0600` persistent state store (`<home>/tailscale/<sanitized-name>.json`) holding `MachinePrivateKey`, `NodePrivateKey`, `NodeID`, `TailnetDomain`, `ControlUrl`, `AuthKeySha256`, and `CachedDerpHomeRegion` with redacted `Debug` and `ZeroizeOnDrop`.
  - `control.rs`: TS2021 key discovery (`GET /key?v=151`), OAuth client-secret token exchange, `POST /ts2021` HTTP Upgrade over BoringSSL TLS 1.3 or plaintext HTTP, inner `h2c` client (`POST /machine/register`, `POST /machine/map`), zstd frame reader, and incremental `NetmapState` delta merger.
  - `derp.rs`: DERP v2 client (`Upgrade: DERP`, `Derp-Fast-Start: 1`), home-region latency prober, secondary peer-region connection pool (60 s idle eviction), reconnection backoff, and `FrameRestarting` advisory handling.
  - `magicsock.rs`: Single per-family UDP socket created strictly through `meow_common` socket chokepoints (`OutboundBinding`, `SO_MARK`, Android `SocketProtector`), 3-way packet demux (STUN -> DISCO -> `meow-wireguard` `receiver_idx >> 8`), DISCO `Ping`/`Pong`/`CallMeMaybe` path state machine, and seamless DERP <-> direct UDP path upgrades/downgrades.
  - `router.rs`: Longest-prefix-match `AllowedIpsTable` (peer `/32` & `/128`, accepted subnet CIDRs, selected Exit Node `0.0.0.0/0` + `::/0`), `PacketFilter` inbound ACL compiler, and MagicDNS / Split-DNS handler.
  - `node.rs` & `adapter.rs`: `TailscaleNode` lifecycle supervisor, multi-peer `OutboundStack` L3 pump, inbound packet bridge, generation-keyed hot-reload reconciliation, and `TailscaleAdapter` (`ProxyAdapter`).
- **`crates/meow-listener/src/tailscale.rs`** (feature `listener-tailscale`):
  - Terminates inbound decrypted Tailnet peer packets via an AnyIP `smoltcp` listen pool + `inner_udp` flow table (`proxy-wireguard-server.md` architecture), stamping `ConnType::Tailscale` and authenticated peer identity onto `Metadata` before routing through `Tunnel`.
- **`crates/meow-common`**:
  - `AdapterType::Tailscale` (`"Tailscale"`), `ConnType::Tailscale` (`"tailscale"`), `RuleType::Tailscale` (`"TAILSCALE"`).
  - `tailscale` module: `TailnetRouteSnapshot` (atomic domain/IP matcher for `TAILSCALE` rules and FakeIP bypass), `TailscaleDnsHook` (answering `ts://<name>` and Quad100 queries in `meow-dns`), `TailscaleControlHandle` & `TailscaleRegistry` (decoupling `meow-api`, `meow-dns`, `meow-rules`, and `meow-proxy`), and structured status DTOs (`TailscaleNodeSummary`, `TailscaleNodeDetail`, `TailscalePeerStatus`, `TailscalePingResult`).
  - `logbook::kind` (following ADR-0014 `<area>.<event>` naming where `Level` carries outcome):
    - `tailscale.auth` (`info` when interactive `AuthURL` is issued or completed; `warning` when node key expiry approaches; `error` when key expires or auth fails)
    - `tailscale.state` (`info` on control/tailnet transition or recovery; `warning` / `error` on degraded control or DERP connectivity)
  - **ADR-0011 Verification**: Adding unit variants to `AdapterType`, `ConnType`, and `RuleType` produces a **0-byte** size delta on `Metadata` (`224 B`), `ConnectionInfo` (`120 B`), `UdpSession` (`40 B`), and `CacheEntry` (`72 B`).

### 4.2 Cargo Feature Matrix & `minimal` Isolation (ADR-0007)

| Crate | Feature Flag | Activated Dependencies | Included in `default` / `full`? | Included in `minimal`? |
| :--- | :--- | :--- | :--- | :--- |
| `meow-proxy` | `tailscale` | `wireguard`, `meow-wgstack`, `meow-transport/tls`, `h2`, `zstd`, `poly1305` | Yes (`full`) | **Never** |
| `meow-listener` | `listener-tailscale` | `meow-proxy/tailscale`, `meow-wgstack`, `listener-wireguard` | Yes (`full`) | **Never** |
| `meow-config` | `tailscale` | `meow-proxy/tailscale` (compiled-out build emits deterministic `Class A` feature-disabled error) | Yes (`full`) | **Never** |
| `meow-api` | `tailscale` | `meow-config/tailscale` (mounts `/tailscale/*` REST endpoints) | Yes (`full`) | **Never** |

Mandatory Regression Bar checks:
```bash
cargo tree -p meow-app --no-default-features --features minimal --edges normal | grep -wE 'meow-wireguard|meow-wgstack|smoltcp|poly1305'
cargo tree -p meow-proxy --no-default-features --features tailscale --edges normal | grep -wE 'ring|ring_compat|aws-lc|aws-lc-rs|rustls|xsalsa20poly1305'
```

## 5. Wire Protocol Specifications & State Machines

### 5.1 TS2021 Control Plane (`meow_proxy::tailscale::control`)

Verified against `tailscale/tailscale@v1.106.6+` (`CAPABILITY_VERSION = 151`, immediately below `CapabilityVersion = 152` so peers negotiate classic WireGuard v1 `Noise_IKpsk2` handshakes rather than PQ hybrid handshakes) and `juanfont/headscale@v0.25.1`–`v0.29.9` (`MinSupportedCapabilityVersion = 113`):

1. **Server Key Discovery**:
   - Issue `GET <control_url>/key?v=151` through `control_dialer` (defaulting to `dialer-proxy` if configured, otherwise direct `TlsLayer` / TCP with `OutboundBinding`). Cap response body strictly at `64 KiB`.
   - Parse JSON `{"publicKey":"mkey:<64-hex>","legacyPublicKey":"..."}` into the server's 32-byte X25519 `ControlStaticPublicKey`.
2. **Outer Transport & HTTP Upgrade**:
   - **HTTPS Control Servers** (default control endpoint or custom `https` Headscale origin):
     - Dial TCP via `control_dialer` and establish TLS 1.3 via `meow_transport::tls::TlsLayer` (BoringSSL `5.2` advertises `X25519MLKEM768` + `X25519` + `P-256`/`P-384`, satisfying post-quantum hybrid key exchange on `/ts2021` in a single handshake).
     - Authenticate server identity primarily via the inner TS2021 Noise static key (`ControlStaticPublicKey`); keep standard WebPKI verification enabled by default on `TlsLayer` unless `skip-cert-verify: true` is explicitly configured for self-signed Headscale setups.
   - **Plain-HTTP Self-Hosted Headscale** (explicit `http` origin with optional port):
     - Dial plaintext TCP to the exact `<host>:<port>` in `control-url`. **Bug-prevention invariant (`mihomo#3440` / `tailscale#15008`)**: never rewrite an explicit `http` `<host>:<port>` `control-url` to port `443` on reconnect!
   - **Upgrade Request**:
     ```http
     POST /ts2021 HTTP/1.1
     Host: <control-host>
     Upgrade: tailscale-control-protocol
     Connection: upgrade
     X-Tailscale-Handshake: <base64-std(101-byte initiationMessage)>
     ```
     Expect `HTTP/1.1 101 Switching Protocols` with `Upgrade: tailscale-control-protocol`. If the server consumed `X-Tailscale-Handshake`, read the 51-byte `responseMessage` from the upgraded byte stream; otherwise write the 101-byte `initiationMessage` first and read `responseMessage`.
3. **`controlbase` Noise Handshake & Transport Framing**:
   - Pattern & suite: `Noise_IK_25519_ChaChaPoly_BLAKE2s`.
   - Prologue: ASCII `"Tailscale Control Protocol v151"` (matching `protocolVersion = 151` `u16`).
   - Handshake AEAD nonce: all-zero 12-byte nonce (`[0u8; 12]`) for each single-key handshake step.
   - Key split: `HKDF-BLAKE2s(salt = chaining_key, ikm = &[]) -> (k_client_tx, k_client_rx)`.
   - **Transport AEAD Nonce Endianness (CRITICAL)**: Unlike WireGuard (`meow-wireguard`), which encodes its 64-bit counter in **little-endian** at `[4..12]`, TS2021 `controlbase` encodes its 64-bit counter in **BIG-ENDIAN** at `[4..12]` with `[0..4] = [0, 0, 0, 0]`:
     ```rust
     fn controlbase_nonce(counter: u64) -> [u8; 12] {
         let mut n = [0u8; 12];
         n[4..12].copy_from_slice(&counter.to_be_bytes());
         n
     }
     ```
     Reject `counter == u64::MAX` and trigger a fresh control handshake before wrap.
   - Wire frames:
     - `initiationMessage` (`101 B`): `[u16 BE protocol_version (151)][0x01][u16 BE 96][32B e_pub][48B AEAD(machine_pub)][16B AEAD(&[])]`.
     - `responseMessage` (`51 B`): `[0x02][u16 BE 48][32B server_e_pub][16B AEAD(&[])]`.
     - `msgTypeRecord` (`3 + len B`, max total frame `4096 B`, max ciphertext `4093 B`, max plaintext `4077 B`, `0 B` plaintext permitted): `[0x04][u16 BE ciphertext_len][ChaCha20Poly1305 ciphertext + 16B tag]`.
4. **Inner `h2c` Session & Registration / Netmap RPCs**:
   - Drive `h2::client::handshake` directly over `ControlBaseStream` (`AsyncRead + AsyncWrite`). Set `:scheme = https`, `:authority = <control-host>`.
   - **Registration (`POST /machine/register`)**:
     - Send `RegisterRequest` with `Version: 151`, `NodeKey`, `OldNodeKey` (if rotating), `Ephemeral`, `Hostinfo` (`OS`, `Hostname`, `RoutableIPs` for `advertise-routes` / `0.0.0.0/0`+`::/0` when `advertise-exit-node: true`, `RequestTags` for `advertise-tags`, **zero** telemetry/env leakage), and `Auth` (`AuthKey` or exchanged OAuth access token when `oauth-client-secret` is configured).
     - If `RegisterResponse.MachineAuthorized == true`: transition to `MapStream`.
     - If `RegisterResponse.AuthURL` is non-empty: store `pending_auth_url` in `TailscaleNodeStatus`, emit one `logbook` `tailscale.auth` (`Info`) event + `INFO` log containing the login URL, and open a long-poll `POST /machine/register` with `Followup = auth_url` until authorized or cancelled.
     - If `RegisterResponse.NodeKeyExpired == true`: transition node state to `NeedsLogin`, emit `logbook` `tailscale.auth` (`Error`), and halt data-plane forwarding cleanly until re-authenticated via `POST /tailscale/{name}/login` or updated `auth-key`.
   - **Streaming Netmap (`POST /machine/map`)**:
     - Send `MapRequest` (`Version: 151`, `Compress: "zstd"`, `KeepAlive: true`, `Stream: true`, `NodeKey`, `DiscoKey`, `Endpoints`, `EndpointTypes`, `Hostinfo` including `NetInfo.PreferredDERP`, plus lite `OmitPeers: true` updates when endpoints or home DERP change).
     - **Endpoint Hygiene Invariant (`sing-box#4477` Prevention)**: When collecting local UDP socket candidate `Endpoints`, strictly filter out loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`), `meow-rs` FakeIP ranges (`fake-ip-range` / `198.18.0.0/15`), `meow-rs` TUN interface addresses, and Tailscale's own `100.64.0.0/10` / `fd7a:115c:a1e0::/48` virtual addresses.
     - Frame reader: loop reading `[u32 LE compressed_len][compressed_payload]`. Enforce defensive memory bounds (`compressed_len <= 16 MiB`, streaming zstd decode output cap `<= 64 MiB`). Reset `120 s` watchdog on every frame; fast-path `{"KeepAlive":true}` heartbeats.
     - **Incremental Delta Merge Rules**:
       - `KeepAlive == true`: process only `PingRequest` / `ControlTime`; leave netmap untouched.
       - `Peers` present: full peer table replacement.
       - `PeersRemoved`: remove matching `NodeID`s and tear down their `Tunn` slots.
       - `PeersChanged`: full peer upsert by `NodeID` (if `NodePublic` changed, re-key slot `Tunn`).
       - `PeersChangedPatch`: in-place patch of `DERPRegion`, `Endpoints`, `Key`, `DiscoKey`, `Online`, `LastSeen`, `KeyExpiry`, `CapMap` on existing `NodeID`.
       - `PacketFilter`: `None` (JSON field omitted) = **preserve previous filter**; `Some(vec![])` (JSON `"PacketFilter": []`) = **deny all inbound peer traffic**.
       - **Startup Exit-Node Resolution Invariant (`mihomo#3371` Prevention)**: Resolve `exit-node` (by Tailnet IP, short hostname, FQDN, or `auto:any`) lazily against incoming `MapResponse` updates—never fail startup on an empty pre-stream cache.

### 5.2 Durable Identity & Key State Store (`meow_proxy::tailscale::state`)

- **Default Path**: `<home_dir>/tailscale/<sanitized_proxy_name>.json` (overridable via `state-file`, or via mihomo-compatible `state-dir` which resolves to `<state_dir>/<sanitized_proxy_name>.json`; specifying both on the same node is rejected).
- **Offline Validation Invariant**: Config validation (`meow -t` / `is_offline_validate()`) and throwaway `prefetch_proxy_map` passes **never** read or write state files, bind UDP sockets, or spawn background control tasks.
- **Write Protocol**: Write JSON to `<path>.tmp.<pid>` with `0600` permissions on Unix (`OpenOptionsExt::mode(0o600)`), `sync_all`, and atomic `rename` over `<path>`.
- **Schema**:
  ```json
  {
    "schema_version": 1,
    "control_url": "hs.example.com",
    "machine_private_key": "<base64-32B>",
    "node_private_key": "<base64-32B>",
    "node_id": 123456789,
    "tailnet_domain": "tailnet-example.ts.net",
    "auth_key_sha256": "<hex-or-null>",
    "cached_derp_home_region": 1
  }
  ```
- `DiscoPrivateKey` is regenerated fresh in RAM on every process start (matching upstream `tailscaled` so peers detect restarts and clear stale UDP path bindings immediately). Never store plaintext `auth-key` or `oauth-client-secret` on disk; store only `SHA-256(auth_key)` so changing `auth-key` in `config.yaml` triggers clean re-registration while normal restarts/reloads reuse the existing registered node.

### 5.3 DERP v2 Relay Pool (`meow_proxy::tailscale::derp`)

- **Connection & Fast-Start Handshake**:
  - Dial `<DERPNode.HostName>:<DERPPort|443>` through `derp_dialer` (defaults to `dialer-proxy`, else direct with `OutboundBinding`) + `meow_transport::tls::TlsLayer` (honoring `DERPNode.CertName` / SNI, or plaintext HTTP on custom non-TLS test DERP nodes when `InsecureForTests` / plain port is configured).
  - Send HTTP Upgrade with `Upgrade: DERP`, `Connection: Upgrade`, and `Derp-Fast-Start: 1` (supporting both `101 Switching Protocols` and immediate DERP frame starts).
  - Framing: `[u8 frame_type][u32 BE frame_len][payload]`, `MaxPacketSize = 65_536 B`.
  - Verify `FrameServerKey (0x01)` starts with 8-byte magic `"DERP🔑"` (`44 45 52 50 f0 9f 94 91`) followed by 32-byte `server_pub`.
  - Send `FrameClientInfo (0x02)`: `[32B my_node_pub][24B csprng_nonce][nacl_box::seal(server_pub, my_node_priv, nonce, json)]`.
    - **Exact JSON Casing Invariant**: Serialize `{"version":2,"CanAckPings":true,"IsProber":false}`—preserving Go's lowercase `version` and PascalCase `CanAckPings`/`IsProber`.
  - Send `FrameNotePreferred (0x07)` with payload `[0x01]` on the elected **Home DERP** connection and `[0x00]` on secondary peer-region DERP connections.
- **Home DERP Selection & Secondary Pool Management**:
  - Probe candidate regions from `MapResponse.DERPMap` via STUN RTT (or TCP/TLS connect RTT when UDP is blocked / `derp-dialer-proxy` is active); switch home DERP only when a candidate beats the current region by `>= 15 ms`.
  - Maintain 1 persistent home DERP connection (`60 s` keepalive, replying `FramePong (0x13)` to `FramePing (0x12)`, honoring `FrameRestarting (0x15)` backoff). Dial secondary peer DERP regions on demand when sending to a peer whose home region differs, and evict secondary DERP connections after `60 s` of inactivity.

### 5.4 Magicsock, STUN & DISCO Direct-Path Engine (`meow_proxy::tailscale::magicsock`)

1. **DERP <-> Direct P2P Continuity**:
   - Before DISCO validates a direct UDP path, all WireGuard packets route deterministically through the peer's DERP region. Once a non-zero `DiscoKey` is advertised in `MapRequest`, peers exchange DISCO `CallMeMaybe` (over DERP) and `Ping`/`Pong` (over UDP) to upgrade seamlessly to direct P2P UDP without resetting the inner WireGuard session.
2. **Socket Chokepoint & Loop-Avoidance Invariant**:
   - Bind one UDP socket per address family (`0.0.0.0:<listen_port|0>`, `[::]:<listen_port|0>` when `ipv6: true`) strictly via `meow_common::bind_udp` (satisfying `crate_invariants_test` F5) with `OutboundBinding`, Linux `SO_MARK` (`routing-mark`), macOS `IP_BOUND_IF`/`IPV6_BOUND_IF`, Windows `IP_UNICAST_IF`, enlarged `SO_RCVBUF`/`SO_SNDBUF`, and Android `SocketProtector::protect()`, or relay UDP packets via `wg-dialer-proxy` when configured.
   - **Mobile Interface Transition Fix (`sing-box#4515` & `FlClash#3187` Prevention)**: Monitor outbound-interface transitions; on handoff, re-bind UDP sockets, clear `trust_best_addr_until` on active peers (falling back to DERP immediately so active TCP flows do not stall), run a fresh STUN probe, push updated `Endpoints` to `/machine/map`, and re-trigger DISCO hole-punching.
3. **Single-Socket O(1) Datagram Demultiplexer**:
   - Every incoming UDP datagram `b` from `src_addr` is classified in strict order:
     1. **STUN**: `b.len() >= 20 && (b[0] & 0b1100_0000) == 0 && b[4..8] == [0x21, 0x12, 0xa4, 0x42]` -> match `TxID` (`b[8..20]`) in pending STUN table to extract reflexive `XOR-MAPPED-ADDRESS` (`0x0020`) or `MAPPED-ADDRESS` (`0x0001`).
     2. **DISCO**: `b.len() >= 62 && b[0..6] == [0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac]` (`"TS💬"`) -> look up peer by `sender_disco_pub` (`b[6..38]`), open ciphertext `b[62..]` with precomputed `PrecomputedBox` and 24-byte nonce `b[38..62]`.
     3. **WireGuard**: `b.len() >= 4` with `u32::from_le_bytes(b[0..4])` in `1..=4`:
        - Type `2`, `3`, `4` (`HandshakeResponse`, `CookieReply`, `TransportData`): extract `receiver_idx = u32::from_le_bytes(b[4..8])`, compute `peer_slot = receiver_idx >> 8`, and dispatch in **O(1)** to `peers[peer_slot].tunn.decapsulate(None, b, &mut out)`.
        - Type `1` (`HandshakeInitiation`): verify `RateLimiter` (`mac1` / cookies using our `NodePublic`), recover initiator static `NodePublic`, map to authorized `peer_slot` in `NetmapState`, and invoke `tunn.decapsulate`. Drop unknown public keys silently.
   - Incoming `FrameRecvPacket (0x05)` payloads from DERP pass through step (2) (DISCO over DERP: `Ping`, `Pong`, `CallMeMaybe`) and step (3) (WireGuard over DERP), tagged with virtual source `(DerpRegion(region_id), src_node_pub)`.
4. **DISCO Hole-Punching State Machine**:
   - Inner plaintext layout: `[u8 msg_type][u8 version = 0x00][payload]`:
     - `Ping (0x01)`: `[12B tx_id][32B my_node_pub][optional padding]` -> responder immediately replies `Pong (0x02)` (`[12B tx_id][16B v6-mapped src_ip][u16 BE src_port]`) back via the **same** path (UDP `src_addr` if received on UDP; peer's DERP region if received on DERP).
     - `CallMeMaybe (0x03)` (sent & accepted **only over DERP**): packed `[18B addr_port]*` list of sender's latest STUN + LAN endpoints -> receiver merges new endpoints into candidate set and fires simultaneous UDP `Ping (0x01)` probes to punch bidirectional NAT pinholes.
   - On receiving a valid UDP `Pong` matching an in-flight `tx_id`: record RTT, promote `src_addr` to `best_addr` if lowest RTT, and set `trust_best_addr_until = now + 15s` (refreshed by ongoing WireGuard Rx traffic + periodic 5 s DISCO heartbeats while the peer flow is active; quiescent peers enter zero-traffic sleep after `120 s` idle).

### 5.5 Data-Plane Netstack, Routing, PacketFilter & DNS Integration

1. **Multi-Peer L3 Router (`AllowedIpsTable`)**:
   - Outbound inner IPv4/IPv6 packets produced by `meow-wgstack`'s `OutboundStack` (`WgStream` with `sparse_buf` for TCP and raw IPv4/IPv6 UDP framing) are routed to `peer_slot` by longest-prefix match:
     - Peer Tailnet addresses (`100.x.y.z/32`, `fd7a:115c:a1e0::.../128`) -> owning `peer_slot`.
     - Accepted Subnet Router CIDRs (`Peer.PrimaryRoutes` when `accept-routes: true`, filtering out RFC1918 LAN CIDRs when `exit-node-allow-lan-access: true`) -> subnet router `peer_slot`.
     - Selected `exit-node` (`0.0.0.0/0` and `::/0`) -> exit-node `peer_slot`.
     - Unmatched destination when no `exit-node` is configured -> fast deterministic `io::ErrorKind::NetworkUnreachable`.
   - Lazy WireGuard Session Allocation: `meow-wireguard::Tunn` state (`Box<Tunn>`) is allocated **lazily** on first outbound packet to a peer or first authenticated inbound `HandshakeInitiation` from a peer, keeping memory `O(active_peers)` rather than `O(total_tailnet_peers)`.
2. **Bidirectional Inbound Responder & `PacketFilter` ACL Enforcement**:
   - When `inbound: true` (or a `type: tailscale` listener references the node):
     - Incoming decrypted inner IPv4/IPv6 packets destined to our local Tailnet IPs that do not match an outbound ephemeral socket are forwarded to the inbound responder only after:
       1. Verifying source IP ownership against `peer.allowed_ips` (anti-spoofing).
       2. Evaluating `MapResponse.PacketFilter` compiled rules `(src_ip_set, proto_mask, dst_ip_set, dst_port_ranges)`. Denied packets are dropped silently.
       3. Enforcing `meow-rs` local-destination policy (`allow-inbound-lan: false` and `allow-inbound-loopback: false` by default unless `advertise-routes` or `advertise-exit-node` explicitly authorizes forwarding).
     - Admitted inner TCP flows terminate in the AnyIP `smoltcp` listen pool -> `200 ms` `stream_sniff` -> `Tunnel::route_inbound_tcp` with `Metadata { conn_type: ConnType::Tailscale, inbound_name, inbound_user: Some(peer_identity), .. }`. Admitted inner UDP flows enter the `inner_udp` flow table -> `Tunnel::dial_udp`.
3. **MagicDNS, Quad100 (`100.100.100.100`), Split-DNS & FakeIP Coexistence**:
   - **Local Zero-Latency MagicDNS Table**: Built atomically from `MapResponse.Node`, `MapResponse.Peers`, `DNSConfig.Domains`, and `DNSConfig.ExtraRecords`:
     - Maps `<node>.<tailnet>.ts.net.` (and single-label `<node>.` when `accept-search-domain: true`) -> `A` (`100.x.y.z`), `AAAA` (`fd7a:115c:a1e0::...`), and `PTR` (`*.in-addr.arpa` / `*.ip6.arpa`) directly in memory.
   - **Split-DNS (`DNSConfig.Routes`) & Quad100 (`100.100.100.100:53`)**:
     - Suffixes in `DNSConfig.Routes` forward DNS queries over the in-tunnel `TailscaleNode` UDP/TCP transport.
     - Any DNS query sent to `ts://<proxy-name>` in `nameserver` / `nameserver-policy`, or intercepted on `100.100.100.100:53` / `fd7a:115c:a1e0::53:53`, is answered by the node's `TailscaleDnsHook`.
   - **FakeIP Coexistence**:
     - When `dns.enhanced-mode: fake-ip` is active and `magic-dns: true`, MagicDNS domains bypass FakeIP allocation when matched by `TailnetRouteSnapshot`, AND if a FakeIP-mapped domain enters `TailscaleAdapter::connect_tcp` / `connect_udp`, the adapter resolves `metadata.host` via the node's MagicDNS/Split-DNS resolver and overrides the synthetic FakeIP `dst_ip` (mirroring `proxy-wireguard-dns.md`).

## 6. Configuration Schema, Hot-Reload & REST/CLI Surface

### 6.1 YAML Configuration Schema (`meow-config`)

```yaml
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver:
    - 1.1.1.1
  nameserver-policy:
    "+.tailnet-example.ts.net": ts://ts-office

proxies:
  - name: ts-office
    type: tailscale
    # Identity & Control Plane
    control-url: ""                                   # empty = official default control plane; or self-hosted Headscale origin
    auth-key: tskey-auth-example-redacted             # optional; omit for interactive AuthURL via API/CLI/logbook
    oauth-client-secret: ""                           # optional OAuth client secret
    state-file: tailscale/ts-office.json              # relative to meow home dir (or use mihomo `state-dir: tailscale`)
    hostname: openwrt-gw                              # default: system hostname
    ephemeral: false
    advertise-tags: []                                # e.g. ["tag:router"]
    skip-cert-verify: false

    # Routing, Subnets & Exit Node
    udp: true                                         # default: true
    ipv6: true
    mtu: 1280                                         # WireGuard-over-DERP/UDP safe default
    accept-routes: true
    exit-node: ""                                     # peer hostname, FQDN, Tailnet IP, or "auto:any"
    exit-node-allow-lan-access: false

    # MagicDNS & Split-DNS
    magic-dns: true                                   # auto-register *.ts.net, Split-DNS Routes & 100.100.100.100
    accept-search-domain: true                        # resolve single-label Tailnet hostnames (e.g. "nas")

    # Underlay Socket & 3-Way Detour Control
    listen-port: 0                                    # 0 = OS-assigned ephemeral UDP port for Magicsock
    dialer-proxy: ""                                  # default detour for Control Plane + DERP HTTPS
    control-dialer-proxy: ""                          # optional override for TS2021 control plane only
    derp-dialer-proxy: ""                             # optional override for DERP HTTPS connections only
    wg-dialer-proxy: ""                               # optional UDP-capable proxy override for direct peer WireGuard/STUN
    interface-name: ""
    routing-mark: 0
    on-demand: false                                  # false = connect eagerly on config commit; true = lazy connect on first flow

    # Bidirectional Inbound & Advertising
    inbound: false                                    # true = accept inbound TCP/UDP from Tailnet peers into Tunnel
    allow-inbound-lan: false
    allow-inbound-loopback: false
    advertise-routes: []
    advertise-exit-node: false

listeners:
  - name: ts-office-in
    type: tailscale
    proxy: ts-office

rules:
  - TAILSCALE,ts-office,ts-office
  - IN-TYPE,TAILSCALE,DIRECT
  - MATCH,ProxyGroup
```

### 6.2 Validation Matrix (ADR-0002 Class A / Class B)

- **Class A (Hard Startup / `meow -t` Rejection)**:
  - Feature `tailscale` compiled out while config declares `type: tailscale` proxy/listener or `ts://` nameserver.
  - Duplicate Tailscale `state-file` shared by two active `type: tailscale` entries in the same config.
  - Invalid `control-url` scheme (must be `https` or `http`), invalid CIDR in `advertise-routes`, `mtu` outside `576..=1500`, or `dialer-proxy` / `*-dialer-proxy` cycle detected in outbound DAG validation.
  - Both `inbound: true` on `proxies[name=X]` and an explicit `listeners: - { type: tailscale, proxy: X }` attaching two inbound actors to the same node, or `listeners: - { type: tailscale, proxy: X }` referencing a non-existent / non-tailscale proxy `X`.
- **Class B (Warn + Sanitize / Runtime Non-Fatal)**:
  - Unreachable control plane or expired key at boot: daemon starts cleanly, marks proxy health degraded, records `logbook` event, and retries control connection with exponential backoff (`1s -> 30s` + jitter).
  - Configured `exit-node` temporarily absent or offline in netmap: logs structured warning and fails closed on exit-node-routed flows without crashing unrelated listeners or proxies.

### 6.3 Generation-Keyed Hot-Reload (`PUT /configs`)

1. `TailscaleRegistry` keys live `Arc<TailscaleNode>` handles by `(proxy_name, IdentityFingerprint)` where `IdentityFingerprint = BLAKE3(canonical_state_path, control_url, auth_key_sha256, oauth_secret_sha256, ephemeral, listen_port, interface_name, routing_mark, detour_chain_names)`.
2. On `PUT /configs` commit:
   - **Matching fingerprint**: The new `TailscaleAdapter` and `TAILSCALE` rules attach to the **existing** `Arc<TailscaleNode>`, hot-updating mutable preferences (`accept-routes`, `exit-node`, `advertise-routes`, `advertise-exit-node`, `inbound` ACL policy) in place with **zero** UDP socket rebind and **zero** WireGuard session reset.
   - **Changed fingerprint or removed node**: The retired `TailscaleNode` cancels its tasks and awaits deterministic closure of its `Magicsock` UDP socket before returning.

### 6.4 REST API (`meow-api`) & `meow-cli` Surface

| Method & Endpoint | Purpose | Response / Payload Summary |
| :--- | :--- | :--- |
| `GET /tailscale` | List all configured Tailscale nodes | `{"nodes": [...]}` summaries (`name`, `backend_state`, `tailnet_ips`, `magic_dns_suffix`, `home_derp`, `auth_url`, `exit_node`, `online_peers`) |
| `GET /tailscale/{name}` | Detailed status & peer table | Self node info, key expiry timestamp, active `auth_url` (if `NeedsLogin`), DERP region RTT map, and per-peer list (`hostname`, `dns_name`, `ips`, `active_path`, `rtt_ms`, `rx_bytes`, `tx_bytes`, `exit_node_option`, `primary_routes`) |
| `POST /tailscale/{name}/login` | Trigger interactive login flow | Starts/refreshes `/machine/register` interactive session and returns `{"state":"NeedsLogin","auth_url":"..."}` (or current `Running` state if already authorized) |
| `POST /tailscale/{name}/logout` | Expire current node key on control server | Sends `RegisterRequest` key expiry, clears active session, transitions node to `NeedsLogin` |
| `PUT /tailscale/{name}/exit-node` | Runtime exit-node selector | Body `{"exit_node": "tokyo-exit" \| "100.64.0.9" \| "auto:any" \| ""}`; updates `AllowedIpsTable` atomically |
| `POST /tailscale/{name}/ping` | DISCO-level path diagnostic | Body `{"target": "nas" \| "100.64.0.2"}`; sends DISCO `Ping` and returns `{"path":"direct"\|"derp","endpoint":"...","rtt_ms":4.2}` |

Companion `meow-cli` subcommands (`crates/meow-cli`, documented with runnable examples in `crates/meow-cli/skills/meow-cli/SKILL.md`):
- `meow-cli tailscale status [<name>]`
- `meow-cli tailscale login <name>`
- `meow-cli tailscale logout <name>`
- `meow-cli tailscale exit-node <name> <peer|auto:any|none>`
- `meow-cli tailscale ping <name> <peer>`

## 7. Security, Privacy & Footprint Budgets

1. **Zero Telemetry Guarantee (`sing-box#3470` Prevention)**: Implements **zero** `logtail` client code, zero control-plane `LogID` uploads, and scrubs environment variables from `Hostinfo`.
2. **Secret Redaction**: `auth-key`, `oauth-client-secret`, `MachinePrivateKey`, `NodePrivateKey`, and `DiscoPrivateKey` implement custom `Debug` (`"[REDACTED]"`) and `ZeroizeOnDrop`, are never written to `logbook`, and never persist plaintext auth keys to `<state-file>`.
3. **Quantitative Footprint & Performance Targets (ADR-0006/0007/0008/0011)**:
   - **Stripped Binary Delta (`aarch64-unknown-linux-musl`, `full`)**: `<= +300 KiB`, keeping total `full` binary well within the `18 MiB` (`aarch64-musl`) and `20 MiB` (`x86_64-musl`) hard caps, and `0 B` delta on `minimal` (`8.5 MiB` cap).
   - **Memory Footprint**: `<= 2.5 MiB` steady-state RSS for a 20-peer tailnet (`lazy Tunn` + `meow-wgstack` sparse `mmap` TCP buffers + bounded streaming `zstd` decoder).
   - **Hot-Path Allocation & Struct Sizes**: `0` added heap allocations in `meow-tunnel` relay setup (`ADR-0008`); `0 B` struct size increase on `Metadata` (`224 B`), `ConnectionInfo` (`120 B`), `UdpSession` (`40 B`), and `CacheEntry` (`72 B`) (`ADR-0011`).
   - **High-Throughput Data-Plane Architecture**: See [`docs/specs/tailscale-throughput.md`](tailscale-throughput.md) for the multi-core `CryptoPool` AEAD pipeline, lock-free `WgStream` Phase-2 split, dedicated `meow-ts-dp` actor thread, Linux `UDP_SEGMENT` (GSO) / `UDP_GRO` offloads, and `208 KiB` `rmem_max`-safe ACK-clocked `TcpTxPacer`.

## 8. Verification Plan

1. **Unit & Wire-Vector Tests**:
   - `controlbase` `Noise_IK_25519_ChaChaPoly_BLAKE2s` handshake + **big-endian** `u64` nonce transport framing round-trip and tamper rejection.
   - `nacl_box` (`HSalsa20` + `XSalsa20-Poly1305`) official NaCl / libsodium vector verification and MAC rejection.
   - `MapResponse` zstd streaming decode and incremental delta merger (`Peers`, `PeersChanged`, `PeersChangedPatch`, `PeersRemoved`, `PacketFilter: None` vs `Some([])`).
   - `AllowedIpsTable` LPM routing (`peer /32 & /128`, `accept-routes`, `exit-node`, `exit-node-allow-lan-access`), `PacketFilter` ACL evaluation, MagicDNS (`A`/`AAAA`/`PTR`/`ExtraRecords`), and `TAILSCALE` rule CGNAT non-capture (`100.64.99.99` rejected while `100.64.0.2` and `100.100.100.100` match).
   - `crate_invariants_test` F5 socket chokepoint scan, `crate_publish_metadata_test` 15-crate lockstep invariant, and `minimal` feature-isolation checks.
2. **Deterministic In-Process E2E Harness (`crates/meow-proxy/tests/tailscale_e2e.rs` & `crates/meow-api/tests/`)**:
   - Embedded Rust mock TS2021 Noise/h2c coordination server + mock DERP v2 relay server + two in-process `TailscaleNode` instances exercising AuthKey registration, interactive `AuthURL` `Followup` login, DERP relay bootstrap, DISCO `CallMeMaybe` + direct UDP `Ping`/`Pong` hole-punching upgrade, TCP & UDP relay, Subnet Router & Exit Node switching, MagicDNS `ts://<name>`, `TAILSCALE` rule matching, `/tailscale/*` REST endpoints, and `PUT /configs` generation-keyed node reuse / clean socket teardown.
