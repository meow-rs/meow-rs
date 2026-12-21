# Spec: Unified Target and Outbound Context in Dial-Error Warnings (`meow-listener`, `meow-tunnel`)

Status: Implemented
Owner: pm
Tracks: issue #1224

## Problem Statement

On production routers and gateways running `log-level: warn`, the per-connection `INFO` routing line (`... match ... using ...`) is suppressed. When an outbound dial fails, the operator relies entirely on the `WARN` dial-error line to identify which destination and which outbound (including the committed member behind a proxy group) failed.

`crates/meow-tunnel/src/tcp.rs` (`route_inbound_tcp_scoped`) already wraps `with_dial_timeout(proxy.name(), proxy.dial_tcp(&metadata))` in `meow_proxy::group::watch_dial_pick(...)` and formats failed dials via `DialVia`:

```text
{conn_type} {remote_address} dial error using {dial_via}: {error}
```

However, the three remaining `WARN`-level direct dial sites outside `meow-tunnel/src/tcp.rs` lacked this context:

1. **TProxy TCP (`crates/meow-listener/src/tproxy/mod.rs`, `handle_tproxy_flow`):**
   Logged `TProxy dial error: {e}`, omitting destination (`metadata.remote_address()`), rule target outbound, and picked group member.
2. **Plain-HTTP single-request proxy (`crates/meow-listener/src/http_proxy.rs`, `handle_http_inner`):**
   Logged `{host}:{port} HTTP dial error: {e}` using raw pre-pipeline `host:port` (missing Fake-IP reversal and sniffer `override-destination: true` rewrites) and omitting `using {dial_via}`.
3. **Tunnel UDP NAT (`crates/meow-tunnel/src/udp.rs`, `handle_udp`):**
   Logged `UDP dial error for {src} -> {dst_addr}: {e}`, omitting `using {dial_via}`.

## Log Format Contract

| Path | Site | `WARN` format |
| --- | --- | --- |
| Blind-relay TCP (SOCKS5, HTTP CONNECT, TUN, server inbounds) | `meow-tunnel/src/tcp.rs` (`route_inbound_tcp_scoped`) | `"{} {} dial error using {}: {}"` (`conn_type`, `metadata.remote_address()`, `DialVia`, `e`) |
| Transparent TCP (REDIRECT / TPROXY) | `meow-listener/src/tproxy/mod.rs` (`handle_tproxy_flow`) | `"{} {} dial error using {}: {}"` (`conn_type`, `metadata.remote_address()`, `DialVia`, `e`) |
| Plain-HTTP proxy (non-CONNECT) | `meow-listener/src/http_proxy.rs` (`handle_http_inner`) | `"{} {} dial error using {}: {}"` (`conn_type`, `metadata.remote_address()`, `DialVia`, `e`) |
| Tunnel UDP NAT | `meow-tunnel/src/udp.rs` (`handle_udp`) | `"UDP dial error for {} -> {} using {}: {}"` (`src`, `dst_addr`, `DialVia`, `e`) |

`DialVia::new(proxy.as_ref(), pick, &metadata)` formats as:
- `<target>` when `proxy` is a leaf adapter, a non-rematch `relay` group, or an empty/all-unusable group that failed before committing a member (`NoProxyAvailable` / `NotSupported`).
- `<target> → <picked_leaf>` when `proxy` is a proxy group (including arbitrarily nested groups) and the dial committed to `<picked_leaf>`.

## Architectural & Boundary Invariants

1. **Workspace API Surface (`meow_tunnel::DialVia`):**
   Promote `DialVia<'a>` and `DialVia::new` in `crates/meow-tunnel/src/tcp.rs` to `pub` and re-export `pub use tcp::DialVia;` in `crates/meow-tunnel/src/lib.rs`, matching `MatchedRule` and `UsingProxy`.
2. **Non-Shadowed UDP Pick Propagation (`TunnelInner::dial_udp_tracked`):**
   `dial_udp_tracked` already runs an inner `DIAL_PICK` task-local scope (`watch_dial_pick` when `Statistics::is_headless()`, or `watch_dial_chain` otherwise where `pick = path.last().cloned()`). Wrapping `dial_udp_tracked` in an outer `watch_dial_pick` would be shadowed by the inner `DIAL_PICK.scope(...)` and return `None` for the outer pick. Instead, `dial_udp_tracked` returns `Result<(Box<dyn ProxyPacketConn>, Option<uuid::Uuid>), (MeowError, Option<Arc<dyn Proxy>>)>`, preserving the committed `pick` on `Err((e, pick))` for `handle_udp` while keeping the public `dial_udp*` signatures unchanged.
3. **Provider-Member Reference Hygiene Across Long-Lived TCP Relays:**
   In `route_inbound_tcp_scoped`, `handle_tproxy_flow`, and `handle_http_inner`, `Ok(mut remote)` drops `pick` immediately after releasing the route-generation pin (`drop(route.take())`), ensuring an hours-long TCP relay never retains a strong `Arc<dyn Proxy>` to a superseded proxy-provider member across provider refreshes.
4. **Group Selection Races & `dialer-proxy` Isolation:**
   - `watch_dial_members` records `crate::dialer::chain_depth()` at scope entry, and `note_dial_pick` ignores deeper hops, so `dialer-proxy` front-hop group selections never overwrite the connection's own outbound pick.
   - `LoadBalanceGroup` round-robin rotation or `SelectorGroup` mid-dial re-selection occurring concurrently or during the dial cannot misattribute the failed member because `DialAttempt::run` and `SelectorGroup` record the committed `Arc<dyn Proxy>` before awaiting the member dial.
5. **Performance & Layout Budgets (ADR-0008 / ADR-0011):**
   - `watch_dial_pick` uses inline `SmallVec<[Arc<dyn Proxy>; 1]>` with `truncate(0)` + `push`, adding zero heap allocations on the relay setup path.
   - Key struct sizes (`Metadata`, `ConnectionInfo`, `UdpSession`, `CacheEntry`, `ReverseEntry`) are untouched.

## Verification Plan

1. **Unit tests (`meow-tunnel`, `meow-listener`) under scoped `Level::WARN` capture (`Interest::sometimes()` global fallback):**
   - `meow-tunnel/src/udp.rs`: `handle_udp` dial failure through nested groups, leaf nodes, and mid-dial selection flips / round-robin races in both normal and `headless` statistics modes.
   - `meow-listener/src/tproxy/mod.rs`: `handle_tproxy_flow` dial failure through nested groups (including round-robin) and leaf nodes, plus Fake-IP / snooped / sniffed hostname formatting via `metadata.remote_address()`.
   - `meow-listener/src/http_proxy.rs`: `handle_http` plain-HTTP request dial failure returning `502 Bad Gateway` and logging `HTTP <remote_address> dial error using <DialVia>: <err>` for group, leaf, and `override-destination: true` Host-rewritten targets.
2. **Workspace Regression Gates (`CLAUDE.md`):**
   - `cargo fmt --all -- --check`
   - 3-way workspace `cargo clippy --all-targets` (`default`, `--no-default-features`, `--all-features`) + `-p meow-common`
   - `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`
   - `cargo test -p meow-tunnel --test alloc_count_test`
   - Full `CLAUDE.md` Regression Bar suite.
