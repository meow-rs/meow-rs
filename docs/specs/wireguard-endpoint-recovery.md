# Spec: WireGuard Outbound Endpoint Re-Resolution and Socket Rebind Recovery (`meow-wireguard`, `meow-wgstack`, `meow-proxy`)

Status: Implemented
Owner: pm
Tracks: issue #1230
Related: [proxy-wireguard-server.md](proxy-wireguard-server.md), [wireguard-timer-log-levels.md](wireguard-timer-log-levels.md)

## Problem Statement

After system sleep/resume, interface migration (Wi-Fi/Ethernet switch, Windows `IP_UNICAST_IF` adapter reset), or remote DDNS endpoint IP rotation, a direct `type: wireguard` outbound could remain permanently wedged in a `ConnectionExpired` / `HANDSHAKE(REKEY_TIMEOUT)` loop until a manual config reload or `reset_sessions` call:

1. **Pinned peer IP and interface binding (`crates/meow-proxy/src/wireguard/adapter.rs`):**
   `ensure_pump()` resolves `config.server` once, binds a UDP socket via `bind_udp_for_peer(peer.ip())` (which pins `IP_UNICAST_IF` / `IPV6_UNICAST_IF` on Windows), and `connect(peer)`s it for the lifetime of the `WgPump` task, reusing the existing `PumpHandle` while `!h.is_dead()`.
2. **Non-terminating timer loop (`crates/meow-proxy/src/wireguard/pump.rs`):**
   When `Tunn::update_timers` returned `TunnResult::Err(WireGuardError::ConnectionExpired)` (after `REJECT_AFTER_TIME * 3` = 540 s of sleep/silence or `REKEY_ATTEMPT_TIME` = 90 s of unanswered handshakes), `WireHalf::tick_timers` unconditionally called `format_handshake_initiation(&mut dst, true)` on the same `Endpoint` and `endpoint_addr`, never stopping the pump so `ensure_pump()` could re-resolve DNS or rebind a fresh socket.
3. **Swallowed connected-UDP route/interface send errors (`crates/meow-wgstack/src/endpoint.rs`):**
   Unlike `ProxyEndpoint` (which terminates its TX bridge on write errors so `_rx_pulse` → `ConnectionReset` stops the pump), `BridgedEndpoint::spawn` logged all non-`WouldBlock` `try_send` errors at `debug!` and kept the bridge alive even on local route/interface/socket-death errnos (`ENETDOWN`, `ENETUNREACH`, `EHOSTUNREACH`, `EADDRNOTAVAIL`, `ENXIO`, Windows `WSAENETDOWN` / `WSAENETUNREACH` / `WSAEHOSTUNREACH` / `WSAENETRESET` / `WSAEADDRNOTAVAIL`).

## Design & Recovery Contract

### 1. Connected-Socket Terminal TX Errors in `BridgedEndpoint` (`meow-wgstack`)

In `BridgedEndpoint::spawn`:

- **Unconnected sockets (`!ep.is_connected()`, used by `meow-listener`'s multi-peer inbound WireGuard server):**
  Keep per-datagram drop semantics unchanged for all non-`WouldBlock` send errors so one unreachable roaming peer never tears down the shared server listener.
- **Connected sockets (`ep.is_connected()`, used exclusively by `meow-proxy`'s outbound pump):**
  - `WouldBlock`: await `ep.writable()` (unchanged).
  - `Interrupted`: retry the current datagram in place without dropping it.
  - Per-datagram / peer-ICMP / packet-filter errors (`EMSGSIZE` / `WSAEMSGSIZE`, `ENOBUFS` / `WSAENOBUFS`, `ECONNREFUSED` / `WSAECONNREFUSED`, `ECONNRESET` / `WSAECONNRESET`, `PermissionDenied`): drop only the offending datagram (`sent += 1`) at `debug!`, preserving `bridged_tx_oversized_drops_only_that_datagram` and surviving brief remote peer restarts or single-packet filter rejections.
  - Local route, interface, or socket-binding failure (`is_terminal_connected_udp_send_error`: `NetworkDown`, `NetworkUnreachable`, `HostUnreachable`, `AddrNotAvailable`, `NotConnected`, `BrokenPipe`, plus Unix `ENETDOWN`/`ENETUNREACH`/`EHOSTUNREACH`/`EHOSTDOWN`/`EADDRNOTAVAIL`/`ENETRESET`/`ENOTCONN`/`EPIPE`/`EBADF`/`ENXIO` and Windows `10009`/`10049`/`10050`/`10051`/`10052`/`10057`/`10064`/`10065`/`1231`/`1232`): log at `debug!` and `break 'outer`. Dropping `_rx_pulse` immediately stops the RX bridge and surfaces `ConnectionReset` to `WgPump::run`, which exits so `ensure_pump()` rebuilds.

### 2. Pump Exit on `ConnectionExpired` and Unanswered Handshake Exhaustion (`meow-wireguard`, `meow-proxy::wireguard::pump`)

`Tunn` tracks `handshake_retries: u8` at its single `format_handshake_initiation` chokepoint (`PATCH(22)`):

- Reset `handshake_retries = 0` when starting a new handshake (`!self.handshake.is_in_progress()`), when `handle_handshake_response` or `handle_handshake_init` completes a session, or when `clear_all()` fires; increment `handshake_retries` on forced resends while `self.handshake.is_in_progress()` (covering both `update_timers` `REKEY_TIMEOUT` retries and `PATCH(20)` `encapsulate` packet-pressure stale retries).
- Expose `Tunn::handshake_in_progress(&self) -> bool` and `Tunn::unanswered_handshake_retries(&self) -> u8` (`0` whenever `!self.handshake.is_in_progress()`).
- Run `tick_timers` right after `drain_wire_flood()` and before servicing any mailbox message (including a message received from the parked `tokio::select!` arm, stashed in `parked_msg` until the next loop top so an expired post-sleep pump exits before answering `UdpBind` or `DialTcp`):
  - **`TunnResult::Err(WireGuardError::ConnectionExpired)`:** `Tunn` has already zeroized all session keys and cleared its queue (`clear_all()`). Return `false` to exit `'outer` (`warn!` if `was_in_flight`; `debug!` on passive 540 s idle/sleep expiry so idle tunnels emit zero `WARN` noise and release their socket/bridge thread until the next dial).
  - **`unanswered_handshake_retries() >= MAX_UNANSWERED_HANDSHAKE_RETRIES` (`3`, i.e., initial initiation plus two 5 s retries unanswered across ~15 s — wider than `HANDSHAKE_DIAL_LIMIT` = 10 s):** log `warn!` and return `false` to exit `'outer`.

### 3. Race-Free Stale-Pump Eviction and One-Shot Respawn (`meow-proxy::wireguard::adapter`)

- `WireGuardCore::ensure_pump_state` returns `(Arc<PumpHandle>, bool)` where `reused == true` indicates an already-running `PumpHandle` was reused.
- `WireGuardCore::request_pump` centralizes mailbox dispatch for both `dial_tcp_addr` and `bind_udp_raw`: when either `tx.send` fails or `reply_rx` closes (`Err(_)`) because a reused pump exited before answering (for example, waking from `> 540 s` sleep concurrently with the first post-wake TCP dial or UDP bind), `evict_pump_if_same` atomically clears that exact `Arc<PumpHandle>` from `self.pump` (avoiding any window before `JoinHandle::is_finished` flips) and retries once on a freshly resolved and rebound pump.

## Verification Plan

1. **`meow-wgstack` unit tests (`crates/meow-wgstack/src/endpoint.rs`):**
   - Verify `is_terminal_connected_udp_send_error` classifies route/interface/socket-death errors as terminal while keeping `EMSGSIZE`, `ENOBUFS`, `ECONNREFUSED`, `ECONNRESET`, `PermissionDenied`, `WouldBlock`, and `Interrupted` non-terminal.
   - Verify an unconnected `BridgedEndpoint` survives `EADDRNOTAVAIL` / unreachable peer sends without tearing down the RX/TX bridge.
2. **`meow-proxy` WireGuard unit & integration tests (`pump.rs`, `adapter.rs`, `wireguard_integration.rs`):**
   - Verify `tick_timers` stops the pump after `MAX_UNANSWERED_HANDSHAKE_RETRIES` unanswered `REKEY_TIMEOUT` retries (including `PATCH(20)` packet-pressure retries in `drain_device_tx`), while resetting retry state on a valid `HandshakeResponse`.
   - Verify a parked `WgPump::run` waking with due expired timers and an already-queued `ActorMsg::UdpBind` exits before answering `reply_rx` so `WireGuardCore::request_pump` respawns cleanly instead of returning a dead `WgPacketConn`.
   - Verify `stopping_preexisting_pump_respawns_once_and_reresolves_endpoint` and `direct_pump_re_resolves_endpoint_when_recreated_after_pump_exit` re-query `HostResolver` (`wg.example.com`) and respawn transparently.
3. **Workspace Regression Bar (`CLAUDE.md`):**
   - `cargo fmt --all -- --check`, 3-way `cargo clippy --all-targets -- -D warnings`, WireGuard & listener-wireguard clippy/test suites, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`, and `cargo tree` ring/minimal checks.
