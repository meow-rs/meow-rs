# Spec: WireGuard Outbound Endpoint Re-Resolution and Socket Rebind Recovery (`meow-wgstack`, `meow-proxy`)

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
  - Per-datagram / peer-ICMP errors (`EMSGSIZE` / `WSAEMSGSIZE`, `ENOBUFS` / `WSAENOBUFS`, `ECONNREFUSED` / `WSAECONNREFUSED`, `ECONNRESET` / `WSAECONNRESET`): drop only the offending datagram (`sent += 1`) at `debug!`, preserving `bridged_tx_oversized_drops_only_that_datagram` and surviving brief remote peer restarts.
  - Local route, interface, or socket-binding failure (`is_terminal_connected_udp_send_error`: `NetworkDown`, `NetworkUnreachable`, `HostUnreachable`, `AddrNotAvailable`, `NotConnected`, `BrokenPipe`, `PermissionDenied`, plus Unix `ENETDOWN`/`ENETUNREACH`/`EHOSTUNREACH`/`EHOSTDOWN`/`EADDRNOTAVAIL`/`ENETRESET`/`ENOTCONN`/`EPIPE`/`EBADF`/`ENXIO` and Windows `10009`/`10013`/`10049`/`10050`/`10051`/`10052`/`10057`/`10064`/`10065`/`1231`/`1232`): log at `debug!` and `break 'outer`. Dropping `_rx_pulse` immediately stops the RX bridge and surfaces `ConnectionReset` to `WgPump::run`, which exits so `ensure_pump()` rebuilds.

### 2. Pump Exit on `ConnectionExpired` and Unanswered Handshake Exhaustion (`meow-proxy::wireguard::pump`)

`WireHalf` tracks `(handshake_in_flight: bool, handshake_retries: u8)`:

- Set `handshake_in_flight = true` whenever a `HandshakeInit` is emitted outside `update_timers` (`kick_handshake`, no-session `drain_device_tx`, or `wire_error` desync kick).
- Clear `handshake_in_flight = false` and `handshake_retries = 0` when an authenticated `HandshakeResponse` is accepted (on both `drain_wire` and `decapsulate_wire`); reset `handshake_retries = 0` on an authenticated `CookieReply` so cookie-challenged handshakes under load are not penalized.
- Run `tick_timers` right after `drain_wire_flood()` and before draining new mailbox messages in `WgPump::run`:
  - **`TunnResult::Err(WireGuardError::ConnectionExpired)`:** `Tunn` has already zeroized all session keys and cleared its queue (`clear_all()`). Return `false` to exit `'outer` (`warn!` if `handshake_in_flight || handshake_retries > 0`; `debug!` on passive 540 s idle/sleep expiry so idle tunnels emit zero `WARN` noise and release their socket/bridge thread until the next dial).
  - **`TunnResult::WriteToNetwork(b)` with `b.first() == Some(&1)` (`HandshakeInit`):**
    - If `!was_in_flight`: mark `handshake_in_flight = true; handshake_retries = 0` (start of a timer-driven rekey or dead-peer check) and transmit.
    - If `was_in_flight`: increment `handshake_retries` (`REKEY_TIMEOUT` = 5 s retry). Once `handshake_retries >= MAX_UNANSWERED_HANDSHAKE_RETRIES` (`3`, i.e., initial initiation plus two 5 s retries unanswered across ~15 s — wider than `HANDSHAKE_DIAL_LIMIT` = 10 s), log `warn!` and return `false` to exit `'outer`.

### 3. Race-Free Stale-Pump Eviction and One-Shot Respawn (`meow-proxy::wireguard::adapter`)

- `WireGuardCore::ensure_pump` returns `(Arc<PumpHandle>, bool)` where `reused == true` indicates an already-running `PumpHandle` was reused.
- When `dial_tcp_addr` or `bind_udp_raw` sends to a `PumpHandle` and either `tx.send` fails or `reply_rx` closes (`Err(_)`) because the pump exited before answering (for example, waking from `> 540 s` sleep concurrently with the first post-wake dial), `WireGuardCore::evict_pump_if_same` atomically clears that exact `Arc<PumpHandle>` from `self.pump` (avoiding any window before `JoinHandle::is_finished` flips) and, if `reused` was `true`, retries once via `ensure_pump()` to re-resolve `config.server`, bind a fresh UDP socket, and complete the caller's first post-wake request without failing it.

## Verification Plan

1. **`meow-wgstack` unit tests (`crates/meow-wgstack/src/endpoint.rs`):**
   - Verify `is_terminal_connected_udp_send_error` classifies route/interface/socket-death errors as terminal while keeping `EMSGSIZE`, `ENOBUFS`, `ECONNREFUSED`, `ECONNRESET`, `WouldBlock`, and `Interrupted` non-terminal.
   - Verify an unconnected `BridgedEndpoint` survives `EADDRNOTAVAIL` / unreachable peer sends without tearing down the RX/TX bridge, while a connected `BridgedEndpoint` encountering a terminal send failure closes both bridge halves (`ConnectionReset`).
2. **`meow-proxy` WireGuard unit & integration tests (`pump.rs`, `adapter.rs`, `wireguard_integration.rs`):**
   - Verify `tick_timers` stops the pump on passive `ConnectionExpired` (at `DEBUG`, zero `WARN`) and after `MAX_UNANSWERED_HANDSHAKE_RETRIES` unanswered `REKEY_TIMEOUT` retries (at `WARN`), while resetting retry state on a valid `HandshakeResponse`.
   - End-to-end recovery test: establish a full tunnel to peer endpoint A (`wg.example.com` → IP A), retire peer A and rotate `HostResolver` for `wg.example.com` to new peer endpoint B (simulating sleep/DDNS/socket blackhole), verify the stuck pump exits automatically and the subsequent dial re-resolves `wg.example.com` to IP B, binds a fresh UDP socket, completes a new handshake, and carries traffic; also verify simultaneous wake-up dial against a stopping pre-existing pump transparently respawns and succeeds on the first attempt.
3. **Workspace Regression Bar (`CLAUDE.md`):**
   - `cargo fmt --all -- --check`, 3-way `cargo clippy --all-targets -- -D warnings`, WireGuard & listener-wireguard clippy/test suites, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`, and `cargo tree` ring/minimal checks.
