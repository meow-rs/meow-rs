# Spec: WireGuard session-expiry timer log levels (`meow-wireguard`)

Status: Implemented
Owner: pm
Tracks: issue #1219
Related: [proxy-wireguard-server.md](proxy-wireguard-server.md), [crates/meow-wireguard/PATCHES.md](../../crates/meow-wireguard/PATCHES.md)

## Problem Statement

`crates/meow-wireguard/src/noise/timers.rs` inherited two `tracing::error!` calls inside `Tunn::update_timers` from upstream `boringtun 0.7.1`:

1. `CONNECTION_EXPIRED(REJECT_AFTER_TIME * 3)` (540 s without a session key renewal).
2. `CONNECTION_EXPIRED(REKEY_ATTEMPT_TIME)` (90 s of unanswered handshake initiation retries while `HandshakeState::InitSent` is active).

Although both branches transition `Handshake` to `HandshakeState::Expired`, clear `sessions` and `packet_queue`, and return `TunnResult::Err(WireGuardError::ConnectionExpired)`, their operational meanings differ sharply:

- **Passive idle expiry (`REJECT_AFTER_TIME * 3` = 540 s):** Fires passively whenever a responder peer (e.g. a mobile client on `listeners: - type: wireguard`) goes idle, sleeps, or disconnects without sending new handshakes — and also fires once at `t = 540 s` after daemon startup for any configured static peer that has never connected yet (`TimeSessionEstablished == 0` while `HandshakeState::None` is not yet `Expired`). The inbound responder caller (`PeerTable::tick` in `meow-listener`) deliberately treats `update_timers` `Err` results at `trace!` level because a responder never re-initiates. Emitting `ERROR` from `timers.rs` without peer or listener context produces false-positive error alerts under `log-level: warn` or `log-level: error`.
- **Active handshake exhaustion (`REKEY_ATTEMPT_TIME` = 90 s):** Reachable only when `self.handshake.timer().is_some()` (`HandshakeState::InitSent`), meaning this `Tunn` actively initiated a handshake and received no response across 90 s of retry attempts, causing queued packets to be dropped. That represents an actual connectivity failure (e.g. an unreachable `type: wireguard` outbound peer), matching the existing `WARN` severity of `HANDSHAKE(REKEY_TIMEOUT)` and `WireHalf::tick_timers` in `meow-proxy` rather than an internal daemon `ERROR` or silent `DEBUG`.

## Log-Level Contract in `Tunn::update_timers`

| Timer event | Trigger condition | Upstream level | `meow-wireguard` level | Rationale |
| --- | --- | --- | --- | --- |
| `SESSION_EXPIRED(REJECT_AFTER_TIME)` | Individual ring slot older than 180 s | `DEBUG` | `DEBUG` (unchanged) | Routine key-slot rotation/aging |
| `CONNECTION_EXPIRED(REJECT_AFTER_TIME * 3)` | No session established/renewed for 540 s | `ERROR` | **`DEBUG`** | Routine passive idle/disconnect lifecycle and key zeroization |
| `CONNECTION_EXPIRED(REKEY_ATTEMPT_TIME)` | Active `InitSent` unanswered for 90 s | `ERROR` | **`WARN`** | Unreachable peer during active initiation; queued packets cleared |
| `HANDSHAKE(REKEY_TIMEOUT)` | Active `InitSent` unanswered for 5 s | `WARN` | `WARN` (unchanged) | Handshake retransmission |
| `HANDSHAKE(REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT (on receive))` | Initiator receiving on near-expiry key (165 s) | `WARN` | `WARN` (unchanged) | Late rekey on receive |
| `HANDSHAKE(KEEPALIVE + REKEY_TIMEOUT)` | Sent data with no authenticated reply for 15 s | `WARN` | `WARN` (unchanged) | Dead-peer detection re-handshake |
| `HANDSHAKE(REKEY_AFTER_TIME (on send))` | Initiator sending on ≥120 s key | `DEBUG` | `DEBUG` (unchanged) | Routine periodic rekey |
| `KEEPALIVE(KEEPALIVE_TIMEOUT)` / `KEEPALIVE(PERSISTENT_KEEPALIVE)` | Passive / configured keepalive | `DEBUG` | `DEBUG` (unchanged) | Routine keepalive |

State transitions (`self.handshake.set_expired()`, `self.clear_all()`, and returning `TunnResult::Err(WireGuardError::ConnectionExpired)`) remain identical to upstream.

## Vendored Patch Discipline

Per `crates/meow-wireguard/PATCHES.md`, every deviation from `boringtun 0.7.1` must be:

1. Marked in-source with a `PATCH(21)` comment at the modified sites in `crates/meow-wireguard/src/noise/timers.rs`.
2. Recorded sequentially as `Patch 21` in `crates/meow-wireguard/PATCHES.md`.
3. Kept free of any new crate or dev-dependency additions (`Cargo.toml` and `Cargo.lock` untouched).

## Verification Plan

1. **`mock-instant` unit tests (`crates/meow-wireguard/src/noise/mod.rs`):**
   - Capture thread-local `tracing` events via a lightweight `tracing::Subscriber` implementation (using `tracing::subscriber::with_default`, zero external dependencies) while holding `TIMER_CLOCK_LOCK`:
     - `idle_reject_after_time_x3_expiry_logs_at_debug`: complete a handshake, advance `MockClock` by `REJECT_AFTER_TIME * 3` (540 s), run `update_timers`, verify `Err(WireGuardError::ConnectionExpired)` and `is_expired()`, verify `CONNECTION_EXPIRED(REJECT_AFTER_TIME * 3)` is emitted at `Level::DEBUG`, and verify zero `WARN` or `ERROR` events are emitted.
     - `unanswered_rekey_attempt_time_expiry_logs_at_warn`: initiate a handshake (`InitSent`) with a queued packet, advance `MockClock` by `REKEY_ATTEMPT_TIME` (90 s), run `update_timers`, verify `Err(WireGuardError::ConnectionExpired)`, `is_expired()`, and `packet_queue.is_empty()`, verify `CONNECTION_EXPIRED(REKEY_ATTEMPT_TIME)` is emitted at `Level::WARN`, and verify zero `ERROR` events are emitted.
2. **WireGuard regression gates (`CLAUDE.md`):**
   - `cargo clippy -p meow-wireguard --all-targets -- -D warnings`
   - `cargo clippy -p meow-wireguard --features mock-instant --all-targets -- -D warnings`
   - `cargo clippy -p meow-wireguard --features wireguard-boring,mock-instant --all-targets -- -D warnings`
   - `cargo test -p meow-wireguard`
   - `cargo test -p meow-wireguard --features mock-instant --lib`
   - `cargo test -p meow-proxy --features wireguard --lib --test wireguard_integration`
   - `cargo test -p meow-listener --features listener-wireguard --lib --test wireguard_listener`
