# AnyTLS Outbound Session Pool Options, Upstream Defaults, and Lazy Reaper

## Status

Implemented (Issue #1217).

## Problem Statement

1. **Unwired mihomo AnyTLS Pool Options**: `crates/meow-config/src/proxy_parser.rs` (`reject_unsupported_anytls_options`) previously accepted `idle-session-check-interval`, `idle-session-timeout`, `min-idle-session`, and `disable-reuse` only as warn-ignored fields and discarded them instead of wiring them into `AnytlsAdapter` / `meow-anytls`.
2. **Default Divergence from Upstream (`60s / min 1` vs `30s / min 0`)**: `meow_anytls::client::SessionPoolConfig::default()` used `check_interval = 30s`, `idle_timeout = 60s`, and `min_idle_sessions = 1`, whereas upstream `anytls-go` and mihomo (`adapter/outbound/anytls.go`) default to `check_interval = 30s`, `idle_timeout = 30s`, `min_idle_sessions = 0`, and `disable_reuse = false`.
   - Under a standard 60-second `url-test` / `fallback` probe interval, `idle_timeout = 60s` raced the probe cadence, alternating between ~1-RTT warm session reuse and full TCP+TLS+AnyTLS cold dials (delay sawtooth oscillation), while `min_idle_sessions = 1` pinned one idle TCP+TLS socket open indefinitely per probed AnyTLS node.
3. **Eager Background Reaper Task Per Node**: `SessionPool::with_config` unconditionally called `tokio::spawn` at construction time, requiring an active Tokio reactor merely to parse/construct an `AnytlsAdapter` and keeping a 30-second timer task alive forever for every unused `proxy-provider` AnyTLS node and even for `disable-reuse: true` nodes.
4. **Heartbeat Timeout Coupled to `idle_timeout`**: `Client::session_over_transport` previously configured `SessionHeartbeatConfig { interval: pool_config.check_interval, timeout: pool_config.idle_timeout }`. Because `Session::start_client` checks `Instant::now() - last_received > timeout` *after* sleeping for `interval` and *before* sending the next `HeartRequest`, setting `idle_timeout <= check_interval` (including the upstream-aligned `30s / 30s` default once RTT + timer jitter > 0, or any config such as `idle-session-timeout: 10` with `idle-session-check-interval: 30`) falsely declared active sessions dead on the next heartbeat tick.

## Design Goals

1. **Full mihomo Option Parity & Strict Validation**: Parse, validate, and wire `idle-session-check-interval`, `idle-session-timeout`, `min-idle-session`, and `disable-reuse` on `type: anytls` nodes (static `proxies:`, `proxy-providers:`, and `subscriptions:`), removing them from the warn-ignored list.
2. **Single Source of Truth for Upstream Defaults**: Align `SessionPoolConfig::default()` to `(30s, 30s, 0, false)` and re-export it from `meow-proxy` as `AnytlsPoolOptions` so `meow-config`, `meow-proxy`, and `meow-anytls` share one canonical default definition.
3. **Zero Idle Tasks & Runtime-Free Construction**: Spawn the periodic idle-cleanup timer lazily when a session actually enters `idle`, and exit the timer task automatically under the pool state lock as soon as `idle` becomes empty (or abort immediately on `reset()`, `stop_cleanup_task()`, or `Drop`).
4. **Clean `disable-reuse: true` Lifecycle**: Bypass idle checkouts, closing micro-waits, and idle insertion when `disable_reuse` is `true`, closing each stream's dedicated session immediately upon stream completion while keeping active sessions tracked in `PoolState::live` so `reset_sessions()` (Issue #695 outbound-interface flush) and `PooledStream::poll_shutdown` clean-FIN reporting remain intact.
5. **Independent Active-Session Liveness Heartbeat**: Size `SessionHeartbeatConfig.timeout` from `check_interval.saturating_mul(2)` (skipping the heartbeat task when `check_interval` is zero) so `idle_timeout` controls only idle-pool eviction and never kills active sessions carrying traffic.

## YAML Schema & Validation Contract

```yaml
proxies:
  - name: anytls-sample
    type: anytls
    server: example.com
    port: 443
    password: "secret"
    idle-session-check-interval: 30
    idle-session-timeout: 30
    min-idle-session: 0
    disable-reuse: false
```

| Field | Type | Default | Normalization & Validation Rules |
| --- | --- | --- | --- |
| `idle-session-check-interval` | non-negative integer (seconds) | `30` | Omitted, `null`, or `0` resolves to `30`s (upstream `<= 0` fallback). Values `> meow_common::MAX_DURATION_SECS` (`315_360_000`) or negative / non-integer values fail node parsing. |
| `idle-session-timeout` | non-negative integer (seconds) | `30` | Omitted, `null`, or `0` resolves to `30`s (upstream `<= 0` fallback). Values `> meow_common::MAX_DURATION_SECS` (`315_360_000`) or negative / non-integer values fail node parsing. |
| `min-idle-session` | non-negative integer (`usize`) | `0` | Omitted or `null` resolves to `0`. Negative, non-integer, or `> usize::MAX` values fail node parsing. Never pre-allocates or pre-dials; only bounds how many newest idle sessions survive past `idle_timeout`. |
| `disable-reuse` | `bool` | `false` | Omitted or `null` resolves to `false`. Non-boolean values fail node parsing. |

`reject_unsupported_anytls_options` continues to hard-reject enabled `ech-opts`, `certificate`, and `private-key`, and warn-ignores only the remaining unimplemented fields (`shadow-tls-opts`, `restls-opts`, `jls-opts`, `client-metadata`).

## Runtime Architecture & Invariants

### 1. Lazy Reaper Lifecycle (`SessionPool`)

- `PoolState` owns `cleanup_id: u64` and `cleanup_task: Option<(u64, JoinHandle<()>)>` under the single `PoolInner::state` `Mutex`.
- `SessionPool::with_config` spawns nothing and does not require a Tokio runtime.
- When `PoolInner::return_checkout` transitions a healthy session to `LiveState::Idle` (only when `!config.disable_reuse`), it calls `ensure_cleanup_task_locked(&mut state, session)`:
  - No-op if `config.check_interval.is_zero()`, `Instant::now().checked_add(config.check_interval)` overflows, or `state.cleanup_task` already holds an unfinished `JoinHandle`.
  - Resolves a Tokio runtime handle via `session.runtime_handle().cloned().or_else(|| tokio::runtime::Handle::try_current().ok())` so off-runtime `PooledStream::start_close` / `return_checkout` completions also arm the reaper without panicking.
  - Increments `state.cleanup_id`, spawns the reaper loop with `tokio::time::interval_at(first_tick, check_interval)` (`MissedTickBehavior::Delay`, avoiding a redundant immediate tick at `t = 0`), and stores `(task_id, handle)`.
- On each tick, `PoolInner::sweep_expired(Some(task_id))` locks `state`:
  - If `state.cleanup_task` no longer matches `task_id` (superseded by `reset()` or `stop_cleanup_task()`), returns `false` without mutating state.
  - Delegates to `PoolInner::evict_expired_locked` to sweep expired/closed entries in `state.idle` (iterating newest-first via `.rev()` so `keep < min_idle_sessions` retains the newest sessions).
  - If `state.idle.is_empty()` at the end of the sweep, clears `state.cleanup_task = None` inside the same lock acquisition and returns `false` so the task exits cleanly with zero race against concurrent `return_checkout` calls.
- `PoolInner::pop_idle_locked` enforces the same `idle_timeout` / `min_idle_sessions` contract synchronously on checkout (Issue #1239) so expired idle sessions are evicted and closed instead of being handed out between `check_interval` ticks:
  - When `min_idle_sessions == 0`, any popped idle entry with `now.duration_since(entry.idle_since) >= idle_timeout` is evicted into `stale` and closed outside the lock.
  - When `min_idle_sessions > 0` and `state.idle.len() > min_idle_sessions`, checkout checks whether the oldest idle entry is still open and fresh (O(1) fast path); otherwise it runs `evict_expired_locked` before popping so at most `min_idle_sessions` newest idle entries survive past `idle_timeout` and surplus expired entries are closed immediately.
- `take_all` (`reset()` and `Drop`) and `stop_cleanup_task()` take and `abort()` `state.cleanup_task` under `state` lock.

### 2. `disable-reuse: true` Semantics

- `checkout()` and `poll_closing_checkout()` return `Err(state.generation)` immediately; `checkout_or_claim_closing_wait()` returns `CheckoutAttempt::Dial(state.generation)` without claiming `WaitClosing`; `mark_closing()` is a no-op.
- Newly dialed sessions are still registered in `PoolState::live` as `LiveState::CheckedOut` so `reset_sessions()` closes active streams on interface changes and rejects dials straddling a reset.
- `return_checkout()` takes the close branch (`state.take_live(session_id)` + `spawn_close(session)`) instead of inserting into `state.idle`. `CheckoutState::finish_return()` still marks `CHECKOUT_CLEAN`, preserving `Ok(())` on `PooledStream::poll_shutdown` after a committed local FIN, while `OwnerEnd::RemoteFin` only fires after all preceding `Push` frames have been drained by the reader.

### 3. Heartbeat Liveness Decoupling

- `Client::session_over_transport` constructs `SessionHeartbeatConfig` only when `!pool_config.check_interval.is_zero()`, with:
  - `interval = pool_config.check_interval`
  - `timeout = pool_config.check_interval.saturating_mul(2)`
- `Session::start_client` also filters out `interval.is_zero()` before calling `tokio::time::interval`, preventing panics for direct programmatic callers.

## Verification Matrix

- **`meow-anytls` unit tests**:
  - `SessionPoolConfig::default()` equals `(30s, 30s, 0, false)`.
  - Synchronous plain `#[test]` constructs and drops `SessionPool` / `Client` outside any Tokio runtime without panicking, and `has_cleanup_task()` stays `false` until a session enters `idle`.
  - Lazy reaper spawns on first idle return, evicts all expired sessions at `t >= 30s` under default `min_idle_sessions = 0`, clears `cleanup_task` and exits once `idle` empties, and respawns cleanly when a subsequent session enters `idle`.
  - `min_idle_sessions = 1` continues to retain the newest session across `idle_timeout`.
  - `disable_reuse = true` dials a fresh session per stream, closes each session immediately upon stream close (`live == 0, idle == 0`, zero reaper tasks), reports `Ok(())` on clean `poll_shutdown`, delivers full response bytes before `RemoteFin` teardown, and closes active in-flight sessions on `reset_sessions()`.
  - Active sessions with `idle_timeout <= check_interval` (both `30s / 30s` and `30s / 5s`) survive across multiple heartbeat intervals while the peer answers `HeartRequest`, and close promptly when the peer stops answering.
- **`meow-proxy` integration tests**:
  - End-to-end TCP and UoT UDP round trips against `AnytlsServer` with `disable_reuse: true` verify per-stream transport dials (`CountingFrontDialer` dial count increments per sequential TCP/UDP stream) and `(live, idle) == (0, 0)` after stream drop.
- **`meow-config` unit tests**:
  - Plain synchronous `#[test]` parses `type: anytls` outside Tokio runtime.
  - Default, custom, `null`, and `0 -> 30s` values wire the exact `AnytlsPoolOptions` onto `AnytlsAdapter` with zero `ignoring options` warnings for the four pool keys.
  - Negative, float, wrong-type, and `> MAX_DURATION_SECS` (`315_360_001` / `u64::MAX`) values fail with clear field-named errors, while `315_360_000` succeeds.
