# Spec: State-Transition Logging and Deduplication for Periodic Health Checks (`meow-proxy`, `meow-tunnel`)

Status: Implemented
Owner: pm
Tracks: issue #1225

## Problem Statement

On embedded routers and gateways running `log-level: warn` with periodic automatic proxy-group health checks (`url-test`, `fallback`, `load-balance`), a persistently unreachable member previously emitted at least two `WARN` lines on every probe tick:

1. `crates/meow-proxy/src/health.rs` (`url_test_with`): logged `WARN` unconditionally on every failed probe (`<node> URL test transport error: <err>` or `<node> URL test timeout after <dur>`), even though `url_test_with` already returns `Result<u16, UrlTestError>` to its caller. On chained outbounds (`dialer-proxy`), `check_chain` also logged an unconditional `WARN` (`health-check: '<owner>' is down: <why>`) alongside up to `CHAIN_CHECK_LIMIT` (3) per-candidate `url_test_with` `WARN` lines.
2. `crates/meow-tunnel/src/health_check.rs` (`run_health_check_loop`): logged `WARN` (`health-check: <group> / <member> is dead (probe failed)`) on every tick where `member.delay == 0`, without failure details and regardless of whether the member was already known dead on prior ticks.

With `interval: 60` and a single offline node, this produced 240+ repetitive `WARN` lines every two hours, rotating small log buffers and evicting actionable runtime warnings.

## Design & Log-Level Contract

### 1. Low-Level Probe Primitives (`meow-proxy::health`)

- **`url_test_with`:** Demote `Ok(Err(e))` and `Err(_)` failure logs from `warn!` to `debug!`, matching the `Ok(Ok(_))` `debug!` line. Callers (`sweep_members`, `probe_many_bounded*`, and REST API delay endpoints) receive `Err(UrlTestError)` and decide user-facing reporting or HTTP `503`/`504` status mapping without duplicate `WARN` output.
- **`UrlTestError::describe(timeout)`:** Format `UrlTestError::Timeout` as `"timeout after {timeout:?}"` and `UrlTestError::Transport(e)` as `e.clone()`.
- **`SweptMember` & `check_chain`:** Extend `SweptMember` with `pub error: Option<String>`:
  - `None` when `delay > 0`.
  - `Some(error.describe(timeout))` when an unchained member fails (or when `check_chain` runs against an empty candidate set).
  - `Some(why)` when a chained member fails every tried front-group hop in `check_chain` (e.g., `"{reason}; unreachable through {tried} members of '{front}' tried"`), demoting `check_chain`'s internal `warn!` to `debug!` while keeping its coalesced `dialer-proxy.check` logbook event unchanged.

### 2. Per-Group State-Transition Logging (`meow-tunnel::health_check`)

Each `run_health_check_loop` task tracks `dead_members: HashSet<SmolStr>` across completed sweeps of its group:

| Previous loop state | Current probe outcome | Log level | Format |
| --- | --- | --- | --- |
| Not in `dead_members` (healthy or first observation) | `delay == 0` | `WARN` | `health-check: <group> / <member> is dead (<reason>)` |
| Already in `dead_members` | `delay == 0` | `DEBUG` | `health-check: <group> / <member> is still dead (<reason>)` |
| In `dead_members` | `delay > 0` | `INFO` | `health-check: <group> / <member> recovered (<delay>ms)` |
| Not in `dead_members` | `delay > 0` | *(none per-member; summary `INFO` unchanged)* | — |

## Boundary & Lifecycle Invariants

1. **Provider Refresh Stability & Bounded Memory:**
   `dead_members` is keyed by member name (`SmolStr`) inside `run_health_check_loop` and replaced after each completed sweep with the current tick's dead set (`dead_members = current_dead`):
   - When a `proxy-provider` or subscription refresh rebuilds fresh `Arc<dyn Proxy>` instances for the same persistently dead member name, `dead_members` retains that name and does not re-emit `WARN`.
   - When a dead member is removed from the group or provider feed, replacing `dead_members` with `current_dead` immediately prunes the stale name, bounding set size to `<= members.len()`.
2. **Lazy Group Idle Ticks:**
   Skipped ticks (`!should_probe`, missing group, or `None` `member_proxies()`) `continue` before touching `dead_members`, preserving prior dead state across idle periods.
3. **Independent Group Supervisors & Spec Changes:**
   Each `HealthCheckSupervisor` task owns its own `dead_members` set, so two groups sharing a dead member each emit one initial `WARN` naming their own `<group> / <member>` pair, and a deliberate spec respawn (`url` / `chain-url` / `interval` / `lazy` change) starts a fresh observation window.
4. **Performance & Layout Budgets (ADR-0008 / ADR-0011):**
   Touches only periodic background health-check paths (`meow-proxy::health`, `meow-tunnel::health_check`); relay hot paths and ADR-0011 monitored types are untouched.

## Verification Plan

1. **`meow-proxy::health` unit tests:**
   - Verify failed `url_test` probes (both transport error and timeout) and failed `sweep_members` (both unchained and chained `dialer-proxy` members) emit zero `WARN` lines directly while populating `SweptMember.error` with the exact failure reason.
2. **`meow-tunnel::health_check` unit tests:**
   - Verify multi-tick state transitions (`alive/initial -> dead` emits 1 `WARN` with reason; `dead -> dead` across consecutive ticks and rebuilt provider `Arc`s emits 0 `WARN`s and logs at `DEBUG`; `dead -> alive` emits `INFO` recovery; subsequent `alive -> dead` emits 1 new `WARN`; removed dead members are pruned).
3. **Workspace Regression Bar (`CLAUDE.md`):**
   - `cargo fmt --all -- --check`, 3-way `cargo clippy --all-targets -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`, and full `CLAUDE.md` unit + integration test suite.
