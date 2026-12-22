# Spec: Late SYNACK Log-Level Classification for Locally Closed Streams (`meow-anytls`)

Status: Implemented
Owner: pm
Tracks: issue #1226
Related: [crates/meow-anytls/PATCHES.md](../../crates/meow-anytls/PATCHES.md)

## Problem Statement

In `crates/meow-anytls/src/session/session.rs`, client-side stream opening (`open_proxy_stream`, issue #535 / `PATCHES.md` D4) returns immediately after enqueuing `SYN` and the target address without awaiting the server's `Command::SynAck`.

When a caller times out or cancels the stream before the peer's `SYNACK` arrives — such as a 5 s periodic health-check probe against a high-latency AnyTLS outbound — local stream teardown sends `FIN` and removes `stream_id` from `Session::streams` and `Session::stream_receive_tx`. When the server's in-flight `Command::SynAck` arrives shortly afterward, `Session::handle_frame` disarms `syn_watchdog` and looks up `frame.stream_id` in `self.streams`. Finding `None`, both the error-payload and empty-payload branches previously logged at `WARN`:

```text
WARN anytls_rs::session::session: [Session] Received SYNACK for unknown stream 1 session_id=1034
```

Under `log-level: warn`, benign post-close `SYNACK` races surface as false-positive warnings, inconsistent with how `Session::handle_frame` already handles post-close `Command::Push` (`trace!`) and `Command::Fin` (`debug!`).

## Design & Log-Level Contract

Client sessions initialize `Session::stream_id` (`AtomicU32`) to `1` and allocate stream IDs sequentially via `fetch_add(1, Ordering::SeqCst)` in `register_open_stream` before inserting into `self.streams` and enqueuing `SYN`:

- Any `stream_id` in `1..self.stream_id.load(Ordering::Acquire)` that is absent from `self.streams` when a client session processes `Command::SynAck` belonged to a locally opened stream that has already been closed and evicted.
- Any `stream_id == 0` or `stream_id >= self.stream_id.load(Ordering::Acquire)` was never allocated to a client stream on this session and indicates a protocol violation or bogus peer frame.

| Client `Command::SynAck` lookup outcome | `frame.stream_id` range | Log level | Message |
| --- | --- | --- | --- |
| Present in `self.streams` (empty payload) | `1..next_id` | `DEBUG` (unchanged) | `[Session] Stream <id> SYNACK received (success) - stream is ready` |
| Present in `self.streams` (error payload) | `1..next_id` | `ERROR` (unchanged) | `[Session] Stream <id> error from server: <msg>` |
| Absent from `self.streams` (empty or error payload) | `1..next_id` | **`DEBUG`** | `[Session] Received late SYNACK for closed stream <id>` |
| Absent from `self.streams` (empty or error payload) | `0` or `>= next_id` | `WARN` (unchanged) | `[Session] Received SYNACK for unknown stream <id>` |

Server-side receipt of `Command::SynAck` (`!self.is_client`) continues to log at `WARN` (`[Session] Received SYNACK on server side (unexpected)`), and `self.syn_watchdog.disarm()` continues to execute unconditionally on client `Command::SynAck` receipt prior to stream lookup.

## Boundary & Architecture Invariants

1. **Zero Extra State or Allocation (ADR-0008 / ADR-0011):**
   Classification reads the existing `self.stream_id` `AtomicU32` watermark with `Ordering::Acquire` only when `self.streams` misses on `Command::SynAck`. `Session` struct layout and hot-path data frames (`Command::Push`) are untouched.
2. **Happens-Before Ordering:**
   `register_open_stream` increments `self.stream_id` (`SeqCst`) before inserting `stream_id` under `self.streams.write()` and before enqueuing `SYN` onto the wire. Once a later `self.streams` read/write lock observes `stream_id` removed, `self.stream_id.load(Ordering::Acquire)` is guaranteed to be strictly greater than `stream_id`.
3. **Vendored Patch Inventory (`crates/meow-anytls/PATCHES.md`):**
   Record the divergence as `D9` in `crates/meow-anytls/PATCHES.md` and mark `log_unmatched_synack` in `crates/meow-anytls/src/session/session.rs` with `// (meow-rs issue #1226)`.

## Verification Plan

1. **Unit tests (`crates/meow-anytls/src/session/session.rs`):**
   - Capture thread-scoped `tracing` events via a lightweight `tracing::Subscriber` (`tracing::subscriber::with_default`):
     - Empty-payload `Command::SynAck` arriving after a locally opened stream (`sid = 1`) closes logs at `DEBUG` (`Received late SYNACK for closed stream 1`), emits zero `WARN`/`ERROR` events, and still disarms `syn_watchdog`.
     - Error-payload `Command::SynAck` arriving after a locally opened stream closes downgrades the unmatched-stream log to `DEBUG` (zero `WARN` events).
     - `Command::SynAck` for `stream_id == 0` and for unallocated `stream_id >= next_id` (both before any stream opens at `sid = 1` and above the watermark at `sid = next_id`) emits `WARN` (`Received SYNACK for unknown stream <id>`).
2. **Workspace Regression Bar (`CLAUDE.md`):**
   - `cargo test -p meow-anytls --lib` and `cargo test -p meow-anytls --all-features --lib`
   - `cargo test -p meow-proxy --features anytls --lib`
   - `cargo fmt --all -- --check`, 3-way `cargo clippy --all-targets -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`, and full `CLAUDE.md` test suite.
