# Spec: WireGuard Protocol Hardening Across `meow-wireguard`, `meow-wgstack`, `meow-proxy`, `meow-listener`, and `meow-config`

Status: Implemented
Owner: wireguard/data-path
Related: [wireguard.md](../wireguard.md), [proxy-wireguard-dns.md](proxy-wireguard-dns.md), [proxy-wireguard-server.md](proxy-wireguard-server.md), [wireguard-endpoint-recovery.md](wireguard-endpoint-recovery.md), [wireguard-timer-log-levels.md](wireguard-timer-log-levels.md)

## Problem Statement

A full-stack audit of the WireGuard implementation (`meow-wireguard`, `meow-wgstack`, `meow-proxy/src/wireguard`, `meow-listener/src/wireguard`, and `meow-config`) uncovered concrete correctness, security, soundness, DoS, and performance defects across all four layers:

1. **Core Noise / Session / Timer / Pool (`meow-wireguard`):**
   - **Replay-window `u64` overflow & missing `REJECT_AFTER_MESSAGES` / `REKEY_AFTER_MESSAGES` (`noise/session.rs`):** `counter + N_BITS` overflows on `counter = u64::MAX` (panicking in debug builds or wrapping `self.next` to `0` in release builds and resetting replay protection). Neither RX nor TX enforces WireGuard §6.2 message-count limits (`2^60` rekey, `2^64 - 2^4 - 1` reject).
   - **Missing X25519 contributory checks (`noise/handshake.rs`):** None of the DH operations verify `SharedSecret::was_contributory()`, allowing low-order points in handshakes (RFC 7748 §6.1 / WireGuard `mix_dh` violation).
   - **250 ms `TimeCurrent` quantization (`noise/timers.rs`, `noise/mod.rs`):** `TimeLastPacketReceived`, `TimeLastPacketSent`, `TimeLastDataPacket*`, and `TimeSessionEstablished` all stamp the frozen 250 ms `TimeCurrent`. Same-tick traffic produces `T == T`, suppressing `KEEPALIVE_TIMEOUT` (10 s) and `KEEPALIVE + REKEY_TIMEOUT` (15 s) dead-peer detection, and letting `set_current_session`'s `>=` check regress `self.current` to an older or overwritten session slot (including during `CryptoPool` Phase C).
   - **Delayed `HandshakeResponse` matching `self.previous` (`noise/handshake.rs`):** Clears only `self.previous`, leaving `self.state` stuck in `InitSent` so `update_timers` keeps retrying until `MAX_UNANSWERED_HANDSHAKE_RETRIES` or `REKEY_ATTEMPT_TIME` kills the healthy session and pump.
   - **Unauthenticated remote panics (`noise/session.rs`, `noise/mod.rs`):** `receive_packet_data` panics on `dst.len() < ct_len` before verifying `receiver_idx`/AEAD; `classify_incoming` slices `dst[..64]` without a bounds check; `handle_decrypted_data` indexes `buf[DATA_PAYLOAD_OFF + pt_len]` without bounds checks; `validate_decapsulated_packet` accepts IPv4 `total_len < 20`.
   - **Handshake, cookie, timer, and key hygiene (`noise/handshake.rs`, `noise/rate_limiter.rs`, `noise/timers.rs`, `noise/mod.rs`):** `handle_cookie_reply` ticks `TimeLastPacketReceived` (allowing on-path dead-peer suppression) and leaves `cookies.last_mac1` set; `receive_handshake_initialization` mutates timestamp/state before checking `dst.len() >= 92`; `handle_handshake_init` overwrites `timers.is_initiator` before the responder session is confirmed; `current_cookie` lacks IPv4/IPv6 domain separation; `Debug` leaks `preshared_key` and `chaining_key`; secrets are not zeroized; `timers.rs` uses unchecked `Duration - Duration`; `TimeStamper` panics pre-1970 and can emit duplicate timestamps; `set_static_private` leaves stale handshake/queue state.
   - **`CryptoPool` robustness & allocation churn (`crypto_pool.rs`):** Thread spawn failure panics instead of falling back to serial; unwind between `send` and `recv` desynchronizes `mpsc` channels across callers; `std::mem::take(jobs)` drops caller `Vec` capacity on every batch.
2. **Userspace Stack & Endpoint Bridge (`meow-wgstack`):**
   - **100% CPU livelock & total RX blackhole on Android and macOS `no-macos-sendmsg-x` (`endpoint.rs`):** `BridgedEndpoint::spawn_rx` uses the OS-thread `libc::poll` leg (never polling `ep.readable().await`) while `BatchEndpoint::recv_batch*` falls back to Tokio's readiness-gated `try_recv_*`, spinning forever on `POLLIN` + `WouldBlock`.
   - **Safe-function UB (`lib.rs`):** `pub fn reset_scratch` calls `unsafe { buf.set_len(scratch_len) }` on arbitrary uninitialized spare capacity.
   - **Out-of-order `StreamEvent::Closed` TCP tail truncation (`outbound.rs`):** `pump_tcp_rx` emits `StreamEvent::Closed` without checking `st.pending_read.is_empty()`, silently dropping up to 64 KiB before EOF on multi-threaded Tokio.
   - **`WgStream` `AsyncWrite` violation & zero-length TX deadlock (`lib.rs`, `outbound.rs`):** `pending_write` returns `Ok(new_buf.len())` after flushing stale bytes; 0-byte writes enqueue `TcpIo::Data(empty)` which wedges `pump_tcp_tx` on `send_slice(&[]) == Ok(0)` forever.
   - **TCP/UDP lifecycle bugs (`outbound.rs`):** `resolve_pending_tcp` misses `CloseWait` and cancelled `reply.is_closed()`; `service_tcp_sockets` reaps locally aborted `Closed` sockets before `poll_stack()` can transmit their RST; `service_udp_sockets` drops final queued UDP datagrams on `close()`/`Drop` before `poll_stack()` transmits them; `pump_udp_rx` uses `recv_slice(udp_scratch)` sized to `inner_mtu`, silently dropping >`inner_mtu` inbound UDP packets and aborting the drain; `poll_stack` spins 256× when `paired_tx_cap` stalls `rx_hold`; `udp_bind` reports `0.0.0.0:port` on IPv6-only tunnels.
   - **`BridgedEndpoint` / `BatchEndpoint` robustness (`endpoint.rs`, `lib.rs`):** Hardcoded `BRIDGE_SLOT = 4096` truncates jumbo-MTU (`> 4096`, valid up to `9000`) WireGuard datagrams; `WakeFd::pair()` and thread spawn panic on resource exhaustion; `poll()` error spins; 50 ms idle poll timeout invokes `recv_batch*` without checking `POLLIN` (20 Hz idle wakeups + 52 KiB stack zeroing on musl); `Drop` blocks Tokio workers without aborting `tx_task`; `read_sockaddr` strips IPv6 `scope_id`/`flowinfo`; `recv_batch_from` only `debug_assert`s `addrs.len()`; `enlarge_{recv,send}_buffer` stops halving at 4 MiB.
3. **Outbound WireGuard Proxy (`meow-proxy/src/wireguard/`):**
   - **Unbounded `WireHalf::outbox` + zero-delay spin (`pump.rs`):** Causes OOM under slow/stalled endpoints or `dialer-proxy` backpressure.
   - **Missing ingress `AllowedIPs` validation (`pump.rs`):** Decrypted inner source IPs are discarded (`_`), allowing a peer to spoof arbitrary source IPs on split-tunnel configs.
   - **`reset_sessions()` dual-pump race (`adapter.rs`):** `Shutdown` fires only in `PumpHandle::drop`, so an in-flight `request_pump` keeps the old pump alive up to 30 s while new dials spawn a competing second pump with the same key, or respawns a pump right after `reset_sessions()`.
   - **Non-unicast `ip`/`ipv6` panic (`adapter.rs`):** Only `is_unspecified()` is rejected; multicast/broadcast/loopback addresses panic inside `smoltcp::Interface::update_ip_addrs`.
   - **In-tunnel DNS cold-start ordering (`adapter.rs`):** `resolve_in_tunnel` runs before `ensure_pump_state()`, losing task-local `DialerOpts` on DoQ/DoH3 and wrapping outer endpoint resolution in `dns_via_proxy_dial_scope`.
   - **Lifecycle & parity gaps (`adapter.rs`, `pump.rs`, `config.rs`):** Uncapped `rx_hold` and `max_udp: None`; `udp_close_reaps: false` leaking sockets/tasks on full write queues; `bind_via_dialer` leaking outer `server` domain via `resolve_cosmetic_peer = true`; missing IPv4-mapped IPv6 canonicalization; `dial_udp` without `dns:` bypassing `resolve_candidates`/`filter_candidates`; no multi-A/AAAA endpoint rotation on respawn; `tick_timers` rotating `packet_queue`; stale `WG_OVERHEAD` comment & vacuous comment test.
4. **Inbound WireGuard Listener (`meow-listener/src/wireguard/`, `meow-config`):**
   - **Permanent `SynReceived` and `CloseWait` TCP leaks (`actor.rs`):** `SynReceived` sockets never time out (permanent `max_connections` DoS); `CloseWait` sockets never spawn a route task (client hang + permanent leak).
   - **Responder spontaneously initiates handshakes & kills active sessions after 90 s (`demux.rs`, `actor.rs`, `meow-wireguard`):** Queued packets and `KEEPALIVE + REKEY_TIMEOUT` enter `InitSent`, which subsequent peer data never clears, wiping all sessions via `clear_all()` after `REKEY_ATTEMPT_TIME`.
   - **Unbounded `pending_syn` & `rx_hold` OOM + cross-peer TCP hijacking (`actor.rs`):** Malformed `SYN|RST` or `doff < 5` SYNs poison `pending_syn` under overlapping `allowed_ips` and starve `listen_pool` / `tcp_buf_budget`; `pending_syn` and `rx_hold` have no upper bound.
   - **Out-of-order `StreamEvent::Closed` & zero-len TX deadlock (`actor.rs`):** Identical bugs to `outbound.rs`, plus `TimeWait` discarding undelivered `pending_read`.
   - **50 ms latency stalls & hot-path churn (`actor.rs`, `inner_udp.rs`, `meow-config`):** `next_delay()` ignores `rx_queue` and `dead_dying`; missing post-poll `service_tcp()`; `sweep_udp_flows()` runs after `drain_wire_flood()`; `drain_inject` bypasses `OUTBOX_DATA_CAP`; `inner_udp.rs` write `select!` ignores `closed`; `route_tx_packet` omits `proto == 6`; `build_wg_listener_spec` / `PeerTable::new` do not reject all-zero peer `public-key`.

## Design & Contracts

### 1. `meow-wireguard` Hardening (Patches 23–28)

1. **WireGuard §6.2 Message Limits & Overflow-Free Replay Window (`noise/session.rs`, `noise/timers.rs`, `noise/mod.rs`):**
   - Define `pub(crate) const REKEY_AFTER_MESSAGES: u64 = 1 << 60;` and `pub(crate) const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 4);`.
   - `ReceivingKeyCounterValidator::{will_accept, mark_did_receive}` immediately reject `counter >= REJECT_AFTER_MESSAGES` with `WireGuardError::InvalidCounter`, and compute window bounds via `self.next.saturating_sub(N_BITS) > counter` and `counter - i > WORD_SIZE` — zero `u64` addition overflow possible.
   - TX paths (`format_packet_data`, `format_packet_data_at`, `reserve_tx_counters`) reject counters `>= REJECT_AFTER_MESSAGES` (returning `Err(WireGuardError::InvalidCounter)` / `None` from `reserve_tx_counters` — or saturating/checking in `seal_at` so nonces never wrap or exceed `REJECT_AFTER_MESSAGES`), and `update_timers` initiates rekey when an initiator session's sending counter reaches `REKEY_AFTER_MESSAGES`.
   - All `format_packet_data` / `receive_packet_data` / `classify_incoming` / `handle_decrypted_data` entry points return `WireGuardError::DestinationBufferTooSmall` / `InvalidPacket` on short buffers instead of panicking.
   - `validate_decapsulated_packet` rejects IPv4 packets whose header `total_len < IPV4_MIN_HEADER_SIZE` or `< usize::from(packet[0] & 0x0f) * 4`.
2. **X25519 Contributory Validation & Handshake Hygiene (`noise/handshake.rs`, `noise/mod.rs`):**
   - Reject any non-contributory DH (`!shared.was_contributory()`) with `WireGuardError::WrongKey` across all handshake init/response/anon paths (including `static_shared`).
   - `receive_handshake_response`: clear **both** `self.state = HandshakeState::None` and `self.previous = HandshakeState::None` on success so delayed responses matching `self.previous` never leave `InitSent` retrying.
   - `receive_handshake_initialization`: verify `dst.len() >= HANDSHAKE_RESP_SZ` before mutating `last_handshake_timestamp` or `self.state`.
   - `handle_cookie_reply`: do **not** call `timer_tick(TimeLastPacketReceived)`; clear `self.cookies.last_mac1 = None` after accepting a cookie; clear cookies in `clear_all()`.
   - `handle_handshake_response`: call `timer_tick(TimeLastPacketSent)` after emitting the confirming keepalive.
   - `set_static_private`: reset `self.handshake` state/cookies, `self.handshake_retries = 0`, and `self.packet_queue.clear()`.
   - Redact `preshared_key` and `chaining_key` in `Debug` impls; zeroize secret key buffers on drop using `zeroize::Zeroizing`; ensure `TimeStamper::new()` never panics pre-1970 and `TimeStamper::stamp(&mut self)` is strictly monotonic.
   - `RateLimiter::current_cookie`: add explicit address-family domain byte (`4` vs `6`) so IPv4 and IPv6 cookies never collide; cache `XChaCha20Poly1305` on `RateLimiter` and precompute `cookie_key` on `NoiseParams` with stack-allocated in-place decryption.
   - Delete unused `serialization.rs` (dead code with silent all-zero fallback and non-ASCII slice panic).
3. **Exact Timer Ordering, Monotonic Session Selection, and Responder-Only Mode (`noise/timers.rs`, `noise/session.rs`, `noise/mod.rs`):**
   - Add `event_seq: u64` and `seq: [u64; TimerName::Top as usize]` to `Timers`, incremented on every `timer_tick`. Compare `seq[...]` instead of quantized `TimeCurrent` `Duration`s for `session_established < data_packet_{sent,received}`, `data_packet_sent > aut_packet_received`, and `data_packet_received > aut_packet_sent`.
   - Stamp `TimeLastHandshakeStarted` and `TimeSessionEstablished` from `Instant::now().duration_since(self.timers.time_started)` so idle pre-handshake tunnels never immediately expire at `REKEY_ATTEMPT_TIME`.
   - Replace all `Duration - Duration` subtractions in `timers.rs` with `.saturating_sub(...)`.
   - Store `session_seq: u64` and `is_initiator: bool` on `SessionCrypto`. In `set_current_session(new_idx)`, require `self.sessions[new_idx % N_SESSIONS].as_ref().is_some_and(|s| s.local_index() == new_idx)` and promote only when `self.sessions[cur % N_SESSIONS].is_none()` or `new_s.seq() > cur_s.seq()`, updating `self.timers.is_initiator` and `TimeSessionEstablished` on promotion (so unconfirmed `HandshakeInit` never clobbers the live initiator session's rekey ownership).
   - Add `Tunn::set_responder_only(&mut self, responder_only: bool)`: when enabled, `update_timers` never emits `HandshakeInit` and `encapsulate` without an active session returns `TunnResult::Err(WireGuardError::NoCurrentSession)` without queueing or initiating.
   - Add `Tunn::finish_decrypted_job(&mut self, job: &mut CryptoJob) -> TunnResult<'_>` that runs `job.mark_received()` followed by bounds-checked `handle_decrypted_data` in one step.
4. **`CryptoPool` Resilience & Zero Capacity Churn (`crypto_pool.rs`):**
   - If `thread::Builder::spawn` fails, warn and stop spawning workers (gracefully falling back to serial if `<= 1`).
   - Add an unwind drop-guard in `dispatch()` that drains in-flight `waiting` receivers on panic so channels never desynchronize across callers.
   - Preserve `jobs` `Vec` capacity via `jobs.reserve(n)` and use fixed-size `[Option<Vec<T>>; 4]` stack slots (since `W <= 4`) instead of per-pass `done`/`waiting` heap allocations.

### 2. `meow-wgstack` Hardening & Shared Abstractions

1. **Zero-UB `reset_scratch` & Buffer Floor (`lib.rs`):**
   - Remove `unsafe { buf.set_len(scratch_len) }` from `pub fn reset_scratch`; replace with `if buf.len() < scratch_len { buf.resize(scratch_len, 0); } else { buf.truncate(scratch_len); }`.
   - Lower `enlarge_recv_buffer` / `enlarge_send_buffer` halving floor from 4 MiB to 256 KiB; add `SO_SNDBUFFORCE` fallback on Linux/Android in `enlarge_send_buffer`.
   - Remove dead `pub fn poll_burst`.
2. **Sound `WgStream` (`lib.rs`):**
   - Delete `pending_write`. In `poll_write`, return `Poll::Ready(Ok(0))` immediately for `buf.is_empty()`; otherwise acquire a channel slot (`poll_write_wait(cx)` → `self.write_permit`) **before** copying `buf` into `Bytes`. Do the same for `poll_shutdown` before sending `TcpIo::Shutdown`. In `poll_write_bytes`, consume and return `Ok(())` on empty `BytesMut`.
   - In `WgStream::drop`, clear `self.write_permit = None; self.write_reserve = None;` before `try_send(TcpIo::Close)`.
3. **`BridgedEndpoint` & `BatchEndpoint` Fixes (`endpoint.rs`):**
   - Align `BridgedEndpoint::spawn_rx` OS-thread `#[cfg(...)]` with `BatchEndpoint`'s raw batch syscalls (`#[cfg(any(target_os = "linux", all(target_os = "macos", not(feature = "no-macos-sendmsg-x"))))]`), eliminating the Android and `no-macos-sendmsg-x` 100% CPU livelock and RX blackhole.
   - Add `BridgedEndpoint::connected_with_slot(socket, peer, slot_size)` and `unconnected_with_slot(socket, slot_size)` (keeping `connected`/`unconnected` forwarding with `BRIDGE_SLOT` for existing callers), ensuring jumbo-MTU datagrams up to `9000 + headroom` are never truncated.
   - Make `WakeFd::pair()` return `io::Result`, configure `FD_CLOEXEC` + `O_NONBLOCK`, and fall back to the async Tokio RX leg if `WakeFd::pair()` or OS thread spawn fails (zero process panics).
   - In the OS RX thread: break `'outer` on non-`EINTR` `poll()` error or persistent `POLLERR`; check `pfds[0].revents & (libc::POLLIN | libc::POLLERR) != 0` before calling `recv_batch*` (eliminating 20 Hz idle wakeups); spawn with a 512 KiB stack so musl Linux (128 KiB default) never risks stack overflow on batched syscall frames; only run `rx_coalesce()` when `n >= 4` (avoiding 200 µs latency penalty on isolated interactive packets).
   - In `BridgedEndpoint::drop`, abort `tx_task` (and Tokio `RxJoin`), and wrap OS `join.join()` in `tokio::task::block_in_place` when running on a multi-thread Tokio worker.
   - Preserve IPv6 `sin6_scope_id` and `sin6_flowinfo` in `read_sockaddr`.
   - Clamp `n = bufs.len().min(addrs.len()).min(budget).min(WIRE_DRAIN_BUDGET)` in `recv_batch_from`, use `try_recv_buf_from` in fallback, and retry `EINTR` in `send_batch_inner` regardless of `sent`.
4. **`OutboundStack` TCP/UDP Correctness & Efficiency (`outbound.rs`):**
   - `pump_tcp_tx`: skip empty `TcpIo::Data(b)` before `socket.send_slice`; discard queued `TcpIo::Data` when `!socket.may_send()` while `st.pending.is_none()` so trailing `Close` executes promptly.
   - `pump_tcp_rx`: gate `StreamEvent::Closed` on `st.pending_read.is_empty()`; check `st.read_tx.is_closed()` before allocating a 64 KiB chunk.
   - `resolve_pending_tcp`: accept `tcp::State::Established | tcp::State::CloseWait` as established; abort immediately when `p.reply.is_closed()`.
   - `service_tcp_sockets`: reap `Closed` sockets only when `socket.local_endpoint().is_none()` (so locally aborted sockets transmit their RST on `poll_stack()`), and reap `TimeWait` sockets immediately once `pending_read` is drained (or `read_tx.is_closed()` / `TCP_ORPHAN_GRACE`), never pinning ports/slots for 60 s.
   - `service_udp_sockets`: keep closed sockets alive across at most one `poll_stack()` if `socket.send_queue() > 0` so final datagrams flush before removal; in `pump_udp_rx`, use zero-copy `socket.recv()` directly instead of `recv_slice(udp_scratch)`.
   - `udp_bind`: fall back to `self.src_v4.or(self.src_v6)` for IPv6-only tunnels.
   - `poll_stack`: break on `PollResult::None` when `device.rx_hold.is_empty() || device.rx_queue.len() >= RX_INGRESS_CAP`.
   - `scan_udp_offered` / `account_udp_drops`: require full 8-byte UDP header (`ihl + 8` / `48`), handle 0-byte UDP datagrams (`socket.can_recv()`), and avoid double-counting `rx_hold`/heartbeat arrivals.
   - Reuse `tcp_order` / `udp_order` scratch `Vec`s on `OutboundStack`.

### 3. Outbound WireGuard Proxy (`meow-proxy/src/wireguard/`)

1. **Bounded Outbox, Ingress `AllowedIPs`, and Capped Buffers (`pump.rs`):**
   - Cap `WireHalf::outbox` with `OUTBOX_CAP` / `OUTBOX_DATA_CAP` (same control-headroom split as `actor.rs`), stop draining `device.tx_queue` when `outbox.len() >= OUTBOX_DATA_CAP`, and suppress zero-delay spin in `pass_delay` when `flush_outbox` stalled on `WouldBlock` with zero progress.
   - Store `allowed_ips: Arc<[ipnet::IpNet]>` in `WireHalf` and drop any decrypted `WriteToTunnelV4(_, src)` / `WriteToTunnelV6(_, src)` outside `allowed_ips` before `device.push_rx`.
   - Switch `WgPump::new` to `ChannelDevice::new_capped(...)`, `max_udp: Some(MAX_UDP_SOCKETS)`, and `udp_close_reaps: true`.
   - Use `Tunn::finish_decrypted_job` in `drain_wire` Phase C, remove the queue-rotating `decapsulate_wire(empty)` from `tick_timers`, and replace the vacuous `structural_recv_copy_comment_exists` test.
2. **Lifecycle, DNS, and Canonicalization (`adapter.rs`, `config.rs`):**
   - Add `PumpHandle::shutdown(&self)` (setting an atomic shutdown flag + notifying/sending `Shutdown`) invoked directly by `reset_pump()`. Snapshot `pump_gen` in `request_pump()` so reset-interrupted dials fail cleanly without respawning or returning doomed streams.
   - Bound the entire `request_pump` operation under a single `DIAL_TIMEOUT` deadline; rotate endpoint candidate index across pump respawns; short-circuit `dial_tcp_candidates` when the WG pump/handshake itself failed.
   - Enforce strict unicast validation on `ip` and `ipv6` in `WireGuardAdapter::new` (rejecting unspecified, multicast, broadcast, loopback, and IPv4-mapped IPv6).
   - Call `self.core.ensure_pump_state().await?` at the start of `resolve_in_tunnel` before calling `self.tunnel_dns`.
   - Pass `resolve_cosmetic_peer = false` in `bind_via_dialer`.
   - Canonicalize IPv4-mapped IPv6 addresses at all tunnel boundary checks and `ensure_pump_state`.
   - Resolve domain UDP targets via `resolve_candidates` + `PinnedWgPacketConn` even when `dns:` is empty (when `remote_dns_resolve: true`), and return the matching-family tunnel address from `PinnedWgPacketConn::local_addr()`.
   - Pass `usize::from(config.mtu).max(4096) + 64` to `BridgedEndpoint::connected_with_slot`.
   - Correct the `WG_OVERHEAD` doc comment in `config.rs`.

### 4. Inbound WireGuard Listener (`meow-listener/src/wireguard/`, `meow-config`)

1. **Responder-Only & Peer Validation (`peer.rs`, `demux.rs`, `actor.rs`, `meow-config/src/lib.rs`):**
   - Enable `tunn.set_responder_only(true)` in `PeerState::new`; drop outbound inner packets in `drain_device_tx`/`drain_inject` when a peer has no active session; remove `decapsulate(None, &[], dst)` flush loops in `demux.rs`.
   - Reject all-zero peer `public-key` in `build_wg_listener_spec` and `PeerTable::new`.
2. **TCP Handshake Timeout, `CloseWait` Spawn, Ordered EOF, & Zero-Len Guard (`actor.rs`):**
   - Spawn route tasks on `matches!(socket.state(), tcp::State::Established | tcp::State::CloseWait)`.
   - Record `created: Instant` on `TcpFlow` and abort `!st.spawned` sockets after `TCP_HANDSHAKE_TIMEOUT` (15 s) on timer ticks.
   - Gate `StreamEvent::Closed` on `st.pending_read.is_empty()`, keep `TimeWait` flows draining `pending_read` until empty or `read_tx.is_closed()` / `TCP_ORPHAN_GRACE`, and skip empty `TcpIo::Data(b)` before `socket.send_slice`.
3. **DoS Caps, TCP Header Validation, & Latency/Hot-Path Fixes (`actor.rs`, `inner_udp.rs`):**
   - Construct `ChannelDevice::new_capped(...)` in `WgActor::new`.
   - Validate TCP header in `parse_tcp` (`doff >= 5 && doff * 4 <= l4.len()`, `sport != 0 && dport != 0`, expose `rst`), reject `SYN|RST` in `inner_tcp`, and check IPv4 `total_len <= pkt.len()` in `parse_inner`.
   - Bound `pending_syn` (`PENDING_SYN_CAP = 4096`), only insert `in_flight_syns` when `ensure_listener_n` succeeds, expire idle `Listen` placeholders after `LISTEN_POOL_IDLE_TTL` (30 s), and evict one handle at a time in `evict_oldest_listener`.
   - Enforce `OUTBOX_DATA_CAP` (drop-on-full) for UDP replies in `drain_inject`.
   - Check `allows_src(src_ip)` and L4 protocol before converting `rx_slots[i]` into `Bytes` (avoiding allocation on ACL drops and UDP packets).
   - Check `!self.device.rx_queue.is_empty() || !self.dead_dying.is_empty()` in `next_delay()`, call `service_tcp()` after `poll_stack()`, and call `sweep_udp_flows()` before `drain_wire_flood()`.
   - Hoist `staged` and `tcp_order` onto `WgActor`; check `view.proto == 6` in `route_tx_packet`; pass `usize::from(spec.mtu).max(4096) + 256` to `BridgedEndpoint::unconnected_with_slot` and size `scratch_len = inner_mtu.max(usize::from(spec.mtu)) + 256`.
   - Add `() = &mut closed` arm to `inner_udp.rs`'s inner write `select!`.

## Verification Plan

1. **New regression tests covering every bug class:**
   - `meow-wireguard`: `u64::MAX` / `REJECT_AFTER_MESSAGES` replay-window overflow rejection, X25519 low-order ephemeral rejection, same-tick `TimeCurrent` dead-peer / keepalive / `session_seq` monotonicity, delayed `HandshakeResponse` clearing `self.state`, short `dst` returning `DestinationBufferTooSmall` without panicking, IPv4 `total_len < 20` rejection, `CookieReply` not suppressing dead-peer detection, IPv4 vs IPv6 cookie domain separation, responder-only suppression of handshake initiation, `CryptoPool` panic-safety & capacity preservation.
   - `meow-wgstack`: `reset_scratch` safe initialization, `WgStream` zero-length write & `AsyncWrite` `Pending`-buffer-change soundness, `OutboundStack` `pending_read` + EOF ordering, `CloseWait` establishment, RST emitted on local abort, UDP final-packet flush on close, >`inner_mtu` inbound UDP via `socket.recv()`, jumbo-MTU `BridgedEndpoint` slot sizing, IPv6 `scope_id` roundtrip in `read_sockaddr`, `no-macos-sendmsg-x` async bridge build & test.
   - `meow-proxy`: bounded `WireHalf::outbox` under `WouldBlock` backpressure, ingress `AllowedIPs` spoofing drop, `reset_sessions()` while `request_pump` is in flight (no dual pump, no post-reset respawn), non-unicast `ip`/`ipv6` rejection, `resolve_in_tunnel` ensuring pump before `tunnel_dns`, `bind_via_dialer` not calling local DNS for `UdpTarget::Name`, IPv4-mapped IPv6 canonicalization.
   - `meow-listener` & `meow-config`: `SynReceived` timeout reaping, `CloseWait` route-task spawn, `pending_read` + EOF ordering, responder-only no spurious `HandshakeInit` / 90 s `clear_all`, malformed `SYN|RST`/`doff=0` rejected from `pending_syn`/`listen_pool`, `next_delay()` waking immediately on `rx_queue`, all-zero peer `public-key` rejected.
2. **Full workspace regression bar:**
   - `cargo fmt --all -- --check`
   - `cargo clippy -p meow-wireguard --all-targets -- -D warnings` (with and without `wireguard-boring`, and with `mock-instant`)
   - `cargo clippy -p meow-wgstack --all-targets -- -D warnings` (default and `--features no-macos-sendmsg-x`)
   - `cargo clippy -p meow-proxy --no-default-features --features wireguard --all-targets -- -D warnings`
   - `cargo clippy -p meow-listener --no-default-features --features listener-wireguard --all-targets -- -D warnings`
   - 3-way workspace `cargo clippy --all-targets` (default, `--no-default-features`, `--all-features`)
   - All WireGuard, WGStack, MASQUE, config, and listener test suites (including `mock-instant`, `wireguard-boring`, `no-macos-sendmsg-x`)
   - `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`
   - `cargo tree` ring-free and `minimal`-clean assertions.
