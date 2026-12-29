# Specification: High-Throughput Tailscale Data Plane (Official `tailscaled` Parity)

- **Status**: Draft / Approved for Implementation
- **Related Specification**: [`docs/specs/tailscale.md`](tailscale.md)
- **Feature Gates**: `meow-proxy/tailscale`, `meow-listener/listener-tailscale` (`full` bundle only; `0 B` impact on `minimal`)
- **Affected Crates**: `meow-wgstack`, `meow-proxy` (`src/tailscale/`), `meow-listener` (`src/tailscale.rs`)

---

## 1. Problem Statement & Baseline Telemetry

In PR `#1275` (`058db74f`), `meow-rs` shipped a self-contained pure-Rust Tailscale/Headscale implementation that passed full interoperability testing against Headscale `v0.29.9` and unmodified official `tailscaled v1.106.6`, achieving `1.21s` bidirectional UDP blackhole -> DERP failover and `37.67 MiB` post-load RSS (`22%` lower than `tailscaled`'s `48.58 MiB` and `70%` lower than `mihomo`'s `125.51 MiB`).

However, single-stream TCP throughput — particularly in the **upload** and **node-to-node (`meow -> meow`)** directions — trails official `tailscaled` on multi-gigabit links:

| Workload (Linux Benchmark Rig, Direct UDP, `1280` Inner MTU) | Baseline (`058db74f`) | Bottleneck Signature | Target |
| :--- | :--- | :--- | :--- |
| Single-stream `64 MiB` TCP Upload (`meow -> tailscaled v1.106.6`) | `1,236.7 – 1,245.7 Mbps` | `256 KiB` TX BDP cap + `200 µs` ACK sleep + 1-core serial AEAD | Match official `tailscaled` (`>= 3.0 – 5.0+ Gbps` on test rig) |
| Single-stream `64 MiB` TCP Download (`tailscaled v1.106.6 -> meow`) | `2,226.1 – 2,285.7 Mbps` | 1-core serial RX AEAD + no `UDP_GRO` + unsplit `WgStream` | Match official `tailscaled` (`>= 3.5 – 6.0+ Gbps` on test rig) |
| Node-to-node `32 MiB` TCP (`meow1 -> meow2`, `208 KiB` `rmem_max`) | `1,040.7 – 1,075.6 Mbps` | `256 KiB` outbound/inbound TX cap + borrowed inbound relay + `1:1` ACKs | `>= 2.5 – 4.5+ Gbps` with **zero** `rmem_max` Go-Back-N stalls |
| Bidirectional UDP Blackhole -> DERP Failover | `1.20 – 1.21 s` | Must not regress | `<= 1.30 s` (`6.5 s` direct trust preserved) |
| Stock Unprivileged Linux (`net.core.rmem_max = 212992` / `208 KiB`) | `38/38` tests pass | Unpaced `> 208 KiB` bursts trigger `smoltcp` Go-Back-N RTO collapse | `100%` pass, `0` RTO livelocks at `208 KiB` `rmem_max` |
| Post-Load RSS (`64 MiB` symmetric transfer) | `37.67 MiB` | Must remain below `tailscaled` (`48.58 MiB`) | `<= 44 MiB` (demand-paged `SparseSocketBuf`, bounded pools) |

### Reference Architecture (Official `tailscaled`)

Official `tailscaled` reaches multi-gigabit throughput on Linux (*"Surpassing 10Gb/s with Tailscale"*) by combining three end-to-end mechanisms while keeping wire packets 100% standard individually encrypted WireGuard UDP datagrams:

1. **Vectorized End-to-End Batching**: Draining, encrypting/decrypting, routing, and flushing batches of packets across stage boundaries rather than executing per-packet syscalls and channel dispatches.
2. **Linux Kernel UDP Offloads (`UDP_SEGMENT` & `UDP_GRO`)**:
   - **TX `UDP_SEGMENT` (`SOL_UDP = 17, UDP_SEGMENT = 103`, Linux 4.18+)**: Passing a run of equal-sized encrypted WireGuard datagrams destined for the same peer `SocketAddr` in a single `sendmsg` call so the kernel traverses IP routing, netfilter, and qdisc once per super-datagram before segmenting at GSO/NIC egress.
   - **RX `UDP_GRO` (`SOL_UDP = 17, UDP_GRO = 104`, Linux 5.0+)**: Enabling kernel UDP Generic Receive Offload into `64 KiB` buffers so `recvmmsg` receives up to ~48 WireGuard datagrams coalesced into one buffer with a `u16` segment stride in `cmsg`.
3. **Full BDP Inner TCP Windows Without Unclocked Wire Floods**: Allowing multi-megabyte inner TCP send windows once ACK clocking is established while bounding instantaneous wire bursts.

---

## 2. Root-Cause Bottleneck Audit in `meow-rs` (`792f6039`)

Auditing the live data path across `meow-wgstack`, `meow-proxy/src/tailscale`, `meow-listener/src/tailscale.rs`, and `smoltcp 0.13.1` identified **six compounding bottlenecks**:

### RC-1: `CryptoPool` Unused in Tailscale + Per-Packet Heap Copy Storm (`magicsock.rs`, `node.rs`)
- `meow-wireguard` already provides a process-wide multi-core `CryptoPool` (`CryptoJob` for in-place RX open and `TxCryptoJob` for parallel TX seal over BoringSSL assembly `ChaCha20-Poly1305`), actively used by `WgPump` and `WireGuardListener`.
- `MagicsockEngine` bypasses `CryptoPool` completely:
  - **TX (`node.rs:2353`, `magicsock.rs:831`)**: Encrypts serially on one core via `tunn.encapsulate(inner_pkt, &mut self.crypto_scratch)`, allocates a new heap buffer via `Bytes::copy_from_slice(out)` on every packet (~120k `malloc`+`memcpy`/s at 1.2 Gbps), clones `last_unacked_wire` on every packet, runs blackhole/DISCO checks on every packet, and calls `dispatch_magicsock_actions(...).await` **inside the per-packet loop** (`256` separate async dispatches per pass).
  - **RX (`node.rs:2031`, `magicsock.rs:1516`)**: Decrypts serially on one core via `tunn.handle_verified_packet` into `crypto_scratch` and copies every decrypted packet again via `Bytes::copy_from_slice(inner)`.

### RC-2: `256 KiB` Fixed TX Buffer Ceiling + `200 µs` `rx_coalesce()` Sleep (`node.rs`, `endpoint.rs`, `listener/tailscale.rs`)
- `DIRECT_TCP_TX_BUF = 256 KiB` (`node.rs:67`) and `INBOUND_TCP_TX_CAP = 256 KiB` (`listener/tailscale.rs:48`) hard-cap in-flight inner TCP data at `256 KiB`.
- Simultaneously, `BridgedEndpoint::spawn_rx` (`endpoint.rs:709, 1666, 1685`) calls `usleep(200)` (`200–350 µs` with OS timer slack) whenever `4 <= n < 256` packets are drained.
  - During a TCP upload, incoming TCP ACKs arrive in small batches (`4..32` packets), so `usleep(200)` injects `~0.25 ms` latency into every ACK round! Combined with bridge/actor hops (`~1.65 ms` effective ACK loop RTT), `256 KiB / 1.65 ms = 1,271 Mbps` — matching the measured `1,236.7–1,245.7 Mbps` upload ceiling within `2%`.
  - Worse, during a `3+ Gbps` download burst on stock Linux (`net.core.rmem_max = 212992`), `112+ KiB` of UDP frames arrive during a `300 µs` `usleep(200)`, filling over half of `SO_RCVBUF` while the RX drain thread is intentionally asleep.
- **Why `smoltcp`'s built-in `Cubic` / `Reno` cannot be enabled**: Direct source audit of `smoltcp-0.13.1/src/socket/tcp/congestion/{cubic.rs, reno.rs}` shows `Cubic::pre_transmit` overwrites `cwnd` every `100 ms` from `w_max = 2048` even with zero packet loss (collapsing throughput to KiB/s), while `Reno` increments `cwnd` by `1 MSS` per ACK in congestion avoidance and halves `ssthresh` on every individual duplicate ACK. Congestion pacing must therefore live in `meow-wgstack` above `CongestionControl::None`.

### RC-3: `WgStream` Cannot Split + Inbound Listener Borrows Stream (`meow-wgstack/src/lib.rs`, `listener/tailscale.rs`)
- `WgStream` implements `WriteBytes` (`poll_write_bytes`), but leaves `ProxyConn::can_split()` at its default `false`.
- `meow-tunnel` (`relay_owned_tcp_conn` / `relay_owned_proxy_conns`) therefore keeps every Tailscale and WireGuard TCP flow permanently in single-task Phase-1 (`16 KiB` stack buffers) instead of upgrading after `32 KiB` into `relay_split_phase2` (dual independent upload/download tasks with `64 KiB` zero-copy `BytesMut` slabs).
- In addition, `TailscaleListener::spawn_tcp_route_task` (`listener/tailscale.rs:985`) calls `route_inbound_tcp(&inner, &mut stream, ...)` (`InboundStream::Borrowed`) rather than `route_inbound_tcp_conn(&inner, Box::new(stream), ...)` (`InboundStream::OwnedConn`), preventing Phase-2 split upgrades on all inbound Tailscale TCP connections, and sets `sock.set_ack_delay(None)` (`1:1` encrypted ACK per segment instead of RFC 9293 `1:2` `1 ms` delayed ACK).

### RC-4: Missing Linux `UDP_SEGMENT` (GSO) & `UDP_GRO` Offloads (`meow-wgstack/src/endpoint.rs`)
- `BatchEndpoint` uses `sendmmsg` / `recvmmsg` on Linux (`sendmsg_x` / `recvmsg_x` on macOS), which amortizes user/kernel transitions but still forces the Linux kernel to execute full UDP/IP routing, netfilter, and qdisc traversal per `1340 B` packet (`~300,000` stack traversals/sec at `3.2 Gbps`).
- Linux `UDP_SEGMENT` collapses up to `32` same-peer equal-sized WireGuard packets into **one** scatter-gather `sendmsg` traversal (`32×` kernel stack reduction with zero userspace concatenation copy), and `UDP_GRO` coalesces incoming bursts into `64 KiB` buffers sliced via zero-copy `Bytes::slice`.

### RC-5: Shared-Worker Actor Jitter + No-Op Mid-Pass RX Heartbeat (`node.rs`)
- `run_dataplane_actor` runs as an async task on the shared Tokio worker pool (`node.rs:544`), competing with TCP relay tasks, executing `tokio::task::yield_now().await` pauses (`node.rs:2398`), and passing `noop_hb` (`node.rs:2331`) into `OutboundStack::service_sockets` / `poll_stack` so `SO_RCVBUF` is never drained mid-pass.

### RC-6: Per-Packet Routing & Source-IP Scan Micro-Overhead (`router.rs`, `magicsock.rs`, `listener/tailscale.rs`)
- `AllowedIpsTable::lookup` hashes `IpAddr` into `HashSet<IpAddr>` and linearly scans `v4_routes` on every egress packet even though bulk TCP traffic hits the same destination IP across hundreds of consecutive packets.
- `PeerSlot::allows_src_ip` scans `allowed_src_nets: Vec<IpNet>` before checking exact equality against the peer's primary Tailnet IPv4/IPv6 address.
- `TailscaleNode::attach_inbound` uses a `512`-slot channel (`node.rs:640`) between the node data plane and `TailscaleListener`, causing premature tail drops during multi-hundred-packet bursts.

---

## 3. Architecture & Data-Plane Design

### 3.1 Lock-Free `WgStream` Split (`WgReadHalf` / `WgWriteHalf`) & Owned Inbound Relay

1. **`WgReadHalf` & `WgWriteHalf` (`crates/meow-wgstack/src/lib.rs`)**:
   - Decompose `WgStream` in place into `pub remote: String`, `pub read: WgReadHalf`, and `pub write: WgWriteHalf` with **zero additional heap or `Arc` allocations** on construction (preserving `ADR-0008` zero-per-relay-setup-allocation):
     ```rust
     pub struct WgReadHalf {
         pub rx: mpsc::Receiver<StreamEvent>,
         pub wake: Arc<tokio::sync::Notify>,
         pub pending_read: Option<Bytes>,
         pub read_eof: bool,
     }

     pub struct WgWriteHalf {
         pub tx: mpsc::Sender<TcpIo>,
         pub wake: Arc<tokio::sync::Notify>,
         pub write_reserve: Option<ReserveFut>,
         pub write_permit: Option<OwnedPermit<TcpIo>>,
         pub write_done: bool,
     }
     ```
   - `WgReadHalf` implements `AsyncRead` (`ConnReadHalf` blanket impl) and `Drop`:
     - On `Drop`, closes `self.rx.close()` and calls `self.wake.notify_one()` so the owning stack immediately detects `st.read_tx.is_closed()` and reclaims unread `smoltcp` RX buffer bytes.
   - `WgWriteHalf` implements `AsyncWrite`, `WriteBytes` (`want_write_headroom() == 0`, zero-copy `BytesMut::freeze()` into `TcpIo::Data`), `ConnWriteHalf` (`write_bytes(&mut self) -> Some(self)`), and `Drop`:
     - On `poll_shutdown`, sends `TcpIo::Shutdown` (`socket.close()`, half-closing TX with FIN while `WgReadHalf` remains open) and sets `self.write_done = true`.
     - On `Drop`, clears `write_permit` and `write_reserve`; if `!self.write_done` (abrupt cancellation/error before `poll_shutdown`), enqueues `TcpIo::Close` and nudges `wake`. If `self.write_done` is already `true`, `Drop` enqueues nothing so graceful half-close is never downgraded to `RST`.
   - `WgStream` delegates `AsyncRead`, `AsyncWrite`, and `WriteBytes` to `self.read` / `self.write`, and overrides `ProxyConn::can_split(&self) -> true` and `into_split(self: Box<Self>) -> Option<SplitConn>`.
2. **Inbound Owned Relay & `1 ms` Delayed ACK (`crates/meow-listener/src/tailscale.rs`)**:
   - Switch `spawn_tcp_route_task` from `route_inbound_tcp(&inner, &mut stream, ...)` to `route_inbound_tcp_conn(&inner, Box::new(stream), metadata, &prefix)` so inbound Tailscale flows upgrade past `32 KiB` into `relay_split_phase2`.
   - Align `TailscaleListener` listen sockets to `sock.set_ack_delay(Some(smoltcp::time::Duration::from_millis(1)))` (matching `OutboundStack` and `WireGuardListener`), cutting reverse encrypted ACK packet rate in half (`1` ACK per `2` MSS segments per RFC 9293) without adding `10 ms` request-response stalls.
   - Raise `attach_inbound` bridge channels (`inbound_tx` and `inbound_reply_tx`) from `512` to `4096` packets, drive `TailscaleInboundActor::run`'s `delay.is_zero()` fast path with direct `yield_now()` continuation (tracking periodic `udp_flows` cleanup via `last_sweep_at` instead of a blocking `interval` inside `tokio::select!`), await `bridge_tx.reserve()` on outbox backpressure instead of `1 ms` timer polling, and gate `TailscaleNode`'s `inbound_reply_rx` drain on `!udp_outbox_stalled && udp_outbox_has_data_room` with fair 50/50 per-pass TX sharing alongside `OutboundStack`.

### 3.2 Three-Phase Multi-Peer `CryptoPool` AEAD, Adaptive ACK Inline Fast Path & Bounded Buffer Recycling (`magicsock.rs`, `crypto_pool.rs`)

`MagicsockEngine` adopts a 3-phase vectorized pipeline in both directions, sharing the process-wide `meow_wireguard::CryptoPool` (`min(cores - 1, 4)` persistent `wg-crypto` threads):

- **Adaptive Small-Batch / ACK-Train Inline Execution**:
  - Dispatching across `std::sync::mpsc` worker threads pays `~15–40 µs` of `futex` wake/join latency plus per-worker chunk allocations, whereas BoringSSL assembly `ChaCha20-Poly1305` decrypts/seals an `84 B` TCP ACK frame in `~45 ns` (`< 1.5 µs` for a `24`-packet ACK train in hot L1 cache).
  - `CryptoPool` enforces `MIN_PARALLEL_JOBS = 16` and `MIN_JOBS_PER_WORKER = 4` (running smaller batches inline before resolving `OnceLock`), and exposes `CryptoPool::run_serial` / `CryptoPool::run_tx_serial` so `MagicsockEngine` also runs pure-ACK / small-payload batches (`total_wire_bytes < 12 KiB`) inline with zero thread wakeups.
- **Bounded Scratch Residency**:
  - `rx_buf_pool` and `wire_scratch_pool` cap residency at `WIRE_POOL_CAP = 128` (`<= 256–512 KiB` per pool) so burst allocations reclaim promptly after transfers.

#### Inbound Wire RX Pipeline (`stage_udp_datagram_owned` / `flush_rx_crypto_jobs`)
1. **Phase A — Serial Demux & Session Capture**:
   - Each incoming wire packet is classified in arrival order:
     - STUN and DISCO frames execute inline immediately (`handle_stun_packet` / `handle_disco_packet`).
     - WireGuard packets (`len >= 4`): scrub non-zero reserved bytes `[1..4]` if present, verify via `RateLimiter::verify_packet`, and resolve `slot`:
       - Control packets (`HandshakeInit`, `HandshakeResponse`, `PacketCookieReply`) flush any staged data jobs first and execute inline via `handle_wireguard_packet` (preserving strict wire causality).
       - Data packets (`PacketData`): validate `derp_src` pubkey binding, ensure `PeerSlot::tunn`, capture `crypto = tunn.session_handle_for(p.receiver_idx)`, convert uniquely owned `Bytes` (`refcount == 1`, including `UDP_GRO`-split segments) into an owned `Vec<u8>` **zero-copy** via `Bytes::try_into_mut`, push `RxBatchCtx` at index `tag`, and push `CryptoJob::new(...)`.
2. **Phase B — Parallel or Inline In-Place AEAD Open**:
   - Calls `CryptoPool::run_serial` when `jobs.len() < 16` or total wire bytes `< 12 KiB`, else `CryptoPool::run_shared(&mut jobs)`, opening `job.buf[DATA_PAYLOAD_OFF..wire_len]` in place without touching `ReplayFilter`.
3. **Phase C — Ordered Replay Mark, ACL & Zero-Copy Inner Slice Delivery**:
   - Iterates `jobs` in strict arrival order:
     - Calls `job.mark_received()` and `tunn.finish_decrypted_job(job.receiver_idx, plain_len)`.
     - Updates peer roam/trust (`note_direct_rx_alive` / endpoint promotion) and `rx_bytes`.
     - Intercepts TSMP `DiscoKeyAdvertisement` (`IPProto == 99`); validates inner source IP via fast-pathed `PeerSlot::allows_src_ip`.
     - Wraps `Bytes::from(job.buf).slice(DATA_PAYLOAD_OFF..DATA_PAYLOAD_OFF + plain_len)` — **zero per-packet heap allocation or payload `memcpy`** — into `DeliverInner`. Failed/keepalive `job.buf` buffers return to `rx_buf_pool`.

#### Outbound Wire TX Pipeline (`begin_tx_batch` / `stage_tx_to_peer` / `flush_tx_crypto_jobs`)
1. **Phase A — Nonce Reservation & Scratch Pooling**:
   - Increments `tx_batch_gen: u64`, resolves `slot` via 1-entry `(i64, usize)` cache, runs `check_active_direct_blackhole` at most once per peer per batch, reserves session TX nonce, pops `wire` from `wire_scratch_pool`, and stages `TxCryptoJob::new(inner_pkt, wire, counter, handle, slot)` (flushing and falling back cleanly to serial `encapsulate_to_peer` on cold sessions).
2. **Phase B — Parallel or Inline AEAD Seal**:
   - Calls `CryptoPool::run_tx_serial` when `jobs.len() < 16` or total inner bytes `< 12 KiB`, else `CryptoPool::run_tx_shared(&mut jobs)`.
3. **Phase C — Ordered Post-Pass, Buffer Return & Coalesced Action Emission**:
   - Returns every `job.inner` to `ChannelDevice::return_tx_buf`, updates `tx_bytes` and `tunn.handle_sent_data`, deduplicates `maybe_trigger_disco` to once per peer per batch, and queues outbound `SendUdp` / `SendDerp` actions in exact counter order.

### 3.3 Single-Thread Data-Plane OS Thread (`meow-ts-dp-<name>`), Direct Batched Non-Blocking TX & Per-Round ACK Clocking (`node.rs`)

1. **Single-Thread Actor Runtime + Direct Batched Non-Blocking TX**:
   - `TailscaleNode::start` spawns `run_dataplane_actor` onto a dedicated OS thread named `meow-ts-dp-<name>` (`1 MiB` stack) driving a lightweight `Builder::new_current_thread().enable_all().build()` runtime inside `meow_common::dialer_opts_scope(dp_opts, ...)`.
   - Instead of pushing outbound UDP datagrams one-by-one over an internal `mpsc` channel to a separate `BridgedEndpoint` `tx_task` (which cost `~200k/s` cross-thread channel ops + `futex` wakeups and fragmented `32`-segment `UDP_SEGMENT` GSO super-packets into partial `4..8`-segment calls whenever `tx_task` raced mid-drain), `TailscaleNode` binds `BridgedEndpoint::unconnected_direct_tx`:
     - All `MagicsockAction::SendUdp` frames from a batch append into `udp_outbox_v4` / `udp_outbox_v6` and flush in one contiguous `BridgedEndpoint::send_outbox_direct` call directly onto `BatchEndpoint::send_batch_inner` (`32`-segment `UDP_SEGMENT` GSO / `sendmmsg` / `sendmsg_x`) from `meow-ts-dp-<name>`.
     - Only kernel `EAGAIN`/`WouldBlock` remainders stay in `udp_outbox_v4`/`v6`, arming `ep.writable()` in `run_dataplane_actor`'s `tokio::select!` for zero-polling kernel readiness wakeup.
2. **Per-Round `poll_stack` ACK Clocking & Mid-Pass `rx_heartbeat`**:
   - During multi-round `RX_FLOOD_ROUNDS` (`up to 4 × 256` packets) in `TailscaleNode` and `INBOUND_RX_DRAIN_BUDGET` rounds in `TailscaleListener`, `smoltcp` is polled per `256`-packet round rather than holding TCP ACKs across all `1,024` packets (`1.28 MiB`), keeping the remote sender's congestion window smoothly ACK-clocked.
   - `OutboundStack::poll_delay` preserves full microsecond resolution (`Duration::from(d)`) rather than truncating sub-millisecond `1 ms` delayed-ACK timers (`1..999 µs`) to `Duration::ZERO`, avoiding busy-spin loops while a delayed ACK is pending.
   - `OutboundStack::service_sockets` and `poll_stack` execute a mid-pass `rx_heartbeat` drain so kernel `SO_RCVBUF` stays serviced during multi-socket passes.

### 3.4 Linux `UDP_SEGMENT` (GSO), 1-Copy Unique-Ownership `UDP_GRO` & Zero-Delay `BridgedEndpoint` (`endpoint.rs`)

1. **Zero-Copy Scatter-Gather `UDP_SEGMENT` (GSO) on Linux TX (`BatchEndpoint::send_batch_inner`)**:
   - `BatchEndpoint` tracks `#[cfg(target_os = "linux")] gso_disabled: AtomicBool` (`false` initially).
   - `coalesce_gso_run` groups up to `GSO_MAX_SEGMENTS = 32` (`<= 65,507 B`, `first_len >= 64`) consecutive packets sharing the same destination `SocketAddr`, allowing an optional smaller final runt segment, and emits **one** scatter-gather `libc::sendmsg(MSG_DONTWAIT)` with `(SOL_UDP = 17, UDP_SEGMENT = 103)`.
   - **Lossless Runtime Fallback**: `EIO`/`EINVAL`/`ENOPROTOOPT`/`EOPNOTSUPP`/`EMSGSIZE`/`ENOSYS` latches `gso_disabled = true` and falls straight through to `sendmmsg` at the same index with zero packet loss; `WouldBlock` returns the exact sent prefix for `udp_outbox` retention.
2. **1-Copy Unique-Ownership `UDP_GRO` on Linux RX (`BridgedEndpoint::spawn_rx`)**:
   - Probes `setsockopt(fd, SOL_UDP, UDP_GRO, &1i32, 4) == 0` inside Linux `BridgedEndpoint::spawn_rx`, lazily allocating `GRO_BATCH_SLOTS = 16` × `64 KiB` buffers on the first `POLLIN` event (`0 B` committed on idle sockets such as unused IPv6 listeners).
   - **Eliminating the `refcount >= 2` Double-Copy Trap**: `split_gro_datagram` emits each `gro_stride` slice via `Bytes::copy_from_slice(&raw[off..end])` (**1 copy total** out of the reusable kernel `recvmmsg` buffer, identical byte volume to copying a shared `64 KiB` slab, while guaranteeing `refcount == 1` on every `Bytes` item). Downstream `Bytes::try_into_mut()` in `MagicsockEngine::take_rx_wire_buf` then succeeds **100% zero-copy** instead of failing on `refcount >= 2` and paying a second `memcpy` per segment, and holding one inner packet never pins a `64 KiB` GRO slab.
3. **Eliminating the `200 µs` `rx_coalesce()` Sleep**:
   - Removes `usleep(200)` on partial `recvmmsg` drains so `wg-rx-bridge` returns immediately to `libc::poll` (`< 3 µs` wake latency).

### 3.5 Right-Sized Demand-Paged TCP Windows, Microburst-Paced `TcpTxPacer` & Zero `st.out` Double-Buffering (`meow-wgstack`, `node.rs`, `listener/tailscale.rs`)

1. **Root Cause of `smoltcp -> smoltcp` (`meow1 -> meow2`) `rmem_max = 208 KiB` RTO Collapse**:
   - `smoltcp 0.13` does not parse TCP SACK ranges on transmit: `FastRetransmit` resends only `1` segment on `3` dup-ACKs, and any multi-packet drop stalls for **`RTTE_MIN_RTO = 1,000 ms` (`1.0 s` Go-Back-N)**.
   - On unprivileged Linux (`net.core.rmem_max = 212,992`, `sk_rcvbuf = 425,984 B`), Linux `UDP_GRO` accounts `~65 KiB` `skb->truesize` per GRO super-skb (`425,984 / 65,536 ≈ 6.5` GRO super-skbs = `~252 KiB` of payload capacity before `udp_queue_rcv_one_skb` drops an entire `32`-segment super-skb!).
   - When `cwnd` scales to `1–2 MiB`, returning `Duration::ZERO` between passes whenever `send_queue < cwnd` lets the dedicated `meow-ts-dp` thread inject `512 KiB – 1.5 MiB` back-to-back in `< 200 µs` without an inter-burst interval, overflowing an unprivileged `meow2` peer's `425,984 B` `sk_rcvbuf` (whereas root `tailscaled` hides the burst via `SO_RCVBUFFORCE = 7 MiB` and kernel TCP SACK/RACK).
2. **ACK-Clocked + Leaky-Bucket Time-Paced `TcpTxPacer` (`crates/meow-wgstack/src/lib.rs`)**:
   - Parameters (`TcpTxPacerConfig::tailscale_direct(tx_cap)` with `tx_cap = 1 MiB`):
     - `initial_cwnd = 128 KiB`, `max_cwnd = 1 MiB` (`> 8 Gbps` at `1 ms` RTT, `> 1.6 Gbps` at `5 ms` RTT), `max_pass_inject = 64 KiB` (`~1.6` GSO super-packets per pass).
     - `max_unpaced_burst = 96 KiB` (`~102 KiB` WireGuard wire bytes, `<= 2.5` GRO super-skbs, leaving `> 100 KiB` wire-header and OS scheduler jitter margin inside unprivileged Linux `212,992 B` `rmem_max` / `425,984 B` `sk_rcvbuf`).
   - Mechanics:
     - **Causal In-Flight Clamp, RFC 7661 `cwnd`-Limited Growth & Measured-BDP Window Cap**: Bytes already cumulatively ACKed by the peer TCP stack have causally exited the peer's `208 KiB` kernel UDP `SO_RCVBUF`. Clamping `unacked_burst_bytes` to `current_send_queue` grants immediate **`0 µs` ACK-clocked refill** whenever `current_send_queue < max_unpaced_burst`, while preventing a delayed ACK for an older flight `B_1` from double-crediting a newer time-paced flight `B_2` still unacknowledged in `current_send_queue`. Cumulative ACKs grow `cwnd` (RFC 3465 ABC slow-start cap `acked.min(2 * initial_cwnd)` or additive congestion avoidance) only when `prev_send_queue >= cwnd / 2`, while flight-mark `min_rtt` + peak delivery-rate sampling bounds the effective window to `(BDP + max_unpaced_burst).clamp(2 * max_unpaced_burst, max_cwnd)` (`192 KiB` on sub-millisecond LAN/loopback, `< 208.5 KiB` wire bytes; up to `1 MiB` on high-RTT WAN links) so low-BDP paths never accumulate `1 MiB` of standing UDP socket queue.
     - **Adaptive 3-Band ACK Delivery-Rate Replenishment (`2..=250 ns/byte`) & `2x`-ACK-Clocked `192 KiB` Unacked Guard**: Initializes `pace_ns_per_byte` at `2 ns/byte` (`4.0 Gbps`, `64 KiB` every `~131 µs`) and adapts to measured cumulative ACK delivery intervals using a 3-band BBR control law (`1.25x` probe when `send_queue < 96 KiB`, `1.0x` match across `96..192 KiB`, and `~0.94x` gentle queue drain when `send_queue >= 192 KiB`), paired with `max_unacked_without_ack = 2 * max_unpaced_burst` (`192 KiB` inner < `208 KiB` wire, credited at `2 * acked` bytes per RFC 5681 slow-start clock so a `1`-MSS partial ACK never unleashes a `192 KiB` burst).
     - **Stall Backoff & Idle Restart**: `250 ms` unacked stall halves `ssthresh` and resets `cwnd = initial_cwnd`; `1 s` idle period decays `cwnd` to `2 * initial_cwnd`.
3. **Peak RSS Footprint Discipline (`<= 46 MiB` under Symmetric `32+32 MiB` Load)**:
   - Right-size `DIRECT_TCP_RX_BUF = 2 MiB` (RFC 7323 window scale `6`, `16 Gbps` at `1 ms` RTT) and `DIRECT_TCP_TX_BUF = INBOUND_TCP_TX_CAP = 1 MiB` (demand-paged `SparseSocketBuf`).
   - Keep `read_rx` at `TCP_READ_QUEUE = 64` slots while scaling paced `write_rx` to `(tx_cap / 64 KiB).clamp(16, TCP_WRITE_QUEUE)` (`16` slots for `1 MiB` TX), and coalesce ring-wrapped and backpressured `< 64 KiB` socket reads into full `64 KiB` slabs (`0 B` idle allocation once flushed).
   - Cap `st.out` prefetch to `TCP_PACED_OUT_PREFETCH = 4` (`256 KiB`) whenever `tx_pacer` is active (eliminating `4 MiB` of duplicate `st.out` slab buffering ahead of `write_rx`, while preserving `WgPump`'s unpaced `TCP_WRITE_QUEUE = 64` drain contract).

### 3.6 Hot-Path Routing & `AllowedIPs`-Filtered Source-IP Fast Paths (`router.rs`, `magicsock.rs`)

1. **`AllowedIpsTable` Direct Self-IP Fields & 1-Entry Egress Flow Cache**:
   - Store `self_v4: Option<Ipv4Addr>` and `self_v6: Option<Ipv6Addr>` inline on `AllowedIpsTable` and cache `(IpAddr, RouteDecision)` on `DataplaneState`.
2. **`PeerSlot::allows_src_ip` O(1) Primary IP Fast Path Filtered by `effective_allowed_ips()`**:
   - Check `Some(v4) == self.primary_v4` / `Some(v6) == self.primary_v6` before scanning `self.allowed_src_nets`.
   - `update_peer_metadata` MUST compute `peer.allowed_src_nets = wire.effective_allowed_ips()` first and populate `primary_v4` / `primary_v6` **strictly from `peer.ips` addresses covered by `peer.allowed_src_nets`**, so an explicit `AllowedIPs: Some([])` or single-family restriction immediately revokes fast-path admission on netmap refresh without spoofing bypasses.

---

## 4. Compatibility, Footprint & Safety Invariants

1. **Cross-Platform Parity**:
   - **Linux (`x86_64` / `aarch64`, glibc & musl)**: Full pipeline active (`WgStream` split + adaptive 3-phase `CryptoPool` + single-thread `meow-ts-dp` direct batched TX + microburst-paced `TcpTxPacer` with `timerfd` `HighResTimer` + `UDP_SEGMENT` GSO + 1-copy unique `UDP_GRO`).
   - **macOS (`aarch64` / `x86_64`)**: Full userspace pipeline active over zero-delay `recvmsg_x` + direct `sendmsg_x` batch syscalls + nested `kqueue` `kevent64` `EVFILT_TIMER(NOTE_NSECONDS | NOTE_CRITICAL | NOTE_LEEWAY)` `HighResTimer`.
   - **Windows / Android / Other**: Full userspace pipeline active over `BatchEndpoint`'s portable non-blocking batch loop (`timerfd` on Android, Tokio timer fallback on Windows); zero Linux/macOS `libc` symbol leakage across `#[cfg]` boundaries.
2. **ADR Invariants**:
   - **ADR-0007 (Binary Size)**: Zero new crate dependencies; `minimal` remains 100% free of `meow-wireguard`, `meow-wgstack`, and `smoltcp`.
   - **ADR-0008 (Relay Setup Allocations)**: `WgStream::new` adds `0` heap allocations; `into_split` runs only after `32 KiB` on bulk flows.
   - **ADR-0010 (Lint Hygiene)**: Passes 3-way workspace `clippy --all-targets -- -D warnings` plus feature-isolated `tailscale`, `listener-tailscale`, `wireguard`, and `listener-wireguard` checks.
   - **ADR-0011 (Struct Byte Budgets)**: `Metadata` (`224 B`), `ConnectionInfo` (`120 B`), `UdpSession` (`40 B`), and DNS `CacheEntry` (`72 B`) are untouched (`0 B` delta).
3. **Wire & Control-Plane Invariants**:
   - Zero wire-format divergence: every emitted UDP datagram (with or without `UDP_SEGMENT`) is a standard RFC-compliant WireGuard / STUN / DISCO packet interoperable with all versions of official `tailscaled`, `Headscale`, and `mihomo`.
   - TSMP `1.21 s` bidirectional blackhole -> DERP failover and `6.5 s` direct-path trust window remain intact.

---

## 5. Post-Review Hardening Architecture (`PR #1288` Review Follow-Up)

1. **`AllowedIPs`-Consistent Primary Source-IP Cache (`magicsock.rs`)**:
   - `update_peer_metadata` derives `peer.allowed_src_nets = wire.effective_allowed_ips()` prior to caching `peer.primary_v4` and `peer.primary_v6`, filtering `peer.ips` through `allowed_src_nets.iter().any(|net| net.contains(&ip))`.
   - Ensures O(1) source verification in `PeerSlot::allows_src_ip` is algebraically equivalent to scanning `allowed_src_nets` across initial syncs, empty `AllowedIPs: Some([])` revocations, and single-family (`IPv4`-only or `IPv6`-only) refreshes.

2. **Cancel-Safe Data-Plane Actor Shutdown & Zero-`spawn_blocking` Thread Reap (`node.rs`, `derp.rs`, `listener/tailscale.rs`)**:
   - **In-Flight I/O Cancellation**: Replace `AtomicBool + Notify` with a stateful `tokio::sync::watch::channel(false)` (`dp_stop_tx` / `dp_stop_rx`), racing the entire `run_dataplane_actor` body (including `SyncNetmap -> derp_pool.update_map().await`, `tick_maintenance`, `send_packet`, and `InterfaceHandoff`) against `wait_for_stop(&mut dp_stop_rx)` via biased top-level `tokio::select!`, while still running `state.derp_pool.shutdown_all()` before `dp_rt` exits. Additionally bound `DerpClient::connect_node` dial + TLS + greeting handshake with `DERP_CONNECT_TIMEOUT = 10 s` so an unresponsive DERP relay cannot stall region probing during normal operation.
   - **Zero Caller Blocking-Pool Coupling**: Pair each dedicated actor OS thread (`meow-ts-dp-<name>` and `meow-ts-in-<name>`) with a `tokio::sync::oneshot` completion channel (`done_tx` signaled immediately after `rt.block_on(...)` returns). `TailscaleNode::shutdown` and `TailscaleListenerGuard::wait` await `done_rx` (with `2 s` timeout on `shutdown`) purely asynchronously — **never spawning `th.join()` onto the caller Tokio runtime's `spawn_blocking` pool** — and call `th.join()` inline only once `done_rx` confirms the thread has exited (falling back to a detached `std::thread` reaper on timeout/drop), guaranteeing `tokio::runtime::Runtime::drop` never blocks on a stalled peer.

3. **Stall-Gated & Staged-Budget-Accounted Egress Backpressure (`node.rs`)**:
   - Introduce `udp_outbox_remaining_data_budget(state) -> usize`: returns `0` immediately whenever `state.udp_outbox_stalled` is `true`; otherwise returns `UDP_OUTBOX_DATA_CAP.saturating_sub(state.udp_outbox_v4.len()).min(UDP_OUTBOX_DATA_CAP.saturating_sub(state.udp_outbox_v6.len()))`.
   - Both `service_dataplane_pass` and `drain_inbound_reply_burst` compute `pass_budget = TX_PASS_DRAIN_CAP.min(udp_outbox_remaining_data_budget(state))` up front and bound total staged packets across `inbound_reply_rx` and `device.tx_queue` strictly to `pass_budget`.
   - Guarantees that under persistent `WouldBlock` or near-full `udp_outbox` (`e.g. 3,839` queued datagrams), staged batches never overrun `UDP_OUTBOX_DATA_CAP` (`3,840`), never consume the `256`-slot control-plane reserve (`3840..4096`), never drop excess replies (`outbox_dropped == 0`), and leave undrained packets intact in `inbound_reply_rx` / `device.tx_queue`.

4. **OS-Native Sub-Millisecond `HighResTimer` for `TcpTxPacer` Wakeups (`meow-wgstack/src/timer.rs`, `node.rs`, `listener/tailscale.rs`)**:
   - Tokio's hashed timer wheel quantizes `tokio::time::sleep` to `>= 1 ms` ticks (`~1.29 ms` median for a `65.5 µs` pacing deadline), capping pure timer-paced window fills when no intervening RX ACK arrives (e.g. during higher-RTT slow-start window expansion).
   - Provide `meow_wgstack::HighResTimer`:
     - Lazily opens one kernel high-resolution timer FD on the first sub-`2 ms` wait (`0` FDs allocated when idle or on `>= 2 ms` sleeps, which delegate to `tokio::time::sleep`):
       - **Linux / Android**: `libc::timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC)` armed via `timerfd_settime` and polled via `tokio::io::unix::AsyncFd` directly on the actor's `epoll` reactor.
       - **macOS / iOS / BSD**: nested `libc::kqueue()` (`FD_CLOEXEC`) armed with one-shot `EVFILT_TIMER` (`EV_ADD | EV_ENABLE | EV_ONESHOT`, `NOTE_NSECONDS`) and polled via `tokio::io::unix::AsyncFd` directly on the actor's outer `kqueue` reactor (`~89 µs` median wakeup for a `65.5 µs` deadline on Apple Silicon, zero extra threads, zero busy-spin).
       - **Other platforms (Windows)**: clean fallback to `tokio::time::sleep`.
     - **Cancel Safety**: Drains stale kernel expirations and clears stale `AsyncFd` readiness via non-blocking `try_io` check-and-drain loop, and disarms in-flight one-shot kernel timers on `Drop` if cancelled early by another `tokio::select!` branch (e.g. incoming wire ACK).

5. **Strict Zero-Drop & Sub-RTO Progress-Gap Gates in `208 KiB` Bottleneck E2E (`tailscale_listener_e2e.rs`)**:
   - `two_full_meow_nodes_over_208_kib_udp_bottleneck_upload_and_download_without_stalls` asserts `drop_12 == 0` and `drop_21 == 0` on both directional `212,992 B` byte-policed pipes, and instruments continuous receiver-side inter-chunk payload progress gaps in both upload (sink server read loop + client ACK completion) and download (client read loop), asserting maximum inter-progress gap `< 750 ms` (`< 1,000 ms` `smoltcp` `RTTE_MIN_RTO`) so any packet drop or `1 s` stall deterministically fails the test.

6. **`64 KiB` RX Slab Coalescing & Pre-`poll_stack` RX Drain Against `smoltcp` 0.13 Scaled-Window Truncation (`outbound.rs`, `node.rs`, `listener/tailscale.rs`)**:
   - `smoltcp 0.13` computes `window_end = last_ack + (((rx_cap - rx_len) >> shift) << shift)`. When `read_tx` fills up with uncoalesced sub-`64 KiB` slices (`1,240 B .. 16 KiB`) and `rx_buffer` reaches 100% saturation on non-`64 B`-aligned `1,240 B` segments (`1240 % 64 = 24`), `window_end` shrinks by `1..63 B` below the previously advertised right edge, clipping the tail bytes + `FIN` of an already-in-flight final segment and triggering a `1,000 ms` `RTTE_MIN_RTO` retransmission even with zero wire loss.
   - `recv_coalesced_tcp_chunk` coalesces ring-wrapped reads into a single slab, `pending_read_buf` coalesces backpressured `< 64 KiB` reads into full `64 KiB` `pending_read` slabs (`0 B` retained once flushed), and both `TailscaleNode` and `TailscaleInboundActor` drain socket RX (`drain_tcp_rx`) ahead of `poll_stack` and per `256`-packet flood sub-round with level-triggered `has_ready_tcp_rx()` wakeups.

---

## 6. Verification & Benchmark Plan

1. **Unit Tests**:
   - `meow-wireguard`: `CryptoPool` `MIN_PARALLEL_JOBS = 16` / `MIN_JOBS_PER_WORKER = 4` inline fast path + `run_serial` / `run_tx_serial` + 64-job multi-worker ordering pins.
   - `meow-wgstack`:
     - `WgStream` split (`can_split() == true`, `into_split()`) concurrent full-duplex `AsyncRead` + zero-copy `WriteBytes`, half-close, and abrupt writer drop.
     - `TcpTxPacer` slow-start with ABC cap, causal `min(current_send_queue, time_paced_debt)` `96 KiB` microburst clamp (`0 µs` ACK-clocked refill when `send_queue` drains + zero double-credit on in-flight time-paced batches), `250 ms` stall backoff, and `1 s` idle decay.
     - `HighResTimer` sub-millisecond wakeup accuracy (`65.5 µs` deadline median `< 350 µs` vs Tokio's `> 1 ms` wheel) and `tokio::select!` cancellation + re-arm safety.
     - Linux `UDP_SEGMENT` run coalescer & runtime fallback tests; 1-copy unique-ownership `UDP_GRO` stride splitter tests proving `Bytes::try_into_mut().is_ok()` on every emitted segment; sub-millisecond `OutboundStack::poll_delay` precision test; and stock `208 KiB` `rmem_max = wmem_max = 212992`-safe `send_batch*_chunks_past_stack_bound` (`N_BOUND = 288` + 4-chunk `N_MULTI = 245`) tests.
   - `meow-proxy` (`tailscale`):
     - Multi-peer 3-phase `CryptoPool` RX/TX batch tests and direct non-blocking `udp_outbox` backpressure retry tests.
     - Explicit `AllowedIPs` refresh regression test on dual-stack peers (`Some(vec![])` empty list and single-family removal on both fast-path batch RX and serial RX).
     - Stalled DERP handshake shutdown & caller `tokio::runtime::Runtime::drop` non-blocking exit regression test.
     - Deterministic `udp_outbox` backpressure test (`3,839` queued IPv4 packets + `512` inbound replies under persistent `WouldBlock` -> `0` drops, `256`-slot control reserve preserved, excess replies retained in `inbound_reply_rx`).
     - Actor sub-millisecond pacing wakeup interval test with pending writes and zero intervening wire events.
2. **Integration & E2E Benchmarks**:
   - `meow-proxy` `tailscale_e2e` and `meow-listener` `tailscale_listener_e2e`:
     - Single-stream `64 MiB` upload + `64 MiB` download SHA-256 benchmark.
     - Full two-node `meow1 <-> meow2` `32/64 MiB` bidirectional upload/download and `208 KiB` bidirectional byte-policed UDP bottleneck tests asserting `0` packet drops and `< 750 ms` max inter-chunk progress gap across every leg.

