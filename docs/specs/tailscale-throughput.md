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
   - Raise `attach_inbound` bridge channels (`inbound_tx` and `inbound_reply_tx`) from `512` to `4096` packets.

### 3.2 Three-Phase Multi-Peer `CryptoPool` AEAD & Zero-Copy Buffer Recycling (`magicsock.rs`)

`MagicsockEngine` adopts a 3-phase vectorized pipeline in both directions, sharing the process-wide `meow_wireguard::CryptoPool` (`min(cores - 1, 4)` persistent `wg-crypto` threads, inline zero-channel shortcut when `jobs.len() <= 2` or `workers <= 1`):

#### Inbound Wire RX Pipeline (`process_inbound_batch`)
1. **Phase A — Serial Demux & Session Capture**:
   - Each incoming wire packet `(TransportSrc, Bytes)` (where `TransportSrc` is `DirectUdp(SocketAddr)` or `Derp { region_id, src_key }`) is classified in arrival order:
     - STUN and DISCO frames execute inline immediately (`handle_stun_packet` / `handle_disco_packet`).
     - WireGuard packets (`len >= 4`): scrub non-zero reserved bytes `[1..4]` if present, verify via `RateLimiter::verify_packet`, and resolve `slot`:
       - Control packets (`HandshakeInit`, `HandshakeResponse`, `PacketCookieReply`) execute inline via `handle_wireguard_control_packet` (preserving exact session state before any subsequent data packet in the same batch!).
       - Data packets (`PacketData`): validate `derp_src` pubkey binding, ensure `PeerSlot::tunn`, capture `crypto = tunn.session_handle_for(p.receiver_idx)`, convert `Bytes` into an owned `Vec<u8>` **zero-copy** via `Bytes::try_into_mut` (falling back to a recycled `Vec<u8>` from `rx_buf_pool` only when `Bytes` shares a `UDP_GRO` slab), push `RxBatchCtx { slot, src }` at index `tag`, and push `CryptoJob::new(buf, wire_len, receiver_idx, counter, crypto, tag)`.
2. **Phase B — Parallel In-Place AEAD Open**:
   - `CryptoPool::run_shared(&mut self.rx_jobs)` opens `job.buf[DATA_PAYLOAD_OFF..wire_len]` in place across worker threads without touching `ReplayFilter`.
3. **Phase C — Ordered Replay Mark, ACL & Zero-Copy Inner Slice Delivery**:
   - Iterates `self.rx_jobs` in strict arrival order:
     - Calls `job.mark_received()` and `tunn.finish_decrypted_job(job.receiver_idx, plain_len, &mut self.crypto_scratch)`.
     - Updates peer roam/trust (`note_direct_rx_alive` / endpoint promotion) and `rx_bytes`.
     - Intercepts TSMP `DiscoKeyAdvertisement` (`IPProto == 99`); validates inner source IP via fast-pathed `PeerSlot::allows_src_ip`.
     - Wraps `Bytes::from(job.buf).slice(DATA_PAYLOAD_OFF..DATA_PAYLOAD_OFF + plain_len)` — **zero per-packet heap allocation or payload `memcpy`** — into `DeliverInner`. Failed/keepalive `job.buf` buffers return to `rx_buf_pool` (capped at `512` buffers of `<= 4096 B`).

#### Outbound Wire TX Pipeline (`encapsulate_batch`)
1. **Phase A — Nonce Block Reservation & Scratch Pooling**:
   - Increments `tx_batch_gen: u64`. For each routed `(node_id, inner_vec: Vec<u8>)`:
     - Resolves `slot` via `by_node_id` (1-entry `(i64, usize)` lookup cache).
     - Runs `check_active_direct_blackhole` once per peer per batch (`peer.last_tx_batch_gen != tx_batch_gen`).
     - Ensures `PeerSlot::tunn`. If `tunn.current_session_handle()` returns `Some(handle)` and `inner_vec.len() + DATA_OVERHEAD_SZ <= WIRE_SCRATCH_CAP` and `handle.reserve_tx_counters(1)` returns `Some(counter)`:
       - Pops `wire` (`Vec<u8>` of length `inner_vec.len() + DATA_OVERHEAD_SZ`, capacity `2048`) from `wire_scratch_pool` and pushes `TxCryptoJob::new(inner_vec, wire, counter, handle, slot)`.
     - Otherwise (initial packet before handshake completion, or rekey counter exhaustion): flushes any already-staged `tx_jobs` first to preserve strict per-peer FIFO order, runs serial `encapsulate_to_peer`, and returns `inner_vec` to `ChannelDevice::return_tx_buf`.
2. **Phase B — Parallel AEAD Seal**:
   - `CryptoPool::run_tx_shared(&mut self.tx_jobs)` seals `type || sending_index || counter || ciphertext || tag` into `job.wire` across `wg-crypto` threads.
3. **Phase C — Ordered Post-Pass, Buffer Return & Coalesced Action Emission**:
   - Iterates `self.tx_jobs` in strict order:
     - Always returns `job.inner` via caller callback to `ChannelDevice::return_tx_buf(job.inner)` (**zero inner `Vec<u8>` allocation churn**).
     - On `Ok(wire_len)`: updates `peer.tx_bytes`, calls `tunn.handle_sent_data(&mut self.crypto_scratch)` (emitting any background rekey `HandshakeInit`), converts `Bytes::from(job.wire)`, and queues outbound UDP/DERP action.
     - Deduplicates `peer.last_unacked_wire` updates and `maybe_trigger_disco` to once per touched peer at the end of the batch (retaining the latest wire packet for TSMP blackhole replay without 255 intermediate `.clone()`s).

### 3.3 Dedicated Data-Plane OS Thread (`meow-ts-dp-<name>`) & Mid-Pass RX Heartbeat (`node.rs`)

1. **Dedicated Thread Isolation**:
   - `TailscaleNode::start_locked` spawns `run_dataplane_actor` onto a dedicated OS thread named `meow-ts-dp-<name>` (`1 MiB` stack) driving `block_on(...)` over a dedicated 1-worker runtime (`Builder::new_multi_thread().worker_threads(1).thread_name("meow-ts-io-<name>")`, matching `meow-listener::wireguard`) inside `meow_common::dialer_opts_scope(dp_opts, ...)`. Keeping `run_dataplane_actor` on `block_on` preserves lock-free `!Send` `smoltcp` ownership while the `meow-ts-io-<name>` worker drains `BridgedEndpoint` TX batches concurrently mid-pass.
   - `RuntimeHandles` stores a race-free `dp_stop_flag: Arc<AtomicBool>` + `dp_stop: Arc<Notify>` + `Option<std::thread::JoinHandle<()>>` alongside `control_task`. On `shutdown()` / `Drop`, setting `dp_stop_flag` and pulsing `dp_stop.notify_one()` exits the actor loop deterministically even if signaled mid-pass; async `shutdown()` joins via `spawn_blocking`, while synchronous `Drop` signals `dp_stop` and closes `cmd_tx` without blocking a runtime worker.
   - Because `meow-ts-dp-<name>` owns its thread exclusively, `CryptoPool::run_shared` and `CryptoPool::run_tx_shared` execute without `block_in_place` migration overhead and `COOPERATIVE_YIELD_*` `yield_now()` pauses are removed.
2. **Flood RX Loop & Real Mid-Pass `rx_heartbeat`**:
   - Increases per-pass wire RX budget to `RX_PASS_MAX_PACKETS = 1024` (up to `4 × 256` sub-batches) and supplies a real mid-pass `rx_heartbeat` closure to `OutboundStack::service_sockets` and `OutboundStack::poll_stack` so incoming wire packets and TCP ACKs continue draining out of kernel `SO_RCVBUF` during large segmentation passes.
   - Outbound `MagicsockAction` dispatch is executed **once per batch** outside the packet drain loop rather than per packet.

### 3.4 Linux `UDP_SEGMENT` (GSO) & `UDP_GRO` Offloads + Zero-Delay `BridgedEndpoint` (`endpoint.rs`)

1. **Zero-Copy Scatter-Gather `UDP_SEGMENT` (GSO) on Linux TX (`BatchEndpoint::send_batch_inner`)**:
   - `BatchEndpoint` adds `#[cfg(target_os = "linux")] gso_disabled: AtomicBool` (`false` initially).
   - Constants: `SOL_UDP: libc::c_int = 17`, `UDP_SEGMENT: libc::c_int = 103`, `GSO_MAX_SEGMENTS: usize = 32` (`~42 KiB` at `1340 B` wire MTU — purposefully `<= 25%` of stock Linux `208 KiB` `rmem_max`), `GSO_MAX_BYTES: usize = 65_507`.
   - Run coalescer (`coalesce_gso_run`):
     - Starting at index `i`, if `!gso_disabled` and `pkts.len() - i >= 2` and `first_len >= 64`:
       - Collects up to `GSO_MAX_SEGMENTS` consecutive packets sharing the same destination `SocketAddr` (trivial on `connected` sockets; exact `SocketAddr` equality on `unconnected` sockets):
         - Segments `0..k-1` have length `== gso_size` (`first_len`).
         - Optional final runt segment `k-1` may have `1 <= len <= gso_size` (and terminates the run).
         - Total bytes `<= GSO_MAX_BYTES`.
     - When a run has `k >= 2` segments: issues **one** `libc::sendmsg(fd, &hdr, MSG_DONTWAIT)` with `msg_iov = &iov[..k]` pointing directly at the `k` encrypted packet slices (**zero userspace buffer concatenation copy**) and `msg_control` carrying `cmsghdr { cmsg_level: SOL_UDP, cmsg_type: UDP_SEGMENT, data: u16 = gso_size }`.
     - **Lossless Runtime Fallback**:
       - On `Ok(bytes_sent)`: advances `sent += k`.
       - On `EAGAIN` / `EWOULDBLOCK`: returns `sent` immediately so `BridgedEndpoint` parks on `writable()` and retries without dropping a single packet.
       - On `EIO`, `EINVAL`, `ENOPROTOOPT`, `EOPNOTSUPP`, or `EMSGSIZE` (kernel/NIC/loopback/veth lacking GSO or TX checksum offload): sets `self.gso_disabled.store(true, Ordering::Relaxed)` and **immediately falls through to `sendmmsg`** for `[sent..]` within the same call — **zero packets lost on fallback**.
     - Non-coalesceable runs (`k == 1`, mixed peer destinations, or `gso_disabled == true`) execute batched `sendmmsg` exactly as before.

2. **`UDP_GRO` on Linux RX (`BridgedEndpoint::spawn_rx`)**:
   - Constants: `SOL_UDP: libc::c_int = 17`, `UDP_GRO: libc::c_int = 104`, `GRO_SLOT_BYTES: usize = 65_536`, `GRO_BATCH_SLOTS: usize = 32` (`32 × 64 KiB = 2 MiB` virtual, demand-paged as touched).
   - Inside Linux `BridgedEndpoint::spawn_rx` (and **never** on raw `BatchEndpoint` callers whose buffers may be `< 64 KiB`, preventing `MSG_TRUNC` by construction):
     - Probes `setsockopt(fd, SOL_UDP, UDP_GRO, &1i32, 4) == 0` when `slot_size <= GRO_SLOT_BYTES`.
     - If enabled: `recvmmsg` reads into `GRO_BATCH_SLOTS` `64 KiB` buffers with per-message `msg_control` (`CMSG_SPACE(size_of::<u16>())`).
     - For each received `mmsghdr` (`len` bytes from `src`):
       - Reads `(SOL_UDP, UDP_GRO)` `u16` stride (`gro_stride`).
       - When `gro_stride > 0 && len > usize::from(gro_stride)`: copies `[..len]` once into a single `Bytes` slab and pushes `slab.slice(off..end)` (`O(1)` refcount slice, **zero per-segment allocation**) for each `gro_stride` chunk into `wire_tx`!
       - Otherwise: pushes `(src, Bytes::copy_from_slice(&buf[..len]))`.
     - If `setsockopt(UDP_GRO)` returns an error (`ENOPROTOOPT` on kernels `< 5.0`), transparently uses the standard `WIRE_DRAIN_BUDGET × slot_size` `recvmmsg` path.

3. **Eliminating the `200 µs` `rx_coalesce()` Sleep**:
   - In `BridgedEndpoint::spawn_rx`, remove `rx_coalesce()` (`usleep(200)`): when `recv_batch` / `recv_batch_from` returns `n < batch_slots`, the kernel socket queue is already drained empty; breaking back to `libc::poll` wakes in `< 3 µs` on the next packet arrival instead of blinding `SO_RCVBUF` for `200–350 µs` and delaying TCP ACKs.
   - Add `BridgedEndpoint::try_recv_many(&mut self, out: &mut Vec<(SocketAddr, Bytes)>, limit: usize) -> io::Result<usize>` for low-overhead batch draining.

### 3.5 `2 MiB` Demand-Paged Inner-TCP TX Window + `rmem_max = 208 KiB`-Safe ACK-Clocked `TcpTxPacer` (`meow-wgstack`)

To lift the `256 KiB` BDP ceiling to **`2 MiB`** (`> 10 Gbps` at `1.5 ms` RTT, `> 800 Mbps` at `20 ms` RTT) while guaranteeing **zero** `SO_RCVBUF` overflow on unprivileged Linux peers (`net.core.rmem_max = 212992` / `208 KiB`):

1. **Buffer Sizing**:
   - `DIRECT_TCP_TX_BUF` (`crates/meow-proxy/src/tailscale/node.rs`) and `INBOUND_TCP_TX_CAP` (`crates/meow-listener/src/tailscale.rs`) increase from `256 KiB` to **`2 MiB` (`2 * 1024 * 1024`)**, backed by `SparseSocketBuf` (`mmap` demand-paged anonymous memory: idle or short flows commit only the `4 KiB` pages actually written).
2. **ACK-Clocked Flight Window & Sub-Burst Pacer (`TcpTxPacer` in `crates/meow-wgstack/src/lib.rs`)**:
   - Opt-in via `OutboundConfig::tcp_tx_pacer: Option<TcpTxPacerConfig>` (enabled for `TailscaleNode` direct flows and `TailscaleListener` inbound flows; `None` by default so existing `WireGuard` `WgPump` whitebox tests keep exact byte-for-byte behavior).
   - Parameters for Tailscale (`TcpTxPacerConfig::tailscale_direct(tx_cap)`):
     - `initial_cwnd = 128 * 1024` (`128 KiB` ≈ `104` inner segments — strictly fits inside stock Linux `208 KiB` `SO_RCVBUF` even if the peer's RX thread is momentarily preempted).
     - `max_cwnd = tx_cap` (`2 MiB`).
     - `max_pass_inject = 128 * 1024` (`128 KiB` max new bytes injected into `socket.send_slice` per `service_sockets` pass).
   - Mechanics per `pump_tcp_tx` pass:
     - Let `cur_q = socket.send_queue()` (which `smoltcp` decrements strictly as cumulative ACKs arrive).
     - `acked = pacer.prev_send_queue.saturating_sub(cur_q)`:
       - If `acked > 0`: updates `last_progress_at = now`; grows `cwnd` via slow-start (`cwnd += acked` while `cwnd < ssthresh`) or additive congestion avoidance (`cwnd += ((MSS * acked) / cwnd).max(MSS)`), clamped to `max_cwnd`.
       - If `cur_q > 0 && acked == 0 && now - last_progress_at >= 250 ms` (unacked stall / imminent RTO): sets `ssthresh = (cwnd / 2).max(initial_cwnd)`, resets `cwnd = initial_cwnd`, and refreshes `last_progress_at = now` so a congested link backs off cleanly.
       - If `cur_q == 0 && now - last_progress_at >= 1 s` (idle restart, RFC 2861): decays `cwnd = cwnd.min(2 * initial_cwnd)`.
     - Computes pass injection budget: `budget = cwnd.saturating_sub(cur_q).min(max_pass_inject)`.
     - Feeds at most `budget` bytes from `st.out` into `socket.send_slice(&b[..b.len().min(rem)])`, then records `pacer.prev_send_queue = socket.send_queue()`.
     - **Wake Continuation**: Whenever `!st.out.is_empty()` and `pacer.can_inject(socket.send_queue())` (`socket.send_queue() < cwnd`, meaning `max_pass_inject` paced a large burst that still has open `cwnd` credit), the stack reports `has_paced_tx_backlog() == true` so the data-plane actor immediately runs the next RX-interleaved pass without waiting on a timer, while parking at `0%` CPU whenever `socket.send_queue() >= cwnd` (waiting solely on incoming wire ACKs).

### 3.6 Hot-Path Routing & Source-IP Fast Paths (`router.rs`, `magicsock.rs`)

1. **`AllowedIpsTable` Direct Self-IP Fields & 1-Entry Egress Flow Cache**:
   - Store `self_v4: Option<Ipv4Addr>` and `self_v6: Option<Ipv6Addr>` inline on `AllowedIpsTable` to replace per-packet `HashSet<IpAddr>` hashing in the common single-v4/single-v6 Tailnet node case (retaining `extra_self_ips: Vec<IpAddr>` only when `>1` address per family exists).
   - Add a 1-entry `(IpAddr, RouteDecision)` flow cache on `DataplaneState` (invalidated automatically whenever `InstallNetmap` or `UpdatePrefs` replaces `state.router`), turning repeated TCP segment route lookups into an inline 16-byte register comparison.
2. **`PeerSlot::allows_src_ip` O(1) Primary IP Fast Path**:
   - Check `Some(v4) == self.primary_v4` / `Some(v6) == self.primary_v6` before iterating `self.allowed_src_nets` (which is needed only for subnet-router/exit-node peers).

---

## 4. Compatibility, Footprint & Safety Invariants

1. **Cross-Platform Parity**:
   - **Linux (`x86_64` / `aarch64`, glibc & musl)**: Full pipeline active (`WgStream` split + 3-phase `CryptoPool` + dedicated `meow-ts-dp` thread + `TcpTxPacer` + `UDP_SEGMENT` GSO + `UDP_GRO`).
   - **macOS (`aarch64` / `x86_64`)**: Full userspace pipeline active (`WgStream` split + 3-phase `CryptoPool` + dedicated `meow-ts-dp` thread + `TcpTxPacer` + zero-delay `recvmsg_x`/`sendmsg_x` batch syscalls).
   - **Windows / Android / Other**: Full userspace pipeline active over `BatchEndpoint`'s portable non-blocking batch loop; zero Linux/macOS `libc` symbol leakage across `#[cfg]` boundaries.
2. **ADR Invariants**:
   - **ADR-0007 (Binary Size)**: Zero new crate dependencies; `minimal` remains 100% free of `meow-wireguard`, `meow-wgstack`, and `smoltcp`.
   - **ADR-0008 (Relay Setup Allocations)**: `WgStream::new` adds `0` heap allocations; `into_split` runs only after `32 KiB` on bulk flows.
   - **ADR-0010 (Lint Hygiene)**: Passes 3-way workspace `clippy --all-targets -- -D warnings` plus feature-isolated `tailscale`, `listener-tailscale`, `wireguard`, and `listener-wireguard` checks.
   - **ADR-0011 (Struct Byte Budgets)**: `Metadata` (`224 B`), `ConnectionInfo` (`120 B`), `UdpSession` (`40 B`), and DNS `CacheEntry` (`72 B`) are untouched (`0 B` delta).
3. **Wire & Control-Plane Invariants**:
   - Zero wire-format divergence: every emitted UDP datagram (with or without `UDP_SEGMENT`) is a standard RFC-compliant WireGuard / STUN / DISCO packet interoperable with all versions of official `tailscaled`, `Headscale`, and `mihomo`.
   - TSMP `1.21 s` bidirectional blackhole -> DERP failover and `6.5 s` direct-path trust window remain intact.

---

## 5. Verification & Benchmark Plan

1. **Unit Tests**:
   - `meow-wgstack`:
     - `WgStream` split (`can_split() == true`, `into_split()`) concurrent full-duplex `AsyncRead` + zero-copy `WriteBytes`, half-close (`poll_shutdown` -> `TcpIo::Shutdown` without spurious `TcpIo::Close` on drop while `WgReadHalf` continues reading to EOF), and abrupt writer drop (`TcpIo::Close` emitted when `poll_shutdown` was not called).
     - `TcpTxPacer` slow-start doubling (`128 KiB -> 2 MiB` on cumulative ACKs), `128 KiB` per-pass burst clamp (`max_pass_inject`), `has_paced_tx_backlog` continuation signal, `250 ms` stall backoff, and `1 s` idle window decay.
     - Linux `UDP_SEGMENT` run coalescer unit tests: equal-sized run coalescing, trailing runt segment handling, destination-change run boundary splitting, `32`-segment cap enforcement, and runtime `gso_disabled` fallback on `EIO`/`EINVAL` with zero packet loss.
     - Linux `UDP_GRO` stride splitter unit tests: multi-segment `gro_stride` + runt tail splitting into exact individual `Bytes` slices.
   - `meow-proxy` (`tailscale`):
     - Multi-peer 3-phase `CryptoPool` RX/TX batch tests (interleaved STUN, DISCO, WireGuard handshake control frames, and multi-peer `PacketData` bursts preserving strict per-peer FIFO order, replay-window marking, and TSMP `last_unacked_wire` retention).
     - `AllowedIpsTable` fast self-IP & LPM parity tests.
2. **Integration & E2E Tests**:
   - Full `tailscale_e2e` suite (`3+` end-to-end tests including direct UDP hole-punching, DERP failover, and large multi-megabyte SHA-256-verified bulk transfer exercising Phase-2 split + `CryptoPool` + `TcpTxPacer`).
   - Full `wireguard_integration` and `wireguard_listener` suites proving zero regressions on shared `meow-wgstack` primitives.
3. **Throughput & Footprint Benchmark**:
   - Release-build (`--release`) in-process single-stream `64 MiB` TCP upload, `64 MiB` TCP download, and node-to-node `meow1 -> meow2` bulk transfer benchmark measuring before/after Mbps and peak RSS delta.
