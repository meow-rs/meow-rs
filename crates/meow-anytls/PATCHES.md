# PATCHES — madeye/anytls-rs → meow-anytls

Ordered list of every deviation from the pinned upstream commit
(`madeye/anytls-rs @ e6134889d3abbfaa2cb7439969dbda2ef6930611` — the fork
commit that adds `Stream::close()`; see `README.md` and `UPSTREAM`). To
refresh the vendor: copy `src/` from the new upstream commit, then
re-apply the divergences below. Sites are marked in-source with a
`(meow-rs …)` comment rather than `PATCH(n)` tags (meow-wireguard
style); this file is the replay inventory those markers point at.

```
D1 — Stream::close() is the vendoring reason itself
  The fork pin exists because upstream crates.io `anytls-rs` has no
  `Stream::close()`; meow-proxy's adapter calls it (issue #201 item 4 /
  #262). A refresh must land on a fork commit that still carries it —
  do not rebase onto upstream `anytls-rs` proper.
  Files: src/session/stream.rs (and the trait surface it hangs off)

D2 — TLS outsourced to the caller & dead client/cert modules pruned (issue #641)
  meow-rs wires TLS through `meow-transport`'s `TlsLayer`, so callers pass
  their own `TlsConnect`. The unused standalone client frontends and server
  cert tooling (`src/client/socks5.rs`, `src/client/udp_client.rs`,
  `src/util/cert_analyzer.rs`, `src/util/cert_reloader.rs`) and `bind_udp`
  helper were removed along with their `notify`/`x509-parser`/`time`
  dependencies. Do not restore them on refresh.
  Files: src/client/mod.rs, src/util/mod.rs, src/util/socket_protect.rs,
         Cargo.toml

D3 — Server-side UDP proxy is documented dead code (issue #625)
  `src/server/udp_proxy.rs` and the UDP-over-TCP server path have no
  production callers — meow-rs does not run the vendored server. The
  in-source notes explain why it stays (cheap verbatim surface for
  future parity work); do not delete it on refresh.

D4 — Session pool lifecycle hardening (issues #201, #535, #695, #1015)
  - `session_pool.rs`: exclusive checkout-and-return with a `live`
    index (Idle | CheckedOut(checkout_id)) and an `idle` index of
    Idle entries only. `checkout()` removes the newest idle session;
    newly dialled sessions register as CheckedOut, not idle.
    Return requires a matching (generation, session_id, checkout_id)
    and a healthy session. Dropping an armed `Checkout` discards
    (closes) that session. `reset()` bumps generation, drains idle,
    takes every live session (including in-use) and closes them
    outside the lock; old-generation dials close and are not
    delivered (#201 FD-leak; #695 network-change reset; #1015
    exclusive checkout). Idle cleanup spawns each close independently
    so aborting the sweep cannot strand already-evicted sessions.
    `spawn_close` uses the Handle captured on the session at
    construction, so off-runtime Drop still closes. Checkout
    waiters (`finish_return` / `finish_discard`) publish completion
    only after the pool transition.
  - `client.rs` stream open: a new stream no longer waits for the
    server SYNACK before returning (issue #535) — it is handed out
    right after the destination address like anytls-go/sing-anytls;
    an error SYNACK still kills the stream and the 3 s session
    watchdog still applies. Pooled opens return `PooledStream` so
    a checkout guard outlives the session's strong `Arc<Stream>`
    map entry.
  Files: src/client/session_pool.rs, src/client/client.rs

D5 — Pluggable dialers (meow-rs `dialer-proxy`)
  - `util/socket_protect.rs`: the pre-existing global `TcpDialer`
    hook (`set_tcp_dialer`/`connect_tcp_addr`, used by Android socket
    protection and `connect_tcp_host`) is joined by a per-client
    `TransportDialer` trait returning `Box<dyn SyncStream>` —
    the dialer owns a raw chained stream; TLS stays inside the
    client's own `TlsConnect` path so SNI/ALPN/verify are identical
    to direct dials.
  - `util/tls.rs`: `SyncStream` (`AsyncStream + Sync`) is the boxed
    transport unit; `TlsConnect::connect_stream` is a new method with
    a fail-loud default — the only implementation today is
    `meow-proxy`'s `MeowTlsConnect`.
  - `client.rs`: `Client` gains `transport_dialer:
    Option<Arc<dyn TransportDialer>>` plus `set_transport_dialer`;
    `create_new_session` dials through it when present and merges
    back into `session_over_transport`, so chained sessions pool,
    reuse and reset exactly like direct ones. `connect_over`
    (`create_proxy_stream_on_tls`) is untouched and remains unpooled.
  Files: src/util/socket_protect.rs, src/util/tls.rs,
         src/util/mod.rs (exports), src/client/client.rs
  Caller contract (meow-proxy `anytls_adapter.rs`): a front-dial
  failure fails the session loudly — the dialer never silently
  falls back to a direct connection.

D6 — Superseded by D2 (dead `cert_analyzer.rs` pruned along with `notify`/`x509-parser`/`time`)
  Previously replaced `chrono` with workspace `time` (RUSTSEC-2026-0543)
  in `src/util/cert_analyzer.rs`. With `cert_analyzer.rs` and
  `cert_reloader.rs` removed under D2, none of `chrono`, `time`,
  `x509-parser`, or `notify` are linked by `meow-anytls`. Do not restore
  `chrono` on refresh.

D7 — DNS cache hits apply the requesting port (PR #1058)
  The cache key is the bare hostname while the stored `SocketAddr`s
  carry the populating lookup's port, so upstream returns a hit
  verbatim and a same-host request at a different destination port
  dials the first requester's port (cross-port contamination). On a
  hit `resolve_host_with_cache` now calls `set_port` on the copied
  round-robin pick before returning it — mutating rather than
  rebuilding through `SocketAddr::new`, because `IpAddr` cannot carry
  an IPv6 scope id and a rebuild would silently drop it. The stored
  entry keeps the populating port, so every hit re-applies its own
  requesting port; the copy-out, round-robin index and `advance` are
  upstream behavior, unchanged. The hit `trace!` moves out of
  `DnsCache::get` into the caller so the logged address shows the
  applied port. Regression coverage is in-file with
  `cached_address_uses_each_requests_port_and_preserves_scope`, which
  walks three requesting ports against one scope-carrying IPv6 entry.
  Files: src/util/dns_cache.rs

D8 — Unused custom DNS resolver pruned & workspace deps unified
  meow-rs routes host resolution through `meow-common` / `meow-dns`, so
  `set_custom_dns_servers` and its `trust-dns-resolver` (`0.23`) stack
  were dead weight pulling duplicate `hickory`/`lru`/`ipnet`/`socket2`
  lineages into `Cargo.lock`. Removed `set_custom_dns_servers`, replaced
  `once_cell::sync::Lazy` with `std::sync::LazyLock`, replaced standalone
  `md5` (`0.8`) with workspace `md-5`, and inherited `rcgen`, `socket2`,
  and shared dependencies from `[workspace.dependencies]`.
  Files: Cargo.toml, src/util/dns_cache.rs, src/util/tls.rs,
         src/padding/factory.rs, src/session/session.rs

D9 — Late SYNACK for locally closed client streams logs at DEBUG (issue #1226)
  Because client stream opens return before SYNACK (D4 / issue #535),
  a caller timeout or cancellation closes and evicts `stream_id` from
  `Session::streams` while the peer's `Command::SynAck` is still in
  flight. `Session::log_unmatched_synack` checks the sequential client
  stream-ID watermark (`1..self.stream_id.load(Ordering::Acquire)`) on
  both empty-payload and error-payload misses: previously allocated
  already-closed stream IDs log at `debug!`, while `stream_id == 0`
  and unallocated IDs `>= next_id` retain `warn!`.
  Files: src/session/session.rs
```

Invariants every refresh must keep:

- `Client::new` / `with_pool_config` stay source-compatible for
  call-sites that never inject (the field defaults to `None`).
- `transport_dialer = None` takes the original
  `connect_tcp_addr` → `connect` path bit-for-bit.
- A pooled session is never shared across transport classes: the
  field is fixed per client before its first dial.
