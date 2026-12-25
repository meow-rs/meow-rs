# TUIC v5 outbound

Last updated: 2026-12-23. Tracks the `tuic` Cargo feature (issue
[#1236](https://github.com/meow-rs/meow-rs/issues/1236)).
Audience: users routing traffic through a TUIC v5 (`uuid` + `password`)
server, and contributors touching the adapter.

TUIC v5 is a QUIC + TLS 1.3 proxy protocol. The outbound runs on the same
`quiche` + vendored BoringSSL stack as Hysteria2 and TrustTunnel-H3 — no
rustls, no second crypto library. The auth token is exported with RFC 5705
(`SSL_export_keying_material`) using the raw 16-byte UUID as label and the
password bytes as context.

The adapter lives behind the `tuic` Cargo feature: the `full` bundle
includes it; `minimal` builds leave it out (ADR-0007 binary-size caps). On
a build without the feature a `type: tuic` node fails to parse with a
build-gap error naming `tuic`.

## Configuration

The key set follows mihomo's `TuicOption`; supported keys default as in
mihomo (ignored tuning keys keep meow-side defaults).

```yaml
proxies:
  - name: tuic-example
    type: tuic
    server: tuic.example.com
    port: 443
    uuid: 3c7b0f6e-2f19-4e7a-9f3b-5a1c8d2e6b40
    password: your-password
    sni: tuic.example.com          # default: server
    disable-sni: false             # mihomo parity: true also skips cert verification
    skip-cert-verify: false
    alpn: [h3]                     # default: h3
    udp-relay-mode: native         # native | quic
    congestion-controller: bbr     # cubic | new_reno | bbr | bbr_meta_v1 | bbr_meta_v2
    heartbeat-interval: 10000      # milliseconds (mihomo default 10000)
    reduce-rtt: false              # 0-RTT session resumption / early-data auth
    udp-over-stream: false         # UoT v2 only; requires udp-over-stream-version: 2
    udp-over-stream-version: 2
```

### Supported semantics

- **Auth:** TUIC v5 only. A non-empty `token` (the v4 branch) is a hard
  error naming TUIC v4 — v4 nodes are never silently skipped or run as v5.
- **`heartbeat-interval`:** a positive integer number of milliseconds,
  default `10000`. String forms such as `"10s"` are rejected; share links
  carrying `heartbeat_interval` must use integer milliseconds. Values below
  100 ms or above 24 hours are clamped with a warning; the QUIC idle timeout
  is at least 3x the heartbeat so a long heartbeat cannot be preceded by an
  idle close.
- **`disable-sni`:** matches mihomo — disabling SNI also sets
  `InsecureSkipVerify` (the adapter logs a warning when `skip-cert-verify`
  was not already set). `disable_sni=1` share links have the same effect.
- **`congestion-controller`:** `cubic` (also the empty default), `new_reno`
  (alias `reno`), `bbr` → quiche BBRv2 (`Bbr2Gcongestion`); `bbr_meta_v2`
  maps to BBRv2, and `bbr_meta_v1` is approximated by BBRv2 with a warning.
- **`udp-relay-mode`:** `native` (default, QUIC DATAGRAM `Packet` frames
  with fragment reassembly; unreliable by protocol design, no
  retransmission) or `quic` (`Packet` frames on QUIC unidirectional streams;
  reliable). Unknown values are rejected. A server reply whose `Packet`
  source is a domain is degraded to `0.0.0.0:<port>` (the same fallback as
  `uot::read_uot_addr` and the Trojan adapter) instead of dropping the
  datagram.
- **`udp-over-stream`:** UoT v2 over a TUIC `Connect` stream to
  `sp.v2.udp-over-tcp.arpa:0`. mihomo defaults `udp-over-stream-version`
  to legacy v1, which this adapter does not implement: `udp-over-stream:
  true` requires an explicit `udp-over-stream-version: 2` and any other or
  missing version is a hard error instead of silently speaking a different
  wire version. When both `udp-over-stream` and `udp-relay-mode` are set,
  `udp-over-stream` wins (mihomo parity).
- **`ip`:** overrides the dialed server address while `server` still
  supplies the default TLS SNI (mihomo parity). Must be an IPv4 or IPv6
  literal.
- **`udp`:** accepted but ignored — mihomo hardcodes TUIC UDP capability,
  so `udp: false` has no effect and the adapter always advertises UDP.
- **`dialer-proxy`:** the QUIC endpoint rides the front hop's UDP
  association (`PacketConnSocket`), like Hysteria2 and WireGuard.
- **TLS / session:** default ALPN `h3`, 0-RTT (`reduce-rtt`) early data for
  stream commands (TCP and UoT) on reconnect; TUIC auth itself is sent once
  the handshake completes (BoringSSL's exporter is unavailable during early
  data), and QUIC uni-stream UDP `Packet`/`Dissociate` commands wait until
  auth is queued. Tuning defaults are meow-side while the ignored keys above
  stay unwired. Also automatic PMTU discovery (`disable-mtu-discovery` is
  not wired), a fixed 2-connection QUIC pool, and heartbeat datagrams every
  `heartbeat-interval` ms while at least one TCP stream or UDP session is
  active. Idle connections with no active streams, UDP sessions, or pending
  commands stop sending heartbeats and close gracefully
  (`CONNECTION_CLOSE(0, "idle")`) after 30 s while preserving cached 0-RTT
  session tickets for transparent reconnect on the next dial.

### Accepted but ignored in phase 1 (Class B)

These mihomo `TuicOption` keys parse without error and log a warning when
non-null; traffic still reaches the same destination with the same crypto,
only the tuning knob is not wired yet: `bbr-profile`, `request-timeout`,
`fast-open`, `max-open-streams`, `cwnd`, `max-udp-relay-packet-size`,
`recv-window-conn`, `recv-window`, `disable-mtu-discovery`,
`max-datagram-frame-size`. Unknown keys warn through the standard
unknown-key inventory (`TUIC_NODE_KEYS` in
`crates/meow-config/src/validation.rs`).

### Rejected security options (Class A)

Options that promise a TLS security property this backend cannot enforce are
hard errors rather than silent downgrades: `certificate` and `private-key`
(client certificates), `fingerprint` (certificate pin), `name-cert-verify`
(non-empty), and `ech-opts` unless `enable: false`.

## Divergences from upstream

Classified per [ADR-0002](adr/0002-upstream-divergence-policy.md):

| # | Case | Class | Rationale |
|---|------|:-----:|-----------|
| 1 | `udp-over-stream: true` with a missing or non-`2` `udp-over-stream-version` | A | mihomo defaults the version to legacy v1; only UoT v2 is implemented, so a missing/other version hard-errors instead of silently running a different wire version. |
| 2 | Unknown `udp-relay-mode` value | A | mihomo treats any non-`quic` value as `native`; rejecting unknown strings catches typos rather than silently downgrading stream UDP to datagram UDP. |
| 3 | Unknown `congestion-controller` value | A | mihomo leaves the default on an unknown string; rejecting the value catches typos instead of silently running CUBIC. |
| 4 | `ech-opts` enabled | A | mihomo applies ECH; meow-rs has no ECH on this path, and ignoring it would silently leak SNI — hard error. |
| 5 | `fingerprint`, `name-cert-verify`, `certificate`, `private-key` | A | mihomo enforces the requested pin / cert-name check / client certificate; silently skipping them would weaken TLS — hard error. |
| 6 | `bbr_meta_v1` congestion controller | B | quiche has no BBRv1; approximated by BBRv2 (`Bbr2Gcongestion`) with a warning. |
| 7 | Tuning keys listed under "Accepted but ignored in phase 1" | B | Same destination and crypto; warn-once, knob not wired yet. |

### Share links

`tuic://uuid:password@host:port?...` links are parsed by the subscription
and proxy-provider payload reader. Recognized query keys: `sni`, `alpn`,
`insecure` / `allowinsecure` / `allow_insecure`, `disable_sni`,
`congestion_control`, `udp_relay_mode`, `reduce_rtt`, `heartbeat_interval`
(integer milliseconds), `ip` (dial-address override), `udp_over_stream` +
`udp_over_stream_version=2`.
Links requesting unenforceable TLS properties are rejected rather than
silently dropped: certificate pins (`fingerprint`, `pinSHA256`, `pin_sha256`,
`pcs`, `hpkp`), `certificate` / `private-key`, `name-cert-verify`, and
`ech-opts`.

## Layout

- `crates/meow-proxy/src/tuic/` — `proto.rs` (address/command/Packet
  framing), `tls.rs` (quiche/BoringSSL config and TLS-exporter auth),
  `driver.rs` (single-task QUIC event loop, auth stream, TCP bidi streams,
  DATAGRAM UDP fragmentation/reassembly, heartbeat, Dissociate), `client.rs`
  (lazy connection pool, TCP/UDP sessions, `dialer-proxy` association),
  `tcp.rs` (`DuplexStream`), `config.rs`, `error.rs`.
- `crates/meow-proxy/src/tuic_adapter.rs` — `ProxyAdapter` implementation,
  `udp-over-stream` bridge, `TuicOptions`.
- `crates/meow-config/src/proxy_parser/tuic.rs` — YAML node parser.
- `crates/meow-config/src/provider_payload.rs` — `tuic://` share links.

## Testing

- `cargo test -p meow-proxy --no-default-features --features tuic --lib`
  (framing, UUID, option mapping unit tests).
- `cargo test -p meow-proxy --no-default-features --features tuic --test
  tuic_zero_rtt_rejection` (self-contained minimal quiche server proving
  0-RTT packets are sent, a rejected offer falls back to 1-RTT, and quic-mode
  UDP never preempts the Authenticate uni stream).
- `cargo test -p meow-config --features tuic --test tuic_config_test` and
  `--no-default-features` (parser contracts and feature-off build-gap).
- `cargo test -p meow-app --features tuic --test tuic_singbox_integration`
  (optional real sing-box TUIC inbound via `SINGBOX_BIN`, fail-not-skip).
- `cargo tree -p meow-app --no-default-features --features minimal` must
  not list `quiche` (TUIC/Hysteria2/TrustTunnel/MASQUE all pull it).
