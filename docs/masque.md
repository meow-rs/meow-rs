# Cloudflare WARP MASQUE outbound

Last updated: 2026-12-03. Tracks the `masque` Cargo feature (issue
[#1043](https://github.com/meow-rs/meow-rs/issues/1043)).
Audience: users routing traffic through Cloudflare WARP's MASQUE
(`cf-connect-ip`) endpoint.

The `masque` proxy type is a MASQUE client in the shape Cloudflare WARP
speaks it: QUIC+HTTP/3 to `cloudflareaccess.com` with a `cf-connect-ip`
extended CONNECT, inner IP packets carried as QUIC DATAGRAM payloads
(RFC 9297), terminated in the same embedded smoltcp TCP/IP stack the
WireGuard outbound uses. The config surface follows mihomo's MASQUE
node; the authentication surface is WARP's registration pair — a P-256
client key and the server leaf public-key pin — not a Noise keypair.
That P-256 key signs the client certificate. The QUIC session key is
BoringSSL's default hybrid group (`X25519MLKEM768`); the hysteria2,
MASQUE, TrustTunnel HTTP/3 and DNS-over-QUIC configs do not call
`set_curves_list`. WARP WireGuard cannot set a pre-shared key, so
masque is the WARP path whose recorded session key does not rest only
on X25519.

The adapter lives behind the `masque` Cargo feature: the `full` bundle
includes it; `minimal` builds leave it out (ADR-0007 binary-size caps).
On a build without the feature a `type: masque` node fails to parse with
a build-gap error naming the feature, and a named node degrades to an
`Unavailable` placeholder whose recorded type stays `Masque` (#1047).

## How it works

Each `masque` node owns one lazy session per generation, built on the
first dial and torn down by `reset_sessions`:

- **The QUIC/H3 layer** is quiche over BoringSSL, with mutual TLS: the
  node's `private-key` signs a local self-signed client certificate
  (`digitalSignature`, `clientAuth`, no device-identifying subject), and
  the server leaf is pinned byte-for-byte against `public-key`'s
  normalized SPKI — a pin mismatch is a deterministic rejection, never
  retried within a config generation. The client offers both the final
  (`0x33`) and draft (`0x276`) H3 DATAGRAM settings and requires one
  back; the CONNECT carries exactly `:method CONNECT`, `:scheme https`,
  `:authority cloudflareaccess.com`, `:path /`,
  `:protocol cf-connect-ip`, `capsule-protocol: ?1`. Exactly one
  both-families ROUTE_ADVERTISEMENT capsule is sent per connection.
- **The DATAGRAM path** is unreliable by design (RFC 9297: no
  retransmission), so the driver keeps the WireGuard pump's drain
  discipline — wire ingress outranks everything lossless, with a
  heartbeat inside long socket scans — because a wire datagram lost to
  a stuffed kernel buffer is an inner-TCP hole no layer above will
  repair. DATAGRAMs are scratch-encoded with no per-packet allocation;
  unknown-stream, malformed or oversize frames drop individually with
  reason counters.
- **The TCP/IP stack** is the shared `meow-wgstack` outbound socket
  table: TCP dials and UDP flows are smoltcp sockets configured with
  the node's `ip`/`ipv6` tunnel addresses, inside the configured inner
  `mtu`.

Reconnect policy (spec §4): a session lost after establishment is
rebuilt lazily by the next dial with no backoff. Network-class
establishment failures back off for at least one second, shared across
concurrent dials of the same generation. Pin mismatches, auth-class
rejections and capability incompatibilities are terminal until
`reset_sessions` or config replacement — a single dial never fans out
across endpoint addresses for them.

## Configuration reference

A `proxies:` entry with `type: masque` takes these fields:

| YAML key | Type | Default | Validation | Notes |
|----------|------|---------|------------|-------|
| `name` | `String` | — | non-empty | standard |
| `type` | literal `"masque"` | — | exact match | |
| `server` | `String` | — | hostname or IP literal; no URL/port/zone/control chars | WARP endpoint host |
| `port` | `u16` | — | 1–65535 | endpoint UDP port |
| `private-key` | base64 | — | DER SEC1 or unencrypted PKCS#8, P-256 only | WARP registration client key; standard or URL-safe base64, padded or not |
| `public-key` | base64 | — | DER P-256 SubjectPublicKeyInfo | server leaf pin |
| `ip` | `String` | — | IPv4 unicast address or CIDR | tunnel v4 address; host bits are kept, `/32` inside |
| `ipv6` | `String` | — | IPv6 unicast address or CIDR; no v4-mapped | tunnel v6 address, `/128` inside |
| `mtu` | `int` | `1280` | 576–9000; ≥1280 when `ipv6` set | inner full-packet MTU |
| `udp` | `bool` | `false` | | user UDP over the tunnel |
| `network` | `String` | `quic` | `h2`/`h3-l4proxy` are known but unimplemented; others invalid | |
| `sni` | `String` | `consumer-masque.cloudflareclient.com` | valid DNS hostname | TLS ClientHello SNI only — never endpoint, authority or pin |
| `ip-stack` | `map` | — | `mode`: `auto`/`mips`/empty use smoltcp; `gvisor` unimplemented | `congestion-controller` inside is ignored with a diagnostic |
| `congestion-controller` | `String` | quiche default | `bbr`/`bbr_meta_v2` → BBRv2, `cubic` → CUBIC, `new_reno` → Reno | |
| `bbr-profile` | `String` | empty | non-empty is unimplemented | quiche BBRv2 has no profile semantics |
| `handshake-timeout` | `int` (seconds) | `10` | 1–60 | total session budget: resolution, association, QUIC/TLS, H3, initial capsule |
| `dialer-proxy` | `String` | — | node or group name | the endpoint's QUIC/UDP transport rides the front hop's UDP association |
| `remote-dns-resolve` | `bool` | `false` | `true` is unimplemented | |
| `dns` | `String`/`list` | — | non-empty is unimplemented | |
| `uri` | `String` | — | empty or `https://cloudflareaccess.com` (optional trailing `/`) | custom URIs unimplemented |
| `skip-cert-verify` | `bool` | `false` | must stay `false` | the pin is the authentication |
| `name-cert-verify` | `String` | — | must stay empty | |
| `cwnd` | `int` | `0` | must stay `0` | |

`ip` and `ipv6` need at least one valid entry. Unspecified, multicast,
loopback, IPv4 broadcast, IPv6 link-local and v4-mapped addresses are
rejected. A dial target of a family with no configured tunnel address
fails as a capability error, per request — it never falls back to
DIRECT.

Endpoint bootstrap resolution and inner destination resolution are
separate namespaces. The endpoint follows the standard
`respect-rules` / `#PROXY` proxy-server mechanisms, so its DNS upstream
must not depend on the WARP session being up first. With `dialer-proxy`,
the endpoint is resolved before the front association and the front is
asked for literal UDP targets; the session keeps one canonical endpoint
and strict source filtering instead of delegating a port-only name
binding. Inner destination names use the tunnel's live destination DNS
cell, read at dial time, so config reloads and DNS generation swaps are
observed by later dials. A standalone adapter outside the config wiring
falls back to the system resolver rather than reusing the endpoint hook.

The session freezes its inner path shape at Ready. quiche's confirmed
path MTU — not a probe-inflated writable length — bounds the DATAGRAM
payload; after exact stream/frame overhead, the result is clamped by
`mtu`. IPv4 is viable at an effective MTU of at least 576 and IPv6 at
at least 1280. With IPv6 configured the driver gives quiche's PMTUD up
to one second inside the advertisement window to grow past the IPv6
floor. A dual-stack node whose path only supports IPv4 degrades to
IPv4 Ready; if no configured family is viable the session is a
deterministic incompatibility. Once published, the effective family set
and MTU are the dial view until that session ends. An `EMSGSIZE` or a
later path-budget collapse is network-class session loss; the observed
inner ceiling is remembered for the same endpoint and transport shape
(direct versus chained) within the config generation, and
`reset_sessions` clears it.

Keepalive is emission-based rather than a fixed tick: the effective
interval is half the smaller of the local 30 s advertisement and the
peer's nonzero idle timeout, capped at 30 s and floored at 250 ms.
The driver compares an absolute last-wire-activity point each pass, so
continuous event readiness cannot starve it.

## Known limitations (first version)

- `network: h2` and `h3-l4proxy`, `remote-dns-resolve`, per-node `dns`,
  custom `uri` and `bbr-profile` parse as explicit unimplemented errors
  rather than silent degradation.
- QUIC DATAGRAM is unreliable and inner packets are not fragmented by
  the adapter. Oversize inner TCP/UDP packets drop individually with
  reason counters; an oversize UDP payload is a typed per-packet refusal
  that does not condemn the otherwise healthy relay association.
