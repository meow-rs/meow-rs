# Spec: Cloudflare WARP MASQUE outbound

Status: Implemented (2026-12-03)
Owner: proxy/data-path lane
Tracks issue: [#1043](https://github.com/meow-rs/meow-rs/issues/1043)
User guide: [`docs/masque.md`](../masque.md)
Cargo feature: `masque` (`full`, not `minimal`)

## 1. Motivation and scope

Cloudflare WARP's current client protocol is a MASQUE-style
`cf-connect-ip` extended CONNECT over HTTP/3. Inner IP packets are
carried in QUIC DATAGRAMs (RFC 9297) rather than in a Noise tunnel. The
feature lets a mihomo-style MASQUE node act as a rule target for TCP
and, when enabled, UDP traffic.

In scope:

- client-side outbound only;
- Cloudflare WARP's QUIC/HTTP/3 `cf-connect-ip` shape;
- TCP termination in the shared embedded smoltcp stack;
- UDP termination in that stack behind the node's `udp` flag;
- static config and proxy-provider nodes;
- `dialer-proxy` chaining of the outer QUIC transport.

Out of scope: MASQUE server inbound, `network: h2`, `h3-l4proxy`,
per-node DNS upstreams, `remote-dns-resolve`, custom CONNECT URIs,
gVisor, BBR profiles, and certificate-verification overrides. Accepted
syntax for those surfaces is explicit unsupported-value configuration,
not silent degradation.

## 2. Configuration contract

A node is `type: masque` with `server`, `port`, WARP registration
`private-key`, server SPKI `public-key`, and at least one of `ip` or
`ipv6`. `private-key` is a P-256 DER SEC1 or unencrypted PKCS#8 key;
`public-key` is a DER P-256 SubjectPublicKeyInfo. Base64 may be standard
or URL-safe, padded or unpadded. Decode buffers are zeroized, including
partial output from malformed input.

`ip`/`ipv6` accept a unicast address or CIDR and are normalized to
host routes inside the tunnel. Unspecified, multicast, loopback, IPv4
broadcast, IPv6 link-local and v4-mapped addresses are invalid. `mtu`
defaults to 1280, accepts 576–9000, and must be at least 1280 whenever
IPv6 is configured.

`network` defaults to `quic`. `sni` defaults to
`consumer-masque.cloudflareclient.com` and is only TLS ClientHello SNI:
it is never the endpoint, CONNECT authority or certificate pin.
`handshake-timeout` is one whole-session budget in seconds (default 10,
range 1–60), covering endpoint resolution, front association, QUIC/TLS,
HTTP/3 and the initial capsule exchange. `congestion-controller` maps
`bbr`/`bbr_meta_v2` to quiche BBRv2, `cubic` to CUBIC and `new_reno` to
Reno.

A build without the `masque` feature must not silently reinterpret the
node: static config fails with a feature-named build-gap error, while a
provider node binds as an unavailable placeholder whose recorded type is
still `Masque` and whose dials name the missing feature.

## 3. Authentication and HTTP/3 wire contract

The node creates a local self-signed P-256 client certificate from
`private-key`, with `digitalSignature` and `clientAuth` and no
device-identifying subject. The server leaf is authenticated by exact
normalized SPKI pin comparison against `public-key`; a mismatch is a
deterministic authentication failure, not a retryable network failure.

The client offers both the final (`0x33`) and draft (`0x276`) HTTP/3
DATAGRAM settings and requires one non-contradictory peer token. The
extended CONNECT carries exactly:

- `:method CONNECT`
- `:scheme https`
- `:authority cloudflareaccess.com`
- `:path /`
- `:protocol cf-connect-ip`
- `capsule-protocol: ?1`

Exactly one ROUTE_ADVERTISEMENT capsule is sent per connection and it
advertises both address families. Capsule input is drained to stream
completion or a recoverable flow-control boundary before the stream can
be re-armed. Stream-credit exhaustion while sending CONNECT is a
recoverable in-deadline condition, not terminal session failure.

## 4. Session lifecycle, reset and redial policy

Each adapter owns at most one lazy session per config generation. A
session is published only after Ready. `reset_sessions` advances the
generation first, revokes Ready, removes the published handle, clears
the typed failure cache and path-MTU hints, and cancels both in-flight
preparation and the driver. Cancellation rides a generation watch/sender
close, not a mailbox slot that a full queue could withhold.

Preparation and establishment share one absolute deadline. Waiters that
join an in-flight single-flight round share that round's typed result;
they do not invent a second establishment clock. At most the first two
resolved endpoint candidates are tried. The first receives half of the
remaining budget when two candidates exist; only network-class failure
may advance to the second candidate.

A session lost after it became Ready is rebuilt lazily by the next dial
without backoff. Establishment-time network failure (timeout, path loss,
429, non-deterministic 5xx) is cached for at least one second. Pin
mismatch, 401/403/407 and deterministic incompatibility are terminal
until reset or config replacement. Typed failure reconstruction
preserves errno/`ErrorKind`/local-resource classification at relay-hop
depth so group health machinery does not dead-mark a healthy member for
local pressure.

## 5. Data plane and loss discipline

QUIC DATAGRAM is unreliable by design. The driver therefore preserves
the WireGuard pump's drain discipline: wire ingress outranks lossless
local work, long socket scans have a receive heartbeat, and lossless
heads stay in place across flow-control `Done` instead of being dropped
or reprocessed. Unknown-stream, malformed and oversize frames are
per-datagram drops with reason counters; they do not poison the whole
session.

Actor admissions are bounded local resources. A full mailbox is typed
local pressure rather than remote-member failure, and a full outbound
socket queue is retryable congestion with the packet head preserved.
quiche timers are serviced by absolute deadline even when continuously
ready mailbox/socket events would otherwise starve timer polling.

Idle keepalive is emission-based. Its interval is half the smaller of
the local 30-second idle advertisement and the peer's nonzero idle
timeout, capped at 30 seconds and floored at 250 milliseconds. The loop
compares the absolute last-wire-activity point on every pass and emits
`send_ack_eliciting` once that interval has elapsed.

## 6. Ready family and path-MTU freeze

At Ready the driver freezes the inner path shape. The DATAGRAM payload
budget is computed from quiche's confirmed active-path PMTU, not from
`recovery.max_datagram_size()` inflated by unacknowledged PMTUD probes.
The calculation uses quiche's short-header/DCID/packet-number/AEAD/
DATAGRAM-frame overhead and subtracts the exact varint framing for the
CONNECT quarter-stream and context id. The configured `mtu` is an upper
bound on the result.

IPv4 is viable only at an effective MTU of at least 576; IPv6 only at
at least 1280. With IPv6 configured, the advertisement state may wait
up to one second for PMTUD growth while still servicing ACKs, probes
and timers. A dual-stack node may become IPv4-only Ready; a session
with no viable configured family is deterministically incompatible. The
effective family bits are published with Ready and are the families used
by TCP DNS selection and UDP socket construction, even when narrower
than the configured families.

A chained transport's `mtu_hint` caps the outer QUIC datagram before
the same freeze calculation; a hint below the QUIC 1200 floor is a
construction-time precondition failure rather than a silent clamp back
up. `EMSGSIZE` is adjudicated against the path's confirmed PMTU: a
rejected probe-inflated size only answers the probe — the dropped
datagram is loss to PMTUD and the session continues at the confirmed
ceiling — while a rejection at or below the confirmed ceiling, or a
confirmed-budget collapse below the frozen inner payload, ends the
session as network-class loss. The resulting inner-payload ceiling is
remembered only for the same endpoint and transport shape (direct
versus chained) in the same config generation, harvested from failed
candidates exactly as from published sessions, using the most
conservative observed value. Reset clears that memory.

## 7. DNS and `dialer-proxy` namespaces

Endpoint bootstrap DNS and inner destination DNS are separate views.
The endpoint uses the proxy-server resolution path (`respect-rules` /
`#PROXY`) so bootstrap cannot depend on the WARP session itself. Inner
destination names use the live tunnel destination DNS cell, read at dial
time so later dials observe config reloads and resolver generation
swaps. A standalone adapter outside the config wiring falls back to the
system resolver; it must not reuse the endpoint hook for inner names.

With `dialer-proxy`, chaining follows the original WireGuard name-first
contract with MASQUE-specific identity rules. A domain endpoint with no
explicit endpoint-family constraint is first delegated to the front as
`UdpTarget::Name`: fronts that resolve through their own view can carry
private names the local bootstrap cannot, and the bound association
needs no second local lookup. The QUIC session pins the target's
unspecified placeholder tuple as its fixed path identity — inert,
because a name-bound association ignores the stamped write address —
while source filtering keeps the `Name` port-only semantics. A front
that refuses the name with `Unsupported` falls back to locally resolved
literal candidates retried through the same front; literal endpoints
and explicit endpoint-family constraints take the verifiable literal
path directly. `Addr` associations are source-filtered to the exact
canonical endpoint.

## 8. UDP relay error semantics

Inner UDP sockets enforce the frozen per-family payload ceiling
(`effective_mtu - 28` for IPv4, `- 48` for IPv6). A datagram over that
ceiling is a typed per-packet payload-budget refusal. UDP relay drops
only that datagram and keeps the NAT association. Generic
`InvalidInput`, even with the same errno-less `ErrorKind`, remains an
upstream/session failure and evicts the association. The typed marker
must survive relay-hop wrapping and must never be inferred by matching
error text.

## 9. Concurrency and ownership invariants

The adapter is a thin owner of resolution, session lifecycle and mailbox
admission. QUIC, HTTP/3, capsules, smoltcp sockets, timers and counters
live in the driver task. No driver lock is held across reentrant DNS or
front-proxy I/O. Dropping a session handle detaches rather than aborts;
generation revocation is what stops old wire emission.

Backpressure must preserve ordering and loss semantics:

- lossless inner traffic may wait at explicit bounded admission points;
- wire receive may drop only at explicit datagram-loss points;
- flow-control `Done` leaves the same packet at the head;
- local resource exhaustion is typed distinctly from remote failure.

## 10. Security and privacy invariants

Key material is zeroized on drop and redacted from adapter debug output.
The client certificate carries no stable device identity beyond the key
required by WARP authentication. `skip-cert-verify` and
`name-cert-verify` are invalid because the SPKI pin is the server
authentication. Endpoint source filtering must remain keyed to the
literal endpoint for chained operation.

## 11. Verification and documentation contract

Regression coverage must include production-path negative tests, not
only success-path mocks. The required evidence classes are:

1. config parsing/validation, including nested `ip-stack`, SNI, key
   shape/base64 scrubbing and feature-gap behavior;
2. lifecycle: generation reset releasing preparation waiters, old
   generation wire silence, typed shared results, backoff versus
   terminal failures, errno/local-resource preservation;
3. control flow: H3 DATAGRAM capability gates, CONNECT stream-credit
   recovery, capsule drain resumption, exactly-one route advertisement;
4. data plane: ingress priority, heartbeat, full queue/backpressure,
   timer starvation, absolute keepalive, flow-control head preservation;
5. Ready families: dual-stack narrowing, TCP DNS family selection and
   UDP bind family construction from effective rather than configured
   families;
6. MTU: confirmed-versus-probe-inflated budget, exact framing overhead,
   v4/v6 viability thresholds, IPv6 PMTUD window, EMSGSIZE, keyed
   shrink hints and reset invalidation;
7. resolver namespaces: endpoint hook isolation, live destination DNS
   cell hot-swap and chained literal-first association;
8. UDP relay: typed per-packet budget exemption and generic
   `InvalidInput` eviction;
9. feature matrix: default, no-default-features and all-features
   clippy/check plus the masque/wireguard test suites.

User-facing documentation must stay synchronized in `docs/masque.md`,
`website/guide/proxies.md`, `docs/migration-from-go-mihomo.md`,
`docs/config-validation.md`, `README.md` and
`docs/specs/cargo-feature-flags.md`.
