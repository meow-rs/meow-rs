# Spec: VLESS outbound

Status: Approved (architect 2026-04-18, amendments applied)
Owner: pm
Tracks roadmap item: **M1.B-2**
Depends on: **M1.A-1** (tls layer), **M1.A-2** (ws layer).
See also: [`docs/specs/proxy-vmess.md`](proxy-vmess.md) — DROPPED;
preserved as design record only. VLESS defines its own `build_chain`
inline and does not depend on the VMess spec.
Related gap-analysis row: VLESS outbound (§1, **Gap**).

## Motivation

VLESS is the successor to VMess in the xray/v2fly ecosystem. It drops
VMess's built-in body encryption in favour of relying entirely on the
outer transport (almost always TLS) for confidentiality. In exchange
it gains a simpler wire format (~50 LOC to implement vs ~800 for
VMess) and the XTLS-Vision flow, which splices the inner TLS session
directly and makes the proxy traffic indistinguishable from a raw TLS
connection to DPI.

VLESS accounts for a growing share of real Clash Meta subscriptions —
particularly nodes that pair VLESS with TLS or WS+TLS for daily use,
and VLESS+Reality for censorship-resistant deployments. The latter is
explicitly deferred to its own spec; the former two cases are the M1
target.

Upstream Go mihomo implements VLESS in `adapter/outbound/vless.go`
(config + dial) and `transport/vless/` (header encoding).

## Scope

In scope:

1. New file `crates/meow-proxy/src/vless.rs` implementing
   `VlessAdapter: ProxyAdapter`.
2. Plain VLESS — UUID auth header, raw stream passthrough, no body
   cipher. Requires outer TLS to be safe; we do **not** gate on
   `tls: true` but we warn loudly if both `tls: false` and no
   outer transport enforce encryption.
3. `flow: xtls-rprx-vision` — XTLS-Vision TLS-splice mode. Bundled
   in M1.B-2 (architect 2026-04-18). See §XTLS-Vision.
4. TCP outbound. The adapter uses the `meow-transport` chain for stream
   transports and opens a UDP association for [XHTTP over HTTP/3](#xhttp-over-http3).
5. UDP-over-TCP: bare VLESS `cmd: 0x02` for non-vision flows
   (`vless/conn.rs`); a per-association Mux.Cool CommandMux session for
   `flow: xtls-rprx-vision` (see §Vision UDP).
6. YAML config parser for `proxies: [{ type: vless }]` matching
   upstream's field set.
7. Integration with `ProxyHealth` (api-delay-endpoints spec) and
   connection stats.

Out of scope:

- **Reality transport** — deferred to its own spec post-M1. VLESS
  headers are identical for Reality; what changes is the TLS layer
  (uTLS fingerprint + `publicKey`/`shortId` handshake parameters).
  This spec says nothing about `reality-opts`.
- **XTLS-RPRX-Direct / XTLS-RPRX-Splice** — deprecated upstream
  (superseded by Vision). Hard-reject `flow: xtls-rprx-direct` and
  `flow: xtls-rprx-splice` at parse time with a "use xtls-rprx-vision"
  message.
- **VLESS inbound** — not shipping a VLESS server; subscription
  clients only.
- **mux** (`mux: { enabled: true }`) — implemented as sing-mux compatible
  multiplexing (default h2mux, matching mihomo; smux and yamux also
  supported; unknown protocols are rejected with warn+skip) for
  sing-box / mihomo servers, plus Xray Mux.Cool (`protocol: muxcool`,
  VLESS/VMess-only) for Xray servers. See `docs/specs/proxy-mux.md`.
- **VLESS Encryption handshake details.** The optional record layer is
  implemented in [`vless/encryption`](../../crates/meow-proxy/src/vless/encryption/mod.rs).
  Its interaction with Vision is described under [Vision implementation note](#vision-implementation-note).

## Non-goals

- Implementing a body cipher. VLESS is explicitly cipher-free; the
  outer transport provides confidentiality. This spec does not add
  one.
- Reproducing upstream's `VLESS` → `VMess` config-alias path. Some
  old clients send VLESS YAML but the server expects VMess; that's a
  server config problem, not ours.
- Validating that `tls: true` is set. We warn, not hard-error
  (see §Divergences — this is Class B: user gets a working connection
  to the server, just unauthenticated and unencrypted).

## User-facing config

YAML schema (matches upstream; divergences noted inline):

```yaml
proxies:
  - name: vless-example
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    network: ws              # tcp | ws | grpc | h2 | httpupgrade | xhttp
    tls: true
    flow: ""                 # "" (none) | xtls-rprx-vision
    udp: true                # enable UDP-over-TCP relay
    servername: example.com  # TLS SNI; defaults to `server`
    skip-cert-verify: false
    fingerprint: ""          # reserved; see transport-layer spec
    client-fingerprint: chrome  # accepted and warned; no uTLS yet
    alpn: [h2, http/1.1]
    ws-opts:
      path: /vless
      headers:
        Host: example.com
      max-early-data: 2048
      early-data-header-name: Sec-WebSocket-Protocol
    grpc-opts:
      grpc-service-name: vless
    h2-opts:
      host: [example.com]
      path: /
    # xhttp-opts:           # network: xhttp
    #   path: /x
    #   host: example.com
    #   mode: auto          # auto | stream-one | stream-up | packet-up
    #   headers: {}
    #   x-padding-bytes: 100-1000
    #   sc-max-each-post-bytes: 1000000
    #   sc-min-posts-interval-ms: 30
    #   no-grpc-header: false
    # reality-opts: — deferred; parser rejects these fields with a
    #   "Reality transport is not yet implemented; tracked as post-M1"
    #   hard error if present, so config files don't silently ignore them.
```

Field reference:

| Field | Type | Required | Default | Meaning |
|-------|------|:-------:|---------|---------|
| `uuid` | string | yes | — | RFC 4122 UUID. Used verbatim as the 16-byte VLESS auth ID. Hex or dashed form both accepted. |
| `flow` | string | no | `""` | XTLS flow. `""` = plain VLESS. `"xtls-rprx-vision"` = Vision splice mode (see §XTLS-Vision). Any other value is a hard parse error. |
| `encryption` | string | no | `"none"` | `""` or `"none"` disables VLESS Encryption. The `vless-encryption` feature accepts [`mlkem768x25519plus` settings](../../crates/meow-proxy/src/vless/encryption/factory.rs). |
| `udp` | bool | no | `false` | Enable UDP-over-TCP relay. |
| `network` | enum | no | `tcp` | Outer transport — `tcp` · `ws` · `grpc` · `h2` · `httpupgrade` · `xhttp`. XHTTP supports `stream-one`, `stream-up`, `packet-up`, and `auto` over HTTP/2 or [HTTP/3](#xhttp-over-http3). Omitted ALPN or `[h2]` selects HTTP/2. VLESS share links with `type=xhttp` / `type=splithttp` decode `extra` JSON into `xhttp-opts` (with top-level `path`, `host`, and `mode` query keys overriding `extra`); see `xhttp-opts`. |
| `tls` | bool | no | `false` | Wrap in TLS. Without TLS or a TLS-enforcing transport, traffic is unauthenticated plaintext; we warn once at load. |
| `flow: xtls-rprx-vision` | — | — | — | Requires `network: tcp` and `tls: true` (plain TLS or REALITY); any other network or no TLS is a hard error. With VLESS `encryption` the rule is `tls: true` or `network: grpc`/`h2`. See §Vision gating rules. |

**Divergences from upstream** (classified per
[ADR-0002](../adr/0002-upstream-divergence-policy.md)):

| # | Case | Class | Rationale |
|---|------|:-----:|-----------|
| 1 | `tls: false` with plain VLESS — upstream silently passes through | B | User traffic is plaintext; we warn-once. Same destination, same (absent) crypto — no silent routing change. |
| 2 | `flow: xtls-rprx-direct` / `xtls-rprx-splice` — upstream accepts as deprecated aliases | A | Upstream's own docs say these are insecure; accepting them silently downgrades security. Hard-error and point to `xtls-rprx-vision`. |
| 3 | `reality-opts` present — upstream routes to Reality transport | A | Reality is not implemented; silently ignoring would connect over plain TLS to a Reality-expecting server with no diagnostic. Hard-error with roadmap pointer. |
| 4 | Unknown `flow` value — upstream ignores | A | An unknown flow might skip expected security processing. Hard-error. |
| 5 | Unsupported `encryption` formats | — | Both reject unknown formats. See the Vision implementation note for the existing `random` mode limitation. |
| 6 | `mux: { enabled: true }` — upstream runs Mux.Cool | B | Not implemented; warn-once and ignore. User gets same destination, just no muxing. |
| 7 | `flow: xtls-rprx-vision` + `udp: true` — upstream clients route vision UDP over a CommandMux session, not a bare `Cmd::Udp` request | B | Matched (see §Vision UDP below): with `mux` compiled in `dial_udp` opens a per-association Mux.Cool session — `cmd=0x03` + the `xtls-rprx-vision` addon + a `network=0x02` substream — the only shape strict servers (sing-box ≥1.12, `request.Flow == account.Flow` on every command) accept. A domain UDP target cannot ride Mux.Cool and falls back to the bare request with one warn per adapter; without `mux` the capability is off (`support_udp() == false`). |
| 8 | XHTTP over HTTP/1.1 only | A | Reject an HTTP/1.1-only list because the client cannot encode that wire format. |
| 9 | Recognized unimplemented XHTTP wire options (`download-settings`, non-path session/seq placement, non-body uplink-data, non-POST uplink method, `x-padding-obfs-mode`, remaining padding method/key/header/placement overrides, non-empty session/seq/uplink-data keys including `sessionIDKey`, `h2-params`, non-zero `uplink-chunk-size`, YAML/nested `extra`, non-default session-id shape) in YAML `xhttp-opts` or share-link `extra` JSON — upstream accepts them | A | Ignoring them would silently send a different wire layout or route downlinks to the wrong endpoint; hard parse error names the option. |
| 10 | XHTTP mixed HTTP/3 or unknown ALPN tokens | A | Accept `h3` only as a single, lowercase token. Reject mixed or unknown values to avoid using a different transport from the one requested. |
| 11 | XHTTP mixed `alpn: [h2, http/1.1]` — upstream selects per negotiated protocol | B | Narrow to `["h2"]` with a warning until the HTTP/1.1 follow-up lands, so common exported configs still load on H2-capable servers. |
| 12 | XHTTP `reuse-settings` (XMUX) / `max-receive-buffer-per-stream` — upstream accepts | B | Warn and use the connection and flow-control defaults for the selected transport. |
| 13 | XHTTP `x-padding-bytes` range ending at 0 (`0`, `0-0`, `[0,0]`, `{from:0,to:0}`) — Xray normalizes to `100-1000`, mihomo leaves it literal | B | Follow Xray's normalization so common exported configs send valid padding instead of an empty `x_padding`; empty/whitespace range strings fall back to defaults like mihomo. |
| 14 | XHTTP over HTTP/3 with `fingerprint`, `name-cert-verify`, `certificate` or `private-key` | A | Reject these settings until the QUIC path can honor pinning, an alternate verification name and client certificates. |
| 15 | XHTTP over HTTP/3 with `client-fingerprint` | B | Warn that QUIC uses the native ClientHello. Like mihomo's standard TLS configuration for QUIC, it does not apply the TCP uTLS profile. |

### XHTTP over HTTP/3

The `xhttp-h3` feature is included in `full`. With `network: xhttp`,
`tls: true` and exactly `alpn: [h3]`, the client opens QUIC to the server
over UDP. It uses `servername` for TLS and `xhttp-opts.host` for HTTP
authority. The existing XHTTP mode and option rules still apply. With
HTTP/3, `auto` resolves to `packet-up`. REALITY is unsupported.

The client verifies the certificate by default. If `ech-opts.enable` is
set, a missing or unusable ECHConfigList prevents the dial. The handshake
must confirm ECH before the client sends HTTP requests. No retry switches
to plain SNI or to HTTP/2.

When a server rejects stale ECH keys and authenticates its public name,
the client can use its replacement list for one fresh QUIC connection
to the same address within the original deadline
([RFC 9849 §6.1.6](https://www.rfc-editor.org/rfc/rfc9849.html#section-6.1.6)).
Only a successful ECH handshake with a verified inner name updates the
in-memory list for that node and address. Resetting sessions discards
the update. Disabling certificate checks or using a relay that hides
the peer address disables this retry.

Direct user streams can share a QUIC connection. Split modes need room
for both a GET and a POST. Probes and `dialer-proxy` connections use a
dedicated association. A TCP relay stream cannot carry the UDP dial,
so `connect_over` returns an error. Resetting sessions retires the
connection for future dials. Active migration across network interfaces
is outside the scope of this transport.

## Wire format

The WebSocket layer uses HTTP/1.1 Upgrade. VLESS and VMess advertise only
`http/1.1` for `network: ws`, matching mihomo. The shared Trojan WS path
also enforces this constraint. Mihomo can honor an explicit ALPN list on
that path. Meow warns and overrides it (ADR-0002 Class B) because the WS
layer does not implement extended CONNECT over HTTP/2. Other transports
keep their own ALPN rules.

VLESS is substantially simpler than VMess. There are no derived keys,
no AEAD over the header, and no body framing beyond the raw byte
stream.

### Request header

```
version(1)         = 0x00
uuid(16)           = 16-byte user ID (binary, not hex string)
addon_length(1)    = byte length of the addon blob that follows
addon(addon_length)= protobuf-encoded addons (see below)
command(1)         = 0x01 TCP | 0x02 UDP | 0x03 CommandMux
port(2)            = destination port, big-endian (absent for 0x03)
addr_type(1)       = 0x01 IPv4 | 0x02 domain | 0x03 IPv6
address            = variable (same encoding as VMess — see below)
```

After the header the client writes payload bytes directly. No length
prefix, no AEAD record framing. The outer transport (TLS, WS, etc.)
provides framing.

### Addon encoding

Addons are a standard protobuf-encoded message with exactly one
defined field for outbound:

```protobuf
message Addons {
  string Flow = 1;  // field tag 0x0A; wire type 2 (length-delimited)
}
```

Two cases at encode time:

| `flow` config value | addon_length | addon bytes |
|---------------------|:------------:|-------------|
| `""` (plain)        | 0 | (none) |
| `"xtls-rprx-vision"` | 18 | `0x0A 0x10` + 16 UTF-8 bytes of `"xtls-rprx-vision"` |

`0x0A` = protobuf field 1, wire type 2. `0x10` = varint 16 (string
length). Engineer: do not depend on `prost` for this — it is two
hardcoded bytes and a string copy. Adding `prost` for 18 bytes is
worse than writing it inline.

### Response header

Server replies with:

```
version(1)         = 0x00 (echoes client version)
addon_length(1)    = usually 0 in practice
addon(addon_length)= (ignored by client — future extension)
```

Then payload bytes from the target follow directly. Client must read
and discard the version + addon bytes before passing data upstream.
A `version != 0x00` mismatch is logged at `warn!` and the connection
is torn down — it almost certainly means the server sent a VMess
response or the TLS layer is missing.

### Address encoding

Inline ~80 LOC in `vless/header.rs`. When a second consumer appears
(e.g. VMess), promote to `meow-proxy/src/common/addr.rs` — not
`meow-common`, which is for core traits, not protocol encoding
details. Do not create the shared module pre-emptively.

| addr_type | Layout |
|-----------|--------|
| `0x01` IPv4 | 4 bytes, network order |
| `0x02` domain | `len(1 byte)` followed by `len` UTF-8 bytes; max 255 bytes enforced at build time |
| `0x03` IPv6 | 16 bytes, network order |

Port comes **before** addr_type (same layout as VMess), and the same
gotcha applies — easy to put them in the wrong order because the
spec's human-readable table lists address first.

Upstream reference: `transport/vless/encoding.go::EncodeRequestHeader`
(same file name pattern as VMess — good cross-reference anchor).

## XTLS-Vision

XTLS-Vision (`flow: xtls-rprx-vision`) is a TLS-splice optimization.
When the proxied application is itself doing TLS (e.g. HTTPS), Vision
allows that inner TLS layer to pass through the proxy *without* an
additional TLS wrapping/unwrapping cycle at the proxy hop. The server
sees the client's raw TLS ClientHello, responds with its real
certificate, and both sides complete TLS end-to-end. A DPI observer
sees a TLS connection to the server's IP — not a VLESS proxy.

This is only meaningful when `tls: true` on the outer VLESS transport
**and** the application layer is also TLS. For plain HTTP over VLESS,
Vision mode has no effect (there is nothing to splice) and falls back
silently to the normal pass-through path.

### Vision mode algorithm

```
1. Establish outer TLS (via meow-transport tls layer) + VLESS header.
2. Receive the first chunk of application data the caller wants to send.
3. Read the first 5 bytes (the TLS record header) from the application:
   - byte[0] == 0x16 (TLS handshake record type)
     AND byte[1] == 0x03 (legacy TLS version major)
     → Vision mode: inner TLS detected.
   - Anything else → pass-through mode: send all 5 bytes + remainder normally, no splicing.
   One `read_exact(5)` is sufficient; do not peek-then-re-read.
4. **Vision path** — inner TLS detected:
   a. The ClientHello body length is `uint16_BE(bytes[3..5])`. Issue a
      second `read_exact(body_length)` to buffer the full ClientHello.
      Total record = 5-byte header + body_length bytes.
      Wait for all bytes before sending anything.
   b. Write a VLESS "padding header" before the ClientHello that signals
      Vision mode to the server (see §Padding header).
   c. Send the raw ClientHello bytes through the VLESS (outer-TLS)
      connection. The server will forward them to the target.
   d. From this point forward, both sides splice raw bytes — the outer
      VLESS/TLS framing is still present, but the inner TLS records
      travel without additional processing.
5. **Pass-through path** — no inner TLS:
   Behave identically to plain VLESS (no padding, no peeking).
```

### Vision padding header

Before the ClientHello in Vision mode, the client writes a 5-byte
record that tells the xray/v2ray server to enter Vision splice mode:

```
0x17         (application_data record type — disguise as TLS AppData)
0x03 0x03    (TLS 1.2 version bytes — always these values)
len_be(2)    (2-byte big-endian length of the padding payload below)
padding_payload:
  0x00       (Vision marker byte; server recognises this)
  random(N)  where N matches upstream's range from
             `transport/vless/vision/vision.go::sendPaddingMessage`.
             Engineer: verify and pin the exact range in a named
             constant at the top of `vision.rs` (e.g.
             `const PADDING_RANGE: RangeInclusive<usize> = 0..=900;`
             or whatever the upstream value is). Do not guess.
```

Upstream reference: `transport/vless/vision/vision.go::sendPaddingMessage`.
**Byte-exact** match is required — xray servers check the marker byte.
Add a unit test against the reference byte sequence (see §Test plan).

### Vision implementation note

Vision is a new `VisionConn` wrapper around `VlessConn`. It implements
`AsyncRead + AsyncWrite` and handles the peeking / padding-header
send / splice logic transparently. The `VlessAdapter::dial_tcp` method
returns a `VisionConn` when `flow == Some(XtlsRprxVision)`, or a
plain `VlessConn` otherwise. This keeps the adapter's transport chain
and the vision-splice logic orthogonal.

Vision DIRECT changes the framing of each direction independently. It
keeps the existing connection and has no effect on routing rules. A
TLS or REALITY stream delegates to the transport passthrough functions,
which drain any buffered plaintext before returning data from the socket.

With VLESS Encryption in `native` or `xorpub` mode, DIRECT switches to
the stream immediately below the VLESS Encryption record layer, as in
[mihomo](https://github.com/MetaCubeX/mihomo/blob/Meta/transport/vless/vision/vision.go#L73-L79)
and [Xray](https://github.com/XTLS/Xray-core/blob/main/proxy/proxy.go#L669-L708).
For example, XHTTP over TLS retains both XHTTP framing and the outer TLS
session. The reader delivers any remaining authenticated data from the
last record first. The writer flushes its final padded record before
switching.

The uplink sends END if the stream cannot switch. If the peer sends
DIRECT on such a stream, reads return `Unsupported`. This remains the
behaviour for `random` mode because its stateful header mask must stay
active across the switch.

### Vision gating rules

- Without VLESS Encryption, `flow: xtls-rprx-vision` requires
  `network: tcp` (the default) with
  `tls: true` — plain TLS or REALITY.  Any other network (`ws`, `grpc`,
  `h2`, `httpupgrade`, `xhttp`) is a **hard error at config load**
  ("only works over `network: tcp`"), and so is `tls: false` ("requires
  `tls: true` (or REALITY)").  After the inner handshake with a TLS 1.3
  target, Vision's DIRECT command moves both directions onto the socket
  under the outer TLS; a framed transport has no such socket, Xray's
  inbound rejects it ("XTLS only supports TLS and REALITY directly") and
  mihomo fails every dial (issue #495 item 5).  Class A per ADR-0002.
- With VLESS Encryption, Vision requires `tls: true` or a transport
  that enforces TLS (`grpc` or `h2`).
- Vision does **not** require the application to be doing TLS — it
  falls through to pass-through if the first 5 bytes are not a TLS
  record header. No error at runtime, just a `trace!` log.
- `flow: xtls-rprx-vision` + `udp: true` — Vision is TCP-only, but
  upstream clients do **not** send a bare `Cmd::Udp` request for a
  flow user: the UDP association rides a Mux.Cool session (see
  §Vision UDP). **Warn-once at config load** (Class B per ADR-0002,
  divergence row #7); the strict-server detail lives in §Vision UDP.

### Vision UDP

sing-box ≥1.12 (its vendored sing-vmess `vless.Service`) checks
`request.Flow == account.Flow` on **every** command. A bare `Cmd::Udp`
request from a vision user carries an empty addon and is rejected as a
flow mismatch; a `Cmd::Udp` request *with* the addon is rejected by
xray, mihomo and sing-box alike. Upstream clients therefore never emit
one — vision UDP goes over a CommandMux session:

- `dial_udp` (with the `mux` feature compiled in) first honours a
  configured `mux:` pool as before. With no pool configured it builds
  a **per-association `MuxClient`** — `self.mux` is never reused for
  this, so UDP is not serialized behind TCP streams — with
  `protocol: MuxCool`. The session dial is the shared `mux_dial_fn`:
  `self.dialer` (dialer-proxy chains preserved) → transport chain →
  Encryption → `VlessConn::new_mux_deferred(stream, uuid,
  Some("xtls-rprx-vision"))` wrapped in `VisionConn`. The wire request
  is `cmd=0x03` (CommandMux, no port/address) + the 18-byte vision
  addon, written raw ahead of the first Vision padding frame.
- `MuxClient::open_packet_stream_for` then opens a `network=0x02`
  Mux.Cool substream and returns `muxcool::PacketConn`, whose Keep+Data
  frames stamp a `SocketAddr` destination per datagram.
- **Domain targets:** `UdpTarget::Name` (host-only UDP metadata) cannot
  ride that per-datagram `SocketAddr`, so the mux path declines
  (`Ok(None)`); the adapter warns once per adapter and falls back to
  the bare `Cmd::Udp` request — correct on tolerant listeners, rejected
  by strict ones, and the warn says so.
- **Without `mux`:** there is no lawful wire shape for vision UDP —
  `support_udp() == false` and `dial_udp` refuses with `NotSupported`
  rather than returning a conn that blackholes. Non-vision UDP is
  unaffected: it stays on the plain `Cmd::Udp` request in every build.

## Internal design sketch

### File layout

```
crates/meow-proxy/src/
  vless.rs            // VlessAdapter + config parsing + transport::build_chain (~200 LOC)
  vless/
  ├── mod.rs          // pub use
  ├── header.rs       // request/response header encode/decode + addr encoding (~200 LOC)
  ├── conn.rs         // VlessConn (TCP + UDP wrappers) (~120 LOC)
  └── vision.rs       // VisionConn — Vision-mode splice wrapper (~200 LOC)
```

Address encoding lives inline in `vless/header.rs` (~80 LOC). When a
second consumer appears, promote to `meow-proxy/src/common/addr.rs`
(not `meow-common` — this is a protocol encoding detail, not a core
trait). No pre-emptive shared module.

Total ~500 LOC for plain VLESS, ~700 LOC with Vision. Substantially
smaller than VMess because there is no crypto.

### Struct

```rust
// crates/meow-proxy/src/vless.rs

pub struct VlessAdapter {
    name: String,
    server: String,
    port: u16,
    uuid: Uuid,                    // 16-byte binary form stored
    flow: Option<VlessFlow>,       // None | Some(XtlsRprxVision)
    udp: bool,
    transport: TransportChain,     // from meow-transport
    health: ProxyHealth,
    dialer: Arc<dyn TcpDialer>,
}

pub enum VlessFlow {
    XtlsRprxVision,
}

#[async_trait]
impl ProxyAdapter for VlessAdapter {
    fn name(&self) -> &str { &self.name }
    fn adapter_type(&self) -> AdapterType { AdapterType::Vless }
    fn support_udp(&self) -> bool { self.udp }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let raw = self.dialer.dial(&self.server, self.port, metadata.is_internal()).await?;
        let stream = self.transport.connect(raw).await?;
        match self.flow {
            None => Ok(Box::new(VlessConn::new(stream, &self.uuid, Cmd::Tcp, metadata).await?)),
            Some(VlessFlow::XtlsRprxVision) => {
                let inner = VlessConn::new(stream, &self.uuid, Cmd::Tcp, metadata).await?;
                Ok(Box::new(VisionConn::new(inner)))
            }
        }
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        // non-vision: bare VlessPacketConn, Cmd::Udp.
        // vision: per-association Mux.Cool session (Cmd::Mux + vision
        // addon, network=0x02 substream) — see §Vision UDP.
    }

    fn health(&self) -> &ProxyHealth { &self.health }
}
```

### Config parser

`meow-config/src/proxy_parser.rs::parse_vless` calls
`vless::transport::build_chain(network, opts)` defined inline in
`vless.rs`. The `flow` field is parsed to `Option<VlessFlow>` with
the hard-errors listed in §Divergences.

`reality-opts` presence in the YAML struct causes a hard parse error
from `parse_vless` regardless of content — the field is accepted by
`serde` into a `serde_json::Value` sentinel but immediately rejected
by the post-parse validation step with the "not yet implemented"
message. This prevents silent ignore.

### Feature flags

```toml
# crates/meow-proxy/Cargo.toml
[features]
default = ["vless"]
vless = []               # no extra crypto deps — VLESS itself is dep-free
vless-vision = ["vless"] # gates the vision.rs compile unit
```

`vless` alone compiles `VlessAdapter` + `VlessConn` without Vision.
`vless-vision` adds `VisionConn`. Both features default-on. The M2
footprint audit can flip defaults. Engineers: `#[cfg(feature =
"vless-vision")]` wraps the `vision.rs` module import and the
`VlessFlow::XtlsRprxVision` match arm; the config parser hard-errors
if a `flow: xtls-rprx-vision` config is loaded on a build without
`vless-vision`.

### Error surface

VLESS connection failures are similarly opaque to VMess (server just
closes). Differentiate in logs:

1. Transport layer (TLS handshake, WS upgrade) — attributable to `network:`.
2. VLESS version mismatch (`response.version != 0x00`).
3. Vision ClientHello read incomplete (short read before peek finished).
4. Vision padding-header rejected by server — server tears down
   immediately after the padding message.
5. Server EOF on first read after header — wrong UUID, server-side
   error. `tracing::debug!("vless: server closed after header — check UUID and server config")`.

## Acceptance criteria

A PR implementing this spec must:

1. `cargo build -p meow-proxy --features vless` compiles without any
   transport layers.
2. `cargo build --features "vless,tls,ws"` compiles and produces a
   VLESS-over-WS-over-TLS adapter — the real-world minimum.
3. TCP relay works against a real upstream `xray` server configured
   for plain VLESS+TLS. Integration test at
   `crates/meow-proxy/tests/vless_integration.rs` — same skip-if-absent
   pattern as `vmess_integration.rs`.
4. UDP relay works for a DNS query through the same `xray` server.
5. `flow: xtls-rprx-vision` round-trips against an xray server with
   Vision enabled (integration test, skip-if-absent).
6. `flow: xtls-rprx-direct` and `flow: xtls-rprx-splice` hard-error
   at parse time with the "use xtls-rprx-vision" message. Class A per
   ADR-0002.
7. `reality-opts` present hard-errors at parse time with the
   "not yet implemented, tracked post-M1" message. Class A per ADR-0002.
8. `tls: false` + plain VLESS (`flow: ""`) logs exactly one warn-once
   at load. Class B per ADR-0002.
9. `flow: xtls-rprx-vision` + `tls: false` hard-errors at parse time
   (Class A — Vision without TLS is meaningless and the user assumes
   they have Vision protection).
10. Vision padding-header byte sequence matches upstream reference from
    `transport/vless/vision/vision.go`. Unit test with hardcoded bytes.
11. Address encoding matches the VMess addr spec byte-for-byte (reuse
    test vectors or dedup the module). 100% branch coverage on the
    addr encoding path.
12. Unsupported settings such as `encryption: "aes-128-gcm"` fail at
    parse time.
13. The adapter's `ProxyHealth` integrates with the api-delay-endpoints
    probe path (same criterion as VMess).

## Test plan (starting point — qa owns final shape)

ADR-0002 divergence class cited inline on divergence bullets.
Upstream file::fn references follow the established convention.

**Unit (`vless/header.rs`):**

- `header_encode_tcp_plain` — fixed UUID + `example.com:443` →
  assert exact byte sequence. Upstream:
  `transport/vless/encoding.go::EncodeRequestHeader`. NOT port-after-
  addr (port comes BEFORE addr_type — test this explicitly).
- `header_encode_udp_command` — same but `cmd = 0x02`.
- `header_encode_addon_empty` — `flow: ""` → `addon_length = 0x00`,
  no addon bytes.
- `header_encode_addon_vision` — `flow: xtls-rprx-vision` → 18-byte
  addon. Assert `addon[0] == 0x0A`, `addon[1] == 0x10`, addon[2..18]
  == b"xtls-rprx-vision".
  Upstream: `transport/vless/encoding.go::EncodeRequestHeader` addons
  block. NOT prost — hardcoded 2-byte protobuf prefix + string.
- `header_decode_response_version_ok` — `[0x00, 0x00]` → ok.
- `header_decode_response_version_mismatch` — `[0x01, 0x00]` → warn
  + error. Assert `warn!` is emitted (use tracing subscriber capture).
- `addr_encode_ipv4`, `addr_encode_domain`, `addr_encode_ipv6` — same
  byte-level assertions as VMess `addr.rs` tests (or reference those
  directly if modules are shared).
- `addr_domain_over_255_errors_at_build_time` — same as VMess. Class A.

**Unit (`vless/vision.rs`):**

- `vision_padding_header_matches_reference` — hardcoded known input,
  assert the 5-byte TLS-disguise header matches the reference from
  `transport/vless/vision/vision.go::sendPaddingMessage`. Byte-exact.
  NOT arbitrary length — assert the marker byte `0x00` at payload[0].
- `vision_detects_inner_tls_clienthello` — feed bytes starting with
  `0x16 0x03`, assert Vision mode is entered (track via a boolean
  flag in a test-mode `VisionConn`).
- `vision_passthrough_on_non_tls_data` — feed bytes starting with
  `0x47` (`GET`), assert pass-through (no padding header emitted,
  no ClientHello read attempted).
- `vision_reads_full_clienthello_before_sending` — simulate a
  ClientHello arriving in two chunks; assert Vision does not send
  until the full record (5-byte header + body) is buffered.
  Upstream: `transport/vless/vision/vision.go::ReadClientHelloRecord`.
  NOT partial-send on first chunk — that would send a truncated
  ClientHello to the server, breaking the inner TLS handshake.

**Unit (`vless.rs` config parser):**

- `parse_vless_plain_ok` — minimal valid config loads.
- `parse_vless_flow_none_and_flow_empty_both_ok` — both `flow: ""`
  and absent `flow:` produce `VlessFlow: None`.
- `parse_vless_flow_vision_ok` — `flow: xtls-rprx-vision` → `Some(XtlsRprxVision)`.
- `parse_vless_flow_unknown_hard_errors` — unknown flow string →
  hard error. Class A per ADR-0002: upstream ignores; we reject.
- `parse_vless_flow_deprecated_direct_hard_errors` — `flow: xtls-rprx-direct`
  → hard error citing "use xtls-rprx-vision".
  Upstream: `adapter/outbound/vless.go` accepts deprecated flows.
  NOT warn-ignore — Class A: security regression if user assumes
  Vision and gets legacy behaviour.
- `parse_vless_reality_opts_hard_errors` — `reality-opts:` present
  → hard error with roadmap pointer.
  Upstream: routes to Reality transport. NOT silent ignore — Class A.
- `parse_vless_tls_false_plain_warns_once` — `tls: false`, `flow: ""`
  → struct loads ok, one warn. Class B per ADR-0002.
- `parse_vless_vision_without_tls_hard_errors` — `flow: xtls-rprx-vision`,
  `tls: false` → hard error. Class A: Vision without outer TLS is a
  no-op the user did not intend.
- `parse_vless_encryption_non_none_hard_errors` — `encryption: aes-128-gcm`
  → hard error for this unsupported format.
- `parse_vless_mux_enabled_warns_and_ignores` — `mux: { enabled: true }`
  → warn-once, proceed. Class B per ADR-0002.

**Integration (`vless_integration.rs`, new file):**

Same skip-if-absent pattern as `vmess_integration.rs`. Binary name:
`xray`. Install hint: same as VMess spec.

- `vless_tcp_plain_tls_roundtrip` — local xray configured for VLESS
  + TLS, self-signed cert, `skip-cert-verify: true`. Send a payload,
  assert round-trip.
- `vless_udp_roundtrip` — DNS query through VLESS. Skipped if xray
  absent.
- `vless_vision_roundtrip` — local xray with `flow: xtls-rprx-vision`
  enabled. Assert round-trip with Vision-mode detection fired (log
  capture or internal counter). Skip if xray absent.
- `vless_wrong_uuid_fails_cleanly` — assert EOF on first read is
  surfaced as a named error, not a raw panic or opaque `UnexpectedEof`.
- `vless_delay_probe_populates_history` — same cross-spec gate as
  VMess: call `GET /proxies/vless-example/delay`, assert history
  appears in the next `/proxies` response.

**Feature-matrix:**

- `vless` alone — compiles without transport layers.
- `vless,tls` — compiles.
- `vless,tls,ws` — compiles. Real-world minimum.
- `vless,tls,ws,vless-vision` — compiles with Vision.
- `vless` without `vless-vision` — `flow: xtls-rprx-vision` in a
  config hard-errors at parse time with "rebuild with
  --features vless-vision" message.

## Implementation checklist (for engineer handoff)

- [ ] Add `vless` and `vless-vision` features to
      `crates/meow-proxy/Cargo.toml`. No new crypto deps for `vless`;
      `vless-vision` depends only on standard tokio IO.
- [ ] Implement `vless/header.rs`: request encoder (addon + command
      + port + addr), response decoder, addr encoding inline (~80 LOC).
      Add the upstream-cite comment
      `// upstream: transport/vless/encoding.go::EncodeRequestHeader`.
- [ ] Implement `vless/conn.rs`: `VlessConn` wrapping a `Box<dyn Stream>`,
      writing the request header on construction, reading and discarding
      the response header, then pass-through `AsyncRead + AsyncWrite`.
- [ ] Implement `vless/vision.rs` (behind `vless-vision` feature):
      `VisionConn` wrapping `VlessConn`; peek-first-5-bytes, detect
      ClientHello, send padding header, send full ClientHello, then
      splice. Add the upstream-cite comment
      `// upstream: transport/vless/vision/vision.go`.
- [ ] Implement `VlessAdapter` in `vless.rs` composing the above with
      the `meow-transport` chain. Define `vless::transport::build_chain`
      inline in `vless.rs` (VLESS is the first M1 consumer of this pattern).
- [ ] Register `AdapterType::Vless` in
      `crates/meow-common/src/adapter_type.rs`.
- [ ] Wire YAML parsing in `meow-config/src/proxy_parser.rs`:
      - hard-errors for `flow: xtls-rprx-direct`, `flow: xtls-rprx-splice`,
        unknown flow strings.
      - hard-error for `reality-opts` presence.
      - hard-error for `flow: xtls-rprx-vision` without TLS transport.
      - warn-once for `tls: false` on plain VLESS.
      - warn-once for `mux: { enabled: true }`.
      - hard-error for unsupported `encryption` formats.
- [ ] Add all unit tests from §Test plan.
- [ ] Add integration tests — skip-if-binary-absent pattern.
- [ ] Verify Vision padding header against upstream reference vector
      before marking vision tests passing. Byte-exact, not structural.
- [ ] Pin upstream commit SHA in a comment at the top of `header.rs`
      and `vision.rs`: `// UPSTREAM: vless@<sha>` — same pattern as
      transport-layer test plan.
- [ ] Update `docs/roadmap.md` M1.B-2 row with the merged PR link.

## Resolved questions (architect sign-off 2026-04-18)

1. **Addr-encoding dedup → inline, no pre-emptive shared module.**
   Inline ~80 LOC in `vless/header.rs`. When a second consumer appears,
   promote to `meow-proxy/src/common/addr.rs` — not `meow-common`
   (protocol encoding detail, not a core trait). VLESS is the first
   consumer; create the shared module when the second appears.

2. **Vision split vs. bundle → bundle in M1.B-2.**
   Vision is ~200 extra LOC with zero new dependencies. "VLESS without
   Vision" is not a useful unit to ship for real users (Vision is why
   people choose VLESS over VMess). Bundled.

3. **UDP + Vision → Mux.Cool session (supersedes "silent pass-through"
   from the original sign-off).** The original answer assumed upstream
   tolerates a bare `Cmd::Udp` request from a flow user; sing-box ≥1.12's
   per-command `request.Flow == account.Flow` check proves it does not,
   and no upstream client emits `Cmd::Udp` with a flow addon either.
   `VlessAdapter::dial_udp` instead matches upstream: a per-association
   Mux.Cool session (`cmd=0x03` + the vision addon + a `network=0x02`
   substream) when `mux` is compiled in, warn-once bare fallback for
   domain targets, `support_udp() == false` when it is not — see
   §Vision UDP. Vision's inner-TLS splice remains TCP-only; this change
   is about which *request* carries the UDP association.
