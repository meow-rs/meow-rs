# Proxies

The `proxies` list defines outbound connections. Every entry needs a `name` and a
`type`; the remaining fields depend on the protocol. Names are referenced from
[proxy groups](./proxy-groups) and [rules](./rules). A name may not shadow a
built-in (`DIRECT`/`REJECT`/`REJECT-DROP`/`COMPATIBLE`/`PASS`/`PASS-RULE`); a
repeated leaf name is tolerated and the last declaration wins.

```yaml
proxies:
  - name: hk-01
    type: trojan
    server: example.com
    port: 443
    password: "•••"
```

## Built-in proxies

These always exist and need no definition:

| Name | Behavior |
| --- | --- |
| `DIRECT` | Connect straight to the destination, no proxy |
| `REJECT` | Silently close the connection |
| `REJECT-DROP` | Drop packets with no response |
| `COMPATIBLE` | Dial direct, tagged `Compatible` (mihomo compat) |
| `PASS` | As a rule target: skip the rule silently and keep matching |
| `PASS-RULE` | Inside `SUB-RULE` blocks: skip the inner rule; at top level it rejects |

## Common fields

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `name` | string | — | **Required.** Unique identity |
| `type` | string | — | **Required.** Protocol (below) |
| `dialer-proxy` | string | — | Reach this server *through* another proxy/group (chained dialing). UDP-capable transports (e.g. kcptun's KCP sessions) tunnel their datagrams over the front proxy's UDP association too. Static-config cycles are rejected at load; a cycle that only forms through dynamic provider group membership fails the dial with a named error at 16 hops. Also honoured on provider-sourced nodes and via `override.dialer-proxy` on the provider; the value must name a top-level `proxies:`/`proxy-groups:` entry — provider node names are not valid targets |

Several protocols are gated behind Cargo features (`ss`, `trojan`, `vless`, `vmess`,
`hysteria2`, `tuic`, `snell`, `anytls`, `wireguard`, `masque`, plus opt-in `trusttunnel` /
`trusttunnel-h3`). Default (`full`) builds enable all of them except TrustTunnel.

---

## Shadowsocks — `ss`

| Field | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `server` | string | ✓ | — | Hostname or IP |
| `port` | u16 | ✓ | — | 1–65535 |
| `password` | string | ✓ | — | |
| `cipher` | string | ✓ | — | e.g. `aes-256-gcm`, `chacha20-ietf-poly1305` |
| `udp` | bool | | `false` | Enable UDP relay |
| `plugin` | string | | — | `obfs`/`simple-obfs` (behind `ss-obfs`), `v2ray-plugin` (behind `ss-v2ray-plugin`); `gost-plugin`, `shadow-tls`, `restls`, `jls`, `kcptun`, `ech-tls-tunnel` (built-in, no external binary — each behind its same-named Cargo feature: all ship in `full`/default builds, `minimal` ships `ss-obfs` only; enable with `--features <name>`, see the [feature-flags table](https://github.com/meow-rs/meow-rs/blob/main/docs/specs/cargo-feature-flags.md). A name the build lacks still loads, but the node stays unavailable and every dial through it fails with "not compiled into this build") |
| `plugin-opts` | string \| map | | — | Plugin options |

```yaml
- name: ss-obfs
  type: ss
  server: 1.2.3.4
  port: 8388
  cipher: aes-256-gcm
  password: "•••"
  udp: true
  plugin: obfs
  plugin-opts:
    mode: http        # or tls
    host: bing.com
```

`gost-plugin` runs in-process too — a WebSocket transport with optional
TLS and smux. Upstream defaults apply: `host` defaults to `bing.com` and
`mux` to `true` (a fresh smux session per connection; the `gost-plugin`
feature pulls `mux` in, so that default always works).

```yaml
- name: ss-gost
  type: ss
  server: 1.2.3.4
  port: 8388
  cipher: aes-256-gcm
  password: "•••"
  plugin: gost-plugin
  plugin-opts:
    mode: websocket      # required
    host: cdn.example.com
    path: /ws
    tls: true
    mux: true            # default; smux session per connection
    # headers: {CF-Token: "…"}   # a Host entry also sets the TLS SNI
    # skip-cert-verify: false
    # name-cert-verify: real.example.com
    # fingerprint: "AA:BB:…"   # SHA-256 cert pin (SSL pinning), not uTLS
    # certificate: /path/client.pem   # mTLS — inline PEM or a file path
    # private-key: /path/client.key   # both or neither
```

`certificate`/`private-key` accept inline PEM or a filesystem path
(relative paths resolve against the config home, `-d`). When they name
files, meow re-stats them on every dial and hot-reloads the client
certificate when the contents change — matching upstream's fswatch
behaviour without a watcher. A corrupt or half-written reload is ignored
with a warning: the last known-good pair keeps serving, and the pair is
re-read as soon as either file changes again (any fix bumps mtime,
length, inode, or ctime). Inline PEM values are immutable, as they are
upstream.

`shadow-tls` runs in-process too — a cover-TLS record transport with all
three upstream protocol versions. `host` (cover SNI) and `version`
(1/2/3) are required; `strict-mode: true` refuses non-TLS-1.3 covers.

```yaml
- name: ss-stls
  type: ss
  server: 1.2.3.4
  port: 8388
  cipher: aes-256-gcm
  password: "•••"
  plugin: shadow-tls
  plugin-opts:
    host: cover.example.com   # required — cover server name (TLS SNI)
    version: 3                # required — 1, 2 or 3
    password: "psk"
    # alpn: h2,http/1.1       # default; explicit `alpn:` suppresses the extension
    # strict-mode: false      # v3: fail unless the cover negotiates TLS 1.3
    # skip-cert-verify: false
    # fingerprint: "AA:BB:…"  # SHA-256 cert pin, not uTLS
```

`restls` authenticates the relay inside the TLS `session_id` — the cover
handshake itself is real TLS (tls12 or tls13):

```yaml
- name: ss-restls
  type: ss
  server: 1.2.3.4
  port: 8388
  cipher: aes-256-gcm
  password: "•••"
  plugin: restls
  plugin-opts:
    host: cover.example.com    # required — cover server name (TLS SNI)
    password: "psk"            # required
    version-hint: tls13        # required — tls12 or tls13
    # restls-script: "150?0<1" # optional behavior script (validated at parse)
    # force-tls12: false       # upstream test knob — overrides version-hint to tls12
    # skip-cert-verify: false
    # name-cert-verify: ""     # verify the cert for this name instead of host
    # fingerprint: "AA:BB:…"   # SHA-256 cert pin, not uTLS
```

`jls` authenticates inside a real TLS 1.3 handshake — `ClientHello`/
`ServerHello` `random` carry an AES-256-GCM-sealed credential, so the auth
blob is part of the handshake transcript and no generic TLS stack can
speak it. Post-handshake is a plain TLS record stream (TLS 1.3 only):

```yaml
- name: ss-jls
  type: ss
  server: 1.2.3.4
  port: 8388
  cipher: aes-256-gcm
  password: "•••"
  plugin: jls
  plugin-opts:
    host: cover.example.com    # required — cover server name (TLS SNI)
    username: "user"           # required — keyed into the auth nonce
    password: "psk"            # required — keyed into the auth key
    # alpn: "h2,http/1.1"      # comma-separated, default shown
```

There is deliberately no `skip-cert-verify`: jls's random authentication
*is* the certificate check — an authenticated server random skips chain
verification (upstream `jlsAuthenticated()`), an unauthenticated one runs
full PKI and then rejects the connection.

`kcptun` tunnels the SS stream through KCP (ARQ over UDP) — crypt
envelope + optional Reed-Solomon FEC + snappy + smux v1, wire-compatible
with `xtaci/kcp-go` (which mihomo's plugin tracks). UDP is relayed via
legacy UDP-over-TCP (`uot`) on a multiplexed session, matching upstream's
forced `UDPOverTCP`:

```yaml
- name: ss-kcptun
  type: ss
  server: 1.2.3.4
  port: 8388
  cipher: aes-256-gcm
  password: "•••"
  plugin: kcptun
  plugin-opts:
    key: "session-key"      # PBKDF2 input — the crypt secret
    crypt: aes              # aes aes-128 aes-192 blowfish twofish cast5
                            # 3des xtea tea xor salsa20 aes-128-gcm none null
    mode: fast              # normal fast fast2 fast3 manual
    conn: 1                 # parallel KCP sessions (round-robin)
    datashard: 10           # FEC data shards (0 → default, as upstream)
    parityshard: 3          # FEC parity shards
    mtu: 1350
    nocomp: false           # true disables the snappy layer
    keepalive: 10           # smux NOP interval seconds
    autoexpire: 0           # session rotation seconds
    # sndwnd rcvwnd sockbuf smuxbuf framesize streambuf
    # nodelay interval resend nc ratelimit dscp scavengettl acknodelay
```

Divergences from upstream: `crypt=sm4` is a hard error (no stable Rust
SM4 crate — a silent AES fallback would never authenticate);
`smuxver != 1` errors (this build speaks smux v1 only);
`scavengettl` is advisory — dead sessions are re-dialed lazily instead
of a scavenge list; an `mtu` that leaves no segment room after envelope
overhead is a hard dial error (upstream ignores `SetMtu` failure and
silently keeps 1400). The KCP core is a vendored `kcp-go` v5.6.72 port —
`acknodelay` and every `nodelay`/`interval`/`resend`/`nc` value behave
exactly as upstream (upstream itself flattens `nodelay` to a bool).

---

## Trojan — `trojan`

| Field | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `server` | string | ✓ | — | |
| `port` | u16 | ✓ | — | |
| `password` | string | ✓ | — | |
| `sni` | string | | server addr | TLS SNI |
| `skip-cert-verify` | bool | | `false` | Disable cert validation |
| `udp` | bool | | `false` | Native UDP relay over the TLS tunnel |
| `network` | string | | `tcp` | `tcp` or `ws` |
| `ws-opts` | map | | — | WebSocket options (`network: ws` only) |

For Trojan, VLESS and VMess over TLS with `network: ws`, meow offers only
`http/1.1` in ALPN. The WebSocket transport sends an HTTP/1.1 Upgrade request.
A conflicting `alpn` list such as `[h2, http/1.1]` is overridden with a warning.

For `network: ws`, `ws-opts` supports `path` (default `/`), a string-valued
`headers` map, `max-early-data` (default `0`, capped at 2048), and
`early-data-header-name` (default `Sec-WebSocket-Protocol`). The HTTP `Host`
defaults to the explicit non-empty `sni`, then to `server`; set
`headers.Host` to override it. TLS ALPN defaults to `http/1.1` on this
transport.

```yaml
- name: trojan-wss
  type: trojan
  server: edge.example.com
  port: 443
  password: example-password
  sni: tls.example.com
  network: ws
  ws-opts:
    path: /trojan
    headers:
      Host: cdn.example.com
```

Early data stays disabled by default. Enabling it places Trojan bytes in an
HTTP upgrade header, where TLS-terminating intermediaries can log a password
digest. Stock mihomo inbound also omits the `Sec-WebSocket-Protocol` echo
required for the default early-data mode; use `max-early-data: 0` with that
combination. Trojan gRPC and the V2Ray HTTPUpgrade modes are not implemented.

---

## VLESS — `vless`

The most feature-rich protocol: TLS, REALITY, XTLS-Vision flow, and six transports.

| Field | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `server` | string | ✓ | — | |
| `port` | u16 | ✓ | — | |
| `uuid` | string | ✓ | — | User UUID (dashed or hex) |
| `udp` | bool | | `false` | UDP relay |
| `tls` | bool | | `false` | Enable TLS |
| `servername` | string | | server addr | TLS SNI |
| `skip-cert-verify` | bool | | `false` | |
| `alpn` | list | | `[]` | e.g. `[h2, http/1.1]` |
| `network` | string | | `tcp` | `tcp` · `ws` · `grpc` · `h2` · `httpupgrade` · `xhttp` |
| `client-fingerprint` | string | | — | uTLS profile (required for REALITY, where it shapes the ClientHello — see below). Omitted = inherit `global-client-fingerprint` |
| `flow` | string | | — | `xtls-rprx-vision` (needs `network: tcp` + TLS or REALITY, and the `vless-vision` feature) |
| `encryption` | string | | `none` | `none`/empty, or post-quantum `mlkem768x25519plus…` (requires `vless-encryption`, in `full`) |
| `reality-opts` | map | | — | REALITY config (see below) |
| `ech-opts` | map | | — | Encrypted Client Hello (see below) |

`mux` (`smux` / `yamux` / `h2mux` / `muxcool`) is supported on VLESS outbounds. The deprecated flows
`xtls-rprx-direct` / `xtls-rprx-splice` are a hard error.

**REALITY** (`reality-opts`):

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `public-key` | string | ✓ | Base64url X25519 public key (32 bytes) |
| `short-id` | string | | Hex, ≤ 8 bytes (zero-padded) |
| `support-x25519mlkem768` | bool | | Default `true`. Offer an X25519MLKEM768 key share ahead of X25519. **Required by Xray REALITY servers ≥ 26.9.8** (they divert a hello without it to `dest`). Set `false` for a server that rejects the hybrid share; an older server that understands the group still selects X25519. Non-boolean values hard-error. |
| `mldsa65-verify` | string | | ML-DSA-65 public key (1952 bytes, base64url or standard base64), the share-link `pqv`. When set, the server must sign each handshake and a missing or mismatched signature fails it. Absent, the HMAC check is unchanged. |

```yaml
- name: vless-reality
  type: vless
  server: 1.2.3.4
  port: 443
  uuid: 00000000-0000-0000-0000-000000000000
  tls: true
  flow: xtls-rprx-vision
  client-fingerprint: chrome
  reality-opts:
    public-key: "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
    short-id: "0123abcd"
```

meow reports a `ClientVer` tracking a current Xray release (26.10.31). A
server pinning `maxClientVer` below that — or `minClientVer` above it —
diverts the handshake to `dest`; the dial then fails with a REALITY
authentication error rather than silently connecting to the wrong target.

### Transport options

These sub-blocks apply to VLESS (and, where noted, VMess or Trojan) when `network` selects them:

- **`ws-opts`** — `path` (default `/`), `headers` map (`Host` defaults to server addr
  for VLESS/VMess, and to the effective SNI for Trojan), `max-early-data`,
  `early-data-header-name`.
- **`grpc-opts`** — `grpc-service-name` (default `GunService`).
- **`h2-opts`** — `path` (default `/`), `host` list (authorities, must be non-empty).
- **`http-upgrade-opts`** — `path` (default `/`), `host`, extra `headers`.
- **`xhttp-opts`** — `path` (default `/`), `host`, `mode` (`auto` · `stream-one` · `stream-up` · `packet-up`), `headers`, `x-padding-bytes`, `sc-max-each-post-bytes`, `sc-min-posts-interval-ms`, `no-grpc-header`. Omit `alpn` or use `[h2]` for HTTP/2. For HTTP/3 use `tls: true` and exactly `alpn: [h3]` with the `xhttp-h3` feature (included in `full`). HTTP/3 requires UDP connectivity and does not support REALITY. Mixed `[h2, http/1.1]` narrows to HTTP/2. HTTP/1.1 alone is unsupported.

```yaml
- name: vless-ws-tls
  type: vless
  server: example.com
  port: 443
  uuid: 00000000-0000-0000-0000-000000000000
  tls: true
  network: ws
  ws-opts:
    path: /ray
    headers:
      Host: example.com
```

### ECH (`ech-opts`)

Encrypted Client Hello, available with the BoringSSL backend (`boring-tls` feature):

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `enable` | bool | `false` | Turn ECH on. When true, a missing or unusable config fails that node's dial instead of sending the real SNI |
| `config` | string | — | Base64 ECH config; fetched from DNS HTTPS/SVCB records when omitted. A failed lookup leaves the node loaded and fails its dials |

For static proxies at startup and full reload, builds with encrypted DNS
can use `dns.proxy-server-nameserver` for this lookup. Enable DNS and add a
direct DoH URL with an IP address, such as `https://1.1.1.1/dns-query`.
Entries with hostnames, fragments, proxy tags or H3 enabled are skipped.
If any eligible servers exist, only those servers are queried, even on
failure. This early lookup runs before node policies are available.
Otherwise, and for provider updates, the built-in lookup path still
applies and can fall back to system DNS. Supply `config` to skip the lookup.

---

## VMess — `vmess`

AEAD VMess outbound (legacy `alterId` header mode is gone — `alterId` is coerced to 0).

| Field | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `server` | string | ✓ | — | |
| `port` | u16 | ✓ | — | |
| `uuid` | string | ✓ | — | |
| `cipher` | string | | `auto` | `auto` · `aes-128-gcm` · `chacha20-poly1305` · `none` (`zero` errors) |
| `udp` | bool | | `false` | |
| `tls` | bool | | `false` | |
| `servername` | string | | server addr | TLS SNI |
| `skip-cert-verify` | bool | | `false` | |
| `alpn` | list | | `[]` | |
| `network` | string | | `tcp` | `tcp` or `ws` |
| `client-fingerprint` | string | | — | uTLS profile |
| `ws-opts` | map | | — | Same as VLESS |

---

## Hysteria2 — `hysteria2`

QUIC-based, with Salamander or Gecko obfuscation and port hopping.

| Field | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `server` | string | ✓ | — | |
| `port` | u16 | ✓ | — | |
| `password` | string | ✓ | — | |
| `sni` | string | | — | TLS SNI |
| `skip-cert-verify` | bool | | `false` | |
| `udp` | bool | | `true` | |
| `up` / `down` | string \| u64 | | `0` | Bandwidth, e.g. `"30 Mbps"` |
| `obfs` | string | | — | `salamander` or `gecko` |
| `obfs-password` | string | | — | Required when `obfs` is set |
| `obfs-min-packet-size` | u16 | | `512` | Gecko only: smallest padded handshake datagram, in bytes |
| `obfs-max-packet-size` | u16 | | `1200` | Gecko only: largest padded handshake datagram, at most `2048` |
| `ports` | string | | — | Port-hop set, e.g. `443`, `443-445`, `all` |
| `hop-interval` | string \| u64 | | — | Seconds, e.g. `5` or `5-30` |
| `fingerprint` | string | | — | Pinned cert SHA-256 (hex or base64) |
| `fast-open` | bool | | `true` | |
| `alpn` | string \| list | | `[h3]` | Only `h3` |

Server-side / unsupported options (`certificate`, `private-key`, `ech-opts`, `cwnd`,
`udp-mtu`, …) are hard errors.

---

## TUIC — `tuic`

TUIC v5 outbound over QUIC on the same vendored BoringSSL as Hysteria2
(requires the `tuic` feature, in `full`, not `minimal`). TUIC v4 (`token`) is
rejected with an explicit error. See
[`docs/tuic.md`](https://github.com/meow-rs/meow-rs/blob/main/docs/tuic.md).

| Field | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `server` | string | ✓ | — | |
| `port` | u16 | ✓ | — | |
| `uuid` | string | ✓ | — | TUIC v5 UUID |
| `password` | string | ✓ | — | TUIC v5 password |
| `ip` | string | | — | Dial address override; must be an IPv4/IPv6 literal while `server` still supplies the default SNI |
| `sni` | string | | `server` | TLS SNI |
| `disable-sni` | bool | | `false` | mihomo parity: also skips certificate verification |
| `skip-cert-verify` | bool | | `false` | |
| `alpn` | string \| list | | `[h3]` | |
| `udp-relay-mode` | string | | `native` | `native` or `quic` |
| `congestion-controller` | string | | `cubic` | `cubic`, `new_reno`, `bbr`, `bbr_meta_v1`, `bbr_meta_v2` |
| `heartbeat-interval` | u64 | | `10000` | Milliseconds |
| `reduce-rtt` | bool | | `false` | 0-RTT session resumption |
| `udp-over-stream` | bool | | `false` | UoT v2 only; requires `udp-over-stream-version: 2` |
| `udp-over-stream-version` | u64 | | — | Must be `2` when `udp-over-stream` is set |

`udp` is accepted and ignored (mihomo always advertises TUIC UDP). Unsupported
TLS security options (`ech-opts` enabled, `fingerprint`, `name-cert-verify`,
`certificate`, `private-key`) hard-error; tuning keys (`fast-open`, `cwnd`,
`max-open-streams`, `max-udp-relay-packet-size`, `bbr-profile`,
`request-timeout`, receive-window/MTU knobs) parse and warn-ignore for now.

---

## Snell — `snell`

| Field | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `server` | string | ✓ | — | |
| `port` | u16 | ✓ | — | |
| `psk` | string | ✓ | — | Pre-shared key |
| `version` | u64 \| string | | `4` | `3`, `4`, `5`, or `6` (`v3`–`v6` accepted) |
| `udp` | bool | | `false` | UDP-over-TCP |
| `reuse` | bool | | `false` | Connection pool (v4–v6) |
| `mode` | string | | `default` | Snell v6 only: `default`, `unshaped`, or `unsafe-raw` (must match the server) |
| `obfs-opts` | map | | — | v3–v5 only: `mode`: `off`/`http`/`tls`; `host` (default server addr) |

---

## AnyTLS — `anytls`

Obfuscated-TLS outbound (requires the `anytls` feature).

| Field | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `server` | string | ✓ | — | |
| `port` | u16 | ✓ | — | |
| `password` | string | ✓ | — | |
| `sni` | string | | — | |
| `skip-cert-verify` | bool | | `false` | Ignored when `fingerprint` or `name-cert-verify` is set |
| `fingerprint` | string | | — | Pinned cert SHA-256 of the DER (hex, `:` separators and case optional). A leaf match is the identity; a CA match verifies the leaf under it plus the name |
| `name-cert-verify` | string | | — | Verify the certificate for this name instead of `sni` (SNI unchanged) |
| `client-fingerprint` | string | | — | uTLS profile shaping the ClientHello (`none` = default) |
| `alpn` | list | | — | ALPN protocols, offered in order |
| `udp` | bool | | `false` | Enable UDP relay (sing-box udp-over-tcp v2) |
| `idle-session-check-interval` | u64 | | `30` | Seconds between idle session pool sweeps (`0` uses `30`) |
| `idle-session-timeout` | u64 | | `30` | Seconds an idle session stays cached before closing (`0` uses `30`) |
| `min-idle-session` | usize | | `0` | Minimum number of newest idle sessions kept past `idle-session-timeout` |
| `disable-reuse` | bool | | `false` | Dial a dedicated TLS session per stream and close it immediately when the stream ends |

Unsupported mihomo options: an enabled `ech-opts` and `certificate` /
`private-key` (client certificate) are refused at config load, since
ignoring them would send the SNI in the clear or skip client auth
(`ech-opts: {enable: false}` is accepted). `shadow-tls-opts`, `restls-opts`,
`jls-opts` and `client-metadata` are ignored with a load-time warning
naming them.

---

## Cloudflare WARP MASQUE — `masque`

Cloudflare WARP `cf-connect-ip` outbound over QUIC/HTTP/3 DATAGRAM
(requires the `masque` feature; in `full`, not `minimal`). The key pair
is WARP registration material: a P-256 client `private-key` and the
server leaf SPKI `public-key` pin. The P-256 key signs the client
certificate. The QUIC session uses BoringSSL's default hybrid group.
WARP WireGuard cannot take a custom pre-shared key, so masque is the
WARP outbound whose session key is hybrid.

| Field | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `server` | string | ✓ | — | WARP endpoint host or IP |
| `port` | u16 | ✓ | — | Endpoint UDP port |
| `private-key` | base64 | ✓ | — | DER SEC1 or unencrypted PKCS#8 P-256 key |
| `public-key` | base64 | ✓ | — | DER P-256 SubjectPublicKeyInfo pin |
| `ip` | string | ✓* | — | IPv4 tunnel address/CIDR |
| `ipv6` | string | ✓* | — | IPv6 tunnel address/CIDR |
| `mtu` | int | | `1280` | Inner MTU, 576–9000 (≥1280 with IPv6) |
| `udp` | bool | | `false` | Enable UDP over the tunnel |
| `sni` | string | | `consumer-masque.cloudflareclient.com` | TLS SNI only |
| `handshake-timeout` | int | | `10` | Seconds for the whole lazy session bootstrap |
| `congestion-controller` | string | | quiche default | `bbr`/`bbr_meta_v2`, `cubic`, or `new_reno` |

\* At least one of `ip` and `ipv6` is required. `network` must be
`quic`; `h2` and `h3-l4proxy` are known but unimplemented.
`remote-dns-resolve: true`, per-node `dns`, custom `uri`, non-empty
`bbr-profile`, certificate-verification overrides and nonzero `cwnd`
are explicit errors rather than silently ignored options.

```yaml
- name: warp
  type: masque
  server: engage.cloudflareclient.com
  port: 443
  private-key: "•••"   # WARP registration client key
  public-key: "•••"    # server leaf SPKI pin
  ip: 172.16.0.2/32
  ipv6: 2606:4700:110:8a1c:abcd:ef01:2345:6789/128
  udp: true
```

Endpoint bootstrapping uses the proxy-server DNS view; inner destination
names use the live tunnel DNS resolver. The full operational contract is
in [`docs/masque.md`](https://github.com/meow-rs/meow-rs/blob/main/docs/masque.md).

---

## WireGuard — `wireguard`

Userspace WireGuard client (vendored `boringtun` Noise over `smoltcp`; requires the
`wireguard` feature, in `full`, not `minimal`). Supports standard WireGuard and
Cloudflare WARP `reserved`, plus UDP-capable `dialer-proxy` chaining.

| Field | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `server` | string | ✓ | — | Endpoint host or IP |
| `port` | u16 | ✓ | — | Endpoint UDP port |
| `private-key` | base64 | ✓ | — | 32-byte X25519 private key |
| `public-key` | base64 | ✓ | — | 32-byte peer X25519 public key |
| `ip` / `ipv6` | string | | — | Tunnel IPv4 / IPv6 interface address or CIDR |
| `allowed-ips` | list | | `["0.0.0.0/0", "::/0"]` | Routed CIDRs |
| `pre-shared-key` | base64 | | — | Optional 32-byte PSK |
| `reserved` | list \| base64 | | — | 3-byte Cloudflare WARP client identifier |
| `persistent-keepalive` | u16 | | `0` | Keepalive seconds (`0` disables) |
| `mtu` | u16 | | `1420` | Outer MTU (640–9000; inner MTU = `mtu - 64`) |
| `udp` | bool | | `true` | Carry UDP flows through the tunnel |
| `remote-dns-resolve` | bool | | `true` | Resolve destination domains (`dns` inside the tunnel when configured, local DNS when `dns` is empty; `false` restricts the node to IP literals) |
| `dns` | string \| list | | `[]` | Per-node in-tunnel DNS upstreams (UDP, TCP, DoT, DoH, DoQ/DoH3; hostname upstreams require an IP-literal bootstrap sibling on the node) |

`amnezia-wg-option` is a hard error; `ip-stack: system` maps to the built-in `smoltcp` stack with a load-time warning.
See [`docs/wireguard.md`](https://github.com/meow-rs/meow-rs/blob/main/docs/wireguard.md)
for the complete reference.

---

## TrustTunnel — `trusttunnel`

Opt-in HTTP/2 (`--features trusttunnel`) and HTTP/3 (`--features trusttunnel-h3`,
`quic: true`) client outbound — not included in `full` or `minimal` by default.
Supports `username`/`password`, `sni`, `udp`, `quic`, `skip-cert-verify`, pool sizing
(`max-connections`, `min-streams`, `max-streams`), `platform`/`app-name`, and custom
`headers`. See
[`docs/specs/proxy-trusttunnel.md`](https://github.com/meow-rs/meow-rs/blob/main/docs/specs/proxy-trusttunnel.md).

---

## HTTP — `http`

HTTP CONNECT outbound, optionally over TLS with basic auth.

| Field | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `server` | string | ✓ | — | |
| `port` | u16 | ✓ | — | |
| `tls` | bool | | `false` | HTTPS (CONNECT over TLS) |
| `skip-cert-verify` | bool | | `false` | |
| `username` / `password` | string | | — | Basic auth (must be set together) |
| `headers` | map | | — | Extra headers on the CONNECT request |

---

## SOCKS5 — `socks5`

| Field | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `server` | string | ✓ | — | |
| `port` | u16 | ✓ | — | |
| `tls` | bool | | `false` | SOCKS5 over TLS |
| `skip-cert-verify` | bool | | `false` | |
| `username` / `password` | string | | — | Auth (must be set together) |
| `udp` | bool | | `false` | UDP ASSOCIATE (QUIC/HTTP3) |

---

## Direct — `direct`

A configurable direct outbound. Useful to pin specific DNS servers for a route.

| Field | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `dns` | string \| list | | — | Per-proxy DNS servers as `IP:port`, e.g. `192.168.1.1:53` |

---

## Rematch — `rematch`

A control outbound, not a transport: it carries no `server`/`port` and never
opens a socket. When a [rule](./rules#rematch-routing) selects it, the flow
re-enters the rule scan with the named fields applied.

| Field | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `target-rematch-name` | string | * | — | Stamps the flow's `rematchName` marker — what `REMATCH-NAME` rules compare. `""` clears the marker |
| `target-sub-rule` | string | * | — | Makes the named `sub-rules:` block the active list. `""` returns to the top-level rules |

\* At least one of the two is required. Omitted or `null` leaves the
corresponding field unchanged; strings are used verbatim (quote numbers).
`udp:` and socket options are ignored, and `dialer-proxy` is rejected — there
is no connection to carry it.

```yaml
- name: inspect
  type: rematch
  target-rematch-name: stage1
  target-sub-rule: second-pass
```

---

## DNS — `dns`

In-process resolver leaf (upstream `C.Dns`): carries no `server`/`port` and never opens
an upstream transport socket. Flows routed to a `type: dns` node (e.g. `DST-PORT,53,dns-out`)
are answered directly by meow's internal DNS resolver (RFC 1035 length-prefixed over TCP,
single datagram over UDP). Works in both `proxies:` and `proxy-providers:`; `dialer-proxy`
and transport keys are ignored with warnings. See
[`docs/specs/dns-outbound.md`](https://github.com/meow-rs/meow-rs/blob/main/docs/specs/dns-outbound.md).

---

## Reject — `reject` / `reject-drop`

Custom-named reject leaves keep their configured `name` for use in `proxy-groups` and `rules`
(the built-in `REJECT` and `REJECT-DROP` names remain reserved). `type: reject` matches upstream
mihomo (`adapter/parser.go`); `type: reject-drop` is a meow-rs extension (upstream accepts only
`type: reject`). Neither opens sockets: `dialer-proxy` and transport keys (`routing-mark`,
`interface-name`, `ip-version`, `tfo`, `mptcp`) are ignored with warnings, unknown endpoint keys
warn, and empty `name` values are rejected. Works in both `proxies:` and `proxy-providers:`.

```yaml
- name: block-ads
  type: reject
- name: drop-quietly
  type: reject-drop
```

---

## TLS & privacy features

Across the TLS-capable protocols meow-rs supports:

- **BoringSSL** is the TLS backend for every protocol. A completed BoringSSL
  or REALITY handshake logs the negotiated group at `debug` (`kex`), for
  example `X25519MLKEM768`. QUIC stacks in this process use the same
  BoringSSL defaults, but quiche does not expose the group on the connection.
- **uTLS fingerprinting** via `client-fingerprint` — Chrome, Firefox, Safari, iOS,
  Android, Edge — to evade TLS fingerprint detection. `chrome` and `firefox`
  offer `X25519MLKEM768` first, then the classical groups. So do unversioned
  `safari`, `ios` and `edge`. `chrome120`, `firefox120`, `safari16`, `ios14`
  and `edge85` keep the older lists that start at X25519. `android` stays the
  OkHttp parrot (P-256, then X25519). `random` draws chrome, safari, ios and
  firefox, so every draw offers the hybrid group. shadow-tls v2 still removes
  that group after the profile is chosen.
- **REALITY** for VLESS (see above). Its ClientHello follows `client-fingerprint`
  too: `chrome` (Chrome 120), `firefox` (Firefox 120), `safari` (Safari 16),
  `ios` (iOS 14), `edge` (Edge 85) or `random` set the cipher list, extension
  set and order, GREASE and padding. REALITY is TLS 1.3-only, so `android`
  (OkHttp's TLS 1.2 hello) and any other name fall back to `chrome` with a
  warning.
- **ECH (Encrypted Client Hello)** with DNS-sourced configs (HTTPS/SVCB records).
