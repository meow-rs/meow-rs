# Listeners

Listeners are meow-rs's inbounds — the local ports it accepts traffic on. There are two
ways to declare them: the shorthand top-level ports, and the explicit `listeners` array.

## Shorthand ports

The quickest setup. Each opens one listener bound to `bind-address`:

| Key | Listener |
| --- | --- |
| `mixed-port` | Mixed HTTP + SOCKS5 (auto-detects from the first byte) |
| `port` | HTTP proxy only |
| `socks-port` | SOCKS5 only |
| `tproxy-port` | Transparent proxy: Linux real TCP TPROXY (deployer-owned rules, bound to `bind-address`); macOS managed pf REDIRECT (binds `127.0.0.1`) |
| `redir-port` | REDIRECT inbound, deployer-owned rules |

```yaml
mixed-port: 7890
```

`mixed-port` is usually all you need — it serves both HTTP and SOCKS5 clients on one port.

Setting a shorthand port to `0` disables that inbound (mihomo-compatible) — it does
**not** bind an ephemeral port. Ephemeral ports are a `listeners`-array feature.

## The `listeners` array

For multiple instances, per-listener binds, or per-listener limits, declare them
explicitly. Shorthand ports and the array are merged at load time.

```yaml
listeners:
  - name: web
    type: http
    port: 7890
    listen: 0.0.0.0
  - name: sock
    type: socks5
    port: 7891
  - name: gateway
    type: tproxy
    port: 7893
    listen: 0.0.0.0
    max-connections: 1000
```

| Field | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `name` | string | ✓ | — | Unique; appears in logs, the API, and `IN-NAME` rules |
| `type` | string | ✓ | — | `mixed` · `http` · `socks5` · `tproxy` · `redir` · `shadowsocks` · `wireguard` · `anytls` · `vless` · `tun` |
| `port` | u16 | | — | Unique across listeners; omit or `0` to let the OS assign an ephemeral port |
| `listen` | string | | per type | Bind IP literal, or `host:port` (e.g. `127.0.0.1:0`); `anytls` and `vless` also accept a comma-separated list of them |
| `tproxy-sni` | bool | | global | (tproxy) deprecated SNI shorthand — prefer [`sniffer`](./sniffer) |
| `firewall` | bool | | `true` | (tproxy) `false` = external firewall management — no nft/pfctl calls, no cleanup; the Linux `tproxy-port` shorthand uses `false`; see [Transparent Proxy](./transparent-proxy) |
| `udp` | bool | | `false` | (tproxy, Linux only) UDP TPROXY on the same port; IPv4 or unscoped, non-link-local IPv6 `listen` (`::` covers both families); requires `firewall: false`; see [Transparent Proxy](./transparent-proxy) |
| `udp-timeout` | secs | | `60` | (tproxy) UDP flow idle timeout; `0` is an error |
| `transparent` | bool | | `false` | (tproxy, Linux only) real TCP TPROXY — the accepted socket's local address is the original destination; requires `firewall: false`; the Linux `tproxy-port` shorthand sets this |
| `max-connections` | usize | | global | Per-listener concurrency cap; `0` = unlimited |
| `disallow-private` | bool | | `false` | Block host-own interface IPs (including public NIC IPs, regardless of `allow-inbound-loopback`) and private / non-global `DIRECT` egress for all flows entering this listener (even when top-level `disallow-inbound-private` is `false`) |
| `client-allowed-ips` | list | | all | Outer peer CIDRs admitted on this socket listener (`mixed`, `http`, `socks5`, `tproxy`, `redir`, `shadowsocks`, `anytls`, `vless`, `wireguard`; rejected on `tun`) |
| `client-disallowed-ips` | list | | `[]` | Outer peer CIDRs denied on this socket listener (wins over `client-allowed-ips`) |

`listen` defaults to `127.0.0.1` for an explicit `tproxy` listener and to the global `bind-address` otherwise; a `redir` listener or a `tproxy` listener with `transparent: true` also defaults to the global `bind-address` (a loopback default would be dead — deployer `prerouting` rules rewrite to the inbound interface's address). On Linux the top-level `tproxy-port` shorthand uses the global `bind-address` and `transparent: true`; on macOS it keeps `127.0.0.1` with the managed pf REDIRECT.

### Ephemeral ports

A listener with port `0` (via `port: 0`, an omitted `port`, or `listen: 127.0.0.1:0`)
binds an OS-assigned ephemeral port at startup. Discover the assigned port from the
startup log line (`Mixed listener 'auto' on 127.0.0.1:49321 …`) or from
[`GET /listeners`](#inspecting-listeners) on the REST API, which reports the actual
bound port.
Giving both `listen: host:port` and `port` with different values is a load-time error.

```yaml
listeners:
  - name: auto
    type: mixed
    listen: 127.0.0.1:0
```

::: warning Duplicates are fatal
Duplicate listener **ports** or **names** are a hard load-time error (unlike upstream,
which may accept them silently). Multiple port-`0` listeners are fine — each gets its
own OS-assigned port.
:::

## Listener types

- **`mixed`** — HTTP and SOCKS5 on one port; supports inbound auth and the sniffer.
- **`http`** — HTTP CONNECT proxy.
- **`socks5`** — SOCKS5 proxy; supports inbound auth.
- **`tproxy`** — firewall transparent proxy (Linux / experimental macOS); see [Transparent Proxy](./transparent-proxy).
- **`redir`** — mihomo's REDIRECT inbound: TCP only, meow owns no firewall rules (the deployer's `REDIRECT` rules steer traffic in); see [Transparent Proxy](./transparent-proxy).
- **`shadowsocks`** — Shadowsocks server inbound; its `udp` field gates the
  SS UDP relay (default `true`) and is unrelated to tproxy's `udp`.
  Included in the release binaries (the `listener-shadowsocks` cargo
  feature is in `full`, not in `minimal` — see
  [ss-listener.md](https://github.com/meow-rs/meow-rs/blob/main/docs/ss-listener.md));
  a build without it fails `-t`/startup rather than silently skipping the
  port.
- **`anytls`** — AnyTLS server inbound (mihomo/Clash Meta compatible), TLS
  via BoringSSL or an explicit `allow-insecure: true` plaintext opt-in.
  Sessions multiplex TCP streams and udp-over-tcp (UoT v2) datagrams, all
  routed through the normal rules engine — the authenticated `users:` name
  is available to `IN-USER`, and `IN-TYPE,ANYTLS` matches the inbound.
  Behind the `listener-anytls` cargo feature (`full`, not `minimal`); a
  build without it fails `-t`/startup rather than silently skipping the
  port.

  ```yaml
  listeners:
    - name: anytls-in
      type: anytls
      listen: 0.0.0.0           # or "127.0.0.1:8443, [::1]:8443"
      port: 8443
      users:
        alice: her-password
        bob: his-password
      certificate: /path/to/cert.pem   # both files or both inline PEM
      private-key: /path/to/key.pem
      # padding-scheme: "stop=8\n0=30-30\n100=400-400"
      # allow-insecure: true           # plaintext mode — no TLS material
  ```

  `listen` may carry several comma-separated addresses — all of them bind
  atomically (one failure releases every socket) and share the
  `max-connections` quota; `GET /listeners` reports them under
  `addresses`. `enable: false` and `udp: false` are hard errors (an
  anytls entry is always enabled and always UDP-capable); unsupported
  `client-auth-*`/`ech-key`/`shadow-tls`/`res-tls`/`jls-config` settings
  are rejected rather than silently ignored. See
  [docs/specs/listener-anytls.md](https://github.com/meow-rs/meow-rs/blob/main/docs/specs/listener-anytls.md)
  for the full contract.
- **`vless`** — VLESS server inbound for XTLS `xtls-rprx-vision` clients.
  The outer transport is either standard TLS 1.3 (`certificate` +
  `private-key`, optional `alpn`) or REALITY (`reality-config`). TCP uses
  Vision padding with independent raw-passthrough switching; UDP is XUDP
  inside the same connection. There is no plaintext, fallback-chain,
  WebSocket/gRPC, generic Mux.Cool TCP, or VLESS-Encryption server mode.
  Behind the `listener-vless` cargo feature (`full`, not `minimal`); a build
  without it fails `-t`/startup rather than silently skipping the port.

  ```yaml
  listeners:
    - name: vision-in
      type: vless
      listen: "0.0.0.0,::"       # multi-address entries bind atomically
      port: 443
      reality-config:
        dest: "www.example.com:443"
        private-key: "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo"  # example only
        short-id: ["0123456789abcdef"]
        server-names: ["www.example.com"]
        # mimic: {}                  # optional; default is dial-first v2 mirroring
      users:
        - username: alice          # list form — not username: uuid mapping
          uuid: "71884bd4-d6a0-4e19-9895-3e1d8b469317"
          flow: xtls-rprx-vision   # exact; no `-udp443` server suffix
  ```

  For standard TLS, replace `reality-config` with `certificate` and
  `private-key` (both file paths or both inline PEM). One security mode is
  required and the two modes are mutually exclusive. Wrong UUIDs close
  without a response or target dial; unauthenticated REALITY-looking or
  ordinary TLS traffic is transparently relayed to the fixed cover `dest`.
  `reality-config.require-x25519mlkem768: true` also cover-relays a hello that
  has no usable X25519MLKEM768 share, including an otherwise valid classical
  REALITY client (under the default `mimic.mode: dial-first`, the cover `dest`
  must itself negotiate `X25519MLKEM768`; if `dest` selects classical `X25519`,
  mirroring rejects the ServerHello pre-commit and cover-relays to `dest`). The
  default is off, so older clients still complete.
  REALITY v2 defaults to `mimic.mode: dial-first`: accepting a connection may
  start one bounded cover-target dial before the ClientHello is complete, and
  authenticated compatible connections reuse that connection to mirror the
  target handshake-record envelope. Mirroring waits out a bounded quiet
  window before committing — an idle-gap budget, not a correctness guarantee
  — which is the designed per-connection setup cost of shape capture (a
  ~15 ms floor by default on low-latency paths);
  `quiescence-min-ms`/`quiescence-max-ms` tune only its bounds, and the
  validated 5 ms floor is a target-specific canary setting rather than a
  general recommendation. Set `mimic.mode: off` and restart to keep
  the v1 behavior in which authenticated clients never dial `dest`; there is
  no automatic v2-to-v1 downgrade, and `off` is not shape-equivalent to
  mihomo's REALITY, which still mirrors target record lengths. The authenticated username is available to `IN-USER`, and `IN-TYPE,VLESS`
  matches the inbound alongside `IN-NAME`, `IN-PORT`, or a listener
  `proxy:`/`rule:` override. See
  [docs/specs/listener-vless.md](https://github.com/meow-rs/meow-rs/blob/main/docs/specs/listener-vless.md)
  and the [migration guide](https://github.com/meow-rs/meow-rs/blob/main/docs/migration-from-go-mihomo.md#vless-vision-server-inbound-listeners-type-vless)
  for traps such as `reality-config` versus `reality-opts`, empty short IDs,
  `target`/`xver`, and GlobalID.
- **`wireguard`** — static multi-peer WireGuard responder inbound (one UDP
  socket per listener, inner TCP/UDP routed through the normal rules engine,
  `allowed-ips` inner-source ACL). Behind the `listener-wireguard` cargo feature
  (`full`, not `minimal`). See
  [docs/specs/proxy-wireguard-server.md](https://github.com/meow-rs/meow-rs/blob/main/docs/specs/proxy-wireguard-server.md).
- **`tun`** (either top-level `tun:` or a flat-form `listeners:` `type: tun`
  entry, at most one effective TUN per config) — L3 TUN inbound behind the
  `listener-tun` cargo feature (`full`, not `minimal`). On Windows this is a
  Wintun adapter and is the transparent-proxy path. See
  [Transparent Proxy](./transparent-proxy) and
  [docs/tun.md](https://github.com/meow-rs/meow-rs/blob/main/docs/tun.md#named-listeners-type-tun-entries).

## Inbound authentication

HTTP and SOCKS5 inbounds can require credentials. Define them at the top level (they apply
to all auth-capable listeners):

```yaml
authentication:
  - "alice:secret"
  - "bob:hunter2"
skip-auth-prefixes:
  - 127.0.0.1/8
  - 192.168.1.0/24
```

Connections from `skip-auth-prefixes` bypass auth. The authenticated username is available
to the `IN-USER` rule. See [Authentication](./authentication) for details.

## Routing by inbound

Three rule types let you route based on *where a connection came in*:

- `IN-PORT` — the listener port.
- `IN-NAME` — the listener `name`.
- `IN-TYPE` — `HTTP` / `HTTPS` / `SOCKS5` / `TPROXY` / `INNER` / `ANYTLS` / `VLESS`.

```yaml
rules:
  - IN-NAME,gateway,Proxy
  - IN-TYPE,SOCKS5,DIRECT
```

## Inspecting listeners

`GET /listeners` returns the active listeners with their name, type, port, and bind
address; `tproxy` entries additionally report `firewall` (whether meow manages
the redirect rules or they are externally owned). For [ephemeral listeners](#ephemeral-ports)
the reported port is the actual OS-assigned one, not the configured `0`. See the
[REST API reference](../reference/rest-api).
