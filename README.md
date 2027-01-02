<div align="center">
  <img src="https://meow-rs.github.io/meow-rs/logo.png" alt="meow-rs — a ginger cat peeking over a wall" width="160">
</div>

# meow-rs

A Rust implementation of the [mihomo](https://github.com/MetaCubeX/mihomo) (Clash Meta) proxy kernel. It provides rule-based tunneling across multiple proxy protocols, transparent proxy and TUN, DNS (FakeIP, snooping, DoH/DoT/DoQ), Surge-compatible modules (MITM, scripts, HTTP capture), a persistent logbook and traffic ledger, a REST API, and a built-in web UI.

Beyond mihomo, meow keeps [`dialer-proxy` chains](#dialer-proxy-chains) working when a member of the dialer group can pass its URL test but not reach the chained server, and keeps both a persistent [logbook](#logbook) of engine events (reloads, provider failures, crashes, chained nodes going down) and a daily [traffic ledger](docs/adr/0015-traffic-ledger.md) (62-day retention) across restarts.

## Apps

meow-rs is the engine of the meow apps:

- **Android** -- [meow-android](https://github.com/meow-rs/meow-android): [Google Play](https://play.google.com/store/apps/details?id=io.github.madeye.meow), [GitHub Releases](https://github.com/meow-rs/meow-android/releases/latest)
- **iOS, iPadOS and Apple TV** -- [meow-ios](https://github.com/meow-rs/meow-ios): [App Store](https://apps.apple.com/us/app/meow-smart-vpn/id6778303404), [TestFlight public beta](https://testflight.apple.com/join/HSptQN3h)
- **Homebrew CLI** -- `brew install meow` installs both `meow` and `meow-cli`

## Features

### Proxy Protocols
- **Shadowsocks** -- TCP and UDP relay, AEAD, AEAD-2022 and stream ciphers, built-in SIP003 plugins (`simple-obfs`, `v2ray-plugin`, `gost-plugin`, `shadow-tls`, `restls`, `jls`, `kcptun`, `ech-tls-tunnel`), and `sing-mux` (`smux`/`yamux`/`h2mux` + Brutal)
- **Trojan** -- TLS 1.2/1.3 (BoringSSL), raw TCP and WebSocket (WSS) transports, native UDP relay, `sing-mux` (`smux`/`yamux`/`h2mux` + Brutal), SNI, optional skip-cert-verify
- **Hysteria2** -- QUIC-based TCP and UDP relay, Salamander and Gecko obfs, port hopping, down bandwidth auth hint, SNI, skip-cert-verify, and certificate pinning
- **TUIC** -- TUIC v5 outbound over QUIC on the same vendored BoringSSL (`uuid` + `password`, TLS 1.3 exporter auth, TCP, UDP in `native`/`quic`/`udp-over-stream` v2, 0-RTT, heartbeat; `tuic` feature, in `full`, not `minimal`) — see [docs/tuic.md](docs/tuic.md)
- **VLESS** -- Plain VLESS, XTLS-Vision, REALITY, and post-quantum Encryption (`mlkem768x25519plus`); TLS, WebSocket, gRPC, H2, HTTPUpgrade, and XHTTP (`stream-one` / `stream-up` / `packet-up` over HTTP/2 or HTTP/3 with `xhttp-h3`, HTTP/1.1-only unsupported, mixed `[h2, http/1.1]` narrowed to h2) transports; `Mux.Cool` and `sing-mux` (`smux`/`yamux`/`h2mux` + Brutal) multiplexing
- **VMess** -- AEAD VMess outbound with TCP/WebSocket transports and `Mux.Cool` / `sing-mux` (`smux`/`yamux`/`h2mux` + Brutal) multiplexing
- **HTTP** -- HTTP CONNECT outbound proxy with optional TLS and basic auth
- **SOCKS5** -- SOCKS5 outbound proxy (TCP CONNECT and UDP ASSOCIATE) with optional TLS and auth
- **Snell** -- v3/v4/v5/v6 TCP, UDP-over-TCP, optional HTTP/TLS obfs (v3–v5); v4–v6 connection reuse; v6 `default` / `unshaped` / `unsafe-raw` modes
- **AnyTLS** -- AnyTLS outbound plus `listeners: type: anytls` server inbound (v1/v2 sessions, multi-user, multi-address bind, UDP-over-TCP v2; `anytls`/`listener-anytls` features, in `full`, not `minimal`)
- **WireGuard** -- Userspace WireGuard client (vendored `boringtun` Noise over `smoltcp`, Cloudflare WARP `reserved`, TCP and UDP, plus `listeners: type: wireguard` server inbound; `wireguard`/`listener-wireguard` features, in `full`, not `minimal`)
- **Tailscale** -- Pure-Rust Tailscale and Headscale mesh peer (`type: tailscale` outbound + inline `inbound: true` or `listeners: type: tailscale` responder, TS2021 control plane, Magicsock DISCO direct UDP + DERP v2 relay, MagicDNS/Split-DNS, `TAILSCALE` rule; `tailscale`/`listener-tailscale` features, in `full`, not `minimal`) — see [docs/specs/tailscale.md](docs/specs/tailscale.md)
- **Cloudflare WARP MASQUE** -- `type: masque` outbound: HTTP/3 `cf-connect-ip`, QUIC DATAGRAM inner IP carriage, mutual-TLS client key plus server SPKI pin, TCP and optional UDP through the embedded smoltcp stack (`masque` feature, in `full`, not `minimal`)
- **TrustTunnel** -- Opt-in HTTP/2 (`trusttunnel`) and HTTP/3 (`trusttunnel-h3`) client outbound (not in `full` or `minimal` by default; see [docs/specs/proxy-trusttunnel.md](docs/specs/proxy-trusttunnel.md))
- **Direct / Reject / Rematch / DNS** -- Direct dial, connection drop (`REJECT` / `REJECT-DROP`), `type: rematch` multi-pass rule routing, and `type: dns` in-process resolver leaf

### TLS & Privacy
- **ECH (Encrypted Client Hello)** -- DNS-based ECH config fetching from HTTPS/SVCB records and inline configs via BoringSSL
- **uTLS Fingerprinting** -- Chrome, Firefox, Safari, iOS, Android, Edge profiles to bypass TLS fingerprint detection
- **BoringSSL** is the single crypto library for the whole app. Every proxy handshake, health check, DoT/DoH upstream, internal HTTP(S) fetch (uTLS fingerprints and ECH included), and QUIC transport (Hysteria2, TUIC v5, MASQUE, TrustTunnel HTTP/3, and DoQ/DoH3) shares one vendored BoringSSL; rustls is not used at runtime.

### Modules (Surge-compatible), MITM, and HTTP Capture

The default `full` build loads Surge modules, applies rules and header rewrites, and runs `http-request` and `http-response` scripts (using QuickJS-NG on Linux and JavaScriptCore on macOS and iOS). For a smaller build with rules, MITM, and rewrites only, use `--no-default-features --features minimal,surge-module-core`, and add `http-capture` if you also want the recorder.

List trusted HTTP(S) module URLs in one array. Meow applies their rules in order before the profile's own rules and refreshes each module every 24 hours.

```yaml
module: ["https://example.org/first.sgmodule", "https://example.org/second.sgmodule"]
```

For HTTPS, set `mitm.ca-p12` to the Base64-encoded PKCS#12 containing your CA certificate and private key, and `mitm.ca-passphrase` to its passphrase. Both are plain strings that can be copied straight from a Surge profile. Keep the profile private and trust the public CA certificate on the test client.

Meow terminates TLS for matching hosts, verifies the origin certificate, and processes HTTP/1.1. The first matching hostname wins, so put exclusions before wildcards.

```yaml
mixed-port: 7890
external-controller: 127.0.0.1:9090
secret: "replace-with-a-random-controller-secret"
mitm:
  # Uncomment and fill in both strings to use an existing CA.
  # ca-p12: "<Base64 PKCS#12>"
  # ca-passphrase: "<passphrase>"
  hostname: [api.example.org]
script:
  - 'reply = type=http-response, pattern=^https://api\.example\.org/probe, script-path=reply.js, requires-body=true'
rules: [ "MATCH,DIRECT" ]
```

Use `meow` and `meow-cli` from the same release. To create a new CA, leave both fields commented out as shown above and run `generate`, which writes both strings directly into the profile; reload the profile afterward. If you already configured a CA, start with `install`.

```sh
meow-cli -f ./config.yaml mitm generate
meow-cli -f ./config.yaml mitm install
```

Installation trusts the CA for the current user on macOS and Windows, and system-wide on supported Linux distributions. To trust it for a single test instead, export the certificate with `meow-cli -f ./config.yaml mitm export meow.crt` and pass `--cacert meow.crt` to `curl`. See [profile paths and trust stores](website/guide/meow-cli.md#mitm-certificates).

For a JSON test endpoint, put this `reply.js` next to the profile and replace `api.example.org` in the profile and commands with your test host.

```js
const data = JSON.parse($response.body);
data.probe = "verified";
$done({body: JSON.stringify(data)});
```

**HTTP Capture** is off by default. Set a non-empty controller `secret`, then open **HTTP Capture** in the built-in web UI or use `meow-cli`. Plain HTTP through the HTTP or mixed proxy needs only the listener and an authenticated controller, while HTTPS capture also requires a matching MITM rule. Each entry shows the original request, the upstream request, the origin response, and the post-script response, linked to script events by request ID.

```sh
meow-cli script list
meow-cli capture start --host api.example.org --keyword /probe
# Send the test request through the mixed proxy from a client that trusts the CA.
curl --http1.1 --proxy http://127.0.0.1:7890 https://api.example.org/probe
meow-cli capture stop
meow-cli capture list
meow-cli capture show 0
meow-cli script logs
meow-cli capture export > probe.ndjson
meow-cli capture clear
```

Capture defaults are 180 seconds, 100 requests, an 8 MiB session budget (4 MiB on iOS), and 64 KiB per body preview (`--body-bytes 0` records headers only). Common credentials and cookies are redacted, though URLs, other headers, and bodies can still contain secrets. Sessions stay in memory until cleared, replaced, or the daemon exits; run `meow-cli capture save` before clearing to persist a stopped session (up to five saved archives are kept on disk).

See [Surge configuration and script APIs](docs/specs/surge-modules.md) and [HTTP Capture limits, storage and API](docs/specs/surge-modules.md#http-capture).

### Proxy Groups
- **Selector** -- Manual proxy selection via REST API or web UI
- **URLTest** -- Automatic selection based on latency with tolerance threshold
- **Fallback** -- Automatic failover to first alive proxy
- **LoadBalance** -- Round-robin or consistent-hashing distribution
- **Relay** -- Chained proxy tunneling through multiple hops

### Dialer-Proxy Chains

`dialer-proxy` (mihomo-compatible) dials a node's own connection through another proxy or group, for example to reach your own server through an airport node:

```yaml
proxies:
  - name: home
    type: snell
    server: home.example.com
    port: 8443
    psk: "your-psk"
    version: 4
    dialer-proxy: fast   # reach home's server through a member of `fast`

proxy-groups:
  - name: fast
    type: url-test
    proxies: [hk-01, hk-02, jp-01]
    url: http://www.gstatic.com/generate_204
    interval: 300
```

meow keeps such chains up and shows what they do:

- **Skips members that cannot reach the chained server** -- a member of a `url-test`, `fallback` or `load-balance` dialer group can pass the group's URL test and still be unable to reach `home`'s server, for example when an airport's audit rules drop the port. meow notices when two chains in a row through that member close before any reply, and probes the chain itself after each health check, then routes the chain around the member until it works again; the group's other traffic keeps its normal pick. On by default, no config, no mihomo equivalent
- **Keeps the chained node in its group** -- with `home` first in a `fallback` group, a failing front hop no longer moves traffic off `home`: a `url-test` dialer group keeps `home`'s chains on the member that last carried them instead of following its fastest member, a health check of `home` that fails is checked again through up to 3 other members before `home` counts as down, and a member refusing the connection counts against that member, not `home`
- **Traffic per hop** -- `GET /statistics` credits the group member that carries the front hop, TCP and UDP, so the node in the middle of a chain shows its traffic too; the totals still count each connection once
- **Connection notes name the hop** -- with `connection-notes: true`, `GET /connections/{id}` shows which member carried the chain, e.g. `Dialing home.example.com:8443 via dialer-proxy fast → HK-01 (Vless)`, one note per hop when chains nest
- **UDP through chains** -- Shadowsocks UDP, SOCKS5 UDP ASSOCIATE and domain targets ride the front proxy's own UDP relay; a front without UDP fails the dial instead of leaking around the chain
- **Provider nodes too** -- `dialer-proxy` on proxy-provider nodes, the provider-level field and `override.dialer-proxy` follow mihomo's precedence

### Logbook

A persistent record of the engine events worth reading later, like Surge's Logbook (a meow extension; mihomo has none). `/logs` only streams to a client that is connected at the time; the logbook keeps:

- starts and stops, and runs that ended without a clean stop (a crash, a kill, a power cut)
- config reloads and API edits, with the error when a reload is rejected
- subscription, proxy-provider, rule-provider and geodata updates, and their failures
- listeners that did not start, and outbound interface changes
- `dialer-proxy` chains moving to another member, and chained nodes that went down: their health check failed through every member tried, or their dials failed until a group took them down between health checks

Repeats of a failure fold into one entry with a count: a provider that fails every minute for a day is one entry with a count of 1440. Entries live in an SQLite database under `<home>/logbook/` for 7 days (up to 2 MiB) and survive restarts and crashes. `GET /logbook` filters by level, kind and subject, pages back with `before` and polls with `since`, and a client app in another process can read the database directly. The logbook never records where user traffic goes, and records rule edits by index, not rule text.

```bash
# The 20 newest warnings and errors
curl 'http://127.0.0.1:9090/logbook?level=warning&limit=20'
```

In the standalone `meow` CLI (`full` builds), `logbook` defaults to `enable: true` when at least one `external-controller*` endpoint is configured and `enable: false` when running headless (`logbook: {enable: true|false}` overrides either default; `minimal` builds omit it). The companion daily **traffic ledger** (62-day retention, `GET|DELETE /traffic/ledger`, `<home>/traffic/traffic.db`, [ADR-0015](docs/adr/0015-traffic-ledger.md)) follows the same `traffic-ledger: {enable: true|false}` default and `full`-only gating. The logbook schema and every event kind are in [ADR-0014](docs/adr/0014-logbook.md).

### Rule Engine
| Rule | Example | Description |
|------|---------|-------------|
| DOMAIN | `DOMAIN,google.com,Proxy` | Exact domain match |
| DOMAIN-SUFFIX | `DOMAIN-SUFFIX,google.com,Proxy` | Domain and subdomains |
| DOMAIN-KEYWORD | `DOMAIN-KEYWORD,google,Proxy` | Substring match |
| DOMAIN-REGEX | `DOMAIN-REGEX,^ads?\.,Proxy` | Regex pattern |
| DOMAIN-WILDCARD | `DOMAIN-WILDCARD,*.example.com,Proxy` | Wildcard domain pattern |
| IP-CIDR / IP-CIDR6 | `IP-CIDR,10.0.0.0/8,DIRECT,no-resolve` | Destination IP range |
| IP-SUFFIX | `IP-SUFFIX,0.0.0.1/8,Proxy` | Destination IP suffix bits |
| SRC-IP-CIDR | `SRC-IP-CIDR,192.168.0.0/16,DIRECT` | Source IP range |
| SRC-IP-SUFFIX | `SRC-IP-SUFFIX,0.0.0.1/8,DIRECT` | Source IP suffix bits |
| SRC-GEOIP | `SRC-GEOIP,CN,DIRECT` | Source GeoIP lookup |
| IP-ASN | `IP-ASN,15169,Proxy` | Destination ASN lookup |
| SRC-IP-ASN | `SRC-IP-ASN,15169,DIRECT` | Source ASN lookup |
| DST-PORT | `DST-PORT,80,443,8080,Proxy` | Destination port(s) |
| SRC-PORT | `SRC-PORT,1234,DIRECT` | Source port(s) |
| NETWORK | `NETWORK,udp,Proxy` | TCP or UDP |
| PROCESS-NAME | `PROCESS-NAME,curl,DIRECT` | Process name (plus `PROCESS-NAME-REGEX`, `PROCESS-NAME-WILDCARD`) |
| PROCESS-PATH | `PROCESS-PATH,/usr/bin/curl,DIRECT` | Process path (plus `PROCESS-PATH-REGEX`, `PROCESS-PATH-WILDCARD`) |
| GEOIP | `GEOIP,CN,DIRECT,no-resolve` | MaxMind GeoIP lookup |
| GEOSITE | `GEOSITE,cn,DIRECT` | MetaCubeX `.mrs` geosite database |
| RULE-SET | `RULE-SET,ads,REJECT` | Rule provider lookup |
| TAILSCALE | `TAILSCALE,tailnet,tailnet` | Destination inside a configured Tailscale tailnet |
| DSCP | `DSCP,46,Proxy` | IP DSCP field |
| IN-PORT | `IN-PORT,7890,Proxy` | Inbound listener port |
| IN-NAME | `IN-NAME,mixed,Proxy` | Inbound listener name |
| IN-TYPE | `IN-TYPE,SOCKS5,Proxy` | Inbound listener protocol |
| IN-USER | `IN-USER,alice,Proxy` | Authenticated inbound user |
| UID | `UID,1000,DIRECT` | Process UID (Linux) |
| SUB-RULE | `SUB-RULE,LOCAL-BYPASS` | Named rule subset |
| REMATCH-NAME | `REMATCH-NAME,stage1,Proxy` | Marker stamped by `type: rematch` outbound |
| MATCH | `MATCH,Proxy` | Catch-all fallback |

Logic composition rules (`AND`, `OR`, `NOT`) are also supported for combining conditions (37 rule types total).

### DNS
- UDP and TCP DNS server with configurable listen address
- Main, fallback (`fallback-filter`), `default-nameserver`, `proxy-server-nameserver`, and `direct-nameserver` groups
- Encrypted and system upstreams: UDP, TCP, DoT (`tls://`), DoH (`https://`, HTTP/2 and HTTP/3 via `prefer-h3`/`?h3=`), DoQ (`quic://`), and OS `system` resolvers
- Per-domain `nameserver-policy`, `hosts` / `use-system-hosts`, `respect-rules`, and ordered local `response-rules`
- **FakeIP** (`enhanced-mode: fake-ip`) with `fake-ip-filter` (including `rule-set:` / `geosite:` imports) and persistence
- **DNS snooping** (`redir-host`) -- reverse IP→domain lookup table for transparent proxy hostname recovery
- Response caching and in-flight request deduplication

### Inbound Listeners
- **Mixed** -- Auto-detects HTTP or SOCKS5 on a single port
- **HTTP Proxy** -- HTTP CONNECT and plain HTTP forwarding
- **SOCKS5** -- SOCKS5 (TCP and UDP ASSOCIATE) with optional authentication
- **Transparent Proxy (TProxy) & Redir** -- Kernel-level traffic interception via nftables (Linux) or pf (macOS), plus user-managed `redir` and UDP TPROXY on Linux
- **TUN / Wintun** -- L3 inbound (top-level `tun:` or named `listeners: type: tun`). On Windows this is a [Wintun](https://www.wintun.net/) adapter and is the transparent-proxy path; official Windows zips ship `wintun.dll` beside `meow.exe`, and the binary also embeds a copy to extract if the sidecar is missing
- **Shadowsocks** -- `listeners: type: shadowsocks` server inbound (TCP and UDP; `listener-shadowsocks` feature, in `full`, not `minimal`). See [docs/ss-listener.md](docs/ss-listener.md)
- **WireGuard** -- `listeners: type: wireguard` multi-peer responder inbound (`listener-wireguard` feature, in `full`, not `minimal`). See [docs/specs/proxy-wireguard-server.md](docs/specs/proxy-wireguard-server.md)
- **Tailscale** -- `listeners: type: tailscale` (or `inbound: true` on `proxies: type: tailscale`) userspace AnyIP responder inbound (`listener-tailscale` feature, in `full`, not `minimal`). See [docs/specs/tailscale.md](docs/specs/tailscale.md)
- **AnyTLS** -- mihomo-compatible `type: anytls` server inbound (TLS via BoringSSL or explicit `allow-insecure` plaintext opt-in, multi-user `users:`, comma-separated multi-address `listen`, UDP-over-TCP v2 through the rules engine). See [docs/specs/listener-anytls.md](docs/specs/listener-anytls.md)
- **VLESS Vision** -- `listeners: type: vless` server inbound terminating `xtls-rprx-vision` (TCP + XUDP) over TLS 1.3 or REALITY v2 (`listener-vless` feature, in `full`, not `minimal`). See [docs/specs/listener-vless.md](docs/specs/listener-vless.md)

### Transparent Proxy
Intercept local traffic without per-app proxy configuration.

- **Windows**: Wintun TUN adapter (`tun:`). Requires an elevated process and `wintun.dll` next to `meow.exe` (included in official zips). Fake-IP DNS capture; see [docs/tun.md](docs/tun.md).
- **Linux / macOS**: Managed host `output`-chain `nftables` redirect via `listeners: type: tproxy` or user-managed real TCP TPROXY via `tproxy-port` (Linux); managed `pf` anchor via `tproxy-port` (macOS). See [docs/tproxy-gateway.md](docs/tproxy-gateway.md) and [docs/tproxy-macos.md](docs/tproxy-macos.md)
- **Loop avoidance (tproxy)**: SO_MARK on outbound DIRECT sockets (Linux), UID-based bypass (macOS), plus IP bypass for upstream proxy servers
- **Protocol sniffing (`sniffer:`)**: Peek at TLS ClientHello (SNI) and plain HTTP `Host` headers on TCP, plus QUIC Initial (SNI) on TUN UDP, to recover hostnames
- **DNS snooping**: Reverse IP→domain lookup from recent DNS queries for non-TLS traffic
- **RAII firewall guard**: Managed tproxy rules automatically cleaned up on shutdown (SIGINT/SIGTERM)
- Configurable via `tun:`, `listeners: type: tproxy`, `tproxy-port`, `routing-mark`, and `sniffer:` (the deprecated `tproxy-sni` alias remains accepted) in YAML

The built-in firewall transparently proxies the **host's own** traffic. To build a **LAN gateway** that forwards and proxies *other* devices' traffic, see [docs/tproxy-gateway.md](docs/tproxy-gateway.md).

### Web Dashboard

Built-in web UI served at `http://<api-addr>/ui` (or replace it with a static third-party dashboard such as metacubexd/zashboard via `external-ui`, `external-ui-name`, and `external-ui-url` + `POST /upgrade/ui`):

- **Overview** -- Routing mode selector, live TUN toggle, active listeners, memory and traffic stats
- **Proxies** -- Click-to-switch selector groups, view all proxy group members
- **Connections** -- Filter active TCP/UDP flows by host, IP, rule, chain, or process, and close individual or all connections
- **HTTP Capture** -- Filter by host and URL, inspect headers and body previews, compare script changes, export NDJSON and manage saved sessions
- **Rules** -- Add/delete/reorder rules with drag-and-drop, hit counters, pagination, and search/filter
- **Logs** -- Live structured WebSocket log stream with level selector, text filter, and pause/clear controls
- **DNS** -- Run live DNS queries (`A`, `AAAA`, `CNAME`, `HTTPS`, `MX`, `TXT`, `SRV`, `NS`) and flush DNS or FakeIP caches
- **Subscriptions** -- Add/refresh/delete Clash YAML subscription URLs (auto-cached to disk)
- **Proxy Groups** -- Create/delete selector, url-test, and fallback groups

### Subscription Management
- Fetch and import Clash YAML subscriptions (proxies, groups, rules)
- Auto-save to disk -- cached data loads on restart without re-fetching
- Background refresh on configurable intervals
- Multi-pass group resolution for inter-group references

### REST API

Served over `external-controller` (HTTP), `external-controller-tls` (HTTPS / HTTP/2), `external-controller-unix` (Unix domain socket), or `external-controller-pipe` (Windows named pipe).

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | GET | Greeting (`{"hello":"meow"}`) |
| `/version` | GET | Version info |
| `/proxies` | GET | List all proxies |
| `/proxies/{name}` | GET/PUT/DELETE | Get, switch, or unfix proxy |
| `/proxies/{name}/delay` | GET | Run an on-demand delay probe |
| `/proxies/{name}/chain-health` | GET | Probe a proxy chained through each member of a dialer group |
| `/group` | GET | List proxy groups |
| `/group/{name}` | GET | Get group detail |
| `/group/{name}/delay` | GET | Run a group delay probe |
| `/rules` | GET/POST/PUT | List, replace, or update rules |
| `/rules/append` | POST | Append a single rule |
| `/rules/disable` | PATCH | Enable or disable rules by index |
| `/rules/{index}` | DELETE | Delete rule at index |
| `/rules/reorder` | POST | Reorder rules |
| `/connections` | GET/DELETE | Active TCP and UDP connections (GET also supports WS upgrade) |
| `/connections/{id}` | GET/DELETE | Get a connection with its notes, or close it |
| `/scripts`, `/scripts/logs` | GET | Active HTTP hooks and recent MITM/script diagnostics |
| `/capture` | GET/POST | Inspect or start an HTTP capture session |
| `/capture/{id}/stop`, `/capture/{id}/save` | POST | Freeze or archive a session |
| `/capture/{id}/{index}` | GET | Inspect one exchange |
| `/capture/{id}` | DELETE | Clear the current session |
| `/capture/saved`, `/capture/saved/{id}`, `/capture/saved/{id}/{index}` | GET | List archives, inspect a saved session or read one entry |
| `/capture/saved/{id}` | DELETE | Delete a saved session |
| `/configs` | GET/PATCH/PUT | Get config, patch live settings, or reload config |
| `/traffic` | GET | Upload/download statistics (also supports WS upgrade) |
| `/traffic/ledger` | GET/DELETE | Persistent daily traffic totals by host, app, policy, and interface (or clear) |
| `/statistics` | GET | Upload/download totals since start, per proxy |
| `/storage/{key}` | GET/PUT/DELETE | Dashboard JSON key-value store (`ui-storage.json`) |
| `/logs` | GET | Runtime log stream (HTTP streaming or WS upgrade) |
| `/logbook` | GET/DELETE | Persistent event record (`?level=`, `?kind=`, `?subject=`, `?before=`, `?since=`, `?limit=`), or clear it |
| `/memory` | GET | Runtime memory stream (HTTP streaming or WS upgrade) |
| `/metrics` | GET | Prometheus metrics |
| `/dns/query` | GET/POST | Direct DNS query |
| `/dns/results` | GET | DNS cache dump (`?search=`, `?limit=`) |
| `/cache/dns/flush` | POST | Flush DNS cache |
| `/cache/fakeip/flush` | POST | Flush fake-IP mappings |
| `/listeners` | GET | List configured named listeners |
| `/tailscale`, `/tailscale/{name}` | GET | List Tailscale/Headscale nodes or inspect a node |
| `/tailscale/{name}/login`, `/tailscale/{name}/logout` | POST | Start interactive login or log out a Tailscale node |
| `/tailscale/{name}/exit-node` | PUT | Select or clear a Tailscale exit node |
| `/tailscale/{name}/ping` | POST | Probe a Tailscale peer over DISCO / DERP |
| `/providers/proxies` | GET | List proxy providers |
| `/providers/proxies/{name}` | GET/PUT | Get or refresh a proxy provider |
| `/providers/proxies/{name}/healthcheck` | GET | Run provider health check |
| `/providers/proxies/{provider}/{proxy}` | GET | Get a specific proxy in a provider |
| `/providers/proxies/{provider}/{proxy}/healthcheck` | GET | Run health check for a specific proxy |
| `/providers/rules` | GET | List rule providers |
| `/providers/rules/{name}` | GET/PUT | Get or refresh a rule provider |
| `/upgrade/ui` | POST | Download or refresh the configured `external-ui` bundle (`full` builds; disabled on mobile) |
| `/api/config/save` | POST | Save running config to disk |
| `/api/subscriptions` | GET/POST | List or add subscriptions |
| `/api/subscriptions/{name}` | DELETE | Delete subscription |
| `/api/subscriptions/{name}/refresh` | POST | Refresh subscription |
| `/api/proxy-groups` | GET/POST | List or create proxy groups |
| `/api/proxy-groups/{name}` | PUT/DELETE | Update or delete proxy group |
| `/api/proxy-groups/{name}/select` | PUT | Switch selector proxy |
| `/ui` | GET | Built-in or external web UI |

### Tunnel
- Three routing modes: **Rule**, **Global**, **Direct**
- Bidirectional TCP relay and UDP NAT session tracking
- Per-connection traffic statistics with connection lifecycle management

## Benchmarks

Side-by-side against upstream Go mihomo on the same host (Apple M4 arm64, macOS 15.8.3, loopback `127.0.0.1`), driving a mixed listener on port `17890` and a fake-IP DNS server on UDP port `15353`. The direct and proxied-outbound tables report the median of three runs on an idle host (`meow-rs v0.34.0` vs `mihomo v1.19.36`); the server-inbound table reports three alternating rounds for the five TCP rows (`fc409e84` `meow-rs v0.32.0` vs `mihomo v1.19.35`) and three rounds on `meow-rs v0.34.0` for WireGuard and Tailscale (1,500 pooled latency iterations per row). Reproduce the standard suite with `bash bench.sh` (auto-downloads the latest Go mihomo release).

### Direct (`mode: direct`) and DNS

| Metric | mihomo (Go) v1.19.36 | meow-rs v0.34.0 | Delta |
|--------|----------------------|-----------------|-------|
| Binary size (stripped) | 59.8 MB | **13.5 MB** | **−77%** |
| RSS idle | 31.6 MB | **10.2 MB** | **−68%** |
| RSS under load (peak) | 43.8 MB | **22.9 MB** | **−48%** |
| TCP throughput, 64 MB×1 | 57.35 Gbps | **62.40 Gbps** | **+9%** |
| TCP throughput, 1 MB×10 | 41.49 Gbps | **44.02 Gbps** | **+6%** |
| TCP throughput, 4 KB×10000 | 1.89 Gbps | 1.88 Gbps | −1% |
| Latency p50 (connect + 1 B echo) | 140 µs | **134 µs** | **−4%** |
| Latency p95 | 156 µs | **146 µs** | **−6%** |
| Latency p99 | 171 µs | **153 µs** | **−11%** |
| Connections/sec (10 s, concurrency 64) | 792 /s | **816 /s** | **+3%** |
| DNS QPS (50% cache hit) | 35,703 | **42,205** | **+18%** |
| DNS p99 latency | 41 µs | **37 µs** | **−10%** |

### Proxied outbound (`SOCKS5 → VLESS → sing-box 1.14.11`)

| Metric | mihomo (Go) v1.19.36 | meow-rs v0.34.0 | Delta |
|--------|----------------------|-----------------|-------|
| RSS idle | 32.2 MB | **11.6 MB** | **−64%** |
| RSS under load (peak) | 47.2 MB | **23.3 MB** | **−51%** |
| TCP throughput, 64 MB×1 | 45.27 Gbps | **49.95 Gbps** | **+10%** |
| TCP throughput, 1 MB×10 | 28.80 Gbps | 24.65 Gbps | −14% |
| TCP throughput, 4 KB×10000 | 1.23 Gbps | 1.21 Gbps | −2% |
| Latency p50 (connect + 1 B echo) | 199 µs | 203 µs | +2% |
| Latency p95 | 224 µs | 230 µs | +3% |
| Latency p99 | 314 µs | **263 µs** | **−16%** |
| Connections/sec (10 s, concurrency 64) | 528 /s | **534 /s** | **+1%** |

### Proxied outbound (`SOCKS5 → WireGuard → sing-box 1.14.11`)

| Metric | mihomo (Go) v1.19.36 | meow-rs v0.34.0 | Delta |
|--------|----------------------|-----------------|-------|
| RSS idle | 36.6 MB | **12.2 MB** | **−67%** |
| RSS under load (peak) | 204.2 MB | **40.3 MB** | **−80%** |
| TCP throughput, 64 MB×1 | 2.00 Gbps | **2.70 Gbps** | **+35%** |
| TCP throughput, 1 MB×10 | 1.93 Gbps | **2.35 Gbps** | **+21%** |
| TCP throughput, 4 KB×10000 | 0.54 Gbps | 0.50 Gbps | −7% |
| Latency p50 (connect + 1 B echo) | 286 µs | **278 µs** | **−3%** |
| Latency p95 | 318 µs | **306 µs** | **−4%** |
| Latency p99 | 365 µs | **321 µs** | **−12%** |
| Connections/sec (10 s, concurrency 64) | 574 /s | **919 /s** | **+60%** |

### Proxied outbound (`SOCKS5 → Tailscale → tailscaled 1.106.7`)

| Metric | mihomo (Go) v1.19.36 | meow-rs v0.34.0 | Delta |
|--------|----------------------|-----------------|-------|
| RSS idle | 46.1 MB | **14.1 MB** | **−69%** |
| RSS under load (peak) | 203.4 MB | **35.6 MB** | **−83%** |
| TCP throughput, 64 MB×1 | 1.50 Gbps | **2.39 Gbps** | **+59%** |
| TCP throughput, 1 MB×10 | 1.43 Gbps | **2.34 Gbps** | **+64%** |
| TCP throughput, 4 KB×10000 | 0.46 Gbps | 0.44 Gbps | −5% |
| Latency p50 (connect + 1 B echo) | 268 µs | 270 µs | +1% |
| Latency p95 | 370 µs | **334 µs** | **−10%** |
| Latency p99 | 492 µs | **479 µs** | **−3%** |
| Connections/sec (10 s, concurrency 64) | 573 /s | **801 /s** | **+40%** |

### Server inbound (`meow→meow` vs `mihomo→mihomo`)

| Protocol | Metric | mihomo (Go) v1.19.35 | meow-rs v0.32.0 / v0.34.0 | Delta |
|----------|--------|----------------------|---------------------------|-------|
| AnyTLS | Throughput (64 MB×1) | 21.66 Gbps | **27.76 Gbps** | **+28%** |
| AnyTLS | Latency p50 / p99 | 199 µs / 355 µs | **199 µs / 241 µs** | 0% / **−32%** |
| VLESS Vision + TLS | Throughput (64 MB×1) | 24.92 Gbps | **30.10 Gbps** | **+21%** |
| VLESS Vision + TLS | Latency p50 / p99 | 554 µs / 797 µs | **479 µs / 535 µs** | **−14%** / **−33%** |
| VLESS Vision + REALITY | Throughput (64 MB×1) | 26.24 Gbps | **37.49 Gbps** | **+43%** |
| VLESS Vision + REALITY | Latency p50 / p99 | 717 µs / 1,023 µs | **568 µs / 635 µs** | **−21%** / **−38%** |
| SS over AnyTLS | Throughput (64 MB×1) | 12.55 Gbps | **23.12 Gbps** | **+84%** |
| SS over AnyTLS | Latency p50 / p99 | 269 µs / 447 µs | 276 µs / **310 µs** | +2% / **−31%** |
| SS over VLESS Vision + REALITY | Throughput (64 MB×1) | 13.78 Gbps | **24.05 Gbps** | **+75%** |
| SS over VLESS Vision + REALITY | Latency p50 / p99 | 852 µs / 1,244 µs | **696 µs / 773 µs** | **−18%** / **−38%** |
| WireGuard (v0.34.0) | Throughput (64 MB×1) | — | **4.08 Gbps** | — |
| WireGuard (v0.34.0) | Latency p50 / p99 | — | **273 µs / 323 µs** | — |
| Tailscale (v0.34.0) | Throughput (64 MB×1) | — | **2.70 Gbps** | — |
| Tailscale (v0.34.0) | Latency p50 / p99 | — | **350 µs / 406 µs** | — |

`bash bench.sh` runs the `Direct + DNS` suite, the `VLESS` proxied-outbound leg (when `sing-box` is on `PATH` or set via `SINGBOX_BINARY`), the five TCP `server-inbound` rows, and the standalone `idle`, `steady`, and `reload` legs (writing JSON artifacts under `target/bench/`). The `WireGuard` (`sing-box 1.14.11`, MTU 1420) and `Tailscale` (`tailscaled 1.106.7`, `--tun=userspace-networking`, direct UDP) outbound tables and server-inbound rows come from dedicated three-round runs on the same host against `mihomo v1.19.36` (`with_gvisor`); upstream `mihomo` does not implement `wireguard` or `tailscale` server inbounds (`—`). On macOS loopback, plain-TCP Direct (two-hop) and VLESS (three-hop) connection-rate runs saturate XNU's 16,384 ephemeral-port `TIME_WAIT` ceiling (~8,190 two-hop or ~5,460 three-hop connections per 10 s window) on both proxies, while WireGuard and Tailscale multiplex inner TCP over userspace stacks without allocating host sockets per inner flow. Numbers vary with host load, so treat these as a current snapshot rather than a release gate; loopback bulk-transfer throughput measures per-proxy CPU overhead rather than physical-NIC line rate. For the full methodology, three-run-median protocol, and workload definitions (W1–W5), see [ADR-0006](docs/adr/0006-m2-benchmark-methodology.md) and [docs/benchmarks/index.md](docs/benchmarks/index.md).

## Architecture

```mermaid
flowchart TD
    inbound["Inbound listeners<br/>Mixed / HTTP / SOCKS5 / TProxy / Redir / TUN / SS / WG / TS / AnyTLS / VLESS"] --> tunnel["Tunnel<br/>routing, relay, connection stats"]
    api["REST API + Web UI<br/>Axum (HTTP / HTTPS / Unix / Pipe)"] --> tunnel
    api --> runtime["Runtime state<br/>config, providers, subscriptions, logbook, traffic ledger"]
    runtime --> tunnel
    tunnel <--> dns["DNS resolver<br/>cache, fake-IP, policy, snooping, DoH/DoT/DoQ"]
    tunnel --> rules["Rule engine<br/>linear / indexed / compiled IR matchers"]
    rules --> outbounds["Proxy adapters and groups<br/>SS, Trojan, VLESS, VMess, Snell, Hysteria2, TUIC, AnyTLS, WG, TS, MASQUE, TrustTunnel, HTTP/SOCKS5, Direct, Reject, Rematch, DNS"]
    outbounds --> remote["Remote server / DIRECT"]
```

20 workspace crates:

| Crate | Purpose |
|-------|---------|
| `meow-common` | Core traits and types (`ProxyAdapter`, `Rule`, `Metadata`, `ConnContext`), logbook, traffic ledger |
| `meow-trie` | Sealed flat-arena domain trie for pattern matching |
| `meow-lwip` | Vendored lwIP stack bindings for TUN TCP/UDP handling |
| `meow-wireguard` | Vendored `boringtun` Noise handshake and WireGuard packet framing over BoringSSL AEAD + RustCrypto BLAKE2s/X25519 (ring-free) |
| `meow-wgstack` | Shared `smoltcp`/Tokio userspace TCP/IP plumbing (`WgStream`, TX pacer, timer) for WireGuard, Tailscale, and MASQUE |
| `meow-transport` | Composable stream and obfs transports — BoringSSL TLS (ECH + uTLS), REALITY, AnyTLS stream framing/session pool, WebSocket, gRPC, H2, HTTPUpgrade, XHTTP, and built-in SIP003/obfs layers |
| `meow-proxy` | Proxy protocol implementations, multiplexing (`Mux.Cool` / `sing-mux`), groups, and health probing |
| `meow-rules` | Rule matching engine and parser (37 rule types, `IpRangeSet`, `.mrs` streaming loaders) |
| `meow-module` | Surge module and script declaration parser |
| `meow-quickjs` | QuickJS-NG engine and Rust bindings for Linux scripts |
| `meow-http` | Host-scoped HTTPS MITM, header rewrites, script hooks and HTTP capture |
| `meow-dns` | DNS resolver, cache, DNS snooping, FakeIP, DoH/DoT/DoQ, UDP/TCP server |
| `meow-tunnel` | Core routing, TCP/UDP relay, compiled rule IR dispatch, statistics |
| `meow-listener` | Inbound protocol handlers (Mixed/HTTP/SOCKS5/TProxy/Redir, plus feature-gated TUN, SS, WireGuard, Tailscale, AnyTLS, and VLESS Vision) |
| `meow-config` | YAML configuration parsing, proxy/rule providers, subscription fetcher, config persistence |
| `meow-api` | REST API (Axum) + embedded web UI and `external-ui` hosting |
| `meow-app` | Daemon CLI entry point (`meow`) |
| `meow-bench` | Standalone benchmark harness against Go mihomo |
| `meow-cli` | Companion CLI (`meow-cli`) controlling a running meow over its REST API |
| `meow-testkit` | Shared loopback test fixtures (`publish = false`) |

## Quick Start

### Build

Requires Rust 1.91+ (the workspace pins `rust-version = "1.91"` and CI enforces it via a dedicated MSRV job). `rust-toolchain.toml` additionally pins the default channel rustup uses in the checkout, so CI and local builds share one toolchain.

```bash
cargo build --release
```

### Run

```bash
# Copy the example config and edit it
cp config.example.yaml config.yaml
# Edit config.yaml with your proxy servers...

# Run
./target/release/meow -f config.yaml

# Test config validity
./target/release/meow -f config.yaml -t
```

### Install as system service

**Linux (systemd):**

```bash
sudo ./target/release/meow install -f /path/to/config.yaml

# Manage the service
sudo systemctl status meow
sudo systemctl restart meow
sudo journalctl -u meow -f

# Uninstall
sudo ./target/release/meow uninstall
```

**Windows (Service Control Manager):**

Open PowerShell as Administrator, then run:

```powershell
# Install, enable automatic startup, and start the service
.\target\release\meow.exe install -f 'C:\path\to\config.yaml'

# Optional: pin the meow resource/cache home explicitly. The global -d flag
# must appear before the install subcommand.
.\target\release\meow.exe -d 'D:\meow-data' install -f 'C:\path\to\config.yaml'

# Check status
.\target\release\meow.exe status
Get-Service meow

# Manage the service
Stop-Service meow
Start-Service meow
Restart-Service meow

# List the daily rolling logs (the seven newest files are retained)
Get-ChildItem "$env:ProgramData\meow\logs\meow.*.log"

# Follow the newest log
$log = Get-ChildItem "$env:ProgramData\meow\logs\meow.*.log" |
  Sort-Object LastWriteTime | Select-Object -Last 1
Get-Content $log.FullName -Wait

# Uninstall
.\target\release\meow.exe uninstall
```

Installation keeps using the configuration file at the path passed to `-f`,
starts the service immediately, and configures it to start automatically with
Windows. A relative `-f` follows the same rule as a direct run: it is resolved
under `-d` when a home directory is given, otherwise under the current
directory. Running `install` again updates the registered binary/configuration
and restarts the service. When `-d` is omitted, the installer resolves and
records the same default meow home used by a normal CLI launch (for example,
`E:\test\meow` when launched from `E:\test`); the selected path is printed as
`Home` after installation. The service runs as LocalSystem, so that account must
have read/write access to the configuration path and the selected Home. After
upgrading from an older service build, run `install` again to refresh the SCM
launch arguments. Uninstalling preserves both the configuration and the logs.

Security notes:

- The service executes the binary at its install-time location as LocalSystem
  on every boot. Copy `meow.exe` to a directory writable only by
  administrators (for example, `C:\Program Files\meow`) and run `install` from
  there, rather than registering a binary inside a user-writable directory.
- `%ProgramData%\meow\logs` inherits the default ProgramData ACLs, so log
  files (which include destination hosts of proxied connections) are readable
  by all local users. Tighten the ACL on `%ProgramData%\meow` if that matters
  on a shared machine.

**macOS (launchd user agent):**

```bash
./target/release/meow install -f /path/to/config.yaml

# Config is copied to ~/Library/Application Support/meow/config.yaml
# Logs are written to ~/Library/Logs/meow/

# Check status
./target/release/meow status

# View logs
tail -f ~/Library/Logs/meow/meow.log

# Uninstall
./target/release/meow uninstall
```

**OpenWrt (opkg / apk + LuCI):**

Official `.ipk` (opkg) and `.apk` (OpenWrt 25.12+) packages for `aarch64` and `x86_64` OpenWrt devices — including a
`luci-app-meow` that embeds the built-in web panel in LuCI — are attached
to every [release](https://github.com/meow-rs/meow-rs/releases). See
[docs/openwrt.md](docs/openwrt.md).

**Alpha builds (unstable):** every push to `main` refreshes the rolling
[`Prerelease-Alpha`](https://github.com/meow-rs/meow-rs/releases/tag/Prerelease-Alpha)
prerelease with binaries for all release targets plus OpenWrt `.ipk` and `.apk` packages
(`meow-alpha-<sha7>-<target>.*`), so you can try current `main` without
compiling. These builds are untested and may break; `meow -v` reports
`<version>-alpha+<sha7>`. Use the latest stable release for anything
important.

### Open the Web UI

After starting, open your browser to:

```
http://127.0.0.1:9090/ui
```

From the **Subscriptions** tab you can add a Clash subscription URL to import proxies, groups, and rules automatically.

### Control it from the shell

`meow-cli` ships beside `meow` in the desktop release archives (Windows, macOS, Linux on x86_64 and aarch64) and drives the same REST API. On the machine meow runs on, as the same user, it needs no options: once `external-controller` is up, meow writes its address and secret to a file only that user can read, and meow-cli reads it.

```bash
./target/release/meow-cli status
./target/release/meow-cli group select "Proxy" "HK 01"
./target/release/meow-cli conn list --filter youtube
```

`--controller` and `--config` (which reads `external-controller` and `secret` from a config) point it elsewhere.

`--json` prints raw API JSON for scripts. The desktop release archives also bundle an agent skill under `skills/meow-cli/` (`meow-cli skill` prints its `SKILL.md`). See the [meow-cli guide](https://meow-rs.github.io/meow-rs/guide/meow-cli).

### Use the Proxy

```bash
# HTTP proxy
curl --proxy http://127.0.0.1:7890 https://ipinfo.io

# SOCKS5 proxy
curl --proxy socks5://127.0.0.1:7890 https://ipinfo.io

# Set as system proxy (macOS)
export https_proxy=http://127.0.0.1:7890
export http_proxy=http://127.0.0.1:7890
```

### Example Configuration

```yaml
mixed-port: 7890
mode: rule
log-level: info

# Transparent proxy + protocol sniffing (requires root/sudo; on Linux `tproxy-port`
# is user-managed TCP TPROXY — declare `listeners: [{name: tp, type: tproxy, port: 7893}]`
# for managed host nftables REDIRECT)
# tproxy-port: 7893
# routing-mark: 9527
# sniffer:
#   enable: true
#   sniff:
#     TLS:
#       ports: [443]
#     HTTP:
#       ports: [80]
#     QUIC:
#       ports: [443]

external-controller: 127.0.0.1:9090

dns:
  enable: true
  listen: 127.0.0.1:1053
  nameserver:
    - 8.8.8.8
  fallback:
    - 8.8.4.4

proxies:
  - name: my-ss
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-256-gcm
    password: "secret"
    udp: true

  - name: my-trojan
    type: trojan
    server: 5.6.7.8
    port: 443
    password: "secret"
    sni: example.com
    skip-cert-verify: false

  - name: my-snell
    type: snell
    server: ss.example.com
    port: 8443
    psk: "your-psk"
    version: 3
    udp: true
    obfs-opts:
      mode: http
      host: /
    # version: 6 drops obfs-opts and instead takes
    # `mode: default | unshaped | unsafe-raw` (must match the server)

  - name: my-hy2
    type: hysteria2
    server: hy2.example.com
    port: 443
    ports: "443,8443-8445"
    hop-interval: 30
    password: "secret"
    sni: hy2.example.com
    skip-cert-verify: false
    udp: true
    up: "100 Mbps"
    down: "100 Mbps"
    obfs: salamander
    obfs-password: "obfs-secret"

proxy-groups:
  - name: Proxy
    type: select
    proxies: [my-ss, my-trojan, my-snell, my-hy2]

  - name: Auto
    type: url-test
    proxies: [my-ss, my-trojan, my-snell, my-hy2]
    url: http://www.gstatic.com/generate_204
    interval: 300

rules:
  - DOMAIN-SUFFIX,local,DIRECT
  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - DOMAIN-SUFFIX,google.com,Proxy
  - MATCH,Proxy
```

See [`config.example.yaml`](config.example.yaml) for a full annotated example.

## Testing

Dashboard tests run the shipped HTML in Chromium against an isolated simulated
controller, covering navigation, editing, authentication, error handling, and
live traffic. They do not access a running meow instance or real subscriptions.
The same suite runs in the `dashboard` CI job; failures retain Playwright traces.

```bash
cd tests/dashboard
npm ci
npx playwright install chromium
npm test
```

The dependency-free traffic lifecycle regression tests can also run separately:

```bash
node --test crates/meow-api/tests/ui_test.cjs
```

```bash
# All unit tests
cargo test --lib

# Rules tests
cargo test --test rules_test

# API and config persistence tests
cargo test --test api_test
cargo test --test config_persistence_test

# Trojan integration tests (embedded mock server, no external deps)
cargo test --test trojan_integration

# Hysteria2 Docker integration tests (requires Docker)
MEOW_REQUIRE_DOCKER=1 cargo test -p meow-proxy --features hysteria2 --test hysteria2_integration -- --nocapture

# Shadowsocks integration tests (requires ssserver)
cargo install shadowsocks-rust --features "stream-cipher aead-cipher-2022" --locked
cargo test --test shadowsocks_integration

# Transparent proxy end-to-end tests (requires Docker)
bash tests/test_tproxy_docker.sh
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). In short: meow-rs is a client-first
kernel (feature-gated server inbounds live in `full` and stay out of `minimal`;
multi-tenant server management is out of scope), new features and config keys
should follow mihomo mainline, and every PR must pass the full CI test bar and
respect the ADRs in [`docs/adr/`](docs/adr/).

## License

MIT — Copyright (c) 2026 Max Lv. See [LICENSE](LICENSE).
