# meow-rs vs mihomo (Go) — Feature Gap Analysis

Authored by: architect
Date: 2026-04-11
Upstream reference: https://github.com/MetaCubeX/mihomo (Alpha branch)

> **Archived planning snapshot.** This document captures the 2026-04-11 M1
> planning baseline. Many rows below have since landed or changed. Use
> [README.md](../README.md), [docs/migration-from-go-mihomo.md](migration-from-go-mihomo.md),
> [docs/roadmap.md](roadmap.md), and [docs/ci-status.md](ci-status.md) for
> current operator-facing status. Do not treat the "Gap" labels below as a
> current feature matrix without re-checking the code.

## Scope

This document compared the 2026-04-11 `meow-rs` implementation against the upstream Go `mihomo` (Clash Meta) kernel, enumerating features that existed upstream but were missing, partial, or divergent in this port at that time.

### Explicitly excluded (non-goals)

The following upstream features are **intentionally out of scope** for `meow-rs` and are **not** counted as gaps:

- **tun vpn / tun inbound** — we do not ship an in-process TUN device or sing-tun integration. Transparent proxy is served via `tproxy` (nftables/pf) only.
- **VMess outbound** — dropped from M1 scope 2026-04-11. Protocol complexity (AEAD KDF, auth-id cache, legacy cipher quirks) for diminishing returns as modern users have migrated to VLESS. Spec preserved in `docs/specs/proxy-vmess.md` as a design record. Use VLESS instead.

---

## 1. Proxy / Outbound Protocols

Upstream lives in `adapter/outbound/`. Current Rust adapters live in `crates/meow-proxy/src/`.

| Protocol        | Upstream | Rust port | Status  | Notes |
|-----------------|:--------:|:---------:|---------|-------|
| Direct          | Yes      | Yes       | OK      | `direct.rs` |
| Dns             | Yes      | Yes       | OK      | `dns_adapter.rs` (#974): `type: dns` leaf answers the flow's DNS payload through the in-process resolver, never contacting the nominal destination — see [specs/dns-outbound.md](specs/dns-outbound.md) |
| Reject          | Yes      | Yes       | OK      | `reject.rs` (single behaviour; upstream also has `RejectDrop`) |
| RejectDrop      | Yes      | No        | **Gap** | `AdapterType::RejectDrop` exists in the enum but no adapter |
| Pass            | Yes      | No        | **Gap** | Enum variant only |
| Shadowsocks     | Yes      | Yes       | OK      | Built on the `shadowsocks` crate |
| ShadowsocksR    | Yes      | No        | **Gap** | Legacy; low priority |
| Trojan          | Yes      | Yes       | OK      | BoringSSL TLS; raw TCP and WS transports |
| VMess           | Yes      | No        | **Excluded** | Dropped from M1 2026-04-11 — use VLESS. Spec preserved as design record. |
| VLESS           | Yes      | Yes       | OK      | Includes XTLS Vision and REALITY |
| Snell           | Yes      | No        | **Gap** | Medium priority |
| Hysteria v1     | Yes      | No        | **Gap** | Medium priority, QUIC-based |
| Hysteria2       | Yes      | Yes       | OK      | QUIC via quiche (BoringSSL-native) |
| TUIC            | Yes      | No        | **Gap** | QUIC-based, medium priority |
| WireGuard       | Yes      | Yes       | OK      | Userspace client (#899): vendored `boringtun` 0.7.1 with `ring` replaced by RustCrypto, over smoltcp — behind the `wireguard` feature (in `full`, not `minimal`). Phase-1: `dns` accepted-but-ignored, `ip-stack` always smoltcp, `amnezia-wg-option` hard-rejected; `dialer-proxy` supported (UDP-capable fronts only — a TCP-only front fails the endpoint bind at dial time). See [wireguard.md](wireguard.md) |
| SSH             | Yes      | No        | **Gap** | Niche |
| HTTP (outbound) | Yes      | No        | **Gap** | HTTP CONNECT outbound |
| SOCKS5 (outbound)| Yes     | No        | **Gap** | SOCKS5 outbound |
| anytls          | Yes      | Yes       | OK      | Outbound (`anytls` feature) + `listeners: type: anytls` server inbound (`listener-anytls`, `full` not `minimal`) — v1/v2 sessions, multi-user, multi-address, UoT v2; see [specs/listener-anytls.md](specs/listener-anytls.md) |
| mieru / trusttunnel / sudoku / masque | Yes | No | Low | Niche/new protocols — defer |
| Reality (transport) | Yes  | Yes       | OK      | In-tree REALITY client; the ClientHello is shaped by `client-fingerprint` (chrome / firefox / safari / ios / edge / random) |
| ECH (TLS)       | Yes      | No        | Gap     | Encrypted Client Hello — defer |

### Transports / plugins

Upstream `adapter/outbound` supports these pluggable transports layered on top of adapters: `tls`, `ws`, `h2`, `http`, `grpc`, `httpupgrade`, `shadowtls`, `v2ray-plugin`, `simple-obfs`, `restls`, `mux/smux`.

Rust port currently supports (each SS plugin sits behind its own cargo
feature — `simple-obfs` behind `ss-obfs`, `v2ray-plugin` behind
`ss-v2ray-plugin`, the rest same-named; all are re-bundled into
`default`/`full`, and `minimal` carries `ss-obfs` only):

- `v2ray-plugin` (websocket + TLS) — `crates/meow-proxy/src/v2ray_plugin.rs` (`ss-v2ray-plugin`)
- `gost-plugin` (websocket + TLS + smux) — `crates/meow-proxy/src/gost_plugin.rs` (`gost-plugin`)
- `shadow-tls` (cover-TLS record transport, v1/v2/v3) — `crates/meow-proxy/src/shadow_tls_plugin.rs` (`shadow-tls`)
- `restls` (record-level TLS client + tagged records, tls12/tls13) — `crates/meow-proxy/src/restls_plugin.rs` (`restls`)
- `jls` (record-level TLS 1.3 client with hello-random auth) — `crates/meow-proxy/src/jls_plugin.rs` (`jls`)
- `kcptun` (KCP ARQ + crypt/FEC/snappy over UDP, smux v1 pool, UDP-over-TCP relay) — `crates/meow-proxy/src/kcptun_plugin.rs` (`kcptun`)
- `ech-tls-tunnel` (TLS-in-TLS with ECH) — `crates/meow-proxy/src/ech_tls_tunnel.rs` (`ech-tls-tunnel`)
- `simple-obfs` — `crates/meow-proxy/src/shadowsocks_adapter.rs` (`BuiltinObfs`) (`ss-obfs`)

| Transport        | Upstream | Rust | Status |
|------------------|:--------:|:----:|--------|
| WebSocket (ws)   | Yes      | Yes | OK — shared transport layer used by VMess/VLESS/Trojan and the WS SS plugins |
| TLS              | Yes      | Yes | OK — shared BoringSSL transport layer used by Trojan/VMess/VLESS and TLS plugins |
| gRPC             | Yes      | Yes | Partial — shared transport used by VLESS; Trojan gRPC remains a gap |
| HTTP/2           | Yes      | Yes | Partial — shared transport used by VLESS; not a Trojan transport |
| HTTP upgrade     | Yes      | Yes | Partial — shared transport used by VLESS; Trojan HTTPUpgrade modes remain deferred |
| ShadowTLS        | Yes      | Yes (SS plugin, v1–v3) | OK |
| restls           | Yes      | Yes (SS plugin, tls12/tls13) | OK |
| jls              | Yes      | Yes (SS plugin) | OK |
| kcptun           | Yes      | Yes (SS plugin, smux v1 only) | OK |
| Reality          | Yes      | Yes  | OK |
| simple-obfs      | Yes      | Yes  | OK |
| SMUX / mux       | Yes      | Yes (`mux` feature: smux/yamux/h2mux/muxcool; `smux:`/`mux:` node option incl. `brutal-opts` TCP Brutal negotiation; gost-plugin single-stream; smux v1 also underlays kcptun) | OK |

### Proxy groups

Upstream supports: `select`, `url-test`, `fallback`, `load-balance`, `relay`, `smart`.

| Group         | Upstream | Rust | Status |
|---------------|:--------:|:----:|--------|
| select        | Yes      | Yes  | OK |
| url-test      | Yes      | Yes  | OK |
| fallback      | Yes      | Yes  | OK |
| load-balance  | Yes      | No   | **Gap** — enum variant exists, no group impl |
| relay         | Yes      | No   | **Gap** — chain multiple outbounds |
| smart         | Yes      | No   | Low priority |

---

## 2. Inbound Listeners

Upstream lives in `listener/`. Rust listeners live in `crates/meow-listener/src/`.

| Listener      | Upstream | Rust | Status |
|---------------|:--------:|:----:|--------|
| HTTP          | Yes      | Yes  | OK |
| SOCKS5        | Yes      | Yes  | OK |
| Mixed         | Yes      | Yes  | OK (single port for HTTP+SOCKS) |
| TProxy (Linux)| Yes      | Yes  | OK — nftables/pf tested in `tests/test_tproxy_docker.sh` |
| Redir (Linux) | Yes      | No   | **Gap** — SO_ORIGINAL_DST based redirect |
| Tunnel        | Yes      | No   | **Gap** — static port→target tunnels |
| Shadowsocks (inbound) | Yes | No | Gap — SS server mode |
| Trojan (inbound)      | Yes | No | Gap |
| VMess (inbound)       | Yes | No | Gap |
| VLESS (inbound)       | Yes | Yes | OK — Vision-only server (`listeners: type: vless`, feature `listener-vless`, `full` not `minimal`): standard TLS 1.3 or REALITY, multi-user, multi-address atomic bind, TCP + XUDP routing; see [specs/listener-vless.md](specs/listener-vless.md) |
| Hysteria2 (inbound)   | Yes | No | Gap |
| TUIC (inbound)        | Yes | No | Gap |
| AnyTLS (inbound)      | Yes | Yes | OK — BoringSSL/plaintext modes, multi-user, multi-address atomic bind, TCP + UoT v2 routing; see [specs/listener-anytls.md](specs/listener-anytls.md) |
| Inner / Inbound auth  | Yes | Partial | Auth framework not yet exposed |
| TUN inbound           | Yes | **Excluded** | Non-goal |
| sing-* variants       | Yes | **Excluded** | Depend on sing-box; not a port priority |

---

## 3. Rule Types

Upstream rules in `rules/common/` plus `logic/` and `provider/`. Rust rules in `crates/meow-rules/src/`.

| Rule Type       | Upstream | Rust (enum) | Rust (parser) | Status |
|-----------------|:--------:|:-----------:|:-------------:|--------|
| DOMAIN          | Yes      | Yes         | Yes           | OK |
| DOMAIN-SUFFIX   | Yes      | Yes         | Yes           | OK |
| DOMAIN-KEYWORD  | Yes      | Yes         | Yes           | OK |
| DOMAIN-REGEX    | Yes      | Yes         | Yes           | OK |
| DOMAIN-WILDCARD | Yes      | No          | No            | **Gap** |
| GEOSITE         | Yes      | Yes (enum)  | No            | **Gap** — parser path missing; no geosite DB loader |
| GEOIP           | Yes      | Yes         | Yes           | OK — parser threads shared `Arc<Reader>` via `ParserContext`; `meow-config` lazy-loads `~/.config/meow/Country.mmdb` when any rule references GEOIP and fail-fasts with path + offending-rule on error |
| SRC-GEOIP       | Yes      | Yes (enum)  | No            | **Gap** |
| IP-CIDR / IP-CIDR6 | Yes   | Yes         | Yes           | OK |
| IP-SUFFIX       | Yes      | No          | No            | **Gap** |
| IP-ASN          | Yes      | No          | No            | **Gap** — needs ASN MMDB |
| SRC-IP-CIDR     | Yes      | Yes         | Yes           | OK |
| SRC-PORT        | Yes      | Yes         | Yes           | OK |
| DST-PORT        | Yes      | Yes         | Yes           | OK |
| IN-PORT         | Yes      | Yes (enum)  | No            | **Gap** — parser |
| IN-TYPE         | Yes      | No          | No            | **Gap** |
| IN-NAME         | Yes      | No          | No            | **Gap** — requires named listeners |
| IN-USER         | Yes      | No          | No            | **Gap** |
| DSCP            | Yes      | Yes (enum)  | No            | **Gap** — parser |
| PROCESS-NAME    | Yes      | Yes         | Yes           | **Partial** — `RuleMatchHelper.find_process` is a no-op `Box<dyn Fn()>`; platform lookup not wired |
| PROCESS-PATH    | Yes      | Yes (enum)  | No            | **Gap** |
| NETWORK         | Yes      | Yes         | Yes           | OK |
| UID             | Yes      | Yes (enum)  | No            | **Gap** — Linux only |
| MATCH           | Yes      | Yes         | Yes           | OK |
| RULE-SET        | Yes      | Yes         | Yes           | OK (added in `3eca397`) |
| AND / OR / NOT (logic) | Yes | Yes      | Partial       | Logic module exists (`rules/src/logic.rs`) — verify it is hooked into top-level parser |
| SUB-RULE        | Yes      | No          | No            | **Gap** — named rule groups for scoped evaluation |

### Rule providers

Upstream supports provider `type: http | file | inline` and `behavior: domain | ipcidr | classical`, with `format: yaml | text | mrs`, plus periodic refresh.

Rust port (`config/rule_provider.rs`) supports: http + file + inline, domain/ipcidr/classical, yaml + text + mrs, and periodic refresh for http providers (M1.D-5). `interval` is ignored with a warning for `file` providers and rejected for `inline`.

---

## 4. DNS Features

Upstream `dns/` directory covers client/server/policy/middleware with numerous transport protocols. Rust crate is `meow-dns`.

| Feature                     | Upstream | Rust | Status |
|-----------------------------|:--------:|:----:|--------|
| UDP/TCP plain DNS (client)  | Yes      | Yes  | OK (hickory) |
| UDP server                  | Yes      | Yes  | OK |
| TCP server                  | Yes      | Partial | `hickory-server` supports it; verify wire-up |
| DNS over HTTPS (DoH) client | Yes      | Yes  | OK — `https://host/path` entries |
| DNS over TLS (DoT) client   | Yes      | Yes  | OK — `tls://host` entries |
| DNS over QUIC (DoQ) client  | Yes      | No   | **Gap** |
| DNS exchange via proxy      | Yes      | Yes  | OK — `#PROXY` on plain entries; `?proxy=NAME` on `tls://`/`https://` (issue #67, ADR-0012) |
| DoH server (serve DoH)      | Yes      | No   | **Gap** |
| DHCP-based auto DNS         | Yes      | No   | **Gap** |
| System DNS integration      | Yes      | No   | **Gap** — posix/windows |
| Nameserver policy (per-domain routing) | Yes | No | **Gap** — `nameserver-policy` YAML field not parsed |
| Default nameserver (bootstrap) | Yes   | No   | **Gap** — `default-nameserver` |
| Fallback filter (GeoIP/IP-CIDR gating) | Yes | No | **Gap** — `fallback-filter` |
| EDNS client subnet          | Yes      | No   | Gap — low priority |
| hosts (static A records)    | Yes      | Scaffolded | **Partial** — `hosts` trie exists in Resolver but never populated from config |
| Cache with TTL              | Yes      | Yes  | OK (`cache.rs`, 10s–3600s clamp) |
| In-flight request dedup     | Yes      | Scaffolded | **Partial** — `inflight: DashMap` allocated but marked `#[allow(dead_code)]` |
| Redir-host (mapping) mode   | Yes      | Yes  | OK — our `DnsMode::Mapping` + DNS snooping |
| fake-ip mode                | Yes      | Yes  | OK — `fakeip::Pool` (v4+v6), `Skipper`, `store-fake-ip` JSON persistence |
| DNS snooping (IP→domain)    | Yes (via fake-ip) | Yes | OK — `DnsMode::Mapping` covers configs that prefer snooping over fake-IP |
| use-hosts / use-system-hosts | Yes     | No   | Gap |

---

## 5. REST API Endpoints

Upstream `hub/route/` mounts these sub-routers, and Clash Dashboard / Yacd expects them. Rust routes are in `crates/meow-api/src/routes.rs`.

| Endpoint group    | Upstream | Rust | Status |
|-------------------|:--------:|:----:|--------|
| `GET /`           | Yes      | Yes  | OK |
| `GET /version`    | Yes      | Yes  | OK |
| `GET /traffic`    | Yes      | Yes  | OK (snapshot; upstream streams via websocket) |
| `GET /memory`     | Yes      | No   | **Gap** — runtime memory usage stream |
| `GET /logs`       | Yes      | No   | **Gap** — log websocket stream |
| `GET /connections`| Yes      | Yes  | OK |
| `DELETE /connections`        | Yes | No | **Gap** — bulk close |
| `DELETE /connections/:id`    | Yes | Yes | OK |
| `GET /proxies`               | Yes | Yes | OK |
| `GET /proxies/:name`         | Yes | Yes | OK |
| `PUT /proxies/:name`         | Yes | Yes | OK (selector switch) |
| `GET /proxies/:name/delay`   | Yes | No  | **Gap** — on-demand delay test |
| `GET /group/:name/delay`     | Yes | No  | **Gap** — group-wide delay test |
| `GET /rules`                 | Yes | Yes | OK |
| `GET /providers/proxies`     | Yes | No  | **Gap** — proxy providers not implemented |
| `PUT /providers/proxies/:name` | Yes | No | **Gap** — refresh |
| `GET /providers/proxies/:name/healthcheck` | Yes | No | **Gap** |
| `GET /providers/rules`       | Yes | No  | **Gap** — rule provider listing/refresh |
| `PUT /providers/rules/:name` | Yes | No  | **Gap** |
| `GET /configs`               | Yes | Yes | OK |
| `PATCH /configs`             | Yes | Yes | Partial — only `mode` honored; upstream accepts many fields |
| `PUT /configs` (reload)      | Yes | No  | **Gap** — reload from path/body |
| `GET /dns/query`             | Yes | `POST /dns/query` | Divergent — upstream uses GET with query params |
| `POST /cache/dns/flush`      | Yes | No  | **Gap** |
| `POST /cache/fakeip/flush`   | Yes | Yes | OK — clears every fake-IP allocation, 204 on success |
| `POST /restart`              | Yes | No  | Gap — low priority |
| `POST /upgrade`              | Yes | No  | Gap — low priority |
| Auth (Bearer `secret`)       | Yes | Yes | OK — enforced on all REST routes when `secret` is non-empty |
| CORS                         | Yes | Yes | OK (permissive) |
| `/ui` static                 | Yes | Yes | OK |

> **Since landed** (this table keeps the 2026-04-11 baseline): `/logs`,
> `/memory`, `/proxies/:name/delay`, `/group/:name/delay`,
> `DELETE /connections` (bulk), `PUT /configs`, `/cache/dns/flush`,
> `GET /dns/query`, and the `/providers/proxies*` + `/providers/rules*`
> rows are all implemented — [mihomo-api-compatibility.md](mihomo-api-compatibility.md)
> is the current endpoint matrix.

### Non-standard endpoints (meow-rs additions)

These are unique to this port; document them for API consumers:

- `POST /api/config/save`
- `GET|POST /api/subscriptions`, `DELETE /api/subscriptions/:name`, `POST /api/subscriptions/:name/refresh`
- `GET|POST|PUT|DELETE /api/proxy-groups[/:name[/select]]`
- `POST /rules` (replace), `PUT /rules` (update by index), `DELETE /rules/:index`, `POST /rules/reorder`

Recommendation: keep these under `/api/` namespace (already done for most) so they don't collide with upstream-compatible paths.

---

## 6. Config Schema (YAML top-level keys)

Upstream config keys documented at https://wiki.metacubex.one/. Checking `crates/meow-config/src/raw.rs`.

### Supported

`port`, `socks-port`, `mixed-port`, `allow-lan`, `bind-address`, `mode`, `log-level`, `ipv6`, `external-controller`, `secret`, `external-controller-tls` (HTTPS controller, ALPN `h2`/`http/1.1`, identity from nested `tls.certificate`/`tls.private-key` or an ephemeral self-signed pair; the endpoint itself is the `api-tls` build feature — `full`/`default` only, so `minimal` parses the key as dead config and warns at startup that it is not compiled in), `external-controller-unix` (Unix socket — owner-only `0600`, Bearer auth kept, verified-stale reclaim only), `external-controller-pipe` (parsed everywhere, served on Windows only), `external-controller-cors` (`allow-origins`/`allow-private-network`, upstream's configured `cors.New` wire shape), `external-ui` / `external-ui-name` (serves a static third-party dashboard at `/ui`; `external-ui-url` is parsed but auto-download is not performed), `dns`, `proxies`, `proxy-groups`, `rules`, `rule-providers`, `tproxy-port`, `tproxy-sni`, `routing-mark`, `interface-name`, `global-client-fingerprint`, `global-ua`, and the custom `subscriptions`. Per-node dialer options (`routing-mark`, `interface-name`, `ip-version`, `tfo`, `mptcp`) are honoured on every `proxies:` leaf — resolved node-over-global at dial time, with `routing-mark: 0` meaning unset and the loopback exemption `binds_peer` already gives the TUN binding; `ip-version` filters/reorders hostname resolution (`ipv4`/`ipv6` fail when no candidate of that family remains, `*-prefer` stable-sort their family first) while IP literals bypass it. Per-outbound `dialer-proxy` (chained dialing via any proxy/group, TCP) is supported on the stream-based outbound types — `ss`, `trojan`, `vless`, `vmess`, `snell`, `http`, `socks5` — where an injected `TcpDialer` carries the adapter's own handshake. `wireguard` honours it through a different shape: the endpoint's UDP transport rides the front's UDP association, so the front must be UDP-capable (`direct` with routing-mark, `ss`, `socks5`, a group whose live member carries UDP) — a TCP-only front fails the endpoint bind at dial time, never a silent direct egress (`amnezia-wg-option` on the node stays rejected — deferred to Phase-3). `hysteria2` owns its transport (QUIC) and honours it through a different shape: the QUIC endpoint rides the front's UDP association (a TCP-only front fails loudly; `ports`/`hop-interval` hopping is disabled with a warning). `anytls` takes a per-instance transport dialer — sessions pool and `udp: true` UoT rides the chained session. `direct` and `ss` with an external SIP003 plugin still cannot take an injected dialer. Those fall back to the relay-based wrapper, which fails loudly rather than dialing direct. `dialer-proxy` is honoured on provider-sourced nodes as well (per-node field, provider-level `dialer-proxy`, and `override.dialer-proxy` — mihomo's unconditional-write precedence applies: `override` > provider > node); the target must be a top-level `proxies:`/`proxy-groups:` entry — provider node names are not resolvable targets, same as mihomo. UDP rides the front's own datagram association (Shadowsocks plain relay, SOCKS5 UDP ASSOCIATE), failing closed when the front cannot carry UDP; mux-carried UDP traverses the chain. See [the migration guide](migration-from-go-mihomo.md) for details.

`global-client-fingerprint` (issue #974) is the default uTLS ClientHello
profile for `proxies:`/`proxy-providers:` nodes that omit
`client-fingerprint` — the node value wins, an omitted or `""`
value inherits the global, an explicit `none` opts out, and an
unsupported name warns and falls back to the TLS
backend's defaults. It is baked into the adapters at parse time, so it
changes only through a full config load. `global-ua` (issue #974)
overrides the `User-Agent` internal HTTP fetches (providers,
subscriptions, geodata, external-ui) and latency probes send —
`clash.meta/<version>` by default, `""` clears, and a request-supplied
`User-Agent` still wins; `PATCH /configs` applies it live.

Per-node dialer options reach every socket meow itself opens, with three
deliberate carve-outs, all matching how the fields behave in mihomo:

- **External SIP003 plugin sockets.** An `obfs`/`v2ray-plugin` node spawns
  the plugin as a subprocess that owns its own outbound sockets — the
  node's `routing-mark`/`interface-name`/`tfo`/`mptcp` cannot reach them
  (the only socket meow opens is the loopback hop to the plugin's local
  endpoint, which is loopback-exempt anyway). Same boundary as
  `dialer-proxy`: plugins cannot take an injected dialer either.
- **Managed-tproxy firewall exemptions match only the global mark.** The
  nftables/pf rules meow installs exempt the top-level `routing-mark`
  from redirection; a per-node `routing-mark` is *not* exempted and its
  traffic is caught by the tproxy rules like any other unmarked flow —
  extend the firewall yourself if a node mark must bypass redirection.
  This asymmetry is also why only the global mark is pin-refused while
  the managed firewall is live.
- **Resolver/DoH sockets run under the global options only.** A node's
  fields never steer DNS plumbing: upstream exchange sockets — including
  a DoH provider's pooled HTTP/2 connection — carry the global
  `routing-mark`/`interface-name` and ignore the node's `tfo`/`mptcp`,
  keeping a node-specific mark/interface out of shared resolver state.
  The node's `ip-version` still filters the *results* before the dial,
  exactly like the global filter would.

### Missing top-level keys (gaps)

| Key | Purpose |
|-----|---------|
| `redir-port` | redir inbound |
| `tproxy-port` (Linux) | parsed, but no named listeners |
| `mixed-port` alias variants | upstream has several listener shortcut forms |
| `authentication` | HTTP/SOCKS inbound auth credentials |
| `skip-auth-prefixes` | LAN subnets that bypass auth |
| `lan-allowed-ips` / `lan-disallowed-ips` | Inbound IP ACLs |
| `hosts` | Static /etc/hosts-style map |
| `profile` | `store-selected`, `store-fake-ip`, tracing flags |
| `experimental` | Various flags (`sniff-tls-sni`, etc.) |
| `sniffer` | TLS/HTTP sniffer config (SNI, Host header extraction), plus `sniff.QUIC` on TUN UDP flows (SNI from client Initials, v1/v2) |
| `geodata-mode`, `geo-auto-update`, `geodata-loader` | GeoIP/GeoSite DB management |
| `keep-alive-interval` | TCP keepalive (upstream's knob tunes *inbound listeners AND outbound dials*; meow-rs parses it only to warn — the inbound-socket equivalent is `tcp-keepalive*` + `tcp-idle-timeout`, see `config.example.yaml`; the outbound-dialer tuning is the residual gap) |
| `find-process-mode` | `off` / `strict` / `always` |
| `tcp-concurrent` | Happy Eyeballs fast-open |
| `external-ui-url` auto-download | `external-ui` / `external-ui-name` serve a static dir; the zip auto-download is not implemented (avoids an unzip dependency vs. ADR-0007 size caps) |
| `listeners` | Upstream's generic named-listener list (replaces per-port shortcuts) |
| `sub-rules` | Named rule subsets referenced from main rules |
| `proxy-providers` | External proxy lists (http/file) |
| `tun` | **Excluded** |
| `dns.store-fake-ip` | Recognised at `dns:` block (JSON persistence). Top-level `profile.store-fake-ip` still missing. |

`geox-url` is **implemented** (removed from the missing list): a top-level
flat alias for `geodata.url.*` with per-key precedence
`geodata.url.*` > `geox-url.*` > built-in default. Its `geoip` key is
accepted but warns and is ignored — upstream points it at `geoip.dat`,
which meow-rs has no consumer for (the GeoIP MMDB URL lives under
`geox-url.mmdb` / `geodata.url.mmdb`).

### DNS section sub-keys

Supported: `enable`, `listen`, `enhanced-mode` (incl. `fake-ip`), `nameserver`, `fallback`, `fake-ip-range`, `fake-ip-range6`, `fake-ip-filter`, `fake-ip-filter-mode`, `store-fake-ip`, `default-nameserver`, `nameserver-policy`, `fallback-filter.{geoip,geoip-code,ipcidr,domain}`, `use-hosts`, `use-system-hosts`.

Missing: `respect-rules`, `prefer-h3`, `cache-algorithm`.

### Proxy group sub-keys

Supported: `name`, `type`, `proxies`, `url`, `interval`, `tolerance`, `expected-status`, `strategy` (for load-balance), `lazy`, `use` (proxy-provider reference), `include-all`, `include-all-proxies`, `include-all-providers` (providers-only alias of `include-all`), `filter`, `exclude-filter`, `exclude-type` (group-level, applied to provider-sourced members; issue #358).

Missing: `disable-udp`, `hidden`, `icon`.

`url`/`interval`/`lazy`/`expected-status` take effect only on `url-test`/`fallback`/`load-balance`; `tolerance` is `url-test`-only (silently inert elsewhere, matching upstream). On `select`/`relay` all five are accepted but inert (warn-once per field, Class B; upstream sweeps static members of all group types since `90bf158`, tracked in #555). `lazy` defaults to `false` here vs `true` upstream (Class B, ADR-0002).

---

## 7. Cross-Cutting / Correctness Concerns

These surfaced during the audit and warrant engineer follow-up even before new features land:

1. **`routes.rs` debug print (line 115)**: `get_proxies` emits a `DEBUG from_proxy ...` via `eprintln!` on every request. Hot-path log spam; replace with `tracing::debug!` or remove.
2. **API auth bypass**: `AppState.secret` carries `#[allow(dead_code)]` — the REST API is unauthenticated even when `secret` is configured. Security regression vs upstream.
3. **`RuleMatchHelper.find_process`**: `Box<dyn Fn()>` with no arguments, no return value. Process-name matching silently does nothing. Either wire up real platform lookup (netlink on Linux, `libproc` on macOS) or surface an error for `PROCESS-NAME` rules.
4. **GEOIP parser gap**: `parse_rule` returns an error for `GEOIP`. Users who put GEOIP rules in YAML will get config-load failures. Shared `Arc<MaxMindDB>` needs to be threaded through the parser, not bolted on separately.
5. **Rule-providers `interval`**: implemented for HTTP providers since M1.D-5 (background refresh task); ignored with a warning for `file` providers and rejected for `inline`.
6. **Hosts trie**: allocated in `Resolver::new` but never populated from config.
7. **In-flight dedup**: allocated but unused (`#[allow(dead_code)]`).
8. **Logic rules reachability**: `meow-rules/src/logic.rs` exists but `parser.rs` never dispatches `AND/OR/NOT` — verify whether logic rules can be loaded from YAML at all.
9. **`AdapterType` enum has variants without implementations**: `RejectDrop`, `Compatible`, `Pass`, `Relay`, `LoadBalance`, plus many protocol variants. Either implement or remove to avoid false signals.

---

## 8. Priority Summary (architect recommendation)

High-impact items the PM should consider first for the roadmap:

1. **VLESS outbound** — the primary modern subscription protocol. VMess dropped from M1 (2026-04-11); VLESS carries M1.B priority alone.
2. **Load-balance and Relay groups** — small, self-contained, unlocks real-world configs.
3. **Transport coverage on every outbound** — the shared ws/grpc/h2/tls layers exist; remaining work is attaching the missing combinations (notably Trojan gRPC/HTTPUpgrade).
4. **REST API completeness**: `auth`, `delay` endpoints, `logs`/`memory` websockets, `providers/*`. Required by Clash Dashboard / Yacd / ClashX compat.
5. **GEOIP parser + shared MMDB loader + GeoSite DB** — large ecosystem rule-set coverage.
6. **DNS policy, default-nameserver, DoH/DoT client, nameserver-policy** — matches real deployments.
7. **Sniffer** — TLS SNI / HTTP Host extraction enables rule matching on port-only streams.
8. **Proxy providers** — external subscription-like proxy pools.
9. **Hysteria2** — new-generation QUIC protocol, growing user base.
10. **Correctness cleanups from §7** — small edits, outsized reliability gains.
