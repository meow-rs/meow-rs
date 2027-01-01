# Migration guide: Go mihomo → meow-rs

Last updated: 2026-06-19. Tracks the current default app feature set.
Owner: pm. Tracks roadmap item: **M1.H-3**.
Review cadence: updated at each milestone exit.

This document is for operators migrating a working Go mihomo (Clash Meta)
deployment to meow-rs. It covers:

- What config surface is supported, partially supported, or not yet supported.
- Behavioral divergences and what to do about them.
- Migration steps for common subscription types.
- Feature flags equivalent to Go mihomo build tags.

If you are starting fresh (not migrating), read the main README instead.

**Scope note:** This guide describes the default `meow-app` build unless a
feature flag is called out explicitly. Features marked *M2* or later are planned
but not yet shipped.

---

## Quick compatibility check

Run meow-rs with `-t` to validate your config without starting:

```bash
meow -f config.yaml -t
```

Hard errors (Class A divergences) print the upstream field name and the
rejection reason. Warnings (Class B) print once at startup and the config
loads. If `-t` exits 0, the config will load.

---

## Quick compatibility checklist

Before migrating, scan your config for the following. Items marked ✗ will
cause problems; items marked ~ work with caveats; items marked ✓ work.

| Config section / feature | Status | Notes |
|--------------------------|:---------:|-------|
| `port`, `socks-port`, `mixed-port` | ✓ | Fully supported. |
| `allow-lan`, `bind-address` | ✓ | Fully supported. |
| `mode: rule / global / direct` | ✓ | Fully supported. |
| `log-level` | ✓ | Fully supported. |
| `external-controller` | ✓ | REST API on same port. |
| `external-controller-tls` | ✓ | Additional HTTPS controller listener (BoringSSL, ALPN `h2`/`http/1.1`), coexisting with the plain one. A build feature: `api-tls` (in `full`/`default`, not `minimal` — there the key parses and startup warns it is not compiled in). Identity from nested `tls.certificate`/`tls.private-key` (inline PEM or home/`SAFE_PATHS`-contained file pair — never mixed); both unset generates an ephemeral self-signed RSA-2048 cert at bind. Like upstream, every identity failure — one-sided pair, malformed inline PEM, unreadable path — defers to endpoint bind and logs/skips only that listener (`-t` stays shape-only). Bare `:port` binds the dual-stack wildcard. See [api-listener.md](specs/api-listener.md). |
| `external-controller-unix` | ✓ | HTTP over a Unix socket, relative path resolved under the daemon home, coexisting listeners. Meow refuses non-socket or other-user paths, reclaims only verified stale same-owner sockets and binds with mode `0600`. Bearer authentication is the default. The cleanup guard checks the type, device and inode before unlinking the socket. |
| `external-controller-pipe` | ~ | Parsed on every platform; served on Windows only (byte mode, remote clients rejected, owner-only SDDL ACL on every instance). Warn-ignored elsewhere. |
| `external-controller-cors` | ✓ | Controller CORS policy — the configured `cors.New` wire shape (`allow-origins` globs/echo — `[]` is allow-all — `allow-private-network` default `true`, max-age 300, method allowlist sans `HEAD`, request-header allowlist `{content-type, authorization, origin}`). Upstream gates its permissive `AllowAll` on `secret: ""` only; an absent map under a set/unset secret resolves `["*"]`/`true` defaults, and meow mounts no CORS layer without a secret at all. |
| `tls:` (top-level) | ~ | Only `certificate`/`private-key` apply (the `external-controller-tls` identity — never start a listener alone, warn without it). `client-auth-type`, `client-auth-certificates`, `ech-key`, `custom-certifactes` (sic) parse and warn-ignore. Top-level `certificate`/`private-key` warn as *misplaced* — mihomo reads them nested only. |
| `external-controller-routing-mark` | — | Parsed, warn-ignored (controller listener `SO_MARK` not implemented). |
| `secret` (Bearer auth) | ✓ | Enforced by default on every controller transport. [Unix launcher mode](mihomo-api-compatibility.md#unix-launcher-mode) can also authenticate a subset of requests by socket ownership on an explicit CLI socket. |
| `authentication` + `skip-auth-prefixes` | ✓ | Inbound proxy auth (M1.F-3). |
| `listeners:` named listeners | ✓ | Named listener array (M1.F-1). `type: socks` is accepted as an alias of `type: socks5` (canonical name stays `socks5`); the named-listener `udp` SOCKS option is not ported. Per-listener `proxy:`/`rule:` route overrides and `routing-mark` are supported (see below). Server inbounds include Shadowsocks, AnyTLS, WireGuard and VLESS Vision (`type: vless`, standard TLS 1.3 or REALITY, `listener-vless` in `full` not `minimal`; see §VLESS). `type: tun` declares a flat-form TUN device (`listeners:`-tuned defaults: `mtu` 9000, `udp-timeout` 300, `auto-route` off; presence is the enabled state — `enable`/nested `tun:`/`port`/`listen` are hard errors; one effective TUN — a named entry plus `tun.enable: true`, or two named entries, fails to parse). Starts at boot only and a failed spawn is fatal; `PUT`/`PATCH` `tun.enable` is refused while a named device runs. Same `listener-tun` feature; see [tun.md](tun.md#named-listeners-type-tun-entries). |
| `tun.route-exclude-address` (also named TUN listeners) | ~ | Linux skips the TUN policy table for excluded destinations. macOS subtracts them from the IPv4 and IPv6 split routes. In fake-IP scope, destinations outside the pools already bypass TUN. Nonempty exclusions are rejected for manual routes, global mode on other platforms and overlaps with device subnets or active fake-IP pools. See [TUN route scopes](tun.md#route-scopes). |
| `listeners:` construction validation in `-t` | stricter validation | `meow -t` runs the listener crates' shared offline constructors for Shadowsocks cipher/key material and AnyTLS/VLESS PEM/TLS material and exits nonzero on a failure it can prove without binding sockets or using the network. Runtime startup keeps each type's own contract: a Shadowsocks endpoint whose construction fails is logged and skipped while the remaining listeners serve; an AnyTLS or VLESS endpoint whose construction fails aborts startup with an error. |
| `lan-allowed-ips`, `lan-disallowed-ips` | ✓ | CIDR admission on the mixed/HTTP/SOCKS TCP accept loops only — rejected peers drop silently at `accept` before auth or sniffing. Omitted allow list admits all; explicit `[]` admits none. Top-level keys only; nested under `listeners:` they are a hard parse error. Startup-only like the listeners themselves: `PUT /configs` validates and stores for the next boot. |
| `proxies:` — Shadowsocks | ✓ | Including AEAD 2022 ciphers. |
| `proxies:` — Trojan | ✓ | TLS + WebSocket transport. |
| `proxies:` — Direct, Reject | ✓ | Fully supported. |
| `proxies:` — VMess | ✓ | AEAD VMess outbound with TCP/WebSocket transports. |
| `proxies:` — VLESS | ✓ | Plain VLESS, XTLS-Vision, Reality/uTLS, and post-quantum Encryption (`mlkem768x25519plus`) in the default app build. |
| `proxies:` — HTTP CONNECT outbound | ✓ | Full parity (M1.B-3). |
| `proxies:` — SOCKS5 outbound | ✓ | Full parity (M1.B-4). |
| `proxies:` — Snell | ✓ | v3/v4/v5/v6, UDP-over-TCP, optional HTTP/TLS obfs (v3–v5), v6 `mode` (`default` / `unshaped` / `unsafe-raw`). |
| `proxies:` — Hysteria2 | ✓ | QUIC TCP/UDP, Salamander obfs, port hopping; `down` bandwidth hint only (`up` is parsed but ignored — warns at load). |
| `proxies:` — AnyTLS | ✓ | TCP + UDP (udp-over-tcp v2, opt in with `udp: true`). In the `full` bundle, and therefore in the release binaries; excluded from `minimal`. |
| `proxies:` — WireGuard | ✓ | Userspace WG client (vendored boringtun + smoltcp): standard WG, Cloudflare WARP `reserved`, and per-node in-tunnel `dns`. In the `full` bundle, and therefore in the release binaries; excluded from `minimal`. `amnezia-wg-option` is a hard error; `dialer-proxy` is supported (UDP-capable fronts only — a TCP-only front fails the bind at dial time) — see [wireguard.md](wireguard.md). |
| `proxies:` — MASQUE | ✓ | Cloudflare WARP `type: masque` outbound (HTTP/3 `cf-connect-ip`, QUIC DATAGRAM over smoltcp, P-256 client key + server SPKI pin, TCP + optional UDP). In `full`, excluded from `minimal` — see [masque.md](masque.md). |
| `proxies:` — TrustTunnel | ~ | Opt-in HTTP/2 (`--features trusttunnel`) and HTTP/3 (`--features trusttunnel-h3`, `quic: true`) client outbound; excluded from `full` and `minimal` by default — see [specs/proxy-trusttunnel.md](specs/proxy-trusttunnel.md). |
| `proxies:` — TUIC | ✓ | TUIC v5 outbound (`uuid` + `password`; v4 `token` is an explicit error), UDP `native` / `quic` / `udp-over-stream` v2, 0-RTT, heartbeat. In `full`, excluded from `minimal` — see [tuic.md](tuic.md). |
| `proxies:` — SSH | ✗ | Not implemented. |
| `proxies:` invalid static entries | differs deliberately | [ADR-0002](adr/0002-upstream-divergence-policy.md) Class A: a declared target vanishing changes routing and privacy properties, so lenient startup binds a failed named static leaf as a dead unavailable placeholder — the name keeps resolving and every dial through it fails closed instead of sliding to another target. Strict mode and `meow -t` reject the document. The boundary is deliberate: a name that was never declared (or was removed) keeps mihomo's scan-continuation semantics ([#513](https://github.com/MetaCubeX/mihomo/issues/513)), groups keep their member/liveness rules — a `load-balance` with no usable UDP member and a relay whose chain cannot expand still decline UDP and let ordinary scanning continue — and provider-supplied nodes keep provider-specific filtering/drop semantics. |
| `proxies:` — rematch | ✓ | Control outbound (upstream `C.Rematch`): carries no address and never dials — a rule that selects it stamps `Metadata.rematchName` (`target-rematch-name`) and/or switches the active rule list (`target-sub-rule`) and re-enters the scan iteratively. At least one `target-*` field required; `""` is the explicit clear form (clears the marker / returns to the top-level rules), `null`/omitted leaves the field unchanged. No `server`/`port`; `udp:` is ignored (the transition precedes the capability check) and `dialer-proxy` is a hard error. Re-visiting an adapter or exceeding 32 transitions rejects the flow — no slide to a later rule. |
| `proxies:` — dns | ✓ | Resolver leaf (upstream `C.Dns`): consumes the flow's raw DNS payload through meow's own resolver — the nominal destination is never contacted, `DST-PORT,53,dns-out` is routing syntax only. No endpoint keys; `server`/`port`/`udp`/transport keys are ignored with warnings (any shape, even ill-typed) and `dialer-proxy` is ignored. Works on `proxies:` entries and inside `proxy-providers:`. See [specs/dns-outbound.md](specs/dns-outbound.md). |
| `proxies:` — reject / reject-drop | ~ | `type: reject` matches upstream mihomo (`adapter/parser.go`), preserving the configured name for `proxy-groups` and `rules`. `type: reject-drop` is a **meow-rs extension** (upstream `adapter/parser.go` accepts only `type: reject`). Neither opens sockets: `dialer-proxy` and transport keys (`routing-mark`, `interface-name`, `ip-version`, `tfo`, `mptcp`) are ignored with warnings, unknown endpoint keys warn, empty `name` is rejected, and custom reject/reject-drop leaves are excluded from auto-created `GLOBAL`'s default pick. |
| `proxy-groups:` — selector, url-test, fallback | ✓ | Fully supported. |
| `proxy-groups:` — load-balance | ✓ | round-robin + consistent-hashing (M1.C-1). |
| `proxy-groups:` — relay | ✓ | Chain multiple outbounds (M1.C-2). |
| `rules:` — DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD | ✓ | Fully supported. |
| `rules:` — IP-CIDR, IP-CIDR6 | ✓ | Fully supported. |
| `rules:` — GEOIP | ✓ | MaxMind MMDB. |
| `rules:` — GEOSITE | ✓ | mrs format only — see §Rules. |
| `rules:` — RULE-SET | ✓ | M1.D-5, mrs + yaml formats. |
| `rules:` — PROCESS-NAME | ✓ | Platform lookup wired. `find-process-mode` selects when it runs (below). |
| `rules:` — PROCESS-PATH | ✓ | Same lookup as PROCESS-NAME; plus a `/`-prefix directory match and `*` glob (meow-rs extensions over upstream's filename match). |
| `rules:` — PROCESS-NAME-REGEX, PROCESS-PATH-REGEX | ✓ | Case-insensitive search semantics; comma-protected payloads like DOMAIN-REGEX. |
| `rules:` — PROCESS-NAME-WILDCARD, PROCESS-PATH-WILDCARD | ✓ | Whole-field `*`/`?` glob (`,`-unprotected fixed fields; a fourth field is parsed as upstream params and ignored). |
| `rules:` — IN-NAME, IN-TYPE, IN-PORT, IN-USER | ✓ | Named listeners and auth metadata are wired. |
| `rules:` — SUB-RULE | ✓ | Named rule subsets with cycle detection, including the conditional `SUB-RULE,(<cond>),<name>` form. Condition leaves accept every rule type except `MATCH`/`SUB-RULE` — upstream's logic-leg exclusion set. **Extensions:** a fourth field `SUB-RULE,(<cond>),<name>,<target>` applies a fallback target when the entered block exhausts (upstream has no such field); conditions additionally accept infix `&`/`|`/`!` (upstream parses only the prefix `AND`/`OR`/`NOT` forms). |
| `rules:` — REMATCH-NAME | ✓ | Exact, case-sensitive compare against `Metadata.rematchName` — the marker a `type: rematch` node stamps on the flow. `/` separates alternatives (each token trimmed); an unset marker never matches, and `*`/`|` are literal bytes. Works standalone, inside `AND`/`OR`/`NOT` legs and `SUB-RULE` conditions, and through rule providers. |
| `rules:` — AND, OR, NOT | ✓ | Logic composition supported. |
| `rules:` — MATCH | ✓ | Fully supported. |
| `rule-providers:` — http | ✓ | With interval refresh (M1.D-5). |
| `rule-providers:` — file | ✓ | Loaded once; `interval` is ignored (warn). |
| `rule-providers:` — inline | ✓ | M1.D-5. |
| `dns:` — udp, tcp nameservers | ✓ | Fully supported. |
| `dns:` — DoH (`https://`) | ✓ | See §DNS. |
| `dns:` — DoT (`tls://`) | ✓ | See §DNS. |
| `dns:` — DoQ (`quic://`) | ✓ | RFC 9250 on quiche, behind the `dns-quic` feature (in `full`). Without the feature it is a hard error naming it. |
| `dns:` — `prefer-h3` / `?h3=` | ✓ | Global flag = h3 with HTTP/1.1 fallback; `?h3=true` = HTTP/3 only (mihomo's meaning); `?h3=prefer` / `?h3=false` are meow-rs's per-entry opt-in/opt-out. |
| `dns:` — `default-nameserver` | ✓ | Bootstrap resolver for encrypted upstream hostnames. |
| `dns:` — `nameserver-policy` | ✓ | Exact, `+.`/`*.`/`.` wildcard, `geosite:`/`rule-set:` policy keys. Key order is the lookup priority (document order = first match wins); a matcher key shadows domain keys written after it, and same-slot collisions resolve to the document-last key. |
| `dns:` — `proxy-server-nameserver-policy` | ✓ with safeguards | Dedicated node-domain policy; active only with nonempty `proxy-server-nameserver`. Same ordered keys/values; uses `nameserver-policy-exclusive`. HTTP condition providers and hostname/group/chained proxy dependencies are rejected before policy construction; see [bootstrap requirements](specs/proxy-server-dns-policy.md). |
| `dns:` — `nameserver-policy-exclusive` | ✓ | Defaults to true, matching upstream ordering. A policy match bypasses the fallback filter and general tiers. Set false to restore the previous fallback behavior. |
| `dns:` — `fallback-filter` | ✓ | GeoIP/IP-CIDR/domain gates. |
| `hosts:` (top level) + `dns:` `use-system-hosts` | ✓ | M1.E-5, wildcards supported. |
| `dns:` — `fake-ip` mode | ✓ | v4/v6 pools, `fake-ip-filter`, `fake-ip-filter-mode`, `store-fake-ip` JSON persistence. See §fake-ip mode. |
| `tproxy-port` | ✓ | Linux: real TPROXY TCP inbound (`firewall: false`, `transparent: true`, rules owned by the deployer, bound per `bind-address`/`allow-lan`); macOS: managed pf REDIRECT bound to `127.0.0.1` (unchanged). For the former Linux managed output-chain REDIRECT, declare `listeners:` `type: tproxy` with `firewall: true`. |
| `redir-port` | ✓ | Deployer-REDIRECT listener, meow owns no rules. Same as `listeners:` `type: redir`. |
| `routing-mark` | ✓ | Linux only. `SO_MARK` on every outbound socket; the deployer's rules exempt meow's own traffic. |
| `global-client-fingerprint` | ✓ | Default uTLS ClientHello profile (`chrome`/`firefox`/`safari`/`ios`/`android`/`edge`/`random`, etc.) for `proxies:`/`proxy-providers:` nodes omitting `client-fingerprint`. Node value wins, an omitted or `""` value inherits the global, and an explicit `none` opts out (under VLESS+REALITY the literal `none` passes through to the warn-and-Chrome fallback, as upstream), an unsupported name warns and degrades to backend defaults. Baked at parse — changes ride a full config load, not a `PATCH`. Unversioned `chrome`, `firefox`, `safari`, `ios` and `edge` offer `X25519MLKEM768` ahead of the classical groups; `chrome120`, `firefox120`, `safari16`, `ios14` and `edge85` keep the historical group lists. `android` stays classical. shadow-tls v2 removes the hybrid group after shaping. |
| `global-ua` | ✓ | `User-Agent` override on internal HTTP fetches (providers, subscriptions, geodata, external-ui) and latency probes; `""`/unset = `clash.meta/<version>`. A request-supplied `User-Agent` still wins; values with CR/LF/NUL/control bytes are rejected at admission. `PATCH /configs` applies it live. |
| `proxy-providers:` | ✓ | `http`, `file`, and `inline` sources, provider filters, health checks, and group `use:`. |
| `geodata:` | ✓ | Path overrides, auto-update, interval, and download URL overrides. |
| `geo-auto-update`, `geo-update-interval` (flat) | ✓ | Aliases of `geodata.auto-update` / `geodata.auto-update-interval`; the nested keys win when both are set. The schedule is a startup snapshot — a committed `PUT /configs` change warns that a restart applies it. `geodata-mode`, `geodata-loader`, `geosite-matcher` are accepted and warned on (unsupported selectors), even under `strict: true`. |
| `find-process-mode` | ✓ | `always` looks up every eligible new inbound flow's owner before mode dispatch (and shows it in `/connections`); `strict` (the default) runs the lookup once, only when the first reached rule predicate needs it; `off` never looks up — process rules still evaluate whatever identity the inbound supplied. `PATCH /configs` flips it live; `GET` reports the running mode. |
| `tcp-concurrent` | ✓ | `false` dials each destination's filtered, ordered candidate list strictly sequentially under one shared deadline; `true` keeps the candidate race. **Divergence:** unset defaults to `true` — meow-rs keeps its historical race where upstream defaults `false`. `PATCH /configs` flips it live; a race already in progress keeps its policy. |
| `/metrics` Prometheus endpoint | ✓ | meow-rs enhancement (no Go upstream equiv). |

---

## Config surface parity table

### Fields accepted but with changed semantics

These fields parse without error but behave differently from Go mihomo:

| Field | Go mihomo | meow-rs | Class |
|-------|-----------|-------------|-------|
| `secret` not set | API unprotected | API unprotected (warns at startup) | Same |
| `authentication: ["user:pass"]` | Accepted | Malformed entry (no colon) is hard error | A |
| `authentication: ["user:"]` (empty password) | Accepted silently | Accepted; warn-once | B |
| `skip-auth-prefixes` | Defaults to `[]` | Always includes `127.0.0.1/32` + `::1/128` | A |
| `skip-auth-prefixes` with invalid CIDR | Silently dropped | Hard parse error | A |
| `dns.nameserver: quic://...` | Supported | Supported (same scheme, same 853 default) when built with `dns-quic`; otherwise a hard error naming the feature | — |
| `dns.nameserver: https://…#h3=true` (params in the fragment) | Supported | Hard error with the fix spelled out — `#` is SNI in meow-rs, so parameters belong in `?h3=true` | A |
| `dns.prefer-h3` on a build without `dns-quic` | n/a | Hard load error, never a silent downgrade to HTTP/1.1 | A |
| `dns.nameserver: sdns://...` | Warn-drop (silent) | Hard error | A |
| `dns.nameserver: tls://…#NAME` / `https://…#NAME` | `#` is SNI | Same — `#` is SNI. When `NAME` matches a configured proxy, a warning points out the routing intent was probably `?proxy=NAME` (lowercase `proxy` only), the spelling that tunnels the exchange through that adapter (`tls://8.8.8.8#dns.google?proxy=JP` for SNI + proxy together). | — |
| `dns.nameserver: udp/tcp entry with ?…` | Accepted — `url.Parse` keeps the query and it is silently ignored (semantic drift, not a rejection) | Hard error (`InvalidParams`) — `?` sections exist only on `tls://`/`https://`; plain entries keep `#PROXY`. | A |
| `dns.default-nameserver: tls://...` | Allowed (bootstrap loop risk) | Hard error | A |
| `dns.default-nameserver` absent with encrypted hostname upstream | Fails at first query | Hard error at load | A |
| `nameserver-policy` entry with all URLs stripped | Runtime panic | Hard parse error at load | A |
| `fallback-filter` GeoIP/CIDR gates | Only on primary failure | Also on poisoned responses (non-CN IP, bogon) | A |
| `fallback-filter.geoip: true` with no MMDB | Startup error | Warn-once, gate disabled | B |
| `nameserver-policy` key with `geosite:` prefix | Resolved via geosite DB | Same — resolved via geosite DB (needs geosite DB; warn-skip if absent) | — |
| `nameserver-policy` key with `rule-set:` prefix | Resolved via rule-provider | Same — resolved via rule-provider (domain/classical); `ipcidr` behavior and missing provider are hard errors | — |
| `IN-TYPE` with unknown value (e.g. `IN-TYPE,QUIC`) | Silently no-match | Hard parse error | A |
| `PUT /configs` in-flight connections | Graceful handover | Cold reload, connections dropped + logged | A |
| `PUT /configs` payload with raw YAML (not base64) | Accepted in some versions | 400 with helpful message | B |
| `GET /configs` response includes null Option fields | Full struct with nulls | Only non-null fields returned | B |
| `geodata-mode`, `geodata-loader`, `geoip-matcher`, `geosite-matcher` (flat or nested) | Valid fields | Accepted and merged onto the `geodata:` machinery; the unsupported selectors warn-once (nested wins over flat), even under `strict: true` | B |
| `tcp-concurrent` unset | Upstream default `false` (sequential dials) | meow-rs default `true` — the existing candidate race is preserved unless the operator opts out | B |
| `find-process-mode` | `always`/`strict`/`off` | Same modes; `strict` scans only at the first *reached* process-demanding rule (never for a flow an earlier rule already decided, never per packet on established UDP flows). `off` also suppresses the traffic ledger's app lookup | — |
| `dns.listen` / `external-controller` bind failure at startup | Logs error, daemon keeps running | Hard startup error (process exits non-zero) — no prior listener exists to fall back to (the `dns.listen` half keeps its tolerant keep-old semantics on runtime `PUT /configs` rebind; `external-controller` has no runtime rebind). The *new* `external-controller-{tls,unix,pipe}` endpoints keep upstream's log-and-skip tolerance — only the plain bind is fatal | A |
| `external-controller*` / `external-controller-cors` / `tls:` in `PUT /configs` | Live-rebinds the controller listeners | Committed to the document for the next boot; listeners/CORS are startup snapshots, so a change warns that a restart applies it. The PUT never binds, unlinks, reads PEMs or touches the running listeners | A |
| `dns.listen` set while `dns.enable: false` | Silently ignored | Warn-once that no listener is started | B |
| `keep-alive-idle` / `keep-alive-interval` / `disable-keep-alive` | Tune keepalive on inbound listeners AND outbound dials | Honored on the outbound half only — applied once per physical upstream dial (`0`/absent → 15 s, `0..=32767` hard bounds, `disable-keep-alive` turns it off). The inbound half keeps its own `tcp-keepalive*` family — different defaults (300 s) and different scope; see "Two keepalive families" below | B |
| `profile.store-selected` | `select`-group choices persist to `cache.db` (BoltDB) | Same semantics — restore on load, write on successful selection — but persisted as JSON next to the config; see "Selection persistence" below | B |
| `profile.store-fake-ip` | Persists fake-IP mappings when `true` | Resolution is `profile.store-fake-ip` > `dns.store-fake-ip` > `false`; a disagreement between the two spellings warns once per admission | B |
| `ntp:` | Polls SNTP and (optionally) writes the OS clock | Bounded poll feeding protocol timestamps only — never the OS clock; see "NTP scope" below | A |
| `smux.statistic` | Tracks mux carrier statistics | Parsed and warn-ignored: physical carrier tracking is unavailable; use `/connections`/`/traffic` for per-flow accounting | B |
| `smux.brutal-opts` | TCP Brutal rate cap negotiated per mux carrier (sing-mux `_BrutalBwExchange`) | Implemented: parse leniency mirrored (`up`/`down` weak-decode numbers to text, unparseable → 0, eager shape errors), the exchange runs on every platform and pins the pool to one carrier, `protocol: muxcool` is rejected. The carrier-socket rate cap itself applies only on Linux (tcp-brutal module); non-Linux still negotiates and warns | B |

### Fields that are silently ignored in Go mihomo but error in meow-rs

Go mihomo ignores many config mistakes without any feedback. meow-rs
follows the policy in [ADR-0002](adr/0002-upstream-divergence-policy.md):
security gaps and typo-likely mistakes become hard errors (Class A).

| Mistake | Go mihomo | meow-rs |
|---------|-----------|-------------|
| Duplicate listener port | Silently overwrites last | Hard parse error naming both conflicting listeners |
| Duplicate listener name | Silently overwrites last | Hard parse error |
| Unknown listener type | Silently ignored | Hard parse error (`redir` is a valid type) |
| Shorthand port + `listeners:` entry on same port | Both accepted | Hard parse error (same as duplicate port) |
| `authentication` entry with no `:` | Silently stored with empty password | Hard parse error |
| `authentication` entry with empty username (`:pass`) | Silently accepted | Hard parse error |
| `skip-auth-prefixes` with invalid CIDR | Silently dropped | Hard parse error |
| Malformed IP in `hosts:` | Silently skips | Hard parse error |
| `.dat` geosite file in discovery path | Loads (protobuf) | Hard error + conversion hint (`convert-geo`) |
| `sub-rules:` cycle | May panic or loop | Hard parse error |
| `sub-rules:` reference to undefined block | Runtime no-match | Hard parse error |
| `listeners[].rule` naming an undefined `sub-rules:` block | Runtime no-match → DIRECT | Hard parse error naming the listener and block |
| `listeners[].rule` block missing after a config swap | Falls back to the top-level `rules:` scan | Rejects the flow closed — a vanished override must not silently change egress policy |
| `listeners[].proxy` naming an absent proxy | Rejects | Rejects (same); resolved live per flow, so groups and `PUT /configs` membership changes are honoured |
| `lan-allowed-ips` / `lan-disallowed-ips` under `listeners[]` | Accepted as an unknown key, silently inert | Hard parse error pointing at the top level |
| `lan-allowed-ips` entries | Bare IPs and CIDRs | CIDRs only — `10.0.0.1` is a hard error, `10.0.0.1/32` is the intent |
| `listeners[].routing-mark` on non-Linux | Warns/ignored | Warns and is ignored (ingress `SO_MARK` on the listener socket — unrelated to the top-level outbound `routing-mark`) |
| `nameserver-policy` entry with zero valid nameservers | Runtime panic at first query | Hard parse error at load |
| `IN-TYPE` with unknown protocol name | Silently no-matches all traffic of that type | Hard parse error |
| Base64 payload with URL-safe alphabet (`-`, `_`) | Accepted in some dashboard versions | 400 with decode-error message |

### Named-listener route overrides

`listeners[].proxy` and `listeners[].rule` are the upstream `specialProxy`
/`specialRules` inbound options:

- `proxy:` pins every flow of the inbound to that proxy or group,
  resolved per flow against the live route table before mode dispatch
  and `find-process-mode` — it wins over `rule:`, `mode: global` and
  `mode: direct` too. `DIRECT` is unconditional. A name missing from the
  table, or a UDP flow pinned at a UDP-incapable target, rejects; there
  is no slide back into the rule scan. Hits account under the
  `ListenerProxy` bucket, never a fictitious rule hit.
- `rule:` selects a `sub-rules:` block *of the same document* by name
  (it is not a `RULE-SET` provider and not an `IN-NAME` rule). In rule
  mode the block replaces the top-level `rules:` scan for that inbound;
  exhausting the block — or an empty block — answers DIRECT without
  consulting the main list. Block matches carry no per-rule hit counters
  and cannot be disabled through `/rules`.
- `routing-mark:` sets `SO_MARK` on the listener's own socket at bind
  (Linux only) — an ingress mark for policy routing, unrelated to the
  top-level `routing-mark` key that marks outbound sockets.

---

## Protocols

Protocol sections summarize the current default app build unless a feature flag
is called out explicitly.

### Shadowsocks

Fully supported including AEAD-2022 ciphers. The built-in `v2ray-plugin`
and `gost-plugin` WebSocket transports are included, along with
`shadow-tls` (all three protocol versions), `restls` (both
`version-hint` modes; `force-tls12` maps to the `tls12` path), `jls`
(hello-random authentication over a real TLS 1.3 handshake) and
`kcptun` (KCP ARQ with crypt/FEC/snappy over a smux v1 session pool;
UDP relay via UDP-over-TCP). External SIP003 plugin binaries are
supported via `plugin:` on `ss` nodes and `allow-external-plugin` on
providers.

Feature prerequisites: plain `ss` carries no built-in plugin transport —
`obfs`/`simple-obfs` sit behind `ss-obfs` and `v2ray-plugin` behind
`ss-v2ray-plugin`, while `gost-plugin`, `shadow-tls`, `restls` and `jls`
each sit behind a same-named Cargo feature. All are re-bundled into
`default`/`full`; `minimal` ships `ss-obfs` only — a `plugin:` line naming a
compiled-out built-in keeps the node bound as an unavailable placeholder
whose dials fail with a "not compiled into this build" error (it is never
handed to the external-plugin spawn path). `kcptun` and `ech-tls-tunnel`
were already separate features and behave the same way. The SIP003 binary
name `obfs-local` follows `ss-obfs` too: with the feature on it keeps its
external-subprocess semantics; without it the node fails naming
`ss-obfs` rather than spawning a pruned binary.

### Trojan

Trojan outbound supports BoringSSL TLS. The default `network: tcp` is raw
TLS Trojan; `network: ws` is a standard WebSocket upgrade inside TLS and
carries TCP plus native UDP relay when `udp: true` is enabled. `ws-opts`
supports `path`, `headers`, `max-early-data`, and
`early-data-header-name`; the HTTP Host defaults to the explicit non-empty
`sni`, falling back to `server`.

Trojan gRPC and the V2Ray HTTPUpgrade modes are not implemented. WS early
data is disabled by default (`max-early-data: 0`): when enabled, the
upgrade header can expose part or all of the Trojan password digest to
HTTP-terminating intermediaries. The default early-data subprotocol also
requires the server to echo it; stock mihomo inbound currently omits that
echo, so use `max-early-data: 0` for that server combination.

### VLESS

Supported. Plain VLESS uses the UUID auth header and has no body cipher.
Security comes from the outer transport (`tls: true`). XTLS-Vision flow
(`flow: xtls-rprx-vision`) and Reality/uTLS paths are supported in the default
app build.

VLESS post-quantum **Encryption** (`encryption: mlkem768x25519plus…`, Xray's
ML-KEM-768 + X25519 hybrid handshake that 3x-ui now emits) is supported in the
default app build via the `vless-encryption` feature (bundled into `full`, kept
out of `minimal`). All three XOR modes (`native` / `xorpub` / `random`), 1-RTT
and 0-RTT, and multi-key relay chains interoperate with Xray-core / mihomo
servers. On a build without the feature the `encryption:` line is a hard parse
error pointing at the missing feature.

```yaml
proxies:
  - name: vless-example
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    servername: example.com
    skip-cert-verify: false
    flow: ""                    # "" (plain) | xtls-rprx-vision (network: tcp only)
    encryption: ""              # "" / none, or mlkem768x25519plus.native.0rtt.<key>
    network: ws                 # tcp | ws | grpc | h2 | httpupgrade | xhttp
    ws-opts:
      path: /vless
      headers:
        Host: example.com
    udp: true
```

**Divergences from Go mihomo:**

| Field / behaviour | Go mihomo | meow-rs |
|-------------------|-----------|-------------|
| `flow: xtls-rprx-direct` / `xtls-rprx-splice` | Accepted (deprecated upstream) | Hard parse error — use `xtls-rprx-vision` instead. |
| `encryption: mlkem768x25519plus…` (post-quantum Encryption) | Accepted | Supported with the `vless-encryption` feature (in `full`); otherwise a hard parse error naming the feature. |
| `encryption:` any other non-`""`/`"none"` value | Accepted | Hard parse error — VLESS defines no other body cipher. |
| `smux: {enabled: true}` | Multiplexes | Implemented as sing-mux (smux/yamux/h2mux; default h2mux) for sing-box/mihomo servers, plus Xray Mux.Cool (`protocol: muxcool`, VLESS/VMess) for Xray servers. Legacy `mux:` remains accepted. |
| `tls: false` with no outer encryption | Accepted silently | Warn-once at load — traffic is plaintext. |
| `flow: xtls-rprx-vision` over `network: ws`/`grpc`/`h2`/`httpupgrade`/`xhttp` (no `encryption`) | Loads; every dial fails ("failed to use vision") | Hard parse error — Vision needs `network: tcp` with `tls: true` or REALITY. |
| `reality-opts.support-x25519mlkem768` omitted | Off | On. Current Xray REALITY requires the hybrid share; an older server that understands the group still selects X25519. Set `false` to restore the previous hello. A non-boolean value is a hard parse error. |

#### VLESS Vision server inbound (`listeners: type: vless`)

Implemented behind `listener-vless` (in `full`/`default`, not `minimal`).
The server side is deliberately narrower than the outbound: XTLS
`xtls-rprx-vision` only, native TCP only, and the outer security is either a
standard TLS 1.3 certificate pair or REALITY. TCP and XUDP traffic enter the
same rule engine as the other inbounds; the authenticated `users:` username
is available to `IN-USER`. The flow metadata is stamped `ConnType::Vless`,
so `IN-TYPE,VLESS` matches these flows alongside `IN-NAME`, `IN-PORT`,
`IN-USER`, and the listener `proxy:`/`rule:` override.

```yaml
listeners:
  - name: vision-in
    type: vless
    listen: "0.0.0.0,::"
    port: 443
    reality-config:
      dest: "www.example.com:443"      # mihomo/xray `target` is not accepted
      private-key: "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo"  # example only — generate your own
      short-id: ["0123456789abcdef"]   # even hex, at most 16 chars
      server-names: ["www.example.com"]
      max-time-difference: 120000000   # microseconds; 0 disables freshness
      # require-x25519mlkem768: true  # optional; default false keeps X25519 clients
    users:
      - username: alice                # list form, not username: uuid mapping
        uuid: "71884bd4-d6a0-4e19-9895-3e1d8b469317"
        flow: xtls-rprx-vision
```

For standard TLS instead of REALITY, replace `reality-config` with a flat
`certificate` + `private-key` pair (both file paths or both inline PEM) and
optional `alpn`. The two security modes are mutually exclusive and one is
mandatory — there is no plaintext credential-bearing VLESS server mode.

Migration traps:

- `users:` is the mihomo VLESS **list** shape. An anytls-style
  `users: {alice: uuid}` mapping is rejected with a reshaping hint.
- Every user must spell `flow: xtls-rprx-vision`. The
  `xtls-rprx-vision-udp443` suffix is client-local UDP/443 policy syntax and
  is rejected on a server; no `-udp443` bytes ever appear in the wire flow.
- Inbound uses `reality-config`; `reality-opts` is outbound spelling and
  hard-errors. Xray's nested `target` is spelled `dest`, and `xver` /
  PROXY-protocol handoff is unsupported.
- Empty and all-zero short IDs are credentials meow refuses to mint, not
  wildcards; entries are right-zero-padded to eight bytes, so padded
  duplicates (`"ab"` and `"ab00"`) are rejected too.
- A wrong UUID closes the connection silently after outer authentication —
  it does not fall back, pass through, resolve DNS, or dial the target.
- There is no VLESS fallback chain, no plaintext mode, no VLESS Encryption
  server mode, no generic TCP-over-Mux.Cool, and no WebSocket/gRPC/XHTTP
  front layer. `udp: false` rejects the Mux command before XUDP state.
- UDP is XUDP inside the Vision connection. Control-plane sessions (sid) and
  data-plane `(sid, target)` flows have separate lifetimes: a failed or
  idle-evicted UDP flow respawns on the next datagram instead of blackholing
  the whole sid. Xray GlobalID bytes are parsed for compatibility but do not
  migrate sessions between connections.
- REALITY cover is one fixed transparent TCP relay to `dest`; an ordinary or
  unauthenticated TLS client talks to that target itself. Default REALITY v2
  `mimic.mode: dial-first` deliberately starts one bounded target dial when a
  connection is accepted, before the ClientHello has necessarily been read, and
  an authenticated compatible connection uploads the original prefix once so
  the target's handshake-record envelope can be mirrored. With explicit
  `mimic.mode: off`, authenticated REALITY clients never dial `dest`.
- REALITY self-loops are rejected statically where possible and filtered at
  runtime after address resolution; a target with no non-looping candidate
  fails closed.
- `meow -t` shares startup's TLS/REALITY security construction: unreadable
  certificates, certificate/key mismatches and invalid REALITY parameters
  are `-t` errors, not deferred startup failures. The one boundary `-t`
  keeps is that it binds nothing and never resolves or dials `dest`.
- See [specs/listener-vless.md](specs/listener-vless.md) for the complete
  field table, wire limits, rejection matrix and interoperability evidence.


#### Upgrading REALITY vless listeners to v2 dial-first

Existing configurations need no new key: absent `reality-config.mimic` and
`mimic: {}` both select the default `dial-first` posture. That is an
availability change, not just a parser default. An authenticated connection
that is eligible for mirroring now depends on the fixed cover `dest` being
reachable through its first non-looping resolved address, on the target
presenting a TLS 1.3 flight inside the supported template, and on the
listener's handshake/probe admission quotas. If the target cannot be dialed
the connection closes or follows the pre-commit cover rules; there is no
silent fallback to the old local v1 server handshake after mirroring starts.

Dial-first also has an operational cost before authentication: merely opening
a TCP connection can start DNS resolution, a TCP SYN, or a short-lived empty
connection to `dest` before any ClientHello byte is read. The per-listener
handshake cap, fixed target and absolute deadlines bound occupancy, but this
is not a per-second scan-rate governor. Point `dest` only at infrastructure
you control or are authorized to probe, and rate-limit hostile ingress at the
deployment edge when needed.

The mirror commits only after a quiet window measured from the last observed
target byte: `clamp(floor(connect_elapsed_ms / 2), quiescence-min-ms,
quiescence-max-ms)` per connection. This is a bounded idle-gap budget, not a
correctness proof or a target-RTT calibration, and its effect on proxy
success is not monotone — see
[specs/listener-vless.md](specs/listener-vless.md#reality-v2-mirror-mode) for
the full semantics. The wait is the designed cost: in a controlled loopback
measurement the per-connection setup median was about 19 ms at the defaults,
9 ms with `quiescence-min-ms: 5`/`quiescence-max-ms: 10`, and 1.3 ms with
`mode: off` — which skips target interaction entirely rather than running a
zero window. The validated 5 ms floor is a target-specific canary setting,
not a general recommendation — and because the formula halves the observed
connect time, a low floor is not necessarily the actual window either. When
reading metrics, keep the three outcomes separate: pre-commit
`late_dest_bytes` cover is wire-correct TLS with the target but not an
authenticated REALITY success, post-commit `dest_tail`/`dest_eof`/`dest_io`
closes are user-visible failures with no cover or retry, and only a verified
client Finished is a mirror hit.

To restore the v1 behavior deliberately, set:

```yaml
reality-config:
  # ...
  mimic:
    mode: off
```

and restart meow. `off` is chosen before the handshake and preserves the v1
local REALITY handshake plus ordinary unauthenticated cover dialing. It is
not shape-equivalent to mihomo's REALITY server, which still mirrors target
record lengths into its locally generated flight; `off` skips target
interaction entirely for authenticated connections. Editing the committed
config through `PUT /configs` does not hot-swap an active listener: absent,
`{}` and explicit default-valued mimic blocks compare as the same startup
snapshot, while a real mode change only produces the restart notice and
leaves running sockets, quotas and handshakes untouched.

### HTTP CONNECT outbound

Supported. HTTP/1.1 CONNECT tunnel with optional Basic auth and custom headers.
Optional TLS wrapping of the proxy connection.

```yaml
proxies:
  - name: corp-http-proxy
    type: http
    server: proxy.corp.example
    port: 8080
    username: alice             # optional; both username + password or neither
    password: s3cr3t
    tls: false                  # wraps TCP connection to the proxy in TLS
    skip-cert-verify: false     # only used when tls: true
    headers:                    # injected into the CONNECT request only
      X-Forwarded-For: "1.2.3.4"
```

**Divergences from Go mihomo:**

| Behaviour | Go mihomo | meow-rs |
|-----------|-----------|-------------|
| Only `username` set (no `password`) | Undefined | Hard parse error — orphaned credential is almost certainly a typo (ADR-0002 Class A). |
| Proxy auth schemes other than Basic (Digest, NTLM) | Supported | M1 supports Basic only. Unknown auth challenge → `Err(ProxyAuthFailed)`. |
| Proxy returns 407 | `ProxyAuthFailed` | Same, clearly named in logs: "http proxy auth failed". |

### SOCKS5 outbound

Supported. SOCKS5 TCP tunnel (CMD `0x01` CONNECT) and UDP relay (CMD `0x03`
UDP ASSOCIATE when `udp: true`) with optional username/password auth and
optional TLS-over-SOCKS5. Under `dialer-proxy`, UDP ASSOCIATE datagrams ride
the front proxy's own UDP association (a UDP-less front fails closed at dial
time).

```yaml
proxies:
  - name: socks5-node
    type: socks5
    server: 10.0.0.1
    port: 1080
    username: bob               # optional; both username + password or neither
    password: hunter2
    tls: false                  # SOCKS5-over-TLS (uncommon)
    skip-cert-verify: false
    udp: true                   # enables UDP ASSOCIATE (default false)
```

**Divergences from Go mihomo:**

| Behaviour | Go mihomo | meow-rs |
|-----------|-----------|-------------|
| Only `username` set (no `password`) | Undefined | Hard parse error (ADR-0002 Class A). |
| Server selects no-auth despite credentials offered | Accepted | Proceeds without sub-negotiation — credentials not sent. This matches upstream behaviour. |

**Domain names preferred over IPs:** if `metadata.host` is set, SOCKS5 sends
an `atyp 0x03` (domain) request. IP-only dial is used only when no hostname is
available. This preserves domain for SNI and logging on the destination server.

### WireGuard

Supported behind the `wireguard` Cargo feature — part of the `full` bundle, so
the published release binaries carry it; `minimal` builds leave it out
(ADR-0007 binary-size caps). The client is a userspace stack: a vendored
boringtun 0.7.1 noise layer (ring replaced by RustCrypto) over smoltcp. Full
field reference, compatibility table and Phase-1 scope:
[wireguard.md](wireguard.md).

```yaml
proxies:
  - name: warp
    type: wireguard
    server: engage.cloudflareclient.com
    port: 2408
    ip: 172.16.0.2
    private-key: eCtXsJZ27+4PbhDkHnB923tkUn2Gj59wZw5wFA75MnU=
    public-key: bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=
    udp: true
```

**Divergences from Go mihomo:**

| Field / behaviour | Go mihomo | meow-rs |
|-------------------|-----------|-------------|
| `amnezia-wg-option` | AmneziaWG obfuscation fields | Hard parse error — Phase-1 is standard WireGuard only (Phase-3 planned). |
| `dialer-proxy` on the node | Field accepted by the outbound schema | Supported — the endpoint's UDP transport rides the front's UDP association (UDP-capable fronts only; a TCP-only front fails the bind at dial time — closed, never a silent direct egress). |
| `dns` | Per-node tunnel DNS list | Supported inside the node's smoltcp stack when `remote-dns-resolve: true` (UDP, TCP, DoT, DoH, DoQ/DoH3); rejects `#PROXY`/`?proxy=`, `system`, `rcode://`, unreachable IP upstreams, and hostname upstreams without an IP-literal bootstrap sibling. Warns when set alongside `remote-dns-resolve: false`. |
| `ip-stack: system` | Kernel WG stack | Warn-once, then runs smoltcp anyway — no kernel WG mode in Phase-1. |
| `mtu` | No bound enforced (default `1408`) | Enforced range 640–9000, default `1420` — the smoltcp inner MTU (`mtu − 64` WG overhead) must stay ≥ 576. |
| `udp` / `remote-dns-resolve` | Default `false` | Default `true` — UDP relay and destination hostname resolution (`dns` in-tunnel when set, local resolver when `dns` is empty) are on unless disabled. |
| `type: wireguard` without the feature | n/a | Parse error naming the `wireguard` feature — same contract as `anytls`. |

### Not supported in the default app build

The following protocols are not available in the default app build. Using them
in `proxies:` will produce a hard parse error unless a feature note says
otherwise:

- **SSH** — niche; deferred.
- **TUIC** — supported behind the `tuic` Cargo feature. Part of the `full`
  bundle, so the published release binaries carry it; `minimal` builds leave
  it out and a `type: tuic` node there fails to parse with an error naming
  the feature (ADR-0007 binary-size caps). TUIC v5 only — a v4 `token` node
  is an explicit error.
- **WireGuard** — supported behind the `wireguard` Cargo feature. Part of the
  `full` bundle, so the published release binaries carry it; `minimal` builds
  leave it out and a `type: wireguard` node there fails to parse with an error
  naming the feature (ADR-0007 binary-size caps).
- **AnyTLS** — supported. Part of the `full` bundle, so the published release
  binaries carry it; `minimal` builds leave it out (ADR-0007 binary-size caps).

---

## Proxy groups

Duplicate group names — including a group colliding with a `proxies:` entry
or a built-in — are a hard error at load time, same as upstream
(`proxy group %s: the duplicate name`). Duplicate `proxies:` leaf names are
more permissive than upstream: the last declaration wins instead of
erroring. Cyclic group declarations are likewise a hard error matching
upstream's `proxyGroupsDagSort`; meow reports the actual cycle path
(`proxy-group cycle detected: A -> B -> A`) where upstream lists only the
involved names.

### selector, url-test, fallback

Fully supported. `url-test` uses real HTTP GET (not raw TCP).
`select` accepts but ignores `url`/`interval`/`lazy`/`tolerance`/
`expected-status` — warn-once per field; it runs no probe loop (upstream
sweeps static members of every group type since v1.18.4).

### load-balance

Supported in M1.C-1. Two strategies: `round-robin` (default) and
`consistent-hashing` (sticky by destination — mihomo `getKey`: IP-literal
host verbatim, domain reduced to eTLD+1, else `dst_ip`). The `minimal`
build leaves out the public-suffix list and keys a domain on its last two
labels instead, so every `*.co.uk` host shares one member. Periodic
health-check using the same URL-probe mechanism as `url-test`.

```yaml
proxy-groups:
  - name: lb-group
    type: load-balance
    proxies:
      - proxy-a
      - proxy-b
      - proxy-c
    url: https://www.gstatic.com/generate_204
    interval: 300               # health-check sweep, seconds (0 = disabled)
    strategy: round-robin       # round-robin (default) | consistent-hashing
    lazy: true                  # default (inherits top-level health-check-lazy)
```

**Divergences from Go mihomo:**

| Behaviour | Go mihomo | meow-rs |
|-----------|-----------|-------------|
| Unknown `strategy` value | Falls back to round-robin silently | Hard parse error — wrong strategy means wrong distribution (ADR-0002 Class A). |
| All proxies dead | Returns a dead proxy slot; dial fails | Returns `NoProxyAvailable` immediately — fast, named failure (Class B). |
| `consistent-hashing` with no alive proxies | Panics (index out of bounds) | Returns `NoProxyAvailable` cleanly (Class A). |
| `consistent-hashing` hash seed | `utils.MapHash` is process-seeded — assignments reshuffle on every restart | Same destination key (`getKey`: IP-literal host → host, domain → eTLD+1, else `dst_ip`) + `jumpHash` over the **full** member list with dead-member retry — but hashed with a fixed FNV-1a-64, so assignments are stable across restarts (Class B, strictly better for stability). |

**Note on "consistent-hashing":** since #621 the key and hash shape match
upstream — destination-keyed `jump_hash` over the full member list, not a
client-IP modulo hash. The remaining difference is the seed: upstream's
`maphash` is seeded per process (assignments are not even reproducible
upstream across restarts); ours is fixed FNV-1a-64. See
`docs/specs/group-load-balance.md` divergence row 4.

### relay

Supported in M1.C-2. Chains ≥2 outbounds in sequence:
`client → proxy[0] → proxy[1] → … → target`.

```yaml
proxy-groups:
  - name: double-hop
    type: relay
    proxies:
      - first-hop    # connects to second-hop's server address
      - second-hop   # connects to the actual target

  - name: triple-hop
    type: relay
    proxies:
      - proxy-a
      - proxy-b
      - proxy-c      # innermost hop connects to the target
```

**Divergences from Go mihomo:**

| Behaviour | Go mihomo | meow-rs |
|-----------|-----------|-------------|
| Single-proxy relay (`proxies` length 1) | Silently acts as passthrough | Hard parse error — likely misconfiguration (ADR-0002 Class A). |
| Empty `proxies` list | Panics | Hard parse error (Class A). |
| UDP through two or more proxy hops (DIRECT hops not counted) | Chains the exit's UDP through the earlier hops | Returns `UdpNotSupported` and the rule is skipped for UDP; chained UDP is a follow-up (Class A). |
| `url:`/`interval:`/`lazy:`/`tolerance:`/`expected-status:` on a relay group | Probes static members (since `90bf158`, v1.18.4) | Warn-once per field; no probe loop runs (Class B). |
| `use:`/`include-all*`/`filter:`/`exclude-*:` on a relay group | Relay accepts provider members | Warn-once per field; relay is static-only (Class B). |

**UDP relay:** UDP always leaves from the chain's exit, never from an
earlier hop. DIRECT hops are dropped first, as upstream does, and the
proxy hops that remain decide:

- none (`[DIRECT, DIRECT]`): UDP goes out directly;
- one (`[DIRECT, ss-b]`): `ss-b` sends the UDP itself, the same exit as
  the chain's TCP. Its own `udp` support decides;
- two or more (`[ss-a, ss-b]`): `dial_udp()` returns `UdpNotSupported`,
  and the group reports no UDP support, so a UDP flow skips the rule that
  targets it. meow cannot yet chain UDP through relay hops.

To get chained UDP today, give the exit node a `dialer-proxy` instead of
a relay group. Shadowsocks and SOCKS5 then open their UDP association
through the front's own UDP relay, and Trojan, VLESS, Snell and mux
sessions carry UDP inside the chained TCP stream (see the `dialer-proxy`
entry under [Known-broken patterns](#known-broken-patterns)).

**Error messages:** intermediate hop failures include the hop index and
the inner error, e.g.: `"relay chain failed at hop 1 (proxy-b → proxy-c): <inner error>"`.

**Group references in relay chains:** listing a Selector or URLTest group
as a relay hop is allowed. The currently-selected proxy in that group is
used at dial time. This matches upstream.

**Non-first hops** run the adapter's full post-connect pipeline — its own
TLS/WS/obfs stack to its own server, then the protocol handshake — over the
preceding hop's stream (mihomo `DialContextWithDialer` semantics).
`direct`, `reject`, `http`, `socks5`, `snell`, `vless`, `vmess`, `trojan`,
`anytls`, and `ss` (built-in obfs/v2ray-plugin/ech-tls-tunnel included —
`ss-obfs`, `ss-v2ray-plugin`, `ech-tls-tunnel` features respectively) all
terminate a relay chain. Two carve-outs fail loudly instead of silently
misbehaving: `hysteria2` (QUIC/UDP cannot ride a TCP stream — first-hop
only) and `ss` with `gost-plugin`/`shadow-tls`/`restls`/`jls` (when those
per-plugin cargo features are compiled in) or an
external SIP003 plugin (the plugin owns its outbound leg — a record-level
transport cannot be replayed over an already-proxied stream). Mux pooling
(`smux`/`yamux`/`h2mux`/`muxcool`) is bypassed on relay hops: a
relay-supplied stream is single-use and cannot be re-dialled.

**No health-check on the relay group itself.** Relay is a fixed chain, not
a pool. For health-aware relay, wrap relay groups inside a Fallback group.

---

## Rules

### Rule types

See quick checklist above for status of each rule type.

### GEOIP

Supported. Uses MaxMind MMDB format (`Country.mmdb`). Discovery chain:

```
$XDG_CONFIG_HOME/meow/Country.mmdb
$HOME/.config/meow/Country.mmdb
./meow/Country.mmdb
```

The file name is matched ignoring case, so a `country.mmdb` is picked up too;
for `IP-ASN`, an `ASN.mmdb` is used when there is no `GeoLite2-ASN.mmdb`.

### GEOSITE

Supported (M1.D-2), **mrs format only**. If you have a `.dat` geosite file,
convert it using the MetaCubeX `convert-geo` tool before migrating:

```bash
# Convert geosite.dat → geosite.mrs
metacubex convert-geo geosite.dat -o geosite.mrs
```

Discovery chain: same pattern as GEOIP but for `geosite.mrs`.

Go mihomo supports both `.dat` and `.mrs`. meow-rs supports mrs only
(Class A divergence, ADR-0002).

### rule-providers

mrs and yaml formats both supported (M1.D-5). `inline` type supported.
`interval:` refresh supported for HTTP providers.

**Format auto-detection:** `.mrs` suffix or `Content-Type: application/x-mrs`
→ mrs parser. Anything else → YAML attempt (clear error on binary garbage).

---

## DNS

### Encrypted upstreams (DoH / DoT)

Supported in M1.E-1. URL syntax:

```yaml
nameserver:
  - https://1.1.1.1/dns-query#cloudflare-dns.com    # DoH with SNI
  - tls://8.8.8.8:853#dns.google                    # DoT with SNI
  - udp://223.5.5.5:53                               # Plain UDP (unchanged)
```

**DoH (`https://`) and DoT (`tls://`)** are behind `dns-encrypted`, and
**DoQ (`quic://`)** is behind `dns-quic` (both bundled in `full` / release
binaries, both excluded from `minimal`). On a `minimal` build without those
features, `tls://`/`https://` error naming `encrypted` and `quic://` errors
naming `quic-dns` (`prefer-h3`/`?h3=` names `dns-quic`) — use plain
`udp://`/`tcp://` there or rebuild with `--features dns-encrypted` /
`--features dns-quic`.

**`default-nameserver` required when encrypted upstream uses a hostname** (not
an IP literal). If you specify `https://cloudflare-dns.com/dns-query` without
`default-nameserver`, config load fails with a clear error. Hard-coded IP
literals (`https://1.1.1.1/dns-query#cloudflare-dns.com`) do not need a
bootstrap server.

### fake-ip mode

Supported. `enhanced-mode: fake-ip` assigns each resolved host a stable
synthetic IP from the configured CIDR. The tunnel rewrites incoming
connections back to the hostname before rule matching, mirroring upstream
`tunnel/tunnel.go::preHandleMetadata`.

```yaml
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: "198.18.0.1/16"      # default if omitted
  fake-ip-filter:
    - "+.local"
    - "+.lan"
    - "example.corp"                  # plain entry = exact match only
  fake-ip-filter-mode: blacklist      # default; whitelist and rule also accepted
  store-fake-ip: true                 # optional: persist mappings across restart
```

- **Pool layout.** Network/.1 (gateway)/.2/.3/broadcast are reserved; first
  allocatable is `network + 4`. Effective capacity = `prefix_size − 4`.
  Sequential cursor, wraps on exhaustion and evicts the oldest mapping.
- **Filter.** `BlackList` (default) routes matched hosts through the real
  resolver; `WhiteList` does the opposite. Plain entries are exact matches
  (`example.com` matches only `example.com` — same as upstream DomainSet
  semantics); use `+.example.com` for apex + any-depth subdomains, `*.` for
  exactly one label, `.` for any-depth subdomains excluding the apex.
  `rule-set:` / `geosite:` entries import domain sets (comma-separated names,
  e.g. `rule-set:ads,private,cn`; `rule-set` providers must be `domain` or
  `classical`). `fake-ip-filter-mode: rule` evaluates ordered domain rules
  (`DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `DOMAIN-REGEX`,
  `DOMAIN-WILDCARD`, `GEOSITE`, `RULE-SET`, and `MATCH`) top-to-bottom with
  `fake-ip` / `real-ip` actions, defaulting to `fake-ip` when no rule matches.
- **AAAA in v4-only configs.** Returns NOERROR-empty so clients fall back
  to IPv4 cleanly. To allocate v6 fake IPs alongside the v4 pool, set
  `fake-ip-range6` (e.g. `fdfe:dcba:9876::/64`) — an IPv6 CIDR in
  `fake-ip-range` itself makes the single pool v6-only.
- **Persistence.** `store-fake-ip: true` writes `fakeip-v4.json` /
  `fakeip-v6.json` under the provider cache dir (next to the config file
  for file-backed runs; the resolved home dir under `--config-string`),
  atomic via tmp + rename. Differs from upstream's bbolt format — there
  is no migration path between the two on-disk layouts.
- **Flush.** `POST /cache/fakeip/flush` clears every allocation and resets
  cursors. 204 on success.

### hosts and use-system-hosts

Fully supported (M1.E-5). Wildcard entries:

```yaml
hosts:
  "*.corp.internal": "10.0.0.50"     # single-label wildcard: one sub-label only
  "+.corp.internal": "10.0.0.50"     # apex + any-depth subdomains (NOT equivalent)
```

Both syntaxes work in config and are stored verbatim: `*.` matches exactly
one subdomain label, `+.` covers the apex plus subdomains at any depth, and
`.` covers any-depth subdomains excluding the apex. When two keys land on
the same trie slot (`x` vs `+.x`, `.x` vs `+.x`, or spellings that
normalize together), the document-last writer wins — mihomo's `setData`
parity — and the document order round-trips through config saves.

Dead keys are surfaced, not rejected outright: a key whose body still holds
an empty label (`a..b`, `..x`, `+..x`) builds a trie node no query can
reach, and an all-dots or prefix-only body (`"."`, `"+."`) is refused by
the insert — meow warns naming the key in lenient mode and fails the load
under `strict: true`, where mihomo's `ValidAndSplitDomain` rejects both
classes outright. Trailing-dot spellings (`x.com.`, `x.com..`) stay legal:
they normalize onto the same slot as `x.com`. The check covers config
`hosts:` keys only — the system hosts file merged in by `use-system-hosts`
is out of scope: it is parsed leniently line-by-line and its entries never
pass through the dead-key validation. Before turning on `strict: true`,
run `meow -t` once in lenient mode — the warnings name every dead key the
strict load would refuse, so you can fix the list first.

The same dead-key concept reaches the `rules:` list per rule type, judged
against the normalized host rules compare with: `DOMAIN` flags its payload
against `is_valid_host` itself — the gate every `host`/`sniff_host`
producer passes — so besides an empty label, a leading or trailing dot, and
any byte no hostname carries (`*`, `+`, `?`, a space, non-ASCII —
`DOMAIN,*.x.com` can never equal a host; `*` belongs on `DOMAIN-WILDCARD`),
all-numeric non-IP spellings like `DOMAIN,2130706433` or `DOMAIN,123.456`
are dead too (libc `inet_aton` forms no listener produces), while
`DOMAIN,10.0.0.1` and `DOMAIN,0x7f000001` stay live — `sniff_host` can
still carry the literal, and `0x7f000001` is a legal hostname spelling a
client may send. `DOMAIN-SUFFIX` keeps the label-structure check rather
than the oracle — an all-numeric payload can still end a legal mixed host
(`x.2130706433`), so it only flags an empty label, a leading or trailing
dot, or alphabet-impossible bytes (`DOMAIN-SUFFIX,x.com` already covers
apex plus subdomains, so `+.` adds nothing);
`DOMAIN-WILDCARD` flags any literal byte outside the same alphabet —
its matcher globs `*` only (no `?` glob either), so `+.x.com` and
`a?b` are dead literal bytes there too — plus dead literal labels;
`DOMAIN-KEYWORD` flags `..` and any byte no normalized host can carry
(`*`, `+`, `?`, a space, non-ASCII — every `host`/`sniff_host`
producer passes the hostname gate, so such a needle is never a
substring) — a `foo.` needle still matches `foo.bar` as a substring,
though it no longer hits the bare `foo` under trailing-dot
normalization — the same residual applies to an anchored
`DOMAIN-REGEX` like `^foo\.$`, which is otherwise not checked: an
arbitrary pattern's reachability is not decidable by label inspection
(the *empty* pattern is the one decidable case — see below). Two more
surfaces get the same pass: `sub-rules:` bodies and `AND`/`OR`/`NOT`
legs flag the defects above (reported against the block name or the
outer rule line). An *empty* payload is flagged separately per type —
never as dead, but as a silent match-all spelled out: `contains("")`
is always true, so `DOMAIN-KEYWORD,,X` swallows every flow rather than
dying (a comma slip for `MATCH,X`, which mihomo also accepts as a
match-all); `Regex::new("")` is a zero-width match, so
`DOMAIN-REGEX,,X` does the same; and since `rule_host()` is `""` on
host-less flows, `DOMAIN,,X` / `DOMAIN-SUFFIX,,X` still match every
IP-literal destination — a host-less match-all, warned as such rather
than mislabeled "dead". Empty domain payloads fail validation when
`strict` is omitted or `true` (only `strict: false` downgrades them to
warnings), whereas non-empty dead domain payloads warn and keep the
parsed rule unless `strict: true` is set explicitly.

---

## Inbound authentication

```yaml
authentication:
  - alice:hunter2
  - bob:s3cr3t

skip-auth-prefixes:
  - 192.168.0.0/24
```

- Loopback (`127.0.0.1/32`, `::1/128`) is always bypassed regardless of config.
- Entry with no `:` → hard parse error (typo detection).
- SOCKS5: advertises method 0x02 when credentials configured.
- HTTP: returns 407 on CONNECT and forward-proxy requests when auth fails.
- TProxy: auth never applied.

---

## Removed features

These Go mihomo features are intentionally excluded from meow-rs. Configs
using them will produce a clear error at startup.

| Feature | Reason | Alternative |
|---------|--------|-------------|
| SSH protocol | Protocol scope and dependency budget | Revisit in M2+ if users need it |

---

## Top-level knobs (`profile:`, `ntp:`, `keep-alive-*`)

Three sections Go mihomo users already have in their configs resolve to
slightly different machinery in meow-rs.

**Selection persistence.** `profile.store-selected` (default `true`,
matching upstream) restores `select`-group choices at load and records
successful `PUT /proxies/{name}` selections — but meow-rs stores the map
as JSON next to the config file, while mihomo uses BoltDB `cache.db`.
The files are not interchangeable: migrating means keeping the directory
contents and letting meow write its own store (nothing crashes; the old
`cache.db` is simply never read). `store-selected: false` disables both
restoration and writes, like upstream, and does not delete an existing
cache file. Configs loaded via `--config-string` have no backing path
and persist nothing.

**Fake-IP persistence.** `profile.store-fake-ip` outranks
`dns.store-fake-ip`, which outranks `false` — declare both with
different values and one warns which spelling won. The flag only takes
effect for fake-IP DNS modes.

**NTP scope.** The `ntp:` section polls the configured server (default
`time.apple.com:123`, every `interval` minutes, at most three attempts
per poll, ±24 h offset cap) and feeds the offset into exactly two
protocol fields: VMess auth-ID timestamps and the REALITY client
timestamp. Before the first successful sample — and after the section
is disabled — those fields use wall time. Everything else keeps the OS
clock: **TLS/QUIC certificate verification is unchanged**, so a host
whose clock is badly skewed still fails certificate checks until the OS
time is fixed (the NTP offset only ever *adds* skew-tolerance to the two
protocol fields it owns; it cannot repair TLS). `write-to-system: true`
is parsed for config compatibility and warn-ignored — meow-rs never
invokes a clock-setting syscall, even under root. `dialer-proxy` names
an existing top-level proxy/group (or `DIRECT`) the poll dials through;
the name must exist whenever the section is enabled.

**Two keepalive families.** mihomo's flat `keep-alive-*` keys tune both
accept-side and dial-side sockets; meow-rs splits them. `tcp-keepalive`,
`tcp-keepalive-idle`, `-interval`, `-probes` stay the *inbound* family
(defaults 300 s/30 s/5, listener-startup scope, applied to accepted
sockets). `keep-alive-idle`, `keep-alive-interval`,
`disable-keep-alive` are now honored on the *outbound* family — applied
once per physical upstream connect on every dial path (defaults 15 s,
bounds `0..=32767`, probes fixed at 9). Setting only the flat keys no
longer silently does nothing; wanting the old inbound tuning still means
`tcp-keepalive*`.

**Mux `statistic`.** The flag parses and, when `true`, warns that
physical carrier tracking is unavailable — the mux pool has no
per-carrier surface; per-flow accounting lives in `/connections` and
`/traffic`. `0/0/0` pool sizing keeps warning it disables sharing; the
shipped defaults are `4/4/4` from a single source (`MuxOptions::default`).

## meow-rs-only features

These exist in meow-rs but have no equivalent in Go mihomo. Dashboard
tools built for Go mihomo will ignore them.

| Feature | Path / Field | Notes |
|---------|-------------|-------|
| Prometheus metrics | `GET /metrics` | Native scrape endpoint; Go mihomo has no equivalent (M1.H-2) |
| Subscription management API | `GET\|POST /api/subscriptions`, `DELETE /api/subscriptions/{name}`, `POST /api/subscriptions/{name}/refresh` | meow-rs-specific |
| Extended proxy group API | `GET\|POST\|PUT\|DELETE /api/proxy-groups[/:name]` | meow-rs-specific |
| Rule CRUD API | `POST\|PUT\|DELETE /rules[/:index]`, `POST /rules/append`, `POST /rules/reorder` | Runtime rule editing; `PATCH /rules/disable` and `GET/PUT/DELETE /storage/{key}` match upstream |
| Logbook | `GET\|DELETE /logbook`, `logbook: {enable: true\|false}` | Persistent record of notable engine events, kept 7 days in `<home>/logbook/logbook.db`; in the standalone CLI defaults to enabled when a servable `external-controller*` is configured and disabled when headless; not in `minimal` builds ([ADR-0014](adr/0014-logbook.md)) |
| Traffic ledger | `GET\|DELETE /traffic/ledger`, `traffic-ledger: {enable: true\|false, hosts: true, apps: true}` | Per-day traffic by host, app, policy and interface, kept 62 days in `<home>/traffic/traffic.db`; in the standalone CLI defaults to enabled when a servable `external-controller*` is configured and disabled when headless; not in `minimal` builds ([ADR-0015](adr/0015-traffic-ledger.md)) |
| Inbound socket keepalive + relay idle bound | `tcp-keepalive`, `tcp-keepalive-idle`/`interval`/`probes`, `tcp-idle-timeout` | `SO_KEEPALIVE` + timing on every accepted inbound socket, and an opt-in whole-connection idle bound that reaps relays silent in both directions for `tcp-idle-timeout` seconds (off when absent or `0` — kernel keepalive probes are not relay bytes, so a live-but-silent flow like IMAP `IDLE` is still reaped once opted in); keepalive is a listener-startup snapshot, the idle bound is applied by `PUT /configs` to relays started after the commit |

Keep these under the `/api/` prefix so they do not collide with
Clash-compatible paths.

---

## Feature flags (Cargo features)

meow-rs uses Cargo feature flags where Go mihomo uses build tags:

| Go mihomo build tag / upstream | meow-rs Cargo feature | Default |
|-------------------------------|--------------------------|:-------:|
| Encrypted DNS (DoH, DoT) | `meow-dns/encrypted` | on |
| BoringSSL-backed uTLS/ECH paths | `meow-app/boring-tls` | on for `meow-app` |
| Full app bundle | `meow-app/full` | on |
| Minimal app bundle | `meow-app/minimal` | off |
| AnyTLS outbound | `meow-app/anytls` (in `full`, not in `minimal`) | on |
| WireGuard outbound | `meow-proxy/wireguard` (in `full`, not in `minimal`) | on |
| Cloudflare WARP MASQUE outbound | `meow-app/masque` (in `full`, not in `minimal`) | on |
| Logbook (bundles SQLite) | `meow-app/logbook` (in `full`, not in `minimal`) | on |
| Traffic ledger (SQLite + public-suffix list) | `meow-app/traffic-ledger` (in `full`, not in `minimal`) | on |
| Shadowsocks inbound (`listeners:` `type: shadowsocks`) | `meow-app/listener-shadowsocks` (in `full`, not in `minimal`) | on |
| VLESS Vision inbound (`listeners:` `type: vless`) | `meow-app/listener-vless` (in `full`, not in `minimal`) | on |

MASQUE nodes use the mihomo-style `type: masque` surface with WARP's
P-256 registration `private-key` and server SPKI `public-key`; they work
in `full` release binaries. `network: h2`/`h3-l4proxy`,
`remote-dns-resolve: true`, per-node `dns`, a custom `uri` and a
non-empty `bbr-profile` are explicit unsupported-value errors rather
than silent degradation. See [`docs/masque.md`](masque.md) for the full
field matrix.

To build without encrypted DNS (smaller binary):

```bash
cargo build --release --no-default-features -p meow-dns
```

---

## Migration steps by subscription type

### Type 1: Standard Clash Meta subscription (SS + VLESS/VMess, rule-set)

Most common format from public providers. Typical issues:

1. **Unsupported proxy types** — SSH, ShadowsocksR, and other niche
   upstream protocols still need replacement or removal. TUIC (v5), AnyTLS and
   WireGuard work out of the box in the release binaries (the `full` bundle);
   a `minimal` build needs the `tuic`, `anytls` or `wireguard` feature.
   TUIC v4 (`token`) nodes are rejected with an explicit error — only v5
   (`uuid` + `password`) is supported.
2. **`enhanced-mode: fake-ip`** — supported. Migration from a prior
   meow-rs release that warned-and-fell-back to `normal` is automatic;
   no config change required.
3. **`fake-ip-range` / `fake-ip-filter`** — honoured. Defaults to
   `198.18.0.1/16` when range is omitted; filter defaults to empty
   (`BlackList` mode never skips).
4. **GEOSITE rules with `.dat` files** — convert to mrs format:
   ```bash
   metacubex convert-geo geosite.dat -o geosite.mrs
   ```
5. **Encrypted nameservers (`tls://`, `https://`, `quic://`)** — supported in
   `full` / release binaries via `dns-encrypted` / `dns-quic`; a `minimal`
   build excludes both, so use plain `udp://`/`tcp://` there or rebuild with
   `--features dns-encrypted` / `--features dns-quic`.
6. Run `-t` to validate: `meow -f config.yaml -t`

### Type 2: Enterprise split-tunnel (nameserver-policy, IN-NAME rules)

1. **Named listeners** — `IN-NAME` / `IN-TYPE` rules require the `listeners:`
   array (M1.F-1). Shorthand ports (`mixed-port`, `socks-port`) get auto-names
   (`"mixed"`, `"socks"`) — `IN-NAME,mixed,...` works without changes.
2. **`nameserver-policy` with `geosite:` keys** — entries like
   `"geosite:cn": [...]` work when a geosite `.mrs` database is loaded. If no
   geosite DB is available, those policy entries are skipped with a warn-once.
3. **`authentication:`** — ensure each entry has a colon separating username and
   password. Entries without a colon are a hard parse error.
4. **`skip-auth-prefixes:`** — loopback (`127.0.0.1/32`, `::1/128`) is always
   skipped even if not listed. Invalid CIDRs are a hard parse error.

### Type 3: Transparent proxy (tproxy, Linux)

1. **TUN users** — meow-rs has a `tun:` section (feature `listener-tun`;
   `auto-route: true` captures all traffic and `dns-hijack` defaults on, no
   `auto-redirect` / `strict-route` needed; see `docs/tun.md`), or use
   `tproxy-port` with deployer-owned nftables TPROXY rules (Linux) / managed
   pf REDIRECT rules (macOS).
2. **`redir-port`** — supported: a `type: redir` REDIRECT inbound whose
   rules the deployer owns entirely (meow installs nothing). On Linux,
   `tproxy-port` is now mihomo's real TCP TPROXY inbound: it creates a
   `type: tproxy` listener with `transparent: true` and `firewall: false`,
   bound per `bind-address`/`allow-lan`, and expects mangle-prerouting
   `tproxy` rules plus fwmark policy routing from the deployer. The same
   listener can be declared explicitly under `listeners:` (`type: tproxy`,
   `transparent: true`, `firewall: false`, Linux only). Non-Linux platforms
   (macOS) keep the historical `tproxy-port` managed pf REDIRECT behavior
   unchanged. `routing-mark` is also supported (Linux only) — `SO_MARK` on all
   outbound sockets so the deployer's nftables `meta mark` accept rule keeps
   meow's own traffic out of its TPROXY/REDIRECT rules; a managed firewall
   installs the matching exemption itself and refuses runtime `routing-mark`
   changes while it is up.
3. **PROCESS-NAME / PROCESS-PATH rules** — platform lookup wired (Linux netlink,
   macOS libproc) via M1.D-1. Elsewhere (Android, iOS) they stay dead unless
   the embedder's inbound names each flow's owner itself and calls
   `meow_common::process_lookup::enable_inbound_process_info()` before the
   first config load; an Android VPN can then match package names
   (`PROCESS-NAME,com.example.app,…`) and app uids (`UID,10123,…`).
4. **Firewall-management polarity is reversed.** In Go mihomo the top-level
   `iptables:` block defaults **off** (the deployer owns redirect rules
   unless they opt in); in meow-rs the equivalent `firewall:` key lives on a
   `listeners:` tproxy entry and defaults **on** (managed nftables/pf table).
   On Linux `tproxy-port` is deployer-managed (real TPROXY, `firewall: false`);
   on macOS it keeps the managed pf REDIRECT shorthand. A config that ran
   externally-managed rules upstream must set `firewall: false` explicitly on
   the listener, or meow will install its own `inet meow_tproxy_<pid>_<seq>` /
   `com.apple/com.meow.tproxy.<pid>.<seq>` pf anchor alongside yours. A stray top-level `firewall:` key warns and is ignored —
   it is not the upstream top-level `iptables:` equivalent; the upstream
   `iptables:` block itself (`enable`/`inbound-interface`/`bypass`/
   `dns-redirect`) is likewise ignored.
5. **UDP TPROXY is opt-in and externally managed.** Upstream's
   `tproxy-port` intercepts TCP **and** UDP; meow-rs's Linux `tproxy-port`
   shorthand is TCP-only — a migrated deployer steering UDP at it silently
   blackholes the datagrams (they never reach a socket meow owns). To serve
   UDP, declare a `listeners:` tproxy entry with `udp: true`, which requires
   `firewall: false` (the managed firewall only covers host output-chain TCP
   REDIRECT) — upstream's `udp: true` + managed `iptables` combination has no
   direct equivalent. UDP is Linux-only and `prerouting`-scoped; IPv4 and
   unscoped, non-link-local IPv6 listens are supported, and `listen: '::'`
   binds both families on the same port. The deployer owns each family's
   TPROXY rules and fwmark/policy routing; see `docs/tproxy-gateway.md`.

### Type 4: Proxy provider subscription (`proxy-providers:`)

1. **`proxy-providers:`** — supported (`http`, `file`, and `inline` sources,
   health-check, `include-all` shorthand). `inline` providers require
   `payload:` and reject non-zero `interval:` (matching `rule-providers`).
2. **`interval:` refresh** — scheduled for both `http` and `file` proxy
   providers (`http` refetches and rewrites the `path:` cache, `file`
   re-reads). `0`/absent disables the timer; manual
   `PUT /providers/proxies/{name}` always works. One divergence: upstream
   additionally fs-watches `file` providers, so a file edit reloads
   immediately even without `interval` — here an un-`interval`ed file
   provider does not auto-reload.
3. **`use:` in proxy groups** — wired for proxy providers. Provider filters and
   `include-all` shorthands are applied when groups are resolved.
4. **HTTPS trust store** — Go mihomo's HTTP client uses
   `x509.SystemCertPool()` (disable with `DISABLE_SYSTEM_CA`). meow-rs
   now matches that default for provider, subscription, geodata and
   external-UI HTTPS: Mozilla roots plus the OS store. Set
   `MEOW_HTTP_SYSTEM_CA=false` (exact) to restore Mozilla-only. There is
   no `DISABLE_SYSTEM_CA` alias and no YAML/REST toggle; hostname
   verification stays on. Outbound proxy TLS is always Mozilla-only.

---

## Known-good patterns

These have been tested against a real subscription and confirmed working:

- Rule-based routing with DOMAIN, DOMAIN-SUFFIX, IP-CIDR, GEOIP rules
- Shadowsocks AEAD proxies with selector group + url-test health check
- Trojan with TLS + WebSocket transport
- VLESS with TLS/WebSocket/gRPC/H2/HTTPUpgrade/XHTTP transports (XHTTP split modes over HTTP/2 or HTTP/3 with `xhttp-h3`, HTTP/1.1-only unsupported, mixed `[h2, http/1.1]` narrowed to h2)
- VMess AEAD TCP/WebSocket outbound
- Snell v3/v4/v5/v6 outbound with UDP-over-TCP
- Hysteria2 TCP/UDP with Docker integration coverage
- Proxy providers with group `use:`
- Mixed listener on a single port with SOCKS5 + HTTP clients
- TProxy on Linux (nftables mark-based routing)
- DNS with plain UDP nameservers + fallback
- DoH/DoT upstreams, nameserver policy, fallback filter, and fake-IP mode

---

## Known-broken patterns

The following are unsupported or intentionally rejected:

- **Encrypted DNS (`tls://`, `https://`, `quic://`) in a `minimal` build** —
  hard error (`tls://`/`https://` name `encrypted`; `quic://` names `quic-dns`;
  `prefer-h3`/`?h3=` names `dns-quic`); supported in `full` / release binaries.
- **SSH / ShadowsocksR proxies** — hard error; no adapter.
- **TUIC v4 (`token`) proxies** — hard error; use TUIC v5 (`uuid` + `password`).
- **AnyTLS or WireGuard proxies in a `minimal` build** — hard error; the
  `full` bundle and the release binaries support them.
- **Snell v1/v2** — hard error; use Snell v3/v4/v5/v6.
- **`vless` with `flow: xtls-rprx-direct`** — hard error; use `xtls-rprx-vision`.
- **External dashboard auto-download** (`external-ui-url`) — included in the
  `full` bundle and release binaries (`external-ui-download` Cargo feature,
  excluded from `minimal` per ADR-0007 size caps and disabled on iOS/Android).
  Without the feature, `external-ui` / `external-ui-name` still serve a
  pre-extracted directory at `/ui/` in place of the built-in dashboard.
- **`dialer-proxy`** — supported for TCP via an injected `TcpDialer`, so the
  outbound's own TLS/Reality/protocol handshake runs on the tunneled stream
  (mihomo's `proxyDialer` model). Chains through any proxy or group and nests,
  with cycle detection. Two carve-outs:
  - *Adapter types that own their transport* — `anytls` and `hysteria2` (QUIC)
    do not dial through the pluggable dialer, and `ss` with an **external**
    SIP003 plugin always reaches that plugin over loopback. These fall back to
    the relay-based wrapper, which works where `connect_over` is implemented
    (all of `direct`, `reject`, `http`, `socks5`, `snell`, `vless`, `vmess`,
    `trojan`, `anytls`, and `ss` — except `ss` with an external SIP003 plugin)
    and otherwise fails loudly at dial time (`hysteria2` stays unsupported:
    QUIC cannot ride a TCP stream). It never degrades to a silent direct dial.
  - *UDP* — datagram associations now follow the chain too (Shadowsocks plain
    relay, SOCKS5 UDP ASSOCIATE): the front proxy opens its own UDP
    association to the inner node's advertised datagram endpoint and the
    protocol framing rides it, failing closed when the front cannot carry
    UDP rather than leaking the real source path. Domain endpoints (a
    domain-named inner server, a wildcard/domain SOCKS5 `BND.ADDR`) are
    handed to the front unresolved so its resolver view decides the
    backend (issue #657); fronts that cannot carry a name refuse
    `NotSupported` and the inner node falls back to a locally-resolved
    literal. Hysteria2 does not attest which concrete endpoint its server
    resolved, so split-horizon relay names through Hysteria2 are unsupported
    when local DNS cannot resolve the same name: setup fails rather than
    trusting a forwarded source label or silently blackholing replies. UDP
    carried inside a mux session
    (`smux`/`yamux`/`h2mux`) traverses the chain as before.

  `dialer-proxy` on **provider-sourced nodes** is honoured too (issue #489):
  the name resolves against the live route map at dial time — static proxies
  and groups, but not other provider nodes (they are not registry entries;
  mihomo resolves the same restricted namespace) — and is re-applied on every
  provider refresh. Provider-level `dialer-proxy` and `override.dialer-proxy`
  follow mihomo's unconditional-write precedence — `override` > provider >
  node (`OverrideSchema.Apply` writes last and always wins), and an empty
  `override.dialer-proxy: ""` clears the chain like upstream's
  unconditional write of an empty string. A node whose dialer name never
  resolves keeps loading but fails its dials loudly; a malformed value or
  a self-reference rejects the node instead of silently dialling direct.
  One divergence from upstream: a chain that recurses through dynamic
  provider group membership (invisible to the static cycle check) is
  bounded at 16 hops and fails the dial — Go's growable stacks tolerate
  unbounded recursion where Rust's fixed async frames cannot.

  **Chain-aware member selection** (a meow extension; mihomo has none). A
  `url-test`, `fallback` or `load-balance` group used as a `dialer-proxy`
  keeps per-server verdicts for its members, because a member can pass the
  group's URL test and still be unable to reach the chained outbound's
  server (an airport whose audit rules drop the port). A lazy front
  (VLESS, Trojan, Shadowsocks) returns before the remote side connects, so
  such a member shows up only as `Connected in 0 ms` followed by EOF or a
  broken pipe. The group now skips a member for that server once:
  - two chains through it in a row closed before any reply byte, or
  - the health check's chain probe (`[member, outbound]` to the group's
    URL, run after each sweep: the group's pick first, then the fastest,
    until 3 pass and at most 12 probes) failed through it.

  The skip holds for that server only, and other traffic through the group
  still uses its normal pick. Blocks back off from 5 minutes to 6 hours,
  and any success clears them. With every live member blocked, the group's
  own pick stands, and its failures count against the chained outbound.
  When a 4th member in a row fails the same server, none reaching it in
  between, the server is taken for the fault too: its chains count against
  the chained outbound and block no member until one reaches it again. A
  chained outbound that is down comes back as soon as a chain probe reaches
  its server through any member, without waiting for the health check of
  the group holding it. There is no config change and `select` groups are
  untouched. Not
  covered: UDP chains, and outbounds on the relay-based fallback wrapper
  (`anytls`, `hysteria2`, `ss` with an external plugin), whose front hop
  ignores the verdicts.

---

## Getting help

- File issues at the project issue tracker.
- Check `docs/roadmap.md` for the status of features you need.
- For features not yet shipped, note the milestone and subscribe to the
  tracking issue.
