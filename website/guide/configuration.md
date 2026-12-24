# Configuration Overview

meow-rs is driven by a single YAML file (default `config.yaml`, overridable with `-f`).
The dialect is Clash / mihomo compatible. This page documents every **top-level** key;
nested blocks (proxies, DNS, rules, …) each have a dedicated page linked below.

::: tip Validate before you run
`meow -f config.yaml -t` parses and validates the whole file without starting the proxy.
Use it as a pre-flight check.
:::

## Top-level keys

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `port` | u16 | — | HTTP proxy listen port (shorthand) |
| `socks-port` | u16 | — | SOCKS5 proxy listen port (shorthand) |
| `mixed-port` | u16 | — | Mixed HTTP + SOCKS5 listen port (shorthand) |
| `tproxy-port` | u16 | — | Transparent proxy listen port (Linux: real TCP TPROXY, bound per `bind-address`/`allow-lan`; macOS: managed pf REDIRECT, binds `127.0.0.1`) |
| `bind-address` | string | `127.0.0.1` | Default bind address for listeners |
| `allow-lan` | bool | `false` | Accept connections from non-loopback addresses |
| `allow-inbound-loopback` | bool | `false` | Allow non-local inbound clients to dial host loopback, `0.0.0.0/8`, link-local, and cloud IMDS (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`) via `DIRECT` (`PUT`/`PATCH /configs` live) |
| `disallow-inbound-private` | bool | `false` | Block non-local inbound clients from dialing host-own interface IPs (including public NIC IPs, regardless of `allow-inbound-loopback`) and any private or non-global IPv4/IPv6 target (RFC 1918, CGNAT `100.64.0.0/10`, ULA `fc00::/7`, FakeIP `198.18.0.0/15`, multicast, reserved) via `DIRECT` (`PUT`/`PATCH /configs` live) |
| `lan-allowed-ips` | list | `["0.0.0.0/0", "::/0"]` | Source CIDRs admitted on `mixed`/`http`/`socks5` listeners (`PUT /configs` hot-reloads live) |
| `lan-disallowed-ips` | list | `[]` | Source CIDRs denied on `mixed`/`http`/`socks5` listeners (wins over `lan-allowed-ips`; `PUT /configs` hot-reloads live) |
| `mode` | string | `rule` | Tunnel mode: `rule`, `global`, or `direct` |
| `log-level` | string | `info` | `debug` · `info` · `warning`/`warn` · `error` · `silent` |
| `ipv6` | bool | `false` | Enable IPv6 (AAAA) resolution |
| `strict` | bool | — | Broad warn-and-skip leniency for proxies/groups/providers stays the default; operator-authored `rules:`, `sub-rules:`, and local rule-provider payloads are strict-checked unless this key is explicitly `false` |
| `external-controller` | string | — | REST API listen address, e.g. `127.0.0.1:9090` |
| `external-controller-tls` | string | — | Additional HTTPS API listen address, coexisting with the plain one; identity comes from `tls.certificate`/`tls.private-key` (inline PEM pair or paths under the daemon home/`SAFE_PATHS`), or an ephemeral self-signed cert when both are unset. Needs the `api-tls` build feature (in `full`/`default`, not `minimal` — there it warns "not compiled into this build") |
| `external-controller-unix` | string | — | API over a Unix socket (relative resolves under the daemon home); owner-only `0600`, same Bearer auth, only a verified stale socket is reclaimed |
| `external-controller-pipe` | string | — | API over a Windows named pipe (parsed everywhere, served on Windows only; warn-ignored elsewhere) |
| `external-controller-cors` | map | — | API CORS policy: `allow-origins` (list of origins/globs, `[]` = allow-all) and `allow-private-network` (default `true`), in upstream's configured `cors.New` wire shape (max-age 300, per-header echo). An *absent* map resolves the same `["*"]`/`true` defaults — needs a `secret` for any CORS at all (deliberate divergence; upstream's `secret: ""` permissive mode is not served) |
| `tls` | map | — | `certificate`/`private-key` feed `external-controller-tls` only (both or neither); `client-auth-type`, `client-auth-certificates`, `ech-key`, `custom-certifactes` are parsed but ignored with a warning |
| `external-controller-routing-mark` | u32 | — | Parsed, ignored with a warning (controller-socket `SO_MARK` not implemented) |
| `secret` | string | — | API bearer-token secret (when unset or empty, non-loopback TCP/TLS peers are rejected with `401 Unauthorized` on all REST and WebSocket endpoints while static `/ui` assets remain reachable) |
| `external-ui` | string | — | Directory of static dashboard files served at `/ui` |
| `external-ui-name` | string | — | Sub-directory within `external-ui` holding the files |
| `external-ui-url` | string | — | URL the UI archive can be fetched from (recorded only) |
| `tproxy-sni` | bool | `true` | SNI sniffing on the TProxy listener (deprecated — use `sniffer`) |
| `routing-mark` | u32 | — | Linux `SO_MARK` for transparent-proxy loop avoidance |
| `global-client-fingerprint` | string | — | Default uTLS ClientHello profile for `proxies:`/`proxy-providers:` nodes omitting `client-fingerprint` (`chrome`, `firefox`, `safari`, `ios`, `android`, `edge`, `random`, …; node value wins, an omitted/empty node value inherits the global, `none` opts out). Baked into adapters at parse — changes ride a full config load |
| `global-ua` | string | `clash.meta/<version>` | `User-Agent` on internal HTTP fetches (providers, subscriptions, geodata, external-ui) and latency probes; `""` clears, `PATCH /configs` applies live |
| `health-check-lazy` | bool | `true` | Default `lazy` setting for checkable `proxy-groups` (`url-test`, `fallback`, `load-balance`) and `proxy-providers` `health-check` blocks that omit `lazy` (per-group / per-provider `lazy` wins). Set `false` to restore eager probing globally (`PUT /configs` hot-reloads live) |
| `max-connections` | usize | `256` | Global cap on concurrent inbound connections (`0` = unlimited); inherited by the TUN listener |
| `tcp-keepalive` | bool | `true` | `SO_KEEPALIVE` on every accepted inbound socket (listener-startup snapshot) |
| `tcp-keepalive-idle` | u64 (s) | `300` | Socket silence before the first keepalive probe (`1`–`32767`) |
| `tcp-keepalive-interval` | u64 (s) | `30` | Interval between keepalive probes (`1`–`32767`) |
| `tcp-keepalive-probes` | u32 | `5` | Unanswered probes before the peer is declared dead (`1`–`127`; not settable on Windows) |
| `tcp-idle-timeout` | u64 (s) | — | Whole-connection relay idle bound: a relay silent in both directions this long is torn down (absent or `0` = disabled — opt-in; `PUT /configs` applies it to relays started after the commit) |
| `authentication` | list | `[]` | Inbound `user:pass` credentials for HTTP/SOCKS5 |
| `skip-auth-prefixes` | list | `[]` | CIDRs exempt from inbound auth |
| `hosts` | map | — | Static host → IP(s) mappings |
| `proxies` | list | — | Proxy definitions — [Proxies](./proxies) |
| `proxy-groups` | list | — | Proxy groups — [Proxy Groups](./proxy-groups) |
| `proxy-providers` | map | — | Dynamic proxy subscriptions — [Providers](./providers) |
| `rules` | list | — | Routing rules — [Rules](./rules) |
| `rule-providers` | map | — | External rule sets — [Providers](./providers) |
| `sub-rules` | map | — | Named rule blocks referenced by `SUB-RULE` |
| `subscriptions` | list | — | Remote Clash configs merged in as tracked contributions — [Subscriptions](#subscriptions) |
| `dns` | block | — | DNS resolver/server config — [DNS](./dns) |
| `sniffer` | block | — | Domain sniffing config — [Sniffer](./sniffer) |
| `listeners` | list | — | Explicit named listeners — [Listeners](./listeners) |
| `tun` | block | off | TUN inbound (Wintun on Windows) — [Transparent Proxy](./transparent-proxy) |
| `geodata` | block | — | GeoIP / ASN / GeoSite databases — [Geodata](./geodata) |
| `connection-notes` | bool | `false` | Record per-connection handling timelines (`GET /connections/{id}`, retained in memory for the last 256 closed flows) |
| `logbook` | block | controller-dependent | Persistent SQLite record of notable engine events (`GET\|DELETE /logbook`, `<home>/logbook/logbook.db`, 7-day retention; `full` builds). `enable` defaults to `true` when a servable `external-controller*` is configured at startup and `false` in headless CLI runs |
| `traffic-ledger` | block | controller-dependent | Persistent per-day SQLite traffic totals by host, app, policy, and interface (`GET\|DELETE /traffic/ledger`, `<home>/traffic/traffic.db`, 62-day retention; `full` builds). `enable` defaults to `true` when a servable `external-controller*` is configured at startup and `false` in headless CLI runs; `hosts` and `apps` default to `true` |

Internal HTTPS downloads (providers, subscriptions, geodata, `external-ui-url`)
verify against bundled Mozilla roots plus the OS trust store (mihomo-like).
Set `MEOW_HTTP_SYSTEM_CA=false` to restore Mozilla-only; see
[Providers](./providers#type-http). Hostname and chain checks stay on.
Outbound proxy TLS is not affected.

## Tunnel modes

`mode` selects how connections are routed:

- **`rule`** *(default)* — match each connection against the `rules` list.
- **`global`** — send everything through the `GLOBAL` selector, ignoring rules.
- **`direct`** — connect everything directly, ignoring proxies and rules.

The mode can be changed at runtime with `PATCH /configs` (see the
[REST API](../reference/rest-api)).

## Ports & binding

The four shorthand port keys (`mixed-port`, `port`, `socks-port`, `tproxy-port`) are the
quickest way to open listeners. `mixed-port` is usually all you need — it auto-detects
HTTP vs SOCKS5 from the first byte.

- Listeners bind to `bind-address` (default `127.0.0.1`). Set `allow-lan: true` and a
  non-loopback `bind-address` (e.g. `0.0.0.0`) to accept LAN clients.
- On Linux `tproxy-port` is a real TCP TPROXY inbound bound like the other
  shorthands (`bind-address`/`allow-lan`); rules are owned by the deployer. For
  the managed output-chain REDIRECT, or for a LAN **gateway**, declare the
  TProxy listener explicitly (see [Transparent Proxy](./transparent-proxy)).
  On macOS `tproxy-port` binds `127.0.0.1` with the managed pf redirect.

For multiple or finer-grained listeners, use the [`listeners`](./listeners) array.

## Static hosts

`hosts` maps names to one or more IPs, consulted before upstream DNS (when
`dns.use-hosts` is on). Values may be a single string or a list, and keys support a
`+.` wildcard prefix:

```yaml
hosts:
  router.local: 192.168.1.1
  example.com: [10.0.0.1, 10.0.0.2]
  "+.internal.corp": 10.0.0.254
```

Keys a domain query can never match — an empty label (`a..b`, `..x`) or an
all-dots/prefix-only body (`"."`, `"+."`) — are logged as warnings and become
errors under `strict: true`. Trailing-dot spellings (`x.com.`) are legal and
land on the same entry as `x.com`.

## Subscriptions

`subscriptions` declares named remote Clash-format configs to pull on a
schedule:

```yaml
subscriptions:
  - name: airport
    url: https://example.com/clash.yaml
    interval: 86400 # seconds; omit to fetch once at startup
```

Each entry takes `name`, `url`, `interval` (seconds, optional), `proxy`
(optional — a top-level proxy or group name the fetch is routed through;
absent, empty, or `DIRECT` fetches direct, and an unknown name fails the
fetch rather than leaking a direct request), `prepend-rules` (optional
`bool`, default `true` — when `false`, remote rules are inserted after
local non-`MATCH` guard rules and immediately before the first local
`MATCH,` fallback rule), `last-updated` (a unix
timestamp the daemon writes back itself), and the
`applied-proxies`/`applied-groups`/`applied-rules` bookkeeping fields —
all daemon-managed write-back, not meant to be set by hand.
The semantics differ sharply from `proxy-providers`:

- **Contribution merge.** A refresh merges the fetched document into the
  live config as *that subscription's contribution*: its `proxies:` and
  `proxy-groups:` entries merge **by name** — remote entries shadow
  same-named local ones, and entries the remote stopped shipping are
  removed on the next apply (the entry's applied set is tracked in the
  written-back `applied-proxies`/`applied-groups`/`applied-rules`
  bookkeeping fields). Its `rules:` are **prepended** ahead of the kept
  local table, so the subscription's own routing still works even when
  local rules end in a `MATCH,` rule. Local entries — helper proxies such
  as `dialer-proxy` hops and `proxy:` fetch-through endpoints,
  hand-written groups, and the local rule table — survive add/refresh,
  and multiple subscriptions coexist instead of clobbering each other.
  Everything else (`dns:`, `mode:`, listeners, `proxy-providers:`…) is
  untouched — and `use:`/`include-all` groups keep resolving against the
  declared `proxy-providers:` on scheduled refreshes too.

  Caveats worth knowing: a remote entry shadowing a local one **replaces**
  it — the local definition is not restored when the remote drops the
  name or the subscription is deleted (and the auto-save persists that;
  the apply logs a warning). Since remote rules are prepended, a
  subscription shipping a `MATCH,` rule effectively shadows the whole
  local table behind it; and when several subscriptions carry rules,
  ordering is last-applied-first — the most recently applied table wins.
  Ownership is name-keyed: a name listed in an entry's `applied-*` set
  belongs to that subscription, so local content must not reuse it. And
  while the merge itself is surgical, the commit still validates as a
  whole — a local group left empty when its subscription-sourced members
  go away (or a remote name colliding across sections) fails the refresh
  loudly rather than committing half-state.
- **The config file is rewritten.** After a successful fetch and rebuild
  the daemon saves the resulting config — fetched sections plus the
  `last-updated` stamp — back to disk, so subscription data survives
  restarts. The save re-serialises the whole file: hand-written comments,
  formatting, and keys meow-rs does not model are lost (the previous file
  is kept once as `<config>.bak`). The save writes the daemon's
  **in-memory** config, so it also persists runtime mutations made through
  the API (e.g. `PATCH /configs`) — and conversely, hand-edits made to the
  file while the daemon runs are clobbered by the next save. If the file
  is not writable the refresh still applies at runtime but persists
  nothing; if the committed `dns:` section fails to rebuild, the refresh
  is not committed at all — the previous routing stays live and nothing
  is saved (though `last-updated` is still stamped in memory, so the
  failed document is not retried until `interval`). When the daemon runs
  from `--config-string` there is no backing file at all: every write-back
  (auto-save, `POST /api/config/save`, subscription add/refresh/delete)
  is skipped or refused rather than creating a `config.yaml` next boot
  would pick up — subscription add/refresh responses report
  `"persisted": false` (a delete's bare 204 has no body to carry it).
- **Refetch cadence.** A background task polls every 60 s: an entry is
  fetched when it has no `last-updated` (first run) or when `interval`
  seconds have elapsed. An entry without `interval` fetches once at
  startup and — once `last-updated` is stamped — never again. Note that
  an explicit `interval: 0` behaves differently than on providers: it
  refetches every poll (60 s), not "never". Fetches go over a direct
  connection unless the entry sets `proxy:` to a top-level proxy or group
  name.
- **Multiple subscriptions coexist.** Each entry owns only the
  contribution its last apply recorded, so two subscriptions merge into
  the same config without destroying each other's nodes. Deleting an
  entry removes exactly its recorded contribution.
- **Only three sections are taken from the remote document.** A remote
  `dns:`, `proxy-providers:`, `sub-rules:`, listener or `mode:` setting
  is ignored — only `proxies`, `proxy-groups`, and `rules` are applied.
  Consequently a payload's `use:`/`include-all` group references resolve
  against the **local** provider map, not remote providers — a
  provider-shaped document starves those groups. A document missing
  `proxy-groups:`/`rules:` contributes nothing to
  those sections — its previous contribution there (if any) vacates and
  local entries stay; missing `proxies:` is a fetch error instead.
- **`-t` performs no network access.** Config-test mode validates the
  file exactly as written — including whatever a previous refresh wrote
  back — and exits before the refresh loop starts. It reads local files
  only (the config, `/etc/hosts`, caches, geo DBs): remote providers,
  geodata downloads, ECH pre-resolution, and DNS bootstrap lookups for
  hostname upstreams are all deferred to startup (the resolver builds
  them against an unroutable `192.0.2.1` placeholder).
- **Safety.** `ss` nodes carrying external SIP003 `plugin:` values are
  dropped at parse time: remote content must not select a local
  executable, and unlike `proxy-providers` there is no
  `allow-external-plugin` opt-in for subscriptions. Failure handling
  splits on *what* failed, not where: a **transport** failure (connect
  error, non-2xx response) leaves `last-updated` unset, so the fetch is
  retried on the next poll. Everything else — a **payload defect**
  (non-UTF-8 body, YAML that does not parse, a missing `proxies:`
  section, non-sequence sections, and under `strict: true` any shape
  defect such as a non-mapping `proxies:` entry or a malformed
  `proxy-groups:`/`rules:` item), a fetched document that **fails to
  rebuild**, a strict-mode **ECH pre-resolution** failure, and a `dns:`
  reconcile failure — stamps `last-updated` instead, so the entry is
  not retried until `interval` has elapsed (and, for an entry without
  `interval`, never). For rebuild-class failures the previous routing
  stays live throughout.

Subscriptions can also be managed at runtime via the
[REST API](../reference/rest-api) (`GET`/`POST` `/api/subscriptions`,
`DELETE /api/subscriptions/{name}`,
`POST /api/subscriptions/{name}/refresh`); those endpoints follow the same
merge-and-write-back semantics, and `DELETE` removes only the entry's
recorded contribution.

## A complete example

```yaml
mixed-port: 7890
allow-lan: false
bind-address: "127.0.0.1"
mode: rule
log-level: info
ipv6: false

external-controller: 127.0.0.1:9090
secret: ""

dns:
  enable: true
  listen: 127.0.0.1:1053
  nameserver: [8.8.8.8, 1.1.1.1]
  fallback: [8.8.4.4, 1.0.0.1]

proxies:
  - { name: ss-example, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: "•••", udp: true }
  - { name: trojan-example, type: trojan, server: 5.6.7.8, port: 443, password: "•••", sni: example.com, udp: true }

proxy-groups:
  - { name: Proxy, type: select, proxies: [ss-example, trojan-example, DIRECT] }
  - { name: Auto, type: url-test, proxies: [ss-example, trojan-example], url: http://www.gstatic.com/generate_204, interval: 300, tolerance: 50 }

rules:
  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - DOMAIN-SUFFIX,google.com,Proxy
  - GEOIP,CN,DIRECT
  - MATCH,Proxy
```

The repository ships a fuller [`config.example.yaml`](https://github.com/meow-rs/meow-rs/blob/main/config.example.yaml)
you can copy as a starting point.

## Compatibility notes

meow-rs prefers to **fail loudly** rather than silently accept ambiguous input. Compared
to upstream mihomo, the following are hard load-time errors instead of warnings:

- Relay groups with fewer than 2 proxies.
- Unknown `load-balance` strategies or unknown listener types.
- Duplicate listener ports or names.
- Deprecated VLESS flows (`xtls-rprx-direct` / `-splice`) and VMess `cipher: zero`.
- Unsupported Hysteria2 options (`certificate`, `private-key`, server-side ECH, …).

Forward-compatibility fields that meow-rs does not implement (e.g. some `geodata`
sub-keys) are accepted and ignored with a one-time warning so upstream configs still load.

### `strict` — fail loudly on unparseable entries

Strictness is split in two. **Local routing policy is strict by default**: an
operator-authored `rules:` line, a `sub-rules:` block entry, or a malformed entry inside
a local (`type: inline`/`type: file`) rule-provider payload that fails to parse is a hard
load-time error when the `strict` key is omitted — one bad rule line means the config
does not load. This is deliberate: routing policy decides where your traffic goes, and a
silently skipped rule is a silent misroute. Spell the compatibility behavior explicitly
if you need the historical warn-and-skip:

```yaml
strict: false
```

Everything else — a `proxies:` node, a `proxy-groups:` block, a `proxy-providers:` or
`rule-providers:` definition, or a node inside an acquired provider payload — still
defaults to lenient: it is logged and skipped so one bad line cannot take down the whole
config. Setting `strict: true` promotes every such skip to a hard load-time error as
well (and rules stay strict, as under omission):

```yaml
strict: true
```

Subscription-contributed rules keep their feed leniency under an omitted `strict` key —
the split exists so feeds you do not control cannot break startup, while lines you wrote
yourself are checked. Rules you add through the REST API are always strict-checked under
omission, regardless of what a subscription contributed. Attribution is conservative:
when a rule string could be either a feed copy or an operator copy, it strict-checks.

Before restarting into a hand-edited config, validate it with `meow -f config.yaml -t` —
the strict rule admission means a typo that lenient mode used to skip now stops the
daemon entirely. The one deliberate exception is `PUT /configs?force=true`: a force
commit may persist a document whose *non-rule* sections fail strict validation, but rule
admission is always validated first and a rule-invalid document is rejected even under
force, because it would fail the next boot identically.

Strict also promotes a few related warn-and-drop behaviors: a group `proxies:` member or
`use:` provider name that resolves to nothing, a `proxies:`/`proxy-groups:` entry named
after a built-in adapter (`DIRECT`, `REJECT`, …), and a malformed `dialer-proxy` value
(which would otherwise silently drop the configured chain).

This is opt-in because it rejects real-world mihomo subscriptions that mix in node types
meow-rs does not support — under `strict`, one unsupported node fails the whole provider
load. Fetch failures stay lenient: a provider that cannot be downloaded (or a `type: file`
provider whose file is unreadable) starts empty and retries on each `interval` tick — or
via a manual `PUT /providers/proxies/{name}` refresh or restart — since a network blip is
not a config defect. The same applies to `rule-providers:`: a definition defect or an
unparseable acquired payload is fatal under strict, while a failed download is not.

Two scope notes: `PUT /configs` rebuilds apply strictness to the candidate's
`proxies:`/`proxy-groups:`/`rules:`/`rule-providers:`/`proxy-providers:` —
the two provider kinds behave differently there. `proxy-providers:` unchanged
defs are reused unvalidated (a def changed only in `interval` still counts as
unchanged), new or changed defs are constructed (and validated) on PUT, every
committed provider adopts the candidate's `strict` flag, and an
already-fetched payload is not re-validated. `rule-providers:` are rebuilt
fully on every PUT — each definition is re-constructed *and* each payload
re-fetched or re-read and re-validated under the candidate's strict flag, so
a strict PUT can be rejected by a payload a lenient load accepted. And
`strict: true` combined with `subscriptions:` means a
subscription delivering an unparseable node makes every refresh fail — the
previous config is kept, but check subscription contents before enabling
strict. Note `strict: true` also strict-checks subscription-contributed
*rules* — the feed leniency described above applies only when the key is
omitted.
