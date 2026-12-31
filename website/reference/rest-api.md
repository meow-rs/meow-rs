# REST API Reference

meow-rs exposes an Axum-based REST API for runtime control, compatible with the
Clash/mihomo external-controller surface that dashboards like metacubexd and yacd expect.

## Enabling

```yaml
external-controller: 127.0.0.1:9090
secret: "a-long-random-string"
```

Without any `external-controller*` key, the API does not start. See
[Authentication](../guide/authentication) for the auth model.

Additional controller endpoints can run alongside the plain listener —
all of them serve the same API, auth and CORS policy:

```yaml
external-controller-tls: 127.0.0.1:9443   # HTTPS (ALPN h2 / http/1.1);
                                          # `api-tls` build feature — not
                                          # in the `minimal` bundle
tls:
  certificate: /path/to/cert.pem          # or an inline PEM pair
  private-key: /path/to/key.pem           # unset pair = ephemeral self-signed
external-controller-unix: api.sock        # Unix socket under the daemon home
external-controller-pipe: '\\.\pipe\meow' # Windows only
external-controller-cors:
  allow-origins: ["https://board.example"]
  allow-private-network: true
```

- **REST auth:** `Authorization: Bearer <secret>`.
- **WebSocket auth:** the bearer header *or* `?token=<secret>`.
- **Unix launcher mode** — On the explicit socket selected by
  `--mihomo-compat -ext-ctl-unix /absolute/path`, the owner of the original
  `0600` socket can use common mihomo routes without sending a token.
  Keep the socket in a trusted directory. TCP and YAML-only sockets
  keep their ordinary authentication requirements.
- **Browser access:** With a secret, an unset `external-controller-cors:` resolves
  allow-all defaults (`Access-Control-Allow-Origin: *`) in upstream's configured
  `cors.New` shape. Without a secret, use an IP
  address or `localhost` and keep the dashboard on the controller's origin — an
  `https://` origin counts as same-origin over `external-controller-tls`.
  This applies to both REST and WebSocket requests, on every transport.

```bash
curl -H 'Authorization: Bearer <secret>' http://127.0.0.1:9090/proxies
```

## Dashboard

A web UI is served at **`/ui`**. By default it's the built-in panel; set
[`external-ui`](../guide/configuration#top-level-keys) to serve a third-party dashboard's
static files instead.

## Meta

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/` | Health check — returns `{"hello":"meow"}` |
| `GET` | `/version` | `{ version, meta: true }` |

## Proxies

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/proxies` | All proxies and groups (provider nodes are listed under `/providers/proxies`) |
| `GET` | `/group` | Groups under `proxies`, as a name-keyed map by default or an array on the mihomo launcher socket |
| `GET` | `/proxies/{name}` | One proxy/group (name, type, alive, history, udp, `provider-name`; groups add `all`, `now`, `hidden`, `icon`); also finds a provider node |
| `PUT` | `/proxies/{name}` | Select a member in a group — body `{ "name": "member" }` → 204 |
| `DELETE` | `/proxies/{name}` | Unfix a manually pinned member in a URLTest or Fallback group → 204 |
| `GET` | `/proxies/{name}/delay` | Probe delay — query `url`, `timeout`, `expected`; also probes a provider node |
| `GET` | `/group/{name}/delay` | Probe every member of a group — same query; `{ "member": delay }` for the members that passed within `timeout`, 504 when none did |
| `GET` | `/proxies/{name}/chain-health` | Probe a proxy chained through each member of `dialer` (a group, or one proxy) — query `dialer`, `url`, `timeout`, `expected`, `chain-url`; see [Chain health](#chain-health) |

Every proxy object carries `provider-name`: the name of the proxy-provider
that supplied the node, or `""` for `proxies:` entries, groups and the
built-ins. Every group object carries `hidden` and `icon`, the group's
`hidden:` / `icon:` keys (`false` / `""` when unset); GUIs use them to leave a
group out of their list and to draw its icon.

`GET /proxies` lists the route table, as mihomo does, so the nodes a
proxy-provider supplies appear there only by name, in their groups' `all`.
`GET /proxies/{name}` and `GET /proxies/{name}/delay` still resolve such a
node (mihomo returns 404 there). When a name is both a `proxies:` entry and
a provider node, the `proxies:` entry wins; when two providers supply it,
the first provider by name wins. `/providers/proxies/{provider}/{name}`
reaches each of them.

### Chain health

`GET /proxies/{name}/chain-health?dialer=Airport&url=…&timeout=5000`
(optional `expected` and `chain-url` / `chain_url`) dials proxy `name`
through each member of `dialer`, the way `dialer-proxy` chains it, whether
or not `name` sets one, and probes each member alone too, 16 members at a
time. Each member's single-hop probe tests `url` (and `expected`) directly;
the two-hop `[member, name]` leg uses `chain-url` when supplied in the query
or configured on `dialer` (`url-test`, `fallback`, `load-balance`), or falls
back to `https://www.gstatic.com/generate_204` whenever `url` targets
`name`'s own `server` host (resetting status matching to `2xx` whenever the
two-hop URL differs from `url`), so a transit group whose `url` probes an
endpoint on the landing server itself does not ask `name` to self-dial its
own host. It records nothing: no delay, no chain verdict, no logbook entry.
The answer keeps the group's order:

```json
{
  "proxy": "home",
  "server": "snell.example.com:8443",
  "dialer": "Airport",
  "members": [
    { "name": "HK 01", "verdict": "reached", "delay": 182, "member-delay": 95 },
    { "name": "SG 01", "verdict": "failed", "member-delay": 88, "reason": "closed before any reply" },
    { "name": "JP 01", "verdict": "down", "reason": "timed out" },
    { "name": "Auto", "verdict": "skipped", "reason": "a group" }
  ]
}
```

| Verdict | Meaning |
| --- | --- |
| `reached` | The chain through the member reached its probe target (`chain-url`, the self-target fallback, or `url`): `delay`, and `member-delay` when the member alone reached `url` too |
| `failed` | The member reached `url` alone and another member carried the chain, but this one did not: it blocks the proxy's server |
| `inconclusive` | The member reached `url` alone but not through the chain, and no member carried it: the proxy's own server is the likelier fault |
| `down` | The member failed alone too, so it says nothing about the chain |
| `skipped` | Not probed: a group, or the proxy itself |

`reason` is the failure: the chain's for `failed` and `inconclusive`, the
member's own for `down`. 400 for a missing `dialer`, `url` or `timeout`, an
empty or invalid `chain-url`, a group, or a proxy with no server (`DIRECT`);
404 for an unknown proxy or dialer; 422 for a proxy that cannot run over
another proxy's stream, like hysteria2, found once a member reaches its
server. TCP only.

## Rules

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/rules` | List active rules (`type`, `payload`, `proxy`, `size`, and `extra`: `disabled`, `hitCount`, `hitAt` — hits count the applied rule only, misses stay `0`/epoch) |
| `POST` | `/rules` | Replace all rules — body `{ "rules": ["...", ...] }` → 204 |
| `PUT` | `/rules` | Update one rule — body `{ "index": n, "rule": "..." }` → 204 |
| `DELETE` | `/rules/{index}` | Delete the rule at an index → 204 |
| `POST` | `/rules/reorder` | Move a rule — body `{ "from": i, "to": j }` → 204 |
| `POST` | `/rules/append` | Append one rule line — body `{ "rule": "..." }` → 204; 400 naming the line when it fails to parse |
| `PATCH` | `/rules/disable` | Toggle rules — body `{ "<index>": true\|false }` (`null` body or `null` values allowed) → 204 |

## Storage (dashboard KV)

mihomo's `/storage/{key}` JSON store, persisted in `ui-storage.json` beside
the selector cache.

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/storage/{key}` | Stored JSON value, or `null` when unset |
| `PUT` | `/storage/{key}` | Store the body — must be valid JSON ≤ 1 MB (400 invalid, 413 too large) → 204 |
| `DELETE` | `/storage/{key}` | Remove the key → 204 |

Keys longer than 64 bytes are silently accepted but never stored (PUT →
204, GET → `null`); the store holds at most 16384 keys / ~1 MiB total,
evicting the least recently written first.

## Connections

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/connections` | Snapshot of active TCP and UDP flows: totals + per-connection `metadata`/`chains`/`rule`/`upload`/`download`/`start` (`metadata.dscp` is `0` when the inbound saw none; also supports WS upgrade) |
| `GET` | `/connections/{id}` | Single connection detail including connection notes (when `connection-notes: true`) |
| `DELETE` | `/connections` | Close all connections → 204 |
| `DELETE` | `/connections/{id}` | Close one connection by UUID → 204 |

## HTTP Capture

This Meow extension requires the `http-capture` feature (included in `full`),
a non-empty controller secret and the Bearer header. Recording defaults to
off. Captures include plain requests through the HTTP or mixed proxy and
HTTP/1.1 on hosts already selected by MITM. Protect exported data, including
URLs and body previews. Capture responses use `Cache-Control: no-store`.

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/scripts` | Active HTTPS script hooks |
| `GET` | `/scripts/logs` | Recent MITM and script events, correlated by request ID |
| `GET` | `/capture` | Current overview, or JSON `null` |
| `POST` | `/capture` | Start with JSON options, replacing a stopped session |
| `POST` | `/capture/{id}/stop` | Freeze and return the overview |
| `POST` | `/capture/{id}/save` | Archive a stopped session → 204, or 409 while running or if the archive overlaps `external-ui` |
| `DELETE` | `/capture/{id}` | Clear the current session → 204 |
| `GET` | `/capture/{id}/{index}` | One zero-based exchange |
| `GET` | `/capture/saved` | Up to five saved sessions, newest first |
| `GET` | `/capture/saved/{id}` | Saved overview |
| `GET` | `/capture/saved/{id}/{index}` | Saved exchange |
| `DELETE` | `/capture/saved/{id}` | Delete a saved session → 204 |

All start options are optional. For example:

```json
{"host":"api.example.org","keyword":"/probe","seconds":180,"limit":100,"max_bytes":8388608,"body_bytes":65536}
```

Both the exact host and URL substring filter apply to the original request.
Set `body_bytes` to zero for headers only. The iOS session budget defaults
to and is capped at 4194304 bytes. The overview has a UUID `id`, `started_ms`,
`options`, `bytes`, `entries` and `stopped` (null while recording, then
`manual`, `time`, `bytes` or `count`). Each entry has `index`, `time_ms`, `method`,
`url`, `status`, `elapsed_ms`, `complete` and optional `request_id`.

Detail adds `request`, `response` and, when available, `upstream_request`,
`upstream_url`, `origin_response` and `origin_status`. Each message provides
`headers` as name/value pairs, `body_base64`, observed `bytes`, `truncated`
and `complete`. Read individual entries after stopping to export a stable session.

## Config

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/configs` | Current `mode`, `log-level`, ports, controller, `tun`, `sniffing` (resolved — the deprecated `tproxy-sni` alias counts as enabled), `skip-auth-prefixes`, `routing-mark`, `interface-name`, `global-ua`, `global-client-fingerprint`, `health-check-lazy`, `tcp-concurrent`, `find-process-mode`, `keep-alive-*`, `profile`, `ntp` |
| `PATCH` | `/configs` | Update live settings (`mode`, `log-level`, `tun`, `routing-mark`, `interface-name`, `global-ua`, `tcp-concurrent`, `find-process-mode`, `keep-alive-idle`, `keep-alive-interval`, `disable-keep-alive`) → 204 |
| `PUT` | `/configs` | Hot-reload the whole config (below) |
| `POST` | `/api/config/save` | Persist the current config to disk (400 when the daemon was started via `--config-string` — there is no backing file) |

`PATCH /configs` with `{ "tun": { "enable": true } }` turns TUN on without a restart,
as a mihomo GUI's TUN switch expects. The `tun` keys (`enable`, `device`, `mtu`,
`inet4-address`, `inet6-address`, `auto-route`, `outbound-interface`, `dns-hijack`,
`udp-timeout`) are merged over the current `tun:` section, so an omitted key, `enable`
included, keeps its value; other keys are ignored. The listener is then started, stopped
or restarted the way a `PUT /configs` `tun:` change does it. A section the listener
cannot parse returns 400 and applies nothing; a TUN that fails to start (no permission to
create the device, or a build without the `listener-tun` feature) is turned off again and
the PATCH returns 500 `{ message }`. `GET /configs` reports `tun`, where `enable` is
whether the listener runs. Like `mode`, the change lives in memory until the config is
saved.

`PUT /configs` accepts `{ "path": "/path/to/config.yaml" }` or
`{ "payload": "<base64-yaml>" }`. Add `?force=true` to apply despite validation errors
(logged). Returns 204 on success, or 400 `{ message }` on a parse/validation failure.
Force is deliberately **not** an escape hatch for rule admission: the candidate's
`rules:`/`sub-rules:`/local rule-provider payloads are always validated under the
strictness the document itself will persist (strict unless it spells `strict: false`),
and a rule-invalid document is rejected with 400 even under `?force=true`, because the
next boot would reject it identically. Force only degrades non-rule defects — dead
proxy nodes, unresolvable optional fields, and the other lenient-degradable sections.
Changing or removing the configured `secret` requires a restart. A reload that changes
it returns 400 even with `?force=true`.
For `subscriptions:` entries kept by name+URL the daemon carries its
`applied-*` contribution tracking forward — a PUT that omits those
bookkeeping fields does not orphan the subscription's tracked content.

## Traffic, metrics & logbook

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/traffic` | Live `{ up, down }` traffic stream (HTTP streaming or WS upgrade) |
| `GET` | `/statistics` | Cumulative upload/download totals since start, per proxy (including front hops in `dialer-proxy` chains) |
| `GET` | `/traffic/ledger` | Persistent per-day traffic totals by host, app, leaf policy, and interface (62-day SQLite retention; `traffic-ledger` feature in `full`, enabled by default when a controller is configured and disabled by default in headless CLI runs unless `traffic-ledger.enable` is set explicitly) |
| `DELETE` | `/traffic/ledger` | Clear persisted traffic ledger entries → 204 |
| `GET` | `/logbook` | Persistent engine event log (`?level=`, `?kind=`, `?subject=`, `?before=`, `?since=`, `?limit=`; `logbook` feature in `full`, enabled by default when a controller is configured and disabled by default in headless CLI runs unless `logbook.enable` is set explicitly) |
| `DELETE` | `/logbook` | Clear persisted logbook entries → 204 |
| `GET` | `/metrics` | Prometheus exposition (traffic, active connections, proxy alive/delay, rule matches, RSS, build info) |

## DNS & caches

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/dns/query` | Resolve `name` (optional `type`, default `A`) → mihomo DNS JSON `{ Status, Question, TC/RD/RA/AD/CD, Answer?, Authority?, Additional? }` — non-A/AAAA types relay the upstream response sections verbatim |
| `POST` | `/dns/query` | Legacy resolve — body `{ name, type? }` (`type` ignored) → `{ name, answer }` |
| `GET` | `/dns/results` | Dump cached DNS entries (`?search=`, `?limit=`) |
| `POST` | `/cache/dns/flush` | Clear the DNS cache → 204 |
| `POST` | `/cache/fakeip/flush` | Clear FakeIP allocations → 204 |

## Providers

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/providers/proxies` | List proxy providers |
| `GET` | `/providers/proxies/{name}` | One proxy provider |
| `PUT` | `/providers/proxies/{name}` | Refresh (re-fetch) → 204 |
| `GET` | `/providers/proxies/{name}/healthcheck` | Health-check all proxies in it |
| `GET` | `/providers/proxies/{provider}/{proxy}` | One node of a proxy provider |
| `GET` | `/providers/proxies/{provider}/{proxy}/healthcheck` | Probe one provider node's delay — query `url`, `timeout`, `expected` |
| `GET` | `/providers/rules` | List rule providers (`format` is `YamlRule`, `TextRule` or `MrsRule`) |
| `GET` | `/providers/rules/{name}` | One rule provider |
| `PUT` | `/providers/rules/{name}` | Refresh a rule provider |

An `http` proxy provider whose server sends a `subscription-userinfo`
response header (`upload=…; download=…; total=…; expire=…`) carries the
plan usage as `subscriptionInfo` in `GET /providers/proxies[/{name}]`, the
way mihomo reports it:

```json
{ "subscriptionInfo": { "Upload": 1234, "Download": 5678, "Total": 1073741824, "Expire": 1700000000 } }
```

Bytes, and Unix seconds for `Expire`; a key the header leaves out reads 0
(an `Expire` of 0 is a plan without an end date). The last fetch the
provider accepted decides: one without the header drops the field, a failed
one keeps it. The usage is kept next to the provider cache, in
`<path>.subscription-userinfo`, so a restart that starts from the cache
reports it before the first refetch. `file` providers have none.

## Proxy groups

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/proxy-groups` | List groups |
| `POST` | `/api/proxy-groups` | Create a group |
| `PUT` | `/api/proxy-groups/{name}` | Update a group → 204 |
| `DELETE` | `/api/proxy-groups/{name}` | Delete a group → 204 |
| `PUT` | `/api/proxy-groups/{name}/select` | Switch active member → 204 |

## Subscriptions

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/subscriptions` | List, with counts and last-updated |
| `POST` | `/api/subscriptions` | Add `{ name, url, interval?, proxy? }` and apply |
| `POST` | `/api/subscriptions/{name}/refresh` | Re-fetch |
| `DELETE` | `/api/subscriptions/{name}` | Remove the entry and its contributed nodes/groups/rules → 204 |

Applying a subscription **merges** it into the config rather than
replacing sections wholesale: remote proxies/groups merge by name into
`proxies:`/`proxy-groups:` (remote wins a name collision; entries it
stopped shipping are removed on the next apply) and its `rules:` are
prepended ahead of the local table. Local entries and other
subscriptions' content survive; `DELETE` removes only the contribution
the entry tracked. The `proxy_count`/`group_count`/`rule_count` fields in
add/refresh responses report the merged section totals; in `GET` they
report each subscription's own recorded contribution (`applied-*` counts).
`DELETE` shares the rebuild-and-commit path, so it can return 400 when
removing the contribution would starve a local group — fix or remove the
group first.

All three mutation endpoints auto-save the merged config to the backing
file. Under `--config-string` there is no backing file: the change still
applies in memory, the write is skipped, and add/refresh report
`"persisted": false` in the response JSON.

`POST`'s `proxy` is resolved eagerly at request time — an unknown or
whitespace-only name is a `400` and nothing is stored. That is stricter
than a `subscriptions:` entry in the config file, where the name may
forward-reference a proxy the fetched payload itself later publishes
(the file path stores it and each refresh resolves it against the live
route map).

## Listeners

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/listeners` | Active listeners (`name`, `type`, `port`, `listen`; tproxy entries also report `firewall`, `udp`, `udp-timeout`; multi-address `type: anytls`/`type: vless` entries additionally report `addresses: [{listen, port}, …]` — credentials and TLS/REALITY material are never disclosed) |

## WebSocket streams

Authenticate with the bearer header or `?token=<secret>`.

| Path | Query | Stream |
| --- | --- | --- |
| `/logs` | `level=debug\|info\|warning\|error\|silent` | Log lines `{ type, payload, time }` |
| `/traffic` | — | Periodic `{ up, down }` deltas |
| `/memory` | — | Memory / RSS stats |

```bash
# tail logs over WebSocket
websocat 'ws://127.0.0.1:9090/logs?level=info&token=<secret>'
```
