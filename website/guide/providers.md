# Providers & Subscriptions

Providers let proxies and rules live **outside** your config — fetched from a URL or a
file, cached to disk, and optionally refreshed in the background. This is how you consume
airport subscriptions and shared rule sets.

## Proxy providers

`proxy-providers` is a map of named sources. A [proxy group](./proxy-groups) pulls members
from one via `use:`.

```yaml
proxy-providers:
  airport:
    type: http
    url: https://example.com/proxies.yaml
    path: ./providers/airport.yaml
    interval: 86400
    filter: "^(HK|JP)"
    health-check:
      enable: true
      url: https://www.gstatic.com/generate_204
      interval: 300

proxy-groups:
  - name: Proxy
    type: select
    use: [airport]
```

### Common fields

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `type` | string | — | **Required.** `http`, `file`, or `inline` |
| `filter` | regex | — | Keep only proxies whose name matches |
| `exclude-filter` | regex | — | Drop proxies whose name matches |
| `exclude-type` | string \| list | `[]` | Drop proxy types, e.g. `[ss]` |
| `health-check` | block | — | Member reachability probes: scheduled every `interval` when `enable: true` and a `url` is set, and always the settings the manual `GET /providers/proxies/{name}/healthcheck` endpoint probes with. Members are also probed by a `use:`ing group's own health check |
| `header` | map | `{}` | Extra HTTP request headers (`http` only) |
| `dialer-proxy` | string | — | Chain every node through the named `proxies:`/`proxy-groups:` entry. Overrides node-level `dialer-proxy` fields (mihomo writes it into each node unconditionally) |
| `override` | map | — | Provider-level node defaults (mihomo `OverrideSchema`). Only `dialer-proxy` is honoured — it chains every node **unconditionally**, outranking both provider-level and node-level values; an empty string clears the chain (the node dials direct), and a non-string value rejects the provider. Other keys log a warning |
| `proxy` | string | — | Route this provider's `http` fetches through the named top-level `proxies:`/`proxy-groups:` entry, resolved against the live route map on every fetch. Absent, empty, or `DIRECT` fetches direct; an unknown or whitespace-only name fails the fetch — never a silent direct fallback (issue #625). A named value on a `file` provider warns: there is no fetch to chain |
| `allow-external-plugin` | bool | `false` | Permit `ss` nodes in local `type: file` or `type: inline` providers to launch external SIP003 plugin executables. Ignored with a warning and forced `false` on remote `type: http` providers (where nodes requesting external SIP003 binaries are warn-dropped individually). Built-in plugins (`obfs`, `simple-obfs`, `v2ray-plugin`, `gost-plugin`, `shadow-tls`, `restls`, `jls`, `kcptun`, `ech-tls-tunnel` — all in the default feature set) remain available everywhere. A non-default build without one still treats its name as built-in/reserved and never hands it to the external SIP003 spawn path. meow-rs extension; absent in mihomo |

Provider nodes may also carry a per-node `dialer-proxy` field in the payload itself,
and it is re-applied on every refresh. The target must be a top-level
`proxies:`/`proxy-groups:` entry — sibling provider node names are not valid
targets (same as mihomo). A chain that loops back through dynamic group
membership (a node whose `dialer-proxy` names a group that can select the
node again) cannot be seen by the load-time cycle check — it degrades to a
named dial error at 16 hops instead.

### `type: http`

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `url` | string | — | **Required.** Source URL |
| `path` | string | `provider_{name}.yaml` | Local cache (absolute or relative to config dir) |
| `interval` | u64 | `0` | Refresh period in seconds; `0` disables the timer — refresh manually with `PUT /providers/proxies/{name}` |

The cached file is the offline fallback: startup always fetches first and
writes the cache; the file is read only when that fetch fails.

HTTPS fetches (this provider URL, rule-provider URLs, subscriptions,
geodata, and `external-ui-url`) verify the server certificate against the
bundled Mozilla roots plus the OS trust store and check the hostname
(matching mihomo). A private CA that `curl`/`openssl` trusts is therefore
trusted for these downloads by default. Set `MEOW_HTTP_SYSTEM_CA=false`
(exact, case-sensitive) to restore Mozilla-only. Unset or `true` keeps
Mozilla + native; any other value warns once and falls back to that
default. Native anchors the process can see include Windows CryptoAPI,
macOS Keychain, and Linux `/etc/ssl/certs` via OpenSSL discovery.
Restart to pick up an env or trust-store change. Hostname and chain
checks stay on; there is no `skip-cert-verify` for these downloads, and
outbound proxy TLS is unchanged.

A `subscription-userinfo` header on the response (plan traffic and expiry)
is reported as the provider's `subscriptionInfo` in
[`GET /providers/proxies`](../reference/rest-api#providers) and kept in
`<path>.subscription-userinfo` next to the cache.

### `type: file`

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `path` | string | — | **Required.** Local YAML file of proxies |
| `interval` | u64 | `0` | Refresh period in seconds — the file is re-read on each tick; `0` disables the timer |

### `type: inline`

Embed static proxy maps directly in `proxy-providers:` while keeping provider-level
`filter`, `exclude-filter`, `exclude-type`, `override`, `dialer-proxy`, and `health-check`
semantics (upstream mihomo v1.19.1+ parity):

```yaml
proxy-providers:
  inline-nodes:
    type: inline
    payload:
      - name: mode-a
        type: rematch
        target-rematch-name: stage1
```

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `payload` | list of maps | — | **Required.** Proxy objects (scalar share-link strings are rejected at parse) |
| `interval` | u64 | `0` | Must be `0`/omitted — non-zero `interval` is rejected (nothing to refresh) |

`GET /providers/proxies` reports `vehicleType: "Inline"`; `PUT /providers/proxies/{name}`
is a `204` no-op. Stray `url` / `path` / `proxy` keys warn and are ignored.

### Health check

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `enable` | bool | `false` | `true` schedules a sweep every `interval` — but only when `url` is also set. A block without `enable: true` runs no sweep yet still feeds the manual endpoint and the `testUrl`/`expectedStatus` API echo; it logs a warning naming the provider |
| `url` | string | `""` | Probe target, stored trimmed — no built-in default. Empty, whitespace-only or absent means **no probes**: no sweep, and the manual endpoint returns 204 without checking anything |
| `interval` | u64 (s) | `300` | Sweep period in seconds; `0` maps to `300`, never to "every tick" |
| `timeout` | u64 (ms) | `5000` | Per-probe timeout; `0` maps to `5000` like an absent value |
| `expected-status` | string or int | `200-299` | Status that counts as healthy: `204`, `"200-299"`, `"200/204"`, or `*` for any. Validated at load whenever the block is present — a bad value fails the provider even with `enable: false`. (Upstream treats empty as `*` — diverges deliberately) |
| `lazy` | bool | `true` | When `true`, skips periodic sweeps unless a group attached to this provider dialed real user traffic less than one `interval` ago (internal health-check probes and housekeeping fetches do not count). Startup and member replacement always trigger a sweep. Inherits top-level [`health-check-lazy`](./configuration#top-level-keys) when omitted; set `lazy: false` (or `health-check-lazy: false` globally) for eager periodic sweeps |

With `enable: true` and a `url`, members are probed at startup, as soon as
a refreshed payload lands — the same behaviour as upstream's `setProxies`
check — and every `interval` (unless skipped by `lazy: true` while idle),
while a group `use:`ing the provider keeps running its own health check
independently.

## Rule providers

`rule-providers` supplies external rule sets, referenced from `rules` via
`RULE-SET,<name>,<target>`.

```yaml
rule-providers:
  gfw:
    type: http
    url: https://cdn.example.com/gfw.yaml
    path: ./rules/gfw.yaml
    behavior: domain
    format: yaml
    interval: 604800

rules:
  - RULE-SET,gfw,Proxy
  - MATCH,DIRECT
```

### Common fields

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `type` | string | — | **Required.** `http` · `file` · `inline` |
| `behavior` | string | — | **Required.** `domain` · `ipcidr` · `classical` |
| `format` | string | auto | `yaml` · `text` · `mrs` (auto-detected for http/file) |
| `interval` | u64 | `0` | Refresh seconds (ignored with a warning for `file`; rejected for `inline` — the provider fails to load, fatal under `strict: true`) |

`behavior` describes the payload: `domain` (domain list), `ipcidr` (CIDR list), or
`classical` (full `TYPE,payload` rule lines). `mrs` is the compiled binary format.
`format` is case-insensitive. `GET /providers/rules` reports the format the
payload actually parsed as, under the names mihomo panels expect: `YamlRule`,
`TextRule` or `MrsRule`.

### `type: http` / `file`

- `http` — needs `url`; caches to `path` (default `rule-providers/{name}.yaml`).
- `file` — needs `path`; loaded from disk, no scheduled refresh (manual
  `PUT /providers/rules/{name}` re-reads the file).

### `type: inline`

Embed the rules directly:

```yaml
rule-providers:
  internal:
    type: inline
    behavior: classical
    payload:
      - DOMAIN,internal.corp,Corporate
      - IP-CIDR,192.168.0.0/16,Corporate
```

`interval > 0` on an inline provider is rejected (nothing to refresh) — the
provider fails to load with a warning, and `RULE-SET` entries referencing it
warn-and-skip; under `strict: true` it is a hard config error.

::: warning Local payloads are strict-checked by default
Entries inside a `type: inline` or `type: file` rule-provider payload are
operator-authored configuration, so a malformed entry is a hard load-time error when
`strict` is omitted — the same strict-by-default admission as `rules:` (spell
`strict: false` for the lenient behavior). `type: http` provider payloads are acquired
data and keep the broad warn-and-skip default instead. A `RULE-SET` entry referencing
a provider the document does not define is always an admission error under omission.


**Proxy providers** with a non-zero `interval` refresh on a background
timer — `http` refetches the URL (updating the `path:` cache), `file`
re-reads its file — and HTTP **rule providers** do the same; `inline`
providers never refresh. A refresh supervisor reconciles the task set on
every config commit: a provider *added* later via `PUT /configs` or a
subscription refresh gains a task, a removed one loses it, and a changed
`interval` respawns it — while an untouched provider keeps its existing
task (and countdown). Manual refresh (`PUT /providers/proxies/{name}`)
works regardless of `interval`, and a failed refresh keeps the last-good
node list.

## Provider paths on disk

Every `path:` a provider reads or writes must stay inside the provider
cache directory — the containment guard exists because a config arriving
over the REST API could otherwise point providers at arbitrary files.
Two environment variables tune it, matching mihomo:

| Variable | Meaning |
| --- | --- |
| `SAFE_PATHS` | Extra roots provider paths may live under besides the provider directory — a `PATH`-style list (`:`-separated on Unix, `;` on Windows). Each entry is trimmed; empty and relative entries are ignored. The sanctioned way to point providers at, e.g., a tmpfs — the guard itself stays on. |
| `SKIP_SAFE_PATH_CHECK` | Truthy per Go's `strconv.ParseBool` (`1`, `t`, `T`, `true`, `TRUE`, `True`): a containment failure is downgraded to a loud `warn!` and the out-of-root path is allowed — the guard is then **off** for every provider. A migration hatch, not a configuration knob; prefer `SAFE_PATHS`, which widens the guard without dropping it. |

The difference matters operationally: a `path:` outside every allowed
root *fails the provider build* (fatal under `strict: true`), while
`SKIP_SAFE_PATH_CHECK` keeps it loading and only warns — a config that
silently routes through the wrong file is worse than one that refuses
to start.

## Subscriptions

`subscriptions:` is the blunt instrument next to providers. `proxy-providers`
entries feed *nodes* into a named pool that groups pull from via `use:` —
local `proxies:` and `rules:` stay yours. A subscription instead merges the
remote document's `proxies:`/`proxy-groups:`/`rules:` into the live config as
its tracked contribution (remote wins name collisions, remote rules prepend
ahead of the local table), and the result is **written back to the config
file** on every successful refresh (file-backed runs — a `--config-string`
daemon has no backing file and keeps the refresh in memory only). Local
entries survive — but the remote content lands directly in the main
sections rather than a namespaced pool.

```yaml
subscriptions:
  - name: airport
    url: https://example.com/clash.yaml
    interval: 86400
```

See [Configuration — Subscriptions](./configuration#subscriptions) for the
full semantics (contribution merge, write-back, `-t` behaviour).

Subscriptions are also managed at runtime through the
[REST API](../reference/rest-api):

- `GET /api/subscriptions` — list, with each entry's applied
  proxy/group/rule counts (its recorded contribution) and last-updated
  times.
- `POST /api/subscriptions` — add `{ name, url, interval?, proxy? }` and apply immediately.
- `POST /api/subscriptions/{name}/refresh` — re-fetch.
- `DELETE /api/subscriptions/{name}` — remove the entry **and the
  contribution it tracked** (`applied-*` bookkeeping): nodes, groups, and
  rules that subscription added are dropped, while local content it never
  declared survives. Note the delete itself saves on file-backed runs,
  so `.bak` afterwards holds the pre-delete file.
