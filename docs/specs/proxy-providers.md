# Spec: Proxy providers (M1.H-1)

Status: Approved (architect 2026-04-11, amendments applied)
Owner: pm
Tracks roadmap item: **M1.H-1**
Related roadmap: **M1.G-6** (`GET/PUT /providers/proxies[/:name]` API),
**M1.D-5** (rule-provider upgrade — shares interval-refresh and
Arc-shape patterns).
Related gap-analysis rows: §5 `/providers/proxies*` endpoints, §6
`proxy-providers` top-level key, §6 proxy-group sub-keys (`use`,
`include-all`, `filter`, `exclude-filter`, `exclude-type`).

## Motivation

A real Clash Meta subscription file almost always uses proxy-providers
rather than an inline `proxies:` list. The YAML file is a few lines;
the actual proxy list is fetched at startup from an HTTP subscription
URL. Without proxy-providers, meow-rs cannot load typical
real-world configs that point at managed subscription services — which
is the principal barrier to M1 exit.

The gap is two-sided:

1. **Config side**: the `proxy-providers:` top-level key is not
   parsed; proxy groups cannot reference providers via `use:`; group
   fields `filter`, `exclude-filter`, `exclude-type`, `include-all`
   are missing.
2. **Runtime side**: no HTTP fetch, no file watch, no background
   refresh, no health-check loop.

## Scope

In scope:

1. Parse `proxy-providers:` top-level YAML key. Provider types:
   `http` (fetch from URL), `file` (read from disk), and `inline`
   (node list embedded in the config via `payload:`). Same three
   types as rule-providers.
2. Fetch proxy list on startup; write fetched YAML to a local cache
   path so offline restarts can fall back to the cached copy.
3. `interval:` periodic background refresh for `http` providers.
   Unlike rule-providers (which defer interval to M1.D-5), proxy-
   providers must implement refresh in M1 — subscription tokens
   expire and proxy lists rotate, so a "loaded once at startup" model
   causes silent breakage within hours for most users.
4. `health-check:` subsection — periodic URL reachability probe for
   each proxy in the provider; results feed `ProxyHealth` (the same
   struct used by the api-delay-endpoints spec).
5. Proxy group `use:` field — reference one or more providers by name;
   proxies from those providers are merged into the group's proxy list
   at startup and re-merged on each provider refresh.
6. Proxy group `include-all:` / `include-all-proxies:` — boolean;
   when true, the group includes proxies from ALL defined providers
   (plus any explicit `proxies:` list).
7. Proxy group `filter:` and `exclude-filter:` — regex applied to
   proxy names after provider merge. `exclude-type:` — pipe-separated
   adapter type names to exclude (e.g. `"ss|vmess"`).
8. `override:` field on a provider — apply key-value config overrides
   to every proxy loaded from that provider (see §Override).
9. REST API endpoints (M1.G-6, bundled here because providers must
   exist before the API can serve them):
   - `GET /providers/proxies` — list all proxy providers with metadata.
   - `GET /providers/proxies/:name` — single provider detail + proxy list.
   - `PUT /providers/proxies/:name` — trigger a manual refresh.
   - `GET /providers/proxies/:name/healthcheck` — trigger an immediate
     health-check for all proxies in the provider.

Out of scope:

- **`mrs` binary format** — proxy providers only use YAML/text; MRS is
  a rule-provider-only format. Not applicable here.
- **`include-all-providers:`** — upstream providers-only alias for
  `include-all:`; wired identically (our `include-all` never pulls
  statics — `include-all-proxies:` covers that).
- **Signed/authenticated subscriptions** — M3 operational maturity.
- **`proxy-providers` as the source for `RULE-SET` rules** — not a
  thing; they are separate concepts.
- **Provider UDP disable** (`disable-udp: true` inside the provider's
  override map) — not implemented: `override:` honours only
  `dialer-proxy`; every other key logs a warning so the gap is visible
  rather than silently diverging (issue #489).

## Non-goals

- Implementing a subscription parser that understands non-YAML formats
  (SS-URI, Clash Premium, etc.). We parse YAML subscription payloads
  only — the same format produced by managed subscription services.
- Validating that the fetched proxy list is "trustworthy" (signing /
  cert-pinning). That is M3.
- Sharing the background-refresh tokio task structure with rule-
  providers in the same PR. The patterns are similar; dedup can happen
  naturally in M1.D-5 when the rule-provider spec absorbs the interval
  story. For now, duplicate the refresh loop in `meow-config` and
  leave a `// TODO: unify with rule-provider refresh in M1.D-5` marker.

## User-facing config

### `proxy-providers:` top-level key

```yaml
proxy-providers:
  subscription-hk:
    type: http
    url: https://sub.example.com/sub?token=xxx&target=clash
    path: ./proxy-providers/subscription-hk.yaml
    interval: 86400      # seconds; 0 or absent = no background refresh
    health-check:
      enable: true
      url: https://www.gstatic.com/generate_204
      interval: 300      # seconds between health-check sweeps
      lazy: true         # upstream: skip sweeps while the provider is idle;
                         # NOT honoured here (warns at load)
      expected-status: 204  # HTTP status code that counts as healthy
    override:            # optional; applied to every proxy in this provider
      skip-cert-verify: true
      udp: false
    filter: "^HK|香港"       # regex; only include names that match
    exclude-filter: "Premium|Trial"  # regex; exclude names that match
    exclude-type: "ssr"    # pipe-separated adapter type names to exclude

  local-backup:
    type: file
    path: ./proxy-providers/backup.yaml
    health-check:
      enable: true
      url: https://www.gstatic.com/generate_204
      interval: 600
```

### `proxy-groups:` additions

```yaml
proxy-groups:
  - name: auto-hk
    type: url-test
    use:
      - subscription-hk    # reference provider by name
    proxies:               # optional: mix explicit proxies with providers
      - DIRECT
    filter: "^HK"          # additional regex filter applied after use: merge
    interval: 300
    url: https://www.gstatic.com/generate_204
    include-all: false     # if true, include proxies from ALL providers

  - name: all-nodes
    type: select
    include-all: true      # merge proxies from every defined provider
```

### Field reference — proxy-providers

| Field | Type | Required | Default | Meaning |
|-------|------|:-------:|---------|---------|
| `type` | `http\|file\|inline` | yes | — | Source type. |
| `url` | string | if `http` | — | Subscription URL (ignored with a warning on `inline`). |
| `path` | string | if `file` | — | Local cache path. For `http`: write fetched YAML here (defaults to `provider_<name>.yaml`). For `file`: read from here. Relative paths resolved from the config file's directory. Ignored on `inline`. |
| `payload` | list of maps | if `inline` | — | Inline proxy node mappings (required for `type: inline`; ignored with a warning on `http`/`file`). |
| `interval` | integer | no | `0` | Refresh interval in seconds, scheduled by the refresh supervisor on every config commit. `0` or absent = no background refresh (manual `PUT /providers/proxies/{name}` still works). `file` providers re-read their file each tick — upstream instead fs-watchers file providers, so an un-`interval`ed `file` provider does not auto-reload here (divergence #2). Rejected (`> 0`) on `inline` providers (ADR-0002 Class A, matching `rule-providers`). |
| `health-check.enable` | bool | no | `false` | Enable periodic health-check probes. A `health-check:` block with `enable` absent or not `true` runs no sweep but is still kept — the manual `GET .../healthcheck` endpoint and the `testUrl`/`expectedStatus` API echo honour it — and logs a `warn!` naming the provider (upstream likewise builds `HealthCheck` unconditionally; `Enable` only zeroes the ticker interval). |
| `health-check.url` | string | no | `""` | URL used for reachability probes, stored trimmed (upstream `strings.TrimSpace`s it in `execute()`/`registerHealthCheckTask`) — no gstatic default. Empty, whitespace-only or absent means **no probes**: upstream's `NewHealthCheck` zeroes the interval on an empty url, so no sweep runs and the manual endpoint skips too (204). `enable: true` with no url additionally logs a `warn!` naming the provider. |
| `health-check.interval` | integer | no | `300` | Health-check sweep interval in seconds, run by the refresh supervisor; `0` maps to the default `300`, never to "every tick" (mihomo). Applies only when `enable` and a non-empty `url` both hold. |
| `health-check.timeout` | integer | no | `5000` | Per-probe timeout in milliseconds; `0` maps to `5000` like an absent value (mihomo `NewHealthCheck`), never to a 1 ms dead probe. |
| `health-check.lazy` | bool | no | `false` | Upstream (schema default `true`) *skips* a sweep when the provider saw no traffic during the last interval — idle providers stay quiet. **Not honoured**: meow tracks no per-provider last-touch, so sweeps run every interval regardless (same precedent as group `lazy` — #555, ADR-0002); an explicit `lazy: true` logs a `warn!` naming the provider. |
| `health-check.expected-status` | integer or string | no | any 2xx | HTTP status that counts as healthy: a bare code (`204`), codes and ranges separated by `,` or `/` (`"200-299"`, `"200/204"`), or `*` for any. Validated at load whenever the block is present — a bad spec fails the provider even with `enable: false` (upstream `NewUnsignedRanges` runs before `Enable` is read). |
| `override` | map | no | `{}` | Key-value overrides applied to every proxy. See §Override. |
| `filter` | string | no | `""` | Regex. Include only proxies whose `name` matches. Empty = include all. |
| `exclude-filter` | string | no | `""` | Regex. Exclude proxies whose `name` matches. Applied after `filter`. |
| `exclude-type` | string | no | `""` | Pipe-separated adapter type names. Exclude proxies of those types. Case-insensitive. |
| `proxy` | string | no | `""` | Route this provider's `http` fetches through the named proxy or group, resolved against the live route map at fetch time (issue #625). `DIRECT` or absent fetches directly; an unresolvable name fails the fetch (never silently direct); whitespace-only is a build error. A named value on `file` providers warns — no fetch to chain. |
| `dialer-proxy` | string | no | `""` | Chain every node in this provider through the named front hop (issue #489). Distinct from `proxy`: that one routes the *fetch*, this one routes each node's *dials*. |

#### Filter regex flavour

`filter` and `exclude-filter` compile with `fancy-regex`, so the look-around
assertions mihomo's engine accepts work as written — including the idiom
airport configs use to drop info nodes:

```yaml
filter: '^(?!.*(剩余流量|到期|官网|客服))'
```

Plain patterns keep the linear-time `regex`-crate path inside fancy-regex;
only a pattern that needs backtracking (look-around, back-references) runs on
the backtracking VM. An evaluation-time failure — a pathological pattern
exhausting the backtracking budget — is logged and treated as a non-match:
the node is dropped by `filter` semantics and kept by `exclude-filter`
semantics.

### Field reference — proxy-group additions

| Field | Type | Required | Default | Meaning |
|-------|------|:-------:|---------|---------|
| `use` | `[]string` | no | `[]` | Provider names to merge into this group's proxy list. Unknown provider name = warn-once at load (not a hard error — the provider may not be defined in all config variants); under top-level `strict: true` it is a hard error. Inert on `relay` groups and under `include-all*` — an unknown name there never fails. |
| `include-all` | bool | no | `false` | If true, merge proxies from all defined providers — providers only (upstream's `include-all` also pulls statics; use `include-all-proxies` for that). Wins over `use:` when both are set. |
| `include-all-proxies` | bool | no | `false` | Merge every static `proxies:` entry into the group — NOT a provider alias. Upstream parity. |
| `filter` | string | no | `""` | Applied to provider-sourced members only (`use:` / `include-all`), matching upstream mihomo — explicit `proxies:` entries are never filtered (otherwise `proxies: [DIRECT]` + `filter: "^HK"` would drop DIRECT). |
| `exclude-filter` | string | no | `""` | Applied after `filter`. Provider-sourced members only. |
| `exclude-type` | string | no | `""` | Applied after `filter`/`exclude-filter`. Provider-sourced members only. |

#### Fetch-through-proxy (`proxy:`)

The name resolves against the **top-level** proxies/groups map —
provider-sourced node names are not reachable (upstream's
`proxies[SpecialProxy]` has the same namespace). Resolution happens per
fetch, matching upstream's `HttpRequestWithProxy` model, so a `PUT
/configs` rebuild or subscription commit that renames the target takes
effect on the next fetch without rebuilding the provider. An absent,
empty, or `DIRECT` (case-insensitive) value fetches direct; a
whitespace-only value is a build error (same posture as `dialer-proxy`);
any other name that cannot be resolved fails the fetch — never a silent
direct fallback, which would leak egress past a declared chain.

Two deliberate divergences from upstream to be aware of:

- **Absent `proxy:` fetches direct, not rule-routed.** Upstream's empty
  `SpecialProxy` runs the fetch through the rule engine (so a
  `MATCH,PROXY` config proxies provider fetches); `internal_http` has no
  rule-routing capability, so meow-rs fetches direct and requires an
  explicit `proxy:` for proxied egress. (Rule-providers diverge the other
  way: an absent `proxy` there defaults to the first `proxies:` entry.)
- **Startup ordering.** Providers are initially fetched before the first
  route map exists, so a startup `proxy:` name cannot resolve yet; the
  provider is flagged and retried once right after the map is published.
  Later fetches resolve live — no deferral needed.

Config trap: `proxy: G` where `G` is a group whose only members come from
this same provider can never resolve — the slot is empty, the group dial
fails, the fetch fails. Upstream has the same circularity; it is a
configuration error, not a code bug. Also note `DIRECT` is matched
case-insensitively, so a node literally named `direct`/`Direct` is not
reachable via `proxy:` — rename it.

#### Runtime rebuilds (`PUT /configs`, subscription refresh)

The candidate config's own `proxy-providers:` section is the `use:`/
`include-all` authority for that rebuild — not the live registry. A still-
declared name reuses its live `ProxyProvider` object (slots, fetched content,
and health state carry over); a newly declared name is constructed empty and
gets a detached initial fetch on commit; a dropped name stops resolving `use:`
(zombie-binding is impossible). A failed rebuild never mutates the live
registry. `strict` follows the committed generation: reused providers adopt
the new flag, so a `strict: true` PUT makes their next refresh strict too.

Subscription payloads only carry `proxies:`/`proxy-groups:`/`rules:` — a
`proxy-providers:` section inside a subscription is ignored (upstream parity).
Consequently, under `strict: true` a subscription group may `use:` only
providers declared in the local config; subscription-internal provider names
fail the strict `use:` check (issue #533 review).

### Payload formats

A provider body is read as YAML first: either a `proxies:` wrapper or a bare
sequence. A body that is not a proxy list is retried as a **share-link
list**, which is what airports answer when the request carries a `mihomo`
`User-Agent`: the text (base64-encoded or plain) is split into lines and each
line is read as a link.

| Scheme | Notes |
|--------|-------|
| `ss://` | SIP002 (`ss://base64(method:password)@host:port`) and the legacy fully-encoded form; SIP003 `plugin=` supports `obfs-local`/`simple-obfs` and `v2ray-plugin` |
| `vmess://` | v2rayN "v2" JSON: `ws`/`grpc`/`h2` transports, `tls` + `sni` |
| `vless://` | `security=tls|reality`, `flow`, `pbk`/`sid`, `ws`/`grpc`/`http` transports |
| `trojan://` | `sni`, `allowInsecure`, `alpn`, `ws`/`grpc` transports |
| `hysteria2://`, `hy2://` | `obfs`/`obfs-password`, `up`/`down`, `insecure` |
| `anytls://` | `sni`, `insecure` |

Unsupported schemes (`ssr://`, `tuic://`, ...) and malformed lines are
skipped with a warning; a body that yields no usable link is a fetch-level
failure, so the provider keeps its last-good generation — the same treatment
a malformed YAML body gets.

The fallback exists because the same subscription URL answers with YAML to a
clash `User-Agent` and with base64 links to `mihomo`, and meow otherwise
ended up with an empty provider. mihomo takes the same route through
`convert.ConvertsV2Ray`.

### Override

`override:` is mihomo's provider-level node default block
(`OverrideSchema`). It is applied at parse time, after the name filters and
before the node is parsed, in mihomo's order: the fields are written into the
node's mapping unconditionally, then the affixes rewrite its name.

| Override key | Type | Effect |
|--------------|------|--------|
| `additional-prefix` | string | Prefixed to every member's name |
| `additional-suffix` | string | Appended to every member's name |
| `udp` | bool | Node-level `udp` |
| `tfo` | bool | Node-level `tfo` |
| `mptcp` | bool | Node-level `mptcp` |
| `skip-cert-verify` | bool | Node-level `skip-cert-verify` |
| `up` / `down` | string | Node-level bandwidth hints |
| `name-cert-verify` | string | Node-level `name-cert-verify` |
| `interface-name` | string | Node-level `interface-name` |
| `ip-version` | string | Node-level `ip-version` |
| `routing-mark` | integer | Node-level `routing-mark` |
| `dialer-proxy` | string | Rewrites the node's dialer chain (see below) |
| `udp-over-tcp`, `proxy-name`, `override-expr` | — | Warn and skip: the first is not a meow node field, the other two need upstream's regexp2 / expression evaluator |
| Any other key | — | Warn and skip (forward compatibility) |

A wrongly-typed value fails the provider build — upstream's YAML unmarshal
rejects it as well, so a typo is a startup error rather than a silently
missing default.

Because the affixes are applied after filtering, a provider that prefixes its
node names is still filtered on the names its feed published (upstream order:
`provider.go` filter → `OverrideSchema.Apply` → `ParseProxy`). The prefixed
name is what groups and rules must reference.

**Divergence from upstream** — upstream resolves the two remaining keys with
its own regex engine and expression language; this build warns and skips
them. Classification: Class B per ADR-0002 — routing is unaffected, and the
warn makes the gap visible.

## Internal design

### New crate: `meow-providers` or module in `meow-config`?

**Recommendation: module inside `meow-config`**, not a new crate.
Reasoning:

- The provider loading logic (HTTP fetch → YAML parse → `Vec<ProxyConfig>`)
  depends heavily on `meow-config`'s proxy parser. A separate crate
  would either depend on `meow-config` (creating a near-circular
  reference) or duplicate the parser.
- Rule-providers already live in `crates/meow-config/src/rule_provider.rs`.
  Proxy-providers are the natural sibling: `proxy_provider.rs`.
- The only new external dep is `reqwest` (HTTP client), which belongs
  in `meow-config` rather than a separate crate.

If the provider manager grows significantly in M2 (hot-reload, signed
subscriptions), extract to a crate then.

### `ProxyProvider` struct

Not a trait — proxy-providers are not polymorphic from the perspective
of the rest of the system. They are a concrete record with two
runtime variants (http, file) expressed as an enum:

```rust
// crates/meow-config/src/proxy_provider.rs

pub struct ProxyProvider {
    pub name: String,
    pub config: ProviderConfig,
    /// Current proxy list; updated atomically on refresh.
    pub proxies: Arc<RwLock<Vec<Arc<dyn ProxyAdapter>>>>,
}
```

> **As shipped:** there is no `health` map on the provider — probe
> results are recorded on each member's own `ProxyHealth`
> (`proxy.health().record_delay`), the struct the group and delay
> probe paths already share. See §Health-check task.

```rust

pub enum ProviderConfig {
    Http {
        url: String,
        path: PathBuf,
        interval: Option<Duration>,
        health_check: HealthCheckConfig,
        filter: Option<Regex>,
        exclude_filter: Option<Regex>,
        exclude_types: Vec<String>,
        overrides: ProxyOverride,
    },
    File {
        path: PathBuf,
        health_check: HealthCheckConfig,
        filter: Option<Regex>,
        exclude_filter: Option<Regex>,
        exclude_types: Vec<String>,
        overrides: ProxyOverride,
    },
}
```

`Arc<RwLock<Vec<Arc<dyn ProxyAdapter>>>>` is the key shape. Proxy
groups hold an `Arc<ProxyProvider>` (not a snapshot). When the
provider refreshes, it acquires the write lock, rebuilds the proxy
list, and releases; all groups reading through the same Arc see the
new list on the next connection attempt. This is the same inner-
mutability pattern that the rule-provider `Arc<dyn RuleSet>` uses —
the connection to M1.D-5 that architect flagged.

**Open question for architect:** should `ProxyProvider` implement a
trait (`pub trait Provider { fn proxies(&self) -> Vec<..>; }`) to
allow future mock implementations in tests, or is the concrete struct
sufficient? My lean: concrete struct is fine for M1 — tests can
construct a `ProxyProvider` directly with a `file:` config pointing
at a fixture YAML. No trait needed until a third provider type forces
it. Flag for your call.

### Startup flow

```
load_config() {
  1. parse raw::RawConfig → raw_providers
  2. load_proxy_providers(raw_providers) → HashMap<String, Arc<ProxyProvider>>
     a. For each provider:
        - If http: try fetch from URL; on error, try cache path;
          on both fail, skip provider with warn (non-fatal, matching
          rule-provider "best-effort keep running" pattern).
        - If file: read from path; on error, skip with warn.
        - Parse YAML → Vec<RawProxy> → parse_proxies → Vec<Arc<dyn ProxyAdapter>>
        - Apply filter/exclude-filter/exclude-type
        - Apply override to each proxy config
        - Store in Arc<RwLock<...>>
     b. Return map: name → Arc<ProxyProvider>
  3. Resolve proxy groups: for each group, merge explicit `proxies:` list
     with referenced providers' current proxy lists (read lock).
  4. Build Tunnel with resolved groups + provider map in AppState.
  5. Spawn background tasks:
     - One refresh task per http provider with interval > 0.
     - One health-check sweep task per provider whose health-check has
       `enable: true` *and* a non-empty `url` (upstream `auto()`).
}
```

### Background refresh task

```rust
// Spawned per http provider with interval > 0
async fn refresh_loop(provider: Arc<ProxyProvider>, app_state: Arc<AppState>) {
    let mut ticker = tokio::time::interval(interval);
    ticker.tick().await; // skip the first tick (just loaded)
    loop {
        ticker.tick().await;
        if let Err(e) = provider.refresh(&app_state).await {
            warn!(provider = %provider.name, "refresh failed: {:#}", e);
            // do not abort; next tick will retry
        }
    }
}

impl ProxyProvider {
    async fn refresh(&self, app_state: &AppState) -> Result<()> {
        // 1. Fetch new YAML from url
        // 2. Write to cache path (atomic: write tmp, rename)
        // 3. Parse into new Vec<Arc<dyn ProxyAdapter>>
        // 4. Apply filters + overrides
        // 5. Acquire write lock on proxies
        // 6. Swap proxy list — as shipped there is no per-provider
        //    health map to prune: results live on each member's own
        //    `ProxyHealth`, so a swapped-out node's history goes with it
        //    and a carried-over `Arc` member keeps its own.
        // 7. Release locks — groups read through Arc on next dial/sweep
    }
}
```

Step 6 is intentionally passive — groups hold `Arc<ProxyProvider>` and
read on each dial (or on URLTest/Fallback health-check sweep). Nothing
pushes the new list to groups; the only notification lives inside the
provider — a `members_changed` `Notify` signalled on each commit, which
the provider's own health-check sweep waits on so a landed payload is
probed on arrival. Groups that cache their resolved proxy
list locally (e.g. for a Selector's current selection) need to detect
when their selected proxy disappears after a refresh and fall back to
the first available. **Engineer: add a `selected_still_present()` check
in `Selector::dial` that falls back if the current selection is no
longer in the provider's list.** Document this with a comment.

### Health-check task

```rust
async fn health_check_loop(provider: Arc<ProxyProvider>) {
    let mut ticker = tokio::time::interval(health_check_interval);
    loop {
        // As shipped (mihomo `setProxies` → `go hc.check()` parity): the
        // wait also listens on the provider's member-commit Notify, so a
        // payload landing mid-interval is probed on arrival instead of
        // one interval late. `lazy` is not honoured — upstream skips a
        // tick when the provider saw no traffic during the last interval,
        // and meow tracks no per-provider last-touch (same precedent as
        // group `lazy` — #555, ADR-0002); an explicit `lazy: true` warns
        // at load.
        tokio::select! {
            _ = ticker.tick() => {}
            _ = provider.members_changed().notified() => {}
        }
        if provider.proxies.is_empty() || hc.url.is_empty() {
            continue; // upstream check()/execute() skip both cases
        }
        probe_all_proxies(&provider).await;
    }
}

async fn probe_all_proxies(provider: &ProxyProvider) {
    let proxies = provider.proxies.read().await.clone();
    // spawn one probe per proxy, bounded concurrency (max 10 concurrent)
    // update provider.health on each result
}
```

A sweep exists only where upstream's `auto()` says so — `enable` **and**
a non-empty `url`. The rest of the block (`url`, `timeout`,
`expected-status`) is kept either way for the manual
`GET /providers/proxies/:name/healthcheck` endpoint and the
`testUrl`/`expectedStatus` API echo, which upstream serves
unconditionally (its `Enable` only zeroes the ticker interval).

Health results live on each member's own `ProxyHealth`
(`proxy.health().record_delay`) — the struct the api-delay-endpoints
spec already defines, shared with the group and delay probe paths.
There is no per-provider health map: the sweep records on the member
adapters directly, so `GET /providers/proxies/:name` reads each node's
`history` the same way `/proxies/{name}` does.

### reqwest dependency

`meow-config` gains a `reqwest` dep for HTTP provider fetch:

```toml
[dependencies]
reqwest = { version = "0.12", default-features = false, features = ["rustls-tls", "gzip"] }
```

> **As shipped:** the provider HTTP client is the in-tree
> `meow_config::internal_http` (no `reqwest` dependency) — the reqwest
> plan below was superseded so provider/subscription/geodata downloads
> could ride `proxy:`-named hops through `Arc<dyn Proxy>` dials
> (issue #625).

- **`rustls-tls`** — no OpenSSL; consistent with the rest of the
  workspace.
- **`gzip`** — real-world subscriptions commonly serve gzipped YAML;
  without this, reqwest won't auto-decompress and engineer would need
  to hand-roll it.
- **`default-features = false`** — blocks `cookies`, `brotli`, `zstd`,
  `charset`, `hyper-util` defaults from sneaking in.
- **No `json`** — subscription payloads are raw YAML or base64-encoded
  YAML, not JSON. The `json` feature pulls serde_json for zero benefit
  here.

Net new dep tree: ~12 crates. The `proxy-providers` feature gate allows
minimal builds to drop reqwest entirely.

**Feature gate:** `proxy-providers` feature on `meow-config` gates
the reqwest dep. Default-on. M2 footprint audit flips if the dep
tree is significant. Same pattern as `meow-dns/encrypted`.

```toml
[features]
default = ["proxy-providers"]
proxy-providers = ["dep:reqwest"]
```

When `proxy-providers` is disabled, the `proxy-providers:` YAML key
is accepted and parsed (the raw struct always exists) but loading
produces a hard-error per provider entry: "proxy-providers support
requires the 'proxy-providers' Cargo feature; rebuild with
--features proxy-providers". Class A per ADR-0002: silently ignoring
the provider would drop all proxies from the group without diagnostic.

### REST API additions

All three endpoints live in `crates/meow-api/src/routes.rs` under
the existing `/providers` router.

```
GET  /providers/proxies
→ JSON: { "providerName": { "name", "type", "vehicleType", "updatedAt",
           "subscriptionInfo", "proxies": [{ proxy detail + health }] }, … }

GET  /providers/proxies/:name
→ Same shape, single provider. 404 if unknown.

PUT  /providers/proxies/:name
→ Run the refresh in the handler and answer 204 once it completes — 503
  when the fetch/parse failed, with the last-good list kept in place
  (upstream likewise awaits `Update()`). For type=file the refresh is a
  file re-read (useful after the user has manually updated the file).

GET  /providers/proxies/:name/healthcheck
→ Run the sweep in the handler and answer 204 once it completes; the
  results are already on the member `history` fields of the next
  GET /providers/proxies/:name. A provider with no health-check `url`
  204s without probing (upstream `execute` skips an empty testUrl).
```

`AppState` grows a `proxy_providers: HashMap<String, Arc<ProxyProvider>>`
field alongside the existing `proxies` and `rules` fields. Route
handlers access providers through `State<Arc<AppState>>` as today.

## Divergences from upstream

**Divergences from upstream** (classified per
[ADR-0002](../adr/0002-upstream-divergence-policy.md)):

| # | Case | Class | Rationale |
|---|------|:-----:|-----------|
| 1 | Unknown override key — upstream applies via reflection | B | Reflection is unavailable in Rust's type system; warn-once and ignore. User's proxy still routes correctly; only the override field is skipped. |
| 2 | `file` provider auto-reload — upstream fs-watches the file (any modification reloads immediately, regardless of `interval`) | B | We re-read on `interval` ticks instead of watching; `interval: 0`/absent means no auto-reload (manual `PUT` only). Same content model, different trigger. |
| 3 | Unknown provider name in `use:` — upstream silently skips | B | We warn-once at load: "proxy group '...' references unknown provider '...'; it will be empty". Same runtime behaviour, more operator signal. |
| 4 | `include-all-proxies:` — upstream alias | B | Warn-once "use include-all:", treat identically. No routing change. |
| 5 | Proxy-providers feature disabled, providers in config — upstream N/A (always enabled) | A | Hard-error per provider entry instead of silent empty group. Class A: silently skipping all provider proxies causes misrouting without diagnostic. |
| 6 | HTTP fetch failure at startup — upstream skips provider silently | B | We warn-once with the URL and error; matching the rule-provider "best-effort keep running" pattern but with a visible warn. No hard-error at startup because the cache path may still satisfy the load. |
| 7 | Duplicate proxy name across providers — upstream last-write-wins silently | B | We warn-once per collision naming both source providers and the winning entry. Config-file order (`proxy-providers:` key order) is the deterministic iteration order; last definition wins. Warn text: `"proxy name '<name>' is defined in both provider '<A>' and provider '<B>'; using the entry from '<B>' (later in config). Rename one to disambiguate."` Once per collision per load; new collisions introduced by a refresh also warn. |
| 8 | `RULE-SET` inside a rule-provider payload — upstream parses it and resolves the name lazily through `tunnel.RuleProviders()` at match time (a payload may reference a provider declared later; references may even cycle — the recursion just never matches) | B | We resolve eagerly against the scoped provider map, so a payload `RULE-SET` fails "unknown rule-provider". Stricter, deliberately: payloads stay self-contained and cycles are impossible. |
| 9 | `health-check.lazy` — upstream skips a sweep when the provider saw no traffic during the last interval (schema default `true`, `lastTouch` gating) | B | We probe every interval regardless — meow tracks no per-provider last-touch (same precedent as group `lazy`, #555). An explicit `lazy: true` warns at load. |
| 10 | Empty/absent `health-check.expected-status` — upstream means `*` (any status) | B | We mean 2xx, the shared `parse_expected` default every delay endpoint also uses. Changing it would flip group/delay semantics beyond this PR; recorded as a deliberate divergence. The API echo diverges with it: upstream reports `expectedStatus: "*"` (even for a provider with no block at all), we echo the configured string verbatim — `""` when unset or the block is absent. |
| 11 | `expected-status` grammar — upstream also tolerates bracketed entries (`[200]`) and inverted bounds, and caps the list at 28 ranges | B | We reject brackets and inverted ranges (the stricter direction is safe there), but enforce no range cap — the divergence runs both ways: a 29+-entry list that upstream's `NewUnsignedRanges` rejects parses fine here, so not everything we accept is upstream-legal. |
| 12 | A `use:`ing group's own health-check registration onto the provider — upstream `registerHealthCheckTask` lets a group's url/expected-status/filter/interval extend the provider's sweep set (and inherits `testUrl`/`expectedStatus` onto the group when unset) | B | Not implemented: group and provider sweeps are independent. Wiring the provider map into group parsing is out of scope. |
| 13 | `health-check.url` absent — upstream `NewHealthCheck` zeroes the interval (no sweep; `execute` skips an empty testUrl) | B | Same observable behaviour (no sweep, manual endpoint 204s), but reached differently: we keep the url trimmed (upstream `strings.TrimSpace`s it before the empty check and the probe; no gstatic default) and filter the sweep at spawn. `enable: true` with no url additionally warns, naming the provider. |
| 14 | `filter` / `exclude-filter` — upstream splits the value on a backtick and AND-combines the resulting patterns | B | Not implemented: the value is treated as a single pattern, so the backtick form fails to compile and the provider build errors exactly as it did before. Single-pattern configs are unaffected, and no airport config this was ported from uses the backtick form. |
| 15 | `override.proxy-name` / `override-expr` / `udp-over-tcp` — upstream applies them (regexp2 name replacement, expression evaluator, Shadowsocks UOT) | B | Warn and skip: .NET-style replacement semantics and the expression evaluator are not ported, and meow-rs has no Shadowsocks UOT transport at the config layer. The node still routes with its published name; only the rewrite/flag is absent. |
| 16 | Share-link payload schemes `hysteria`, `tuic`, `ssr`, `socks`/`http`, `mierus` — upstream parses them through `convert.ConvertsV2Ray` | B | Skipped with a warning, one line at a time. A payload made only of those schemes reports "no share link" rather than silently emptying the provider, and a mixed feed still yields every node meow-rs can dial. |

## Acceptance criteria

A PR implementing this spec must:

1. A config with `proxy-providers:` of both `http` and `file` type
   loads successfully; proxies from each provider appear in groups
   that reference them via `use:`.
2. `filter:` and `exclude-filter:` regex are applied; proxies outside
   the regex are not visible to the group.
3. `exclude-type: "ss|vmess"` excludes proxies of those adapter types.
4. `include-all: true` on a group includes proxies from every defined
   provider.
5. HTTP provider writes the fetched YAML to the cache path. On next
   startup, if the URL is unreachable, the cache path is used. Test
   fixture: mock HTTP server that first succeeds, then returns 503.
6. Background refresh fires after `interval` seconds; old proxies are
   replaced with new ones atomically (no partial-read window). Assert
   with a mock server that serves two different proxy lists.
7. Health-check sweep calls the probe URL for every proxy; results
   appear in `GET /providers/proxies/:name` response `proxies[].history`.
8. `PUT /providers/proxies/:name` triggers a refresh and returns 204;
   subsequent `GET` reflects updated list.
9. `GET /providers/proxies/:name/healthcheck` triggers sweep and
   returns 204.
10. Unknown override key logs exactly one `warn!` per key per provider
    (not one per proxy). Class B per ADR-0002.
11. `interval:` on a `file` provider schedules a periodic re-read (see
    divergence #2 — no fs-watch; `interval: 0` = manual refresh only).
12. Unknown `use:` provider name logs exactly one `warn!` per group.
13. `crates/meow-config` with `--no-default-features` compiles; a
    config with `proxy-providers:` entries hard-errors at load with
    the "rebuild with --features proxy-providers" message.
14. Selector group falls back to the **first proxy in the provider's
    current `Vec` iteration order** (which mirrors YAML order of the
    fetched subscription) when the selected proxy is removed by a
    refresh. "First available" must be deterministic across restarts
    against the same subscription — assert with a fixture that produces
    the same fallback choice on two successive identical refreshes.
15. `GET /proxies/:selector_name` reports the **actual current proxy**
    after a Selector fallback, not the stale stored preference name.
    `PUT /proxies/:selector_name` allows selecting any proxy currently
    in the provider's list (not a cached snapshot from before the
    refresh).
16. ~~Health HashMap is pruned on refresh~~ — superseded as shipped:
    there is no per-provider health map; probe history lives on each
    member's `ProxyHealth`, so a refresh that drops a node drops its
    history with it (see §Health-check task). Assert
    `GET /providers/proxies/:name` contains no stale health entries
    after a refresh that removes a proxy.
17. URLTest and Fallback groups that reference providers via `use:`
    re-resolve from `provider.proxies.read()` on each sweep cycle —
    they do NOT cache the proxy list locally. Assert:
    `urltest_sweep_picks_up_refreshed_provider_list` — provider
    refreshes with a new list; next URLTest sweep probes the new
    proxies, not the old ones.
18. Duplicate proxy name across two providers logs exactly one warn
    per collision per load (not per-refresh cycle unless the duplicate
    is new). Warn message names both providers and the winning entry.
    Class B per ADR-0002.
19. `PUT /configs` (M1.G-10, when implemented) triggers a provider
    reload. Document the dependency in a code comment; do not block
    this PR on M1.G-10.

## Test plan (starting point — qa owns final shape)

**Unit (`crates/meow-config/src/proxy_provider.rs`):**

- `filter_regex_keeps_matching_names` — provider with `filter: "^HK"`,
  fixture YAML with 3 proxies, assert only the HK-named proxy survives.
- `exclude_filter_removes_matching_names` — `exclude-filter: "Trial"`,
  assert Trial-named proxy removed.
- `exclude_type_removes_ss_proxies` — `exclude-type: "ss"`, fixture
  with SS + Trojan proxies, assert only Trojan survives.
  Upstream: `adapter/provider/proxy.go::proxiesWithFilter`. NOT
  case-sensitive match — compare lowercased type strings.
- `override_skip_cert_verify_applied` — override `skip-cert-verify: true`,
  assert every proxy in the loaded list has `skip_cert_verify == true`.
- `override_unknown_key_warns_once` — override with an unknown key,
  assert exactly one `warn!` log regardless of proxy count in the list.
  Class B per ADR-0002: upstream applies via reflection; we warn.
  NOT one warn per proxy — one per key per provider.
- `file_provider_interval_warns` — `interval: 3600` on a file provider
  → one `warn!`. NOT silent.
- `unknown_use_provider_warns` — group `use: [nonexistent]` → one `warn!`.
  NOT a hard-error at load.
- `include_all_merges_all_providers` — two providers defined, group
  `include-all: true`, assert group proxy list = union of both provider lists.

**Unit (refresh + cache):**

- `http_provider_writes_cache_on_success` — mock HTTP server returns
  YAML, assert cache file written atomically (tmp + rename pattern).
- `http_provider_falls_back_to_cache_on_failure` — mock returns 503
  after first success, assert load uses cached file on second startup.
- `refresh_swaps_list_atomically` — mock returns two different lists;
  trigger refresh; assert list swapped without a partial-read window
  (use a concurrent reader task to verify).
- `selector_falls_back_when_selection_removed_after_refresh` — start
  with proxy A selected, refresh removes proxy A from provider list,
  assert Selector falls back to proxy B on next dial.
- `selector_fallback_is_deterministic_across_refreshes` — two
  successive refreshes that both remove proxy A produce the same
  fallback choice (first proxy in Vec iteration order). Assert
  fallback name matches for both refresh cycles.
  Upstream: upstream Selector fallback is also "first proxy"; we
  match. NOT arbitrary — must be YAML-order-stable.
- `health_map_pruned_on_refresh` — superseded as shipped: no
  per-provider health map exists (results live on each member's
  `ProxyHealth`, dropped with the swapped-out adapter), so the shipped
  analogue asserts a refresh that removes proxy B leaves no stale
  health entry on `GET /providers/proxies/:name`.
- `urltest_sweep_picks_up_refreshed_provider_list` — URLTest group
  references a provider; provider refreshes with a new proxy list;
  next URLTest sweep probes the new proxies. Assert sweep uses the
  post-refresh list, not the pre-refresh snapshot.
  NOT local cache — URLTest must NOT store a `Vec<Arc<dyn ProxyAdapter>>`
  field populated at construction; it must re-read `provider.proxies`
  on each sweep. This is the single most likely silent-bug vector in
  the implementation.
- `duplicate_proxy_name_warns_once_per_collision` — two providers
  both define "US-Node-1"; assert exactly one `warn!` naming both
  providers and the winner. Class B per ADR-0002. NOT per-refresh
  repeat if the collision is unchanged.

**Unit (REST API handlers):**

- `get_providers_proxies_returns_all` — two providers loaded, assert
  both appear in the JSON response with correct `name` and `type`.
- `get_providers_proxies_name_404_on_unknown` — unknown provider name
  → HTTP 404.
- `put_providers_proxies_name_triggers_refresh` — mock server, assert
  `PUT` returns 204 and the provider's proxy list is updated.
- `get_providers_proxies_name_healthcheck_returns_204` — assert 204
  and that health-check results eventually appear in the provider state.

**Integration (`crates/meow-config/tests/proxy_provider_test.rs`,
new file):**

- `load_config_with_http_provider` — starts a local HTTP server
  serving a fixture YAML, loads a full config referencing it,
  asserts proxies appear in the group proxy list.
- `load_config_with_file_provider` — points a file provider at a
  fixture YAML, asserts proxies loaded.
- `provider_disabled_feature_hard_errors` — with
  `--no-default-features`, config with `proxy-providers:` entries
  hard-errors with the feature-gate message. (Compile-time gate; this
  test may live in `Cargo.toml` as a `cfg` test or in CI rather than
  a runtime test.)

## Implementation checklist (for engineer handoff)

- [ ] Add `raw::RawProxyProvider` to `crates/meow-config/src/raw.rs`;
      add `proxy_providers: Option<HashMap<String, RawProxyProvider>>`
      to `RawConfig`.
- [ ] Add `use`, `filter`, `exclude_filter`, `exclude_type`,
      `include_all` fields to `raw::RawProxyGroup` (and the existing
      `ProxyGroup` parsed struct).
- [ ] Implement `crates/meow-config/src/proxy_provider.rs`:
      - `ProxyProvider` struct + `ProviderConfig` enum.
      - `load_proxy_providers(raw, cache_dir, proxy_parser_ctx)
         -> HashMap<String, Arc<ProxyProvider>>`.
      - HTTP fetch with `reqwest` (feature-gated); cache write
        (atomic tmp+rename); fallback-to-cache on error.
      - File read path.
      - Filter + override application.
      - `refresh()` async method.
- [ ] Wire `load_proxy_providers` into `load_config` after proxy
      parsing and before proxy group resolution.
- [ ] Update proxy group resolution in `lib.rs` to merge provider
      proxies into each group's proxy list after provider loading.
- [ ] Add `proxy_providers: HashMap<String, Arc<ProxyProvider>>` to
      `AppState` in `meow-app/src/main.rs`.
- [ ] Spawn background refresh tasks (one per http provider with
      interval > 0) and health-check tasks (one per provider with
      health-check.enable) in `main.rs`.
- [ ] Add `selector_falls_back_when_selection_removed` guard in
      `meow-proxy/src/group/selector.rs`. Fallback is deterministic:
      first proxy in provider's current Vec iteration order (YAML order).
      `GET /proxies/:name` must report actual post-fallback proxy name.
      Re-selection consults live provider list, not a cached snapshot.
      Comment references this spec.
- [ ] **URLTest and Fallback: do NOT cache the resolved proxy list.**
      These groups must call `provider.proxies.read()` (or equivalent)
      on each sweep cycle, not store a local `Vec<Arc<dyn ProxyAdapter>>`
      at construction time. Add a comment at the local-cache footgun:
      `// do not store proxy_list as a field — re-read from provider
      // on each sweep; see docs/specs/proxy-providers.md §concern-2`.
- [ ] Add REST API routes in `meow-api/src/routes.rs`:
      - `GET /providers/proxies`
      - `GET /providers/proxies/:name`
      - `PUT /providers/proxies/:name`
      - `GET /providers/proxies/:name/healthcheck`
- [ ] Add `proxy-providers` Cargo feature to `meow-config/Cargo.toml`
      gating `reqwest`. Hard-error path in `load_proxy_providers` when
      feature absent.
- [ ] Add `// TODO: unify with rule-provider refresh in M1.D-5` comment
      in the refresh loop.
- [ ] Update `docs/roadmap.md` M1.H-1 and M1.G-6 rows with merged PR link.
- [ ] Open a follow-up task "M1.G-6: proxy-provider API endpoints" if
      the REST routes are split into a second PR (acceptable if the
      config+runtime work is already large).

## Known limitations

**`Arc<RwLock<...>>` vs `ArcSwap`.** The read-mostly pattern here
(thousands of dials per second against a list that changes every N
hours) would benefit from `arc_swap::ArcSwap<Vec<Arc<dyn ProxyAdapter>>>` —
lock-free reads on the hot path, atomic write on refresh. However,
ArcSwap is one more dependency and the `RwLock` approach is correct
for M1. M2 footprint/perf audit should evaluate ArcSwap as a
drop-in optimization. Lock contention on the dial path is negligible
at realistic proxy counts (<1000 per provider) but becomes visible at
10k+. Not a correctness issue.

## Resolved questions (architect sign-off 2026-04-11)

1. **`ProxyProvider` as trait vs concrete struct → concrete struct.**
   YAGNI. Tests use file-type providers with fixture YAMLs. Refactor
   to trait when a third provider type forces it.

2. **Passive read-through vs broadcast channel → passive, with two
   requirements.** Broadcast adds complexity without benefit that
   URLTest's existing sweep cycle doesn't already provide. Passive
   read-through is the M1 shape. Requirements: (a) Selector fallback
   must be deterministic — first proxy in Vec/YAML order, not arbitrary.
   (b) `GET /proxies/:name` reports the actual post-fallback proxy;
   re-selection consults the live provider list. Both are acceptance
   criteria (#14, #15). M2 refinement if explicit notification is ever
   needed.

3. **reqwest vs ureq → reqwest.** Async context; `spawn_blocking` for
   sync ureq creates the same nested-runtime risk as the dns-doh-dot
   sync constructor. Feature set: `rustls-tls` + `gzip`,
   `default-features = false`. No `json`.

4. **Duplicate proxy name → last-write-wins + named warn.** Config-
   file order is the deterministic iteration order. Warn text must name
   both source providers and the winning entry. Once per collision per
   load; new collisions from refreshes also warn. Added as divergence
   row #7 and acceptance criterion #18.
