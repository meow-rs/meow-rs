# `dialer-proxy` Chain-Probe URL Decoupling & Self-Target Fallback (Issues #1204, #1210)

Status: Implemented  
Scope: `meow-common`, `meow-proxy`, `meow-tunnel`, `meow-config`, `meow-api`, `website/`

## 1. Problem Statement

Two-hop `[member, owner]` active chain probes appear across three health-check and diagnostic surfaces:

1. **Periodic front-group chain probe (`probe_chain_targets` -> `probe_chain_target`)**: in `crates/meow-tunnel/src/health_check.rs`, when an automatic group (`url-test`, `fallback`, `load-balance`) acts as a `dialer-proxy` front (`group.chain_health().is_some()`), dials `[member, owner] -> chain_probe_url` for each tracked `(ChainTarget, owner)` to block broken or port-audited transit hops (`ChainVerdict::Probe`) and revive a downed `owner` (`revive_owner`).
2. **Diagnostic chain check (`GET /proxies/{name}/chain-health` -> `diagnose_chain`)**: in `crates/meow-api/src/routes/delay.rs` and `crates/meow-proxy/src/health.rs`, probes `[member, owner]` (`chain`) alongside `member` (`alone`) across every member of `dialer` without mutating live health state.
3. **Sweeping a chained outbound member (`sweep_members` -> `sweep_member`)**: in `crates/meow-proxy/src/health.rs`, probes each member of an automatic group; when a chained outbound fails its initial probe (`watch_member_dial`), runs a bounded `ChainRound` check across alternative members of its `dialer-proxy` front group before marking the outbound dead.

When an operator points a group's `url` (or `GET /proxies/{name}/chain-health?url=...`) at an HTTP(S) responder hosted on the landing server itself (e.g. `http://203.0.113.10:18999/` or `https://landing.example:8443/`) so single-hop probes measure real `client -> transit -> landing` RTT rather than RTT to a nearby anycast CDN edge, reusing that raw `url` on a two-hop `[member, owner]` probe asks the landing server (`owner`) to `DIRECT`-dial its own NIC address or hostname.

On any hardened landing server — including `meow-rs` with `disallow-inbound-private: true` (`LocalTargetGuard` host-interface self-IP check) or explicit self-IP firewall rules — inbound clients are forbidden from dialing the server's own address:

- In `probe_chain_targets`, every `[member, owner]` probe fails (`0 reached`), preventing transit-hop blocking and `revive_owner` recovery while spamming `WARN` logs on both client and server.
- In `diagnose_chain` (`GET /proxies/{name}/chain-health`), `alone` succeeds against `url` while `chain` self-dials `owner` and fails on every member, causing `diagnose_chain` to classify every healthy transit hop as `"verdict": "inconclusive"`.
- In `sweep_member`, running Step 1 (`watch_member_dial`) against a self-targeted `url` causes `owner` to close or reject the stream before sending a reply byte (recording a false passive strike in `watch_front_hop`), and running Step 2 (`ChainRound`) against a raw self-targeted `url` marks the healthy chained outbound dead (`delay = 0`).

## 2. Configuration, Trait & API Data Model

### 2.1 Shared Default Constant & `HealthCheckSpec`

`meow_common::health_check` exports:

- `pub const DEFAULT_HEALTH_CHECK_URL: &str = "https://www.gstatic.com/generate_204";`
- `HealthCheckSpec`:
  ```rust
  pub struct HealthCheckSpec {
      pub group_name: String,
      pub url: String,
      pub chain_url: Option<String>,
      pub interval_secs: u64,
      pub lazy: bool,
  }
  ```

Because `HealthCheckSpec` derives `PartialEq` and `Eq`, `HealthCheckSupervisor::reconcile` automatically respawns the group's probe task on config hot-reload (`PUT /configs`, subscription refresh) whenever `chain_url` is added, modified, or cleared.

### 2.2 `proxy-groups[].chain-url` & `Proxy::chain_url`

`RawProxyGroup` (`crates/meow-config/src/raw.rs`) defines:

- `chain-url` (`Option<String>`, `#[serde(skip_serializing_if = "Option::is_none")]`): optional HTTP(S) probe URL used for two-hop `[member, owner]` `dialer-proxy` chain probes (`probe_chain_targets`, `sweep_members` over chained outbounds, and `GET /proxies/{name}/chain-health` when `dialer` names the group and no query `chain-url` overrides it).
- Validation & compatibility:
  - On `url-test`, `fallback`, and `load-balance`: when `chain-url` is present (`Some(u)`), both `parse_proxy_group_inner` and `declared_group_would_land` validate `meow_proxy::health::is_valid_probe_url(u)` and reject the group with a clear diagnostic if `u` is not a valid `http://` or `https://` probe URL.
  - On `select` and `relay`: `warn_inert_health_fields` emits a single `WARN` diagnostic and ignores `chain-url`, and `extract_health_check_specs` emits no spec.
- Runtime inspection (`Proxy::chain_url` & `ProxyAdapter::dialer_front`):
  - `meow_common::Proxy` exposes `fn chain_url(&self) -> Option<&str> { None }`.
  - `UrlTestGroup`, `FallbackGroup`, and `LoadBalanceGroup` store their configured `chain_url: Option<String>` (wired via `.with_chain_url(config.chain_url.clone())` in `meow-config`) and return `self.chain_url.as_deref()`.
  - `meow_common::ProxyAdapter` exposes `fn dialer_front(&self) -> Option<Arc<dyn Proxy>> { None }` (backed by `TcpDialer::front_proxy` on `ProxyDialer` and `NamedProxyDialer`, and implemented on `WrappedProxy` and `DialerProxyAdapter`) so health sweeps can inspect a chained outbound's front group (`front.chain_url()`) even before the outbound's very first dial registers it in `ChainHealth`.
  - Transparent `Proxy` wrappers (`meow_config::proxy_parser::ChainedProxy`, `DialerProxyAdapter`) forward `chain_url()` and `dialer_front()`.

### 2.3 `GET /proxies/{name}/chain-health` Query Contract

`GET /proxies/{name}/chain-health` (`crates/meow-api/src/routes/delay.rs`) extends `ChainHealthParams`:

- Query parameters: `dialer` (required), `url` (required), `timeout` (required), `expected` (optional), and `chain-url` / `chain_url` (optional).
- Validation: when `chain-url` (or `chain_url`) is present in the query string, leading/trailing whitespace is trimmed; an empty string or any URL rejected by `meow_proxy::health::is_valid_probe_url` returns `400 {"message": "Body invalid"}` without running any probes.
- Effective `chain_url` precedence:
  1. Explicit `chain-url` / `chain_url` query parameter.
  2. `front.chain_url()` when `dialer` resolves to an automatic group with `chain-url` configured.
  3. `None` (automatic self-target detection against `owner.addr()`).
- Probe split in `diagnose_chain(owner, members, url, chain_url, expected, timeout)`:
  - Resolves `(chain_probe_url, chain_expected, _) = resolve_chain_probe_url(url, chain_url, expected, &target)` where `target = ChainTarget::from_server_addr(owner.addr())`.
  - `alone` probes `(member, url, expected)` so `member-delay` still measures single-hop reachability/RTT to the caller's `url` (including a landing-hosted responder).
  - `chain` probes `([member, owner], chain_probe_url, chain_expected)` so two-hop chain checks avoid landing self-dial rejection and status-code mismatches.

## 3. Chain-Probe URL & `expected-status` Resolution Contract

Across `probe_chain_targets`, `diagnose_chain`, and `sweep_member`, `meow_proxy::health::resolve_chain_probe_url(spec_url, chain_url, expected_status, &target)` determines `(effective_url, effective_expected_status, fell_back)` with zero heap allocations and zero local DNS lookups:

| `chain_url` | `probe_url_targets_chain_target(spec_url, &target)` | `effective_url` | `effective_expected_status` | `fell_back` |
| --- | --- | --- | --- | --- |
| `Some(u)` where `u == spec_url` | (ignored — explicit override wins) | `u` | `expected_status` | `false` |
| `Some(u)` where `u != spec_url` | (ignored — explicit override wins) | `u` | `None` (`200..=299`) | `false` |
| `None` | `true` (self-target collision) | `DEFAULT_HEALTH_CHECK_URL` | `None` (`200..=299`) | `true` |
| `None` | `false` | `spec_url` | `expected_status` | `false` |

### 3.1 Why `effective_expected_status` Resets to `None` on Substituted URLs

A group's or query's `expected-status` / `expected` describes `spec_url` (for instance `expected-status: 200` on a lightweight landing HTTP responder or `expected-status: 404` on a landing cover site). When the chain probe substitutes `DEFAULT_HEALTH_CHECK_URL` (`generate_204`, which returns `204`) or a distinct `chain-url`, carrying over `200` or `404` would reject `204` and fail every chain probe. Resetting `effective_expected_status` to `None` (`200..=299`) accepts any 2xx health-check response (`200`, `204`, etc.) while preserving `expected_status` whenever the chain probe uses `spec_url` verbatim.

### 3.2 `probe_url_targets_chain_target` Matching Semantics & Zero-DNS-Leak Invariant

`probe_url_targets_chain_target(url, target)` parses `url` via `ParsedUrl::parse` and compares `parsed.host` against `target: &ChainTarget` independent of port, scheme, or path:

1. **IP literal vs. IP literal** (`(Some(url_ip), ChainTarget::Addr(addr))` via `meow_common::metadata_ip_literal`):
   - Compares `url_ip.to_canonical() == addr.ip().to_canonical()`.
   - Matches identical IPv4 literals across distinct ports (`203.0.113.10:18999` vs `203.0.113.10:23302`), compressed vs. expanded bracketed IPv6 literals (`[2001:db8::10]:18999` vs `[2001:db8:0:0::10]:23302`), and IPv4-mapped IPv6 representations (`[::ffff:203.0.113.10]` vs `203.0.113.10`).
2. **Hostname vs. Hostname** (`(None, ChainTarget::Host { host, .. })`):
   - Strips trailing FQDN dots (`.trim_end_matches('.')`) on both sides and compares non-empty names with `eq_ignore_ascii_case`.
   - Matches `http://landing.example:18999/` and `https://LANDING.EXAMPLE.:8443/health` against `landing.example:23302`.
3. **Cross-representation (`IP` vs. `Host` or distinct hostnames)**:
   - Returns `false` **without** performing any local DNS lookup. Resolving proxy server or probe hostnames locally on the client would leak proxy destinations to local DNS, risk poisoned answers, or allocate FakeIP addresses in `fake-ip` mode. Operators pairing an IP-literal `server` with a TLS-cert domain `url` (or vice versa) configure `chain-url` explicitly on the group or query.

### 3.3 `ParsedUrl::parse` Tightening

`ParsedUrl::parse` rejects empty host authorities (`http://:8080/`, `http://[]/`), trailing non-port characters after a bracketed IPv6 literal (`http://[::1]extra/`), non-IPv6 strings inside `[...]` (`http://[not-an-ip]/`, `http://[127.0.0.1]/`), unbracketed IPv6 authorities, `user@host` userinfo authorities, and invalid hostnames via `meow_common::is_valid_host` (while splitting `?query` and stripping `#fragment` cleanly), ensuring `is_valid_probe_url` and `url_test` enforce RFC 3986 host syntax consistently.

### 3.4 `sweep_members` / `sweep_member` Pre-Step-1 Resolution & `tried` Fairness Invariant

`sweep_members(members, fronts, url, chain_url, expected, timeout, concurrency, hold)` (`run_health_check_loop` passes `spec.chain_url.as_deref()`) sweeps both single-hop members and chained outbounds:

1. **Single-hop unchained members stay untouched**:
   - Before Step 1 (`watch_member_dial`), `sweep_member` checks `known_front = chain_of(fronts, &name)`.
   - A member `proxy` is treated as a chained outbound if `known_front.is_some()` or (`proxy.has_configured_dialer()` and `ChainTarget::from_server_addr(proxy.addr()).is_some()`).
   - Every unchained single-hop member (`known_front.is_none()` and `!proxy.has_configured_dialer()`) probes `(url, expected)` verbatim, preserving `client -> transit -> landing` RTT measurement on transit groups whose `url` points at the landing server.
2. **Pre-Step-1 resolution for chained outbounds**:
   - For a chained outbound with server `target`, `effective_chain_url = chain_url.or_else(|| known_front.and_then(|(front, _)| front.chain_url())).or_else(|| resolved_front.as_deref().and_then(Proxy::chain_url))` (where `resolved_front = proxy.dialer_front().and_then(active_chain_front)` walks any intermediate `SelectorGroup` choices to reach the underlying automatic front group), and Step 1 runs `url_test_with(proxy.as_ref(), step1_url, step1_expected, timeout, unified)` using `(step1_url, step1_expected, _) = resolve_chain_probe_url(url, effective_chain_url, expected, &target)`.
   - Resolving before Step 1 ensures a healthy chained outbound succeeds on the first dial without triggering a self-dial rejection on the landing server or recording a false `CLOSED_BEFORE_REPLY` passive strike on the chosen front member.
3. **Step 2 (`ChainRound`) fallback & `tried` fairness**:
   - If Step 1 fails and `chain_of(fronts, &name)` yields `(front, target)` (including on the very first sweep where Step 1's dial through `front` just registered `name` in `front.chain_health()`), Step 2 resolves `(round_url, round_expected, _) = resolve_chain_probe_url(url, chain_url.or_else(|| front.chain_url()), expected, &target)`.
   - `ChainRound.tried` counts `front_pick` as already failed **if and only if** `(step1_url, step1_expected) == (round_url, round_expected)`. In the edge case where `known_front` was `None` prior to Step 1's first-ever dial and `front.chain_url()` was discovered only after Step 1 registered the owner (changing `(round_url, round_expected)` relative to Step 1 on a cross-representation URL), `tried` is `None` so `ChainRound` re-tests `front_pick` fairly against `(round_url, round_expected)` instead of falsely blocking `front_pick`.

## 4. Verification Matrix

1. **Unit tests (`meow-proxy::health`)**:
   - `ParsedUrl::parse` & `is_valid_probe_url` acceptance and rejection cases.
   - `probe_url_targets_chain_target` & `resolve_chain_probe_url` across IPv4, IPv6 canonical forms, IPv4-mapped IPv6, case-insensitive/trailing-dot hostnames, non-matching hosts, cross-representation zero-DNS behavior, `expected-status` reset vs. retention, and explicit `chain-url` precedence.
   - `diagnose_chain`: self-targeted `url` with `expected-status` mismatch (`200`) decouples `chain` probe (via auto-fallback or explicit `chain_url`) while `alone` still probes `url` with `expected`, yielding `Reached` for healthy transit hops and `Failed` for audited hops rather than `Inconclusive`.
   - `sweep_members`: sweeping a chained outbound whose `url` targets the outbound's own server (and/or whose front or outer group configures `chain_url`) resolves before Step 1 without self-dialing, false passive strikes, or false `ChainVerdict::Probe` blocks, while unchained single-hop members keep probing `(url, expected)` verbatim; also verifies `tried` re-test fairness when `front.chain_url()` is first discovered after Step 1 registers the owner.
2. **End-to-end health-check loop tests (`meow-tunnel::health_check`)**:
   - Transit `url-test` group with landing-targeted `url`: single-hop `sweep_members` probes `203.0.113.10:18999`, while `probe_chain_targets` decouples via fallback or `chain-url`, blocks audited hops, and revives a downed `owner`.
   - Outer automatic group sweeping a chained landing outbound with a landing-targeted `url` and `chain-url`: keeps the chained outbound alive with zero self-dials.
   - `HealthCheckSupervisor::reconcile` task respawn on `chain_url` mutation.
3. **Config & parser tests (`meow-config`)**:
   - `RawProxyGroup` YAML round-trip for `chain-url`, `Proxy::chain_url()` exposure on `UrlTestGroup` / `FallbackGroup` / `LoadBalanceGroup` and `ChainedProxy` delegation, `extract_health_check_specs` propagation, fail-closed rejection of malformed `chain-url`, and `warn_inert_health_fields` warning coverage on `select` and `relay`.
4. **REST API integration tests (`meow-api`)**:
   - `GET /proxies/{name}/chain-health` with `url` targeting `name`'s own server: decouples two-hop `chain` probe via `chain-url` query parameter, `front.chain_url()` group inheritance, and automatic self-target fallback, returning `"reached"` / `"failed"` instead of `"inconclusive"`.
   - `400 Body invalid` rejection on empty or malformed `chain-url` / `chain_url` query parameter.
