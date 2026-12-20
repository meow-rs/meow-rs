# `dialer-proxy` Chain-Probe URL Decoupling & Self-Target Fallback (Issue #1204)

Status: Implemented  
Scope: `meow-common`, `meow-proxy`, `meow-tunnel`, `meow-config`, `website/`

## 1. Problem Statement

Automatic proxy groups (`url-test`, `fallback`, `load-balance`) run two distinct active probe passes per health-check tick in `crates/meow-tunnel/src/health_check.rs`:

1. **Single-hop member sweep (`sweep_members`)**: dials `[member] -> spec.url` (checking `expected-status`) to measure each member's liveness and latency (`delay`) and rank members.
2. **Two-hop chain probe (`probe_chain_targets`)**: when the group acts as a `dialer-proxy` front (`group.chain_health().is_some()`), dials `[member, owner] -> chain_probe_url` for each tracked `(ChainTarget, owner)` to verify that transit hop `member` can carry `owner`'s protocol to `target`, blocking broken or port-audited transit hops (`ChainVerdict::Probe`) and reviving a downed `owner` (`revive_owner`).

When an operator sets a transit group's `url` to an HTTP(S) probe endpoint hosted on the landing server itself (e.g. `http://203.0.113.10:18999/` or `https://landing.example:8443/`) so `sweep_members` ranks mixed-region transit nodes by real `client -> transit -> landing` RTT rather than RTT to a nearby anycast CDN edge, reusing `spec.url` inside `probe_chain_targets` asks `[member, owner]` (terminating on the landing server) to `DIRECT`-dial the landing server's own IP or hostname.

On any hardened landing server — including `meow-rs` with `disallow-inbound-private: true` (`LocalTargetGuard` `is_self_ip()`, PR #1201) or explicit self-IP `REJECT` / firewall rules — inbound clients are forbidden from dialing the server's own NIC address. Consequently:

- Every chain probe fails (`0 reached`), so `ChainRound::run` records no verdicts: broken transit hops are never blocked and a downed `owner` is never revived via `revive_owner`.
- Both the client (`URL test transport error`) and the landing server (`disallow-private policy`) emit `WARN` logs for every probed transit member on every interval.

## 2. Configuration & Data Model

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

### 2.2 `proxy-groups[].chain-url`

`RawProxyGroup` (`crates/meow-config/src/raw.rs`) adds:

- `chain-url` (`Option<String>`, `#[serde(skip_serializing_if = "Option::is_none")]`): optional HTTP(S) probe URL used exclusively for active `[member, owner]` `dialer-proxy` chain probes (`probe_chain_targets`) when this group acts as a `dialer-proxy` front.
- Validation & compatibility:
  - On `url-test`, `fallback`, and `load-balance`: when `chain-url` is present (`Some(u)`), both `parse_proxy_group_inner` and `declared_group_would_land` validate `meow_proxy::health::is_valid_probe_url(u)` and reject the group with a clear diagnostic (failing the config load under `strict: true` or when referenced by `dialer-proxy`, and omitting the group with a warning under lenient loads) if `u` is not a valid `http://` or `https://` probe URL.
  - On `select` and `relay`: `warn_inert_health_fields` emits a single `WARN` diagnostic and ignores `chain-url` (matching `url`, `interval`, `lazy`, `tolerance`, and `expected-status`), and `extract_health_check_specs` emits no spec.

## 3. Chain-Probe URL & `expected-status` Resolution Contract

For each `(target, owner)` in `probe_chain_targets`, `meow_proxy::health::resolve_chain_probe_url(spec_url, chain_url, expected_status, &target)` determines `(effective_url, effective_expected_status, fell_back)` with zero heap allocations and zero local DNS lookups:

| `spec.chain_url` | `probe_url_targets_chain_target(&spec.url, &target)` | `effective_url` | `effective_expected_status` | `fell_back` |
| --- | --- | --- | --- | --- |
| `Some(u)` where `u == spec.url` | (ignored — explicit override wins) | `u` | `expected_status` | `false` |
| `Some(u)` where `u != spec.url` | (ignored — explicit override wins) | `u` | `None` (`200..=299`) | `false` |
| `None` | `true` (self-target collision) | `DEFAULT_HEALTH_CHECK_URL` | `None` (`200..=299`) | `true` |
| `None` | `false` | `&spec.url` | `expected_status` | `false` |

### 3.1 Why `effective_expected_status` Resets to `None` on Substituted URLs

A group's `expected-status` describes `spec.url` (for instance `expected-status: 200` on a lightweight landing HTTP responder or `expected-status: 404` on a landing cover site). When the chain probe substitutes `DEFAULT_HEALTH_CHECK_URL` (`generate_204`, which returns `204`) or a distinct `chain-url`, carrying over `expected-status: 200` or `404` would reject `204` and keep failing every chain probe. Resetting `effective_expected_status` to `None` (`200..=299`) accepts any 2xx health-check response (`200`, `204`, etc.) while preserving `expected_status` whenever the chain probe uses `spec.url` verbatim.

### 3.2 `probe_url_targets_chain_target` Matching Semantics & Zero-DNS-Leak Invariant

`probe_url_targets_chain_target(url, target)` parses `url` via the shared `ParsedUrl::parse` (the exact parser `url_test` uses to build `Metadata`) and compares `parsed.host` against `target: &ChainTarget` independent of port, scheme, or path:

1. **IP literal vs. IP literal** (`(Some(url_ip), ChainTarget::Addr(addr))` via `meow_common::metadata_ip_literal`):
   - Compares `url_ip.to_canonical() == addr.ip().to_canonical()`.
   - Matches identical IPv4 literals across distinct ports (`203.0.113.10:18999` vs `203.0.113.10:23302`), compressed vs. expanded bracketed IPv6 literals (`[2001:db8::10]:18999` vs `2001:db8:0:0::10:23302`), and IPv4-mapped IPv6 representations (`[::ffff:203.0.113.10]` vs `203.0.113.10`).
2. **Hostname vs. Hostname** (`(None, ChainTarget::Host { host, .. })`):
   - Strips trailing FQDN dots (`.trim_end_matches('.')`) on both sides and compares non-empty names with `eq_ignore_ascii_case`.
   - Matches `http://landing.example:18999/` and `https://LANDING.EXAMPLE.:8443/health` against `landing.example:23302`.
3. **Cross-representation (`IP` vs. `Host` or distinct hostnames)**:
   - Returns `false` **without** performing any local DNS lookup. Resolving proxy server or probe hostnames locally on the client would leak proxy destinations to local DNS, risk poisoned answers, or allocate FakeIP addresses in `fake-ip` mode. Operators pairing an IP-literal `server` with a TLS-cert domain `url` (or vice versa) configure `chain-url` explicitly on the transit group.

### 3.3 `ParsedUrl::parse` Tightening

`ParsedUrl::parse` rejects empty host authorities (`http://:8080/`, `http://[]/`), trailing non-port characters after a bracketed IPv6 literal (`http://[::1]extra/`), non-IPv6 strings inside `[...]` (`http://[not-an-ip]/`, `http://[127.0.0.1]/`), unbracketed IPv6 authorities, `user@host` userinfo authorities, and invalid hostnames via `meow_common::is_valid_host` (while splitting `?query` and stripping `#fragment` cleanly), ensuring `is_valid_probe_url` and `url_test` enforce RFC 3986 host syntax consistently.

## 4. Verification Matrix

1. **Unit tests (`meow-proxy::health`)**:
   - `ParsedUrl::parse` & `is_valid_probe_url` acceptance and rejection cases (empty host, malformed bracketed IPv6, valid IPv4/IPv6/domain URLs).
   - `probe_url_targets_chain_target` & `resolve_chain_probe_url` across IPv4, IPv6 canonical forms, IPv4-mapped IPv6, case-insensitive/trailing-dot hostnames, non-matching hosts, cross-representation zero-DNS behavior, `expected-status` reset vs. retention, and explicit `chain-url` precedence.
2. **End-to-end health-check loop tests (`meow-tunnel::health_check`)**:
   - Transit `url-test` group with `url` pointing at the landing server (`http://203.0.113.10:18999/`, `expected-status: 200`), where the chained landing outbound rejects self-dials to `203.0.113.10`:
     - Single-hop `sweep_members` still probes each transit member against `203.0.113.10:18999` with `expected-status: 200`.
     - Two-hop `probe_chain_targets` automatically falls back away from `203.0.113.10` (or uses explicit `chain-url`), blocks a broken/audited transit hop in `ChainHealth`, and revives a downed `owner` via `revive_owner`.
   - `HealthCheckSupervisor::reconcile` task respawn on `chain_url` mutation.
3. **Config & parser tests (`meow-config`)**:
   - `RawProxyGroup` YAML round-trip for `chain-url`, `extract_health_check_specs` propagation, fail-closed rejection of malformed `chain-url` across both `parse_proxy_group` and `declared_group_would_land`, and `warn_inert_health_fields` warning coverage on `select` and `relay`.
