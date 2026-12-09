# CI Status Report

Last updated: 2026-09-18 (owner: qa)

## Current CI Pipelines

Fourteen GitHub Actions workflows live under `.github/workflows/`:

| Workflow | Trigger | Purpose |
|----------|---------|---------|
| `test.yml` | `push` / `pull_request` touching code, Cargo files, `scripts/**`, tests, or workflows | Required build, lint, test, feature, MSRV, Windows/macOS, OpenWrt, size, and TProxy gates |
| `audit.yml` | Weekly cron, lockfile/workflow changes, manual dispatch | RustSec advisory audit |
| `coverage.yml` | Scheduled/manual coverage run | Workspace coverage signal |
| `bench-daily.yml` | Scheduled/manual benchmark run | Daily benchmark trend artifact |
| `feature-powerset-daily.yml` | Scheduled feature-matrix run | Deeper cargo-hack feature powersets |
| `toolchain-drift.yml` | Weekly cron, manual dispatch | Floating-stable lint canary for the `rust-toolchain.toml` pin |
| `build.yml` | Manual / CI build dispatch | Cross-target binary builds |
| `cache-warmup.yml` | Scheduled/manual | Pre-warm CI build caches |
| `alpha.yml` | Pushes to `main` / manual dispatch | Rolling `Prerelease-Alpha` binary builds |
| `prepare-release.yml` | Manual dispatch | Prepare release version bump & changelog PR |
| `tag-release.yml` | Manual dispatch | Tag a prepared release commit |
| `release.yml` | `v*` tags and manual dispatch | Static release artifacts via `cargo-zigbuild` |
| `publish.yml` | `v*` tags | crates.io publishing |
| `pages.yml` | Pushes to `main` affecting `docs/` or `website/` | Build VitePress site and deploy GitHub Pages |

## `test.yml`

`test.yml` is the PR gate. It is path-filtered to code, `scripts/**`, test,
Cargo, `rust-toolchain.toml`, and workflow changes; docs-only PRs do not run it
unless workflow files are touched. All 16 jobs (20 matrix runs) start in
parallel without waiting on `lint` (superseded pushes cancel in-flight PR runs
via `concurrency`):

- **Fast checks & lint**: `dashboard` (embedded web UI tests), `luci` (LuCI
  integration tests), `reality-vector-oracle` (REALITY v2 vector verification),
  and `lint` (`fmt` + `clippy` + `rustdoc`).
- **Linux test suites**: `test` (core Ubuntu unit + default integration +
  external peer interop), `test-protocols` (TrustTunnel, WireGuard outbound &
  inbound, DoQ/DoH3, VLESS Vision hermetic), `test-docker` (Hysteria2 / Snell /
  Xray & VLESS reverse-interop Docker suites), and `test-alloc` (ADR-0008
  release allocation-count gates).
- **Feature matrix & cross-platform / packaging**: `features` (5-leg parallel
  `cargo-hack` powerset matrix + `meow-config` `ss`-only unit tests), `msrv`
  (workspace `rust-version` check), `windows` (Windows clippy + tests +
  privileged Wintun), `macos` (macOS compile check + smoke + TUN + wgstack
  clippy), `tproxy` (Linux Docker nftables e2e), `openwrt` (OpenWrt Docker
  `.ipk` gateway e2e), `openwrt-apk` (OpenWrt `.apk` packaging check), and
  `size` (ADR-0007 stripped binary size caps).

### `lint`

Runs on Ubuntu (on the `rust-toolchain.toml` pin, not floating stable):

- `cargo fmt --all -- --check`
- `cargo clippy --all-targets -- -D warnings`
- `cargo clippy --all-targets --all-features -- -D warnings`
- `cargo clippy --all-targets --no-default-features -- -D warnings`
- `cargo clippy -p meow-common --all-targets -- -D warnings` (without `logbook`)
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`

### `test`, `test-protocols`, `test-docker`, `test-alloc`

Run in parallel on Ubuntu with `CARGO_PROFILE_DEV_DEBUG=0` (release builds
unaffected) and dedicated `rust-cache` keys:

- `test` (`ubuntu-24.04`): installs/caches version-pinned `ssserver`,
  `simple-obfs`, `sing-box`, `gost`, `v2ray-plugin`, and Go interop harnesses
  (`restls`, `jls`, `kcptun`); missing integration binaries fail rather than
  skip. Runs workspace unit + default integration suites, Shadowsocks/obfs,
  `api_test` without `listener-tun`, `logbook`/`traffic_ledger` stubs, UDP
  routing regression, AnyTLS, and transport feature-gated suites.
- `test-protocols`: TrustTunnel (H2 + H3), WireGuard outbound & inbound
  (including ring-free / minimal `cargo tree` gates), DoQ/DoH3, and VLESS
  Vision hermetic suites.
- `test-docker`: Hysteria2, Snell v3–v6, Xray VMess/VLESS, and VLESS Vision
  reverse-interop Docker suites (`MEOW_REQUIRE_DOCKER=1`).
- `test-alloc`: ADR-0008 release `alloc_count_test` gate.

### `features`

Runs as a 5-leg parallel matrix on Ubuntu (`meow-proxy 1/3`, `meow-proxy 2/3`,
`meow-proxy 3/3`, `meow-listener`, and `transport, dns, config ss-only`):

- Installs `cargo-hack` (and `cargo-nextest` for the `ss`-only config leg).
- Runs feature-powerset checks (`--feature-powerset --depth 2 --no-dev-deps`)
  for `meow-transport`, `meow-proxy` (sharded 3 ways via `--partition`),
  `meow-listener`, and `meow-dns`: the empty set, every single feature, and
  every pair — capped at depth 2 so the leg count stays ~n^2 instead of ~2^n
  per PR.
- Excludes `boring-tls` from the `meow-transport` powerset because it is a
  no-op alias of `tls` — the duplicate leg is skipped; the broader transport
  matrix still covers the normal feature combinations.
- Deeper combinations run nightly in
  `.github/workflows/feature-powerset-daily.yml` instead of on every PR: up to
  4-feature combos for `meow-proxy` and `meow-transport`, and fully
  exhaustive powersets for `meow-listener` and `meow-dns` — depths chosen so
  each crate fits a hosted runner's 360-minute job cap with margin.

### `msrv`

Runs on Ubuntu:

- Reads the workspace `rust-version` from `Cargo.toml`.
- Installs that exact toolchain, then sets a directory `rustup override` —
  the checkout's `rust-toolchain.toml` pin would otherwise outrank
  `rustup default` and the check would silently run on the pin.
- Runs `cargo check --workspace --all-targets`.

### `macos`

Runs on `macos-latest`:

- `cargo check --tests` (compile-checks all workspace test targets on Darwin)
- Curated cross-platform unit & integration smoke tests via `cargo nextest`
- `meow-listener` TUN unit tests (`listener-tun`) and `meow-wgstack` clippy
  (`no-macos-sendmsg-x`)

### `tproxy`

Runs on Ubuntu:

- `bash tests/test_tproxy_docker.sh`
- Builds a Docker test image and exercises the transparent-proxy listener
  end-to-end with nftables.

## What Is Tested Today

| Area | Location | In CI? |
|------|----------|--------|
| Formatting | `cargo fmt --all -- --check` | Yes |
| Clippy default/all/no-default features | `cargo clippy --all-targets ...` | Yes |
| Rustdoc links/warnings | `cargo doc --workspace --no-deps` with `-D warnings` | Yes |
| Workspace unit tests | `cargo test --lib` | Yes (Ubuntu + macOS) |
| Rule matching | `crates/meow-rules/tests/rules_test.rs` | Yes (Ubuntu + macOS) |
| REST API | `crates/meow-api/tests/api_test.rs` | Yes (Ubuntu + macOS) |
| Config parsing/persistence | `crates/meow-config/tests/` | Yes |
| DNS cache/upstream parser | `crates/meow-dns` tests | Yes |
| Shadowsocks + simple-obfs | `crates/meow-proxy/tests/shadowsocks_integration.rs` | Yes (Ubuntu) |
| Trojan protocol | `crates/meow-proxy/tests/trojan_integration.rs` | Yes (Ubuntu + macOS) |
| Hysteria2 Docker integration | `crates/meow-proxy/tests/hysteria2_integration.rs` | Yes (Ubuntu) |
| Snell Docker integration | `crates/meow-proxy/tests/snell_server_docker_integration.rs` | Yes (Ubuntu) |
| v2ray-plugin integration | `crates/meow-proxy/tests/v2ray_plugin_integration.rs` | Yes (Ubuntu, pinned official v2ray-plugin peer) |
| VLESS parser/integration | `crates/meow-config/tests/vless_config_test.rs`, `vless_integration` | Yes |
| Transport layers | `meow-transport` TLS/WS/gRPC/H2/HTTPUpgrade tests | Yes |
| Feature powersets | `cargo hack check` for transport/proxy/listener crates | Yes |
| OpenWrt packaging/gateway | `tests/test_openwrt_docker.sh` | Yes (Ubuntu Docker) |
| LuCI | `tests/test_luci_meow.sh` | Yes |
| Offline validation | `offline_config_test` | Yes (Ubuntu nextest) |
| TProxy e2e | `tests/test_tproxy_docker.sh` | Yes (Ubuntu Docker) |
| MSRV | Workspace `rust-version` | Yes |
| Dependency advisories | `audit.yml` | Yes |
| Coverage | `coverage.yml` | Scheduled/manual |
| Benchmarks | `bench-daily.yml` | Scheduled/manual |
| Release artifacts | `release.yml` | Tags/manual |

## Known Gaps

- The OpenWrt Docker job exercises x86_64-musl on the host kernel. It does
  not provide aarch64-musl functional coverage or validate OpenWrt kernel
  module packaging; gateway startup probes kernel support and reports the
  required packages.

- Docs-only PRs do not trigger `test.yml`; run local doc sanity checks for
  Markdown and links before publishing docs-only changes.
- `pages.yml` deploys the whole `docs/` tree. Keep internal planning notes
  clearly labeled as archived or planning-only when they remain in `docs/`.
