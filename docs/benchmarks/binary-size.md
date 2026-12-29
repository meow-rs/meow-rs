# Binary size benchmarks

ADR: [ADR-0007](../adr/0007-m2-footprint-budget.md)

## Measurement methodology

```bash
# Build stripped minimal binary for a musl target
cargo zigbuild --release --locked \
  --no-default-features --features minimal \
  --target aarch64-unknown-linux-musl \
  --bin meow
# Binary already stripped by profile (strip = true); on CI use llvm-strip for ELF.
wc -c < target/aarch64-unknown-linux-musl/release/meow
```

Release profile: `lto = fat, strip = true, codegen-units = 1, panic = abort, opt-level = "z"`
(panic=abort added in M2.E per ADR-0007 §3; opt-level=z + mimalloc added in M2.E final pass.)

Feature set measured:
- **default**: `cargo build --release` (`full` bundle: ss, trojan, vless, dns-server, all listeners)
- **minimal**: `--no-default-features --features minimal`
  (`ss + ss-obfs + trojan + dns-server + listener-mixed`)

## Size budgets (ADR-0007 §2)

| Target | Feature set | Budget | Gate |
|--------|------------|--------|------|
| `aarch64-unknown-linux-musl` | minimal | ≤ 8.5 MiB (8,912,896 B) | **hard** (CI fails) |
| `mipsel-unknown-linux-musl` | minimal | ≤ 7 MiB (7,340,032 B) | **soft** (CI warns) |
| `x86_64-unknown-linux-musl` | minimal | — | informational |

## Measurements

### Final (M2.E complete: mimalloc + opt-level=z + panic=abort)

Measured 2026-04-18 on macOS/Apple Silicon cross-compiling with cargo-zigbuild + zig 0.15.2.
**Note:** macOS `strip` cannot process ELF binaries; sizes reflect the `strip = true`
profile setting applied during cross-compilation. Linux CI with zig 0.13.0 may differ
slightly (typically ±2%).

| Target | Feature set | Stripped size | Budget | Status |
|--------|------------|---------------|--------|--------|
| `aarch64-unknown-linux-musl` | default (full) | 6,371,432 B (~6.07 MiB) | ≤ 20 MiB | ✓ |
| `aarch64-unknown-linux-musl` | minimal | 6,272,040 B (~5.98 MiB) | ≤ 8 MiB | **✓ under budget** |
| `x86_64-unknown-linux-musl` | default (full) | 7,788,120 B (~7.43 MiB) | ≤ 20 MiB | ✓ |
| `x86_64-unknown-linux-musl` | minimal | 7,659,928 B (~7.31 MiB) | — | informational |
| `mipsel-unknown-linux-musl` | default (full) | not measured (no macOS rustup target) | ≤ 20 MiB | — |
| `mipsel-unknown-linux-musl` | minimal | not measured | ≤ 7 MiB | — |

### Minimal vs default delta

| Target | Default | Minimal | Saved | Notes |
|--------|---------|---------|-------|-------|
| `aarch64` | 6.07 MiB | 5.98 MiB | ~100 KB | vless + relay + h2/grpc/httpupgrade excluded |

### Historical progression (aarch64 minimal)

| Profile state | Size | vs 8 MiB budget |
|--------------|------|-----------------|
| panic=abort only | 9,987,832 B (~9.5 MiB) | –1.1 MiB over |
| + opt-level="z" + mimalloc | 6,272,040 B (~5.98 MiB) | **+2.0 MiB headroom** |

The ~3.5 MiB saving came primarily from opt-level="z" (code size optimisation) and
mimalloc replacing the musl system allocator (eliminates heavy glibc-emulation code).

## Analysis

The aarch64 minimal binary is now ~5.98 MiB — **2 MiB under the 8 MiB hard budget** (ADR-0007 §2).
All three levers (panic=abort, opt-level=z, mimalloc) are applied and shipped as part of M2.E.

### Perf impact of opt-level=z (engineer-a validation, 2026-04-18)

ADR-0006 thresholds are relative to Go — engineer-a ran opt-3 vs opt-z comparisons:

| Benchmark | opt-level=3 | opt-level=z | delta | ADR-0006 |
|-----------|-------------|-------------|-------|----------|
| W1 4 KB throughput | 0.84 Gbps | 0.70 Gbps | −17% | needs Go comparison |
| W1 64 MB throughput | 6.64 Gbps | 6.30 Gbps | −5% | acceptable |
| W2 p99 latency | 471 µs | 489 µs | +4% | passes (well within ≤1.05× Go) |
| W5 rule-match n=10k | ~45 µs | ~44 µs | same | passes (>>20M evals/s) |
| W5 rule-match n=500 | 1.36 µs | 3.92 µs | 2.9× | absolute <4 µs, passes |

**Verdict**: W2 and W5 pass ADR-0006 cleanly. W1 4 KB small-packet path shows −17% vs opt-3;
ADR-0006 threshold for W1 is ≥1.10× Go throughput — cannot confirm pass/fail without a Go
reference run. The regression is in CPU-bound per-packet overhead; bulk transfer (64 MB) is
only −5%. `opt-level = "s"` is an available middle ground if the small-packet regression
becomes a reported issue in production.

**Fallback**: if W1 4 KB vs Go fails ADR-0006, change `opt-level = "z"` → `"s"` in the
release profile — expected to recover inlining budget while retaining most of the size win.

## Post-mux (#412 stack, issue #426)

Measured 2026-08-19 at commit `3b57478` (main tip after PRs #414–#418, the
`sing-mux` client-side multiplexer for SS/VMess/VLESS/Trojan plus Xray
Mux.Cool). Cross-compiled on macOS/Apple Silicon with cargo-zigbuild + zig
0.13.0, same release profile as above (`lto=fat, strip=true,
codegen-units=1, panic=abort, opt-level="z"`, mimalloc allocator). `mux` is
in the `full` bundle (`meow-app/Cargo.toml`), so it is part of every
`default` build; it is excluded from `minimal` by design (ADR-0007 §1) and
that profile is unaffected.

**mipsel-unknown-linux-musl still not measured, different reason now**:
#421 (`mux` used `std::sync::atomic::AtomicU64` directly instead of
`meow_common::atomic::AtomicU`) was fixed by #447, so the compile-time
blocker is gone — `crates/meow-proxy/src/mux/` now uses
`meow_common::atomic::AtomicU` exclusively (verified: no raw `AtomicU64`
remains under `mux/`). But the target still cannot be measured with this
repo's established method (`cargo zigbuild --release --target
mipsel-unknown-linux-musl`, same as the other targets in this doc):
`mipsel-unknown-linux-musl` is a **Tier 3** target
([rustc platform support](https://doc.rust-lang.org/rustc/platform-support.html)) —
rustup ships no prebuilt `std` for it on any host:

```
$ rustup target add mipsel-unknown-linux-musl
error: toolchain 'stable-aarch64-apple-darwin' has no prebuilt artifacts
available for target 'mipsel-unknown-linux-musl'
note: this may happen to a low-tier target as per
https://doc.rust-lang.org/nightly/rustc/platform-support.html
note: you can find instructions on that page to build the target support
from source
```

The only way to produce a `std`-linked binary for this target at all is
`-Zbuild-std` on nightly (confirmed locally: `cargo +nightly zigbuild
-Zbuild-std=std,panic_abort --release --target mipsel-unknown-linux-musl`
does start compiling `core`/`alloc`/`std` from source). That is a
materially different build — different toolchain (nightly vs. the
workspace's pinned stable), different compiler flags, and a locally-built
`std` rather than the distributed one — so a size measured that way
would not be comparable to the zigbuild+stable numbers for the other
targets in this table, and it is not this repo's established
cross-compile method (see `docs/adr/0007-m2-footprint-budget.md` §"Single-
target CI runners"). Per that ADR, mipsel is explicitly **soft-gated**
for exactly this reason ("no mipsel cross-compile infra ... and no way to
functionally validate a mipsel binary"), and CI's own `release.yml`
release matrix does not build MIPS at all (excluded together with 32-bit
musl and windows-gnu because they can't link `boring-sys`, which is part
of the shipped `default` feature set). So this is not a regression from
#412/mux or from this follow-up — mipsel `default`-profile size has never
been measured end-to-end via the documented method, #421 only removed one
blocker among several. Leaving this row `not measured` (status: toolchain
gap, not a compile failure) rather than reporting a nightly-`build-std`
number that would use a different build recipe than every other row in
this document.

### `default` profile — absolute size vs. cap

| Target | Stripped size (mux on) | Cap (ADR-0007 §2) | Headroom | Status |
|--------|------------------------|--------------------|----------|--------|
| `aarch64-unknown-linux-musl` | 11,196,256 B (~10.68 MiB) | 18 MiB (18,874,368 B) | 7,678,112 B (~7.32 MiB), 59.3% used | ✓ under cap |
| `x86_64-unknown-linux-musl` | 14,238,600 B (~13.58 MiB) | 20 MiB (20,971,520 B) | 6,732,920 B (~6.42 MiB), 67.9% used | ✓ under cap |
| `mipsel-unknown-linux-musl` | not measured (Tier 3 toolchain gap, not #421 — see above) | 16 MiB (16,777,216 B) | — | — |

No cap is breached or threatened on the two measured targets; **no
ADR-0007 amendment is required** for this change (ADR-0007 §6 only
requires an amendment when a feature pushes a cap past its current
value). The mipsel cap remains unverified either way — it was unverified
before this follow-up (blocked by #421) and remains unverified now
(blocked by the Tier 3 toolchain gap above), so this follow-up cannot
say whether the soft-gated mipsel cap holds; ADR-0007 already accounts
for this ("no way to functionally validate a mipsel binary" at M2) and
defers a hard gate to M3.

### Mux-attributable delta (mux on vs. mux off, same commit)

To isolate what the #412 stack itself costs — as opposed to the ~4 months of
unrelated feature growth since the last recorded `default` measurement below
— both targets were also built with every `full` feature except `mux`
(`--no-default-features --features
ss,trojan,vless,vless-vision,vless-encryption,vmess,snell,hysteria2,anytls,ech-tls-tunnel,dns-server,dns-encrypted,listener-http,listener-socks5,listener-tproxy,listener-mixed,listener-tun,boring-tls`),
same commit, same release profile:

| Target | mux off | mux on | Mux delta |
|--------|---------|--------|-----------|
| `aarch64-unknown-linux-musl` | 11,018,768 B (~10.51 MiB) | 11,196,256 B (~10.68 MiB) | +177,488 B (~173 KiB, +1.6%) |
| `x86_64-unknown-linux-musl` | 14,010,968 B (~13.36 MiB) | 14,238,600 B (~13.58 MiB) | +227,632 B (~222 KiB, +1.6%) |

The `mux` module itself (~5.5 kLoC across `crates/meow-proxy/src/mux/`) adds
well under 1 MiB on both hard-gated targets — small relative to the caps'
headroom. The genuinely new dependencies are `yamux` 0.14,
`nohash-hasher`, and `static_assertions` (`tokio-util` and `h2` were already
transitive deps of the axum/hyper/tonic stack before #412, confirmed via
`git diff d50e6f6..3b57478 -- Cargo.lock`).

### Delta vs. last recorded `default` baseline (2026-04-18, above)

| Target | 2026-04-18 `default` | 2026-08-19 `default` (post-mux) | Delta | % |
|--------|----------------------|----------------------------------|-------|---|
| `aarch64-unknown-linux-musl` | 6,371,432 B (~6.07 MiB) | 11,196,256 B (~10.68 MiB) | +4,824,824 B | +75.7% |
| `x86_64-unknown-linux-musl` | 7,788,120 B (~7.43 MiB) | 14,238,600 B (~13.58 MiB) | +6,450,480 B | +82.8% |

This total delta is **not** attributable to mux — per the isolated
measurement above, mux is only ~173–222 KiB of it. The remainder comes from
everything else that landed on `default` between April and August 2026
(VLESS Vision/Encryption, VMess, Snell, Hysteria2, AnyTLS, the
`ech-tls-tunnel` bundle, `dns-encrypted`, `listener-tun`, and notably
`boring-tls` joining the `default` feature set for REALITY/uTLS — issue
#377 — which statically links BoringSSL and is a much larger single
contributor than mux). None of those were measured against `default` at
the time they landed either; this section only closes the mux-specific gap
that issue #426 asked for. A follow-up audit to re-baseline `default` size
against the full feature history is out of scope here.

## SS built-in plugin transports split (perf/ss-plugin-features, U4)

Measured 2026-10-28 on macOS/Apple Silicon (`uname -m` = arm64, `rustc 1.98.1
aarch64-apple-darwin`). A/B against the unit base commit `4201881b` (built in a
scratch checkout with the identical recipe). Release profile unchanged:
`lto=fat, strip=true, codegen-units=1, panic=abort, opt-level="z"`.

Attribution caveat: the A/B spans `4201881b..f5a1b4ca` — 25 `main`
commits, not this PR alone — so the −254 KiB delta below is the
*cumulative* effect of everything that landed in the window (this split
plus upstream work such as the BoringSSL record layer, splice relay and
v2ray-plugin Mux.Cool framing); it is not a clean per-PR measurement.

The change splits the four heavier built-in SIP003 transports
(`gost-plugin`, `shadow-tls`, `restls`, `jls`) out of `ss` into their own
opt-in features. `minimal`'s `ss` contract narrows to simple-obfs +
v2ray-plugin; `default`/`full` still bundle all four, so release binaries
are expected ~unchanged. `kcptun`/`ech-tls-tunnel` were already separate
features and only gained explicit disabled-name error arms.

Build commands:

```bash
# minimal A/B
cargo zigbuild --release --no-default-features --features minimal \
  --target x86_64-unknown-linux-musl --bin meow      # musl
cargo build --release --no-default-features --features minimal --bin meow   # host
# default A/B
cargo zigbuild --release --target x86_64-unknown-linux-musl --bin meow      # musl
cargo build --release --bin meow                                           # host
```

| Target | Profile | Before (`4201881b`) | After (U4) | Delta |
|--------|---------|--------------------:|-----------:|------:|
| `x86_64-unknown-linux-musl` | minimal | 10,263,808 B (~9.79 MiB) | 10,003,680 B (~9.54 MiB) | **−260,128 B (~−254 KiB, −2.5%)** |
| `x86_64-unknown-linux-musl` | default | 15,153,992 B (~14.45 MiB) | 15,153,928 B (~14.45 MiB) | −64 B (≈0, as expected) |
| `aarch64-apple-darwin` (host) | minimal | 7,038,432 B (~6.71 MiB) | 6,871,744 B (~6.55 MiB) | **−166,688 B (~−163 KiB, −2.4%)** |
| `aarch64-apple-darwin` (host) | default | 9,967,584 B (~9.51 MiB) | 9,967,616 B (~9.51 MiB) | +32 B (≈0, as expected) |
| `aarch64-unknown-linux-musl` | minimal | not measured (only the x86_64 leg was built) | | — |

Dep-tree evidence (`cargo tree -p meow-proxy -e normal
--no-default-features --features ss`, base vs branch): `ss`-only drops
`curve25519-dalek` and `x25519-dalek` (the x25519 key-exchange chain used
by the restls transport, also reached transitively via jls); identical
at the `meow-app` level. `Cargo.lock` is unchanged — every plugin dep
was already declared optional, so feature rewiring moves no packages.

Behavior: a `plugin: gost-plugin` ss node under an `ss`-without-`gost-plugin`
build stays bound as an unavailable placeholder — `meow -f <yml> -t`
accepts the config (verified in both directions) and every dial through
the node reports `plugin 'gost-plugin' is not compiled into this build;
rebuild with \`--features gost-plugin\``; all built-in names stay reserved in
`is_builtin_sip003_plugin` so they can never fall through to the external
SIP003 subprocess path.

## RSS via /proc on Linux — sysinfo leaves the Linux dep graph (U2)

Measured 2026-10-28 on macOS/Apple Silicon (`arm64`), rustc 1.98.1
(`aarch64-apple-darwin`), workspace release profile (`lto = true,
strip = true, codegen-units = 1, panic = "abort", opt-level = "z"`).
`meow-api`'s `read_rss_bytes` now reads `VmRSS:` from `/proc/self/status`
on Linux and keeps `sysinfo` only under
`[target.'cfg(not(target_os = "linux"))'.dependencies]` with
`default-features = false, features = ["system"]` — dropping `rayon` (and
its `crossbeam-deque`/`crossbeam-epoch`/`either`/`rayon-core` subtree)
plus sysinfo's disk/network/component code from every shipped binary.

Host `default` (full) feature-set A/B, same commit-parent vs. patched
worktree, `cargo build --locked --release -p meow-app`, `wc -c`:

| Target | Feature set | Before | After | Delta |
|--------|------------|--------|-------|-------|
| `aarch64-apple-darwin` | default (full) | 9,967,584 B (~9.50 MiB) | 9,950,880 B (~9.49 MiB) | −16,704 B |

The non-zero host delta is expected, not noise: `sysinfo` stays in the
non-Linux graph but loses its default features, so `rayon` + the
crossbeam subtree drops out of the macOS binary as well.

Cross-link musl A/B (zig 0.13.0 + cargo-zigbuild 0.23.2, same recipe on
the base commit), `cargo zigbuild --release --locked --target
<triple> --bin meow`, `wc -c`:

| Target | Feature set | Before | After | Delta |
|--------|------------|--------|-------|-------|
| `x86_64-unknown-linux-musl` | default (full) | 15,153,992 B (~14.45 MiB) | 15,080,984 B (~14.38 MiB) | −73,008 B |
| `aarch64-unknown-linux-musl` | default (full) | 12,529,688 B (~11.95 MiB) | 12,469,280 B (~11.89 MiB) | −60,408 B |

The musl deltas land below early estimates because `opt-level="z"` + fat
LTO already strips most unreachable `sysinfo`/`rayon` code; what leaves
is the reachable procfs-parsing and work-stealing surface.

Dep-graph evidence
(`cargo tree --target x86_64-unknown-linux-musl -e normal -p meow-api`,
before→after package-set diff): **removed** `sysinfo v0.32.1`,
`rayon v1.12.0`, `rayon-core v1.13.0`, `crossbeam-deque v0.8.8`,
`crossbeam-epoch v0.9.21`, `either v1.19.0`; **added** none. On
`aarch64-apple-darwin` the same diff removes the rayon subtree but keeps
`sysinfo v0.32.1` (now `system` component only). `Cargo.lock` is
byte-identical — `rayon` remains locked via `criterion` (dev-dep) and
`meow-dns`'s sysinfo dev-dep, and the lock records no target-cfg edges.

## `ss-obfs`/`ss-v2ray-plugin` leave `minimal` — cap restored (2026-11-21)

Measured 2026-11-21 on macOS/Apple Silicon with cargo-zigbuild + zig, the
`--no-default-features --features minimal` aarch64-musl leg, `stat`
bytes of the stripped binary (`lto = fat, strip = true, codegen-units = 1,
panic = abort, opt-level = "z"`):

| Build | Size | vs 8 MiB cap (8,388,608 B) |
|-------|------|---------------------------|
| before (`c3045b43`, `ss` still bundling both plugins) | 8,399,176 B (~8.01 MiB) | **+10,568 B over — hard gate fails** |
| after (plugins behind `ss-obfs`/`ss-v2ray-plugin`) | 8,290,952 B (~7.91 MiB) | **−97,656 B headroom** |

Delta: **−108,224 B (~−105.7 KiB)**. The two named modules contribute
~18.7 KB of `meow_proxy` symbols (`simple_obfs` 13,356 B + `v2ray_plugin`
5,340 B); the rest is dead-stripped machinery that only their dial paths
instantiated — `meow_transport::simple_obfs::{client,server}` codecs, the
`first_flight` HTTP-obfs redial shim, `plugin_util` opts helpers, and the
WS/TLS monomorphizations LTO can now drop. `plugin:`/`plugin-opts:`
parsing, the external SIP003 subprocess path (`PluginKind::External` +
`"failed to start ss plugin"`), and the feature-named "not compiled into
this build" error strings remain in the stripped binary (verified via
`strings`). `Cargo.lock` is unchanged — `meow-transport/simple-obfs`
stays in the graph for `snell` and `listener-shadowsocks`, which carry
their own feature edges.

Feature semantics unchanged for `default`/`full`: both features are
re-bundled, so release binaries keep `plugin: obfs`/`simple-obfs`/
`v2ray-plugin` working; `minimal` answers those nodes with the dead
placeholder + feature-named dial error. `obfs-local` follows `ss-obfs`:
compiled in it keeps spawning the SIP003 binary; compiled out it reports
"rebuild with `--features ss-obfs`" before `Plugin::start` can run.

## C-dep unwind-table suppression + zstd `default-features = false` (2026-11-21)

Measured 2026-11-21 on macOS/Apple Silicon with cargo-zigbuild + zig
0.17.1, `--no-default-features --features minimal`, same release
profile, A/B against a same-tree baseline build (`exp-u0`/`exp-x0`).
Baseline stripped sizes: aarch64-musl **8,290,952 B**, x86_64-musl
**10,054,968 B**.

Two changes landed:

1. `zstd = { version = "0.14", default-features = false }` in the
   workspace Cargo.toml — drops `legacy` (v0.1–v0.7 frame decoders that
   `ZSTD_decompress` dispatches into, keeping them LTO-live), `arrays`
   and `zdict_builder`. meow uses only `zstd::encode_all` and
   `zstd::stream::Decoder` on current-version frames; `cargo fetch`
   leaves `Cargo.lock` byte-identical.
2. `.cargo/config.toml` `[env]` — target-qualified
   `CFLAGS_<triple>` = `-fno-unwind-tables -fno-asynchronous-unwind-tables`,
   `CXXFLAGS_<triple>` = same + ` -fno-exceptions`, for the two musl
   triples. Both C frontends consume them: the cc crate reads the vars
   directly, cmake-rs merges them into its `-DCMAKE_C_FLAGS`/`-DCMAKE_CXX_FLAGS`
   configure args (verified in boring-sys's generated `flags.make` —
   our flags sit *inside* the same `-D` value after `--target=…`, so the
   cross-compile flags are preserved; an appended standalone `-D` would
   have overridden them). `[env]` does not override an operator-set
   variable, and the scoping is by compiled-for triple, not by
   host/target role: the qualified names reach *every* musl
   compilation — a native musl→musl build eats the same flags, its
   build-script outputs included — while compilations for any other
   triple (gnu/darwin target objects and host-side build-script tool
   compilations, which resolve `CFLAGS_<host-triple>`) never read them.

   Packager opt-out: exporting the same `CFLAGS_<triple>`/
   `CXXFLAGS_<triple>` names — to the desired flags, or empty to
   suppress them — replaces the repo defaults, because `[env]` never
   clobbers a variable already set. A generic `CFLAGS`/`CXXFLAGS`
   cannot remove them: cc accumulates flag vars in the order bare →
   `HOST_`/`TARGET_`-prefixed → underscore-qualified →
   hyphenated-qualified so the qualified value lands last, and cmake-rs
   merges `cc::Build::get_compiler()`'s arg list — the same accumulated
   flags — into `CMAKE_*_FLAGS`. Rebuild in a fresh
   `CARGO_TARGET_DIR`: the boring-sys and blake3 warm object caches do
   not sense flag changes.

Per-dep consumption evidence (exp-u1, `zig ar` member scans):
`libzstd.a` 36 members, `libblake3_neon.a`, `libmimalloc` object,
`libssl.a` 38 members and `libcrypto.a` 76 members — all with **zero**
`.eh_frame`; ring/boringssl hand-written `.S` objects keep 192+72 B of
assembler CFI each (cosmetic, unavoidable).

| Build | Target | Stripped | Δ vs baseline | .eh_frame | .eh_frame_hdr | .gcc_except_table |
|-------|--------|----------|---------------|-----------|---------------|-------------------|
| baseline | aarch64-musl | 8,290,952 B | — | 1,010,868 | 300,948 | 21,392 |
| env flags | aarch64-musl | 8,127,680 B | **−163,272 B** | 893,304 | 275,724 | 8,964 |
| baseline | x86_64-musl | 10,054,968 B | — | 1,093,724 | 167,716 | 19,972 |
| env flags | x86_64-musl | 9,884,656 B | **−170,312 B** | 967,140 | 141,988 | 8,476 |
| landed (flags + zstd) | aarch64-musl | **8,002,048 B** | **−288,904 B** | 893,280 | 275,716 | 8,964 |

The zstd delta inside the landed build is −125,632 B (its earlier
isolated A/B measured −130,752 B); both trims compose cleanly — the
aarch64 minimal binary now sits **386,560 B under the 8 MiB hard cap**.

Residual attribution (a deliberate non-result, recorded so nobody
re-chases it): ~1.1 MiB of unwind data remains, all *outside* C-dep
control — prebuilt std-family rlib objects ship `.eh_frame` (a libcore
member object alone carries 21,784 B; locally compiled workspace rlibs
emit none, so `RUSTFLAGS=-Cforce-unwind-tables=no` was verified a
no-op), and zig compiles its bundled musl with unwind tables (174/400
sampled cache objects carry it). Reaching those needs `-Zbuild-std` on
nightly or upstream zig flags. Post-link `llvm-objcopy --remove-section`
of all three sections shrank the file only 232 B — the payload bytes
live inside `PT_LOAD` segments and cannot be reclaimed without
relinking.

## `ss-obfs` restored to `minimal` (2026-11-22)

Measured 2026-11-22 on macOS/Apple Silicon with cargo-zigbuild + zig
0.17.1, `--no-default-features --features minimal`, same release
profile — the aarch64-musl leg the ADR-0007 hard gate runs:

| Build | Size | vs 8 MiB cap (8,388,608 B) |
|-------|------|---------------------------|
| previous head (`minimal` without plugins, 2026-11-21 landed state) | 8,002,048 B (~7.63 MiB) | −386,560 B headroom |
| this branch (`minimal` + `ss-obfs`) | **8,213,192 B (~7.83 MiB)** | **−175,416 B headroom** |

`plugin: obfs`/`simple-obfs`/`obfs-local` nodes validate again under
`minimal`; `plugin: v2ray-plugin` still answers with the
`--features ss-v2ray-plugin` dead-placeholder contract. `default`/`full`
feature sets unchanged.

## Host build-path stripping & `test.yml`/`build.yml` minimal-gate parity (2026-12-29)

Measured 2026-12-29 on macOS/Apple Silicon (`rustc 1.100.1`, zig 0.17.1,
`--no-default-features --features minimal,alloc-mimalloc`, same release
profile) against `main` (`7e159012`), after Alpha (`build.yml`) tripped
the 8.5 MiB hard cap (`8,913,440 B` vs `8,912,896 B`) while `test.yml`'s
`size` job passed on the same commit (`8,909,408 B`).

Root cause of the `+4,032`–`+4,096 B` drift: `build.yml` built minimal
under `CARGO_TARGET_DIR: target/minimal` while `test.yml` used `target/`.
`boring-sys` copies BoringSSL into `$OUT_DIR/boringssl/` and
`OPENSSL_PUT_ERROR` embeds `__FILE__` (~150+ absolute paths in
`.rodata`); the extra `/minimal` component lengthened `.rodata` by
~1.2 KiB and pushed `.relro_padding` across a 4 KiB page boundary. In
addition, Cargo's registry paths added ~55 KiB of absolute host prefixes
in `.rodata`.

Two mechanism-level fixes landed together:

1. `.cargo/config.toml` `[env]` appends
   `-Wno-builtin-macro-redefined -D__FILE__=__FILE_NAME__` to
   `CFLAGS_<triple>`/`CXXFLAGS_<triple>` for `aarch64_unknown_linux_musl`
   and `x86_64_unknown_linux_musl` (Clang 9+ / GCC 12+; packagers on
   older GCC opt out via the same env vars). BoringSSL error sites keep
   bare source basenames (`a_bitstr.cc`) independent of `CARGO_TARGET_DIR`
   and `$OUT_DIR`.
2. `build.yml` (non-Windows host legs) and `test.yml`'s `size` job export
   matching `--remap-path-prefix` `RUSTFLAGS` before `rust-cache` (stripping
   `$CARGO_HOME/registry/src[/index.crates.io-1949cf8c6b5b557f]` and `$PWD`),
   and `test.yml`'s `size` job now mirrors `build.yml` / `alpha.yml` with
   `CARGO_TARGET_DIR: target/minimal` and `MEOW_VERSION_SUFFIX="-alpha+${GITHUB_SHA::7}"`.

| Build (`aarch64-unknown-linux-musl`, `rustc 1.100.1`, minimal) | Stripped | Δ vs baseline | Leaked host paths |
|---|---:|---:|---:|
| baseline (`7e159012`, `target-base`) | 8,914,240 B | — | 655 (73,146 B) |
| local `.cargo/config.toml` C `__FILE_NAME__` only | 8,893,760 B | **−20,480 B** | rust registry only |
| full CI recipe (`__FILE_NAME__` + `RUSTFLAGS` remap + `target/minimal` + `-alpha+7e15901`) | **8,856,768 B** | **−57,472 B** | **0** |
