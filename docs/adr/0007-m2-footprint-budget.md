# ADR 0007: M2 footprint budget — per-target binary-size caps

- **Status:** Proposed (architect 2026-04-18, awaiting pm + engineer-b review)
- **Date:** 2026-04-18
- **Author:** architect
- **Supersedes:** —
- **Related:** roadmap §M2 items 3 (feature flags + minimal build) and 5
  (release CI), vision §M2 goal 3 ("single static binary, minimal runtime
  allocations… aggressive feature-gating"),
  [ADR-0001](0001-meow-transport-crate.md) (feature-gating scheme),
  [ADR-0006](0006-m2-benchmark-methodology.md) (also includes a default-build
  size threshold vs Go),
  [ADR-0008](0008-m2-allocator-audit.md) (allocator choice affects binary size)

## Context

`docs/vision.md` promises "Small footprint. Single static binary… aggressive
feature-gating so builds for embedded targets (mipsel, aarch64 musl) stay
small." `docs/roadmap.md` §M2 item 3 translates that into:

> Cargo feature flags for every optional protocol/transport; minimal-build
> size budget for `aarch64-musl` and `mipsel-musl`.

M1 landed the plumbing (ADR-0001's `meow-transport` feature set, per-crate
Cargo features in every optional protocol). What's missing is the **budget**:
a concrete byte count per (target, feature-profile) that the release CI
enforces.

Without numbers, "feature flags" means only "flags exist". A user running on
a 16 MB / 32 MB flash router has no way to tell whether meow-rs fits
and the team has no target to tune against. Same unfalsifiability problem
as ADR-0006's perf claim.

The concrete decisions this ADR settles:

1. Which **build profiles** do we publish — which sets of Cargo features
   define "minimal" and "default"?
2. Which **targets** have per-profile size caps — not all four Cargo `std`
   targets carry equal weight.
3. What are the **byte values** of those caps?
4. How is the cap **measured** — stripped? LTO? panic=abort? `opt-level="z"`?
5. How is the cap **enforced** — CI gate, and what happens on overrun?
6. How is the cap **amended** over time — new features grow size; what is
   the re-baseline process?

## Decision

### 1. Two build profiles, two hard-gated targets + one soft target

meow-rs releases in M2 publish **four hard-gated binaries** —
`{minimal, default} × {aarch64-linux-musl, x86_64-linux-musl}` — and
**two soft-gated binaries** on `mipsel-linux-musl` (measured and
published, not release-blocking). See §4 for what hard vs soft means.

**M1-tip reality check (engineer-b findings 2026-04-18).**

Current `cargo build --release --no-default-features` produces the SAME
~11 MiB aarch64 binary as `--release` with defaults. Reason: SS, Direct,
Reject, rustls, and hickory-server are unconditionally compiled — no
Cargo feature gates exist around them. So "minimal build" is **not
defined in the shippable tree today**; the §2 caps below are the
**post-gating** targets, not a current measurement.

This means the §2 targets are unreachable without prerequisite work (see
§Migration step 0). The ADR commits to the numbers; engineer-b commits
to the gating that makes them reachable. If gating work reveals a number
is the wrong target, a §6 amendment adjusts the ADR, not the ambition.

**Profile: `minimal`** — the embedded-router build.

Feature set (intentionally tight; not every optional protocol):

```
--no-default-features --features "tls,ws,ss,trojan,api"
```

Rationale for the minimal feature list:

- `tls + ws + ss + trojan` — the SS+v2ray-plugin+Trojan story that shipped
  before M1. Users on cheap routers run this pairing.
- `api` — REST API + web dashboard. Without it the embedded operator
  cannot see what the binary is doing. Non-negotiable.
- **No** `grpc`, `h2`, `httpupgrade`, `vless`, `http-outbound`, `socks-outbound`,
  `sniffer`, `ech`, `utls`, `boring-tls`, `load-balance`, `relay`, `geosite`,
  `proxy-providers`, `metrics`, `geodata-autoupdate`. These are for users who
  can afford the size. Users who want them switch to the `default` binary.
- **No** DNS DoH/DoT (they pull `hickory-resolver` + rustls client for
  upstream). DNS UDP + hosts file only.

**Profile: `default`** — the desktop / VPS build.

Feature set: whatever `cargo build --release` emits with default features.
This is the "everything reasonable is on" binary that matches the typical
Clash Meta install (`tls,ws,grpc,h2,httpupgrade,vless,...`). The feature list
is defined by `meow-app/Cargo.toml`'s `[features] default = [...]`, not
here — this ADR freezes the *budget*, not the *contents* of the default set.

**Targets — why two hard, one soft:**

| Target | Gate class | Rationale |
|--------|------------|-----------|
| `aarch64-unknown-linux-musl` | **hard** | Modern routers + SBCs (EdgeRouter, RPi 4+, Mikrotik CCR). Biggest user base outside x86. |
| `x86_64-unknown-linux-musl` | **hard** | VPS + desktop Linux. Reference target for all perf work in ADR-0006. |
| `mipsel-unknown-linux-musl` | **soft** | Legacy MIPS routers (OpenWRT, budget boxes). Tightest-budget target, but no mipsel cross-compile infra at M1 tip and no QEMU smoke-test runner. CI measures and publishes size; overrun warns, does NOT block the release. Fully hard-gated in M3 if an operator asks. |

Not shipping in M2 (explicitly): `armv7-musl` (covered by aarch64 for M2
priorities), `mips-musl` (big-endian is vanishing), Windows,
macOS-universal, any glibc target. Those are future releases.

**Amendment — `armv7-musl` now ships** (PR #744, 2026-10).
`armv7-unknown-linux-musleabihf` is built and published as a static musl
binary. The M2 reason above was prioritization, but the "cannot be built
with TLS at all" note in `build.yml` did hold for the `cargo zigbuild`
path: musl 1.2.x headers declare `time_t` 64-bit on 32-bit targets
(time64/Y2038) while Rust's `libc` crate types it as `i32`, so bindgen
emits 64-bit signatures and `boring` fails to compile (E0308) — and
zig-linked static armv7 binaries were unreliable under QEMU in testing.
A real musl cross toolchain container builds the target statically; the
same time64-vs-`libc` disagreement there is bridged by a one-line cast in
`boring` (`meow-rs` never calls `set_time`). It carries no cap here —
`minimal_budget_bytes` is 0 (informational) until someone measures the
`minimal` feature set on it; if a cap is wanted, §6 applies as usual.

**Why mipsel is soft for M2:** roadmap §M2 item 3 names mipsel-musl
explicitly, but the current tree has zero mipsel build infrastructure
and no way to functionally validate a mipsel binary (no QEMU runner,
no CI cross-toolchain). Making mipsel a hard release-gate would block
every M2 release on an arch-specific rabbit hole that benefits a
shrinking user base (most new routers are aarch64). Publishing the
size and warning on overrun captures the spirit of the roadmap item
without taking a hard dependency. If the M2 soft number trends in the
right direction, M3 promotes mipsel to hard-gate with an ADR
amendment.

### 2. Byte budgets per (profile × target)

All values are **stripped binary file size** (`strip --strip-all` on Linux
targets) after release build with the workspace defaults from §3.

| Target | `minimal` cap | `default` cap |
|--------|--------------:|--------------:|
| `aarch64-unknown-linux-musl` | **8.5 MiB** (8 912 896 B) | **18 MiB** (18 874 368 B) |
| `mipsel-unknown-linux-musl` | **7 MiB** (7 340 032 B) | **16 MiB** (16 777 216 B) |
| `x86_64-unknown-linux-musl` | **8 MiB** (8 388 608 B) | **20 MiB** (20 971 520 B) |

Also: **default-build `x86_64-linux-musl` MUST be ≤ the current Go mihomo
release for the same target** (ADR-0006 §5 "Binary size" row — we ship one
binary; if ours is bigger we lost the small-footprint pitch). At M1 tip that
ceiling is ~23 MiB for Go's default binary; 20 MiB gives us ~3 MiB of
headroom across M2 feature growth.

**Rationale for the numbers (not pulled from thin air):**

- **mipsel `minimal` = 7 MiB.** The common legacy mipsel router flash is
  16 MiB with ~6–8 MiB free after the OpenWRT base. 7 MiB lets meow-rs
  fit with overlayfs + config + logs, matching the tightest real user target
  we have.
- **aarch64 `minimal` = 8 MiB.** Slightly looser — aarch64 codegen is ~8%
  fatter than mipsel on the same LLVM IR, and most aarch64 routers have
  ≥ 64 MiB storage. 8 MiB is headroom for one new small protocol in M2+
  without a budget amendment. *(Raised to 8.5 MiB — see the 2026-11-30
  addendum.)*
- **`default` = 16–20 MiB.** M1 current binary is ~14–17 MiB across
  x86_64 targets (engineer-b to measure and fill into
  `docs/benchmarks/hardware.md`). Budgets sit 10–20% above M1 tip to
  absorb M2 feature growth; any patch that bumps past the cap gets
  explicit ADR review.

Re-baseline process: if empirical M1-tip sizes are materially above these
caps on first measurement, engineer-b opens a one-paragraph amendment PR to
this ADR before M2 exit. We adjust once, not per-PR.

### 3. Build discipline — release profile settings

All size numbers assume the following `Cargo.toml` workspace release profile
(engineer-b's task to set at start of M2 measurement; these are the
standard "shrink Rust" knobs):

```toml
[profile.release]
opt-level = 3
lto = "fat"
codegen-units = 1
strip = "symbols"           # strip on link — redundant with post-strip, cheap insurance
panic = "abort"             # removes unwind tables
overflow-checks = false
debug = false
```

Also required:

- `RUSTFLAGS="-C link-arg=-s"` (belt+suspenders strip for musl-cross).
- **Allocator:** `mimalloc` (ADR-0008 §2). Using the system allocator on musl
  makes binaries ~300 KiB smaller but loses the hot-path perf wins of
  ADR-0006. Pay the 300 KiB.
- **No `-Z build-std=panic_abort,std`**. That knob can shave another
  ~500 KiB but requires nightly Rust and is out of scope for an M2 release
  matrix. If mipsel `minimal` misses by < 500 KiB near M2 exit, engineer-b
  may enable it as an escape hatch after architect sign-off.

Post-build: `strip --strip-all` before size measurement. UPX compression
is not allowed (breaks `/proc/self/exe` on some kernels, flagged by antivirus
heuristics, hides the real binary size story).

### 4. CI enforcement — hard gate on aarch64/x86_64; soft on mipsel

Release workflow (the one that publishes artefacts) includes a step that,
per (profile, target) in §1:

1. Builds with the discipline in §3.
2. Runs `strip --strip-all`.
3. Measures file size in bytes.
4. Compares to the cap in §2.
5. Per target gate class:
   - **Hard targets (aarch64, x86_64):** on overrun, **fails the
     workflow** with:
     ```
     ERROR: binary size budget exceeded
     target=<t> profile=<p> actual=<n> cap=<c> overshoot=<n-c> bytes
     ```
     and aborts the release.
   - **Soft target (mipsel):** on overrun, emits the same message at
     `warning` level, records it in the release summary, and proceeds.

Binary size is cheap to measure deterministically — there is no noise to
false-positive on. A hard-target cap overrun is a real regression.
A soft-target overrun is a signal, not a block.

Per-PR CI also measures and posts for all three targets, but does NOT
fail the build (same as perf — feature PRs can carry temporary size
regressions that land after an optimisation PR follows). *Amended
2026-10-28: per-PR CI now fails on a hard-cap overrun; see the addendum
at the end.*

### 5. Size attribution — `cargo-bloat` on every release

Release workflow also runs `cargo bloat --release --target <t>
--no-default-features --features <f>` for each (profile, target) and
attaches the output to the release as `bloat-<target>-<profile>.txt`. No
threshold; it's a forensic tool for the next person investigating a
regression.

### 6. Budget amendment process

A new protocol, transport, or feature that breaks a cap on a profile that
it should belong to (e.g. VLESS landing grows `default` by 800 KiB,
pushing aarch64 default-build over 18 MiB):

1. Feature PR author measures with and without the feature.
2. PR description includes the delta + which cap it threatens.
3. PR opens a companion amendment to this ADR (§2 table) with a
   one-paragraph justification and a new number.
4. Architect reviews the amendment before merging the feature.

A feature landing with no ADR amendment must not push any cap past its
current value. If it does, the PR is blocked at CI (§4) until the author
adds the amendment.

Budget *reduction* amendments (post-optimisation: "we can tighten mipsel
`minimal` to 6 MiB") are welcomed — they keep the headroom honest. Same
PR-and-amendment process.

### 7. Divergence classification (per ADR-0002)

| # | Case | Class | Rationale |
|---|------|:-----:|-----------|
| 1 | Minimal build omits DoH/DoT while Go mihomo's single binary includes them | — | Not a divergence — upstream has no "minimal" flavour at all. Feature set is our lever, not a behaviour change. |
| 2 | UPX compression — upstream Go mihomo does not, neither do we | — | Converged. No ADR row needed. |

No ADR-0002 rows apply — size policy doesn't affect user-visible behaviour
of a loaded config.

## Consequences

### Positive

- **Vision-level promise becomes checkable.** Anyone can run the release
  workflow against a tag and see whether footprint claim still holds.
- **Embedded users get a committed target.** mipsel `minimal` ≤ 7 MiB
  is a number a router OEM integration can budget against.
- **Regression is caught at tag time, not by an embedded user three
  weeks later.**
- **Feature PRs have a forcing function** to think about optional vs
  required. Adding to `default` is no longer free.

### Negative / risks

- **`panic = "abort"` removes unwind.** Any non-abort panic handling in
  `meow-api` (e.g. catch_unwind for per-request isolation) is blocked.
  Already ruled out by QA invariant (memory
  `feedback_api_no_catch_panic.md` — "no CatchPanic on meow-api
  router"), so this is consistent.
- **`lto = "fat"` lengthens release builds.** Maybe 3–6 minutes added on
  x86_64-linux-musl. Acceptable at release cadence; dev builds use
  default profile.
- **Feature-splitting matrix grows.** Six release binaries × test
  smoke-runs is more CI time. Constrain smoke-runs to one target per
  profile (the aarch64 pair) to keep it bounded.
- **Single-target CI runners.** mipsel cross-compile uses `cross`; the
  mipsel binary is NOT smoke-tested (no convenient QEMU in CI). Size
  measured only. Functional coverage relies on manual operator testing.
- **Go comparison reference drifts.** The "≤ current Go mihomo binary
  size" ceiling moves with upstream releases. Acceptable — re-baseline
  annually or when Go's number changes by > 10%.

### Neutral

- **No UPX.** Recorded so a future audit doesn't re-ask.
- **No `-Z build-std` by default.** Same.

## Alternatives considered

### A.1 — No per-target budget; just publish sizes

"Measure and publish, let users decide." **Rejected.** The vision says
"minimal-build under stated size budget". A published number with no
enforcement drifts within a release cycle — the M2 exit criterion
"minimal-build binary under stated size budget" becomes "under whatever
last week's build happened to be".

### A.2 — One-size-fits-all budget (single cap per profile, target-agnostic)

**Rejected.** mipsel's code density (no NEON, less efficient MIPS
calling conventions) is strictly different from aarch64's. A single
number either over-budgets mipsel or under-budgets aarch64.

### A.3 — Tighter caps, shoot for ~5 MiB `minimal`

**Rejected.** Empirical M1 tip is ~6.5 MiB mipsel minimal (per
engineer-b's scratch measurements; exact number on re-baseline). 5 MiB
would require dropping the REST API, which defeats "operational clarity"
(vision goal 4). We are not building a black box.

### A.4 — Publish only `default`, skip `minimal`

"Nobody asked for a router build." **Rejected.** Roadmap §M2 item 3
explicitly names mipsel/aarch64-musl. Users on embedded targets are a
specific, named vision constituency.

### A.5 — Soft caps (CI warns, doesn't fail)

**Rejected.** Binary size is deterministic; there is no false-positive
risk. Soft caps rot into "fail next release" every release.

### A.6 — Per-PR hard cap

Fail every PR that grows any cap. **Rejected.** Legitimate refactors
briefly grow size before a follow-up optimisation lands. Release-tag gate
is the right level (§4). *Reversed by the 2026-10-28 addendum.*

## Migration

Engineer-b (Task #28) executes:

0. **Prerequisite — feature-gate the unconditional deps** (engineer-b
   findings 2026-04-18). Today `--no-default-features` produces the same
   ~11 MiB aarch64 binary as the default build because SS, Direct, Reject,
   rustls (TLS), and hickory-server are unconditionally compiled. Before
   any §2 measurement is meaningful, add Cargo features for each:
   - `ss` (Shadowsocks + AEAD crates),
   - `trojan` (Trojan adapter — already partly gated via `meow-transport`),
   - `tls` (rustls + webpki + ALPN — may already exist via
     `meow-transport::tls`; verify),
   - `dns-server` (hickory-server; distinct from `dns-client` for DoH/DoT
     upstream, so a minimal build can keep the UDP server without pulling
     rustls into the resolver path),
   - `direct` and `reject` always-on is fine — they are trivial. No gate
     needed.
   The `minimal` profile of §1 composes these gates. Without this step,
   every §2 row is unreachable.
1. Set release profile in §3 in `Cargo.toml` workspace section. Run
   current-tip builds for all four hard (profile, target) pairs, record
   sizes in `docs/benchmarks/hardware.md`.
2. If any measurement exceeds §2 cap at M1 tip (after step 0 gating),
   open an amendment PR to this ADR with the real number +
   justification before M2 exit.
3. Wire the CI gate in §4 (hard for aarch64/x86_64; soft/warn for
   mipsel) + the `cargo-bloat` forensic output in §5.
4. Add mipsel `cross` target to CI build matrix (size measurement only,
   no runtime test). If mipsel cross-compile proves significantly
   difficult, defer the mipsel entries to M3 with an amendment PR —
   do not block M2 on mipsel toolchain work.

Feature-set tuning (which Cargo features belong to `minimal` vs
`default`) is per-crate engineer-b work in M2; the sets in §1 are the
architect commitment, the `Cargo.toml` flags are the implementation.

## Open questions deferred

- **Windows + macOS binary sizes.** Not in scope for M2 release matrix.
  Add a per-target row if M3 ships Windows/macOS artefacts.
- **Reproducible builds** (identical byte output across two machines).
  Nice-to-have; M3 ops-hardening concern, not M2 footprint.
- **Dynamic linking option** (bring-your-own-libc for glibc targets).
  We are explicitly static-musl in M2; revisit if a distro packager
  asks.

## Addendum (2026-10-28): the hard gate also runs on pull requests

§4 put the gate on the release workflow and A.6 rejected a per-PR gate.
In practice the gate already runs on every merge: `alpha.yml` runs
`build.yml`, which holds the size check, on each push to `main`. A PR
that crosses a hard cap therefore turns `main` red right after it
merges, not at the next tag. #802 did this on 2026-10-26: it took the
aarch64-musl `minimal` binary past 8,388,608 B, and Alpha on `main`
stayed red, blocking the release, until #833 brought the binary to
7,875,512 B on 2026-10-28.

The `size` job in `test.yml` now runs the same `minimal` build on each
pull request's merge commit and applies the same check. It reads the
cap and gate class from the target's entry in `build.yml`, so the two
checks cannot drift apart. It covers aarch64-unknown-linux-musl, the
only target `build.yml` gates today. The PR check rejects nothing new:
a PR it fails would have broken `main`. It only moves the failure
before the merge.

A.6's case, a change that grows the binary before a follow-up shrinks
it, goes through §6: the PR carries a cap amendment, and the follow-up
can bring the cap back down with a reduction amendment.

## Addendum (2026-10-29): `ss` built-in SIP003 plugins split into per-plugin features

`meow-proxy`'s `ss` feature used to enable every in-process SIP003 plugin
transport at once: `simple-obfs`/`obfs`, `v2ray-plugin`, `gost-plugin`,
`shadow-tls`, `restls`, `jls` (plus the already-separate `kcptun` and
`ech-tls-tunnel` features). The `minimal` bundle exists to satisfy this
ADR's binary-size caps, and its `ss` contract only needs the two
transports that cover the dominant deployments — `simple-obfs` and
`v2ray-plugin` (§1 names the SS + `v2ray-plugin` story; `simple-obfs`
ships inside `ss` as the second transport). Carrying `gost-plugin`
(ws+TLS+smux), `shadow-tls`, `restls` and `jls` (each a `meow-transport`
layer plus its parser and tests) in `minimal` spends size budget on
plugins a minimal operator never configures.

The `ss` built-in-plugin contract therefore narrows to `simple-obfs`/`obfs`
+ `v2ray-plugin`. The four heavier built-in SIP003 transports become
opt-in cargo features — `gost-plugin`, `shadow-tls`, `restls`, `jls` —
each implying `ss` (and its `meow-transport` layer for the TLS ones;
`gost-plugin` also implies `mux` because its `mux:` option defaults to
true), and each re-bundled into `default`/`full` so release binaries are
unchanged.

Disabled plugin names stay **reserved**: `is_builtin_sip003_plugin` lists
every built-in name unconditionally, and `ShadowsocksAdapter::new` answers
a compiled-out name with a clean `Config` error ("not compiled into this
build; rebuild with `--features <feat>`") instead of falling through to
the external `Plugin::start` subprocess path. `kcptun` and
`ech-tls-tunnel` get the same explicit error arm, closing their
pre-existing fallthrough (a disabled `kcptun`/`ech-tls-tunnel` used to
reach the external SIP003 spawn path). At config load the failing node
keeps its slot as an unavailable placeholder — the same contract the
compiled-out `trusttunnel` type already keeps — so `-t`, boot,
`PUT /configs` and provider refreshes all read the file identically, and
a `select` group, an explicit `MATCH` target or a `dialer-proxy` chain
naming the node fails its dials with the feature-named error rather than
sliding traffic to a sibling or DIRECT. Liveness-checked groups
(`fallback`, `url-test`, `load-balance`) skip the dead entry like any
unavailable member — the placeholder deliberately does not pin those.

Consequences:

- `minimal` (`ss` + `trojan` + `dns-server` + `listener-mixed`) no longer
  compiles the four plugin transports — a `plugin: gost-plugin` node in a
  minimal build stays bound dead and every dial through it reports the
  feature-named error.
- `default`/`full` feature sets are unchanged: every release binary keeps
  all built-in plugins, so the default-build measurements carry over.
- The nightly feature-powerset job groups the four new features
  (`--group-features`), keeping the meow-proxy depth-4 leg count at 1788
  instead of 3676.

## Addendum (2026-11-12): WireGuard (Phase-1) — §6 amendment

**Feature**: `wireguard` (meow-proxy, meow-wireguard)

**Measurement plan**: After the feature PR merges, measure stripped aarch64-linux-musl
release binary with and without `--features wireguard` using:
```
cargo build --release --target aarch64-unknown-linux-musl --features full
strip target/.../meow && wc -c meow
```
Compare to the last recorded `default`/`full` baseline in this document.

**Expected delta**: ~400–600 KiB for smoltcp + meow-wireguard (no ring; RustCrypto
crates already counted in the baseline via SS/snell/hysteria2 deps).

**Budget posture**: If the delta breaches the `full`-profile cap, the amendment
shall raise the cap by the measured delta rounded up to the nearest 512 KiB, with
a note that the cap reflects WireGuard's smoltcp stack.

**Minimal posture**: The `minimal` build must remain below its cap. Verified by
the CI step "minimal build size check" gating on the unchanged minimal cap.

## Addendum (2026-11-21): `simple-obfs`/`obfs` + `v2ray-plugin` leave `minimal` — `ss` carries no plugins

The 2026-10-29 addendum kept `simple-obfs`/`obfs` and `v2ray-plugin` inside
plain `ss`, on the §1 rationale that SS + v2ray-plugin + TLS + ws is the
dominant router deployment. Incremental growth on this branch then tipped
the aarch64-musl `minimal` binary 10.6 KB over the 8 MiB hard cap
(8,399,176 B vs 8,388,608 B measured on the reference host), and the two
plugin surfaces contribute ~18.7 KB of symbols (`simple_obfs` 13.4 KB +
`v2ray_plugin` 5.3 KB). Pruning them restores the budget; per §6 the cap
itself is not amended — the bundle contract is what changed.

`ss` now carries *no* built-in plugin transport. Two opt-in features
restore them — `ss-obfs` (implies `ss` + `meow-transport/simple-obfs`) and
`ss-v2ray-plugin` (implies `ss`) — symmetric across `meow-proxy`,
`meow-config` and `meow-app`, and re-bundled into `default`/`full`, so
release binaries are unchanged. A `plugin: obfs`/`simple-obfs`/
`v2ray-plugin` node under a build without the feature binds the same dead
placeholder the 2026-10-29 mechanism provides, with the dial reason naming
`ss-obfs`/`ss-v2ray-plugin`.

One name is special-cased: `obfs-local` is the SIP003 *binary* spelling,
not a built-in, so it stays off `is_builtin_sip003_plugin`. With `ss-obfs`
compiled in it keeps its external-subprocess semantics (spawn suppressed
under `-t`, still gated by provider `allow-external-plugin`); compiled out
it joins `FEATURE_GATED_PLUGINS` — the adapter reports the missing
`ss-obfs` feature before `Plugin::start`, and the dry-run/policy/provider
classification stops treating the name as spawnable. An `ss`-only build
therefore cannot be tricked into spawning an obfs binary the operator
deliberately pruned.

Consequences:

- `minimal` (`ss` + `trojan` + `dns-server` + `listener-mixed`) drops
  ~19 KB back under the 8 MiB cap; `full`/`default` keep both plugins.
- Generic `plugin:`/`plugin-opts:` parsing and SIP003 opts serialization
  stay unconditional — that plumbing is shared by every plugin, built-in
  or external.
- `snell` and `listener-shadowsocks` keep their own
  `meow-transport/simple-obfs` activation — their obfs is a server/snell
  concern, not the SS plugin surface this prunes.

## Addendum (2026-11-21): C-dep unwind tables + zstd default features — two mechanism-level trims

Two independent size reductions measured and landed on the same
`aarch64-musl minimal` leg this ADR gates (zigbuild, `lto=fat,
strip=true, codegen-units=1, panic=abort, opt-level="z"`):

- `zstd` workspace dep → `default-features = false`. zstd 0.14
  default-enables `legacy` (the v0.1–v0.7 frame decoders), `arrays` and
  `zdict_builder`; `ZSTD_decompress` keeps a dispatch slot for the
  legacy decoders so they survive LTO even though meow only ever
  produces/consumes current-version frames via `zstd::encode_all` and
  `zstd::stream::Decoder`. **−125,632 B** in-tree (measured on top of
  the unwind-flags build; earlier isolated A/B measured −130,752 B).
  `Cargo.lock` unchanged — features are not recorded there.
- `.cargo/config.toml` `[env]` sets target-qualified
  `CFLAGS_<triple>`/`CXXFLAGS_<triple>` to
  `-fno-unwind-tables -fno-asynchronous-unwind-tables` (+ `-fno-exceptions`
  for CXX) for `aarch64_unknown_linux_musl` and
  `x86_64_unknown_linux_musl`. panic=abort already keeps rustc from
  emitting unwind tables for workspace crates, but every C dep compiles
  with toolchain defaults. Both C-build frontends honour the env vars —
  the cc crate reads them directly, and cmake-rs merges them into its
  `-DCMAKE_C_FLAGS`/`-DCMAKE_CXX_FLAGS` args — so boring-sys, zstd-sys,
  libmimalloc-sys, ring and blake3 all compile table-free with no
  wrapper scripts or vendored patches (`flags.make` and per-object
  section scans verified). Measured: **−163,272 B on aarch64-musl**
  (8,290,952 → 8,127,680; per section: .eh_frame −117.6 KB,
  .eh_frame_hdr −25.2 KB, .gcc_except_table −12.4 KB, plus ~7.8 KB of
  dead landing-pad `.text`), **−170,312 B on x86_64-musl**
  (10,054,968 → 9,884,656; .eh_frame −126.6 KB, .eh_frame_hdr
  −25.7 KB, .gcc_except_table −11.5 KB).

Dropping `legacy` is a deliberate rejection boundary whose blast radius
is narrower than the version list suggests. A legacy frame could only
ever decompress on the streaming paths — an `MRS!`-wrapped payload, or
a whole-file upstream `.mrs` opened by `UpstreamRuleSetReader`
(convert-ruleset) — and `ZSTD_decompressLegacyStream` accepts just
v0.4–v0.7, answering v0.1–v0.3 with `version_unsupported`; every other
entry point (rule_set's `ZSTD_MAGIC` dispatch, geosite's `MRS!`/`.dat`
split) refused the bytes before any decode. What the follow-up changes
is the diagnosis: `mrs_parser::legacy_zstd_version` sniffs the first
frame's magic ahead of the decoder at every entry point (`FD 2F B5 1E`
for v0.1, which wrote the word big-endian; `NN B5 2F FD` for
v0.2–v0.7), so all seven versions report "unsupported legacy zstd
frame (v0.N, pre-1.0 format); regenerate the file with a current zstd
version" instead of a bare "unknown frame descriptor" or a
format-mismatch — a legacy frame later in a concatenated stream still
takes the generic error. No public mrs/geosite feed ships pre-0.8
frames, so the reachable surface stays private/archived rulesets.
Failure handling is unchanged per surface: an HTTP provider's payload
defect — including the on-disk cache offline `-t` parses without
fetching, so a green `-t` proves nothing about the remote body —
registers the provider empty in both modes (recorded in the logbook);
a local `file:`/`inline:` payload defect is a config defect, rejected
under `strict` and dropping the provider under lenient; a geosite DB
logs an error and loads as absent. Nothing crashes and nothing
degrades silently.

The combined head-of-branch result is 8,002,048 B — the aarch64
`minimal` cap is unchanged and now has ~377 KiB of headroom.

Residual unwind data (~1.1 MiB on aarch64: .eh_frame 893 KB +
.eh_frame_hdr 276 KB + .gcc_except_table 9 KB) is **not** C-side and
these flags cannot reach it: prebuilt std-family rlib objects ship
.eh_frame (locally compiled workspace rlibs emit none — panic=abort is
already effective there), and zig's bundled musl objects keep theirs.
Removing that needs `-Zbuild-std` (nightly — the workspace pins stable)
or upstream zig changes; post-link `objcopy --remove-section` is not a
workaround because the payload lives inside `PT_LOAD` segments (the
file shrank by only 232 B in a direct experiment). `RUSTFLAGS=
-Cforce-unwind-tables=no` was also verified a no-op here — the Rust
side already emits nothing.

One debugging trade-off is accepted with the flag trim: musl C objects
ship no unwind tables, so a crash inside boringssl/zstd/ring/blake3
cannot be walked by DWARF unwind — a debugger may still reconstruct a
partial backtrace via frame-pointer/prologue heuristics, but a complete
trace needs a rebuild that keeps the unwind tables and debug symbols
(e.g. via the packager opt-out in `docs/benchmarks/binary-size.md`).

## Addendum (2026-11-22): `ss-obfs` returns to `minimal`

The 2026-11-21 addendum pruned both `ss-obfs` and `ss-v2ray-plugin` out of
`minimal` to restore the 8 MiB cap; the C-dep unwind-table + zstd trims
that landed the same day bought back ~289 KB. Operator demand for the
dominant SIP003 transport makes `obfs` worth that headroom, so `minimal`
now carries `ss-obfs` (`ss + meow-transport/simple-obfs`) again while
`ss-v2ray-plugin` and the heavier plugins stay out.

Measured on the reference host (zigbuild, same release profile):
**8,213,192 B** — 175,416 B under the 8,388,608 B cap; per §6 the cap is
unchanged, only the bundle contents moved.

Consequences:

- `minimal` (`ss` + `ss-obfs` + `trojan` + `dns-server` +
  `listener-mixed`) accepts `plugin: obfs`/`simple-obfs`/`obfs-local`
  nodes again; `plugin: v2ray-plugin` keeps the dead-placeholder +
  feature-named dial error (`--features ss-v2ray-plugin`).
- `full`/`default` are unchanged — both features were already bundled
  there.

## Addendum (2026-11-30): aarch64 `minimal` cap raised to 8.5 MiB — §6 amendment for `dns.respect-rules` (#1014)

The first §6 amendment that moves a cap rather than the bundle. The
feature: `dns.respect-rules` (#1014), mihomo's `DnsRespectRules` — untagged
`nameserver`/`fallback`/`nameserver-policy` entries dial through the rule
engine, so `GEOIP,CN,DIRECT` keeps a domestic resolver on the local link
while `8.8.8.8` rides a node.

**Measurements.** aarch64-unknown-linux-musl `minimal`, stripped, CI's
zig-0.13.0 zigbuild leg: `main` (`acb7ab24`) 8,386,464 B — 2,144 B of
headroom; the feature branch's merge result 8,402,272 B — 13,664 B over
the 8 MiB cap, a +15,808 B delta. The x86_64-gnu minimal A/B measures the
same feature at +29,280 B. Symbol attribution (`nm -S` on unstripped
builds) spreads the cost across `parse_dns`, the unfenced proxy-server
resolution path, `RulesDialer` and the client's UDP dial: no single blob,
so trimming the feature itself under the cap is not realistic — the
+15,808 B delta exceeds the 2,144 B of headroom by 13,664 B however it
is spent.

**Why the cap moves this time.** Every earlier addendum held the 8 MiB
number and paid for growth out of dead weight: psl (−570,176 B), zstd's
legacy decoders plus the C-side unwind tables (−288,904 B), the SIP003
plugin split. That well is dry — the residual unwind payload lives in
prebuilt std-family rlib objects, reachable only with nightly
`-Zbuild-std`, which the pinned stable toolchain rules out, and the
remaining candidates all excise live functionality: the regex unicode tables (a matching-semantics
divergence from Go's RE2), the proxy-provider stack §1 assumed was gated
but never was (a bundle surgery that deserves its own amendment), DoH/DoT
upstreams (a regression on exactly the routers this profile serves).
Feature-gating `respect-rules` itself out of `minimal` fails the same
test: rule-routed DNS is the embedded use case the profile exists for.

**Why aarch64 can absorb it.** 8 MiB is the one cap in the §2 table not
derived from hardware: mipsel's 7 MiB is the 16 MiB-flash budget, while
aarch64's rationale (§2) is headroom discipline on devices with ≥ 64 MiB
storage. 8.5 MiB changes nothing about which devices the binary fits; it
re-states the discipline the number was actually encoding.

**New number.** Applying the WireGuard addendum's rounding rule — the
measured delta rounded up to the nearest 512 KiB — 8,388,608 + 524,288 =
**8,912,896 B (8.5 MiB)**. `build.yml`'s `minimal_budget_bytes` moves
with it, keeping the PR gate and the release gate on one value. mipsel's
hardware-derived 7 MiB and both `default` caps are unchanged. The
x86_64 `minimal` table row is also unchanged: it carries no gate
(`minimal_budget_bytes: 0`), and its measured minimal already exceeds
8 MiB — a pre-existing divergence this amendment does not take on.

**Ratchet note.** The honest direction for this number is down, not up:
a future bundle trim — the never-landed proxy-provider gating is the
largest documented candidate — should recover it through §6's reduction
path rather than leave the headroom parked.

## Addendum (2026-12-29): host build-path stripping and `test.yml`/`build.yml` parity

On 2026-12-29 (`7e159012`), Alpha's `build.yml` minimal leg tripped the
8.5 MiB hard cap (`8,913,440 B > 8,912,896 B`) even though `test.yml`'s
`size` job passed on the exact same commit (`8,909,408 B`). The two jobs
differed in `CARGO_TARGET_DIR` (`target/minimal` vs `target`) and
`MEOW_VERSION_SUFFIX` (`-alpha+<sha7>` vs empty); `boring-sys` compiles
BoringSSL out of `$OUT_DIR/boringssl/` and `OPENSSL_PUT_ERROR` embeds
`__FILE__`, so `/minimal` in `OUT_DIR` pushed `.relro_padding` across a
4 KiB boundary (`+4,096 B` on three consecutive commits).

Rather than raise the cap, two mechanism-level changes fix both the
drift and the underlying path bloat (exact A/B numbers in
`docs/benchmarks/binary-size.md`):

- `.cargo/config.toml` appends `-Wno-builtin-macro-redefined
  -D__FILE__=__FILE_NAME__` to the musl `CFLAGS_<triple>`/`CXXFLAGS_<triple>`
  entries, replacing full `$OUT_DIR` paths in C/C++ deps with bare source
  basenames (**−20,480 B** on `aarch64-musl` minimal, invariant to
  `CARGO_TARGET_DIR`).
- `build.yml` (POSIX host legs) and `test.yml`'s `size` job share the
  same `--remap-path-prefix` `RUSTFLAGS` (configured before `rust-cache`)
  stripping `$CARGO_HOME/registry/src` and `$PWD` (**−36,992 B** more,
  **−57,472 B** combined on `rustc 1.100.1`), and `test.yml`'s `size` job
  mirrors `build.yml` / `alpha.yml`'s `CARGO_TARGET_DIR: target/minimal`
  and alpha-length `MEOW_VERSION_SUFFIX`.

The 8.5 MiB hard cap is unchanged.

## References

- `docs/roadmap.md` §M2 items 3 + 5 — pinned by this ADR.
- `docs/vision.md` §M2 goal 3.
- [ADR-0001](0001-meow-transport-crate.md) §5 — the feature-flag
  scheme this ADR's profiles consume.
- [ADR-0006](0006-m2-benchmark-methodology.md) §5 — the default-build
  size row vs Go; this ADR's §2 absolute cap complements it.
- [ADR-0008](0008-m2-allocator-audit.md) §2 — allocator choice drives
  part of the §3 build discipline.
- `crates/meow-bench/src/bench_binary_size.rs` — existing
  file-size-via-`metadata().len()` measurement; reuse in CI gate.
- `docs/ci-status.md` — CI baseline this ADR's release workflow lands
  into.
