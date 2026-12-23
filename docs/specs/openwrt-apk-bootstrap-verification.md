# Spec: Cryptographically Verified Dynamic `apk-tools` v3 Bootstrap & Coverage Subprocess Timeout Hardening

Status: Implemented
Owner: pm
Related: `openwrt/install-apk-tools.sh`, `openwrt/build-apk.sh`, `tests/test_openwrt_apk.sh`, `crates/meow-app/tests/offline_config_test.rs`

## Problem Statement

1. **Fragile rolling filename pin in `openwrt/install-apk-tools.sh`:**
   `openwrt/install-apk-tools.sh` previously hardcoded a concrete `APK_TOOLS_VERSION` (`3.0.8-r0` → `3.0.9-r0` → `3.0.11-r0` → `3.0.12-r0`) and per-archive SHA-256 against `https://dl-cdn.alpinelinux.org/alpine/v3.24/main/<arch>/apk-tools-static-<ver>.apk`. Because Alpine's repository directories retain only the latest package revision and delete superseded `.apk` files immediately (moving from `3.0.12-r0` to `3.0.15-r0`), every cold-cache CI run (`test.yml` `openwrt-apk`, `alpha.yml`, and `tag-release.yml` → `release.yml` for `v0.33.2`) failed with `curl: (22) The requested URL returned error: 404` as soon as upstream rebuilt `apk-tools`.
2. **`llvm-cov` cold-start timeout in `crates/meow-app/tests/offline_config_test.rs`:**
   `coverage.yml` runs `cargo llvm-cov --workspace --all-features`, which executes multi-threaded `cargo test` against a coverage-instrumented `meow` binary. Launching four concurrent `meow -t` subprocesses cold on shared 4-vCPU runners occasionally took ~10.3 s (due to instrumented binary paging and `.profraw` flush overhead), tripping the 10 s subprocess wrapper timeout on the first batch while subsequent tests completed in 2–4 s.

## Design & Security Contract

### 1. Signed `APKINDEX` Discovery & 4-Link Package Verification (`openwrt/install-apk-tools.sh`)

Replace the rolling filename/SHA-256 pin with Alpine's own cryptographic repository trust root while keeping the CLI contract (`install-apk-tools.sh <dir>`) and warm-cache short-circuit (`<dir>/apk --version` matching `^apk-tools 3\.`) unchanged:

1. **Pinned Architecture-Scoped Alpine Release Signing Public Keys:**
   Embed the official Alpine `x86_64` (`alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub`) and `aarch64` (`alpine-devel@lists.alpinelinux.org-616ae350.rsa.pub`) RSA-4096 public keys directly in `openwrt/install-apk-tools.sh`, bound strictly to the host architecture (`uname -m`) so cross-architecture substitution is rejected.
2. **Mirror Failover:**
   Fetch from `ALPINE_MIRRORS` (defaulting to `https://dl-cdn.alpinelinux.org/alpine` with automatic fallback to `https://mirrors.edge.kernel.org/alpine` and `https://uk.alpinelinux.org/alpine`). Because trust is anchored in offline RSA signatures and signed digests rather than TLS transport alone, mirror failover preserves identical security guarantees.
3. **4-Link Cryptographic Verification Chain (`python3` stdlib + `openssl dgst`):**
   - **Link 1 — `APKINDEX.tar.gz` Signature:** Split `APKINDEX.tar.gz` into exact concatenated gzip streams (`zlib`), require exactly 2 streams (`[sig_tar_gz, index_tar_gz]`), extract `.SIGN.RSA.<keyname>` (SHA-1) or `.SIGN.RSA256.<keyname>` (SHA-256) matching the pinned architecture key name, and verify the signature over the raw `index_tar_gz` bytes via `openssl dgst`.
   - **Link 2 — `apk-tools-static` Version & Control-Hash Binding:** Parse `APKINDEX` from the verified `index_tar_gz`, locate `P:apk-tools-static`, validate `V:<ver>` matches `^3\.[0-9]+\.[0-9]+(_[a-z0-9]+)?-r[0-9]+$` (pinning major version `3` for `apk mkpkg` / ADB compatibility and rejecting path/shell metacharacters), and record `C:Q1<base64(sha1)>`.
   - **Link 3 — `.apk` Control Stream Binding & RSA Signature:** Download `apk-tools-static-<ver>.apk`, split into exact concatenated gzip streams requiring `[sig_tar_gz, ctrl_tar_gz, data_tar_gz]`, verify `Q1 + base64(SHA-1(ctrl_tar_gz))` equals `C:` from the signed `APKINDEX` (preventing rollback/replay of older signed packages), verify `sig_tar_gz`'s RSA signature over `ctrl_tar_gz` against the pinned architecture key, and parse `.PKGINFO` in `ctrl_tar_gz` asserting `pkgname = apk-tools-static`, `pkgver = <ver>`, `arch = <arch>`, and 64-hex `datahash`.
   - **Link 4 — Data Stream SHA-256 & Isolated Binary Extraction:** Verify `SHA-256(data_tar_gz) == datahash`, extract `sbin/apk.static` exclusively from `data_tar_gz` (never feeding unverified bytes to `tar`), stage with `chmod 0755`, atomically rename into `<dir>/apk`, and assert `<dir>/apk --version` reports `apk-tools 3.*`.

### 2. Offline Subprocess Timeout Headroom (`crates/meow-app/tests/offline_config_test.rs`)

Consolidate the six 10 s `meow -t` / `meow install` subprocess execution timeouts into `const OFFLINE_CMD_TIMEOUT: Duration = Duration::from_secs(30)`. Every network-isolation test pairs subprocess exit with a non-blocking `WouldBlock` assertion on an unaccepted loopback `TcpListener` / unanswered `UdpSocket`, so raising the process-completion ceiling from 10 s to 30 s absorbs `llvm-cov` parallel startup overhead without weakening any offline guarantee.

## Verification Plan

1. **Linux `x86_64` Cold/Warm & Tamper Verification:**
   - Cold-cache execution of `openwrt/install-apk-tools.sh` downloads `APKINDEX.tar.gz` and `apk-tools-static`, verifies all 4 cryptographic links, and installs a working `apk` v3 binary (`apk mkpkg`, `apk verify`, `apk adbdump`).
   - Warm-cache re-execution exits `0` immediately without network I/O.
   - Negative tests confirm deterministic non-zero rejection on tampered `APKINDEX` bytes, tampered `.apk` control/data stream bytes, or mismatched architecture signing key.
2. **Offline Config & Workspace Gates:**
   - `bash -n openwrt/install-apk-tools.sh`
   - `cargo fmt --all -- --check`, `cargo clippy -p meow-app --test offline_config_test -- -D warnings`, and `cargo test -p meow-app --test offline_config_test`.
   - CI `openwrt-apk` job in `test.yml` (whose cache key hashes `openwrt/install-apk-tools.sh`, forcing a live cold-cache run in CI).
