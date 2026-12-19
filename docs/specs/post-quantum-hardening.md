# Post-Quantum Transport & Config Hardening (Issue #1194)

Status: Implemented  
Scope: `meow-transport`, `meow-listener`, `meow-config`, `docs/`, `website/`

## 1. Problem Statement & Scope

Post-quantum (`X25519MLKEM768` / `0x11ec` and WireGuard Noise_IK PSK) support on `main` had four correctness, configuration, hygiene, and test-coverage gaps:

1. **Inbound REALITY `require-x25519mlkem768: true` bypass under default `mimic.mode: dial-first`**:
   - A hybrid REALITY client offers both `X25519MLKEM768` (`0x11ec`) and standalone `X25519` (`0x001d`) in `supported_groups` and `key_share` (standalone `X25519` is used for static REALITY authentication).
   - `RealityServer::validate_hello` enforced `require_x25519_mlkem768` when computing `local_key_group`, which protected `mimic.mode: off` (`RealityServer::complete_handshake`).
   - However, `VerifiedHello::into_mirror_upload` dropped `local_key_group` and did not carry `require_x25519_mlkem768` into `AuthenticatedMirrorContext`. When `dest` selected classical `X25519`, `TargetFlightScanner` (`parse_template_server_hello`) verified only that the client had offered `X25519` and `prepare_mirrored_flight_context` completed an authenticated REALITY session using pure classical `X25519`.
2. **Fail-open parsing on non-boolean `reality-opts.support-x25519mlkem768`**:
   - `support-x25519mlkem768` defaults to `true` when omitted or `null`, but non-boolean values (e.g. `"yes"`, `"true"`, `1`) evaluated `value.as_bool().unwrap_or(false)` and silently disabled the hybrid key share instead of failing config validation like `mldsa65-verify` and inbound `require-x25519mlkem768`.
3. **Inbound vs. outbound WireGuard PSK field naming in `docs/wireguard.md`**:
   - Outbound `proxies: type: wireguard` parses `pre-shared-key`, whereas inbound `listeners: type: wireguard -> peers:` (`RawWgPeer`) parses `preshared-key` (single hyphen) and warn-ignores unknown keys into `RawWgPeer::extra` (leaving the peer PSK at 32 zero bytes). `docs/wireguard.md` inaccurately stated that inbound `peers:` used the same `pre-shared-key` spelling.
4. **Transport comment hygiene, zeroization, ClientHello sizing, and pure-Rust PQ coverage**:
   - `FingerprintParams::curves_list` and `TlsConfig::curves` doc comments still claimed only unversioned `chrome` and `firefox` led with `X25519MLKEM768`, omitting `safari`, `ios`, and `edge`.
   - `crates/meow-transport/tests/shadow_tls_test.rs` (`client_layer`) manually pinned `cfg.curves = Some("X25519:P-256:P-384")` for v2 rather than exercising production `cfg.strip_hybrid_pq = true` with `cfg.curves = None` across hybrid profiles.
   - `crates/meow-transport/src/restls/tls13.rs` had a misplaced `/// The 1.3 CV gate...` doc comment, under-sized ClientHello / `key_share` buffers causing repeated heap reallocations and copies of the 1216-byte hybrid share, unwrapped ephemeral scalar / KEM shared-secret buffers (not using `zeroize::Zeroizing`), no `kex` handshake completion debug log in `drive_tls13`, and no pure-Rust in-tree `X25519MLKEM768` end-to-end handshake tests in `restls_e2e.rs` or `jls_e2e.rs`.

## 2. Inbound REALITY `require-x25519mlkem768` Contract Across v1 & v2

### 2.1 Data Model & Invariant Propagation

- `VerifiedHello` retains `pub(crate) require_x25519_mlkem768: bool` stamped from `RealityServerInner::require_x25519_mlkem768` during `RealityServer::verify_hello`.
- `AuthenticatedMirrorContext` carries `pub(crate) require_x25519_mlkem768: bool`, populated by `VerifiedHello::into_mirror_upload` (and test helper `mirror_context_for_test`).
- Packing: `AuthenticatedMirrorContext` already contains five adjacent `bool` fields; adding `require_x25519_mlkem768: bool` occupies existing alignment padding with zero struct byte growth and zero heap allocations.

### 2.2 Enforcement Points in `reality_mirror`

1. **Client entrance profile (`mirror_profile_context`)**:
   - When `context.require_x25519_mlkem768` is `false`, either a usable `GROUP_X25519` or a usable `GROUP_X25519_MLKEM768` share satisfies group admission.
   - When `context.require_x25519_mlkem768` is `true`, classical `GROUP_X25519` is disregarded for admission; absence of a usable `GROUP_X25519_MLKEM768` share returns `Err(MirrorClientProfileError::NoUsableGroup)`.
2. **Target ServerHello template validation (`parse_template_server_hello`)**:
   - If `verified.require_x25519_mlkem768 && group != GROUP_X25519_MLKEM768`, template parsing returns `Err(MirrorTemplateError::UnsupportedGroup)` before accepting the ServerHello.
   - In `TargetFlightScanner`, `MirrorTemplateError::UnsupportedGroup` maps via `cover_reason_for_template_error` to `MirrorCoverReason::UnsupportedGroup` and `vless_mimic::CoverReason::UnsupportedGroup` (`unsupported_group`).
   - Consequently, under `mimic.mode: dial-first`, if an authenticated hybrid client reaches a cover `dest` that selects classical `X25519`, `vless_mimic` rejects mirroring pre-commit and hands the already-dialed target socket and buffered bytes seamlessly to the cover relay — never downgrading to a classical `X25519` REALITY session and never falling back to a local v1 handshake.
3. **Flight preparation defense-in-depth (`prepare_mirrored_flight*`)**:
   - Before generating or encapsulating any ephemeral key exchange (`random_ephemeral_exchange` / `resolve_test_crypto`), template-to-context binding validates both `verified.session_id == template.client_session_id` and `!verified.require_x25519_mlkem768 || template.group == GROUP_X25519_MLKEM768`, returning `Err(TransportError::Tls(...))` on any mismatch.

### 2.3 Operational Requirement for `dest`

Under `mimic.mode: dial-first` with `require-x25519mlkem768: true`, the configured cover `dest` must itself negotiate `X25519MLKEM768` (`0x11ec`) in TLS 1.3; otherwise every connection is diverted to cover as `unsupported_group`. Operators targeting a classical-only `dest` while requiring `X25519MLKEM768` must either pick a hybrid-capable `dest` or explicitly configure `mimic: { mode: off }`.

## 3. Outbound Config & WireGuard Documentation Contracts

### 3.1 `reality-opts.support-x25519mlkem768`

| Input | Parsed Result |
| --- | --- |
| Omitted or `null` | `Ok(true)` |
| `true` | `Ok(true)` |
| `false` | `Ok(false)` |
| Any non-boolean value (`"true"`, `"yes"`, `1`, `0`, list, map) | Hard error: `"vless: reality-opts.support-x25519mlkem768 must be a boolean"` |

Static `proxies:` configs reject invalid nodes at load/`-t`; subscription/provider parsers skip invalid nodes with a diagnostic warning via existing per-node error handling rather than silently stripping post-quantum key shares.

### 3.2 WireGuard PSK Key Naming

- Outbound `proxies: - type: wireguard` uses `pre-shared-key`.
- Inbound `listeners: - type: wireguard -> peers:` uses `preshared-key` (matching `wg(8)` and `RawWgPeer`).
- `docs/wireguard.md` explicitly calls out the `preshared-key` spelling on inbound `peers:` entries so operators do not accidentally configure `pre-shared-key` on an inbound peer (which lands in `RawWgPeer::extra` as an ignored unknown field).

## 4. Transport Hygiene, Zeroization & Pure-Rust PQ Verification

1. **uTLS curve-list documentation (`boring_backend.rs`, `tls.rs`)**:
   - Document accurately that unversioned `chrome`, `firefox`, `safari`, `ios`, and `edge` (and therefore `random`) all lead with `X25519MLKEM768`, while version-pinned historical parrots (`chrome120`, `firefox120`, `safari16`, `ios14`, `edge85`) and `android` remain on classical groups.
2. **shadow-tls v2 test parity (`shadow_tls_test.rs`)**:
   - `client_layer` sets `cfg.strip_hybrid_pq = version == 2` and leaves `cfg.curves = None` (matching `meow_proxy::shadow_tls_plugin::tls_config_for`), with e2e coverage across hybrid fingerprints (`chrome`, `firefox`, `safari`, `random`) verifying `0x11ec` removal and classical tail preservation (e.g. `firefox` retaining `P-521` `0x0019`).
3. **`restls` / `jls` shared TLS 1.3 driver (`crates/meow-transport/src/restls/tls13.rs`)**:
   - Enable `dep:zeroize` under the `restls` Cargo feature in `crates/meow-transport/Cargo.toml` (already an optional workspace dependency of `meow-transport`; zero `Cargo.lock` change).
   - Wrap ephemeral X25519 private scalars (`x25519_keypair`, `Ecdhe::X25519`, `Ecdhe::Hybrid.x25519`), constant-time-checked X25519 ECDH outputs (`x25519_shared`), ML-KEM decapsulated secrets (`pq`), combined ECDHE/KEM shared secrets (`KeyShare::agree` -> `Zeroizing<Vec<u8>>`), HKDF handshake/application secrets (`HandshakeKeys`, `Tls13Outcome`), and `finished_key` in `zeroize::Zeroizing`, and transfer `shares: Vec<KeyShare>` by value into `drive_tls13` so all four ephemeral private keys and `shared_secret` are dropped and zeroized immediately after `HandshakeKeys::derive` before entering the encrypted server-flight read loop.
   - Eliminate intermediate reallocations and multi-copy buffers in `build_client_hello` (plus `server_name_ext` and `alpn_ext`, tightening `server_name` length validation to `u16::MAX - 3` and `alpn` list length to `u16::MAX`): pre-compute the exact wire byte length and serialize the ~1.6 KiB hybrid ClientHello into a single `Vec::with_capacity(exact_cap)` allocation (`hello.len() == hello.capacity()`), patching the 2-byte extensions length and 3-byte `u24` handshake length in place.
   - Emit a `tracing::debug!(kex = tls13_group_name(parsed.key_share_group), cipher_suite = format_args!("0x{:04x}", parsed.cipher_suite), "tls13 handshake complete")` log line upon handshake completion in `drive_tls13`.
   - Move the `/// The 1.3 CV gate...` doc comment to `cv_schemes_are_offered_minus_v15`.
   - Add pure-Rust in-tree end-to-end `X25519MLKEM768` handshake and data-path tests in both `restls_e2e.rs` (against a real loopback `tokio_boring` TLS 1.3 cover server restricted to `X25519MLKEM768`) and `jls_e2e.rs` (encapsulating against the client's `0x11ec` `X25519MLKEM768` key share via `boring::mlkem` + `x25519_dalek`).
