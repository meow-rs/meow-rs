# Cross-Protocol Security & Correctness Hardening

Records the security and correctness contracts enforced across non-Shadowsocks protocols, shared transports, inbound listeners, and cross-protocol configuration parsing (following the VLESS, WireGuard, and Shadowsocks hardening series).

## Batch 1 — Config Containment, Fail-Closed TLS Policy & Secret Redaction

1. **Path containment for `geodata.*-path` and `external-ui`**:
   - `geodata.{mmdb-path, asn-path, geosite-path}` and `external-ui` resolve through `safe_path::resolve_contained` anchored to the active `cache_dir` / `resolved_home_dir()` (honoring `SAFE_PATHS` and `SKIP_SAFE_PATH_CHECK`).
   - `PUT /configs` validates both `external-ui` and `geodata` paths before persistence or download.
   - GeoIP MMDB fallback reads in `dns_parser` use `O_NONBLOCK`, post-open `fstat` regular-file checks, and a 128 MiB cap (`MAX_MMDB_FILE_BYTES`).
   - `read_tls_identity_file` verifies `file.metadata()?.is_file()` on the opened file descriptor (no stat-to-open TOCTOU).
   - `safe_path::resolve_home_contained` redacts its input in both warning and error messages.
2. **Fail-closed TLS security policies & strict booleans**:
   - `trojan`, `vmess`, `http`, and `socks5` reject unimplemented TLS policy fields (`fingerprint`, `cert-fingerprint`, `ca`, `ca-str`, `certificate`, `private-key`, `reality-opts`, plus `client-fingerprint`/`alpn` on `http`/`socks5`) instead of silently downgrading to unverified TLS.
   - `trojan` honors `alpn` and `client-fingerprint` (`global-client-fingerprint`); `http` and `socks5` honor `sni`/`servername` when `tls: true`.
   - `tls`, `skip-cert-verify`, `udp`, and `fast-open` reject non-boolean non-null YAML values.
   - `hysteria2` rejects non-string `fingerprint`, rejects `cert-fingerprint`/`ca`/`ca-str`, and accepts only `sha256=`, `sha256:`, or `SHA256 Fingerprint=` prefixes consistently across parser and runtime.
   - `vmess://` and `trojan://` share links fail closed on unsupported `tls`/`security` modes (`reality`) and unsupported certificate pins, and filter empty `alpn` entries.
3. **Credential redaction**:
   - `AnytlsListenerConfig`, `AnytlsUser`, and Hysteria2 config/obfs structs implement manual redacting `Debug`.
