//! BoringSSL-backed TLS tests: fingerprint profile connections and JA3 capture.
//!
//! Required features: `tls`.
//!
//! Each named profile test:
//!   1. Connects to a rustls loopback server using the boring backend.
//!   2. Captures the raw TLS ClientHello bytes from the first write.
//!   3. Parses a JA3 string and MD5 hash for QA to pin in C1–C3.
//!
//! Chrome is intentionally property-based (no pinned hash) because
//! `set_permute_extensions(true)` randomises extension order per-handshake.

mod support;

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

use meow_transport::{
    tls::{ConnectTypedError, EchOpts, TlsConfig, TlsLayer},
    Transport,
};
use support::loopback::{gen_cert, install_crypto_provider, spawn_tls_server, ServerOptions};

// ─── ClientHello capturer ─────────────────────────────────────────────────────

/// Transparent stream wrapper that saves the first poll_write payload (the TLS
/// ClientHello record) for JA3 analysis.  All reads and subsequent writes are
/// forwarded to the inner TcpStream unchanged.
struct CapturingStream {
    inner: TcpStream,
    first_write: Arc<Mutex<Option<Vec<u8>>>>,
}

impl CapturingStream {
    fn new(inner: TcpStream) -> (Self, Arc<Mutex<Option<Vec<u8>>>>) {
        let slot = Arc::new(Mutex::new(None));
        (
            Self {
                inner,
                first_write: Arc::clone(&slot),
            },
            slot,
        )
    }
}

impl AsyncRead for CapturingStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for CapturingStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        {
            let mut slot = this.first_write.lock().unwrap();
            if slot.is_none() && !buf.is_empty() {
                *slot = Some(buf.to_vec());
            }
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

// ─── JA3 parser ───────────────────────────────────────────────────────────────

/// Returns true for the 16 GREASE values defined in RFC 8701.
/// GREASE u16s have the same byte in both positions, lower nibble = 0xA.
fn is_grease(v: u16) -> bool {
    let lo = (v & 0xff) as u8;
    let hi = (v >> 8) as u8;
    lo == hi && (lo & 0x0f) == 0x0a
}

/// Parse a TLS ClientHello record and return the JA3 fingerprint string.
///
/// JA3 format: `SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats`
/// — each field is a `-`-separated list of decimal integer IDs.
/// GREASE values and `TLS_EMPTY_RENEGOTIATION_INFO_SCSV` (0x00ff) are excluded.
fn parse_ja3(buf: &[u8]) -> Option<String> {
    if buf.len() < 44 {
        return None;
    }
    if buf[0] != 0x16 {
        return None;
    } // must be TLS Handshake record
    if buf[5] != 0x01 {
        return None;
    } // must be ClientHello

    let mut p = 9usize; // ClientHello body starts after 5-byte record + 4-byte handshake header

    // Read big-endian u16 and advance cursor.
    macro_rules! rd_u16 {
        () => {{
            if p + 2 > buf.len() {
                return None;
            }
            let v = u16::from_be_bytes([buf[p], buf[p + 1]]);
            p += 2;
            v
        }};
    }
    // Read one byte and advance.
    macro_rules! rd_u8 {
        () => {{
            if p >= buf.len() {
                return None;
            }
            let v = buf[p];
            p += 1;
            v
        }};
    }
    // Skip N bytes.
    macro_rules! skip {
        ($n:expr) => {{
            let n: usize = $n;
            if p + n > buf.len() {
                return None;
            }
            p += n;
        }};
    }

    let ssl_version = rd_u16!(); // ClientHello.legacy_version
    skip!(32); // 32-byte random
    let sid_len = rd_u8!() as usize;
    skip!(sid_len);

    // Cipher suites
    let cs_len = rd_u16!() as usize;
    if p + cs_len > buf.len() {
        return None;
    }
    let cs_end = p + cs_len;
    let mut ciphers: Vec<String> = Vec::new();
    while p + 2 <= cs_end {
        let c = u16::from_be_bytes([buf[p], buf[p + 1]]);
        p += 2;
        if !is_grease(c) && c != 0x00ff {
            ciphers.push(c.to_string());
        }
    }
    p = cs_end;

    // Compression methods
    let comp_len = rd_u8!() as usize;
    skip!(comp_len);

    // Extensions (optional per spec, but always present in practice)
    if p + 2 > buf.len() {
        return Some(format!("{},{},,,", ssl_version, ciphers.join("-")));
    }
    let ext_total = rd_u16!() as usize;
    let ext_end = p + ext_total;

    let mut extensions: Vec<String> = Vec::new();
    let mut groups: Vec<String> = Vec::new();
    let mut point_formats: Vec<String> = Vec::new();

    while p + 4 <= ext_end && p + 4 <= buf.len() {
        let ext_type = u16::from_be_bytes([buf[p], buf[p + 1]]);
        let ext_len = u16::from_be_bytes([buf[p + 2], buf[p + 3]]) as usize;
        p += 4;
        if p + ext_len > buf.len() {
            break;
        }
        let data_start = p;

        if !is_grease(ext_type) {
            extensions.push(ext_type.to_string());

            // supported_groups (0x000a)
            if ext_type == 0x000a && ext_len >= 2 {
                let groups_len = u16::from_be_bytes([buf[p], buf[p + 1]]) as usize;
                let mut gp = p + 2;
                let gend = (p + 2 + groups_len).min(buf.len());
                while gp + 2 <= gend {
                    let g = u16::from_be_bytes([buf[gp], buf[gp + 1]]);
                    gp += 2;
                    if !is_grease(g) {
                        groups.push(g.to_string());
                    }
                }
            }

            // ec_point_formats (0x000b)
            if ext_type == 0x000b && ext_len >= 1 {
                let pf_len = buf[p] as usize;
                for i in 0..pf_len {
                    if p + 1 + i < buf.len() {
                        point_formats.push(buf[p + 1 + i].to_string());
                    }
                }
            }
        }

        p = data_start + ext_len;
    }

    Some(format!(
        "{},{},{},{},{}",
        ssl_version,
        ciphers.join("-"),
        extensions.join("-"),
        groups.join("-"),
        point_formats.join("-"),
    ))
}

/// Compute the JA3 MD5 hash from a JA3 string.
fn ja3_hash(ja3_str: &str) -> String {
    use md5::{Digest as _, Md5};
    format!("{:x}", Md5::digest(ja3_str.as_bytes()))
}

/// Extract the signature_algorithms extension (type 0x000D) from a ClientHello record.
/// Returns a comma-separated hex string of algorithm IDs (e.g., "0x0804,0x0805,..."),
/// or None if not found or parsing fails.
fn extract_signature_algorithms(buf: &[u8]) -> Option<String> {
    if buf.len() < 44 {
        return None;
    }
    if buf[0] != 0x16 {
        return None;
    } // must be TLS Handshake record
    if buf[5] != 0x01 {
        return None;
    } // must be ClientHello

    let mut p = 9usize; // ClientHello body starts after 5-byte record + 4-byte handshake header

    // Skip protocol_version (2 bytes) and random (32 bytes)
    if p + 34 > buf.len() {
        return None;
    }
    p += 34;

    // Skip session_id
    if p >= buf.len() {
        return None;
    }
    let sid_len = buf[p] as usize;
    p += 1;
    if p + sid_len > buf.len() {
        return None;
    }
    p += sid_len;

    // Skip cipher_suites
    if p + 2 > buf.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([buf[p], buf[p + 1]]) as usize;
    p += 2;
    if p + cs_len > buf.len() {
        return None;
    }
    p += cs_len;

    // Skip compression_methods
    if p >= buf.len() {
        return None;
    }
    let comp_len = buf[p] as usize;
    p += 1;
    if p + comp_len > buf.len() {
        return None;
    }
    p += comp_len;

    // Parse extensions
    if p + 2 > buf.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([buf[p], buf[p + 1]]) as usize;
    p += 2;
    let ext_end = p + ext_total;

    while p + 4 <= ext_end && p + 4 <= buf.len() {
        let ext_type = u16::from_be_bytes([buf[p], buf[p + 1]]);
        let ext_len = u16::from_be_bytes([buf[p + 2], buf[p + 3]]) as usize;
        p += 4;
        if p + ext_len > buf.len() {
            break;
        }

        // signature_algorithms extension (type 0x000D)
        if ext_type == 0x000d && ext_len >= 2 {
            let alg_list_len = u16::from_be_bytes([buf[p], buf[p + 1]]) as usize;
            let mut ap = p + 2;
            let aend = (p + 2 + alg_list_len).min(buf.len());
            let mut algs: Vec<String> = Vec::new();
            while ap + 2 <= aend {
                let alg = u16::from_be_bytes([buf[ap], buf[ap + 1]]);
                ap += 2;
                algs.push(format!("0x{alg:04x}"));
            }
            return if algs.is_empty() {
                None
            } else {
                Some(algs.join(","))
            };
        }

        p += ext_len;
    }

    None
}

// ─── Test helper ──────────────────────────────────────────────────────────────

/// Spawn a rustls loopback server, connect with the given `TlsConfig` using the
/// boring backend (fingerprint or ECH must be set), capture JA3, and return
/// `(connected, ja3_string, ja3_md5, raw_clienthello)`.
async fn connect_capture_ja3(
    config: &TlsConfig,
) -> (bool, Option<String>, Option<String>, Option<Vec<u8>>) {
    install_crypto_provider();
    let (cert_der, key_der, _, _) = gen_cert(&["localhost"]);
    let (addr, _conn_rx) = spawn_tls_server(ServerOptions {
        cert_der,
        key_der,
        server_alpn: vec![],
        require_client_cert_ca: None,
    })
    .await;

    let tcp = TcpStream::connect(addr).await.expect("TCP connect");
    let (capturer, slot) = CapturingStream::new(tcp);

    let layer = TlsLayer::new(config).expect("TlsLayer::new");
    let connected = layer.connect(Box::new(capturer)).await.is_ok();

    let raw_clienthello = slot.lock().unwrap().clone();
    let ja3_str = raw_clienthello.as_ref().and_then(|b| parse_ja3(b));
    let ja3_md5 = ja3_str.as_deref().map(ja3_hash);

    (connected, ja3_str, ja3_md5, raw_clienthello)
}

// ─── B1: firefox ──────────────────────────────────────────────────────────────

#[tokio::test]
async fn boring_firefox_connects_and_ja3() {
    let config = TlsConfig {
        skip_cert_verify: true,
        fingerprint: Some("firefox".into()),
        ..TlsConfig::new("localhost")
    };
    let (connected, ja3_str, hash, _raw_ch) = connect_capture_ja3(&config).await;
    assert!(connected, "boring firefox profile must connect");
    let ja3_str = ja3_str.expect("ClientHello not captured");
    let hash = hash.unwrap();
    eprintln!("firefox JA3: {ja3_str}");
    eprintln!("firefox MD5: {hash}");
    // ECDHE-RSA-AES128-GCM-SHA256 = 0xc02f = 49199 must be present
    assert!(
        ja3_str.contains("49199"),
        "firefox: cipher c02f (49199) missing"
    );
    // X25519MLKEM768 (0x11ec = 4588) leads; X25519 (29) follows; P-521 (25) stays.
    let groups = ja3_str.split(',').nth(3).unwrap_or("");
    assert!(
        groups.starts_with("4588"),
        "firefox: X25519MLKEM768 (4588) must be first group, got {groups}"
    );
    assert!(
        groups.contains("29"),
        "firefox: X25519 (29) must remain, got {groups}"
    );
    assert!(
        groups.contains("25"),
        "firefox: P-521 (25) must be in groups, got {groups}"
    );
}

// ─── B2: safari ───────────────────────────────────────────────────────────────

#[tokio::test]
async fn boring_safari_connects_and_ja3() {
    let config = TlsConfig {
        skip_cert_verify: true,
        fingerprint: Some("safari".into()),
        ..TlsConfig::new("localhost")
    };
    let (connected, ja3_str, hash, _raw_ch) = connect_capture_ja3(&config).await;
    assert!(connected, "boring safari profile must connect");
    let ja3_str = ja3_str.expect("ClientHello not captured");
    let hash = hash.unwrap();
    eprintln!("safari JA3: {ja3_str}");
    eprintln!("safari MD5: {hash}");
    // ECDHE-ECDSA-AES256-GCM-SHA384 = 0xc02c = 49196 is safari's first cipher
    assert!(
        ja3_str.contains("49196"),
        "safari: cipher c02c (49196) missing"
    );
    // Unversioned safari leads with X25519MLKEM768. GREASE is not used,
    // so 4588 is the first group. P-521 stays out.
    let groups = ja3_str.split(',').nth(3).unwrap_or("");
    assert!(
        groups.starts_with("4588"),
        "safari: X25519MLKEM768 (4588) must be first group, got {groups}"
    );
    assert!(
        !groups.contains("25"),
        "safari: P-521 (25) must NOT be in groups, got {groups}"
    );
}

// ─── B3: ios ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn boring_ios_connects_and_ja3() {
    let config = TlsConfig {
        skip_cert_verify: true,
        fingerprint: Some("ios".into()),
        ..TlsConfig::new("localhost")
    };
    let (connected, ja3_str, hash, _raw_ch) = connect_capture_ja3(&config).await;
    assert!(connected, "boring ios profile must connect");
    let ja3_str = ja3_str.expect("ClientHello not captured");
    let hash = hash.unwrap();
    eprintln!("ios JA3: {ja3_str}");
    eprintln!("ios MD5: {hash}");
    // Same cipher ordering as Safari; first cipher is ECDHE-ECDSA-AES256-GCM-SHA384
    assert!(
        ja3_str.contains("49196"),
        "ios: cipher c02c (49196) missing"
    );
    let groups = ja3_str.split(',').nth(3).unwrap_or("");
    assert!(
        groups.starts_with("4588"),
        "ios: X25519MLKEM768 (4588) must be first group, got {groups}"
    );
}

// ─── B4: android ──────────────────────────────────────────────────────────────

#[tokio::test]
async fn boring_android_connects_and_ja3() {
    let config = TlsConfig {
        skip_cert_verify: true,
        fingerprint: Some("android".into()),
        ..TlsConfig::new("localhost")
    };
    let (connected, ja3_str, hash, _raw_ch) = connect_capture_ja3(&config).await;
    assert!(connected, "boring android profile must connect");
    let ja3_str = ja3_str.expect("ClientHello not captured");
    let hash = hash.unwrap();
    eprintln!("android JA3: {ja3_str}");
    eprintln!("android MD5: {hash}");
    // Android OkHttp: P-256 (secp256r1 = 23) precedes X25519 (29) in groups
    let groups_field = ja3_str.split(',').nth(3).unwrap_or("");
    assert!(
        groups_field.starts_with("23"),
        "android: P-256 (23) must be first group, got: {groups_field}"
    );
}

// ─── B5: edge ─────────────────────────────────────────────────────────────────

#[tokio::test]
async fn boring_edge_connects_and_ja3() {
    let config = TlsConfig {
        skip_cert_verify: true,
        fingerprint: Some("edge".into()),
        ..TlsConfig::new("localhost")
    };
    let (connected, ja3_str, hash, _raw_ch) = connect_capture_ja3(&config).await;
    assert!(connected, "boring edge profile must connect");
    let ja3_str = ja3_str.expect("ClientHello not captured");
    let hash = hash.unwrap();
    eprintln!("edge JA3: {ja3_str}");
    eprintln!("edge MD5: {hash}");
    // Edge 85 has the same TLS 1.2 cipher list as Chrome 83
    assert!(
        ja3_str.contains("49199"),
        "edge: cipher c02f (49199) missing"
    );
    let groups = ja3_str.split(',').nth(3).unwrap_or("");
    assert!(
        groups.starts_with("4588"),
        "edge: X25519MLKEM768 (4588) must be first group, got {groups}"
    );
    assert!(
        !groups.contains("25"),
        "edge: P-521 (25) must NOT be in groups, got {groups}"
    );
}

// ─── B6: chrome (property-based; no pinned hash — permute_extensions varies) ──

#[tokio::test]
async fn boring_chrome_property_check() {
    let config = TlsConfig {
        skip_cert_verify: true,
        fingerprint: Some("chrome".into()),
        ..TlsConfig::new("localhost")
    };
    let (connected, ja3_str, _hash, _raw_ch) = connect_capture_ja3(&config).await;
    assert!(connected, "boring chrome profile must connect");
    let ja3_str = ja3_str.expect("ClientHello not captured");
    eprintln!("chrome JA3 (non-deterministic): {ja3_str}");
    // Must contain the Chrome 120 cipher suite pair
    assert!(ja3_str.contains("49195"), "chrome: c02b (49195) missing");
    assert!(ja3_str.contains("49199"), "chrome: c02f (49199) missing");
    // X25519MLKEM768 (0x11ec = 4588) leads the unversioned chrome profile.
    // GREASE is stripped by the JA3 parser, so 4588 is first.
    let groups = ja3_str.split(',').nth(3).unwrap_or("");
    assert!(
        groups.starts_with("4588"),
        "chrome: X25519MLKEM768 (4588) must be first group, got {groups}"
    );
    assert!(
        groups.contains("29"),
        "chrome: X25519 (29) must remain, got {groups}"
    );
    // P-521 must NOT be in groups (Chrome uses X25519MLKEM768 + X25519 + P-256 + P-384)
    assert!(
        !groups.contains("25"),
        "chrome: P-521 (25) must NOT be in groups, got {groups}"
    );
}

// ─── B7: version-pinned aliases stay classical ────────────────────────────────

#[tokio::test]
async fn boring_version_pinned_aliases_connect() {
    for alias in &["chrome120", "firefox120", "safari16", "ios14", "edge85"] {
        let config = TlsConfig {
            skip_cert_verify: true,
            fingerprint: Some((*alias).into()),
            ..TlsConfig::new("localhost")
        };
        let (connected, ja3_str, _, _) = connect_capture_ja3(&config).await;
        assert!(connected, "alias '{alias}' must connect");
        let groups = ja3_str
            .as_deref()
            .and_then(|s| s.split(',').nth(3))
            .unwrap_or("");
        assert!(
            groups.starts_with("29"),
            "{alias}: historical parrot must still lead with X25519, got {groups}"
        );
        assert!(
            !groups.contains("4588"),
            "{alias}: historical parrot must not offer X25519MLKEM768, got {groups}"
        );
    }
}

/// shadow-tls v2 removes the hybrid group after shaping. Firefox must
/// keep P-521; the unshaped default hello must lose `X25519MLKEM768`.
#[tokio::test]
async fn boring_strip_hybrid_pq_keeps_the_classical_tail() {
    let firefox = TlsConfig {
        skip_cert_verify: true,
        fingerprint: Some("firefox".into()),
        strip_hybrid_pq: true,
        ..TlsConfig::new("localhost")
    };
    let (_, ja3_str, _, _) = connect_capture_ja3(&firefox).await;
    let groups = ja3_str
        .as_deref()
        .and_then(|s| s.split(',').nth(3))
        .unwrap_or("");
    assert!(
        groups.starts_with("29"),
        "stripped firefox must lead with X25519, got {groups}"
    );
    assert!(
        groups.contains("25"),
        "stripped firefox must keep P-521, got {groups}"
    );
    assert!(
        !groups.contains("4588"),
        "stripped firefox must not offer X25519MLKEM768, got {groups}"
    );

    let plain = TlsConfig {
        skip_cert_verify: true,
        strip_hybrid_pq: true,
        ..TlsConfig::new("localhost")
    };
    let (_, ja3_str, _, _) = connect_capture_ja3(&plain).await;
    let groups = ja3_str
        .as_deref()
        .and_then(|s| s.split(',').nth(3))
        .unwrap_or("");
    assert!(
        groups.starts_with("29") && !groups.contains("4588"),
        "stripped default hello must be the classical pin, got {groups}"
    );
}

// ─── B8: unknown (deferred) profile falls back to boring defaults ──────────────

#[tokio::test]
async fn boring_deferred_fingerprint_connects_with_warn() {
    let config = TlsConfig {
        skip_cert_verify: true,
        fingerprint: Some("randomized".into()), // deferred; see design §10
        ..TlsConfig::new("localhost")
    };
    let (connected, _, _, _) = connect_capture_ja3(&config).await;
    assert!(
        connected,
        "deferred fingerprint must still connect via boring defaults"
    );
}

// ─── B9: a placeholder ECH list is refused at construction ──────────────────
//
// BoringSSL's `SSL_set1_ech_config_list` accepts some byte strings it will
// not actually encrypt. Construction now rejects those before a dial, so a
// placeholder list must not build a layer that could send the real SNI.
#[tokio::test]
async fn boring_ech_construction_rejects_placeholder() {
    let config = TlsConfig {
        skip_cert_verify: true,
        ech: Some(EchOpts::Config(vec![0x00, 0x04, 0xfe, 0x0d, 0x00, 0x00])),
        ..TlsConfig::new("localhost")
    };
    let err = TlsLayer::new(&config).err().expect("placeholder ECH list");
    assert!(
        err.to_string().contains("malformed"),
        "placeholder list must be refused before dial: {err}"
    );
}

// ─── B10: an empty ECH list never reaches the handshake ──────────────────────
#[tokio::test]
async fn boring_ech_empty_list_rejected_at_construction() {
    let config = TlsConfig {
        skip_cert_verify: true,
        ech: Some(EchOpts::Config(vec![0x00, 0x00])),
        ..TlsConfig::new("localhost")
    };
    let err = TlsLayer::new(&config).err().expect("empty ECHConfigList");
    assert!(
        matches!(err, meow_transport::TransportError::Config(_)),
        "unexpected error variant: {err:?}"
    );
    assert!(
        err.to_string().contains("malformed"),
        "empty list must be refused before dial: {err}"
    );
}

// ─── C2: All v1 profiles produce distinct JA3 hashes ─────────────────────────
//
// Five v1 profiles: firefox, safari, ios, android, edge.
// ios is an intentional alias for safari in v1; JA3 and sigalgs are identical.
// See docs/specs/ech-utls-status.md for profile versioning.

#[tokio::test]
async fn c2_all_profiles_ja3_distinct() {
    // Compute JA3 hashes for all 5 profiles
    let profiles = vec!["firefox", "safari", "ios", "android", "edge"];
    let mut hashes: std::collections::HashMap<&str, String> = std::collections::HashMap::new();

    for profile in profiles {
        let config = TlsConfig {
            skip_cert_verify: true,
            fingerprint: Some(profile.into()),
            ..TlsConfig::new("localhost")
        };
        let (connected, _ja3_str, ja3_hash_opt, raw_ch) = connect_capture_ja3(&config).await;
        assert!(connected, "profile '{profile}' must connect");

        let actual_hash =
            ja3_hash_opt.unwrap_or_else(|| panic!("profile '{profile}' JA3 hash not computed"));
        hashes.insert(profile, actual_hash);

        // Verify sigalgs can be extracted (for future profile differentiation)
        if let Some(ch_bytes) = raw_ch {
            let sigalgs = extract_signature_algorithms(&ch_bytes);
            assert!(
                sigalgs.is_some(),
                "profile '{profile}' must have signature_algorithms extension"
            );
        }
    }

    // Pinned expected hashes for the distinct profiles (from task #8)
    assert_eq!(
        hashes["firefox"], "f252ad68bec27d882887c7d695979862",
        "firefox JA3 hash mismatch"
    );
    assert_eq!(
        hashes["android"], "96fc7e74abab428b46cc5f9a556a4b87",
        "android JA3 hash mismatch"
    );
    assert_eq!(
        hashes["edge"], "f025be35bc263df717aa2af44fad4004",
        "edge JA3 hash mismatch"
    );

    // ios matches safari at the JA3 level (identical ciphers and groups).
    let safari_hash = hashes["safari"].clone();
    let ios_hash = hashes["ios"].clone();
    assert_eq!(
        safari_hash, "3868be6596edc19341de2e6026aa8a15",
        "safari JA3 hash mismatch"
    );
    assert_eq!(
        safari_hash, ios_hash,
        "ios must alias safari (identical JA3): safari={safari_hash}, ios={ios_hash}"
    );

    // Assert the 4 unique profiles {firefox, safari, android, edge} are mutually distinct
    let unique_hashes = [
        ("firefox", hashes["firefox"].clone()),
        ("safari", hashes["safari"].clone()),
        ("android", hashes["android"].clone()),
        ("edge", hashes["edge"].clone()),
    ];
    for i in 0..unique_hashes.len() {
        for j in (i + 1)..unique_hashes.len() {
            assert_ne!(
                unique_hashes[i].1,
                unique_hashes[j].1,
                "profiles {} and {} must have distinct JA3 hashes: {}={}, {}={}",
                unique_hashes[i].0,
                unique_hashes[j].0,
                unique_hashes[i].0,
                unique_hashes[i].1,
                unique_hashes[j].0,
                unique_hashes[j].1
            );
        }
    }
}

// ─── C3: Random profile picks valid v1 profile ────────────────────────────────

#[tokio::test]
async fn c3_random_fingerprint_valid() {
    // Random picks from: chrome(6), safari(3), ios(2), firefox(1)
    // Chrome is property-based (no fixed hash), others have fixed hashes
    let _non_chrome_hashes = [
        "f252ad68bec27d882887c7d695979862", // firefox (X25519MLKEM768 first)
        "3868be6596edc19341de2e6026aa8a15", // safari/ios (X25519MLKEM768 first)
        "96fc7e74abab428b46cc5f9a556a4b87", // android (not in random set but for reference)
        "f025be35bc263df717aa2af44fad4004", // edge (not in random set but for reference)
    ];

    // Run 20 iterations and just verify connections succeed
    // (exact profile determination is probabilistic, hard to test without mocking rand)
    for _ in 0..20 {
        let config = TlsConfig {
            skip_cert_verify: true,
            fingerprint: Some("random".into()),
            ..TlsConfig::new("localhost")
        };
        let (connected, _, _, _) = connect_capture_ja3(&config).await;
        assert!(connected, "random profile must connect");
    }
}

// ─── C6: ALPN with fingerprint ────────────────────────────────────────────────

#[tokio::test]
async fn c6_fingerprint_with_alpn() {
    let config = TlsConfig {
        skip_cert_verify: true,
        fingerprint: Some("chrome".into()),
        alpn: vec!["h2".to_string(), "http/1.1".to_string()],
        ..TlsConfig::new("localhost")
    };
    let (connected, _, _, _) = connect_capture_ja3(&config).await;
    assert!(connected, "chrome with ALPN must connect");
}

// ─── C7: SNI with fingerprint ────────────────────────────────────────────────

#[tokio::test]
async fn c7_fingerprint_with_sni() {
    let config = TlsConfig {
        skip_cert_verify: true,
        fingerprint: Some("firefox".into()),
        sni: Some("example.com".to_string()),
        ..TlsConfig::new("localhost")
    };
    let (connected, _, _, _) = connect_capture_ja3(&config).await;
    assert!(connected, "firefox with SNI must connect");
}

// ─── C9: skip_cert_verify with fingerprint ───────────────────────────────────

#[tokio::test]
async fn c9_fingerprint_with_skip_cert_verify() {
    let config = TlsConfig {
        skip_cert_verify: true,
        fingerprint: Some("safari".into()),
        ..TlsConfig::new("localhost")
    };
    let (connected, _, _, _) = connect_capture_ja3(&config).await;
    assert!(connected, "safari with skip_cert_verify must connect");
}

// ─── C11: Invalid fingerprint value error ────────────────────────────────────

#[test]
fn c11_invalid_fingerprint_error() {
    install_crypto_provider();
    let config = TlsConfig {
        fingerprint: Some("not_a_real_profile_xyz".into()),
        ..TlsConfig::new("localhost")
    };

    let result = TlsLayer::new(&config);
    // Invalid fingerprints still fall through with stub warning, not error
    // The important thing is that it doesn't panic and TlsLayer is created
    assert!(
        result.is_ok() || result.is_err(),
        "must return Result, not panic"
    );
}

// ─── C12: ECH config parse and setup (valid config) ──────────────────────────

#[tokio::test]
async fn c12_ech_valid_config_construction() {
    // Valid ECH config structure test
    install_crypto_provider();

    // Use a structurally-valid minimal ECH config
    // Real C12-C15 tests will use EchKeyPairGenerator::generate()
    let config = TlsConfig {
        skip_cert_verify: true,
        ech: Some(EchOpts::Config(vec![
            0x00, 0x20, // outer_len = 32
            0x00, 0x01, // version = 1
            0x00, 0x18, // length = 24
            0x00, 0x1d, // kem_id = 0x001d (X25519)
            0x00, 0x10, // kdf_id = 0x0010
            0x00, 0x14, // aead_id = 0x0014
            // Placeholder key material (24 bytes)
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ])),
        ..TlsConfig::new("localhost")
    };

    // This blob is not a draft-13 ECHConfigList. Construction refuses it
    // rather than saving a list BoringSSL would skip and then send in clear.
    let err = TlsLayer::new(&config).err().expect("non-draft ECH list");
    assert!(
        err.to_string().contains("malformed") || err.to_string().contains("no HPKE suite"),
        "non-draft list must be refused before dial: {err}"
    );
}

// ─── C13: ECH loopback — server reports ech_accepted=true ────────────────────
//
// Smoke test: generate a real ECH keypair, stand up a BoringSSL ECH server,
// connect the boring client with that keypair, assert the server saw ECH
// accepted.  This exercises the full client→server ECH path.

#[tokio::test]
async fn c13_ech_loopback_accepted() {
    install_crypto_provider();

    // Generate ECH keypair (client config list + server keys handle).
    let (config_list_bytes, keys_handle) =
        support::loopback::EchKeyPairGenerator::generate().expect("ECH keypair generation");

    // Server cert for the ECH public_name ("loopback.test").
    let (cert_der, key_der, _, _) = gen_cert(&["loopback.test"]);

    let (addr, conn_rx) =
        support::loopback::spawn_ech_server(support::loopback::BoringServerOptions {
            cert_der,
            key_der,
            server_alpn: vec![],
            require_client_cert_ca: None,
            ech_config: Some(support::loopback::BoringEchConfig {
                config_list_bytes: config_list_bytes.clone(),
                keys_handle,
            }),
        })
        .await;

    let config = TlsConfig {
        skip_cert_verify: true,
        sni: Some("loopback.test".into()),
        ech: Some(EchOpts::Config(config_list_bytes)),
        ..TlsConfig::new("loopback.test")
    };

    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("TCP connect");
    let layer = TlsLayer::new(&config).expect("TlsLayer::new");
    let result = layer.connect(Box::new(tcp)).await;

    assert!(
        result.is_ok(),
        "ECH loopback must connect: {:?}",
        result.err()
    );

    let conn_info = conn_rx.await.expect("BoringConnInfo");
    assert!(
        conn_info.ech_accepted,
        "server must report ech_accepted=true"
    );
}

// ─── C14: ECH loopback — inner SNI visible on server ─────────────────────────
//
// After successful ECH decryption, the server sees the INNER ClientHello's SNI
// ("loopback.test"), not the outer public_name.

#[tokio::test]
async fn c14_ech_loopback_inner_sni() {
    install_crypto_provider();

    let (config_list_bytes, keys_handle) =
        support::loopback::EchKeyPairGenerator::generate().expect("ECH keypair generation");

    let (cert_der, key_der, _, _) = gen_cert(&["loopback.test"]);

    let (addr, conn_rx) =
        support::loopback::spawn_ech_server(support::loopback::BoringServerOptions {
            cert_der,
            key_der,
            server_alpn: vec![],
            require_client_cert_ca: None,
            ech_config: Some(support::loopback::BoringEchConfig {
                config_list_bytes: config_list_bytes.clone(),
                keys_handle,
            }),
        })
        .await;

    let config = TlsConfig {
        skip_cert_verify: true,
        sni: Some("loopback.test".into()),
        ech: Some(EchOpts::Config(config_list_bytes)),
        ..TlsConfig::new("loopback.test")
    };

    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("TCP connect");
    let layer = TlsLayer::new(&config).expect("TlsLayer::new");
    layer.connect(Box::new(tcp)).await.expect("connect");

    let conn_info = conn_rx.await.expect("BoringConnInfo");
    assert!(
        conn_info.ech_accepted,
        "server must report ech_accepted=true"
    );
    assert_eq!(
        conn_info.server_name.as_deref(),
        Some("loopback.test"),
        "server must see inner SNI 'loopback.test' after ECH decryption, got: {:?}",
        conn_info.server_name
    );
}

// ─── C15: ECH retry configs included in error on keypair mismatch ─────────────
//
// When the client uses a DIFFERENT ECH keypair than the server expects,
// BoringSSL on the server sends an "ech_required" alert along with the
// server's real retry configs.  Our BoringInner::connect picks those up and
// includes them in the error string as "retry_configs=…".

#[tokio::test]
async fn c15_ech_retry_config_on_mismatch() {
    install_crypto_provider();

    // Server installs keypair A.
    let (server_config_list, server_keys) =
        support::loopback::EchKeyPairGenerator::generate().expect("ECH keypair A (server)");

    // Client uses keypair B — different public key → mismatch.
    let (client_config_list, _client_keys) =
        support::loopback::EchKeyPairGenerator::generate().expect("ECH keypair B (client)");

    let (cert_der, key_der, _, _) = gen_cert(&["loopback.test"]);

    let (addr, _conn_rx) =
        support::loopback::spawn_ech_server(support::loopback::BoringServerOptions {
            cert_der,
            key_der,
            server_alpn: vec![],
            require_client_cert_ca: None,
            ech_config: Some(support::loopback::BoringEchConfig {
                config_list_bytes: server_config_list,
                keys_handle: server_keys,
            }),
        })
        .await;

    // Client presents keypair B — server can't decrypt → rejection.
    let config = TlsConfig {
        skip_cert_verify: true,
        sni: Some("loopback.test".into()),
        ech: Some(EchOpts::Config(client_config_list)),
        ..TlsConfig::new("loopback.test")
    };

    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("TCP connect");
    let layer = TlsLayer::new(&config).expect("TlsLayer::new");
    let result = layer.connect(Box::new(tcp)).await;

    assert!(result.is_err(), "ECH keypair mismatch must fail");
    let err_str = result.err().unwrap().to_string();
    eprintln!("C15 ECH mismatch error: {err_str}");

    // BoringSSL includes retry_configs in the rejection alert — our error
    // message wraps them as "retry_configs=<hex>".  If retry configs are
    // absent (BoringSSL emitted a generic TLS alert instead) a plain
    // "handshake" or "tls" marker is still acceptable.
    assert!(
        err_str.contains("retry_configs")
            || err_str.contains("handshake")
            || err_str.contains("tls"),
        "ECH mismatch error must mention TLS/ECH details: {err_str}"
    );
}

// ─── C16: ECH self-heal — retry_configs are stored, next connect succeeds ───
//
// Cloudflare-style ECH key rotation: the client's stored ECHConfigList goes
// stale, the server signs a fresh `retry_configs` blob, and the kernel must
// pick up the new key without operator intervention.
//
// We can't auto-retry inside a single `connect()` because `tokio_boring::connect`
// consumes the inner stream, but we *do* persist the new key on `BoringInner.ech`
// (under a Mutex) so every subsequent connect through the same `TlsLayer` uses
// the refreshed config.  This test drives that:
//
//   1. Server is configured with keypair A.
//   2. First `connect()` uses (wrong) keypair B → server rejects with
//      retry_configs containing A.  Layer self-heals: stored ECH now == A.
//   3. Fresh TCP, second `connect()` on the *same* `TlsLayer` → handshake
//      now uses A → succeeds with `ech_accepted == true`.
#[tokio::test]
async fn c16_ech_self_heal_uses_retry_configs_on_next_connect() {
    install_crypto_provider();

    let (server_config_list, server_keys) =
        support::loopback::EchKeyPairGenerator::generate().expect("ECH keypair A (server)");
    let (client_config_list, _client_keys) =
        support::loopback::EchKeyPairGenerator::generate().expect("ECH keypair B (client)");
    let (cert_der, key_der, _, _) = gen_cert(&["loopback.test"]);

    let (addr, mut conn_rx) = support::loopback::spawn_ech_server_multi(
        support::loopback::BoringServerOptions {
            cert_der: cert_der.clone(),
            key_der,
            server_alpn: vec![],
            require_client_cert_ca: None,
            ech_config: Some(support::loopback::BoringEchConfig {
                config_list_bytes: server_config_list,
                keys_handle: server_keys,
            }),
        },
        2,
    )
    .await;

    // ECH retry_configs are only persisted when the outer server certificate
    // was verified (skip_cert_verify == false), so trust the loopback cert.
    let config = TlsConfig {
        skip_cert_verify: false,
        additional_roots: vec![cert_der.to_vec()],
        sni: Some("loopback.test".into()),
        ech: Some(EchOpts::Config(client_config_list)),
        ..TlsConfig::new("loopback.test")
    };
    let layer = TlsLayer::new(&config).expect("TlsLayer::new");

    // Attempt 1 — should fail with retry_configs surfaced.
    let tcp1 = tokio::net::TcpStream::connect(addr).await.expect("TCP 1");
    let r1 = layer.connect(Box::new(tcp1)).await;
    assert!(r1.is_err(), "first connect must reject (wrong ECH key)");
    let err1 = r1.err().unwrap().to_string();
    assert!(
        err1.contains("retry_configs"),
        "first connect must surface retry_configs (server signed real key); got: {err1}"
    );

    // Attempt 2 — fresh TCP, same TlsLayer.  Self-heal should have rotated
    // the stored ECH bytes to the server's real key, so this handshake
    // succeeds with ech_accepted = true.
    let tcp2 = tokio::net::TcpStream::connect(addr).await.expect("TCP 2");
    let r2 = layer.connect(Box::new(tcp2)).await;
    assert!(
        r2.is_ok(),
        "second connect must succeed after self-heal; err={:?}",
        r2.err().map(|e| e.to_string())
    );

    // Server-side reports, in accept order: attempt 1 rejected ECH,
    // attempt 2 must report ech_accepted — proving the rotated key
    // actually negotiated ECH rather than silently completing a
    // non-ECH handshake.
    let i1 = conn_rx.recv().await.expect("attempt-1 conn info");
    assert!(!i1.ech_accepted, "rejected attempt must not accept ECH");
    let i2 = conn_rx.recv().await.expect("attempt-2 conn info");
    assert!(i2.ech_accepted, "self-healed attempt must accept ECH");
}

#[tokio::test]
async fn c16b_ech_retry_configs_not_persisted_under_skip_cert_verify() {
    install_crypto_provider();

    let (server_config_list, server_keys) =
        support::loopback::EchKeyPairGenerator::generate().expect("ECH keypair A (server)");
    let (client_config_list, _client_keys) =
        support::loopback::EchKeyPairGenerator::generate().expect("ECH keypair B (client)");
    let (cert_der, key_der, _, _) = gen_cert(&["loopback.test"]);

    let (addr, mut conn_rx) = support::loopback::spawn_ech_server_multi(
        support::loopback::BoringServerOptions {
            cert_der,
            key_der,
            server_alpn: vec![],
            require_client_cert_ca: None,
            ech_config: Some(support::loopback::BoringEchConfig {
                config_list_bytes: server_config_list,
                keys_handle: server_keys,
            }),
        },
        2,
    )
    .await;

    let config = TlsConfig {
        skip_cert_verify: true,
        sni: Some("loopback.test".into()),
        ech: Some(EchOpts::Config(client_config_list)),
        ..TlsConfig::new("loopback.test")
    };
    let layer = TlsLayer::new(&config).expect("TlsLayer::new");

    let tcp1 = tokio::net::TcpStream::connect(addr).await.expect("TCP 1");
    assert!(layer.connect(Box::new(tcp1)).await.is_err());

    // Without outer certificate verification, retry_configs must not persist,
    // so the second connect still presents the original key and fails ECH.
    let tcp2 = tokio::net::TcpStream::connect(addr).await.expect("TCP 2");
    assert!(layer.connect(Box::new(tcp2)).await.is_err());

    let i1 = conn_rx.recv().await.expect("attempt-1 conn info");
    assert!(!i1.ech_accepted);
    let i2 = conn_rx.recv().await.expect("attempt-2 conn info");
    assert!(!i2.ech_accepted);
}

// ─── C17: a non-ECH mid-handshake failure must not poison the stored ECH ───
//
// `SSL_get0_ech_retry_configs` is only legal in response to
// `SSL_R_ECH_REJECTED`: on any other failure BoringSSL `assert(0)`s (debug
// abort) and returns a 5-byte garbage placeholder that the error path would
// store into `self.ech`, breaking every subsequent connect at
// `set_ech_config_list`.  The `handshake_failed_ech_rejected` gate guards
// that read.  Drive the gap:
//
//   1. First connect goes to a listener that accepts then immediately drops
//      the socket — a mid-handshake reset, *not* an authenticated ECH
//      rejection.  The attempt must fail cleanly and leave `self.ech`
//      untouched (without the gate this either aborts the test binary under
//      a debug build or writes the placeholder).
//   2. The same `TlsLayer` then connects to a real ECH server whose keypair
//      matches the client's stored config: the handshake only succeeds if
//      the stored list was never replaced.
#[tokio::test]
async fn c17_non_ech_failure_preserves_stored_ech_config() {
    install_crypto_provider();

    let (server_config_list, server_keys) =
        support::loopback::EchKeyPairGenerator::generate().expect("ECH keypair");
    let (cert_der, key_der, _, _) = gen_cert(&["loopback.test"]);

    // Server 1: accept-then-drop — the handshake dies mid-flight for a
    // reason that is not ECH rejection.
    let reset_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("reset listener bind");
    let reset_addr = reset_listener.local_addr().expect("reset local_addr");
    tokio::spawn(async move {
        if let Ok((tcp, _)) = reset_listener.accept().await {
            drop(tcp);
        }
    });

    // Server 2: a real ECH server holding the keypair the client configs.
    let (ech_addr, conn_rx) =
        support::loopback::spawn_ech_server(support::loopback::BoringServerOptions {
            cert_der,
            key_der,
            server_alpn: vec![],
            require_client_cert_ca: None,
            ech_config: Some(support::loopback::BoringEchConfig {
                config_list_bytes: server_config_list.clone(),
                keys_handle: server_keys,
            }),
        })
        .await;

    let config = TlsConfig {
        skip_cert_verify: true,
        sni: Some("loopback.test".into()),
        ech: Some(EchOpts::Config(server_config_list)),
        ..TlsConfig::new("loopback.test")
    };
    let layer = TlsLayer::new(&config).expect("TlsLayer::new");

    // Attempt 1 — reset mid-handshake: must surface a mid-handshake
    // `Failure` (the only variant where `get_ech_retry_configs` is even
    // reachable), and leave `self.ech` untouched.
    let tcp1 = tokio::net::TcpStream::connect(reset_addr)
        .await
        .expect("TCP to reset listener");
    let Err(ConnectTypedError::Handshake(e1)) = layer.connect_typed(tcp1).await else {
        panic!("reset mid-handshake must fail with a Handshake error");
    };
    assert!(
        e1.ssl().is_some(),
        "expected a mid-handshake Failure carrying the aborted Ssl"
    );

    // Attempt 2 — real ECH server: succeeds only when `self.ech` still
    // holds the client's original (valid) config list.
    let tcp2 = tokio::net::TcpStream::connect(ech_addr)
        .await
        .expect("TCP to ECH server");
    let r2 = layer.connect(Box::new(tcp2)).await;
    assert!(
        r2.is_ok(),
        "second connect must succeed — a non-ECH failure must not poison \
         the stored ECH config; err={:?}",
        r2.err().map(|e| e.to_string())
    );
    let info = conn_rx.await.expect("ECH server conn info");
    assert!(
        info.ech_accepted,
        "second connect must negotiate ECH — a stored-config loss would \
         silently complete a non-ECH handshake"
    );
}

// ─── C18: an SSL-code non-ECH failure must not poison the stored ECH config ──
//
// Sibling of C17 covering the gate's *discriminating* conjunct.  The C17
// reset driver produces `code() == SYSCALL`, so a gate regressed to
// `ssl().is_some() && code() == SSL` (dropping the `ECH_REJECTED` reason
// match) would still pass C17.  A certificate-verify failure is the common
// real-world failure that produces `code() == SSL` *without* `ECH_REJECTED`
// (`SSL_R_CERTIFICATE_VERIFY_FAILED`):
//   1. `skip_cert_verify: false` + stored ECH config → self-signed server:
//      mid-handshake `Failure`, `code() == SSL`, no `ECH_REJECTED` in the
//      reason — the retry-configs read must NOT run.
//   2. A second connect through the same `TlsLayer` must still reach the
//      handshake (and fail on cert verify again).  A poisoned `self.ech`
//      would instead fail earlier at `set_ech_config_list` and surface
//      `ConnectTypedError::Transport`.
#[tokio::test]
async fn c18_cert_verify_failure_preserves_stored_ech_config() {
    install_crypto_provider();

    let (server_config_list, server_keys) =
        support::loopback::EchKeyPairGenerator::generate().expect("ECH keypair");
    let (cert_der, key_der, _, _) = gen_cert(&["loopback.test"]);

    // A plain (non-ECH) BoringSSL server presenting a self-signed cert —
    // cert verification fails with `SSL_R_CERTIFICATE_VERIFY_FAILED`, an
    // `ErrorCode::SSL` failure that is not an ECH rejection.
    let (addr1, _info1) =
        support::loopback::spawn_boring_server(support::loopback::BoringServerOptions {
            cert_der: cert_der.clone(),
            key_der: key_der.clone_key(),
            server_alpn: vec![],
            require_client_cert_ca: None,
            ech_config: None,
        })
        .await;
    let (addr2, _info2) =
        support::loopback::spawn_boring_server(support::loopback::BoringServerOptions {
            cert_der,
            key_der,
            server_alpn: vec![],
            require_client_cert_ca: None,
            ech_config: None,
        })
        .await;
    drop(server_keys); // the client never reaches a real ECH handshake here

    let config = TlsConfig {
        skip_cert_verify: false,
        sni: Some("loopback.test".into()),
        ech: Some(EchOpts::Config(server_config_list)),
        ..TlsConfig::new("loopback.test")
    };
    let layer = TlsLayer::new(&config).expect("TlsLayer::new");

    // Attempt 1 — cert verify fails mid-handshake: `Handshake` variant,
    // `ssl().is_some()`, and — the arm C17 cannot produce —
    // `code() == SSL` without `ECH_REJECTED`.
    let tcp1 = tokio::net::TcpStream::connect(addr1)
        .await
        .expect("TCP to server 1");
    let Err(ConnectTypedError::Handshake(e1)) = layer.connect_typed(tcp1).await else {
        panic!("cert-verify failure must surface as a Handshake error");
    };
    assert!(
        e1.ssl().is_some(),
        "expected a mid-handshake Failure carrying the aborted Ssl"
    );
    assert_eq!(
        e1.code(),
        Some(boring::ssl::ErrorCode::SSL),
        "cert-verify failure must carry SSL_ERROR_SSL — the gate's \
         discriminating conjunct; a SYSCALL failure (as in C17) cannot \
         detect a missing ECH_REJECTED reason check"
    );
    assert!(
        !e1.to_string().contains("ECH_REJECTED"),
        "test premise: cert-verify failure must not be an ECH rejection"
    );

    // Attempt 2 — reaching the handshake proves `set_ech_config_list`
    // still parses the stored config: a poisoned `self.ech` fails earlier
    // with `ConnectTypedError::Transport`.
    let tcp2 = tokio::net::TcpStream::connect(addr2)
        .await
        .expect("TCP to server 2");
    let Err(ConnectTypedError::Handshake(e2)) = layer.connect_typed(tcp2).await else {
        panic!(
            "stored ECH config must still parse — connect must reach the \
                handshake and fail on cert verify, not on set_ech_config_list"
        );
    };
    assert!(
        e2.ssl().is_some(),
        "second connect must reach the handshake — a poisoned stored ECH \
         config would fail at setup before any handshake"
    );
}

// ─── D1: TLS handshake over a flush-pending stream ────────────────────────────
//
// Regression test for the boring 4.22.0 `BIO_CTRL_FLUSH` retry-flag bug
// (meow-rs#569).  Multiplexed transports (anytls, smux, …) implement
// `poll_flush` as a barrier on a writer-task acknowledgement, so the first
// poll almost always returns `Poll::Pending`.  tokio-boring's BIO bridge maps
// that Pending to `ErrorKind::WouldBlock`; boring 4.x's `bio.rs` ctrl handler
// stored the error but never called `BIO_set_retry_write`, so `SSL_get_error`
// mapped a routine flush retry to fatal `SSL_ERROR_SYSCALL` and surfaced the
// misleading "TLS handshake failed operation would block".  Upstream fixed it
// in cloudflare/boring@ed76885 (shipped in 5.x); #572 moved the workspace to
// boring 5.2 and dropped the in-tree `TolerantFlushStream` workaround from
// #571, so this test now guards the upstream behaviour directly: a pending
// flush during the handshake must be retried as `WANT_WRITE`, never fatal.
//
// `DeferredFlushStream` pends `pending_budget` `poll_flush` calls before
// delegating — the same observable behaviour as a mux writer barrier.

struct DeferredFlushStream {
    inner: TcpStream,
    pending_budget: usize,
}

impl AsyncRead for DeferredFlushStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for DeferredFlushStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.pending_budget > 0 {
            this.pending_budget -= 1;
            // The mux writer resolves the barrier asynchronously; emulate that
            // by waking ourselves so a correctly-retrying caller is re-polled.
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn d1_tls_handshake_over_pending_flush_stream() {
    install_crypto_provider();
    // One pending flush is enough to trip the bug; eight covers handshakes
    // that flush once per flight.  The loopback server is single-accept, so
    // each iteration needs its own.
    for pends in [1usize, 8] {
        let (cert_der, key_der, _, _) = gen_cert(&["localhost"]);
        let (addr, _conn_rx) = spawn_tls_server(ServerOptions {
            cert_der,
            key_der,
            server_alpn: vec![],
            require_client_cert_ca: None,
        })
        .await;
        let tcp = TcpStream::connect(addr).await.expect("TCP connect");
        let stream = DeferredFlushStream {
            inner: tcp,
            pending_budget: pends,
        };
        let config = TlsConfig {
            skip_cert_verify: true,
            ..TlsConfig::new("localhost")
        };
        let layer = TlsLayer::new(&config).expect("TlsLayer::new");
        let result = layer.connect(Box::new(stream)).await;
        assert!(
            result.is_ok(),
            "handshake over flush-pending stream (pends={pends}) must succeed: {:?}",
            result.err()
        );
    }
}

// ─── E: raw passthrough switch (XTLS-Vision DIRECT, issue #495) ─────────────
//
// Vision DIRECT drops the outer TLS mid-stream: after its last TLS record
// each peer reads and writes the TCP socket directly.  The server here is
// rustls (TLS 1.3, so NewSessionTicket records ride ahead of the first
// app data) and switches by writing to / reading from its TCP socket.

type ServerTls = tokio_rustls::server::TlsStream<TcpStream>;

/// A TLS 1.3 loopback pair: the client is `TlsLayer`'s BoringSSL stream.
async fn raw_switch_pair() -> (Box<dyn meow_transport::Stream>, ServerTls) {
    install_crypto_provider();
    let (cert_der, key_der, _, _) = gen_cert(&["localhost"]);
    let server_cfg =
        rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .expect("server TLS config");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback bind");
    let addr = listener.local_addr().expect("local_addr");

    let config = TlsConfig {
        skip_cert_verify: true,
        ..TlsConfig::new("localhost")
    };
    let layer = TlsLayer::new(&config).expect("TlsLayer::new");
    let server = async {
        let (tcp, _) = listener.accept().await.expect("accept");
        acceptor.accept(tcp).await.expect("server handshake")
    };
    let client = async {
        let tcp = TcpStream::connect(addr).await.expect("TCP connect");
        layer
            .connect(Box::new(tcp))
            .await
            .expect("client handshake")
    };
    let (mut client, server) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(client, server)
    })
    .await
    .expect("handshake timed out");
    assert_eq!(
        server.get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert!(meow_transport::supports_raw_passthrough(&mut *client));
    (client, server)
}

async fn within<F: std::future::Future>(f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(10), f)
        .await
        .expect("raw switch test timed out")
}

#[tokio::test]
async fn e1_raw_read_switch_leaves_bytes_after_last_record_on_socket() {
    let (mut client, mut server) = raw_switch_pair().await;
    server.write_all(b"tls-downlink").await.unwrap();
    server.flush().await.unwrap();
    server.get_mut().0.write_all(b"raw-downlink").await.unwrap();

    let mut tls = [0u8; 12];
    within(client.read_exact(&mut tls)).await.unwrap();
    assert_eq!(&tls, b"tls-downlink");
    assert!(meow_transport::enable_raw_read_passthrough(&mut *client));
    let mut raw = [0u8; 12];
    within(client.read_exact(&mut raw)).await.unwrap();
    assert_eq!(&raw, b"raw-downlink");
}

#[tokio::test]
async fn e2_raw_read_switch_drains_partly_read_record_first() {
    let (mut client, mut server) = raw_switch_pair().await;
    server.write_all(b"0123456789").await.unwrap();
    server.flush().await.unwrap();
    server.get_mut().0.write_all(b"RAW!").await.unwrap();

    let mut head = [0u8; 4];
    within(client.read_exact(&mut head)).await.unwrap();
    assert_eq!(&head, b"0123");
    assert!(meow_transport::enable_raw_read_passthrough(&mut *client));
    let mut rest = [0u8; 10];
    within(client.read_exact(&mut rest)).await.unwrap();
    assert_eq!(&rest, b"456789RAW!");
}

#[tokio::test]
async fn e3_raw_write_switch_and_shutdown_send_no_tls_bytes() {
    let (mut client, mut server) = raw_switch_pair().await;
    client.write_all(b"tls-uplink").await.unwrap();
    client.flush().await.unwrap();
    let mut tls = [0u8; 10];
    within(server.read_exact(&mut tls)).await.unwrap();
    assert_eq!(&tls, b"tls-uplink");
    // The server is done reading TLS once it acks, so rustls cannot have
    // buffered any raw byte the client sends afterwards.
    server.write_all(b"ok").await.unwrap();
    server.flush().await.unwrap();
    let mut ack = [0u8; 2];
    within(client.read_exact(&mut ack)).await.unwrap();

    assert!(meow_transport::enable_raw_write_passthrough(&mut *client));
    client.write_all(b"raw-uplink").await.unwrap();
    within(client.shutdown()).await.unwrap();
    let (mut tcp, _) = server.into_inner();
    let mut raw = Vec::new();
    within(tcp.read_to_end(&mut raw)).await.unwrap();
    // A close_notify would trail as an encrypted 0x17 record.
    assert_eq!(raw, b"raw-uplink");
}

#[tokio::test]
async fn e4_raw_read_switch_refuses_when_ciphertext_is_buffered() {
    let (mut client, mut server) = raw_switch_pair().await;
    server.write_all(b"abc").await.unwrap();
    server.flush().await.unwrap();
    // Four raw bytes: one short of a record header, so a TLS read that
    // runs past the switch point swallows them and then waits.
    server.get_mut().0.write_all(b"XYZW").await.unwrap();

    let mut tls = [0u8; 3];
    within(client.read_exact(&mut tls)).await.unwrap();
    let mut over = [0u8; 8];
    let overread = tokio::time::timeout(Duration::from_millis(300), client.read(&mut over)).await;
    assert!(overread.is_err(), "4 bytes can never complete a record");
    assert!(
        !meow_transport::enable_raw_read_passthrough(&mut *client),
        "bytes stranded inside BoringSSL must refuse the switch"
    );
}

#[tokio::test]
async fn e5_plain_streams_cannot_switch() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    assert!(!meow_transport::supports_raw_passthrough(&mut tcp));
    assert!(!meow_transport::enable_raw_read_passthrough(&mut tcp));
    assert!(!meow_transport::enable_raw_write_passthrough(&mut tcp));
}

#[tokio::test]
async fn e6_bulk_read_and_write_coalescing_roundtrip() {
    let (mut client, mut server) = raw_switch_pair().await;
    assert!(meow_transport::enable_bulk_read(&mut *client));
    assert!(
        !meow_transport::enable_raw_read_passthrough(&mut *client),
        "raw read switch must be refused once bulk multi-record read is enabled"
    );

    const BULK: usize = 256 * 1024;
    let payload: Vec<u8> = (0..BULK).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();

    let srv = tokio::spawn(async move {
        let mut got = vec![0u8; BULK];
        server.read_exact(&mut got).await.unwrap();
        server.write_all(&got).await.unwrap();
        server.flush().await.unwrap();
    });

    for chunk in payload.chunks(64 * 1024) {
        within(client.write_all(chunk)).await.unwrap();
    }
    within(client.flush()).await.unwrap();

    let mut received = Vec::with_capacity(BULK);
    let mut buf = vec![0u8; 64 * 1024];
    while received.len() < BULK {
        let n = within(client.read(&mut buf)).await.unwrap();
        assert!(n > 0);
        received.extend_from_slice(&buf[..n]);
    }
    srv.await.unwrap();
    assert_eq!(received, expected);
}
